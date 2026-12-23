use std::fs;
use std::io::{self, Cursor};

use fastzip_formats::tar_zst::{TarZstPackOptions, extract_reader, pack_directory};
use fastzip_guard::{ExtractionPolicy, GuardContext};
use fastzip_types::{FastZipError, QuotaKind};
use tempfile::TempDir;

fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 56) as u8);
    }
    out
}

fn build_raw_tar_zst_entry(
    raw_name: &[u8],
    entry_type: tar::EntryType,
    link_target: Option<&[u8]>,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut header = tar::Header::new_gnu();
    let gnu = header
        .as_gnu_mut()
        .ok_or_else(|| io::Error::other("missing GNU tar header"))?;
    gnu.name[..raw_name.len()].copy_from_slice(raw_name);
    if let Some(target) = link_target {
        gnu.linkname[..target.len()].copy_from_slice(target);
    }
    header.set_entry_type(entry_type);
    header.set_size(payload.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();

    let mut tar_bytes = Vec::new();
    tar_bytes.extend_from_slice(header.as_bytes());
    tar_bytes.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        tar_bytes.resize(tar_bytes.len() + (512 - rem), 0);
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    zstd::bulk::compress(&tar_bytes, 3)
}

#[test]
fn blocks_traversal_symlinks_hardlinks_and_zip_bombs_in_tar_zst() {
    let dir = TempDir::new().unwrap();

    let traversal =
        build_raw_tar_zst_entry(b"../escape.txt", tar::EntryType::Regular, None, b"x").unwrap();
    let mut guard = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(&traversal), &mut guard),
        Err(FastZipError::InvalidPath(_))
    ));

    let symlink = build_raw_tar_zst_entry(
        b"bad_link",
        tar::EntryType::Symlink,
        Some(b"../../etc/passwd"),
        b"",
    )
    .unwrap();
    let mut guard2 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(&symlink), &mut guard2),
        Err(FastZipError::SymlinkBlocked { .. })
    ));

    let hardlink = build_raw_tar_zst_entry(
        b"bad_hard",
        tar::EntryType::Link,
        Some(b"../secret.key"),
        b"",
    )
    .unwrap();
    let mut guard3 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(&hardlink), &mut guard3),
        Err(FastZipError::HardlinkBlocked { .. })
    ));

    // 4 MiB of zeroes compresses to < 1 KiB (> 4000x ratio).
    let bomb_payload = vec![0u8; 4 * 1024 * 1024];
    let bomb =
        build_raw_tar_zst_entry(b"bomb.bin", tar::EntryType::Regular, None, &bomb_payload).unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: 16 * 1024 * 1024,
        max_total_bytes: 16 * 1024 * 1024,
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut guard4 = GuardContext::new(dir.path(), policy).unwrap();
    let err = extract_reader(Cursor::new(&bomb), &mut guard4).unwrap_err();
    assert!(matches!(
        err,
        FastZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));
    assert!(!dir.path().join("bomb.bin").exists());
}

#[cfg(windows)]
#[test]
fn propagates_windows_motw_on_tar_zst_full_and_single_extraction() {
    use fastzip_formats::tar_zst::{extract_file, extract_one_from_file};
    use fastzip_guard::{MotwTag, read_motw, write_motw};
    use fastzip_types::SafeRelativePath;

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("setup.exe"), b"MZ\x90\x00tarzst").unwrap();

    let archive = dir.path().join("release.tar.zst");
    pack_directory(&src, &archive, &TarZstPackOptions::default()).unwrap();

    let tag = MotwTag::internet();
    write_motw(&archive, &tag).unwrap();

    let full_dest = dir.path().join("full");
    extract_file(&archive, &full_dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(
        read_motw(&full_dest.join("setup.exe")).unwrap(),
        Some(tag.clone())
    );

    let single_dest = dir.path().join("single");
    let target = SafeRelativePath::parse("setup.exe").unwrap();
    extract_one_from_file(&archive, &target, &single_dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(
        read_motw(&single_dest.join("setup.exe")).unwrap(),
        Some(tag)
    );
}

fn data_frames_slice(archive: &[u8]) -> Option<&[u8]> {
    let marker = fastzip_formats::tar_zst::ZSTD_SEEK_TABLE_SKIPPABLE_MAGIC.to_le_bytes();
    let pos = archive.windows(4).rposition(|w| w == marker)?;
    Some(&archive[..pos])
}

fn pack_tar_zst_bytes(
    src: &std::path::Path,
    out: &std::path::Path,
    level: i32,
    adaptive_entropy: bool,
) -> fastzip_types::Result<(fastzip_formats::PackReport, Vec<u8>)> {
    let report = pack_directory(
        src,
        out,
        &TarZstPackOptions {
            frame_size: 64 * 1024,
            compression_level: level,
            threads: 1,
            adaptive_entropy,
            ..TarZstPackOptions::default()
        },
    )?;
    let bytes = fs::read(out)?;
    Ok((report, bytes))
}

#[test]
fn adaptive_entropy_detects_png_magic_past_tar_header() {
    let dir = TempDir::new().unwrap();
    let png_src = dir.path().join("png_src");
    fs::create_dir_all(&png_src).unwrap();

    // PNG magic followed by zeroes: low Shannon entropy, must be classified by magic check
    // on the file payload rather than being masked by the 512-byte TAR header.
    let mut png_data = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R',
    ];
    png_data.resize(48 * 1024, 0);
    fs::write(png_src.join("header_zero.png"), &png_data).unwrap();

    let (report, adaptive_bytes) =
        pack_tar_zst_bytes(&png_src, &dir.path().join("png_adaptive.tar.zst"), 19, true).unwrap();
    let (_, fast_bytes) =
        pack_tar_zst_bytes(&png_src, &dir.path().join("png_fast.tar.zst"), -5, false).unwrap();
    let (_, high_bytes) =
        pack_tar_zst_bytes(&png_src, &dir.path().join("png_high.tar.zst"), 19, false).unwrap();

    assert_eq!(report.files_stored, 1);
    assert_eq!(report.files_compressed, 0);
    let adaptive_frames = data_frames_slice(&adaptive_bytes).unwrap();
    assert_eq!(adaptive_frames, data_frames_slice(&fast_bytes).unwrap());
    assert_ne!(adaptive_frames, data_frames_slice(&high_bytes).unwrap());
}

#[test]
fn adaptive_entropy_selects_fast_level_for_mixed_incompressible_frame() {
    let dir = TempDir::new().unwrap();
    let mixed_src = dir.path().join("mixed_src");
    fs::create_dir_all(&mixed_src).unwrap();

    // 16 KiB repetitive text + 40 KiB pseudo-random (> 50% incompressible payload in one frame).
    let text = "compressible tar.zst text payload line\n".repeat(420);
    let rand_blob = pseudo_random(0xBEEF, 40 * 1024);
    fs::write(mixed_src.join("a_text.txt"), &text).unwrap();
    fs::write(mixed_src.join("b_blob.bin"), &rand_blob).unwrap();

    let (mix_report, adaptive_bytes) = pack_tar_zst_bytes(
        &mixed_src,
        &dir.path().join("mix_adaptive.tar.zst"),
        19,
        true,
    )
    .unwrap();
    let (_, fast_bytes) =
        pack_tar_zst_bytes(&mixed_src, &dir.path().join("mix_fast.tar.zst"), -5, false).unwrap();
    let (_, high_bytes) =
        pack_tar_zst_bytes(&mixed_src, &dir.path().join("mix_high.tar.zst"), 19, false).unwrap();

    assert_eq!(mix_report.files_compressed, 1);
    assert_eq!(mix_report.files_stored, 1);
    let adaptive_frames = data_frames_slice(&adaptive_bytes).unwrap();
    assert_eq!(adaptive_frames, data_frames_slice(&fast_bytes).unwrap());
    assert_ne!(adaptive_frames, data_frames_slice(&high_bytes).unwrap());
}
