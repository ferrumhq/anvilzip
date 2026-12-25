use std::fs;
use std::io::{self, Cursor};

use anvilzip_formats::tar_zst::{
    TarZstPackOptions, extract_one_from_reader, extract_reader, list_reader, pack_directory,
};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, QuotaKind, SafeRelativePath};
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
        Err(AnvilZipError::InvalidPath(_))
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
        Err(AnvilZipError::SymlinkBlocked { .. })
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
        Err(AnvilZipError::HardlinkBlocked { .. })
    ));

    // 4 MiB of zeroes compresses to < 1 KiB (> 4000x ratio).
    let bomb_payload = vec![0u8; 4 * 1024 * 1024];
    let bomb =
        build_raw_tar_zst_entry(b"bomb.bin", tar::EntryType::Regular, None, &bomb_payload).unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut guard4 = GuardContext::new(dir.path(), policy).unwrap();
    let err = extract_reader(Cursor::new(&bomb), &mut guard4).unwrap_err();
    assert!(matches!(
        err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));
    assert!(!dir.path().join("bomb.bin").exists());
}

#[cfg(windows)]
#[test]
fn propagates_windows_motw_on_tar_zst_full_and_single_extraction() {
    use anvilzip_formats::tar_zst::{extract_file, extract_one_from_file};
    use anvilzip_guard::{MotwTag, read_motw, write_motw};
    use anvilzip_types::SafeRelativePath;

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
    let marker = anvilzip_formats::tar_zst::ZSTD_SEEK_TABLE_SKIPPABLE_MAGIC.to_le_bytes();
    let pos = archive.windows(4).rposition(|w| w == marker)?;
    Some(&archive[..pos])
}

fn pack_tar_zst_bytes(
    src: &std::path::Path,
    out: &std::path::Path,
    level: i32,
    adaptive_entropy: bool,
) -> anvilzip_types::Result<(anvilzip_formats::PackReport, Vec<u8>)> {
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

fn craft_tar_zst_with_toc(
    frame_data: &[u8],
    frames: &[(u64, u32, u64, u32)],
    entries: &[(&str, u64, u64)],
) -> io::Result<Vec<u8>> {
    let to_u32 = |n: usize| u32::try_from(n).map_err(|_| io::Error::other("length exceeds u32"));
    let mut raw_toc = Vec::new();
    raw_toc.extend_from_slice(&to_u32(frames.len())?.to_le_bytes());
    for &(comp_off, comp_sz, decomp_off, decomp_sz) in frames {
        raw_toc.extend_from_slice(&comp_off.to_le_bytes());
        raw_toc.extend_from_slice(&comp_sz.to_le_bytes());
        raw_toc.extend_from_slice(&decomp_off.to_le_bytes());
        raw_toc.extend_from_slice(&decomp_sz.to_le_bytes());
    }
    raw_toc.extend_from_slice(&to_u32(entries.len())?.to_le_bytes());
    for &(path, size, data_offset) in entries {
        raw_toc.push(0u8);
        raw_toc.push(0u8);
        raw_toc.extend_from_slice(&to_u32(path.len())?.to_le_bytes());
        raw_toc.extend_from_slice(path.as_bytes());
        raw_toc.extend_from_slice(&size.to_le_bytes());
        raw_toc.extend_from_slice(&data_offset.to_le_bytes());
    }

    let compressed_toc = zstd::bulk::compress(&raw_toc, 3)?;
    let frame_payload_len = to_u32(compressed_toc.len() + 16)?;

    let mut archive = frame_data.to_vec();
    archive.extend_from_slice(&0x184D_2A5Fu32.to_le_bytes());
    archive.extend_from_slice(&frame_payload_len.to_le_bytes());
    archive.extend_from_slice(&compressed_toc);
    archive.extend_from_slice(&to_u32(compressed_toc.len())?.to_le_bytes());
    archive.extend_from_slice(&to_u32(raw_toc.len())?.to_le_bytes());
    archive.extend_from_slice(b"AZTOC001");
    Ok(archive)
}

#[test]
fn extract_one_via_toc_enforces_quota_during_skip_and_removes_partial() {
    let mut frame_raw = vec![0u8; 4 * 1024 * 1024];
    frame_raw.extend_from_slice(b"tail_payload_123");
    let compressed = zstd::bulk::compress(&frame_raw, 3).unwrap();
    let archive = craft_tar_zst_with_toc(
        &compressed,
        &[(
            0,
            u32::try_from(compressed.len()).unwrap(),
            0,
            u32::try_from(frame_raw.len()).unwrap(),
        )],
        &[("sneaky.bin", 16, 4 * 1024 * 1024)],
    )
    .unwrap();
    let target = SafeRelativePath::parse("sneaky.bin").unwrap();

    let dir = TempDir::new().unwrap();
    let ratio_dest = dir.path().join("ratio");
    let ratio_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut guard = GuardContext::new(&ratio_dest, ratio_policy).unwrap();
    let err = extract_one_from_reader(Cursor::new(&archive), &target, &mut guard).unwrap_err();
    assert!(matches!(
        err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));
    assert!(!ratio_dest.join("sneaky.bin").exists());

    let size_dest = dir.path().join("size");
    let size_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(128 * 1024),
        max_compression_ratio: None,
        ..ExtractionPolicy::default()
    };
    let mut guard2 = GuardContext::new(&size_dest, size_policy).unwrap();
    let err2 = extract_one_from_reader(Cursor::new(&archive), &target, &mut guard2).unwrap_err();
    assert!(matches!(
        err2,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit: 131_072,
            ..
        }
    ));
    assert!(!size_dest.join("sneaky.bin").exists());
}

#[test]
fn extract_one_via_toc_allows_small_tail_file_under_entry_limit() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    fs::write(src.join("a_filler.bin"), pseudo_random(0xC0DE, 256 * 1024)).unwrap();
    let tail_data = b"tail-entry-payload-check\n".repeat(164); // ~4 KiB
    fs::write(src.join("z_tail.txt"), &tail_data).unwrap();

    let archive = dir.path().join("tail.tar.zst");
    let opts = TarZstPackOptions {
        frame_size: 1024 * 1024,
        threads: 1,
        ..TarZstPackOptions::default()
    };
    pack_directory(&src, &archive, &opts).unwrap();
    let bytes = fs::read(&archive).unwrap();

    let policy = ExtractionPolicy {
        max_entry_bytes: Some(64 * 1024),
        max_total_bytes: Some(4 * 1024 * 1024),
        ..ExtractionPolicy::default()
    };
    let out = dir.path().join("out");
    let mut guard = GuardContext::new(&out, policy.clone()).unwrap();
    let target = SafeRelativePath::parse("z_tail.txt").unwrap();
    let written = extract_one_from_reader(Cursor::new(&bytes), &target, &mut guard).unwrap();
    assert_eq!(written, tail_data.len() as u64);
    assert_eq!(fs::read(out.join("z_tail.txt")).unwrap(), tail_data);

    let out_big = dir.path().join("out_big");
    let mut guard_big = GuardContext::new(&out_big, policy).unwrap();
    let filler = SafeRelativePath::parse("a_filler.bin").unwrap();
    let err = extract_one_from_reader(Cursor::new(&bytes), &filler, &mut guard_big).unwrap_err();
    assert!(matches!(
        err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryBytes,
            ..
        }
    ));
}

#[test]
fn rejects_invalid_tar_zst_toc_frame_sizes_and_bounds() {
    let compressed = zstd::bulk::compress(&[0u8; 64], 3).unwrap();
    let comp_len = u32::try_from(compressed.len()).unwrap();

    let zero_decomp = craft_tar_zst_with_toc(&compressed, &[(0, comp_len, 0, 0)], &[]).unwrap();
    assert!(matches!(
        list_reader(Cursor::new(&zero_decomp)),
        Err(AnvilZipError::CorruptArchive { .. })
    ));

    let oversized =
        craft_tar_zst_with_toc(&compressed, &[(0, comp_len, 0, 128 * 1024 * 1024 + 1)], &[])
            .unwrap();
    assert!(matches!(
        list_reader(Cursor::new(&oversized)),
        Err(AnvilZipError::CorruptArchive { .. })
    ));

    let overlaps_toc =
        craft_tar_zst_with_toc(&compressed, &[(0, comp_len + 4, 0, 64)], &[]).unwrap();
    assert!(matches!(
        list_reader(Cursor::new(&overlaps_toc)),
        Err(AnvilZipError::CorruptArchive { .. })
    ));
}

#[test]
fn parallel_shared_tar_zst_rejects_bomb_and_corrupt_decompressed_size() {
    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::tar_zst::extract_shared_file;

    let dir = TempDir::new().unwrap();

    // 1. Multi-frame zstd bomb (> 100x ratio across two frames) must return QuotaExceeded.
    let f0_raw = vec![0u8; 2 * 1024 * 1024];
    let f1_raw = vec![0u8; 2 * 1024 * 1024];
    let f0_comp = zstd::bulk::compress(&f0_raw, 3).unwrap();
    let f1_comp = zstd::bulk::compress(&f1_raw, 3).unwrap();
    let mut combined = f0_comp.clone();
    combined.extend_from_slice(&f1_comp);
    let bomb_archive = craft_tar_zst_with_toc(
        &combined,
        &[
            (
                0,
                u32::try_from(f0_comp.len()).unwrap(),
                0,
                u32::try_from(f0_raw.len()).unwrap(),
            ),
            (
                f0_comp.len() as u64,
                u32::try_from(f1_comp.len()).unwrap(),
                f0_raw.len() as u64,
                u32::try_from(f1_raw.len()).unwrap(),
            ),
        ],
        &[("a.bin", 16, 0), ("b.bin", 16, f0_raw.len() as u64)],
    )
    .unwrap();
    let bomb_path = dir.path().join("bomb_parallel.tar.zst");
    fs::write(&bomb_path, &bomb_archive).unwrap();

    let bomb_out = dir.path().join("bomb_out");
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let shared_bomb = SharedOffsetFile::new(fs::File::open(&bomb_path).unwrap(), 0).unwrap();
    let mut guard_bomb = GuardContext::for_archive(&bomb_out, &bomb_path, policy).unwrap();
    let err = extract_shared_file(shared_bomb, &mut guard_bomb).unwrap_err();
    assert!(matches!(
        err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));

    // 2. Tampered decompressed_size in AZTOC001 must return CorruptArchive.
    let good_f0 = zstd::bulk::compress(&pseudo_random(0x701, 4096), 1).unwrap();
    let good_f1 = zstd::bulk::compress(&pseudo_random(0x702, 4096), 1).unwrap();
    let mut tampered_frames = good_f0.clone();
    tampered_frames.extend_from_slice(&good_f1);
    let tampered = craft_tar_zst_with_toc(
        &tampered_frames,
        &[
            (0, u32::try_from(good_f0.len()).unwrap(), 0, 4096),
            // Lie about frame 1 decompressed size (4096 actual vs 8192 claimed).
            (
                good_f0.len() as u64,
                u32::try_from(good_f1.len()).unwrap(),
                4096,
                8192,
            ),
        ],
        &[("first.bin", 64, 0), ("second.bin", 64, 4096)],
    )
    .unwrap();
    let tampered_path = dir.path().join("tampered.tar.zst");
    fs::write(&tampered_path, &tampered).unwrap();

    let tampered_out = dir.path().join("tampered_out");
    let shared_tampered =
        SharedOffsetFile::new(fs::File::open(&tampered_path).unwrap(), 0).unwrap();
    let mut guard_tampered = GuardContext::new(&tampered_out, ExtractionPolicy::default()).unwrap();
    let err2 = extract_shared_file(shared_tampered, &mut guard_tampered).unwrap_err();
    assert!(matches!(err2, AnvilZipError::CorruptArchive { .. }));
}
