use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use fastzip_formats::tar_zst::{
    TarZstPackOptions, extract_file, extract_one_from_reader, extract_reader, list_reader,
    pack_directory,
};
use fastzip_guard::{ExtractionPolicy, GuardContext};
use fastzip_types::{FastZipError, QuotaKind, SafeRelativePath};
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

struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
}

impl<R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read += n as u64;
        Ok(n)
    }
}

impl<R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn seekable_tar_zst_lists_and_extracts_single_file_without_reading_full_archive() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    let long_subdir = src.join(
        "very_long_directory_name_segment_one/very_long_directory_name_segment_two/very_long_directory_name_segment_three",
    );
    fs::create_dir_all(&long_subdir).unwrap();

    for i in 0..6u64 {
        let data = pseudo_random(0x1000 + i, 128 * 1024);
        fs::write(src.join(format!("a_blob_{i}.bin")), data).unwrap();
    }
    let spanning_payload = pseudo_random(0x9999, 180 * 1024);
    fs::write(src.join("m_spanning.bin"), &spanning_payload).unwrap();
    fs::write(src.join("n_empty.txt"), b"").unwrap();
    fs::write(
        long_subdir.join("long_path_entry_exceeding_ustar_100_byte_limit.txt"),
        b"long-path-ok",
    )
    .unwrap();
    fs::write(src.join("z_tail_target.txt"), b"tail-entry-payload").unwrap();

    let archive_path = dir.path().join("seekable.tar.zst");
    let opts = TarZstPackOptions {
        frame_size: 64 * 1024,
        ..TarZstPackOptions::default()
    };
    pack_directory(&src, &archive_path, &opts).unwrap();
    let archive_bytes = fs::read(&archive_path).unwrap();
    assert!(archive_bytes.len() > 800 * 1024);

    // Listing must read only the trailing FastZip TOC skippable frame.
    let mut list_cur = CountingReader::new(Cursor::new(&archive_bytes));
    let listed = list_reader(&mut list_cur).unwrap();
    assert!(
        listed
            .iter()
            .any(|e| e.path.as_str() == "z_tail_target.txt")
    );
    assert!(
        list_cur.bytes_read < 8 * 1024,
        "list_reader read {} bytes; expected O(1) TOC seek",
        list_cur.bytes_read
    );

    // Extracting the tail file must read only the TOC + its covering 64 KiB frame.
    let out_one = dir.path().join("out_one");
    let mut guard = GuardContext::new(&out_one, ExtractionPolicy::default()).unwrap();
    let mut extract_cur = CountingReader::new(Cursor::new(&archive_bytes));
    let target = SafeRelativePath::parse("z_tail_target.txt").unwrap();
    let written = extract_one_from_reader(&mut extract_cur, &target, &mut guard).unwrap();
    assert_eq!(written, 18);
    assert_eq!(
        fs::read(out_one.join("z_tail_target.txt")).unwrap(),
        b"tail-entry-payload"
    );
    assert!(!out_one.join("a_blob_0.bin").exists());
    assert!(
        extract_cur.bytes_read < 96 * 1024,
        "extract_one read {} bytes out of {}; expected direct frame seek",
        extract_cur.bytes_read,
        archive_bytes.len()
    );

    // Verify multi-frame spanning entry, 0-byte entry, and >100-byte GNU long path entry.
    for (rel, expected) in [
        ("m_spanning.bin", spanning_payload.as_slice()),
        ("n_empty.txt", b"".as_slice()),
        (
            "very_long_directory_name_segment_one/very_long_directory_name_segment_two/very_long_directory_name_segment_three/long_path_entry_exceeding_ustar_100_byte_limit.txt",
            b"long-path-ok".as_slice(),
        ),
    ] {
        let p = SafeRelativePath::parse(rel).unwrap();
        extract_one_from_reader(Cursor::new(&archive_bytes), &p, &mut guard).unwrap();
        assert_eq!(fs::read(out_one.join(rel)).unwrap(), expected);
    }
}

#[test]
fn standard_zstd_and_tar_decoders_read_seekable_archive_transparently() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    let text = "RFC 8878 skippable frames must be ignored by standard tar --zstd\n".repeat(512);
    let bin = pseudo_random(0xCAFE, 96 * 1024);
    fs::write(src.join("docs/readme.txt"), &text).unwrap();
    fs::write(src.join("data.bin"), &bin).unwrap();

    let archive_path = dir.path().join("compat.tar.zst");
    let opts = TarZstPackOptions {
        frame_size: 32 * 1024,
        ..TarZstPackOptions::default()
    };
    pack_directory(&src, &archive_path, &opts).unwrap();

    let raw = fs::read(&archive_path).unwrap();
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw)).unwrap();
    let mut tar_archive = tar::Archive::new(decoder);
    let mut files = BTreeMap::new();

    for entry in tar_archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.header().entry_type().is_file() {
            let name = entry.path().unwrap().to_string_lossy().replace('\\', "/");
            let mut content = Vec::new();
            entry.read_to_end(&mut content).unwrap();
            files.insert(name, content);
        }
    }

    assert_eq!(files.get("docs/readme.txt").unwrap(), text.as_bytes());
    assert_eq!(files.get("data.bin").unwrap(), &bin);

    let dest = dir.path().join("extracted");
    let report = extract_file(&archive_path, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read_to_string(dest.join("docs/readme.txt")).unwrap(),
        text
    );
    assert_eq!(fs::read(dest.join("data.bin")).unwrap(), bin);
}

#[test]
fn falls_back_cleanly_for_plain_non_seekable_tar_zst() {
    let mut compressed = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut compressed, 3)
            .unwrap()
            .auto_finish();
        let mut builder = tar::Builder::new(encoder);
        let payload = b"plain standard tar.zst payload";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "plain/hello.txt", &payload[..])
            .unwrap();
        builder.finish().unwrap();
    }

    let entries = list_reader(Cursor::new(&compressed)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path.as_str(), "plain/hello.txt");

    let dir = TempDir::new().unwrap();
    let mut guard = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    let target = SafeRelativePath::parse("plain/hello.txt").unwrap();
    let written = extract_one_from_reader(Cursor::new(&compressed), &target, &mut guard).unwrap();
    assert_eq!(written, 30);
    assert_eq!(
        fs::read(dir.path().join("plain/hello.txt")).unwrap(),
        b"plain standard tar.zst payload"
    );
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
    use fastzip_formats::tar_zst::extract_one_from_file;
    use fastzip_guard::{MotwTag, read_motw, write_motw};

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

#[test]
fn parallel_tar_zst_packing_matches_single_thread_and_supports_seek_extract() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("nested")).unwrap();

    for i in 0..8u64 {
        if i % 2 == 0 {
            let text = format!("parallel frame text line {i}\n").repeat(2000);
            fs::write(src.join(format!("nested/text_{i:02}.txt")), text).unwrap();
        } else {
            let blob = pseudo_random(0x4000 + i, 64 * 1024);
            fs::write(src.join(format!("blob_{i:02}.bin")), blob).unwrap();
        }
    }
    fs::write(src.join("z_last.txt"), b"parallel-seek-target").unwrap();

    let single = dir.path().join("single.tar.zst");
    let parallel = dir.path().join("parallel.tar.zst");

    let r1 = pack_directory(
        &src,
        &single,
        &TarZstPackOptions {
            frame_size: 32 * 1024,
            threads: 1,
            ..TarZstPackOptions::default()
        },
    )
    .unwrap();
    let r4 = pack_directory(
        &src,
        &parallel,
        &TarZstPackOptions {
            frame_size: 32 * 1024,
            threads: 4,
            ..TarZstPackOptions::default()
        },
    )
    .unwrap();

    assert_eq!(r4, r1);
    assert_eq!(r4.files_compressed, 5);
    assert_eq!(r4.files_stored, 4);

    let single_bytes = fs::read(&single).unwrap();
    let parallel_bytes = fs::read(&parallel).unwrap();
    assert_eq!(parallel_bytes, single_bytes);

    let out_one = dir.path().join("out_one");
    let mut guard = GuardContext::new(&out_one, ExtractionPolicy::default()).unwrap();
    let mut reader = CountingReader::new(Cursor::new(&parallel_bytes));
    let target = SafeRelativePath::parse("z_last.txt").unwrap();
    let written = extract_one_from_reader(&mut reader, &target, &mut guard).unwrap();
    assert_eq!(written, 20);
    assert_eq!(
        fs::read(out_one.join("z_last.txt")).unwrap(),
        b"parallel-seek-target"
    );
    assert!(
        reader.bytes_read < 64 * 1024,
        "parallel extract_one read {} bytes out of {}; expected direct frame seek",
        reader.bytes_read,
        parallel_bytes.len()
    );

    let out_full = dir.path().join("out_full");
    let ext = extract_file(&parallel, &out_full, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 9);
    assert_eq!(
        fs::read(out_full.join("z_last.txt")).unwrap(),
        b"parallel-seek-target"
    );
}
