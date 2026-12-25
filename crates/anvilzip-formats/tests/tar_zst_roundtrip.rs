use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use anvilzip_formats::tar_zst::{
    TarZstPackOptions, extract_file, extract_one_from_reader, list_reader, pack_directory,
};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::SafeRelativePath;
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

    // Listing must read only the trailing AnvilZip TOC skippable frame.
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

#[test]
fn parallel_shared_tar_zst_extracts_intra_two_frame_multi_frame_mtime_and_selective() {
    use std::time::{Duration, UNIX_EPOCH};

    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::tar_zst::{extract_many_from_shared_file, extract_shared_file};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("empty_dir")).unwrap();
    fs::create_dir_all(src.join("nested/sub")).unwrap();

    let target_secs: u64 = 1_700_000_300;
    let target_mtime = UNIX_EPOCH + Duration::from_secs(target_secs);
    let set_mtime = |p: &std::path::Path| {
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(target_mtime)
            .unwrap();
    };

    // Frame size 3 MiB -> exercises:
    // - intra-frame > 2 MiB (00_intra_large.bin = 2.5 MiB)
    // - 2-frame spanning <= 2 MiB (01_span_small.bin = 1 MiB crossing 3 MiB boundary)
    // - intra-frame <= 2 MiB (nested/sub/small_*.txt)
    // - 2-frame spanning 4 MiB (04_span_4m.bin = 4 MiB crossing 6 MiB boundary)
    // - >=3-frame multi-frame spanning (05_multi_frame.bin = 7 MiB across 3+ frames)
    // - empty 0-byte file (06_empty.txt) and empty directory (empty_dir)
    let intra_large = pseudo_random(0x101, 2_560 * 1024);
    let span_small = pseudo_random(0x202, 1024 * 1024);
    let pad_mid = pseudo_random(0x303, 1024 * 1024);
    let span_4m = pseudo_random(0x404, 4 * 1024 * 1024);
    let multi_frame = pseudo_random(0x505, 7 * 1024 * 1024);

    let mut expected: Vec<(String, Vec<u8>)> = vec![
        ("00_intra_large.bin".to_owned(), intra_large),
        ("01_span_small.bin".to_owned(), span_small),
        ("03_pad_mid.bin".to_owned(), pad_mid),
        ("04_span_4m.bin".to_owned(), span_4m),
        ("05_multi_frame.bin".to_owned(), multi_frame),
        ("06_empty.txt".to_owned(), Vec::new()),
    ];
    for i in 0..8usize {
        let body = format!("intra-small-{i:02}\n").repeat(64).into_bytes();
        expected.push((format!("nested/sub/small_{i:02}.txt"), body));
    }

    for (rel, body) in &expected {
        let path = src.join(rel);
        fs::write(&path, body).unwrap();
        set_mtime(&path);
    }

    let archive = dir.path().join("dag_multi.tar.zst");
    let opts = TarZstPackOptions {
        frame_size: 3 * 1024 * 1024,
        compression_level: 1,
        threads: 4,
        ..TarZstPackOptions::default()
    };
    pack_directory(&src, &archive, &opts).unwrap();

    // Full parallel extraction via SharedOffsetFile.
    let out_full = dir.path().join("out_full");
    let shared = SharedOffsetFile::new(fs::File::open(&archive).unwrap(), 0).unwrap();
    let mut guard =
        GuardContext::for_archive(&out_full, &archive, ExtractionPolicy::default()).unwrap();
    let report = extract_shared_file(shared, &mut guard).unwrap();
    assert_eq!(report.files_extracted, expected.len() as u64);
    assert!(out_full.join("empty_dir").is_dir());

    for (rel, body) in &expected {
        let extracted = out_full.join(rel);
        assert_eq!(fs::read(&extracted).unwrap(), *body, "mismatch on {rel}");
        let mtime = fs::metadata(&extracted)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            mtime.abs_diff(target_secs) <= 2,
            "mtime mismatch for {rel}: got {mtime}, expected ~{target_secs}"
        );
    }

    // Selective multi-frame extraction via extract_many_from_shared_file.
    let out_many = dir.path().join("out_many");
    let targets = vec![
        SafeRelativePath::parse("01_span_small.bin").unwrap(),
        SafeRelativePath::parse("04_span_4m.bin").unwrap(),
        SafeRelativePath::parse("05_multi_frame.bin").unwrap(),
        SafeRelativePath::parse("06_empty.txt").unwrap(),
        SafeRelativePath::parse("nested/sub/small_03.txt").unwrap(),
    ];
    let shared_many = SharedOffsetFile::new(fs::File::open(&archive).unwrap(), 0).unwrap();
    let mut guard_many =
        GuardContext::for_archive(&out_many, &archive, ExtractionPolicy::default()).unwrap();
    let many_report =
        extract_many_from_shared_file(shared_many, &targets, &mut guard_many).unwrap();
    assert_eq!(many_report.files_extracted, targets.len() as u64);
    assert!(!out_many.join("00_intra_large.bin").exists());
    for target in &targets {
        let (_, expected_body) = expected
            .iter()
            .find(|(rel, _)| rel == target.as_str())
            .unwrap();
        assert_eq!(
            fs::read(out_many.join(target.as_str())).unwrap(),
            *expected_body
        );
    }
}

#[test]
fn parallel_shared_tar_zst_falls_back_without_toc_and_on_duplicate_paths() {
    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::tar_zst::extract_shared_file;
    use anvilzip_guard::ConflictPolicy;

    let dir = TempDir::new().unwrap();

    // 1. Plain non-seekable tar.zst (no AZTOC001) falls back cleanly.
    let plain_path = dir.path().join("plain.tar.zst");
    {
        let file = fs::File::create(&plain_path).unwrap();
        let encoder = zstd::stream::write::Encoder::new(file, 1)
            .unwrap()
            .auto_finish();
        let mut builder = tar::Builder::new(encoder);
        let payload = b"plain-shared-fallback";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "plain.txt", &payload[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let out_plain = dir.path().join("out_plain");
    let shared_plain = SharedOffsetFile::new(fs::File::open(&plain_path).unwrap(), 0).unwrap();
    let mut guard_plain = GuardContext::new(&out_plain, ExtractionPolicy::default()).unwrap();
    let rep = extract_shared_file(shared_plain, &mut guard_plain).unwrap();
    assert_eq!(rep.files_extracted, 1);
    assert_eq!(
        fs::read(out_plain.join("plain.txt")).unwrap(),
        b"plain-shared-fallback"
    );

    // 2. Archive with duplicate SafeRelativePath in TOC falls back to sequential with ConflictPolicy.
    let mut raw_tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut raw_tar);
        for body in [
            b"first-version-data".as_slice(),
            b"second-version-win".as_slice(),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(body.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "dup.txt", body).unwrap();
        }
        builder.finish().unwrap();
    }
    let split = raw_tar.len() / 2;
    let f0 = zstd::bulk::compress(&raw_tar[..split], 1).unwrap();
    let f1 = zstd::bulk::compress(&raw_tar[split..], 1).unwrap();

    let mut raw_toc = Vec::new();
    raw_toc.extend_from_slice(&2u32.to_le_bytes());
    raw_toc.extend_from_slice(&0u64.to_le_bytes());
    raw_toc.extend_from_slice(&u32::try_from(f0.len()).unwrap().to_le_bytes());
    raw_toc.extend_from_slice(&0u64.to_le_bytes());
    raw_toc.extend_from_slice(&u32::try_from(split).unwrap().to_le_bytes());
    raw_toc.extend_from_slice(&(f0.len() as u64).to_le_bytes());
    raw_toc.extend_from_slice(&u32::try_from(f1.len()).unwrap().to_le_bytes());
    raw_toc.extend_from_slice(&(split as u64).to_le_bytes());
    raw_toc.extend_from_slice(&u32::try_from(raw_tar.len() - split).unwrap().to_le_bytes());
    raw_toc.extend_from_slice(&2u32.to_le_bytes());
    for data_off in [512u64, 1536u64] {
        raw_toc.push(0u8);
        raw_toc.push(0u8);
        raw_toc.extend_from_slice(&7u32.to_le_bytes());
        raw_toc.extend_from_slice(b"dup.txt");
        raw_toc.extend_from_slice(&18u64.to_le_bytes());
        raw_toc.extend_from_slice(&data_off.to_le_bytes());
    }
    let comp_toc = zstd::bulk::compress(&raw_toc, 1).unwrap();
    let mut dup_archive = Vec::new();
    dup_archive.extend_from_slice(&f0);
    dup_archive.extend_from_slice(&f1);
    dup_archive.extend_from_slice(&0x184D_2A5Fu32.to_le_bytes());
    dup_archive.extend_from_slice(&u32::try_from(comp_toc.len() + 16).unwrap().to_le_bytes());
    dup_archive.extend_from_slice(&comp_toc);
    dup_archive.extend_from_slice(&u32::try_from(comp_toc.len()).unwrap().to_le_bytes());
    dup_archive.extend_from_slice(&u32::try_from(raw_toc.len()).unwrap().to_le_bytes());
    dup_archive.extend_from_slice(b"AZTOC001");

    let dup_path = dir.path().join("dup.tar.zst");
    fs::write(&dup_path, &dup_archive).unwrap();

    let out_ow = dir.path().join("out_overwrite");
    let ow_policy = ExtractionPolicy {
        conflict_policy: ConflictPolicy::Overwrite,
        ..ExtractionPolicy::default()
    };
    let shared_dup = SharedOffsetFile::new(fs::File::open(&dup_path).unwrap(), 0).unwrap();
    let mut guard_ow = GuardContext::new(&out_ow, ow_policy).unwrap();
    extract_shared_file(shared_dup, &mut guard_ow).unwrap();
    assert_eq!(
        fs::read(out_ow.join("dup.txt")).unwrap(),
        b"second-version-win"
    );
}
