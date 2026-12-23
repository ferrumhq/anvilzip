use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use fastzip_formats::zip::{
    ZipPackOptions, extract_file, extract_one_from_reader, extract_reader, list_file, list_reader,
    pack_directory,
};
use fastzip_guard::{ExtractionPolicy, GuardContext};
use fastzip_types::{CompressionMethod, FastZipError, QuotaKind, SafeRelativePath};
use tempfile::TempDir;

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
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
fn compatible_profile_routes_incompressible_to_store_and_text_to_deflate() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("nested")).unwrap();

    let text_payload = "FastZip compatible Deflate payload\n".repeat(1024);
    let mut jpeg_payload = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    jpeg_payload.extend_from_slice(&pseudo_random(32 * 1024));
    let random_payload = pseudo_random(32 * 1024);

    fs::write(src.join("nested/doc.txt"), &text_payload).unwrap();
    fs::write(src.join("photo.jpg"), &jpeg_payload).unwrap();
    fs::write(src.join("blob.bin"), &random_payload).unwrap();

    let archive = dir.path().join("out.zip");
    let report = pack_directory(&src, &archive, &ZipPackOptions::compatible()).unwrap();
    assert_eq!(report.files_compressed, 1);
    assert_eq!(report.files_stored, 2);

    let entries = list_file(&archive).unwrap();
    let method_of = |name: &str| {
        entries
            .iter()
            .find(|e| e.path.as_str() == name)
            .expect("entry missing")
            .method
    };
    assert_eq!(method_of("nested/doc.txt"), CompressionMethod::Deflate);
    assert_eq!(method_of("photo.jpg"), CompressionMethod::Store);
    assert_eq!(method_of("blob.bin"), CompressionMethod::Store);
    for entry in &entries {
        let mtime = entry
            .modified_unix_secs
            .expect("zip entry should populate modified_unix_secs");
        assert!(
            (315_532_800..=4_102_444_800).contains(&mtime),
            "unexpected mtime {mtime} for {}",
            entry.path
        );
    }

    let dest = dir.path().join("extracted");
    let ext = extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 3);
    assert_eq!(
        fs::read_to_string(dest.join("nested/doc.txt")).unwrap(),
        text_payload
    );
    assert_eq!(fs::read(dest.join("photo.jpg")).unwrap(), jpeg_payload);
    assert_eq!(fs::read(dest.join("blob.bin")).unwrap(), random_payload);
}

#[test]
fn opt_in_zstd_mode_uses_method_93_for_compressible_files() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let code = "pub fn fastzip() -> u32 { 42 }\n".repeat(2048);
    let random = pseudo_random(24 * 1024);
    fs::write(src.join("lib.rs"), &code).unwrap();
    fs::write(src.join("enc.dat"), &random).unwrap();

    let archive = dir.path().join("zstd.zip");
    pack_directory(&src, &archive, &ZipPackOptions::with_zstd()).unwrap();

    let entries = list_file(&archive).unwrap();
    assert_eq!(
        entries
            .iter()
            .find(|e| e.path.as_str() == "lib.rs")
            .unwrap()
            .method,
        CompressionMethod::Zstd
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e.path.as_str() == "enc.dat")
            .unwrap()
            .method,
        CompressionMethod::Store
    );

    let dest = dir.path().join("out");
    extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(fs::read_to_string(dest.join("lib.rs")).unwrap(), code);
    assert_eq!(fs::read(dest.join("enc.dat")).unwrap(), random);
}

#[test]
fn extract_one_seeks_directly_without_reading_unrelated_entries() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    // Two large incompressible entries (512 KiB each) plus a small target entry at the end.
    fs::write(src.join("a_big.bin"), pseudo_random(512 * 1024)).unwrap();
    fs::write(src.join("b_big.bin"), pseudo_random(512 * 1024)).unwrap();
    fs::write(src.join("z_target.txt"), b"hello single file").unwrap();

    let archive_path = dir.path().join("random_access.zip");
    pack_directory(&src, &archive_path, &ZipPackOptions::compatible()).unwrap();
    let archive_bytes = fs::read(&archive_path).unwrap();

    let dest = dir.path().join("out");
    let mut guard = GuardContext::new(&dest, ExtractionPolicy::default()).unwrap();
    let mut reader = CountingReader::new(Cursor::new(archive_bytes));
    let target = SafeRelativePath::parse("z_target.txt").unwrap();

    let written = extract_one_from_reader(&mut reader, &target, &mut guard).unwrap();
    assert_eq!(written, 17);
    assert_eq!(
        fs::read(dest.join("z_target.txt")).unwrap(),
        b"hello single file"
    );
    assert!(!dest.join("a_big.bin").exists());
    assert!(
        reader.bytes_read < 64 * 1024,
        "extract_one read {} bytes; expected direct Central Directory seek",
        reader.bytes_read
    );
}

#[test]
fn rejects_zip_slip_and_symlink_entries() {
    // Craft a ZIP containing a traversal entry.
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        w.start_file("../escape.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"pwned").unwrap();
        w.finish().unwrap();
    }

    assert!(matches!(
        list_reader(Cursor::new(buf.get_ref())),
        Err(FastZipError::InvalidPath(_))
    ));

    let dir = TempDir::new().unwrap();
    let mut guard = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(buf.get_ref()), &mut guard),
        Err(FastZipError::InvalidPath(_))
    ));

    // Craft a ZIP containing a Unix symlink entry.
    let mut sym_buf = Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut sym_buf);
        w.add_symlink(
            "link",
            "../../../etc/passwd",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        w.finish().unwrap();
    }

    let mut guard2 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(sym_buf.get_ref()), &mut guard2),
        Err(FastZipError::SymlinkBlocked { .. })
    ));
}

#[test]
fn aborts_zip_bomb_and_removes_partial_output() {
    // 4 MiB of zeroes compresses to ~4 KiB (> 1000x ratio).
    let mut bomb_buf = Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut bomb_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file("bomb.bin", opts).unwrap();
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..64 {
            w.write_all(&chunk).unwrap();
        }
        w.finish().unwrap();
    }

    let dir = TempDir::new().unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: 16 * 1024 * 1024,
        max_total_bytes: 16 * 1024 * 1024,
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut guard = GuardContext::new(dir.path(), policy).unwrap();
    let err = extract_reader(Cursor::new(bomb_buf.get_ref()), &mut guard).unwrap_err();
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
fn propagates_windows_motw_on_zip_extraction() {
    use fastzip_guard::{MotwTag, read_motw, write_motw};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("tool.exe"), b"MZ\x90\x00test").unwrap();

    let archive = dir.path().join("downloaded.zip");
    pack_directory(&src, &archive, &ZipPackOptions::compatible()).unwrap();

    let tag = MotwTag::internet();
    write_motw(&archive, &tag).unwrap();

    let dest = dir.path().join("out");
    extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(read_motw(&dest.join("tool.exe")).unwrap(), Some(tag));
}

fn assert_zip_methods(
    entries: &[fastzip_types::EntryMetadata],
    expected_compressible: CompressionMethod,
) {
    let cases = [
        ("alpha/01_doc.txt", expected_compressible),
        ("alpha/02_img.jpg", CompressionMethod::Store),
        ("alpha/03_code.rs", expected_compressible),
        ("beta/01_empty.txt", CompressionMethod::Store),
        ("beta/02_logs.txt", expected_compressible),
        ("beta/03_rand.bin", CompressionMethod::Store),
        ("beta/04_data.json", expected_compressible),
    ];
    for (name, expected) in cases {
        let entry = entries.iter().find(|e| e.path.as_str() == name);
        assert_eq!(entry.map(|e| e.method), Some(expected), "method for {name}");
    }
}

#[test]
fn parallel_zip_packing_preserves_order_and_methods_across_profiles() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("alpha")).unwrap();
    fs::create_dir_all(src.join("beta")).unwrap();

    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    jpeg.extend_from_slice(&pseudo_random(48 * 1024));
    let fixtures: [(&str, Vec<u8>); 7] = [
        (
            "alpha/01_doc.txt",
            "alpha repeatable text\n".repeat(1500).into_bytes(),
        ),
        ("alpha/02_img.jpg", jpeg),
        (
            "alpha/03_code.rs",
            "beta repeatable code\n".repeat(1800).into_bytes(),
        ),
        ("beta/01_empty.txt", Vec::new()),
        (
            "beta/02_logs.txt",
            "gamma repeatable logs\n".repeat(1200).into_bytes(),
        ),
        ("beta/03_rand.bin", pseudo_random(48 * 1024)),
        (
            "beta/04_data.json",
            "delta repeatable json\n".repeat(1400).into_bytes(),
        ),
    ];
    for (rel, data) in &fixtures {
        fs::write(src.join(rel), data).unwrap();
    }

    let single = dir.path().join("single.zip");
    let parallel = dir.path().join("parallel.zip");
    let zstd = dir.path().join("parallel_zstd.zip");

    let r1 = pack_directory(
        &src,
        &single,
        &ZipPackOptions {
            threads: 1,
            ..ZipPackOptions::compatible()
        },
    )
    .unwrap();
    let r4 = pack_directory(
        &src,
        &parallel,
        &ZipPackOptions {
            threads: 4,
            ..ZipPackOptions::compatible()
        },
    )
    .unwrap();
    let rz = pack_directory(
        &src,
        &zstd,
        &ZipPackOptions {
            threads: 4,
            ..ZipPackOptions::with_zstd()
        },
    )
    .unwrap();

    assert_eq!(r4, r1);
    assert_eq!(rz, r4);
    assert_eq!((r4.files_compressed, r4.files_stored), (4, 3));

    let e1 = list_file(&single).unwrap();
    let e4 = list_file(&parallel).unwrap();
    let ez = list_file(&zstd).unwrap();
    let p1: Vec<&str> = e1.iter().map(|e| e.path.as_str()).collect();
    let p4: Vec<&str> = e4.iter().map(|e| e.path.as_str()).collect();
    let pz: Vec<&str> = ez.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(p4, p1);
    assert_eq!(pz, p1);
    assert_zip_methods(&e4, CompressionMethod::Deflate);
    assert_zip_methods(&ez, CompressionMethod::Zstd);

    for (archive, sub) in [(&parallel, "out_deflate"), (&zstd, "out_zstd")] {
        let dest = dir.path().join(sub);
        let ext = extract_file(archive, &dest, ExtractionPolicy::default()).unwrap();
        assert_eq!(ext.files_extracted, 7);
        for (rel, expected) in &fixtures {
            assert_eq!(fs::read(dest.join(rel)).unwrap(), *expected);
        }
    }
}

#[test]
fn parallel_zip_streams_large_compressible_file_directly_in_order() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let small = "small batched payload\n".repeat(512).into_bytes();
    let rand = pseudo_random(32 * 1024);
    let target_len = 16 * 1024 * 1024 + 4096;
    let mut large = Vec::with_capacity(target_len + 4096);
    large.extend_from_slice(&b"large-stream-direct-header\n".repeat(2048));
    let mut state: u64 = 0xA5A5_1234_5678_9ABC;
    while large.len() < target_len {
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            large.extend_from_slice(&state.to_le_bytes());
        }
        large.resize(large.len() + 2048, b'Z');
    }
    large.truncate(target_len);

    let fixtures: [(&str, &[u8], CompressionMethod); 6] = [
        ("01_a.txt", &small, CompressionMethod::Deflate),
        ("02_b.txt", &small, CompressionMethod::Deflate),
        ("03_large.txt", &large, CompressionMethod::Deflate),
        ("04_rand.bin", &rand, CompressionMethod::Store),
        ("05_c.txt", &small, CompressionMethod::Deflate),
        ("06_d.txt", &small, CompressionMethod::Deflate),
    ];
    for (name, data, _) in fixtures {
        fs::write(src.join(name), data).unwrap();
    }

    let archive = dir.path().join("mixed_large.zip");
    let opts = ZipPackOptions {
        threads: 4,
        ..ZipPackOptions::compatible()
    };
    let report = pack_directory(&src, &archive, &opts).unwrap();
    assert_eq!((report.files_compressed, report.files_stored), (5, 1));

    let listed: Vec<_> = list_file(&archive)
        .unwrap()
        .into_iter()
        .map(|e| (e.path.as_str().to_owned(), e.method))
        .collect();
    let expected: Vec<_> = fixtures
        .iter()
        .map(|(n, _, m)| ((*n).to_owned(), *m))
        .collect();
    assert_eq!(listed, expected);

    let dest = dir.path().join("out");
    let ext = extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 6);
    for (name, data, _) in fixtures {
        assert_eq!(fs::read(dest.join(name)).unwrap(), data);
    }
}

#[test]
fn reads_exact_utc_modified_unix_secs_from_zip_entries() {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        let dt = zip::DateTime::from_date_and_time(2024, 2, 29, 12, 34, 56).unwrap();
        let opts = zip::write::SimpleFileOptions::default().last_modified_time(dt);
        w.start_file("leap.txt", opts).unwrap();
        w.write_all(b"leap year").unwrap();
        w.finish().unwrap();
    }

    let entries = list_reader(Cursor::new(buf.get_ref())).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].modified_unix_secs, Some(1_709_210_096));
}

#[test]
fn pack_preserves_real_file_and_directory_mtime() {
    use std::time::UNIX_EPOCH;

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(
        src.join("nested/doc.txt"),
        "mtime roundtrip payload\n".repeat(128),
    )
    .unwrap();
    fs::write(src.join("raw.bin"), pseudo_random(16 * 1024)).unwrap();

    let expected_secs = |rel: &str| {
        i64::try_from(
            fs::metadata(src.join(rel))
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    };
    let exp_dir = expected_secs("nested");
    let exp_doc = expected_secs("nested/doc.txt");
    let exp_raw = expected_secs("raw.bin");

    let archive = dir.path().join("mtime.zip");
    let opts = ZipPackOptions {
        threads: 4,
        ..ZipPackOptions::compatible()
    };
    pack_directory(&src, &archive, &opts).unwrap();

    let entries = list_file(&archive).unwrap();
    for (name, expected) in [
        ("nested", exp_dir),
        ("nested/doc.txt", exp_doc),
        ("raw.bin", exp_raw),
    ] {
        let mtime = entries
            .iter()
            .find(|e| e.path.as_str() == name)
            .expect("entry missing")
            .modified_unix_secs
            .expect("missing mtime");
        assert!(
            mtime > 315_532_800,
            "expected real mtime for {name}, got {mtime}"
        );
        assert!(
            (mtime - expected).abs() <= 2,
            "mtime mismatch for {name}: got {mtime}, expected ~{expected}"
        );
    }
}

#[test]
fn parallel_batch_packs_250_small_files_in_order_and_extracts_intact() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let mut expected = Vec::with_capacity(250);
    for i in 0..250usize {
        let name = format!("f_{i:03}.txt");
        let payload =
            format!("file-{i:03}: {}\n", "fastzip-parallel-batch ".repeat(24)).into_bytes();
        fs::write(src.join(&name), &payload).unwrap();
        expected.push((name, payload));
    }

    let archive = dir.path().join("batch_250.zip");
    let opts = ZipPackOptions {
        threads: 4,
        ..ZipPackOptions::compatible()
    };
    let report = pack_directory(&src, &archive, &opts).unwrap();
    assert_eq!(report.entries_packed, 250);
    assert_eq!(report.files_compressed, 250);
    assert_eq!(report.files_stored, 0);

    let listed = list_file(&archive).unwrap();
    assert_eq!(listed.len(), 250);
    for (entry, (exp_name, _)) in listed.iter().zip(&expected) {
        assert_eq!(entry.path.as_str(), exp_name);
        assert_eq!(entry.method, CompressionMethod::Deflate);
    }

    let dest = dir.path().join("out");
    let ext = extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 250);
    for (name, payload) in &expected {
        assert_eq!(fs::read(dest.join(name)).unwrap(), *payload);
    }
}
