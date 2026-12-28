use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;

use anvilzip_formats::SharedOffsetFile;
use anvilzip_formats::pack::{
    PackMethod, PackOptions, ZipEncryption, ZipMode, pack_inputs_to_file, validate_pack_options,
};
use anvilzip_formats::zip::{
    ZipPackOptions, extract_file, extract_file_with_password, extract_one_from_file_with_password,
    extract_one_from_reader, extract_one_from_reader_with_password, extract_reader,
    extract_reader_with_password, extract_shared_file_with_password, list_file, list_reader,
    list_reader_with_comment, pack_directory,
};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, CompressionMethod, EntryKind, QuotaKind, SafeRelativePath};
use tempfile::TempDir;
use zeroize::Zeroizing;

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

    let text_payload = "AnvilZip compatible Deflate payload\n".repeat(1024);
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

    let code = "pub fn anvilzip() -> u32 { 42 }\n".repeat(2048);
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
        Err(AnvilZipError::InvalidPath(_))
    ));

    let dir = TempDir::new().unwrap();
    let mut guard = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(buf.get_ref()), &mut guard),
        Err(AnvilZipError::InvalidPath(_))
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
        Err(AnvilZipError::SymlinkBlocked { .. })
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
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut guard = GuardContext::new(dir.path(), policy).unwrap();
    let err = extract_reader(Cursor::new(bomb_buf.get_ref()), &mut guard).unwrap_err();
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
fn propagates_windows_motw_on_zip_extraction() {
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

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
    entries: &[anvilzip_types::EntryMetadata],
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
            format!("file-{i:03}: {}\n", "anvilzip-parallel-batch ".repeat(24)).into_bytes();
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

#[test]
fn nested_dirs_mixed_compressible_stored_and_empty_files_pack_and_extract() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("d1/sub")).unwrap();
    fs::create_dir_all(src.join("d2/deep/leaf")).unwrap();
    fs::create_dir_all(src.join("d3/empty_dir")).unwrap();

    let fixtures: [(&str, Vec<u8>, CompressionMethod); 8] = [
        (
            "d1/01_text.txt",
            "compressible line\n".repeat(400).into_bytes(),
            CompressionMethod::Deflate,
        ),
        ("d1/02_empty.bin", Vec::new(), CompressionMethod::Store),
        (
            "d1/sub/03_rand.bin",
            pseudo_random(12 * 1024),
            CompressionMethod::Store,
        ),
        (
            "d1/sub/04_small.txt",
            "short repeatable text ".repeat(32).into_bytes(),
            CompressionMethod::Deflate,
        ),
        (
            "d2/01_rand_large_sample.bin",
            pseudo_random(96 * 1024),
            CompressionMethod::Store,
        ),
        (
            "d2/deep/leaf/02_code.rs",
            "fn main() { println!(\"anvilzip\"); }\n"
                .repeat(600)
                .into_bytes(),
            CompressionMethod::Deflate,
        ),
        (
            "d2/deep/leaf/03_zero.dat",
            Vec::new(),
            CompressionMethod::Store,
        ),
        (
            "root_notes.md",
            "markdown payload\n".repeat(300).into_bytes(),
            CompressionMethod::Deflate,
        ),
    ];
    for (rel, data, _) in &fixtures {
        fs::write(src.join(rel), data).unwrap();
    }

    let archive = dir.path().join("nested_mixed.zip");
    let opts = ZipPackOptions {
        threads: 4,
        ..ZipPackOptions::compatible()
    };
    let report = pack_directory(&src, &archive, &opts).unwrap();
    assert_eq!((report.files_compressed, report.files_stored), (4, 4));

    let listed = list_file(&archive).unwrap();
    for (rel, _, expected_method) in &fixtures {
        let entry = listed
            .iter()
            .find(|e| e.path.as_str() == *rel)
            .expect("entry missing");
        assert_eq!(entry.method, *expected_method, "method mismatch for {rel}");
    }

    let dest = dir.path().join("out");
    let ext = extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 8);
    assert!(dest.join("d3/empty_dir").is_dir());
    for (rel, data, _) in &fixtures {
        assert_eq!(fs::read(dest.join(rel)).unwrap(), *data);
    }
}

#[test]
fn aes_encrypted_zip_extract_and_extract_one_with_password() {
    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("encrypted.zip");
    let secret_a = b"top secret alpha payload\n".repeat(64);
    let secret_b = pseudo_random(8 * 1024);

    {
        let file = fs::File::create(&archive_path).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .with_aes_encryption(zip::AesMode::Aes256, "anvilzip-aes-pass");
        zw.start_file("docs/secret.txt", opts).unwrap();
        zw.write_all(&secret_a).unwrap();
        zw.start_file("bin/key.bin", opts).unwrap();
        zw.write_all(&secret_b).unwrap();
        zw.finish().unwrap();
    }

    let listed = list_file(&archive_path).unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|e| e.encrypted));

    let no_pw_dest = dir.path().join("no_pw");
    let pol = ExtractionPolicy::default();
    assert!(matches!(
        extract_file(&archive_path, &no_pw_dest, pol.clone()),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(!no_pw_dest.join("docs/secret.txt").exists());

    let bad_pw_dest = dir.path().join("bad_pw");
    for bad in ["wrong-pass", ""] {
        let err = extract_file_with_password(&archive_path, Some(bad), &bad_pw_dest, pol.clone());
        assert!(matches!(err, Err(AnvilZipError::InvalidPassword)));
    }
    assert!(!bad_pw_dest.join("docs/secret.txt").exists());

    let ok_dest = dir.path().join("ok_all");
    let report = extract_file_with_password(
        &archive_path,
        Some("anvilzip-aes-pass"),
        &ok_dest,
        pol.clone(),
    )
    .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(fs::read(ok_dest.join("docs/secret.txt")).unwrap(), secret_a);
    assert_eq!(fs::read(ok_dest.join("bin/key.bin")).unwrap(), secret_b);

    let target = SafeRelativePath::parse("bin/key.bin").unwrap();
    let one_bad = dir.path().join("one_bad");
    assert!(matches!(
        extract_one_from_file_with_password(
            &archive_path,
            Some("wrong-pass"),
            &target,
            &one_bad,
            pol.clone()
        ),
        Err(AnvilZipError::InvalidPassword)
    ));
    assert!(matches!(
        extract_one_from_file_with_password(&archive_path, None, &target, &one_bad, pol),
        Err(AnvilZipError::PasswordRequired)
    ));

    let one_ok = dir.path().join("one_ok");
    let written = extract_one_from_file_with_password(
        &archive_path,
        Some("anvilzip-aes-pass"),
        &target,
        &one_ok,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(written, secret_b.len() as u64);
    assert_eq!(fs::read(one_ok.join("bin/key.bin")).unwrap(), secret_b);
    assert!(!one_ok.join("docs/secret.txt").exists());

    // Reader variants roundtrip cleanly too.
    let bytes = fs::read(&archive_path).unwrap();
    let mut g_all =
        GuardContext::new(&dir.path().join("reader_all"), ExtractionPolicy::default()).unwrap();
    extract_reader_with_password(Cursor::new(&bytes), Some("anvilzip-aes-pass"), &mut g_all)
        .unwrap();
    let mut g_one =
        GuardContext::new(&dir.path().join("reader_one"), ExtractionPolicy::default()).unwrap();
    let rw = extract_one_from_reader_with_password(
        Cursor::new(&bytes),
        Some("anvilzip-aes-pass"),
        &target,
        &mut g_one,
    )
    .unwrap();
    assert_eq!(rw, secret_b.len() as u64);
}

#[test]
fn pack_writes_extended_timestamp_extra_field_and_exact_utc_roundtrip() {
    use std::time::UNIX_EPOCH;

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(
        src.join("sub/a.txt"),
        "hello extended timestamp\n".repeat(64),
    )
    .unwrap();
    fs::write(src.join("b.bin"), pseudo_random(8 * 1024)).unwrap();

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
    let expected = [
        ("sub", expected_secs("sub")),
        ("sub/a.txt", expected_secs("sub/a.txt")),
        ("b.bin", expected_secs("b.bin")),
    ];

    let archive = dir.path().join("ext_ts.zip");
    pack_directory(
        &src,
        &archive,
        &ZipPackOptions {
            threads: 4,
            ..ZipPackOptions::compatible()
        },
    )
    .unwrap();

    let mut raw_zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    for idx in 0..raw_zip.len() {
        let entry = raw_zip.by_index_raw(idx).unwrap();
        let has_ut = entry.extra_data_fields().any(
            |f| matches!(f, zip::ExtraField::ExtendedTimestamp(ts) if ts.mod_time().is_some()),
        );
        assert!(has_ut, "missing 0x5455 ExtendedTimestamp on entry {idx}");
    }

    let listed = list_file(&archive).unwrap();
    for (name, exp_secs) in expected {
        let got = listed
            .iter()
            .find(|e| e.path.as_str() == name)
            .expect("entry missing")
            .modified_unix_secs;
        assert_eq!(got, Some(exp_secs), "exact UTC mtime mismatch for {name}");
    }

    // Extended Timestamp (0x5455) must take precedence over DOS last_modified when both exist.
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let dos_dt = zip::DateTime::from_date_and_time(2020, 1, 1, 0, 0, 0).unwrap();
        let ut_secs: u32 = 1_709_210_097; // odd second, distinct from DOS 2020-01-01
        let mut opts = zip::write::SimpleFileOptions::default()
            .last_modified_time(dos_dt)
            .into_full_options();
        let mut payload = [0u8; 5];
        payload[0] = 0x01;
        payload[1..5].copy_from_slice(&ut_secs.to_le_bytes());
        opts.add_extra_field(0x5455, payload, false).unwrap();
        zw.start_file("ut_priority.txt", opts).unwrap();
        zw.write_all(b"utc").unwrap();
        zw.finish().unwrap();
    }
    let parsed = list_reader(Cursor::new(buf.get_ref())).unwrap();
    assert_eq!(parsed[0].modified_unix_secs, Some(1_709_210_097));
}

#[test]
fn raw_zip_writer_omits_data_descriptor_sets_utf8_flag_and_validates_levels() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("каталог")).unwrap();

    let ascii_text = "ascii compressible line\n".repeat(512);
    let utf8_text = "utf8 compressible payload — проверка\n".repeat(512);
    let large_5m = "pigz-single-file-block-boundary-pattern-0123456789\n".repeat(105_000);
    let random_bin = pseudo_random(32 * 1024);

    fs::write(src.join("plain.txt"), &ascii_text).unwrap();
    fs::write(src.join("каталог/отчёт.txt"), &utf8_text).unwrap();
    fs::write(src.join("large_5m.log"), &large_5m).unwrap();
    fs::write(src.join("raw.bin"), &random_bin).unwrap();
    fs::write(src.join("empty.dat"), b"").unwrap();

    let archive = dir.path().join("raw_check.zip");
    let opts = ZipPackOptions {
        threads: 4,
        ..ZipPackOptions::compatible()
    };
    pack_directory(&src, &archive, &opts).unwrap();

    let bytes = fs::read(&archive).unwrap();
    let mut raw = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(raw.len(), 6);
    for idx in 0..raw.len() {
        let entry = raw.by_index_raw(idx).unwrap();
        let name = entry.name().unwrap().into_owned();
        let lfh_off = usize::try_from(entry.header_start()).unwrap();
        assert_eq!(&bytes[lfh_off..lfh_off + 4], &[0x50, 0x4b, 0x03, 0x04]);
        let flags = u16::from_le_bytes([bytes[lfh_off + 6], bytes[lfh_off + 7]]);
        assert_eq!(
            flags & 0x0008,
            0,
            "data descriptor bit 3 must be 0 for zipfldr.dll compatibility on {name}"
        );
        let expected_utf8 = if name.is_ascii() { 0 } else { 0x0800 };
        assert_eq!(
            flags & 0x0800,
            expected_utf8,
            "UTF-8 flag mismatch on {name}"
        );
    }

    let dest = dir.path().join("out");
    extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("plain.txt")).unwrap(),
        ascii_text
    );
    assert_eq!(
        fs::read_to_string(dest.join("каталог/отчёт.txt")).unwrap(),
        utf8_text
    );
    assert_eq!(
        fs::read_to_string(dest.join("large_5m.log")).unwrap(),
        large_5m
    );
    assert_eq!(fs::read(dest.join("raw.bin")).unwrap(), random_bin);
    assert_eq!(fs::read(dest.join("empty.dat")).unwrap(), b"");

    // Verify out-of-range compression levels return InvalidInput.
    let bad_deflate = ZipPackOptions {
        compression_level: Some(10),
        ..ZipPackOptions::compatible()
    };
    let err_deflate = pack_directory(&src, &dir.path().join("bad1.zip"), &bad_deflate).unwrap_err();
    assert!(matches!(
        err_deflate,
        AnvilZipError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput
    ));

    let bad_zstd = ZipPackOptions {
        compression_level: Some(999),
        ..ZipPackOptions::with_zstd()
    };
    let err_zstd = pack_directory(&src, &dir.path().join("bad2.zip"), &bad_zstd).unwrap_err();
    assert!(matches!(
        err_zstd,
        AnvilZipError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput
    ));
}

#[test]
fn pigz_single_large_file_matches_single_threaded_crc_and_ratio() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let mut payload = Vec::with_capacity(6 * 1024 * 1024);
    for i in 0..80_000usize {
        let line = format!(
            "[2026-12-25] worker={} block={:04} status=ok payload=anvilzip_pigz_window\n",
            i % 8,
            i % 256
        );
        payload.extend_from_slice(line.as_bytes());
    }
    fs::write(src.join("single_6m.log"), &payload).unwrap();

    let single_zip = dir.path().join("single.zip");
    let pigz_zip = dir.path().join("pigz.zip");

    let r1 = pack_directory(
        &src,
        &single_zip,
        &ZipPackOptions {
            threads: 1,
            ..ZipPackOptions::compatible()
        },
    )
    .unwrap();
    let r4 = pack_directory(
        &src,
        &pigz_zip,
        &ZipPackOptions {
            threads: 4,
            ..ZipPackOptions::compatible()
        },
    )
    .unwrap();
    assert_eq!(r4, r1);

    let mut z1 = zip::ZipArchive::new(fs::File::open(&single_zip).unwrap()).unwrap();
    let mut z4 = zip::ZipArchive::new(fs::File::open(&pigz_zip).unwrap()).unwrap();
    let (crc1, size1) = {
        let e = z1.by_index(0).unwrap();
        (e.crc32(), e.compressed_size())
    };
    let (crc4, size4) = {
        let mut e = z4.by_index(0).unwrap();
        let mut decoded = Vec::new();
        e.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
        (e.crc32(), e.compressed_size())
    };
    assert_eq!(crc4, crc1);
    // Sliding 32 KiB dictionary keeps Pigz ratio close to single-threaded Deflate.
    assert!(
        size4 <= size1 + (size1 / 20) + 4096,
        "pigz compressed size {size4} diverged too far from single-threaded {size1}"
    );

    let dest = dir.path().join("out");
    extract_file(&pigz_zip, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(fs::read(dest.join("single_6m.log")).unwrap(), payload);
}

#[test]
fn parallel_zip_extracts_mixed_small_large_zstd_and_sfx_offset_intact() {
    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::zip::{extract_many_from_shared_file, extract_shared_file};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("deep/sub")).unwrap();

    let small_text = "small-deflate-payload\n".repeat(512).into_bytes();
    let small_rand = pseudo_random(48 * 1024);
    let large_3m = {
        let mut v = Vec::with_capacity(3 * 1024 * 1024);
        for i in 0..48usize {
            v.extend_from_slice(&pseudo_random(16 * 1024));
            v.extend_from_slice(&format!("block-{i:02}-line\n").repeat(3000).into_bytes());
        }
        v.truncate(3 * 1024 * 1024);
        v
    };
    let large_store = pseudo_random(3 * 1024 * 1024);

    fs::write(src.join("deep/sub/text.txt"), &small_text).unwrap();
    fs::write(src.join("deep/rand.bin"), &small_rand).unwrap();
    fs::write(src.join("empty.dat"), b"").unwrap();
    fs::write(src.join("large_deflate.log"), &large_3m).unwrap();
    fs::write(src.join("large_store.bin"), &large_store).unwrap();

    let archive = dir.path().join("mixed.zip");
    pack_directory(&src, &archive, &ZipPackOptions::compatible()).unwrap();

    // Prepend a synthetic 4 KiB SFX stub to exercise SharedOffsetFile non-zero base_offset.
    let sfx_archive = dir.path().join("mixed_sfx.exe");
    let mut sfx_bytes = vec![0x90u8; 4096];
    sfx_bytes[0] = b'M';
    sfx_bytes[1] = b'Z';
    sfx_bytes.extend_from_slice(&fs::read(&archive).unwrap());
    fs::write(&sfx_archive, &sfx_bytes).unwrap();

    let dest_all = dir.path().join("out_sfx");
    let mut guard = GuardContext::new(&dest_all, ExtractionPolicy::default()).unwrap();
    let shared = SharedOffsetFile::new(fs::File::open(&sfx_archive).unwrap(), 4096).unwrap();
    let report = extract_shared_file(shared, &mut guard).unwrap();
    assert_eq!(report.files_extracted, 5);
    assert_eq!(
        fs::read(dest_all.join("deep/sub/text.txt")).unwrap(),
        small_text
    );
    assert_eq!(
        fs::read(dest_all.join("deep/rand.bin")).unwrap(),
        small_rand
    );
    assert_eq!(fs::read(dest_all.join("empty.dat")).unwrap(), b"");
    assert_eq!(
        fs::read(dest_all.join("large_deflate.log")).unwrap(),
        large_3m
    );
    assert_eq!(
        fs::read(dest_all.join("large_store.bin")).unwrap(),
        large_store
    );

    // Partial parallel extraction via extract_many_from_shared_file.
    let dest_many = dir.path().join("out_many");
    let mut guard_many = GuardContext::new(&dest_many, ExtractionPolicy::default()).unwrap();
    let shared2 = SharedOffsetFile::new(fs::File::open(&sfx_archive).unwrap(), 4096).unwrap();
    let targets = vec![
        SafeRelativePath::parse("deep/sub/text.txt").unwrap(),
        SafeRelativePath::parse("large_deflate.log").unwrap(),
    ];
    let rep_many = extract_many_from_shared_file(shared2, &targets, &mut guard_many).unwrap();
    assert_eq!(rep_many.files_extracted, 2);
    assert_eq!(
        fs::read(dest_many.join("deep/sub/text.txt")).unwrap(),
        small_text
    );
    assert_eq!(
        fs::read(dest_many.join("large_deflate.log")).unwrap(),
        large_3m
    );
    assert!(!dest_many.join("large_store.bin").exists());
}

#[test]
fn parallel_zip_rejects_corrupt_crc_and_lying_uncompressed_size_without_oom() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    // 1. Corrupt CRC32 in Central Directory on both a small and large entry.
    fs::write(src.join("a_small.txt"), "hello world ".repeat(100)).unwrap();
    fs::write(src.join("b_large.bin"), pseudo_random(3 * 1024 * 1024)).unwrap();

    let archive = dir.path().join("corrupt.zip");
    pack_directory(&src, &archive, &ZipPackOptions::compatible()).unwrap();
    let mut bytes = fs::read(&archive).unwrap();

    // Locate first Central Directory header ("PK\x01\x02") and flip a bit in its CRC32 (offset +16).
    let cd_pos = bytes
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("central directory signature");
    bytes[cd_pos + 16] ^= 0xFF;
    let bad_crc_zip = dir.path().join("bad_crc.zip");
    fs::write(&bad_crc_zip, &bytes).unwrap();

    let dest_crc = dir.path().join("out_bad_crc");
    let err = extract_file(&bad_crc_zip, &dest_crc, ExtractionPolicy::default()).unwrap_err();
    assert!(
        matches!(err, AnvilZipError::CorruptArchive { .. }),
        "expected CorruptArchive on CRC mismatch, got {err:?}"
    );

    // 2. Lying header claiming uncompressed_size = 100 while Deflate stream emits 4 MiB of zeros.
    let bomb_zip = dir.path().join("lying_size.zip");
    {
        let mut zw = zip::ZipWriter::new(fs::File::create(&bomb_zip).unwrap());
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("ok.txt", opts).unwrap();
        zw.write_all(b"harmless").unwrap();
        zw.start_file("liar.bin", opts).unwrap();
        let zeros = vec![0u8; 64 * 1024];
        for _ in 0..64 {
            zw.write_all(&zeros).unwrap();
        }
        zw.finish().unwrap();
    }
    let mut lying = fs::read(&bomb_zip).unwrap();
    // Patch uncompressed_size (offset +24 in CD header) of the second CD entry ("liar.bin") to 100.
    let first_cd = lying
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("first CD");
    let second_cd = lying[first_cd + 4..]
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .map(|rel| first_cd + 4 + rel)
        .expect("second CD");
    lying[second_cd + 24..second_cd + 28].copy_from_slice(&100u32.to_le_bytes());
    fs::write(&bomb_zip, &lying).unwrap();

    let dest_liar = dir.path().join("out_liar");
    let err = extract_file(&bomb_zip, &dest_liar, ExtractionPolicy::default()).unwrap_err();
    assert!(
        matches!(err, AnvilZipError::CorruptArchive { .. }),
        "expected CorruptArchive for lying uncompressed_size, got {err:?}"
    );
    assert!(!dest_liar.join("liar.bin").exists());
}

#[test]
fn coalesced_parallel_zip_extracts_many_small_files_zstd_extra_fallback_and_restores_mtime() {
    use std::time::{Duration, UNIX_EPOCH};

    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::zip::extract_shared_file;

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    let target_secs: u64 = 1_700_000_000;
    let target_mtime = UNIX_EPOCH + Duration::from_secs(target_secs);

    let mut expected = Vec::new();
    for i in 0..96usize {
        let rel = format!("d{}/s{}/file_{i:03}.txt", i % 8, (i / 8) % 4);
        let full = src.join(&rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        let data = if i % 3 == 0 {
            pseudo_random(4096 + (i % 7) * 512)
        } else {
            format!("coalesced-zip-entry-{i:03} anvilzip-simd-deflate\n")
                .repeat(48 + (i % 16))
                .into_bytes()
        };
        fs::write(&full, &data).unwrap();
        fs::File::options()
            .write(true)
            .open(&full)
            .unwrap()
            .set_modified(target_mtime)
            .unwrap();
        expected.push((rel, data));
    }

    for (label, opts) in [
        ("compat", ZipPackOptions::compatible()),
        ("zstd", ZipPackOptions::with_zstd()),
    ] {
        let archive = dir.path().join(format!("coalesced_{label}.zip"));
        pack_directory(&src, &archive, &opts).unwrap();

        let dest = dir.path().join(format!("out_{label}"));
        let mut guard = GuardContext::new(&dest, ExtractionPolicy::default()).unwrap();
        let shared = SharedOffsetFile::new(fs::File::open(&archive).unwrap(), 0).unwrap();
        let report = extract_shared_file(shared, &mut guard).unwrap();
        assert_eq!(report.files_extracted, expected.len() as u64);

        for (rel, body) in &expected {
            let extracted = dest.join(rel);
            assert_eq!(fs::read(&extracted).unwrap(), *body);
            let mtime = fs::metadata(&extracted)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            assert!(
                mtime.abs_diff(target_secs) <= 2,
                "mtime mismatch for {rel} ({label}): got {mtime}, expected ~{target_secs}"
            );
        }
    }

    // Exercise coalesced batch fallback when an entry carries a >2 KiB local extra field.
    let extra_zip = dir.path().join("big_extra.zip");
    {
        let mut zw = zip::ZipWriter::new(fs::File::create(&extra_zip).unwrap());
        let mut opts = zip::write::FullFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let big_extra = vec![0xAAu8; 2500];
        opts.add_extra_field(0xBEEF, &big_extra, false).unwrap();
        zw.start_file("a/first.txt", opts.clone()).unwrap();
        zw.write_all(b"first-with-big-extra").unwrap();
        zw.start_file("b/second.txt", opts).unwrap();
        zw.write_all(b"second-with-big-extra").unwrap();
        zw.finish().unwrap();
    }
    let dest_extra = dir.path().join("out_extra");
    let mut guard_extra = GuardContext::new(&dest_extra, ExtractionPolicy::default()).unwrap();
    let shared_extra = SharedOffsetFile::new(fs::File::open(&extra_zip).unwrap(), 0).unwrap();
    let rep_extra = extract_shared_file(shared_extra, &mut guard_extra).unwrap();
    assert_eq!(rep_extra.files_extracted, 2);
    assert_eq!(
        fs::read(dest_extra.join("a/first.txt")).unwrap(),
        b"first-with-big-extra"
    );
    assert_eq!(
        fs::read(dest_extra.join("b/second.txt")).unwrap(),
        b"second-with-big-extra"
    );
}

#[test]
fn encrypted_zip_roundtrips_both_ciphers_with_unicode_passwords()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("sub"))?;
    fs::write(source.join("empty.txt"), b"")?;
    fs::write(source.join("sub/text.txt"), "text ".repeat(20_000))?;
    fs::write(source.join("sub/tiny.bin"), [0u8, 1, 2, 3])?;

    for (name, encryption) in [
        ("aes.zip", ZipEncryption::Aes256),
        ("legacy.zip", ZipEncryption::ZipCrypto),
    ] {
        for password in ["correct horse", "пароль-Ключ"] {
            let archive = temp.path().join(name);
            let opts = PackOptions {
                method: PackMethod::Zip {
                    mode: ZipMode::Deflate,
                    level: Some(6),
                },
                threads: None,
                include_root: false,
                password: Some(Zeroizing::new(password.to_owned())),
                zip_encryption: encryption,
                comment: None,
            };
            pack_inputs_to_file(
                std::slice::from_ref(&source),
                &archive,
                &opts,
                &AtomicBool::new(false),
                |_| {},
            )?;

            let listed = list_file(&archive)?;
            assert!(
                listed
                    .iter()
                    .filter(|e| e.kind == EntryKind::File)
                    .all(|e| e.encrypted),
                "{name}: every file must be encrypted"
            );

            let dest = temp.path().join(format!("{name}-{}.out", password.len()));
            extract_file_with_password(
                &archive,
                Some(password),
                &dest,
                ExtractionPolicy::default(),
            )?;
            assert_eq!(fs::read(dest.join("empty.txt"))?, b"");
            assert_eq!(fs::read(dest.join("sub/tiny.bin"))?, [0u8, 1, 2, 3]);
            assert_eq!(
                fs::read_to_string(dest.join("sub/text.txt"))?,
                "text ".repeat(20_000)
            );

            let shared = temp
                .path()
                .join(format!("{name}-{}.shared", password.len()));
            let file = SharedOffsetFile::new(fs::File::open(&archive)?, 0)?;
            let mut guard =
                GuardContext::for_archive(&shared, &archive, ExtractionPolicy::default())?;
            extract_shared_file_with_password(file, Some(password), &mut guard)?;
            assert_eq!(fs::read(shared.join("sub/tiny.bin"))?, [0u8, 1, 2, 3]);

            let wrong = temp.path().join(format!("{name}-{}.wrong", password.len()));
            assert!(
                extract_file_with_password(
                    &archive,
                    Some("nope"),
                    &wrong,
                    ExtractionPolicy::default(),
                )
                .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn zip_comment_bytes_are_written_and_read_with_and_without_encryption()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let input = temp.path().join("input.txt");
    fs::write(&input, b"data")?;
    let comment = b"raw \xff\xfe\r\n second line".to_vec();

    for password in [None, Some("pw")] {
        let archive = temp.path().join("commented.zip");
        let mut opts = PackOptions {
            method: PackMethod::Zip {
                mode: ZipMode::Deflate,
                level: None,
            },
            threads: None,
            include_root: false,
            password: password.map(|p: &str| Zeroizing::new(p.to_owned())),
            zip_encryption: ZipEncryption::Aes256,
            comment: Some(comment.clone()),
        };
        pack_inputs_to_file(
            std::slice::from_ref(&input),
            &archive,
            &opts,
            &AtomicBool::new(false),
            |_| {},
        )?;
        let (entries, read) = list_reader_with_comment(fs::File::open(&archive)?)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(read, Some(comment.clone()));

        opts.comment = Some(b"evil PK\x05\x06 tail".to_vec());
        assert!(validate_pack_options(&opts).is_err());
        opts.comment = Some(vec![b'a'; 65_536]);
        assert!(validate_pack_options(&opts).is_err());
        opts.comment = Some(b"ok".to_vec());
        opts.method = PackMethod::Tar;
        opts.password = None;
        assert!(validate_pack_options(&opts).is_err());
    }
    Ok(())
}
