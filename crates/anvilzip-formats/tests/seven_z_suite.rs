use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use anvilzip_formats::seven_z::{
    SevenZPackOptions, extract_file, extract_file_with_password,
    extract_one_from_file_with_password, extract_one_from_reader, extract_reader, list_file,
    list_file_with_password, list_reader, pack_directory,
};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, CompressionMethod, QuotaKind, SafeRelativePath};
use tempfile::TempDir;

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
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
fn chunked_solid_routes_incompressible_to_copy_and_groups_compressible_by_extension() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("code")).unwrap();
    fs::create_dir_all(src.join("empty_dir")).unwrap();

    let rs_a = "pub fn alpha() -> usize { 1 }\n".repeat(1500);
    let rs_b = "pub fn beta() -> usize { 2 }\n".repeat(1500);
    let json_doc = "{\"anvilzip\":true,\"chunked\":1}\n".repeat(1500);
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    jpeg.extend_from_slice(&pseudo_random(32 * 1024));
    let blob = pseudo_random(32 * 1024);

    fs::write(src.join("code/a.rs"), &rs_a).unwrap();
    fs::write(src.join("code/b.rs"), &rs_b).unwrap();
    fs::write(src.join("config.json"), &json_doc).unwrap();
    fs::write(src.join("photo.jpg"), &jpeg).unwrap();
    fs::write(src.join("blob.bin"), &blob).unwrap();
    fs::write(src.join("zero.txt"), b"").unwrap();

    let archive_path = dir.path().join("chunked.7z");
    // Cap solid blocks at 64 KiB so the compressible files split into multiple blocks.
    let opts = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(3);
    let report = pack_directory(&src, &archive_path, &opts).unwrap();
    assert_eq!(report.files_compressed, 3);
    // Two incompressible files + one empty file.
    assert_eq!(report.files_stored, 3);

    let entries = list_file(&archive_path).unwrap();
    let method_of = |name: &str| {
        entries
            .iter()
            .find(|e| e.path.as_str() == name)
            .expect("entry missing")
            .method
    };
    assert_eq!(method_of("code/a.rs"), CompressionMethod::Lzma2);
    assert_eq!(method_of("code/b.rs"), CompressionMethod::Lzma2);
    assert_eq!(method_of("config.json"), CompressionMethod::Lzma2);
    assert_eq!(method_of("photo.jpg"), CompressionMethod::Store);
    assert_eq!(method_of("blob.bin"), CompressionMethod::Store);
    assert_eq!(method_of("zero.txt"), CompressionMethod::Store);

    // Inspect raw 7z structure to verify multiple independent solid blocks were created
    // and that same-extension `.rs` files were placed contiguously.
    let raw = sevenz_rust2::Archive::open(&archive_path).unwrap();
    assert!(
        raw.blocks.len() >= 4,
        "expected >= 2 COPY blocks + >= 2 LZMA2 solid blocks, got {}",
        raw.blocks.len()
    );
    let rs_positions: Vec<usize> = raw
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            std::path::Path::new(f.name())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(rs_positions.len(), 2);
    assert_eq!(rs_positions[1] - rs_positions[0], 1);

    let dest = dir.path().join("out");
    let ext = extract_file(&archive_path, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 6);
    assert!(dest.join("empty_dir").is_dir());
    assert_eq!(fs::read_to_string(dest.join("code/a.rs")).unwrap(), rs_a);
    assert_eq!(fs::read_to_string(dest.join("code/b.rs")).unwrap(), rs_b);
    assert_eq!(
        fs::read_to_string(dest.join("config.json")).unwrap(),
        json_doc
    );
    assert_eq!(fs::read(dest.join("photo.jpg")).unwrap(), jpeg);
    assert_eq!(fs::read(dest.join("blob.bin")).unwrap(), blob);
    assert_eq!(fs::read(dest.join("zero.txt")).unwrap(), b"");
}

#[test]
fn extract_one_decodes_only_target_block_and_skips_unrelated_blocks() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    // Two large incompressible COPY blocks (512 KiB each) plus two distinct LZMA2 solid blocks.
    fs::write(src.join("media_1.bin"), pseudo_random(512 * 1024)).unwrap();
    fs::write(src.join("media_2.bin"), pseudo_random(512 * 1024)).unwrap();
    fs::write(
        src.join("block1.aaa"),
        "solid block one compressible text\n".repeat(3000),
    )
    .unwrap();
    let target_body = "needle inside final solid block\n".repeat(400);
    fs::write(src.join("target.zzz"), &target_body).unwrap();

    let archive_path = dir.path().join("random_access.7z");
    let opts = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(3);
    pack_directory(&src, &archive_path, &opts).unwrap();
    let archive_bytes = fs::read(&archive_path).unwrap();

    let dest = dir.path().join("out");
    let mut guard = GuardContext::new(&dest, ExtractionPolicy::default()).unwrap();
    let mut reader = CountingReader::new(Cursor::new(archive_bytes));
    let target = SafeRelativePath::parse("target.zzz").unwrap();

    let written = extract_one_from_reader(&mut reader, &target, &mut guard).unwrap();
    assert_eq!(written, target_body.len() as u64);
    assert_eq!(
        fs::read_to_string(dest.join("target.zzz")).unwrap(),
        target_body
    );
    assert!(!dest.join("media_1.bin").exists());
    assert!(!dest.join("block1.aaa").exists());
    assert!(
        reader.bytes_read < 64 * 1024,
        "extract_one read {} bytes from >1 MiB archive; expected single-block seek",
        reader.bytes_read
    );
}

#[test]
fn aes256_encrypted_7z_roundtrip_and_extract_one() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let secret_text = "classified payload for AES-256 7z test\n".repeat(512);
    let secret_bin = pseudo_random(24 * 1024);
    fs::write(src.join("secret.txt"), &secret_text).unwrap();
    fs::write(src.join("media.bin"), &secret_bin).unwrap();

    let archive_path = dir.path().join("encrypted.7z");
    let opts = SevenZPackOptions::default()
        .with_compression_level(3)
        .with_password("anvilzip-secret-pass");
    pack_directory(&src, &archive_path, &opts).unwrap();

    assert!(matches!(
        list_file(&archive_path),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        list_file_with_password(&archive_path, Some("")),
        Err(AnvilZipError::InvalidPassword)
    ));
    assert!(matches!(
        list_file_with_password(&archive_path, Some("wrong-pass")),
        Err(AnvilZipError::InvalidPassword)
    ));
    assert!(matches!(
        extract_file(
            &archive_path,
            &dir.path().join("no_pw"),
            ExtractionPolicy::default()
        ),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        extract_file_with_password(
            &archive_path,
            Some("wrong-pass"),
            &dir.path().join("bad_pw"),
            ExtractionPolicy::default()
        ),
        Err(AnvilZipError::InvalidPassword)
    ));

    let listed = list_file_with_password(&archive_path, Some("anvilzip-secret-pass")).unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|e| e.encrypted));

    let dest_all = dir.path().join("out_all");
    extract_file_with_password(
        &archive_path,
        Some("anvilzip-secret-pass"),
        &dest_all,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(dest_all.join("secret.txt")).unwrap(),
        secret_text
    );
    assert_eq!(fs::read(dest_all.join("media.bin")).unwrap(), secret_bin);

    let dest_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("media.bin").unwrap();
    let written = extract_one_from_file_with_password(
        &archive_path,
        Some("anvilzip-secret-pass"),
        &target,
        &dest_one,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(written, secret_bin.len() as u64);
    assert_eq!(fs::read(dest_one.join("media.bin")).unwrap(), secret_bin);
    assert!(!dest_one.join("secret.txt").exists());
}

#[test]
fn aes256_encrypted_7z_unencrypted_header_returns_typed_password_errors() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("secret.txt"),
        "classified payload for AES-256 7z test\n".repeat(256),
    )
    .unwrap();
    fs::write(src.join("media.bin"), pseudo_random(24 * 1024)).unwrap();

    let plain_hdr_path = dir.path().join("encrypted_plain_header.7z");
    let mut plain_hdr_opts = SevenZPackOptions::default()
        .with_compression_level(3)
        .with_password("plain-hdr-secret");
    plain_hdr_opts.encrypt_header = false;
    pack_directory(&src, &plain_hdr_path, &plain_hdr_opts).unwrap();

    let target = SafeRelativePath::parse("media.bin").unwrap();
    assert_eq!(list_file(&plain_hdr_path).unwrap().len(), 2);
    assert!(matches!(
        extract_file(
            &plain_hdr_path,
            &dir.path().join("plain_no_pw"),
            ExtractionPolicy::default()
        ),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        extract_file_with_password(
            &plain_hdr_path,
            Some("wrong-pass"),
            &dir.path().join("plain_bad_pw"),
            ExtractionPolicy::default()
        ),
        Err(AnvilZipError::InvalidPassword)
    ));
    assert!(matches!(
        extract_one_from_file_with_password(
            &plain_hdr_path,
            Some("wrong-pass"),
            &target,
            &dir.path().join("plain_one_bad"),
            ExtractionPolicy::default()
        ),
        Err(AnvilZipError::InvalidPassword)
    ));
}

#[test]
fn rejects_zip_slip_and_symlink_entries_in_7z() {
    let mut slip_buf = Cursor::new(Vec::new());
    {
        let mut w = sevenz_rust2::ArchiveWriter::new(&mut slip_buf).unwrap();
        let entry = sevenz_rust2::ArchiveEntry::new_file("../escape.txt");
        w.push_archive_entry(entry, Some(Cursor::new(b"pwned".as_slice())))
            .unwrap();
        w.finish().unwrap();
    }

    assert!(matches!(
        list_reader(Cursor::new(slip_buf.get_ref())),
        Err(AnvilZipError::InvalidPath(_))
    ));

    let dir = TempDir::new().unwrap();
    let mut guard = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(slip_buf.get_ref()), &mut guard),
        Err(AnvilZipError::InvalidPath(_))
    ));

    // Craft a 7z with Unix symlink mode (S_IFLNK in upper 16 bits + FILE_ATTRIBUTE_UNIX_EXTENSION).
    let mut unix_sym_buf = Cursor::new(Vec::new());
    {
        let mut w = sevenz_rust2::ArchiveWriter::new(&mut unix_sym_buf).unwrap();
        let mut entry = sevenz_rust2::ArchiveEntry::new_file("unix_link");
        entry.has_windows_attributes = true;
        entry.windows_attributes = (0o120_777 << 16) | 0x8000;
        w.push_archive_entry(entry, Some(Cursor::new(b"../../../etc/passwd".as_slice())))
            .unwrap();
        w.finish().unwrap();
    }

    let mut guard2 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(unix_sym_buf.get_ref()), &mut guard2),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));
    assert!(!dir.path().join("unix_link").exists());

    // Craft a 7z with Windows FILE_ATTRIBUTE_REPARSE_POINT (0x0400).
    let mut win_sym_buf = Cursor::new(Vec::new());
    {
        let mut w = sevenz_rust2::ArchiveWriter::new(&mut win_sym_buf).unwrap();
        let mut entry = sevenz_rust2::ArchiveEntry::new_file("win_link");
        entry.has_windows_attributes = true;
        entry.windows_attributes = 0x0400;
        w.push_archive_entry(
            entry,
            Some(Cursor::new(b"C:\\Windows\\System32".as_slice())),
        )
        .unwrap();
        w.finish().unwrap();
    }

    let mut guard3 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_reader(Cursor::new(win_sym_buf.get_ref()), &mut guard3),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));
    assert!(!dir.path().join("win_link").exists());
}

#[test]
fn aborts_7z_zip_bomb_and_removes_partial_output() {
    let mut bomb_buf = Cursor::new(Vec::new());
    {
        let mut w = sevenz_rust2::ArchiveWriter::new(&mut bomb_buf).unwrap();
        let entry = sevenz_rust2::ArchiveEntry::new_file("bomb.bin");
        let payload = vec![0u8; 4 * 1024 * 1024];
        w.push_archive_entry(entry, Some(Cursor::new(payload)))
            .unwrap();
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

#[test]
fn extract_one_7z_enforces_skip_quotas_in_solid_block() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a_dummy.txt"), vec![b'A'; 4 * 1024 * 1024]).unwrap();
    fs::write(src.join("z_target.txt"), b"target payload").unwrap();

    let archive = dir.path().join("solid_bomb.7z");
    let opts = SevenZPackOptions::default()
        .with_solid_block_size(16 * 1024 * 1024)
        .with_compression_level(3);
    pack_directory(&src, &archive, &opts).unwrap();
    assert_eq!(
        sevenz_rust2::Archive::open(&archive).unwrap().blocks.len(),
        1
    );

    let bytes = fs::read(&archive).unwrap();
    let target = SafeRelativePath::parse("z_target.txt").unwrap();

    let ratio_dest = dir.path().join("ratio");
    let ratio_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut g1 = GuardContext::new(&ratio_dest, ratio_policy).unwrap();
    let err1 = extract_one_from_reader(Cursor::new(&bytes), &target, &mut g1).unwrap_err();
    assert!(matches!(
        err1,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));
    assert!(!ratio_dest.join("z_target.txt").exists());

    let size_dest = dir.path().join("size");
    let size_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(128 * 1024),
        max_compression_ratio: None,
        ..ExtractionPolicy::default()
    };
    let mut g2 = GuardContext::new(&size_dest, size_policy).unwrap();
    let err2 = extract_one_from_reader(Cursor::new(&bytes), &target, &mut g2).unwrap_err();
    assert!(matches!(
        err2,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit: 131_072,
            ..
        }
    ));
    assert!(!size_dest.join("z_target.txt").exists());
}

#[test]
fn extract_one_7z_enforces_max_entries_quota() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    for i in 0..10 {
        fs::write(src.join(format!("f_{i:02}.txt")), format!("entry-{i}")).unwrap();
    }

    let archive = dir.path().join("many.7z");
    pack_directory(&src, &archive, &SevenZPackOptions::default()).unwrap();
    let bytes = fs::read(&archive).unwrap();
    let target = SafeRelativePath::parse("f_09.txt").unwrap();

    let blocked_dest = dir.path().join("blocked");
    let strict_policy = ExtractionPolicy {
        max_entries: Some(5),
        ..ExtractionPolicy::default()
    };
    let mut g_blocked = GuardContext::new(&blocked_dest, strict_policy).unwrap();
    let err = extract_one_from_reader(Cursor::new(&bytes), &target, &mut g_blocked).unwrap_err();
    assert!(matches!(
        err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryCount,
            limit: 5,
            observed: 6,
        }
    ));
    assert!(!blocked_dest.join("f_09.txt").exists());

    let ok_dest = dir.path().join("ok");
    let ok_policy = ExtractionPolicy {
        max_entries: Some(10),
        ..ExtractionPolicy::default()
    };
    let mut g_ok = GuardContext::new(&ok_dest, ok_policy).unwrap();
    extract_one_from_reader(Cursor::new(&bytes), &target, &mut g_ok).unwrap();
    assert_eq!(fs::read(ok_dest.join("f_09.txt")).unwrap(), b"entry-9");
}

#[cfg(windows)]
#[test]
fn propagates_windows_motw_on_7z_extraction() {
    use anvilzip_formats::seven_z::extract_one_from_file;
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("tool.exe"), b"MZ\x90\x00test").unwrap();

    let archive = dir.path().join("downloaded.7z");
    pack_directory(&src, &archive, &SevenZPackOptions::default()).unwrap();

    let tag = MotwTag::internet();
    write_motw(&archive, &tag).unwrap();

    let dest_all = dir.path().join("out_all");
    extract_file(&archive, &dest_all, ExtractionPolicy::default()).unwrap();
    assert_eq!(
        read_motw(&dest_all.join("tool.exe")).unwrap(),
        Some(tag.clone())
    );

    let dest_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("tool.exe").unwrap();
    extract_one_from_file(&archive, &target, &dest_one, ExtractionPolicy::default()).unwrap();
    assert_eq!(read_motw(&dest_one.join("tool.exe")).unwrap(), Some(tag));
}

#[test]
fn parallel_solid_blocks_match_single_threaded_order_and_roundtrip() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("empty_dir")).unwrap();

    let mut expected = Vec::new();
    for i in 0..24usize {
        let ext = match i % 3 {
            0 => "rs",
            1 => "json",
            _ => "log",
        };
        let name = format!("item_{i:02}.{ext}");
        let body = format!("solid-item-{i:02} ext={ext} payload=anvilzip_parallel_7z\n")
            .repeat(600)
            .into_bytes();
        fs::write(src.join(&name), &body).unwrap();
        expected.push((name, body));
    }
    for i in 0..4usize {
        let name = format!("rand_{i:02}.bin");
        let body = pseudo_random(24 * 1024 + i * 1024);
        fs::write(src.join(&name), &body).unwrap();
        expected.push((name, body));
    }
    fs::write(src.join("zero.txt"), b"").unwrap();
    expected.push(("zero.txt".to_owned(), Vec::new()));

    let single_path = dir.path().join("single.7z");
    let parallel_path = dir.path().join("parallel.7z");

    let mut opts_1 = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(3);
    opts_1.threads = 1;
    let mut opts_4 = opts_1.clone();
    opts_4.threads = 4;

    let r1 = pack_directory(&src, &single_path, &opts_1).unwrap();
    let r4 = pack_directory(&src, &parallel_path, &opts_4).unwrap();
    assert_eq!(r4, r1);
    assert_eq!(r4.files_compressed, 24);
    assert_eq!(r4.files_stored, 5);

    let raw1 = sevenz_rust2::Archive::open(&single_path).unwrap();
    let raw4 = sevenz_rust2::Archive::open(&parallel_path).unwrap();
    assert!(raw4.blocks.len() >= 10, "expected >= 10 solid+copy blocks");
    assert_eq!(raw4.blocks.len(), raw1.blocks.len());
    let names1: Vec<&str> = raw1
        .files
        .iter()
        .map(sevenz_rust2::ArchiveEntry::name)
        .collect();
    let names4: Vec<&str> = raw4
        .files
        .iter()
        .map(sevenz_rust2::ArchiveEntry::name)
        .collect();
    assert_eq!(names4, names1);

    let dest = dir.path().join("out");
    let ext = extract_file(&parallel_path, &dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, expected.len() as u64);
    assert!(dest.join("empty_dir").is_dir());
    for (name, body) in &expected {
        assert_eq!(fs::read(dest.join(name)).unwrap(), *body);
    }
}

#[test]
fn parallel_encrypted_solid_blocks_use_distinct_aes_ivs_and_roundtrip() {
    use std::collections::HashSet;

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let mut expected = Vec::new();
    for i in 0..8usize {
        let name = format!("secret_{i:02}.log");
        let body = format!("classified-block-{i:02} anvilzip_aes_iv_uniqueness\n")
            .repeat(1000)
            .into_bytes();
        fs::write(src.join(&name), &body).unwrap();
        expected.push((name, body));
    }

    let archive_path = dir.path().join("parallel_enc.7z");
    let mut opts = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(3)
        .with_password("parallel-aes-iv-secret");
    opts.threads = 4;
    pack_directory(&src, &archive_path, &opts).unwrap();

    assert!(matches!(
        list_file(&archive_path),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        extract_file_with_password(
            &archive_path,
            Some("wrong-pass"),
            &dir.path().join("bad"),
            ExtractionPolicy::default()
        ),
        Err(AnvilZipError::InvalidPassword)
    ));

    let raw = sevenz_rust2::Archive::open_with_password(
        &archive_path,
        &sevenz_rust2::Password::from("parallel-aes-iv-secret"),
    )
    .unwrap();
    let mut aes_props = Vec::new();
    for block in &raw.blocks {
        for coder in &block.coders {
            if coder.encoder_method_id() == sevenz_rust2::EncoderMethod::ID_AES256_SHA256 {
                aes_props.push(coder.properties().to_vec());
            }
        }
    }
    assert!(
        aes_props.len() >= 4,
        "expected >= 4 parallel encrypted solid blocks, got {}",
        aes_props.len()
    );
    let unique_props: HashSet<_> = aes_props.iter().collect();
    assert_eq!(
        unique_props.len(),
        aes_props.len(),
        "every parallel encrypted 7z solid block must have a distinct random AES IV"
    );

    let dest = dir.path().join("ok");
    extract_file_with_password(
        &archive_path,
        Some("parallel-aes-iv-secret"),
        &dest,
        ExtractionPolicy::default(),
    )
    .unwrap();
    for (name, body) in &expected {
        assert_eq!(fs::read(dest.join(name)).unwrap(), *body);
    }
}

#[test]
fn pipelined_7z_extracts_multi_dir_tree_and_restores_mtime() {
    use std::time::{Duration, UNIX_EPOCH};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    let target_secs: u64 = 1_700_000_200;
    let target_mtime = UNIX_EPOCH + Duration::from_secs(target_secs);

    let mut expected = Vec::new();
    for i in 0..40usize {
        let rel = format!("d{}/sub{}/entry_{i:02}.dat", i % 8, (i / 8) % 3);
        let full = src.join(&rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        let body = if i % 5 == 0 {
            Vec::new()
        } else if i % 2 == 0 {
            format!("pipelined-7z-solid-{i:02}\n")
                .repeat(128)
                .into_bytes()
        } else {
            pseudo_random(8192)
        };
        fs::write(&full, &body).unwrap();
        fs::File::options()
            .write(true)
            .open(&full)
            .unwrap()
            .set_modified(target_mtime)
            .unwrap();
        expected.push((rel, body));
    }

    let archive = dir.path().join("pipelined.7z");
    let opts = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(1);
    pack_directory(&src, &archive, &opts).unwrap();

    let dest = dir.path().join("out");
    let report = extract_file(&archive, &dest, ExtractionPolicy::default()).unwrap();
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
            "mtime mismatch for {rel}: got {mtime}, expected ~{target_secs}"
        );
    }
}

#[test]
fn parallel_shared_7z_extracts_multiblock_encrypted_and_selective() {
    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::seven_z::{
        extract_many_from_shared_file, extract_many_from_shared_file_with_password,
        extract_shared_file, extract_shared_file_with_password,
    };

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("empty_dir")).unwrap();

    let mut expected = Vec::new();
    for i in 0..12usize {
        let ext = match i % 3 {
            0 => "rs",
            1 => "json",
            _ => "log",
        };
        let rel = format!("solid_{i:02}.{ext}");
        let body = format!("multiblock-7z-payload-{i:02}-{ext}\n")
            .repeat(800)
            .into_bytes();
        fs::write(src.join(&rel), &body).unwrap();
        expected.push((rel, body));
    }
    for i in 0..4usize {
        let rel = format!("copy_{i:02}.bin");
        let body = pseudo_random(48 * 1024 + i * 512);
        fs::write(src.join(&rel), &body).unwrap();
        expected.push((rel, body));
    }
    fs::write(src.join("zero.txt"), b"").unwrap();
    expected.push(("zero.txt".to_owned(), Vec::new()));

    let plain_7z = dir.path().join("multiblock.7z");
    let opts = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(1);
    pack_directory(&src, &plain_7z, &opts).unwrap();
    assert!(sevenz_rust2::Archive::open(&plain_7z).unwrap().blocks.len() >= 6);

    let out_full = dir.path().join("out_full");
    let shared = SharedOffsetFile::new(fs::File::open(&plain_7z).unwrap(), 0).unwrap();
    let mut guard =
        GuardContext::for_archive(&out_full, &plain_7z, ExtractionPolicy::default()).unwrap();
    let report = extract_shared_file(shared, &mut guard).unwrap();
    assert_eq!(report.files_extracted, expected.len() as u64);
    assert!(out_full.join("empty_dir").is_dir());
    for (rel, body) in &expected {
        assert_eq!(fs::read(out_full.join(rel)).unwrap(), *body);
    }

    let targets = vec![
        SafeRelativePath::parse("solid_00.rs").unwrap(),
        SafeRelativePath::parse("solid_07.json").unwrap(),
        SafeRelativePath::parse("copy_02.bin").unwrap(),
        SafeRelativePath::parse("zero.txt").unwrap(),
    ];
    let out_many = dir.path().join("out_many");
    let shared_many = SharedOffsetFile::new(fs::File::open(&plain_7z).unwrap(), 0).unwrap();
    let mut guard_many =
        GuardContext::for_archive(&out_many, &plain_7z, ExtractionPolicy::default()).unwrap();
    let many_report =
        extract_many_from_shared_file(shared_many, &targets, &mut guard_many).unwrap();
    assert_eq!(many_report.files_extracted, targets.len() as u64);
    assert!(!out_many.join("copy_00.bin").exists());
    for target in &targets {
        let (_, body) = expected.iter().find(|(r, _)| r == target.as_str()).unwrap();
        assert_eq!(fs::read(out_many.join(target.as_str())).unwrap(), *body);
    }

    let enc_7z = dir.path().join("multiblock_enc.7z");
    let mut enc_opts = opts.with_password("dag-7z-secret");
    enc_opts.encrypt_header = false;
    pack_directory(&src, &enc_7z, &enc_opts).unwrap();

    let shared_bad = SharedOffsetFile::new(fs::File::open(&enc_7z).unwrap(), 0).unwrap();
    let mut guard_bad =
        GuardContext::new(&dir.path().join("out_bad"), ExtractionPolicy::default()).unwrap();
    let bad_pw_res =
        extract_shared_file_with_password(shared_bad, Some("wrong-pass"), &mut guard_bad);
    assert!(
        matches!(bad_pw_res, Err(AnvilZipError::InvalidPassword)),
        "expected InvalidPassword, got {bad_pw_res:?}"
    );

    let out_enc = dir.path().join("out_enc");
    let shared_enc = SharedOffsetFile::new(fs::File::open(&enc_7z).unwrap(), 0).unwrap();
    let mut guard_enc = GuardContext::new(&out_enc, ExtractionPolicy::default()).unwrap();
    extract_shared_file_with_password(shared_enc, Some("dag-7z-secret"), &mut guard_enc).unwrap();
    for (rel, body) in &expected {
        assert_eq!(fs::read(out_enc.join(rel)).unwrap(), *body);
    }

    let out_enc_many = dir.path().join("out_enc_many");
    let shared_enc_many = SharedOffsetFile::new(fs::File::open(&enc_7z).unwrap(), 0).unwrap();
    let mut guard_enc_many = GuardContext::new(&out_enc_many, ExtractionPolicy::default()).unwrap();
    extract_many_from_shared_file_with_password(
        shared_enc_many,
        Some("dag-7z-secret"),
        &targets,
        &mut guard_enc_many,
    )
    .unwrap();
    for target in &targets {
        let (_, body) = expected.iter().find(|(r, _)| r == target.as_str()).unwrap();
        assert_eq!(fs::read(out_enc_many.join(target.as_str())).unwrap(), *body);
    }
}

#[test]
fn parallel_shared_7z_handles_sfx_blocks_symlink_and_enforces_quota() {
    use anvilzip_formats::SharedOffsetFile;
    use anvilzip_formats::seven_z::extract_shared_file;

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    for i in 0..4usize {
        fs::write(
            src.join(format!("solid_{i:02}.log")),
            format!("sfx-solid-{i:02}\n").repeat(1600),
        )
        .unwrap();
        fs::write(
            src.join(format!("copy_{i:02}.bin")),
            pseudo_random(48 * 1024),
        )
        .unwrap();
    }

    let plain_7z = dir.path().join("sfx_src.7z");
    let opts = SevenZPackOptions::default()
        .with_solid_block_size(64 * 1024)
        .with_compression_level(1);
    pack_directory(&src, &plain_7z, &opts).unwrap();

    let sfx_stub = vec![0x4D, 0x5A, 0x90, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
    let mut sfx_bytes = sfx_stub.clone();
    sfx_bytes.extend_from_slice(&fs::read(&plain_7z).unwrap());
    let sfx_path = dir.path().join("sfx_stub.exe");
    fs::write(&sfx_path, &sfx_bytes).unwrap();
    let out_sfx = dir.path().join("out_sfx");
    let shared_sfx =
        SharedOffsetFile::new(fs::File::open(&sfx_path).unwrap(), sfx_stub.len() as u64).unwrap();
    let mut guard_sfx = GuardContext::new(&out_sfx, ExtractionPolicy::default()).unwrap();
    let sfx_rep = extract_shared_file(shared_sfx, &mut guard_sfx).unwrap();
    assert_eq!(sfx_rep.files_extracted, 8);
    assert_eq!(
        fs::read(out_sfx.join("copy_02.bin")).unwrap(),
        fs::read(src.join("copy_02.bin")).unwrap()
    );

    let sym_path = dir.path().join("multiblock_sym.7z");
    {
        let file = fs::File::create(&sym_path).unwrap();
        let mut w = sevenz_rust2::ArchiveWriter::new(file).unwrap();
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("ok.txt"),
            Some(Cursor::new(b"safe-file".as_slice())),
        )
        .unwrap();
        w.set_content_methods(vec![sevenz_rust2::EncoderMethod::COPY.into()]);
        let mut sym = sevenz_rust2::ArchiveEntry::new_file("evil_link");
        sym.has_windows_attributes = true;
        sym.windows_attributes = (0o120_777 << 16) | 0x8000;
        w.push_archive_entry(sym, Some(Cursor::new(b"../../etc/passwd".as_slice())))
            .unwrap();
        w.finish().unwrap();
    }
    let out_sym = dir.path().join("out_sym");
    let shared_sym = SharedOffsetFile::new(fs::File::open(&sym_path).unwrap(), 0).unwrap();
    let mut guard_sym = GuardContext::new(&out_sym, ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        extract_shared_file(shared_sym, &mut guard_sym),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));
    assert!(!out_sym.join("evil_link").exists());

    let out_quota = dir.path().join("out_quota");
    let tight_policy = ExtractionPolicy {
        max_total_bytes: Some(64 * 1024),
        ..ExtractionPolicy::default()
    };
    let shared_quota = SharedOffsetFile::new(fs::File::open(&plain_7z).unwrap(), 0).unwrap();
    let mut guard_quota = GuardContext::new(&out_quota, tight_policy).unwrap();
    assert!(matches!(
        extract_shared_file(shared_quota, &mut guard_quota),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            ..
        })
    ));
}
