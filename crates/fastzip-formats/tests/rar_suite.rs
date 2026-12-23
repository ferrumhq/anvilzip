#![cfg(feature = "rar")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;

use fastzip_formats::rar;
use fastzip_guard::{ExtractionPolicy, GuardContext};
use fastzip_types::{
    CompressionMethod, EntryKind, FastZipError, PathValidationError, QuotaKind, SafeRelativePath,
};
use tempfile::TempDir;

const RAR5_SIG: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

struct Rar5Builder {
    buf: Vec<u8>,
}

impl Rar5Builder {
    fn new() -> Self {
        let mut buf = Vec::from(RAR5_SIG);
        let mut main_body = Vec::new();
        push_vint(&mut main_body, 1);
        push_vint(&mut main_body, 0);
        push_vint(&mut main_body, 0);
        push_block(&mut buf, &main_body);
        Self { buf }
    }

    fn add_dir(&mut self, name: &str) {
        self.push_entry(name, 0x01, 0o040_755, None, &[], &[]);
    }

    fn add_file(&mut self, name: &str, data: &[u8], mtime: Option<u32>) {
        self.push_entry(name, 0x04, 0o100_644, mtime, &[], data);
    }

    fn add_symlink(&mut self, name: &str, target: &str) {
        let extra = build_redirection_extra(1, target);
        self.push_entry(name, 0, 0o120_777, None, &extra, &[]);
    }

    fn add_hardlink(&mut self, name: &str, target: &str) {
        let extra = build_redirection_extra(4, target);
        self.push_entry(name, 0, 0o100_644, None, &extra, &[]);
    }

    fn finish(mut self) -> Vec<u8> {
        let mut end_body = Vec::new();
        push_vint(&mut end_body, 5);
        push_vint(&mut end_body, 0);
        push_vint(&mut end_body, 0);
        push_block(&mut self.buf, &end_body);
        self.buf
    }

    fn push_entry(
        &mut self,
        name: &str,
        file_flags: u64,
        attrs: u64,
        mtime: Option<u32>,
        extra: &[u8],
        data: &[u8],
    ) {
        let mut header_flags = 0u64;
        if !extra.is_empty() {
            header_flags |= 0x01;
        }
        if !data.is_empty() {
            header_flags |= 0x02;
        }

        let mut body = Vec::new();
        push_vint(&mut body, 2);
        push_vint(&mut body, header_flags);
        if !extra.is_empty() {
            push_vint(&mut body, extra.len() as u64);
        }
        if !data.is_empty() {
            push_vint(&mut body, data.len() as u64);
        }

        let mut flags = file_flags;
        if mtime.is_some() {
            flags |= 0x02;
        }
        push_vint(&mut body, flags);
        push_vint(&mut body, data.len() as u64);
        push_vint(&mut body, attrs);
        if let Some(ts) = mtime {
            body.extend_from_slice(&ts.to_le_bytes());
        }
        if (flags & 0x04) != 0 {
            body.extend_from_slice(&crc32_ieee(data).to_le_bytes());
        }
        push_vint(&mut body, 0);
        push_vint(&mut body, 1);
        push_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(extra);

        push_block(&mut self.buf, &body);
        self.buf.extend_from_slice(data);
    }
}

fn build_redirection_extra(redir_type: u64, target: &str) -> Vec<u8> {
    let mut rec_body = Vec::new();
    push_vint(&mut rec_body, redir_type);
    push_vint(&mut rec_body, 0);
    push_vint(&mut rec_body, target.len() as u64);
    rec_body.extend_from_slice(target.as_bytes());

    let mut extra = Vec::new();
    push_vint(&mut extra, (1 + rec_body.len()) as u64);
    push_vint(&mut extra, 5);
    extra.extend_from_slice(&rec_body);
    extra
}

fn push_vint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_block(out: &mut Vec<u8>, body: &[u8]) {
    let mut header_size = Vec::new();
    push_vint(&mut header_size, body.len() as u64);
    let mut crc_input = Vec::with_capacity(header_size.len() + body.len());
    crc_input.extend_from_slice(&header_size);
    crc_input.extend_from_slice(body);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_le_bytes());
    out.extend_from_slice(&crc_input);
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[test]
fn rar_list_extract_and_extract_one_roundtrip() {
    let mut builder = Rar5Builder::new();
    builder.add_dir("docs");
    builder.add_file("docs/hello.txt", b"hello rar5\n", Some(1_700_000_000));
    builder.add_file("bin/payload.bin", &[0xAB_u8; 2048], None);
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("sample.rar");
    fs::write(&archive_path, &bytes).unwrap();

    let entries = rar::list_file(&archive_path).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].path.as_str(), "docs");
    assert_eq!(entries[0].kind, EntryKind::Directory);
    assert_eq!(entries[1].path.as_str(), "docs/hello.txt");
    assert_eq!(entries[1].kind, EntryKind::File);
    assert_eq!(entries[1].method, CompressionMethod::Store);
    assert_eq!(entries[1].uncompressed_size, 11);
    assert_eq!(entries[1].modified_unix_secs, Some(1_700_000_000));
    assert_eq!(entries[1].unix_mode, Some(0o100_644));

    let out_full = dir.path().join("out_full");
    let report = rar::extract_file(&archive_path, &out_full, ExtractionPolicy::default()).unwrap();
    assert_eq!(report.dirs_created, 1);
    assert_eq!(report.files_extracted, 2);
    assert_eq!(report.bytes_written, 11 + 2048);
    assert_eq!(
        fs::read(out_full.join("docs/hello.txt")).unwrap(),
        b"hello rar5\n"
    );
    assert_eq!(
        fs::read(out_full.join("bin/payload.bin")).unwrap(),
        vec![0xAB_u8; 2048]
    );

    let out_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("docs/hello.txt").unwrap();
    let written = rar::extract_one_from_file(
        &archive_path,
        &target,
        &out_one,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(written, 11);
    assert_eq!(
        fs::read(out_one.join("docs/hello.txt")).unwrap(),
        b"hello rar5\n"
    );
    assert!(!out_one.join("bin/payload.bin").exists());

    let missing = SafeRelativePath::parse("docs/missing.txt").unwrap();
    let err = rar::extract_one_from_reader(
        Cursor::new(bytes),
        &missing,
        &mut GuardContext::new(&out_one, ExtractionPolicy::default()).unwrap(),
    )
    .unwrap_err();
    assert!(matches!(err, FastZipError::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound));
}

#[test]
fn rar_blocks_path_traversal() {
    let mut builder = Rar5Builder::new();
    builder.add_file("../escape.txt", b"evil", None);
    let bytes = builder.finish();

    let list_err = rar::list_reader(Cursor::new(bytes.clone())).unwrap_err();
    assert!(matches!(
        list_err,
        FastZipError::InvalidPath(PathValidationError::ParentTraversal)
    ));

    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    let mut guard = GuardContext::new(&out, ExtractionPolicy::default()).unwrap();
    let extract_err = rar::extract_reader(Cursor::new(bytes), &mut guard).unwrap_err();
    assert!(matches!(
        extract_err,
        FastZipError::InvalidPath(PathValidationError::ParentTraversal)
    ));
    assert!(!dir.path().join("escape.txt").exists());
}

#[test]
fn rar_blocks_symlink_and_hardlink() {
    let dir = TempDir::new().unwrap();

    let mut sym_builder = Rar5Builder::new();
    sym_builder.add_symlink("link.txt", "/etc/passwd");
    let sym_bytes = sym_builder.finish();
    let out_sym = dir.path().join("out_sym");
    let mut guard = GuardContext::new(&out_sym, ExtractionPolicy::default()).unwrap();
    let sym_err = rar::extract_reader(Cursor::new(sym_bytes), &mut guard).unwrap_err();
    assert!(
        matches!(sym_err, FastZipError::SymlinkBlocked { .. }),
        "expected SymlinkBlocked, got {sym_err:?}"
    );
    assert!(!out_sym.join("link.txt").exists());

    let mut hard_builder = Rar5Builder::new();
    hard_builder.add_file("real.txt", b"real", None);
    hard_builder.add_hardlink("hard.txt", "real.txt");
    let hard_bytes = hard_builder.finish();
    let out_hard = dir.path().join("out_hard");
    let mut guard = GuardContext::new(&out_hard, ExtractionPolicy::default()).unwrap();
    let hard_err = rar::extract_reader(Cursor::new(hard_bytes), &mut guard).unwrap_err();
    assert!(
        matches!(hard_err, FastZipError::HardlinkBlocked { .. }),
        "expected HardlinkBlocked, got {hard_err:?}"
    );
    assert!(!out_hard.join("hard.txt").exists());
}

#[test]
fn rar_enforces_guard_quotas_and_cleans_partial_file() {
    let mut builder = Rar5Builder::new();
    builder.add_file("large.bin", &vec![0x42_u8; 64 * 1024], None);
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out_quota");
    let policy = ExtractionPolicy {
        max_entry_bytes: 4096,
        max_total_bytes: 4096,
        ..ExtractionPolicy::default()
    };
    let mut guard = GuardContext::new(&out, policy).unwrap();
    let err = rar::extract_reader(Cursor::new(bytes), &mut guard).unwrap_err();
    assert!(
        matches!(
            err,
            FastZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes | QuotaKind::TotalBytes,
                ..
            }
        ),
        "expected QuotaExceeded, got {err:?}"
    );
    assert!(!out.join("large.bin").exists());
}

#[cfg(windows)]
#[test]
fn rar_propagates_windows_motw() {
    use fastzip_guard::{MotwTag, read_motw, write_motw};

    let mut builder = Rar5Builder::new();
    builder.add_file("payload.exe", b"MZ-rar-test", None);
    builder.add_file("notes.txt", b"untrusted rar notes", None);
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("downloaded.rar");
    fs::write(&archive_path, &bytes).unwrap();
    write_motw(&archive_path, &MotwTag::internet()).unwrap();

    let out = dir.path().join("out_motw");
    rar::extract_file(&archive_path, &out, ExtractionPolicy::default()).unwrap();

    let exe_tag = read_motw(&out.join("payload.exe")).unwrap();
    let txt_tag = read_motw(&out.join("notes.txt")).unwrap();
    assert!(
        exe_tag
            .as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3"))
    );
    assert!(
        txt_tag
            .as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3"))
    );
}
