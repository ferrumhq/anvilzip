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
