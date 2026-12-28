use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_formats::pack::{PackMethod, PackOptions, ZipEncryption, pack_inputs_to_file};
use anvilzip_formats::{seven_z, tar_raw, tar_zst, zip};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::ExtractSummary;
use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryKind, EntryMetadata, SafeRelativePath};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::{
    ArchiveDeleteTarget, ArchiveMutationJobSpec, ArchiveMutationOp, ArchiveMutationOutcome,
    SevenZMode, ZipMode, check_archive_mutable, run_archive_mutation_job_with_extractor,
    validate_single_segment_name,
};

const EDITABLE_FORMATS: [(&str, ArchiveFormat); 4] = [
    ("sample.zip", ArchiveFormat::Zip),
    ("sample.7z", ArchiveFormat::SevenZ),
    ("sample.tar.zst", ArchiveFormat::TarZst),
    ("sample.tar", ArchiveFormat::Tar),
];

fn test_extract(
    archive_path: &Path,
    format: ArchiveFormat,
    dest: &Path,
    policy: &ExtractionPolicy,
    password: Option<&Zeroizing<String>>,
    on_progress: &mut dyn FnMut(ExtractSummary),
) -> anvilzip_types::Result<()> {
    let report = match format {
        ArchiveFormat::Zip => zip::extract_file(archive_path, dest, policy.clone())?,
        ArchiveFormat::SevenZ => seven_z::extract_file_with_password(
            archive_path,
            password.map(|p| p.as_str()),
            dest,
            policy.clone(),
        )?,
        ArchiveFormat::TarZst => tar_zst::extract_file(archive_path, dest, policy.clone())?,
        ArchiveFormat::Tar => tar_raw::extract_file(archive_path, dest, policy.clone())?,
        other => {
            return Err(AnvilZipError::UnsupportedFormat(format!(
                "unsupported test format {other}"
            )));
        }
    };
    on_progress(ExtractSummary {
        files_extracted: report.files_extracted,
        dirs_created: report.dirs_created,
        bytes_written: report.bytes_written,
    });
    Ok(())
}

fn test_comment(
    archive_path: &Path,
    _password: Option<&Zeroizing<String>>,
) -> anvilzip_types::Result<Option<Vec<u8>>> {
    zip::list_reader_with_comment(std::fs::File::open(archive_path)?).map(|(_, comment)| comment)
}

#[test]
fn renaming_in_zip_keeps_a_non_utf8_comment_byte_for_byte() {
    let temp = TempDir::new().expect("tempdir");
    let seed = temp.path().join("old.txt");
    std::fs::write(&seed, b"data").expect("seed");
    let comment = b"cp1251 \xcf\xf0\xe8\xe2\xe5\xf2\r\nsecond \x80\x81".to_vec();
    let archive = temp.path().join("noted.zip");
    let opts = PackOptions {
        method: PackMethod::Zip {
            mode: ZipMode::Deflate,
            level: Some(6),
        },
        threads: Some(1),
        include_root: false,
        password: None,
        zip_encryption: ZipEncryption::Aes256,
        comment: Some(comment.clone()),
    };
    pack_inputs_to_file(&[seed], &archive, &opts, &AtomicBool::new(false), |_| {})
        .expect("pack with comment");

    let op = ArchiveMutationOp::RenameEntry {
        old_path: SafeRelativePath::parse("old.txt").expect("old"),
        is_dir: false,
        new_name: "new.txt".to_owned(),
    };
    let spec = make_spec(archive.clone(), ArchiveFormat::Zip, false, None, op);
    run_mut(&spec).expect("rename");

    let (entries, kept) =
        zip::list_reader_with_comment(std::fs::File::open(&archive).expect("open")).expect("list");
    assert_eq!(entries[0].path.as_str(), "new.txt");
    assert_eq!(kept, Some(comment));
}

fn list_archive(
    archive_path: &Path,
    format: ArchiveFormat,
    password: Option<&str>,
) -> Vec<EntryMetadata> {
    match format {
        ArchiveFormat::Zip => zip::list_file(archive_path).expect("list zip"),
        ArchiveFormat::SevenZ => {
            seven_z::list_file_with_password(archive_path, password).expect("list 7z")
        }
        ArchiveFormat::TarZst => tar_zst::list_file(archive_path).expect("list tar.zst"),
        ArchiveFormat::Tar => tar_raw::list_file(archive_path).expect("list tar"),
        other => panic!("unexpected format {other}"),
    }
}

fn create_seed_archive(
    dir: &Path,
    file_name: &str,
    format: ArchiveFormat,
    password: Option<&str>,
) -> PathBuf {
    let seed = dir.join(format!("seed_{file_name}"));
    fs::create_dir_all(seed.join("docs")).expect("mkdir docs");
    fs::write(seed.join("hello.txt"), b"original hello").expect("write hello");
    fs::write(seed.join("docs/guide.txt"), b"guide v1").expect("write guide");

    let method = match format {
        ArchiveFormat::Zip => PackMethod::Zip {
            mode: ZipMode::Deflate,
            level: Some(6),
        },
        ArchiveFormat::SevenZ => PackMethod::SevenZ {
            mode: SevenZMode::Lzma2,
            level: Some(5),
            solid_block_mib: Some(16),
        },
        ArchiveFormat::TarZst => PackMethod::TarZst { level: Some(3) },
        ArchiveFormat::Tar => PackMethod::Tar,
        other => panic!("unsupported seed format {other}"),
    };
    let opts = PackOptions {
        method,
        threads: Some(2),
        include_root: false,
        password: password.map(|p| Zeroizing::new(p.to_owned())),
        zip_encryption: ZipEncryption::Aes256,
        comment: None,
    };
    let out = dir.join(file_name);
    let flag = AtomicBool::new(false);
    pack_inputs_to_file(&[seed], &out, &opts, &flag, |_| {}).expect("pack seed");
    out
}

fn make_spec(
    archive_path: PathBuf,
    format: ArchiveFormat,
    is_encrypted: bool,
    password: Option<&str>,
    op: ArchiveMutationOp,
) -> ArchiveMutationJobSpec {
    ArchiveMutationJobSpec {
        archive_path,
        format,
        is_encrypted,
        op,
        policy: ExtractionPolicy::default(),
        allow_degraded_sandbox: false,
        password: password.map(|p| Zeroizing::new(p.to_owned())),
        threads: 2,
        zip_mode: ZipMode::Deflate,
        seven_z_mode: SevenZMode::Lzma2,
        compression_level: 5,
        solid_block_mib: 16,
    }
}

fn run_mut(spec: &ArchiveMutationJobSpec) -> anvilzip_types::Result<ArchiveMutationOutcome> {
    let flag = Arc::new(AtomicBool::new(false));
    run_archive_mutation_job_with_extractor(spec, &flag, |_| {}, test_comment, test_extract)
}

#[test]
fn check_archive_mutable_enforces_format_sfx_and_encryption_rules() {
    assert!(check_archive_mutable(Path::new("a.zip"), ArchiveFormat::Zip, false).is_ok());
    assert!(check_archive_mutable(Path::new("a.7z"), ArchiveFormat::SevenZ, false).is_ok());
    assert!(check_archive_mutable(Path::new("a.7z"), ArchiveFormat::SevenZ, true).is_ok());
    assert!(check_archive_mutable(Path::new("a.tar.zst"), ArchiveFormat::TarZst, false).is_ok());
    assert!(check_archive_mutable(Path::new("a.tar"), ArchiveFormat::Tar, false).is_ok());

    assert!(check_archive_mutable(Path::new("enc.zip"), ArchiveFormat::Zip, true).is_err());
    for (name, format) in [
        ("a.tar.age", ArchiveFormat::Tar),
        ("a.tar.zst.age", ArchiveFormat::TarZst),
    ] {
        for is_encrypted in [false, true] {
            assert!(check_archive_mutable(Path::new(name), format, is_encrypted).is_err());
        }
    }
    assert!(check_archive_mutable(Path::new("renamed.tar"), ArchiveFormat::Tar, true).is_err());
    assert!(check_archive_mutable(Path::new("a.tar.gz"), ArchiveFormat::TarGz, false).is_err());
    assert!(check_archive_mutable(Path::new("a.gz"), ArchiveFormat::Gz, false).is_err());
    assert!(check_archive_mutable(Path::new("a.rar"), ArchiveFormat::Rar, false).is_err());
    assert!(check_archive_mutable(Path::new("app.exe"), ArchiveFormat::Pe, false).is_err());
    assert!(check_archive_mutable(Path::new("sfx.exe"), ArchiveFormat::Zip, false).is_err());
    assert!(check_archive_mutable(Path::new("sfx.exe"), ArchiveFormat::SevenZ, false).is_err());
    assert!(check_archive_mutable(Path::new("part.7z.001"), ArchiveFormat::SevenZ, false).is_err());
    assert!(check_archive_mutable(Path::new("noext"), ArchiveFormat::Zip, false).is_err());

    assert!(validate_single_segment_name("valid.txt").is_ok());
    assert!(validate_single_segment_name("").is_err());
    assert!(validate_single_segment_name("   ").is_err());
    assert!(validate_single_segment_name("../evil").is_err());
    assert!(validate_single_segment_name("sub/file").is_err());
    assert!(validate_single_segment_name(r"sub\file").is_err());
    assert!(validate_single_segment_name("CON").is_err());
}

#[test]
fn add_inputs_all_formats_root_nested_folder_and_overwrite() {
    let dir = TempDir::new().expect("temp dir");
    let extra_file = dir.path().join("extra.txt");
    fs::write(&extra_file, b"extra root content").expect("write extra");

    let overwrite_file = dir.path().join("hello.txt");
    fs::write(&overwrite_file, b"replaced hello content").expect("write overwrite");

    let bundle_dir = dir.path().join("assets");
    fs::create_dir_all(bundle_dir.join("img")).expect("mkdir assets");
    fs::write(bundle_dir.join("img/logo.txt"), b"logo bytes").expect("write logo");

    for (name, format) in EDITABLE_FORMATS {
        let archive = create_seed_archive(dir.path(), name, format, None);

        let add_root = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::AddInputs {
                target_dir: Vec::new(),
                sources: vec![extra_file.clone(), overwrite_file.clone()],
            },
        );
        run_mut(&add_root).unwrap_or_else(|e| panic!("add root failed for {name}: {e}"));

        let add_nested = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::AddInputs {
                target_dir: vec!["docs".to_owned()],
                sources: vec![bundle_dir.clone()],
            },
        );
        run_mut(&add_nested).unwrap_or_else(|e| panic!("add nested failed for {name}: {e}"));

        let out = dir.path().join(format!("verify_add_{name}"));
        fs::create_dir_all(&out).expect("mkdir out");
        test_extract(
            &archive,
            format,
            &out,
            &ExtractionPolicy::default(),
            None,
            &mut |_| {},
        )
        .unwrap_or_else(|e| panic!("extract after add failed for {name}: {e}"));

        assert_eq!(
            fs::read(out.join("hello.txt")).expect("read hello"),
            b"replaced hello content"
        );
        assert_eq!(
            fs::read(out.join("extra.txt")).expect("read extra"),
            b"extra root content"
        );
        assert_eq!(
            fs::read(out.join("docs/assets/img/logo.txt")).expect("read logo"),
            b"logo bytes"
        );
        assert_eq!(
            fs::read(out.join("docs/guide.txt")).expect("read guide"),
            b"guide v1"
        );
    }
}

#[test]
fn add_inputs_rejects_self_drop_symlink_and_type_conflicts() {
    let dir = TempDir::new().expect("temp dir");
    let archive = create_seed_archive(dir.path(), "guard.zip", ArchiveFormat::Zip, None);

    let self_spec = make_spec(
        archive.clone(),
        ArchiveFormat::Zip,
        false,
        None,
        ArchiveMutationOp::AddInputs {
            target_dir: Vec::new(),
            sources: vec![archive.clone()],
        },
    );
    assert!(run_mut(&self_spec).is_err(), "self-drop must be rejected");

    let parent_spec = make_spec(
        archive.clone(),
        ArchiveFormat::Zip,
        false,
        None,
        ArchiveMutationOp::AddInputs {
            target_dir: Vec::new(),
            sources: vec![dir.path().to_path_buf()],
        },
    );
    assert!(
        run_mut(&parent_spec).is_err(),
        "dropping parent folder containing open archive must be rejected"
    );

    let conflict_file = dir.path().join("docs");
    fs::write(&conflict_file, b"not a folder").expect("write conflict file");
    let file_over_dir = make_spec(
        archive.clone(),
        ArchiveFormat::Zip,
        false,
        None,
        ArchiveMutationOp::AddInputs {
            target_dir: Vec::new(),
            sources: vec![conflict_file],
        },
    );
    assert!(
        run_mut(&file_over_dir).is_err(),
        "file replacing existing folder must be rejected"
    );

    let outside = TempDir::new().expect("outside");
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, b"top secret").expect("write secret");
    let link_path = dir.path().join("link.txt");
    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&secret, &link_path).is_ok();
    #[cfg(windows)]
    let link_created = std::os::windows::fs::symlink_file(&secret, &link_path).is_ok();
    if link_created {
        let link_spec = make_spec(
            archive,
            ArchiveFormat::Zip,
            false,
            None,
            ArchiveMutationOp::AddInputs {
                target_dir: Vec::new(),
                sources: vec![link_path],
            },
        );
        assert!(run_mut(&link_spec).is_err(), "symlink input must fail");
    }
}

#[test]
fn delete_entries_file_folder_and_last_file_all_formats() {
    let dir = TempDir::new().expect("temp dir");

    for (name, format) in EDITABLE_FORMATS {
        let archive = create_seed_archive(dir.path(), name, format, None);

        let del_folder = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::DeleteEntries {
                targets: vec![ArchiveDeleteTarget {
                    path: SafeRelativePath::parse("docs").expect("rel"),
                    is_dir: true,
                }],
            },
        );
        run_mut(&del_folder).unwrap_or_else(|e| panic!("delete folder failed for {name}: {e}"));
        let after_dir = list_archive(&archive, format, None);
        assert!(
            !after_dir
                .iter()
                .any(|e| e.path.as_str() == "docs" || e.path.as_str().starts_with("docs/")),
            "{name}: docs folder and descendants must be removed"
        );
        assert!(
            after_dir.iter().any(|e| e.path.as_str() == "hello.txt"),
            "{name}: sibling file must remain"
        );

        let del_last = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::DeleteEntries {
                targets: vec![ArchiveDeleteTarget {
                    path: SafeRelativePath::parse("hello.txt").expect("rel"),
                    is_dir: false,
                }],
            },
        );
        run_mut(&del_last).unwrap_or_else(|e| panic!("delete last file failed for {name}: {e}"));
        let after_last = list_archive(&archive, format, None);
        assert!(
            after_last.is_empty(),
            "{name}: deleting last file should leave valid empty archive, got {after_last:?}"
        );
    }
}

#[test]
fn rename_entry_file_folder_and_rejects_traversal_and_conflicts_all_formats() {
    let dir = TempDir::new().expect("temp dir");

    for (name, format) in EDITABLE_FORMATS {
        let archive = create_seed_archive(dir.path(), name, format, None);

        let rename_file = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::RenameEntry {
                old_path: SafeRelativePath::parse("hello.txt").expect("rel"),
                is_dir: false,
                new_name: "greeting.txt".to_owned(),
            },
        );
        let out_file =
            run_mut(&rename_file).unwrap_or_else(|e| panic!("rename file failed for {name}: {e}"));
        assert_eq!(out_file.focus_name.as_deref(), Some("greeting.txt"));

        let rename_dir = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::RenameEntry {
                old_path: SafeRelativePath::parse("docs").expect("rel"),
                is_dir: true,
                new_name: "manuals".to_owned(),
            },
        );
        run_mut(&rename_dir).unwrap_or_else(|e| panic!("rename dir failed for {name}: {e}"));

        let listed = list_archive(&archive, format, None);
        let paths: Vec<&str> = listed.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"greeting.txt"), "{name}: {paths:?}");
        assert!(paths.contains(&"manuals/guide.txt"), "{name}: {paths:?}");
        assert!(!paths.contains(&"hello.txt"), "{name}: {paths:?}");
        assert!(!paths.contains(&"docs/guide.txt"), "{name}: {paths:?}");

        let traversal = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::RenameEntry {
                old_path: SafeRelativePath::parse("greeting.txt").expect("rel"),
                is_dir: false,
                new_name: "../evil.txt".to_owned(),
            },
        );
        assert!(run_mut(&traversal).is_err(), "{name}: traversal must fail");

        let conflict = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::RenameEntry {
                old_path: SafeRelativePath::parse("greeting.txt").expect("rel"),
                is_dir: false,
                new_name: "MANUALS".to_owned(),
            },
        );
        assert!(
            run_mut(&conflict).is_err(),
            "{name}: case-insensitive sibling conflict must fail"
        );
    }
}

#[test]
fn create_folder_root_and_nested_and_rejects_invalid_all_formats() {
    let dir = TempDir::new().expect("temp dir");

    for (name, format) in EDITABLE_FORMATS {
        let archive = create_seed_archive(dir.path(), name, format, None);

        let root_folder = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::CreateFolder {
                parent_dir: Vec::new(),
                folder_name: "empty_root".to_owned(),
            },
        );
        let outcome = run_mut(&root_folder)
            .unwrap_or_else(|e| panic!("create root folder failed for {name}: {e}"));
        assert_eq!(outcome.focus_name.as_deref(), Some("empty_root"));

        let nested_folder = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::CreateFolder {
                parent_dir: vec!["docs".to_owned()],
                folder_name: "drafts".to_owned(),
            },
        );
        run_mut(&nested_folder)
            .unwrap_or_else(|e| panic!("create nested folder failed for {name}: {e}"));

        let listed = list_archive(&archive, format, None);
        assert!(
            listed
                .iter()
                .any(|e| e.path.as_str() == "empty_root" && e.kind == EntryKind::Directory),
            "{name}: root empty folder missing in {listed:?}"
        );
        assert!(
            listed
                .iter()
                .any(|e| e.path.as_str() == "docs/drafts" && e.kind == EntryKind::Directory),
            "{name}: nested empty folder missing in {listed:?}"
        );

        let conflict = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::CreateFolder {
                parent_dir: Vec::new(),
                folder_name: "DOCS".to_owned(),
            },
        );
        assert!(run_mut(&conflict).is_err(), "{name}: conflict must fail");

        let traversal = make_spec(
            archive.clone(),
            format,
            false,
            None,
            ArchiveMutationOp::CreateFolder {
                parent_dir: Vec::new(),
                folder_name: "../escape".to_owned(),
            },
        );
        assert!(run_mut(&traversal).is_err(), "{name}: traversal must fail");
    }
}

#[test]
fn encrypted_7z_preserves_password_and_encrypted_zip_is_rejected() {
    let dir = TempDir::new().expect("temp dir");
    let pw = "anvil-secret-7z!";
    let archive_7z = create_seed_archive(dir.path(), "vault.7z", ArchiveFormat::SevenZ, Some(pw));
    let extra = dir.path().join("note.txt");
    fs::write(&extra, b"secret note").expect("write note");

    let spec = make_spec(
        archive_7z.clone(),
        ArchiveFormat::SevenZ,
        true,
        Some(pw),
        ArchiveMutationOp::AddInputs {
            target_dir: Vec::new(),
            sources: vec![extra.clone()],
        },
    );
    let rendered = format!("{spec:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(pw));

    run_mut(&spec).expect("mutate encrypted 7z");

    let no_pw_dir = dir.path().join("no_pw");
    fs::create_dir_all(&no_pw_dir).expect("mkdir no_pw");
    let err = seven_z::extract_file(&archive_7z, &no_pw_dir, ExtractionPolicy::default())
        .expect_err("mutated encrypted 7z must still require password");
    assert!(matches!(err, AnvilZipError::PasswordRequired));

    let ok_dir = dir.path().join("with_pw");
    fs::create_dir_all(&ok_dir).expect("mkdir with_pw");
    seven_z::extract_file_with_password(
        &archive_7z,
        Some(pw),
        &ok_dir,
        ExtractionPolicy::default(),
    )
    .expect("extract mutated encrypted 7z");
    assert_eq!(
        fs::read(ok_dir.join("note.txt")).expect("read note"),
        b"secret note"
    );
    assert_eq!(
        fs::read(ok_dir.join("hello.txt")).expect("read hello"),
        b"original hello"
    );

    let archive_zip = create_seed_archive(dir.path(), "locked.zip", ArchiveFormat::Zip, None);
    let enc_zip_spec = make_spec(
        archive_zip,
        ArchiveFormat::Zip,
        true,
        Some("pw"),
        ArchiveMutationOp::AddInputs {
            target_dir: Vec::new(),
            sources: vec![extra],
        },
    );
    assert!(
        run_mut(&enc_zip_spec).is_err(),
        "encrypted zip mutation must be rejected"
    );
}

#[test]
fn cancellation_rolls_back_byte_for_byte_with_no_temp_leftovers() {
    let dir = TempDir::new().expect("temp dir");
    let work_dir = dir.path().join("work");
    fs::create_dir_all(&work_dir).expect("mkdir work");
    let archive = create_seed_archive(&work_dir, "rollback.zip", ArchiveFormat::Zip, None);
    let original_bytes = fs::read(&archive).expect("read original");

    let big = dir.path().join("big.bin");
    fs::write(&big, vec![b'Z'; 512 * 1024]).expect("write big");

    let spec = make_spec(
        archive.clone(),
        ArchiveFormat::Zip,
        false,
        None,
        ArchiveMutationOp::AddInputs {
            target_dir: Vec::new(),
            sources: vec![big],
        },
    );

    let flag = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&flag);
    let err = run_archive_mutation_job_with_extractor(
        &spec,
        &flag,
        |p| {
            if p.current_item
                .as_deref()
                .is_some_and(|s| s.starts_with("Rebuilding"))
            {
                trigger.store(true, Ordering::SeqCst);
            }
        },
        test_comment,
        test_extract,
    )
    .expect_err("cancel during rebuild must abort");
    assert!(matches!(err, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::Interrupted));

    assert_eq!(
        fs::read(&archive).expect("read after cancel"),
        original_bytes,
        "original archive must remain byte-for-byte untouched on cancel"
    );

    let leftovers: Vec<_> = fs::read_dir(&work_dir)
        .expect("read work_dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "no .tmp files may remain after rollback: {leftovers:?}"
    );
}

#[cfg(windows)]
#[test]
fn preserves_motw_zone_identifier_across_mutation() {
    let dir = TempDir::new().expect("temp dir");
    let archive = create_seed_archive(dir.path(), "downloaded.zip", ArchiveFormat::Zip, None);
    let tag = anvilzip_guard::MotwTag::internet();
    anvilzip_guard::write_motw(&archive, &tag).expect("seed motw");

    let spec = make_spec(
        archive.clone(),
        ArchiveFormat::Zip,
        false,
        None,
        ArchiveMutationOp::CreateFolder {
            parent_dir: Vec::new(),
            folder_name: "notes".to_owned(),
        },
    );
    run_mut(&spec).expect("mutate with motw");

    let after = anvilzip_guard::read_motw(&archive).expect("read motw");
    assert_eq!(
        after,
        Some(tag),
        "MoTW must be preserved after atomic commit"
    );
}
