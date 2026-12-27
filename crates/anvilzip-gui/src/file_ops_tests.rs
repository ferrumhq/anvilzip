use tempfile::TempDir;

use super::*;

#[test]
fn rename_selection_highlights_stem_only_for_files() {
    assert_eq!(rename_selection_chars("report.pdf", false), 6);
    assert_eq!(rename_selection_chars("archive.tar.gz", false), 11);
    assert_eq!(rename_selection_chars(".gitignore", false), 10);
    assert_eq!(rename_selection_chars("v1.0.folder", true), 11);
}

#[test]
fn local_create_rename_and_paste_roundtrip() {
    let tmp = TempDir::new().expect("temp dir");
    let dir = create_local_folder(tmp.path(), "Docs").expect("create folder");
    assert!(dir.is_dir());

    let renamed = rename_local_item(&dir, "ArchiveDocs").expect("rename folder");
    assert!(renamed.is_dir());
    assert!(!dir.exists());

    let file = tmp.path().join("note.txt");
    fs::write(&file, b"hello").expect("write");
    let pasted = paste_local_items(&[file], tmp.path()).expect("paste");
    assert_eq!(pasted.len(), 1);
    assert_eq!(
        pasted[0].file_name().and_then(|n| n.to_str()),
        Some("note - Copy.txt")
    );
}

#[test]
fn validate_single_name_rejects_unsafe_names_cross_platform() {
    let rejected = [
        "",
        "   ",
        ".",
        "..",
        "/",
        "\\",
        "dir/file.txt",
        "dir\\file.txt",
        "CON",
        "con",
        "NUL.txt",
        "COM1",
        "LPT9",
        "a:b",
        "C:foo",
        "invoice\u{202E}exe.pdf",
        "bad\0name",
        "bad\x07name",
        "bad\nname",
        "trailing.",
        "trailing. ",
        "bad<name>",
        "bad|name",
    ];
    for bad in rejected {
        assert!(
            validate_single_name(bad).is_err(),
            "expected `{bad:?}` to be rejected"
        );
    }
}

#[test]
fn validate_single_name_accepts_valid_names() {
    assert_eq!(validate_single_name("report.pdf"), Ok("report.pdf"));
    assert_eq!(validate_single_name("  Docs  "), Ok("Docs"));
    assert_eq!(validate_single_name(".gitignore"), Ok(".gitignore"));
    assert_eq!(validate_single_name("archive.tar.gz"), Ok("archive.tar.gz"));
    assert_eq!(
        validate_single_name("My Folder (2026)"),
        Ok("My Folder (2026)")
    );
}

#[test]
fn move_local_items_moves_files_and_folders_and_generates_unique_names() {
    let tmp = TempDir::new().expect("temp dir");
    let dest = create_local_folder(tmp.path(), "Target").expect("dest");
    let file = tmp.path().join("note.txt");
    fs::write(&file, b"v2").expect("write");
    let existing = dest.join("note.txt");
    fs::write(&existing, b"v1").expect("write existing");

    let sub = create_local_folder(tmp.path(), "Sub").expect("sub");
    fs::write(sub.join("inside.txt"), b"ok").expect("write inside");

    let moved = move_local_items(&[file.clone(), sub.clone()], &dest).expect("move");
    assert_eq!(moved.len(), 2);
    assert!(!file.exists());
    assert!(!sub.exists());
    assert_eq!(fs::read(&existing).expect("read v1"), b"v1");
    assert_eq!(
        moved[0].file_name().and_then(|n| n.to_str()),
        Some("note - Copy.txt")
    );
    assert_eq!(fs::read(&moved[0]).expect("read v2"), b"v2");
    assert!(dest.join("Sub").join("inside.txt").is_file());
}

#[test]
fn move_local_items_skips_noop_and_blocks_self_or_descendant_cycles() {
    let tmp = TempDir::new().expect("temp dir");
    let file = tmp.path().join("stay.txt");
    fs::write(&file, b"stay").expect("write");

    let noop = move_local_items(std::slice::from_ref(&file), tmp.path()).expect("noop");
    assert_eq!(noop, Vec::<PathBuf>::new());
    assert!(file.is_file());

    let parent = create_local_folder(tmp.path(), "Parent").expect("parent");
    let child = create_local_folder(&parent, "Child").expect("child");
    assert!(move_local_items(std::slice::from_ref(&parent), &parent).is_err());
    assert!(move_local_items(std::slice::from_ref(&parent), &child).is_err());
    assert!(parent.is_dir());
}

#[test]
fn unique_archive_output_path_sanitizes_and_increments_without_overwriting() {
    let tmp = TempDir::new().expect("temp dir");
    let first = unique_archive_output_path(tmp.path(), "report", "zip").expect("first");
    assert_eq!(first, tmp.path().join("report.zip"));
    fs::write(&first, b"existing").expect("write first");

    let second = unique_archive_output_path(tmp.path(), "report", "zip").expect("second");
    assert_eq!(second, tmp.path().join("report (2).zip"));
    fs::write(&second, b"existing2").expect("write second");

    let third = unique_archive_output_path(tmp.path(), "report", "zip").expect("third");
    assert_eq!(third, tmp.path().join("report (3).zip"));

    for unsafe_stem in [
        "",
        "   ",
        "...",
        "CON",
        "NUL",
        "a/b",
        "a\\b",
        "foo:bar",
        "bad\u{202E}exe",
    ] {
        let safe =
            unique_archive_output_path(tmp.path(), unsafe_stem, "zip").expect("fallback stem");
        assert_eq!(
            safe,
            tmp.path().join("archive.zip"),
            "expected fallback for `{unsafe_stem:?}`"
        );
    }
    assert!(unique_archive_output_path(tmp.path(), "ok", "").is_err());
}

#[test]
fn suggest_quick_zip_destination_handles_single_file_dir_and_multi_inputs() {
    let tmp = TempDir::new().expect("temp dir");
    let work = create_local_folder(tmp.path(), "Downloads").expect("work dir");
    let file = work.join("backup.tar.gz");
    fs::write(&file, b"data").expect("write file");
    let second = work.join("notes.txt");
    fs::write(&second, b"notes").expect("write notes");
    let folder = create_local_folder(&work, "Project").expect("project dir");

    let (parent, out, include_root) =
        suggest_quick_zip_destination(std::slice::from_ref(&file)).expect("single file");
    assert_eq!(parent, work);
    assert_eq!(out, work.join("backup.zip"));
    assert!(!include_root);

    let (parent, out, include_root) =
        suggest_quick_zip_destination(std::slice::from_ref(&folder)).expect("single dir");
    assert_eq!(parent, work);
    assert_eq!(out, work.join("Project.zip"));
    assert!(include_root);

    let (parent, out, include_root) =
        suggest_quick_zip_destination(&[file, second]).expect("multi inputs");
    assert_eq!(parent, work);
    assert_eq!(out, work.join("Downloads.zip"));
    assert!(!include_root);

    assert!(suggest_quick_zip_destination(&[]).is_err());
}

fn make_dir_link(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .expect("run mklink");
        assert!(status.success(), "mklink /J failed");
    }
}

#[test]
fn cross_volume_move_keeps_source_when_an_entry_cannot_be_copied() {
    let tmp = TempDir::new().expect("temp dir");
    let outside = create_local_folder(tmp.path(), "Outside").expect("outside");
    fs::write(outside.join("shared.txt"), b"shared").expect("write shared");
    let source = create_local_folder(tmp.path(), "Source").expect("source");
    fs::write(source.join("keep.txt"), b"keep").expect("write keep");
    let nested = create_local_folder(&source, "Nested").expect("nested");
    let link = nested.join("link");
    make_dir_link(&link, &outside);
    let target = tmp.path().join("Moved");

    let err = copy_then_remove(&source, &target, true).expect_err("link must block the move");

    assert!(err.contains(&link.display().to_string()), "{err}");
    assert_eq!(fs::read(source.join("keep.txt")).expect("keep"), b"keep");
    assert!(fs::symlink_metadata(&link).is_ok());
    assert!(outside.join("shared.txt").is_file());
    assert!(fs::symlink_metadata(&target).is_err());
}

#[test]
fn case_only_rename_of_a_single_file_succeeds() {
    let tmp = TempDir::new().expect("temp dir");
    let source = tmp.path().join("a.txt");
    fs::write(&source, b"lower").expect("write");

    let renamed = rename_local_item(&source, "A.txt").expect("case-only rename");

    assert_eq!(fs::read(&renamed).expect("read"), b"lower");
    let names: Vec<_> = fs::read_dir(tmp.path())
        .expect("read dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(names, ["A.txt"]);
}

#[cfg(target_os = "linux")]
#[test]
fn case_only_rename_never_overwrites_another_file() {
    let tmp = TempDir::new().expect("temp dir");
    let lower = tmp.path().join("a.txt");
    let upper = tmp.path().join("A.txt");
    fs::write(&lower, b"lower").expect("write lower");
    fs::write(&upper, b"upper").expect("write upper");

    assert!(rename_local_item(&lower, "A.txt").is_err());

    assert_eq!(fs::read(&lower).expect("read lower"), b"lower");
    assert_eq!(fs::read(&upper).expect("read upper"), b"upper");
}

#[test]
fn unique_destination_path_fails_once_every_name_is_taken() {
    let tmp = TempDir::new().expect("temp dir");
    let taken = ["a.txt", "a - Copy.txt", "a - Copy (2).txt"];
    for name in taken {
        fs::write(tmp.path().join(name), name).expect("write");
    }

    assert!(unique_destination_within(tmp.path(), "a.txt", 2).is_err());

    for name in taken {
        assert_eq!(
            fs::read_to_string(tmp.path().join(name)).expect("read"),
            name
        );
    }
}
