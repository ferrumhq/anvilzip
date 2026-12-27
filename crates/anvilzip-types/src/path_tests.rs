use std::path::Path;

use crate::{ArchiveFormat, PathValidationError, SafeRelativePath};

#[test]
fn accepts_valid_relative_paths_and_normalizes_separators() {
    let p = SafeRelativePath::parse("src\\nested/file.rs").unwrap();
    assert_eq!(p.as_str(), "src/nested/file.rs");
    assert_eq!(p.file_name(), "file.rs");
    assert_eq!(p.extension(), Some("rs"));

    let dir = SafeRelativePath::parse("./docs/readme.md/").unwrap();
    assert_eq!(dir.as_str(), "docs/readme.md");

    let dotfile = SafeRelativePath::parse(".gitignore").unwrap();
    assert_eq!(dotfile.as_str(), ".gitignore");
    assert_eq!(dotfile.extension(), None);

    let spaces = SafeRelativePath::parse("Reports/Q4 2026 Summary.pdf").unwrap();
    assert_eq!(spaces.as_str(), "Reports/Q4 2026 Summary.pdf");
    assert_eq!(spaces.extension(), Some("pdf"));
}

#[test]
fn joins_safely_onto_root() {
    let p = SafeRelativePath::parse("a/b/c.txt").unwrap();
    let root = Path::new("/tmp/extract");
    let joined = p.join_onto(root);
    assert_eq!(joined, root.join("a").join("b").join("c.txt"));
}

#[test]
fn rejects_empty_and_dot_only_paths() {
    for raw in ["", ".", "./", ".\\./"] {
        assert_eq!(
            SafeRelativePath::parse(raw),
            Err(PathValidationError::Empty),
            "expected Empty for {raw:?}"
        );
    }
}

#[test]
fn rejects_absolute_unc_and_drive_prefixed_paths() {
    for raw in [
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "//server/share/file.txt",
        "\\\\server\\share\\file.txt",
        "\\\\?\\C:\\Windows\\win.ini",
        "C:\\Users\\victim\\evil.dll",
        "c:relative_drive.txt",
    ] {
        assert_eq!(
            SafeRelativePath::parse(raw),
            Err(PathValidationError::AbsoluteOrPrefixed),
            "expected AbsoluteOrPrefixed for {raw:?}"
        );
    }
}

#[test]
fn rejects_parent_traversal() {
    for raw in [
        "..",
        "../evil.exe",
        "a/b/../../../etc/cron.d/pwn",
        "a\\..\\b.txt",
    ] {
        assert_eq!(
            SafeRelativePath::parse(raw),
            Err(PathValidationError::ParentTraversal),
            "expected ParentTraversal for {raw:?}"
        );
    }
}

#[test]
fn rejects_ads_and_forbidden_chars() {
    assert_eq!(
        SafeRelativePath::parse("dir/file.txt:Zone.Identifier"),
        Err(PathValidationError::AlternateDataStream)
    );
    assert_eq!(
        SafeRelativePath::parse("dir/file.txt:evil:$DATA"),
        Err(PathValidationError::AlternateDataStream)
    );
    for bad in ["a<b", "a>b", "a\"b", "a|b", "a?b", "a*b"] {
        assert!(
            matches!(
                SafeRelativePath::parse(bad),
                Err(PathValidationError::ForbiddenCharacter { .. })
            ),
            "expected ForbiddenCharacter for {bad:?}"
        );
    }
}

#[test]
fn rejects_control_characters_including_nul() {
    assert_eq!(
        SafeRelativePath::parse("safe.txt\0.exe"),
        Err(PathValidationError::ControlCharacter { code_point: 0 })
    );
    assert_eq!(
        SafeRelativePath::parse("line\nbreak.txt"),
        Err(PathValidationError::ControlCharacter { code_point: 0x0A })
    );
}

#[test]
fn rejects_reserved_windows_device_names() {
    for raw in [
        "CON",
        "con.txt",
        "dir/PRN.log",
        "AUX",
        "nul.tar.gz",
        "COM1",
        "com9.exe",
        "LPT1.txt",
        "COM\u{00B2}",
        "LPT\u{00B3}.doc",
        "CON   .txt",
        "CONIN$",
        "conout$",
        "CONIN$.txt",
    ] {
        assert!(
            matches!(
                SafeRelativePath::parse(raw),
                Err(PathValidationError::ReservedWindowsName { .. })
            ),
            "expected ReservedWindowsName for {raw:?}"
        );
    }
    // Non-reserved similar names remain valid.
    assert!(SafeRelativePath::parse("console.txt").is_ok());
    assert!(SafeRelativePath::parse("COM10.txt").is_ok());
    assert!(SafeRelativePath::parse("COM0.txt").is_ok());
}

#[test]
fn rejects_trailing_dot_or_space() {
    for raw in ["evil.exe.", "dir./file.txt", "script.bat ", "folder /a.txt"] {
        assert!(
            matches!(
                SafeRelativePath::parse(raw),
                Err(PathValidationError::TrailingDotOrSpace { .. })
            ),
            "expected TrailingDotOrSpace for {raw:?}"
        );
    }
}

#[test]
fn rejects_unicode_extension_spoofing_vectors() {
    // RLO (U+202E) extension reversal, ideographic space (U+3000) padding (CVE-2026-130067),
    // NBSP (U+00A0), zero-width space (U+200B), bidi isolate (U+2066), and letters or
    // symbols that render as blank space.
    for (raw, expected_cp) in [
        ("invoice_\u{202E}fdp.exe", 0x202E),
        ("report.pdf\u{3000}\u{3000}.hta", 0x3000),
        ("photo.jpg\u{00A0}.scr", 0x00A0),
        ("doc\u{200B}.cmd", 0x200B),
        ("file\u{2066}.bat", 0x2066),
        ("invoice.pdf\u{115F}\u{115F}.exe", 0x115F),
        ("invoice.pdf\u{1160}\u{1160}.exe", 0x1160),
        ("invoice.pdf\u{180E}\u{180E}.exe", 0x180E),
        ("invoice.pdf\u{2800}\u{2800}.exe", 0x2800),
        ("invoice.pdf\u{3164}\u{3164}.exe", 0x3164),
        ("invoice.pdf\u{FFA0}\u{FFA0}.exe", 0xFFA0),
    ] {
        assert_eq!(
            SafeRelativePath::parse(raw),
            Err(PathValidationError::UnicodeSpoofing {
                code_point: expected_cp
            }),
            "expected UnicodeSpoofing for {raw:?}"
        );
    }
}

#[test]
fn accepts_emoji_hangul_and_console_like_names() {
    for raw in ["\u{2764}\u{FE0F}.png", "한글.txt", "CONIN.txt"] {
        assert!(
            SafeRelativePath::parse(raw).is_ok(),
            "expected {raw:?} to be accepted"
        );
    }
}

#[test]
fn rejects_excessive_ascii_whitespace_padding() {
    assert!(matches!(
        SafeRelativePath::parse("invoice.pdf        .hta"),
        Err(PathValidationError::SuspiciousWhitespacePadding { .. })
    ));
}

#[test]
fn enforces_length_and_depth_limits() {
    let too_long = "a".repeat(super::MAX_PATH_BYTES + 1);
    assert!(matches!(
        SafeRelativePath::parse(&too_long),
        Err(PathValidationError::TooLong { .. })
    ));

    let too_deep = vec!["a"; super::MAX_PATH_DEPTH + 1].join("/");
    assert!(matches!(
        SafeRelativePath::parse(&too_deep),
        Err(PathValidationError::TooDeep { .. })
    ));
}

#[test]
fn detects_archive_formats_from_paths() {
    assert_eq!(
        ArchiveFormat::from_path(Path::new("backup.TAR.ZST")),
        Some(ArchiveFormat::TarZst)
    );
    assert_eq!(
        ArchiveFormat::from_path(Path::new("pkg.tzst")),
        Some(ArchiveFormat::TarZst)
    );
    assert_eq!(
        ArchiveFormat::from_path(Path::new("archive.zip")),
        Some(ArchiveFormat::Zip)
    );
    assert_eq!(
        ArchiveFormat::from_path(Path::new("assets.7z")),
        Some(ArchiveFormat::SevenZ)
    );
    assert_eq!(
        ArchiveFormat::from_path(Path::new("legacy.rar")),
        Some(ArchiveFormat::Rar)
    );
    assert_eq!(ArchiveFormat::from_path(Path::new("notes.txt")), None);
    assert!(ArchiveFormat::Zip.supports_creation());
    assert!(ArchiveFormat::SevenZ.supports_creation());
    assert!(ArchiveFormat::TarZst.supports_creation());
    assert!(!ArchiveFormat::Rar.supports_creation());
}
