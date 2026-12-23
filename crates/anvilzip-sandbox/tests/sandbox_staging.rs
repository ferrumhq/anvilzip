#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use anvilzip_formats::zip::{ZipPackOptions, pack_directory as pack_zip};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{ArchiveFormat, SafeRelativePath};
use tempfile::TempDir;

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
}

fn has_staging_leftover(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".anvilzip-staging-")
    })
}

#[cfg(windows)]
fn read_dacl_ace_count(path: &Path) -> u32 {
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
        GetAclInformation, PSECURITY_DESCRIPTOR,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut dacl, mut sd): (*mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
    // SAFETY: `wide` is NUL-terminated; `sd` is freed via `LocalFree` below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    assert_eq!(rc, ERROR_SUCCESS);
    // SAFETY: `ACL_SIZE_INFORMATION` is a POD struct populated by `GetAclInformation`.
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    let size = u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap();
    // SAFETY: `dacl` stays valid until `LocalFree(sd)` below.
    let ok = unsafe { GetAclInformation(dacl, (&raw mut info).cast(), size, AclSizeInformation) };
    // SAFETY: `sd` was allocated by `GetNamedSecurityInfoW`.
    unsafe {
        LocalFree(sd);
    }
    assert_ne!(ok, 0);
    info.AceCount
}

#[test]
fn staging_subdir_worker_cannot_read_existing_files_in_parent_dest_root() {
    let dir = TempDir::new().unwrap();
    let dest_root = dir.path().join("downloads");
    let staging = dest_root.join(".anvilzip-staging-probe");
    fs::create_dir_all(&staging).unwrap();
    let existing_file = dest_root.join("private_existing.txt");
    fs::write(&existing_file, b"must-not-be-readable-from-staging-worker").unwrap();

    let report = test_broker()
        .self_test_extract_isolation(&staging, &existing_file)
        .unwrap();
    assert_eq!(report.allowed_write_succeeded, Some(true), "{report:?}");
    assert_eq!(
        report.forbidden_read_blocked,
        Some(true),
        "worker granted only a staging subdir must not read existing files in parent dest_root: {report:?}"
    );
}

#[test]
fn broker_extract_here_into_non_empty_dest_preserves_existing_files_motw_and_cleans_staging() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("shared")).unwrap();
    fs::write(src.join("shared/replace_me.txt"), b"updated-from-archive").unwrap();
    fs::write(src.join("shared/added.txt"), b"fresh-from-archive").unwrap();

    let archive = dir.path().join("payload.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", archive.display());
        fs::write(&ads_path, b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    }

    let dest_root = dir.path().join("downloads");
    fs::create_dir_all(dest_root.join("shared")).unwrap();
    let untouched = dest_root.join("untouched.txt");
    let existing_replace = dest_root.join("shared/replace_me.txt");
    fs::write(&untouched, b"existing-unrelated-user-file").unwrap();
    fs::write(&existing_replace, b"old-file-contents").unwrap();

    #[cfg(windows)]
    let (dest_aces_before, untouched_aces_before) = (
        read_dacl_ace_count(&dest_root),
        read_dacl_ace_count(&untouched),
    );

    let report = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &dest_root,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read(&untouched).unwrap(),
        b"existing-unrelated-user-file"
    );
    assert_eq!(
        fs::read(&existing_replace).unwrap(),
        b"updated-from-archive"
    );
    assert_eq!(
        fs::read(dest_root.join("shared/added.txt")).unwrap(),
        b"fresh-from-archive"
    );
    assert!(
        !has_staging_leftover(&dest_root),
        "staging directory must be removed after successful extract"
    );

    #[cfg(windows)]
    {
        assert_eq!(read_dacl_ace_count(&dest_root), dest_aces_before);
        assert_eq!(read_dacl_ace_count(&untouched), untouched_aces_before);
        assert!(
            anvilzip_guard::read_motw(&existing_replace)
                .unwrap()
                .is_some(),
            "MoTW must be preserved after moving overwritten file from staging"
        );
        assert!(
            anvilzip_guard::read_motw(&dest_root.join("shared/added.txt"))
                .unwrap()
                .is_some(),
            "MoTW must be preserved after moving new file from staging"
        );
        assert!(
            anvilzip_guard::read_motw(&untouched).unwrap().is_none(),
            "pre-existing unrelated file must not gain MoTW"
        );
    }

    // Verify extract_one also overwrites safely through staging with zero leftovers.
    fs::write(&existing_replace, b"reset-before-extract-one").unwrap();
    let target = SafeRelativePath::parse("shared/replace_me.txt").unwrap();
    let written = test_broker()
        .extract_one(
            &archive,
            ArchiveFormat::Zip,
            &target,
            &dest_root,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap();
    assert_eq!(written, b"updated-from-archive".len() as u64);
    assert_eq!(
        fs::read(&existing_replace).unwrap(),
        b"updated-from-archive"
    );
    assert!(!has_staging_leftover(&dest_root));
}

#[test]
fn broker_extract_failure_cleans_up_staging_dir_completely() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("bomb_src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("big.bin"), vec![0u8; 512 * 1024]).unwrap();

    let bomb_zip = dir.path().join("bomb.zip");
    pack_zip(&src, &bomb_zip, &ZipPackOptions::default()).unwrap();

    let dest_root = dir.path().join("dest");
    fs::create_dir_all(&dest_root).unwrap();
    let untouched = dest_root.join("keep.txt");
    fs::write(&untouched, b"must-remain-untouched").unwrap();

    let strict_policy = ExtractionPolicy {
        max_total_bytes: 4096,
        ..ExtractionPolicy::default()
    };
    let err = test_broker()
        .extract(
            &bomb_zip,
            ArchiveFormat::Zip,
            &dest_root,
            &strict_policy,
            None,
        )
        .unwrap_err();
    assert!(
        !has_staging_leftover(&dest_root),
        "staging directory must be removed after failed extract ({err:?})"
    );
    assert_eq!(fs::read(&untouched).unwrap(), b"must-remain-untouched");
    assert!(!dest_root.join("big.bin").exists());
}
