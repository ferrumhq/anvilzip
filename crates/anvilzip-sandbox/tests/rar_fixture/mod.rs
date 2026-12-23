#[path = "../../../anvilzip-formats/tests/common/rar5.rs"]
mod rar5;

pub use rar5::Rar5Builder;

pub fn build_sample_rar() -> Vec<u8> {
    let mut b = Rar5Builder::new();
    b.add_dir("docs");
    b.add_file("docs/readme.txt", b"AnvilZip sandbox test payload\n");
    b.add_file("bin/data.bin", &vec![0x5A_u8; 4096]);
    b.finish()
}

pub fn assert_broker_rar_roundtrip(broker: &anvilzip_sandbox::Broker, dir: &std::path::Path) {
    use anvilzip_guard::ExtractionPolicy;
    use anvilzip_types::{ArchiveFormat, SafeRelativePath};
    use std::fs;

    let rar_path = dir.join("sample.rar");
    fs::write(&rar_path, build_sample_rar()).unwrap();

    let policy = ExtractionPolicy::default();
    let entries = broker.list(&rar_path, ArchiveFormat::Rar, None).unwrap();
    assert!(entries.iter().any(|e| e.path.as_str() == "docs/readme.txt"));
    assert!(entries.iter().any(|e| e.path.as_str() == "bin/data.bin"));

    let out_full = dir.join("out_rar_full");
    let report = broker
        .extract(&rar_path, ArchiveFormat::Rar, &out_full, &policy, None)
        .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read(out_full.join("docs/readme.txt")).unwrap(),
        b"AnvilZip sandbox test payload\n"
    );
    assert_eq!(
        fs::read(out_full.join("bin/data.bin")).unwrap(),
        vec![0x5A_u8; 4096]
    );

    let target = SafeRelativePath::parse("docs/readme.txt").unwrap();
    let out_one = dir.join("out_rar_one");
    let bytes = broker
        .extract_one(
            &rar_path,
            ArchiveFormat::Rar,
            &target,
            &out_one,
            &policy,
            None,
        )
        .unwrap();
    assert_eq!(bytes, b"AnvilZip sandbox test payload\n".len() as u64);
    assert!(!out_one.join("bin/data.bin").exists());
}
