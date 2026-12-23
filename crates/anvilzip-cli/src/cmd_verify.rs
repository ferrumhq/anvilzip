use std::fs;
use std::io;
use std::process::ExitCode;

use anvilzip_sandbox::{Broker, SandboxConfig, SandboxSelfTestReport, SandboxStatus};
use anvilzip_types::{AnvilZipError, Result};
use serde::Serialize;
use tempfile::TempDir;

use crate::cli::VerifySecurityArgs;

#[derive(Debug, Serialize)]
struct SecurityCheck {
    name: &'static str,
    passed: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct VerifySecurityReport {
    passed: bool,
    status: SandboxStatus,
    locked_self_test: SandboxSelfTestReport,
    extract_isolation_test: SandboxSelfTestReport,
    checks: Vec<SecurityCheck>,
}

pub fn run(args: &VerifySecurityArgs) -> Result<ExitCode> {
    let temp = TempDir::new()?;
    let forbidden = temp.path().join("forbidden-secret.txt");
    fs::write(&forbidden, b"anvilzip-verify-security-sentinel")?;
    let allowed_dir = temp.path().join("allowed-extract");
    fs::create_dir_all(&allowed_dir)?;

    let broker = Broker::new(SandboxConfig::default());
    let locked = broker.self_test(Some(&forbidden))?;
    let extract = broker.self_test_extract_isolation(&allowed_dir, &forbidden)?;

    let checks = evaluate_checks(&locked, &extract);
    let all_passed = checks.iter().all(|c| c.passed);

    let report = VerifySecurityReport {
        passed: all_passed,
        status: locked.status.clone(),
        locked_self_test: locked,
        extract_isolation_test: extract,
        checks,
    };

    if args.json {
        let json = serde_json::to_string_pretty(&report).map_err(|err| {
            AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("JSON serialize error: {err}"),
            ))
        })?;
        println!("{json}");
    } else {
        print_report(&report);
    }

    Ok(if all_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn evaluate_checks(
    locked: &SandboxSelfTestReport,
    extract: &SandboxSelfTestReport,
) -> Vec<SecurityCheck> {
    let mut checks = Vec::new();
    let status = &locked.status;

    #[cfg(windows)]
    {
        checks.push(check(
            "windows.job_object",
            status.job_object_active,
            "JobObject limits active",
        ));
        checks.push(check(
            "windows.app_container",
            status.app_container_active,
            "AppContainer isolation active",
        ));
        checks.push(check(
            "windows.restricted_token",
            status.restricted_token_active,
            "Restricted token active",
        ));
        checks.push(check(
            "windows.low_integrity",
            status.low_integrity_active,
            "Low integrity level active",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        checks.push(check(
            "linux.landlock",
            status.landlock_active,
            "Landlock LSM active",
        ));
        checks.push(check(
            "linux.seccomp_bpf",
            status.seccomp_active,
            "seccomp-bpf filter active",
        ));
    }

    checks.push(check(
        "locked.child_process_blocked",
        locked.child_process_blocked,
        "child process spawning blocked",
    ));
    checks.push(check(
        "locked.network_socket_blocked",
        locked.network_socket_blocked,
        "network sockets blocked",
    ));
    checks.push(check(
        "locked.forbidden_read_blocked",
        locked.forbidden_read_blocked == Some(true),
        "host file read blocked in locked worker",
    ));
    checks.push(check(
        "extract.allowed_write_succeeded",
        extract.allowed_write_succeeded == Some(true),
        "writes inside designated output directory permitted",
    ));
    checks.push(check(
        "extract.forbidden_read_blocked",
        extract.forbidden_read_blocked == Some(true),
        "reads outside output directory blocked during extraction",
    ));
    checks.push(check(
        "extract.child_process_blocked",
        extract.child_process_blocked,
        "child process spawning blocked during extraction",
    ));
    checks.push(check(
        "extract.network_socket_blocked",
        extract.network_socket_blocked,
        "network sockets blocked during extraction",
    ));

    checks
}

fn check(name: &'static str, passed: bool, detail: &str) -> SecurityCheck {
    SecurityCheck {
        name,
        passed,
        detail: detail.to_owned(),
    }
}

fn print_report(report: &VerifySecurityReport) {
    let s = &report.status;
    println!("AnvilZip Sandbox Security Verification");
    println!("Platform: {}", s.platform);
    println!("Active OS mechanisms:");
    if s.platform == "windows" {
        println!("  JobObject:        {}", yes_no(s.job_object_active));
        println!("  AppContainer:     {}", yes_no(s.app_container_active));
        println!("  Restricted Token: {}", yes_no(s.restricted_token_active));
        println!("  Low Integrity:    {}", yes_no(s.low_integrity_active));
    } else if s.platform == "linux" {
        println!("  Landlock LSM:     {}", yes_no(s.landlock_active));
        println!("  seccomp-bpf:      {}", yes_no(s.seccomp_active));
    }

    println!("\nChecks:");
    for c in &report.checks {
        let tag = if c.passed { "PASS" } else { "FAIL" };
        println!("  [{tag}] {:<34} {}", c.name, c.detail);
    }
    println!("\nOverall: {}", if report.passed { "PASS" } else { "FAIL" });
}

const fn yes_no(active: bool) -> &'static str {
    if active { "active" } else { "inactive" }
}
