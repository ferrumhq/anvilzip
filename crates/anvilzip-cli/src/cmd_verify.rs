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
        let landlock_detail = mechanism_check_detail(
            status.landlock_active,
            status.landlock_detail.as_deref(),
            "Landlock LSM active",
            "Landlock LSM inactive",
        );
        checks.push(check(
            "linux.landlock",
            status.landlock_active,
            &landlock_detail,
        ));
        let seccomp_detail = mechanism_check_detail(
            status.seccomp_active,
            status.seccomp_detail.as_deref(),
            "seccomp-bpf filter active",
            "seccomp-bpf filter inactive",
        );
        checks.push(check(
            "linux.seccomp_bpf",
            status.seccomp_active,
            &seccomp_detail,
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
        println!(
            "  Landlock LSM:     {}",
            format_mechanism_line(s.landlock_active, s.landlock_detail.as_deref())
        );
        println!(
            "  seccomp-bpf:      {}",
            format_mechanism_line(s.seccomp_active, s.seccomp_detail.as_deref())
        );
    }

    println!("\nChecks:");
    for c in &report.checks {
        let tag = if c.passed { "PASS" } else { "FAIL" };
        println!("  [{tag}] {:<34} {}", c.name, c.detail);
    }
    println!("\nOverall: {}", if report.passed { "PASS" } else { "FAIL" });
}

#[cfg(any(target_os = "linux", test))]
fn mechanism_check_detail(
    active: bool,
    detail: Option<&str>,
    active_label: &str,
    inactive_label: &str,
) -> String {
    if active {
        active_label.to_owned()
    } else {
        detail.unwrap_or(inactive_label).to_owned()
    }
}

fn format_mechanism_line(active: bool, detail: Option<&str>) -> String {
    match (active, detail) {
        (true, _) => "active".to_owned(),
        (false, Some(reason)) => format!("inactive ({reason})"),
        (false, None) => "inactive".to_owned(),
    }
}

const fn yes_no(active: bool) -> &'static str {
    if active { "active" } else { "inactive" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mechanism_formatting_includes_diagnostic_detail_when_inactive() {
        assert_eq!(format_mechanism_line(true, None), "active");
        assert_eq!(format_mechanism_line(true, Some("ignored")), "active");
        assert_eq!(format_mechanism_line(false, None), "inactive");
        assert_eq!(
            format_mechanism_line(false, Some("Landlock LSM unavailable (ENOSYS)")),
            "inactive (Landlock LSM unavailable (ENOSYS))"
        );

        assert_eq!(
            mechanism_check_detail(true, None, "Landlock LSM active", "Landlock LSM inactive"),
            "Landlock LSM active"
        );
        assert_eq!(
            mechanism_check_detail(
                false,
                Some("Landlock LSM unavailable (EOPNOTSUPP)"),
                "Landlock LSM active",
                "Landlock LSM inactive"
            ),
            "Landlock LSM unavailable (EOPNOTSUPP)"
        );
        assert_eq!(
            mechanism_check_detail(false, None, "Landlock LSM active", "Landlock LSM inactive"),
            "Landlock LSM inactive"
        );
    }
}
