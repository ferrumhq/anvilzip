use std::fs;

use anvilzip_sandbox::{Broker, SandboxConfig, SandboxSelfTestReport, SandboxStatus};
use anvilzip_types::Result;
use tempfile::TempDir;

#[derive(Debug, Clone)]
pub struct SecurityCheckRow {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SecurityVerifyReport {
    pub passed: bool,
    pub status: SandboxStatus,
    pub checks: Vec<SecurityCheckRow>,
}

#[must_use]
pub const fn platform_sandbox_summary() -> &'static str {
    #[cfg(windows)]
    {
        "AppContainer + JobObject + Low Integrity"
    }
    #[cfg(target_os = "linux")]
    {
        "Landlock LSM + seccomp-bpf"
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "OS sandbox (platform-dependent)"
    }
}

pub fn run_security_self_test() -> Result<SecurityVerifyReport> {
    let temp = TempDir::new()?;
    let forbidden = temp.path().join("forbidden-secret.txt");
    fs::write(&forbidden, b"anvilzip-verify-security-sentinel")?;
    let allowed_dir = temp.path().join("allowed-extract");
    fs::create_dir_all(&allowed_dir)?;

    let broker = Broker::new(SandboxConfig::default());
    let locked = broker.self_test(Some(&forbidden))?;
    let extract = broker.self_test_extract_isolation(&allowed_dir, &forbidden)?;
    let checks = evaluate_checks(&locked, &extract);
    let passed = checks.iter().all(|c| c.passed);

    Ok(SecurityVerifyReport {
        passed,
        status: locked.status,
        checks,
    })
}

fn evaluate_checks(
    locked: &SandboxSelfTestReport,
    extract: &SandboxSelfTestReport,
) -> Vec<SecurityCheckRow> {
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
            "windows.low_integrity",
            status.low_integrity_active,
            "Low integrity level active",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let landlock_detail = if status.landlock_active {
            "Landlock LSM active"
        } else {
            status
                .landlock_detail
                .as_deref()
                .unwrap_or("Landlock LSM inactive")
        };
        checks.push(check(
            "linux.landlock",
            status.landlock_active,
            landlock_detail,
        ));
        let seccomp_detail = if status.seccomp_active {
            "seccomp-bpf filter active"
        } else {
            status
                .seccomp_detail
                .as_deref()
                .unwrap_or("seccomp-bpf filter inactive")
        };
        checks.push(check(
            "linux.seccomp_bpf",
            status.seccomp_active,
            seccomp_detail,
        ));
    }

    checks.push(check(
        "locked.child_process_blocked",
        locked.child_process_blocked,
        "Child process spawning blocked",
    ));
    checks.push(check(
        "locked.network_socket_blocked",
        locked.network_socket_blocked,
        "Network sockets blocked",
    ));
    checks.push(check(
        "locked.forbidden_read_blocked",
        locked.forbidden_read_blocked == Some(true),
        "Host file read blocked in locked worker",
    ));
    checks.push(check(
        "extract.allowed_write_succeeded",
        extract.allowed_write_succeeded == Some(true),
        "Writes inside designated output directory permitted",
    ));
    checks.push(check(
        "extract.forbidden_read_blocked",
        extract.forbidden_read_blocked == Some(true),
        "Reads outside output directory blocked during extraction",
    ));
    checks.push(check(
        "extract.child_process_blocked",
        extract.child_process_blocked,
        "Child process spawning blocked during extraction",
    ));
    checks.push(check(
        "extract.network_socket_blocked",
        extract.network_socket_blocked,
        "Network sockets blocked during extraction",
    ));
    checks
}

fn check(name: &'static str, passed: bool, detail: &str) -> SecurityCheckRow {
    SecurityCheckRow {
        name,
        passed,
        detail: detail.to_owned(),
    }
}
