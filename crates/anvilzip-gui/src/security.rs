use std::fs;
use std::path::Path;

use anvilzip_guard::read_motw;
use anvilzip_sandbox::{Broker, SandboxConfig, SandboxSelfTestReport, SandboxStatus};
use anvilzip_types::Result;
use tempfile::TempDir;
use tracing::warn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MotwSummary {
    Present { zone_label: String },
    Absent,
    Unsupported,
}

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
        "AppContainer + JobObject + Restricted Token + Low Integrity"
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

#[must_use]
pub fn inspect_motw(path: &Path) -> MotwSummary {
    if !cfg!(windows) {
        return MotwSummary::Unsupported;
    }
    match read_motw(path) {
        Ok(Some(tag)) => {
            let zone_label = parse_zone_label(tag.as_str().trim());
            MotwSummary::Present { zone_label }
        }
        Ok(None) => MotwSummary::Absent,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to inspect Mark-of-the-Web");
            MotwSummary::Absent
        }
    }
}

fn parse_zone_label(raw: &str) -> String {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case("ZoneId")
        {
            return match val.trim() {
                "0" => "Local machine (ZoneId=0)".to_owned(),
                "1" => "Local intranet (ZoneId=1)".to_owned(),
                "2" => "Trusted sites (ZoneId=2)".to_owned(),
                "3" => "Internet (ZoneId=3)".to_owned(),
                "4" => "Restricted sites (ZoneId=4)".to_owned(),
                other => format!("ZoneId={other}"),
            };
        }
    }
    "Zone.Identifier present".to_owned()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_zone_identifier_labels() {
        assert_eq!(
            parse_zone_label("[ZoneTransfer]\r\nZoneId=3\r\n"),
            "Internet (ZoneId=3)"
        );
        assert_eq!(
            parse_zone_label("[ZoneTransfer]\nZoneId=1"),
            "Local intranet (ZoneId=1)"
        );
        assert_eq!(
            parse_zone_label("[ZoneTransfer]\nReferrerUrl=https://example.com"),
            "Zone.Identifier present"
        );
    }
}
