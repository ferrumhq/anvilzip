//! The only code in AnvilZip that uses the network. HTTPS to GitHub, nothing about the user
//! in the request.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write as _};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use tracing::warn;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use super::manifest::{self, Release};

const MANIFEST_URL: &str = "https://ferrumhq.github.io/anvilzip/update.json";
const SIGNATURE_URL: &str = "https://ferrumhq.github.io/anvilzip/update.json.sig";
const MANIFEST_LIMIT: u64 = 4096;
const INSTALLER_LIMIT: u64 = 128 * 1024 * 1024;
const DIR_PREFIX: &str = "anvilzip-update-";
const STALE_AFTER: Duration = Duration::from_hours(24);

fn agent(limit: Duration) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .https_only(true)
        .tls_config(tls)
        .user_agent("AnvilZip")
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(limit))
        .build()
        .into()
}

fn fetch_small(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, String> {
    let mut response = agent.get(url).call().map_err(|err| err.to_string())?;
    response
        .body_mut()
        .with_config()
        .limit(MANIFEST_LIMIT)
        .read_to_vec()
        .map_err(|err| err.to_string())
}

/// The release to offer, or `None` when this version is the latest.
pub fn check(key: &[u8; 32], current: &str) -> Result<Option<Release>, String> {
    remove_old_downloads();
    let agent = agent(Duration::from_secs(30));
    let json = fetch_small(&agent, MANIFEST_URL)?;
    let signature = fetch_small(&agent, SIGNATURE_URL)?;
    let release = manifest::verify(&json, &signature, key)?;
    Ok(manifest::is_newer(&release.version, current).then_some(release))
}

/// Saves the installer into a new private folder and returns it only if its checksum matches.
pub fn download(release: &Release) -> Result<PathBuf, String> {
    let mut response = agent(Duration::from_mins(15))
        .get(&release.url)
        .call()
        .map_err(|err| err.to_string())?;
    let mut body = response
        .body_mut()
        .with_config()
        .limit(INSTALLER_LIMIT)
        .reader();

    // The folder is removed again on every failure below.
    let dir = tempfile::Builder::new()
        .prefix(DIR_PREFIX)
        .tempdir()
        .map_err(|err| err.to_string())?;
    let path = dir.path().join("AnvilZip-Setup-x64.exe");
    save_checked(&mut body, &path, &release.sha256)?;
    Ok(dir.keep().join("AnvilZip-Setup-x64.exe"))
}

fn save_checked(body: &mut dyn Read, path: &std::path::Path, sha256: &str) -> Result<(), String> {
    let io_text = |err: io::Error| format!("the download failed: {err}");
    let mut file = File::create_new(path).map_err(io_text)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = body.read(&mut buffer).map_err(io_text)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        file.write_all(&buffer[..read]).map_err(io_text)?;
    }
    file.sync_all().map_err(io_text)?;
    let mut found = String::with_capacity(64);
    for byte in hasher.finalize() {
        write!(found, "{byte:02x}").map_err(|err| format!("cannot format the checksum: {err}"))?;
    }
    if !found.eq_ignore_ascii_case(sha256) {
        return Err("the downloaded installer does not match its checksum".to_owned());
    }
    Ok(())
}

/// Installers stay behind while Setup runs them, so they are collected on a later check.
fn remove_old_downloads() {
    let entries = match fs::read_dir(std::env::temp_dir()) {
        Ok(entries) => entries,
        Err(err) => {
            warn!(error = %err, "cannot look for old update downloads");
            return;
        }
    };
    for entry in entries.filter_map(Result::ok) {
        if !entry.file_name().to_string_lossy().starts_with(DIR_PREFIX) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| {
                SystemTime::now()
                    .duration_since(at)
                    .is_ok_and(|age| age > STALE_AFTER)
            });
        if stale && let Err(err) = fs::remove_dir_all(entry.path()) {
            warn!(path = %entry.path().display(), error = %err, "cannot remove an old update");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::save_checked;

    #[test]
    fn a_download_that_does_not_match_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        // SHA-256 of "abc".
        let sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(save_checked(&mut &b"abc"[..], &dir.path().join("good"), sum).is_ok());
        assert!(save_checked(&mut &b"abd"[..], &dir.path().join("bad"), sum).is_err());
    }
}
