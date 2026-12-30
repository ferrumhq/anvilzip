//! The signed `update.json` of a release: signature, contents and version order.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

/// An installer is only ever taken from the releases of this repository.
const DOWNLOAD_PREFIX: &str = "https://github.com/ferrumhq/anvilzip/releases/download/";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Release {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

/// Checks the signature over the exact manifest bytes, then reads them.
///
/// # Errors
///
/// Returns a one-line reason if the signature, the JSON, the address or the checksum is wrong.
pub fn verify(manifest: &[u8], signature: &[u8], key: &[u8; 32]) -> Result<Release, String> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| "the update key is invalid".to_owned())?;
    let signature = Signature::from_slice(signature)
        .map_err(|_| "the update signature is malformed".to_owned())?;
    key.verify_strict(manifest, &signature)
        .map_err(|_| "the update signature does not match".to_owned())?;

    let release: Release = serde_json::from_slice(manifest)
        .map_err(|err| format!("the update manifest is unreadable: {err}"))?;
    if !release.url.starts_with(DOWNLOAD_PREFIX) {
        return Err("the update points outside the AnvilZip releases".to_owned());
    }
    if release.sha256.len() != 64 || !release.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the update checksum is malformed".to_owned());
    }
    Ok(release)
}

/// Whether `candidate` is a final release later than `current`. Pre-releases are never offered,
/// so a manifest can neither move a user back nor onto a beta.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (current_base, current_is_pre) = current
        .split_once('-')
        .map_or((current, false), |(base, _)| (base, true));
    match (triple(candidate), triple(current_base)) {
        (Some(new), Some(old)) => new > old || (current_is_pre && new == old),
        _ => false,
    }
}

fn triple(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.').map(|part| part.parse::<u64>().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(found)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn signed(json: &str) -> (Vec<u8>, [u8; 32]) {
        let secret = SigningKey::from_bytes(&[7; 32]);
        let signature = secret.sign(json.as_bytes()).to_bytes().to_vec();
        (signature, secret.verifying_key().to_bytes())
    }

    fn manifest(url: &str) -> String {
        format!(
            r#"{{"version":"9.0.0","url":"{url}","sha256":"{}"}}"#,
            "a".repeat(64)
        )
    }

    fn good_url() -> String {
        format!("{DOWNLOAD_PREFIX}v9.0.0/AnvilZip-Setup-x64.exe")
    }

    #[test]
    fn a_signed_manifest_is_read() {
        let json = manifest(&good_url());
        let (signature, key) = signed(&json);
        let release = verify(json.as_bytes(), &signature, &key).unwrap();
        assert_eq!(release.version, "9.0.0");
    }

    #[test]
    fn a_changed_manifest_or_a_foreign_key_is_refused() {
        let json = manifest(&good_url());
        let (signature, key) = signed(&json);
        let changed = json.replace("9.0.0", "9.0.1");
        assert!(verify(changed.as_bytes(), &signature, &key).is_err());
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert!(verify(json.as_bytes(), &signature, &other).is_err());
        assert!(verify(json.as_bytes(), &signature[..63], &key).is_err());
    }

    #[test]
    fn even_a_signed_manifest_cannot_point_elsewhere() {
        let json = manifest("https://example.com/AnvilZip-Setup-x64.exe");
        let (signature, key) = signed(&json);
        assert!(verify(json.as_bytes(), &signature, &key).is_err());
    }

    #[test]
    fn only_later_final_versions_are_offered() {
        assert!(is_newer("1.0.1", "1.0.0"));
        assert!(is_newer("1.10.0", "1.9.0"));
        assert!(is_newer("1.0.0", "1.0.0-rc.1"));
        for old in ["1.0.0", "0.9.9", "1.0.1-beta.1", "1.0", "1.0.0.1", "x"] {
            assert!(!is_newer(old, "1.0.0"), "{old}");
        }
    }
}
