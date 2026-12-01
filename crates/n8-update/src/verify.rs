//! The signature check, copied from `tauri-plugin-updater` 2.14.1
//! (`verify_signature`, `verify_signed_version`, `signed_version` and
//! `base64_to_string`, `updater.rs:1893`-`:1990`) and from Scribe's bundle
//! bridge spike, which reimplements it line for line
//! (`spikes/bundle-bridge/verify/src/main.rs` in n8watkins/scribe).
//!
//! The order matters: the trusted comment, which carries the signed version,
//! is read only after the global signature (which covers it) has been
//! verified.

use base64::Engine;
use minisign_verify::{PublicKey, Signature};
use semver::Version;

use crate::{Error, Release};

/// Whether the update must have been signed for a version
/// (`tauri signer sign --app-version <v>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedVersion {
    /// The signature must carry a version, and it must be the announced one.
    /// This is the plugin's `requireSignedVersion: true`, and what refuses an
    /// older signed setup offered as a newer version.
    Required,
    /// A signed version, when present, must match; a signature without one
    /// passes. This is the plugin's default. Migration only: it lets an
    /// older signed setup pass as a newer version, so an app uses it at most
    /// while its published releases are still signed without a version. N8
    /// Tray (Traybay) must sign its releases with `--app-version` before it
    /// switches to this crate, and then use `Required`.
    IfPresent,
}

/// What a successful check proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The minisign trusted comment, such as
    /// `timestamp:1796084487\tfile:App_1.0.0_x64-setup.exe\tversion:1.0.0`.
    pub trusted_comment: String,
    /// The version the file was signed for, when the signature names one.
    pub signed_version: Option<String>,
    /// The file name it was signed under (`file:`), when the signature names
    /// one.
    pub signed_file: Option<String>,
}

fn base64_to_string(base64_string: &str) -> Result<String, Error> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(base64_string)
        .map_err(|error| Error::InvalidSignatureFormat(format!("base64: {error}")))?;
    String::from_utf8(decoded)
        .map_err(|_| Error::InvalidSignatureFormat("not UTF-8 after base64".into()))
}

fn signed_version(trusted_comment: &str) -> Option<&str> {
    trusted_comment
        .split('\t')
        .find_map(|field| field.strip_prefix("version:"))
}

fn verify_signed_version(
    trusted_comment: &str,
    announced: &str,
    policy: SignedVersion,
) -> Result<(), Error> {
    let Some(signed) = signed_version(trusted_comment) else {
        return match policy {
            SignedVersion::Required => Err(Error::MissingSignedVersion),
            SignedVersion::IfPresent => Ok(()),
        };
    };
    let matches = match (
        Version::parse(signed.trim_start_matches('v')),
        Version::parse(announced.trim_start_matches('v')),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => signed == announced,
    };
    if matches {
        Ok(())
    } else {
        Err(Error::SignedVersionMismatch {
            signed: signed.to_string(),
            announced: announced.to_string(),
        })
    }
}

/// Checks `data` against `signature` (the `.sig` file's content, base64) and
/// `public_key` (base64, as in Tauri's `plugins.updater.pubkey`), then the
/// version it was signed for against `announced`.
pub fn verify(
    data: &[u8],
    signature: &str,
    public_key: &str,
    announced: &str,
    policy: SignedVersion,
) -> Result<Verified, Error> {
    let public_key = PublicKey::decode(&base64_to_string(public_key)?)
        .map_err(|error| Error::InvalidSignatureFormat(format!("public key: {error}")))?;
    let signature = Signature::decode(&base64_to_string(signature)?)
        .map_err(|error| Error::InvalidSignatureFormat(format!("signature: {error}")))?;

    public_key
        .verify(data, &signature, true)
        .map_err(|error| Error::BadSignature(error.to_string()))?;

    // Only now is the trusted comment authentic.
    let trusted_comment = signature.trusted_comment();
    verify_signed_version(trusted_comment, announced, policy)?;
    Ok(Verified {
        trusted_comment: trusted_comment.to_string(),
        signed_version: signed_version(trusted_comment).map(str::to_string),
        signed_file: trusted_comment
            .split('\t')
            .find_map(|field| field.strip_prefix("file:"))
            .map(str::to_string),
    })
}

/// [`verify`] for a [`Release`]: its signature and announced version.
pub(crate) fn verify_release(
    data: &[u8],
    release: &Release,
    public_key: &str,
    policy: SignedVersion,
) -> Result<Verified, Error> {
    verify(
        data,
        &release.signature,
        public_key,
        &release.version.to_string(),
        policy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys made with `tauri signer generate` (tauri-cli 2.12.4) for
    // these tests only; the private halves were never kept.
    const PAYLOAD: &[u8] = include_bytes!("../tests/fixtures/payload.exe");
    const TEST_KEY: &str = include_str!("../tests/fixtures/test.pub");
    const OTHER_KEY: &str = include_str!("../tests/fixtures/other.pub");
    // `tauri signer sign` as release.yml ran it before 2026-11-30: no version.
    const UNBOUND: &str = include_str!("../tests/fixtures/unbound.exe.sig");
    // `tauri signer sign --app-version 0.99.0`.
    const BOUND: &str = include_str!("../tests/fixtures/bound.exe.sig");
    // The same, by the other key.
    const OTHER: &str = include_str!("../tests/fixtures/other.exe.sig");

    #[test]
    fn accepts_a_version_bound_signature_for_its_version() {
        let verified = verify(PAYLOAD, BOUND, TEST_KEY, "0.99.0", SignedVersion::Required).unwrap();
        assert_eq!(verified.signed_version.as_deref(), Some("0.99.0"));
        assert!(verified.trusted_comment.contains("file:bound.exe"));
        // A leading v on either side compares as SemVer, as the plugin does.
        verify(PAYLOAD, BOUND, TEST_KEY, "v0.99.0", SignedVersion::Required).unwrap();
    }

    #[test]
    fn refuses_a_version_bound_signature_for_another_version() {
        for policy in [SignedVersion::Required, SignedVersion::IfPresent] {
            let error = verify(PAYLOAD, BOUND, TEST_KEY, "0.99.1", policy).unwrap_err();
            assert!(
                matches!(&error, Error::SignedVersionMismatch { signed, announced }
                    if signed == "0.99.0" && announced == "0.99.1"),
                "{error}"
            );
        }
    }

    #[test]
    fn an_unbound_signature_passes_only_when_a_version_is_not_required() {
        let verified = verify(
            PAYLOAD,
            UNBOUND,
            TEST_KEY,
            "0.99.0",
            SignedVersion::IfPresent,
        )
        .unwrap();
        assert_eq!(verified.signed_version, None);
        assert!(matches!(
            verify(
                PAYLOAD,
                UNBOUND,
                TEST_KEY,
                "0.99.0",
                SignedVersion::Required
            ),
            Err(Error::MissingSignedVersion)
        ));
    }

    #[test]
    fn refuses_one_changed_byte() {
        let mut changed = PAYLOAD.to_vec();
        changed[5] ^= 1;
        assert!(matches!(
            verify(&changed, BOUND, TEST_KEY, "0.99.0", SignedVersion::Required),
            Err(Error::BadSignature(_))
        ));
        let mut longer = PAYLOAD.to_vec();
        longer.push(0);
        assert!(matches!(
            verify(&longer, BOUND, TEST_KEY, "0.99.0", SignedVersion::Required),
            Err(Error::BadSignature(_))
        ));
    }

    #[test]
    fn refuses_a_signature_by_another_key() {
        let error =
            verify(PAYLOAD, OTHER, TEST_KEY, "0.99.0", SignedVersion::Required).unwrap_err();
        assert!(
            matches!(
                error,
                Error::BadSignature(_) | Error::InvalidSignatureFormat(_)
            ),
            "{error}"
        );
        // And the right key for it accepts it, so the refusal is about the key.
        verify(PAYLOAD, OTHER, OTHER_KEY, "0.99.0", SignedVersion::Required).unwrap();
    }

    #[test]
    fn refuses_garbage_signatures_and_keys() {
        assert!(matches!(
            verify(
                PAYLOAD,
                "not base64!",
                TEST_KEY,
                "0.99.0",
                SignedVersion::IfPresent
            ),
            Err(Error::InvalidSignatureFormat(_))
        ));
        assert!(matches!(
            verify(
                PAYLOAD,
                BOUND,
                "aGVsbG8=",
                "0.99.0",
                SignedVersion::IfPresent
            ),
            Err(Error::InvalidSignatureFormat(_))
        ));
        assert!(verify(PAYLOAD, "", TEST_KEY, "0.99.0", SignedVersion::IfPresent).is_err());
    }

    #[test]
    fn the_trusted_comment_is_parsed_like_the_plugin() {
        assert_eq!(
            signed_version("timestamp:1\tfile:a.exe\tversion:1.2.3"),
            Some("1.2.3")
        );
        assert_eq!(signed_version("timestamp:1\tfile:a.exe"), None);
        // A non-SemVer pair falls back to comparing the strings.
        assert!(verify_signed_version("version:abc", "abc", SignedVersion::Required).is_ok());
        assert!(verify_signed_version("version:abc", "abd", SignedVersion::Required).is_err());
    }
}
