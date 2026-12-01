//! The update feed in the format `tauri-plugin-updater` 2.14.1 reads
//! (`RemoteRelease` and its `Deserialize`, `updater.rs:1823`-`:1869`):
//!
//! ```json
//! { "version": "0.16.3", "notes": "...", "pub_date": "2026-11-09T00:00:00Z",
//!   "platforms": { "windows-x86_64": { "url": "https://...", "signature": "..." } } }
//! ```
//!
//! `name` is accepted for `version`, and the "dynamic" form with `url` and
//! `signature` at the top level instead of `platforms` is read too.
//! A feed is picked per target the way the plugin's `get_urls` does
//! (`updater.rs:743`-`:770`): the caller's targets in order, typically
//! `windows-x86_64-nsis` and then `windows-x86_64`.

use std::collections::BTreeMap;

use semver::Version;
use serde::Deserialize;

use crate::{download::fetch, is_newer, parse_version, Error, Limits};

/// One platform's entry: where its update is and its signature (the content
/// of the `.sig` file, base64, as `tauri signer sign` writes it).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Platform {
    pub url: String,
    pub signature: String,
}

/// A parsed feed.
#[derive(Debug, Clone)]
pub struct Feed {
    pub version: Version,
    pub notes: Option<String>,
    /// Kept as the feed wrote it (RFC 3339 in feeds Tauri's tools write).
    pub pub_date: Option<String>,
    platforms: Platforms,
}

#[derive(Debug, Clone)]
enum Platforms {
    Static(BTreeMap<String, Platform>),
    Dynamic(Platform),
}

/// A release for one target, ready to download and verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
    /// The feed entry it came from, such as `windows-x86_64`.
    pub target: String,
    pub url: String,
    pub signature: String,
}

#[derive(Deserialize)]
struct RawFeed {
    #[serde(alias = "name")]
    version: String,
    notes: Option<String>,
    pub_date: Option<String>,
    platforms: Option<BTreeMap<String, Platform>>,
    url: Option<String>,
    signature: Option<String>,
}

impl Feed {
    /// Reads a feed from its JSON bytes.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let raw: RawFeed =
            serde_json::from_slice(json).map_err(|error| Error::InvalidFeed(error.to_string()))?;
        let version = parse_version(&raw.version)?;
        let platforms = match raw.platforms {
            Some(platforms) => Platforms::Static(platforms),
            None => Platforms::Dynamic(Platform {
                url: raw
                    .url
                    .ok_or_else(|| Error::InvalidFeed("no `platforms` and no `url`".into()))?,
                signature: raw.signature.ok_or_else(|| {
                    Error::InvalidFeed("no `platforms` and no `signature`".into())
                })?,
            }),
        };
        Ok(Self {
            version,
            notes: raw.notes,
            pub_date: raw.pub_date,
            platforms,
        })
    }

    /// Downloads and reads a feed (at most 1 MB, under `limits`' other rules).
    pub fn fetch(url: &str, limits: &Limits) -> Result<Self, Error> {
        let limits = Limits {
            max_bytes: limits.max_bytes.min(FEED_MAX_BYTES),
            ..limits.clone()
        };
        Self::parse(&fetch(url, &limits)?)
    }

    /// The entry for the first of `targets` the feed has. A dynamic feed
    /// answers every target with its one entry, as the plugin does.
    pub fn platform<'t>(&self, targets: &[&'t str]) -> Result<(&'t str, &Platform), Error> {
        match &self.platforms {
            Platforms::Dynamic(platform) => Ok((targets.first().copied().unwrap_or(""), platform)),
            Platforms::Static(platforms) => targets
                .iter()
                .find_map(|target| platforms.get(*target).map(|p| (*target, p)))
                .ok_or_else(|| {
                    Error::TargetNotFound(targets.iter().map(|t| t.to_string()).collect())
                }),
        }
    }

    /// The release for the first of `targets` the feed has.
    pub fn release_for(&self, targets: &[&str]) -> Result<Release, Error> {
        let (target, platform) = self.platform(targets)?;
        Ok(Release {
            version: self.version.clone(),
            notes: self.notes.clone(),
            pub_date: self.pub_date.clone(),
            target: target.to_string(),
            url: platform.url.clone(),
            signature: platform.signature.clone(),
        })
    }
}

/// Feeds are a few hundred bytes; anything near this is not a feed.
const FEED_MAX_BYTES: u64 = 1024 * 1024;

/// Tauri's target name for this build (`{os}-{arch}`, `windows-x86_64`,
/// `darwin-aarch64`, `linux-x86_64`), as the plugin's `target()` makes it
/// (`updater.rs:1748`-`:1790`), or `None` on a system it has no name for.
pub fn target() -> Option<&'static str> {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        return None;
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86") {
        "i686"
    } else if cfg!(target_arch = "arm") {
        "armv7"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else {
        return None;
    };
    Some(match (os, arch) {
        ("windows", "x86_64") => "windows-x86_64",
        ("windows", "aarch64") => "windows-aarch64",
        ("windows", "i686") => "windows-i686",
        ("darwin", "x86_64") => "darwin-x86_64",
        ("darwin", "aarch64") => "darwin-aarch64",
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("linux", "i686") => "linux-i686",
        ("linux", "armv7") => "linux-armv7",
        ("linux", "riscv64") => "linux-riscv64",
        _ => return None,
    })
}

/// Reads the feed at `url` and returns its release for `target` when it is
/// newer than `current`, or `None` when this copy is up to date.
///
/// The NSIS entry (`<target>-nsis`) is preferred to the plain one, as the
/// plugin does for an NSIS install. A feed that is not newer is never an
/// error, even when it has no entry for this target.
pub fn check(
    url: &str,
    current: &str,
    target: &str,
    limits: &Limits,
) -> Result<Option<Release>, Error> {
    let current = parse_version(current)?;
    let feed = Feed::fetch(url, limits)?;
    release_if_newer(&feed, &current, target)
}

pub(crate) fn release_if_newer(
    feed: &Feed,
    current: &Version,
    target: &str,
) -> Result<Option<Release>, Error> {
    if !is_newer(&feed.version, current) {
        return Ok(None);
    }
    let nsis = format!("{target}-nsis");
    feed.release_for(&[nsis.as_str(), target]).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIBE_FEED: &str = r#"{
        "version": "0.16.3",
        "notes": "Fixes.",
        "pub_date": "2026-11-09T00:00:00Z",
        "platforms": {
            "windows-x86_64": {
                "signature": "c2ln",
                "url": "https://github.com/n8watkins/scribe/releases/download/v0.16.3/Scribe_0.16.3_x64-setup.exe"
            }
        }
    }"#;

    #[test]
    fn reads_the_static_feed_release_yml_writes() {
        let feed = Feed::parse(SCRIBE_FEED.as_bytes()).unwrap();
        assert_eq!(feed.version, Version::new(0, 16, 3));
        assert_eq!(feed.notes.as_deref(), Some("Fixes."));
        assert_eq!(feed.pub_date.as_deref(), Some("2026-11-09T00:00:00Z"));
        let release = feed.release_for(&["windows-x86_64"]).unwrap();
        assert_eq!(release.target, "windows-x86_64");
        assert!(release.url.ends_with("Scribe_0.16.3_x64-setup.exe"));
        assert_eq!(release.signature, "c2ln");
    }

    #[test]
    fn prefers_the_nsis_entry_then_the_plain_one() {
        let feed = Feed::parse(
            br#"{"version":"1.0.0","platforms":{
                "windows-x86_64":{"url":"https://a.test/plain.exe","signature":"p"},
                "windows-x86_64-nsis":{"url":"https://a.test/nsis.exe","signature":"n"}}}"#,
        )
        .unwrap();
        let current = Version::new(0, 9, 0);
        let release = release_if_newer(&feed, &current, "windows-x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(release.target, "windows-x86_64-nsis");
        assert_eq!(release.signature, "n");

        let plain_only = Feed::parse(SCRIBE_FEED.as_bytes()).unwrap();
        let release = release_if_newer(&plain_only, &current, "windows-x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(release.target, "windows-x86_64");
    }

    #[test]
    fn reads_the_dynamic_form_and_the_name_alias() {
        let feed =
            Feed::parse(br#"{"name":"v2.0.0","url":"https://a.test/x.exe","signature":"s"}"#)
                .unwrap();
        assert_eq!(feed.version, Version::new(2, 0, 0));
        let release = feed.release_for(&["linux-x86_64"]).unwrap();
        assert_eq!(release.url, "https://a.test/x.exe");
    }

    #[test]
    fn a_missing_target_is_an_error_only_for_a_newer_feed() {
        let feed = Feed::parse(SCRIBE_FEED.as_bytes()).unwrap();
        assert!(matches!(
            release_if_newer(&feed, &Version::new(0, 1, 0), "darwin-aarch64"),
            Err(Error::TargetNotFound(targets)) if targets == ["darwin-aarch64-nsis", "darwin-aarch64"]
        ));
        assert!(
            release_if_newer(&feed, &Version::new(0, 16, 3), "darwin-aarch64")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn an_older_or_equal_feed_is_not_an_update() {
        let feed = Feed::parse(SCRIBE_FEED.as_bytes()).unwrap();
        assert!(
            release_if_newer(&feed, &Version::new(0, 16, 3), "windows-x86_64")
                .unwrap()
                .is_none()
        );
        assert!(
            release_if_newer(&feed, &Version::new(0, 17, 0), "windows-x86_64")
                .unwrap()
                .is_none()
        );
        let dev_current = parse_version("0.16.3-12").unwrap();
        assert!(release_if_newer(&feed, &dev_current, "windows-x86_64")
            .unwrap()
            .is_some());
    }

    #[test]
    fn bad_feeds_are_errors() {
        assert!(matches!(
            Feed::parse(b"not json"),
            Err(Error::InvalidFeed(_))
        ));
        assert!(matches!(
            Feed::parse(br#"{"platforms":{}}"#),
            Err(Error::InvalidFeed(_))
        ));
        assert!(matches!(
            Feed::parse(br#"{"version":"0.2","platforms":{}}"#),
            Err(Error::InvalidVersion(_))
        ));
        assert!(matches!(
            Feed::parse(br#"{"version":"1.0.0"}"#),
            Err(Error::InvalidFeed(_))
        ));
    }

    #[test]
    fn this_build_has_a_target_name() {
        let target = target().expect("CI runs on systems Tauri names");
        assert!(["windows-", "darwin-", "linux-"]
            .iter()
            .any(|os| target.starts_with(os)));
    }
}
