//! Version order, as `tauri-plugin-updater` 2.14.1 decides an update:
//! `release.version > current_version` on `semver::Version`
//! (`updater.rs`, `update_from_release`), after stripping a leading `v`
//! (`parse_version`, `updater.rs:1889`).

use semver::Version;

use crate::Error;

/// Parses a version the way the plugin reads the feed's: SemVer, with an
/// optional leading `v`.
pub fn parse_version(version: &str) -> Result<Version, Error> {
    Version::parse(version.trim_start_matches('v'))
        .map_err(|_| Error::InvalidVersion(version.to_string()))
}

/// Whether `candidate` is newer than `current`, in SemVer order: a
/// pre-release sorts before its release (`0.16.4-57` < `0.16.4`) and
/// numeric pre-releases compare as numbers (`0.16.4-9` < `0.16.4-57`).
pub fn is_newer(candidate: &Version, current: &Version) -> bool {
    candidate > current
}

#[cfg(test)]
mod tests {
    use super::*;

    fn newer(candidate: &str, current: &str) -> bool {
        is_newer(
            &parse_version(candidate).unwrap(),
            &parse_version(current).unwrap(),
        )
    }

    #[test]
    fn releases_compare_by_number() {
        assert!(newer("0.2.0", "0.1.3"));
        assert!(newer("1.0.0", "0.9.9"));
        assert!(newer("0.1.10", "0.1.9"));
        assert!(!newer("0.2.0", "0.2.0"));
        assert!(!newer("0.1.9", "0.2.0"));
    }

    #[test]
    fn dev_pre_releases_compare_as_numbers_and_sort_before_the_release() {
        assert!(newer("0.16.4-57", "0.16.3"));
        assert!(newer("0.16.4-57", "0.16.4-9"));
        assert!(!newer("0.16.4-57", "0.16.4"));
        assert!(newer("0.16.4", "0.16.4-57"));
        assert!(newer("0.99.0-rc.2", "0.99.0-rc.1"));
    }

    #[test]
    fn a_leading_v_is_accepted_and_spaces_are_not_like_the_plugin() {
        assert_eq!(parse_version("v1.2.3").unwrap(), Version::new(1, 2, 3));
        assert!(parse_version(" 1.2.3").is_err());
    }

    #[test]
    fn non_semver_is_an_error() {
        assert!(matches!(
            parse_version("0.2"),
            Err(Error::InvalidVersion(_))
        ));
        assert!(parse_version("").is_err());
        assert!(parse_version("latest").is_err());
    }
}
