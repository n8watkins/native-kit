//! Counting starts that never became healthy, for safe mode: after two failed
//! starts in a row, the third installs the newest release even with
//! automatic installs off.
//!
//! The app calls [`StartGuard::begin`] before anything that could fail, and
//! [`StartGuard::healthy`] once it is sure it works (Scribe: setup complete
//! and the main window answered; N8 Tray: 30 s of running). A crash, a panic
//! or a kill in between leaves the count raised for the next start.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The start counter, kept in one small file.
#[derive(Debug)]
pub struct StartGuard {
    path: PathBuf,
    failed_before: u32,
}

impl StartGuard {
    /// Counts this start. `failed_before` is the number of starts in a row
    /// before this one that never reached [`Self::healthy`].
    ///
    /// A missing or unreadable file counts as zero, so a damaged counter can
    /// only make safe mode later, never sooner.
    pub fn begin(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let failed_before = read_count(&path);
        write_count(&path, failed_before.saturating_add(1))?;
        Ok(Self {
            path,
            failed_before,
        })
    }

    /// The starts in a row before this one that failed.
    pub fn failed_before(&self) -> u32 {
        self.failed_before
    }

    /// Whether this start should run safe mode: at least `threshold` failed
    /// starts came right before it (Scribe and N8 Tray use 2).
    pub fn needs_safe_mode(&self, threshold: u32) -> bool {
        self.failed_before >= threshold
    }

    /// This start works: the count goes back to zero.
    pub fn healthy(&self) -> std::io::Result<()> {
        write_count(&self.path, 0)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn read_count(path: &Path) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

/// Writes through a temporary file and a rename, so a crash mid-write
/// leaves the old count or the new one, never half of it.
fn write_count(path: &Path, count: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    {
        let mut file = fs::File::create(&temp)?;
        writeln!(file, "{count}")?;
        file.sync_all()?;
    }
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_failed_starts_until_one_is_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("starts");

        let first = StartGuard::begin(&path).unwrap();
        assert_eq!(first.failed_before(), 0);
        assert!(!first.needs_safe_mode(2));
        drop(first); // crashed before healthy

        let second = StartGuard::begin(&path).unwrap();
        assert_eq!(second.failed_before(), 1);
        assert!(!second.needs_safe_mode(2));

        let third = StartGuard::begin(&path).unwrap();
        assert_eq!(third.failed_before(), 2);
        assert!(third.needs_safe_mode(2));
        third.healthy().unwrap();

        let fourth = StartGuard::begin(&path).unwrap();
        assert_eq!(fourth.failed_before(), 0);
        assert_eq!(fourth.path(), path);
    }

    #[test]
    fn a_damaged_counter_counts_as_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("starts");
        fs::write(&path, "not a number").unwrap();
        assert_eq!(StartGuard::begin(&path).unwrap().failed_before(), 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n");
    }
}
