//! Counting starts that never became healthy, for safe mode: after two failed
//! starts in a row, the third installs the newest release even with
//! automatic installs off.
//!
//! How an app uses it:
//!
//! 1. Take the single-instance lock first. A launch that only forwards its
//!    arguments to the copy already running never calls [`StartGuard::begin`]
//!    (it would never reach [`StartGuard::healthy`], so two forwards and a
//!    restart would look like two failed starts).
//! 2. Call [`StartGuard::begin`] before anything else that could fail. If it
//!    returns an error (an unwritable folder, say), start normally without
//!    safe mode: the counter must never stop the app from starting.
//! 3. Call [`StartGuard::healthy`] once the app is sure it works (Scribe:
//!    setup complete and the main window answered; N8 Tray: 30 s of running).
//!    A crash, a panic or a kill before that leaves the count raised.
//! 4. A start that ends on purpose before it is healthy (a command-line
//!    action, a self-test) calls [`StartGuard::abandon`], which takes its own
//!    count back.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
    /// only make safe mode later, never sooner. An error means the count
    /// could not be written: start normally.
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

    /// This start ends on purpose before it is healthy: the count goes back
    /// to what it was before [`Self::begin`].
    pub fn abandon(self) -> std::io::Result<()> {
        write_count(&self.path, self.failed_before)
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

/// Writes through a temporary file of its own (unique to this process and
/// call, so two starts at once never share one) and a rename, so a crash
/// mid-write leaves the old count or the new one, never half of it.
fn write_count(path: &Path, count: u32) -> std::io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let temp = PathBuf::from(temp);
    let written = (|| {
        let mut file = fs::File::create(&temp)?;
        writeln!(file, "{count}")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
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
    fn an_abandoned_start_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("starts");
        drop(StartGuard::begin(&path).unwrap()); // one real failure
        StartGuard::begin(&path).unwrap().abandon().unwrap();
        StartGuard::begin(&path).unwrap().abandon().unwrap();
        let next = StartGuard::begin(&path).unwrap();
        assert_eq!(next.failed_before(), 1);
        assert!(!next.needs_safe_mode(2));
    }

    #[test]
    fn a_damaged_counter_counts_as_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("starts");
        fs::write(&path, "not a number").unwrap();
        assert_eq!(StartGuard::begin(&path).unwrap().failed_before(), 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n");
    }

    #[test]
    fn starts_at_once_never_corrupt_the_counter_or_fail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("starts");
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || StartGuard::begin(&path).map(|_| ()))
            })
            .collect();
        for thread in threads {
            // On Windows a rename can meet another in flight; the caller
            // then starts normally, which is the documented outcome.
            let _ = thread.join().unwrap();
        }
        let count: u32 = fs::read_to_string(&path).unwrap().trim().parse().unwrap();
        assert!((1..=16).contains(&count));
        let leftovers = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 1, "only the counter remains");
    }
}
