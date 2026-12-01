//! A downloaded update on disk, held so it cannot change between the
//! signature check and the setup's start.
//!
//! On Windows the file is written through a handle no one else may open, then
//! reopened read-only with only read sharing (no write, no delete), and that
//! handle stays open until the setup has started. Every check reads the bytes
//! through it, so the bytes that were verified are the bytes Windows starts:
//! no other program can write, replace, rename or delete the file (or rename
//! its folder) while it is held. [`crate::Installer::launch`] verifies them
//! once more right before it starts the setup.
//!
//! Elsewhere the handle is an ordinary read handle; installing is
//! Windows-only.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

use crate::verify::verify_release;
use crate::{Error, Release, SignedVersion, Verified};

/// The prefix of every download's temporary folder.
pub(crate) const FOLDER_PREFIX: &str = "n8-update-";

/// `FILE_SHARE_READ`: other programs may read (and start) the file, never
/// write, rename or delete it.
#[cfg(windows)]
const SHARE_READ: u32 = 0x1;

/// What a download must prove before it is trusted.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    /// The app's public key, base64, as in Tauri's `plugins.updater.pubkey`.
    pub public_key: &'a str,
    /// Whether the signature must name the version. Use
    /// [`SignedVersion::Required`]; `IfPresent` exists only to migrate from
    /// releases signed before `--app-version` was used.
    pub signed_version: SignedVersion,
    /// When set, the signed file name (`file:` in the trusted comment) must
    /// start with this, so builds that share a key cannot take each other's
    /// updates (Scribe signs `Scribe_<v>_x64-setup.exe`, Scribe Dev
    /// `Scribe Dev_<v>_x64-setup.exe`: the prefixes `"Scribe_"` and
    /// `"Scribe Dev_"`).
    pub file_prefix: Option<&'a str>,
}

#[derive(Debug, Clone)]
struct OwnedTrust {
    public_key: String,
    signed_version: SignedVersion,
    file_prefix: Option<String>,
}

impl OwnedTrust {
    fn borrow(&self) -> Trust<'_> {
        Trust {
            public_key: &self.public_key,
            signed_version: self.signed_version,
            file_prefix: self.file_prefix.as_deref(),
        }
    }
}

/// A downloaded file in a temporary folder of its own, removed on drop.
///
/// Dropping it can block for up to about 5.5 s on Windows while a virus
/// scanner releases the file, so drop it off the interface thread.
#[derive(Debug)]
pub struct Downloaded {
    /// The held read handle (see the module docs); `None` only while being
    /// dropped or handed over.
    file: Option<File>,
    /// `None` once `keep` has handed the folder to a started setup.
    dir: Option<tempfile::TempDir>,
    path: PathBuf,
    len: u64,
}

impl Downloaded {
    /// A new, empty folder and a writer for `file_name` in it that no other
    /// program may open meanwhile.
    pub(crate) fn create(file_name: &str) -> Result<(Self, File), Error> {
        let dir = tempfile::Builder::new().prefix(FOLDER_PREFIX).tempdir()?;
        let path = dir.path().join(file_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
        let writer = options.open(&path)?;
        Ok((
            Self {
                file: None,
                dir: Some(dir),
                path,
                len: 0,
            },
            writer,
        ))
    }

    /// Closes the writer and holds the file read-only from now on.
    pub(crate) fn seal(&mut self, writer: File, len: u64) -> Result<(), Error> {
        writer.sync_all()?;
        drop(writer);
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, SHARE_READ);
        let file = options.open(&self.path)?;
        if file.metadata()?.len() != len {
            return Err(Error::Io(std::io::Error::other(
                "the downloaded file changed before it was held",
            )));
        }
        self.file = Some(file);
        self.len = len;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The file's bytes, read through the held handle.
    pub(crate) fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut file = self
            .file
            .as_ref()
            .ok_or_else(|| Error::Io(std::io::Error::other("the download is not held")))?;
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::with_capacity(self.len as usize);
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Checks the file against `release`'s signature and announced version
    /// with `trust`. On failure the file is removed with the download.
    pub fn verify(self, release: &Release, trust: &Trust<'_>) -> Result<VerifiedDownload, Error> {
        let verified = check(&self.bytes()?, release, trust)?;
        Ok(VerifiedDownload {
            download: self,
            verified,
            release: release.clone(),
            trust: OwnedTrust {
                public_key: trust.public_key.to_string(),
                signed_version: trust.signed_version,
                file_prefix: trust.file_prefix.map(str::to_string),
            },
        })
    }

    /// Stops holding the file and keeps the folder after this value is
    /// dropped; returns the file's path. Only for a setup that has started.
    #[cfg(windows)]
    pub(crate) fn keep(mut self) -> PathBuf {
        self.file = None;
        if let Some(dir) = self.dir.take() {
            let _ = dir.keep();
        }
        self.path.clone()
    }
}

impl Drop for Downloaded {
    fn drop(&mut self) {
        self.file = None;
        if let Some(dir) = self.dir.take() {
            remove_folder(dir.keep());
        }
    }
}

fn check(bytes: &[u8], release: &Release, trust: &Trust<'_>) -> Result<Verified, Error> {
    let verified = verify_release(bytes, release, trust.public_key, trust.signed_version)?;
    if let Some(prefix) = trust.file_prefix {
        let signed = verified.signed_file.as_deref().unwrap_or("");
        if !signed.starts_with(prefix) {
            return Err(Error::WrongFile {
                signed: signed.to_string(),
                expected_prefix: prefix.to_string(),
            });
        }
    }
    Ok(verified)
}

/// A download whose signature checked out. Only this can become an
/// [`crate::Installer`].
#[derive(Debug)]
pub struct VerifiedDownload {
    download: Downloaded,
    verified: Verified,
    release: Release,
    trust: OwnedTrust,
}

impl VerifiedDownload {
    pub fn path(&self) -> &Path {
        self.download.path()
    }

    pub fn verified(&self) -> &Verified {
        &self.verified
    }

    pub fn release(&self) -> &Release {
        &self.release
    }

    /// The version this setup installs: the signed one, or with
    /// [`SignedVersion::IfPresent`] and an old signature, the announced one.
    pub fn version(&self) -> Result<semver::Version, Error> {
        match &self.verified.signed_version {
            Some(signed) => crate::parse_version(signed),
            None => Ok(self.release.version.clone()),
        }
    }

    pub(crate) fn bytes(&self) -> Result<Vec<u8>, Error> {
        self.download.bytes()
    }

    /// Checks the held bytes again, as right before a start.
    pub(crate) fn reverify(&self) -> Result<(), Error> {
        let again = check(&self.bytes()?, &self.release, &self.trust.borrow())?;
        if again != self.verified {
            return Err(Error::BadSignature(
                "the file changed after it was verified".into(),
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn into_download(self) -> Downloaded {
        self.download
    }
}

/// Removes a download's folder. On Windows a virus scanner often still holds
/// a freshly written program for a moment, which makes the first attempt fail
/// (and `TempDir`'s own drop gives up silently), so it tries again for about
/// 5.5 s before leaving the folder to [`cleanup_stale`].
fn remove_folder(path: PathBuf) {
    for attempt in 0..10u64 {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => thread::sleep(Duration::from_millis(100 * (attempt + 1))),
        }
    }
}

/// Removes download folders (`n8-update-*` in the system's temp folder) last
/// changed more than `older_than` ago, left by an app that exited mid-download
/// or by a setup that has long finished. Returns how many it removed. Call it
/// at start, off the interface thread; a day is a safe age, since no download
/// or setup runs that long. Folders still in use are skipped.
pub fn cleanup_stale(older_than: Duration) -> usize {
    cleanup_stale_in(&std::env::temp_dir(), older_than)
}

pub(crate) fn cleanup_stale_in(temp: &Path, older_than: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(FOLDER_PREFIX)
        {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        let age = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok());
        if age.is_some_and(|age| age > older_than) && std::fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn held(contents: &[u8]) -> Downloaded {
        let (mut download, mut writer) = Downloaded::create("App-setup.exe").unwrap();
        writer.write_all(contents).unwrap();
        download.seal(writer, contents.len() as u64).unwrap();
        download
    }

    #[test]
    fn reads_back_what_was_written_and_removes_its_folder() {
        let download = held(b"MZ hello");
        assert_eq!(download.bytes().unwrap(), b"MZ hello");
        let folder = download.path().parent().unwrap().to_path_buf();
        assert!(folder
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(FOLDER_PREFIX));
        drop(download);
        assert!(!folder.exists());
    }

    /// While held, no other program can write, replace or delete the file.
    #[cfg(windows)]
    #[test]
    fn a_held_file_refuses_writers_and_deletes() {
        let download = held(b"MZ hello");
        let path = download.path().to_path_buf();
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(std::fs::write(&path, b"MZ evil").is_err());
        assert!(std::fs::remove_file(&path).is_err());
        let moved = path.with_file_name("moved.exe");
        assert!(std::fs::rename(&path, &moved).is_err());
        let folder = path.parent().unwrap();
        assert!(std::fs::rename(folder, folder.with_extension("moved")).is_err());
        // Readers (and so the setup's start) are still allowed.
        assert_eq!(std::fs::read(&path).unwrap(), b"MZ hello");
        assert_eq!(download.bytes().unwrap(), b"MZ hello");
    }

    #[test]
    fn cleanup_removes_only_old_download_folders() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("n8-update-old");
        let fresh = temp.path().join("n8-update-fresh");
        let other = temp.path().join("someone-else");
        for dir in [&old, &fresh, &other] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("x.exe"), b"x").unwrap();
        }
        let two_days_ago = SystemTime::now() - Duration::from_secs(2 * 24 * 3600);
        for dir in [&old, &other] {
            File::open(dir)
                .and_then(|f| f.set_modified(two_days_ago))
                .or_else(|_| {
                    // Windows opens folders only with backup semantics.
                    filetime_dir(dir, two_days_ago)
                })
                .unwrap();
        }
        assert_eq!(
            cleanup_stale_in(temp.path(), Duration::from_secs(24 * 3600)),
            1
        );
        assert!(!old.exists());
        assert!(fresh.exists());
        assert!(other.exists());
    }

    #[cfg(windows)]
    fn filetime_dir(dir: &Path, time: SystemTime) -> std::io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES
        OpenOptions::new()
            .access_mode(0x100)
            .custom_flags(0x0200_0000)
            .open(dir)?
            .set_modified(time)
    }

    #[cfg(not(windows))]
    fn filetime_dir(_dir: &Path, _time: SystemTime) -> std::io::Result<()> {
        Err(std::io::Error::other("folders open as files here"))
    }
}
