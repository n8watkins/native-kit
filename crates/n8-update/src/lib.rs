//! A self-updater for native desktop apps that ship through Tauri's update
//! feed.
//!
//! It is the mechanism only, with no app names in it: an app brings its feed
//! address, its public key, its version and its policy (when to look, whether
//! to install), and this crate does the rest the way `tauri-plugin-updater`
//! 2.14.1 does, so an app that used the plugin can switch to it without its
//! installed copies noticing:
//!
//! 1. [`check`] (or [`Feed::fetch`] and [`Feed::release_for`]) reads a feed in
//!    the Tauri `latest.json` format and says whether it names a newer
//!    version, compared as SemVer with pre-releases (`0.16.4-57`).
//! 2. [`download`] fetches the update over HTTPS into a fresh temporary
//!    folder, with a size cap and a stall limit.
//! 3. [`Downloaded::verify`] checks the minisign signature against the key
//!    built into the app, and the version the update was signed for.
//! 4. [`Installer`] starts the verified NSIS setup with the plugin's exact
//!    arguments (`/S /UPDATE /R /ARGS ...`) on Windows.
//!
//! [`StartGuard`] counts starts that never became healthy, so an app can
//! install a fixed release on its own when a broken one cannot start.
//!
//! ```no_run
//! use std::time::Duration;
//! use n8_update::{check, download, InstallMode, Installer, Limits, SignedVersion, Trust};
//!
//! # fn main() -> Result<(), n8_update::Error> {
//! // At start, off the interface thread: folders an earlier run left behind.
//! n8_update::cleanup_stale(Duration::from_secs(24 * 3600));
//!
//! let current = "1.2.3";
//! let limits = Limits::default();
//! let feed = "https://github.com/OWNER/APP/releases/latest/download/latest.json";
//! if let Some(release) = check(feed, current, n8_update::target().unwrap(), &limits)? {
//!     let file = download(&release.url, &limits, "App-setup.exe", |_progress| {})?;
//!     let trust = Trust {
//!         public_key: "PUBLIC KEY (base64)",
//!         signed_version: SignedVersion::Required,
//!         file_prefix: Some("App_"),
//!     };
//!     let verified = file.verify(&release, &trust)?;
//!     let installer = Installer::nsis(verified, InstallMode::Quiet, current)?
//!         .restart_with(std::env::args_os().skip(1));
//!     // Stop the app's own work first, then:
//!     installer.launch()?;
//! }
//! # Ok(())
//! # }
//! ```

mod download;
mod error;
mod feed;
mod file;
mod install;
mod start_guard;
mod verify;
mod version;

pub use download::{download, fetch, Limits, Progress, LOOPBACK_HTTP_MARKER};
pub use error::Error;
pub use feed::{check, target, Feed, Platform, Release};
pub use file::{cleanup_stale, Downloaded, Trust, VerifiedDownload};
pub use install::{escape_nsis_arg, InstallMode, Installer};
pub use start_guard::StartGuard;
pub use verify::{verify, SignedVersion, Verified};
pub use version::{is_newer, parse_version};

/// The public, documented crate version, for log lines.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
