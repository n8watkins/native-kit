use std::fmt;

/// Why a check, download, verification or install did not go through.
///
/// Every variant names one refusal, so an app can log the reason in a word
/// and test that the right guard fired.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The address is not `https:` (or, with the `loopback-http` feature, a
    /// plain `http:` address on this computer).
    InsecureUrl(String),
    /// The address could not be reached, or answered with an error status.
    Http(String),
    /// The feed is not in the Tauri format (or is not JSON at all).
    InvalidFeed(String),
    /// A version string is not SemVer.
    InvalidVersion(String),
    /// The feed has no entry for any of these targets.
    TargetNotFound(Vec<String>),
    /// The body is larger than [`crate::Limits::max_bytes`].
    TooLarge {
        limit: u64,
    },
    /// No bytes arrived for [`crate::Limits::stall`].
    Stalled {
        seconds: u64,
    },
    /// The connection ended before the length the server announced.
    Incomplete {
        expected: u64,
        received: u64,
    },
    /// The public key or the signature cannot be decoded.
    InvalidSignatureFormat(String),
    /// The signature does not match the file and the key.
    BadSignature(String),
    /// The update was signed without a version, and the caller required one.
    MissingSignedVersion,
    /// The update was signed for another version than the feed announces.
    SignedVersionMismatch {
        signed: String,
        announced: String,
    },
    /// The update was signed under a file name for another product (see
    /// [`crate::Trust::file_prefix`]).
    WrongFile {
        signed: String,
        expected_prefix: String,
    },
    /// The verified setup is not newer than the running version.
    NotNewer {
        offered: String,
        current: String,
    },
    /// The downloaded file is not a Windows program (`.exe`, starting `MZ`).
    NotAnInstaller,
    /// Starting the setup failed.
    Launch(String),
    /// Starting a setup is only possible on Windows.
    Unsupported,
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureUrl(url) => write!(f, "refused a non-HTTPS address: {url}"),
            Self::Http(message) => write!(f, "download failed: {message}"),
            Self::InvalidFeed(message) => write!(f, "the update feed is not valid: {message}"),
            Self::InvalidVersion(version) => write!(f, "not a SemVer version: {version}"),
            Self::TargetNotFound(targets) => {
                write!(
                    f,
                    "the update feed has no entry for {}",
                    targets.join(" or ")
                )
            }
            Self::TooLarge { limit } => write!(f, "the download is larger than {limit} bytes"),
            Self::Stalled { seconds } => {
                write!(f, "the download stalled: nothing arrived for {seconds} s")
            }
            Self::Incomplete { expected, received } => write!(
                f,
                "the download ended early: {received} of {expected} bytes"
            ),
            Self::InvalidSignatureFormat(message) => {
                write!(f, "the signature or key cannot be read: {message}")
            }
            Self::BadSignature(message) => write!(f, "the signature does not match: {message}"),
            Self::MissingSignedVersion => write!(f, "the update was signed without a version"),
            Self::SignedVersionMismatch { signed, announced } => write!(
                f,
                "the update was signed for {signed}, but the feed announces {announced}"
            ),
            Self::WrongFile {
                signed,
                expected_prefix,
            } => write!(
                f,
                "the update was signed as {signed:?}, not a file starting {expected_prefix:?}"
            ),
            Self::NotNewer { offered, current } => write!(
                f,
                "the update is {offered}, not newer than the running {current}"
            ),
            Self::NotAnInstaller => write!(f, "the download is not a Windows setup program"),
            Self::Launch(message) => write!(f, "could not start the setup: {message}"),
            Self::Unsupported => write!(f, "installing updates is only supported on Windows"),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
