//! Fetching feeds and updates: HTTPS only, a size cap, a stall limit, and a
//! fresh temporary folder per download that is removed when the download is
//! dropped (unless a started setup takes it over).

use std::io::{Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::file::Downloaded;
use crate::Error;

/// Compiled into every build with the `loopback-http` test feature and into
/// no other, so a release check can refuse a build that contains it.
pub const LOOPBACK_HTTP_MARKER: &str = "n8-update: loopback-http test feature compiled in";

/// The rules every request follows.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The largest body accepted, in bytes.
    pub max_bytes: u64,
    /// The longest wait for the next bytes before the download is given up
    /// (the webview updater's 90 s in Scribe).
    pub stall: Duration,
    /// The longest wait for a connection.
    pub connect: Duration,
    /// The longest a whole request may take. `stall` only notices a server
    /// that stops sending; one that trickles a byte now and then keeps a
    /// download alive until this limit ends it.
    pub total: Duration,
    /// The `User-Agent` header.
    pub user_agent: String,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 512 * 1024 * 1024,
            stall: Duration::from_secs(90),
            connect: Duration::from_secs(30),
            total: Duration::from_secs(15 * 60),
            user_agent: format!("n8-update/{}", crate::VERSION),
        }
    }
}

/// Download progress: bytes so far, and the length the server announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub downloaded: u64,
    pub total: Option<u64>,
}

/// Refuses anything but `https:`, and plain `http:` on this computer when the
/// `loopback-http` feature is on. Returns whether the address is loopback
/// HTTP.
fn check_url(url: &str) -> Result<bool, Error> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(false);
    }
    #[cfg(feature = "loopback-http")]
    if is_loopback_http(&lower) {
        // Keeps the marker in the executable (see LOOPBACK_HTTP_MARKER).
        std::hint::black_box(LOOPBACK_HTTP_MARKER);
        return Ok(true);
    }
    Err(Error::InsecureUrl(url.to_string()))
}

#[cfg(any(test, feature = "loopback-http"))]
fn is_loopback_http(lower: &str) -> bool {
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((host, port)) if port.is_empty() || port.starts_with(':') => host,
            _ => return false,
        }
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn agent(limits: &Limits, loopback_http: bool) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .https_only(!loopback_http)
        // A loopback test feed may not send the request anywhere else.
        .max_redirects(if loopback_http { 0 } else { 10 })
        .http_status_as_error(true)
        .timeout_connect(Some(limits.connect))
        .timeout_global(Some(limits.total))
        .user_agent(limits.user_agent.as_str())
        .build();
    config.into()
}

enum Message {
    Started(Option<u64>),
    Chunk(Vec<u8>),
    Done,
    Failed(Error),
}

/// Streams `url`'s body to `sink` under `limits`. The request runs on a
/// thread of its own, so a server that stops sending is noticed after
/// `limits.stall` even while a read is blocked; that thread ends with the
/// connection or `limits.total`.
fn stream(
    url: &str,
    limits: &Limits,
    mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
    mut progress: impl FnMut(Progress),
) -> Result<u64, Error> {
    let loopback_http = check_url(url)?;
    let agent = agent(limits, loopback_http);
    let (sender, receiver) = mpsc::sync_channel::<Message>(8);
    let url_owned = url.to_string();
    let max_bytes = limits.max_bytes;
    thread::Builder::new()
        .name("n8-update download".into())
        .spawn(move || {
            let response = match agent.get(&url_owned).call() {
                Ok(response) => response,
                Err(error) => {
                    let _ = sender.send(Message::Failed(Error::Http(error.to_string())));
                    return;
                }
            };
            let total = response.body().content_length();
            if sender.send(Message::Started(total)).is_err() {
                return;
            }
            let mut reader = response.into_body().into_reader();
            let mut buffer = vec![0u8; 64 * 1024];
            let mut received: u64 = 0;
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        let _ = sender.send(Message::Done);
                        return;
                    }
                    Ok(n) => {
                        received += n as u64;
                        if sender.send(Message::Chunk(buffer[..n].to_vec())).is_err() {
                            return;
                        }
                        // The receiver refuses it too; stop reading early.
                        if received > max_bytes {
                            return;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Message::Failed(Error::Http(error.to_string())));
                        return;
                    }
                }
            }
        })?;

    let stalled = || Error::Stalled {
        seconds: limits.stall.as_secs(),
    };
    let mut total = None;
    let mut downloaded: u64 = 0;
    loop {
        match receiver.recv_timeout(limits.stall) {
            Ok(Message::Started(length)) => {
                if let Some(length) = length {
                    if length > limits.max_bytes {
                        return Err(Error::TooLarge {
                            limit: limits.max_bytes,
                        });
                    }
                }
                total = length;
                progress(Progress { downloaded, total });
            }
            Ok(Message::Chunk(chunk)) => {
                downloaded += chunk.len() as u64;
                if downloaded > limits.max_bytes {
                    return Err(Error::TooLarge {
                        limit: limits.max_bytes,
                    });
                }
                sink(&chunk)?;
                progress(Progress { downloaded, total });
            }
            Ok(Message::Done) => break,
            Ok(Message::Failed(error)) => return Err(error),
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(stalled()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(Error::Http("the download ended without an answer".into()))
            }
        }
    }
    if let Some(expected) = total {
        if downloaded != expected {
            return Err(Error::Incomplete {
                expected,
                received: downloaded,
            });
        }
    }
    Ok(downloaded)
}

/// Downloads a small body (a feed) into memory.
pub fn fetch(url: &str, limits: &Limits) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    stream(
        url,
        limits,
        |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        },
        |_| {},
    )?;
    Ok(body)
}

/// Downloads `url` into a new temporary folder as `file_name` (a plain name,
/// no folders), reporting progress as bytes arrive.
pub fn download(
    url: &str,
    limits: &Limits,
    file_name: &str,
    progress: impl FnMut(Progress),
) -> Result<Downloaded, Error> {
    if file_name.is_empty()
        || file_name.contains(['/', '\\', ':'])
        || file_name == "."
        || file_name == ".."
    {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a plain file name: {file_name}"),
        )));
    }
    // Refuse a bad address before making a folder.
    check_url(url)?;
    // Made first, so a failure below removes the folder through its Drop.
    let (mut downloaded, mut writer) = Downloaded::create(file_name)?;
    let len = stream(url, limits, |chunk| writer.write_all(chunk), progress)?;
    downloaded.seal(writer, len)?;
    Ok(downloaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_is_accepted_without_the_test_feature() {
        assert!(!check_url("https://github.com/a/b").unwrap());
        assert!(!check_url("HTTPS://github.com/a/b").unwrap());
        for url in [
            "http://github.com/a",
            "file:///c:/x.exe",
            "ftp://a/b",
            "github.com/a",
            "",
        ] {
            assert!(
                matches!(check_url(url), Err(Error::InsecureUrl(_))),
                "{url}"
            );
        }
        let loopback = check_url("http://127.0.0.1:8080/latest.json");
        if cfg!(feature = "loopback-http") {
            assert!(loopback.unwrap());
        } else {
            assert!(matches!(loopback, Err(Error::InsecureUrl(_))));
        }
    }

    #[test]
    fn loopback_means_this_computer_only() {
        for url in [
            "http://127.0.0.1/x",
            "http://127.0.0.1:9/x",
            "http://localhost:8080",
            "http://[::1]:80/x",
        ] {
            assert!(is_loopback_http(url), "{url}");
        }
        for url in [
            "http://127.0.0.1.evil.test/x",
            "http://localhost.evil.test/",
            "http://user@127.0.0.1/",
            "http://evil.test/?127.0.0.1",
            "http://[::1].evil/",
            "http://10.0.0.1/",
            "https://127.0.0.1/",
        ] {
            assert!(!is_loopback_http(url), "{url}");
        }
    }

    #[test]
    fn a_download_needs_a_plain_file_name() {
        for name in ["", "..", "a/b.exe", "a\\b.exe", "c:x.exe"] {
            assert!(download("https://a.test/x", &Limits::default(), name, |_| {}).is_err());
        }
    }

    #[test]
    fn an_insecure_download_makes_no_folder() {
        let error =
            download("http://a.test/x.exe", &Limits::default(), "x.exe", |_| {}).unwrap_err();
        assert!(matches!(error, Error::InsecureUrl(_)));
    }
}
