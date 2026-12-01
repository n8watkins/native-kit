//! The whole path against a server on this computer: check, download, verify,
//! and every refusal a download can meet. Needs the `loopback-http` feature
//! (`cargo test --all-features`).
#![cfg(feature = "loopback-http")]

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use n8_update::{check, download, Error, Feed, InstallMode, Installer, Limits, SignedVersion};

const PAYLOAD: &[u8] = include_bytes!("fixtures/payload.exe");
const TEST_KEY: &str = include_str!("fixtures/test.pub");
const BOUND: &str = include_str!("fixtures/bound.exe.sig");
const OTHER: &str = include_str!("fixtures/other.exe.sig");

/// How the server answers one request.
#[derive(Clone)]
enum Reply {
    Ok(Vec<u8>),
    /// Announces `length` bytes, sends `body`, then closes.
    Short {
        length: usize,
        body: Vec<u8>,
    },
    /// Sends headers and part of the body, then keeps the connection open
    /// without sending more.
    Hang {
        length: usize,
        body: Vec<u8>,
    },
    Status(u16),
    Redirect(String),
}

/// Serves each path with its reply; returns the base address.
fn serve(routes: Vec<(&'static str, Reply)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let routes = routes.clone();
            thread::spawn(move || answer(stream, &routes));
        }
    });
    base
}

fn answer(mut stream: TcpStream, routes: &[(&str, Reply)]) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    reader.read_line(&mut request_line).unwrap();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
    }
    let path = request_line.split(' ').nth(1).unwrap_or("/").to_string();
    let reply = routes
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, r)| r.clone())
        .unwrap_or(Reply::Status(404));
    let head = |status: &str, length: usize| {
        format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
    };
    match reply {
        Reply::Ok(body) => {
            let _ = stream.write_all(head("200 OK", body.len()).as_bytes());
            let _ = stream.write_all(&body);
        }
        Reply::Short { length, body } => {
            let _ = stream.write_all(head("200 OK", length).as_bytes());
            let _ = stream.write_all(&body);
        }
        Reply::Hang { length, body } => {
            let _ = stream.write_all(head("200 OK", length).as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
            thread::sleep(Duration::from_secs(30));
        }
        Reply::Status(code) => {
            let _ = stream.write_all(head(&format!("{code} Nope"), 0).as_bytes());
        }
        Reply::Redirect(to) => {
            let _ = stream.write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    }
}

fn feed(base: &str, version: &str, signature: &str) -> Vec<u8> {
    format!(
        r#"{{"version":"{version}","notes":"Test.","pub_date":"2026-11-30T00:00:00Z",
            "platforms":{{"windows-x86_64":{{"url":"{base}/setup.exe","signature":"{}"}},
                         "linux-x86_64":{{"url":"{base}/setup.exe","signature":"{}"}},
                         "darwin-aarch64":{{"url":"{base}/setup.exe","signature":"{}"}},
                         "darwin-x86_64":{{"url":"{base}/setup.exe","signature":"{}"}}}}}}"#,
        signature.trim(),
        signature.trim(),
        signature.trim(),
        signature.trim()
    )
    .into_bytes()
}

fn base_with_feed(version: &str, signature: &str, setup: Reply) -> String {
    // The feed names the server's own address, so bind first, then route.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = vec![
        ("/latest.json", Reply::Ok(feed(&base, version, signature))),
        ("/setup.exe", setup),
    ];
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let routes = routes.clone();
            thread::spawn(move || answer(stream, &routes));
        }
    });
    base
}

fn target() -> &'static str {
    n8_update::target().unwrap()
}

#[test]
fn check_download_verify_and_build_the_installer() {
    let base = base_with_feed("0.99.0", BOUND, Reply::Ok(PAYLOAD.to_vec()));
    let limits = Limits::default();
    let release = check(&format!("{base}/latest.json"), "0.98.0", target(), &limits)
        .unwrap()
        .expect("0.99.0 is newer than 0.98.0");
    assert_eq!(release.version.to_string(), "0.99.0");
    assert_eq!(release.notes.as_deref(), Some("Test."));

    let mut seen = Vec::new();
    let file = download(&release.url, &limits, "Test-0.99.0-setup.exe", |p| {
        seen.push(p)
    })
    .unwrap();
    assert_eq!(file.len(), PAYLOAD.len() as u64);
    assert_eq!(std::fs::read(file.path()).unwrap(), PAYLOAD);
    let last = seen.last().unwrap();
    assert_eq!(last.downloaded, PAYLOAD.len() as u64);
    assert_eq!(last.total, Some(PAYLOAD.len() as u64));

    let folder = file.path().parent().unwrap().to_path_buf();
    let verified = file
        .verify(&release, TEST_KEY, SignedVersion::Required)
        .unwrap();
    assert_eq!(
        verified.verified().signed_version.as_deref(),
        Some("0.99.0")
    );
    let installer = Installer::nsis(verified, InstallMode::Quiet)
        .unwrap()
        .restart_with(["--minimized"]);
    assert_eq!(installer.parameters(), "/S /UPDATE /R /ARGS --minimized");
    drop(installer);
    assert!(!folder.exists(), "a dropped download removes its folder");
}

#[test]
fn the_same_or_an_older_feed_is_no_update() {
    let base = base_with_feed("0.99.0", BOUND, Reply::Ok(PAYLOAD.to_vec()));
    let url = format!("{base}/latest.json");
    assert!(check(&url, "0.99.0", target(), &Limits::default())
        .unwrap()
        .is_none());
    assert!(check(&url, "1.0.0", target(), &Limits::default())
        .unwrap()
        .is_none());
}

#[test]
fn refuses_a_changed_byte_and_removes_the_file() {
    let mut changed = PAYLOAD.to_vec();
    changed[10] ^= 0x20;
    let base = base_with_feed("0.99.0", BOUND, Reply::Ok(changed));
    let release = check(
        &format!("{base}/latest.json"),
        "0.98.0",
        target(),
        &Limits::default(),
    )
    .unwrap()
    .unwrap();
    let file = download(&release.url, &Limits::default(), "x.exe", |_| {}).unwrap();
    let folder = file.path().parent().unwrap().to_path_buf();
    let error = file
        .verify(&release, TEST_KEY, SignedVersion::Required)
        .unwrap_err();
    assert!(matches!(error, Error::BadSignature(_)), "{error}");
    assert!(!folder.exists());
}

#[test]
fn refuses_another_keys_signature() {
    let base = base_with_feed("0.99.0", OTHER, Reply::Ok(PAYLOAD.to_vec()));
    let release = check(
        &format!("{base}/latest.json"),
        "0.98.0",
        target(),
        &Limits::default(),
    )
    .unwrap()
    .unwrap();
    let file = download(&release.url, &Limits::default(), "x.exe", |_| {}).unwrap();
    assert!(file
        .verify(&release, TEST_KEY, SignedVersion::Required)
        .is_err());
}

#[test]
fn refuses_a_feed_announcing_another_version_than_the_signed_one() {
    let base = base_with_feed("0.99.1", BOUND, Reply::Ok(PAYLOAD.to_vec()));
    let release = check(
        &format!("{base}/latest.json"),
        "0.98.0",
        target(),
        &Limits::default(),
    )
    .unwrap()
    .unwrap();
    let file = download(&release.url, &Limits::default(), "x.exe", |_| {}).unwrap();
    let error = file
        .verify(&release, TEST_KEY, SignedVersion::Required)
        .unwrap_err();
    assert!(
        matches!(error, Error::SignedVersionMismatch { .. }),
        "{error}"
    );
}

#[test]
fn a_missing_file_is_an_http_error() {
    let base = base_with_feed("0.99.0", BOUND, Reply::Status(404));
    let release = check(
        &format!("{base}/latest.json"),
        "0.98.0",
        target(),
        &Limits::default(),
    )
    .unwrap()
    .unwrap();
    let error = download(&release.url, &Limits::default(), "x.exe", |_| {}).unwrap_err();
    assert!(matches!(error, Error::Http(_)), "{error}");
}

#[test]
fn a_server_that_stops_sending_is_given_up_after_the_stall_limit() {
    let base = serve(vec![(
        "/setup.exe",
        Reply::Hang {
            length: 1000,
            body: vec![b'M'; 10],
        },
    )]);
    let limits = Limits {
        stall: Duration::from_millis(500),
        ..Limits::default()
    };
    let started = Instant::now();
    let error = download(&format!("{base}/setup.exe"), &limits, "x.exe", |_| {}).unwrap_err();
    assert!(matches!(error, Error::Stalled { .. }), "{error}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_connection_closed_early_is_incomplete() {
    let base = serve(vec![(
        "/setup.exe",
        Reply::Short {
            length: 1000,
            body: vec![b'M'; 10],
        },
    )]);
    let error = download(
        &format!("{base}/setup.exe"),
        &Limits::default(),
        "x.exe",
        |_| {},
    )
    .unwrap_err();
    assert!(
        matches!(error, Error::Incomplete { .. } | Error::Http(_)),
        "{error}"
    );
}

#[test]
fn a_body_larger_than_the_cap_is_refused() {
    let base = serve(vec![("/setup.exe", Reply::Ok(vec![b'M'; 4096]))]);
    let limits = Limits {
        max_bytes: 1024,
        ..Limits::default()
    };
    let error = download(&format!("{base}/setup.exe"), &limits, "x.exe", |_| {}).unwrap_err();
    assert!(matches!(error, Error::TooLarge { limit: 1024 }), "{error}");
}

#[test]
fn a_loopback_feed_may_not_redirect_elsewhere() {
    let base = serve(vec![(
        "/latest.json",
        Reply::Redirect("http://example.com/latest.json".into()),
    )]);
    assert!(Feed::fetch(&format!("{base}/latest.json"), &Limits::default()).is_err());
}

#[test]
fn a_feed_that_is_not_a_feed_is_refused() {
    let base = serve(vec![("/latest.json", Reply::Ok(b"<html>".to_vec()))]);
    let error = Feed::fetch(&format!("{base}/latest.json"), &Limits::default()).unwrap_err();
    assert!(matches!(error, Error::InvalidFeed(_)), "{error}");
}

#[test]
fn http_on_another_computer_is_refused_even_with_the_test_feature() {
    let error = download(
        "http://example.com/setup.exe",
        &Limits::default(),
        "x.exe",
        |_| {},
    )
    .unwrap_err();
    assert!(matches!(error, Error::InsecureUrl(_)), "{error}");
}

#[test]
fn a_file_that_is_not_a_program_is_not_an_installer() {
    // Signed correctly, but not a Windows program: refused before starting.
    // (The fixture starts with MZ, so make a copy that does not; it then
    // fails the signature, which is checked first. The MZ check is the
    // plugin's second guard and is covered by checking it directly.)
    let base = base_with_feed("0.99.0", BOUND, Reply::Ok(PAYLOAD.to_vec()));
    let release = check(
        &format!("{base}/latest.json"),
        "0.98.0",
        target(),
        &Limits::default(),
    )
    .unwrap()
    .unwrap();
    let file = download(&release.url, &Limits::default(), "x.exe", |_| {}).unwrap();
    let verified = file
        .verify(&release, TEST_KEY, SignedVersion::Required)
        .unwrap();
    std::fs::write(verified.path(), b"not a program").unwrap();
    assert!(matches!(
        Installer::nsis(verified, InstallMode::Quiet),
        Err(Error::NotAnInstaller)
    ));
}
