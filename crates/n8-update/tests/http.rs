//! The whole path against a server on this computer: check, download, verify,
//! and every refusal a download can meet. Needs the `loopback-http` feature
//! (`cargo test --all-features`).
#![cfg(feature = "loopback-http")]

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use n8_update::{
    check, download, Error, Feed, InstallMode, Installer, Limits, SignedVersion, Trust,
};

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
    let verified = file.verify(&release, &trust()).unwrap();
    assert_eq!(
        verified.verified().signed_version.as_deref(),
        Some("0.99.0")
    );
    let installer = Installer::nsis(verified, InstallMode::Quiet, "0.98.0")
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
    let error = file.verify(&release, &trust()).unwrap_err();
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
    assert!(file.verify(&release, &trust()).is_err());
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
    let error = file.verify(&release, &trust()).unwrap_err();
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

fn trust() -> Trust<'static> {
    Trust {
        public_key: TEST_KEY,
        signed_version: SignedVersion::Required,
        file_prefix: None,
    }
}

/// A key made for one test, signing like `tauri signer sign`: the
/// signature's trusted comment names the file and, optionally, the version.
struct Signer {
    keys: minisign::KeyPair,
}

impl Signer {
    fn new() -> Self {
        Self {
            keys: minisign::KeyPair::generate_unencrypted_keypair().unwrap(),
        }
    }

    fn public_key(&self) -> String {
        let text = self.keys.pk.to_box().unwrap().to_string();
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    fn sign(&self, data: &[u8], file: &str, version: Option<&str>) -> String {
        let mut comment = format!("timestamp:1796084487\tfile:{file}");
        if let Some(version) = version {
            comment.push_str(&format!("\tversion:{version}"));
        }
        let signature = minisign::sign(
            Some(&self.keys.pk),
            &self.keys.sk,
            std::io::Cursor::new(data),
            Some(&comment),
            Some("signature from tauri secret key"),
        )
        .unwrap();
        base64::engine::general_purpose::STANDARD.encode(signature.to_string())
    }
}

/// Serves `body` as an update for `version`, downloads it and returns what
/// `Downloaded::verify` makes of it with `public_key` and `file_prefix`.
fn fetch_and_verify(
    body: Vec<u8>,
    version: &str,
    signature: &str,
    public_key: &str,
    file_prefix: Option<&str>,
    file_name: &str,
) -> Result<n8_update::VerifiedDownload, Error> {
    let base = base_with_feed(version, signature, Reply::Ok(body));
    let release = check(
        &format!("{base}/latest.json"),
        "0.0.1",
        target(),
        &Limits::default(),
    )?
    .expect("newer than 0.0.1");
    let file = download(&release.url, &Limits::default(), file_name, |_| {})?;
    file.verify(
        &release,
        &Trust {
            public_key,
            signed_version: SignedVersion::Required,
            file_prefix,
        },
    )
}

#[test]
fn a_file_that_is_not_a_program_is_not_an_installer() {
    let signer = Signer::new();
    let body = b"not a program".to_vec();
    let signature = signer.sign(&body, "App_0.99.0_x64-setup.exe", Some("0.99.0"));
    let verified = fetch_and_verify(
        body,
        "0.99.0",
        &signature,
        &signer.public_key(),
        None,
        "x.exe",
    )
    .unwrap();
    assert!(matches!(
        Installer::nsis(verified, InstallMode::Quiet, "0.98.0"),
        Err(Error::NotAnInstaller)
    ));
}

#[test]
fn a_setup_must_be_named_exe() {
    let signer = Signer::new();
    let body = PAYLOAD.to_vec();
    let signature = signer.sign(&body, "App_0.99.0_x64-setup.exe", Some("0.99.0"));
    let verified = fetch_and_verify(
        body,
        "0.99.0",
        &signature,
        &signer.public_key(),
        None,
        "x.msi",
    )
    .unwrap();
    assert!(matches!(
        Installer::nsis(verified, InstallMode::Quiet, "0.98.0"),
        Err(Error::NotAnInstaller)
    ));
}

#[test]
fn a_setup_that_is_not_newer_than_the_running_copy_is_refused() {
    let signer = Signer::new();
    let body = PAYLOAD.to_vec();
    let signature = signer.sign(&body, "App_0.99.0_x64-setup.exe", Some("0.99.0"));
    for current in ["0.99.0", "1.0.0"] {
        let verified = fetch_and_verify(
            body.clone(),
            "0.99.0",
            &signature,
            &signer.public_key(),
            None,
            "x.exe",
        )
        .unwrap();
        let error = Installer::nsis(verified, InstallMode::Quiet, current).unwrap_err();
        assert!(matches!(error, Error::NotNewer { .. }), "{error}");
    }
}

/// With `IfPresent` an old signature without a version passes the check,
/// but the installer still refuses it when the announced version is not
/// newer, whatever the caller compared before.
#[test]
fn an_unbound_setup_is_held_to_the_announced_version() {
    let signer = Signer::new();
    let body = PAYLOAD.to_vec();
    let signature = signer.sign(&body, "App_0.5.0_x64-setup.exe", None);
    let base = base_with_feed("0.5.0", &signature, Reply::Ok(body));
    let release = Feed::fetch(&format!("{base}/latest.json"), &Limits::default())
        .unwrap()
        .release_for(&[target()])
        .unwrap();
    let key = signer.public_key();
    let download_it = || download(&release.url, &Limits::default(), "x.exe", |_| {}).unwrap();
    let required = Trust {
        public_key: &key,
        signed_version: SignedVersion::Required,
        file_prefix: None,
    };
    assert!(matches!(
        download_it().verify(&release, &required),
        Err(Error::MissingSignedVersion)
    ));
    let migration = Trust {
        signed_version: SignedVersion::IfPresent,
        ..required
    };
    let verified = download_it().verify(&release, &migration).unwrap();
    assert!(matches!(
        Installer::nsis(verified, InstallMode::Quiet, "0.9.0"),
        Err(Error::NotNewer { .. })
    ));
    let verified = download_it().verify(&release, &migration).unwrap();
    assert!(Installer::nsis(verified, InstallMode::Quiet, "0.4.0").is_ok());
}

#[test]
fn a_file_signed_for_another_product_is_refused() {
    let signer = Signer::new();
    let body = PAYLOAD.to_vec();
    let key = signer.public_key();
    let stable = signer.sign(&body, "Scribe_0.99.0_x64-setup.exe", Some("0.99.0"));
    let dev = signer.sign(&body, "Scribe Dev_0.99.0_x64-setup.exe", Some("0.99.0"));
    // Each build takes its own...
    assert!(fetch_and_verify(
        body.clone(),
        "0.99.0",
        &stable,
        &key,
        Some("Scribe_"),
        "x.exe"
    )
    .is_ok());
    assert!(fetch_and_verify(
        body.clone(),
        "0.99.0",
        &dev,
        &key,
        Some("Scribe Dev_"),
        "x.exe"
    )
    .is_ok());
    // ...and refuses the other's, though the key is the same.
    let error =
        fetch_and_verify(body.clone(), "0.99.0", &dev, &key, Some("Scribe_"), "x.exe").unwrap_err();
    assert!(matches!(error, Error::WrongFile { .. }), "{error}");
    let error =
        fetch_and_verify(body, "0.99.0", &stable, &key, Some("Scribe Dev_"), "x.exe").unwrap_err();
    assert!(matches!(error, Error::WrongFile { .. }), "{error}");
}

/// Where the system lets another program change the file after the check
/// (not Windows, where the held file refuses it), the check right before the
/// start catches it.
#[cfg(not(windows))]
#[test]
fn a_file_changed_after_the_check_is_refused_at_the_start() {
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
    let verified = file.verify(&release, &trust()).unwrap();
    let mut changed = PAYLOAD.to_vec();
    changed[4] ^= 1;
    std::fs::write(verified.path(), &changed).unwrap();
    let installer = Installer::nsis(verified, InstallMode::Quiet, "0.98.0");
    // The installer reads through the held handle, which sees the new bytes
    // here; either it or the start refuses them.
    let refused = match installer {
        Err(error) => error,
        Ok(installer) => installer.launch().unwrap_err(),
    };
    assert!(matches!(refused, Error::BadSignature(_)), "{refused}");
}

/// On Windows, nobody can write the verified file while it is held.
#[cfg(windows)]
#[test]
fn a_held_setup_cannot_be_overwritten() {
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
    let verified = file.verify(&release, &trust()).unwrap();
    assert!(std::fs::write(verified.path(), b"MZ evil").is_err());
    assert!(std::fs::remove_file(verified.path()).is_err());
    let installer = Installer::nsis(verified, InstallMode::Quiet, "0.98.0").unwrap();
    assert_eq!(installer.parameters(), "/S /UPDATE /R /ARGS");
}

/// The real start, through ShellExecuteW, of a held setup: a signed copy of
/// Windows' own `whoami.exe`, which prints an error for the setup's
/// arguments and exits. Runs on CI runners only, so it never opens a
/// console window on someone's desktop.
#[cfg(windows)]
#[test]
fn launch_starts_the_held_setup() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        eprintln!("skipped: starts a program, so it runs on CI only");
        return;
    }
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let body = std::fs::read(format!("{system}\\System32\\whoami.exe")).unwrap();
    let signer = Signer::new();
    let signature = signer.sign(&body, "App_0.99.0_x64-setup.exe", Some("0.99.0"));
    let verified = fetch_and_verify(
        body,
        "0.99.0",
        &signature,
        &signer.public_key(),
        Some("App_"),
        "App-0.99.0-setup.exe",
    )
    .unwrap();
    let path = Installer::nsis(verified, InstallMode::Quiet, "0.98.0")
        .unwrap()
        .launch()
        .unwrap();
    assert!(path.exists(), "a started setup keeps its folder");
    // Give the program a moment to run and exit, then tidy up.
    std::thread::sleep(Duration::from_secs(3));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
