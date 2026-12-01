# native-kit

Shared native building blocks for the n8builds desktop apps (Scribe and Traybay).

A piece moves into this repo only when a second app needs it in the same form.
Today that is one crate:

| Crate | What it does |
|---|---|
| [`n8-update`](crates/n8-update) | A self-updater that reads Tauri's update feed (`latest.json`), downloads the update, checks its minisign signature and starts the NSIS setup with the same arguments `tauri-plugin-updater` uses. |

## n8-update

The updater's mechanism, with no app names in it.
An app brings its feed address, its public key, its version and its policy (when to look, whether to install), and the crate does the rest the way `tauri-plugin-updater` 2.14.1 does.
So an app that shipped with the plugin can switch to it without its installed copies noticing: same feed, same key, same setup arguments.

| Step | API | Matches the plugin's |
|---|---|---|
| Read the feed | `Feed::parse`, `Feed::fetch`, `check` | `RemoteRelease` (static and dynamic forms, `name` alias), target order `<os>-<arch>-nsis` then `<os>-<arch>` |
| Compare versions | `parse_version`, `is_newer` | SemVer order, so `0.16.4-57` sorts before `0.16.4` |
| Download | `download`, `fetch`, `Limits`, `Progress` | HTTPS only, a size cap, a stall limit, a fresh temporary folder |
| Verify | `Downloaded::verify`, `Trust`, `verify`, `SignedVersion` | `verify_signature` and `verify_signed_version`, line for line, plus an optional signed file name prefix |
| Install (Windows) | `Installer::nsis`, `InstallMode`, `restart_with`, `launch` | `/S` or `/P`, `/UPDATE`, `/R /ARGS <args>` with its escaping, through `ShellExecuteW` |
| Clean up | `cleanup_stale` | (new) removes download folders an earlier run left |
| Safe mode | `StartGuard` | (new) counts starts that never became healthy |

The guards:

- Only a `VerifiedDownload` can become an `Installer`, so an unverified file cannot be started by mistake.
- On Windows the downloaded file is held open with read sharing only from the moment it is written until the setup has started, every check reads it through that handle, and `launch` checks the signature once more right before it starts the setup: no other program can swap the file in between.
- `Installer::nsis` takes the running version and refuses a setup that is not strictly newer (by its signed version), so a downgrade is refused whatever the caller checked.
- `Trust::file_prefix` binds an update to a product when builds share a key (Scribe and Scribe Dev: `"Scribe_"` and `"Scribe Dev_"`).
- A download's folder is removed when the value is dropped (on Windows this can block for about 5.5 s while a virus scanner lets go of the file, so drop it off the interface thread), unless `launch` hands it to the setup; a failed start removes it too.

```rust
use n8_update::{check, download, InstallMode, Installer, Limits, SignedVersion, Trust};

// At start, off the interface thread.
n8_update::cleanup_stale(std::time::Duration::from_secs(24 * 3600));

let limits = Limits::default();
if let Some(release) = check(FEED_URL, CURRENT_VERSION, n8_update::target().unwrap(), &limits)? {
    let file = download(&release.url, &limits, "App-setup.exe", |progress| { /* show it */ })?;
    let trust = Trust { public_key: PUBLIC_KEY, signed_version: SignedVersion::Required, file_prefix: Some("App_") };
    let verified = file.verify(&release, &trust)?;
    let installer = Installer::nsis(verified, InstallMode::Quiet, CURRENT_VERSION)?
        .restart_with(std::env::args_os().skip(1));
    // Stop the app's own work first (files, child processes, locks), then:
    installer.launch()?;
    std::process::exit(0);
}
```

`SignedVersion::Required` needs releases signed with `tauri signer sign --app-version <version>`, which is what stops an older signed setup from being offered as a newer version.
`SignedVersion::IfPresent` exists only to migrate from releases signed without it: N8 Tray (Traybay) must sign with `--app-version` before it switches to this crate.

`Limits::stall` gives up on a server that stops sending; a server that trickles a byte now and then keeps a download alive until `Limits::total` (15 minutes by default).

`StartGuard`: call `begin` after taking the single-instance lock (a launch that only forwards to the running copy never counts), treat an error from `begin` as "start normally", call `healthy` once the app works and `abandon` for a start that ends on purpose before that.

### Features

- `loopback-http`: test builds only.
  Lets a feed and its downloads come from plain HTTP on this computer (`127.0.0.1`, `::1`, `localhost`), with no redirects.
  Every other `http:` address is still refused.
  An app must never turn this on in a release build: a build with it contains the string in `LOOPBACK_HTTP_MARKER`, so a release check can refuse it.

### Using it

Depend on a release tag:

```toml
n8-update = { git = "https://github.com/n8watkins/native-kit", tag = "vX.Y.Z" }
```

Releases follow [release-kit](https://github.com/n8watkins/release-kit) (see [RELEASING.md](RELEASING.md)): tags are `vX.Y.Z`, and the version is `n8-update`'s.

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

CI runs the same on Windows, macOS and Linux.
The signature fixtures in `crates/n8-update/tests/fixtures` were made with `tauri signer` and throwaway keys whose private halves were not kept.

## License

MIT, see [LICENSE](LICENSE).
