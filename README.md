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
| Verify | `Downloaded::verify`, `verify`, `SignedVersion` | `verify_signature` and `verify_signed_version`, line for line |
| Install (Windows) | `Installer::nsis`, `InstallMode`, `restart_with`, `launch` | `/S` or `/P`, `/UPDATE`, `/R /ARGS <args>` with its escaping, through `ShellExecuteW` |
| Safe mode | `StartGuard` | (new) counts starts that never became healthy |

Only a `VerifiedDownload` can become an `Installer`, so an unverified file cannot be started by mistake.
A download's folder is removed when the value is dropped, unless `launch` hands it to the setup.

```rust
use n8_update::{check, download, InstallMode, Installer, Limits, SignedVersion};

let limits = Limits::default();
if let Some(release) = check(FEED_URL, CURRENT_VERSION, n8_update::target().unwrap(), &limits)? {
    let file = download(&release.url, &limits, "App-setup.exe", |progress| { /* show it */ })?;
    let verified = file.verify(&release, PUBLIC_KEY, SignedVersion::Required)?;
    let installer = Installer::nsis(verified, InstallMode::Quiet)?
        .restart_with(std::env::args_os().skip(1));
    // Stop the app's own work first (files, child processes, locks), then:
    installer.launch()?;
    std::process::exit(0);
}
```

`SignedVersion::Required` needs releases signed with `tauri signer sign --app-version <version>`, which is what stops an older signed setup from being offered as a newer version.

### Features

- `loopback-http`: test builds only.
  Lets a feed and its downloads come from plain HTTP on this computer (`127.0.0.1`, `::1`, `localhost`), with no redirects.
  Every other `http:` address is still refused.
  An app must never turn this on in a release build.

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
