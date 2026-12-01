//! Starting the verified NSIS setup with `tauri-plugin-updater` 2.14.1's exact
//! arguments (`updater_parameters`, `updater.rs:1053`-`:1080`; the install
//! modes, `config.rs:41`-`:58`; the argument escaping,
//! `escape_nsis_current_exe_arg`, `updater.rs:2047`-`:2084`) and the same
//! call, `ShellExecuteW` "open" with `SW_SHOW` (`updater.rs:1037`-`:1046`).
//!
//! The setups Tauri's NSIS template builds read these flags: `/S` silent,
//! `/P` passive (a progress bar, no questions), `/UPDATE` keep the user's
//! choices, `/R` start the app afterwards with the arguments after `/ARGS`.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::file::VerifiedDownload;
use crate::Error;

/// How the setup shows itself, as Tauri's `windows.installMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    /// No window at all (`/S`): Scribe's `"quiet"`.
    Quiet,
    /// A progress bar and no questions (`/P`): N8 Tray's.
    Passive,
    /// The setup's own pages (no flag), and no `/R`: the user finishes it.
    BasicUi,
}

impl InstallMode {
    fn nsis_args(self) -> &'static [&'static str] {
        match self {
            Self::Passive => &["/P"],
            Self::Quiet => &["/S"],
            Self::BasicUi => &[],
        }
    }

    fn restart_args(self) -> &'static [&'static str] {
        match self {
            Self::BasicUi => &[],
            _ => &["/R"],
        }
    }
}

/// A verified NSIS setup, ready to start.
#[derive(Debug)]
pub struct Installer {
    download: VerifiedDownload,
    mode: InstallMode,
    restart: Option<Vec<OsString>>,
    extra: Vec<OsString>,
}

impl Installer {
    /// The setup in `download`, which must be a Windows program named `.exe`
    /// (the plugin refuses anything else as `InvalidUpdaterFormat`) and must
    /// install a version strictly newer than `current_version`, the running
    /// app's: the version the setup was signed for, or with
    /// [`crate::SignedVersion::IfPresent`] and an old signature, the
    /// announced one. So a downgrade is refused here whatever the caller
    /// checked before.
    ///
    /// By default the app is started again after the install with no
    /// arguments, as the plugin's `restart_after_install` default; see
    /// [`Self::restart_with`].
    pub fn nsis(
        download: VerifiedDownload,
        mode: InstallMode,
        current_version: &str,
    ) -> Result<Self, Error> {
        let is_exe = download
            .path()
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
        if !is_exe || !download.bytes()?.starts_with(b"MZ") {
            return Err(Error::NotAnInstaller);
        }
        let current = crate::parse_version(current_version)?;
        let offered = download.version()?;
        if !crate::is_newer(&offered, &current) {
            return Err(Error::NotNewer {
                offered: offered.to_string(),
                current: current.to_string(),
            });
        }
        Ok(Self {
            download,
            mode,
            restart: Some(Vec::new()),
            extra: Vec::new(),
        })
    }

    /// Start the app again after the install with these arguments, which are
    /// usually this launch's own (`std::env::args_os().skip(1)`), so a copy
    /// started at sign-in comes back the same way.
    pub fn restart_with<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.restart = Some(args.into_iter().map(Into::into).collect());
        self
    }

    /// Do not start the app after the install (no `/R` and no `/ARGS`).
    pub fn no_restart(mut self) -> Self {
        self.restart = None;
        self
    }

    /// Arguments added at the end, as Tauri's `installerArgs`.
    pub fn extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.extra = args.into_iter().map(Into::into).collect();
        self
    }

    /// The setup's path.
    pub fn path(&self) -> &std::path::Path {
        self.download.path()
    }

    /// The parameters string the setup is started with, as UTF-16.
    pub fn parameters_wide(&self) -> Vec<u16> {
        parameters(self.mode, self.restart.as_deref(), &self.extra)
    }

    /// The parameters string, for logs and tests.
    pub fn parameters(&self) -> String {
        String::from_utf16_lossy(&self.parameters_wide())
    }

    /// Checks the held file's signature once more, then starts the setup and
    /// returns at once; the app must then exit so the setup can replace its
    /// files. The setup's folder is kept (the setup runs from it), as the
    /// plugin keeps its own; if the start fails, the folder is removed.
    ///
    /// Stop the app's own work (open files, child processes, locks) before
    /// calling this.
    pub fn launch(self) -> Result<PathBuf, Error> {
        self.download.reverify()?;
        #[cfg(windows)]
        {
            let parameters = self.parameters_wide();
            // Started while the file is still held, so the bytes just checked
            // are the bytes Windows runs.
            shell_execute_open(self.download.path(), &parameters)?;
            Ok(self.download.into_download().keep())
        }
        #[cfg(not(windows))]
        {
            let _ = self;
            Err(Error::Unsupported)
        }
    }
}

fn parameters(mode: InstallMode, restart: Option<&[OsString]>, extra: &[OsString]) -> Vec<u16> {
    let mut parts: Vec<Vec<u16>> = Vec::new();
    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    parts.extend(mode.nsis_args().iter().map(|a| wide(a)));
    parts.push(wide("/UPDATE"));
    if let Some(current_args) = restart {
        parts.extend(mode.restart_args().iter().map(|a| wide(a)));
        parts.push(wide("/ARGS"));
        parts.extend(
            current_args
                .iter()
                .map(|arg| escape_nsis_arg(&os_wide(arg))),
        );
    }
    parts.extend(extra.iter().map(os_wide));
    parts.join(&(' ' as u16))
}

#[cfg(windows)]
fn os_wide(s: &OsString) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().collect()
}

#[cfg(not(windows))]
fn os_wide(s: &OsString) -> Vec<u16> {
    s.to_string_lossy().encode_utf16().collect()
}

/// Quotes one argument for the setup's `/ARGS` the way the plugin does:
/// Rust's Windows argument quoting, with `/` also forcing quotes so NSIS does
/// not read the argument as one of its own flags.
pub fn escape_nsis_arg(arg: &[u16]) -> Vec<u16> {
    let is = |c: u16, ch: char| c == ch as u16;
    let quote = arg.is_empty() || arg.iter().any(|&c| is(c, ' ') || is(c, '\t') || is(c, '/'));
    let mut cmd = Vec::with_capacity(arg.len() + 2);
    if quote {
        cmd.push('"' as u16);
    }
    let mut backslashes: usize = 0;
    for &x in arg {
        if is(x, '\\') {
            backslashes += 1;
        } else {
            if is(x, '"') {
                // n+1 more backslashes, 2n+1 in all, before an inner quote.
                cmd.extend(std::iter::repeat_n('\\' as u16, backslashes + 1));
            }
            backslashes = 0;
        }
        cmd.push(x);
    }
    if quote {
        // n more backslashes, 2n in all, before the closing quote.
        cmd.extend(std::iter::repeat_n('\\' as u16, backslashes));
        cmd.push('"' as u16);
    }
    cmd
}

#[cfg(windows)]
fn shell_execute_open(path: &std::path::Path, parameters: &[u16]) -> Result<(), Error> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOW};

    // The plugin passes an NSIS setup's path unquoted (only an MSI's is
    // wrapped in quotes, as msiexec's argument).
    let file: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let parameters: Vec<u16> = parameters.iter().copied().chain([0]).collect();
    let verb: Vec<u16> = "open".encode_utf16().chain([0]).collect();
    // SAFETY: every pointer is to a NUL-terminated UTF-16 buffer that lives
    // until the call returns; a null window and directory are allowed.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            SW_SHOW,
        )
    };
    if result as isize <= 32 {
        return Err(Error::Launch(format!(
            "ShellExecuteW returned {}",
            result as isize
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(mode: InstallMode, restart: Option<&[&str]>) -> String {
        let restart: Option<Vec<OsString>> =
            restart.map(|args| args.iter().map(OsString::from).collect());
        String::from_utf16_lossy(&parameters(mode, restart.as_deref(), &[]))
    }

    fn escape(arg: &str) -> String {
        String::from_utf16_lossy(&escape_nsis_arg(&arg.encode_utf16().collect::<Vec<_>>()))
    }

    #[test]
    fn the_plugins_argument_forms() {
        // Scribe: installMode "quiet", restarted with its launch arguments.
        assert_eq!(params(InstallMode::Quiet, Some(&[])), "/S /UPDATE /R /ARGS");
        assert_eq!(
            params(InstallMode::Quiet, Some(&["--minimized"])),
            "/S /UPDATE /R /ARGS --minimized"
        );
        // N8 Tray: passive.
        assert_eq!(
            params(InstallMode::Passive, Some(&["--autostart"])),
            "/P /UPDATE /R /ARGS --autostart"
        );
        // Basic UI never passes /R, but still /ARGS (as the plugin does).
        assert_eq!(
            params(InstallMode::BasicUi, Some(&["a"])),
            "/UPDATE /ARGS a"
        );
        // No restart: no /R and no /ARGS.
        assert_eq!(params(InstallMode::Quiet, None), "/S /UPDATE");
    }

    #[test]
    fn extra_args_go_last() {
        let restart = vec![OsString::from("x")];
        let extra = vec![OsString::from("/D=C:\\Apps")];
        assert_eq!(
            String::from_utf16_lossy(&parameters(InstallMode::Quiet, Some(&restart), &extra)),
            "/S /UPDATE /R /ARGS x /D=C:\\Apps"
        );
    }

    #[test]
    fn arguments_are_escaped_like_the_plugin() {
        assert_eq!(escape("--minimized"), "--minimized");
        assert_eq!(escape(""), "\"\"");
        assert_eq!(escape("two words"), "\"two words\"");
        assert_eq!(escape("tab\there"), "\"tab\there\"");
        // A slash forces quotes, so NSIS does not take it for a flag.
        assert_eq!(escape("/S"), "\"/S\"");
        assert_eq!(escape("a/b"), "\"a/b\"");
        // Inner quotes get one more backslash than precede them.
        assert_eq!(escape("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(escape("a\\\"b"), "a\\\\\\\"b");
        // Trailing backslashes double only when the argument is quoted.
        assert_eq!(escape("C:\\dir\\"), "C:\\dir\\");
        assert_eq!(escape("C:\\my dir\\"), "\"C:\\my dir\\\\\"");
        // Non-ASCII passes through.
        assert_eq!(escape("Größe"), "Größe");
    }

    #[test]
    fn a_full_command_line_with_awkward_arguments() {
        assert_eq!(
            params(
                InstallMode::Quiet,
                Some(&["--minimized", "C:\\Users\\Jo Ann\\x", "/flag", ""])
            ),
            "/S /UPDATE /R /ARGS --minimized \"C:\\Users\\Jo Ann\\x\" \"/flag\" \"\""
        );
    }
}
