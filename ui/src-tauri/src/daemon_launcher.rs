// SPDX-License-Identifier: MPL-2.0

//! One-click "start background protection service" helper.
//!
//! Launches `s8guard-daemon --console` as a detached, window-less background
//! process with the *same standard user privileges* as the UI (the UI never
//! elevates). The executable is only ever resolved from a fixed list of
//! trusted locations — never from a frontend-supplied path — and must be a
//! regular file (symlinks / reparse points are refused).

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;

use crate::error::{UiError, UiResult};

#[cfg(windows)]
const DAEMON_EXE_NAME: &str = "s8guard-daemon.exe";
#[cfg(not(windows))]
const DAEMON_EXE_NAME: &str = "s8guard-daemon";

/// Environment variable allowing developers/packagers to point at a specific build.
pub const DAEMON_PATH_ENV: &str = "S8GUARD_DAEMON_PATH";

/// How long to wait for a freshly launched daemon to open its pipe.
pub const LAUNCH_READY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchInfo {
    /// Resolved daemon executable, if one was found.
    pub executable: Option<String>,
    /// Locations that were searched (for the help text when nothing is found).
    pub searched: Vec<String>,
    /// Log file receiving the daemon console output.
    pub log_file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchOutcome {
    pub pid: u32,
    pub executable: String,
    pub log_file: Option<String>,
}

fn candidate_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(raw) = std::env::var_os(DAEMON_PATH_ENV) {
        if !raw.is_empty() {
            out.push(PathBuf::from(raw));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join(DAEMON_EXE_NAME));
        }
    }
    // Development fallback (debug builds only): the root Cargo workspace output.
    #[cfg(debug_assertions)]
    {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        out.push(workspace.join("target").join("debug").join(DAEMON_EXE_NAME));
        out.push(
            workspace
                .join("target")
                .join("release")
                .join(DAEMON_EXE_NAME),
        );
    }
    out
}

/// A daemon candidate must be an absolute, regular, non-symlink file.
fn is_trusted_regular_file(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_file() && !is_reparse_point(&meta),
        Err(_) => false,
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn log_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)?;
    Some(
        base.join("Studio0808Guard")
            .join("ui-logs")
            .join("daemon-console.log"),
    )
}

fn open_log_file(path: &Path) -> Option<File> {
    let dir = path.parent()?;
    fs::create_dir_all(dir).ok()?;
    if fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_file() || is_reparse_point(&m))
        .unwrap_or(false)
    {
        // Never write through a planted link.
        return None;
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .ok()
}

/// Resolves the daemon executable without launching it.
#[must_use]
pub fn launch_info() -> LaunchInfo {
    let candidates = candidate_paths();
    let executable = candidates
        .iter()
        .find(|p| is_trusted_regular_file(p))
        .map(|p| p.display().to_string());
    LaunchInfo {
        executable,
        searched: candidates.iter().map(|p| p.display().to_string()).collect(),
        log_file: log_file_path().map(|p| p.display().to_string()),
    }
}

/// Spawns `s8guard-daemon --console` in the background and returns its PID.
pub fn spawn_daemon() -> UiResult<(LaunchOutcome, std::process::Child)> {
    let Some(exe) = candidate_paths()
        .into_iter()
        .find(|p| is_trusted_regular_file(p))
    else {
        return Err(UiError::Launch(format!(
            "{DAEMON_EXE_NAME} was not found next to the UI executable (set {DAEMON_PATH_ENV} or build it with `cargo build -p s8guard-daemon`)"
        )));
    };

    let log_path = log_file_path();
    let (stdout, stderr) = match log_path.as_deref().and_then(open_log_file) {
        Some(file) => match file.try_clone() {
            Ok(dup) => (Stdio::from(file), Stdio::from(dup)),
            Err(_) => (Stdio::null(), Stdio::null()),
        },
        None => (Stdio::null(), Stdio::null()),
    };

    let mut cmd = Command::new(&exe);
    cmd.arg("--console")
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP: no console flash and the
        // daemon is not torn down by Ctrl+C events aimed at the UI's console.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let child = cmd
        .spawn()
        .map_err(|err| UiError::Launch(format!("{}: {err}", exe.display())))?;

    Ok((
        LaunchOutcome {
            pid: child.id(),
            executable: exe.display().to_string(),
            log_file: log_path.map(|p| p.display().to_string()),
        },
        child,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_or_missing_candidates_are_rejected() {
        assert!(!is_trusted_regular_file(Path::new("s8guard-daemon.exe")));
        assert!(!is_trusted_regular_file(
            &std::env::temp_dir().join("s8guard-ui-definitely-missing-daemon-binary.exe")
        ));
    }

    #[test]
    fn launch_info_lists_searched_locations() {
        let info = launch_info();
        assert!(!info.searched.is_empty());
    }
}
