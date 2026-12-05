// SPDX-License-Identifier: MPL-2.0

//! Safe, anti-reparse-point data directory initialization, atomic `config.json`
//! persistence, Windows restricted DACL hardening, and stale updater artifact
//! cleanup for `s8guard-daemon`.
//!
//! Zero `unsafe` code: Windows DACL hardening is delegated to `s8guard-pal-win`.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use s8guard_types::{AppConfig, S8Error};
use serde::Deserialize;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Configuration filename inside the daemon's data directory.
pub const CONFIG_FILENAME: &str = "config.json";

/// Maximum allowed size of `config.json` on disk (256 KiB) to prevent memory DoS.
pub const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

/// Pre-release placeholder manifest URL used in early local dev builds before
/// the official GitHub Pages signature feed went live. Any persisted config
/// still pointing at this unreachable placeholder is automatically migrated on
/// startup so upgrades work without manual intervention.
const LEGACY_PLACEHOLDER_MANIFEST_URL: &str = "https://updates.studio0808.dev/guard/manifest.json";

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Resolved directory layout prepared at daemon startup.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub quarantine_dir: PathBuf,
    pub updater_dir: PathBuf,
    pub db_dir: PathBuf,
    pub fallback_hash_db_path: PathBuf,
}

impl DaemonPaths {
    /// Creates and validates all daemon subdirectories without following
    /// symlinks or NTFS reparse points, and applies restricted Windows DACLs
    /// to `quarantine/` and `updater/` (`FC-05` & `FC-06` recommendations).
    pub fn prepare(base_dir: &Path) -> Result<Self, S8Error> {
        let data_dir = ensure_safe_dir(base_dir)?;
        let quarantine_dir = ensure_safe_dir(&data_dir.join("quarantine"))?;
        let updater_dir = ensure_safe_dir(&data_dir.join("updater"))?;
        let db_dir = ensure_safe_dir(&data_dir.join("db"))?;

        #[cfg(windows)]
        {
            let q_scope = s8guard_pal_win::protect_restricted_directory(&quarantine_dir)?;
            info!(
                path = %quarantine_dir.display(),
                acl_scope = ?q_scope,
                "applied restricted Windows DACL to quarantine directory"
            );
            let u_scope = s8guard_pal_win::protect_restricted_directory(&updater_dir)?;
            info!(
                path = %updater_dir.display(),
                acl_scope = ?u_scope,
                "applied restricted Windows DACL to updater directory"
            );
        }

        let config_path = data_dir.join(CONFIG_FILENAME);
        let fallback_hash_db_path = db_dir.join("signatures.sqlite");

        Ok(Self {
            data_dir,
            config_path,
            quarantine_dir,
            updater_dir,
            db_dir,
            fallback_hash_db_path,
        })
    }
}

/// Resolves the default base data directory according to execution mode:
/// 1. Explicit `--data-dir` CLI override
/// 2. `S8GUARD_DATA_DIR` environment variable
/// 3. `--service` mode: `%ProgramData%\Studio0808Guard`
/// 4. `--console` mode: `%LOCALAPPDATA%\Studio0808Guard` (fallback `%ProgramData%`)
#[must_use]
pub fn resolve_default_data_dir(explicit: Option<PathBuf>, service_mode: bool) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Ok(env_dir) = std::env::var("S8GUARD_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(windows)]
    {
        if service_mode {
            let base = std::env::var("ProgramData")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| r"C:\ProgramData".to_string());
            PathBuf::from(base).join("Studio0808Guard")
        } else if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                PathBuf::from(local).join("Studio0808Guard")
            } else {
                PathBuf::from(r"C:\ProgramData\Studio0808Guard")
            }
        } else {
            PathBuf::from(r"C:\ProgramData\Studio0808Guard")
        }
    }

    #[cfg(not(windows))]
    {
        if service_mode {
            PathBuf::from("/var/lib/s8guard")
        } else if let Ok(home) = std::env::var("HOME") {
            PathBuf::from(home).join(".local/share/s8guard")
        } else {
            PathBuf::from("/tmp/s8guard")
        }
    }
}

/// Loads and validates `config.json`, or creates and persists `AppConfig::default()`
/// if the file does not yet exist.
pub fn load_or_init_config(config_path: &Path) -> Result<AppConfig, S8Error> {
    let resolved = absolutize_without_following(config_path)?;
    ensure_no_reparse_ancestors(&resolved)?;
    ensure_path_not_reparse_if_exists(&resolved)?;

    if !resolved.exists() {
        let default_cfg = AppConfig::default();
        save_config_atomic(&resolved, &default_cfg)?;
        return Ok(default_cfg);
    }

    let bytes = read_file_bounded_safe(&resolved, MAX_CONFIG_FILE_BYTES)?;
    let mut cfg: AppConfig = serde_json::from_slice(&bytes)
        .map_err(|err| S8Error::InvalidConfig(format!("failed to parse config.json: {err}")))?;
    cfg.validate()?;

    if cfg
        .update_manifest_url
        .trim()
        .eq_ignore_ascii_case(LEGACY_PLACEHOLDER_MANIFEST_URL)
    {
        let migrated_url = AppConfig::default().update_manifest_url;
        info!(
            old_url = %cfg.update_manifest_url,
            new_url = %migrated_url,
            path = %resolved.display(),
            "migrating legacy placeholder update_manifest_url to official feed"
        );
        cfg.update_manifest_url = migrated_url;
        if let Err(err) = save_config_atomic(&resolved, &cfg) {
            warn!(
                error = %err,
                path = %resolved.display(),
                "migrated update_manifest_url in memory but failed to persist config.json"
            );
        }
    }

    Ok(cfg)
}

/// Validates and atomically writes `config` to `config_path` via a unique
/// sibling temporary file (`create_new` + `sync_all` + `rename`), blocking any
/// symlink or NTFS reparse point along the path.
pub fn save_config_atomic(config_path: &Path, config: &AppConfig) -> Result<(), S8Error> {
    config.validate()?;
    let bytes = serde_json::to_vec_pretty(config)
        .map_err(|err| S8Error::Engine(format!("failed to serialize config.json: {err}")))?;
    write_atomic_safe(config_path, &bytes)
}

#[derive(Debug, Deserialize)]
struct PersistedActiveState {
    hash_db_filename: String,
    rules_filename: Option<String>,
}

/// Best-effort cold-start cleanup of orphaned historical `signatures-v*.sqlite`
/// (plus SQLite `-wal`/`-shm` sidecars) and `rules-v*.yar` files in
/// `updater_dir` that are no longer referenced by `active_state.json`
/// (`FC-06` handoff recommendation).
///
/// Never follows symlinks/reparse points and never removes files referenced by
/// `active_state.json`.
pub fn cleanup_stale_updater_generations(updater_dir: &Path) -> usize {
    let state_path = updater_dir.join("active_state.json");
    if !state_path.exists() {
        return 0;
    }

    let Ok(bytes) = read_file_bounded_safe(&state_path, MAX_CONFIG_FILE_BYTES) else {
        return 0;
    };
    let Ok(active): Result<PersistedActiveState, _> = serde_json::from_slice(&bytes) else {
        return 0;
    };

    let mut keep: HashSet<String> = HashSet::new();
    keep.insert(active.hash_db_filename.clone());
    keep.insert(format!("{}-wal", active.hash_db_filename));
    keep.insert(format!("{}-shm", active.hash_db_filename));
    if let Some(rules) = active.rules_filename {
        keep.insert(rules);
    }

    let Ok(entries) = fs::read_dir(updater_dir) else {
        return 0;
    };

    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_meta_reparse_or_symlink(&meta) || !meta.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if keep.contains(&name) {
            continue;
        }
        let is_old_sig_db = name.starts_with("signatures-v")
            && (name.ends_with(".sqlite")
                || name.ends_with(".sqlite-wal")
                || name.ends_with(".sqlite-shm"));
        let is_old_rules = name.starts_with("rules-v") && name.ends_with(".yar");

        if is_old_sig_db || is_old_rules {
            match fs::remove_file(&path) {
                Ok(()) => {
                    removed += 1;
                    debug!(file = %path.display(), "removed stale updater artifact");
                }
                Err(err) => {
                    warn!(file = %path.display(), error = %err, "skipped removing stale updater artifact");
                }
            }
        }
    }

    removed
}

fn is_meta_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn absolutize_without_following(path: &Path) -> Result<PathBuf, S8Error> {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in base.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

fn ensure_no_reparse_ancestors(path: &Path) -> Result<(), S8Error> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::Normal(_)) {
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_meta_reparse_or_symlink(&meta) {
                        return Err(S8Error::ReparsePointBlocked { path: current });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => return Err(S8Error::Io(err)),
            }
        }
    }
    Ok(())
}

fn ensure_path_not_reparse_if_exists(path: &Path) -> Result<(), S8Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_meta_reparse_or_symlink(&meta) {
                return Err(S8Error::ReparsePointBlocked {
                    path: path.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(S8Error::Io(err)),
    }
}

pub(crate) fn ensure_safe_dir(dir: &Path) -> Result<PathBuf, S8Error> {
    let resolved = absolutize_without_following(dir)?;
    ensure_no_reparse_ancestors(&resolved)?;
    fs::create_dir_all(&resolved)?;

    let meta = fs::symlink_metadata(&resolved)?;
    if is_meta_reparse_or_symlink(&meta) {
        return Err(S8Error::ReparsePointBlocked { path: resolved });
    }
    if !meta.is_dir() {
        return Err(S8Error::Engine(format!(
            "expected directory, found non-directory: {}",
            resolved.display()
        )));
    }
    Ok(resolved)
}

pub(crate) fn read_file_bounded_safe(path: &Path, max_bytes: u64) -> Result<Vec<u8>, S8Error> {
    let resolved = absolutize_without_following(path)?;
    ensure_no_reparse_ancestors(&resolved)?;

    let meta = fs::symlink_metadata(&resolved)?;
    if is_meta_reparse_or_symlink(&meta) {
        return Err(S8Error::ReparsePointBlocked { path: resolved });
    }
    if !meta.is_file() {
        return Err(S8Error::Engine(format!(
            "expected regular file: {}",
            resolved.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(S8Error::FileTooLarge {
            size_bytes: meta.len(),
            max_bytes,
        });
    }

    let file = File::open(&resolved)?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(S8Error::FileTooLarge {
            size_bytes: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

pub(crate) fn write_atomic_safe(dest: &Path, bytes: &[u8]) -> Result<(), S8Error> {
    let resolved = absolutize_without_following(dest)?;
    let parent = resolved.parent().ok_or_else(|| {
        S8Error::Engine(format!(
            "cannot atomically write path without parent directory: {}",
            resolved.display()
        ))
    })?;

    ensure_safe_dir(parent)?;
    ensure_path_not_reparse_if_exists(&resolved)?;

    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("s8guard");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res: Result<(), S8Error> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    ensure_path_not_reparse_if_exists(&resolved)?;

    if let Err(err) = fs::rename(&tmp_path, &resolved) {
        let _ = fs::remove_file(&tmp_path);
        return Err(S8Error::Io(err));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_or_init_migrates_legacy_placeholder_manifest_url() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join(CONFIG_FILENAME);
        let legacy = AppConfig {
            update_manifest_url: LEGACY_PLACEHOLDER_MANIFEST_URL.to_string(),
            ..AppConfig::default()
        };
        save_config_atomic(&cfg_path, &legacy).expect("save legacy config");

        let loaded = load_or_init_config(&cfg_path).expect("load migrated config");
        let expected = AppConfig::default().update_manifest_url;
        assert_eq!(loaded.update_manifest_url, expected);

        let persisted: AppConfig =
            serde_json::from_slice(&fs::read(&cfg_path).expect("read persisted"))
                .expect("parse persisted");
        assert_eq!(persisted.update_manifest_url, expected);
    }

    #[test]
    fn load_or_init_preserves_custom_manifest_url() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join(CONFIG_FILENAME);
        let custom_url = "https://mirror.example.org/guard/manifest.json".to_string();
        let custom = AppConfig {
            update_manifest_url: custom_url.clone(),
            ..AppConfig::default()
        };
        save_config_atomic(&cfg_path, &custom).expect("save custom config");

        let loaded = load_or_init_config(&cfg_path).expect("load custom config");
        assert_eq!(loaded.update_manifest_url, custom_url);
    }
}
