// SPDX-License-Identifier: MPL-2.0

//! End-to-end cryptographically verified signature database updater with
//! anti-rollback protection, offline local-folder import, hard `offline_mode`
//! network short-circuiting, and zero-downtime [`ScanEngine`] hot reload.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use reqwest::blocking::Client;
use reqwest::redirect::Policy as RedirectPolicy;
use s8guard_core::{
    builtin_yara_sources, decode_hex, encode_hex, ScanEngine, SignatureHashStore, YaraEngine,
    YaraRuleSource,
};
use s8guard_types::{AppConfig, S8Error};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::bundle::{extract_verified_bundle, BundleLimits};
use crate::crypto::{official_verifying_key, verify_manifest_signature, MAX_KEY_OR_SIG_FILE_BYTES};
use crate::fs_safety::{
    ensure_path_not_reparse_if_exists, ensure_safe_dir, read_file_bounded_safe,
    verify_existing_safe_dir, write_atomic_safe,
};
use crate::manifest::{
    check_app_version, AppVersionCheck, UpdateManifest, CURRENT_MANIFEST_FILENAME,
    MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, MAX_MANIFEST_BYTES,
};

const ACTIVE_STATE_FILENAME: &str = "active_state.json";
const STAGING_SUBDIR: &str = "staging";
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Default HTTP connect timeout for online signature updates (15 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default HTTP read/request timeout for online signature updates (60 seconds).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Runtime options controlling [`SignatureUpdater`] behavior.
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    /// Administrator repair override: when `true`, allows installing a signed bundle whose
    /// `db_version <= current_db_version` while flagging `rollback_overridden = true` in the result.
    /// Defaults to `false` (strict anti-rollback per Red Line 4).
    pub force_allow_rollback: bool,
    /// When `true` (default), retains `s8guard-core`'s built-in zero-FP YARA rules alongside
    /// the newly updated bundle rules.
    pub include_builtin_yara: bool,
    /// TCP/TLS connection timeout for online manifest and bundle fetches.
    pub connect_timeout: Duration,
    /// Total request timeout for online manifest and bundle fetches.
    pub read_timeout: Duration,
    /// Anti-DoS and anti-decompression-bomb limits for bundle verification & extraction.
    pub bundle_limits: BundleLimits,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            force_allow_rollback: false,
            include_builtin_yara: true,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            bundle_limits: BundleLimits::default(),
        }
    }
}

/// Summary returned upon a verified and applied signature update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateResult {
    /// Previously installed signature database version (`0` if none had been installed).
    pub previous_db_version: u64,
    /// Newly activated signature database version.
    pub new_db_version: u64,
    /// Number of malicious SHA-256 hashes loaded into the new `SignatureHashStore`.
    pub hashes_loaded: usize,
    /// Number of Kill-Switch whitelist SHA-256 hashes loaded into the new `SignatureHashStore`.
    pub killswitch_loaded: usize,
    /// Number of compiled YARA-X rules active in the new `YaraEngine`.
    pub yara_rules_loaded: usize,
    /// Any isolated YARA source compilation diagnostics (empty on clean bundles).
    pub yara_compile_errors: Vec<String>,
    /// `true` if `force_allow_rollback` was used to override a version downgrade/reinstall.
    pub rollback_overridden: bool,
    /// SemVer application update check computed from the verified manifest.
    pub app_version_check: AppVersionCheck,
    /// Verified manifest that was activated and persisted to `current_manifest.json`.
    pub manifest: UpdateManifest,
}

/// Internal pointer file tracking the currently active versioned SQLite DB and YARA rules file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveSignatureState {
    db_version: u64,
    hash_db_filename: String,
    rules_filename: Option<String>,
}

/// Loaded pair of persisted signature hash store and compiled YARA-X engine.
pub type LoadedSignatures = (Arc<SignatureHashStore>, Arc<YaraEngine>);

/// Cryptographically verified signature updater supporting both online HTTPS fetches
/// (`reqwest` + `rustls-tls`) and air-gapped local directory imports, with zero-downtime
/// [`ScanEngine`] hot reload.
pub struct SignatureUpdater {
    state_dir: PathBuf,
    verifying_key: VerifyingKey,
    options: UpdateOptions,
    current_app_version: String,
}

impl SignatureUpdater {
    /// Creates a new [`SignatureUpdater`] rooted at `state_dir` using the built-in
    /// official Studio0808 Guard Ed25519 public verifying key.
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, S8Error> {
        let vk = official_verifying_key()?;
        Self::with_verifying_key(state_dir, vk)
    }

    /// Creates a new [`SignatureUpdater`] rooted at `state_dir` with an explicit
    /// Ed25519 [`VerifyingKey`] (recommended for private enterprise roots and unit tests).
    pub fn with_verifying_key(
        state_dir: impl Into<PathBuf>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, S8Error> {
        if verifying_key.is_weak() {
            return Err(S8Error::SignatureInvalid {
                reason: "weak / small-order Ed25519 verifying key rejected".to_string(),
            });
        }
        let safe_state_dir = ensure_safe_dir(&state_dir.into())?;
        Ok(Self {
            state_dir: safe_state_dir,
            verifying_key,
            options: UpdateOptions::default(),
            current_app_version: env!("CARGO_PKG_VERSION").to_string(),
        })
    }

    /// Overrides the updater [`UpdateOptions`].
    #[must_use]
    pub fn with_options(mut self, options: UpdateOptions) -> Self {
        self.options = options;
        self
    }

    /// Overrides the running application SemVer string used for [`AppVersionCheck`]
    /// (defaults to `CARGO_PKG_VERSION`).
    #[must_use]
    pub fn with_current_app_version(mut self, version: impl Into<String>) -> Self {
        self.current_app_version = version.into();
        self
    }

    /// Returns the safe resolved updater state directory.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Returns the configured Ed25519 [`VerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Loads the currently persisted verified manifest (`current_manifest.json`), if present.
    pub fn current_manifest(&self) -> Result<Option<UpdateManifest>, S8Error> {
        let path = self.state_dir.join(CURRENT_MANIFEST_FILENAME);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = read_file_bounded_safe(&path, MAX_MANIFEST_BYTES)?;
        let manifest = UpdateManifest::from_json_bytes(&bytes)?;
        Ok(Some(manifest))
    }

    /// Returns the currently installed signature database version (`0` if none installed yet).
    pub fn current_db_version(&self) -> Result<u64, S8Error> {
        Ok(self
            .current_manifest()?
            .map_or(0, |manifest| manifest.db_version))
    }

    /// Loads the previously persisted verified signature database and YARA rules from
    /// `state_dir`, if an update has been applied before.
    pub fn load_persisted_signatures(&self) -> Result<Option<LoadedSignatures>, S8Error> {
        let state_path = self.state_dir.join(ACTIVE_STATE_FILENAME);
        if !state_path.exists() {
            return Ok(None);
        }
        let state_bytes = read_file_bounded_safe(&state_path, MAX_MANIFEST_BYTES)?;
        let state: ActiveSignatureState = serde_json::from_slice(&state_bytes).map_err(|err| {
            S8Error::Engine(format!(
                "failed to parse persisted active_state.json: {err}"
            ))
        })?;

        validate_single_filename(&state.hash_db_filename)?;
        let db_path = self.state_dir.join(&state.hash_db_filename);
        ensure_path_not_reparse_if_exists(&db_path)?;
        if !db_path.exists() {
            return Ok(None);
        }
        let store = SignatureHashStore::open(&db_path)?;

        let yara = match state.rules_filename {
            Some(ref rules_file) => {
                validate_single_filename(rules_file)?;
                let rules_path = self.state_dir.join(rules_file);
                if rules_path.exists() {
                    let raw = read_file_bounded_safe(
                        &rules_path,
                        self.options.bundle_limits.max_decompressed_bytes,
                    )?;
                    let source = String::from_utf8(raw).map_err(|_| {
                        S8Error::Engine("persisted YARA rules file is not valid UTF-8".to_string())
                    })?;
                    let extra = vec![(rules_file.clone(), source)];
                    compile_yara_sources(self.options.include_builtin_yara, &extra)?.0
                } else {
                    YaraEngine::with_builtin_rules()?
                }
            }
            None => YaraEngine::with_builtin_rules()?,
        };

        Ok(Some((Arc::new(store), Arc::new(yara))))
    }

    /// Checks a remote manifest online and returns the verified [`UpdateManifest`] +
    /// [`AppVersionCheck`] without downloading or applying the bundle.
    ///
    /// Hard-blocked with [`S8Error::OfflineModeBlocked`] whenever `config.offline_mode == true`.
    pub fn check_manifest_online(
        &self,
        config: &AppConfig,
    ) -> Result<(UpdateManifest, AppVersionCheck), S8Error> {
        // Red Line 4: Hard short-circuit BEFORE any network client or URL logic.
        if config.offline_mode {
            return Err(S8Error::OfflineModeBlocked);
        }
        config.validate()?;

        let manifest_url = config.update_manifest_url.trim();
        let allow_local_http = is_local_loopback_http(manifest_url);
        let client = build_tls_client(
            self.options.connect_timeout,
            self.options.read_timeout,
            !allow_local_http,
        )?;

        let (manifest_bytes, sig_text) = fetch_remote_manifest_and_sig(&client, manifest_url)?;
        verify_manifest_signature(&self.verifying_key, &manifest_bytes, &sig_text)?;
        let manifest = UpdateManifest::from_json_bytes(&manifest_bytes)?;
        let version_check = check_app_version(&manifest, &self.current_app_version)?;

        Ok((manifest, version_check))
    }

    /// Fetches, verifies, downloads, extracts, and atomically hot-reloads signatures from
    /// `config.update_manifest_url`.
    ///
    /// - Immediately returns `Err(S8Error::OfflineModeBlocked)` when `config.offline_mode == true`
    ///   without issuing any network packets.
    /// - Enforces strict Ed25519 verification (`verify_strict`), anti-rollback version check,
    ///   bounded streaming download (`<= 200 MiB`), SHA-256 verification, and anti-bomb Zstd extraction.
    /// - If `engine` is `Some`, calls [`ScanEngine::update_signatures`] for sub-millisecond
    ///   zero-downtime hot reload before atomically persisting `current_manifest.json`.
    pub fn check_and_apply_online(
        &self,
        config: &AppConfig,
        engine: Option<&ScanEngine>,
    ) -> Result<UpdateResult, S8Error> {
        // Red Line 4: Hard short-circuit BEFORE any network client or URL logic.
        if config.offline_mode {
            return Err(S8Error::OfflineModeBlocked);
        }
        config.validate()?;

        let manifest_url = config.update_manifest_url.trim();
        let allow_local_http = is_local_loopback_http(manifest_url);
        let client = build_tls_client(
            self.options.connect_timeout,
            self.options.read_timeout,
            !allow_local_http,
        )?;

        // Step 1: Fetch manifest.json + manifest.json.sig and verify Ed25519 signature strictly.
        let (manifest_bytes, sig_text) = fetch_remote_manifest_and_sig(&client, manifest_url)?;
        verify_manifest_signature(&self.verifying_key, &manifest_bytes, &sig_text)?;
        let manifest = UpdateManifest::from_json_bytes(&manifest_bytes)?;

        // Step 2: Anti-Rollback check BEFORE downloading the bundle (saves bandwidth & prevents DoS).
        let (previous_db_version, rollback_overridden) = self.check_anti_rollback(&manifest)?;

        // Validate bundle URL scheme against TLS policy.
        let bundle_url = manifest.bundle_url.trim();
        if !bundle_url.starts_with("https://")
            && !(allow_local_http && is_local_loopback_http(bundle_url))
        {
            return Err(S8Error::InvalidConfig(format!(
                "refusing insecure non-HTTPS bundle_url: '{bundle_url}'"
            )));
        }

        // Step 3: Stream bundle download to staging temp file with hard byte limit + streaming SHA-256.
        let staging_dir = ensure_safe_dir(&self.state_dir.join(STAGING_SUBDIR))?;
        let tmp_bundle_path = staging_dir.join(format!(
            "download-v{}-{}.bundle.zst",
            manifest.db_version,
            Uuid::new_v4()
        ));

        let download_res = stream_download_and_hash(
            &client,
            bundle_url,
            &tmp_bundle_path,
            self.options.bundle_limits.max_compressed_bytes,
        );

        let (actual_sha256_hex, bundle_bytes) = match download_res {
            Ok((sha_hex, bytes)) => (sha_hex, bytes),
            Err(err) => {
                let _ = fs::remove_file(&tmp_bundle_path);
                return Err(err);
            }
        };
        let _ = fs::remove_file(&tmp_bundle_path);

        // Verify downloaded SHA-256 matches signed manifest before extraction.
        verify_bundle_sha256_match(&manifest.bundle_sha256, &actual_sha256_hex)?;

        // Step 4: Extract, compile, hot-swap engine, and atomically persist current_manifest.json.
        self.apply_verified_bundle(
            &manifest,
            &manifest_bytes,
            &bundle_bytes,
            previous_db_version,
            rollback_overridden,
            engine,
        )
    }

    /// Imports and applies a signed update bundle from an offline local directory containing
    /// `manifest.json`, `manifest.json.sig`, and `s8db-v{db_version}.bundle.zst`.
    ///
    /// Runs the exact same Ed25519 `verify_strict`, Anti-Rollback, SHA-256, and Anti-Bomb Zstd
    /// checks as online updates — intentionally permitted even when `offline_mode == true` for
    /// air-gapped environments.
    pub fn apply_from_local_dir(
        &self,
        local_dir: &Path,
        engine: Option<&ScanEngine>,
    ) -> Result<UpdateResult, S8Error> {
        let safe_local_dir = verify_existing_safe_dir(local_dir)?;

        let manifest_path = safe_local_dir.join(MANIFEST_FILENAME);
        let sig_path = safe_local_dir.join(MANIFEST_SIG_FILENAME);

        let manifest_bytes = read_file_bounded_safe(&manifest_path, MAX_MANIFEST_BYTES)?;
        let sig_bytes = read_file_bounded_safe(&sig_path, MAX_KEY_OR_SIG_FILE_BYTES)?;
        let sig_text = std::str::from_utf8(&sig_bytes).map_err(|_| S8Error::SignatureInvalid {
            reason: "manifest.json.sig is not valid UTF-8".to_string(),
        })?;

        // Step 1: Strict Ed25519 signature verification over exact raw manifest.json bytes.
        verify_manifest_signature(&self.verifying_key, &manifest_bytes, sig_text)?;
        let manifest = UpdateManifest::from_json_bytes(&manifest_bytes)?;

        // Step 2: Anti-Rollback verification.
        let (previous_db_version, rollback_overridden) = self.check_anti_rollback(&manifest)?;

        // Step 3: Read local compressed bundle with anti-reparse & size cap.
        let bundle_path = safe_local_dir.join(manifest.bundle_filename());
        let bundle_bytes = read_file_bounded_safe(
            &bundle_path,
            self.options.bundle_limits.max_compressed_bytes,
        )?;

        // Step 4: Verify SHA-256, extract safely, build stores, hot-swap, and persist.
        self.apply_verified_bundle(
            &manifest,
            &manifest_bytes,
            &bundle_bytes,
            previous_db_version,
            rollback_overridden,
            engine,
        )
    }

    fn check_anti_rollback(&self, manifest: &UpdateManifest) -> Result<(u64, bool), S8Error> {
        let current = self.current_db_version()?;
        if manifest.db_version <= current {
            if self.options.force_allow_rollback {
                return Ok((current, true));
            }
            return Err(S8Error::RollbackDetected {
                current,
                incoming: manifest.db_version,
            });
        }
        Ok((current, false))
    }

    fn apply_verified_bundle(
        &self,
        manifest: &UpdateManifest,
        manifest_raw_bytes: &[u8],
        bundle_bytes: &[u8],
        previous_db_version: u64,
        rollback_overridden: bool,
        engine: Option<&ScanEngine>,
    ) -> Result<UpdateResult, S8Error> {
        // Extract & verify SHA-256 + anti-bomb Zstd/Tar limits.
        let unpacked = extract_verified_bundle(
            bundle_bytes,
            &manifest.bundle_sha256,
            self.options.bundle_limits,
        )?;

        // Merge Kill-Switch whitelist hashes from both signed manifest.json and killswitch_allow.txt.
        let mut killswitch_set: HashSet<[u8; 32]> =
            unpacked.killswitch_hashes.into_iter().collect();
        for hex_hash in &manifest.killswitch_whitelist_hashes {
            killswitch_set.insert(decode_hex(hex_hash)?);
        }

        // Build brand-new versioned SQLite signature database so in-flight ScanEngine snapshots
        // never suffer Windows file-sharing conflicts on the old SQLite file.
        let generation_id = Uuid::new_v4().simple().to_string();
        let short_id = &generation_id[..8];
        let hash_db_filename = format!("signatures-v{}-{short_id}.sqlite", manifest.db_version);
        let hash_db_path = self.state_dir.join(&hash_db_filename);
        ensure_path_not_reparse_if_exists(&hash_db_path)?;

        let new_store = SignatureHashStore::open(&hash_db_path)?;
        let hashes_loaded = new_store.replace_malicious_hashes(&unpacked.hashes)?;
        let killswitch_loaded = new_store.replace_killswitch_whitelist(killswitch_set)?;

        // Compile new YARA-X ruleset (retaining built-in zero-FP rules when configured).
        let (new_yara, yara_compile_errors) =
            compile_yara_sources(self.options.include_builtin_yara, &unpacked.yara_sources)?;
        let yara_rules_loaded = new_yara.rule_count();

        // Persist combined YARA rules file for cold restarts (CLI / Daemon startup).
        let rules_filename = if !unpacked.yara_sources.is_empty() {
            let fname = format!("rules-v{}-{short_id}.yar", manifest.db_version);
            let mut combined = String::new();
            for (origin, src) in &unpacked.yara_sources {
                combined.push_str("// --- source: ");
                combined.push_str(origin);
                combined.push_str(" ---\n");
                combined.push_str(src);
                if !src.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push('\n');
            }
            write_atomic_safe(&self.state_dir.join(&fname), combined.as_bytes())?;
            Some(fname)
        } else {
            None
        };

        // Atomically hot-swap the running ScanEngine snapshot (zero downtime!).
        if let Some(scan_engine) = engine {
            scan_engine.update_signatures(Arc::new(new_store), Arc::new(new_yara))?;
        }

        // Atomically persist active_state.json and current_manifest.json AFTER successful activation.
        let active_state = ActiveSignatureState {
            db_version: manifest.db_version,
            hash_db_filename,
            rules_filename,
        };
        let state_json = serde_json::to_vec_pretty(&active_state).map_err(|err| {
            S8Error::Engine(format!("failed to serialize active_state.json: {err}"))
        })?;
        write_atomic_safe(&self.state_dir.join(ACTIVE_STATE_FILENAME), &state_json)?;
        write_atomic_safe(
            &self.state_dir.join(CURRENT_MANIFEST_FILENAME),
            manifest_raw_bytes,
        )?;

        let app_version_check = check_app_version(manifest, &self.current_app_version)?;

        Ok(UpdateResult {
            previous_db_version,
            new_db_version: manifest.db_version,
            hashes_loaded,
            killswitch_loaded,
            yara_rules_loaded,
            yara_compile_errors,
            rollback_overridden,
            app_version_check,
            manifest: manifest.clone(),
        })
    }
}

fn compile_yara_sources(
    include_builtin: bool,
    bundle_sources: &[(String, String)],
) -> Result<(YaraEngine, Vec<String>), S8Error> {
    let decoded_builtins = if include_builtin {
        builtin_yara_sources()
    } else {
        Vec::new()
    };
    let mut sources: Vec<YaraRuleSource<'_>> = decoded_builtins
        .iter()
        .map(|(origin, src)| YaraRuleSource::new(origin, src.as_str()))
        .collect();
    for (origin, src) in bundle_sources {
        sources.push(YaraRuleSource::new(origin.as_str(), src.as_str()));
    }

    if sources.is_empty() {
        return Ok((YaraEngine::from_sources_strict(&[])?, Vec::new()));
    }

    let report = YaraEngine::from_sources_isolated(&sources)?;
    let errors: Vec<String> = report
        .errors
        .into_iter()
        .map(|e| format!("{}: {}", e.origin, e.message))
        .collect();
    Ok((report.engine, errors))
}

fn build_tls_client(
    connect_timeout: Duration,
    read_timeout: Duration,
    https_only: bool,
) -> Result<Client, S8Error> {
    // SECURITY RED LINE: NEVER call `danger_accept_invalid_certs(true)`.
    // reqwest is built with `rustls-tls` for pure-Rust TLS verification.
    Client::builder()
        .https_only(https_only)
        .connect_timeout(connect_timeout)
        .timeout(read_timeout)
        .redirect(RedirectPolicy::limited(3))
        .user_agent(format!("s8guard-updater/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| S8Error::Engine(format!("failed to initialize HTTPS update client: {err}")))
}

fn fetch_remote_manifest_and_sig(
    client: &Client,
    manifest_url: &str,
) -> Result<(Vec<u8>, String), S8Error> {
    let sig_url = derive_sig_url(manifest_url);

    let manifest_bytes = fetch_bounded_bytes(client, manifest_url, MAX_MANIFEST_BYTES)?;
    let sig_bytes = fetch_bounded_bytes(client, &sig_url, MAX_KEY_OR_SIG_FILE_BYTES)?;
    let sig_text = String::from_utf8(sig_bytes).map_err(|_| S8Error::SignatureInvalid {
        reason: "remote manifest.json.sig is not valid UTF-8".to_string(),
    })?;

    Ok((manifest_bytes, sig_text))
}

fn derive_sig_url(manifest_url: &str) -> String {
    if let Some((base, query)) = manifest_url.split_once('?') {
        format!("{base}.sig?{query}")
    } else {
        format!("{manifest_url}.sig")
    }
}

fn fetch_bounded_bytes(client: &Client, url: &str, max_bytes: u64) -> Result<Vec<u8>, S8Error> {
    let response = client
        .get(url)
        .send()
        .map_err(|err| S8Error::Engine(format!("HTTP request failed for '{url}': {err}")))?;

    if !response.status().is_success() {
        return Err(S8Error::Engine(format!(
            "HTTP request failed for '{url}': status {}",
            response.status()
        )));
    }

    if let Some(content_len) = response.content_length() {
        if content_len > max_bytes {
            return Err(S8Error::FileTooLarge {
                size_bytes: content_len,
                max_bytes,
            });
        }
    }

    let mut limited = response.take(max_bytes.saturating_add(1));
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

fn stream_download_and_hash(
    client: &Client,
    url: &str,
    dest_tmp: &Path,
    max_bytes: u64,
) -> Result<(String, Vec<u8>), S8Error> {
    let mut response = client
        .get(url)
        .send()
        .map_err(|err| S8Error::Engine(format!("bundle download failed for '{url}': {err}")))?;

    if !response.status().is_success() {
        return Err(S8Error::Engine(format!(
            "bundle download failed for '{url}': status {}",
            response.status()
        )));
    }

    if let Some(content_len) = response.content_length() {
        if content_len > max_bytes {
            return Err(S8Error::FileTooLarge {
                size_bytes: content_len,
                max_bytes,
            });
        }
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest_tmp)?;

    let mut hasher = Sha256::new();
    let mut bytes_buf = Vec::new();
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        let n = response.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(S8Error::FileTooLarge {
                size_bytes: total,
                max_bytes,
            });
        }
        let slice = &chunk[..n];
        hasher.update(slice);
        file.write_all(slice)?;
        bytes_buf.extend_from_slice(slice);
    }

    file.sync_all()?;

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((encode_hex(&digest), bytes_buf))
}

fn verify_bundle_sha256_match(expected_hex: &str, actual_hex: &str) -> Result<(), S8Error> {
    let expected = decode_hex(expected_hex).map_err(|_| S8Error::SignatureInvalid {
        reason: format!("invalid manifest bundle_sha256: '{expected_hex}'"),
    })?;
    let actual = decode_hex(actual_hex).map_err(|_| S8Error::SignatureInvalid {
        reason: format!("invalid computed bundle SHA-256: '{actual_hex}'"),
    })?;
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected[i] ^ actual[i];
    }
    if diff != 0 {
        return Err(S8Error::SignatureInvalid {
            reason: format!(
                "downloaded bundle SHA-256 mismatch: expected {}, got {}",
                encode_hex(&expected),
                encode_hex(&actual)
            ),
        });
    }
    Ok(())
}

fn is_local_loopback_http(url: &str) -> bool {
    url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
        || url.starts_with("http://[::1]")
}

fn validate_single_filename(name: &str) -> Result<(), S8Error> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        return Err(S8Error::Engine(format!(
            "unsafe persisted state filename rejected: '{name}'"
        )));
    }
    Ok(())
}
