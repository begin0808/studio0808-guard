// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Studio0808 Guard (`s8guard-cli`) command-line scanner, quarantine manager,
//! Ed25519 signature factory, and offline/online signature updater.

mod aggregate;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use s8guard_core::{
    DirectoryScanOptions, EngineSnapshot, QuarantineVault, RestoreCollisionPolicy, RestoreOptions,
    ScanEngine, SignatureHashStore, YaraEngine,
};
use s8guard_pal::PlatformSecurity;
use s8guard_types::{
    AppConfig, FileScanReport, S8Error, ScanSummary, ScanType, ScanVerdict, ThreatSeverity,
};
use s8guard_updater::{
    load_signing_key, load_verifying_key_file, official_verifying_key, pack_and_sign_bundle,
    parse_verifying_key_hex, write_keypair_files, PackBundleRequest, SignatureUpdater,
    UpdateOptions, VerifyingKey, DEFAULT_APP_DOWNLOAD_URL, DEFAULT_BUNDLE_URL_BASE,
};
use serde::Serialize;
use uuid::Uuid;

/// Studio0808 Guard command-line security tool and signature factory.
#[derive(Debug, Parser)]
#[command(
    name = "s8guard-cli",
    version,
    about = "Studio0808 Guard — local malware scanner, quarantine manager, and Ed25519 signature factory"
)]
struct Cli {
    /// Override base data directory for local signature databases and quarantine vault
    /// (also reads `S8GUARD_DATA_DIR` environment variable when omitted).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a file or directory using the local four-stage detection funnel.
    Scan(ScanArgs),
    /// Manage the ChaCha20-Poly1305 encrypted local quarantine vault.
    Quarantine(QuarantineArgs),
    /// Cryptographic key generation and Ed25519 signature bundle packing tools.
    Sig(SigArgs),
    /// Fetch or locally import signed signature database updates and check app version.
    Update(UpdateArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// File or directory path to scan.
    path: PathBuf,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
    /// Automatically move confirmed Malicious detections into the encrypted quarantine vault.
    #[arg(long)]
    quarantine: bool,
    /// Run in 100% air-gapped offline mode (hard-blocks all network access).
    #[arg(long)]
    offline: bool,
    /// Override worker thread count for directory scans.
    #[arg(long)]
    threads: Option<usize>,
    /// Override quarantine vault directory (defaults to `<data-dir>/quarantine`).
    #[arg(long)]
    vault_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct QuarantineArgs {
    /// Override quarantine vault directory (defaults to `<data-dir>/quarantine`).
    #[arg(long, global = true)]
    vault_dir: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: QuarantineAction,
}

#[derive(Debug, Subcommand)]
enum QuarantineAction {
    /// List all entries currently stored in the encrypted quarantine vault.
    List,
    /// Decrypt, verify, and safely restore a quarantined file by UUID.
    Restore {
        /// Quarantine entry UUID.
        id: String,
        /// Optional custom safe destination path.
        #[arg(long)]
        to: Option<PathBuf>,
        /// If a file already exists at the destination, restore with a safe `.restored` suffix instead of failing.
        #[arg(long)]
        safe_rename: bool,
        /// Add the restored file's SHA-256 to the vault's Local Exclusions table.
        #[arg(long)]
        exclude: bool,
        /// Optional reason recorded with the Local Exclusion.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Permanently delete a quarantined entry and its encrypted `.s8q` blob.
    Delete {
        /// Quarantine entry UUID.
        id: String,
    },
    /// Manually encrypt and quarantine a file on disk.
    Add {
        /// Target file path to quarantine.
        path: PathBuf,
        /// Threat identifier recorded in the quarantine index.
        #[arg(long)]
        threat_name: String,
        /// Threat severity level.
        #[arg(long, value_enum, default_value_t = CliSeverity::High)]
        severity: CliSeverity,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl From<CliSeverity> for ThreatSeverity {
    fn from(value: CliSeverity) -> Self {
        match value {
            CliSeverity::Low => Self::Low,
            CliSeverity::Medium => Self::Medium,
            CliSeverity::High => Self::High,
            CliSeverity::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Args)]
struct SigArgs {
    #[command(subcommand)]
    action: SigAction,
}

#[derive(Debug, Subcommand)]
enum SigAction {
    /// Generate a new Ed25519 signing keypair (`.sec` private key + `.pub` hex public key).
    Keygen {
        /// Output directory for the generated keypair files.
        #[arg(long)]
        out_dir: PathBuf,
        /// Optional filename stem (defaults to `s8guard-signing`).
        #[arg(long)]
        name: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Compress hashes, YARA rules, and Kill-Switch whitelist into a signed `.bundle.zst` + `manifest.json` + `manifest.json.sig`.
    Pack(Box<SigPackArgs>),
    /// Merge open threat feeds (MalwareBazaar / ThreatFox / curated lists) into a
    /// `sig pack` hashes file, dropping the 0-byte empty-file SHA-256, allowlisted
    /// and benign-corpus digests (offline, deterministic, no network access).
    Aggregate(Box<SigAggregateArgs>),
}

#[derive(Debug, Args)]
struct SigAggregateArgs {
    /// abuse.ch MalwareBazaar export (CSV `export/csv/recent` or TXT `export/txt/sha256/recent`). Repeatable.
    #[arg(long = "malwarebazaar", value_name = "PATH")]
    malwarebazaar: Vec<PathBuf>,
    /// abuse.ch ThreatFox CSV export (`export/csv/sha256/recent`). Repeatable.
    #[arg(long = "threatfox", value_name = "PATH")]
    threatfox: Vec<PathBuf>,
    /// Curated `sha256_hex|threat_name|severity` (or bare SHA-256) list. Repeatable; highest precedence.
    #[arg(long = "hash-list", value_name = "PATH")]
    hash_lists: Vec<PathBuf>,
    /// Previously published aggregated list carried forward with the lowest precedence. Repeatable.
    #[arg(long = "previous", value_name = "PATH")]
    previous: Vec<PathBuf>,
    /// Allowlist of SHA-256 digests that must never be emitted (e.g. `rules/allowlist_hashes.txt`). Repeatable.
    #[arg(long = "allowlist", value_name = "PATH")]
    allowlists: Vec<PathBuf>,
    /// Known-good file whose SHA-256 must never be emitted (e.g. `C:\Windows\System32\notepad.exe`). Repeatable.
    #[arg(long = "benign-file", value_name = "PATH")]
    benign_files: Vec<PathBuf>,
    /// Minimum ThreatFox `confidence_level` (0-100) to accept.
    #[arg(long, default_value_t = aggregate::DEFAULT_MIN_THREATFOX_CONFIDENCE)]
    min_threatfox_confidence: u8,
    /// Fail-closed upper bound on emitted hashes.
    #[arg(long, default_value_t = aggregate::DEFAULT_MAX_ENTRIES)]
    max_entries: usize,
    /// Fail-closed lower bound on emitted hashes (never publish an empty database).
    #[arg(long, default_value_t = 1)]
    min_entries: usize,
    /// Output hashes file consumed by `s8guard-cli sig pack --hashes`.
    #[arg(long)]
    out: PathBuf,
    /// Emit the machine-readable aggregation report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SigPackArgs {
    /// Path to malicious hashes file (`sha256_hex|threat_name|severity` per line).
    #[arg(long)]
    hashes: Option<PathBuf>,
    /// Directory containing `.yar` / `.yara` rule files.
    #[arg(long)]
    yara_dir: Option<PathBuf>,
    /// Path to Kill-Switch whitelist file (one 64-char hex SHA-256 per line).
    #[arg(long)]
    whitelist: Option<PathBuf>,
    /// Strictly positive monotonically increasing database version number.
    #[arg(long)]
    db_version: u64,
    /// Path to the Ed25519 `.sec` signing key file.
    #[arg(long)]
    signing_key: PathBuf,
    /// Output directory for `s8db-v{version}.bundle.zst`, `manifest.json`, and `manifest.json.sig`.
    #[arg(long)]
    out_dir: PathBuf,
    /// Base URL prefixed onto `s8db-v{version}.bundle.zst` inside `manifest.json`.
    #[arg(long, default_value = DEFAULT_BUNDLE_URL_BASE)]
    bundle_url_base: String,
    /// Minimum compatible application SemVer.
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    min_app_version: String,
    /// Latest available application SemVer.
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    latest_app_version: String,
    /// Signed official application installer download URL.
    #[arg(long, default_value = DEFAULT_APP_DOWNLOAD_URL)]
    app_download_url: String,
    /// Optional 64-char hex SHA-256 of the latest application installer.
    #[arg(long)]
    app_installer_sha256: Option<String>,
    /// Optional release notes summary.
    #[arg(long)]
    release_notes: Option<String>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UpdateArgs {
    /// Import and verify a signed update package from a local directory (works offline!).
    #[arg(long)]
    from_dir: Option<PathBuf>,
    /// Override remote signed manifest HTTPS URL (ignored when `--from-dir` is used).
    #[arg(long)]
    manifest_url: Option<String>,
    /// Override verifying Ed25519 public key (either a 64-char hex string or path to a `.pub` file).
    #[arg(long)]
    public_key: Option<String>,
    /// Enforce 100% offline mode (blocks remote fetches; still allows `--from-dir`).
    #[arg(long)]
    offline: bool,
    /// Administrator repair flag allowing installation of a signed bundle with version <= current.
    #[arg(long)]
    force_rollback: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct SingleFileScanOutput {
    mode: &'static str,
    report: FileScanReport,
    quarantined_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
struct DirectoryScanOutput {
    mode: &'static str,
    summary: ScanSummary,
    findings: Vec<FileScanReport>,
    quarantined_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
struct KeygenOutput {
    secret_key_path: PathBuf,
    public_key_path: PathBuf,
    public_key_hex: String,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
struct PackOutput {
    db_version: u64,
    bundle_path: PathBuf,
    manifest_path: PathBuf,
    signature_path: PathBuf,
    bundle_sha256: String,
    bundle_size_bytes: u64,
    hash_count: usize,
    yara_file_count: usize,
    whitelist_count: usize,
}

#[derive(Debug, Serialize)]
struct RestoreOutput {
    id: Uuid,
    restored_path: PathBuf,
    sha256: String,
    added_to_exclusions: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), S8Error> {
    let data_dir = resolve_data_dir(cli.data_dir);

    match cli.command {
        Commands::Scan(args) => cmd_scan(&data_dir, args),
        Commands::Quarantine(args) => cmd_quarantine(&data_dir, args),
        Commands::Sig(args) => cmd_sig(args),
        Commands::Update(args) => cmd_update(&data_dir, args),
    }
}

fn create_platform() -> Arc<dyn PlatformSecurity> {
    #[cfg(windows)]
    {
        Arc::new(s8guard_pal_win::WindowsPlatform::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(s8guard_pal::StdTestPlatform::new())
    }
}

fn resolve_data_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }

    if let Some(env_dir) = std::env::var_os("S8GUARD_DATA_DIR") {
        if !env_dir.is_empty() {
            return PathBuf::from(env_dir);
        }
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local_app_data).join("Studio0808Guard");
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("s8guard");
        }
    }

    PathBuf::from(".s8guard-data")
}

fn resolve_verifying_key(spec: Option<&str>) -> Result<VerifyingKey, S8Error> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return official_verifying_key();
    };

    let candidate = Path::new(raw);
    if candidate.is_file() {
        load_verifying_key_file(candidate)
    } else {
        parse_verifying_key_hex(raw)
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), S8Error> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| S8Error::Engine(format!("failed to serialize JSON output: {err}")))?;
    println!("{text}");
    Ok(())
}

fn cmd_scan(data_dir: &Path, args: ScanArgs) -> Result<(), S8Error> {
    let pal = create_platform();
    let updater_dir = data_dir.join("updater");
    let vault_dir = args
        .vault_dir
        .unwrap_or_else(|| data_dir.join("quarantine"));

    let (hash_store, yara_engine) = load_engine_stores(&updater_dir)?;

    let config = AppConfig {
        offline_mode: args.offline,
        ..AppConfig::default()
    };
    let snapshot = EngineSnapshot::new(hash_store, yara_engine, config)?;
    let engine = ScanEngine::new(Arc::clone(&pal), snapshot)?;

    let meta = std::fs::symlink_metadata(&args.path)?;
    if meta.is_dir() {
        let mut opts = DirectoryScanOptions::default().with_scan_type(ScanType::Custom);
        if let Some(threads) = args.threads {
            opts = opts.with_worker_threads(threads);
        }

        let outcome = engine.scan_paths(std::slice::from_ref(&args.path), opts, |_| {})?;
        let mut quarantined_ids = Vec::new();

        if args.quarantine {
            let vault = QuarantineVault::open(&vault_dir)?;
            for finding in &outcome.findings {
                if let ScanVerdict::Malicious {
                    threat_name,
                    severity,
                    ..
                } = &finding.verdict
                {
                    let entry = vault.quarantine_file(
                        pal.as_ref(),
                        &finding.path,
                        threat_name,
                        *severity,
                    )?;
                    quarantined_ids.push(entry.id);
                }
            }
        }

        if args.json {
            return print_json(&DirectoryScanOutput {
                mode: "directory",
                summary: outcome.summary,
                findings: outcome.findings,
                quarantined_ids,
            });
        }

        println!("Studio0808 Guard Scan Report");
        println!("============================");
        println!("Target           : {}", args.path.display());
        println!("Files scanned    : {}", outcome.summary.scanned_files);
        println!("Threats found    : {}", outcome.summary.threats_found);
        println!("Suspicious found : {}", outcome.summary.suspicious_found);
        println!("Skipped files    : {}", outcome.summary.skipped_files);
        println!("Errors           : {}", outcome.summary.errors);
        println!("Elapsed          : {} ms", outcome.summary.duration_ms);
        if !outcome.findings.is_empty() {
            println!("\nFindings:");
            for finding in &outcome.findings {
                println!(
                    "  - {} => {}",
                    finding.path.display(),
                    format_verdict(&finding.verdict)
                );
            }
        }
        if !quarantined_ids.is_empty() {
            println!("\nQuarantined entries: {}", quarantined_ids.len());
            for id in &quarantined_ids {
                println!("  - {id}");
            }
        }
        Ok(())
    } else {
        let report = engine.scan_file(&args.path);
        let mut quarantined_id = None;

        if args.quarantine {
            if let ScanVerdict::Malicious {
                threat_name,
                severity,
                ..
            } = &report.verdict
            {
                let vault = QuarantineVault::open(&vault_dir)?;
                let entry =
                    vault.quarantine_file(pal.as_ref(), &report.path, threat_name, *severity)?;
                quarantined_id = Some(entry.id);
            }
        }

        if args.json {
            return print_json(&SingleFileScanOutput {
                mode: "file",
                report,
                quarantined_id,
            });
        }

        println!("Studio0808 Guard File Scan");
        println!("==========================");
        println!("Path     : {}", report.path.display());
        println!("Size     : {} bytes", report.size_bytes);
        if let Some(ref sha) = report.sha256 {
            println!("SHA-256  : {sha}");
        }
        println!("Verdict  : {}", format_verdict(&report.verdict));
        println!("Elapsed  : {} ms", report.duration_ms);
        if let Some(id) = quarantined_id {
            println!("Vault ID : {id} (quarantined)");
        }
        Ok(())
    }
}

fn load_engine_stores(
    updater_dir: &Path,
) -> Result<(Arc<SignatureHashStore>, Arc<YaraEngine>), S8Error> {
    if updater_dir.is_dir() {
        let updater = SignatureUpdater::new(updater_dir)?;
        if let Some(persisted) = updater.load_persisted_signatures()? {
            return Ok(persisted);
        }
    }

    let hash_store = Arc::new(SignatureHashStore::open_in_memory()?);
    let yara_engine = Arc::new(YaraEngine::with_builtin_rules()?);
    Ok((hash_store, yara_engine))
}

fn format_verdict(verdict: &ScanVerdict) -> String {
    match verdict {
        ScanVerdict::Clean => "Clean".to_string(),
        ScanVerdict::WhitelistedTrustedSigner { signer } => {
            format!("Whitelisted (Trusted Signer: {signer})")
        }
        ScanVerdict::WhitelistedCloudKillSwitch => "Whitelisted (Kill-Switch)".to_string(),
        ScanVerdict::Malicious {
            threat_name,
            severity,
            source,
        } => format!("MALICIOUS [{severity:?}] {threat_name} ({source:?})"),
        ScanVerdict::Suspicious {
            threat_name,
            score,
            reasons,
        } => format!(
            "SUSPICIOUS (score={score}) {threat_name} [{}]",
            reasons.join(", ")
        ),
        ScanVerdict::SkippedTooLarge { size_bytes } => {
            format!("Skipped (too large: {size_bytes} bytes)")
        }
        ScanVerdict::SkippedLocked => "Skipped (locked by another process)".to_string(),
        ScanVerdict::SkippedReparsePoint => "Skipped (reparse point / symlink)".to_string(),
        ScanVerdict::Error { message } => format!("Error ({message})"),
    }
}

fn cmd_quarantine(data_dir: &Path, args: QuarantineArgs) -> Result<(), S8Error> {
    let vault_dir = args
        .vault_dir
        .unwrap_or_else(|| data_dir.join("quarantine"));
    let vault = QuarantineVault::open(&vault_dir)?;

    match args.action {
        QuarantineAction::List => {
            let entries = vault.list_entries()?;
            if args.json {
                return print_json(&entries);
            }

            if entries.is_empty() {
                println!(
                    "Quarantine vault is empty ({}).",
                    vault.vault_dir().display()
                );
                return Ok(());
            }

            println!("Quarantine Vault ({}):", vault.vault_dir().display());
            for entry in &entries {
                println!(
                    "  {} | {} | {} bytes | {} | {}",
                    entry.id,
                    entry.threat_name,
                    entry.original_size_bytes,
                    entry.quarantined_at.to_rfc3339(),
                    entry.original_path.display()
                );
            }
            Ok(())
        }
        QuarantineAction::Restore {
            id,
            to,
            safe_rename,
            exclude,
            reason,
        } => {
            let uuid = parse_uuid(&id)?;
            let pal = create_platform();
            let mut opts = RestoreOptions::default();
            if let Some(dest) = to {
                opts = opts.with_destination(dest);
            }
            if safe_rename {
                opts = opts.with_collision_policy(RestoreCollisionPolicy::SafeRename);
            }
            if exclude {
                opts = opts.with_local_exclusion(
                    reason.unwrap_or_else(|| "Restored via s8guard-cli".to_string()),
                );
            }

            let res = vault.restore_file(pal.as_ref(), uuid, opts)?;
            if args.json {
                return print_json(&RestoreOutput {
                    id: res.entry.id,
                    restored_path: res.restored_path,
                    sha256: res.entry.sha256,
                    added_to_exclusions: res.added_to_exclusions,
                });
            }

            println!(
                "Restored quarantine entry {} -> {}",
                res.entry.id,
                res.restored_path.display()
            );
            if res.added_to_exclusions {
                println!("Added SHA-256 {} to local exclusions.", res.entry.sha256);
            }
            Ok(())
        }
        QuarantineAction::Delete { id } => {
            let uuid = parse_uuid(&id)?;
            let deleted = vault.delete_entry(uuid)?;
            if args.json {
                return print_json(&deleted);
            }

            println!(
                "Permanently deleted quarantine entry {} ({})",
                deleted.id, deleted.threat_name
            );
            Ok(())
        }
        QuarantineAction::Add {
            path,
            threat_name,
            severity,
        } => {
            let pal = create_platform();
            let entry =
                vault.quarantine_file(pal.as_ref(), &path, &threat_name, severity.into())?;
            if args.json {
                return print_json(&entry);
            }

            println!(
                "Quarantined {} -> vault ID {} (SHA-256: {})",
                entry.original_path.display(),
                entry.id,
                entry.sha256
            );
            Ok(())
        }
    }
}

fn cmd_sig(args: SigArgs) -> Result<(), S8Error> {
    match args.action {
        SigAction::Keygen {
            out_dir,
            name,
            json,
        } => {
            let files = write_keypair_files(&out_dir, name.as_deref())?;
            const WARNING: &str =
                "KEEP THE .sec PRIVATE SIGNING KEY OFFLINE AND NEVER COMMIT IT TO GIT!";

            if json {
                return print_json(&KeygenOutput {
                    secret_key_path: files.secret_key_path,
                    public_key_path: files.public_key_path,
                    public_key_hex: files.public_key_hex,
                    warning: WARNING,
                });
            }

            println!("Generated Ed25519 signature keypair:");
            println!("  Secret key (.sec) : {}", files.secret_key_path.display());
            println!("  Public key (.pub) : {}", files.public_key_path.display());
            println!("  Public key (hex)  : {}", files.public_key_hex);
            eprintln!("WARNING: {WARNING}");
            Ok(())
        }
        SigAction::Pack(pack_args) => {
            let SigPackArgs {
                hashes,
                yara_dir,
                whitelist,
                db_version,
                signing_key,
                out_dir,
                bundle_url_base,
                min_app_version,
                latest_app_version,
                app_download_url,
                app_installer_sha256,
                release_notes,
                json,
            } = *pack_args;
            // FC-12 red line: never sign a hashes file listing the 0-byte empty-file
            // SHA-256 as malicious, even if it was hand-edited after aggregation.
            if let Some(path) = hashes.as_deref() {
                aggregate::ensure_hash_file_has_no_protected_hashes(path)?;
            }
            let key = load_signing_key(&signing_key)?;
            let mut req = PackBundleRequest::new(db_version);
            req.hashes_path = hashes;
            req.yara_dir = yara_dir;
            req.whitelist_path = whitelist;
            req.bundle_url_base = bundle_url_base;
            req.min_app_version = min_app_version;
            req.latest_app_version = latest_app_version;
            req.app_download_url = app_download_url;
            req.app_installer_sha256 = app_installer_sha256;
            req.release_notes = release_notes;

            let packed = pack_and_sign_bundle(&req, &key, &out_dir)?;

            if json {
                return print_json(&PackOutput {
                    db_version: packed.manifest.db_version,
                    bundle_path: packed.bundle_path,
                    manifest_path: packed.manifest_path,
                    signature_path: packed.signature_path,
                    bundle_sha256: packed.manifest.bundle_sha256,
                    bundle_size_bytes: packed.bundle_size_bytes,
                    hash_count: packed.hash_count,
                    yara_file_count: packed.yara_file_count,
                    whitelist_count: packed.whitelist_count,
                });
            }

            println!("Packed and signed Studio0808 Guard signature bundle:");
            println!("  DB Version     : {}", packed.manifest.db_version);
            println!(
                "  Bundle (.zst)  : {} ({} bytes)",
                packed.bundle_path.display(),
                packed.bundle_size_bytes
            );
            println!("  Bundle SHA-256 : {}", packed.manifest.bundle_sha256);
            println!("  Manifest       : {}", packed.manifest_path.display());
            println!("  Signature      : {}", packed.signature_path.display());
            println!(
                "  Contents       : {} hashes, {} YARA file(s), {} whitelist entry(ies)",
                packed.hash_count, packed.yara_file_count, packed.whitelist_count
            );
            Ok(())
        }
        SigAction::Aggregate(agg_args) => cmd_sig_aggregate(*agg_args),
    }
}

fn cmd_sig_aggregate(args: SigAggregateArgs) -> Result<(), S8Error> {
    use aggregate::{FeedFormat, FeedSource};

    let mut feeds = Vec::new();
    feeds.extend(args.hash_lists.into_iter().map(|path| FeedSource {
        format: FeedFormat::HashList,
        path,
    }));
    feeds.extend(args.threatfox.into_iter().map(|path| FeedSource {
        format: FeedFormat::ThreatFox,
        path,
    }));
    feeds.extend(args.malwarebazaar.into_iter().map(|path| FeedSource {
        format: FeedFormat::MalwareBazaar,
        path,
    }));
    feeds.extend(args.previous.into_iter().map(|path| FeedSource {
        format: FeedFormat::Previous,
        path,
    }));

    let opts = aggregate::AggregateOptions {
        feeds,
        allowlists: args.allowlists,
        benign_files: args.benign_files,
        min_threatfox_confidence: args.min_threatfox_confidence,
        max_entries: args.max_entries,
        min_entries: args.min_entries,
    };
    let (text, mut report) = aggregate::aggregate(&opts)?;
    aggregate::write_output_atomic(&args.out, &text)?;
    report.output_path = Some(args.out.clone());

    if args.json {
        return print_json(&report);
    }

    println!("Aggregated threat-intelligence hashes:");
    for feed in &report.feeds {
        println!(
            "  {:<55} accepted {:>7} | invalid {} | non-sha256 {} | low-confidence {}",
            feed.source,
            feed.accepted,
            feed.invalid_lines,
            feed.non_sha256_iocs,
            feed.below_confidence
        );
    }
    println!("  Candidates            : {}", report.candidates);
    println!("  Duplicates merged     : {}", report.duplicates_merged);
    println!(
        "  Dropped (0-byte hash) : {}",
        report.dropped_protected_empty_file
    );
    println!(
        "  Dropped (allowlist)   : {} (allowlist size {})",
        report.dropped_allowlist, report.allowlist_size
    );
    println!(
        "  Dropped (benign files): {} (corpus size {})",
        report.dropped_benign_corpus, report.benign_corpus_size
    );
    println!("  Written               : {}", report.written);
    println!("  Output                : {}", args.out.display());
    Ok(())
}

fn cmd_update(data_dir: &Path, args: UpdateArgs) -> Result<(), S8Error> {
    let updater_dir = data_dir.join("updater");
    let vk = resolve_verifying_key(args.public_key.as_deref())?;
    let opts = UpdateOptions {
        force_allow_rollback: args.force_rollback,
        ..UpdateOptions::default()
    };
    let updater = SignatureUpdater::with_verifying_key(&updater_dir, vk)?.with_options(opts);

    let result = if let Some(local_dir) = args.from_dir {
        updater.apply_from_local_dir(&local_dir, None)?
    } else {
        let mut config = AppConfig {
            offline_mode: args.offline,
            ..AppConfig::default()
        };
        if let Some(url) = args.manifest_url {
            config.update_manifest_url = url;
        }
        updater.check_and_apply_online(&config, None)?
    };

    if args.json {
        return print_json(&result);
    }

    println!("Signature database updated successfully!");
    println!(
        "  DB Version     : {} -> {}",
        result.previous_db_version, result.new_db_version
    );
    println!("  Hashes loaded  : {}", result.hashes_loaded);
    println!("  Kill-Switch    : {}", result.killswitch_loaded);
    println!("  YARA rules     : {}", result.yara_rules_loaded);
    if result.rollback_overridden {
        eprintln!("WARNING: Anti-rollback protection was overridden via --force-rollback.");
    }
    if result.app_version_check.update_available {
        println!(
            "  App Update     : v{} -> v{} available at {}",
            result.app_version_check.current_version,
            result.app_version_check.latest_version,
            result.app_version_check.app_download_url
        );
        if let Some(ref sha) = result.app_version_check.app_installer_sha256 {
            println!("  Installer SHA  : {sha}");
        }
        if let Some(ref notes) = result.app_version_check.release_notes {
            println!("  Release Notes  : {notes}");
        }
    } else {
        println!(
            "  App Version    : v{} (up to date)",
            result.app_version_check.current_version
        );
    }

    Ok(())
}

fn parse_uuid(raw: &str) -> Result<Uuid, S8Error> {
    Uuid::parse_str(raw.trim())
        .map_err(|err| S8Error::InvalidConfig(format!("invalid quarantine UUID '{raw}': {err}")))
}
