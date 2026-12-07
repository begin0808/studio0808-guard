# Changelog — Studio0808 Guard

All notable changes to **Studio0808 Guard** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).
Full bilingual release notes are also published at https://begin0808.github.io/studio0808-guard/changelog.html.

## [1.10.0] - 2026-12-07

### Added
- **USB Hidden-Folder One-Click Rescue** (`s8guard-pal-win/src/usb_rescue.rs`): restores user folders and files hidden by USB shortcut worms (`HIDDEN | SYSTEM` attribute removal) and safely quarantines suspicious root `.lnk` / `autorun.inf` lures while strictly refusing `C:\` and protected OS folders.
- **Windows Security Posture One-Click Fixes & File Extensions Check** (`s8guard-pal-win/src/posture.rs`): added File Explorer extensions visibility check (`HideFileExt == 0`) to prevent double-extension lures (`.pdf.exe`) and safe allowlisted one-click remediation for File Explorer extensions, legacy SMBv1, Windows Firewall, and SmartScreen.
- **Anti-ClickFix Clipboard Guard** (`s8guard-pal-win/src/clipboard_guard.rs`): zero-PII RAM-only monitor (using zero-cost `GetClipboardSequenceNumber()` polling) and on-demand inspector/clearer catching fake-CAPTCHA `Win+R` PowerShell/`mshta`/`certutil` downloader cradles.
- **File Authenticity Card** (`IpcRequest::InspectFileAuthenticity`): pick any local file to inspect its SHA-256 digest, offline Windows Authenticode publisher signature, VirusTotal hash link, and full scan verdict in one card.
- **Safe Space Cleaner** (`s8guard-pal-win/src/cleaner.rs`): two-step preview & cleanup strictly whitelisted to `%TEMP%` (skipping files < 10 minutes old) and Chrome/Edge/Brave/Firefox regenerable image/code caches — never touching browser passwords, bookmarks, history, or login cookies.

## [1.9.1] - 2026-12-07

### Security & Fixes
- Masked built-in YARA-X rules (`builtin_yara_masked.rs`) with rotating-XOR byte arrays decoded only in memory during rule compilation so compiled Windows binaries contain zero plaintext malware indicator strings (preventing static false positives in third-party antivirus products).
- Added automated regression tests enforcing zero plaintext indicator strings in core engine sources while preserving full `ascii wide nocase` detection accuracy.

## [1.9.0] - 2026-12-06

### Added
- **Process Masquerading Hunter** (`s8guard-pal-win/src/proc_audit.rs`): verifies canonical Windows system processes (`svchost.exe`, `lsass.exe`, `csrss.exe`, `explorer.exe`, etc.) against expected system directories and offline Microsoft Authenticode signatures, plus Damerau-Levenshtein 1-character typo-squat detection (`scvhost.exe`, `svch0st.exe`, etc.).
- **Windows Hosts File Hijack & DNS Anomaly Audit** (`s8guard-pal-win/src/hosts_audit.rs`): flags AV-blinding sinkholes, banking/identity pharming overrides, and C2-matched DNS servers, with 1-click backup and clean default restore.
- **Expanded Free Threat Intelligence**: merged abuse.ch ThreatFox (IP:port & domains) and URLhaus hostfile feeds alongside Feodo Tracker (strictly disabled in `offline_mode`).
- **Infostealer & ClickFix YARA-X Rules** (`rules/core/80_infostealer_and_clickfix_threats.yar`): browser DPAPI stealers, fake-CAPTCHA ClickFix clipboard droppers, crypto-clippers, and session token harvesters with zero-FP regression tests.
- **Reboot-Persistent Scheduled Scans**: persisted last scheduled scan timestamp across reboots with automatic overdue catch-up while obeying battery and fullscreen Do-Not-Disturb rules.
- **GitHub CodeQL & Expanded Dependabot**: enabled static security analysis for `rust`, `javascript-typescript`, and `actions`, plus Cargo Dependabot coverage for `ui/src-tauri`.

## [1.8.0] - 2026-12-06

### Added
- Active Outbound TCP Network & C2 Monitor (`GetExtendedTcpTable` + abuse.ch Feodo Tracker C2 IP blocklist).
- Windows Security Posture Health Check (0–100 score & A–D grade covering UAC, Firewall, Defender, RDP/NLA, SMBv1, SmartScreen, and Studio0808 Guard shields).
- Official Microsoft WinGet manifest package (`Studio0808.Guard`, Schema 1.6.0).

### Fixed
- Hardened self-updater `SHA256SUMS.txt` filename normalization for space-delimited vs. dot-normalized GitHub Release assets.

## [1.7.0] - 2026-12-06

### Added
- Read-only live process memory YARA-X fileless malware scanner.
- Pure-memory `.7z` anti-bomb unpacker, MS-SHLLINK `.lnk` parser, and NTFS ADS inspection (`FindFirstStreamW`).
- Extended Windows persistence audit (Services, IFEO, Winlogon, Chrome/Edge/Brave extensions).
- SHA-256 verified one-click App Self-Updater, custom ransomware canary folders (up to 32), 5-state tray icon with 15m/1h auto-resume pause, drag-and-drop scanning, and VirusTotal SHA-256 web lookup.

## [1.6.0] - 2026-12-06

### Added
- Durable SQLite scan history store and printable HTML / Excel-safe CSV / JSON report export.
- Laptop battery-saver and fullscreen Do-Not-Disturb mode.
- Redacted JSON configuration backup and restore.
- Pure-memory `.gz` / `.tar.gz` anti-bomb unpacking and quarantine auto-retention pruning.

### Security
- Upgraded `wasmtime` (48.0.11), `rusqlite` (0.43), and `ed25519-dalek` (3.0) to resolve all RustSec advisories (`cargo audit` = 0 vulnerabilities).

## [1.5.0] - 2026-12-06

### Added
- Incremental SQLite clean-file scan cache, Windows Startup & Scheduled Task audit, and pure-Rust static inspection for Office macros, PDF `/OpenAction`, ISO 9660, and TAR containers.

## [1.4.0] - 2026-12-06

### Added
- Scheduled automatic quick scans, graphical scan exclusions, Vault Restore & Exclude, 4-color dynamic tray icons, and Windows native Toast notifications.
