# Changelog — Studio0808 Guard

All notable changes to **Studio0808 Guard** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).
Full bilingual release notes are also published at https://begin0808.github.io/studio0808-guard/changelog.html.

## [1.11.1] - 2026-12-09

### Fixed — Full-Scan False-Positive Remediation (Community Feedback)
- **Office Template Phishing False Positives (`document_inspect.rs`)**: Replaced whole-file `.rels` substring matching with per-`<Relationship>` XML element parsing; excluded legitimate local Word template paths (`file:///C:\...\Normal.dotm`) and official Microsoft Office / OpenXML schema domains (`templates.office.com`, `schemas.openxmlformats.org`, etc.), while retaining full detection of Follina (`ms-msdt:`), untrusted remote HTTP(S) template injection, and SMB UNC (`\\server\share`) template lures. Hardened PDF `/AA` and `/JS` detection with strict PDF name-token boundaries so URL paths (`/aa/`, `/js/`) never false-match.
- **Benign Archive Safety-Cap Classification (`scanner.rs`)**: Preserved all Red Line 3 anti-DoS unpacking caps (10,000 entries, 100:1 expansion ratio, 128 MiB budget) while stopping cleanly without a false `ArchiveBombDetected` malicious verdict when legitimate structured containers (such as Krita `.kra` blank canvas templates at >500:1 PNG ratio or Oracle Java `rt.jar` with >10,000 `.class` entries) hit resource caps. Zip Slip path-traversal / NUL-byte attacks and disguised non-structured zip bombs remain `Malicious`.
- **Cygwin/MSYS, Adobe Acrobat JS & Benign `.lnk` YARA Precision (`rules/core/`)**: Tightened `S8C_Loader_Unsigned_Process_Hollowing` to exclude high-export POSIX `fork()` emulation DLLs (`cygwin1.dll`, `msys-2.0.dll`, `pe.number_of_exports < 20`, `< 5MB`); tightened `S8C_Phishing_HTML_Smuggling_Blob_ISO` to require a genuine HTML document header (`<!doctype html` / `<html`) within the first 512 bytes (eliminating false positives on Adobe Acrobat `dc-core.js` and frontend JS bundles); tightened `S8C_Phishing_LNK_Script_Launcher` so benign `cmd.exe` shortcuts referencing documentation URLs stay clean.
- **PE Heuristics & Legacy Expired Certificates (`pe_heuristics.rs`, `authenticode.rs`)**: Rebalanced pure packed + RWX unsigned scoring (`25 + 20 = 45 < 55` default Balanced threshold) so legacy protected DLLs (e.g. Photoshop `AdobeLM.dll`) stay clean unless paired with malicious API combos or genuinely tampered/revoked signatures (`+55`); mapped expired legacy certificates (`CERT_E_EXPIRED`) and incomplete/untrusted chains to `Unsigned` (full scan, zero vendor shortcut) instead of applying the tampered-signature penalty.

## [1.11.0] - 2026-12-08

### Added — Kernel-Enforced Admin Privilege Tiering (`P3-10`)
- **Dual Named Pipe Architecture (`\\.\pipe\s8guard-ipc-admin-v1`)**: Added a companion High-Integrity Admin-only Named Pipe (`D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GRGW;;;BA)S:(ML;;NW;;;HI)`) enforced by the Windows kernel at `CreateFile`. Under Windows Service (`LocalSystem`) mode, machine-wide Windows system writes (`ResetHostsFile` and HKLM `ApplyPostureFix`: SMBv1, Firewall, SmartScreen) are strictly rejected over the standard pipe and require both the High-Integrity Admin Pipe AND a defense-in-depth `ImpersonateNamedPipeClient` token verification (`BUILTIN\Administrators` + `TokenElevationTypeFull`). Routine antivirus toggles and per-user HKCU File Extensions remediation continue to work without UAC prompts.
- **On-Demand UAC Elevation Helper (`--admin-action`)**: Keeps the main `s8guard-ui` process strictly standard-user and `#![forbid(unsafe_code)]`; when a user clicks a machine-wide system fix in service mode, `s8guard-ui` triggers a standard Windows UAC prompt (`ShellExecuteExW` `"runas"`) for a one-shot headless `--admin-action` helper over the Admin Named Pipe that exits immediately after completion.

### Security & Accuracy Polish (`R-01` – `R-08`)
- **Zero-TOCTOU Pipe Token Capture & Single-Handle File `AccessCheck` (`R-05`, `R-06`)**: Replaced PID-based caller lookup with live Named Pipe impersonation token capture (`ImpersonateNamedPipeClient` → `OpenThreadToken` → immediate `RevertToSelf` via RAII guard), eliminating PID-reuse races; `InspectFileAuthenticity` now performs `AccessCheck(FILE_READ_DATA)` (including `LABEL_SECURITY_INFORMATION` for `NO_READ_UP`) directly on the exact open handle that is hashed.
- **Hardened ClickFix Rules & Complete Line Coverage (`R-01`, `R-02`, `R-03`, `R-04`, `R-08`)**: Tightened `printui.dll,PrintUIEntry` exemption to require strict first-argument matching (blocking trailing-argument bypasses); disallowed allowlist downgrades when commands are chained (`;`, `&`, multi-`irm`/`iwr`); removed the 32+16 head/tail gap to inspect all lines within the 64 KiB budget; escalated public-IP/FQDN UNC paths (`msiexec`, `rundll32`, `powershell -File`, `cmd start`) to `malicious`; added generic `irm`/`iwr` pipe-to-command detection while recognizing `-useb` / `-UseBasicParsing` for official developer installers.
- **SMBv1 Self-Healing Posture Check (`R-07`)**: `check_smbv1` now detects machines upgraded from `v1.10.1` where `mrxsmb10` is disabled (`Start=4`) while `LanmanWorkstation\DependOnService` still retains `MRxSmb10` and offers one-click cleanup; `read_hklm_multi_sz` now fails closed on malformed values instead of silently skipping dependency removal.

## [1.10.2] - 2026-12-08

### Security & Reliability Polish (Post-Reaudit Hardening)
- **Safe SMBv1 Client Remediation (`N-02`)**: Before disabling `mrxsmb10` (`Start=4`), `apply_posture_remediation("smbv1")` now cleanly removes `MRxSmb10` from `LanmanWorkstation\DependOnService` (`REG_MULTI_SZ`) per Microsoft KB2696547 so the Workstation service (network drives, shared folders, printers, Netlogon) never fails to start after reboot.
- **Native Toast Notifications & Tray Autostart for Clipboard Guard (`N-01`, `N-03`, `N-08`, `N-10`)**: Routed background ClickFix alerts through the unified tray/Toast/window notification pipeline (`bridge::dispatch_local_event`) with distinct danger vs. amber suspicious alert tones; added `--minimized` silent tray startup + `HKLM\...\Run` login autostart in the NSIS installer (removed cleanly on uninstall); eliminated duplicate `--console` polling and fail-closed default before config sync.
- **Daemon-Side Pipe Caller `AccessCheck` & Streaming Cap (`N-04`, `N-07`, `N-09`)**: Enforced Win32 `AccessCheck(FILE_READ_DATA)` against the IPC client PID's duplicated impersonation token in `s8guard-daemon` (closing direct Named-Pipe SYSTEM hash oracle), enforced a hard streaming `Read::take(512 MiB + 1)` ceiling and fail-closed metadata checks, and upgraded `is_system_service_context()` to fail-closed Win32 `ProcessIdToSessionId` + Token SID (`S-1-5-18`/`19`/`20`) verification.
- **Hardened ClickFix Engine & School/IT Accuracy (`N-05`, `N-06`, `N-11`)**: Replaced allowlist substring checks with strict URL hostname matching (defeating `?src=` / `# comment` / `user@host` spoofing), added `-win hi` prefix matching, leading-whitespace trim + head/tail line scanning, Unicode dash (`U+2013`–`U+2015`) & quote-obfuscation normalization, `iwr` / `Start-BitsTransfer` / `finger | cmd` / no-space `&` / WebDAV `@SSL\DavWWWRoot` detection, downgraded plain internal UNC `msiexec`/`rundll32` to `suspicious` while allowing `rundll32 printui.dll,PrintUIEntry` network printer commands, and pre-resolved cleanup root final paths once per category.

## [1.10.1] - 2026-12-07

### Security & Architecture Hardening (Independent Audit Remediation)
- **Eliminated Session-0 `LocalSystem` Safe-Cleaner LPE & Target Mismatch (`P0-01`, `P1-01`)**: Moved Safe Space Cleaner directly into the standard-user desktop process (`s8guard-ui`), hard-blocked `C:\Windows\Temp` and `systemprofile` roots inside `cleaner.rs`, replaced path-based removal with handle-pinned anti-reparse deletion (`fs_guard::safe_delete_by_handle` + `FileDispositionInfoEx`), added multi-profile Chromium (`Default` + `Profile *`) support, and applied 10-minute age protection to empty directories.
- **Interactive User-Session Clipboard Guard & HKCU Extensions Fix (`P1-02`, `P1-03`)**: Moved live clipboard ClickFix monitoring, inspection, clearing, and per-user `HKCU` File Explorer extensions check/remediation (`SHChangeNotify` instant refresh) into `s8guard-ui` (interactive Session 1+) so installed Windows Service deployments monitor the real desktop clipboard and update the logged-in user's real Explorer settings.
- **Hardened File Authenticity Inspector (`P2-01`, `P2-02`, `P2-03`, `P3-09`)**: Verified logged-in user read permission before daemon handoff (closing multi-user SYSTEM hash oracle), enforced a 512 MiB cap and single-flight concurrency semaphore, surfaced `Skipped` / `Error` / `Unknown` states with distinct amber/neutral badges instead of green Clean.
- **Upgraded ClickFix Rules & Reduced False Positives (`P2-04`, `P2-05`, `P3-02`, `P3-03`)**: Added caret (`^`) / backtick normalization, line-by-line evaluation (closing >4-line and >8 KiB padding bypasses), `-ec`/`msiexec`/`mshta vbscript:`/single-`&` detection, Bidi format-char stripping, busy-clipboard retry without skipping sequence numbers, and downgraded recognized official developer installers (`get.scoop.sh`, `astral.sh`, `bun.sh`, `chocolatey.org`) to `suspicious` confirmation reminders.
- **Improved Posture Fixes, USB Rescue Reporting, Hosts Audit & Scheduling (`P2-06`, `P2-07`, `P2-08`, `P3-05`, `P3-06`, `P3-07`, `P3-11`)**: SMBv1 fix now disables both server (`SMB1=0`) and client (`mrxsmb10\Start=4`); SmartScreen fix writes standard `Warn` and respects GPO policies; USB Rescue surfaces quarantine failure paths; Hosts audit avoids false alarms on `0.0.0.0` telemetry sinkholes and IPv6 ULA (`fc00::/7`) / link-local (`fe80::/10`) LAN addresses; daily scheduled scans catch up on the due day rather than skipping to day +2; enforced `deny(clippy::unwrap_used, expect_used, panic)` across all workspace crates.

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
