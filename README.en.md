# Studio0808 Guard (`s8guard`)

<p>
  <a href="README.md">繁體中文</a> · <strong>English</strong>
</p>

> A lightweight, driverless, privacy-first open-source antivirus for Windows — built in Rust to coexist peacefully with Windows Defender.

[![Website](https://img.shields.io/badge/Website-studio0808--guard-16a34a)](https://begin0808.github.io/studio0808-guard/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17598/badge)](https://www.bestpractices.dev/projects/17598)
[![CI Security](https://github.com/begin0808/studio0808-guard/actions/workflows/ci-security.yml/badge.svg)](https://github.com/begin0808/studio0808-guard/actions/workflows/ci-security.yml)
[![CodeQL](https://github.com/begin0808/studio0808-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/begin0808/studio0808-guard/actions/workflows/codeql.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20(x64)-0078D6)

🌐 **Official Website & Live Signature Feed**: https://begin0808.github.io/studio0808-guard/

---

## Quick Download & Install

1. Download the latest `Studio0808 Guard_<version>_x64-setup.exe` and `SHA256SUMS.txt` from **[GitHub Releases](https://github.com/begin0808/studio0808-guard/releases)** (or via the 1-click button on the [official website](https://begin0808.github.io/studio0808-guard/)).
2. Verify integrity in PowerShell:
   ```powershell
   (Get-FileHash '.\Studio0808.Guard_1.11.0_x64-setup.exe' -Algorithm SHA256).Hash.ToLower()
   ```
3. Run the installer wizard (supports both **English** and **Traditional Chinese**). Uninstalling automatically stops the background service and cleans up all ransomware canary files.

> Official community builds are compiled transparently on GitHub Actions with verifiable `SHA256SUMS.txt` checksums (see our **[Build Provenance & Privacy Policy](CODE_SIGNING_POLICY.md)**). Because community builds do not yet carry a commercial Authenticode certificate, verify the installer against `SHA256SUMS.txt` before continuing past Windows SmartScreen. See the **[User Manual](docs/USER_MANUAL.md)** for full setup and air-gapped USB update guides.

---

## Screenshots

### Main Dashboard (One-Click Health Check & Real-Time Protection)
![Studio0808 Guard Main Dashboard](docs/screenshots/en/dashboard-home.png)

### Windows Security Posture Health Check (0–100 Score)
![Studio0808 Guard Security Posture Score](docs/screenshots/en/security-posture.png)

### Outbound C2 Monitor · Fake System Process Hunter · Hosts & DNS Audit
![Studio0808 Guard Network, Process & Hosts Audit](docs/screenshots/en/network-process-hosts.png)

---

## Key Features

- 🛡️ **Driverless & Zero-BSOD Architecture**: Pure user-mode Rust engine with zero kernel drivers, designed to run safely alongside Windows Defender.
- ⚡ **4-Stage Fast Scan Funnel + Fileless Memory YARA-X**: Clean-file SQLite cache accelerates repeat scans → Authenticode trust shortcut → Bloom filter + SQLite hash lookup → ZIP/7z/GZIP/TAR.GZ/ISO unpacking, `.lnk` & NTFS ADS inspection, Office macro / PDF analysis, live process memory YARA-X scanning, Infostealer / ClickFix / Crypto-Clipper YARA-X rules, and PE heuristics.
- 🔥 **Real-Time Shields, Everyday Rescue & Blue-Team Audits**: USB auto-scan + **USB Hidden-Folder One-Click Rescue (shortcut-worm fix)**, **Anti-ClickFix Clipboard Guard (RAM-only, zero-PII)**, **0–100 Windows Security Posture Check with File Extensions check & Safe One-Click Fixes**, **File Authenticity Inspector (SHA-256 + offline Authenticode publisher + scan verdict)**, **Safe Space Cleaner (`%TEMP%` & browser image/code caches only — never touches passwords/cookies/bookmarks)**, pausable hot-zone watcher, reboot-persistent scheduled scans, custom ransomware canary folders, live outbound **Feodo + ThreatFox + URLhaus** C2 monitor, Fake System Process Hunter, Hosts & DNS Hijack Audit, and HTML/CSV/JSON report export.
- 🔐 **Ed25519-Signed Signature Updates**: Ships 250,000+ Windows threat SHA-256 hashes and 300+ curated YARA-X rules (including MIT-licensed ReversingLabs ransomware/stealer/backdoor rules); auto-checks 20 seconds after startup and every 6 hours against our automated 6-hour signature factory (03:19 / 09:19 / 15:19 / 21:19 UTC+8) with zero-FP gates, anti-rollback protection, and atomic hot-swapping.
- 🗄️ **Encrypted Quarantine Vault & Exclusions**: ChaCha20-Poly1305 encryption with strict reparse-point refusal (anti-LPE), graphical scan exclusions, and one-click Vault "Restore & Exclude".
- ☀️ **Clean Light Interface & Native Tray Alerts**: Responsive unified light UI (繁體中文 / English) with 4-color dynamic tray shield icons and Windows native Toast notifications.

---

## Privacy Commitments

- **Hash-Only Cloud Lookup**: Optional reputation queries send only a 64-char SHA-256 digest and file-type code — never file contents, usernames, or local file paths.
- **100% Offline Capable**: Enabling `offline_mode` hard-blocks all outbound network calls and supports verified air-gapped USB signature updates.
- **Zero Telemetry**: No usage analytics, no tracking, and no third-party telemetry SDKs.

---

## Documentation & Reporting

| Resource | Description |
| :--- | :--- |
| [📘 User Manual](docs/USER_MANUAL.md) | Installation, dual-UI walkthrough, ransomware canary notes, and offline USB updates |
| [💬 Community Discussions](https://github.com/begin0808/studio0808-guard/discussions) | Questions, user feedback, and feature ideas |
| [🚨 False Positive Report](https://github.com/begin0808/studio0808-guard/issues) | Report a false detection with its SHA-256 and software info (**never upload the file or personal data**); confirmed items are patched via Kill-Switch allowlist within 6 hours |
| [🛠️ Deployment Guide](docs/DEPLOYMENT_GUIDE.md) | Ed25519 key rotation, GitHub Pages signature hosting, and release automation |
| [🧱 Architecture](ARCHITECTURE.md) | Layered workspace design, 4-stage scan funnel specs, and Named Pipe IPC contracts |
| [🤝 Contributing & Building from Source](CONTRIBUTING.md) | Build & NSIS packaging instructions, repository layout, YARA rule standards, and private security reporting |

---

## Author & Maintainer

- **Jia-En Li** (Educator at Affiliated Senior High School of National University of Tainan, Taiwan)
- **Portfolio Website**: https://begin0808.github.io/studio0808/
- **GitHub Profile**: https://github.com/begin0808/
- **Community Discussions**: https://github.com/begin0808/studio0808-guard/discussions

---

## License

Studio0808 Guard is open-source software licensed under the **[Mozilla Public License 2.0](LICENSE)**. Threat intelligence feeds are aggregated from [abuse.ch](https://abuse.ch) MalwareBazaar and ThreatFox under their public terms of service, and curated community YARA-X rules include [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules) (MIT License).
