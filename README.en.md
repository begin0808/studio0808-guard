# Studio0808 Guard (`s8guard`)

<p>
  <a href="README.md">繁體中文</a> · <strong>English</strong>
</p>

> A lightweight, driverless, privacy-first open-source antivirus for Windows — built in Rust to coexist peacefully with Windows Defender.

[![Website](https://img.shields.io/badge/Website-studio0808--guard-16a34a)](https://begin0808.github.io/studio0808-guard/)
[![CI Security](https://img.shields.io/badge/CI-fmt%20%C2%B7%20clippy%20%C2%B7%20test%20%C2%B7%20audit-blue)](.github/workflows/ci-security.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20(x64)-0078D6)

🌐 **Official Website & Live Signature Feed**: https://begin0808.github.io/studio0808-guard/

---

## Quick Download & Install

1. Download the latest `Studio0808 Guard_<version>_x64-setup.exe` and `SHA256SUMS.txt` from **[GitHub Releases](https://github.com/begin0808/studio0808-guard/releases)** (or via the 1-click button on the [official website](https://begin0808.github.io/studio0808-guard/)).
2. Verify integrity in PowerShell:
   ```powershell
   (Get-FileHash '.\Studio0808.Guard_1.4.0_x64-setup.exe' -Algorithm SHA256).Hash.ToLower()
   ```
3. Run the installer wizard (supports both **English** and **Traditional Chinese**). Uninstalling automatically stops the background service and cleans up all ransomware canary files.

> Community builds are not Authenticode-signed by default, so Windows SmartScreen may show a warning. Verify the installer against `SHA256SUMS.txt` before continuing. See the **[User Manual](docs/USER_MANUAL.md)** for full setup and air-gapped USB update guides.

---

## Key Features

- 🛡️ **Driverless & Zero-BSOD Architecture**: Pure user-mode Rust engine with zero kernel drivers, designed to run safely alongside Windows Defender.
- ⚡ **4-Stage Fast Scan Funnel**: Safety pre-filter → Authenticode trust shortcut → Bloom filter + SQLite hash lookup → YARA-X, zip-bomb-safe unpacking, and PE heuristics. The 0-byte empty file hash is dual-hardcoded as never malicious.
- 🔥 **Real-Time Shields & Scheduled Scans**: Automatic USB drive scanning (anti-USB worm), download/startup hot-zone watcher, ransomware canary trap with instant process suspension, scheduled automatic quick scans, and Windows Explorer right-click scan.
- 🔐 **Ed25519-Signed Signature Updates**: Automated 8-hour signature factory (00:17 / 08:17 / 16:17 UTC+8) verified by a zero-false-positive gate, SHA-256 digest checks, anti-rollback protection, and atomic hot-swapping.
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
| [🚨 False Positive Report](https://github.com/begin0808/studio0808-guard/issues) | Report a false detection with its SHA-256 and software info (**never upload the file or personal data**); confirmed items are patched via Kill-Switch allowlist within 6 hours |
| [🛠️ Deployment Guide](docs/DEPLOYMENT_GUIDE.md) | Ed25519 key rotation, GitHub Pages signature hosting, and release automation |
| [🧱 Architecture](ARCHITECTURE.md) | Layered workspace design, 4-stage scan funnel specs, and Named Pipe IPC contracts |
| [🤝 Contributing & Building from Source](CONTRIBUTING.md) | Build & NSIS packaging instructions, repository layout, YARA rule standards, and private security reporting |

---

## License

Studio0808 Guard is open-source software licensed under the **[Mozilla Public License 2.0](LICENSE)**. Threat intelligence feeds are aggregated from [abuse.ch](https://abuse.ch) MalwareBazaar and ThreatFox under their public terms of service.
