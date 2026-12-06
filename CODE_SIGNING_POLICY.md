# Build Provenance, Code Signing & Privacy Policy — Studio0808 Guard

This document defines the build provenance, future code signing governance, team responsibilities, and privacy commitments for official Windows releases of **Studio0808 Guard** (`s8guard`, `https://github.com/begin0808/studio0808-guard`).

> **Current Signing Status**: Official community Windows binaries are currently **unsigned** open-source builds compiled exclusively on public GitHub Actions runners (`windows-latest`) and distributed with verified `SHA256SUMS.txt` checksums. Threat signature databases (`manifest.json` / `s8db-v*.bundle.zst`) are cryptographically signed with our embedded Ed25519 key. We plan to enable Authenticode signing once an eligible open-source signing program or trusted signing certificate is active.

---

## 1. Purpose & Scope

Studio0808 Guard is a free, open-source (MPL-2.0), driverless user-mode antivirus for Windows 10 and 11 written in Rust. Official Windows binaries (`Studio0808.Guard_<version>_x64-setup.exe`, `s8guard-daemon.exe`, `s8guard-cli.exe`, and `s8guard-ui.exe`) are digitally signed so Windows users and Windows SmartScreen can verify that every downloaded release originates unmodified from our public source repository.

Only release binaries compiled directly from tagged commits (`v*`) by our public GitHub Actions workflow (`.github/workflows/release-windows.yml`) running on GitHub-hosted runners (`windows-latest`) are eligible for signing.

---

## 2. Team Roles & Responsibilities

| Role | GitHub Handle | Responsibilities |
| :--- | :--- | :--- |
| **Author / Committer** | `@begin0808` | Maintains source code, tests, YARA-X rules, and release tags on `main`. |
| **Reviewer** | `@begin0808` | Reviews all pull requests, security audits (`cargo audit`, `clippy -D warnings`, XSS audits), and dependency updates before merge. |
| **Approver** | `@begin0808` | Verifies release build logs, SHA-256 digests, and explicitly approves each production release and future signing request before publication. |

---

## 3. Build Provenance & Security Controls

1. **100% Open Source**: All signed binaries are built exclusively from public open-source code in this repository under the OSI-approved **MPL-2.0** license, with no proprietary components, adware, or bundled third-party installers.
2. **Trusted CI Pipeline**: Builds run exclusively on standard GitHub-hosted `windows-latest` runners with `--locked` dependency manifests (`Cargo.lock`, `ui/src-tauri/Cargo.lock`, `ui/package-lock.json`) and automated unit/integration test gates.
3. **Artifact Integrity**: Release artifacts are uploaded via `actions/upload-artifact` within the same GitHub Actions workflow run; when optional Authenticode signing is enabled in the future, artifacts are submitted directly by GitHub Artifact ID from CI.
4. **Checksum Verification**: `SHA256SUMS.txt` is generated over the final signed release executables and verified with `sha256sum --check --strict` before publishing the GitHub Release.
5. **Security Vulnerability Audits**: Every push and pull request runs `cargo audit` (RustSec), `npm audit`, static XSS auditing (`ui/scripts/audit-xss.mjs`), and strict `clippy -D warnings` with `#![forbid(unsafe_code)]` across all non-PAL crates.

---

## 4. Privacy Policy

Studio0808 Guard is strictly privacy-first and **Zero-PII**:

- **No Telemetry or Analytics**: The application contains zero telemetry SDKs, crash-reporting trackers, usage analytics, or advertising identifiers.
- **No File Uploads**: Local scanning never uploads user files, filenames, local directory paths, usernames, or machine identifiers to any server.
- **Strict Offline Mode (`offline_mode`)**: Enabling offline mode hard-blocks all outbound network calls before any packet is sent; signature updates can be imported offline via Ed25519-signed USB bundles.
- **Optional Network Features (Default Transparent / Opt-In)**:
  - Automatic Ed25519-signed signature updates from `https://begin0808.github.io/studio0808-guard/guard/` (read-only HTTPS GET, no cookies or user identifiers).
  - Optional GitHub Releases version check and SHA-256 verified self-updater from `https://github.com/begin0808/studio0808-guard/releases`.
  - Optional abuse.ch Feodo Tracker public C2 IP blocklist refresh for outbound connection auditing.
  - Optional hash-only reputation queries send exclusively a 64-character SHA-256 digest and coarse file-type code.

For vulnerability reports or false-positive inquiries, please open an issue at https://github.com/begin0808/studio0808-guard/issues or see [SECURITY.md](SECURITY.md).
