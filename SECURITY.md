# Security Policy — Studio0808 Guard

## Supported Versions

Only the latest stable minor release series (`1.9.x`) receives active security fixes and threat-signature updates.

| Version | Supported |
| :--- | :--- |
| `1.9.x` | Yes (active) |
| `< 1.9.0` | No — please upgrade to the latest release |

## Reporting a Vulnerability (Private Disclosure)

We take security vulnerabilities seriously and ask that you **do not** report security bugs through public GitHub Issues.

Please report vulnerabilities privately using **GitHub Private Vulnerability Reporting (Security Advisories)**:

- **Preferred private channel**: https://github.com/begin0808/studio0808-guard/security/advisories/new

### What to Include
- Affected component (`s8guard-core`, `s8guard-pal-win`, `s8guard-daemon`, `s8guard-updater`, `s8guard-ui`, or `rules/core`) and version.
- Minimal reproduction steps or proof-of-concept (please do **not** send real live malware binaries or personal user data).
- Potential impact (e.g., privilege escalation, sandbox/path-traversal bypass, signature verification bypass, DoS/archive bomb).

### Response Timeline
- **Initial acknowledgment**: Within **3 business days** (guaranteed within 14 days).
- **Status update & triage**: Within **7 business days**.
- **Patch & coordinated disclosure**: Critical and high-severity vulnerabilities are prioritized for immediate patch releases and documented in [CHANGELOG.md](CHANGELOG.md) and GitHub Releases.

## False Positive Reports

If a benign file is incorrectly flagged by Studio0808 Guard, please open a regular issue at https://github.com/begin0808/studio0808-guard/issues with the file's **SHA-256 hash** and software name (**never upload private files or personal data**). Confirmed false positives are remediated via our signed Kill-Switch allowlist within 6 hours.

## Security Engineering Controls

- **Memory safety**: Pure Rust core with `#![forbid(unsafe_code)]` across every crate except `s8guard-pal-win` (where every `unsafe` Win32 FFI block requires an audited `// SAFETY:` justification).
- **Static & dependency analysis**: GitHub CodeQL (`rust`, `javascript-typescript`, `actions`), `clippy -D warnings`, `cargo audit` (RustSec), `npm audit`, static XSS auditing (`ui/scripts/audit-xss.mjs`), and automated Dependabot security updates.
- **Cryptographic integrity**: Threat signature bundles are verified with embedded Ed25519 public keys and anti-rollback checks; app self-updates verify SHA-256 digests against official `SHA256SUMS.txt` over HTTPS.
- **Privacy (Zero-PII)**: Zero telemetry, zero file uploads, and hard-enforced `offline_mode`. See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).
