// SPDX-License-Identifier: MPL-2.0

//! Cloud reputation verdicts.

use std::fmt;

use s8guard_types::ThreatSeverity;

/// Reputation source that produced a definitive verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudProvider {
    /// Studio0808 edge Worker (`POST /v1/reputation/batch`).
    Studio0808Edge,
    /// abuse.ch MalwareBazaar (BYOK).
    MalwareBazaar,
    /// VirusTotal v3 (BYOK).
    VirusTotal,
}

impl CloudProvider {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Studio0808Edge => "studio0808-edge",
            Self::MalwareBazaar => "malwarebazaar",
            Self::VirusTotal => "virustotal",
        }
    }
}

impl fmt::Display for CloudProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a cloud verdict could not be obtained (always non-fatal for the scan).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableReason {
    /// The request (or the overall query budget) exceeded the configured timeout.
    Timeout,
    /// DNS failure, connection refused/reset, TLS failure, ...
    Network,
    /// The server answered with a 5xx status.
    ServerError(u16),
    /// The provider rate-limited us (HTTP 429) or the local VirusTotal quota is spent.
    RateLimited,
    /// The provider rejected our credentials (HTTP 401/403).
    Unauthorized,
    /// The provider is cooling down after a recent failure (no request sent).
    CircuitOpen,
    /// The response was malformed, oversized, or had an unexpected status.
    InvalidResponse,
    /// The HTTP client could not be initialised.
    ClientInit,
}

/// Result of a cloud reputation lookup for one SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudVerdict {
    /// `offline_mode == true`: hard short-circuit, zero network packets.
    OfflineSkipped,
    /// No provider knows this hash (or it is known clean).
    Unknown,
    /// Global emergency false-positive Kill-Switch whitelist hit.
    Whitelisted,
    /// Known malicious hash.
    Malicious {
        /// Sanitised threat name.
        threat_name: String,
        /// Threat severity.
        severity: ThreatSeverity,
        /// Provider that reported it.
        provider: CloudProvider,
    },
    /// Low-confidence detection (e.g. few VirusTotal engines).
    Suspicious {
        /// Sanitised threat label.
        threat_name: String,
        /// Risk score (0..=100).
        score: u8,
        /// Provider that reported it.
        provider: CloudProvider,
    },
    /// Cloud unreachable or degraded; the local engine verdict stands.
    Unavailable(UnavailableReason),
}

impl CloudVerdict {
    /// Returns `true` for verdicts that end the provider chain.
    #[must_use]
    pub const fn is_definitive_hit(&self) -> bool {
        matches!(
            self,
            Self::Whitelisted | Self::Malicious { .. } | Self::Suspicious { .. }
        )
    }
}
