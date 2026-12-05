// SPDX-License-Identifier: MPL-2.0

//! FC-11 bridge: plugs [`s8guard_cloud::CloudReputationClient`] into the Stage 3.4
//! [`CloudReputationProvider`] hook of the scan funnel.

use s8guard_cloud::{CloudReputationClient, CloudVerdict};
use s8guard_types::{DetectionSource, S8Error, ScanVerdict};

use crate::scanner::CloudReputationProvider;

/// Maps a cloud verdict onto the engine's [`ScanVerdict`] contract.
///
/// - `Malicious` → `Malicious { source: CloudReputation }`
/// - `Whitelisted` (global Kill-Switch) → `WhitelistedCloudKillSwitch`
/// - `Suspicious` → `Suspicious`
/// - `Unknown` / `OfflineSkipped` / `Unavailable` → `None` (local verdict stands)
#[must_use]
pub fn cloud_verdict_to_scan_verdict(verdict: CloudVerdict) -> Option<ScanVerdict> {
    match verdict {
        CloudVerdict::Malicious {
            threat_name,
            severity,
            ..
        } => Some(ScanVerdict::Malicious {
            threat_name,
            severity,
            source: DetectionSource::CloudReputation,
        }),
        CloudVerdict::Whitelisted => Some(ScanVerdict::WhitelistedCloudKillSwitch),
        CloudVerdict::Suspicious {
            threat_name,
            score,
            provider,
        } => Some(ScanVerdict::Suspicious {
            threat_name,
            score,
            reasons: vec![format!("Cloud reputation ({provider}) reports detections")],
        }),
        CloudVerdict::Unknown | CloudVerdict::OfflineSkipped | CloudVerdict::Unavailable(_) => None,
    }
}

impl CloudReputationProvider for CloudReputationClient {
    fn query_sha256(
        &self,
        sha256_hex: &str,
        file_type_code: &str,
    ) -> Result<Option<ScanVerdict>, S8Error> {
        // `query_str` applies the offline hard gate first, then strict Zero-PII validation.
        let verdict = self.query_str(sha256_hex, file_type_code)?;
        Ok(cloud_verdict_to_scan_verdict(verdict))
    }
}
