// SPDX-License-Identifier: MPL-2.0

//! Wire formats for the Studio0808 edge Worker and the optional BYOK providers.
//!
//! Request bodies are built ONLY from [`Sha256Hex`] and [`CloudFileType`]. Response
//! parsing is defensive: unknown fields are ignored, threat names are sanitised and
//! length-capped, and anything unexpected maps to `Unavailable(InvalidResponse)`.

use std::collections::HashMap;

use s8guard_types::ThreatSeverity;
use serde::{Deserialize, Serialize};

use crate::hash::{CloudFileType, Sha256Hex};
use crate::verdict::{CloudProvider, CloudVerdict, UnavailableReason};

/// Maximum characters kept from a provider-supplied threat name.
pub const MAX_THREAT_NAME_CHARS: usize = 128;

/// Default number of VirusTotal engines that must flag a hash for a `Malicious` verdict.
pub const DEFAULT_VT_MALICIOUS_THRESHOLD: u32 = 5;

/// Number of VirusTotal engines at which severity is raised to `Critical`.
pub const VT_CRITICAL_THRESHOLD: u32 = 25;

// ---------------------------------------------------------------------------
// Studio0808 edge Worker: POST {cloud_endpoint_url}/batch
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct EdgeBatchRequest<'a> {
    items: Vec<EdgeBatchItem<'a>>,
}

#[derive(Serialize)]
struct EdgeBatchItem<'a> {
    sha256: &'a Sha256Hex,
    #[serde(rename = "type")]
    file_type: CloudFileType,
}

/// Serialises the edge batch request body: `{"items":[{"sha256":"…","type":"pe"}]}`.
pub fn build_edge_batch_body(items: &[(Sha256Hex, CloudFileType)]) -> Result<Vec<u8>, String> {
    let req = EdgeBatchRequest {
        items: items
            .iter()
            .map(|(sha256, file_type)| EdgeBatchItem {
                sha256,
                file_type: *file_type,
            })
            .collect(),
    };
    serde_json::to_vec(&req).map_err(|err| err.to_string())
}

#[derive(Deserialize)]
struct EdgeBatchResponse {
    #[serde(default)]
    results: Vec<EdgeBatchResult>,
}

#[derive(Deserialize)]
struct EdgeBatchResult {
    sha256: String,
    status: String,
    #[serde(default)]
    threat_name: Option<String>,
    #[serde(default)]
    severity: Option<String>,
}

/// Parses an edge batch response into a verdict per requested hash.
///
/// Hashes absent from the response are `Unknown`; results for hashes we did not ask
/// about are ignored; a malformed body yields `Unavailable(InvalidResponse)` for all.
#[must_use]
pub fn parse_edge_batch_response(
    body: &[u8],
    requested: &[Sha256Hex],
) -> HashMap<Sha256Hex, CloudVerdict> {
    let mut out: HashMap<Sha256Hex, CloudVerdict> = requested
        .iter()
        .map(|h| (h.clone(), CloudVerdict::Unknown))
        .collect();

    let Ok(parsed) = serde_json::from_slice::<EdgeBatchResponse>(body) else {
        for verdict in out.values_mut() {
            *verdict = CloudVerdict::Unavailable(UnavailableReason::InvalidResponse);
        }
        return out;
    };

    for result in parsed.results {
        let Ok(hash) = Sha256Hex::parse(&result.sha256) else {
            continue;
        };
        let Some(slot) = out.get_mut(&hash) else {
            continue;
        };
        *slot = match result.status.as_str() {
            "whitelisted" => CloudVerdict::Whitelisted,
            "malicious" => CloudVerdict::Malicious {
                threat_name: sanitize_threat_name(
                    result.threat_name.as_deref(),
                    "Cloud.Reputation.Malicious",
                ),
                severity: parse_severity(result.severity.as_deref()),
                provider: CloudProvider::Studio0808Edge,
            },
            _ => CloudVerdict::Unknown,
        };
    }
    out
}

// ---------------------------------------------------------------------------
// abuse.ch MalwareBazaar: POST https://mb-api.abuse.ch/api/v1/  (query=get_info)
// ---------------------------------------------------------------------------

/// Builds the `application/x-www-form-urlencoded` body. A validated hex digest needs
/// no percent-encoding.
#[must_use]
pub fn build_malwarebazaar_body(hash: &Sha256Hex) -> String {
    format!("query=get_info&hash={}", hash.as_str())
}

#[derive(Deserialize)]
struct MbResponse {
    #[serde(default)]
    query_status: String,
    #[serde(default)]
    data: Vec<MbSample>,
}

#[derive(Deserialize)]
struct MbSample {
    #[serde(default)]
    signature: Option<String>,
}

/// Parses a MalwareBazaar `get_info` response.
#[must_use]
pub fn parse_malwarebazaar_response(body: &[u8]) -> CloudVerdict {
    let Ok(parsed) = serde_json::from_slice::<MbResponse>(body) else {
        return CloudVerdict::Unavailable(UnavailableReason::InvalidResponse);
    };
    match parsed.query_status.as_str() {
        "ok" => {
            let signature = parsed.data.first().and_then(|s| s.signature.as_deref());
            let family = sanitize_threat_name(signature, "Generic");
            CloudVerdict::Malicious {
                threat_name: format!("MalwareBazaar.{family}"),
                severity: ThreatSeverity::High,
                provider: CloudProvider::MalwareBazaar,
            }
        }
        "hash_not_found" | "no_results" => CloudVerdict::Unknown,
        "unknown_auth_key" | "user_blacklisted" => {
            CloudVerdict::Unavailable(UnavailableReason::Unauthorized)
        }
        _ => CloudVerdict::Unavailable(UnavailableReason::InvalidResponse),
    }
}

// ---------------------------------------------------------------------------
// VirusTotal v3: GET https://www.virustotal.com/api/v3/files/{sha256}
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct VtResponse {
    data: VtData,
}

#[derive(Deserialize)]
struct VtData {
    #[serde(default)]
    attributes: VtAttributes,
}

#[derive(Deserialize, Default)]
struct VtAttributes {
    #[serde(default)]
    last_analysis_stats: VtStats,
    #[serde(default)]
    popular_threat_classification: Option<VtClassification>,
}

#[derive(Deserialize, Default)]
struct VtStats {
    #[serde(default)]
    malicious: u32,
}

#[derive(Deserialize)]
struct VtClassification {
    #[serde(default)]
    suggested_threat_label: Option<String>,
}

/// Parses a VirusTotal v3 file object (HTTP 200). HTTP 404 must be mapped to `Unknown`
/// by the caller.
#[must_use]
pub fn parse_virustotal_response(body: &[u8], malicious_threshold: u32) -> CloudVerdict {
    let Ok(parsed) = serde_json::from_slice::<VtResponse>(body) else {
        return CloudVerdict::Unavailable(UnavailableReason::InvalidResponse);
    };
    let attrs = parsed.data.attributes;
    let detections = attrs.last_analysis_stats.malicious;
    if detections == 0 {
        return CloudVerdict::Unknown;
    }
    let label = attrs
        .popular_threat_classification
        .and_then(|c| c.suggested_threat_label);
    let name = format!(
        "VirusTotal.{}",
        sanitize_threat_name(label.as_deref(), "Detected")
    );
    let threshold = malicious_threshold.max(1);
    if detections >= threshold {
        let severity = if detections >= VT_CRITICAL_THRESHOLD {
            ThreatSeverity::Critical
        } else {
            ThreatSeverity::High
        };
        CloudVerdict::Malicious {
            threat_name: name,
            severity,
            provider: CloudProvider::VirusTotal,
        }
    } else {
        let score = 50u32.saturating_add(detections.saturating_mul(5)).min(79);
        CloudVerdict::Suspicious {
            threat_name: name,
            score: u8::try_from(score).unwrap_or(79),
            provider: CloudProvider::VirusTotal,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Removes control characters, trims, and caps a provider threat name.
#[must_use]
pub fn sanitize_threat_name(raw: Option<&str>, fallback: &str) -> String {
    let cleaned: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_THREAT_NAME_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses a case-insensitive severity string (defaults to `High` for malicious hits).
#[must_use]
pub fn parse_severity(raw: Option<&str>) -> ThreatSeverity {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("low") => ThreatSeverity::Low,
        Some("medium") => ThreatSeverity::Medium,
        Some("critical") => ThreatSeverity::Critical,
        _ => ThreatSeverity::High,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(c: char) -> Sha256Hex {
        Sha256Hex::parse(&c.to_string().repeat(64)).expect("valid hash")
    }

    #[test]
    fn edge_body_contains_only_hash_and_type() {
        let body = build_edge_batch_body(&[(h('a'), CloudFileType::Pe)]).expect("body");
        let text = String::from_utf8(body).expect("utf8");
        assert_eq!(
            text,
            format!(
                r#"{{"items":[{{"sha256":"{}","type":"pe"}}]}}"#,
                "a".repeat(64)
            )
        );
    }

    #[test]
    fn edge_response_parsing() {
        let a = h('a');
        let b = h('b');
        let c = h('c');
        let body = format!(
            r#"{{"results":[
                {{"sha256":"{a}","status":"whitelisted"}},
                {{"sha256":"{b}","status":"malicious","threat_name":"Trojan.X\u0007","severity":"CRITICAL"}},
                {{"sha256":"{}","status":"malicious"}}
            ]}}"#,
            "d".repeat(64)
        );
        let out = parse_edge_batch_response(body.as_bytes(), &[a.clone(), b.clone(), c.clone()]);
        assert_eq!(out.len(), 3);
        assert_eq!(out.get(&a), Some(&CloudVerdict::Whitelisted));
        assert_eq!(
            out.get(&b),
            Some(&CloudVerdict::Malicious {
                threat_name: "Trojan.X".to_string(),
                severity: ThreatSeverity::Critical,
                provider: CloudProvider::Studio0808Edge,
            })
        );
        assert_eq!(out.get(&c), Some(&CloudVerdict::Unknown));

        let broken = parse_edge_batch_response(b"<html>", std::slice::from_ref(&a));
        assert_eq!(
            broken.get(&a),
            Some(&CloudVerdict::Unavailable(
                UnavailableReason::InvalidResponse
            ))
        );
    }

    #[test]
    fn malwarebazaar_parsing() {
        assert_eq!(
            build_malwarebazaar_body(&h('e')),
            format!("query=get_info&hash={}", "e".repeat(64))
        );
        let hit = parse_malwarebazaar_response(
            br#"{"query_status":"ok","data":[{"signature":"AgentTesla"}]}"#,
        );
        assert!(matches!(
            hit,
            CloudVerdict::Malicious { ref threat_name, provider: CloudProvider::MalwareBazaar, .. }
                if threat_name == "MalwareBazaar.AgentTesla"
        ));
        assert_eq!(
            parse_malwarebazaar_response(br#"{"query_status":"hash_not_found"}"#),
            CloudVerdict::Unknown
        );
        assert_eq!(
            parse_malwarebazaar_response(br#"{"query_status":"unknown_auth_key"}"#),
            CloudVerdict::Unavailable(UnavailableReason::Unauthorized)
        );
    }

    #[test]
    fn virustotal_parsing() {
        let body = |n: u32| {
            format!(
                r#"{{"data":{{"attributes":{{"last_analysis_stats":{{"malicious":{n},"undetected":60}},
                "popular_threat_classification":{{"suggested_threat_label":"trojan.emotet/x"}}}}}}}}"#
            )
        };
        assert_eq!(
            parse_virustotal_response(body(0).as_bytes(), 5),
            CloudVerdict::Unknown
        );
        assert!(matches!(
            parse_virustotal_response(body(2).as_bytes(), 5),
            CloudVerdict::Suspicious { score: 60, .. }
        ));
        assert!(matches!(
            parse_virustotal_response(body(10).as_bytes(), 5),
            CloudVerdict::Malicious { severity: ThreatSeverity::High, ref threat_name, .. }
                if threat_name == "VirusTotal.trojan.emotet/x"
        ));
        assert!(matches!(
            parse_virustotal_response(body(40).as_bytes(), 5),
            CloudVerdict::Malicious {
                severity: ThreatSeverity::Critical,
                ..
            }
        ));
    }

    #[test]
    fn threat_name_sanitization() {
        assert_eq!(sanitize_threat_name(None, "F"), "F");
        assert_eq!(sanitize_threat_name(Some(" \r\n "), "F"), "F");
        let long = "x".repeat(500);
        assert_eq!(
            sanitize_threat_name(Some(&long), "F").len(),
            MAX_THREAT_NAME_CHARS
        );
    }
}
