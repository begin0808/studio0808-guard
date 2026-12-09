// SPDX-License-Identifier: MPL-2.0

//! Pure-Rust safe Windows PE (`.exe`/`.dll`/`.sys`) static heuristic analyzer.
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]` enforced at crate root.
//! - All section and buffer slicing uses checked arithmetic and `.get(start..end)`;
//!   malformed or truncated PE headers never cause out-of-bounds panics.
//! - Single sensitive APIs never trigger false positives; only high-risk API
//!   combinations or multi-signal anomalies accumulate actionable scores.

use std::collections::HashSet;

use goblin::pe::PE;
use s8guard_pal::SignatureTrust;
use s8guard_types::{DetectionSource, S8Error, ScanVerdict, ThreatSeverity};

/// PE section characteristic flag: section contains executable code.
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
/// PE section characteristic flag: section can be executed as code.
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// PE section characteristic flag: section can be written to.
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Shannon entropy threshold above which an executable section is considered likely packed/encrypted.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.25;

/// Minimum raw section bytes required before flagging high entropy (avoids noise on tiny stubs).
pub const MIN_ENTROPY_SAMPLE_BYTES: usize = 256;

/// Maximum bytes scanned for embedded ASCII/UTF-16LE LSASS string indicators (bounds CPU work).
const MAX_STRING_SCAN_BYTES: usize = 4 * 1024 * 1024;

// Heuristic score weights (clamped to 0..=100).
// Pure packed + RWX unsigned binaries (25 + 20 = 45) stay below the default
// Balanced Suspicious threshold (55) so legacy DRM/packed DLLs (e.g. AdobeLM.dll,
// UPX/PyInstaller tools) do not false-positive unless combined with malicious API
// combos or a genuinely tampered/revoked signature (+55).
const SCORE_HIGH_ENTROPY_EXEC: i32 = 25;
const SCORE_PACKER_SECTION_NAME: i32 = 15;
const SCORE_RWX_SECTION: i32 = 20;
const SCORE_PROCESS_INJECTION_COMBO: i32 = 40;
const SCORE_KEYLOGGER_COMBO: i32 = 35;
const SCORE_CREDENTIAL_THEFT_COMBO: i32 = 35;
const SCORE_INVALID_OR_REVOKED_SIGNATURE: i32 = 55;
const SCORE_MALFORMED_PE_PARSE: i32 = 20;
const SCORE_SECTION_OUT_OF_BOUNDS: i32 = 15;
const DISCOUNT_TRUSTED_THIRD_PARTY: i32 = 40;

/// Known packer/protector section name prefixes (matched case-insensitively).
const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".upx", "vmp0", "vmp1", "vmp2", ".vmp", ".aspack", ".adata", ".mpress",
    "mpress1", "mpress2", ".themida", ".enigma", ".nsp0", ".nsp1", ".petite", ".packed", ".fsg",
    ".mew", "pec2",
];

/// Validated heuristic sensitivity level corresponding to `AppConfig::heuristic_sensitivity` (1..=3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeuristicSensitivity {
    /// Level 1: Conservative (near-zero false positives). Malicious >= 85, Suspicious 70..=84.
    Conservative = 1,
    /// Level 2: Balanced default. Malicious >= 75, Suspicious 55..=74.
    Balanced = 2,
    /// Level 3: Aggressive threat hunting. Malicious >= 60, Suspicious 45..=59.
    Aggressive = 3,
}

impl HeuristicSensitivity {
    /// Returns `(suspicious_min, malicious_min)` score thresholds for this sensitivity level.
    #[must_use]
    pub const fn thresholds(self) -> (u8, u8) {
        match self {
            Self::Conservative => (70, 85),
            Self::Balanced => (55, 75),
            Self::Aggressive => (45, 60),
        }
    }
}

impl TryFrom<u8> for HeuristicSensitivity {
    type Error = S8Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Conservative),
            2 => Ok(Self::Balanced),
            3 => Ok(Self::Aggressive),
            other => Err(S8Error::InvalidConfig(format!(
                "heuristic_sensitivity must be 1, 2, or 3, got {other}"
            ))),
        }
    }
}

/// Classification bucket derived from applying sensitivity thresholds to a heuristic score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeuristicClassification {
    Clean,
    Suspicious,
    Malicious,
}

/// Per-section inspection telemetry recorded during PE analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct SectionSummary {
    /// Sanitized section name (NUL-trimmed).
    pub name: String,
    /// Raw data size declared in the section header.
    pub raw_size: u32,
    /// Actual number of bytes safely sliced within file bounds.
    pub analyzed_bytes: usize,
    /// Shannon entropy in `[0.0, 8.0]`.
    pub entropy: f64,
    /// Whether the section is marked executable or contains code.
    pub is_executable: bool,
    /// Whether the section is simultaneously writable and executable (RWX).
    pub is_rwx: bool,
    /// Whether the declared raw range exceeded file bounds.
    pub out_of_bounds: bool,
}

/// Primary heuristic category used to name detections cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrimarySignal {
    Generic,
    ProcessInjection,
    Keylogger,
    CredentialTheft,
    TamperedSignature,
    PackedRwx,
    MalformedPe,
}

/// Complete static PE heuristic analysis report.
#[derive(Debug, Clone, PartialEq)]
pub struct PeHeuristicReport {
    /// Final clamped heuristic risk score (`0..=100`).
    pub score: u8,
    /// Human-readable list of triggered heuristic indicators.
    pub reasons: Vec<String>,
    /// True if the file began with `"MZ"` but failed strict PE parsing or had out-of-bounds headers.
    pub malformed_pe: bool,
    /// Maximum Shannon entropy observed across all analyzed sections.
    pub max_section_entropy: f64,
    /// Detailed per-section entropy and permission diagnostics.
    pub sections: Vec<SectionSummary>,
    /// Digital signature trust level supplied by `PlatformSecurity`.
    pub signature_trust: SignatureTrust,
    primary_signal: PrimarySignal,
}

impl PeHeuristicReport {
    /// Maps this report to a [`HeuristicClassification`] using `sensitivity` (1..=3).
    pub fn classify(&self, sensitivity: HeuristicSensitivity) -> HeuristicClassification {
        classify_score(self.score, sensitivity)
    }

    /// Converts this PE heuristic report into a [`ScanVerdict`] according to
    /// `AppConfig::heuristic_sensitivity` (`1..=3`).
    pub fn to_verdict(&self, heuristic_sensitivity: u8) -> Result<ScanVerdict, S8Error> {
        let sensitivity = HeuristicSensitivity::try_from(heuristic_sensitivity)?;

        if let SignatureTrust::TrustedOsVendor { subject } = &self.signature_trust {
            return Ok(ScanVerdict::WhitelistedTrustedSigner {
                signer: subject.clone(),
            });
        }

        match self.classify(sensitivity) {
            HeuristicClassification::Clean => Ok(ScanVerdict::Clean),
            HeuristicClassification::Suspicious => Ok(ScanVerdict::Suspicious {
                threat_name: self.threat_name(false).to_string(),
                score: self.score,
                reasons: self.reasons.clone(),
            }),
            HeuristicClassification::Malicious => {
                let severity = if self.score >= 90 {
                    ThreatSeverity::Critical
                } else {
                    ThreatSeverity::High
                };
                Ok(ScanVerdict::Malicious {
                    threat_name: self.threat_name(true).to_string(),
                    severity,
                    source: DetectionSource::Heuristic {
                        score: self.score,
                        reasons: self.reasons.clone(),
                    },
                })
            }
        }
    }

    fn threat_name(&self, malicious: bool) -> &'static str {
        match (malicious, self.primary_signal) {
            (true, PrimarySignal::ProcessInjection) => "Heur.PE.ProcessInjection",
            (true, PrimarySignal::Keylogger) => "Heur.PE.Keylogger",
            (true, PrimarySignal::CredentialTheft) => "Heur.PE.CredentialTheft",
            (true, PrimarySignal::TamperedSignature) => "Heur.PE.TamperedSignature",
            (true, PrimarySignal::PackedRwx) => "Heur.PE.PackedRWX",
            (true, PrimarySignal::MalformedPe) => "Heur.PE.Malformed",
            (true, PrimarySignal::Generic) => "Heur.PE.Generic",
            (false, PrimarySignal::ProcessInjection) => "Heur.PE.Suspicious.Injection",
            (false, PrimarySignal::Keylogger) => "Heur.PE.Suspicious.Keylogger",
            (false, PrimarySignal::CredentialTheft) => "Heur.PE.Suspicious.Credential",
            (false, PrimarySignal::TamperedSignature) => "Heur.PE.Suspicious.Signature",
            (false, PrimarySignal::PackedRwx) => "Heur.PE.Suspicious.Packed",
            (false, PrimarySignal::MalformedPe) => "Heur.PE.Suspicious.Malformed",
            (false, PrimarySignal::Generic) => "Heur.PE.Suspicious",
        }
    }
}

/// Fast O(1) magic-byte check: returns `true` iff `bytes` begins with the DOS/PE `"MZ"` header.
#[must_use]
pub fn is_pe_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
}

/// Classifies a heuristic score (`0..=100`) under the specified sensitivity level.
#[must_use]
pub const fn classify_score(
    score: u8,
    sensitivity: HeuristicSensitivity,
) -> HeuristicClassification {
    let (suspicious_min, malicious_min) = sensitivity.thresholds();
    if score >= malicious_min {
        HeuristicClassification::Malicious
    } else if score >= suspicious_min {
        HeuristicClassification::Suspicious
    } else {
        HeuristicClassification::Clean
    }
}

/// Computes the Shannon byte entropy of `data` in bits per byte (`0.0` ..= `8.0`).
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }

    entropy.clamp(0.0, 8.0)
}

/// Analyzes an in-memory file buffer for static Windows PE heuristic risk indicators.
///
/// - Returns `None` immediately in O(1) time if `bytes` does not start with `"MZ"`.
/// - Returns `Some(PeHeuristicReport)` for all `"MZ"` inputs, safely scoring malformed or
///   truncated PE files without panicking.
#[must_use]
pub fn analyze_pe_bytes(
    bytes: &[u8],
    signature_trust: &SignatureTrust,
) -> Option<PeHeuristicReport> {
    if !is_pe_magic(bytes) {
        return None;
    }

    // Trusted OS vendor binaries (e.g. Microsoft Windows) short-circuit with zero heuristic risk.
    if matches!(signature_trust, SignatureTrust::TrustedOsVendor { .. }) {
        return Some(PeHeuristicReport {
            score: 0,
            reasons: Vec::new(),
            malformed_pe: false,
            max_section_entropy: 0.0,
            sections: Vec::new(),
            signature_trust: signature_trust.clone(),
            primary_signal: PrimarySignal::Generic,
        });
    }

    let is_trusted_third_party =
        matches!(signature_trust, SignatureTrust::TrustedThirdParty { .. });
    let mut raw_score: i32 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let mut primary_signal = PrimarySignal::Generic;

    let mut sections_out: Vec<SectionSummary> = Vec::new();
    let mut max_section_entropy: f64 = 0.0;
    let mut malformed_pe = false;

    match PE::parse(bytes) {
        Ok(pe) => {
            let mut flagged_high_entropy_exec = false;
            let mut flagged_oob_section = false;
            let mut rwx_section_names: Vec<String> = Vec::new();
            let mut packer_section_names: Vec<String> = Vec::new();

            for section in &pe.sections {
                let sec_name = safe_section_name(&section.name);
                let name_lower = sec_name.to_ascii_lowercase();
                let chars = section.characteristics;

                let is_executable = (chars & IMAGE_SCN_MEM_EXECUTE) != 0
                    || (chars & IMAGE_SCN_CNT_CODE) != 0
                    || matches!(name_lower.as_str(), ".text" | "code");
                let is_writable = (chars & IMAGE_SCN_MEM_WRITE) != 0;
                let is_rwx = is_writable && ((chars & IMAGE_SCN_MEM_EXECUTE) != 0);

                let start = section.pointer_to_raw_data as usize;
                let declared_size = section.size_of_raw_data as usize;

                let (slice, out_of_bounds) = safe_section_slice(bytes, start, declared_size);
                if out_of_bounds {
                    malformed_pe = true;
                    if !flagged_oob_section {
                        flagged_oob_section = true;
                        raw_score += SCORE_SECTION_OUT_OF_BOUNDS;
                        reasons.push(format!(
                            "Section raw data exceeds file bounds (crafted/truncated PE: '{sec_name}')"
                        ));
                    }
                }

                let full_entropy = shannon_entropy(slice);
                let vsize = section.virtual_size as usize;
                let entropy = if vsize >= MIN_ENTROPY_SAMPLE_BYTES && vsize < slice.len() {
                    let trimmed = slice.get(..vsize).unwrap_or(&[]);
                    full_entropy.max(shannon_entropy(trimmed))
                } else {
                    full_entropy
                };
                if entropy > max_section_entropy {
                    max_section_entropy = entropy;
                }

                if is_executable
                    && slice.len() >= MIN_ENTROPY_SAMPLE_BYTES
                    && entropy > HIGH_ENTROPY_THRESHOLD
                    && !is_trusted_third_party
                    && !flagged_high_entropy_exec
                {
                    flagged_high_entropy_exec = true;
                    raw_score += SCORE_HIGH_ENTROPY_EXEC;
                    reasons.push(
                        "High-entropy executable section (likely packed/encrypted)".to_string(),
                    );
                }

                if is_rwx {
                    rwx_section_names.push(sec_name.clone());
                }

                if !is_trusted_third_party && is_packer_section_name(&name_lower) {
                    packer_section_names.push(sec_name.clone());
                }

                sections_out.push(SectionSummary {
                    name: sec_name,
                    raw_size: section.size_of_raw_data,
                    analyzed_bytes: slice.len(),
                    entropy,
                    is_executable,
                    is_rwx,
                    out_of_bounds,
                });
            }

            if !rwx_section_names.is_empty() {
                raw_score += SCORE_RWX_SECTION;
                reasons.push(format!(
                    "Writable and executable (RWX) section detected ({})",
                    rwx_section_names.join(", ")
                ));
                if flagged_high_entropy_exec {
                    primary_signal = PrimarySignal::PackedRwx;
                }
            }

            if !packer_section_names.is_empty() {
                raw_score += SCORE_PACKER_SECTION_NAME;
                reasons.push(format!(
                    "Suspicious packer section name detected ({})",
                    packer_section_names.join(", ")
                ));
            }

            // Analyze Import Address Table API combinations (single API alone scores 0).
            let imports: HashSet<String> = pe
                .imports
                .iter()
                .map(|imp| imp.name.to_ascii_lowercase())
                .collect();

            if has_process_injection_combo(&imports) {
                raw_score += SCORE_PROCESS_INJECTION_COMBO;
                reasons.push(
                    "Suspicious remote process injection API combination (VirtualAllocEx + WriteProcessMemory + execution primitive)"
                        .to_string(),
                );
                primary_signal = PrimarySignal::ProcessInjection;
            }

            if has_keylogger_combo(&imports) {
                raw_score += SCORE_KEYLOGGER_COMBO;
                reasons.push(
                    "Suspicious keylogging API combination (SetWindowsHookEx + GetAsyncKeyState)"
                        .to_string(),
                );
                if primary_signal == PrimarySignal::Generic {
                    primary_signal = PrimarySignal::Keylogger;
                }
            }

            if !is_trusted_third_party
                && max_section_entropy > HIGH_ENTROPY_THRESHOLD
                && (has_credential_theft_api(&imports) || contains_lsass_reference(bytes))
            {
                raw_score += SCORE_CREDENTIAL_THEFT_COMBO;
                reasons.push(
                    "Credential theft or LSASS access indicator combined with unsigned high-entropy binary"
                        .to_string(),
                );
                if primary_signal == PrimarySignal::Generic {
                    primary_signal = PrimarySignal::CredentialTheft;
                }
            }
        }
        Err(parse_err) => {
            malformed_pe = true;
            raw_score += SCORE_MALFORMED_PE_PARSE;
            reasons.push(format!(
                "Malformed or truncated PE header (parse error: {parse_err})"
            ));
            primary_signal = PrimarySignal::MalformedPe;
        }
    }

    // Apply digital signature cross-weighting.
    match signature_trust {
        SignatureTrust::InvalidOrRevoked { reason } => {
            raw_score += SCORE_INVALID_OR_REVOKED_SIGNATURE;
            reasons.push(format!(
                "Invalid, tampered, or revoked digital signature ({reason})"
            ));
            if primary_signal == PrimarySignal::Generic
                || primary_signal == PrimarySignal::MalformedPe
            {
                primary_signal = PrimarySignal::TamperedSignature;
            }
        }
        SignatureTrust::TrustedThirdParty { .. } => {
            raw_score -= DISCOUNT_TRUSTED_THIRD_PARTY;
        }
        SignatureTrust::Unsigned | SignatureTrust::TrustedOsVendor { .. } => {}
    }

    let final_score = raw_score.clamp(0, 100) as u8;

    Some(PeHeuristicReport {
        score: final_score,
        reasons,
        malformed_pe,
        max_section_entropy,
        sections: sections_out,
        signature_trust: signature_trust.clone(),
        primary_signal,
    })
}

/// Safely extracts a section's raw byte slice using checked arithmetic and `.get(start..end)`.
///
/// Returns `(slice, out_of_bounds)`. Never panics on overflowing or truncated headers.
fn safe_section_slice(bytes: &[u8], start: usize, declared_size: usize) -> (&[u8], bool) {
    if declared_size == 0 {
        return (&[], false);
    }

    match start.checked_add(declared_size) {
        Some(end) if end <= bytes.len() => {
            let slice = bytes.get(start..end).unwrap_or(&[]);
            (slice, false)
        }
        _ => {
            let clamped = if start < bytes.len() {
                bytes.get(start..bytes.len()).unwrap_or(&[])
            } else {
                &[]
            };
            (clamped, true)
        }
    }
}

fn safe_section_name(raw_name: &[u8; 8]) -> String {
    let end = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_name.len());
    let valid_slice = raw_name.get(..end).unwrap_or(&[]);
    String::from_utf8_lossy(valid_slice).trim().to_string()
}

fn is_packer_section_name(name_lower: &str) -> bool {
    PACKER_SECTION_NAMES
        .iter()
        .any(|&packer| name_lower == packer || name_lower.starts_with(packer))
}

fn has_process_injection_combo(imports: &HashSet<String>) -> bool {
    let has_alloc = imports.contains("virtualallocex")
        || imports.contains("virtualallocexnuma")
        || imports.contains("ntallocatevirtualmemory")
        || imports.contains("zwallocatevirtualmemory");

    let has_write = imports.contains("writeprocessmemory")
        || imports.contains("ntwritevirtualmemory")
        || imports.contains("zwwritevirtualmemory");

    let has_exec = imports.contains("createremotethread")
        || imports.contains("createremotethreadex")
        || imports.contains("ntcreatethreadex")
        || imports.contains("ntqueueapcthread")
        || imports.contains("queueuserapc")
        || imports.contains("setthreadcontext")
        || imports.contains("ntsetcontextthread")
        || imports.contains("rtlcreateuserthread");

    has_alloc && has_write && has_exec
}

fn has_keylogger_combo(imports: &HashSet<String>) -> bool {
    let has_hook = imports.contains("setwindowshookexw") || imports.contains("setwindowshookexa");
    let has_keystate = imports.contains("getasynckeystate");
    has_hook && has_keystate
}

fn has_credential_theft_api(imports: &HashSet<String>) -> bool {
    imports.contains("cryptunprotectdata")
        || imports.contains("minidumpwritedump")
        || imports.contains("lsaretrieveprivatedata")
}

/// Safe bounded scan for ASCII or UTF-16LE `lsass.exe` references.
fn contains_lsass_reference(bytes: &[u8]) -> bool {
    const ASCII_NEEDLE: &[u8] = b"lsass.exe";
    let scan_len = bytes.len().min(MAX_STRING_SCAN_BYTES);
    let haystack = bytes.get(..scan_len).unwrap_or(&[]);

    if haystack.len() >= ASCII_NEEDLE.len() {
        for window in haystack.windows(ASCII_NEEDLE.len()) {
            if window.eq_ignore_ascii_case(ASCII_NEEDLE) {
                return true;
            }
        }
    }

    // UTF-16LE "lsass.exe" (18 bytes: each ASCII char followed by 0x00).
    let utf16_len = ASCII_NEEDLE.len() * 2;
    if haystack.len() >= utf16_len {
        for window in haystack.windows(utf16_len) {
            let matches_utf16 = ASCII_NEEDLE.iter().enumerate().all(|(idx, &expected)| {
                let lo = window.get(idx * 2).copied().unwrap_or(0);
                let hi = window.get(idx * 2 + 1).copied().unwrap_or(1);
                hi == 0 && lo.eq_ignore_ascii_case(&expected)
            });
            if matches_utf16 {
                return true;
            }
        }
    }

    false
}
