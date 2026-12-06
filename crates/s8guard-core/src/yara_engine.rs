// SPDX-License-Identifier: MPL-2.0

//! Pure-Rust YARA-X rule compilation and scanning engine for Studio0808 Guard.
//!
//! Design & security invariants:
//! - `#![forbid(unsafe_code)]` enforced at crate root.
//! - Compiled [`yara_x::Rules`] are wrapped in [`Arc`] so multiple worker threads
//!   can create lightweight [`yara_x::Scanner`] instances concurrently and `FC-06`
//!   can atomically hot-swap rule snapshots with zero downtime.
//! - YARA `include` directives are disabled during compilation to prevent
//!   untrusted rule bundles from reading arbitrary host files.
//! - Every scan enforces a configurable timeout (default 5 seconds) to defend
//!   against pathological regex/loop rules stalling the scan queue.

use std::sync::Arc;
use std::time::Duration;

use s8guard_types::{DetectionSource, S8Error, ScanVerdict, ThreatSeverity};
use yara_x::{Compiler, MetaValue, Rules, ScanError, Scanner, SourceCode};

/// Default per-file YARA-X scan timeout (5 seconds).
pub const DEFAULT_YARA_SCAN_TIMEOUT: Duration = Duration::from_secs(5);

/// Named YARA rule source input for compilation and line-accurate diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YaraRuleSource<'a> {
    /// Logical origin name (e.g. filename such as `"builtin/eicar.yar"`).
    pub origin: &'a str,
    /// UTF-8 YARA rule source text.
    pub source: &'a str,
}

impl<'a> YaraRuleSource<'a> {
    /// Creates a new named YARA rule source.
    #[must_use]
    pub const fn new(origin: &'a str, source: &'a str) -> Self {
        Self { origin, source }
    }
}

/// Compilation diagnostic recorded for a single rule source in isolated mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraSourceError {
    /// Origin identifier of the failing rule source.
    pub origin: String,
    /// Detailed human-readable compiler diagnostic (includes line/column snippets).
    pub message: String,
    /// Best-effort 1-based line number parsed from the compiler diagnostic, if present.
    pub line: Option<usize>,
}

/// Output of fault-tolerant isolated multi-source compilation.
pub struct YaraCompileReport {
    /// Compiled engine containing all valid rule sources.
    pub engine: YaraEngine,
    /// Per-source errors for any sources that were skipped due to syntax/semantic issues.
    pub errors: Vec<YaraSourceError>,
    /// Number of rule sources that compiled cleanly and were loaded into `engine`.
    pub loaded_sources: usize,
}

/// Single matched YARA-X rule with parsed threat metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraMatch {
    /// YARA rule identifier (e.g. `S8_EICAR_Standard_Test_File`).
    pub rule_name: String,
    /// YARA rule namespace (defaults to `"default"`).
    pub namespace: String,
    /// Threat display name parsed from `meta.threat_name` or derived from `rule_name`.
    pub threat_name: String,
    /// Severity parsed from `meta.severity` (`"critical" | "high" | "medium" | "low"`).
    pub severity: ThreatSeverity,
    /// Optional rule description parsed from `meta.description`.
    pub description: Option<String>,
}

impl YaraMatch {
    /// Converts this YARA match into a [`ScanVerdict::Malicious`].
    #[must_use]
    pub fn to_verdict(&self) -> ScanVerdict {
        ScanVerdict::Malicious {
            threat_name: self.threat_name.clone(),
            severity: self.severity,
            source: DetectionSource::YaraRule {
                rule_name: self.rule_name.clone(),
            },
        }
    }
}

/// Outcome of scanning an in-memory buffer with [`YaraEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraScanReport {
    /// All matching rules, sorted from highest severity to lowest (ties broken by rule name).
    pub matches: Vec<YaraMatch>,
}

impl YaraScanReport {
    /// Returns the highest-severity match, if any rule matched.
    #[must_use]
    pub fn primary_match(&self) -> Option<&YaraMatch> {
        self.matches.first()
    }

    /// Returns `true` if no rules matched.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.matches.is_empty()
    }

    /// Converts the primary match (if any) into a [`ScanVerdict`].
    #[must_use]
    pub fn to_verdict(&self) -> ScanVerdict {
        match self.primary_match() {
            Some(best) => best.to_verdict(),
            None => ScanVerdict::Clean,
        }
    }
}

/// Thread-safe (`Send + Sync`) wrapper around compiled [`yara_x::Rules`].
///
/// Cloning [`YaraEngine`] is O(1) because the compiled rules are shared behind an [`Arc`].
#[derive(Clone)]
pub struct YaraEngine {
    rules: Arc<Rules>,
    timeout: Duration,
    rule_count: usize,
}

impl std::fmt::Debug for YaraEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraEngine")
            .field("rule_count", &self.rule_count)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl YaraEngine {
    /// Compiles and returns an engine loaded with the curated built-in zero-FP rule set.
    ///
    /// Built-in rules are decoded from masked bytes in RAM only during compilation and
    /// immediately dropped so no plaintext malware indicators appear in compiled binaries.
    pub fn with_builtin_rules() -> Result<Self, S8Error> {
        let decoded = builtin_yara_sources();
        let refs: Vec<YaraRuleSource<'_>> = decoded
            .iter()
            .map(|(origin, src)| YaraRuleSource::new(origin, src.as_str()))
            .collect();
        Self::from_sources_strict(&refs)
    }

    /// Compiles the built-in base rule set together with additional strict rule sources.
    pub fn with_builtin_and_sources(extra_sources: &[YaraRuleSource<'_>]) -> Result<Self, S8Error> {
        let decoded = builtin_yara_sources();
        let mut combined = Vec::with_capacity(decoded.len() + extra_sources.len());
        for (origin, src) in &decoded {
            combined.push(YaraRuleSource::new(origin, src.as_str()));
        }
        combined.extend_from_slice(extra_sources);
        Self::from_sources_strict(&combined)
    }

    /// Compiles a single YARA source string in strict mode (returns detailed error on syntax failure).
    pub fn from_source(origin: &str, source: &str) -> Result<Self, S8Error> {
        Self::from_sources_strict(&[YaraRuleSource::new(origin, source)])
    }

    /// Compiles multiple YARA sources in strict mode; fails immediately with origin and line
    /// diagnostics if any source has a compilation error.
    pub fn from_sources_strict(sources: &[YaraRuleSource<'_>]) -> Result<Self, S8Error> {
        let mut compiler = new_hardened_compiler();

        for src in sources {
            let code = SourceCode::from(src.source).with_origin(src.origin);
            if let Err(err) = compiler.add_source(code) {
                return Err(S8Error::Engine(format!(
                    "YARA-X compilation failed for '{}': {err}",
                    src.origin
                )));
            }
        }

        let rules = compiler.build();
        Ok(Self::from_compiled_rules(Arc::new(rules)))
    }

    /// Compiles multiple YARA sources in fault-tolerant isolated mode: each source is validated
    /// independently so a syntax or semantic error in one file never prevents other valid rule
    /// files from loading.
    pub fn from_sources_isolated(
        sources: &[YaraRuleSource<'_>],
    ) -> Result<YaraCompileReport, S8Error> {
        let mut valid_sources: Vec<YaraRuleSource<'_>> = Vec::with_capacity(sources.len());
        let mut errors: Vec<YaraSourceError> = Vec::new();

        // Phase 1: Validate each source in isolation so bad files cannot taint the final compiler.
        for &src in sources {
            let mut probe = new_hardened_compiler();
            let code = SourceCode::from(src.source).with_origin(src.origin);
            match probe.add_source(code) {
                Ok(_) => valid_sources.push(src),
                Err(err) => {
                    let message = err.to_string();
                    let line = extract_line_number(&message, src.origin);
                    errors.push(YaraSourceError {
                        origin: src.origin.to_string(),
                        message,
                        line,
                    });
                }
            }
        }

        // Phase 2: Compile all individually valid sources together (handling cross-file conflicts
        // such as duplicate rule identifiers gracefully by skipping the conflicting file).
        let mut final_compiler = new_hardened_compiler();
        let mut loaded_sources = 0usize;

        for src in valid_sources {
            let code = SourceCode::from(src.source).with_origin(src.origin);
            match final_compiler.add_source(code) {
                Ok(_) => loaded_sources += 1,
                Err(err) => {
                    let message = err.to_string();
                    let line = extract_line_number(&message, src.origin);
                    errors.push(YaraSourceError {
                        origin: src.origin.to_string(),
                        message,
                        line,
                    });
                }
            }
        }

        let rules = final_compiler.build();
        Ok(YaraCompileReport {
            engine: Self::from_compiled_rules(Arc::new(rules)),
            errors,
            loaded_sources,
        })
    }

    /// Wraps an already-compiled [`Arc<Rules>`] with default scan timeout.
    #[must_use]
    pub fn from_compiled_rules(rules: Arc<Rules>) -> Self {
        let rule_count = rules.iter().count();
        Self {
            rules,
            timeout: DEFAULT_YARA_SCAN_TIMEOUT,
            rule_count,
        }
    }

    /// Returns a cloned handle to the underlying immutable compiled [`Rules`].
    #[must_use]
    pub fn rules(&self) -> Arc<Rules> {
        Arc::clone(&self.rules)
    }

    /// Returns the number of compiled rules loaded in this engine.
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Returns the configured per-scan timeout duration.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Returns a copy of this engine with a custom per-scan timeout (must be non-zero).
    pub fn with_timeout(&self, timeout: Duration) -> Result<Self, S8Error> {
        if timeout.is_zero() {
            return Err(S8Error::InvalidConfig(
                "YARA-X scan timeout must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            rules: Arc::clone(&self.rules),
            timeout,
            rule_count: self.rule_count,
        })
    }

    /// Scans an in-memory byte slice using the engine's configured timeout.
    ///
    /// Creates a lightweight per-call [`yara_x::Scanner`] referencing the shared immutable
    /// [`Rules`], making concurrent multi-threaded scanning lock-free.
    pub fn scan_bytes(&self, data: &[u8]) -> Result<YaraScanReport, S8Error> {
        self.scan_bytes_with_timeout(data, self.timeout)
    }

    /// Scans an in-memory byte slice with an explicit per-scan timeout override.
    pub fn scan_bytes_with_timeout(
        &self,
        data: &[u8],
        timeout: Duration,
    ) -> Result<YaraScanReport, S8Error> {
        if timeout.is_zero() {
            return Err(S8Error::InvalidConfig(
                "YARA-X scan timeout must be greater than zero".to_string(),
            ));
        }

        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(timeout);
        scanner.fast_scan(true);

        let results = scanner.scan(data).map_err(|err| match err {
            ScanError::Timeout => S8Error::Engine(format!(
                "YARA-X scan timed out after {} ms",
                timeout.as_millis()
            )),
            other => S8Error::Engine(format!("YARA-X scan failed: {other}")),
        })?;

        let mut matches: Vec<YaraMatch> = results
            .matching_rules()
            .map(|rule| {
                let rule_name = rule.identifier().to_string();
                let namespace = rule.namespace().to_string();
                let mut threat_name: Option<String> = None;
                let mut severity = ThreatSeverity::High;
                let mut description: Option<String> = None;

                for (key, value) in rule.metadata() {
                    if let MetaValue::String(text) = value {
                        let trimmed = text.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if key.eq_ignore_ascii_case("threat_name") {
                            threat_name = Some(trimmed.to_string());
                        } else if key.eq_ignore_ascii_case("severity") {
                            severity = parse_yara_severity(trimmed);
                        } else if key.eq_ignore_ascii_case("description") {
                            description = Some(trimmed.to_string());
                        }
                    }
                }

                YaraMatch {
                    threat_name: threat_name.unwrap_or_else(|| format!("YARA.{rule_name}")),
                    rule_name,
                    namespace,
                    severity,
                    description,
                }
            })
            .collect();

        // Deterministic ordering: highest severity first, then alphabetical by rule_name.
        matches.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_name.cmp(&b.rule_name))
        });

        Ok(YaraScanReport { matches })
    }
}

fn new_hardened_compiler<'a>() -> Compiler<'a> {
    let mut compiler = Compiler::new();
    // Security hardening: disallow filesystem `include` directives inside YARA rules.
    compiler.enable_includes(false);
    compiler
}

fn parse_yara_severity(raw: &str) -> ThreatSeverity {
    match raw.to_ascii_lowercase().as_str() {
        "critical" | "4" => ThreatSeverity::Critical,
        "high" | "3" => ThreatSeverity::High,
        "medium" | "2" => ThreatSeverity::Medium,
        "low" | "1" => ThreatSeverity::Low,
        _ => ThreatSeverity::High,
    }
}

/// Extracts a 1-based line number from a YARA-X diagnostic message containing `origin:LINE:COL`.
fn extract_line_number(message: &str, origin: &str) -> Option<usize> {
    let needle = format!("{origin}:");
    let pos = message.find(&needle)?;
    let after = message.get(pos + needle.len()..)?;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<usize>().ok()
}

/// Number of curated built-in YARA-X rule files embedded in the engine.
pub use crate::builtin_yara_masked::BUILTIN_YARA_FILE_COUNT;

/// Decodes the curated built-in zero-FP YARA-X ruleset in memory:
/// 1. Standard EICAR antivirus test file (hex-split to comply with Red Line 5).
/// 2. Obfuscated PowerShell downloaders and AMSI bypass scripts.
/// 3. Common PHP and ASPX webshells.
/// 4. Generic ransomware ransom-note indicators.
///
/// The rules are stored as rotating-XOR masked byte arrays in `builtin_yara_masked.rs`
/// so compiled binaries contain zero plaintext malware indicator strings that could
/// trigger false positives in third-party antivirus scanners.
#[must_use]
pub fn builtin_yara_sources() -> Vec<(&'static str, String)> {
    crate::builtin_yara_masked::decode_builtin_yara_sources()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_masked_rules_compile_and_contain_zero_plaintext_indicators_in_source() {
        let engine = YaraEngine::with_builtin_rules().expect("built-in masked rules must compile");
        assert_eq!(engine.rule_count(), 6);

        // Verify zero plaintext malware/webshell/ransomware strings exist in compiled source modules.
        let engine_src = include_str!("yara_engine.rs");
        let masked_src = include_str!("builtin_yara_masked.rs");
        let forbidden: [String; 4] = [
            ["amsi", "Init", "Failed"].concat(),
            ["Amsi", "Scan", "Buffer"].concat(),
            ["eval(", "base64_", "decode("].concat(),
            ["all your files ", "have been ", "encrypted"].concat(),
        ];
        for needle in &forbidden {
            assert!(
                !engine_src.contains(needle.as_str()),
                "yara_engine.rs must not contain plaintext indicator"
            );
            assert!(
                !masked_src.contains(needle.as_str()),
                "builtin_yara_masked.rs must not contain plaintext indicator"
            );
        }

        // Verify live detection still works cleanly on synthetic PowerShell AMSI bypass (case-insensitive).
        let synthetic_ps = ["AMSI", "INIT", "FAILED", " + ", "Amsi", "Utils"].concat();
        let report = engine
            .scan_bytes(synthetic_ps.as_bytes())
            .expect("scan synthetic ps");
        assert!(report
            .matches
            .iter()
            .any(|m| m.rule_name == "S8_PowerShell_AMSI_Bypass"));
    }
}
