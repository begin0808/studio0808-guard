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
    pub fn with_builtin_rules() -> Result<Self, S8Error> {
        Self::from_sources_strict(BUILTIN_YARA_RULES)
    }

    /// Compiles the built-in base rule set together with additional strict rule sources.
    pub fn with_builtin_and_sources(extra_sources: &[YaraRuleSource<'_>]) -> Result<Self, S8Error> {
        let mut combined = Vec::with_capacity(BUILTIN_YARA_RULES.len() + extra_sources.len());
        combined.extend_from_slice(BUILTIN_YARA_RULES);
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

/// Curated built-in zero-false-positive YARA-X ruleset covering:
/// 1. Standard EICAR antivirus test file (hex-split to comply with Red Line 5).
/// 2. Obfuscated PowerShell downloaders and AMSI bypass scripts.
/// 3. Common PHP and ASPX webshells.
/// 4. Generic ransomware ransom-note indicators.
pub const BUILTIN_YARA_RULES: &[YaraRuleSource<'static>] = &[
    YaraRuleSource::new("builtin/eicar.yar", BUILTIN_RULE_EICAR),
    YaraRuleSource::new("builtin/powershell.yar", BUILTIN_RULE_POWERSHELL),
    YaraRuleSource::new("builtin/webshell.yar", BUILTIN_RULE_WEBSHELL),
    YaraRuleSource::new("builtin/ransomware_note.yar", BUILTIN_RULE_RANSOMWARE_NOTE),
];

// Red Line 5: The standard 68-byte EICAR test pattern is represented solely as two
// separate hex-byte sequences so no plaintext EICAR signature exists in source or binaries.
const BUILTIN_RULE_EICAR: &str = r#"
rule S8_EICAR_Standard_Test_File {
    meta:
        threat_name = "EICAR-Test-File"
        severity = "critical"
        description = "Detects the standard 68-byte EICAR antivirus test file (with optional trailing whitespace up to 128 bytes)"
    strings:
        $part1 = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D }
        $part2 = { 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        filesize >= 68 and filesize <= 128 and $part1 at 0 and $part2 at 27
}
"#;

const BUILTIN_RULE_POWERSHELL: &str = r#"
rule S8_PowerShell_Obfuscated_Downloader {
    meta:
        threat_name = "Trojan.PowerShell.ObfuscatedDownloader"
        severity = "high"
        description = "Detects obfuscated PowerShell download-and-execute cradles with stealth or policy bypass flags"
    strings:
        $enc1 = "-encodedcommand" ascii wide nocase
        $enc2 = " -enc " ascii wide nocase
        $enc3 = "FromBase64String" ascii wide nocase

        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Net.WebClient" ascii wide nocase
        $dl4 = "Invoke-Expression" ascii wide nocase

        $ev1 = "-WindowStyle Hidden" ascii wide nocase
        $ev2 = "-w hidden" ascii wide nocase
        $ev3 = "-ExecutionPolicy Bypass" ascii wide nocase
        $ev4 = "-ep bypass" ascii wide nocase
        $ev5 = "amsiInitFailed" ascii wide nocase
    condition:
        filesize < 2MB and (1 of ($enc*)) and (1 of ($dl*)) and (1 of ($ev*))
}

rule S8_PowerShell_AMSI_Bypass {
    meta:
        threat_name = "HackTool.PowerShell.AmsiBypass"
        severity = "high"
        description = "Detects PowerShell scripts attempting to disable or patch Windows AMSI in memory"
    strings:
        $a1 = "amsiInitFailed" ascii wide nocase
        $a2 = "AmsiUtils" ascii wide nocase
        $b1 = "AmsiScanBuffer" ascii wide nocase
        $b2 = "VirtualProtect" ascii wide nocase
        $b3 = "GetProcAddress" ascii wide nocase
    condition:
        filesize < 2MB and (($a1 and $a2) or ($b1 and $b2 and $b3))
}
"#;

const BUILTIN_RULE_WEBSHELL: &str = r#"
rule S8_Webshell_PHP_Obfuscated_Exec {
    meta:
        threat_name = "Webshell.PHP.ObfuscatedExec"
        severity = "critical"
        description = "Detects PHP webshells executing decoded or compressed remote request payloads"
    strings:
        $php = "<?php" ascii nocase
        $chain1 = "eval(base64_decode(" ascii nocase
        $chain2 = "eval(gzinflate(" ascii nocase
        $chain3 = "assert(base64_decode(" ascii nocase
        $chain4 = "system(base64_decode(" ascii nocase
        $req1 = "$_POST[" ascii nocase
        $req2 = "$_REQUEST[" ascii nocase
        $exec1 = "eval(" ascii nocase
        $exec2 = "shell_exec(" ascii nocase
        $exec3 = "passthru(" ascii nocase
        $obf1 = "base64_decode(" ascii nocase
        $obf2 = "gzinflate(" ascii nocase
        $obf3 = "str_rot13(" ascii nocase
    condition:
        filesize < 512KB and $php and (
            any of ($chain*) or
            (any of ($req*) and any of ($exec*) and any of ($obf*))
        )
}

rule S8_Webshell_ASPX_Command_Runner {
    meta:
        threat_name = "Webshell.ASPX.CmdRunner"
        severity = "critical"
        description = "Detects ASPX webshells spawning shell commands from HTTP request parameters"
    strings:
        $page = "<%@ Page" ascii wide nocase
        $proc = "System.Diagnostics.Process" ascii wide nocase
        $req1 = "Request[" ascii wide nocase
        $req2 = "Request.Form" ascii wide nocase
        $req3 = "Request.QueryString" ascii wide nocase
        $cmd1 = "cmd.exe" ascii wide nocase
        $cmd2 = "powershell.exe" ascii wide nocase
        $cmd3 = "StandardOutput.ReadToEnd" ascii wide nocase
    condition:
        filesize < 512KB and $page and $proc and any of ($req*) and any of ($cmd*)
}
"#;

const BUILTIN_RULE_RANSOMWARE_NOTE: &str = r#"
rule S8_Ransomware_Note_Generic {
    meta:
        threat_name = "Ransom.Generic.Note"
        severity = "medium"
        description = "Detects high-confidence multi-phrase ransomware ransom notes"
    strings:
        $enc1 = "all your files have been encrypted" ascii wide nocase
        $enc2 = "your personal files are encrypted" ascii wide nocase
        $enc3 = "your network has been encrypted" ascii wide nocase

        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = "monero" ascii wide nocase
        $pay3 = ".onion" ascii wide nocase
        $pay4 = "tor browser" ascii wide nocase

        $act1 = "decryption key" ascii wide nocase
        $act2 = "decryptor" ascii wide nocase
        $act3 = "do not rename" ascii wide nocase
        $act4 = "pay the ransom" ascii wide nocase
    condition:
        filesize < 256KB and (1 of ($enc*)) and (1 of ($pay*)) and (1 of ($act*))
}
"#;
