// SPDX-License-Identifier: MPL-2.0

//! FC-12 acceptance: full signature-factory chain through the real `s8guard-cli` binary.
//!
//! `offline fixture feeds (with the 0-byte digest injected) → sig aggregate
//! (allowlist + benign corpus) → sig keygen → sig pack (rules/core + allowlist as
//! Kill-Switch) → update --from-dir → scan`:
//! - the synthetic positive sample is detected (`HashExact`);
//! - a 0-byte file, the persisted signature data directory, our own binary and
//!   (on Windows) `C:\Windows\System32\notepad.exe` produce zero detections;
//! - `sig pack` refuses a hand-edited hashes file containing the 0-byte digest.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use s8guard_core::{hash_bytes, EMPTY_FILE_SHA256_HEX};
use serde_json::Value;
use tempfile::tempdir;

const POSITIVE_SAMPLE: &[u8] = b"S8GUARD-FC12-SIGNATURE-FACTORY-SYNTHETIC-POSITIVE-SAMPLE";
const BENIGN_CORPUS_SAMPLE: &[u8] = b"S8GUARD-FC12-BENIGN-CORPUS-SAMPLE";

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_s8guard-cli"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn fixture(name: &str) -> PathBuf {
    repo_root()
        .join("scripts")
        .join("fixtures")
        .join("threat-feeds")
        .join(name)
}

fn s(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn run_ok(cmd: &mut Command, what: &str) -> Output {
    let out = cmd
        .output()
        .unwrap_or_else(|err| panic!("spawn {what}: {err}"));
    assert!(
        out.status.success(),
        "{what} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("valid JSON output")
}

fn scan_json(data_dir: &Path, target: &Path) -> Value {
    let out = run_ok(
        cli().args([
            "--data-dir",
            s(data_dir),
            "scan",
            s(target),
            "--offline",
            "--json",
        ]),
        "scan",
    );
    json(&out)
}

fn assert_not_detected(report: &Value, label: &str) {
    let verdict = &report["report"]["verdict"];
    assert!(
        verdict.get("Malicious").is_none() && verdict.get("Suspicious").is_none(),
        "false positive on {label}: {verdict}"
    );
}

#[test]
fn offline_fixture_full_chain_aggregate_pack_update_scan_zero_false_positives() {
    let work = tempdir().expect("tempdir");
    let keys = work.path().join("keys");
    let bundle = work.path().join("bundle");
    let data = work.path().join("data");
    let samples = work.path().join("samples");
    fs::create_dir_all(&samples).expect("samples dir");

    let benign_corpus = samples.join("benign_corpus_sample.bin");
    fs::write(&benign_corpus, BENIGN_CORPUS_SAMPLE).expect("benign corpus");
    let positive = samples.join("synthetic_positive.bin");
    fs::write(&positive, POSITIVE_SAMPLE).expect("positive sample");
    let empty = samples.join("zero_byte.txt");
    fs::write(&empty, b"").expect("empty sample");

    let allowlist = repo_root().join("rules").join("allowlist_hashes.txt");
    let rules_core = repo_root().join("rules").join("core");
    let hashes = work.path().join("aggregated_hashes.txt");

    // 1. Aggregate the offline fixtures (0-byte digest injected in all three feeds).
    let agg = run_ok(
        cli().args([
            "sig",
            "aggregate",
            "--malwarebazaar",
            s(&fixture("malwarebazaar_recent.csv")),
            "--threatfox",
            s(&fixture("threatfox_recent.csv")),
            "--hash-list",
            s(&fixture("curated_hashes.txt")),
            "--allowlist",
            s(&allowlist),
            "--benign-file",
            s(&benign_corpus),
            "--out",
            s(&hashes),
            "--json",
        ]),
        "sig aggregate",
    );
    let report = json(&agg);
    assert_eq!(report["candidates"], 12, "{report}");
    assert_eq!(report["duplicates_merged"], 3, "{report}");
    assert_eq!(report["dropped_protected_empty_file"], 1, "{report}");
    assert_eq!(report["dropped_allowlist"], 1, "{report}");
    assert_eq!(report["dropped_benign_corpus"], 1, "{report}");
    assert_eq!(report["written"], 6, "{report}");

    let text = fs::read_to_string(&hashes).expect("aggregated hashes");
    assert!(
        !text.to_ascii_lowercase().contains(EMPTY_FILE_SHA256_HEX),
        "0-byte digest leaked into the aggregated list"
    );
    let positive_hex = hash_bytes(POSITIVE_SAMPLE).to_hex();
    assert!(text.contains(&format!(
        "{positive_hex}|MalwareBazaar.S8Guard_Fixture_Positive|high"
    )));
    assert!(!text.contains(&hash_bytes(BENIGN_CORPUS_SAMPLE).to_hex()));
    assert!(!text.contains(&hash_bytes(b"\n").to_hex()));

    // 2. Keygen + pack (curated YARA core rules, allowlist shipped as Kill-Switch).
    let keygen = json(&run_ok(
        cli().args(["sig", "keygen", "--out-dir", s(&keys), "--json"]),
        "sig keygen",
    ));
    let sec = keygen["secret_key_path"]
        .as_str()
        .expect("sec path")
        .to_string();
    let pub_path = keygen["public_key_path"]
        .as_str()
        .expect("pub path")
        .to_string();

    let pack = json(&run_ok(
        cli().args([
            "sig",
            "pack",
            "--hashes",
            s(&hashes),
            "--yara-dir",
            s(&rules_core),
            "--whitelist",
            s(&allowlist),
            "--db-version",
            "202612050600",
            "--signing-key",
            &sec,
            "--out-dir",
            s(&bundle),
            "--json",
        ]),
        "sig pack",
    ));
    assert_eq!(pack["hash_count"], 6);
    assert!(pack["yara_file_count"].as_u64().expect("yara count") >= 4);
    assert_eq!(pack["whitelist_count"], 8);

    // 3. Offline local import with the matching public key.
    let update = json(&run_ok(
        cli().args([
            "--data-dir",
            s(&data),
            "update",
            "--from-dir",
            s(&bundle),
            "--public-key",
            &pub_path,
            "--offline",
            "--json",
        ]),
        "update --from-dir",
    ));
    assert_eq!(update["new_db_version"], 202_612_050_600_u64);
    assert_eq!(update["hashes_loaded"], 6);

    // 4. The synthetic positive is detected through the signed hash database.
    let hit = scan_json(&data, &positive);
    let malicious = &hit["report"]["verdict"]["Malicious"];
    assert_eq!(
        malicious["threat_name"], "MalwareBazaar.S8Guard_Fixture_Positive",
        "{hit}"
    );
    assert_eq!(malicious["source"], "HashExact");

    // 5. Zero false positives: 0-byte file, benign corpus file, our own binary,
    //    and the persisted signature data directory (bundle rules.yar + SQLite).
    assert_not_detected(&scan_json(&data, &empty), "0-byte file");
    assert_not_detected(&scan_json(&data, &benign_corpus), "benign corpus sample");
    assert_not_detected(
        &scan_json(&data, Path::new(env!("CARGO_BIN_EXE_s8guard-cli"))),
        "s8guard-cli binary",
    );
    let dir_scan = scan_json(&data, &data);
    assert_eq!(dir_scan["summary"]["threats_found"], 0, "{dir_scan}");
    assert_eq!(dir_scan["summary"]["suspicious_found"], 0, "{dir_scan}");

    #[cfg(windows)]
    {
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if notepad.is_file() {
            assert_not_detected(&scan_json(&data, notepad), "notepad.exe");
        }
    }
}

#[test]
fn sig_pack_refuses_hashes_file_containing_the_empty_file_digest() {
    let work = tempdir().expect("tempdir");
    let keys = work.path().join("keys");
    let keygen = json(&run_ok(
        cli().args(["sig", "keygen", "--out-dir", s(&keys), "--json"]),
        "sig keygen",
    ));
    let sec = keygen["secret_key_path"]
        .as_str()
        .expect("sec path")
        .to_string();

    let poisoned = work.path().join("poisoned_hashes.txt");
    fs::write(
        &poisoned,
        format!(
            "{}|Trojan.Fixture.Ok|high\n{}|Poisoned.EmptyFile|critical\n",
            hash_bytes(b"fc12-ok").to_hex(),
            EMPTY_FILE_SHA256_HEX
        ),
    )
    .expect("poisoned hashes");
    let out_dir = work.path().join("bundle");

    let out = cli()
        .args([
            "sig",
            "pack",
            "--hashes",
            s(&poisoned),
            "--db-version",
            "7",
            "--signing-key",
            &sec,
            "--out-dir",
            s(&out_dir),
        ])
        .output()
        .expect("spawn sig pack");
    assert!(
        !out.status.success(),
        "sig pack must refuse the 0-byte digest"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("0-byte empty-file"), "{stderr}");
    assert!(
        !out_dir.join("manifest.json").exists(),
        "nothing may be signed when the pre-flight check fails"
    );
}

#[test]
fn sig_aggregate_fails_closed_when_every_hash_is_filtered() {
    let work = tempdir().expect("tempdir");
    let feed = work.path().join("only_protected.txt");
    fs::write(
        &feed,
        format!(
            "{EMPTY_FILE_SHA256_HEX}\n{}\n",
            hash_bytes(b"\r\n").to_hex()
        ),
    )
    .expect("feed");
    let out_path = work.path().join("hashes.txt");

    let out = cli()
        .args([
            "sig",
            "aggregate",
            "--malwarebazaar",
            s(&feed),
            "--allowlist",
            s(&repo_root().join("rules").join("allowlist_hashes.txt")),
            "--out",
            s(&out_path),
        ])
        .output()
        .expect("spawn aggregate");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--min-entries"));
    assert!(!out_path.exists());
}
