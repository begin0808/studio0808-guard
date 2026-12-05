// SPDX-License-Identifier: MPL-2.0

//! End-to-end binary CLI tests for `s8guard-cli` (`FC-06`).
//!
//! Exercises:
//! - `s8guard-cli sig keygen`
//! - `s8guard-cli sig pack`
//! - `s8guard-cli update --from-dir` & `--offline` enforcement
//! - `s8guard-cli scan <PATH> [--json]` (before and after offline signature update)
//! - `s8guard-cli quarantine add | list | restore --to | delete`

use std::fs;
use std::process::Command;

use s8guard_core::hash_bytes;
use serde_json::Value;
use tempfile::tempdir;

fn cli_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_s8guard-cli"))
}

#[test]
fn cli_sig_keygen_pack_update_and_scan_e2e() {
    let work = tempdir().expect("tempdir");
    let keys_dir = work.path().join("keys");
    let inputs_dir = work.path().join("inputs");
    let yara_dir = inputs_dir.join("yara");
    let bundle_dir = work.path().join("bundle");
    let data_dir = work.path().join("data");
    let scan_dir = work.path().join("scan_target");

    fs::create_dir_all(&yara_dir).expect("create yara dir");
    fs::create_dir_all(&scan_dir).expect("create scan dir");

    let target_file = scan_dir.join("synthetic_cli_sample.bin");
    let target_bytes = b"Studio0808-CLI-E2E-Synthetic-Sample-v1002";
    fs::write(&target_file, target_bytes).expect("write target sample");
    let target_sha = hash_bytes(target_bytes).to_hex();

    let hashes_file = inputs_dir.join("hashes.txt");
    fs::write(
        &hashes_file,
        format!("{target_sha}|Trojan.Cli.E2E.Hash|critical\n"),
    )
    .expect("write hashes");

    let whitelist_file = inputs_dir.join("whitelist.txt");
    fs::write(&whitelist_file, "# empty whitelist\n").expect("write whitelist");

    fs::write(
        yara_dir.join("cli_test.yar"),
        r#"
rule S8_CLI_E2E_Rule {
    meta:
        threat_name = "Trojan.Cli.E2E.Yara"
        severity = "high"
    strings:
        $tag = "S8_CLI_YARA_TAG_999" ascii
    condition:
        $tag
}
"#,
    )
    .expect("write yara");

    // 1. Keygen
    let keygen_out = cli_bin()
        .args([
            "sig",
            "keygen",
            "--out-dir",
            keys_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run keygen");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let keygen_json: Value = serde_json::from_slice(&keygen_out.stdout).expect("parse keygen json");
    let sec_path = keygen_json["secret_key_path"].as_str().expect("sec path");
    let pub_path = keygen_json["public_key_path"].as_str().expect("pub path");

    // 2. Pack & sign bundle v1002
    let pack_out = cli_bin()
        .args([
            "sig",
            "pack",
            "--hashes",
            hashes_file.to_str().expect("utf8"),
            "--yara-dir",
            yara_dir.to_str().expect("utf8"),
            "--whitelist",
            whitelist_file.to_str().expect("utf8"),
            "--db-version",
            "1002",
            "--signing-key",
            sec_path,
            "--out-dir",
            bundle_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run pack");
    assert!(
        pack_out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_json: Value = serde_json::from_slice(&pack_out.stdout).expect("parse pack json");
    assert_eq!(pack_json["db_version"], 1002);
    assert_eq!(pack_json["hash_count"], 1);
    assert_eq!(pack_json["yara_file_count"], 1);

    // 3. Scan BEFORE update -> must be Clean.
    let pre_scan = cli_bin()
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "scan",
            target_file.to_str().expect("utf8"),
            "--offline",
            "--json",
        ])
        .output()
        .expect("run pre-scan");
    assert!(pre_scan.status.success());
    let pre_json: Value = serde_json::from_slice(&pre_scan.stdout).expect("parse pre-scan");
    assert_eq!(pre_json["report"]["verdict"], "Clean");

    // 4. Online update with `--offline` MUST be hard-blocked!
    let offline_blocked = cli_bin()
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "update",
            "--offline",
            "--public-key",
            pub_path,
        ])
        .output()
        .expect("run offline blocked update");
    assert!(!offline_blocked.status.success());
    let err_text = String::from_utf8_lossy(&offline_blocked.stderr);
    assert!(
        err_text.contains("offline_mode"),
        "expected offline_mode block message, got: {err_text}"
    );

    // 5. Local folder offline update succeeds!
    let local_update = cli_bin()
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "update",
            "--from-dir",
            bundle_dir.to_str().expect("utf8"),
            "--public-key",
            pub_path,
            "--offline",
            "--json",
        ])
        .output()
        .expect("run local update");
    assert!(
        local_update.status.success(),
        "local update failed: {}",
        String::from_utf8_lossy(&local_update.stderr)
    );
    let upd_json: Value = serde_json::from_slice(&local_update.stdout).expect("parse update json");
    assert_eq!(upd_json["new_db_version"], 1002);

    // 6. Scan AFTER update -> immediately detected as Malicious!
    let post_scan = cli_bin()
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "scan",
            target_file.to_str().expect("utf8"),
            "--offline",
            "--json",
        ])
        .output()
        .expect("run post-scan");
    assert!(post_scan.status.success());
    let post_json: Value = serde_json::from_slice(&post_scan.stdout).expect("parse post-scan");
    assert_eq!(
        post_json["report"]["verdict"]["Malicious"]["threat_name"],
        "Trojan.Cli.E2E.Hash"
    );
}

#[test]
fn cli_quarantine_list_restore_and_delete_e2e() {
    let work = tempdir().expect("tempdir");
    let vault_dir = work.path().join("vault");
    let sample_path = work.path().join("quarantine_me.bin");
    let restored_path = work.path().join("restored_copy.bin");
    let payload = b"Studio0808-CLI-Quarantine-RoundTrip-Payload";
    fs::write(&sample_path, payload).expect("write sample");

    // 1. Add to quarantine
    let add_out = cli_bin()
        .args([
            "quarantine",
            "--vault-dir",
            vault_dir.to_str().expect("utf8"),
            "--json",
            "add",
            sample_path.to_str().expect("utf8"),
            "--threat-name",
            "Trojan.Cli.Synthetic",
        ])
        .output()
        .expect("run quarantine add");
    assert!(
        add_out.status.success(),
        "quarantine add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert!(!sample_path.exists(), "original file should be quarantined");
    let add_json: Value = serde_json::from_slice(&add_out.stdout).expect("parse add json");
    let entry_id = add_json["id"].as_str().expect("entry id").to_string();

    // 2. List quarantine
    let list_out = cli_bin()
        .args([
            "quarantine",
            "--vault-dir",
            vault_dir.to_str().expect("utf8"),
            "--json",
            "list",
        ])
        .output()
        .expect("run quarantine list");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("parse list json");
    let arr = list_json.as_array().expect("entries array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], entry_id);

    // 3. Restore to custom path
    let restore_out = cli_bin()
        .args([
            "quarantine",
            "--vault-dir",
            vault_dir.to_str().expect("utf8"),
            "--json",
            "restore",
            &entry_id,
            "--to",
            restored_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run quarantine restore");
    assert!(
        restore_out.status.success(),
        "quarantine restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert_eq!(fs::read(&restored_path).expect("read restored"), payload);

    // 4. Add a second file and permanently delete it
    let sample2 = work.path().join("delete_me.bin");
    fs::write(&sample2, b"DeleteMeSyntheticPayload").expect("write sample2");
    let add2 = cli_bin()
        .args([
            "quarantine",
            "--vault-dir",
            vault_dir.to_str().expect("utf8"),
            "--json",
            "add",
            sample2.to_str().expect("utf8"),
            "--threat-name",
            "Trojan.Cli.DeleteTest",
        ])
        .output()
        .expect("run add2");
    assert!(add2.status.success());
    let add2_json: Value = serde_json::from_slice(&add2.stdout).expect("parse add2");
    let id2 = add2_json["id"].as_str().expect("id2");

    let del_out = cli_bin()
        .args([
            "quarantine",
            "--vault-dir",
            vault_dir.to_str().expect("utf8"),
            "--json",
            "delete",
            id2,
        ])
        .output()
        .expect("run delete");
    assert!(
        del_out.status.success(),
        "quarantine delete failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );

    // Vault should now be empty.
    let list_final = cli_bin()
        .args([
            "quarantine",
            "--vault-dir",
            vault_dir.to_str().expect("utf8"),
            "--json",
            "list",
        ])
        .output()
        .expect("run final list");
    assert!(list_final.status.success());
    let final_json: Value = serde_json::from_slice(&list_final.stdout).expect("parse final list");
    assert_eq!(final_json.as_array().expect("array").len(), 0);
}

#[test]
fn cli_directory_scan_and_selective_quarantine_e2e() {
    let work = tempdir().expect("tempdir");
    let keys_dir = work.path().join("keys");
    let yara_dir = work.path().join("yara");
    let bundle_dir = work.path().join("bundle");
    let data_dir = work.path().join("data");
    let scan_dir = work.path().join("scan_folder");

    fs::create_dir_all(&yara_dir).expect("create yara");
    fs::create_dir_all(&scan_dir).expect("create scan_folder");

    fs::write(
        yara_dir.join("dir_rule.yar"),
        r#"
rule S8_CLI_Dir_Quarantine_Rule {
    meta:
        threat_name = "Trojan.Cli.DirTest"
        severity = "high"
    strings:
        $sig = "S8_SYNTHETIC_DIR_QUARANTINE_TRIGGER" ascii
    condition:
        $sig
}
"#,
    )
    .expect("write yara");

    let clean_file = scan_dir.join("benign_readme.txt");
    let malicious_file = scan_dir.join("triggered_sample.bin");
    fs::write(&clean_file, b"Completely benign user documentation.").expect("write clean");
    fs::write(
        &malicious_file,
        b"Header__S8_SYNTHETIC_DIR_QUARANTINE_TRIGGER__Footer",
    )
    .expect("write malicious");

    // Keygen + Pack + Offline Update
    let kg = cli_bin()
        .args([
            "sig",
            "keygen",
            "--out-dir",
            keys_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("keygen");
    assert!(kg.status.success());
    let kg_json: Value = serde_json::from_slice(&kg.stdout).expect("kg json");

    let pk = cli_bin()
        .args([
            "sig",
            "pack",
            "--yara-dir",
            yara_dir.to_str().expect("utf8"),
            "--db-version",
            "3001",
            "--signing-key",
            kg_json["secret_key_path"].as_str().expect("sec"),
            "--out-dir",
            bundle_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("pack");
    assert!(pk.status.success());

    let upd = cli_bin()
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "update",
            "--from-dir",
            bundle_dir.to_str().expect("utf8"),
            "--public-key",
            kg_json["public_key_path"].as_str().expect("pub"),
            "--offline",
            "--json",
        ])
        .output()
        .expect("update");
    assert!(upd.status.success());

    // Directory scan with --quarantine must quarantine ONLY the malicious file and leave clean_file untouched!
    let scan_out = cli_bin()
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "scan",
            scan_dir.to_str().expect("utf8"),
            "--offline",
            "--quarantine",
            "--json",
        ])
        .output()
        .expect("scan dir");
    assert!(
        scan_out.status.success(),
        "dir scan failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_json: Value = serde_json::from_slice(&scan_out.stdout).expect("scan json");
    assert_eq!(scan_json["mode"], "directory");
    assert_eq!(scan_json["summary"]["scanned_files"], 2);
    assert_eq!(scan_json["summary"]["threats_found"], 1);
    assert_eq!(
        scan_json["quarantined_ids"]
            .as_array()
            .expect("quarantined ids")
            .len(),
        1
    );
    assert!(clean_file.exists(), "clean file must remain untouched");
    assert!(
        !malicious_file.exists(),
        "malicious file must be moved to quarantine"
    );
}
