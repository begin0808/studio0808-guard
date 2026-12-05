# FC-06 施工交接報告 — Ed25519 防投毒自動更新器（病毒碼原子熱切換＆版本檢查）與 `s8guard-cli` 簽章打包工具

- **功能卡片**：`FC-06`（`docs/cards/FC-06-ed25519-updater-and-cli.md`）
- **實作範圍**：`crates/s8guard-updater`（`#![forbid(unsafe_code)]`）、`crates/s8guard-cli`（`#![forbid(unsafe_code)]`）與根工作區依賴宣告 `Cargo.toml`
- **資安紅線稽核**：
  - 全數新增與修改之 `.rs` 檔第 1 行皆含 `// SPDX-License-Identifier: MPL-2.0`。
  - 兩組 Crate 均於根模組宣告 `#![forbid(unsafe_code)]` 與 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo))]`，生產原始碼**零 `unsafe`、零 `.unwrap()`、零 `.expect()`、零 `panic!()`、零 `todo!()`**。
  - **紅線 2（防提權與反符號連結／Junction）**：所有更新狀態目錄、本地匯入目錄、金鑰檔與暫存檔讀寫皆經過純安全反 Reparse Point 驗證（`fs_safety.rs` 逐層攔截 Symlink 與 Windows `FILE_ATTRIBUTE_REPARSE_POINT`），並採 `create_new + sync_all + rename` 原子寫入。
  - **紅線 3（防 DoS 與防壓縮炸彈）**：串流下載上限 `200 MiB`（含連線 15s／讀取 60s 逾時與重導上限 3 次）；Zstd 解壓掛載 `BombGuardReader` 串流硬上限 `512 MiB`、膨脹比 `<= 100:1`（`> 10 MiB` 觸發）、條目數上限 `4,096`、僅允許 Regular File 並嚴拒 Tar-Slip 路徑穿越（`..`、絕對路徑、反斜線、磁碟機代號、NUL、符號連結）。
  - **紅線 4（更新供應鏈防投毒與離線隱私）**：一律使用 `ed25519-dalek` `verify_strict`（阻擋簽章延展性與弱小群公鑰）、嚴格單調遞增版本防降級（`RollbackDetected`）、`reqwest` 採純 Rust `rustls-tls` 嚴禁 `danger_accept_invalid_certs(true)`、`offline_mode == true` 於發起任何網路邏輯前即刻硬短路回傳 `S8Error::OfflineModeBlocked`，且原始碼絕無硬編碼私鑰。
  - **紅線 5（測試安全）**：全數整合測試採動態 `OsRng` 金鑰與無害合成樣本，不含活體惡意程式或明文 EICAR，未觸發宿主機防毒誤殺。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案
| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 於 `[workspace.dependencies]` 新增 `s8guard-core`、`s8guard-updater`、`clap = { version = "4", features = ["derive"] }`、`ed25519-dalek = { version = "2", features = ["rand_core", "zeroize"] }`、`rand_core = { version = "0.6", features = ["getrandom"] }`、`reqwest = { version = "0.12", default-features = false, features = ["blocking", "rustls-tls"] }`、`semver = { version = "1", features = ["serde"] }`、`tar = "0.4"`、`zstd = "0.13"` |
| `crates/s8guard-updater/Cargo.toml` | 修改 | 宣告 `s8guard-updater` 依賴（維持單向無環 DAG，不反向依賴 `s8guard-daemon` 或 `s8guard-cli`） |
| `crates/s8guard-updater/src/lib.rs` | 修改 | 維持 `#![forbid(unsafe_code)]` 與生產零 unwrap/panic lint，統一匯出金鑰、清單、打包解包與熱更新公開 API |
| `crates/s8guard-updater/src/fs_safety.rs` | 新增 | 純安全反 Symlink／Windows NTFS Reparse Point 路徑稽核、有界讀取（`Read::take(limit + 1)`）、`create_new + sync_all + rename` 原子覆寫與秘密金鑰檔保護（Unix `0o600`、防覆寫） |
| `crates/s8guard-updater/src/crypto.rs` | 新增 | Ed25519 信任根（`OFFICIAL_VERIFYING_KEY_HEX` Nothing-Up-My-Sleeve 佔位公鑰與自訂 `VerifyingKey` 注入）、`GeneratedKeypair`（`OsRng` + `Zeroizing` 記憶體自動清零與 `Debug` 遮罩）、`.sec`/`.pub` 讀寫、`sign_bytes_hex`、`verify_manifest_signature`（強制 `VerifyingKey::verify_strict` 與弱公鑰檢查，相容 128-char Hex 與嚴格標準 Base64 簽章解碼） |
| `crates/s8guard-updater/src/manifest.rs` | 新增 | `UpdateManifest` 契約（對齊 `ARCHITECTURE.md` 6.1：`db_version`、`published_at`、`bundle_sha256`、`bundle_url`、`min_app_version`、`latest_app_version`、`app_download_url`、`app_installer_sha256`、`release_notes`、`killswitch_whitelist_hashes`）與 `semver` 主程式版本檢查（`check_app_version` / `check_current_app_version`） |
| `crates/s8guard-updater/src/bundle.rs` | 新增 | `pack_and_sign_bundle`（打包前先以 `parse_hash_line`、`decode_hex` 與 `YaraEngine::from_sources_strict` 預檢，產生確定性 POSIX tar + Zstd `s8db-v{version}.bundle.zst`、`manifest.json` 與 `manifest.json.sig`）；`extract_verified_bundle`（常數時間 SHA-256 校驗失敗回傳 `S8Error::SignatureInvalid`、`BombGuardReader` 串流解壓上限與膨脹比防禦、Tar-Slip 與非一般檔案攔截） |
| `crates/s8guard-updater/src/updater.rs` | 新增 | `SignatureUpdater` 完整線上（`check_and_apply_online` / `check_manifest_online`）與氣隙本地資料夾（`apply_from_local_dir`）更新引擎：先硬短路 `offline_mode` → `verify_strict` 驗簽 → Anti-Rollback（`db_version <= current` 拒絕並支援受稽核管理員 `force_allow_rollback` 覆寫）→ 有界串流下載與 SHA-256 核對 → 獨立版本化 SQLite 檔與 YARA-X 規則編譯 → 呼叫 `ScanEngine::update_signatures` 毫秒級原子熱切換 → 最後原子落盤 `active_state.json` 與 `current_manifest.json`；並提供 `load_persisted_signatures` 供冷啟動還原 |
| `crates/s8guard-updater/tests/updater_tests.rs` | 新增 | 8 項整合測試：端到端打包→驗簽→零停機熱切換與冷啟動重載、竄改 `manifest.json`／`.bundle.zst` 攔截且保留舊快照、抗降級（`1002 -> 1001` 與重放 `1002 -> 1002`）與管理員修復覆寫稽核、`offline_mode` 硬阻斷與本地資料夾離線匯入、24 MiB Zstd 壓縮炸彈與 Tar-Slip（`../` 及 symlink 條目）攔截、錯誤公鑰／Base64 簽章／Ed25519 非正規延展簽章（`S + L`）拒絕、本機 Loopback HTTP 線上串流下載與 SemVer 檢查、以及 `#[cfg(windows)]` 實機 NTFS Junction 本地更新目錄攔截 |
| `crates/s8guard-cli/Cargo.toml` | 修改 | 引入 `clap`、`s8guard-core`、`s8guard-pal`、`s8guard-updater`、`serde`/`serde_json`、`uuid`，並於 `cfg(windows)` 連結 `s8guard-pal-win` |
| `crates/s8guard-cli/src/main.rs` | 修改 | 以 `clap` derive 實作完整子指令：`scan <PATH> [--json] [--quarantine] [--offline] [--threads <N>]`、`quarantine list | restore <ID> [--to <PATH>] [--safe-rename] [--exclude] | delete <ID> | add <PATH> --threat-name <NAME>`、`sig keygen --out-dir <DIR>`、`sig pack --hashes --yara-dir --whitelist --db-version --signing-key --out-dir`、`update [--from-dir <DIR>] [--manifest-url <URL>] [--public-key <HEX_OR_FILE>] [--offline] [--force-rollback]`；Windows 自動使用 `WindowsPlatform`，支援 `--data-dir` 與 `S8GUARD_DATA_DIR` |
| `crates/s8guard-cli/tests/cli_tests.rs` | 新增 | 3 項真實二進位執行檔端到端測試：`sig keygen -> sig pack -> scan (Clean) -> update --offline (Blocked) -> update --from-dir -> scan (Malicious)`、`quarantine add -> list -> restore --to -> delete`、以及目錄掃描 `--quarantine` 選擇性隔離（僅隔離惡意檔、保留乾淨檔） |

### 核心設計決策
1. **Windows 友善之版本化 SQLite 狀態檔與零停機熱切換**：
   - 每次更新產生獨立檔名 `signatures-v{db_version}-{uuid8}.sqlite` 與 `rules-v{db_version}-{uuid8}.yar`，先完整建立 `SignatureHashStore` 與預編譯 `YaraEngine`，再呼叫 `ScanEngine::update_signatures` 原子切換記憶體快照，最後才以 `write_atomic_safe` 原子替換 `active_state.json` 與 `current_manifest.json`。此設計確保 Windows 下正在執行的舊版掃描快照不會因 SQLite 檔案覆寫產生 Sharing Violation，且任何階段失敗均零副作用保留舊引擎狀態。
2. **Nothing-Up-My-Sleeve 內建佔位公鑰**：
   - `OFFICIAL_VERIFYING_KEY_HEX` 採用 `SHA-256("Studio0808-Guard-Release-Root-Key-Placeholder-v1:0")` 推導之有效非弱點壓縮 Edwards25519 曲線點（`6b45711135c18009452e86eaf86e15c581854f3d48043cd53f930d61114ba163`），全球無任何已知對應私鑰，於單元測試中驗證其推導與 `!vk.is_weak()`，待正式版發布前替換為 Studio0808 離線 HSM／CI 發行公鑰即可。
3. **純 Rust TLS（`rustls-tls`）確保 Windows GNU 零 OpenSSL 依賴**：
   - `reqwest` 顯式設定 `default-features = false, features = ["blocking", "rustls-tls"]`，底層透過 `rustls` + `ring` + `webpki-roots` 完成嚴格憑證鏈驗證，在 `stable-x86_64-pc-windows-gnu`（MinGW-w64）環境下零需外部 OpenSSL 函式庫即可直接編譯與連結通過。

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 強制自檢指令執行結果
於本機 Windows（`rustc 1.100.1` / `stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64）實機執行全數通過：

1. `cargo fmt --all -- --check`：✅ **PASS（0 格式差異）**
2. `cargo clippy --workspace --all-targets -- -D warnings`：✅ **PASS（0 警告、0 錯誤）**
3. `cargo test --workspace`：✅ **117 / 117 通過（0 失敗、0 ignored）**
   - `s8guard-updater`：**9 / 9 通過**（單元 1 + `updater_tests` 8，含實機 Windows NTFS Junction 防護測試）
   - `s8guard-cli`：**3 / 3 通過**（`cli_tests` 真實二進位端到端測試 3）
   - `s8guard-core`：**47 / 47 通過**
   - `s8guard-pal`：**6 / 6 通過**
   - `s8guard-pal-win`：**47 / 47 通過**
   - `s8guard-types`：**5 / 5 通過**

### 誠實揭露之環境／略過項
- **本卡片（`s8guard-updater` 與 `s8guard-cli`）全數 12 項新增測試中，0 項略過**；其中 `windows_ntfs_junction_update_dir_blocked` 已於本機透過真實 `cmd /C mklink /J` 驗證攔截 `S8Error::ReparsePointBlocked`。
- **既有其他 Crate 之本機環境限制（非本卡片改動）**：`s8guard-pal` 與 `s8guard-pal-win` 內的檔案 Symlink 測試仍受限於本機未開啟 Windows 開發人員模式（`os error 1314`），行為與 `FC-02` / `FC-04` / `FC-05` 報告記載完全一致。

---

## 3. 額外強化與行為邊界說明

1. **防延展性（Anti-Malleability）與弱公鑰防禦**：
   - `verify_manifest_signature` 嚴格檢查 `!verifying_key.is_weak()` 並呼叫 `VerifyingKey::verify_strict`，已於測試中實際構造 `S' = S + L` 非正規簽章並確認 100% 拒收。
2. **雙來源 Kill-Switch 合併**：
   - 更新套用時會同時合併簽章通過之 `manifest.json` 內 `killswitch_whitelist_hashes` 與 `.bundle.zst` 內 `killswitch_allow.txt`，確保緊急防誤報白名單即使僅下發於清單或壓縮包皆即時生效。
3. **行為邊界備註**：
   - **HTTP 協定白名單**：線上更新強制要求 `https://`，僅於 `manifest_url` 本身為本機迴路位址（`http://127.0.0.1` / `http://localhost` / `http://[::1]`）時才允許本機測試用的迴路 `http://`（與 `s8guard-types::AppConfig::validate` 一致）；且若 `manifest_url` 為 `https://`，即使 manifest 內寫了 `http://` 的 `bundle_url` 亦會立即拒絕，防止降級至明文傳輸。
   - **舊版版本化 SQLite 清理**：為避免干擾仍在執行中的舊版 `EngineSnapshot`（尤其在 Windows 檔案鎖定機制下），本次實作刻意不於熱切換當下刪除前一代 `signatures-v*.sqlite` 檔；後續可在 `s8guard-daemon`（`FC-07`）啟動初始化階段安全清理超過最近 2 代之閒置歷史檔。
   - **打包輸入彈性**：`s8guard-cli sig pack` 完整相容卡片指定之 `--hashes`、`--yara-dir`、`--whitelist` 三組參數，並將三者設為選填（皆可獨立提供或全數提供），方便 CI 工廠僅更新雜湊或僅更新 YARA 規則。

---

## 4. 給架構師與下一張卡片的建議

1. **給 `FC-07`（守護服務 `s8guard-daemon`）整合建議**：
   - `s8guard-daemon` 啟動時可先建立 `SignatureUpdater::new(state_dir)` 並呼叫 `load_persisted_signatures()` 還原上次已簽章驗證之 `SignatureHashStore` + `YaraEngine`（若無則回退內建規則）；收到 `IpcRequest::CheckAndApplyUpdates` 或排程週期到達時，於背景執行緒（或 `tokio::task::spawn_blocking`）呼叫 `updater.check_and_apply_online(&config, Some(&scan_engine))`，即可無縫完成毫秒級原子熱切換並推播 `IpcEvent::UpdateStatus`。
   - 建議於 `s8guard-daemon` 建立 `C:\ProgramData\Studio0808Guard\updater` 目錄時透過 `s8guard-pal-win` 設定目錄 DACL（僅允許 `SYSTEM` 與 `Administrators` 寫入），防止非特權程序替換 `current_manifest.json` 或歷史 DB 檔。
   - 守護服務重啟時可清理 `state_dir` 內非 `active_state.json` 所指向之過期 `signatures-v*.sqlite` / `rules-v*.yar` 歷史檔案以節省磁碟空間。
2. **給 `FC-12`（GitHub Actions 情報簽章工廠）整合建議**：
   - CI 管線可直接編譯並呼叫 `s8guard-cli sig pack --hashes ... --yara-dir ... --whitelist ... --db-version <YYYYMMDDNN> --signing-key <SECRET_PATH> --out-dir dist/ --json`，並於產出前自動完成所有雜湊格式與 YARA-X 嚴格語法預檢；發布正式版前請以離線產生的正式公鑰更新 `crates/s8guard-updater/src/crypto.rs` 之 `OFFICIAL_VERIFYING_KEY_HEX`。
