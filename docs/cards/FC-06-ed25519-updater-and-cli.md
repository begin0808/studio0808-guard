# FC-06：Ed25519 防投毒自動更新器（病毒碼原子熱切換＆版本檢查）與 `s8guard-cli` 簽章打包工具

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：`FC-04`, `FC-05`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-06-ed25519-updater-and-cli.md 實作 crates/s8guard-updater 與 crates/s8guard-cli（含金鑰產生、病毒庫打包簽章、掃描與隔離指令），通過防竄改與防降級重放測試後回報。`

---

## 1. 任務目標與範圍

1. 實作 `crates/s8guard-updater`（`#![forbid(unsafe_code)]`）：提供基於 **Ed25519 離線公鑰驗簽** 與 **防降級（Anti-Rollback）** 保護的病毒碼自動下載、驗證、解壓與掃描引擎零停機熱載入（Hot Reload），以及主程式新版本通知檢查。
2. 實作 `crates/s8guard-cli`：提供開發者、進階用戶與後續 GitHub Actions 自動化情報工廠使用的全功能命令列工具！

---

## 2. 詳細規格要求

### A. 安全更新引擎 (`crates/s8guard-updater`)
1. **密碼學信任根（Root of Trust）**：
   - 使用 `ed25519-dalek`（開啟嚴格驗簽 `verify_strict` 防止 Malleability 延展性攻擊！）。
   - 支援預設內建 Studio0808 官方公鑰常數，並允許在建構測試實例時注入自訂測試 `VerifyingKey`。
2. **雙重驗證與防降級流程**：
   - 若 `config.offline_mode == true`：網路拉取函式**必須立即回傳 `Err(S8Error::OfflineModeBlocked)`**，絕不發出任何 HTTP 封包；但仍支援「離線手動匯入本地 `.bundle.zst` + `manifest.json` + `manifest.json.sig` 更新包」（驗簽邏輯完全相同！體貼無網路機房用戶！）。
   - 步驟 1：驗證 `manifest.json.sig` 對 `manifest.json` 原始位元組之 Ed25519 簽章。未通過立即丟棄並回傳 `S8Error::SignatureInvalid`。
   - 步驟 2：**防重放降級檢查（Anti-Rollback）**：檢查 `manifest.db_version > current_db_version`。若小於等於目前版本（除非明確傳入管理員強制修復旗標），回傳 `S8Error::RollbackDetected`。
   - 步驟 3：串流下載（上限 `200 MB` 並設連線/讀取逾時）`s8db-v{version}.bundle.zst` 至暫存目錄，計算實際下載檔 `SHA-256` 必須與已簽章 `manifest.bundle_sha256` 完全一致！
   - 步驟 4：安全解壓 Zstd 歸檔（同樣設定輸出流量上限防解壓炸彈），將新雜湊庫、新 YARA 規則集與 `killswitch_allow.txt` 編譯為新的 `EngineSnapshot`，呼叫 `Scanner::swap_snapshot(new_snapshot)` 完成毫秒級零停機熱切換，最後原子更新本機 `current_manifest.json`。
3. **主程式版本檢查**：比對 `manifest.latest_app_version`（使用 `semver` crate 解析）與 `CARGO_PKG_VERSION`，回報是否有可用新版、更新日誌摘要與經過簽章認證的官方下載 URL + 安裝包 SHA-256。

### B. 命令列工具與簽章工廠 (`crates/s8guard-cli`)
使用 `clap` (derive) 實作以下實用子指令：
- `s8guard-cli scan <PATH> [--json]`：使用本機引擎掃描檔案或資料夾並輸出漂亮報表（注意測試與預設執行不應誤刪系統檔）。
- `s8guard-cli quarantine list | restore <ID> [--to <PATH>] | delete <ID>`：管理本機隔離區。
- `s8guard-cli sig keygen --out-dir <DIR>`：產生一組新的 Ed25519 私鑰（`.sec`，警告妥善保管勿入版控）與公鑰（`.pub` Hex）。
- `s8guard-cli sig pack --hashes <FILE> --yara-dir <DIR> --whitelist <FILE> --db-version <NUM> --signing-key <KEY_FILE> --out-dir <OUT>`：將原始雜湊清單與 `.yar` 規則壓縮為 `.bundle.zst`、產生 `manifest.json` 並簽署 `manifest.json.sig`！
- `s8guard-cli update [--from-dir <LOCAL_DIR>]`：觸發雲端或本地資料夾離線病毒碼更新。

---

## 3. 資安紅線重點提醒

- 嚴禁使用 `danger_accept_invalid_certs(true)`！HTTPS 傳輸一律使用 `reqwest` + `rustls-tls` 強制 TLS 憑證驗證。
- 私鑰檔案絕對不可寫死在原始碼或提交進 Git（測試中於記憶體動態 `SigningKey::generate(&mut OsRng)` 即可）。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **端到端打包 → 驗簽 → 熱更新測試**：
   - 在測試中動態產生 Ed25519 金鑰對 → 打包一組新惡意雜湊與自訂 YARA 規則（版本 `1002`）→ 驗證掃描器更新前判 `Clean`、執行更新熱切換後無須重啟立即判 `Malicious`！
2. **竄改攔截測試**：
   - 竄改 `manifest.json` 任一字元，或竄改 `.bundle.zst` 任一 byte，驗證 100% 回傳 `S8Error::SignatureInvalid` 且舊版引擎快照不受影響。
3. **降級攻擊（Rollback Attack）攔截測試**：
   - 本機已在版本 `1002` 時，餵入合法簽章但版本為 `1001` 的舊更新包，驗證回傳 `S8Error::RollbackDetected`。
4. **純離線模式阻斷測試**：設定 `offline_mode = true`，驗證遠端更新立即回傳 `S8Error::OfflineModeBlocked`。
5. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
