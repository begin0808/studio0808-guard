# FC-11 施工交接報告 — 雲端 SHA-256 信譽客戶端（`s8guard-cloud`）與 Cloudflare Workers 零成本 API（`cloud-worker/`）

- **功能卡片**：`FC-11`（`docs/cards/FC-11-cloud-reputation-and-worker.md`）
- **實作範圍**：
  - `crates/s8guard-cloud`（全新實作，`#![forbid(unsafe_code)]`）：離線硬閘門、Zero-PII 型別化查詢參數、LRU+TTL 快取、In-flight 去重、批次查詢、1500 ms 總預算、斷路器優雅降級、選配 BYOK（MalwareBazaar / VirusTotal v3）。
  - `crates/s8guard-types`：新增 `ApiKey`（zeroize + `Debug` 遮罩）與 `AppConfig` 兩個 `#[serde(default)]` 選配欄位（`cloud_query_scripts`、`cloud_byok`）及 IPC 金鑰遮罩工具。
  - `crates/s8guard-core`：引入 `s8guard-cloud`，新增 `cloud.rs` 橋接層，Stage 3.4 改為「未知可執行檔＋選配腳本」檔案類型過濾，並新增 `ScanEngine::set_cloud_provider` / `EngineSnapshot::cloud_provider`。
  - `crates/s8guard-daemon`：`state.rs` 於初始化、`UpdateConfig`、線上／離線簽章熱重載時掛載並同步雲端提供者；`GetConfig` 對 BYOK 金鑰遮罩。
  - `cloud-worker/`（全新）：TypeScript Cloudflare Worker，零執行期依賴，`POST /v1/reputation/batch` 與 `POST /v1/admin/killswitch`，記憶體／KV 儲存抽象層，23 項 Node 原生測試。
- **未改動的部分**：`s8guard-pal`、`s8guard-pal-win`、`s8guard-updater`、`s8guard-cli`、`ui/`（前端與 `ui/src-tauri` 原始碼）零修改；已以 `cargo check --manifest-path ui/src-tauri/Cargo.toml` 確認 FC-08 100% 相容（該指令會在 `ui/src-tauri/Cargo.lock` 補登 `zeroize`）。
- **資安紅線稽核（已逐項自動化驗證）**：
  - **SPDX 標頭**：所有新增 `.rs`（12 份）與 `.ts`（10 份）第 1 行皆為 `// SPDX-License-Identifier: MPL-2.0`，且無 UTF-8 BOM。
  - **紅線 1**：`s8guard-cloud`、`s8guard-core`、`s8guard-types` 均為 `#![forbid(unsafe_code)]`，`unsafe` 區塊數 = 0；生產程式碼零 `.unwrap()` / `.expect()` / `panic!()` / `todo!()`（以腳本掃描 `#[cfg(test)]` 之前的所有程式碼確認）。
  - **紅線 3**：雲端回應本體硬上限（Edge 64 KiB、MalwareBazaar 1 MiB、VirusTotal 4 MiB，先驗 `Content-Length` 再以 `Read::take` 串流截斷）；Worker 拒絕 >16 KiB Body（宣告長度與實際串流位元組雙重把關）、>50 筆雜湊；LRU 容量上限 10,000；Worker 限流表上限 10,000 個用戶端。
  - **紅線 4**：`offline_mode == true` 時 `query` / `query_str` / `query_batch` 第一行即短路回傳 `OfflineSkipped`（測試以 Mock Server 驗證 TCP 連線數＝**0**）；查詢參數只能由 `Sha256Hex`（`^[0-9a-f]{64}$`）與 `CloudFileType`（`pe` / `script`）組成；固定匿名 User-Agent、停用重新導向、無 Cookie；BYOK 金鑰只送往各自的提供者。
  - **紅線 5**：零活體樣本、零 EICAR 明文；「惡意」樣本皆為合成 `MZ` 位元組或亂數 PE32+ 外殼，僅由本機 Mock Server 或啟發式標記；所有網路測試僅連線 `127.0.0.1` 回環位址，不接觸任何真實外部服務。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案

| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 新增 workspace 依賴 `s8guard-cloud` |
| `crates/s8guard-types/Cargo.toml` | 修改 | 新增 `zeroize`（BYOK 金鑰清除；見第 3 節偏離說明） |
| `crates/s8guard-types/src/secret.rs` | **新增** | `ApiKey`：`Zeroizing<String>`、`Debug` 永遠輸出 `ApiKey(<redacted>)`、僅允許 1～256 位元組可列印非空白 ASCII（杜絕 `\r\n` Header Injection）、錯誤訊息不回顯金鑰；`REDACTED_API_KEY_MARKER`；3 項單元測試 |
| `crates/s8guard-types/src/config.rs` | 修改 | `AppConfig` 新增 `#[serde(default)] cloud_query_scripts: bool`（預設 `false`）與 `#[serde(default)] cloud_byok: CloudByokConfig`；`CloudByokConfig` 兩把金鑰皆 `#[serde(default, skip_serializing_if = "Option::is_none")]`，空字串視為「未設定」；新增 `redacted_for_ipc()` / `restore_redacted_secrets()` |
| `crates/s8guard-types/src/lib.rs` | 修改 | 匯出新型別；新增舊版 `config.json` 相容測試與金鑰遮罩／還原／注入拒絕測試 |
| `crates/s8guard-cloud/Cargo.toml` | 修改 | 依賴 `s8guard-types`、`reqwest`（`blocking` + `rustls-tls`，無 OpenSSL）、`serde`、`serde_json`、`thiserror`、`tracing`；`test-util` feature 僅供測試使用 |
| `crates/s8guard-cloud/src/lib.rs` | 改寫 | 模組匯出與紅線 4 保證說明 |
| `crates/s8guard-cloud/src/hash.rs` | **新增** | `Sha256Hex`（嚴格小寫 64-hex，錯誤不回顯輸入）、`CloudFileType`、`classify_for_cloud()` 檔案類型過濾（文字／圖片／音訊／影片副檔名永不查詢，腳本需明確開啟） |
| `crates/s8guard-cloud/src/client.rs` | **新增** | `CloudReputationClient`：離線硬閘門（每個入口第一行＋送出前第二道閘門）、LRU 快取、In-flight 去重（`Condvar`）、單次查詢 1500 ms 總預算橫跨所有提供者、每提供者斷路器、VirusTotal 本機配額、熱套用設定 `apply_config()`、嚴格端點驗證 |
| `crates/s8guard-cloud/src/cache.rs` | **新增** | 泛型 `LruTtlCache`（`HashMap` + `BTreeMap` 時序，O(log n)，零 `unsafe`） |
| `crates/s8guard-cloud/src/providers.rs` | **新增** | Edge / MalwareBazaar / VirusTotal 請求本體建構與防禦式回應解析、威脅名稱淨化（移除控制字元、128 字上限） |
| `crates/s8guard-cloud/src/verdict.rs` | **新增** | `CloudVerdict`（`OfflineSkipped` / `Unknown` / `Whitelisted` / `Malicious` / `Suspicious` / `Unavailable`）、`UnavailableReason`、`CloudProvider` |
| `crates/s8guard-cloud/src/error.rs` | **新增** | `CloudError`（`thiserror`）與 `From<CloudError> for S8Error` |
| `crates/s8guard-cloud/src/testing.rs` | **新增** | `MockHttpServer`（僅 `cfg(test)` 或 `feature = "test-util"`）：記錄 TCP 連線數、請求、Header 與 Body，可模擬延遲與永不回應 |
| `crates/s8guard-cloud/tests/cloud_client_tests.rs` | **新增** | 9 項驗收整合測試（見第 2 節） |
| `crates/s8guard-core/Cargo.toml` | 修改 | 引入 `s8guard-cloud`（dev：`test-util`、`serde_json`） |
| `crates/s8guard-core/src/cloud.rs` | **新增** | `impl CloudReputationProvider for CloudReputationClient`、`cloud_verdict_to_scan_verdict()` |
| `crates/s8guard-core/src/scanner.rs` | 修改 | Stage 3.4 改用 `classify_for_cloud()` 並排除 `TrustedOsVendor` 與 `TrustedThirdParty`；PE 啟發式 `Malicious` 延後到 3.4 之後回傳，讓雲端 Kill-Switch 能救援誤報；新增 `ScanEngine::set_cloud_provider`、`EngineSnapshot::cloud_provider` |
| `crates/s8guard-core/src/lib.rs` | 修改 | 匯出 `cloud` 模組 |
| `crates/s8guard-core/tests/cloud_reputation_tests.rs` | **新增** | 5 項 `ScanEngine` × 真實客戶端 × Mock Edge 整合測試 |
| `crates/s8guard-daemon/Cargo.toml` | 修改 | 引入 `s8guard-cloud` |
| `crates/s8guard-daemon/src/state.rs` | 修改 | `DaemonOptions.cloud_options`；初始化建立並掛載客戶端；`UpdateConfig` 先還原遮罩金鑰、再做雲端端點嚴格驗證，並在切換引擎設定**之前**同步客戶端（切到離線立即生效）；線上／離線簽章熱重載後 `ensure_cloud_provider_attached()`；`GetConfig` 回傳 `redacted_for_ipc()`；BYOK 金鑰與腳本查詢開關的稽核日誌（只記錄「已設定／已清除」） |
| `crates/s8guard-daemon/tests/cloud_integration_tests.rs` | **新增** | 1 項真實 Named Pipe IPC 端到端測試 |
| `cloud-worker/package.json`、`tsconfig.json`、`wrangler.toml` | **新增** | 零執行期依賴；`npm run check`（`tsc --noEmit`，strict + `exactOptionalPropertyTypes`）、`npm test`（Node 24 原生 TS `node --test`）；KV 綁定與 `ROUTE_PREFIX="/guard"` |
| `cloud-worker/src/index.ts` | **新增** | Worker 入口，依環境綁定組裝儲存層、限流器與管理員密鑰 |
| `cloud-worker/src/app.ts` | **新增** | 路由、方法、`Content-Type` 檢查、限流標頭、批次查詢（先 Kill-Switch 再 IOC）、管理端點、儲存層故障回 503 |
| `cloud-worker/src/validation.ts` | **新增** | 16 KiB 串流上限讀取、50 筆上限、`^[0-9a-f]{64}$`、**拒絕任何未知欄位**（伺服端 Zero-PII 防線） |
| `cloud-worker/src/auth.ts` | **新增** | `constantTimeEqual()`（雙方先 SHA-256 成等長 32 位元組，Workers 上用 `crypto.subtle.timingSafeEqual`，其他環境用 XOR 累加）；`authorizeAdmin()` 失敗即關閉 |
| `cloud-worker/src/store.ts` | **新增** | `ReputationStore` 介面、`MemoryStore`、`KvStore`（`cacheTtl: 60`）、IOC 正規化 |
| `cloud-worker/src/rateLimit.ts` | **新增** | 每個 isolate 的固定視窗限流器 |
| `cloud-worker/src/types.ts` | **新增** | `Env`、`KvNamespaceLike` 等型別（不依賴 `@cloudflare/workers-types`） |
| `cloud-worker/test/*.test.ts` | **新增** | `reputation.test.ts`（14 項）、`admin.test.ts`（9 項），共用 `helpers.ts` |

### 核心設計決策

1. **Zero-PII 由型別保證**：所有對外請求本體只能由 `Sha256Hex` 與 `CloudFileType` 序列化而成（`build_edge_batch_body` 的輸入型別即是 `&[(Sha256Hex, CloudFileType)]`）。字串入口 `query_str()` 的順序為：**離線閘門 → 格式驗證 → 查詢**，任何非小寫 64-hex（含 `C:\Users\secret.exe`、大寫、64 字元路徑）在建立任何 Socket 之前就被拒絕。
2. **一次查詢一個 1500 ms 總預算**：Edge → MalwareBazaar → VirusTotal 共用同一個截止時間，每個請求只拿剩餘預算（保留 100 ms 安全餘裕，延遲建立 HTTP 客戶端的成本也算入預算），因此即使三個提供者都卡住，單一檔案最多也只增加約 1.5 秒。
3. **斷路器（預設 30 s）**：逾時、DNS／連線失敗、5xx、429、401/403 都會讓該提供者冷卻，冷卻期間直接回傳 `Unavailable(CircuitOpen)`，不送任何封包。斷網時，一次全碟掃描只會付出**一次**逾時成本，而不是每個檔案各一次。
4. **快取策略**：`Unknown` / `Whitelisted` 存 6 小時；`Malicious` / `Suspicious` 只存 5 分鐘，讓 Kill-Switch 誤報修正能在 5 分鐘內抵達已快取的用戶端；`Unavailable` 與 `OfflineSkipped` 永不快取。端點或金鑰變更時清空快取並重置斷路器。
5. **In-flight 去重**：多個掃描執行緒同時遇到同一個新雜湊時只發一次請求，其餘等待結果（最多預算＋250 ms）。`FlightGuard` 以 RAII 確保例外路徑也會喚醒等待者並移除登記。
6. **Kill-Switch 優先權**：Edge 回傳 `whitelisted` 時直接結束提供者鏈，不再詢問 BYOK；Worker 端也是先查 `killswitch_whitelist`，命中的雜湊不再查 `malicious_iocs`。
7. **daemon 同步順序**：`UpdateConfig` 依序為「驗證 → 還原遮罩金鑰 → 雲端端點嚴格驗證 → 寫入磁碟 → `cloud.apply_config()` → `scan_engine.update_config()`」，所以切換到離線時，客戶端會先被關閉，再切換引擎快照；Stage 3.4 也會再次檢查快照設定（雙重閘門）。

---

## 2. 自檢與測試結果

| 檢查項目 | 結果 |
|---|---|
| `cargo fmt --all -- --check` | ✅ 通過（exit 0） |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ 通過，0 warning |
| `cargo test --workspace` | ✅ **233 passed / 0 failed / 0 ignored** |
| `cargo check --manifest-path ui/src-tauri/Cargo.toml` | ✅ 通過 |
| `cloud-worker`：`npm run check`（`tsc --noEmit`） | ✅ 0 error |
| `cloud-worker`：`npm test` | ✅ **23 passed / 0 failed**（7 個 suite） |
| 時序測試壓力重跑（`cloud_client_tests` + `cloud_reputation_tests` 連續 6 次） | ✅ 0/6 失敗 |

### FC-11 新增測試對照驗收標準

| 驗收標準 | 測試 |
|---|---|
| AC-1 離線硬短路，Mock Server 收到請求數＝0 | `offline_mode_hard_short_circuit_sends_zero_packets`：10 次 `query` + 無效輸入 `query_str` + 3 筆批次，Edge 與 BYOK Mock 的 **TCP 連線數＝0**；線上→離線熱切換後再查 10 次，連線數維持不變。核心層：`offline_mode_scans_send_zero_packets_and_lru_caches_repeat_scans`；daemon IPC 層：`daemon_cloud_reputation_e2e_redaction_and_offline_toggle` |
| AC-2 LRU 快取：同一雜湊查兩次只送 1 次 | `lru_cache_and_inflight_dedup_send_one_request_per_hash`（循序＋8 執行緒並行同時查同一雜湊皆只 1 次）；核心層「同一 DLL 掃描 100 次只送 1 次請求」 |
| AC-2 斷網 1.5 秒內優雅降級 | `closed_server_degrades_gracefully_within_budget`（≤1500 ms，之後 20 次查詢 <200 ms 且不發包）；`hanging_server_times_out_at_1500ms`；`server_error_degrades_and_is_not_cached`；核心層 `unreachable_cloud_never_changes_or_stalls_local_verdict`（本機判定維持 `Clean`，後續 50 個未知 PE <1 s） |
| AC-3 非 64-hex 本機攔截 | `non_sha256_input_is_rejected_before_any_packet`（9 種惡意輸入含 `C:\Users\secret.exe`、大寫、剛好 64 字元的路徑；連線數＝0；錯誤不回顯輸入）＋ `hash.rs` 單元測試 |
| 傳輸內容隱私 | `wire_format_carries_only_hash_and_type_with_anonymous_headers`（Body 完全等於 `{"items":[{"sha256":…,"type":"script"}]}`；Header 白名單；UA＝固定字串；比對 `USERNAME` / `COMPUTERNAME` 等環境變數不外洩） |
| 批次查詢（上限 50） | `batch_query_dedups_respects_limit_and_mixed_statuses` |
| Kill-Switch 優先、BYOK 金鑰隔離 | `killswitch_whitelist_wins_and_byok_keys_stay_with_their_provider`（含 VirusTotal 本機配額用盡時不發包） |
| Stage 3.4 命中 `CloudReputation` | `stage_3_4_cloud_reputation_hit_returns_malicious_cloud_source` |
| Stage 3.4 命中 `WhitelistedCloudKillSwitch` | `stage_3_4_killswitch_whitelist_rescues_heuristic_false_positive`（同一合成 PE 離線時被啟發式判 `Malicious`，連網後被全球 Kill-Switch 救回） |
| 檔案類型過濾 | `file_type_filter_text_media_signed_and_optional_scripts`（txt/png/jpg/mp3/mp4 零查詢；腳本僅在開啟後查詢；`TrustedThirdParty` 已簽章 PE 零查詢） |
| `config.json` / FC-08 相容 | `legacy_config_json_without_fc11_cloud_fields_deserializes_cleanly`、`byok_keys_are_masked_redacted_and_restored` |
| Worker 路由／16 KiB／50 筆／Kill-Switch 優先／常數時間鑑權 | `cloud-worker/test/reputation.test.ts`、`admin.test.ts`（23 項） |

### 誠實揭露

- **略過的測試：無。** 全部 233 項 Rust 測試與 23 項 Worker 測試皆在本機實際執行，沒有 `#[ignore]` 或條件略過。
- **施工期間發生過一次失敗**：第一次完整 `cargo test --workspace` 時，`closed_server_degrades_gracefully_within_budget` 量到 **1.5014 s**（上限 1.5 s）而失敗。根本原因是第一次查詢時延遲建立 `reqwest` 客戶端的成本沒有算入預算。已修正（先建立客戶端、再計算剩餘預算，並把安全餘裕調為 100 ms），之後完整測試與 6 次壓力重跑皆通過。
- **Windows 環境注意**：在 Windows 上連線到已關閉的回環埠，系統會重送 SYN 約 2 秒才回報拒絕連線，因此「Mock Server 已關閉」的情境實際走的是 `Timeout`（約 1.4 s）路徑，而不是立即的 `Network` 錯誤；測試兩種原因皆接受。
- **未實際部署到 Cloudflare**：本機沒有安裝 `wrangler`，也沒有建立真實 KV 命名空間，所以 `wrangler dev` / `wrangler deploy` 未執行。Worker 只使用標準 Web API（`Request` / `Response` / `crypto.subtle` / `TextDecoder`），並以 Node 24 的相同 API 實作進行測試。
- `ui/` 前端原始碼未修改，因此沒有執行 `ui` 的 `npm run check`；只依指示執行了 `ui/src-tauri` 的 `cargo check`。

---

## 3. 額外強化與行為邊界說明

1. **Stage 3.3 行為調整（請架構師留意）**：過去 PE 啟發式判定 `Malicious` 會立刻回傳；現在改為先保留，等 Stage 3.4 結束後才回傳，讓雲端 Kill-Switch 能救援「僅啟發式」的誤報。**沒有雲端提供者或離線時，結果與 FC-04 完全相同**（既有 8 項 `scanner_pipeline_tests` 全數通過）。YARA 命中仍然立即回傳，不受雲端影響。
2. **以內容判定 PE，優先於副檔名**：開頭是 `MZ` 的檔案一律視為可執行檔查詢，即使改名為 `.jpg`。真正的圖片／文字／影音不會以 PE 標頭開頭，所以「純文字／圖片／影音不查雲端」的規則對真實媒體檔仍然成立，同時也避免惡意程式靠改副檔名逃過雲端查詢。
3. **「已通過系統簽章」包含 `TrustedThirdParty`**：除了 `TrustedOsVendor`（Stage 1 已短路），通過根憑證鏈驗證的第三方簽章也不查雲端；`Unsigned` 與 `InvalidOrRevoked` 才會查詢。
4. **IPC 金鑰遮罩**：`GetConfig` 回傳的是 `"__S8GUARD_REDACTED_API_KEY__"` 佔位字串，標準權限的 UI 程序永遠拿不到明文金鑰。`UpdateConfig` 若原樣送回佔位字串，代表「保留原金鑰」；送空字串代表「清除」。FC-08 UI 目前以 `{...config}` 展開後回傳，因此既有行為會自動保留金鑰（已由 daemon e2e 測試驗證）。
5. **BYOK 細節**：MalwareBazaar 使用 `Auth-Key` Header，`get_info` 回傳 `ok` 視為 `Malicious(High)`。VirusTotal 使用 `x-apikey` Header，≥5 個引擎判定為 `Malicious(High)`、≥25 個為 `Critical`、1～4 個為 `Suspicious`、404 為 `Unknown`；本機配額預設每分鐘 4 次（對應公開 API 免費額度），用完時直接回傳 `Unavailable(RateLimited)` 而不發包。金鑰 `HeaderValue` 標記為 sensitive。
6. **端點驗證比 `AppConfig::validate` 更嚴格**：使用 URL 解析而非字首比對，所以 `http://localhost.evil.example` 會被拒絕；同時拒絕 URL 內嵌帳密、查詢字串與片段。daemon 的 `UpdateConfig` 會套用這項驗證。
7. **飛行中切換離線**：若在請求進行中切換為離線，該次結果會改回 `OfflineSkipped` 且不寫入快取。
8. **Worker 伺服端防線**：批次請求只接受 `items[].sha256/type` 或 `sha256[]`，帶有任何其他欄位（例如 `path`、`hostname`）都回 400，且錯誤訊息不回顯用戶端資料；`ADMIN_TOKEN` 未設定或短於 32 字元時，管理端點回 503（失敗即關閉）；即使沒有 `Authorization` Header 也會執行一次常數時間比對；儲存層故障回 503，讓用戶端優雅降級。Worker 不記錄 Body、雜湊或 IP；限流用的用戶端 IP 只存在 isolate 記憶體中當前視窗內。
9. **與架構文件的偏離**：`ARCHITECTURE.md` §2 規定 L0 `s8guard-types` 只依賴 `serde` / `thiserror` / `chrono` / `uuid`。本卡依架構師指示「金鑰務必支援 `zeroize`」，在 `s8guard-types` 新增了 `zeroize`（無傳遞依賴的小型 crate）；由於 `#![forbid(unsafe_code)]` 下無法自行實作揮發性清除，這是唯一可行的做法。
10. **金鑰靜態儲存**：BYOK 金鑰以明文存在 daemon 的 `config.json`，受 FC-07 的受限 DACL 保護，但未另外以 DPAPI 加密。

---

## 4. 給架構師與下一張卡片的建議

1. **更新 `ARCHITECTURE.md`**：§2 L0 依賴清單加入 `zeroize`；§3 `AppConfig` 補上 `cloud_query_scripts` 與 `cloud_byok`；§5 Stage 3.3/3.4 補充「啟發式 `Malicious` 可被雲端 Kill-Switch 覆寫」。（依施工紀律，本卡未修改架構文件。）
2. **FC-08 UI 後續**：在 `ui/src/lib/types.ts` 補上選配欄位 `cloud_query_scripts?: boolean` 與 `cloud_byok?: { malwarebazaar_api_key?: string; virustotal_api_key?: string }`，並在設定頁提供輸入框。UI 必須遵守佔位字串語意：未修改就原樣送回，要清除就送 `""`，絕不可把佔位字串當作真實金鑰顯示。
3. **FC-12 雲端部署**：以 `wrangler kv namespace create` 建立 `KILLSWITCH_WHITELIST` / `MALICIOUS_IOCS`，並由簽章工廠以 `wrangler kv bulk put` 寫入 IOC（值為 `{"threat_name","severity"}`）；`ADMIN_TOKEN` 一律以 `wrangler secret put` 設定。目前限流是單一 isolate 的盡力而為機制；若要全球硬性限流，請加上 Cloudflare WAF 規則。
4. **免費額度容量規劃**：KV 免費方案每日 10 萬次讀取，而每個批次請求最多會讀 2×n 次（白名單＋IOC）。用戶端的 6 小時快取與「只查未簽章 PE」能大幅降低流量，但若用戶數成長，建議 Kill-Switch 改為單一 KV 鍵存放整份集合（每個請求只讀 1 次），或改用 D1 的 `WHERE sha256 IN (...)` 批次查詢。`ReputationStore` 介面已預留替換空間。
5. **`s8guard-cli` 尚未掛載雲端提供者**：CLI 掃描目前維持純本機；若要支援，可沿用 `CloudReputationClient::new(&config, Default::default())` 搭配 `with_cloud_provider`。
6. **可進一步最佳化**：目錄掃描可以先收集未知 PE 雜湊，再以 `query_batch`（每批 50 筆）預熱快取，減少往返次數；壓縮包內的成員目前不查雲端；YARA 命中目前不能被雲端 Kill-Switch 覆寫（離線時由 manifest 的 Stage 1 Kill-Switch 涵蓋）。
7. **金鑰靜態加密**：建議在後續卡片以 `s8guard-pal-win` 的 DPAPI（`CryptProtectData`，LocalMachine 範圍）加密 `config.json` 內的 BYOK 欄位。
