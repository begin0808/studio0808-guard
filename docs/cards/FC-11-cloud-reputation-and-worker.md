# FC-11：雲端 SHA-256 信譽客戶端 (`s8guard-cloud` 含離線短路保護) 與 Cloudflare Workers 零成本 API (`cloud-worker/`)

- **🎯 建議指派模型**：`Claude Opus 5.5` ⭐
- **前置依賴**：`FC-07`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-11-cloud-reputation-and-worker.md 實作 crates/s8guard-cloud（含 LRU 快取、批次查詢、離線硬短路與選配 BYOK VirusTotal/MalwareBazaar 支援）及 cloud-worker/ Cloudflare Workers 零成本信譽與 Kill-Switch API，通過測試後回報。`

---

## 1. 任務目標與範圍

落實 `B1` 架構決策（本機微引擎 ＋ 零成本邊緣雲端協同 ＋ 一鍵純離線切換）：
1. 實作 `crates/s8guard-cloud`（`#![forbid(unsafe_code)]`）並接入 `s8guard-core` 掃描漏斗末端與 `s8guard-daemon`。
2. 實作 `cloud-worker/`（TypeScript Cloudflare Worker + D1/KV 結構與本地模擬測試），讓專案擁有完全自主、免費額度即可支撐上萬用戶的雲端雜湊信譽查詢與 **5 分鐘全球防誤報緊急止血（Kill-Switch）服務**！

---

## 2. 詳細規格要求

### A. 本機雲端信譽客戶端 (`crates/s8guard-cloud`)
1. **絕對隱私與 `offline_mode` 硬性閘門（最高紅線）**：
   - 發起任何查詢前，第一行強制檢查 `if config.offline_mode { return Ok(CloudVerdict::OfflineSkipped); }`。
   - **格式白名單校驗**：送出的查詢參數強制驗證為嚴格的 **64 字元小寫十六進位 SHA-256 字串**（`^[0-9a-f]{64}$`），從型別與驗證層徹底杜絕誤傳檔案路徑或檔案內容的可能性！
2. **極致省流量與低延遲設計**：
   - **僅查詢未知可執行／腳本檔**：純文字檔 `.txt`、圖片 `.png`/`.jpg`、影音檔或已通過系統簽章驗證之檔案，**一律不查雲端**。
   - **記憶體 LRU 快取（預設 10,000 筆，TTL 6 小時）**：同一個未知 DLL 被掃描 100 次只會查 1 次雲端，瞬間降低 99% API 呼叫量！
   - **超短逾時與優雅降級（Graceful Degradation）**：雲端查詢逾時設為 `1500 ms`；若斷網、DNS 失敗或伺服器維護，靜默降級採用本機引擎結果，**絕不拖慢掃描速度或跳出煩人的網路錯誤視窗**。
3. **進階玩家自備金鑰擴充（BYOK Optional Providers）**：
   - 除了預設查詢 Studio0808 官方邊緣 Worker API 外，支援使用者在設定中選填個人免費的 **abuse.ch MalwareBazaar API** 或 **VirusTotal v3 Hash Lookup API Key**（金鑰僅存本機，絕不外傳至第三方）。

### B. 零成本邊緣雲端伺服器 (`cloud-worker/`)
- 使用標準 Cloudflare Workers (TypeScript) 架構建立：
  1. `POST /v1/reputation/batch`：接收最多 50 筆 `sha256` 陣列，查詢 KV / D1：
     - 先查 `killswitch_whitelist`（若命中回傳 `status: "whitelisted"` —— 全球誤報 5 分鐘熱修補生效！）。
     - 再查 `malicious_iocs`（回傳 `status: "malicious", threat_name, severity` 或 `"unknown"`）。
  2. `POST /v1/admin/killswitch`（受管理員 Bearer Token + 時間常數比對保護）：供維護者緊急新增防誤報白名單 SHA-256。
  3. 內建基本 Rate Limiting 標頭與輸入格式嚴格檢查（拒絕超過 16KB Body）。

---

## 3. 資安紅線重點提醒

- `s8guard-cloud` 嚴禁記錄或傳送本機使用者名稱、機器碼（HWID）或檔案名稱，做到 **Zero-PII（零個人識別資訊）** 開源隱私典範。
- Worker 管理端點比較 API Token 時必須使用常數時間比對（Constant-time comparison / WebCrypto `timingSafeEqual`）防時序攻擊。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **離線硬短路測試**：啟動本地 Mock HTTP Server（記錄收到的請求數），當 `offline_mode = true` 時執行 10 次查詢，驗證 Mock Server 收到請求數嚴格等於 **`0`**！
2. **LRU 快取與斷網優雅降級測試**：當 `offline_mode = false` 時查詢同一 SHA-256 兩次僅發出 1 次 HTTP 請求；關閉 Mock Server 後查詢能於 1.5 秒內安全回傳 `Unavailable/Unknown` 不報錯卡死。
3. **隱私輸入校驗測試**：傳入非 64 字元 Hex 字串（如 `"C:\\Users\\secret.exe"`）給查詢介面，驗證在發送網路封包前即被本地驗證器攔截拒絕。
4. `cloud-worker/` 通過 TypeScript 型別檢查與單元測試；Workspace `cargo clippy --workspace --all-targets -- -D warnings` 與 `cargo test --workspace` 全數通過。
