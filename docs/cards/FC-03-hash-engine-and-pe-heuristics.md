# FC-03：高速雙層雜湊引擎（Bloom Filter + SQLite）與 PE 靜態啟發式分析器 (`s8guard-core` Part 1)

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：`FC-01`（可與 `FC-02` 平行或接續開發）
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-03-hash-engine-and-pe-heuristics.md 實作 s8guard-core 的雜湊特徵庫、Kill-Switch 白名單庫與 PE 靜態啟發式分析模組及單元測試，全數通過後回報。`

---

## 1. 任務目標與範圍

在 `crates/s8guard-core`（維持 `#![forbid(unsafe_code)]`）實作兩大核心偵測元件：
1. `hash_db`：記憶體 **Bloom Filter** 快篩層 ＋ **SQLite (`rusqlite` bundled)** 惡意 SHA-256 資料庫與緊急白名單（Kill-Switch Whitelist）。
2. `pe_heuristics`：基於 `goblin` 的純 Rust 安全 Windows PE（`.exe`/`.dll`/`.sys`）解析與靜態啟發式風險評分引擎。

---

## 2. 詳細規格要求

### A. 雙層雜湊與緊急白名單引擎 (`s8guard-core::hash_db`)
1. **串流 SHA-256 計算器**：
   - 使用 `64 KB` 固定緩衝區串流讀取 `std::io::Read` 計算小寫十六進位 SHA-256 與 `[u8; 32]` 原始位元組，避免一次將數百 MB 大檔載入 RAM。
2. **雙層惡意雜湊查詢 (`SignatureHashStore`)**：
   - **第一層（RAM Bloom Filter）**：啟動或載入資料庫時，將所有惡意雜湊灌入記憶體空間極小的 Bloom Filter（100 萬筆雜湊在 0.1% 誤判率下僅佔約 `1.8 MB` RAM！）。查詢乾淨檔案時，99.9% 在記憶體內 `O(1)` 直接判定 `None`，**完全不觸發磁碟 SQLite I/O**。
   - **第二層（SQLite 精確查表）**：僅當 Bloom Filter 回傳可能命中時，查詢 SQLite `malicious_hashes(sha256 BLOB PRIMARY KEY, threat_name TEXT NOT NULL, severity INTEGER NOT NULL)` 取得精確威脅名稱與等級，消除 Bloom Filter 的 0.1% 偽陽性。
3. **緊急防誤報白名單 (`killswitch_whitelist`)**：
   - 支援記憶體 `HashSet<[u8; 32]>` 儲存雲端或更新包下發之白名單雜湊；一旦命中，優先權高於一切規則與啟發式判斷。
4. **批次匯入介面**：提供電晶體級快速的 SQLite Transaction 批次寫入與 Bloom 重建 API，供後續 `FC-06` 更新器使用。

### B. PE 靜態啟發式分析器 (`s8guard-core::pe_heuristics`)
1. **魔術位元組檢查**：先檢查前 2 bytes 是否為 `"MZ"`，非 PE 檔立即 `O(1)` 跳過；畸形或截斷的惡意 PE 檔由 `goblin::pe::PE::parse` 安全回傳解析異常分數，絕不可 `panic!`。
2. **啟發式特徵與權重評分（0 ～ 100 分）**：
   - **Shannon 熵值計算（區段加殼偵測）**：計算各區段（特別是 `.text` 或自訂怪異區段名如 `.upx0`, `.vmp0`）之位元組熵值（0.0 ～ 8.0）。若可執行區段熵值 `> 7.25` 且檔案無合法簽章，加權計分並記錄原因 `"High-entropy executable section (likely packed/encrypted)"`。
   - **危險區段權限（RWX）**：檢查同時具備 `IMAGE_SCN_MEM_WRITE` 與 `IMAGE_SCN_MEM_EXECUTE` 的區段（常見於 Shellcode 注入器與手工加殼），加權計分。
   - **可疑 Import API 組合偵測**（單一 API 不誤報，組合出現才高分！）：
     - 遠端程序注入組合：`VirtualAllocEx` + `WriteProcessMemory` + (`CreateRemoteThread` 或 `NtQueueApcThread` 或 `SetThreadContext`)
     - 鍵盤側錄／憑證竊取敏感組合：`SetWindowsHookExW` + `GetAsyncKeyState`，或存取 `lsass` / `CryptUnprotectData` 搭配無簽章高熵值特徵。
   - **數位簽章交叉加權**：接收來自 `PlatformSecurity` 的 `SignatureTrust`——若為 `InvalidOrRevoked`（偽造或被竄改的損毀簽章），大幅加分（`+45` 分）！若為 `TrustedThirdParty`，大幅扣減啟發式敏感度以避免誤報合法商業軟體（如合法加殼的遊戲防作弊程式）。
3. **靈敏度門檻對應（依 `AppConfig::heuristic_sensitivity` 1~3）**：
   - 等級 1（保守）：分數 `>= 85` 判 `Malicious`、`70..=84` 判 `Suspicious`。
   - 等級 2（預設平衡）：分數 `>= 75` 判 `Malicious`、`55..=74` 判 `Suspicious`。
   - 等級 3（積極獵殺）：分數 `>= 60` 判 `Malicious`、`45..=59` 判 `Suspicious`。

---

## 3. 資安紅線重點提醒

- `s8guard-core` 嚴格保持 `#![forbid(unsafe_code)]`。
- 處理畸形 PE 標頭（例如區段 `SizeOfRawData` 宣稱 2GB 但實際檔案只有 4KB）時，切片存取必須使用 `.get(start..end)` 安全邊界檢查，嚴禁直接 `slice[start..end]` 造成 Index Out of Bounds Panic！

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **Bloom + SQLite 測試**：寫入 1,000 筆模擬惡意 SHA-256，驗證命中回傳正確威脅名稱、10,000 筆隨機乾淨雜湊 100% 回傳 `None`（零誤判），且 Kill-Switch 白名單能成功覆蓋惡意判定。
2. **PE 啟發式與防崩潰模糊測試**：
   - 構造無害最小 PE 標頭（含 RWX 區段 + 隨機高熵值亂數 Payload + `InvalidOrRevoked` 狀態）驗證正確觸發高分告警與原因說明。
   - 餵入截斷損毀的 `"MZ\x00\xFF..."` 畸形位元組陣列（至少 5 組邊界案例），驗證 100% 安全處理零 Panic。
3. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
