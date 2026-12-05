# FC-04：YARA-X 規則引擎、防壓縮炸彈解包器與四階段掃描漏斗管線 (`s8guard-core` Part 2)

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：`FC-02`, `FC-03`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-04-yarax-unpacker-pipeline.md 在 s8guard-core 整合 YARA-X 引擎、防 Zip Bomb 安全解包器與完整四階段掃描管線，通過所有安全與 EICAR 記憶體組裝測試後回報。`

---

## 1. 任務目標與範圍

完成 `crates/s8guard-core` 掃描引擎拼圖：
1. `yara_engine`：整合 VirusTotal 官方純 Rust **`yara-x`** 規則編譯與掃描器（並內建一組精選開源無誤報基礎規則集，涵蓋 EICAR 標準規則、常見惡意 PowerShell 混淆特徵、常見 Webshell 與勒索軟體勒索信特徵）。
2. `unpacker`：安全記憶體／受限串流壓縮檔解包器（支援 `.zip`，嚴格防禦 `42.zip` 壓縮炸彈與 Zip Slip 路徑穿越）。
3. `scanner`：串接 `ARCHITECTURE.md` 第 5 節定義之 **Stage 0 ～ Stage 3 四階段快速掃描漏斗**，支援單檔掃描、目錄遞迴多執行緒併發掃描（含取消權杖 `CancellationToken` / `AtomicBool` 與即時進度回呼）。

---

## 2. 詳細規格要求

### A. YARA-X 整合 (`s8guard-core::yara_engine`)
- 使用 `yara_x::Compiler` 將 `.yar` 規則原始碼編譯為不可變且執行緒安全的 `Arc<yara_x::Rules>`（注意：`Scanner` 為每次掃描執行緒輕量建立，共用同一份 `Rules`，效能極高且支援後續熱更新切換）。
- 規則 metadata 支援解析 `severity = "critical" | "high" | "medium"` 與 `threat_name`；設定單檔 YARA 掃描逾時上限（如 `5 秒`），防止極端規則卡住掃描佇列。
- 若規則檔案中有單一語法錯誤，提供逐檔隔離編譯容錯模式或清楚回報錯誤行號。

### B. 防壓縮炸彈安全解包器 (`s8guard-core::unpacker`)
- 透過檔案魔術位元組（`PK\x03\x04`）識別 ZIP 格式（即使駭客把 `.zip` 改名為 `.jpg` 或 `.docx` 也能看穿；但針對合法 Office 文件 `.docx`/`.xlsx`/`.pptx` 內部龐大 XML 結構注意設定合理單項上限不誤判為炸彈）。
- **四道硬性安全閥門**（讀取 `AppConfig`）：
  1. 巢狀壓縮深度 `current_depth <= config.max_archive_depth`（預設 5 層）。
  2. 單一項目與整包累計實際讀取位元組使用 `Read::take(limit + 1)` **串流硬截斷**（絕不信任 ZIP Header 偽造的 `uncompressed_size`！駭客可以把 10GB 炸彈在標頭謊報成 1KB！必須用 `take` 統計真實解出位元組！）。
  3. 當已解出資料 `> 10 MB` 且膨脹比 `(uncompressed_bytes / compressed_bytes) > 100` 時，立即中止並回傳 `ScanVerdict::Malicious` 或 `Error` 標示 `ArchiveBombDetected`。
  4. 內部項目名稱僅作為報告顯示（如 `archive.zip -> payload.exe`），**絕不將內部檔案依其檔名落地寫入磁碟**，直接在受限記憶體緩衝區遞迴送入掃描漏斗，從根源 100% 免疫 Zip Slip 路徑穿越與宿主機污染！

### C. 四階段掃描漏斗與目錄調度 (`s8guard-core::scanner`)
- 嚴格實作 `ARCHITECTURE.md` 第 5 節之 Stage 0 → Stage 1 → Stage 2 → Stage 3 短路邏輯。
- 使用 `Arc<RwLock<Arc<EngineSnapshot>>>`（或 `arc-swap`）持有當前生效之 `(SignatureHashStore, YaraEngine, AppConfig)`，讓未來 `FC-06` 更新病毒碼時可在 1 毫秒內無鎖切換，不中斷正在跑的全盤掃描！
- 目錄遞迴掃描使用 `walkdir`（設定 `follow_links(false)` 嚴禁追蹤符號連結造成無窮迴圈！），搭配受控 Worker Pool（預設執行緒數 `min(num_cpus / 2, 4)` 避免吃滿 100% CPU 導致使用者電腦卡頓）。

---

## 3. 資安紅線重點提醒（必讀！）

- 🔴 **EICAR 測試避坑鐵律（見 `AGENTS.md` 紅線 5）**：在撰寫測試時，**絕對禁止在 `.rs` 原始碼直接寫出完整連續的 `"X5O!P%@AP..."` 明文字串**，否則本機內建的 Windows Defender 會在編譯測試時直接把您的原始碼或測試 `.exe` 當成病毒刪掉！請務必將前後半段分開或以全陣列 XOR `0x55` 儲存，在測試函式內於 RAM 動態還原成 `Vec<u8>` 後餵給 `scan_bytes`（或寫入 zip 記憶體串流測試解包掃描）！

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **EICAR 記憶體與壓縮包內偵測測試**：動態組裝標準 68-byte EICAR 緩衝區，驗證直接掃描與「包在 2 層巢狀 ZIP 記憶體緩衝區內」皆精準命中 `Malicious`。
2. **反壓縮炸彈實測**：在測試中於記憶體動態壓縮一段 `20 MB` 全零位元組（ZIP 壓縮後僅約 `20 KB`，膨脹比 ~1000:1），驗證解包器透過 `Read::take` 與膨脹比檢查即時攔截，記憶體不暴衝！
3. **信任簽章快速放行測試**：搭配 `MockPlatform` 回傳 `TrustedOsVendor`，驗證直接短路回傳 `WhitelistedTrustedSigner`。
4. **可取消目錄掃描測試**：啟動多檔案目錄掃描並中途觸發 `cancel_flag`，驗證掃描乾淨中止無死鎖。
5. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
