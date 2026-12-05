# FC-03 施工交接報告 — 雙層雜湊引擎與 PE 靜態啟發式分析器 (`s8guard-core` Part 1)

- **功能卡片**：`FC-03`（`docs/cards/FC-03-hash-engine-and-pe-heuristics.md`）
- **實作範圍**：`crates/s8guard-core`（維持 `#![forbid(unsafe_code)]`）與根工作區依賴宣告 `Cargo.toml`
- **資安紅線稽核**：全數 `.rs` 檔第 1 行具 `// SPDX-License-Identifier: MPL-2.0`；生產原始碼（`crates/s8guard-core/src/**`）**零 `unsafe`、零 `.unwrap()`、零 `.expect()`、零 `panic!()`、零 `todo!()`、零直接越界切片**。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案
| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 於 `[workspace.dependencies]` 新增 `goblin`（`pe32`/`pe64`/`std`）、`rusqlite`（`bundled`）、`sha2` |
| `crates/s8guard-core/Cargo.toml` | 修改 | 宣告 `s8guard-types`、`s8guard-pal`、`goblin`、`rusqlite`、`sha2` 與測試依賴 `tempfile` |
| `crates/s8guard-core/src/lib.rs` | 修改 | 維持 `#![forbid(unsafe_code)]`，公開匯出 `hash_db` 與 `pe_heuristics` 模組與核心型別 |
| `crates/s8guard-core/src/hash_db/sha256.rs` | 新增 | `Sha256Digest`、固定 `64 KiB` 緩衝區串流計算器（`hash_reader` / `hash_reader_counted`，自動重試 `EINTR`）、`hash_bytes` 及嚴格 64 字元 Hex 編解碼 |
| `crates/s8guard-core/src/hash_db/bloom.rs` | 新增 | 純 Rust 零 `unsafe` Bloom Filter（專為 32-byte SHA-256 設計之 SplitMix64 混洗 + 增強雙雜湊 `h1 + i*h2 + i^2`）；100 萬筆於 `0.1%` 誤判率實測僅佔 `1,797,200 bytes`（`~1.71 MiB / ~1.8 MB`、`k = 10`） |
| `crates/s8guard-core/src/hash_db/mod.rs` | 新增 | `SignatureHashStore`（`Send + Sync`）：記憶體 `HashSet<[u8; 32]>` Kill-Switch 緊急白名單 + RAM Bloom Filter 第一層快篩 + SQLite `WITHOUT ROWID` (`malicious_hashes` / `killswitch_whitelist`) 第二層精確驗證、單一 Transaction 批次匯入（`import_malicious_hashes`）、原子全量替換（`replace_malicious_hashes`）、顯式/自動 Bloom 重建與 `sha256_hex\|threat_name\|severity` 解析器 |
| `crates/s8guard-core/src/pe_heuristics.rs` | 新增 | `is_pe_magic` O(1) `"MZ"` 檢查、`shannon_entropy`、`analyze_pe_bytes`（`goblin::pe::PE::parse` 安全解析、`.get(start..end)` 邊界防禦、區段高熵值 > 7.25、RWX 區段、知名加殼區段名、遠端注入/鍵盤側錄/憑證竊取與 LSASS 敏感 API 組合偵測、`SignatureTrust` 交叉加減分）與 `HeuristicSensitivity`（1~3 靈敏度門檻對應 `ScanVerdict`） |
| `crates/s8guard-core/tests/hash_db_tests.rs` | 新增 | 7 項整合測試：NIST SHA-256 測試向量與多分段串流、Hex 錯誤處理、100 萬筆 Bloom 記憶體預算、1,000 筆惡意 + 10,000 筆乾淨（零誤判且驗證 Bloom 攔截 >99% SQLite I/O）+ Kill-Switch 覆蓋、磁碟持久化與原子替換、增量擴容自動重建 Bloom、多執行緒並發讀取 |
| `crates/s8guard-core/tests/pe_heuristics_tests.rs` | 新增 | 9 項整合測試：非 PE O(1) 跳過、Shannon 熵值邊界、乾淨/單一 API 零誤報、RWX + 高熵值 + `InvalidOrRevoked` 觸發 Critical 告警、`TrustedThirdParty` 降權與 `TrustedOsVendor` 白名單短路、注入/側錄/憑證竊取與 UTF-16LE `lsass.exe` 組合評分、1~3 靈敏度門檻全邊界、8 組畸形/截斷/2GB 越界區段/非 UTF-8 區段名防崩潰測試、Windows 真實系統二進位（`notepad.exe`）零誤報驗證 |

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 強制自檢指令執行結果
所有指令於 Windows (`x86_64-pc-windows-gnu` + WinLibs MinGW-w64 GCC 16.2.0) 實機執行完畢：

1. `cargo fmt --all -- --check`：✅ **PASS（0 格式差異）**
2. `cargo clippy --workspace --all-targets -- -D warnings`：✅ **PASS（0 警告、0 錯誤）**
3. `cargo test --workspace`：✅ **74 / 74 通過（0 失敗、0 ignored）**
   - `s8guard-core`：**16 / 16 通過**（`hash_db_tests` 7 + `pe_heuristics_tests` 9）
   - `s8guard-pal`：**6 / 6 通過**
   - `s8guard-pal-win`：**47 / 47 通過**（單元 11 + `anti_junction` 12 + `authenticode` 6 + `file_operations` 14 + `process_control` 4）
   - `s8guard-types`：**5 / 5 通過**

### 誠實揭露之環境／略過項
- **`s8guard-core` 新增的 16 項測試中，0 項略過**；其中 `#[cfg(windows)]` 條件測試 `real_windows_system_binary_parses_cleanly_without_false_positive` 已於本機實際讀取 `C:\Windows\System32\notepad.exe` 並驗證通過（在非 Windows 平台僅因 `#[cfg(windows)]` 不編譯，不影響其餘 15 項跨平台測試）。
- **既有關聯 Crate 既有環境限制（非本卡片改動）**：`s8guard-pal` 與 `s8guard-pal-win` 之檔案 Symlink 建立測試仍受限於本機未開啟 Windows 開發人員模式（`os error 1314`），行為與 `FC-02` 報告記載完全一致。

---

## 3. 額外強化與行為邊界說明

1. **防 FileAlignment 零填充稀釋與防 `VirtualSize` 縮水繞過**：
   - 在 `pe_heuristics.rs` 計算區段 Shannon 熵值時，除針對完整安全切片 `slice` 計算外，當 `MIN_ENTROPY_SAMPLE_BYTES <= virtual_size < slice.len()` 時，亦對 `slice.get(..virtual_size)` 計算熵值並取 `max`。
   - 效果：合法加殼或惡意載荷若因 `FileAlignment`（512/4096 bytes）末尾補零不會被稀釋漏判；惡意作者即使將 `VirtualSize` 故意填小（如 16 bytes）也無法規避完整切片熵值檢測。
2. **Bloom Filter 零偽陰性自動擴容保護與 SQLite I/O 節流驗證**：
   - `SignatureHashStore` 採用 `conn -> bloom / killswitch` 單向無環鎖順序，讀取查詢（`lookup`）絕不同時持有兩把鎖，99.9% 乾淨檔案僅取 `RwLock` 讀取鎖即刻返回，完全不競爭 SQLite `Mutex` 亦不觸發磁碟查詢。
   - 當累積匯入筆數超過當前 Bloom Filter `target_capacity`（預設下限 `1,024`）時，`import_malicious_hashes` 會自動從 SQLite 權威資料表重建擴容後之 Bloom Filter，確保**絕對零偽陰性**且維持 `~0.1%` 誤判率。
   - 內建 `AtomicU64` 診斷計數器 `sqlite_lookup_count()`，於單元測試中直接量化驗證 20,000 次乾淨雜湊探測中 SQLite 實際查詢次數遠低於 1%。
3. **Kill-Switch 記憶體加速與 SQLite 雙層持久化**：
   - 除依規格維護記憶體 `HashSet<[u8; 32]>` 作為最高優先權白名單外，同步持久化於同庫 `killswitch_whitelist` 表並於 `open()` 時自動載入 RAM，使重啟守護服務後緊急防誤報白名單不致遺失。
4. **PE 評分與權重邊界說明**：
   - **畸形／截斷 `"MZ"` 檔案**：解析失敗時給予 `+20` 異常分數並標記 `malformed_pe = true`；單獨出現不會於任何靈敏度誤報一般碰巧以 `"MZ"` 開頭的檔案（低於等級 3 門檻 45），但一旦合併 `SignatureTrust::InvalidOrRevoked`（`+45`）即達 `65` 分觸發告警。
   - **越界區段標頭（如 2GB `SizeOfRawData` 配 4KB 檔案）**：以 `checked_add` + `.get(start..end)` 攔截，額外加計 `+15` 分並對實際檔案範圍內殘留位元組安全計算熵值。
   - **LSASS 字串掃描上限**：`contains_lsass_reference` 僅掃描前 `4 MiB`（同時偵測 ASCII 與 UTF-16LE `lsass.exe`），確保大檔靜態掃描之 CPU 時間有嚴格上界，且僅在無合法簽章搭配高熵值區段（`> 7.25`）時計分。
   - **`TrustedThirdParty` 折減**：除跳過無簽章限定之高熵值／加殼區段名／憑證竊取加分外，總分再扣減 `40` 分並鉗位至 `0..=100`，避免誤報具合法商業簽章之加殼軟體或遊戲防作弊模組。

---

## 4. 給架構師與下一張卡片（FC-04 / FC-06）的建議

1. **給 FC-04（掃描管線與 YARA-X / 安全解壓縮）**：
   - `SignatureHashStore` 已實作 `Send + Sync`，可直接以 `Arc<SignatureHashStore>` 置入 `EngineSnapshot` 供多執行緒掃描管線與 `ArcSwap` 原子熱切換使用。
   - Stage 1 可先呼叫 `hash_reader_counted` 取得 `Sha256Digest`，並呼叫 `store.is_killswitch_whitelisted(digest.as_bytes())` 於簽章驗證及深層分析前直接短路回傳 `ScanVerdict::WhitelistedCloudKillSwitch`；Stage 2 呼叫 `store.lookup(digest.as_bytes())` 即可完成 Bloom + SQLite 雙層秒判。
   - Stage 3 呼叫 `analyze_pe_bytes(&bytes, &sig_trust)` 後，可直接以 `report.to_verdict(config.heuristic_sensitivity)` 轉成 `s8guard_types::ScanVerdict`。
2. **給 FC-06（簽章更新器 `s8guard-updater`）**：
   - 已預先提供 `parse_hash_line`（相容 `ARCHITECTURE.md` 第 6 節之 `sha256_hex|threat_name|severity` 格式）、`replace_malicious_hashes`、`replace_killswitch_whitelist` 與 `rebuild_bloom_filter`，熱切換時可直接對暫存庫檔批次匯入並原子替換 `Arc<SignatureHashStore>`。
3. **本機 Windows GNU 工具鏈提示（環境備忘）**：
   - `rusqlite`（`bundled`）於 `x86_64-pc-windows-gnu` 編譯需使用 WinLibs MinGW-w64 `gcc`（已安裝於系統 User `PATH` 中）。若在未重啟繼承新環境變數的舊終端機執行 `cargo`，需確認 `PATH` 包含 `%USERPROFILE%\.cargo\bin` 與 WinLibs `mingw64\bin`。
