# FC-04 施工交接報告 — YARA-X 規則引擎、防壓縮炸彈解包器與四階段掃描漏斗管線 (`s8guard-core` Part 2)

- **功能卡片**：`FC-04`（`docs/cards/FC-04-yarax-unpacker-pipeline.md`）
- **實作範圍**：`crates/s8guard-core`（維持 `#![forbid(unsafe_code)]`）與根工作區依賴宣告 `Cargo.toml`
- **資安紅線稽核**：
  - 全數新增與修改之 `.rs` 檔第 1 行皆含 `// SPDX-License-Identifier: MPL-2.0`。
  - 生產原始碼（`crates/s8guard-core/src/**`）**零 `unsafe`、零 `.unwrap()`、零 `.expect()`、零 `panic!()`、零 `todo!()`**。
  - **紅線 5（EICAR 防誤殺）**：內建 EICAR YARA 規則採兩段 Hex 位元組（`$part1 at 0` 與 `$part2 at 27`）定義；測試檔內則採全陣列 XOR `0x55` 儲存並於執行期在 RAM 動態還原與驗算官方 SHA-256（`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`），原始碼與編譯產物完全不含連續明文 EICAR 字串。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案
| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 於 `[workspace.dependencies]` 新增 `yara-x = "1"`（解析為 `1.25.0`）、`zip = { version = "9", default-features = false, features = ["deflate-flate2-zlib-rs", "deflate64"] }`（純 Rust `zlib-rs` / `deflate64`，零額外 C 函式庫風險）、`walkdir = "2"` |
| `crates/s8guard-core/Cargo.toml` | 修改 | 引入 `chrono`、`uuid`、`walkdir`、`yara-x`、`zip` |
| `crates/s8guard-core/src/lib.rs` | 修改 | 維持 `#![forbid(unsafe_code)]`，公開匯出 `yara_engine`、`unpacker`、`scanner` 與相關契約型別 |
| `crates/s8guard-core/src/yara_engine.rs` | 新增 | `YaraEngine`（`Arc<yara_x::Rules>` 執行緒安全共用、每次掃描輕量建立 `Scanner` 並啟用 `fast_scan(true)` 與預設 `5 秒` 逾時上限）；`Compiler::enable_includes(false)` 停用檔案引入；支援嚴格編譯（`from_sources_strict`）與逐檔容錯隔離編譯（`from_sources_isolated`，含 `origin` 與行號提取）；解析 `severity` / `threat_name` / `description` metadata 並依嚴重度排序；內建零誤報基礎規則集（EICAR、混淆 PowerShell 下載器與 AMSI Bypass、PHP/ASPX Webshell、通用勒索信） |
| `crates/s8guard-core/src/unpacker.rs` | 新增 | `is_zip_magic`（`PK\x03\x04` 魔術位元組識別，免疫副檔名偽裝）；`inspect_zip_bytes` 純記憶體遞迴解包器（零落地寫盤、顯示麵包屑 `outer.zip -> inner.zip -> payload.exe`）；實作四道硬閥門：巢狀深度上限 `<= 5`、基於 `Read::take(limit + 1)` 之真實串流位元組硬截斷（不信任 ZIP 標頭 `uncompressed_size`）、單項與整包雙重膨脹比監控（解出 `> 10 MiB` 且膨脹比 `> 100:1` 立即回傳 `S8Error::ArchiveBombDetected`）、項目數上限（`10,000`）；並具 `validate_entry_name` 主動阻擋 `..`、絕對路徑、磁碟機代號與 NUL 位元組，同時辨識合法 OOXML（`.docx`/`.xlsx`/`.pptx`）結構避免誤判 |
| `crates/s8guard-core/src/scanner.rs` | 新增 | `EngineSnapshot` + `Arc<RwLock<Arc<EngineSnapshot>>>` 零停機原子熱切換（`swap_snapshot` / `update_config` / `update_signatures`）；`ScanEngine` 完整實作 **Stage 0 → Stage 1 → Stage 2 → Stage 3** 四階段漏斗（`scan_file` / `scan_bytes`），包含 Stage 0 將 `S8Error::FileLocked` 與系統鎖定 I/O 錯誤對應至 `ScanVerdict::SkippedLocked`、Stage 1 單次串流讀取兼算 SHA-256 與 `TrustedOsVendor` 快速白名單短路、Stage 2 Bloom + SQLite 秒判、Stage 3 解包 + YARA-X + PE 啟發式 + 選配 `CloudReputationProvider`（`offline_mode == true` 硬短路）；`scan_paths` / `scan_directory` 採用 `WalkDir::follow_links(false)` + 額外 `filter_entry` Reparse Point 目錄防禦、受控執行緒池 `min(num_cpus / 2, 4)`、`AtomicBool` 無死鎖取消機制與即時進度回呼 |
| `crates/s8guard-core/tests/yara_engine_tests.rs` | 新增 | 6 項整合測試：RAM 動態組裝 EICAR 命中與 SHA-256 校驗、PowerShell/Webshell/勒索信命中與正常腳本零誤報、多規則嚴重度排序與預設 metadata 回退、逐檔隔離編譯與錯誤行號提取、`include` 指令攔截與零逾時拒絕、8 執行緒並發共享編譯規則壓測 |
| `crates/s8guard-core/tests/unpacker_tests.rs` | 新增 | 7 項整合測試：魔術位元組識別、2 層巢狀 ZIP 純記憶體麵包屑解包、20 MiB 全零壓縮炸彈（壓縮後 `< 64 KiB`、膨脹比 `~1000:1`）即時串流攔截、`Read::take` 硬截斷、6 層巢狀超深攔截、Zip Slip 路徑穿越／絕對路徑／磁碟代號攔截、合法 OOXML `.docx` 結構零誤報通過 |
| `crates/s8guard-core/tests/scanner_pipeline_tests.rs` | 新增 | 8 項整合測試：EICAR 直接記憶體掃描與 2 層巢狀 ZIP 漏斗命中、壓縮炸彈經完整管線回傳 `ArchiveBombDetected`、`MockPlatform` `TrustedOsVendor` Stage 1 短路放行、Stage 0 `FileLocked -> SkippedLocked` / `ReparsePoint` / 空檔 / 超大檔全覆蓋、Kill-Switch 覆寫與 Stage 2 精確雜湊、`offline_mode` 硬阻斷雲端查詢與線上僅傳 64-hex + `"pe"`、零停機規則熱切換不影響既有快照、120 檔多執行緒目錄掃描中途取消無死鎖驗證 |

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 強制自檢指令執行結果
於本機 Windows（`rustc 1.100.1` / `stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64 GCC 16.2.0）實機執行通過：

1. `cargo fmt --all -- --check`：✅ **PASS（0 格式差異）**
2. `cargo clippy --workspace --all-targets -- -D warnings`：✅ **PASS（0 警告、0 錯誤）**
3. `cargo test --workspace`：✅ **95 / 95 通過（0 失敗、0 ignored）**
   - `s8guard-core`：**37 / 37 通過**（既有 `hash_db_tests` 7 + `pe_heuristics_tests` 9；本次新增 `yara_engine_tests` 6 + `unpacker_tests` 7 + `scanner_pipeline_tests` 8）
   - `s8guard-pal`：**6 / 6 通過**
   - `s8guard-pal-win`：**47 / 47 通過**（單元 11 + `anti_junction` 12 + `authenticode` 6 + `file_operations` 14 + `process_control` 4）
   - `s8guard-types`：**5 / 5 通過**

### 誠實揭露之環境／略過項
- **`s8guard-core` 全數 37 項測試中，0 項略過**；全數於本機 Windows GNU 工具鏈完成編譯、連結與實機執行，且無觸發宿主機 Windows Defender 誤報或隔離。
- **工具鏈相容性說明**：
  - `yara-x` `1.25.0` 以預設 features（含 `wasmtime` Cranelift runtime 與預設模組）在 `x86_64-pc-windows-gnu` 上直接編譯與連結通過，無需額外 C 工具鏈設定。
  - `zip` `9.9.0` 刻意停用預設 `bzip2`/`zstd` C 依賴，改採 `default-features = false, features = ["deflate-flate2-zlib-rs", "deflate64"]`（純 Rust 解壓縮實作），確保在 MinGW-w64 環境零原生庫編譯風險。
- **既有其他 Crate 之本機環境限制（非本卡片改動）**：`s8guard-pal` 與 `s8guard-pal-win` 的檔案 Symlink 建立測試受限於本機未開啟 Windows 開發人員模式（`os error 1314`），行為與 `FC-02` / `FC-03` 報告記載完全一致。

---

## 3. 額外強化與行為邊界說明

1. **抗標頭偽造與 42.zip 雙重膨脹比防禦**：
   - `unpacker.rs` 絕不以 ZIP 標頭宣告的 `entry.size()` 預分配 `Vec`（上限固定為 `64 KiB` 起跳），並以 `entry.compressed_size().min(archive_bytes.len() as u64).max(1)` 作為分母，防止惡意檔案在中央目錄偽造超大 `compressed_size` 來規避膨脹比檢查。
   - 除了單一項目膨脹比檢查，亦在 `ArchiveState` 追蹤整個最外層壓縮包原始大小與跨層累計解出總量，同步防禦「多檔各小於 10 MB 但總量暴增」的扁平型 `42.zip` 變種炸彈。
2. **Stage 0/1 單次 I/O 串流與防 TOCTOU 檔案膨脹**：
   - `read_and_hash_bounded` 透過單一 `file.take(max_file_bytes + 1)` 迴圈同時更新 `Sha256` 與填裝記憶體緩衝區，避免重複讀取磁碟；若掃描期間檔案被外部程序動態拉大超過 `max_file_size_mb`，立即中止讀取並回傳 `ScanVerdict::SkippedTooLarge`。
3. **目錄遍歷雙層防 Junction / Reparse Point 逃逸**：
   - `scan_paths` 除了設定 `WalkDir::follow_links(false)` 並於根路徑與單檔階段執行 `pal.is_reparse_or_symlink` 外，亦在 `WalkDir::into_iter().filter_entry(...)` 中針對所有子目錄檢查 `pal.is_reparse_or_symlink`，確保絕對不遞迴進入任何 Windows NTFS Junction / Mount Point，並將其計入 `skipped_files`。
4. **無死鎖取消設計與 YARA 安全加固**：
   - 生產者採用 `try_send` 搭配 `cancel_flag` 輪詢，且主執行緒在啟動 Worker 後立即 `drop(shared_rx)`，確保無論在哪個時序點觸發取消皆不會在有界 Channel 發生死鎖。
   - `YaraEngine` 強制關閉 `Compiler::enable_includes(false)`，防止外部或更新規則包利用 `include` 窺探宿主機檔案；遇到壓縮炸彈時，管線回傳 `ScanVerdict::Malicious`（`threat_name` 含 `ArchiveBombDetected`、`severity: High`、`DetectionSource::Heuristic { score: 95, .. }`），便於 UI/守護服務以威脅告警呈現。
5. **行為邊界備註**：
   - 加密／受密碼保護或不支援壓縮演算法的 ZIP 內部項目會優雅略過（不導致整體掃描崩潰），其餘未加密項目與壓縮檔本體仍會完成 YARA-X 掃描。
   - 內建規則集刻意保持精準多指標條件（Zero-FP 優先），未啟用高誤報泛用規則；後續將由 `FC-06` 更新器熱載入完整簽章規則包擴充覆蓋率。

---

## 4. 給架構師與下一張卡片的建議

1. **給 FC-05（ChaCha20-Poly1305 加密隔離區 `s8guard-core::quarantine`）**：
   - `s8guard-core` 已將所有掃描子模組整併就緒並維持 `#![forbid(unsafe_code)]`，`FC-05` 可直接於 `crates/s8guard-core/src/quarantine.rs` 新增隔離區引擎，並重用既有 `hash_bytes`（`Sha256Digest`）與 `PlatformSecurity::safe_extract_and_delete` / `safe_restore_file`。
2. **給 FC-06（簽章更新器 `s8guard-updater`）**：
   - `ScanEngine::update_signatures(Arc<SignatureHashStore>, Arc<YaraEngine>)` 與 `YaraEngine::from_sources_isolated` 已為熱更新預留完整介面；下載並驗證 Ed25519 簽章與防降級後，在背景重建 `SignatureHashStore` 與預編譯 `YaraEngine`，再呼叫單一方法即可毫秒級無鎖切換。
3. **給 FC-11（雲端信譽查詢 `s8guard-cloud`）**：
   - `scanner.rs` 已預先定義 `CloudReputationProvider` Trait（僅接收 64 字元十六進位 SHA-256 與檔案類型代碼 `"pe"`），且於 `ScanEngine` 內層在 `config.offline_mode == true` 時已提前硬短路；`FC-11` 實作 `s8guard-cloud` 客戶端並於 `s8guard-daemon`（`FC-07`）注入即可無縫啟用 Stage 3 雲端查詢，同時維持雙重離線保護。
