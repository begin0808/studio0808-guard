# FC-05 施工交接報告 — ChaCha20-Poly1305 加密隔離保險箱與防提權安全還原 (`s8guard-core::quarantine`)

- **功能卡片**：`FC-05`（`docs/cards/FC-05-encrypted-quarantine.md`）
- **實作範圍**：`crates/s8guard-core`（維持 `#![forbid(unsafe_code)]`）與工作區依賴宣告 `Cargo.toml`
- **資安紅線稽核**：
  - 全數新增與修改之 `.rs` 檔第 1 行皆含 `// SPDX-License-Identifier: MPL-2.0`。
  - 生產原始碼（`crates/s8guard-core/src/quarantine.rs`）**零 `unsafe`、零 `.unwrap()`、零 `.expect()`、零 `panic!()`、零 `todo!()`**。
  - **紅線 1 & 2（記憶體安全與防提權）**：`s8guard-core` 維持 `#![forbid(unsafe_code)]`，所有原檔讀取、原子刪除與還原寫入一律委派 `PlatformSecurity` Trait；保險箱目錄本身、主金鑰檔（`vault.key`）、索引庫（`quarantine_index.sqlite`）與 `.s8q` 檔亦主動攔截 Symlink 與 Windows `FILE_ATTRIBUTE_REPARSE_POINT`（純安全標準庫 `MetadataExt`）。
  - **紅線 3（防 DoS）**：強制遵循 `max_file_size_mb`（預設 `256 MiB`），於隔離讀取與還原解密雙端皆以 `Read::take(limit + 1)` 實施串流位元組硬上限。
  - **紅線 5（測試安全）**：所有隔離測試皆採用無害合成測試載荷，不含活體惡意樣本或連續明文 EICAR，未觸發宿主機 Windows Defender 誤殺。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案
| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 於 `[workspace.dependencies]` 新增 `chacha20poly1305 = { version = "0.10", features = ["std", "getrandom"] }`（解析為 `0.10.1`）、`zeroize = "1"` 及 `s8guard-pal-win = { path = "crates/s8guard-pal-win" }` |
| `crates/s8guard-core/Cargo.toml` | 修改 | 於 `[dependencies]` 引入 `chacha20poly1305` 與 `zeroize`；於 `[target.'cfg(windows)'.dev-dependencies]` 僅供測試端引入 `s8guard-pal-win`（維持 `s8guard-core` 函式庫 100% 跨平台且無環依賴） |
| `crates/s8guard-core/src/quarantine.rs` | 新增 | 實作 `QuarantineVault`（`Send + Sync`）、`QuarantineConfig`、`RestoreOptions`、`RestoreCollisionPolicy`、`RestoreResult`、`LocalExclusion`：包含 `OsRng` 256-bit 主金鑰持久化與 `Zeroizing` 自動清零、`.s8q` 版本化 ChaCha20-Poly1305 AEAD 封裝（每檔獨立隨機 96-bit Nonce + 21-byte AAD 綁定 `S8QV || version || uuid`）、WAL + `synchronous = FULL` SQLite 索引庫（`quarantine_entries` 與 `local_exclusions`）、Crash-Safe 先落盤後刪除暨失敗自動回滾隔離流程、防覆蓋／`SafeRename` 安全還原與記憶體快取式本地排除清單 |
| `crates/s8guard-core/src/lib.rs` | 修改 | 維持 `#![forbid(unsafe_code)]`，公開匯出 `quarantine` 模組與相關型別、常數 |
| `crates/s8guard-core/tests/quarantine_tests.rs` | 新增 | 10 項整合測試：完整隔離→重開 Vault→還原與 IPC NDJSON 相容性生命週期、Magic/Version/Nonce/Ciphertext/Tag 逐位元翻轉 AEAD 拒收、雙檔 `.s8q` 調包 UUID-AAD 攔截、模擬 `safe_extract_and_delete` 失敗之 Crash-Safe 自動回滾、預設防覆蓋與 `SafeRename` 遞增命名、自訂路徑還原／永久銷毀／0 位元組空檔、檔案大小上限與本地排除清單 CRUD、6 執行緒並發壓測、以及 2 項 `WindowsPlatform` 實機反 NTFS Junction（還原攔截、含 `SafeRename` 穿透攔截、隔離攔截與 Vault 目錄本身為 Junction 攔截） |

### 核心設計決策
1. **IPC 零轉換對齊**：對外公開之隔離紀錄結構直接重用 `s8guard_types::QuarantineEntry`（`quarantine_file`、`get_entry`、`list_entries`、`delete_entry`、`RestoreResult.entry`），可直接封裝進 `IpcResponse::Quarantined` / `QuarantineList` 無須二次轉換；同時在 SQLite `quarantine_entries` 資料表內保留 `severity` 欄位並提供 `get_entry_severity(id)` 供後續 UI 或告警查詢。
2. **AEAD 封裝格式與防調包設計**：
   - `.s8q` 檔頭嚴格遵循規格：`b"S8QV"`（4 bytes） + `1u8`（1 byte） + 隨機 96-bit `Nonce`（12 bytes） + `Ciphertext || Poly1305 Tag`（16 bytes）；最小有效長度為 `33` 位元組。
   - AAD 綁定 21 位元組 `b"S8QV" || version || entry.id.as_bytes()`，確保竄改檔頭版本號或將 `<uuid_a>.s8q` 與 `<uuid_b>.s8q` 互換皆立即觸發 `S8Error::SignatureInvalid`。
   - 解密後額外比對明文 `SHA-256` 與 SQLite 索引紀錄一致，雙重防禦索引與檔案不同步或 DB 竄改。
3. **Crash-Safe 防資料遺失流程**：
   - 依序執行：`pal.is_reparse_or_symlink` → `pal.open_safe_readonly` 串流上限讀取並即刻釋放控制碼 → 加密寫入 `<vault_dir>/<uuid>.s8q`（`create_new`）並 `sync_all()` → 寫入 SQLite `quarantine_entries` → 呼叫 `pal.safe_extract_and_delete(target_path)`。
   - 任一步驟失敗均精準回滾：SQLite 寫入失敗時刪除 `.s8q`；`safe_extract_and_delete` 失敗時同時刪除 SQLite 紀錄與 `.s8q`，確保原檔完好且保險箱零孤兒殘留。
   - 並針對極端並發寫入情境加入 **TOCTOU 內容保真更新**：若 `safe_extract_and_delete` 實際原子刪除的位元組雜湊與預讀快照不同（且仍在大小上限內），立即以最新刪除位元組重新加密落盤並原子置換 `.s8q` 與索引雜湊。

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 強制自檢指令執行結果
於本機 Windows（`stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64）實機執行全數通過：

1. `cargo fmt --all -- --check`：✅ **PASS（0 格式差異）**
2. `cargo clippy --workspace --all-targets -- -D warnings`：✅ **PASS（0 警告、0 錯誤）**
3. `cargo test --workspace`：✅ **105 / 105 通過（0 失敗、0 ignored）**
   - `s8guard-core`：**47 / 47 通過**（`hash_db_tests` 7 + `pe_heuristics_tests` 9 + **`quarantine_tests` 10** + `scanner_pipeline_tests` 8 + `unpacker_tests` 7 + `yara_engine_tests` 6）
   - `s8guard-pal`：**6 / 6 通過**
   - `s8guard-pal-win`：**47 / 47 通過**（單元 11 + `anti_junction` 12 + `authenticode` 6 + `file_operations` 14 + `process_control` 4）
   - `s8guard-types`：**5 / 5 通過**

### 誠實揭露之環境／略過項
- **`s8guard-core::quarantine` 本次新增之 10 項整合測試中，0 項略過**；其中 2 項 `#[cfg(windows)]` 實機反 NTFS Directory Junction 測試（透過 `cmd /C mklink /J` 與真實 `WindowsPlatform`）已於本機實際執行並全數通過，無須管理員權限或開發人員模式。
- **既有其他 Crate 之本機環境限制（非本卡片改動）**：`s8guard-pal` 與 `s8guard-pal-win` 內的檔案 Symlink 測試受限於本機未開啟 Windows 開發人員模式（`os error 1314`）而略過 symlink 斷言，與 `FC-02` / `FC-04` 報告一致。

---

## 3. 額外強化與行為邊界說明

1. **記憶體敏感資料自動清零（`zeroize`）**：
   - `MasterKey`（256-bit 主金鑰）、讀取緩衝區、隔離明文載荷與解密還原明文皆以 `Zeroizing<...>` 封裝，於作用域結束或錯誤提前返回時自動覆寫清零；`MasterKey` 之 `Debug` 實作強制輸出 `MasterKey([REDACTED])`，防止金鑰外洩至日誌。
2. **高耐久性 SQLite 設定與本地排除 O(1) 快取**：
   - 隔離索引庫採用 `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;`，相較可重建的病毒碼雜湊快取（`NORMAL`），隔離區保護的是使用者檔案元資料，因此採 `FULL` 確保斷電不遺失紀錄。
   - `local_exclusions` 同時於記憶體維護 `RwLock<HashSet<[u8; 32]>>` 快取，鎖順序固定為 `conn -> exclusions_cache`（絕不反轉，零死鎖風險），讓後續掃描管線可以 O(1) 查詢排除雜湊。
3. **行為邊界備註**：
   - **主金鑰檔案權限**：Unix 環境建立 `vault.key` 與 `.s8q` 時已直接套用 `0o600` 權限；Windows 環境下因 `s8guard-core` 維持 `#![forbid(unsafe_code)]` 且不直接呼叫 Win32 ACL API，建議於 `FC-07` (`s8guard-daemon`) 初始化 `C:\ProgramData\Studio0808Guard\quarantine` 目錄時透過 `s8guard-pal-win` 設定目錄 DACL（僅允許 `SYSTEM` 與 `Administrators` 讀寫），金鑰檔與 `.s8q` 即可自動繼承嚴格權限。
   - **非 UTF-8 路徑防呆**：為避免 `to_string_lossy()` 造成還原路徑失真或指向錯誤目標，若路徑含無效 UTF-8 字元將明確 Fail-Closed 回傳 `S8Error::Engine` 錯誤而非靜默替換字元。
   - **碰撞重新命名上限**：`RestoreCollisionPolicy::SafeRename` 最多嘗試 `100` 次遞增命名（`.restored`、`.restored.2` ～ `.restored.100`），且每次嘗試仍嚴格經過 `pal.safe_restore_file` 驗證（在 `WindowsPlatform` 下若父目錄為 Junction 會直接回傳 `ReparsePointBlocked` 並立即中止，不會觸發重試）。

---

## 4. 給架構師與下一張卡片的建議

1. **關於 `s8guard_types::QuarantineEntry` 契約觀察（未越界修改）**：
   - 本卡片嚴格維持 `s8guard_types::QuarantineEntry` 原狀以確保與現有 IPC 測試 100% 相容；SQLite 內部已同步持久化 `severity` 並提供 `QuarantineVault::get_entry_severity(id)`。若未來前端戰情室（`FC-09`）希望在隔離區列表直接顯示嚴重度徽章，架構師可在 `s8guard-types` 擴充 `QuarantineEntry`（附 `#[serde(default)]`）或於 IPC 層組合回傳。
2. **給 `FC-07`（守護服務 `s8guard-daemon`）整合建議**：
   - `QuarantineVault` 為 `Send + Sync`，可直接以 `Arc<QuarantineVault>` 共享給 IPC 處理器與自動隔離管線。
   - 處理 `IpcRequest::QuarantineFile { path, threat_name }` 時可直接呼叫 `vault.quarantine_file(pal.as_ref(), &path, &threat_name, ThreatSeverity::High)`；處理 `IpcRequest::RestoreQuarantine { id }` 時可依需求傳入 `RestoreOptions::default()` 或啟用 `with_local_exclusion(...)`。
   - 建議在 `s8guard-daemon` 建立隔離目錄時於 `s8guard-pal-win` 設定目錄 DACL（僅限 `SYSTEM` 與 `Administrators`），補強 `vault.key` 的 Windows 靜態存取保護。
   - 若要讓 `ScanEngine`（`FC-04`）自動套用 `QuarantineVault` 的 `local_exclusions`，可在 `FC-07` 啟動時或還原後將本地排除雜湊同步注入 `SignatureHashStore` 的白名單，或於 Stage 1 查詢 `vault.is_digest_locally_excluded(&digest)`。
