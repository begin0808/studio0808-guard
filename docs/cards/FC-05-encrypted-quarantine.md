# FC-05：ChaCha20-Poly1305 加密隔離保險箱與防提權安全還原 (`s8guard-core::quarantine`)

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：`FC-02`, `FC-04`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-05-encrypted-quarantine.md 在 s8guard-core 實作 ChaCha20-Poly1305 加密隔離保險箱與 SQLite 索引管理，並通過防竄改與反 Symlink 還原測試後回報。`

---

## 1. 任務目標與範圍

在 `crates/s8guard-core` 新增 `quarantine` 模組，負責將偵測到的威脅檔案安全移出原位置、使用現代 AEAD 密碼學加密封裝至隔離保險箱（Vault）、維護隔離紀錄索引，並支援安全還原（誤報救回）與永久銷毀。

---

## 2. 詳細規格要求

1. **密碼學封裝規格（AEAD `ChaCha20Poly1305`）**：
   - 每個安裝實例首次初始化隔離庫時，透過密碼學安全亂數產生器（`OsRng`）產生一把 256-bit 主金鑰儲存於受保護設定目錄（或金鑰檔）。
   - **每個隔離檔案使用獨立隨機 96-bit Nonce**！
   - 隔離實體檔名一律採用 `<uuid>.s8q`（完全抹除原始 `.exe`/`.dll`/`.bat` 副檔名，防止使用者或系統誤觸執行）。
   - `.s8q` 二進位檔頭格式：
     - Magic: `b"S8QV"` (4 bytes)
     - Format Version: `1u8` (1 byte)
     - Nonce: `[u8; 12]` (12 bytes)
     - Ciphertext + Poly1305 16-byte Auth Tag（將隔離紀錄 `Uuid` 作為 AAD 關聯認證資料綁定，防止駭客偷換 `.s8q` 檔案內容！）。
2. **SQLite 隔離索引庫 (`quarantine_index.sqlite`)**：
   - 儲存 `QuarantineEntry`：`id (UUID)`, `original_path`, `sha256`, `threat_name`, `severity`, `file_size`, `quarantined_at_utc`。
3. **隔離流程（`quarantine_file` — 嚴防資料遺失與提權）**：
   - Step 1：呼叫 `pal.is_reparse_or_symlink(target_path)` 確認非符號連結。
   - Step 2：先讀取並加密寫入 `<vault_dir>/<uuid>.s8q` 並 `sync_all()` 落盤成功、寫入 SQLite 紀錄**之後**，才呼叫 `pal.safe_extract_and_delete(target_path)` 移除原檔（或先由 `safe_extract_and_delete` 原子取出位元組，若加密寫入失敗必須妥善處理，確保不會「原檔刪了但隔離檔沒存成功」造成誤判時無法救回使用者檔案！建議：先 `open_safe_readonly` 讀取加密落盤 `.s8q` 驗證無誤後，再執行安全刪除原檔，若刪除失敗則回滾 `.s8q` 與 DB 紀錄）。
4. **安全還原流程（`restore_file` — 支援原路徑或自訂安全路徑）**：
   - 讀取 `.s8q` 並驗證 `ChaCha20Poly1305` 認證標籤（若遭竄改立即拒絕還原並回報 `SignatureInvalid` / 完整性錯誤）。
   - 呼叫 `pal.safe_restore_file(dest_path, &plaintext)`：若原路徑父目錄已被換成 Symlink/Junction，或目標位置已存在同名檔案（預設拒絕覆蓋既有檔案以免被利用覆寫系統 DLL！除非明確指定安全重新命名如 `file.restored.exe`），則拒絕寫入。
   - 還原成功後移除 `.s8q` 與索引紀錄；並可選擇將該檔案 `SHA-256` 加入本機使用者信任排除清單（Local Exclusions）避免下一秒又被掃描隔離。

---

## 3. 資安紅線重點提醒

- `s8guard-core` 維持 `#![forbid(unsafe_code)]`，所有底層檔案刪除／寫回一律委派給 `PlatformSecurity` Trait。
- 隔離區單檔上限遵循 `max_file_size_mb`，防止磁碟塞爆。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **完整生命週期測試**：建立模擬威脅檔 → 隔離（確認原檔消失、`.s8q` 內容已加密不含明文特徵、SQLite 有紀錄）→ 還原（確認位元組與 SHA-256 100% 分毫不差還原、隔離紀錄清除）。
2. **AEAD 防竄改測試**：刻意翻轉 `.s8q` 檔案中 1 個 bit，驗證 `restore_file` 偵測到 Poly1305 Tag 驗證失敗並拒絕輸出損毀／遭竄改檔案。
3. **防覆蓋與防 Symlink 還原測試**：當目標還原路徑已存在檔案，或父路徑在 `WindowsPlatform` 下為 NTFS Junction 時，驗證還原被安全攔截。
4. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
