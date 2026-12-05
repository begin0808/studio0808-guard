# FC-02：Windows 安全適配層 (`s8guard-pal-win` 基礎篇：防 Symlink 控制碼操作、Authenticode 數位簽章白名單、程序控制)

- **🎯 建議指派模型**：`Claude Opus 5.5` ⭐（Win32 底層安全邊界與 `unsafe` FFI 專精卡）
- **前置依賴**：`FC-01`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-02-windows-security-pal.md 實作 crates/s8guard-pal-win 並撰寫完整的安全邊界與反 Symlink 測試，全數通過後回報。`

---

## 1. 任務目標與範圍

僅針對 `crates/s8guard-pal-win`（必要時可在 Workspace `Cargo.toml` 新增官方 `windows` 或 `windows-sys` crate 依賴）實作 `s8guard-pal::PlatformSecurity` Trait 的真實 Windows 10/11 安全機制。

---

## 2. 詳細規格要求

實作 `WindowsPlatform` 結構並實現 `PlatformSecurity` 所有方法：

1. **反符號連結／目錄聯結防禦（`is_reparse_or_symlink` & 祖先路徑檢查）**：
   - 使用 `GetFileAttributesW` 或 `CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, ...)` 搭配 `GetFileInformationByHandleEx` 檢查目標本身是否具有 `FILE_ATTRIBUTE_REPARSE_POINT`。
   - **關鍵防 LPE 進階保護**：在執行寫入／刪除／還原（`safe_extract_and_delete`、`safe_restore_file`）時，不僅檢查末端檔案，還必須驗證開啟後的 Handle 透過 `GetFinalPathNameByHandleW` 解析出的真實正規路徑與預期路徑一致（無中途被切換成 NTFS Junction 指向 `C:\Windows\System32` 之 TOCTOU 競態條件）！
2. **安全共用唯讀開啟（`open_safe_readonly`）**：
   - 使用 `CreateFileW`：
     - 存取權限：`GENERIC_READ`
     - 共用模式：`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`（避免掃描時鎖死使用者正在編輯或編譯的檔案！）
     - 旗標：`FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN`
   - 開啟成功後透過 Handle 檢查 `ByHandleFileInformation`：若包含 `FILE_ATTRIBUTE_REPARSE_POINT`，立即關閉 Handle 並回傳 `Err(S8Error::ReparsePointBlocked)`。
   - 若遇到 `ERROR_SHARING_VIOLATION` 或 `ERROR_LOCK_VIOLATION`，精準轉換為對應錯誤以便上層識別為 `SkippedLocked`。
   - 安全地將合法 `HANDLE` 轉為 `std::fs::File`（透過 `FromRawHandle` 確保自動 RAII 關閉，無 Handle 洩漏）。
3. **Windows Authenticode 數位簽章驗證（`verify_code_signature`）**：
   - 呼叫 Win32 `WinVerifyTrust`（`WINTRUST_ACTION_GENERIC_VERIFY_V2`），支援內嵌簽章（Embedded Authenticode）與系統目錄簽章（Catalog-signed Windows 系統檔，透過 `CryptCATAdminAcquireContext2` / `CryptCATAdminCalcHashFromFileHandle2` 查詢，讓 `C:\Windows\System32\notepad.exe` 或 `cmd.exe` 這類無內嵌表但具微軟 Catalog 簽章的系統檔也能正確識別為信任！）。
   - 設定 `WTD_CACHE_ONLY_URL_RETRIEVAL` 或離線快取驗證旗標，**避免掃描每個 EXE 時因嘗試連線憑證撤銷伺服器（CRL/OCSP）卡住網路數秒鐘**！
   - 擷取簽署者主體名稱（Subject CN）：若為 Microsoft Windows / Microsoft Corporation 官方系統根信任鏈，回傳 `SignatureTrust::TrustedOsVendor`；一般有效第三方簽章回傳 `SignatureTrust::TrustedThirdParty`；無簽章（`TRUST_E_NOSIGNATURE`）回傳 `Unsigned`；雜湊不符或偽造憑證回傳 `InvalidOrRevoked`。
4. **安全提取刪除（`safe_extract_and_delete`）與安全還原（`safe_restore_file`）**：
   - 嚴格禁止跟隨任何 Reparse Point；刪除時可透過同一控制碼搭配 `SetFileInformationByHandle` (`FileDispositionInfo`) 原子標記刪除，徹底消滅「先檢查路徑、後按路徑刪除」之間的 TOCTOU 時間差攻擊！
5. **程序緊急凍結與終止（`suspend_process` & `terminate_process`）**：
   - 保護名單檢查：拒絕針對自身 PID（`std::process::id()`）與關鍵系統 PID（`0`, `4`）執行凍結或終止。
   - `suspend_process`：動態解析 `ntdll.dll!NtSuspendProcess`（或使用 `windows` crate 宣告）對指定 PID 執行執行緒全面凍結；並額外提供 `resume_process(pid)` 輔助方法供誤判解凍與單元測試使用。

---

## 3. 資安紅線重點提醒

- **每一處 `unsafe` 區塊上方必須有詳盡的 `// SAFETY:` 註解**。
- 所有 Win32 `HANDLE`、`HCATADMIN`、`HCATINFO`、`WINTRUST_DATA` 狀態必須使用 RAII Guard 封裝（實作 `Drop`），即使中途發生錯誤或提前 `return` 也保證 100% 釋放系統資源，絕不洩漏記憶體或 Handle。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **Authenticode 實機驗證測試**：
   - 測試 `C:\Windows\System32\kernel32.dll` 或 `notepad.exe` → 必須回傳 `TrustedOsVendor`（驗證內嵌簽章或 Catalog 簽章生效）。
   - 建立無簽章暫存檔 → 必須回傳 `Unsigned`。
2. **NTFS Junction / Symlink 防提權攻擊模擬測試**：
   - 在暫存目錄建立目錄聯結（可使用 `cmd /c mklink /J` 於測試中建立無需管理員權限的 Directory Junction！）指向另一個受保護暫存目錄：
     - `is_reparse_or_symlink` 對該 Junction 必須回傳 `true`。
     - 嘗試透過該 Junction 路徑呼叫 `safe_extract_and_delete` 或 `safe_restore_file` 必須被攔截回傳 `Err(S8Error::ReparsePointBlocked)`，且被指向的真實目標檔案毫髮無傷！
3. **鎖定檔測試**：
   - 以獨佔模式（`share_mode(0)`）開啟暫存檔後呼叫 `open_safe_readonly`，驗證正確回傳鎖定錯誤而非崩潰。
4. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
