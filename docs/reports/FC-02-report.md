# FC-02 施工交接與架構師驗收報告

- **功能卡片**：`FC-02`（Windows 安全適配層 `s8guard-pal-win` 基礎篇）
- **施工模型**：Claude Opus 5.5
- **驗收結果**：✅ **PASS（滿分通過）**
- **測試統計**：全工作區 **58 / 58 通過**（其中 `s8guard-pal-win` 47 項：單元測試 11 + 反 Junction 12 + Authenticode 6 + 檔案操作 14 + 真實程序控制 4），`cargo fmt --check` 與 `cargo clippy --workspace --all-targets -- -D warnings` 零警告。

---

## 1. 施工模型交付亮點與額外安全強化

1. **防硬連結逃逸（Hard-Link Defense）**：隔離提取時透過 `BY_HANDLE_FILE_INFORMATION::nNumberOfLinks > 1` 拒絕具多重硬連結的檔案，避免刪除單一名稱後惡意檔仍可透過其他名稱執行或被濫用提權。
2. **防藍屏關鍵程序保護（Zero-BSOD Guard）**：透過 `IsProcessCritical`（Fail-closed）拒絕凍結或終止任何 Windows 關鍵程序，徹底防止觸發 `CRITICAL_PROCESS_DIED` 藍屏。
3. **防 BYOVD（Bring-Your-Own-Vulnerable-Driver）白名單細化**：除了驗證 Microsoft Root 憑證鏈外，進一步核對葉憑證主體名稱，將 Microsoft WHQL 簽署的第三方驅動程式歸類為 `TrustedThirdParty` 而非 `TrustedOsVendor`，避免漏洞驅動繞過 Stage 1 快速白名單。
4. **進階 TOCTOU 防禦**：還原時以無 `FILE_SHARE_DELETE` 開啟父目錄鎖定防止中途置換 Junction，並搭配 `PendingCreate` RAII 自動回滾與 `FileDispositionInfoEx` 控制碼原子刪除。

---

## 2. 誠實揭露的環境與邊界行為

1. **Symlink 測試略過項**：因本機未開啟 Windows 開發人員模式（`os error 1314`），`file_symlinks_are_blocked_when_creatable` 與 `dangling_file_symlink_is_not_written_through_when_creatable` 略過 symlink 斷言；但不需要特殊權限的 **NTFS Directory Junction 攻擊測試（10 項）全數實機驗證通過**。
2. **OneDrive 雲端預留檔與 `subst` 磁碟機**：`open_safe_readonly` 透過 `FILE_FLAG_OPEN_REPARSE_POINT` 與 `GetFinalPathNameByHandleW` 攔截所有 Reparse Point。
   - **架構師裁決**：對 v1.0 而言**跳過 OneDrive 雲端純佔位檔是重大優點**（避免全盤掃描觸發 OneDrive 把數百 GB 雲端檔案強行下載塞爆用戶硬碟！），維持此嚴格策略無須放寬。

---

## 3. 架構師跨卡片契約升級（已於驗收當下完成）

- 採納 Claude Opus 5.5 建議，於 `crates/s8guard-types/src/error.rs` 新增平台無關錯誤變體 **`S8Error::FileLocked { path: PathBuf }`**，並更新 `crates/s8guard-pal-win/src/fs_guard.rs` (`map_open_error`) 直接回傳 `S8Error::FileLocked`，同時讓 `is_locked_error()` 向下相容兩種型別——確保後續 `FC-04` (`s8guard-core`) 不需依賴 `s8guard-pal-win` 即可跨平台將鎖定檔對應為 `ScanVerdict::SkippedLocked`！
