# FC-09：下載／啟動熱區毫秒級即時監控與勒索軟體誘餌護盾 (`Canary Traps` 秒級凍結程序)

- **🎯 建議指派模型**：`Claude Opus 5.5` ⭐（即時事件去抖動、反無限迴圈與勒索誘餌瞬間凍結關鍵卡）
- **前置依賴**：`FC-07`（Phase 2 第一張王牌卡）
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-09-hotfolder-and-canary-ransomware-shield.md 實作下載／啟動熱區即時檔案監控護盾與 Canary 勒索軟體誘餌秒級攔截護盾，整合進 s8guard-daemon 並通過模擬勒索觸發測試後回報。`

---

## 1. 任務目標與範圍

在不依賴 Windows Kernel 驅動（維持 `A1` 零藍屏承諾）的前提下，於 `s8guard-pal-win` 與 `s8guard-daemon` 實作兩道最強實戰即時防線：
1. **熱區即時檔案護盾（Hot-Folder Real-Time Shield）**：監控最常落地的惡意軟體入口目錄，新檔案寫入完成瞬間自動掃描。
2. **勒索軟體金絲雀誘餌護盾（Canary Anti-Ransomware Trap）**：佈署高誘惑性隱藏誘餌檔，一旦遭到未知程序加密、覆寫或改名，毫秒級定位兇手 PID 並呼叫 `NtSuspendProcess` 瞬間凍結該程序！

---

## 2. 詳細規格要求

### A. 熱區即時檔案護盾 (`HotFolderWatcher`)
1. **預設監控熱區清單**（自動解析當前使用者與公用路徑，並支援設定自訂增減）：
   - `Downloads`（瀏覽器與通訊軟體下載首站）
   - `Desktop`
   - `%TEMP%` / `%LOCALAPPDATA%\Temp`（無數 Dropper 解釋執行站）
   - Windows Startup 啟動資料夾（`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`）
2. **工程級防風暴與去抖動設計（Debouncing & Self-Ignore）**：
   - 使用 Win32 `ReadDirectoryChangesW`（或 `notify` crate 底層封裝搭配嚴格過濾）。
   - **防死鎖與無限迴圈鐵律**：嚴格排除 `Studio0808 Guard` 自身的隔離區目錄、資料庫目錄與日誌檔！且當護盾自己開啟檔案進行唯讀掃描時，不得再次觸發掃描事件！
   - **寫入完成偵測 + 時間視窗去抖動（300ms Coalescing）**：瀏覽器下載大檔時會產生上千次 `Modify` 事件（如 `.crdownload` / `.part`），必須合併同一路徑短時間事件，待檔案寫入釋放後才送入高優先級掃描佇列，並搭配 `(Path, FileSize, LastModifiedTime)` 近期快取避免同一乾淨檔重複掃描吃 CPU。
   - 若掃描結果為 `Malicious`，依策略自動發送 `IpcEvent::ShieldAlert` 並可選自動移入隔離保險箱。

### B. 勒索軟體金絲雀誘餌護盾 (`CanaryShield`)
1. **誘餌佈署策略**：
   - 啟用時，在使用者關鍵資料夾（如 `Documents`、`Pictures`、`Desktop` 或自訂受保護資料夾）建立具備擬真辦公檔頭（如合法微型 `.docx` / `.xlsx` / `.pdf` 結構與已知隨機高熵密鑰標記，檔名排序靠前如 `!00_Financial_Backup_s8canary.xlsx`，設定隱藏或唯讀提示屬性並在說明檔清楚標註為 Studio0808 Guard 防勒索誘餌）。
   - 關閉護盾或解除安裝時，提供一鍵乾淨清除所有誘餌檔的清理函式。
2. **觸發與兇手程序追蹤攔截**：
   - 專門以極高優先級監聽所有誘餌檔的 `Write` / `Rename` / `Delete` 事件。
   - 一旦誘餌檔內容雜湊改變、被加密或被重新命名為 `.locked`/`.encrypted`：
     1. 透過 Windows Restart Manager API (`RmStartSession` / `RmRegisterResources` / `RmGetList`) 或系統 Handle 查詢，毫秒級反查目前正在持有或剛存取該誘餌目錄的可疑非系統程序 PID！
     2. 檢查該 PID 若非系統核心白名單（排除自身、`explorer.exe` 使用者手動誤刪則僅跳警告不殺 `explorer.exe`！），立即呼叫 `WindowsPlatform::suspend_process(pid)` 凍結勒索程序所有執行緒，阻止其繼續加密剩餘數萬個個人檔案！
     3. 立即推播最高等級紅色警報 `IpcEvent::ShieldAlert` 至桌面 UI，讓使用者決定「終止並隔離該惡意程式」或「解凍放行」。

---

## 3. 資安紅線重點提醒

- **嚴禁誤殺系統關鍵程序**：PID 反查攔截器必須內建硬性保護清單（絕對禁止 Suspend 或 Terminate `System`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `explorer.exe` 以及本程式自身 PID Group！）。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **熱區落盤即時攔截測試**：在暫存模擬 `Downloads` 目錄中動態寫入組裝後的 EICAR 測試檔（若宿主機無攔截）或自訂測試規則命中檔，驗證 1 秒內自動觸發 `ShieldAlert` 事件，且短時間連續寫入 20 次只觸發去抖動後的掃描，不發生事件風暴。
2. **無害模擬勒索程序秒級凍結測試**：
   - 在測試中建立獨立暫存資料夾佈署 Canary 誘餌檔 → 啟動一個無害測試子程序（例如 `cmd` 或測試自身 spawn 的獨立睡眠/寫檔 helper child process）去覆寫誘餌檔並保持開啟 → 驗證護盾偵測到誘餌竄改、成功對該測試子程序執行 `suspend_process` 並發出 `ShieldAlert`，測試結束後安全 `terminate_process` 清理子程序！
3. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
