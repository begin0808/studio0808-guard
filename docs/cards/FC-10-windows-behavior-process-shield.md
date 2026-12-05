# FC-10：Windows 程序與命令列行為護盾（異常 PowerShell / LOLBins 規則偵測與攔截告警）

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：`FC-07`, `FC-09`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-10-windows-behavior-process-shield.md 實作 Windows 程序建立與惡意命令列行為偵測護盾（含 Base64 PowerShell 解碼分析與 LOLBins 規則庫），整合進 s8guard-daemon 並通過測試後回報。`

---

## 1. 任務目標與範圍

許多現代無檔案攻擊（Fileless Malware）不落地 `.exe`，而是直接濫用系統合法內建工具（LOLBins，如 `powershell.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `vssadmin.exe`）。
本卡片在 `s8guard-core`（跨平台行為規則評估引擎）與 `s8guard-pal-win` / `s8guard-daemon`（Windows 程序監聽器）實作 **無檔案命令列行為護盾**。

---

## 2. 詳細規格要求

1. **跨平台命令列行為規則引擎 (`s8guard-core::behavior_rules`)**：
   - 輸入結構 `ProcessSpawnEvent { pid, ppid, parent_name, image_path, command_line, user }`。
   - **自動反混淆解碼器**：偵測到 `powershell` / `pwsh` 帶有 `-enc` / `-EncodedCommand`（支援縮寫旗標如 `-e`, `-en`, `-encoded` 不分大小寫）時，自動將後方 UTF-16LE Base64 字串在記憶體安全解碼為明文腳本再套用規則比對！
   - **內建高精準、零誤報實戰規則集（對齊開源 Sigma 高危規則）**：
     - `BHV-001`：**陰影複製刪除（勒索軟體標準前兆！）** —— `vssadmin delete shadows`、`wmic shadowcopy delete`、`bcdedit /set {default} recoveryenabled no`。
     - `BHV-002`：**PowerShell 記憶體下載執行（IEX Cradle）** —— 命令列或解碼後含 `Invoke-Expression` / `IEX` 搭配 `Net.WebClient` / `DownloadString` / `FromBase64String` + `Bypass` / `-WindowStyle Hidden`。
     - `BHV-003`：**LOLBins 遠端載入惡意 Payload** —— `mshta http...`、`certutil -urlcache -split -f http...`、`regsvr32 /s /n /u /i:http... scrobj.dll`。
     - `BHV-004`：**異常親子程序鏈（Office / PDF 爆破特徵）** —— 父程序為 `WINWORD.EXE` / `EXCEL.EXE` / `POWERPNT.EXE` 卻直接生成 `cmd.exe` / `powershell.exe` / `wscript.exe` / `mshta.exe`！
     - `BHV-005`：**嘗試關閉防毒或竄改 Defender 排除項** —— `Add-MpPreference -ExclusionPath`（未知非管理員互動來源告警）。
2. **Windows 程序監聽器 (`s8guard-pal-win::process_monitor`)**：
   - 支援兩種層級（自動優雅降級）：
     - 若以管理員／Service 權限執行：優先使用 ETW (`Microsoft-Windows-Kernel-Process`) 或高效能 WMI 事件訂閱 (`Win32_ProcessStartTrace` / Toolhelp 快照差集輪詢搭配 `NtQueryInformationProcess` 讀取 PEB 命令列)。
     - 若在無管理員權限的一般使用者模式執行：自動降級使用使用者權限可讀取之程序輪詢／WMI `Win32_Process` 監聽當前使用者程序，絕不因權限不足崩潰！
3. **處置動作**：命中 `Critical` 規則（如刪除陰影複製或隱藏編碼木馬下載）時，立即發送 `IpcEvent::ShieldAlert`（附帶解碼後的真實惡意指令供使用者檢視），並可依設定執行 `suspend_process(pid)` 凍結等候裁決。

---

## 3. 資安紅線重點提醒

- Base64 解碼必須設定輸入長度上限（如 `64 KB`），遇到無效 Base64 或非 UTF-16LE 位元組時優雅忽略不 Panic。
- 開發人員日常合法指令（例如一般的 `npm install`、`git status`、`powershell Get-ChildItem`、`cargo build`）**絕對不可誤報**！務必撰寫正向良性開發指令測試集驗證 0 誤報。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **PowerShell `-EncodedCommand` 自動解碼偵測測試**：將一段模擬字串 `"IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1/test')"` 編碼為 UTF-16LE Base64 傳入 `powershell.exe -NoP -W Hidden -Enc <B64>` 事件，驗證引擎自動解碼並精準命中 `BHV-002`。
2. **全部 5 類高危行為規則（`BHV-001` ～ `BHV-005`）正向命中測試**。
3. **開發者日常白名單零誤報測試**：餵入 20 組常見開發與系統管理合法命令（`cargo`, `rustc`, `node`, `git`, 一般 `powershell` 查詢、Visual Studio 等），驗證 100% 判定 `Clean`。
4. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
