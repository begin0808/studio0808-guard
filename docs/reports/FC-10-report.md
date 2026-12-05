# FC-10 施工交接報告 — Windows 程序與命令列行為護盾（異常 PowerShell / LOLBins 規則偵測與攔截告警）

- **功能卡片**：`FC-10`（`docs/cards/FC-10-windows-behavior-process-shield.md`）
- **實作範圍**：
  - `crates/s8guard-types`（新增向前／向後相容的 `#[serde(default)] behavior_shield_enabled` 設定欄位）
  - `crates/s8guard-core`（新增跨平台行為規則引擎與 UTF-16LE Base64 反混淆解碼器 `behavior_rules.rs`，`#![forbid(unsafe_code)]`）
  - `crates/s8guard-pal-win`（新增 Windows 使用者模式程序監聽器 `process_monitor.rs`）
  - `crates/s8guard-daemon`（新增 `shields/behavior.rs` 並無縫整合至既有 `ShieldManager`，`#![forbid(unsafe_code)]`）
- **未改動的部分**：
  - `s8guard-pal`、`s8guard-updater`、`s8guard-cloud`、`s8guard-cli`、`ui/`（含 `ui/src-tauri`）零修改；已透過 `cargo check --manifest-path ui/src-tauri/Cargo.toml` 確認與 FC-08 100% 相容。
  - `s8guard-daemon::shields::canary` 與 `hot_folder` 內部實作零重構，直接複用既有的 `decide_response`、`FrozenProcessRegistry`、`suspend_process_verified` 與 `IpcEvent::ShieldAlert` 廣播通道。
- **資安紅線稽核（已逐項自動化驗證）**：
  - **SPDX 標頭**：所有新增與修改的 12 份 `.rs` 檔第 1 行皆為 `// SPDX-License-Identifier: MPL-2.0`。
  - **紅線 1（記憶體安全與 `unsafe` 嚴格隔離）**：
    - `s8guard-types`、`s8guard-core`、`s8guard-daemon` 均維持 `#![forbid(unsafe_code)]`，`unsafe` 數量為 0。
    - 全部 Win32 FFI（`CreateToolhelp32Snapshot` / `Process32FirstW` / `Process32NextW`、`NtQueryInformationProcess(ProcessCommandLineInformation)`、`OpenProcessToken` / `GetTokenInformation` / `LookupAccountSidW` / `ConvertSidToStringSidW`）集中於 `crates/s8guard-pal-win/src/process_monitor.rs`，共 **21 / 21** 處 `unsafe` 區塊皆附完整 `// SAFETY:` 註解（受 `#![deny(clippy::undocumented_unsafe_blocks)]` 編譯期強制把關），所有 `HANDLE` 與 `LocalAlloc` 指標皆以 RAII（`OwnedHandle`、`LocalWideString`）釋放。
    - 生產環境程式碼零 `.unwrap()` / `.expect()` / `panic!()` / `todo!()`。
  - **紅線 2（Anti-LPE / 程序安全保護）**：
    - 行為護盾在啟用自動凍結時，100% 沿用 FC-09 的硬保護名單（`decide_response` → `is_protected_process_name` / `is_self_product_image`）與 `(pid, creation_time)` 防 PID 重用釘選（`suspend_process_verified`），絕不凍結核心系統程序、桌面外殼、Defender 或 Studio0808 Guard 自身程序。
  - **紅線 3（Anti-DoS / 資源邊界）**：
    - PowerShell `-EncodedCommand` Base64 解碼硬上限 `64 KiB`（`MAX_ENCODED_COMMAND_B64_BYTES`），無效 Base64、奇數位元組或非法 UTF-16LE 代理對均優雅回傳 `None`，絕不 Panic。
    - `NtQueryInformationProcess` 輸出緩衝區硬上限 `128 KiB` 並在建立 UTF-16 切片前進行完整位址邊界與對齊檢查；Toolhelp32 快照列舉上限 `65,536` 筆；`TokenUser` 緩衝區上限 `8 KiB`。
    - 告警解碼預覽上限 `2 KiB`（`MAX_ALERT_DECODED_PREVIEW_BYTES`）、完整 `action_taken` 摘要上限 `4 KiB`（`MAX_ALERT_SUMMARY_BYTES`），以 UTF-8 字元邊界安全截斷，遠低於 IPC `1 MiB` 上限。
    - 輪詢間隔下限 `20 ms`（預設 `150 ms`），避免忙迴圈耗盡 CPU；背景異常日誌以頻率節流避免灌爆日誌。
  - **紅線 4（離線隱私）**：行為護盾完全純本機運作，不發出任何網路請求。
  - **紅線 5（測試安全）**：零活體病毒、零真實刪除陰影複製、零真實網路下載，也不在實機執行 `powershell.exe` 攻擊腳本；測試模擬字串於執行期動態組合，E2E 端到端測試使用測試執行檔自身作為無害睡眠／心跳子程序。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案

| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `crates/s8guard-types/src/config.rs` | 修改 | 於 `AppConfig` 新增 `#[serde(default)] pub behavior_shield_enabled: bool`（預設 `false`），確保既有 `config.json` 與 `ui/src-tauri` 100% 向前／向後相容 |
| `crates/s8guard-types/src/lib.rs` | 修改 | 新增 `legacy_config_json_without_behavior_shield_deserializes_cleanly` 單元測試驗證舊版 JSON 相容性 |
| `crates/s8guard-core/Cargo.toml` | 修改 | 引入 `serde = { workspace = true }` 支援 `ProcessSpawnEvent` / `BehaviorEvaluation` 序列化 |
| `crates/s8guard-core/src/behavior_rules.rs` | **新增** | 跨平台純函式行為規則引擎：`ProcessSpawnEvent`、`decode_utf16le_base64`、`decode_powershell_encoded_command`、`evaluate_process_spawn`、`evaluate_to_scan_verdict`、`format_alert_summary`、`truncate_utf8_safe`、完整 `BHV-001`～`BHV-005` 規則與 9 項單元測試 |
| `crates/s8guard-core/src/lib.rs` | 修改 | 匯出 `behavior_rules` 模組與公開型別／規則常數 |
| `crates/s8guard-core/tests/behavior_rules_tests.rs` | **新增** | 4 項綜合整合測試：AC-1（UTF-16LE Base64 多種縮寫旗標自動解碼命中 `BHV-002`）、AC-2（`BHV-001`～`BHV-005` 全變體正向命中）、AC-3（25 組開發者／系統管理良性指令 100% 零誤報）及 Anti-DoS／畸形 Base64 容錯測試 |
| `crates/s8guard-pal-win/Cargo.toml` | 修改 | 於 `windows-sys` 新增 `Win32_System_Diagnostics_ToolHelp` feature |
| `crates/s8guard-pal-win/src/process.rs` | 修改 | 將 `open_process`、`image_path_of`、`creation_time_of` 調整為 `pub(crate)` 供 `process_monitor.rs` 複用（零行為變更） |
| `crates/s8guard-pal-win/src/process_monitor.rs` | **新增** | Windows 使用者模式程序監聽器：`ProcessMonitor`、`ObservedProcessSpawn`、`MonitorPrivilegeMode`、`detect_privilege_mode`、`query_process_command_line`、`query_process_user`，搭配 2 項實機單元測試 |
| `crates/s8guard-pal-win/src/lib.rs` | 修改 | 匯出 `process_monitor` 與其公開型別／函式 |
| `crates/s8guard-daemon/src/shields/behavior.rs` | **新增** | `BehaviorShield` 執行期（零 `unsafe`）：同步擷取啟動基線快照消除競態視窗，背景輪詢比對 `behavior_rules`，命中後推播 `IpcEvent::ShieldAlert`（`shield_type = "BehaviorShield"`），依設定可對 `Critical` 命中執行身分釘選凍結並寫入 `FrozenProcessRegistry` |
| `crates/s8guard-daemon/src/shields/mod.rs` | 修改 | 新增 `BEHAVIOR_SHIELD`、`BehaviorStats` / `BehaviorStatsSnapshot`、`ShieldStatus.behavior_active`、`ShieldOptions.behavior_poll_interval` / `behavior_auto_suspend`、`ShieldSettings.behavior_auto_suspend`，並整合至 `ShieldManager::reconcile` 與 `shutdown` |
| `crates/s8guard-daemon/src/lib.rs` | 修改 | 匯出 `BEHAVIOR_SHIELD` 與 `BehaviorStatsSnapshot` |
| `crates/s8guard-daemon/tests/behavior_shield_tests.rs` | **新增** | 4 項實機 Windows 端到端整合測試（透過真實 Named Pipe IPC）：無害子程序 `-EncodedCommand` 解碼告警與良性子程序零誤報、`Critical` 自動凍結與心跳停滯驗證及 `terminate_frozen_process` 清理、`UpdateConfig` 即時啟停行為護盾 |

### 核心設計決策

1. **命令列讀取採用 `NtQueryInformationProcess(ProcessCommandLineInformation = 60)`**：
   - 僅需 `PROCESS_QUERY_LIMITED_INFORMATION` 權限，無需 `PROCESS_VM_READ` 或手動跨 32/64 位元（WOW64）解讀遠端程序 PEB 指標，既消除跨架構指標風險，又在一般使用者權限下穩定運作。
   - 讀取 `UNICODE_STRING` 前於 Rust 端嚴格校驗指標範圍落於自有對齊緩衝區內、長度為偶數且對齊 `u16`，杜絕任何越界讀取風險。
2. **純 Rust UTF-16LE Base64 反混淆解碼器（零新增外部依賴）**：
   - 支援標準與 URL-safe Base64、自動補齊缺失尾端 `=`、跳過引號內空白，支援 `-`、`/` 與常見反偵測 Unicode 破折號（`–`/`—`/`―`）旗標前綴及 inline `:`/`=` 語法（例如 `-Enc:<B64>`）。
   - `-e` 單字元縮寫僅於已確認 PowerShell 上下文時解碼，避免干擾 `node -e` / `git -e`；`-ec` / `-en` / `-enc` / `-encoded` / `-encodedcommand` 則對非白名單程序一併解碼，可有效識破改名偽裝的 `powershell.exe`。
   - 支援次要反反引號（backtick `` ` ``）正規化，可識破 `` I`E`X `` / `` Down`loadString `` 等 PowerShell 字串拆分混淆。
3. **開發者零誤報保護與詞邊界比對**：
   - 關鍵字比對採用嚴格詞邊界（`contains_word` / `has_flag_token`），避免如 `apiexplorer` 誤中 `iex`；對 `Set-MpPreference -DisableRealtimeMonitoring $false`（重新啟用防毒）明確排除不誤報。
   - 針對非 Shell 開發／編譯／版控工具（`git`, `cargo`, `rustc`, `node`, `npm`, `code`, `msbuild`, `cl`, `rg`, `findstr` 等）略過其自身參數之 LOLBins 文字規則（防止 `git commit -m "fix vssadmin delete shadows"` 誤報），同時維持 `BHV-004` 親子鏈檢查，且若該工具衍生惡意 `powershell.exe` / `cmd.exe` 子程序仍會即時攔截。

---

## 2. 自檢與測試結果（誠實揭露略過項）

測試環境：Windows 11（`rustc 1.100.1` / `stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64，一般使用者權限，非系統管理員，未開啟開發人員模式）。

### 強制自檢指令執行結果

| 指令 | 結果 |
|---|---|
| `cargo fmt --all -- --check` | ✅ **PASS（0 格式差異）** |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ **PASS（0 警告、0 錯誤）** |
| `cargo test --workspace` | ✅ **200 passed / 0 failed / 0 ignored**（較 FC-09 新增 **+20 項測試**） |
| `cargo check --manifest-path ui/src-tauri/Cargo.toml` | ✅ **PASS（0 警告、0 錯誤）** |

### 各測試套件明細

| Crate / 測試套件 | 通過數 | 備註 |
|---|---|---|
| `s8guard-types`（lib 單元測試） | 6 | **FC-10 新增 +1**（舊版 JSON 向前相容） |
| `s8guard-core`（lib 單元測試：`behavior_rules`） | 9 | **FC-10 新增 +9** |
| `s8guard-core`（`behavior_rules_tests`） | 4 | **FC-10 新增 +4**（AC-1 / AC-2 / AC-3 25 組良性指令 / Anti-DoS） |
| `s8guard-core`（既有 6 個測試套件） | 47 | hash_db 7、pe_heuristics 9、quarantine 10、scanner_pipeline 8、unpacker 7、yara_engine 6 |
| `s8guard-pal` | 6 | 既有跨平台測試 |
| `s8guard-pal-win`（lib 單元測試） | 26 | **FC-10 新增 +2**（`process_monitor` 實機命令列與子程序監聽） |
| `s8guard-pal-win`（既有 6 個整合測試） | 47 | acl_pipe 2、anti_junction 12、authenticode 6、file_operations 14、process_control 4、shield_primitives 9 |
| `s8guard-updater`（lib 1 + integration 8） | 9 | 既有更新器測試 |
| `s8guard-daemon`（lib 單元測試） | 25 | 既有守護服務與護盾單元測試 |
| `s8guard-daemon`（`daemon_ipc_tests`） | 7 | 既有 Named Pipe IPC 測試 |
| `s8guard-daemon`（`shield_tests`） | 7 | 既有 FC-09 熱區與誘餌護盾測試 |
| `s8guard-daemon`（`behavior_shield_tests`） | 4 | **FC-10 新增 +4**（實機 E2E 告警／解碼／凍結／動態開關） |
| `s8guard-cli`（`cli_tests`） | 3 | 既有 CLI 測試 |
| **合計** | **200** | **0 failed, 0 ignored** |

### 實測效能指標（`behavior_shield_tests`）
- 子程序建立 → `BehaviorShield` 解碼 `-EncodedCommand` 並推播 `ALERT_ONLY` `ShieldAlert`：**53.45 ms**（含子程序啟動與 Named Pipe 傳輸）。
- 子程序建立 → `BehaviorShield` 判定 `BHV-002 (Critical)` 並完成 `SUSPENDED` 凍結與推播告警：**36.19 ms**。

### 誠實揭露之環境／略過項
1. **FC-10 本次新增之 20 項測試中，0 項略過**，全數於本機 Windows 實機執行通過。
2. **一般使用者權限降級路徑實測，高權限（Elevated / SYSTEM）跨 Session 監聽未於本機實測**：
   - 本機開發環境為非管理員標準使用者，`ProcessMonitor::new()` 實機以 `MonitorPrivilegeMode::StandardUser` 運行，已驗證遇到高權限系統程序時會靜默快取名稱並優雅略過、零崩潰且零日誌刷屏；`MonitorPrivilegeMode::Elevated`（可開啟其他 Session／提權程序控制碼）的邏輯已實作並編譯驗證，但需於提權環境或 Windows Service 模式（`FC-12`）實機驗收。
3. **既有其他 Crate 之本機環境限制（非本卡片改動）**：`s8guard-pal-win` 既有的 2 項檔案 Symlink 斷言因本機未開啟 Windows 開發人員模式（`os error 1314`）依原設計略過，與 FC-02 / FC-07 / FC-09 報告一致。

---

## 3. 額外強化與行為邊界說明

1. **預設保守安全策略**：
   - `AppConfig.behavior_shield_enabled` 預設為 `false`（與 `realtime_hot_folders_enabled`、`canary_shield_enabled` 一致）；自動凍結（`behavior_auto_suspend`）預設關閉（僅在 `shield_settings.json` 顯式設定 `behavior_auto_suspend: true` 或啟用 `auto_quarantine_critical: true` 時，才會對 `Critical` 規則命中執行凍結，其餘預設為 `ALERT_ONLY`），避免在未確認的開發環境意外凍結使用者工具。
2. **使用者模式輪詢的極短壽命程序邊界（User-Mode Trade-off）**：
   - 在無管理員權限模式下，Toolhelp32 快照差集預設每 `150 ms` 輪詢一次；極短壽命（例如執行 `< 20 ms` 即退出）的瞬逝命令可能在兩次快照之間結束而未被捕獲。
   - 若服務以管理員／`LocalSystem` 權限執行，未來可於 `s8guard-pal-win` 無縫疊加 ETW `Microsoft-Windows-Kernel-Process` 即時事件訂閱以達成零遺漏毫秒級捕獲，並維持上層 `ObservedProcessSpawn` 與 `behavior_rules` 介面 100% 不變。
3. **跨模組重用既有凍結程序裁決管線**：
   - 由 `BehaviorShield` 凍結的程序會直接寫入共用 `FrozenProcessRegistry`，因此 `DaemonState::frozen_processes()`、`resume_frozen_process(pid)` 與 `terminate_frozen_process(pid, quarantine_image)` 可統一管理 Canary 與 Behavior 兩大護盾凍結的程序。

---

## 4. 給架構師與下一張卡片的建議

1. **`DaemonStatus` 擴充建議（本次嚴格未更動既有結構）**：
   - 為避免影響既有結構體字面值與 `FC-08` UI 既有型別，本卡僅於 `s8guard-daemon::shields::ShieldStatus` 新增 `behavior_active: bool`，未修改 `s8guard_types::DaemonStatus`。建議後續更新 UI 戰情室時，於 `DaemonStatus` 新增 `#[serde(default)] pub behavior_shield_active: bool`，並在 `ui/src/lib/types.ts`、`DarkViews.tsx`、`LightPanels.tsx` 補上「行為護盾」開關與即時狀態指示燈。
2. **凍結程序 IPC 控制指令（延續 FC-09 建議）**：
   - 目前 Canary 與 Behavior 兩大護盾均已共用 `FrozenProcessRegistry`；補齊 `IpcRequest::{ListFrozenProcesses, ResumeFrozenProcess, TerminateFrozenProcess}` 後，UI 即可同時對勒索誘餌凍結與惡意命令列凍結的程序提供一鍵「終止並隔離」或「放行解凍」。
3. **提權服務模式 ETW 升級路徑**：
   - `FC-12` 完成 Windows Service (`LocalSystem`) 安裝封裝後，可在 `s8guard-pal-win::process_monitor` 依 `MonitorPrivilegeMode::Elevated` 自動啟用 ETW `Microsoft-Windows-Kernel-Process`（與 Kernel File I/O 共享同一 Session 以同時補足 FC-09 Restart Manager 的瞬逝關檔歸因），並在標準使用者模式下保持現行 Toolhelp32 + `NtQueryInformationProcess` 優雅降級路徑。
