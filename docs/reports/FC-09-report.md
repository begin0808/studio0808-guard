# FC-09 施工交接報告 — 熱區毫秒級即時監控（HotFolderWatcher）與勒索軟體誘餌護盾（CanaryShield）

- **功能卡片**：`FC-09`（`docs/cards/FC-09-hotfolder-and-canary-ransomware-shield.md`）
- **實作範圍**：`crates/s8guard-pal-win`（新增 Win32 原語）、`crates/s8guard-daemon`（新增 `shields/` 模組並掛載生命週期）。
- **未改動的部分**：
  - `s8guard-types` 的 IPC 契約零修改。本卡沿用既有的 `IpcEvent::ShieldAlert`、`DaemonStatus.realtime_shield_active` / `canary_shield_active`，以及 `AppConfig.realtime_hot_folders_enabled` / `canary_shield_enabled`。
  - `s8guard-core`、`s8guard-ipc`、`s8guard-updater`、`s8guard-cloud`、`ui/` 零修改。
- **資安紅線稽核（已用腳本逐項驗證）**：
  - **SPDX 標頭**：所有新增的 `.rs` 檔第 1 行皆為 `// SPDX-License-Identifier: MPL-2.0`。
  - **紅線 1（unsafe 隔離）**：
    - `s8guard-daemon` 的 `lib.rs` 與 `main.rs` 維持 `#![forbid(unsafe_code)]`，daemon 內 `unsafe` 出現次數為 0。
    - 全部 Win32 FFI 封裝在 `s8guard-pal-win`，包括 `ReadDirectoryChangesW`、`RmStartSession` / `RmRegisterResources` / `RmGetList` / `RmEndSession`、`SHGetKnownFolderPath`、`QueryFullProcessImageNameW`、`GetProcessTimes`、`SetFileInformationByHandle`。
    - 新增與修改檔案的 `unsafe` 區塊與 `// SAFETY:` 註解數量一一對應：

      | 檔案 | `unsafe` / `SAFETY` |
      |---|---|
      | `dir_watch.rs` | 8 / 8 |
      | `restart_manager.rs` | 4 / 4 |
      | `known_folders.rs` | 3 / 3 |
      | `process.rs` | 8 / 8 |
      | `fs_guard.rs` | 3 / 3 |

    - 生產程式碼零 `unwrap` / `expect` / `panic!` / `todo!`。
  - **紅線 2（Anti-LPE / Anti-Junction）**：
    - 監控根目錄、誘餌佈署、隱藏屬性設定、誘餌刪除全部走控制碼層級的 Reparse Point 拒絕，詳見 §3.2。
    - 誘餌清單（manifest）存放在受限 DACL 目錄 `data_dir/shields/`；清除時**只刪除誘餌檔名**，竄改 manifest 也無法誘騙特權服務刪除任意檔案。
  - **紅線 3（Anti-DoS）**：
    - 待處理路徑上限 8192；近期快取上限 4096 筆，有效期 30 分鐘。
    - 掃描佇列容量 512，滿載時捨棄並計數，不阻塞監看執行緒。
    - Restart Manager 查詢上限為 256 個資源、1024 個程序。
    - 誘餌讀取上限 16 MiB；寫入中檔案最長延後 30 秒。
    - 單檔大小與壓縮檔限制沿用 FC-04 掃描引擎。
  - **紅線 4（雲端隱私）**：護盾不發出任何網路請求，掃描一律走既有的 `ScanEngine`（離線模式短路行為不變）。
  - **紅線 5（測試安全）**：
    - 專案內無 EICAR 明文與任何真實樣本。
    - 熱區測試改用自訂合成 YARA 規則標記 `STUDIO0808_GUARD_FC09_SYNTHETIC_HOTFOLDER_MARKER_42817`。
    - 勒索模擬子程序是測試執行檔自身以環境變數重新啟動的無害 helper：只覆寫誘餌並寫心跳檔。

---

## 1. 實作摘要與變更清單

### 1.1 `crates/s8guard-pal-win`（Win32 原語，唯一允許 `unsafe` 之處）

| 檔案 | 變更 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | `windows-sys` 新增 4 個 feature：`Win32_System_Com`、`Win32_System_IO`、`Win32_System_RestartManager`、`Win32_UI_Shell` |
| `src/dir_watch.rs` | **新增** | `DirectoryWatcher`：以重疊 I/O 呼叫 `ReadDirectoryChangesW`，詳見下方說明 |
| `src/restart_manager.rs` | **新增** | `processes_using_files` / `processes_using_file`：RAII `RmSession`（Drop 時呼叫 `RmEndSession`）；`RmGetList` 遇 `ERROR_MORE_DATA` 會重試；回傳 `FileLockingProcess{pid, start_time, app_name, service_short_name, app_kind, session_id}`。其中 `start_time` 是防 PID 重用的身分釘 |
| `src/process.rs` | 重寫 | 硬性保護名單與身分驗證，詳見 §3.1；新增 `ProcessIdentity`、`query_process_identity`、`is_self_product_image`、`suspend_process_verified` / `terminate_process_verified(pid, Option<creation_time>)` |
| `src/known_folders.rs` | **新增** | `known_folder_path(KnownFolder)`：透過 `SHGetKnownFolderPath` 解析 Downloads / Desktop / Documents / Pictures / Startup / CommonStartup，可正確處理 OneDrive 重新導向；`CoTaskMemFree` 以 RAII 釋放 |
| `src/fs_guard.rs` | 擴充 | 新增 3 個函式：`set_hidden_attribute`（控制碼層級設定隱藏屬性，拒絕 Reparse Point）、`is_file_write_locked`（寫入完成探測）、`resolve_final_path`（只用於排除清單比對，不用於檔案操作） |
| `src/platform.rs` | 擴充 | `WindowsPlatform` 新增上述方法的轉接 |
| `src/lib.rs` | 修改 | 匯出新模組與型別 |
| `tests/shield_primitives.rs` | **新增** | 9 個實機 Win32 整合測試 |

`DirectoryWatcher` 的設計重點：
- 開啟時以 `FILE_FLAG_BACKUP_SEMANTICS | OPEN_REPARSE_POINT | OVERLAPPED` 開啟，拒絕本身或祖先為 Junction 的根目錄。
- OVERLAPPED 結構與緩衝區固定在堆積上。
- Drop 時先 `CancelIoEx`，再以 `GetOverlappedResult(bWait=TRUE)` 確認 I/O 已結束；無法確認時寧可洩漏記憶體，也不讓核心寫入已釋放的緩衝區。
- `FILE_NOTIFY_INFORMATION` 以安全的邊界檢查解析，惡意或截斷的緩衝區不會 panic。
- 過濾條件為 FILE_NAME | LAST_WRITE | SIZE，不監看 LAST_ACCESS，因此護盾自己的唯讀掃描不會觸發事件。

### 1.2 `crates/s8guard-daemon`（零 `unsafe`）

| 檔案 | 變更 | 核心職責 |
|---|---|---|
| `src/shields/mod.rs` | **新增** | `ShieldManager`（見下方說明）、`ShieldSettings`、`FrozenProcessRegistry`、`cleanup_canaries_in_data_dir`，以及統計快照 `HotFolderStatsSnapshot` / `CanaryStatsSnapshot` |
| `src/shields/debounce.rs` | **新增**（平台無關） | `EventDebouncer`：300ms 合併、寫入中延後、上限保護；`RecentScanCache`：以 `(路徑, 大小, 修改時間)` 為鍵；`PathExclusions`：不分大小寫的路徑前綴比對；熱區策略 `classify_candidate`：`.crdownload`、`.part` 等暫存下載檔跳過，巢狀目錄只掃高風險副檔名或 PE 檔頭 |
| `src/shields/watch_thread.rs` | **新增** | 每個監控根目錄一條執行緒，啟動時以握手**先送出第一個核心讀取**才回報就緒，消除「護盾啟動到開始監看之間」的事件遺漏窗口 |
| `src/shields/hot_folder.rs` | **新增** | `HotFolderShield`：協調執行緒依序執行去抖動 → 排除清單 → 誘餌檔名過濾 → 策略判斷 → 寫入鎖延後 → 佇列；掃描工作執行緒依序執行快取 → `ScanEngine::scan_file` → `ThreatDetected` + `ShieldAlert` → 可選自動隔離 |
| `src/shields/canary_content.rs` | **新增** | 擬真誘餌產生器，詳見下方說明 |
| `src/shields/canary.rs` | **新增** | `CanaryShield`：佈署、竄改偵測、Restart Manager 歸因、凍結與告警、自癒重新佈署、清除；`decide_response` 決策政策；`resume_frozen` / `terminate_frozen`（終止時可選隔離兇手映像檔） |
| `src/state.rs` | 修改 | 詳見下方說明 |
| `src/server.rs` | 修改 | `RunningDaemon::start` 初始化後呼叫 `reconcile_shields()`；supervisor 關閉監聽後呼叫 `shutdown_shields()` |
| `src/config_store.rs` | 修改 | `read_file_bounded_safe` / `write_atomic_safe` 改為 `pub(crate)`，供 manifest 與 settings 重用 |
| `src/lib.rs` | 修改 | 新增 `pub mod shields;` 與相關匯出 |
| `src/main.rs` | 修改 | 新增 `--cleanup-canaries [--data-dir]` 一鍵清除指令，供解除安裝程式使用；與 `--console` / `--service` 互斥 |
| `Cargo.toml` | 修改 | 新增 `zip = { workspace = true }`（版本沿用 workspace，用於產生 OOXML 誘餌） |
| `tests/shield_tests.rs` | **新增** | 7 個端到端護盾測試，含無害模擬勒索子程序凍結測試 |

`ShieldManager` 的職責：
- 以 `reconcile(&AppConfig)` 冪等地啟動或停止兩個護盾。
- 以原子旗標回報狀態。
- 提供 `shutdown()`。
- 提供 `resume_frozen_process` / `terminate_frozen_process`，且只允許操作本護盾凍結過的 PID。

`canary_content.rs` 產生的誘餌：
- 合法的微型 `.xlsx` / `.docx`（OOXML zip，Stored）、xref 表正確的 `.pdf`，以及說明檔 `!00_README_Studio0808_Guard_Decoy_s8canary.txt`。
- 每次佈署都會嵌入一組 256-bit 隨機標記 `S8CANARY-<64 hex>`。
- 檔名以 `!00_` 開頭排在最前，例如 `!00_Financial_Backup_2026_s8canary.xlsx`。

`state.rs` 的變更：
- `DaemonState` 持有 `Arc<ShieldManager>`。
- 設定改為 `Arc<RwLock<AppConfig>>`，與護盾共用。
- `build_status` 讀取護盾的真實狀態。
- `apply_config_update` 在回 `Ack` 前會先 `reconcile_shields()`，因此 `UpdateConfig` 能即時啟停護盾。

### 1.3 核心流程

**熱區護盾**

```
ReadDirectoryChangesW ─► watch_thread ─► 協調執行緒
   └─ EventDebouncer（300ms 合併，同路徑 N 次事件 → 1 次）
   └─ 排除：Guard 資料目錄／隔離區／日誌（原始路徑 + 最終路徑兩種形式）、誘餌檔名
   └─ 寫入中？（共用 READ|DELETE 開啟遇 SHARING_VIOLATION）→ 延後 250ms 再檢（上限 30s）
   └─ 近期乾淨快取 (path,size,mtime) 命中 → 跳過
   └─ ScanEngine::scan_file ─► Malicious ─► ThreatDetected + ShieldAlert{shield_type:"HotFolderShield"}
                                       └─ auto_quarantine_critical && Critical → 自動隔離
```

**誘餌護盾**

```
誘餌 Modify / Delete / Rename(.locked/.encrypted) / 新增衍生加密副本
   └─ 內容雜湊比對 manifest（避免僅屬性變更誤報）
   └─ Restart Manager 反查持有者（重試 0/25/50/100ms，過濾自身 PID）
   └─ query_process_identity(pid) → decide_response
        ├─ 受保護程序／自身產品 → ShieldAlert "ALERT_ONLY ..."（絕不凍結）
        └─ 其他 → suspend_process_verified(pid, RM start_time) → ShieldAlert "SUSPENDED ..."
   └─ 10 秒後自癒：重新佈署被破壞的誘餌
```

`ShieldAlert.action_taken` 以固定前綴開頭，方便 UI 分類：

| 前綴 | 意義 |
|---|---|
| `SUSPENDED` | 已凍結兇手程序 |
| `ALERT_ONLY` | 受保護或自身程序，只告警不凍結 |
| `FREEZE_FAILED` | 凍結失敗 |
| `RESUMED` | 已解凍放行 |
| `TERMINATED` | 已終止 |
| `DETECTED` | 熱區偵測到威脅，等待使用者處置 |
| `QUARANTINED` | 熱區偵測到威脅並已自動隔離 |

### 1.4 預設監控範圍

- **熱區**：

  | 路徑 | 遞迴 | 掃描策略 |
  |---|---|---|
  | Downloads、Desktop | 是 | 頂層掃全部檔案；子目錄只掃高風險類型或 PE |
  | `%TEMP%`、`%LOCALAPPDATA%\Temp` | 是 | 只掃高風險類型或 PE |
  | Startup、CommonStartup | 否 | 全部檔案 |

  路徑以 Known Folder API 解析。
- **誘餌**：佈署於 Documents、Pictures、Desktop，系統位置一律拒絕。
- **自訂增減**：在 `data_dir/shields/shield_settings.json` 設定。格式為 `deny_unknown_fields`，每類最多 32 筆，路徑必須是本機絕對路徑。

---

## 2. 自檢與測試結果（誠實揭露）

測試環境為 Windows 11 Home 10.0.26300（一般使用者權限，非系統管理員，未開啟開發人員模式）。

| 指令 | 結果 |
|---|---|
| `cargo fmt --all -- --check` | ✅ 通過（無差異） |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ 通過（0 warning） |
| `cargo test --workspace` | ✅ **180 passed / 0 failed / 0 ignored**（預設平行執行） |

### 2.1 各測試套件明細

| Crate / 測試檔 | 通過數 |
|---|---|
| `s8guard-cli` `cli_tests` | 3 |
| `s8guard-core`（hash_db 7、pe_heuristics 9、quarantine 10、scanner_pipeline 8、unpacker 7、yara_engine 6） | 47 |
| `s8guard-daemon` lib 單元測試（**FC-09 新增**：debounce、canary 政策、誘餌內容） | 25 |
| `s8guard-daemon` `daemon_ipc_tests` | 7 |
| `s8guard-daemon` `shield_tests`（**FC-09 新增**） | 7 |
| `s8guard-pal` | 6 |
| `s8guard-pal-win` lib 單元測試（含 FC-09 dir_watch 解析與 known_folders） | 24 |
| `s8guard-pal-win`（acl_pipe 2、anti_junction 12、authenticode 6、file_operations 14、process_control 4） | 38 |
| `s8guard-pal-win` `shield_primitives`（**FC-09 新增**） | 9 |
| `s8guard-types` | 5 |
| `s8guard-updater`（lib 1 + updater_tests 8） | 9 |
| **合計** | **180** |

`ui/` 未修改，因此本卡未重跑 `npm run check` / `build`。

### 2.2 驗收標準對照

**AC-1：熱區落盤即時攔截 + 防事件風暴**
- 對應測試：`hot_folder_burst_of_20_writes_is_debounced_into_one_scan_and_alerts_within_1s`。
- 實測：最後一次寫入到 `ShieldAlert` 只需 **305.5 ms**（門檻 < 1 s）。
- 20 次連續寫入共收到 42 個核心事件，其中 40 個被合併，實際只掃描 2 次（1 次是前置乾淨檔、1 次是突發寫入檔），告警 1 次。

  `[FC-09 metric]` 統計輸出如下：
  ```
  [FC-09 metric] hot-folder alert latency after last burst write: 305.5204ms
  [FC-09 metric] hot-folder stats after burst: HotFolderStatsSnapshot { events_received: 42, events_coalesced: 40,
                 events_excluded: 0, events_dropped: 0, overflows: 0, write_deferrals: 0, skipped_transient: 0,
                 skipped_policy: 0, cache_hits: 0, scans_performed: 2, alerts_raised: 1 }
  ```

**AC-2：無害模擬勒索子程序秒級凍結**
- 對應測試：`simulated_ransomware_child_is_frozen_alerted_and_terminated`。
- 流程：
  1. 在暫存資料夾佈署誘餌。
  2. 測試執行檔以 helper 模式產生子程序，覆寫誘餌並保持開啟，同時持續寫心跳檔。
  3. 護盾偵測竄改，以 Restart Manager 歸因到子程序 PID，凍結後送出 `SUSPENDED` 告警（PID 正確）。
  4. 驗證心跳停止，代表程序確實被凍結。
  5. 經 `terminate_frozen_process` 終止，結束碼為 `0x808`，子程序清理完畢。
- 實測：從產生子程序到收到 `SUSPENDED` 告警只需 **264.1 ms**，且這段時間還包含子程序本身的啟動時間。

**AC-3**：fmt / clippy / test 全數通過（見上表）。

**其他 FC-09 測試**

`shield_tests` 中的其餘測試：

| 測試 | 驗證內容 |
|---|---|
| `hot_folder_never_scans_guard_data_or_decoys` | 自身目錄與誘餌永不觸發掃描 |
| `update_config_toggles_shields_live_and_decoys_are_cleaned_up` | `UpdateConfig` 即時啟停護盾，`DaemonStatus` 旗標真實反映；每個資料夾 4 個隱藏誘餌，關閉後全部清除，manifest 也一併移除 |
| `guard_never_freezes_itself_and_deleted_decoys_heal` | 護盾不會凍結自己，被刪除的誘餌會自癒 |
| `deployed_decoys_are_clean_for_the_scan_engine` | 誘餌本身不會被掃描引擎誤判 |

`shield_primitives` 9 個測試涵蓋：
- 建立、修改、重新命名、刪除事件。
- 唯讀掃描不產生事件。
- 拒絕 Junction 根目錄與祖先。
- 帶未完成讀取時 Drop 仍能即時結束。
- 監看器可跨執行緒移動。
- Restart Manager 歸因正確，且 `start_time` 與 `GetProcessTimes` 一致。
- 驗證式凍結會拒絕過期的建立時間（防 PID 重用）。
- 設定隱藏屬性時不跟隨 Junction。
- 最終路徑解析可看穿 Junction。

### 2.3 略過項與未涵蓋項（誠實揭露）

1. **Symlink 斷言略過 2 項（FC-02 既有測試，非本卡新增）**：
   - 受影響的是 `anti_junction.rs` 的 `file_symlinks_are_blocked_when_creatable` 與 `dangling_file_symlink_is_not_written_through_when_creatable`。
   - 原因：本機未開啟 Windows 開發人員模式，建立 symlink 回傳 `os error 1314`（用戶端沒有這項特殊權限）。
   - 測試本身標記為通過，只有 symlink 部分的斷言被略過；Junction 版本的對應測試全數實際執行並通過。
2. **Windows 服務模式（SCM / LocalSystem）未實機驗證**：所有護盾測試都以 console 模式在一般使用者帳號下執行，未以 `--service` 安裝實測。已知行為見 §3.3 第 3 點。
3. **未涵蓋的情境**：
   - OneDrive 重新導向的實機路徑只靠 API 層面支援，本機未設定 OneDrive Known Folder Move，無法實測。
   - 網路磁碟上的監看未測試，設計上也拒絕非本機路徑。

---

## 3. 額外強化與行為邊界說明

### 3.1 程序凍結安全（超出卡片要求的部分）

**硬性保護名單在 pal-win 底層強制執行**
- 在開啟程序控制碼之後、凍結或終止之前，以**同一個控制碼**查詢映像名稱並比對，查詢失敗時一律拒絕操作（fail closed）。因此即使 daemon 上層邏輯有誤，也無法凍結受保護程序。
- 名單比卡片要求的更完整：
  - 核心：System、Registry、smss、csrss、wininit、winlogon、services、lsass、LsaIso、svchost、fontdrvhost、dwm。
  - 桌面外殼：explorer、sihost、ctfmon、taskhostw、RuntimeBroker、ShellExperienceHost、StartMenuExperienceHost、SearchHost、TextInputHost。
  - 搜尋索引：SearchIndexer、SearchProtocolHost、SearchFilterHost。
  - Defender：MsMpEng、NisSrv、MpDefenderCoreService、SecurityHealthService / Systray。
  - 自身：所有 `s8guard*` 程序。
- **行為變更提醒**：FC-02 既有的 `suspend_process` / `terminate_process` 現在也受此名單約束。既有測試全數通過，未破壞相容性。

**防 PID 重用**
- 以 Restart Manager 回報的程序啟動時間為身分釘：`suspend_process_verified` 在同一控制碼上比對 `GetProcessTimes`，不一致就拒絕。
- 解凍與終止只允許操作本護盾凍結過、且身分仍相符的 PID。

**偽裝偵測**
- 若受保護名稱的程序位於 `%SystemRoot%` 之外（例如 `C:\Users\x\svchost.exe`），仍維持**只告警不凍結**，以遵守硬性名單；但告警文字會加註 masquerade 可疑提示，交由使用者判斷。

**終止並隔離兇手**
- `terminate_frozen_process(pid, quarantine_image=true)` 會在終止後隔離其映像檔，威脅名稱為 `Behavior.Ransomware.CanaryTrap`。
- 拒絕隔離系統目錄內的檔案與 OS 廠商簽章的二進位檔。
- 終止後映像檔可能仍被鎖定，因此最多重試 20 × 100 ms。

### 3.2 防 LPE / 防 Junction

- 監控根目錄：拒絕本身或任一祖先為 Reparse Point 的目錄，開啟後再以控制碼驗證最終路徑。
- 誘餌佈署：使用 FC-02 的 `safe_restore_file`（不跟隨 Reparse Point），再以控制碼層級設定隱藏屬性。
- 誘餌清除：只接受誘餌或其衍生檔名（`*s8canary*`），大小上限 16 MiB，並走 `safe_extract_and_delete`（Anti-Junction）。
- 排除清單比對同時使用原始路徑與 `GetFinalPathNameByHandleW` 最終路徑，防止繞道 Junction 讓護盾掃描自身資料目錄而形成迴圈。最終路徑只用於比對，絕不用於檔案操作。
- 自訂誘餌資料夾拒絕系統位置（Windows、Program Files、ProgramData 等）。

### 3.3 行為邊界與取捨

1. **Restart Manager 的本質限制**：Restart Manager 只能查到**目前仍開啟**誘餌的程序。若勒索程式「開檔、加密、關檔」速度極快，在歸因前就已釋放控制碼，護盾只會送出 `ALERT_ONLY`（附「無法歸因」說明）並自癒誘餌，不會凍結任何程序。**這不會誤凍其他程序**，但確實存在偵測漏洞。完整的事後歸因需要 ETW File I/O（建議 FC-10 處理）。
2. **寫入完成探測的副作用**：`is_file_write_locked` 以共用 READ|DELETE 開啟檔案，會在瞬間拒絕其他寫入者共用，時間約 1 個系統呼叫。極少數不重試的寫入程式可能因此遇到一次 sharing violation。
3. **服務模式的限制**：以 LocalSystem 執行時，Known Folder 會解析到 `systemprofile`，因此 Documents / Desktop 等誘餌資料夾在服務模式下會被跳過（系統位置拒絕規則），只剩自訂資料夾有效。依使用者工作階段佈署屬於 FC-12（服務安裝）的範疇。
4. **緩衝區溢位**：`ReadDirectoryChangesW` 緩衝區溢位時，只重掃監控根目錄頂層中近期修改的檔案，不遞迴全掃，以免造成 I/O 風暴。
5. **daemon 關閉時不自動解凍**：被凍結的程序在 daemon 關閉後**維持凍結**（會寫入警告日誌），以免勒索程序在服務重啟的空窗期恢復執行；使用者可用工作管理員或下次啟動的 UI 處理。誘餌則一律清除。
6. **兩個護盾預設關閉**：`realtime_hot_folders_enabled` / `canary_shield_enabled` 預設為 `false`，與既有的 `AppConfig` 預設值一致。
7. **一鍵清除**：
   - 關閉 Canary 護盾或 daemon 關閉時，自動依 manifest 清除誘餌。
   - `s8guard-daemon --cleanup-canaries` 可離線清除；未指定 `--data-dir` 時會同時清理服務與 console 兩個預設資料目錄。
8. **誘餌的誤報控制**：
   - 竄改判定以內容雜湊為準，僅屬性變更（例如備份軟體清除封存位元）不會觸發。
   - 熱區護盾會排除誘餌檔名，避免兩個護盾互相觸發。
   - 誘餌本身經掃描引擎驗證為乾淨。
9. **告警節流**：同一誘餌的連續事件在短時間內合併處理，護盾自己重新佈署誘餌時有寬限窗口，不會觸發自身告警。

---

## 4. 給架構師與下一張卡片的建議

本卡未修改 `s8guard-types`，以下皆為建議，留待架構師裁示。

1. **IPC 契約缺口（建議由 FC-08 後續或新卡補齊）**：
   - 卡片要求使用者能選擇「終止並隔離」或「解凍放行」，daemon 端 API 已備妥：`DaemonState::resume_frozen_process(pid)`、`terminate_frozen_process(pid, quarantine_image)`、`frozen_processes()`。
   - `IpcRequest` 尚缺 `ResumeFrozenProcess { pid }`、`TerminateFrozenProcess { pid, quarantine: bool }`、`ListFrozenProcesses` 三個變體。補上後只需在 `state.rs` 的 dispatch 增加三行轉接。
2. **`ShieldAlert` 結構化**：
   - 目前 `action_taken` 是字串，UI 需要解析前綴，例如以 `SUSPENDED` 顯示紅色警報與「終止／放行」按鈕。
   - 建議新增 `severity` 與 `action: ShieldAction` 列舉欄位。
   - FC-08 的型別範例用 `shield_type: "canary"`，本卡實際送出 `"CanaryShield"` / `"HotFolderShield"`（常數 `CANARY_SHIELD` / `HOT_FOLDER_SHIELD`）。FC-08 前端以通用字串顯示，不受影響，但建議在契約中固定為常數或列舉。
3. **`AppConfig` 擴充**：自訂熱區與誘餌資料夾目前放在 `shield_settings.json`，因為未擴充 types。若要讓 UI 可編輯，建議將這 4 組清單（熱區新增／排除、誘餌資料夾新增／排除）納入 `AppConfig`，並沿用本卡的 `sanitize_settings` 驗證規則。
4. **FC-10（ETW / 行為監控）**：
   - 建議以 ETW Kernel File I/O 補足 Restart Manager「已關檔即無法歸因」的漏洞（§3.3 第 1 點）。
   - 可直接重用 `decide_response`、`FrozenProcessRegistry` 與 `suspend_process_verified` 的身分釘機制。
5. **FC-12（服務安裝 / 解除安裝）**：
   - 解除安裝程式必須呼叫 `s8guard-daemon --cleanup-canaries`。
   - 服務模式需設計依使用者工作階段佈署誘餌的方式，例如由 UI 以使用者權限回報 Known Folder，再由服務驗證後佈署。
6. **UI 端**：建議在儀表板顯示「已凍結程序」清單，以及 `HotFolderStatsSnapshot` / `CanaryStatsSnapshot` 統計。這需要先補第 1 點的 IPC。
