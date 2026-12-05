# FC-07 施工交接報告 — 常駐守護服務 (`s8guard-daemon`)、定時排程器與 ACL 安全 Named Pipe IPC 伺服器

- **功能卡片**：`FC-07`（`docs/cards/FC-07-daemon-and-secure-ipc.md`）
- **實作範圍**：`crates/s8guard-daemon`（`#![forbid(unsafe_code)]`）、`crates/s8guard-pal-win`（新增 Win32 SDDL/DACL Named Pipe、受限目錄 DACL 保護與 Windows Service SCM 安全封裝）與工作區依賴宣告 `Cargo.toml`
- **資安紅線稽核**：
  - 全數新增與修改之 `.rs` 檔第 1 行皆含 `// SPDX-License-Identifier: MPL-2.0`。
  - **紅線 1（記憶體安全與 `unsafe` 嚴格隔離）**：`s8guard-daemon`（`lib.rs` 與 `main.rs` 雙入口）均於頂部宣告 `#![forbid(unsafe_code)]` 與 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo))]`；所有底層 Win32 SDDL/DACL、`CreateNamedPipeW` / `ServerOptions::create_with_security_attributes_raw`、`GetNamedPipeClientProcessId`、`SetSecurityInfo` 及 Windows SCM FFI 入口（`parse_service_arguments`）皆集中隔離於 `s8guard-pal-win`，每處 `unsafe` 均附完整 `// SAFETY:` 註解並由 `#![deny(clippy::undocumented_unsafe_blocks)]` 編譯期把關，所有 `LocalAlloc` 指標與 Win32 `HANDLE` 均由 RAII Drop Guard 釋放。
  - **紅線 2（防本地提權與反符號連結／Junction）**：Named Pipe 強制啟用 `PIPE_REJECT_REMOTE_CLIENTS`、`FILE_FLAG_FIRST_PIPE_INSTANCE`（防搶註管道）與受保護 DACL（`D:P`，明確拒絕 `NETWORK` 與 `ANONYMOUS`）；隔離區與更新目錄 DACL 保護函式 `protect_restricted_directory` 採先驗無 Reparse Point 祖先鏈 + `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` 最終路徑釘死後，直接對已驗證 Handle 呼叫 `SetSecurityInfo`（零 TOCTOU）；`config.json` 採反 Reparse Point 檢查與 `create_new + sync_all + rename` 原子寫入。
  - **紅線 3（防 DoS / 記憶體耗盡）**：IPC 雙端（Server 與 Client）均以 `AsyncReadExt::take(MAX_IPC_MESSAGE_BYTES + 1)` 搭配 `AsyncBufReadExt::read_until(b'\n', ...)` 強制單筆 NDJSON 訊息硬上限 `1 MiB`（`1_048_576` bytes），超限立即回傳 `IpcResponse::Error { message: "payload exceeds 1MB limit" }` 並切斷該惡意連線而不影響主迴圈與其他合法連線；同步掃描併發數上限為 `4` 個工作避免 CPU/I/O 耗盡。
  - **紅線 4（更新供應鏈防投毒與雲端／離線隱私）**：手動 `CheckAndApplyUpdates` 與背景 6 小時自動更新排程器均直接透過 `s8guard-updater::SignatureUpdater` 執行 Ed25519 嚴格驗簽與防降級；當 `offline_mode == true` 時於網路層前直接短路阻斷（排程器實機測試驗證 0 次 HTTP 請求）。
  - **紅線 5（測試安全）**：測試內 EICAR 樣本以 `0x55` XOR 混淆儲存並僅於記憶體組裝測試 `ScanEngine::scan_bytes`，磁碟整合測試使用無害合成 YARA/SHA-256 標記，未觸發宿主機 Windows Defender 誤殺。

---

## 1. 實作摘要與變更清單

### 新增與修改檔案
| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 於 `[workspace.dependencies]` 新增 `tokio`、`tracing`、`tracing-subscriber`、`windows-service = "0.8"` |
| `crates/s8guard-pal-win/Cargo.toml` | 修改 | 啟用 `windows-sys` 之 `Win32_Security_Authorization` 與 `Win32_System_Pipes`；新增選配 Feature `tokio-pipe`（`dep:tokio`）與 `win-service`（`dep:windows-service`），不增加 `s8guard-cli` 與 `s8guard-core` 的非必要依賴 |
| `crates/s8guard-pal-win/src/fs_guard.rs` | 修改 | 將既有的 `ensure_no_reparse_components` 開放為 `pub(crate)` 供 `acl_pipe.rs` 重用 |
| `crates/s8guard-pal-win/src/acl_pipe.rs` | 新增 | 封裝 Win32 SDDL/DACL 安全原語：`IPC_PIPE_SDDL`、`RESTRICTED_DIR_SDDL_STRICT`、`validate_local_pipe_name`、`create_secure_named_pipe_handle`、`create_secure_named_pipe_server`（`tokio-pipe`）、`named_pipe_client_pid`（稽核用）、`query_object_dacl_sddl` 及 Handle 級反 Junction 之 `protect_restricted_directory` |
| `crates/s8guard-pal-win/src/service.rs` | 新增 | 封裝 `windows-service` SCM Dispatcher（`win-service` Feature）：`run_windows_service`、`ServiceStatusReporter`（`StartPending`/`Running`/`StopPending`/`Stopped`）與 `ServiceLifecycleEvent`（`Stop`/`Shutdown`），使 `s8guard-daemon` 無須直接展開含 `unsafe` 的 `define_windows_service!` 巨集 |
| `crates/s8guard-pal-win/src/lib.rs` | 修改 | 匯出 `acl_pipe` 與 `service` 公開 API |
| `crates/s8guard-pal-win/tests/acl_pipe.rs` | 新增 | 2 項實機 Windows 整合測試：驗證 Named Pipe 實際核心物件 DACL 含 `D:P`、拒絕 `NU`/`AN`、允許 `SY`/`BA`、不含 `WD` 且首例防搶註生效；驗證 `protect_restricted_directory` 剝除 `WD`/`BU`/`AU` 且攔截真實 NTFS Directory Junction（含祖先 Junction）回傳 `ReparsePointBlocked` |
| `crates/s8guard-daemon/Cargo.toml` | 修改 | 引入 `s8guard-core`、`s8guard-pal`、`s8guard-updater`、`tokio`、`tracing`、`tracing-subscriber`、`clap` 等，於 `cfg(windows)` 啟用 `s8guard-pal-win` 之 `tokio-pipe` 與 `win-service` |
| `crates/s8guard-daemon/src/config_store.rs` | 新增 | 實作 `DaemonPaths::prepare`（防 Reparse Point 建目錄並於 Windows 套用受限 DACL 至 `quarantine/` 與 `updater/`）、`resolve_default_data_dir`、`load_or_init_config`（256 KiB 讀取上限）、`save_config_atomic` 及冷啟動清理過期歷史 `signatures-v*.sqlite`/`rules-v*.yar`（`cleanup_stale_updater_generations`） |
| `crates/s8guard-daemon/src/ipc_protocol.rs` | 新增 | 實作 `ServerMessage`（`#[serde(untagged)]` 零包裝相容 `IpcResponse`/`IpcEvent` 原生 NDJSON 契約）與 `read_bounded_ndjson_line`（`AsyncReadExt::take(1_048_577)` 防 OOM DoS） |
| `crates/s8guard-daemon/src/ipc_client.rs` | 新增 | 獨立無引擎依賴之可重用非同步 `IpcClient`（`Clone + Send + Sync`），支援 `ERROR_PIPE_BUSY` 退避重連、全套型別化 RPC 方法與 `subscribe_events()` 即時推播串流，專為後續 `FC-08` Tauri UI 與 CLI 直接重用設計 |
| `crates/s8guard-daemon/src/jobs.rs` | 新增 | `ScanJobManager`（併發上限 `4`、單任務取消 `cancel_job`、優雅停機全體取消與排空 `cancel_all_and_drain`）與 `resolve_scan_targets`（`Quick` 掃描 Downloads/Desktop/Temp/Startup、`Full` 掃描已掛載磁碟根目錄、`Custom` 自訂路徑） |
| `crates/s8guard-daemon/src/state.rs` | 新增 | `DaemonState` 組裝掃描引擎、加密隔離保險箱（啟動及熱更新後自動同步 `local_exclusions` 至 `SignatureHashStore`）、`SignatureUpdater`、完整 10 項 `IpcRequest` 處理器、敏感變更呼叫端 PID 稽核日誌與 `auto_quarantine_critical` 策略 |
| `crates/s8guard-daemon/src/server.rs` | 新增 | `RunningDaemon` 非同步 IPC 伺服器（Windows Named Pipe 預建下一等待實例防並發斷檔、非 Windows `0600` Unix Domain Socket）、兩階段優雅關機（先停收新連線與排程器→取消排空掃描並讓客戶端收到最終 `ScanCompleted(cancelled=true)`→再關閉客戶端連線）與 6 小時背景自動更新排程器 |
| `crates/s8guard-daemon/src/lib.rs` | 新增 | `#![forbid(unsafe_code)]`，統一匯出守護服務、排程器與可重用 `IpcClient` API |
| `crates/s8guard-daemon/src/main.rs` | 修改 | `#![forbid(unsafe_code)]`，以 `clap` 實作 `--console`（前景結構化日誌 + `Ctrl+C` 優雅停機）與 `--service`（Windows SCM 服務生命週期整合）雙執行模式 |
| `crates/s8guard-daemon/tests/daemon_ipc_tests.rs` | 新增 | 7 項端到端整合測試（涵蓋實機 Named Pipe `GetStatus`/`StartScan`/事件流 + RAM EICAR、`1.5 MiB` 含換行與無換行 DoS 攻擊防禦、優雅關機取消排空、互動式 `CancelScan`、隔離區與設定持久化生命週期、迴路 HTTP Ed25519 熱更新與排程器離線短路、以及真實 `s8guard-daemon --console` 子行程通訊測試） |

### 核心設計決策
1. **零包裝雙向 NDJSON 協定（`ServerMessage`）**：
   - 因 `s8guard_types::IpcResponse`（11 種變體）與 `IpcEvent`（5 種變體）的外部標籤名稱 100% 互斥，採用 `#[serde(untagged)] enum ServerMessage { Response(IpcResponse), Event(IpcEvent) }`，線上完全沿用 `s8guard-types` 原生 `to_ndjson_line()` 格式無需修改上游契約。
2. **`ScanStarted` 嚴格先於 `ScanProgress` 之因果順序保證**：
   - 處理 `IpcRequest::StartScan` 時，`DaemonState::dispatch_request` 先登記 `job_id` 並回傳 `DeferredScanLaunch`，由 `server.rs` 將 `IpcResponse::ScanStarted { job_id }` 寫入並 `flush()` 至管道後才正式 `spawn()` 掃描工作，杜絕極小目錄掃描時事件早於 `ScanStarted` 抵達的競態問題。
3. **非提權開發模式與高權限服務模式雙兼容之目錄 DACL**：
   - `protect_restricted_directory` 動態檢查執行期 Token 是否已提權或為 `SYSTEM`（`S-1-5-18`）：服務／管理員模式下套用嚴格 `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`；非提權 `--console`／測試模式下套用 `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<CurrentUserSID>)`（驗證 SID 格式後組合），同樣完全剝除 `Everyone`、`Users`、`Authenticated Users` 與 `NETWORK`，且不導致非提權開發流程失去自身 Vault 讀寫權。

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 強制自檢指令執行結果
於本機 Windows（`rustc 1.100.1` / `stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64）實機執行全數通過：

1. `cargo fmt --all -- --check`：✅ **PASS（0 格式差異）**
2. `cargo clippy --workspace --all-targets -- -D warnings`：✅ **PASS（0 警告、0 錯誤）**
3. `cargo test --workspace`：✅ **133 / 133 通過（0 失敗、0 ignored）**
   - `s8guard-daemon`：**11 / 11 通過**（單元 4 + `daemon_ipc_tests` 7，含實機 Windows Named Pipe 與 `s8guard-daemon --console` 真實子行程整合測試）
   - `s8guard-pal-win`：**52 / 52 通過**（單元 14［+3］+ **`acl_pipe` 2［+2］** + `anti_junction` 12 + `authenticode` 6 + `file_operations` 14 + `process_control` 4）
   - `s8guard-core`：**47 / 47 通過**
   - `s8guard-updater`：**9 / 9 通過**
   - `s8guard-pal`：**6 / 6 通過**
   - `s8guard-types`：**5 / 5 通過**
   - `s8guard-cli`：**3 / 3 通過**

### 誠實揭露之環境／略過項
- **本卡片（`s8guard-daemon` 與 `s8guard-pal-win::acl_pipe`）新增之 16 項測試中，0 項略過**，全數於本機 Windows 實機執行通過。
- **`--service` 真實 SCM 註冊端到端測試未於單元測試執行**：`s8guard-daemon --service` 完整串接 `windows-service` SCM 生命週期並通過編譯與 `clippy -D warnings` 驗證，但真實向 Windows Service Control Manager 註冊啟動服務（`sc.exe create` / `StartServiceCtrlDispatcherW`）需要管理員權限與系統服務表改動，未於非提權自動化單元測試中修改宿主機 SCM；建議於後續安裝封裝階段（`FC-12`）或提權驗收機以 `sc.exe create S8GuardDaemon binPath= "...\s8guard-daemon.exe --service"` 實測。
- **既有其他 Crate 之本機環境限制（非本卡片改動）**：`s8guard-pal` 與 `s8guard-pal-win` 內既有的檔案 Symlink 測試受限於本機未開啟 Windows 開發人員模式（`os error 1314`），行為與前序報告一致。

---

## 3. 額外強化與行為邊界說明

1. **防管道搶註與多客戶端無縫併發**：
   - 啟動首個 Named Pipe 實例必設 `FILE_FLAG_FIRST_PIPE_INSTANCE`，若惡意程式搶先建立同名管道會立即啟動失敗而不靜默掛載；每當一個客戶端連入，伺服器隨即預先建立下一個 `first_instance = false` 實例，避免並發連線出現瞬時 `ERROR_FILE_NOT_FOUND`。
2. **進度事件自適應節流（Anti-Flood）**：
   - 掃描前 25 個檔案與任何威脅檢出均即時廣播 `ScanProgress`（確保小規模掃描與測試零遺漏）；超過 25 個檔案後以 `50ms` 節流間隔推播進度，避免全碟掃描數十萬檔時淹沒前端 IPC 通道。
3. **行為邊界備註**：
   - **惡意超大封包處置**：當單一連線送出超過 `1 MiB` 垃圾位元組（無論有無換行符），伺服器會在不讀取剩餘串流的情況下立即回傳 `IpcResponse::Error { message: "payload exceeds 1MB limit" }` 並主動關閉該違規連線，防止剩餘垃圾資料破壞後續訊框邊界或引發 Slow-Loris 連線耗盡。
   - **背景排程初次觸發時機**：`run_auto_update_scheduler` 啟動後先消耗 `tokio::time::interval` 的即時首拍，等待一個完整週期（預設 6 小時）才觸發首次自動更新，避免剛開機時與網路就緒競態；使用者或前端 UI 可隨時透過 `IpcRequest::CheckAndApplyUpdates` 立即觸發。

---

## 4. 給架構師與下一張卡片的建議

1. **給 `FC-08`（Tauri v2 桌面戰情室 `ui/src-tauri`）IPC 客戶端重用建議**：
   - `crates/s8guard-daemon/src/ipc_client.rs` 與 `ipc_protocol.rs` 在設計上**零耦合 `s8guard-core` / `s8guard-updater`**（僅依賴 `s8guard-types` 與 `tokio`）。依據 `ARCHITECTURE.md` 第 2 節原則（`ui/src-tauri` 不載入肥大掃描引擎），建議於 `FC-08` 時可將 `ipc_protocol.rs` + `ipc_client.rs` 抽成極輕量工作區 Crate（例如 `crates/s8guard-ipc`）供 `s8guard-daemon`、`s8guard-cli` 與 `ui/src-tauri` 共同依賴，或在 `ui/src-tauri` 直接複用 `ipc_client.rs` 與 `IpcClient::subscribe_events()` 轉發至 Tauri `app.emit(...)`。
2. **關於 `s8guard_types::DaemonStatus` 契約觀察（未越界修改）**：
   - 本卡片嚴格維持 `s8guard_types::DaemonStatus` 原契約欄位（`version`、`db_version`、`offline_mode`、`active_scan_jobs`、`realtime_shield_active`、`canary_shield_active`、`uptime_seconds`）不更動既有測試；`DaemonState` 內部已同步追蹤 `last_update_at` 並可直接透過 `quarantine.count_entries()` 查詢已隔離數。若 `FC-08` / `FC-09` 儀表板希望單次 `GetStatus` 即取得 `last_update_at` 與 `quarantine_count`，架構師後續可在 `s8guard-types` 以 `#[serde(default)]` 向後相容擴充 `DaemonStatus`。
3. **給 `FC-10`（Phase 2 熱區監控與勒索誘餌護盾）整合建議**：
   - `DaemonState::publish_event(IpcEvent::ShieldAlert { ... })` 與 `DaemonState::current_config()` 已預留完畢，熱區監控與 Canary 護盾任務可直接掛載於 `run_daemon_supervisor` 之 `shutdown_rx` 生命週期內，共享相同的 `ScanEngine`、`QuarantineVault` 與 `IpcEvent` 廣播匯流排。
