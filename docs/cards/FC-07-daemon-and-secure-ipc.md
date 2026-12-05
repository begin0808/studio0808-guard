# FC-07：常駐守護服務 (`s8guard-daemon`)、排程節流器與 ACL 安全 Named Pipe IPC 伺服器

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：`FC-02`, `FC-06`
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-07-daemon-and-secure-ipc.md 實作 crates/s8guard-daemon（含前景模式、Windows Service 支援、定時更新排程與安全 Named Pipe IPC 雙向伺服器），通過整合測試後回報。`

---

## 1. 任務目標與範圍

實作 `crates/s8guard-daemon`，作為 **Studio0808 Guard** 背景常駐中樞，將 `s8guard-core`（掃描器與隔離區）、`s8guard-pal-win` 與 `s8guard-updater` 整合為一個高穩定、非同步（`tokio`）守護程序，並對本機 UI / CLI 提供受權限保護的雙向 IPC 介面。

---

## 2. 詳細規格要求

1. **雙執行模式支援**：
   - `s8guard-daemon --console`：前景開發與偵錯模式（輸出結構化 `tracing` 日誌，支援 `Ctrl+C` 優雅停機並儲存狀態，方便開發期與 UI 聯調，無須每次安裝系統服務！）。
   - `s8guard-daemon --service`：使用 `windows-service` crate 對接 Windows Service Control Manager (`SCM`)，支援 `Start`、`Stop`、`Shutdown` 控制事件。
2. **安全本地 IPC 伺服器（Windows Named Pipe + DACL 保護）**：
   - 預設管道名稱：`\\.\pipe\s8guard-ipc-v1`（單元測試支援傳入隨機唯一管道名如 `\\.\pipe\s8guard-test-<uuid>` 平行測試不衝突）。
   - **安全權限控制**：在 Windows 建立 Named Pipe 時設定安全描述元（SDDL，可委由 `s8guard-pal-win` 提供輔助函式），允許 `SY` (`SYSTEM`)、`BA` (`Built-in Administrators`) 與 `AU` / `IU`（本機互動式登入使用者）讀寫，明確**拒絕遠端網路匿名連線（`FILE_PIPE_REJECT_REMOTE_CLIENTS`）**，防止區域網路橫向移動攻擊！
   - **防權限濫用分級（選擇性強化）**：一般標準使用者可觸發掃描、檢視狀態與隔離清單；敏感設定變更（如關閉即時護盾或刪除白名單）記錄呼叫端資訊至稽核日誌。
3. **非同步任務與事件廣播 (`tokio::sync::broadcast`)**：
   - 處理 `ARCHITECTURE.md` 第 7 節所有 `IpcRequest`：
     - `GetStatus`（回傳引擎狀態、病毒碼版本號、最後更新時間、離線模式狀態、已隔離數量、各護盾開關）。
     - `StartScan { paths, scan_type }`（快速掃描：Downloads/Desktop/Temp/Startup；完整掃描；自訂路徑掃描）→ 背景啟動掃描任務並即時透過廣播串流推送 `IpcEvent::ScanProgress`、`ThreatDetected`、`ScanCompleted`。
     - `CancelScan { job_id }`。
     - `ListQuarantine` / `QuarantineFile` / `RestoreQuarantine` / `DeleteQuarantine`。
     - `CheckAndApplyUpdates`（手動立即更新）＋ **背景定時自動更新排程器**（預設每 6 小時檢查一次；若 `offline_mode == true` 自動跳過不發送請求）。
     - `GetConfig` / `UpdateConfig`（驗證 `AppConfig::validate()` 通過後原子寫入設定檔並即時生效）。

---

## 3. 資安紅線重點提醒

- 單一 IPC 連線讀取單行訊息時，必須使用 `AsyncBufRead` 搭配 `.take(1_048_576)` 限制單筆上限 `1 MB`，防止惡意程式傳入無限長無換行符號字串耗盡服務記憶體（OOM DoS）！
- 守護服務內任何單一客戶端斷線或掃描任務錯誤，不得影響其他連線或導致主迴圈退出。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. **真實 Named Pipe 客戶端 ↔ 伺服器端到端整合測試**：
   - 在測試中啟動守護服務 IPC 伺服器（綁定隨機測試 Pipe 名稱）→ 模擬客戶端連入發送 `GetStatus` → 發送 `StartScan` 掃描含動態組裝 EICAR 之暫存記憶體/測試目錄 → 驗證客戶端完整收到 `ScanProgress`、`ThreatDetected` 與 `ScanCompleted` 事件！
2. **超大封包防禦測試**：客戶端傳送 `1.5 MB` 垃圾資料，驗證伺服器安全拒絕該請求且服務本身繼續正常回應其他合法客戶端。
3. **優雅關機測試**：觸發 Shutdown 訊號時，正在執行的掃描能收到取消訊號並在時限內乾淨釋放資源退出。
4. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全數通過。
