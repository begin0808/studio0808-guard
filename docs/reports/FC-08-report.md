# FC-08 施工交接報告 — Tauri v2 雙風格桌面介面（`ui/`）：☀️ 明亮樸實模式 ＋ 🌙 暗黑科技戰情室

- **功能卡片**：`FC-08`（`docs/cards/FC-08-tauri-security-dashboard-ui.md`）
- **實作範圍**：`ui/`（React 19 + TypeScript 7 + Tailwind CSS 4 + Lucide Icons + Vite 8）、`ui/src-tauri/`（Tauri v2 獨立 Cargo 套件 `s8guard-ui`）、根目錄 `Cargo.toml`（僅新增 `[workspace] exclude = ["ui/src-tauri"]`）
- **未改動任何既有 Crate**：`s8guard-types`、`s8guard-daemon`、`s8guard-core` 等 FC-01～FC-07 程式碼零修改；IPC 客戶端為參照 `ipc_protocol.rs` / `ipc_client.rs` 協定於 `ui/src-tauri` 內獨立重寫的輕量版本。
- **資安紅線稽核**：
  - 全部新增 `.rs`、`.ts`、`.tsx`、`.mjs` 檔第 1 行皆為 `// SPDX-License-Identifier: MPL-2.0`（已以腳本逐檔驗證）。
  - **紅線 1（記憶體安全）**：`s8guard-ui` 的 `lib.rs`、`main.rs`、`build.rs` 皆宣告 `#![forbid(unsafe_code)]`；`lib.rs` 另加 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo))]`。`tauri::generate_context!` / `generate_handler!` 展開後亦通過 `forbid(unsafe_code)`。生產程式碼零 `unwrap/expect/panic!/todo!`（`build.rs` 失敗時以 `eprintln!` + `exit(1)` 處理）。
  - **紅線 2（Anti-LPE / Anti-Symlink）**：UI 永遠以標準使用者權限執行、從不提權。一鍵啟動 daemon 只從固定可信位置解析執行檔（`S8GUARD_DAEMON_PATH`、UI 執行檔同目錄、debug 組建限定的 workspace `target/`），並以 `symlink_metadata` + `FILE_ATTRIBUTE_REPARSE_POINT` 拒絕 Symlink／Junction；前端無法傳入可執行檔路徑。日誌檔若為 Reparse Point 則拒寫。
  - **紅線 3（Anti-DoS）**：橋接層 IPC 讀取以 `AsyncReadExt::take(MAX_IPC_MESSAGE_BYTES + 1)` 強制單訊框 1 MiB 上限（與 daemon 相同）；送出端經 `encode_ndjson` 檢查上限；掃描目標上限 256 筆、路徑長度上限 32,767、威脅名稱上限 256 字元；前端事件紀錄／威脅清單／歷史皆有筆數上限（200/200/20）。
  - **紅線 4（雲端隱私）**：UI 不發出任何網路請求（CSP `connect-src ipc: http://ipc.localhost`，無遠端來源）；`offline_mode` 開啟時 UI 停用「立即檢查更新」，離線更新包匯入仍可用（daemon 端本來就允許）。
  - **紅線 5（測試安全）**：未在專案任何位置放入 EICAR、惡意樣本或可觸發內建 YARA 規則的檔案；實機驗證改用真實快速掃描（見第 2 節）。

---

## 1. 實作摘要與變更清單

### 1.1 新增與修改檔案

| 檔案路徑 | 變更類型 | 核心職責 |
|---|---|---|
| `Cargo.toml` | 修改 | 新增 `exclude = ["ui/src-tauri"]`，Tauri/WebView2 依賴樹不進入根 `cargo test --workspace` |
| `ui/src-tauri/Cargo.toml` | 新增 | 獨立 `[workspace]`；正式依賴僅 `s8guard-types`（path）＋ `tauri`(tray-icon)、`tauri-plugin-dialog`、`tokio`、`serde(_json)`、`thiserror`、`uuid`。`cargo tree` 驗證：專案內僅連入 `s8guard-types`，**無** `s8guard-core` / `yara-x` / `rusqlite` / `goblin` / `s8guard-pal-win` |
| `ui/src-tauri/build.rs` | 新增 | `tauri_build::AppManifest::commands(...)` 登錄 14 個 App 指令 → 每個指令預設拒絕，僅能經 capability 明確授權 |
| `ui/src-tauri/capabilities/main-window.json` | 新增 | 最小權限：`core:event:allow-listen/unlisten`、`dialog:allow-open` 與 14 個 `allow-<command>`；**無** shell / fs / http / opener / event emit |
| `ui/src-tauri/tauri.conf.json` | 新增 | `identifier = com.studio0808.guard`、嚴格 CSP（見 3.1）、`devCsp`（僅 Vite HMR 開發用）、`freezePrototype: true`、`withGlobalTauri: false`、NSIS 封裝設定與圖示 |
| `ui/src-tauri/src/ipc_client.rs` | 新增 | 輕量 NDJSON IPC 客戶端：`untagged ServerMessage`、`read_bounded_ndjson_line`（1 MiB）、FIFO 回應配對（逾時請求保留佇列位以防錯位）、`ERROR_PIPE_BUSY` 退避、`closed_watch()` 斷線偵測、本機管道名稱驗證（拒絕 `\\host\pipe\...`） |
| `ui/src-tauri/src/bridge.rs` | 新增 | 連線監督器：主連線事件轉發為前端事件 `s8guard://daemon-event`、每 2 秒重連探測並發出 `s8guard://connection`、長時操作（線上／離線更新）改用**獨立短連線**避免阻塞狀態輪詢與事件推播 |
| `ui/src-tauri/src/commands.rs` | 新增 | 14 個 Tauri 指令，一對一對應 `IpcRequest`（含 `ApplyOfflineUpdate { bundle_dir }`）；`UpdateConfig` 送出前先執行 `AppConfig::validate()`；`launch_daemon` 啟動後輪詢管道最多 15 秒並回報子行程結束碼與日誌路徑 |
| `ui/src-tauri/src/validation.rs` | 新增 | 路徑閘門：必須為絕對路徑、僅允許本機磁碟（`C:\`、`\\?\C:\`），拒絕 UNC／`\\?\UNC\`／裝置路徑（`\\.\PhysicalDrive0`）、`..` 元件、控制字元；UUID 與威脅名稱驗證 |
| `ui/src-tauri/src/daemon_launcher.rs` | 新增 | `s8guard-daemon --console` 背景啟動（`CREATE_NO_WINDOW \| CREATE_NEW_PROCESS_GROUP`），輸出寫入 `%LOCALAPPDATA%\Studio0808Guard\ui-logs\daemon-console.log` |
| `ui/src-tauri/src/tray.rs` | 新增 | 系統列圖示與右鍵選單：開啟／立即電腦健檢（快速掃描）／檢查病毒碼更新／完全退出；左鍵單擊開啟視窗 |
| `ui/src-tauri/src/{lib,main,error}.rs` | 新增 | 組裝 Builder、關閉視窗改為隱藏至系統列、結構化錯誤 `{ kind, message }` |
| `ui/src-tauri/icons/*` | 新增 | 由原創 SVG 盾牌（`source-shield.svg`，「圓環＋勾號」0808 意象）以 `tauri icon` 產生之全套圖示 |
| `ui/package.json`、`tsconfig.json`、`vite.config.ts`、`index.html` | 新增 | `npm run build` = `tsc --noEmit` → XSS 稽核 → `vite build`；`npm run check` = `tsc --noEmit` → XSS 稽核 |
| `ui/scripts/audit-xss.mjs` | 新增 | 建置閘門：`ui/src` 內出現 `dangerouslySetInnerHTML`、`innerHTML=`、`insertAdjacentHTML`、`document.write`、`eval`、`new Function`、`DOMParser`、行內 `on*` 屬性即建置失敗 |
| `ui/src/lib/types.ts` | 新增 | `s8guard-types` serde JSON（外部標籤列舉）之 TypeScript 鏡像型別 |
| `ui/src/lib/ipc.ts` | 新增 | 型別化 `invoke` 包裝與事件訂閱 |
| `ui/src/lib/i18n.ts` | 新增 | 繁中（預設）／英文雙語字典（型別強制兩語系 key 完全一致） |
| `ui/src/lib/format.ts` | 新增 | 格式化、`dbVersionDate`（`YYYYMMDDNN` 推導日期）、偵測來源解析、**Unicode 方向控制字元顯示化**（防 `RLO` 偽裝副檔名） |
| `ui/src/state/GuardContext.tsx`、`storage.ts` | 新增 | 兩種風格共用的單一狀態源（連線、狀態、設定、隔離區、掃描任務、威脅、歷史、更新紀錄、事件串流、吞吐率取樣）；localStorage 讀取一律形狀驗證後才採用 |
| `ui/src/light/*` | 新增 | ☀️ 明亮樸實模式：`LightShell`（上半同心波紋＋4 大入口、下半白色圓弧底座）、`HeroScan`（跨界綠環大圓鈕＋▾ 水滴下拉＋兩顆快捷小圓鈕）、`LightPanels`（防護設定／隱私安全／隔離保險箱／更新中心／掃描報表／關於） |
| `ui/src/dark/*` | 新增 | 🌙 暗黑戰情室：側邊欄＋頂部狀態橫幅＋五大視圖（總覽、即時遙測、隔離保險箱、更新中樞、策略與隱私） |
| `ui/src/components/*` | 新增 | 原創 `ShieldLogo`、`SafeText`、`Toggle`、`CopyButton`、`Modal`、Toast、`DaemonBanner`（完整／精簡兩版）、全視窗 `DropZone`、還原／粉碎確認對話框 |

### 1.2 核心設計決策

1. **雙介面＝兩套真實版面，共用一個狀態源**：`GuardProvider` 位於兩個 Shell 之上，`persona` 只決定渲染 `LightShell` 或 `DarkShell`；掃描任務、威脅、連線、事件串流不隨切換重建，因此**掃描中切換不會中斷**（實機驗證見第 2 節）。偏好存於 `localStorage`（`s8guard.persona`、`s8guard.lang`）。
2. **事件驅動、可接手外部任務**：前端以 `ScanProgress` 事件中的 `job_id` 建立／更新任務，即使任務是由系統列、CLI 或其他客戶端啟動，UI 也會自動接手顯示；因 Tauri 指令回應與事件屬不同通道，`ScanCompleted` 可能早於 `start_scan` 回傳，兩種順序皆已處理。
3. **長時 RPC 使用獨立連線**：daemon 每條連線一次只處理一個請求（`dispatch_request` 於連線迴圈內 `await`），若在主連線上執行數分鐘的更新，狀態輪詢與事件推播會被阻塞。`check_and_apply_updates` / `apply_offline_update` 因此改走短生命週期的第二條連線（逾時 600 秒），主連線持續推播 `UpdateStatus` 進度。
4. **掃描百分比的誠實呈現**：`IpcEvent::ScanProgress` 不含總檔案數，無法計算真實百分比。大圓鈕掃描中改以「旋轉進度光環＋已掃描檔案數＋中止鈕」呈現，**不顯示偽造百分比**（安全產品不應誤導使用者）；見第 4 節契約建議。
5. **自動隔離狀態對帳**：daemon 的 `auto_quarantine_critical` 不會發出事件；UI 在 `ScanCompleted` 後重新讀取隔離清單，以 `original_path + sha256` 比對，把已被自動隔離的威脅標為「已自動隔離」，避免使用者重複按隔離而得到錯誤。

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 2.1 強制自檢指令

本機 Windows 11（`rustc 1.100.1` / `stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64 windres/dlltool、Node.js v24.14.0、WebView2）實際執行：

**根目錄 Workspace（本卡片未改動任何 Crate 原始碼）**
1. `cargo fmt --all -- --check`：✅ **PASS（0 格式差異）**
2. `cargo clippy --workspace --all-targets -- -D warnings`：✅ **PASS（0 警告、0 錯誤）**
3. `cargo test --workspace`：✅ **133 / 133 通過（0 失敗、0 ignored）**——與 FC-07 交付基準完全一致；`exclude` 後根 Workspace 不再編譯 Tauri 依賴樹。

**`ui/src-tauri`（獨立 Cargo Workspace）**
1. `cargo fmt --check`：✅ PASS
2. `cargo clippy --all-targets -- -D warnings`：✅ PASS（0 警告、0 錯誤）
3. `cargo check`：✅ PASS
4. `cargo test`：✅ **11 / 11 通過**
   - `ipc_client`（5）：本機管道名稱驗證拒絕遠端主機／穿越；`ServerMessage` 雙向解碼；超過 1 MiB 訊框拒收且清空緩衝；記憶體 duplex 假 daemon 先推事件再回應時，事件與 FIFO 回應正確分流；對端斷線時 `closed_watch` 觸發且後續請求失敗。
   - `validation`（4）：接受本機磁碟與 `\\?\C:\` 長路徑；拒絕 UNC、`\\?\UNC\`、裝置路徑、相對路徑、`..`、NUL／換行；掃描目標去重與 256 筆上限；UUID／威脅名稱驗證。
   - `daemon_launcher`（2）：相對路徑與不存在檔案拒絕；搜尋位置清單非空。
5. `cargo tree`：專案內部依賴僅 `s8guard-types`。

**`ui/` 前端**
1. `npm run check`（`tsc --noEmit` + XSS 稽核）：✅ PASS
2. `npm run build`（`tsc --noEmit` → XSS 稽核 → `vite build`）：✅ PASS（JS 355.9 kB / gzip 106.8 kB、CSS 53.7 kB）
3. 閘門有效性反向驗證：暫時放入含型別錯誤與 `innerHTML =` 的探針檔，`tsc` 回報 `TS2322`、`audit-xss` 回報 FAILED；探針移除後恢復通過。

### 2.2 實機端到端驗證（以 `cargo build --features custom-protocol` 內嵌前端＋正式 CSP 執行）

以測試專用環境變數 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222`（**未寫入產品程式碼或設定**）透過 CDP 操作真實 WebView2 視窗：

| 驗證項目 | 結果 |
|---|---|
| daemon 未啟動 → 明亮首頁顯示精簡提示列與「一鍵啟動背景防護服務」 | ✅ |
| 點擊一鍵啟動 → 背景產生 `s8guard-daemon --console`（無主控台視窗）→ Named Pipe 連線 → 狀態轉為「✓ 已受保護」 | ✅ |
| 點擊「電腦健檢」→ 真實快速掃描，大圓鈕旋轉光環＋即時檔案數＋中止鈕 | ✅ |
| **掃描中切換至暗黑戰情室** → 掃描未中斷，遙測面板即時顯示路徑、檔案數（102 → 194 → 2,607）、files/s 吞吐率與走勢圖、耗時 | ✅ |
| 戰情室「中止」→ `CancelScan` → 收到 `ScanCompleted(cancelled=true)`、Toast「掃描已中止」、歷史紀錄寫入 | ✅ |
| 真實 `ThreatDetected` 事件 → 戰情室明細表顯示 HIGH／Heuristic score 95／觸發原因清單／SHA-256 複製鈕；明亮模式大圓鈕轉緋紅、「⚠ 發現 1 個威脅項目」＋一鍵隔離 | ✅（見 3.4，未執行隔離） |
| 隱私安全頁切換 `offline_mode` → `UpdateConfig` 成功、Toast「設定已儲存並即時生效」、首頁入口顯示離線徽章；測試後已切回原值 | ✅ |
| 繁中 ↔ 英文切換（含所有面板與 Toast） | ✅ |
| 偏好持久化：切到暗黑 → 結束程式 → 重新啟動 → 仍為暗黑 | ✅ |
| 視窗關閉（`WM_CLOSE`）→ 程序存活、視窗隱藏至系統列 | ✅ |
| 實際回應標頭 CSP 與 `freezePrototype` 生效（見 3.1） | ✅ |
| 透過真實 `invoke` 注入：UNC `\\attacker\share`、`\\?\UNC\...`、`\\.\PhysicalDrive0`、`..` 穿越、錯誤 UUID → 皆於橋接層 `InvalidInput` 拒絕，未送上管道 | ✅ |
| 呼叫未授權指令 `plugin:dialog|save`、`plugin:event|emit` → ACL 拒絕 | ✅ |
| `apply_offline_update` 指向不存在資料夾 → daemon 回傳錯誤並以 `kind: "Daemon"` 顯示 | ✅ |
| Common-Controls v6 實際載入（`comctl32.dll` 來自 WinSxS 6.0.26100） | ✅ |

### 2.3 誠實揭露之略過／未覆蓋項

- **有效簽章之離線更新包成功匯入未做端到端測試**：需要以 daemon 內建硬編碼公鑰對應之私鑰簽署的 bundle；本卡片不接觸簽章金鑰。已驗證指令串接、目錄選擇器、錯誤路徑與 `UpdateStatus` 事件呈現；成功路徑由 FC-06/FC-07 既有整合測試涵蓋 daemon 端行為。
- **線上「立即檢查更新」未實際觸發**：避免本機測試對預設佔位網域（`updates.studio0808.dev`）發出對外請求。
- **系統列右鍵選單項目未自動化點擊**：Windows 通知區選單無法經 CDP 操作；已驗證「關閉→隱藏至系統列」，選單事件處理以程式碼審閱確認（快速掃描／檢查更新經 `s8guard://tray-action` 交由前端相同流程處理）。
- **拖曳檔案掃描未自動化**：原生 OLE 拖放無法由 CDP 合成。拖放最終呼叫與「自訂掃描」相同的 `start_scan(Custom, paths)`，其路徑驗證已實測。
- **未執行 `tauri build` 產生 NSIS 安裝檔**：卡片驗收標準為前端建置與 `cargo clippy/check`；安裝封裝屬 `FC-12`。
- **`cargo build`（非 clippy）出現 GNU 連結器訊息** `ld: .rsrc merge failure: multiple non-default manifests`：`windows-gnu` 工具鏈預設嵌入的 manifest（`asInvoker` + `longPathAware`）與 Tauri 的 Common-Controls v6 manifest 並存（兩筆 `RT_MANIFEST #1`）。已以 PE 資源表解析與執行期模組清單確認 **Tauri manifest 生效（comctl32 v6 已載入）**。此訊息不影響 `cargo clippy -D warnings`，屬工具鏈層級，建議見第 4 節。

---

## 3. 額外強化與行為邊界說明

### 3.1 CSP 與 WebView 加固（實際回應標頭）

```
default-src 'self'; script-src 'self' 'sha256-…(Tauri 初始化腳本)'; style-src 'self'; img-src 'self';
font-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none';
form-action 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; media-src 'none'; manifest-src 'none'
```

- 無 `unsafe-inline`、無 `unsafe-eval`、無任何遠端來源；字型使用系統字型（Segoe UI / 微軟正黑體 / Cascadia Mono），不載入外部字型。
- 實測：動態插入 `<script>` 與 `<style>` 皆被阻擋；`Object.prototype` 已凍結（`freezePrototype`）。（CDP 的 `Runtime.evaluate` 屬 DevTools 來源，`eval` 探測不受 CSP 約束，故以標頭內容為準：未含 `unsafe-eval`。）
- `devCsp` 僅於 `npm run tauri dev` 時放寬 inline（Vite HMR 需要），正式內嵌前端不適用。

### 3.2 防檔名 XSS 與檔名偽裝

- 全部路徑、檔名、威脅名稱、規則名、啟發式原因僅以 React 文字節點渲染；`audit-xss.mjs` 在建置時強制把關。
- 額外防護：`SafeText` 會把 Unicode 方向覆寫／隔離與零寬字元（U+200B–200F、U+202A–202E、U+2066–2069、U+FEFF）顯示為可見的 `⟨U+202E⟩`，並加上警示圖示，防止 `invoice‮txt.exe` 類偽裝副檔名誤導使用者在「安全還原」時做錯判斷。

### 3.3 介面行為邊界

- **明亮模式**：頂部工具列（原創盾牌、🌙 切換、🌐 繁/EN、❓ 關於）；上半 `#EBEEF2 → #F6F8FA` 漸層＋同心波紋；4 大細線條入口；跨界白色大圓鈕（翠綠 `#16A34A` 外環，有威脅時轉緋紅／僅可疑時轉琥珀，未連線時灰）；▾ 水滴下拉（快速／全機／自訂資料夾，另有「改選檔案…」）；右下「⚙️ 快速設定」「📊 最近掃描摘要」；大字狀態與「安全防護與病毒碼版本：v{db_version}（最新檢查／更新日期：YYYY/MM/DD）」——日期優先採最近檢查時間，否則由 `YYYYMMDDNN` 版本號推導；頁尾依卡片文字。全部子頁為白色圓角面板＋「← 返回主畫面」。
- **暗黑戰情室**：`#090D16 / #111827` 曜石黑＋細網格；側邊欄五大視圖；頂部橫幅（ARMED / DEGRADED / OFFLINE、DB 版本、ONLINE / AIR-GAPPED）與「☀️ 切換明亮樸實模式」。策略頁採「草稿＋儲存／還原」避免誤觸即時生效；數值欄位依 `s8guard-types` 上限夾限（檔案 1–4096 MB、巢狀 1–5、解壓 1–512 MB），送出前橋接層再跑 `AppConfig::validate()`。
- **永久粉碎二次確認**：需手動輸入「銷毀」（英文介面為 `SHRED`）才可按下。
- **「加入排除」按鈕為停用狀態並附說明**：目前 `IpcRequest` 沒有「還原並加入本機排除」指令（`RestoreQuarantine { id }` 固定使用 `RestoreOptions::default()`），依「嚴禁越界」原則不修改契約。
- **熱區監控／勒索誘餌護盾**開關會寫入 `AppConfig`，並標示「第二階段」；戰情室同時顯示 daemon 回報的實際狀態（目前為 `IDLE`），不誤導為已啟用。
- **「完全退出」只結束 UI**：由 UI 啟動的 `--console` daemon 會繼續在背景提供防護（防護不因關閉介面而停止）；目前 UI 不提供停止 daemon 的按鈕（無對應 IPC）。
- 本機測試留下的使用者層級檔案：`%LOCALAPPDATA%\Studio0808Guard\ui-logs\daemon-console.log`、WebView2 資料夾 `%LOCALAPPDATA%\com.studio0808.guard\`、daemon 的 `config.json`（`offline_mode` 已切回原值）。

### 3.4 實機掃描發現的上游誤判（未越界修改，已記錄）

快速掃描 `Downloads` 時，一個正常的可攜版軟體壓縮檔被判為 **`Malicious` / High / `Heuristic { score: 95 }`**，原因為 `ArchiveBombDetected: entry '…/rustgis-cli.exe' exceeded hard extraction cap (67108864 bytes)`——也就是**單一內容檔大於 64 MiB 的單項解壓上限就被當成高風險惡意**。測試中**未隔離**此使用者檔案，僅在 UI 標記為「已忽略」（不影響檔案）。詳見第 4 節建議。

---

## 4. 給架構師與下一張卡片的建議

1. **【高優先｜FC-04 誤判】** 「超過單項解壓上限」應與真正的壓縮炸彈（巢狀深度、壓縮比 > 100:1、總量 > 512 MB）區分：大型但壓縮比正常的單一項目建議回傳 `SkippedTooLarge` 或低分 `Suspicious`，而不是 `Malicious High`；否則一般使用者下載的大型可攜版工具會被大量誤報，在 `auto_quarantine_critical` 擴大適用範圍時風險更高。
2. **【高優先｜daemon 端路徑閘門】** UI 已在橋接層拒絕 UNC／`\\?\UNC\`／裝置路徑與 `..`，但 Named Pipe 對所有本機已驗證使用者開放，任何本機程式都能直接送 `StartScan` / `QuarantineFile` / `ApplyOfflineUpdate`。若 daemon 以 `SYSTEM` 服務執行，存取 `\\attacker\share` 會以電腦帳戶進行 NTLM 驗證（強迫驗證／中繼風險）。建議 `s8guard-daemon` 在 `dispatch_request` 入口套用同等規則（可直接移植 `ui/src-tauri/src/validation.rs`）。
3. **【IPC 契約擴充，以 `#[serde(default)]` 向後相容】**
   - `IpcEvent::ScanProgress` 增加 `total_files: Option<u64>`（或預估值）→ 大圓鈕即可顯示真實百分比。
   - `DaemonStatus` 增加 `last_update_at`、`quarantine_count`、`signing_key_fingerprint`（Ed25519 公鑰指紋）→ 更新中心可顯示「實際」驗簽信任錨，而非說明性綠勾。
   - `IpcRequest::RestoreQuarantine` 增加 `add_to_exclusions: bool`（對應 `RestoreOptions::with_local_exclusion`）→ 開放「加入排除」。
   - 自動隔離成功時發出事件（例如 `ThreatDetected` 附 `auto_quarantined_entry` 或新增 `Quarantined` 事件）→ 取代目前的清單對帳。
4. **【共用 IPC Crate】** 依 FC-07 建議與 `AGENTS.md` 紅線 1 已列名之 `s8guard-ipc`，可將 `ui/src-tauri/src/ipc_client.rs`（純 safe、僅依賴 `s8guard-types` + `tokio`）與 daemon 的 `ipc_protocol.rs` 合併為單一 `#![forbid(unsafe_code)]` crate，消除目前兩份協定實作。
5. **【防管道搶註：UI 端驗證伺服器身分】** daemon 以 `FILE_FLAG_FIRST_PIPE_INSTANCE` 防搶註，但若 daemon 尚未啟動，同使用者的惡意程式可先建立同名管道冒充 daemon（例如偽造「已受保護」）。建議 `s8guard-pal-win` 提供 safe 包裝的 `named_pipe_server_pid()` + 映像路徑／簽章驗證，供 UI（`#![forbid(unsafe_code)]`）連線後確認對端身分。
6. **【FC-12 封裝】** (a) 發行版建議改用 `x86_64-pc-windows-msvc` 建置 UI，或以 `tauri_build::WindowsAttributes::app_manifest` 提供合併後的單一 manifest，消除 GNU 連結器的雙 manifest 訊息；(b) 安裝程式應把 `s8guard-daemon.exe` 與 `s8guard-ui.exe` 置於同目錄（UI 的預設搜尋位置），並改為以 Windows Service 安裝 daemon，讓「一鍵啟動」只在開發／免安裝情境出現；(c) 可考慮加入 `tauri-plugin-single-instance`，避免重複開啟多個系統列圖示。
7. **【FC-09／FC-10】** 前端已處理 `IpcEvent::ShieldAlert`（Toast＋事件串流），且 `realtime_shield_active` / `canary_shield_active` 已顯示於戰情室護盾矩陣；後續卡片只要 daemon 端開始發出事件與回報狀態即可直接呈現。
