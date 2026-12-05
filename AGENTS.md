# Studio0808 Guard (`s8guard`) — Agent Engineering & Security Constitution

本檔案由 Antigravity 工作區自動載入。所有參與 **Studio0808 Guard** 開發的 AI 模型（無論是 Gemini 4 Neon、Claude Opus 5.5 或其他代理）均須無條件遵守以下架構邊界與資安紅線。

---

## 1. 專案身分與核心決策（不可變更）

- **產品名稱**：Studio0808 Guard
- **套件與指令前綴**：`s8guard`（主程式 `s8guard-ui`、守護服務 `s8guard-daemon`、CLI `s8guard-cli`、核心庫 `s8guard-core`）
- **應用程式識別碼（App ID）**：`com.studio0808.guard`
- **開源授權條款**：**Mozilla Public License 2.0 (`MPL-2.0`)**
  - 每個新增的 `.rs`、`.ts`、`.tsx`、`.js` 原始碼檔案第 1 行必須包含：`// SPDX-License-Identifier: MPL-2.0`
- **架構定案（A1 + B1 + C1 + D2 + E1）**：
  - **A1（Windows User-Mode 特權分離）**：不撰寫 Kernel 驅動（零 BSOD 風險），以背景特權服務（Daemon/Service）搭配標準權限前端 UI（Tauri v2），與 Windows Defender 和平共存。
  - **B1（本機微引擎 + 零成本邊緣雲端雙模）**：預設支援增量更新與未知執行檔雲端雜湊信譽秒查，內建 `offline_mode` 開關可一鍵切換為 **100% 純離線單機模式**。
  - **C1（跨平台模組化預留，Windows 優先）**：平台無關邏輯全部放入 `crates/s8guard-core`；Windows 專屬系統呼叫全部隔離於 `crates/s8guard-pal-win`（實作 `s8guard-pal` Trait），為未來 macOS (`s8guard-pal-mac`) 預留乾淨介面。

---

## 2. 功能卡片（Feature Card）施工紀律

1. **單一卡片職責**：每次對話僅實作使用者指定的那一張功能卡片（`docs/cards/FC-XX-*.md`）。動工前**必須先讀取 `ARCHITECTURE.md` 與該張卡片全文**。
2. **嚴禁越界改動**：不得擅自重構其他已完成卡片的內部實作；若需微調公開介面，必須確保整個 Workspace 所有既有單元測試 100% 通過。
3. **錯誤處理規範**：生產環境程式碼（非 `#[cfg(test)]`）**嚴禁使用 `.unwrap()`、`.expect()`、`panic!()` 或 `todo!()`**，一律使用 `thiserror` / `Result<T, E>` 明確傳遞並妥善記錄錯誤，確保守護服務永不崩潰。

---

## 3. 五道資安鐵血紅線（驗收必查，違者直接退件）

### 🔴 紅線 1：記憶體安全與 `unsafe` 嚴格隔離
- `s8guard-core`、`s8guard-ipc`、`s8guard-updater`、`s8guard-cloud` 必須在 `lib.rs` 頂部宣告 `#![forbid(unsafe_code)]`。
- 僅允許 `s8guard-pal-win` 在呼叫 Win32 API 時使用最小範圍的 `unsafe`，且**每一個 `unsafe` 區塊上方必須附上 `// SAFETY:` 註解**，詳述指標有效性、緩衝區邊界、Handle 釋放（RAII Drop）與執行緒安全性。

### 🔴 紅線 2：防本地提權（Anti-LPE）與防符號連結攻擊（Anti-Symlink / Junction）
- 任何檔案隔離（Quarantine）、刪除、還原、設定寫入或更新覆寫操作，**嚴禁跟隨 NTFS Reparse Point / Junction / Symlink**！
- 在 Windows 開啟目標檔案或檢查路徑時，必須驗證非 Reparse Point（或使用 `FILE_FLAG_OPEN_REPARSE_POINT` 搭配控制碼路徑最終解析 `GetFinalPathNameByHandleW`），防止低權限惡意程式誘騙特權服務刪除或覆寫 `System32` 系統檔。
- 隔離區檔案必須經過加密混淆（如 ChaCha20 或帶隨機 Nonce 之串流加密）並移除執行權限與原始副檔名，防止在隔離目錄內被誤執行。

### 🔴 紅線 3：防阻斷服務（Anti-DoS / 防壓縮炸彈 / 資源節流）
- **檔案大小限制**：預設超過 `256 MB` 的單一檔案跳過深層內容掃描（僅驗簽章或局部特徵），避免卡死系統 I/O。
- **解壓縮安全限制**：處理壓縮檔時，強制限制最大巢狀深度 `<= 5 層`、單一壓縮包解壓總流量 `<= 512 MB`、壓縮膨脹比 `<= 100:1`（防禦 `42.zip` 壓縮炸彈），且禁止解壓路徑包含 `..` 或絕對路徑（防禦 Zip Slip）。
- **鎖定檔容錯**：遇到系統獨佔鎖定檔（如 `pagefile.sys`、登錄檔 Hive、`ERROR_SHARING_VIOLATION`）必須優雅跳過並回傳 `ScanOutcome::SkippedLocked`，不得視為致命錯誤或無限重試。

### 🔴 紅線 4：更新供應鏈防投毒與雲端絕對隱私
- **離線公鑰驗簽**：所有病毒碼更新包（`.s8db` / `.s8sig`）與軟體自動更新清單，必須通過內建硬編碼公鑰之 **Ed25519 數位簽章驗證** 與 **SHA-256 完整性校驗**。
- **防降級攻擊（Anti-Rollback）**：更新器必須驗證新病毒碼版本號嚴格大於（或允許強制覆蓋標記但須記錄）本機目前版本號與時間戳，拒絕舊版重放包。
- **雲端隱私鐵則**：雲端查詢 API **僅允許傳送 64 字元十六進位 SHA-256 字串與檔案類型代碼**，嚴禁上傳任何檔案內容位元組、使用者帳號名稱或完整本機檔案路徑！當 `offline_mode == true` 時，必須在發起任何網路請求前直接短路阻斷。

### 🔴 紅線 5：測試安全鐵律（嚴禁活體病毒＆避開宿主機 Defender 誤殺）
- **絕對禁止**在專案任何位置放入真實惡意軟體樣本或真實攻擊 Shellcode。
- 撰寫 **EICAR 標準測試字串** 的單元測試時，**禁止在原始碼中直接寫出連續明文 EICAR 字串**（否則開發者電腦上的 Windows Defender 會即時隔離刪除 `.rs` 原始檔與測試執行檔！）。請務必將 EICAR 分拆為兩段陣列或透過簡單 Byte XOR 在測試執行期於記憶體組裝（優先測試記憶體 Buffer 掃描 API；若需寫入暫存檔測試，須處理宿主機防毒可能搶先鎖定暫存檔的情況）。

---

## 4. 交付前強制自檢指令（Definition of Done）

完成卡片實作後，回報給使用者前**必須親自執行並確認以下檢查全數通過**：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
*(若該卡片涉及前端 `ui/` 或雲端 `cloud-worker/`，須一併執行對應目錄的 `npm run check` / `npm run build` 確認零錯誤。)*

---

## 5. 強制撰寫交接驗收報告（Mandatory Delivery Report）

每完成一張功能卡片，**必須在 `docs/reports/FC-XX-report.md` 寫入結構化交接報告**（例如 `docs/reports/FC-03-report.md`），讓資安架構師在驗收時可直接審閱，無須使用者手動轉貼。報告必須包含以下四個區塊：

1. **實作摘要與變更清單**：新增或修改的檔案與核心設計決策。
2. **自檢與測試結果（誠實揭露略過項）**：`fmt` / `clippy` / `test` 通過數量，若有任何測試因本機環境或權限而略過（例如 Windows 未開啟開發人員模式導致 symlink 測試略過），**必須明確列出原因**。
3. **額外強化與行為邊界說明**：任何超出卡片基本要求的安全防禦、權衡取捨或特殊邊界行為。
4. **給架構師與下一張卡片的建議**：若發現上游共用契約（如 `s8guard-types`）缺口或下游整合注意事項，明確紀錄但不越界修改非本卡片模組。

