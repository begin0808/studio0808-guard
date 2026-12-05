# FC-12：GitHub Actions 全自動病毒碼聚合簽章工廠與 Windows 安裝包封裝

- **🎯 建議指派模型**：`Claude Opus 5.5` ⭐
- **前置依賴**：`FC-08`, `FC-11`（v1.0 收官發版卡）
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-12-github-actions-sig-factory-and-installer.md 建立 GitHub Actions 自動化病毒碼情報聚合／白名單過濾／Ed25519 簽章發版管線、CI 安全測試工作流、Windows 安裝包設定與完整專案 README.md，驗證腳本與建置流程通過後回報。`

---

## 1. 任務目標與範圍

讓 **Studio0808 Guard** 具備商業防毒等級的「全自動無人值守營運能力」與「一鍵安裝體驗」：
1. **`.github/workflows/ci-security.yml`**：每次 Push / PR 自動在 Windows Runner 執行格式檢查、Clippy 零警告檢查、`cargo test`、前端建置與依賴漏洞掃描（`cargo audit`）。
2. **`.github/workflows/signature-factory.yml` + `scripts/build_signatures.py`（或 Rust 工具）**：每 6 小時自動從合法免費開源威脅情報源拉取最新惡意雜湊與 YARA 規則 → 執行防誤報白名單過濾與編譯驗證 → 呼叫 `s8guard-cli sig pack` 以 GitHub Secret 中的 Ed25519 私鑰簽章 → 自動發布至 GitHub Releases / Cloudflare R2！
3. **`.github/workflows/release-windows.yml`**：打上 `v*` Tag 時，自動編譯 `s8guard-daemon`、`s8guard-cli` 與 `ui/`（Tauri v2 NSIS / MSI Windows 安裝包），支援選配程式碼簽章（SignPath / Azure Trusted Signing 預留步驟），並產出 SHA-256 校驗碼發布 Release。
4. **根目錄 `README.md` 與 `CONTRIBUTING.md`**：撰寫專業開源專案首頁文件（架構亮點、安裝與編譯指南、隱私承諾、如何提交誤報申訴 False Positive Report、MPL-2.0 授權聲明）。

---

## 2. 詳細規格要求

### A. 自動化病毒碼工廠 (`scripts/` & `signature-factory.yml`)
1. **合法開源情報來源（Open Threat Feeds）**：
   - **abuse.ch MalwareBazaar**（近期活躍惡意執行檔 SHA-256 清單 CSV/TXT 公開匯出源）。
   - **abuse.ch ThreatFox**（高信心度惡意 Payload SHA-256 IOCs）。
   - **專案內建與精選開源 YARA 規則目錄（`rules/`）**：建立結構化的 `rules/core/` 目錄，收錄高品質、經過效能與零誤報審查的基礎規則（EICAR、勒索信家族、惡意混淆腳本、常見 Stealer/Loader 特徵）。
2. **防誤報安全閘門（False-Positive Gate in CI）**：
   - 在打包簽章前，自動對照 `rules/allowlist_hashes.txt`（收錄常見空白檔 `e3b0c442...` 等絕對不可誤判為病毒的特例雜湊！**老兵提醒：曾有知名防毒大廠不小心把 0-byte 空檔案的 SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` 收進病毒庫，瞬間把全球數百萬台電腦搞癱！必須將 0-byte 空檔雜湊寫死在永久硬編碼不可封鎖保護名單中！**）。
   - 在 CI Runner 上實際執行 `s8guard-cli scan C:\Windows\System32\notepad.exe` 等良性基準檔確認 **0 誤報** 後，才允許簽章發布！

### B. Windows 安裝與打包整合
- 設定 Tauri v2 Windows Bundler（NSIS 安裝精靈，支援繁體中文與英文安裝介面），透過 Tauri `externalBin`（Sidecar）或同目錄打包將 `s8guard-daemon.exe` 與 `s8guard-cli.exe` 一併封裝進安裝包內。

---

## 3. 資安紅線重點提醒

- 🔴 **0-byte 空檔雜湊保護鐵律**：在打包腳本與 `s8guard-core` 雙重硬編碼拒絕將空字串 SHA-256 (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`) 標記為惡意！
- GitHub Actions Workflow 必須遵循最小權限原則（`permissions: contents: read`，僅在發版 Job 開啟必要權限），且所有外部 Action 明確固定主流穩定版本，防範 CI 供應鏈注入（Script Injection via `${{ ... }}`）。

---

## 4. 驗收標準（Acceptance Criteria）

1. 本地使用測試模擬資料源與測試 Ed25519 金鑰完整跑通一次「情報聚合 → 空檔防呆過濾 → `s8guard-cli sig pack` 簽章打包 → `s8guard-cli update --from-dir` 載入 → 良性系統檔掃描 0 誤報」全鏈路驗證！
2. 所有 GitHub Actions YAML 語法結構正確、無 Script Injection 漏洞。
3. 整個專案 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 與 `ui/` 前端建置 100% 通過。
