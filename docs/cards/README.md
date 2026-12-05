# Studio0808 Guard (`s8guard`) — 功能卡片總覽與 7:3 雙模型分工表

本目錄收錄 **Studio0808 Guard** 完整兩階段（Phase 1 + Phase 2）共 **12 張獨立功能卡片**。
採用 **「75% Gemini 4 Neon（高速工程主力）＋ 25% Claude Opus 5.5（底層安全邊界與頂級 UI 工匠）＋ 25年資安架構師獨立驗收」** 黃金協作流程。

---

## 📋 推進順序與模型指派總表

### Phase 1：核心雙引擎 ＋ 加密隔離區 ＋ Ed25519 自動更新 ＋ 桌面戰情室 UI（MVP 主體）

| 卡片編號 | 功能卡片名稱 | 🎯 建議指派模型 | 前置依賴 | 狀態 |
| :--- | :--- | :--- | :---: | :---: |
| **[FC-01](./FC-01-workspace-and-contracts.md)** | Rust 開發環境建置、Cargo Workspace 骨架、`s8guard-types` 與 `s8guard-pal` 抽象契約 | **Gemini 4 Neon** | 無 | ✅ 驗收通過 |
| **[FC-02](./FC-02-windows-security-pal.md)** | Windows 安全適配層 (`s8guard-pal-win` 基礎篇：防 Symlink 檔案控制碼、Authenticode 數位簽章白名單、程序控制) | **Claude Opus 5.5** ⭐ | FC-01 | ✅ 驗收通過 |
| **[FC-03](./FC-03-hash-engine-and-pe-heuristics.md)** | 高速雙層雜湊引擎（Bloom Filter + SQLite）與 PE 靜態啟發式分析器 (`s8guard-core` Part 1) | **Gemini 4 Neon** | FC-01 | ✅ 驗收通過 |
| **[FC-04](./FC-04-yarax-unpacker-pipeline.md)** | YARA-X 規則引擎、防壓縮炸彈解包器與四階段掃描漏斗管線 (`s8guard-core` Part 2) | **Gemini 4 Neon** | FC-02, FC-03 | ✅ 驗收通過 |
| **[FC-05](./FC-05-encrypted-quarantine.md)** | ChaCha20-Poly1305 加密隔離保險箱與防提權安全還原 (`s8guard-core::quarantine`) | **Gemini 4 Neon** | FC-02, FC-04 | ✅ 驗收通過 |
| **[FC-06](./FC-06-ed25519-updater-and-cli.md)** | Ed25519 防投毒自動更新器（病毒碼原子熱切換＆版本檢查）與 `s8guard-cli` 簽章打包工具 | **Gemini 4 Neon** | FC-04, FC-05 | ✅ 驗收通過 |
| **[FC-07](./FC-07-daemon-and-secure-ipc.md)** | 常駐守護服務 (`s8guard-daemon`)、排程節流器與 ACL 安全 Named Pipe IPC 伺服器 | **Gemini 4 Neon** | FC-02, FC-06 | ✅ 驗收通過 |
| **[FC-08](./FC-08-tauri-security-dashboard-ui.md)** | Tauri v2 雙風格桌面 UI (`ui/`) —「☀️ 明亮樸實守護風」與「🌙 暗黑科技戰情室」一鍵自由切換 | **Claude Opus 5.5** ⭐ | FC-07 | ✅ 驗收通過 |

---

### Phase 2：無驅動即時防禦三護盾 ＋ 零成本邊緣雲端協同與自動化情報工廠

| 卡片編號 | 功能卡片名稱 | 🎯 建議指派模型 | 前置依賴 | 狀態 |
| :--- | :--- | :--- | :---: | :---: |
| **[FC-09](./FC-09-hotfolder-and-canary-ransomware-shield.md)** | 下載／啟動熱區毫秒級即時監控與勒索軟體誘餌護盾 (`Canary Traps` 秒級凍結程序) | **Claude Opus 5.5** ⭐ | FC-07 | ✅ 驗收通過 |
| **[FC-10](./FC-10-windows-behavior-process-shield.md)** | Windows 程序與命令列行為護盾（異常 PowerShell / LOLBins 規則偵測與攔截告警） | **Gemini 4 Neon** | FC-07, FC-09 | ✅ 驗收通過 |
| **[FC-11](./FC-11-cloud-reputation-and-worker.md)** | 雲端 SHA-256 信譽客戶端 (`s8guard-cloud` 含離線短路保護) 與 Cloudflare Workers 零成本 API + Kill-Switch 白名單 | **Claude Opus 5.5** ⭐ | FC-07 | ✅ 驗收通過 |
| **[FC-12](./FC-12-github-actions-sig-factory-and-installer.md)** | GitHub Actions 全自動病毒碼聚合簽章工廠（MalwareBazaar / ThreatFox / YARA）與 Windows 安裝包封裝 | **Claude Opus 5.5** ⭐ | FC-08, FC-11 | ✅ 驗收通過 |

---

## 🔄 標準操作循環（每張卡片皆同）

1. **開新對話**：在 `D:\Antigravity\Studio0808_Guard` 工作區開啟新對話，模型切換為表格指定的 **`Gemini 4 Neon`** 或 **`Claude Opus 5.5`**。
2. **貼上一行啟動詞**：複製架構師給您的單行提示詞送出。
3. **回架構師視窗驗收**：施工模型回報完成後，切回「25年資安架構師」對話視窗輸入：`請驗收 FC-XX`。驗收通過後即更新本表狀態並給您下一張卡片指令！
