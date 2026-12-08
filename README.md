# Studio0808 Guard (`s8guard`)

<p>
  <strong>繁體中文</strong> · <a href="README.en.md">English</a>
</p>

> 輕量、無驅動、零隱私外洩的 Rust 開源 Windows 防毒軟體，與 Windows Defender 和平共存。

[![Website](https://img.shields.io/badge/Website-studio0808--guard-16a34a)](https://begin0808.github.io/studio0808-guard/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17598/badge)](https://www.bestpractices.dev/projects/17598)
[![CI Security](https://github.com/begin0808/studio0808-guard/actions/workflows/ci-security.yml/badge.svg)](https://github.com/begin0808/studio0808-guard/actions/workflows/ci-security.yml)
[![CodeQL](https://github.com/begin0808/studio0808-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/begin0808/studio0808-guard/actions/workflows/codeql.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20(x64)-0078D6)

🌐 **官方網站與即時病毒碼站**：https://begin0808.github.io/studio0808-guard/

---

## 快速下載與安裝

1. 前往 **[GitHub Releases](https://github.com/begin0808/studio0808-guard/releases)**（或從[官網](https://begin0808.github.io/studio0808-guard/)一鍵下載）取得最新版 `Studio0808 Guard_<版本>_x64-setup.exe` 與 `SHA256SUMS.txt`。
2. 建議於 PowerShell 核對檔案雜湊值：
   ```powershell
   (Get-FileHash '.\Studio0808.Guard_1.11.0_x64-setup.exe' -Algorithm SHA256).Hash.ToLower()
   ```
3. 執行安裝精靈（支援**繁體中文**與 **English** 介面），安裝完成即可開始防護；解除安裝時會自動停止服務並清乾淨所有勒索誘餌檔，不留殘檔。

> 社群開源版本目前由 GitHub Actions 公開自動編譯並提供 `SHA256SUMS.txt` 完整雜湊校驗（詳見 **[建置來源與隱私政策](CODE_SIGNING_POLICY.md)**）。因尚未具備付費／開源 Authenticode 商業憑證，若 Windows SmartScreen 顯示未知發行者提示，確認 `SHA256SUMS.txt` 相符後點「其他資訊 → 仍要執行」即可。完整操作與離線 USB 更新請見 **[📘 使用者操作手冊](docs/USER_MANUAL.md)**。

---

## 實機介面截圖

### 主介面（一鍵電腦健檢與即時防護）
![Studio0808 Guard 主介面](docs/screenshots/dashboard-home.png)

### Windows 安全體檢評分（0–100 分）與弱點建議
![Studio0808 Guard 安全體檢評分](docs/screenshots/security-posture.png)

### 背景網路外連 C2 監控 · 假冒系統程序獵捕 · Hosts／DNS 稽核
![Studio0808 Guard 網路與藍隊稽核](docs/screenshots/network-process-hosts.png)

---

## 核心特色

- 🛡️ **無核心驅動、零藍畫面風險**：純 User-Mode 架構，不掛載任何 Kernel 驅動，可與 Windows Defender 和平並行。
- ⚡ **四階段快速掃描與無檔記憶體偵測**：安全快篩＋SQLite 增量快取加速二次掃描 → 數位簽章信任 → Bloom Filter＋SQLite 秒判 → ZIP/7z/GZIP/TAR.GZ/ISO 防炸彈解包、`.lnk` 捷徑與 NTFS ADS 隱藏資料流解析、Office 巨集／PDF 惡意動作、執行中程序記憶體 YARA-X 掃描、竊密木馬（Infostealer）／ClickFix 剪貼簿釣魚規則與 PE 啟發式分析；0-byte 空檔雙重硬保護永不誤判。
- 🔥 **全方位即時防禦、實用急救與藍隊體檢**：隨身碟自動掃描＋**隨身碟隱藏資料夾一鍵救援（USB 捷徑病毒急救）**、**剪貼簿惡意指令防護（反 ClickFix 假驗證碼釣魚，純記憶體零個資紀錄）**、**Windows 安全體檢評分（0–100 分，含檔案總管顯示副檔名檢查與安全項目一鍵修復）**、**檔案真身檢驗卡片（SHA-256 ＋ 離線數位簽章發行者 ＋ 掃描判定）**、**安全空間清理（純清 `%TEMP%` 與瀏覽器快取，絕不動密碼與書籤）**、熱區監控、跨重開機排程掃描、勒索誘餌護盾、背景網路外連 **Feodo + ThreatFox + URLhaus** C2 監控、假冒系統程序獵捕、Hosts／DNS 異常稽核與 HTML/CSV/JSON 報告匯出。
- 🔐 **Ed25519 簽章病毒碼**：收錄 25 萬筆以上 Windows 惡意軟體 SHA-256 特徵與 300 條以上 YARA-X 規則（含 MIT 授權 ReversingLabs 勒索／竊密／後門規則），開機啟動 20 秒自動檢查更新，平時每 6 小時自動同步官網發布（台灣時間 03:19 / 09:19 / 15:19 / 21:19）之簽章病毒碼，搭配防降級原子熱切換。
- 🗄️ **加密隔離保險箱與排除清單**：以 ChaCha20-Poly1305 加密鎖存威脅，支援一鍵「還原並排除」與圖形化掃描排除清單，全程拒絕跟隨 Symlink／Junction（Anti-LPE）。
- ☀️ **明亮樸實介面與系統匣原生通知**：支援自由縮放與繁中／English 切換，系統匣四色盾牌隨狀態即時變色並以 Windows 原生 Toast 通知回報背景掃描與威脅事件。

---

## 隱私承諾

- **絕不上傳檔案**：選配雲端信譽查詢僅傳送 64 字元 SHA-256 雜湊與檔案類型代碼，不含檔案內容、使用者名稱或路徑。
- **100% 離線可用**：開啟 `offline_mode` 即於發送前硬短路所有網路連線，並支援以 USB 離線匯入已驗簽病毒碼。
- **零遙測、零追蹤**：不收集使用統計，不內嵌任何第三方分析 SDK。

---

## 文件與回報

| 文件／入口 | 適用對象與說明 |
| :--- | :--- |
| [📘 使用者操作手冊](docs/USER_MANUAL.md) | 完整安裝教學、雙風格介面操作、勒索誘餌說明與離線 USB 更新 |
| [💬 社群討論區（GitHub Discussions）](https://github.com/begin0808/studio0808-guard/discussions) | 使用心得交流、功能許願與一般問題發問 |
| [🚨 誤報回報（False Positive）](https://github.com/begin0808/studio0808-guard/issues) | 若檔案被誤判，請提供檔案 SHA-256 與軟體資訊（**請勿上傳檔案或個資**），確認後於 6 小時內透過白名單更新修正 |
| [🛠️ 維護者部署手冊](docs/DEPLOYMENT_GUIDE.md) | Ed25519 金鑰管理、GitHub Pages 病毒碼站與自動化發版指南 |
| [🧱 系統架構文件](ARCHITECTURE.md) | 分層設計、四階段漏斗規格與 Named Pipe IPC 介面契約 |
| [🤝 開發與貢獻指南](CONTRIBUTING.md) | 從原始碼建置、NSIS 打包、專案目錄結構、YARA 規則規範與安全漏洞私下通報 |

---

## 作者與維護者

- **李佳恩老師**（服務於國立南大附中）
- **個人程式作品網站**：https://begin0808.github.io/studio0808/
- **個人 GitHub**：https://github.com/begin0808/
- **交流與提問**：https://github.com/begin0808/studio0808-guard/discussions

---

## 授權

Studio0808 Guard 採用 **[Mozilla Public License 2.0](LICENSE)** 開源授權。威脅情報彙整自 [abuse.ch](https://abuse.ch) MalwareBazaar 與 ThreatFox（依其公開服務條款使用），社群 YARA-X 規則包含 [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules)（MIT License）。
