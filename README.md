# Studio0808 Guard (`s8guard`)

> 輕量、無驅動、零 PII 的開源 Windows 防毒引擎 — Rust 打造，與 Windows Defender 和平共存。
>
> *A lightweight, driverless, privacy-first open-source antivirus for Windows, written in Rust.*

[![CI Security](https://img.shields.io/badge/CI-fmt%20%C2%B7%20clippy%20%C2%B7%20test%20%C2%B7%20audit-blue)](.github/workflows/ci-security.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6)

---

## 目錄

- [核心亮點](#核心亮點)
- [📘 使用者操作手冊 (`docs/USER_MANUAL.md`)](docs/USER_MANUAL.md)
- [🛠️ 維護者上線部署手冊 (`docs/DEPLOYMENT_GUIDE.md`)](docs/DEPLOYMENT_GUIDE.md)
- [系統架構](#系統架構)
- [偵測管線：四階段漏斗 ＋ 三大即時護盾](#偵測管線四階段漏斗--三大即時護盾)
- [隱私承諾：`offline_mode` 與 Zero-PII](#隱私承諾offline_mode-與-zero-pii)
- [安裝](#安裝)
- [從原始碼建置](#從原始碼建置)
- [病毒碼更新（線上／離線）](#病毒碼更新線上離線)
- [自動化病毒碼工廠](#自動化病毒碼工廠)
- [誤報申訴（False Positive Report）](#誤報申訴false-positive-report)
- [專案結構](#專案結構)
- [授權](#授權)

---

## 核心亮點

| | |
| :--- | :--- |
| 🛡️ **A1 無驅動、零藍屏** | 不撰寫任何 Kernel 驅動。特權背景服務 `s8guard-daemon` ＋ 標準使用者權限的 Tauri 前端，與 Windows Defender 並行而不互搶核心掛鉤。 |
| ⚡ **四階段快速漏斗** | 安全快篩 → 數位簽章信任 → Bloom Filter＋SQLite 雜湊秒判 → YARA-X／防炸彈解包／PE 啟發式，命中前段即刻短路。 |
| 🔥 **三大即時護盾** | 下載／啟動熱區毫秒級監控、勒索軟體誘餌（Canary）秒級凍結程序、異常 PowerShell／LOLBins 行為護盾。 |
| 🔐 **供應鏈防投毒** | 病毒碼包經 **Ed25519** 簽章＋ **SHA-256** 完整性＋防降級（Anti-Rollback）驗證後才原子熱切換。 |
| 🗄️ **加密隔離區** | ChaCha20-Poly1305 加密、移除執行權限與副檔名；隔離／還原全程拒絕跟隨 Reparse Point / Junction（Anti-LPE）。 |
| 🌗 **雙風格 UI 一鍵切換** | ☀️「明亮樸實守護風」給一般使用者、🌙「暗黑科技戰情室」給進階玩家；共用同一狀態源，掃描中切換不中斷。 |
| ✈️ **100% 離線可用** | `offline_mode` 一鍵切換為純單機；病毒碼可由 USB 以 `update --from-dir` 匯入並同樣驗簽。 |
| 🧾 **MPL-2.0 開源** | 每個原始碼檔案皆標註 `SPDX-License-Identifier: MPL-2.0`。 |

## 系統架構

```mermaid
flowchart TB
    subgraph User["標準使用者權限"]
        UI["s8guard-ui<br/>Tauri v2 · React<br/>☀️ 明亮 / 🌙 戰情室"]
        CLI["s8guard-cli<br/>掃描 · 隔離 · 簽章工廠"]
    end

    subgraph Priv["背景服務（Windows Service / 前景開發模式）"]
        D["s8guard-daemon<br/>排程節流 · 三大即時護盾"]
        CORE["s8guard-core<br/>四階段掃描漏斗 · 隔離區"]
        UPD["s8guard-updater<br/>Ed25519 · Anti-Rollback · 熱切換"]
        CLOUD["s8guard-cloud<br/>SHA-256 信譽（offline_mode 短路）"]
        PAL["s8guard-pal-win<br/>Authenticode · 防 Symlink · ACL Pipe"]
    end

    UI -- "Named Pipe \\.\pipe\s8guard-ipc-v1<br/>(DACL · NDJSON ≤ 1 MB)" --> D
    CLI -- "IPC 或直接呼叫" --> D
    D --> CORE & UPD & CLOUD
    CORE --> PAL
    CLOUD -. "僅 64 字元 SHA-256 ＋ 類型代碼" .-> EDGE["cloud-worker<br/>Cloudflare Workers"]
    UPD -. "manifest.json + .sig + bundle.zst" .-> REL["GitHub Releases / R2<br/>（簽章工廠每 6 小時發布）"]
```

依賴關係為單向無環圖：`s8guard-types`（L0）→ `s8guard-pal` / `s8guard-pal-win`（L1）→ `s8guard-core` / `s8guard-updater` / `s8guard-cloud`（L2）→ `s8guard-daemon` / `s8guard-cli` / `ui`（L3）。`unsafe` 只允許出現在 `s8guard-pal-win`，且每個區塊都附 `// SAFETY:` 說明；其餘核心 crate 皆宣告 `#![forbid(unsafe_code)]`。完整介面契約見 [`ARCHITECTURE.md`](ARCHITECTURE.md)。

## 偵測管線：四階段漏斗 ＋ 三大即時護盾

| 階段 | 內容 | 典型結果 |
| :--- | :--- | :--- |
| **Stage 0** 安全快篩 | Reparse Point／Symlink 拒絕、0-byte、超過 256 MB 略過深層掃描、獨佔鎖定檔優雅跳過 | `SkippedReparsePoint` / `SkippedTooLarge` / `SkippedLocked` |
| **Stage 1** 信任快篩 | 串流 SHA-256、雲端緊急白名單（Kill-Switch）、Authenticode 作業系統廠商簽章短路 | `WhitelistedTrustedSigner` |
| **Stage 2** 雜湊秒判 | 記憶體 Bloom Filter 先排除 99.9% 乾淨檔，陽性才查 SQLite | `Malicious(HashExact)` |
| **Stage 3** 深層分析 | 防炸彈解包（巢狀 ≤ 5、總量 ≤ 512 MB、壓縮比 ≤ 100:1、防 Zip Slip）、YARA-X、PE 啟發式、選配雲端查詢 | `Malicious(YaraRule)` / `Suspicious` |

**三大即時護盾**（皆為 User-Mode）：熱區監控（下載／啟動資料夾）、勒索誘餌護盾（Canary 檔被竄改即凍結程序）、行為護盾（編碼 PowerShell、LOLBins、Office 異常子程序等規則）。

> 🔴 **0-byte 空檔永久保護**：空檔案 SHA-256 `e3b0c442…b855` 在 `s8guard-core` 與病毒碼工廠中**雙重硬編碼**為「永不惡意」，任何病毒碼包都無法讓它被誤判。

## 隱私承諾：`offline_mode` 與 Zero-PII

- **雲端只看雜湊**：信譽查詢僅傳送 64 字元十六進位 SHA-256 與檔案類型代碼；**絕不**上傳檔案內容、使用者名稱或完整本機路徑。
- **一鍵純離線**：`offline_mode = true` 時，所有網路請求在發出前即被短路阻斷（含雲端信譽與自動更新）。
- **無遙測**：不收集使用統計、不內嵌第三方分析 SDK。
- **本機 IPC 封閉**：Named Pipe 以 DACL 拒絕網路匿名存取，訊息大小受限以防記憶體耗盡。

## 安裝

1. 從 [Releases](https://github.com/begin0808/studio0808-guard/releases) 下載 `Studio0808 Guard_<版本>_x64-setup.exe` 與 `SHA256SUMS.txt`。
2. 驗證完整性（PowerShell）：
   ```powershell
   (Get-FileHash '.\Studio0808 Guard_0.1.0_x64-setup.exe' -Algorithm SHA256).Hash.ToLower()
   # 與 SHA256SUMS.txt 中對應行比對
   ```
3. 執行安裝精靈（支援**繁體中文**與 **English** 介面，安裝至 `Program Files`）。安裝目錄同時包含 `s8guard-ui.exe`、`s8guard-daemon.exe` 與 `s8guard-cli.exe`。
4. **解除安裝**時會先停止背景服務，再執行 `s8guard-daemon.exe --cleanup-canaries` 清除所有勒索誘餌檔，不留殘檔。

> 完整下載安裝、SmartScreen 處理、雙風格介面操作、勒索誘餌注意事項與離線 USB 更新教學，請見 **[📘 使用者操作手冊](docs/USER_MANUAL.md)**。
> 若您是專案維護者，請見 **[🛠️ 維護者上線部署手冊](docs/DEPLOYMENT_GUIDE.md)**（含 Ed25519 金鑰替換、GitHub Secrets 與 GitHub Pages 零成本線上更新設定）。

> 社群建置預設未經 Authenticode 簽章，SmartScreen 可能顯示警告；請以 `SHA256SUMS.txt` 驗證來源。

## 從原始碼建置

**需求**：Rust stable（建議 `x86_64-pc-windows-msvc`）、Node.js ≥ 22.18、Windows 10/11。

```powershell
# 1. 核心 Workspace：格式、靜態檢查、測試
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Tauri 橋接層（乾淨 clone 即可通過，不需先編譯 daemon）
cargo check --manifest-path ui/src-tauri/Cargo.toml

# 3. 前端與雲端 Worker
cd ui; npm ci; npm run build; cd ..
cd cloud-worker; npm ci; npm run build; cd ..

# 4. Windows 安裝包：先編譯並放置 sidecar，再以疊加設定檔打包
./scripts/prepare_tauri_sidecars.ps1 -Build
cd ui; npx tauri build --bundles nsis --config src-tauri/tauri.bundle.conf.json
```

> `externalBin`（daemon／CLI sidecar）刻意只寫在 [`ui/src-tauri/tauri.bundle.conf.json`](ui/src-tauri/tauri.bundle.conf.json)：`tauri-build` 會在編譯期檢查 sidecar 是否存在，放在基礎設定會讓乾淨 clone 的 `cargo check` 失敗。

### ⚠️ 本機開發與防毒軟體

本專案的測試會在執行期於記憶體中組裝 EICAR 測試字串、產生合成 PE 與壓縮炸彈樣本（**原始碼中沒有任何明文 EICAR 或真實惡意樣本**）。部分防毒軟體仍可能短暫鎖定 `target\` 下新產生的大型測試執行檔，導致 `os error 5`（存取被拒）：

- 建議在您的防毒軟體中，將**本專案的 `target\` 目錄**加入排除清單（只排除建置輸出，不要排除整個磁碟或使用者資料夾）；或
- 稍候重試，或以 `$env:CARGO_TARGET_DIR` 指向另一個乾淨子目錄。

請勿為了建置而停用即時防護。

## 病毒碼更新（線上／離線）

```powershell
# 線上：抓取已簽章 manifest → 驗 Ed25519 → 驗 SHA-256 → 防降級 → 原子熱切換
s8guard-cli update

# 離線（Air-gapped）：把 Release 中的 manifest.json、manifest.json.sig、s8db-v*.bundle.zst
# 複製到同一資料夾（如 USB），一樣完整驗簽
s8guard-cli update --from-dir E:\s8guard-signatures --offline

# 掃描
s8guard-cli scan C:\Users\Public\Downloads --offline
```

## 自動化病毒碼工廠

[`signature-factory.yml`](.github/workflows/signature-factory.yml) 每 6 小時執行一次：

```
abuse.ch MalwareBazaar + ThreatFox + rules/curated_hashes.txt (+ 上一版清單延續)
  → s8guard-cli sig aggregate     剔除 0-byte 雜湊、rules/allowlist_hashes.txt、良性系統檔雜湊
  → s8guard-cli sig pack          Ed25519 簽章；rules/core/*.yar；白名單同時作為 Kill-Switch
  → s8guard-cli update --from-dir 以釘選公鑰驗證（模擬真實用戶端）
  → 0 誤報閘門                    notepad.exe / cmd.exe / 系統 DLL / 0-byte 檔 / 自身執行檔 / 病毒碼目錄
  → 發布 GitHub Release sigdb-v<版本>（選配 Cloudflare R2 鏡像）
```

在本機以離線測試資料重現完整鏈路（不需網路、使用臨時金鑰）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify_signature_pipeline.ps1
```

CI 工作流皆採最小權限（預設 `contents: read`，僅發布 Job 取得 `contents: write`），並一律透過 `env:` 傳遞動態值，杜絕 `${{ }}` Script Injection。詳見 [`CONTRIBUTING.md`](CONTRIBUTING.md#ci-與供應鏈安全)。

## 誤報申訴（False Positive Report）

我們把誤報視為與漏報同等嚴重的缺陷。如果 Studio0808 Guard 誤判了您的檔案：

1. 在 UI 的隔離保險箱或以 `s8guard-cli quarantine list --json` 取得該檔案的 **SHA-256** 與命中來源（`HashExact` / `YaraRule` / `Heuristic`）。
2. 到 [Issues](https://github.com/begin0808/studio0808-guard/issues) 開立 **False Positive Report**，提供：SHA-256、威脅名稱、偵測來源、病毒碼版本（`db_version`）、軟體名稱／官方下載網址、數位簽章發行者（若有）。
3. **請不要上傳檔案本身或任何個人資料**；若維護者需要樣本，會另行以私下管道聯繫。
4. 經確認後，該雜湊會加入 [`rules/allowlist_hashes.txt`](rules/allowlist_hashes.txt)：下一次（最多 6 小時內）病毒碼包會同時從惡意清單剔除，並以 Kill-Switch 白名單下發到所有用戶端。若為 YARA 規則誤判，會修正 [`rules/core/`](rules/core/) 並補上回歸測試。

完整流程見 [`CONTRIBUTING.md`](CONTRIBUTING.md#誤報申訴流程)。

## 專案結構

```text
crates/
  s8guard-types/      共用型別與設定契約            s8guard-pal/      平台抽象 Trait
  s8guard-pal-win/    Windows 安全適配層            s8guard-core/     掃描漏斗、雜湊庫、YARA-X、隔離區
  s8guard-updater/    Ed25519 更新器                s8guard-cloud/    雲端信譽客戶端
  s8guard-daemon/     守護服務與即時護盾            s8guard-cli/      CLI 與簽章工廠（sig keygen/pack/aggregate）
ui/                   Tauri v2 雙風格桌面介面（src-tauri/windows/installer-hooks.nsh：NSIS 解除安裝 Hook）
cloud-worker/         Cloudflare Workers 信譽與 Kill-Switch API
rules/                core/*.yar 精選規則 · allowlist_hashes.txt · curated_hashes.txt
scripts/              病毒碼工廠、離線驗收、sidecar 準備、選配程式碼簽章
.github/workflows/    ci-security · signature-factory · release-windows
docs/                 功能卡片與交接驗收報告
```

## 授權

Studio0808 Guard 以 **[Mozilla Public License 2.0](LICENSE)** 釋出。您可以在專有或開源專案中使用本軟體；若修改了 MPL 授權的檔案，則需以 MPL-2.0 公開該檔案的修改內容。

威脅情報來源：[abuse.ch](https://abuse.ch) MalwareBazaar 與 ThreatFox（依其公開服務條款使用）。EICAR 測試檔規格來自 [EICAR](https://www.eicar.org)。
