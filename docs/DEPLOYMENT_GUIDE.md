# 維護者上線部署手冊 — Studio0808 Guard（純 GitHub + GitHub Pages 零成本方案）

本手冊適用於專案維護者，逐步引導您將 **Studio0808 Guard** 正式部署至 **`https://github.com/begin0808/studio0808-guard`**，並以 **0 元零額外帳號**（純 GitHub Releases ＋ GitHub Pages ＋ GitHub Actions）啟用：
- 每 6 小時全自動聚合開源威脅情報、Ed25519 簽章與發布病毒碼更新
- 使用者端「立即檢查更新」自動連線至 `https://begin0808.github.io/studio0808-guard/guard/manifest.json`
- 打上版本 Tag（如 `v0.1.0`）即自動建置並發布 Windows NSIS 安裝包與 `SHA256SUMS.txt`

---

## 📋 上線前總覽（共 6 步）

| 步驟 | 動作 | 執行位置 |
| :---: | :--- | :--- |
| **Step 1** | 離線產生正式 Ed25519 簽章金鑰對（**放於專案資料夾外**） | 本機 PowerShell |
| **Step 2** | 將正式公鑰寫入 `OFFICIAL_VERIFYING_KEY_HEX` 並通過測試 | 本機程式碼 |
| **Step 3** | 檢查無私鑰外洩、建立首次 Commit 並 Push 到 GitHub | 本機 Git |
| **Step 4** | 在 GitHub 後台設定 Pages、Environment、Secret 與 Variable | GitHub 網頁後台 |
| **Step 5** | 手動執行一次 `Signature Factory`，驗證線上更新網址生效 | GitHub Actions |
| **Step 6** | 推送 `v0.1.0` Tag，自動產出並發布官方 Windows 安裝包 | 本機 Git → GitHub |

---

## Step 1：離線產生您的正式 Ed25519 金鑰對（最重要 🔴）

> **資安紅線**：`.sec` 是您整個防毒系統的**最高信任根私鑰**，任何取得這把私鑰的人都能簽發假病毒碼。
> **請務必產生在專案資料夾之外的安全路徑**（例如 `C:\Users\<你>\Documents\S8Guard-Keys-PRIVATE`），並另外備份至離線密碼管理器（如 KeePassXC / Bitwarden）或加密隨身碟，**永遠不要放進 `D:\Antigravity\Studio0808_Guard`**！

在 PowerShell 執行：

```powershell
# 載入 Rust / MinGW 路徑（若環境變數已自動生效可略過）
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$env:PATH = "$userPath;$env:PATH"

Set-Location "D:\Antigravity\Studio0808_Guard"

# 建立專案資料夾「之外」的私鑰存放處
$KeyDir = "$HOME\S8Guard-Keys-PRIVATE"
New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null

# 使用 release CLI 產生正式 Ed25519 金鑰對（若尚未編譯，先執行 cargo build --release -p s8guard-cli）
& "target\fc12\release\s8guard-cli.exe" sig keygen --out-dir $KeyDir

# 檢視產生的公鑰（.pub，64 字元小寫十六進位，可公開）
Get-Content "$KeyDir\s8guard-signing.pub"
```

您會得到兩個檔案：
- `s8guard-signing.pub`：**公鑰**（64 字元十六進位）→ 要寫進原始碼與 GitHub Variable。
- `s8guard-signing.sec`：**私鑰**（64 字元十六進位）→ **只貼進 GitHub Secret，嚴禁公開或提交至 Git**！

---

## Step 2：替換原始碼中的正式公鑰並驗證

1. 開啟檔案 `crates/s8guard-updater/src/crypto.rs`，找到 `OFFICIAL_VERIFYING_KEY_HEX`（約第 41 行）：
   ```rust
   pub const OFFICIAL_VERIFYING_KEY_HEX: &str =
       "<貼上您的 s8guard-signing.pub 64 字元小寫十六進位內容>";
   ```
2. 確認預設線上更新網址已指向您的 GitHub Pages（本專案已完成預設設定）：
   - `crates/s8guard-types/src/config.rs`：`https://begin0808.github.io/studio0808-guard/guard/manifest.json`
   - `crates/s8guard-updater/src/bundle.rs`：`https://begin0808.github.io/studio0808-guard/guard`
   - `scripts/build_signatures.ps1`：`https://begin0808.github.io/studio0808-guard/guard`
3. 執行快速自檢確認公鑰格式正確且所有測試通過：
   ```powershell
   cargo fmt --all -- --check
   cargo test -p s8guard-updater -p s8guard-types
   ```

---

## Step 3：首次安全檢查並 Push 到 GitHub

在第一次 Push 到 Public Repo 前，務必執行以下檢查確認**沒有任何 `.sec` 私鑰或大型暫存檔混入**：

```powershell
Set-Location "D:\Antigravity\Studio0808_Guard"

# 1. 確認專案目錄下完全沒有 .sec 私鑰檔
Get-ChildItem -Recurse -Filter "*.sec" -ErrorAction SilentlyContinue
# （必須為空，沒有任何輸出！）

# 2. 初始化／設定遠端並檢查即將提交的檔案清單
git status --short
# 確認清單裡沒有 target/、dist/、ui/src-tauri/binaries/、*.sec

# 3. 連結您的 GitHub Repo 並首次推送
git branch -M main
git remote add origin https://github.com/begin0808/studio0808-guard.git
# 若先前已設過 origin，改用：git remote set-url origin https://github.com/begin0808/studio0808-guard.git

git add .
git commit -m "feat: initial release of Studio0808 Guard v0.1.0"
git push -u origin main
```

---

## Step 4：GitHub Repo 後台 4 項必設開關（最關鍵！）

請用瀏覽器登入 GitHub，開啟 **`https://github.com/begin0808/studio0808-guard/settings`**，依序完成以下 4 項設定：

### 4.1 啟用 GitHub Pages（免費線上更新伺服器）
1. 左側選單點 **Pages**。
2. 在 **Build and deployment → Source** 下拉選單，選擇 **`GitHub Actions`**（不要選 Deploy from a branch）。
3. 設定完成後，日後簽章工廠發布的檔案就會自動上線至：
   - `https://begin0808.github.io/studio0808-guard/guard/manifest.json`
   - `https://begin0808.github.io/studio0808-guard/guard/manifest.json.sig`
   - `https://begin0808.github.io/studio0808-guard/guard/s8db-v<版本>.bundle.zst`

### 4.2 建立受保護的發布環境（Environments）
1. 左側選單點 **Environments** → 按 **New environment**。
2. 建立名稱為 **`signature-release`** 的環境：
   - 在 **Deployment branches and tags** 選擇 **Selected branches and tags** → 新增規則只允許 **`main`** 分支（防止其他分支觸碰發版）。
3. （若 Pages 尚未自動建立 `github-pages` 環境，第一次跑 `deploy-pages` 時 GitHub 會自動建立；建議一併鎖定只允許 `main` 分支部署。）

### 4.3 設定 Secrets 與 Variables（簽章金鑰與公開設定）
左側選單點 **Secrets and variables → Actions**：

1. 切到 **Secrets** 分頁 → 點 **New repository secret**：

| Secret 名稱 | 是否必填 | 內容說明 |
| :--- | :---: | :--- |
| **`S8GUARD_SIGNING_KEY_HEX`** | **必填** | 貼上 Step 1 產生的 `s8guard-signing.sec` 內容（純 64 字元十六進位，不要多餘空白） |
| **`ABUSECH_AUTH_KEY`** | **強烈建議** | abuse.ch 近年對部分 API／匯出逐步要求 Auth-Key。可至 [auth.abuse.ch](https://auth.abuse.ch/) 免費註冊帳號取得 Auth-Key 後填入；未設定時仍會嘗試公開下載 |

2. 切到 **Variables** 分頁 → 點 **New repository variable**：

| Variable 名稱 | 是否必填 | 內容說明 |
| :--- | :---: | :--- |
| **`S8GUARD_SIGNING_PUBKEY_HEX`** | **必填** | 貼上 Step 1 產生的 `s8guard-signing.pub` 內容（須與 `crypto.rs` 的 `OFFICIAL_VERIFYING_KEY_HEX` 完全一致！） |
| **`S8GUARD_BUNDLE_URL_BASE`** | 選填 | 預設已是 `https://begin0808.github.io/studio0808-guard/guard`，除非改用自訂網域否則免設 |

> ⚠️ **安全確認**：`S8GUARD_SIGNING_KEY_HEX` 若沒設定，`Signature Factory` 只會用臨時金鑰乾跑測試，**不會發布**也不會更新 GitHub Pages。

### 4.4 確認 Actions 外部 PR 審查權限（防供應鏈攻擊）
1. 左側選單點 **Actions → General**。
2. 確認 **Fork pull request workflows from outside collaborators** 維持為 **`Require approval for first-time contributors`**（或更嚴格的 `Require approval for all outside collaborators`）。
3. 確認 **Workflow permissions** 維持為 **`Read repository contents and packages permissions`**（最小權限原則；需要寫入的 Publish Job 已於 YAML 單獨宣告權限）。

---

## Step 5：手動觸發第一次病毒碼工廠，驗證線上更新！

1. 開啟 **`https://github.com/begin0808/studio0808-guard/actions`**。
2. 左側點選 **`Signature Factory`** → 按右側 **`Run workflow`**（維持 `publish: true`、`offline_fixture: false`）→ 點綠色 **`Run workflow`**。
3. 等待 3 個 Job 全部亮綠燈：
   - ✅ `Aggregate · sign · verify · 0-FP gate`（拉取最新 MalwareBazaar / ThreatFox 情報、剔除 0-byte 雜湊、Ed25519 簽章、對 `notepad.exe` 跑 0 誤報閘門）
   - ✅ `Publish signed bundle`（建立 `sigdb-v<日期時間>` GitHub Release，供離線用戶下載）
   - ✅ `Deploy manifest & bundle to GitHub Pages`（原子部署至 GitHub Pages！）
4. 用瀏覽器開啟以下網址，確認回傳合法 JSON 與 128 字元簽章：
   - `https://begin0808.github.io/studio0808-guard/guard/manifest.json`
   - `https://begin0808.github.io/studio0808-guard/guard/manifest.json.sig`
5. 現在回到本機編譯好的 Studio0808 Guard UI，點 **「更新中心 → 立即檢查更新」**，即可親眼見證它自動下載、通過 Ed25519 驗簽並熱更新至最新病毒碼版本！

> 此後無需人工介入——`Signature Factory` 會每 6 小時（UTC 00:17 / 06:17 / 12:17 / 18:17）全自動為所有使用者更新最新病毒碼！

---

## Step 6：發布第一個官方 Windows 安裝包（`v0.1.0`）

當 `CI Security` 與 `Signature Factory` 皆通過後，只要推送一個符合 `tauri.conf.json` 版本號（目前為 `0.1.0`）的 Git Tag：

```powershell
Set-Location "D:\Antigravity\Studio0808_Guard"
git tag v0.1.0
git push origin v0.1.0
```

`Release (Windows)` 工作流會自動在雲端 Windows Runner 執行：
1. 核對 Tag 與 `ui/src-tauri/tauri.conf.json` 版本號一致。
2. 執行全套 `cargo test --workspace`。
3. 編譯 Release 版 `s8guard-daemon.exe` 與 `s8guard-cli.exe`，打包進 Tauri v2 NSIS 繁中／英文安裝精靈（內含反安裝誘餌清理 Hook）。
4. 產生 `SHA256SUMS.txt` 並自動建立 **`https://github.com/begin0808/studio0808-guard/releases/tag/v0.1.0`** 正式發布頁！

---

## 附錄：未來選配升級（可隨時加掛，v0.1.0 非必須）

1. **Windows 程式碼簽章（消除 SmartScreen 藍屏警告）**：
   - 若日後取得免費開源簽章（如 [SignPath.io](https://signpath.io/)）或 Azure Trusted Signing / 商業憑證，於 GitHub 設定 `vars.S8GUARD_CODESIGN_ENABLED = true` 與 `secrets.S8GUARD_CODESIGN_PFX_BASE64` / `S8GUARD_CODESIGN_PFX_PASSWORD` 即可自動啟用。
2. **Cloudflare R2 + Workers 邊緣信譽（若未來用戶量破萬）**：
   - 已有完整原始碼於 `cloud-worker/`；日後隨時可註冊免費 Cloudflare 帳號建立 `KILLSWITCH_WHITELIST` / `MALICIOUS_IOCS` KV 並部署，即可啟用 5 分鐘全球 Kill-Switch 與雲端雜湊信譽查詢。
3. **本機清理提醒**：
   - 本機開發測試若改用新的正式版更新網址，若您的 `%LOCALAPPDATA%\Studio0808Guard\config.json` 還留著舊的佔位網址 `updates.studio0808.dev`，只需刪除舊 `config.json` 讓 daemon 重新生成預設設定，或直接在 UI「策略與隱私」頁面修改網址即可。
