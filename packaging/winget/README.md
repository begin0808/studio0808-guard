# Microsoft WinGet 官方套件庫提交指南 (`Studio0808.Guard`)

本目錄存放符合 **Microsoft WinGet Manifest Schema 1.6.0** 規範的標準套件清單（免費提交至官方 `microsoft/winget-pkgs`）。
審核通過後，全球 Windows 10/11 使用者只要在 PowerShell 或終端機執行：

```powershell
winget install Studio0808.Guard
```

即可直接從官方 GitHub Releases 下載並驗證 SHA-256 安裝 Studio0808 Guard。

---

## 一、產生最新版本的 Manifest（一鍵自動抓取 SHA-256）

每次 GitHub Actions 完成新版本（例如 `v1.8.0`）打包上架後，執行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\generate_winget_manifests.ps1 -Version 1.8.0
```

腳本會自動從 `SHA256SUMS.txt` 讀取正式安裝包 SHA-256，並於 `packaging/winget/manifests/s/Studio0808/Guard/<版本>/` 產生四個標準 YAML 檔案：
- `Studio0808.Guard.yaml`
- `Studio0808.Guard.installer.yaml`
- `Studio0808.Guard.locale.en-US.yaml`
- `Studio0808.Guard.locale.zh-TW.yaml`

---

## 二、本機驗證 Manifest 格式

```powershell
winget validate --manifest .\packaging\winget\manifests\s\Studio0808\Guard\1.7.0
```

確認輸出 `Manifest validation succeeded.` 即可提交。

---

## 三、提交 PR 到官方 `microsoft/winget-pkgs`

1. 前往 https://github.com/microsoft/winget-pkgs 點擊 **Fork**。
2. 將 `packaging/winget/manifests/s/Studio0808/Guard/<版本>/` 整個資料夾複製到你 fork 的 `manifests/s/Studio0808/Guard/<版本>/`。
3. 建立 Pull Request（標題：`New package: Studio0808.Guard version <版本>`），等待微軟自動機器人完成 Sandbox 安裝驗證並合併即可正式上架。
