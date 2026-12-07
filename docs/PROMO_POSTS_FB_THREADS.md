# Studio0808 Guard `v1.10.0` 社群分享貼文草稿（Facebook / Threads）

> 本文件整理適合直接複製貼上的 **Facebook** 與 **Threads** 分享草稿，搭配 `docs/screenshots/` 實機截圖與 `docs/demos/studio0808-guard-v1.10.0-demo.mp4` 操作示範影片，讓貼文更直觀、吸睛。

---

## 一、搭配素材清單（都在 `docs/` 資料夾內）

| 檔案路徑 | 內容說明 | 建議用途 |
| :--- | :--- | :--- |
| `docs/demos/studio0808-guard-v1.10.0-demo.mp4` | 約 39 秒完整操作示範影片（含繁體中文步驟字幕與點擊游標，1280×720 H.264） | **FB 主貼文影片 / Threads 主串文影片（首選！）** |
| `docs/screenshots/dashboard-home.png` | 主介面一鍵「電腦健檢」與即時護盾狀態 | 封面首圖 |
| `docs/screenshots/security-posture.png` | Windows 安全體檢（0–100 分）＋顯示副檔名檢查＋「一鍵修復」 | FB 多圖配圖 #2 |
| `docs/screenshots/usb-rescue-clipboard.png` | 隨身碟隱藏資料夾一鍵救援 ＋ 反 ClickFix 假驗證碼剪貼簿攔截 | FB 多圖配圖 #3 |
| `docs/screenshots/file-auth-safe-cleaner.png` | 檔案真身檢驗卡片（SHA-256＋數位簽章）＋安全空間清理 | FB 多圖配圖 #4 |
| `docs/screenshots/network-process-hosts.png` | 背景網路外連 C2 監控 ＋ 假冒系統程序獵捕 ＋ Hosts／DNS 稽核 | 進階資安／技術社團加碼配圖 |

---

## 二、Facebook 貼文草稿

### 版本 A：日常痛點＋真誠分享版（推薦發在個人臉書或教育／資訊老師社團）

> 建議附件：直接上傳 **`studio0808-guard-v1.10.0-demo.mp4`**（或在留言區再補上 4 張介面截圖）。

```text
跟大家分享一個我最近花了不少時間打造的免費開源小作品——「Studio0808 Guard」，今天剛好更新到 v1.10.0 了！🛡️

平常在學校或幫親友處理電腦時，最常遇到幾種讓人很崩潰的狀況：
❌ 隨身碟插過公用電腦後，裡面的資料夾全部「不見」，只剩下一堆點不開的奇怪捷徑
❌ 網頁跳出假的「請按 Win+R → Ctrl+V 驗證您是人類」釣魚陷阱，一貼上就中木馬
❌ 電腦裝了傳統防毒後變超卡、廣告視窗一直跳，甚至偶爾藍畫面

所以我乾脆自己用 Rust 寫了一套「輕量、無核心驅動、永久免費開源」的 Windows 防毒與急救工具，完全不需要關掉 Windows Defender，可以和平共存當作第二道防線！

✨ v1.10.0 五個最實用的日常功能（示範影片如下）：
1️⃣ 隨身碟隱藏資料夾一鍵救援：專治隨身碟捷徑病毒，一鍵救回被藏起來的資料夾，順便把惡意捷徑送進隔離區（絕不亂動 C 槽）
2️⃣ Windows 安全體檢 0–100 分＋一鍵修復：自動檢查「有沒有開啟顯示副檔名（防 .pdf.exe 假檔案）」、「SMBv1 漏洞」、「防火牆」並提供一鍵修復
3️⃣ 剪貼簿惡意指令防護：專擋近年最猖獗的 ClickFix 假驗證碼釣魚；純記憶體比對、絕不紀錄或上傳一般剪貼簿內容
4️⃣ 檔案真身檢驗卡片：下載安裝檔前先丟進來看「離線數位簽章發行者＋SHA-256＋掃描結果」
5️⃣ 安全空間清理：只清 %TEMP% 暫存檔與瀏覽器快取，保證絕不碰你的密碼、書籤與登入狀態

🔒 關於安心與透明：
・100% 開放原始碼（MPL-2.0），程式碼公開在 GitHub 人人都能檢查
・已通過 Linux 基金會 OpenSSF 資安認證（Passing）
・絕不上傳檔案、零廣告、零遙測，還能一鍵切換「100% 純離線單機模式」

（貼心提醒：因為是免費開源專案，尚未購買昂貴的商業程式碼簽章憑證，第一次執行安裝檔時 Windows SmartScreen 可能會先提醒，官網都有附上 GitHub 自動編譯的 SHA-256 檢查碼可以核對喔！）

🌐 官網與免費下載：https://begin0808.github.io/studio0808-guard/
💻 GitHub 原始碼（歡迎給顆星星鼓勵 ⭐）：https://github.com/begin0808/studio0808-guard

歡迎有興趣的老師、同學或朋友下載試用，有任何建議或想許願的新功能都可以直接留言或到 GitHub 討論區跟我說！

#開源軟體 #Rust #資訊安全 #Windows防毒 #隨身碟救援 #免費工具 #Studio0808
```

---

### 版本 B：精簡俐落清單版（適合軟體分享社團／PTT／電腦 DIY 族群）

> 建議附件：上傳 **4 張介面截圖**（`dashboard-home.png`、`security-posture.png`、`usb-rescue-clipboard.png`、`file-auth-safe-cleaner.png`）。

```text
【免費開源分享】Studio0808 Guard v1.10.0 —— 用 Rust 寫的輕量、無驅動 Windows 防毒與日常急救工具

不裝核心驅動（零藍畫面風險）、可與 Windows Defender 共存、零廣告、零遙測，並已通過 Linux 基金會 OpenSSF Best Practices（Passing）認證與 GitHub CodeQL 靜態分析。

本次 v1.10.0 重點功能：
✅ 獨立四階段 Rust 掃描核心（雜湊秒判＋YARA-X＋壓縮檔防炸彈解包＋記憶體無檔掃描）
✅ 隨身碟隱藏資料夾一鍵救援（解除捷徑病毒隱藏屬性＋自動隔離惡意 .lnk）
✅ 反 ClickFix 假驗證碼剪貼簿防護（純記憶體比對，零個資紀錄）
✅ Windows 0–100 分安全體檢（新增「顯示副檔名」檢查與一鍵修復）
✅ 檔案真身檢驗（離線 Authenticode 簽章＋SHA-256＋VirusTotal 連結）
✅ 安全空間清理（僅清 %TEMP% 與瀏覽器快取，絕不動密碼／書籤／Cookie）
✅ 一鍵切換 100% 純離線模式，支援 USB 離線匯入 Ed25519 簽章病毒碼

官網與下載：https://begin0808.github.io/studio0808-guard/
GitHub 專案：https://github.com/begin0808/studio0808-guard

歡迎測試指教，如果覺得實用也歡迎幫專案點個 Star ⭐！
```

---

## 三、Threads 貼文草稿

### 版本 A：高互動串文版（主文配影片 ＋ 2 則回覆，最推薦！）

**【主文】（附上 `studio0808-guard-v1.10.0-demo.mp4` 影片）**
```text
有沒有遇過隨身碟插過公用電腦後，裡面的資料夾全部神秘消失，只剩下一堆奇怪捷徑？😱
或是最近超多釣魚網頁叫你按「Win+R → Ctrl+V 驗證你是人類」？

我乾脆自己用 Rust 寫了一套永久免費、開源、零廣告的 Windows 防毒與急救工具「Studio0808 Guard」，今天剛升到 v1.10.0！

不用關掉 Windows Defender、不裝系統驅動（不會藍畫面），點一下就能：
✔️ 一鍵救回被隨身碟捷徑病毒藏起來的資料夾
✔️ 攔截假驗證碼剪貼簿惡意指令
✔️ Windows 安全體檢 0–100 分＋一鍵開啟顯示副檔名
✔️ 檢驗下載檔的數位簽章與 SHA-256
✔️ 安全清暫存與瀏覽器快取（絕不動密碼跟書籤）

39 秒實機示範直接看影片 👇
```

**【回覆 1】（附上 3–4 張實機截圖）**
```text
補上幾張 v1.10.0 實機介面截圖 📸
整體走清爽單一明亮介面，沒有密密麻麻的廣告或推銷彈窗。

為了讓大家用得安心：
・全部程式碼公開在 GitHub（MPL-2.0），人人都能檢查
・已通過 Linux 基金會 OpenSSF 資安認證（Passing）
・絕不上傳你的檔案，還能一鍵開啟「100% 純離線單機模式」
```

**【回覆 2】（放連結，避免主文被降觸及）**
```text
官網與免費下載（Windows 10 / 11 64 位元）：
https://begin0808.github.io/studio0808-guard/

GitHub 原始碼（喜歡的話求一顆 Star 鼓勵一下 🥹⭐）：
https://github.com/begin0808/studio0808-guard

（因為尚未購買商業簽章憑證，第一次裝時 Windows 可能會跳 SmartScreen 提醒，官網都有附 GitHub 自動編譯的 SHA-256 可以核對喔！）
```

---

### 版本 B：精簡單篇版（適合快節奏發文，直接配示範影片）

```text
自己用 Rust 寫的免費開源 Windows 防毒「Studio0808 Guard」更新到 v1.10.0 了！🛡️

免裝核心驅動、零藍畫面、跟 Windows Defender 和平共存，還內建 5 個平常超實用的小工具：
・隨身碟隱藏資料夾一鍵救援（專治捷徑病毒）
・反 ClickFix 假驗證碼剪貼簿防護
・Windows 安全體檢＋一鍵開啟顯示副檔名
・檔案真身檢驗（數位簽章＋SHA-256）
・安全空間清理（只清暫存與快取，不動密碼書籤）

全開源、零廣告、通過 Linux 基金會 OpenSSF 認證，連結放留言區 👇
```

---

### 版本 C：工程師／開發者交流版（適合技術同好互動）

```text
用 Rust + Tauri v2 寫了一套純 User-Mode（無核心驅動）開源 Windows 防毒 Studio0808 Guard，剛發 v1.10.0 🦀

架構筆記分享：
・四階段掃描漏斗：SQLite 增量快取 → Authenticode 簽章快篩 → Bloom Filter + SQLite 雜湊 → YARA-X + 純記憶體防炸彈解包（ZIP/7z/GZ/ISO）+ 執行中程序記憶體掃描
・Daemon 與 UI 以 ACL 鎖死的 Named Pipe NDJSON 權限分離
・病毒碼由 GitHub Actions 每 8 小時自動建置並以 Ed25519 簽章＋防降級熱切換
・剛把內建 YARA 規則做了旋轉 XOR 遮罩避免編譯產物帶明文特徵被他牌 AV 誤判
・已過 OpenSSF Passing + CodeQL (Rust/TS/Actions) 全綠

原始碼與實機展示放留言，歡迎各位前輩 Code Review 或給點建議！
```
