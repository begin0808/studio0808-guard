# FC-12 施工交接報告 — GitHub Actions 全自動病毒碼聚合簽章工廠與 Windows 安裝包封裝（v1.0 收官）

- **施工模型**：Claude Opus 5.5
- **卡片**：[`docs/cards/FC-12-github-actions-sig-factory-and-installer.md`](../cards/FC-12-github-actions-sig-factory-and-installer.md)
- **結論**：驗收標準 1～3 全數達成；本機完整跑通「模擬情報源（混入 0-byte 雜湊）→ 聚合與白名單過濾 → `sig keygen` / `sig pack` → `update --from-dir` → `scan notepad.exe` 0 誤報」鏈路，並實際產出 NSIS 安裝包。

---

## 1. 實作摘要與變更清單

### 1.1 🔴 0-byte 空檔雜湊雙重硬編碼保護（最高優先紅線）

| 層 | 位置 | 行為 |
| :--- | :--- | :--- |
| **(a) 核心** | `crates/s8guard-core/src/hash_db/mod.rs` | 新增 `EMPTY_FILE_SHA256`（32-byte 陣列）、`EMPTY_FILE_SHA256_HEX`、`PROTECTED_NEVER_MALICIOUS_SHA256`、`is_protected_never_malicious()`。① `import_malicious_hashes` / `replace_malicious_hashes` 寫入前**剔除**該雜湊（不進 SQLite、不進 Bloom）；② 開啟資料庫時（`from_connection`）**自動清除**舊版或遭竄改資料庫中殘留的該列；③ `lookup()` **第 0 優先**（早於 Kill-Switch、Bloom 與 SQLite，且不取任何鎖）一律回傳 `Clean`。 |
| **(b) 工廠** | `crates/s8guard-cli/src/aggregate.rs` | 聚合器**另外獨立硬編碼** `AGGREGATOR_EMPTY_FILE_SHA256_HEX`（刻意不 import core 常數），並同時檢查 core 的保護清單：任一份被移除，另一份仍然有效。聚合輸出前會再對最終文字做一次檢查。 |
| **(c) 簽章前置** | `s8guard-cli sig pack` | 打包前預檢 `--hashes` 檔，含 0-byte 雜湊即**硬性拒絕簽章**（不產生任何 manifest）。 |
| **(d) 用戶端** | `rules/allowlist_hashes.txt` | 同一份白名單以 `sig pack --whitelist` 下發成 Kill-Switch，讓舊病毒碼的用戶端在執行期也會蓋掉誤判。 |
| **(e) 腳本** | `scripts/build_signatures.ps1` | 簽章前再以第三份常數比對「即將簽章的位元組」。 |

**剔除而非整包報錯**的理由：`replace_malicious_hashes` 是整包熱切換；若一筆中毒紀錄就讓整包更新失敗，用戶端會一直拿不到新病毒碼。剔除這一筆、保留其餘，同時由工廠端（c）負責大聲失敗。

### 1.2 情報聚合工具 `s8guard-cli sig aggregate`（純 Rust、決定性、零網路）

- **輸入格式**：`--malwarebazaar`（CSV `export/csv/recent` 或 TXT `export/txt/sha256/recent`）、`--threatfox`（CSV `export/csv/sha256/recent`，只收 `sha256_hash` 且 `confidence_level ≥ --min-threatfox-confidence`，預設 75）、`--hash-list`（專案精選）、`--previous`（上一版發布清單，延續用）。欄位依 `# "col",...` 註解表頭自動定位，找不到表頭時退回 abuse.ch 的預設欄位順序。
- **去重優先序**：curated > ThreatFox > MalwareBazaar > previous。輸出按雜湊排序，同樣輸入一定得到位元組相同的輸出。
- **過濾**：0-byte 雜湊（硬編碼）→ `--allowlist` → `--benign-file`（良性語料，如 `notepad.exe`、`cmd.exe`、`kernel32.dll`、自身執行檔）。
- **Fail-closed**：單一輸入超過 256 MB、結果超過 `--max-entries`（預設 200 萬）、或結果少於 `--min-entries`（預設 1，工廠實跑設 100）都直接中止。原因是空清單會在下次更新時把所有用戶端的雜湊庫清空。
- **安全**：拒絕 Symlink / Reparse Point 的輸入與輸出；輸出以「暫存檔＋rename」原子寫入；威脅名稱只保留 `[A-Za-z0-9._-]`，長度上限 48，不會破壞 `|` 分隔格式。

### 1.3 規則與資料資產（`rules/`）

| 檔案 | 內容 |
| :--- | :--- |
| `rules/allowlist_hashes.txt` | 8 筆**實際計算得出**的瑣碎內容雜湊：0-byte、`\n`、`\r\n`、單一空白、單一 NUL、4 KiB 全零、UTF-8 BOM、UTF-16LE BOM；每筆上方都附可重現的說明。 |
| `rules/curated_hashes.txt` | 精選清單（目前只有說明表頭，不捏造任何雜湊）。 |
| `rules/core/00_eicar_test_file.yar` | EICAR（**只用 hex**，與內建規則相同的判定邏輯）。 |
| `rules/core/10_ransomware.yar` | 雙重勒索勒索信、還原破壞指令序列（T1490）。 |
| `rules/core/20_malicious_scripts.yar` | 混淆 VBS/JS dropper、PowerShell 反射載入器、HTA 編碼 PowerShell。 |
| `rules/core/30_stealers_loaders.yar` | 瀏覽器＋錢包＋Telegram/Discord 外傳 Stealer、未簽章 PE 的 Process Hollowing 鏈（使用 `pe` 模組）。 |

規則設計要點：每條規則至少要求兩組獨立指標，再加上嚴格的 `filesize` 上限；名稱統一 `S8C_` 前綴（見 3.2）；文字型規則加上 `$yara_src` 自我排除。

### 1.4 自動化腳本（`scripts/`，相容 Windows PowerShell 5.1 與 pwsh 7）

| 檔案 | 用途 |
| :--- | :--- |
| `build_signatures.ps1` | 工廠主流程：下載（或 `-OfflineFixture`）→ aggregate → pack → `update --from-dir` 驗證 → 0 誤報閘門 → 輸出 `aggregate-report.json` / `factory-summary.json`。下載支援選配 `ABUSECH_AUTH_KEY`、重試 3 次、256 MB 上限、zip 只取頂層 `.csv/.txt`。 |
| `verify_signature_pipeline.ps1` | 本機離線驗收（9 項斷言），使用臨時金鑰、不連網。 |
| `fixtures/threat-feeds/*` | 合成測試資料：每筆雜湊都是無害字串的 SHA-256；刻意混入 0-byte（含大寫）、白名單、良性語料、低信心度、非雜湊 IOC、格式錯誤列、重複列。 |
| `prepare_tauri_sidecars.ps1` | 依 `rustc -vV` 取得主機 triple，把 daemon / CLI 複製成 `ui/src-tauri/binaries/<name>-<triple>.exe`；拒絕 Reparse Point。 |
| `codesign_windows.ps1` | **選配** signtool＋PFX 簽章（PFX 只存在 `RUNNER_TEMP`，在 `finally` 中刪除），簽完以 `signtool verify` 驗證。 |

### 1.5 GitHub Actions（`.github/`）

| 檔案 | 重點 |
| :--- | :--- |
| `workflows/ci-security.yml` | 5 個 Job：Windows 上的 fmt / clippy / test 加 PowerShell 腳本語法檢查；Tauri 乾淨 clone 的 check 與 clippy；`ui/` 的 check、build 與 `npm audit`；`cloud-worker/` 的 check、test、build 與 `npm audit`；以及兩份 Cargo.lock 的 `cargo audit`。 |
| `workflows/signature-factory.yml` | `cron: 17 */6 * * *` 加 `workflow_dispatch`；先跑離線驗收鏈路，再跑真實工廠；另有獨立一步「notepad.exe 必須乾淨」的可見閘門；用完以 `if: always()` 刪除私鑰檔；發布為 `sigdb-v<版本>` Release（`--latest=false`，附 `SHA256SUMS.txt`），選配 R2 鏡像。 |
| `workflows/release-windows.yml` | `v*` Tag：驗證 Tag 與 `tauri.conf.json` 版本一致 → 測試閘門 → 編譯並放置 sidecar →（選配簽 sidecar）→ `tauri build --bundles nsis --config ...bundle.conf.json` →（選配簽安裝包）→ `SHA256SUMS.txt` → 發布 Job 先 `sha256sum --check --strict` 再 `gh release create --verify-tag`。 |
| `dependabot.yml` | github-actions、cargo、兩個 npm 目錄，每週更新。 |

**CI 資安紅線落實**：三個工作流頂層都是 `permissions: contents: read`，只有兩個 publish Job 提升到 `contents: write`。以 PyYAML 解析全部工作流，確認**沒有任何 `run:` 腳本含 `${{ }}`**；Tag、db_version、bundle URL、bucket 名稱、公鑰都經 `env:` 傳入，並在腳本內以正規表示式驗證。只使用第一方 `actions/*`；Rust 與 gh 改用 Runner 預裝工具，避免第三方 Action 拿到 token。`checkout` 一律 `persist-credentials: false`。

### 1.6 Windows NSIS 安裝包（`ui/src-tauri/`）

- `tauri.conf.json` 新增 `bundle.windows.nsis`：`installMode: perMachine`、`languages: ["TradChinese", "English"]`、`displayLanguageSelector: true`、`installerHooks: windows/installer-hooks.nsh`。
- **新增 `tauri.bundle.conf.json`**：`externalBin` **只放在這份疊加設定**，打包時以 `--config` 載入，基礎設定裡沒有 → 乾淨 clone 跑 `cargo check` 不會因為 sidecar 不存在而失敗（已實測，見 2.2）。
- **新增 `windows/installer-hooks.nsh`**：
  - `NSIS_HOOK_PREINSTALL`：停止 daemon（升級時釋放檔案鎖）。
  - `NSIS_HOOK_PREUNINSTALL`：依序執行 `sc stop S8GuardDaemon` → `taskkill /F /T /IM s8guard-daemon.exe` → `$INSTDIR\s8guard-daemon.exe --cleanup-canaries` → `sc delete S8GuardDaemon`。**先停 daemon 再清誘餌**，避免誘餌護盾把清理程序本身當成勒索軟體凍結。
- `.gitignore` 新增 `ui/src-tauri/binaries/`、`dist/`，以及 **`*.sec`**（防止私鑰被提交）。

### 1.7 文件

- `README.md`：Mermaid 架構圖、A1 無驅動零藍屏、雙風格 UI、四階段漏斗＋三大護盾、`offline_mode` / Zero-PII、安裝（SHA256 驗證）、建置、離線更新、病毒碼工廠、本機防毒只排除 `target\` 的提示、誤報申訴、MPL-2.0。
- `CONTRIBUTING.md`：必過檢查、程式碼與測試鐵律、YARA 規則貢獻規範、誤報申訴處理流程、CI 供應鏈規範、私下回報漏洞。

### 1.8 新增測試（共 21 項）

| 檔案 | 數量 | 驗證重點 |
| :--- | :---: | :--- |
| `s8guard-core` `hash_db::tests` | 4 | 常數＝`SHA-256(b"")`；import 與 replace 剔除（含大寫 hex）；SQLite 被植入後開啟時自動清除；API 之外再植入並強制重建 Bloom 後，`lookup` 仍回 `Clean`。 |
| `s8guard-core/tests/rules_core_tests.rs` | 5 | 讀取**真實** `rules/core`：與內建規則嚴格合併編譯、以 sig pack 格式合併編譯；完全不自我偵測（含合併後的 `rules.yar` 與白名單檔）；無明文 EICAR；8 個執行期組裝的正向樣本（含合成未簽章 PE）全部命中；7 個良性近似樣本 0 誤報。 |
| `s8guard-cli` `aggregate::tests` | 9 | CSV 引號處理、名稱清洗、三種情報源合併與過濾、TXT 格式、previous 延續、fail-closed、pack 預檢、原子寫入。 |
| `s8guard-cli/tests/sig_factory_tests.rs` | 3 | **驗收標準 1 的自動化版本**（實際執行 binary）＋ pack 拒絕中毒清單 ＋ 全被過濾時 fail-closed。 |

---

## 2. 自檢與測試結果（誠實揭露略過項）

### 2.1 強制自檢指令

| 指令 | 結果 |
| :--- | :--- |
| `cargo fmt --all -- --check` | ✅ exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ exit 0（第一次跑出 1 個我新測試中的 `to_string_in_format_args`，已修正後重跑通過） |
| `cargo test --workspace` | ✅ **39 個測試套件，254 項通過，0 失敗，0 略過（ignored）** |
| `cargo check --manifest-path ui/src-tauri/Cargo.toml` | ✅ exit 0（暫時移開 `ui/dist`，且沒有任何 sidecar，模擬乾淨 clone） |
| `cargo clippy --manifest-path ui/src-tauri/Cargo.toml --all-targets -- -D warnings` | ✅ exit 0 |
| `ui/`：`npm run build` | ✅（tsc＋XSS audit＋vite build） |
| `cloud-worker/`：`npm run build` | ✅（check＋23/23 tests） |
| PowerShell 4 支腳本 `Parser::ParseFile` | ✅ 0 語法錯誤 |
| 3 個工作流加 `dependabot.yml`（PyYAML 解析） | ✅；`run:` 內 `${{ }}` 數量為 0 |

### 2.2 本機全鏈路實測（`scripts/verify_signature_pipeline.ps1`，release build）

```
candidates=12 written=6 dropped_empty=1 dropped_allowlist=1 dropped_benign=1
bundle s8db-v202612050600.bundle.zst  hashes=6 yara_files=4 killswitch=8
C:\WINDOWS\System32\notepad.exe   WhitelistedTrustedSigner
C:\WINDOWS\System32\cmd.exe       WhitelistedTrustedSigner
C:\WINDOWS\System32\kernel32.dll  WhitelistedTrustedSigner
C:\WINDOWS\System32\ntdll.dll     WhitelistedTrustedSigner
C:\WINDOWS\System32\drivers\etc\hosts  Clean
C:\WINDOWS\explorer.exe           WhitelistedTrustedSigner
s8guard-cli.exe (release, 未簽章)  Clean
0-byte 檔 / 良性語料樣本           Clean
verify-data（含持久化 rules.yar + SQLite）  threats=0 suspicious=0
[PASS] ×9  →  FC-12 SIGNATURE PIPELINE VERIFIED
```

合成正向樣本命中 `Malicious(HashExact)`；`sig pack` 確實拒絕含 0-byte 雜湊的清單，且沒有產生 manifest。

### 2.3 NSIS 安裝包實測

本機執行 `prepare_tauri_sidecars.ps1` 加 `npx tauri build --bundles nsis --config src-tauri/tauri.bundle.conf.json`，**makensis 成功編譯 Hook**，產出 `Studio0808 Guard_0.1.0_x64-setup.exe`（27.17 MiB）。檢查產生出來的 `installer.nsi`，確認：sidecar 安裝為 `$INSTDIR\s8guard-cli.exe` 與 `$INSTDIR\s8guard-daemon.exe`；`NSIS_HOOK_PREUNINSTALL` 插在刪除檔案之前；語系為 TradChinese 加 English；模式為 `perMachine`。

### 2.4 誠實揭露：略過項與環境狀況

1. **防毒鎖檔（`os error 5`）**：PC-cillin 反覆鎖住 `target\debug\build\` 下**新產生**的 build script 執行檔（例如 50 MB 的 `yara-x-proto` 建置腳本，以及 release profile 的多個建置腳本）。依架構師指示，全程把 `CARGO_TARGET_DIR` 設為 `target\fc12`，並在偵測到 `os error 5` 時自動重試（release build 重試 3 次後成功）。**沒有更動任何防毒設定**。上述所有通過結果都出自 `target\fc12`。
2. **沒有實際下載 abuse.ch 線上情報源**：本機驗收全部使用 `-OfflineFixture`（決定性資料）。線上下載程式碼（`Save-Feed`）已通過語法檢查，但沒有在本機實際連線。abuse.ch 近年已逐步要求 Auth-Key，工作流已預留 `ABUSECH_AUTH_KEY` Secret。**第一次線上排程請人工確認兩個 CSV 的欄位表頭**（解析器會依表頭定位，找不到則退回預設欄位順序）。
3. **GitHub Actions 沒有實際在 GitHub 上執行**（本 repo 目前沒有任何 commit，也沒有 remote）。只做了 YAML 解析、表達式插值檢查與 PowerShell 語法檢查；**沒有跑 `actionlint`**（不想為此另外下載未經審核的二進位工具），建議第一次推上 GitHub 後觀察。
4. **沒有在本機執行 `cargo audit`**（本機沒裝 cargo-audit），只在 CI 中設定。既有依賴若有已知公告，CI 第一次執行可能會轉紅，需要依公告升級。
5. **安裝包只建置、沒有實際安裝或反安裝**：Hook 已編譯並確認插入順序，但 `perMachine` 會觸發 UAC 並寫入 `Program Files`，屬於會改動系統的操作，所以沒有在您的電腦上執行。建議在 VM 驗證：安裝 → 啟動 daemon 並佈署誘餌 → 反安裝 → 確認誘餌與 daemon 都已清除。
6. 本機是 `x86_64-pc-windows-gnu` 工具鏈，UI 連結時出現 FC-08 已記錄過的 GNU「multiple non-default manifests」警告（不影響產出）；CI Runner 預設使用 MSVC，不會出現。
7. `ui/src-tauri/binaries/` 目前留有本次實測放入的 sidecar（已列入 `.gitignore`，不影響乾淨 clone 的檢查）。

---

## 3. 額外強化與行為邊界說明

1. **防自我誤報（Self-FP）**：bundle 的 `rules.yar` 會以明文持久化在 `<data-dir>\updater\`。文字型規則一律加上 `$yara_src = /threat_name\s*=\s*"/` 與 `not $yara_src`，測試與工廠閘門都會實際掃描病毒碼目錄，確認 0 偵測。代價：惡意檔若刻意嵌入 `threat_name = "` 字樣，就能規避這幾條文字規則（雜湊、啟發式與其他規則不受影響）；這是可接受的取捨。
2. **`S8C_` 前綴的必要性**：更新器會把內建規則與 bundle 規則放進同一個 compiler，而 `sig pack` 會把所有 `.yar` 合併成**單一** `rules.yar`。只要有一個名稱和內建 `S8_*` 衝突，隔離編譯就會把**整份 bundle 規則**丟掉，而且不會報錯。測試以嚴格模式合併編譯，並強制檢查前綴。
3. **`--previous` 延續機制（超出卡片的必要補強）**：abuse.ch 的 recent 匯出只涵蓋約 48 小時，`update` 又是整表取代；如果沒有延續，用戶端每 6 小時就會遺失 48 小時以前的所有雜湊。工廠會從上一個 `sigdb-v*` Release 下載 `aggregated_hashes.txt` 做為最低優先序輸入。
4. **db_version 格式**：使用 12 位數 UTC `yyyyMMddHHmm`。它嚴格遞增，可避開手動觸發同一小時撞號，而且數值永遠大於 ARCHITECTURE.md 範例的 10 位數 `YYYYMMDDNN`，所以不會觸發防降級。
5. **工廠以釘選公鑰驗證**：簽章後立刻用 `vars.S8GUARD_SIGNING_PUBKEY_HEX`（沒設就用 CLI 內建的官方公鑰）跑 `update --from-dir`。Secret 與用戶端內建公鑰不一致時，工廠會**直接失敗**，不會發布用戶端無法驗證的包。沒有 Secret（Fork、PR）時，只會用臨時金鑰乾跑，不發布。
6. **選用 `perMachine` 安裝模式**：守護服務未來會以 SYSTEM 身分執行，若裝在使用者可寫入的 `%LOCALAPPDATA%\Programs`，惡意程式就能直接替換服務執行檔來提權（LPE）。`Program Files` 只有管理員能寫入。代價是安裝時會跳一次 UAC。
7. **反安裝的資料夾範圍**：不帶參數的 `--cleanup-canaries` 會清 ProgramData 與「執行反安裝那個帳號」的 LOCALAPPDATA。在同一帳號提權（最常見的情況）下就是使用者本人的資料夾；若用另一個管理員帳號反安裝，原使用者的誘餌需由該使用者自行清除。
8. **R2 上傳順序**：先 bundle，再 `.sig`，最後 `manifest.json`。換版瞬間若 sig 與 manifest 不一致，Ed25519 驗證會失敗並安全地拒絕，用戶端下次重試即可。

---

## 4. 給架構師與下一張卡片的建議

1. **【發版前必做】替換官方公鑰**：`crates/s8guard-updater/src/crypto.rs` 的 `OFFICIAL_VERIFYING_KEY_HEX` 目前仍是 nothing-up-my-sleeve 佔位公鑰。請離線執行 `s8guard-cli sig keygen`，把 `.sec` 內容存成 `S8GUARD_SIGNING_KEY_HEX` Secret，公鑰同時寫入該常數與 `S8GUARD_SIGNING_PUBKEY_HEX` 變數。我沒有越界修改 updater。
2. **雲端也應加上 0-byte 保護**（不在本卡修改範圍）：`cloud-worker` 的 `MALICIOUS_IOCS` 與 `s8guard-cloud` 客戶端目前沒有硬編碼排除 `e3b0c442…`。本機掃描在 Stage 0 已對 0-byte 檔短路，所以目前不會觸發；但若有其他路徑以雜湊直接查雲端，仍建議 FC-11 的維護者在 Worker 回應前加同樣的防呆。
3. **`pack_and_sign_bundle`（updater 函式庫）本身沒有拒絕 0-byte 雜湊**：目前由 CLI 預檢保護。如果有其他程式直接呼叫這個函式庫 API，建議在 updater 的 `parse_and_canonicalize_hashes` 加入同樣的檢查。
4. **雜湊庫成長與增量更新**：有了 `--previous` 延續後，清單會隨時間單調成長。依目前 abuse.ch 的量估算，大約一年會接近 `--max-entries` 200 萬，屆時工廠會 fail-closed。建議後續卡片實作保留期限（依首次出現時間淘汰）或 ARCHITECTURE B1 提到的增量更新包。
5. **程式碼簽章**：目前只會簽 sidecar、獨立執行檔與安裝包；安裝包內的 `s8guard-ui.exe` 需要再設定 Tauri 的 `bundle.windows.signCommand` 才會被簽。
6. **Action 釘選**：目前固定在 `@v4` 主版本並由 Dependabot 更新；若要更嚴格的供應鏈保證，建議改為完整 commit SHA。
7. **服務安裝**：FC-08 與 FC-09 都建議以 Windows Service 形式安裝 daemon。本卡的反安裝 Hook 已會停止並刪除 `S8GuardDaemon` 服務，但**安裝時註冊服務**（`sc create`、服務 DACL、依使用者工作階段佈署誘餌）仍建議另開卡片，並配合 `perMachine` 路徑實作。
8. **升級行為**：如果 Tauri 的升級流程會先執行舊版反安裝程式，PREUNINSTALL 也會在升級時清除誘餌並刪除服務註冊（daemon 下次啟動會重新佈署誘餌）。若要區分升級與真正的反安裝，可以在 Hook 中判斷 Tauri 的 `/UPDATE` 模式。
