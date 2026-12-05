# 貢獻指南 — Studio0808 Guard

感謝您願意協助 Studio0808 Guard！這是一個資安產品：每一個變更都可能影響數以千計使用者的系統安全，因此我們的審查標準比一般專案嚴格。動手前請先閱讀 [`AGENTS.md`](AGENTS.md)（工程與資安憲法）與 [`ARCHITECTURE.md`](ARCHITECTURE.md)（介面契約）。

## 開發環境

- Rust stable（Windows 建議 `x86_64-pc-windows-msvc`）、Node.js ≥ 22.18、Windows 10/11。
- 防毒軟體可能短暫鎖定 `target\` 下新產生的測試執行檔（`os error 5`）。請將**本專案的 `target\` 目錄**加入排除清單，或改用 `$env:CARGO_TARGET_DIR` 指向另一個子目錄；**請勿停用即時防護**。

## 從原始碼建置與打包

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

# 4. 打包 Windows NSIS 安裝包（先準備 sidecar，再以疊加設定檔建置）
./scripts/prepare_tauri_sidecars.ps1 -Build
cd ui; npx tauri build --bundles nsis --config src-tauri/tauri.bundle.conf.json

# 5. 本機離線驗收病毒碼工廠（不需網路、使用臨時金鑰）
powershell -ExecutionPolicy Bypass -File scripts/verify_signature_pipeline.ps1
```

> `externalBin`（daemon／CLI sidecar）刻意只寫在 [`ui/src-tauri/tauri.bundle.conf.json`](ui/src-tauri/tauri.bundle.conf.json)，讓乾淨 clone 的 `cargo check` 不必先編譯 sidecar。

CI（[`ci-security.yml`](.github/workflows/ci-security.yml)）會在每個 PR 自動執行上述檢查，外加 `cargo audit` 與 `npm audit`。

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
website/              GitHub Pages 官方介紹頁（與 /guard/ 病毒碼站同步部署）
.github/workflows/    ci-security · signature-factory · release-windows
docs/                 使用者手冊、上線部署手冊、功能卡片與驗收報告
```

## 程式碼規範（不可妥協）

1. **授權標頭**：每個新增的 `.rs` / `.ts` / `.tsx` / `.js` 檔案第 1 行必須是 `// SPDX-License-Identifier: MPL-2.0`（`.ps1` / `.yar` / `.yml` 用對應註解語法）。
2. **不准 panic**：生產程式碼禁止 `.unwrap()`、`.expect()`、`panic!()`、`todo!()`；一律以 `Result` / `thiserror` 傳遞錯誤。
3. **`unsafe` 隔離**：只有 `s8guard-pal-win` 可以使用 `unsafe`，且每個區塊上方都要有 `// SAFETY:` 說明。
4. **檔案操作不跟隨 Reparse Point**：隔離、刪除、還原、設定寫入與更新覆寫都必須拒絕 Symlink / Junction。
5. **雲端只送雜湊**：任何網路請求只能攜帶 SHA-256 與檔案類型代碼，且必須尊重 `offline_mode`。

## 測試安全鐵律

- **絕對禁止**提交任何真實惡意軟體樣本、攻擊 Shellcode，或連續明文的 EICAR 測試字串（包括 `.yar`、fixture 與文件）。
- EICAR 必須以分段陣列、hex 位元組或 XOR 在測試執行期組裝（範例見 `crates/s8guard-core/tests/rules_core_tests.rs`）。
- 威脅情報 fixture 一律使用「無害字串的 SHA-256」合成雜湊（見 `scripts/fixtures/threat-feeds/`）。

## 貢獻 YARA 規則（`rules/core/`）

- 規則名稱必須以 `S8C_` 開頭（避免與引擎內建 `S8_` 規則衝突——同名衝突會讓整個病毒碼包的規則檔被丟棄）。
- `meta` 必填：`threat_name`、`severity`（`low|medium|high|critical`）、`description`、`author`，建議附 `mitre_attack`。
- **高精準優先**：至少兩組彼此獨立的指標群組＋嚴格 `filesize` 上限；單一能力（例如「會下載檔案」）不足以判定惡意。
- 以明文字串比對的規則必須加上 `$yara_src = /threat_name\s*=\s*"/ ascii` 與 `not $yara_src`，避免病毒碼目錄內的 `rules.yar` 偵測到自己。
- 在 `rules_core_tests.rs` 補上：一個在執行期組裝的正向樣本、至少一個「看起來很像但其實良性」的負向樣本。

## 誤報申訴流程

1. 申訴者開立 **False Positive Report** Issue，提供 SHA-256、威脅名稱、偵測來源、`db_version`、軟體名稱與官方下載網址、簽章發行者（**不要上傳檔案或個人資料**）。
2. 維護者以至少兩個獨立來源確認為良性後：
   - **雜湊誤判**：在 [`rules/allowlist_hashes.txt`](rules/allowlist_hashes.txt) 新增一行（上方以註解說明來源與日期）。工廠的 `sig aggregate` 會從所有情報源剔除它，`sig pack` 也會把整份清單作為 Kill-Switch 白名單下發，讓舊病毒碼的用戶端也立即停止誤判。
   - **規則誤判**：修正 `rules/core/` 的規則，並把該誤判樣本的「良性特徵」寫成回歸測試。
3. 合併後，下一次排程（最多 6 小時）或手動觸發 `Signature Factory` 即發布修正。
4. 緊急情況（大範圍誤判）：維護者可手動執行 `workflow_dispatch`，並同步更新 `cloud-worker` 的 `KILLSWITCH_WHITELIST`。

> 0-byte 空檔案的 SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` 在 `s8guard-core`（`hash_db::EMPTY_FILE_SHA256`）與聚合器（`AGGREGATOR_EMPTY_FILE_SHA256_HEX`）雙重硬編碼為永不惡意，**任何 PR 都不得移除這兩處保護**。

## CI 與供應鏈安全

修改 `.github/workflows/` 時請遵守：

- 頂層維持 `permissions: contents: read`；只有真正需要寫入的 Job（發布）才個別提升權限。
- **嚴禁**在 `run:` 腳本中直接插值 `${{ github.event.* }}`、`${{ github.head_ref }}`、`${{ inputs.* }}` 等可被外部影響的值；一律透過 `env:` 傳入，並在腳本內以正規表示式驗證格式。
- 只使用第一方 `actions/*` 並固定主版本（由 Dependabot 更新）；新增第三方 Action 必須在 PR 中說明理由，並固定到完整 commit SHA。
- `actions/checkout` 一律加上 `persist-credentials: false`。
- 簽章私鑰只存在於 `S8GUARD_SIGNING_KEY_HEX` Secret；Fork 與缺少 Secret 的執行只會產生**不發布**的臨時金鑰乾跑結果。`*.sec` 已列入 `.gitignore`，任何情況下都不得提交私鑰。

## 回報資安漏洞

請**不要**為資安漏洞開立公開 Issue。請使用 GitHub 的 **Private vulnerability reporting**（Security → Report a vulnerability），維護者會以私下管道回覆並協調修補與揭露時程。

## 授權

提交貢獻即表示您同意以 [Mozilla Public License 2.0](LICENSE) 授權您的貢獻內容。
