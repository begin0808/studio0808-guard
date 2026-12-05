# Studio0808 Guard (`s8guard`) — System Architecture & Interface Contracts

本文件定義 **Studio0808 Guard** 的全域系統架構、目錄結構、Rust Trait 介面契約、病毒碼二進位封裝格式以及前後端 IPC 協定。所有功能卡片（`FC-01` ～ `FC-12`）均以此契約為唯一真理來源（Single Source of Truth）。

---

## 1. 專案目錄與 Cargo Workspace 結構

```text
Studio0808_Guard/
├── AGENTS.md                   # 自動載入資安憲法與紅線規範
├── ARCHITECTURE.md             # 跨模組架構與介面契約（本檔）
├── LICENSE                     # MPL-2.0 開源授權條款
├── Cargo.toml                  # Rust Workspace 根設定 (edition = "2021" 或 "2024", resolver = "2")
├── crates/
│   ├── s8guard-types/          # 共用資料模型、設定結構、錯誤列舉、IPC 請求/事件型別 (#![forbid(unsafe_code)])
│   ├── s8guard-pal/            # 跨平台系統抽象層 Trait 定義 (#![forbid(unsafe_code)])
│   ├── s8guard-pal-win/        # Windows 10/11 實作：Authenticode、防 Symlink 控制碼、ACL Pipe、熱區/ETW/誘餌護盾
│   ├── s8guard-core/           # 掃描管線：Bloom+SQLite 雜湊庫、YARA-X、PE 啟發式、安全解壓縮、ChaCha20 隔離區 (#![forbid(unsafe_code)])
│   ├── s8guard-updater/        # Ed25519 驗簽、防降級檢查、病毒碼熱切換與版本更新器 (#![forbid(unsafe_code)])
│   ├── s8guard-cloud/          # 雲端 SHA-256 信譽查詢客戶端（含 LRU 快取與 offline_mode 短路保護）(#![forbid(unsafe_code)])
│   ├── s8guard-daemon/         # 常駐守護服務（支援前景開發模式與 Windows Service 模式）
│   └── s8guard-cli/            # 命令列掃描器與病毒庫金鑰產生／簽章打包工具
├── ui/                         # Tauri v2 桌面戰情室（React + TypeScript + Tailwind CSS + src-tauri）
├── cloud-worker/               # Phase 2：Cloudflare Workers 雜湊信譽與緊急白名單（Kill-Switch）API
└── docs/
    └── cards/                  # FC-01 ～ FC-12 獨立功能卡片
```

---

## 2. 依賴流向（單向無環圖 DAG）

嚴禁循環依賴，各 Crate 依賴階層由下往上依序為：

1. **L0 基礎契約層**：`s8guard-types`（僅依賴 `serde`、`thiserror`、`chrono`、`uuid`、`zeroize`）
2. **L1 平台抽象層**：
   - `s8guard-pal`（依賴 `s8guard-types`；包含 `MockPlatform` 或 `StdFallbackPlatform` 供跨平台單元測試）
   - `s8guard-pal-win`（依賴 `s8guard-pal`、`s8guard-types`、`windows` crate，僅在 `cfg(windows)` 啟用真實 Win32 實作）
3. **L2 業務引擎層**：
   - `s8guard-cloud`（依賴 `s8guard-types`、`reqwest` with `rustls-tls`）
   - `s8guard-core`（依賴 `s8guard-types`、`s8guard-pal`、`s8guard-cloud`、`yara-x`、`rusqlite`、`goblin`、`chacha20poly1305`、`sha2`、`zip`）
   - `s8guard-updater`（依賴 `s8guard-types`、`s8guard-pal`、`ed25519-dalek`、`sha2`、`zstd`）
4. **L3 執行體與介面層**：
   - `s8guard-daemon`（組裝 `s8guard-core`、`s8guard-pal-win`、`s8guard-updater`、`s8guard-cloud`）
   - `s8guard-cli`（直接呼叫 `s8guard-core` / `s8guard-updater` 或透過 IPC 與 `s8guard-daemon` 通訊）
   - `ui/src-tauri`（僅依賴 `s8guard-types` 與輕量 IPC 客戶端，維持標準使用者權限，不載入肥大掃描引擎）

---

## 3. 核心共用型別契約（`s8guard-types`）

```rust
// SPDX-License-Identifier: MPL-2.0

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionSource {
    HashExact,                  // 命中已知惡意 SHA-256
    YaraRule { rule_name: String }, // 命中 YARA-X 規則
    Heuristic { score: u8, reasons: Vec<String> }, // PE/腳本靜態啟發式高分
    CloudReputation,            // 命中雲端惡意信譽庫
    CanaryRansomwareTrap,       // Phase 2: 觸發勒索軟體誘餌檔竄改
    BehavioralEtw,              // Phase 2: 觸發異常程序行為
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanVerdict {
    Clean,
    WhitelistedTrustedSigner { signer: String },
    WhitelistedCloudKillSwitch,
    Malicious {
        threat_name: String,
        severity: ThreatSeverity,
        source: DetectionSource,
    },
    Suspicious {
        threat_name: String,
        score: u8,
        reasons: Vec<String>,
    },
    SkippedTooLarge { size_bytes: u64 },
    SkippedLocked,
    SkippedReparsePoint,
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub offline_mode: bool,                 // B1 關鍵開關：true 時硬性阻斷所有雲端與自動下載請求
    pub max_file_size_mb: u64,              // 預設 256 MB
    pub max_archive_depth: u8,              // 預設 5 層
    pub max_archive_extract_mb: u64,        // 預設 512 MB
    pub heuristic_sensitivity: u8,          // 1 (保守零誤報) ~ 3 (積極)
    pub auto_quarantine_critical: bool,     // 預設 false（掃描完成提示或依護盾策略隔離）
    pub realtime_hot_folders_enabled: bool, // Phase 2 熱區監控
    pub canary_shield_enabled: bool,        // Phase 2 勒索誘餌護盾
    pub cloud_endpoint_url: String,         // 雲端信譽查詢 URL
    pub update_manifest_url: String,        // 病毒碼與版本更新清單 URL
}
```

---

## 4. 跨平台抽象層契約（`s8guard-pal`）

所有作業系統專屬行為必須透過以下 Trait 存取，確保 `s8guard-core` 100% 跨平台且可單獨進行單元測試：

```rust
// SPDX-License-Identifier: MPL-2.0

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureTrust {
    TrustedOsVendor { subject: String },      // Microsoft / Apple 系統內建簽章
    TrustedThirdParty { subject: String },    // 通過作業系統根憑證鏈驗證之有效數位簽章
    Unsigned,
    InvalidOrRevoked { reason: String },      // 簽章損毀、被竄改或憑證已撤銷（高度可疑加權！）
}

pub trait PlatformSecurity: Send + Sync {
    /// 檢查路徑是否為符號連結、目錄聯結或掛載點（NTFS Reparse Point / Unix Symlink）
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error>;

    /// 安全開啟唯讀掃描檔案（不跟隨末端 Symlink，並設定適當共用讀取旗標避免鎖死使用者檔案）
    fn open_safe_readonly(&self, path: &Path) -> Result<std::fs::File, S8Error>;

    /// 驗證執行檔數位簽章（Windows 使用 WinVerifyTrust；未來 macOS 使用 Security.framework）
    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error>;

    /// 安全原子隔離提取：拒絕任何包含 Reparse Point 的路徑，讀取內容後安全移除原檔
    fn safe_extract_and_delete(&self, target_path: &Path) -> Result<Vec<u8>, S8Error>;

    /// 安全原子還原：確認目標父目錄非 Reparse Point 且目標不存在時寫回檔案
    fn safe_restore_file(&self, dest_path: &Path, plaintext_bytes: &[u8]) -> Result<(), S8Error>;

    /// 緊急凍結可疑程序（Phase 2 勒索誘餌觸發時呼叫 NtSuspendProcess）
    fn suspend_process(&self, pid: u32) -> Result<(), S8Error>;

    /// 終止惡意程序
    fn terminate_process(&self, pid: u32) -> Result<(), S8Error>;
}
```

---

## 5. 掃描管線四階段快速漏斗（Scan Funnel in `s8guard-core`）

為了達到商業級防毒「極速且低誤報」標準，單一檔案掃描必須嚴格依序通過以下漏斗（命中前段即刻短路返回）：

1. **Stage 0 — 邊界與安全快篩**：
   - 呼叫 `pal.is_reparse_or_symlink(path)` → 若為真直接回傳 `SkippedReparsePoint`（防 Symlink 迴圈與提權陷阱）。
   - 檢查檔案大小 `== 0`（`Clean`）或 `> max_file_size_mb`（`SkippedTooLarge`）。
2. **Stage 1 — 簽章信任與緊急白名單快篩**：
   - 計算串流 `SHA-256`（一次讀取串流同時供後續步驟複用雜湊）。
   - 檢查是否命中「雲端緊急白名單（Kill-Switch Whitelist DB）」→ `WhitelistedCloudKillSwitch`。
   - 若為可執行格式（PE `.exe`/`.dll`/`.sys`/`.msi`），呼叫 `pal.verify_code_signature(path)`：
     - 若為 `TrustedOsVendor`（如 Microsoft Windows 簽章），直接短路回傳 `WhitelistedTrustedSigner`（掃描 `System32` 速度提升 10 倍且零誤報！）。
3. **Stage 2 — 雙層雜湊秒判（Bloom Filter + SQLite）**：
   - 先查記憶體內 **Bloom Filter**（O(1) 奈秒級排除 99.9% 乾淨檔，零磁碟查詢！）。
   - 若 Bloom Filter 陽性，再查本地 SQLite `malicious_hashes` 表確認精確 SHA-256 與威脅名稱 → 命中即回傳 `Malicious(HashExact)`。
4. **Stage 3 — 深層內容分析（壓縮包安全解包 + YARA-X + PE 啟發式 + 選配雲端查詢）**：
   - 若為支援之壓縮包（如 `.zip`），進入受限記憶體/暫存解包器（套用深度、總量與壓縮比防炸彈限制）遞迴掃描內部項目。
   - 執行 **YARA-X** 已編譯規則集比對 → 命中即回傳 `Malicious(YaraRule)`。
   - 若為 PE 檔且未具合法第三方簽章，執行 **PE 靜態啟發式評分**（區段高熵值 > 7.2 疑似加殼、RWX 可寫可執行區段、偽造無效簽章 `InvalidOrRevoked`、高危注入 API 組合如 `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`）。
   - 若為未知可疑 PE 檔且 `offline_mode == false`，查詢 `s8guard-cloud` SHA-256 信譽 API。

---

## 6. 病毒碼封裝與自動更新密碼學規格（`s8guard-updater`）

1. **更新清單（`manifest.json`）與簽章（`manifest.json.sig`）**：
   - `manifest.json` 包含：`db_version`（單調遞增整數，如 `2026120401`）、`published_at`（UTC RFC3339）、`bundle_sha256`、`bundle_url`、`min_app_version`、`latest_app_version`、`app_download_url`、`killswitch_whitelist_hashes`。
   - `manifest.json.sig` 為對 `manifest.json` 原始位元組計算之 **64-byte Ed25519 簽章**（Hex 或 Base64 編碼）。
2. **病毒碼資料包（`s8db-v{version}.bundle.zst`）**：
   - 經 Zstandard (`zstd`) 壓縮之歸檔，內含：
     - `hashes.txt` 或二進位排序 SHA-256 記錄（`sha256_hex|threat_name|severity`）
     - `rules.yar`（合併驗證通過之 YARA-X 規則原始碼）
     - `killswitch_allow.txt`（緊急防誤報白名單 SHA-256）
3. **原子熱載入（Zero-Downtime Hot Reload）**：
   - 下載至暫存檔 → 驗算 `SHA-256` 與簽章通過之 `manifest.json` 一致 → 檢查 `new_version > current_version` → 解壓並預編譯 YARA-X `Rules` 與重建 Bloom Filter + SQLite 新庫檔 → 透過 `ArcSwap`（或 `RwLock<Arc<EngineSnapshot>>`）進行記憶體內**毫秒級原子指標切換**，正在進行中的掃描任務不受中斷、無須重啟服務！

---

## 7. 前後端本地安全 IPC 協定（`s8guard-daemon` <-> `ui` / `cli`）

- **傳輸通道**：
  - Windows：Named Pipe `\\.\pipe\s8guard-ipc-v1`（由 `s8guard-pal-win` 設定 DACL，僅允許 `SYSTEM`、`Administrators` 與本機登入互動式使用者 `Authenticated Users` / 當前 Session 讀寫，拒絕網路匿名存取 `NETWORK`）。
  - 非 Windows 開發回退：Unix Domain Socket `/tmp/s8guard-ipc-v1.sock`（權限 `0600`）。
- **訊息格式**：以換行符號分隔之長度受限 JSON 訊息（NDJSON，單則訊息上限 `1 MB` 防記憶體耗盡攻擊），包含：
  - **Requests (`IpcRequest`)**：`GetStatus`、`StartScan { paths, scan_type }`、`CancelScan { job_id }`、`ListQuarantine`、`QuarantineFile { path, threat_name }`、`RestoreQuarantine { id }`、`DeleteQuarantine { id }`、`CheckAndApplyUpdates`、`GetConfig`、`UpdateConfig { config }`。
  - **Responses & Push Events (`IpcEvent`)**：`ScanProgress { job_id, scanned_files, threats_found, current_path }`、`ThreatDetected { ... }`、`ScanCompleted { summary }`、`ShieldAlert { shield_type, path, pid, action_taken }`、`UpdateStatus { ... }`。
