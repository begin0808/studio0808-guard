# FC-01：Rust 開發環境建置、Cargo Workspace 骨架、`s8guard-types` 與 `s8guard-pal` 抽象契約

- **🎯 建議指派模型**：`Gemini 4 Neon`
- **前置依賴**：無（第一張基礎卡片）
- **📋 啟動提示詞**：
  > `請先閱讀 AGENTS.md 與 ARCHITECTURE.md，接著嚴格依照 docs/cards/FC-01-workspace-and-contracts.md 完成環境檢查建置、Cargo Workspace 初始化、s8guard-types 與 s8guard-pal 實作及單元測試，全數通過後回報。`

---

## 1. 任務目標與範圍

1. **本機 Rust 編譯環境檢查與安裝（Step 0）**：
   - 先檢查本機是否已安裝 `cargo` / `rustc`（包含檢查 `$env:USERPROFILE\.cargo\bin`）以及 Windows MSVC C++ 連結器（`link.exe` / Visual Studio Build Tools）或 GNU 工具鏈。
   - 若尚未安裝 Rust：使用 `winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements`（或官方 `rustup-init.exe -y`）安裝穩定版 Rust。
   - 若缺少 MSVC Build Tools 導致 `link.exe` 找不到：優先透過 `winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"` 安裝，或若環境受限則設定適當 Windows toolchain 確保 `cargo test` 在 Windows 原生編譯執行順暢（注意後續 `windows` crate 與 Tauri v2 強烈建議使用 `stable-x86_64-pc-windows-msvc`）。
2. **建立 Git 儲存庫與 `.gitignore`**：
   - 若尚未 `git init`，初始化 Git 並建立標準 Rust + Node + Tauri `.gitignore`（忽略 `/target`, `node_modules/`, `*.s8db`, 測試暫存檔等）。
3. **建立 Cargo Workspace 根目錄與 8 個子 Crate 骨架**：
   - `Cargo.toml`（Workspace root，統一管理 `[workspace.package]` 版本 `0.1.0`、`license = "MPL-2.0"`、`edition = "2021"` 與 `[workspace.dependencies]`）。
   - 建立 `ARCHITECTURE.md` 第 1 節定義的 8 個 Crate 目錄：
     - **完整實作**：`crates/s8guard-types`、`crates/s8guard-pal`
     - **最小可編譯 Stub 骨架**（含 `#![forbid(unsafe_code)]`，唯獨 `s8guard-pal-win` 除外）：`crates/s8guard-pal-win`、`crates/s8guard-core`、`crates/s8guard-updater`、`crates/s8guard-cloud`、`crates/s8guard-daemon`、`crates/s8guard-cli`。

---

## 2. 詳細規格要求

### A. `crates/s8guard-types`（完整實作）
- 頂部宣告 `#![forbid(unsafe_code)]` 與 `// SPDX-License-Identifier: MPL-2.0`。
- 實作 `ARCHITECTURE.md` 第 3 節與第 7 節所需之全部共用結構，並支援 `Serialize` / `Deserialize`：
  - `S8Error`（使用 `thiserror::Error`，涵蓋 `Io`, `ReparsePointBlocked`, `FileTooLarge`, `ArchiveBombDetected`, `SignatureInvalid`, `RollbackDetected`, `OfflineModeBlocked`, `Database`, `Engine`, `Platform`, `Ipc` 等明確錯誤變體）。
  - `ThreatSeverity`, `DetectionSource`, `ScanVerdict`, `FileScanReport`（含路徑、檔案大小、SHA-256 選填、掃描耗時 ms、`ScanVerdict`）。
  - `AppConfig`（實作合理的 `Default`，例如 `offline_mode: false`, `max_file_size_mb: 256`, `max_archive_depth: 5`, `max_archive_extract_mb: 512`, `heuristic_sensitivity: 2`）與設定驗證函式 `AppConfig::validate(&self) -> Result<(), S8Error>`。
  - `QuarantineEntry`（隔離紀錄 ID `Uuid`、原始路徑、SHA-256、威脅名稱、隔離時間 UTC、原始大小）。
  - `IpcRequest`, `IpcResponse`, `IpcEvent`（前後端與 CLI 通訊完整 JSON 契約，含單行 NDJSON 編解碼輔助函式與最大 `1 MB` 訊息長度檢查防 DoS）。

### B. `crates/s8guard-pal`（完整實作抽象契約 + 安全測試用 Mock/Fallback）
- 頂部宣告 `#![forbid(unsafe_code)]` 與 `// SPDX-License-Identifier: MPL-2.0`。
- 定義 `SignatureTrust` 與 `PlatformSecurity` Trait（完整對齊 `ARCHITECTURE.md` 第 4 節）。
- 額外提供 `StdTestPlatform`（純標準庫實作，使用 `std::fs::symlink_metadata` 檢查 `file_type().is_symlink()`，供跨模組單元測試在無須呼叫真實 Win32 特權 API 時注入測試，且同樣遵守拒絕 Symlink 紅線）。

---

## 3. 資安紅線重點提醒

- 每個 `.rs` 檔第 1 行必須有 `// SPDX-License-Identifier: MPL-2.0`。
- 非測試程式碼禁止 `.unwrap()` / `.expect()`。
- `IpcRequest` / `IpcResponse` 反序列化前必須先檢查輸入字串位元組長度 `<= 1_048_576`（1 MB），超過立即回傳 `S8Error::Ipc("payload exceeds 1MB limit")`。

---

## 4. 驗收標準與單元測試（Acceptance Criteria）

1. `s8guard-types` 單元測試涵蓋：
   - `AppConfig::default()` 驗證通過，非法參數（如 `max_file_size_mb == 0` 或 `heuristic_sensitivity > 3`）正確回傳錯誤。
   - `ScanVerdict`、`IpcRequest`、`IpcEvent` JSON 序列化與反序列化往返一致（Round-trip test）。
   - 超過 `1 MB` 的超長 IPC 字串反序列化被安全攔截。
2. `s8guard-pal` 單元測試涵蓋：
   - `StdTestPlatform` 正常檔案唯讀開啟、安全提取刪除與安全還原流程測試。
3. 整個 Workspace 執行以下指令零錯誤、零警告通過：
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
