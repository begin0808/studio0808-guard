// SPDX-License-Identifier: MPL-2.0
// Thin typed wrappers around the Tauri commands exposed by ui/src-tauri.
// All daemon traffic goes Rust bridge -> local Named Pipe; the webview never
// touches the network or filesystem directly.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppConfig,
  AppUpdateDownloadOutcome,
  AppUpdateOutcome,
  ClipboardInspectionResult,
  ConnectionState,
  DaemonStatus,
  FileAuthenticityReport,
  FrozenDispositionOutcome,
  FrozenProcessInfo,
  HostsAuditSummary,
  IpcEvent,
  LaunchInfo,
  LaunchOutcome,
  MemoryScanSummary,
  NetworkAuditSummary,
  PostureFixOutcome,
  ProcessAuditSummary,
  QuarantineEntry,
  QuarantinePruneOutcome,
  SafeCleanupSummary,
  ScanSummary,
  ScanType,
  SecurityPostureReport,
  StartupAuditItem,
  UiError,
  UpdateOutcome,
  UsbRescueSummary,
} from "./types";

export const EVENT_DAEMON = "s8guard://daemon-event";
export const EVENT_CONNECTION = "s8guard://connection";
export const EVENT_TRAY_ACTION = "s8guard://tray-action";
export const EVENT_SCAN_REQUEST = "s8guard://scan-request";

/** Normalises anything thrown by `invoke` into a structured UiError. */
export function toUiError(err: unknown): UiError {
  if (err && typeof err === "object" && "kind" in err && "message" in err) {
    const e = err as { kind: unknown; message: unknown };
    return { kind: String(e.kind) as UiError["kind"], message: String(e.message) };
  }
  if (typeof err === "string") return { kind: "Protocol", message: err };
  if (err instanceof Error) return { kind: "Protocol", message: err.message };
  return { kind: "Protocol", message: "unknown error" };
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw toUiError(err);
  }
}

export const api = {
  connectionState: () => call<ConnectionState>("connection_state"),
  getStatus: () => call<DaemonStatus>("get_status"),
  getConfig: () => call<AppConfig>("get_config"),
  updateConfig: (config: AppConfig) => call<AppConfig>("update_config", { config }),
  startScan: (scanType: ScanType, paths: string[] = []) =>
    call<string>("start_scan", { scanType, paths }),
  cancelScan: (jobId: string) => call<boolean>("cancel_scan", { jobId }),
  listQuarantine: () => call<QuarantineEntry[]>("list_quarantine"),
  quarantineFile: (path: string, threatName: string) =>
    call<QuarantineEntry>("quarantine_file", { path, threatName }),
  restoreQuarantine: (id: string) => call<string>("restore_quarantine", { id }),
  restoreAndExcludeQuarantine: (id: string) => call<string>("restore_and_exclude_quarantine", { id }),
  deleteQuarantine: (id: string) => call<void>("delete_quarantine", { id }),
  checkAndApplyUpdates: () => call<UpdateOutcome>("check_and_apply_updates"),
  applyOfflineUpdate: (bundleDir: string) =>
    call<UpdateOutcome>("apply_offline_update", { bundleDir }),
  checkAppUpdate: () => call<AppUpdateOutcome>("check_app_update"),
  downloadAndLaunchAppUpdate: (version: string) =>
    call<AppUpdateDownloadOutcome>("download_and_launch_app_update", { version }),
  scanProcessMemory: () => call<MemoryScanSummary>("scan_process_memory"),
  pauseRealtime: (minutes: number) => call<void>("pause_realtime", { minutes }),
  resumeRealtime: () => call<void>("resume_realtime"),
  openVirusTotalHash: (sha256: string) => call<void>("open_virustotal_hash", { sha256 }),
  listFrozenProcesses: () => call<FrozenProcessInfo[]>("list_frozen_processes"),
  resumeFrozenProcess: (pid: number) =>
    call<FrozenDispositionOutcome>("resume_frozen_process", { pid }),
  terminateFrozenProcess: (pid: number, quarantineImage = true) =>
    call<FrozenDispositionOutcome>("terminate_frozen_process", { pid, quarantineImage }),
  auditStartupItems: () => call<StartupAuditItem[]>("audit_startup_items"),
  auditNetworkConnections: () => call<NetworkAuditSummary>("audit_network_connections"),
  auditSecurityPosture: () => call<SecurityPostureReport>("audit_security_posture"),
  auditProcessMasquerading: () => call<ProcessAuditSummary>("audit_process_masquerading"),
  auditHostsAndDns: () => call<HostsAuditSummary>("audit_hosts_and_dns"),
  resetHostsFile: () => call<string>("reset_hosts_file"),
  listRemovableDrives: () => call<string[]>("list_removable_drives"),
  rescueUsbDrive: (driveRoot: string) => call<UsbRescueSummary>("rescue_usb_drive", { driveRoot }),
  applyPostureFix: (checkId: string) => call<PostureFixOutcome>("apply_posture_fix", { checkId }),
  inspectClipboard: () => call<ClipboardInspectionResult>("inspect_clipboard"),
  clearClipboard: () => call<void>("clear_clipboard"),
  inspectFileAuthenticity: (path: string) =>
    call<FileAuthenticityReport>("inspect_file_authenticity", { path }),
  scanSafeCleanup: () => call<SafeCleanupSummary>("scan_safe_cleanup"),
  runSafeCleanup: () => call<SafeCleanupSummary>("run_safe_cleanup"),
  listScanHistory: (limit = 100) => call<ScanSummary[]>("list_scan_history", { limit }),
  clearScanHistory: () => call<void>("clear_scan_history"),
  pruneQuarantine: () => call<QuarantinePruneOutcome>("prune_quarantine"),
  saveTextExport: (path: string, content: string) =>
    call<void>("save_text_export", { path, content }),
  readConfigBackup: (path: string) => call<AppConfig>("read_config_backup", { path }),
  openReleaseUrl: (url: string) => call<void>("open_release_url", { url }),
  takePendingScan: () => call<string | null>("take_pending_scan"),
  daemonLaunchInfo: () => call<LaunchInfo>("daemon_launch_info"),
  launchDaemon: () => call<LaunchOutcome>("launch_daemon"),
};

export function onDaemonEvent(cb: (ev: IpcEvent) => void): Promise<UnlistenFn> {
  return listen<IpcEvent>(EVENT_DAEMON, (e) => cb(e.payload));
}

export function onConnection(cb: (s: ConnectionState) => void): Promise<UnlistenFn> {
  return listen<ConnectionState>(EVENT_CONNECTION, (e) => cb(e.payload));
}

export function onTrayAction(cb: (action: string) => void): Promise<UnlistenFn> {
  return listen<string>(EVENT_TRAY_ACTION, (e) => cb(e.payload));
}

export function onScanRequest(cb: (path: string) => void): Promise<UnlistenFn> {
  return listen<string>(EVENT_SCAN_REQUEST, (e) => cb(e.payload));
}

export function onDragEnter(cb: () => void): Promise<UnlistenFn> {
  return listen("tauri://drag-enter", () => cb());
}

export function onDragLeave(cb: () => void): Promise<UnlistenFn> {
  return listen("tauri://drag-leave", () => cb());
}

export function onDragDrop(cb: (paths: string[]) => void): Promise<UnlistenFn> {
  return listen<{ paths?: string[] }>("tauri://drag-drop", (e) => {
    const paths = Array.isArray(e.payload?.paths) ? e.payload.paths.filter((p): p is string => typeof p === "string" && p.length > 0) : [];
    cb(paths);
  });
}

/** `true` when running inside the Tauri webview (vs. a plain browser preview). */
export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}
