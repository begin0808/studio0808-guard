// SPDX-License-Identifier: MPL-2.0
// Single shared store for both UI personas. Scan jobs, threats, config and the
// daemon connection live here — above the persona shells — so switching
// between Simple Light and Cyber Dark never interrupts or loses a running scan.

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import {
  api,
  isTauri,
  onConnection,
  onDaemonEvent,
  onDragDrop,
  onDragEnter,
  onDragLeave,
  onScanRequest,
  onTrayAction,
  toUiError,
} from "../lib/ipc";
import { translate, type DictKey, type Lang } from "../lib/i18n";
import { formatBytes, localizeDaemonMessage, localizeShieldAlert, safeDisplay, threatName, verdictClass } from "../lib/format";
import { buildSecurityReportCsv, buildSecurityReportHtml, buildSecurityReportJson } from "../lib/reports";
import type {
  AppConfig,
  AppUpdateOutcome,
  ClipboardInspectionResult,
  DaemonStatus,
  FileAuthenticityReport,
  FileScanReport,
  FrozenProcessInfo,
  HostsAuditSummary,
  IpcEvent,
  LaunchInfo,
  MemoryScanSummary,
  NetworkAuditSummary,
  ProcessAuditSummary,
  QuarantineEntry,
  SafeCleanupSummary,
  ScanSummary,
  ScanType,
  SecurityPostureReport,
  StartupAuditItem,
  UiError,
  UsbRescueSummary,
} from "../lib/types";
import { KEYS, isArray, isNumber, loadJson, loadString, save } from "./storage";

export type Persona = "light" | "dark";
export type ThreatStatus = "pending" | "quarantined" | "ignored" | "auto";
export type ToastTone = "success" | "error" | "info" | "warn";

export interface ScanJob {
  jobId: string;
  scanType: ScanType;
  startedAt: number;
  scannedFiles: number;
  threatsFound: number;
  currentPath: string;
  lastEventAt: number;
  cancelling: boolean;
  /** files/s samples, one per second (most recent last, max 60). */
  rateHistory: number[];
  lastSampleFiles: number;
}

export interface ThreatItem {
  key: string;
  jobId: string | null;
  report: FileScanReport;
  detectedAt: number;
  status: ThreatStatus;
  busy?: boolean;
}

export interface UpdateLogEntry {
  at: number;
  message: string;
  tone: "ok" | "error" | "progress" | "info";
}

export interface EventLogEntry {
  id: number;
  at: number;
  kind: string;
  text: string;
  tone: "ok" | "warn" | "danger" | "info";
}

export interface Toast {
  id: number;
  tone: ToastTone;
  text: string;
}

interface GuardState {
  persona: Persona;
  lang: Lang;
  tauri: boolean;
  connected: boolean;
  endpoint: string;
  status: DaemonStatus | null;
  config: AppConfig | null;
  quarantine: QuarantineEntry[];
  jobs: ScanJob[];
  threats: ThreatItem[];
  history: ScanSummary[];
  updateLog: UpdateLogEntry[];
  eventLog: EventLogEntry[];
  lastUpdateCheck: number | null;
  updating: boolean;
  importing: boolean;
  appUpdate: AppUpdateOutcome | null;
  checkingAppUpdate: boolean;
  downloadingAppUpdate: boolean;
  frozenProcesses: FrozenProcessInfo[];
  startupItems: StartupAuditItem[] | null;
  auditingStartup: boolean;
  memoryScan: MemoryScanSummary | null;
  scanningMemory: boolean;
  networkAudit: NetworkAuditSummary | null;
  auditingNetwork: boolean;
  postureReport: SecurityPostureReport | null;
  auditingPosture: boolean;
  processAudit: ProcessAuditSummary | null;
  auditingProcesses: boolean;
  hostsAudit: HostsAuditSummary | null;
  auditingHosts: boolean;
  resettingHosts: boolean;
  removableDrives: string[];
  loadingDrives: boolean;
  usbRescueResult: UsbRescueSummary | null;
  rescuingUsb: boolean;
  fixingPostureId: string | null;
  clipboardResult: ClipboardInspectionResult | null;
  inspectingClipboard: boolean;
  fileAuthReport: FileAuthenticityReport | null;
  inspectingFileAuth: boolean;
  safeCleanup: SafeCleanupSummary | null;
  scanningCleanup: boolean;
  runningCleanup: boolean;
  draggingFiles: boolean;
  launching: boolean;
  launchInfo: LaunchInfo | null;
  toasts: Toast[];
}

interface GuardActions {
  t: (key: DictKey, vars?: Record<string, string | number>) => string;
  setPersona: (p: Persona) => void;
  togglePersona: () => void;
  toggleLang: () => void;
  startScan: (type: ScanType, paths?: string[]) => Promise<void>;
  pickCustomScan: (mode: "folders" | "files") => Promise<void>;
  cancelScan: (jobId: string) => Promise<void>;
  refreshAll: () => Promise<void>;
  refreshQuarantine: () => Promise<void>;
  saveConfig: (cfg: AppConfig) => Promise<boolean>;
  patchConfig: (patch: Partial<AppConfig>) => Promise<boolean>;
  quarantineThreat: (key: string) => Promise<void>;
  quarantineAllPending: () => Promise<void>;
  ignoreThreat: (key: string) => void;
  clearResolvedThreats: () => void;
  restoreEntry: (id: string) => Promise<boolean>;
  restoreAndExcludeEntry: (id: string) => Promise<boolean>;
  deleteEntry: (id: string) => Promise<boolean>;
  addExclusionPaths: (mode: "folders" | "files") => Promise<void>;
  removeExclusionPath: (path: string) => Promise<void>;
  addCustomCanaryFolders: () => Promise<void>;
  removeCustomCanaryPath: (path: string) => Promise<void>;
  checkUpdates: () => Promise<void>;
  importOfflineBundle: () => Promise<void>;
  checkAppUpdate: (silent?: boolean) => Promise<void>;
  downloadAndInstallAppUpdate: (version: string) => Promise<void>;
  runMemoryScan: () => Promise<void>;
  runNetworkAudit: () => Promise<void>;
  runPostureAudit: () => Promise<void>;
  runProcessAudit: () => Promise<void>;
  runHostsAudit: () => Promise<void>;
  resetHostsFile: () => Promise<void>;
  refreshRemovableDrives: () => Promise<void>;
  rescueUsbDrive: (driveRoot: string) => Promise<void>;
  applyPostureFix: (checkId: string) => Promise<void>;
  inspectClipboardNow: () => Promise<void>;
  clearClipboardNow: () => Promise<void>;
  pickAndInspectFileAuthenticity: () => Promise<void>;
  scanSafeCleanupNow: () => Promise<void>;
  runSafeCleanupNow: () => Promise<void>;
  pauseRealtime: (minutes: number) => Promise<void>;
  resumeRealtime: () => Promise<void>;
  openVirusTotal: (sha256: string) => Promise<void>;
  refreshFrozenProcesses: () => Promise<void>;
  resumeFrozenProcess: (pid: number) => Promise<boolean>;
  terminateFrozenProcess: (pid: number, quarantineImage?: boolean) => Promise<boolean>;
  runStartupAudit: () => Promise<void>;
  quarantineDirectFile: (path: string, threat: string) => Promise<boolean>;
  clearScanHistory: () => Promise<void>;
  pruneQuarantineNow: () => Promise<void>;
  exportSecurityReport: (fmt: "html" | "csv" | "json") => Promise<void>;
  exportConfigBackup: () => Promise<void>;
  importConfigBackup: () => Promise<void>;
  openReleaseUrl: (url: string) => Promise<void>;
  launchDaemon: () => Promise<void>;
  toast: (tone: ToastTone, text: string) => void;
  dismissToast: (id: number) => void;
  copyText: (text: string) => Promise<boolean>;
}

export type Guard = GuardState & GuardActions & {
  activeJob: ScanJob | null;
  pendingThreats: ThreatItem[];
  scanTypeLabel: (t: ScanType) => string;
};

const GuardCtx = createContext<Guard | null>(null);

const MAX_HISTORY = 20;
const MAX_THREATS = 200;
const MAX_UPDATE_LOG = 30;
const MAX_EVENT_LOG = 200;
const STATUS_POLL_MS = 3000;

function isSummary(v: unknown): v is ScanSummary {
  return !!v && typeof v === "object" && "job_id" in v && "scanned_files" in v;
}
function isThreat(v: unknown): v is ThreatItem {
  return (
    !!v &&
    typeof v === "object" &&
    "key" in v &&
    "report" in v &&
    "status" in v &&
    typeof (v as ThreatItem).report?.path === "string"
  );
}
function isLogEntry(v: unknown): v is UpdateLogEntry {
  return !!v && typeof v === "object" && "at" in v && "message" in v;
}

function threatKey(jobId: string | null, r: FileScanReport): string {
  return `${jobId ?? "-"}|${r.sha256 ?? "-"}|${r.path}`;
}

export function GuardProvider({ children }: { children: ReactNode }) {
  const tauri = isTauri();
  const [persona, setPersonaState] = useState<Persona>("light");
  const [lang, setLang] = useState<Lang>(() => loadString(KEYS.lang, ["zh-TW", "en"] as const, "zh-TW"));
  const [connected, setConnected] = useState(false);
  const [endpoint, setEndpoint] = useState("");
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [quarantine, setQuarantine] = useState<QuarantineEntry[]>([]);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [threats, setThreats] = useState<ThreatItem[]>(() =>
    loadJson(KEYS.threats, (v): v is ThreatItem[] => isArray(v) && v.every(isThreat), [] as ThreatItem[]).map(
      (th) => ({ ...th, busy: false }),
    ),
  );
  const [history, setHistory] = useState<ScanSummary[]>(() =>
    loadJson(KEYS.history, (v): v is ScanSummary[] => isArray(v) && v.every(isSummary), [] as ScanSummary[]),
  );
  const [updateLog, setUpdateLog] = useState<UpdateLogEntry[]>(() =>
    loadJson(KEYS.updateLog, (v): v is UpdateLogEntry[] => isArray(v) && v.every(isLogEntry), [] as UpdateLogEntry[]),
  );
  const [lastUpdateCheck, setLastUpdateCheck] = useState<number | null>(() =>
    loadJson(KEYS.lastCheck, isNumber, 0) || null,
  );
  const [eventLog, setEventLog] = useState<EventLogEntry[]>([]);
  const [updating, setUpdating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [appUpdate, setAppUpdate] = useState<AppUpdateOutcome | null>(null);
  const [checkingAppUpdate, setCheckingAppUpdate] = useState(false);
  const [downloadingAppUpdate, setDownloadingAppUpdate] = useState(false);
  const [frozenProcesses, setFrozenProcesses] = useState<FrozenProcessInfo[]>([]);
  const [startupItems, setStartupItems] = useState<StartupAuditItem[] | null>(null);
  const [auditingStartup, setAuditingStartup] = useState(false);
  const [memoryScan, setMemoryScan] = useState<MemoryScanSummary | null>(null);
  const [scanningMemory, setScanningMemory] = useState(false);
  const [networkAudit, setNetworkAudit] = useState<NetworkAuditSummary | null>(null);
  const [auditingNetwork, setAuditingNetwork] = useState(false);
  const [postureReport, setPostureReport] = useState<SecurityPostureReport | null>(null);
  const [auditingPosture, setAuditingPosture] = useState(false);
  const [processAudit, setProcessAudit] = useState<ProcessAuditSummary | null>(null);
  const [auditingProcesses, setAuditingProcesses] = useState(false);
  const [hostsAudit, setHostsAudit] = useState<HostsAuditSummary | null>(null);
  const [auditingHosts, setAuditingHosts] = useState(false);
  const [resettingHosts, setResettingHosts] = useState(false);
  const [removableDrives, setRemovableDrives] = useState<string[]>([]);
  const [loadingDrives, setLoadingDrives] = useState(false);
  const [usbRescueResult, setUsbRescueResult] = useState<UsbRescueSummary | null>(null);
  const [rescuingUsb, setRescuingUsb] = useState(false);
  const [fixingPostureId, setFixingPostureId] = useState<string | null>(null);
  const [clipboardResult, setClipboardResult] = useState<ClipboardInspectionResult | null>(null);
  const [inspectingClipboard, setInspectingClipboard] = useState(false);
  const [fileAuthReport, setFileAuthReport] = useState<FileAuthenticityReport | null>(null);
  const [inspectingFileAuth, setInspectingFileAuth] = useState(false);
  const [safeCleanup, setSafeCleanup] = useState<SafeCleanupSummary | null>(null);
  const [scanningCleanup, setScanningCleanup] = useState(false);
  const [runningCleanup, setRunningCleanup] = useState(false);
  const [draggingFiles, setDraggingFiles] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [launchInfo, setLaunchInfo] = useState<LaunchInfo | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);

  const langRef = useRef(lang);
  langRef.current = lang;
  const jobTypes = useRef(new Map<string, ScanType>());
  const lastRequestedType = useRef<ScanType>("Quick");
  const seq = useRef(1);

  const t = useCallback(
    (key: DictKey, vars?: Record<string, string | number>) => translate(lang, key, vars),
    [lang],
  );
  const tNow = (key: DictKey, vars?: Record<string, string | number>) => translate(langRef.current, key, vars);

  const scanTypeLabel = useCallback(
    (st: ScanType) => t(st === "Quick" ? "scanTypeQuick" : st === "Full" ? "scanTypeFull" : "scanTypeCustom"),
    [t],
  );

  // ---- persistence -------------------------------------------------------
  useEffect(() => save(KEYS.persona, persona), [persona]);
  useEffect(() => {
    save(KEYS.lang, lang);
    document.documentElement.lang = lang === "zh-TW" ? "zh-Hant-TW" : "en";
  }, [lang]);
  useEffect(() => save(KEYS.history, history.slice(0, MAX_HISTORY)), [history]);
  useEffect(
    () => save(KEYS.threats, threats.slice(0, MAX_THREATS).map(({ busy: _b, ...rest }) => rest)),
    [threats],
  );
  useEffect(() => save(KEYS.updateLog, updateLog.slice(0, MAX_UPDATE_LOG)), [updateLog]);
  useEffect(() => {
    if (lastUpdateCheck) save(KEYS.lastCheck, lastUpdateCheck);
  }, [lastUpdateCheck]);

  // ---- toasts --------------------------------------------------------------
  const dismissToast = useCallback((id: number) => setToasts((ts) => ts.filter((x) => x.id !== id)), []);
  const toast = useCallback(
    (tone: ToastTone, text: string) => {
      const id = seq.current++;
      setToasts((ts) => [...ts.slice(-4), { id, tone, text }]);
      window.setTimeout(() => dismissToast(id), tone === "error" ? 8000 : 4500);
    },
    [dismissToast],
  );
  const toastError = useCallback(
    (err: unknown) => {
      const e: UiError = toUiError(err);
      toast("error", e.kind === "DaemonUnavailable" ? tNow("statusDisconnected") : e.message);
    },
    [toast],
  );

  const pushEvent = useCallback((kind: string, text: string, tone: EventLogEntry["tone"]) => {
    const id = seq.current++;
    setEventLog((log) => [{ id, at: Date.now(), kind, text, tone }, ...log].slice(0, MAX_EVENT_LOG));
  }, []);

  const pushUpdateLog = useCallback((message: string, tone: UpdateLogEntry["tone"]) => {
    setUpdateLog((log) => {
      // Avoid immediate duplicate lines when daemon push event & RPC result carry the same message.
      if (log.length > 0 && log[0]!.message === message && Date.now() - log[0]!.at < 3000) {
        return log;
      }
      return [{ at: Date.now(), message, tone }, ...log].slice(0, MAX_UPDATE_LOG);
    });
  }, []);

  // ---- data refresh --------------------------------------------------------
  const refreshStatus = useCallback(async () => {
    try {
      const s = await api.getStatus();
      setStatus(s);
      setConnected(true);
    } catch (err) {
      if (toUiError(err).kind === "DaemonUnavailable") {
        setConnected(false);
        setStatus(null);
      }
    }
  }, []);

  const refreshConfig = useCallback(async () => {
    try {
      setConfig(await api.getConfig());
    } catch {
      /* surfaced through connection state */
    }
  }, []);

  const markAutoQuarantined = useCallback((entries: QuarantineEntry[]) => {
    setThreats((list) =>
      list.map((th) => {
        if (th.status !== "pending") return th;
        const hit = entries.some(
          (e) => e.original_path === th.report.path && (!th.report.sha256 || e.sha256 === th.report.sha256),
        );
        return hit ? { ...th, status: "auto" as ThreatStatus } : th;
      }),
    );
  }, []);

  const refreshQuarantine = useCallback(async () => {
    try {
      const entries = await api.listQuarantine();
      setQuarantine(entries);
      markAutoQuarantined(entries);
    } catch {
      /* ignore */
    }
  }, [markAutoQuarantined]);

  const refreshFrozenProcesses = useCallback(async () => {
    try {
      setFrozenProcesses(await api.listFrozenProcesses());
    } catch {
      /* ignore */
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      const remote = await api.listScanHistory(100);
      if (remote.length > 0) {
        setHistory((local) => {
          const byId = new Map<string, ScanSummary>();
          for (const item of remote) byId.set(item.job_id, item);
          for (const item of local) {
            if (!byId.has(item.job_id)) byId.set(item.job_id, item);
          }
          return Array.from(byId.values())
            .sort((a, b) => Date.parse(b.completed_at) - Date.parse(a.completed_at))
            .slice(0, 100);
        });
      }
    } catch {
      /* ignore */
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await refreshStatus();
    await Promise.all([refreshConfig(), refreshQuarantine(), refreshFrozenProcesses(), refreshHistory()]);
  }, [refreshStatus, refreshConfig, refreshQuarantine, refreshFrozenProcesses, refreshHistory]);

  // ---- daemon push events ----------------------------------------------------
  const handleEvent = useCallback(
    (ev: IpcEvent) => {
      const now = Date.now();
      if ("ScanProgress" in ev) {
        const p = ev.ScanProgress;
        setJobs((js) => {
          const idx = js.findIndex((j) => j.jobId === p.job_id);
          if (idx === -1) {
            const scanType = jobTypes.current.get(p.job_id) ?? lastRequestedType.current;
            return [
              ...js,
              {
                jobId: p.job_id,
                scanType,
                startedAt: now,
                scannedFiles: p.scanned_files,
                threatsFound: p.threats_found,
                currentPath: p.current_path,
                lastEventAt: now,
                cancelling: false,
                rateHistory: [],
                lastSampleFiles: 0,
              },
            ];
          }
          const next = js.slice();
          const cur = next[idx]!;
          next[idx] = {
            ...cur,
            scannedFiles: Math.max(cur.scannedFiles, p.scanned_files),
            threatsFound: Math.max(cur.threatsFound, p.threats_found),
            currentPath: p.current_path,
            lastEventAt: now,
          };
          return next;
        });
      } else if ("ThreatDetected" in ev) {
        const { job_id, report } = ev.ThreatDetected;
        const key = threatKey(job_id, report);
        setThreats((list) =>
          list.some((x) => x.key === key)
            ? list
            : [{ key, jobId: job_id, report, detectedAt: now, status: "pending" as ThreatStatus }, ...list].slice(
                0,
                MAX_THREATS,
              ),
        );
        const cls = verdictClass(report.verdict);
        pushEvent(
          "ThreatDetected",
          `${threatName(report.verdict)} ← ${safeDisplay(report.path)}`,
          cls === "malicious" ? "danger" : "warn",
        );
      } else if ("ScanCompleted" in ev) {
        const s = ev.ScanCompleted.summary;
        setJobs((js) => js.filter((j) => j.jobId !== s.job_id));
        setHistory((h) => [s, ...h.filter((x) => x.job_id !== s.job_id)].slice(0, MAX_HISTORY));
        jobTypes.current.delete(s.job_id);
        const label = translate(
          langRef.current,
          s.scan_type === "Quick" ? "scanTypeQuick" : s.scan_type === "Full" ? "scanTypeFull" : "scanTypeCustom",
        );
        if (s.cancelled) {
          toast("info", tNow("scanCancelledToast"));
        } else {
          toast(
            s.threats_found + s.suspicious_found > 0 ? "warn" : "success",
            tNow("scanCompleted", { type: label, n: s.scanned_files, t: s.threats_found + s.suspicious_found }),
          );
        }
        pushEvent(
          "ScanCompleted",
          langRef.current === "zh-TW"
            ? `${label} · 已掃描 ${s.scanned_files.toLocaleString()} 個檔案 · ${s.threats_found} 個威脅 · ${s.duration_ms} 毫秒${s.cancelled ? " · 已中止" : ""}`
            : `${label} · ${s.scanned_files} files · ${s.threats_found} threats · ${s.duration_ms} ms${s.cancelled ? " · cancelled" : ""}`,
          s.threats_found > 0 ? "danger" : "ok",
        );
        void refreshQuarantine();
        void refreshStatus();
      } else if ("UpdateStatus" in ev) {
        const u = ev.UpdateStatus;
        const localized = localizeDaemonMessage(u.message, langRef.current);
        pushUpdateLog(localized, u.in_progress ? "progress" : /failed|失敗/i.test(localized) ? "error" : "ok");
        pushEvent("UpdateStatus", localized, /failed|失敗/i.test(localized) ? "warn" : "info");
        if (!u.in_progress) void refreshStatus();
      } else if ("ShieldAlert" in ev) {
        const a = ev.ShieldAlert;
        const localized = localizeShieldAlert(a.shield_type, a.path, a.action_taken, langRef.current);
        pushEvent("ShieldAlert", localized.text, localized.tone);
        toast(
          localized.tone === "ok"
            ? "success"
            : localized.tone === "info"
              ? "info"
              : localized.tone === "danger"
                ? "error"
                : "warn",
          localized.text,
        );
        void refreshFrozenProcesses();
      }
    },
    [pushEvent, pushUpdateLog, refreshFrozenProcesses, refreshQuarantine, refreshStatus, toast],
  );

  // Subscribe once to bridge events.
  useEffect(() => {
    if (!tauri) return;
    const unsubs: Array<Promise<() => void>> = [
      onDaemonEvent(handleEvent),
      onConnection((s) => {
        setEndpoint(s.endpoint);
        setConnected(s.connected);
        pushEvent(
          "Connection",
          localizeDaemonMessage(s.connected ? "connected" : "disconnected", langRef.current),
          s.connected ? "ok" : "warn",
        );
        if (s.connected) void refreshAll();
        else setStatus(null);
      }),
    ];
    void api
      .connectionState()
      .then((s) => {
        setEndpoint(s.endpoint);
        setConnected(s.connected);
      })
      .catch(() => undefined);
    void refreshAll();
    void api
      .daemonLaunchInfo()
      .then(setLaunchInfo)
      .catch(() => undefined);
    return () => {
      unsubs.forEach((p) => void p.then((un) => un()).catch(() => undefined));
    };
  }, []);

  // Poll status while connected.
  useEffect(() => {
    if (!tauri || !connected) return;
    const id = window.setInterval(() => void refreshStatus(), STATUS_POLL_MS);
    return () => window.clearInterval(id);
  }, [tauri, connected, refreshStatus]);

  // 1 Hz telemetry ticker: throughput samples + elapsed time re-render.
  const [, setTick] = useState(0);
  useEffect(() => {
    if (jobs.length === 0) return;
    const id = window.setInterval(() => {
      setJobs((js) =>
        js.map((j) => ({
          ...j,
          rateHistory: [...j.rateHistory, Math.max(0, j.scannedFiles - j.lastSampleFiles)].slice(-60),
          lastSampleFiles: j.scannedFiles,
        })),
      );
      setTick((x) => x + 1);
    }, 1000);
    return () => window.clearInterval(id);
  }, [jobs.length]);

  // ---- actions ---------------------------------------------------------------
  const setPersona = useCallback((p: Persona) => setPersonaState(p), []);
  const togglePersona = useCallback(() => setPersonaState((p) => (p === "light" ? "dark" : "light")), []);
  const toggleLang = useCallback(() => setLang((l) => (l === "zh-TW" ? "en" : "zh-TW")), []);

  const startScan = useCallback(
    async (type: ScanType, paths: string[] = []) => {
      lastRequestedType.current = type;
      try {
        const jobId = await api.startScan(type, paths);
        jobTypes.current.set(jobId, type);
        setJobs((js) =>
          js.some((j) => j.jobId === jobId)
            ? js.map((j) => (j.jobId === jobId ? { ...j, scanType: type } : j))
            : [
                ...js,
                {
                  jobId,
                  scanType: type,
                  startedAt: Date.now(),
                  scannedFiles: 0,
                  threatsFound: 0,
                  currentPath: "",
                  lastEventAt: Date.now(),
                  cancelling: false,
                  rateHistory: [],
                  lastSampleFiles: 0,
                },
              ],
        );
        toast("info", tNow("scanStarted", { type: scanTypeLabel(type) }));
        pushEvent("ScanStarted", `${scanTypeLabel(type)}（${jobId.slice(0, 8)}）`, "info");
      } catch (err) {
        toastError(err);
      }
    },
    [toast, toastError, pushEvent, scanTypeLabel],
  );

  const pickCustomScan = useCallback(
    async (mode: "folders" | "files") => {
      try {
        const picked = await openDialog({
          directory: mode === "folders",
          multiple: true,
          title: tNow("scanCustom"),
        });
        if (!picked) return;
        const paths = Array.isArray(picked) ? picked : [picked];
        if (paths.length > 0) await startScan("Custom", paths);
      } catch (err) {
        toastError(err);
      }
    },
    [startScan, toastError],
  );

  const cancelScan = useCallback(
    async (jobId: string) => {
      setJobs((js) => js.map((j) => (j.jobId === jobId ? { ...j, cancelling: true } : j)));
      try {
        await api.cancelScan(jobId);
      } catch (err) {
        setJobs((js) => js.map((j) => (j.jobId === jobId ? { ...j, cancelling: false } : j)));
        toastError(err);
      }
    },
    [toastError],
  );

  const saveConfig = useCallback(
    async (cfg: AppConfig) => {
      try {
        const saved = await api.updateConfig(cfg);
        setConfig(saved);
        toast("success", tNow("configSaved"));
        void refreshStatus();
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [toast, toastError, refreshStatus],
  );

  const configRef = useRef(config);
  configRef.current = config;
  const patchConfig = useCallback(
    async (patch: Partial<AppConfig>) => {
      const base = configRef.current;
      if (!base) {
        toast("error", tNow("statusDisconnected"));
        return false;
      }
      return saveConfig({ ...base, ...patch });
    },
    [saveConfig, toast],
  );

  const setThreatBusy = (key: string, busy: boolean) =>
    setThreats((list) => list.map((x) => (x.key === key ? { ...x, busy } : x)));

  const threatsRef = useRef(threats);
  threatsRef.current = threats;

  const quarantineOne = useCallback(async (th: ThreatItem): Promise<boolean> => {
    setThreatBusy(th.key, true);
    try {
      const entry = await api.quarantineFile(th.report.path, threatName(th.report.verdict));
      setThreats((list) => list.map((x) => (x.key === th.key ? { ...x, busy: false, status: "quarantined" } : x)));
      setQuarantine((q) => [entry, ...q.filter((e) => e.id !== entry.id)]);
      return true;
    } catch (err) {
      setThreatBusy(th.key, false);
      toastError(err);
      return false;
    }
  }, [toastError]);

  const quarantineThreat = useCallback(
    async (key: string) => {
      const th = threatsRef.current.find((x) => x.key === key);
      if (!th || th.status !== "pending") return;
      if (await quarantineOne(th)) {
        toast("success", tNow("quarantinedToast", { name: threatName(th.report.verdict) }));
      }
    },
    [quarantineOne, toast],
  );

  const quarantineAllPending = useCallback(async () => {
    const pending = threatsRef.current.filter((x) => x.status === "pending");
    let ok = 0;
    for (const th of pending) {
      if (await quarantineOne(th)) ok += 1;
    }
    if (ok > 0) toast("success", tNow("quarantinedToast", { name: `${ok} / ${pending.length}` }));
    void refreshQuarantine();
  }, [quarantineOne, toast, refreshQuarantine]);

  const ignoreThreat = useCallback((key: string) => {
    setThreats((list) => list.map((x) => (x.key === key ? { ...x, status: "ignored" } : x)));
  }, []);

  const clearResolvedThreats = useCallback(() => {
    setThreats((list) => list.filter((x) => x.status === "pending"));
  }, []);

  const restoreEntry = useCallback(
    async (id: string) => {
      try {
        const restored = await api.restoreQuarantine(id);
        setQuarantine((q) => q.filter((e) => e.id !== id));
        toast("success", tNow("restoredToast", { path: safeDisplay(restored) }));
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [toast, toastError],
  );

  const restoreAndExcludeEntry = useCallback(
    async (id: string) => {
      try {
        const restored = await api.restoreAndExcludeQuarantine(id);
        setQuarantine((q) => q.filter((e) => e.id !== id));
        toast("success", tNow("restoredExcludedToast", { path: safeDisplay(restored) }));
        void refreshConfig();
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [toast, toastError, refreshConfig],
  );

  const addExclusionPaths = useCallback(
    async (mode: "folders" | "files") => {
      const base = configRef.current;
      if (!base) {
        toast("error", tNow("statusDisconnected"));
        return;
      }
      const existing = base.excluded_paths ?? [];
      if (existing.length >= 64) {
        toast("warn", tNow("exclusionsLimit"));
        return;
      }
      try {
        const picked = await openDialog({
          directory: mode === "folders",
          multiple: true,
          title: mode === "folders" ? tNow("exclusionsAddFolder") : tNow("exclusionsAddFile"),
        });
        if (!picked) return;
        const raw = Array.isArray(picked) ? picked : [picked];
        const next = [...existing];
        let added = 0;
        for (const p of raw) {
          const trimmed = p.trim();
          if (!trimmed) continue;
          if (next.some((cur) => cur.toLowerCase() === trimmed.toLowerCase())) continue;
          if (next.length >= 64) break;
          next.push(trimmed);
          added += 1;
        }
        if (added === 0) {
          toast("info", tNow("exclusionsDuplicate"));
          return;
        }
        await patchConfig({ excluded_paths: next });
      } catch (err) {
        toastError(err);
      }
    },
    [patchConfig, toast, toastError],
  );

  const removeExclusionPath = useCallback(
    async (target: string) => {
      const base = configRef.current;
      if (!base) return;
      const next = (base.excluded_paths ?? []).filter((p) => p !== target);
      await patchConfig({ excluded_paths: next });
    },
    [patchConfig],
  );

  const addCustomCanaryFolders = useCallback(async () => {
    const base = configRef.current;
    if (!base) {
      toast("error", tNow("statusDisconnected"));
      return;
    }
    const existing = base.custom_canary_paths ?? [];
    if (existing.length >= 32) {
      toast("warn", tNow("canaryFoldersLimit"));
      return;
    }
    try {
      const picked = await openDialog({
        directory: true,
        multiple: true,
        title: tNow("canaryFoldersAdd"),
      });
      const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
      if (paths.length === 0) return;
      const lowerSet = new Set(existing.map((p) => p.toLowerCase()));
      const next = [...existing];
      let added = 0;
      for (const p of paths) {
        if (next.length >= 32) break;
        if (!lowerSet.has(p.toLowerCase())) {
          lowerSet.add(p.toLowerCase());
          next.push(p);
          added += 1;
        }
      }
      if (added === 0) {
        toast("info", tNow("canaryFoldersDuplicate"));
        return;
      }
      await patchConfig({ custom_canary_paths: next });
    } catch (err) {
      toastError(err);
    }
  }, [patchConfig, toast, toastError]);

  const removeCustomCanaryPath = useCallback(
    async (target: string) => {
      const base = configRef.current;
      if (!base) return;
      const next = (base.custom_canary_paths ?? []).filter((p) => p !== target);
      await patchConfig({ custom_canary_paths: next });
    },
    [patchConfig],
  );

  const deleteEntry = useCallback(
    async (id: string) => {
      const entry = quarantine.find((e) => e.id === id);
      try {
        await api.deleteQuarantine(id);
        setQuarantine((q) => q.filter((e) => e.id !== id));
        toast("success", tNow("deletedToast", { name: entry ? entry.threat_name : id }));
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [quarantine, toast, toastError],
  );

  const checkUpdates = useCallback(async () => {
    if (updating) return;
    setUpdating(true);
    try {
      const r = await api.checkAndApplyUpdates();
      setLastUpdateCheck(Date.now());
      const msg = r.updated
        ? tNow("updateOk", { ver: r.currentDbVersion })
        : tNow("updateNone", { ver: r.currentDbVersion });
      const detail = localizeDaemonMessage(r.message, langRef.current);
      pushUpdateLog(detail || msg, "ok");
      toast("success", msg);
      void refreshStatus();
    } catch (err) {
      const e = toUiError(err);
      const localized = localizeDaemonMessage(e.message, langRef.current);
      pushUpdateLog(localized, "error");
      toast("error", e.kind === "DaemonUnavailable" ? tNow("statusDisconnected") : localized);
    } finally {
      setUpdating(false);
    }
  }, [updating, pushUpdateLog, toast, refreshStatus]);

  const importOfflineBundle = useCallback(async () => {
    if (importing) return;
    let dir: string | null = null;
    try {
      const picked = await openDialog({ directory: true, multiple: false, title: tNow("pickBundle") });
      dir = Array.isArray(picked) ? (picked[0] ?? null) : picked;
    } catch (err) {
      toastError(err);
      return;
    }
    if (!dir) return;
    setImporting(true);
    pushUpdateLog(`${tNow("importing")} ${safeDisplay(dir)}`, "progress");
    try {
      const r = await api.applyOfflineUpdate(dir);
      setLastUpdateCheck(Date.now());
      const msg = r.updated
        ? tNow("updateOk", { ver: r.currentDbVersion })
        : tNow("updateNone", { ver: r.currentDbVersion });
      const detail = localizeDaemonMessage(r.message, langRef.current);
      pushUpdateLog(detail || msg, "ok");
      toast("success", msg);
      void refreshStatus();
    } catch (err) {
      const e = toUiError(err);
      const localized = localizeDaemonMessage(e.message, langRef.current);
      pushUpdateLog(localized, "error");
      toast("error", e.kind === "DaemonUnavailable" ? tNow("statusDisconnected") : localized);
    } finally {
      setImporting(false);
    }
  }, [importing, pushUpdateLog, toast, toastError, refreshStatus]);

  const checkAppUpdate = useCallback(
    async (silent = false) => {
      if (checkingAppUpdate) return;
      if (configRef.current?.offline_mode) {
        if (!silent) toast("info", tNow("onlineDisabledOffline"));
        return;
      }
      setCheckingAppUpdate(true);
      try {
        const info = await api.checkAppUpdate();
        setAppUpdate(info);
        if (info.updateAvailable) {
          toast("info", tNow("appUpdateAvailable", { latest: info.latestVersion, current: info.currentVersion }));
        } else if (!silent) {
          toast("success", tNow("appUpdateUpToDate", { ver: info.currentVersion }));
        }
      } catch (err) {
        if (!silent) toastError(err);
      } finally {
        setCheckingAppUpdate(false);
      }
    },
    [checkingAppUpdate, toast, toastError],
  );

  const downloadAndInstallAppUpdate = useCallback(
    async (version: string) => {
      if (downloadingAppUpdate) return;
      if (configRef.current?.offline_mode) {
        toast("info", tNow("onlineDisabledOffline"));
        return;
      }
      setDownloadingAppUpdate(true);
      try {
        const res = await api.downloadAndLaunchAppUpdate(version);
        toast("success", tNow("appUpdateLaunchedToast", { ver: res.version }));
      } catch (err) {
        toastError(err);
      } finally {
        setDownloadingAppUpdate(false);
      }
    },
    [downloadingAppUpdate, toast, toastError],
  );

  const runMemoryScan = useCallback(async () => {
    if (scanningMemory) return;
    setScanningMemory(true);
    try {
      const summary = await api.scanProcessMemory();
      setMemoryScan(summary);
      toast(
        summary.findings.length > 0 ? "warn" : "success",
        summary.findings.length > 0
          ? tNow("memoryScanHits", { n: summary.findings.length })
          : tNow("memoryScanClean"),
      );
    } catch (err) {
      toastError(err);
    } finally {
      setScanningMemory(false);
    }
  }, [scanningMemory, toast, toastError]);

  const runNetworkAudit = useCallback(async () => {
    if (auditingNetwork) return;
    setAuditingNetwork(true);
    try {
      const summary = await api.auditNetworkConnections();
      setNetworkAudit(summary);
    } catch (err) {
      toastError(err);
    } finally {
      setAuditingNetwork(false);
    }
  }, [auditingNetwork, toastError]);

  const runPostureAudit = useCallback(async () => {
    if (auditingPosture) return;
    setAuditingPosture(true);
    try {
      const report = await api.auditSecurityPosture();
      setPostureReport(report);
    } catch (err) {
      toastError(err);
    } finally {
      setAuditingPosture(false);
    }
  }, [auditingPosture, toastError]);

  const runProcessAudit = useCallback(async () => {
    if (auditingProcesses) return;
    setAuditingProcesses(true);
    try {
      const summary = await api.auditProcessMasquerading();
      setProcessAudit(summary);
      if (summary.flagged_count > 0) {
        toast("warn", tNow("procAuditFoundToast", { n: summary.flagged_count }));
      }
    } catch (err) {
      toastError(err);
    } finally {
      setAuditingProcesses(false);
    }
  }, [auditingProcesses, toast, toastError]);

  const runHostsAudit = useCallback(async () => {
    if (auditingHosts) return;
    setAuditingHosts(true);
    try {
      const summary = await api.auditHostsAndDns();
      setHostsAudit(summary);
      const totalRisk = summary.flagged_count + summary.suspicious_dns_servers.length;
      if (totalRisk > 0) {
        toast("warn", tNow("hostsAuditFoundToast", { n: totalRisk }));
      }
    } catch (err) {
      toastError(err);
    } finally {
      setAuditingHosts(false);
    }
  }, [auditingHosts, toast, toastError]);

  const resetHostsFile = useCallback(async () => {
    if (resettingHosts) return;
    setResettingHosts(true);
    try {
      const backupPath = await api.resetHostsFile();
      toast("success", tNow("hostsResetToast", { path: backupPath }));
      const refreshed = await api.auditHostsAndDns();
      setHostsAudit(refreshed);
    } catch (err) {
      toastError(err);
    } finally {
      setResettingHosts(false);
    }
  }, [resettingHosts, toast, toastError]);

  const refreshRemovableDrives = useCallback(async () => {
    if (loadingDrives) return;
    setLoadingDrives(true);
    try {
      const drives = await api.listRemovableDrives();
      setRemovableDrives(drives);
    } catch (err) {
      toastError(err);
    } finally {
      setLoadingDrives(false);
    }
  }, [loadingDrives, toastError]);

  const rescueUsbDrive = useCallback(
    async (driveRoot: string) => {
      if (rescuingUsb) return;
      setRescuingUsb(true);
      try {
        const summary = await api.rescueUsbDrive(driveRoot);
        setUsbRescueResult(summary);
        toast(
          "success",
          tNow("usbRescueDoneToast", {
            drive: summary.drive_root,
            folders: summary.unhidden_folders,
            files: summary.unhidden_files,
            lures: summary.quarantined_lures,
          }),
        );
        if (summary.quarantined_lures > 0) void refreshQuarantine();
      } catch (err) {
        toastError(err);
      } finally {
        setRescuingUsb(false);
      }
    },
    [rescuingUsb, refreshQuarantine, toast, toastError],
  );

  const applyPostureFix = useCallback(
    async (checkId: string) => {
      if (fixingPostureId) return;
      setFixingPostureId(checkId);
      try {
        const outcome = await api.applyPostureFix(checkId);
        toast("success", langRef.current === "zh-TW" ? outcome.messageZh : outcome.messageEn);
        const refreshed = await api.auditSecurityPosture();
        setPostureReport(refreshed);
      } catch (err) {
        toastError(err);
      } finally {
        setFixingPostureId(null);
      }
    },
    [fixingPostureId, toast, toastError],
  );

  const inspectClipboardNow = useCallback(async () => {
    if (inspectingClipboard) return;
    setInspectingClipboard(true);
    try {
      const res = await api.inspectClipboard();
      setClipboardResult(res);
      if (res.threat_detected) {
        toast("warn", langRef.current === "zh-TW" ? (res.reason_zh ?? tNow("clipboardThreatToast")) : (res.reason_en ?? tNow("clipboardThreatToast")));
      } else {
        toast("success", tNow("clipboardCleanToast"));
      }
    } catch (err) {
      toastError(err);
    } finally {
      setInspectingClipboard(false);
    }
  }, [inspectingClipboard, toast, toastError]);

  const clearClipboardNow = useCallback(async () => {
    try {
      await api.clearClipboard();
      setClipboardResult({
        threat_detected: false,
        threat_type: null,
        risk_level: "safe",
        reason_zh: null,
        reason_en: null,
        snippet_preview: null,
      });
      toast("success", tNow("clipboardClearedToast"));
    } catch (err) {
      toastError(err);
    }
  }, [toast, toastError]);

  const pickAndInspectFileAuthenticity = useCallback(async () => {
    if (inspectingFileAuth) return;
    let filePath: string | null = null;
    try {
      const picked = await openDialog({
        directory: false,
        multiple: false,
        title: tNow("fileAuthPickTitle"),
      });
      filePath = Array.isArray(picked) ? (picked[0] ?? null) : picked;
    } catch (err) {
      toastError(err);
      return;
    }
    if (!filePath) return;
    setInspectingFileAuth(true);
    try {
      const report = await api.inspectFileAuthenticity(filePath);
      setFileAuthReport(report);
    } catch (err) {
      toastError(err);
    } finally {
      setInspectingFileAuth(false);
    }
  }, [inspectingFileAuth, toastError]);

  const scanSafeCleanupNow = useCallback(async () => {
    if (scanningCleanup || runningCleanup) return;
    setScanningCleanup(true);
    try {
      const summary = await api.scanSafeCleanup();
      setSafeCleanup(summary);
    } catch (err) {
      toastError(err);
    } finally {
      setScanningCleanup(false);
    }
  }, [scanningCleanup, runningCleanup, toastError]);

  const runSafeCleanupNow = useCallback(async () => {
    if (runningCleanup || scanningCleanup) return;
    setRunningCleanup(true);
    try {
      const summary = await api.runSafeCleanup();
      setSafeCleanup(summary);
      toast(
        "success",
        tNow("cleanupDoneToast", {
          files: summary.total_files.toLocaleString(),
          size: formatBytes(summary.total_bytes),
        }),
      );
    } catch (err) {
      toastError(err);
    } finally {
      setRunningCleanup(false);
    }
  }, [runningCleanup, scanningCleanup, toast, toastError]);

  const pauseRealtime = useCallback(
    async (minutes: number) => {
      try {
        await api.pauseRealtime(minutes);
        toast("info", tNow("realtimePausedToast", { m: minutes }));
        await refreshStatus();
      } catch (err) {
        toastError(err);
      }
    },
    [refreshStatus, toast, toastError],
  );

  const resumeRealtime = useCallback(async () => {
    try {
      await api.resumeRealtime();
      toast("success", tNow("realtimeResumedToast"));
      await refreshStatus();
    } catch (err) {
      toastError(err);
    }
  }, [refreshStatus, toast, toastError]);

  const openVirusTotal = useCallback(
    async (sha256: string) => {
      try {
        await api.openVirusTotalHash(sha256);
      } catch (err) {
        toastError(err);
      }
    },
    [toastError],
  );

  const resumeFrozenProcess = useCallback(
    async (pid: number) => {
      try {
        await api.resumeFrozenProcess(pid);
        setFrozenProcesses((list) => list.filter((p) => p.pid !== pid));
        toast("info", tNow("frozenResumedToast", { pid }));
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [toast, toastError],
  );

  const terminateFrozenProcess = useCallback(
    async (pid: number, quarantineImage = true) => {
      try {
        const res = await api.terminateFrozenProcess(pid, quarantineImage);
        setFrozenProcesses((list) => list.filter((p) => p.pid !== pid));
        toast(
          "success",
          res.quarantined
            ? tNow("frozenTerminatedQuarantinedToast", { pid })
            : tNow("frozenTerminatedToast", { pid }),
        );
        if (res.quarantined) void refreshQuarantine();
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [toast, toastError, refreshQuarantine],
  );

  const runStartupAudit = useCallback(async () => {
    if (auditingStartup) return;
    setAuditingStartup(true);
    try {
      const items = await api.auditStartupItems();
      setStartupItems(items);
    } catch (err) {
      toastError(err);
    } finally {
      setAuditingStartup(false);
    }
  }, [auditingStartup, toastError]);

  const quarantineDirectFile = useCallback(
    async (path: string, threat: string) => {
      try {
        const entry = await api.quarantineFile(path, threat);
        setQuarantine((q) => [entry, ...q.filter((e) => e.id !== entry.id)]);
        toast("success", tNow("quarantinedToast", { name: threat }));
        return true;
      } catch (err) {
        toastError(err);
        return false;
      }
    },
    [toast, toastError],
  );

  const clearScanHistory = useCallback(async () => {
    try {
      await api.clearScanHistory();
      setHistory([]);
      save(KEYS.history, []);
      toast("info", tNow("historyClearedToast"));
    } catch (err) {
      toastError(err);
    }
  }, [toast, toastError]);

  const pruneQuarantineNow = useCallback(async () => {
    try {
      const res = await api.pruneQuarantine();
      if (res.removedCount > 0) {
        toast("success", tNow("vaultPrunedToast", { n: res.removedCount, size: formatBytes(res.reclaimedBytes) }));
        await refreshQuarantine();
      } else {
        toast("info", tNow("vaultPrunedNone"));
      }
    } catch (err) {
      toastError(err);
    }
  }, [refreshQuarantine, toast, toastError]);

  const statusRef = useRef(status);
  statusRef.current = status;
  const historyRef = useRef(history);
  historyRef.current = history;
  const quarantineRef = useRef(quarantine);
  quarantineRef.current = quarantine;
  const startupItemsRef = useRef(startupItems);
  startupItemsRef.current = startupItems;

  const exportSecurityReport = useCallback(
    async (fmt: "html" | "csv" | "json") => {
      try {
        const stamp = new Date().toISOString().slice(0, 10);
        const target = await saveDialog({
          defaultPath: `Studio0808-Guard-Report-${stamp}.${fmt}`,
          filters: [{ name: fmt.toUpperCase(), extensions: [fmt] }],
        });
        if (!target) return;
        const payload = {
          generatedAt: new Date().toISOString(),
          appVersion: statusRef.current?.version ?? "1.10.0",
          lang: langRef.current,
          status: statusRef.current,
          history: historyRef.current,
          threats: threatsRef.current,
          quarantine: quarantineRef.current,
          startupItems: startupItemsRef.current,
        };
        const content =
          fmt === "html"
            ? buildSecurityReportHtml(payload)
            : fmt === "csv"
              ? buildSecurityReportCsv(payload.history, payload.lang)
              : buildSecurityReportJson(payload);
        await api.saveTextExport(target, content);
        toast("success", tNow("exportSuccessToast", { path: safeDisplay(target) }));
      } catch (err) {
        toastError(err);
      }
    },
    [toast, toastError],
  );

  const exportConfigBackup = useCallback(async () => {
    const base = configRef.current;
    if (!base) {
      toast("error", tNow("statusDisconnected"));
      return;
    }
    try {
      const stamp = new Date().toISOString().slice(0, 10);
      const target = await saveDialog({
        defaultPath: `Studio0808-Guard-Config-${stamp}.json`,
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (!target) return;
      await api.saveTextExport(target, JSON.stringify(base, null, 2));
      toast("success", tNow("configExportedToast", { path: safeDisplay(target) }));
    } catch (err) {
      toastError(err);
    }
  }, [toast, toastError]);

  const importConfigBackup = useCallback(async () => {
    try {
      const picked = await openDialog({
        directory: false,
        multiple: false,
        filters: [{ name: "JSON", extensions: ["json"] }],
        title: tNow("configImport"),
      });
      const file = Array.isArray(picked) ? (picked[0] ?? null) : picked;
      if (!file) return;
      const parsed = await api.readConfigBackup(file);
      const ok = await saveConfig(parsed);
      if (ok) toast("success", tNow("configImportedToast"));
    } catch (err) {
      toastError(err);
    }
  }, [saveConfig, toast, toastError]);

  const openReleaseUrl = useCallback(
    async (url: string) => {
      try {
        await api.openReleaseUrl(url);
      } catch (err) {
        toastError(err);
      }
    },
    [toastError],
  );

  const launchDaemon = useCallback(async () => {
    if (launching) return;
    setLaunching(true);
    try {
      const r = await api.launchDaemon();
      toast("success", tNow("daemonStarted", { pid: r.pid }));
      await refreshAll();
    } catch (err) {
      toastError(err);
      void api
        .daemonLaunchInfo()
        .then(setLaunchInfo)
        .catch(() => undefined);
    } finally {
      setLaunching(false);
    }
  }, [launching, toast, toastError, refreshAll]);

  const copyText = useCallback(async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }, []);

  // Tray quick actions + Windows Explorer right-click scan requests + drag-and-drop.
  const startScanRef = useRef(startScan);
  startScanRef.current = startScan;
  const checkUpdatesRef = useRef(checkUpdates);
  checkUpdatesRef.current = checkUpdates;
  const checkAppUpdateRef = useRef(checkAppUpdate);
  checkAppUpdateRef.current = checkAppUpdate;
  const pauseRealtimeRef = useRef(pauseRealtime);
  pauseRealtimeRef.current = pauseRealtime;
  const resumeRealtimeRef = useRef(resumeRealtime);
  resumeRealtimeRef.current = resumeRealtime;
  const patchConfigRef = useRef(patchConfig);
  patchConfigRef.current = patchConfig;
  const appUpdateCheckedRef = useRef(false);

  useEffect(() => {
    if (!tauri) return;
    const unTray = onTrayAction((action) => {
      if (action === "quick-scan") void startScanRef.current("Quick");
      else if (action === "check-update") void checkUpdatesRef.current();
      else if (action === "pause-15m") void pauseRealtimeRef.current(15);
      else if (action === "pause-60m") void pauseRealtimeRef.current(60);
      else if (action === "resume-realtime") void resumeRealtimeRef.current();
      else if (action === "toggle-dnd") {
        const current = configRef.current?.dnd_fullscreen_enabled ?? true;
        const next = !current;
        void patchConfigRef.current({ dnd_fullscreen_enabled: next }).then((ok) => {
          if (ok) {
            toast(
              "info",
              tNow("dndToggledToast", {
                state:
                  langRef.current === "zh-TW"
                    ? next
                      ? "開啟"
                      : "關閉"
                    : next
                      ? "enabled"
                      : "disabled",
              }),
            );
          }
        });
      }
    });
    const unScan = onScanRequest((path) => {
      if (path) void startScanRef.current("Custom", [path]);
    });
    const unDragEnter = onDragEnter(() => setDraggingFiles(true));
    const unDragLeave = onDragLeave(() => setDraggingFiles(false));
    const unDragDrop = onDragDrop((paths) => {
      setDraggingFiles(false);
      if (paths.length > 0) void startScanRef.current("Custom", paths);
    });
    return () => {
      void unTray.then((f) => f()).catch(() => undefined);
      void unScan.then((f) => f()).catch(() => undefined);
      void unDragEnter.then((f) => f()).catch(() => undefined);
      void unDragLeave.then((f) => f()).catch(() => undefined);
      void unDragDrop.then((f) => f()).catch(() => undefined);
    };
  }, [tauri, toast]);

  // Execute any `--scan <path>` queued from a fresh Explorer right-click launch once connected,
  // and run a single quiet app-update check (strictly skipped in offline_mode).
  useEffect(() => {
    if (!tauri || !connected) return;
    void api
      .takePendingScan()
      .then((pendingPath) => {
        if (pendingPath) void startScanRef.current("Custom", [pendingPath]);
      })
      .catch(() => undefined);

    if (!appUpdateCheckedRef.current && config && !config.offline_mode) {
      appUpdateCheckedRef.current = true;
      const timer = window.setTimeout(() => void checkAppUpdateRef.current(true), 3500);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [tauri, connected, config]);

  const activeJob = jobs.length > 0 ? jobs[jobs.length - 1]! : null;
  const pendingThreats = useMemo(() => threats.filter((x) => x.status === "pending"), [threats]);

  const value: Guard = {
    persona,
    lang,
    tauri,
    connected,
    endpoint,
    status,
    config,
    quarantine,
    jobs,
    threats,
    history,
    updateLog,
    eventLog,
    lastUpdateCheck,
    updating,
    importing,
    appUpdate,
    checkingAppUpdate,
    downloadingAppUpdate,
    frozenProcesses,
    startupItems,
    auditingStartup,
    memoryScan,
    scanningMemory,
    networkAudit,
    auditingNetwork,
    postureReport,
    auditingPosture,
    processAudit,
    auditingProcesses,
    hostsAudit,
    auditingHosts,
    resettingHosts,
    removableDrives,
    loadingDrives,
    usbRescueResult,
    rescuingUsb,
    fixingPostureId,
    clipboardResult,
    inspectingClipboard,
    fileAuthReport,
    inspectingFileAuth,
    safeCleanup,
    scanningCleanup,
    runningCleanup,
    draggingFiles,
    launching,
    launchInfo,
    toasts,
    activeJob,
    pendingThreats,
    scanTypeLabel,
    t,
    setPersona,
    togglePersona,
    toggleLang,
    startScan,
    pickCustomScan,
    cancelScan,
    refreshAll,
    refreshQuarantine,
    saveConfig,
    patchConfig,
    quarantineThreat,
    quarantineAllPending,
    ignoreThreat,
    clearResolvedThreats,
    restoreEntry,
    restoreAndExcludeEntry,
    deleteEntry,
    addExclusionPaths,
    removeExclusionPath,
    addCustomCanaryFolders,
    removeCustomCanaryPath,
    checkUpdates,
    importOfflineBundle,
    checkAppUpdate,
    downloadAndInstallAppUpdate,
    runMemoryScan,
    runNetworkAudit,
    runPostureAudit,
    runProcessAudit,
    runHostsAudit,
    resetHostsFile,
    refreshRemovableDrives,
    rescueUsbDrive,
    applyPostureFix,
    inspectClipboardNow,
    clearClipboardNow,
    pickAndInspectFileAuthenticity,
    scanSafeCleanupNow,
    runSafeCleanupNow,
    pauseRealtime,
    resumeRealtime,
    openVirusTotal,
    refreshFrozenProcesses,
    resumeFrozenProcess,
    terminateFrozenProcess,
    runStartupAudit,
    quarantineDirectFile,
    clearScanHistory,
    pruneQuarantineNow,
    exportSecurityReport,
    exportConfigBackup,
    importConfigBackup,
    openReleaseUrl,
    launchDaemon,
    toast,
    dismissToast,
    copyText,
  };

  return <GuardCtx.Provider value={value}>{children}</GuardCtx.Provider>;
}

export function useGuard(): Guard {
  const ctx = useContext(GuardCtx);
  if (!ctx) throw new Error("useGuard must be used inside <GuardProvider>");
  return ctx;
}
