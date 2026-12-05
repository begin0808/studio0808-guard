// SPDX-License-Identifier: MPL-2.0
// The five Cyber Command Center views.

import { useEffect, useMemo, useState, type ReactNode } from "react";
import {
  Activity,
  ArrowRight,
  Clock,
  Cpu,
  Database,
  FileKey2,
  FolderInput,
  FolderSearch,
  Gauge,
  HardDrive,
  KeyRound,
  Loader2,
  Lock,
  RotateCcw,
  ShieldCheck,
  Square,
  Trash2,
  Vault,
  Zap,
} from "lucide-react";
import {
  dbVersionDate,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatUptime,
  safeDisplay,
  threatName,
} from "../lib/format";
import { CONFIG_LIMITS, type AppConfig, type QuarantineEntry } from "../lib/types";
import { useGuard } from "../state/GuardContext";
import { CopyButton, SafeText, Toggle } from "../components/common";
import { RestoreDialog, ShredDialog } from "../components/VaultDialogs";
import { SensitivityPicker } from "../light/LightPanels";
import { Led, Metric, Panel, SeverityBadge, SourceCell, Sparkline } from "./DarkParts";

export type DarkView = "dashboard" | "telemetry" | "vault" | "updater" | "policy";

/* ------------------------------------------------------------------ */
/* 1. Command Dashboard                                                */
/* ------------------------------------------------------------------ */
export function DashboardView({ go }: { go: (v: DarkView) => void }) {
  const g = useGuard();
  const { t, status, config, connected, quarantine, pendingThreats, jobs, eventLog } = g;
  const offline = status?.offline_mode ?? config?.offline_mode ?? false;
  const shieldTone = !connected ? "red" : pendingThreats.length > 0 ? "amber" : "green";

  const launch = (fn: () => void) => () => {
    fn();
    go("telemetry");
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-5 gap-3">
        <Metric
          label={t("cardShield")}
          tone={shieldTone}
          icon={<ShieldCheck size={14} />}
          value={!connected ? t("offline") : pendingThreats.length > 0 ? t("degraded") : t("armed")}
          hint={offline ? t("airGapped") : t("online")}
        />
        <Metric
          label={t("cardUptime")}
          icon={<Clock size={14} />}
          value={status ? formatUptime(status.uptime_seconds) : "—"}
          hint={status ? `s8guard-daemon v${status.version}` : undefined}
        />
        <Metric
          label={t("cardDb")}
          tone="sky"
          icon={<Database size={14} />}
          value={status ? status.db_version : "—"}
          hint={dbVersionDate(status?.db_version) ?? undefined}
        />
        <Metric
          label={t("cardJobs")}
          tone={(status?.active_scan_jobs ?? 0) > 0 ? "green" : "slate"}
          icon={<Cpu size={14} />}
          value={status ? status.active_scan_jobs : "—"}
          hint="max 4"
        />
        <Metric
          label={t("cardQuarantine")}
          tone={quarantine.length > 0 ? "amber" : "slate"}
          icon={<Vault size={14} />}
          value={quarantine.length}
          hint="ChaCha20-Poly1305"
        />
      </div>

      <div className="grid grid-cols-[1.1fr_1fr] gap-4">
        <Panel title={t("shieldMatrix")} sub="AppConfig · live">
          <MatrixRow
            label={t("offlineTitle")}
            on={!!config?.offline_mode}
            onChange={(v) => void g.patchConfig({ offline_mode: v })}
            disabled={!connected || !config}
          />
          <MatrixRow
            label={t("autoQuarantine")}
            on={!!config?.auto_quarantine_critical}
            onChange={(v) => void g.patchConfig({ auto_quarantine_critical: v })}
            disabled={!connected || !config}
          />
          <MatrixRow
            label={t("realtime")}
            badge={t("phase2")}
            live={status?.realtime_shield_active}
            on={!!config?.realtime_hot_folders_enabled}
            onChange={(v) => void g.patchConfig({ realtime_hot_folders_enabled: v })}
            disabled={!connected || !config}
          />
          <MatrixRow
            label={t("canary")}
            badge={t("phase2")}
            live={status?.canary_shield_active}
            on={!!config?.canary_shield_enabled}
            onChange={(v) => void g.patchConfig({ canary_shield_enabled: v })}
            disabled={!connected || !config}
          />
        </Panel>

        <Panel title={t("launchpad")} sub="IpcRequest::StartScan">
          <div className="grid grid-cols-3 gap-3">
            <LaunchCard
              icon={<Zap size={22} />}
              title={t("scanTypeQuick")}
              desc={t("scanQuickDesc")}
              disabled={!connected}
              onClick={launch(() => void g.startScan("Quick"))}
            />
            <LaunchCard
              icon={<HardDrive size={22} />}
              title={t("scanTypeFull")}
              desc={t("scanFullDesc")}
              disabled={!connected}
              onClick={launch(() => void g.startScan("Full"))}
            />
            <LaunchCard
              icon={<FolderSearch size={22} />}
              title={t("scanTypeCustom")}
              desc={t("scanCustomDesc")}
              disabled={!connected}
              onClick={launch(() => void g.pickCustomScan("folders"))}
            />
          </div>
          {jobs.length > 0 && (
            <button
              type="button"
              onClick={() => go("telemetry")}
              className="mt-3 flex w-full items-center justify-between rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-left text-xs text-emerald-200 hover:bg-emerald-500/15"
            >
              <span className="flex items-center gap-2">
                <Led tone="green" />
                {jobs.length} × {t("cardJobs")} · {jobs[jobs.length - 1]?.scannedFiles.toLocaleString()} files
              </span>
              <ArrowRight size={14} />
            </button>
          )}
        </Panel>
      </div>

      <EventStream entries={eventLog.slice(0, 12)} />
    </div>
  );
}

function MatrixRow({
  label,
  on,
  onChange,
  disabled,
  badge,
  live,
}: {
  label: string;
  on: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  badge?: string;
  live?: boolean;
}) {
  return (
    <div className="flex items-center gap-3 border-b border-slate-800/80 py-2.5 last:border-b-0">
      <Led tone={on ? (live === false ? "amber" : "green") : "slate"} />
      <span className="flex-1 text-sm text-slate-200">{label}</span>
      {badge && <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">{badge}</span>}
      {live !== undefined && (
        <span className={`font-mono text-[10px] ${live ? "text-emerald-400" : "text-slate-500"}`}>
          {live ? "LIVE" : "IDLE"}
        </span>
      )}
      <Toggle dark label={label} checked={on} onChange={onChange} disabled={disabled} />
    </div>
  );
}

function LaunchCard({
  icon,
  title,
  desc,
  onClick,
  disabled,
}: {
  icon: ReactNode;
  title: string;
  desc: string;
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className="group flex flex-col items-start gap-2 rounded-lg border border-slate-700/70 bg-slate-900/60 p-3 text-left transition hover:border-emerald-500/60 hover:bg-emerald-500/5 disabled:opacity-40"
    >
      <span className="text-emerald-400 group-hover:drop-shadow-[0_0_6px_rgba(52,211,153,0.8)]">{icon}</span>
      <span className="text-sm font-semibold text-slate-100">{title}</span>
      <span className="text-[11px] leading-snug text-slate-500">{desc}</span>
    </button>
  );
}

function EventStream({ entries }: { entries: ReturnType<typeof useGuard>["eventLog"] }) {
  const { t } = useGuard();
  return (
    <Panel title={t("eventStream")} sub="IpcEvent push channel">
      {entries.length === 0 ? (
        <div className="py-4 text-center font-mono text-xs text-slate-600">{t("eventStreamEmpty")}</div>
      ) : (
        <ul className="max-h-64 space-y-1 overflow-auto font-mono text-[11.5px]">
          {entries.map((e) => (
            <li key={e.id} className="flex gap-3">
              <span className="shrink-0 text-slate-600">{formatDateTime(e.at).slice(11)}</span>
              <span
                className={`w-28 shrink-0 ${
                  e.tone === "danger"
                    ? "text-rose-400"
                    : e.tone === "warn"
                      ? "text-amber-300"
                      : e.tone === "ok"
                        ? "text-emerald-400"
                        : "text-sky-300"
                }`}
              >
                {e.kind}
              </span>
              <span className="selectable min-w-0 truncate text-slate-300" title={e.text}>
                {e.text}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ */
/* 2. Live Telemetry Scanner                                            */
/* ------------------------------------------------------------------ */
export function TelemetryView() {
  const g = useGuard();
  const { t, jobs, threats, eventLog } = g;
  const [selected, setSelected] = useState<string | null>(null);
  const job = jobs.find((j) => j.jobId === selected) ?? jobs[jobs.length - 1] ?? null;
  const elapsedMs = job ? Date.now() - job.startedAt : 0;
  const current = job?.rateHistory.at(-1) ?? 0;
  const average = job && elapsedMs > 1000 ? job.scannedFiles / (elapsedMs / 1000) : 0;

  const rows = useMemo(() => threats.slice(0, 200), [threats]);

  return (
    <div className="space-y-4">
      <Panel
        title={t("navTelemetry")}
        sub="ScanProgress · ~50ms throttled stream"
        right={
          job && (
            <button
              type="button"
              disabled={job.cancelling}
              onClick={() => void g.cancelScan(job.jobId)}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/50 px-3 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-500/10 disabled:opacity-40"
            >
              {job.cancelling ? <Loader2 size={12} className="animate-spin" /> : <Square size={10} fill="currentColor" />}
              {t("heroStop")}
            </button>
          )
        }
      >
        {jobs.length > 1 && (
          <div className="mb-3 flex gap-2">
            {jobs.map((j) => (
              <button
                key={j.jobId}
                type="button"
                onClick={() => setSelected(j.jobId)}
                className={`rounded px-2 py-1 font-mono text-[11px] ${
                  job?.jobId === j.jobId ? "bg-emerald-500/20 text-emerald-200" : "bg-slate-800 text-slate-400"
                }`}
              >
                {j.scanType} · {j.jobId.slice(0, 8)}
              </button>
            ))}
          </div>
        )}
        {!job ? (
          <div className="flex flex-col items-center gap-2 py-10 text-slate-500">
            <Activity size={36} strokeWidth={1.2} />
            <span className="text-sm">{t("telemetryIdle")}</span>
          </div>
        ) : (
          <>
            <div className="relative overflow-hidden rounded-lg border border-emerald-500/20 bg-black/40 px-3 py-2.5">
              <div className="absolute inset-y-0 left-0 w-1/4 animate-scanline bg-gradient-to-r from-transparent via-emerald-400/10 to-transparent" />
              <div className="text-[10px] tracking-widest text-emerald-500/80 uppercase">{t("telemetryPath")}</div>
              <div className="selectable truncate font-mono text-[13px] text-emerald-200" title={safeDisplay(job.currentPath)}>
                {safeDisplay(job.currentPath) || "…"}
              </div>
            </div>
            <div className="mt-3 grid grid-cols-[repeat(4,1fr)_auto] items-end gap-4">
              <Stat label={t("telemetryScanned")} value={job.scannedFiles.toLocaleString()} />
              <Stat label={`${t("telemetryThroughput")} (files/s)`} value={current.toLocaleString()} sub={`avg ${average.toFixed(1)}`} />
              <Stat label={t("telemetryElapsed")} value={formatDuration(elapsedMs)} />
              <Stat label={t("telemetryThreats")} value={job.threatsFound.toLocaleString()} danger={job.threatsFound > 0} />
              <Sparkline data={job.rateHistory} width={220} height={52} />
            </div>
            <div className="mt-2 font-mono text-[10.5px] text-slate-600">
              {t("telemetryJob")}: <span className="selectable">{job.jobId}</span> · {job.scanType}
            </div>
          </>
        )}
      </Panel>

      <Panel
        title={t("threatListTitle")}
        sub="ThreatDetected · HashExact / YaraRule / Heuristic"
        right={
          rows.some((x) => x.status === "pending") ? (
            <button
              type="button"
              onClick={() => void g.quarantineAllPending()}
              className="rounded-md bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
            >
              {t("quarantineAll")}
            </button>
          ) : rows.length > 0 ? (
            <button type="button" onClick={g.clearResolvedThreats} className="text-xs text-slate-500 hover:text-slate-300">
              clear resolved
            </button>
          ) : null
        }
      >
        {rows.length === 0 ? (
          <div className="py-6 text-center text-sm text-slate-500">{t("threatListEmpty")}</div>
        ) : (
          <div className="max-h-[420px] overflow-auto">
            <table className="w-full table-fixed text-left text-xs">
              <thead className="sticky top-0 bg-slate-900 text-[10.5px] tracking-wider text-slate-500 uppercase">
                <tr>
                  <th className="w-20 py-2 pr-2">{t("colSeverity")}</th>
                  <th className="w-44 pr-2">{t("colThreat")}</th>
                  <th className="w-64 pr-2">{t("colSource")} / {t("colReasons")}</th>
                  <th className="pr-2">{t("colPath")} / {t("colSha")}</th>
                  <th className="w-28 text-right">{t("colStatus")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {rows.map((th) => (
                  <tr key={th.key} className="align-top">
                    <td className="py-2.5 pr-2">
                      <SeverityBadge verdict={th.report.verdict} />
                    </td>
                    <td className="pr-2 font-semibold text-slate-100">
                      <SafeText text={threatName(th.report.verdict)} className="break-words" />
                    </td>
                    <td className="pr-2">
                      <SourceCell verdict={th.report.verdict} />
                    </td>
                    <td className="min-w-0 pr-2">
                      <SafeText text={th.report.path} title className="selectable block truncate font-mono text-slate-300" />
                      {th.report.sha256 && (
                        <div className="flex items-center gap-1 font-mono text-[10.5px] text-slate-500">
                          <span className="selectable truncate">{th.report.sha256}</span>
                          <CopyButton dark text={th.report.sha256} />
                        </div>
                      )}
                      <div className="text-[10.5px] text-slate-600">{formatBytes(th.report.size_bytes)} · {th.report.duration_ms} ms</div>
                    </td>
                    <td className="text-right">
                      {th.status === "pending" ? (
                        <div className="flex justify-end gap-1">
                          <button
                            type="button"
                            disabled={th.busy}
                            onClick={() => void g.quarantineThreat(th.key)}
                            className="inline-flex items-center gap-1 rounded bg-rose-600/90 px-2 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                          >
                            {th.busy && <Loader2 size={10} className="animate-spin" />}
                            {t("quarantine")}
                          </button>
                          <button
                            type="button"
                            onClick={() => g.ignoreThreat(th.key)}
                            className="rounded px-2 py-1 text-[11px] text-slate-500 hover:bg-slate-800"
                          >
                            {t("ignore")}
                          </button>
                        </div>
                      ) : (
                        <span className="font-mono text-[10.5px] text-slate-500">
                          {th.status === "quarantined"
                            ? t("quarantined")
                            : th.status === "auto"
                              ? t("autoQuarantined")
                              : t("ignored")}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <EventStream entries={eventLog.slice(0, 40)} />
    </div>
  );
}

function Stat({ label, value, sub, danger }: { label: string; value: string; sub?: string; danger?: boolean }) {
  return (
    <div>
      <div className="text-[10.5px] tracking-wider text-slate-500 uppercase">{label}</div>
      <div className={`font-mono text-2xl font-semibold tabular-nums ${danger ? "text-rose-400" : "text-slate-100"}`}>{value}</div>
      {sub && <div className="font-mono text-[10.5px] text-slate-500">{sub}</div>}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 3. Quarantine Vault                                                  */
/* ------------------------------------------------------------------ */
export function VaultView() {
  const { t, quarantine, refreshQuarantine, connected } = useGuard();
  const [restoring, setRestoring] = useState<QuarantineEntry | null>(null);
  const [shredding, setShredding] = useState<QuarantineEntry | null>(null);
  return (
    <Panel
      title={t("navVault")}
      sub={`${t("vaultCount", { n: quarantine.length })} · .s8q · ChaCha20-Poly1305`}
      right={
        <button
          type="button"
          disabled={!connected}
          onClick={() => void refreshQuarantine()}
          className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:border-emerald-500/60 disabled:opacity-40"
        >
          {t("refresh")}
        </button>
      }
    >
      {quarantine.length === 0 ? (
        <div className="py-10 text-center text-sm text-slate-500">{t("vaultEmpty")}</div>
      ) : (
        <div className="max-h-[calc(100vh-230px)] overflow-auto">
          <table className="w-full table-fixed text-left text-xs">
            <thead className="sticky top-0 bg-slate-900 text-[10.5px] tracking-wider text-slate-500 uppercase">
              <tr>
                <th className="w-44 py-2 pr-2">{t("colThreat")}</th>
                <th className="pr-2">{t("colPath")}</th>
                <th className="w-[290px] pr-2">{t("colSha")}</th>
                <th className="w-32 pr-2">{t("colDate")}</th>
                <th className="w-16 pr-2">{t("colSize")}</th>
                <th className="w-40 text-right">{t("colActions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {quarantine.map((e) => (
                <tr key={e.id} className="align-middle">
                  <td className="py-2.5 pr-2 font-semibold text-rose-300">
                    <SafeText text={e.threat_name} className="break-words" />
                  </td>
                  <td className="min-w-0 pr-2">
                    <SafeText text={e.original_path} title className="selectable block truncate font-mono text-slate-300" />
                  </td>
                  <td className="pr-2">
                    <div className="flex items-center gap-1">
                      <span className="selectable truncate font-mono text-[10.5px] text-slate-400" title={e.sha256}>
                        {e.sha256}
                      </span>
                      <CopyButton dark text={e.sha256} />
                    </div>
                  </td>
                  <td className="pr-2 font-mono text-[10.5px] text-slate-400">{formatDateTime(e.quarantined_at)}</td>
                  <td className="pr-2 font-mono text-[10.5px] text-slate-400">{formatBytes(e.original_size_bytes)}</td>
                  <td className="text-right">
                    <div className="flex justify-end gap-1">
                      <button
                        type="button"
                        onClick={() => setRestoring(e)}
                        title={t("restore")}
                        className="inline-flex items-center gap-1 rounded border border-sky-500/40 px-2 py-1 text-[11px] text-sky-300 hover:bg-sky-500/10"
                      >
                        <RotateCcw size={11} />
                        {t("restore")}
                      </button>
                      <button
                        type="button"
                        onClick={() => setShredding(e)}
                        title={t("shred")}
                        className="inline-flex items-center gap-1 rounded border border-rose-500/40 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/10"
                      >
                        <Trash2 size={11} />
                        {t("shred")}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="mt-3 text-[11px] text-slate-600">{t("excludeUnavailable")}</div>
      <RestoreDialog dark entry={restoring} onClose={() => setRestoring(null)} />
      <ShredDialog dark entry={shredding} onClose={() => setShredding(null)} />
    </Panel>
  );
}

/* ------------------------------------------------------------------ */
/* 4. Updater Hub                                                       */
/* ------------------------------------------------------------------ */
export function UpdaterView() {
  const g = useGuard();
  const { t, status, config, connected, updating, importing, updateLog, lastUpdateCheck } = g;
  const offline = !!config?.offline_mode;
  const chain = [
    { icon: <KeyRound size={16} />, title: "Ed25519 public key", sub: "compiled-in, offline trust anchor" },
    { icon: <FileKey2 size={16} />, title: "manifest.json.sig", sub: "64-byte detached signature" },
    { icon: <ShieldCheck size={16} />, title: "SHA-256 bundle digest", sub: "bundle_sha256 integrity" },
    { icon: <Gauge size={16} />, title: "Anti-rollback", sub: "db_version strictly increasing" },
    { icon: <Zap size={16} />, title: "Atomic hot swap", sub: "zero-downtime engine snapshot" },
  ];
  return (
    <div className="space-y-4">
      <Panel title={t("sigTitle")} sub={t("sigChecks")}>
        <div className="flex items-stretch gap-2">
          {chain.map((c, i) => (
            <div key={c.title} className="flex flex-1 items-center gap-2">
              <div className="flex-1 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                <div className="flex items-center gap-2 text-emerald-300">
                  {c.icon}
                  <span className="text-[12px] font-semibold">{c.title}</span>
                </div>
                <div className="mt-1 text-[10.5px] text-slate-500">{c.sub}</div>
                <div className="mt-1.5 font-mono text-[10px] text-emerald-400">✓ ENFORCED</div>
              </div>
              {i < chain.length - 1 && <ArrowRight size={14} className="shrink-0 text-slate-600" />}
            </div>
          ))}
        </div>
      </Panel>

      <div className="grid grid-cols-3 gap-3">
        <Metric label={t("currentDb")} tone="sky" value={status ? status.db_version : "—"} hint={dbVersionDate(status?.db_version) ?? undefined} />
        <Metric label={t("lastCheck")} value={lastUpdateCheck ? formatDateTime(lastUpdateCheck).slice(0, 16) : "—"} />
        <Metric label="Mode" tone={offline ? "amber" : "green"} value={offline ? t("airGapped") : t("online")} hint={offline ? t("onlineDisabledOffline") : undefined} />
      </div>

      <div className="grid grid-cols-2 gap-4">
        <Panel title={t("checkNow")} sub="IpcRequest::CheckAndApplyUpdates">
          <p className="mb-3 text-xs text-slate-400">{t("sigDesc")}</p>
          <button
            type="button"
            onClick={() => void g.checkUpdates()}
            disabled={!connected || offline || updating}
            className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
          >
            {updating ? <Loader2 size={15} className="animate-spin" /> : <Activity size={15} />}
            {updating ? t("checking") : t("checkNow")}
          </button>
        </Panel>
        <Panel title={t("importOffline")} sub="IpcRequest::ApplyOfflineUpdate { bundle_dir }">
          <p className="mb-3 text-xs text-slate-400">{t("importDesc")}</p>
          <button
            type="button"
            onClick={() => void g.importOfflineBundle()}
            disabled={!connected || importing}
            className="inline-flex items-center gap-2 rounded-md border border-emerald-500/60 px-4 py-2 text-sm font-semibold text-emerald-300 hover:bg-emerald-500/10 disabled:opacity-40"
          >
            {importing ? <Loader2 size={15} className="animate-spin" /> : <FolderInput size={15} />}
            {importing ? t("importing") : t("pickBundle")}
          </button>
        </Panel>
      </div>

      <Panel title={t("updateLog")} sub="UpdateStatus / UpdateResult">
        {updateLog.length === 0 ? (
          <div className="py-3 text-center font-mono text-xs text-slate-600">{t("updateLogEmpty")}</div>
        ) : (
          <ul className="max-h-56 space-y-1 overflow-auto font-mono text-[11.5px]">
            {updateLog.map((u, i) => (
              <li key={`${u.at}-${i}`} className="flex gap-3">
                <span className="shrink-0 text-slate-600">{formatDateTime(u.at)}</span>
                <span
                  className={
                    u.tone === "error"
                      ? "text-rose-400"
                      : u.tone === "ok"
                        ? "text-emerald-400"
                        : u.tone === "progress"
                          ? "text-amber-300"
                          : "text-slate-300"
                  }
                >
                  {u.message}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 5. Policy & Privacy                                                  */
/* ------------------------------------------------------------------ */
export function PolicyView() {
  const g = useGuard();
  const { t, config, connected } = g;
  const [draft, setDraft] = useState<AppConfig | null>(config);
  const [saving, setSaving] = useState(false);
  useEffect(() => setDraft(config), [config]);

  const dirty = !!draft && !!config && JSON.stringify(draft) !== JSON.stringify(config);
  const set = <K extends keyof AppConfig>(k: K, v: AppConfig[K]) => setDraft((d) => (d ? { ...d, [k]: v } : d));
  const clampInt = (raw: string, min: number, max: number) => {
    const n = Math.trunc(Number(raw));
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : min;
  };

  if (!draft) {
    return (
      <Panel title={t("navPolicy")}>
        <div className="py-8 text-center text-sm text-slate-500">{connected ? t("loading") : t("statusDisconnected")}</div>
      </Panel>
    );
  }

  return (
    <div className="space-y-4">
      <Panel title={t("offlineTitle")} sub="AppConfig.offline_mode — hard network kill-switch">
        <div className="flex items-center gap-4">
          <Lock size={28} className={draft.offline_mode ? "text-emerald-400" : "text-slate-600"} />
          <div className="flex-1">
            <p className="text-sm text-slate-300">{t("offlineDesc")}</p>
            <p className="mt-1 text-xs text-slate-500">{t("privacyRuleDesc")}</p>
          </div>
          <Toggle dark label={t("offlineTitle")} checked={draft.offline_mode} onChange={(v) => set("offline_mode", v)} />
        </div>
      </Panel>

      <div className="grid grid-cols-2 gap-4">
        <Panel title={t("sensitivity")} sub="heuristic_sensitivity 1..=3">
          <p className="mb-3 text-xs text-slate-400">{t("sensitivityDesc")}</p>
          <SensitivityPicker dark value={draft.heuristic_sensitivity} onChange={(v) => set("heuristic_sensitivity", v)} />
          <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-3">
            <div>
              <div className="text-sm text-slate-200">{t("autoQuarantine")}</div>
              <div className="text-[11px] text-slate-500">{t("autoQuarantineDesc")}</div>
            </div>
            <Toggle
              dark
              label={t("autoQuarantine")}
              checked={draft.auto_quarantine_critical}
              onChange={(v) => set("auto_quarantine_critical", v)}
            />
          </div>
        </Panel>

        <Panel title={t("policyLimits")} sub="Red Line 3 · anti-DoS / anti-zip-bomb">
          <NumberField
            label={t("maxFileSize")}
            desc={t("maxFileSizeDesc")}
            value={draft.max_file_size_mb}
            min={1}
            max={CONFIG_LIMITS.maxFileSizeMb}
            onChange={(v) => set("max_file_size_mb", clampInt(v, 1, CONFIG_LIMITS.maxFileSizeMb))}
          />
          <NumberField
            label={t("maxDepth")}
            desc={t("maxDepthDesc")}
            value={draft.max_archive_depth}
            min={1}
            max={CONFIG_LIMITS.maxArchiveDepth}
            onChange={(v) => set("max_archive_depth", clampInt(v, 1, CONFIG_LIMITS.maxArchiveDepth))}
          />
          <NumberField
            label={t("maxExtract")}
            desc={t("maxExtractDesc")}
            value={draft.max_archive_extract_mb}
            min={1}
            max={CONFIG_LIMITS.maxArchiveExtractMb}
            onChange={(v) => set("max_archive_extract_mb", clampInt(v, 1, CONFIG_LIMITS.maxArchiveExtractMb))}
          />
        </Panel>
      </div>

      <Panel title={t("cloudEndpoint")} sub="read-only · validated https:// by s8guard-types">
        <dl className="grid grid-cols-[220px_1fr] gap-y-2 text-xs">
          <dt className="text-slate-500">cloud_endpoint_url</dt>
          <dd className="selectable break-all font-mono text-slate-300">{draft.cloud_endpoint_url}</dd>
          <dt className="text-slate-500">update_manifest_url</dt>
          <dd className="selectable break-all font-mono text-slate-300">{draft.update_manifest_url}</dd>
        </dl>
      </Panel>

      <div className="flex items-center justify-end gap-3">
        {dirty && <span className="text-xs text-amber-300">{t("unsaved")}</span>}
        <button
          type="button"
          disabled={!dirty || saving}
          onClick={() => setDraft(config)}
          className="rounded-md px-4 py-2 text-sm text-slate-400 hover:bg-slate-800 disabled:opacity-40"
        >
          {t("revert")}
        </button>
        <button
          type="button"
          disabled={!dirty || saving || !connected}
          onClick={async () => {
            setSaving(true);
            await g.saveConfig(draft);
            setSaving(false);
          }}
          className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-5 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
        >
          {saving && <Loader2 size={14} className="animate-spin" />}
          {t("save")}
        </button>
      </div>
    </div>
  );
}

function NumberField({
  label,
  desc,
  value,
  min,
  max,
  onChange,
}: {
  label: string;
  desc: string;
  value: number;
  min: number;
  max: number;
  onChange: (raw: string) => void;
}) {
  return (
    <label className="flex items-center gap-3 border-b border-slate-800 py-2.5 last:border-b-0">
      <span className="flex-1">
        <span className="block text-sm text-slate-200">{label}</span>
        <span className="block text-[11px] text-slate-500">{desc}</span>
      </span>
      <input
        type="number"
        min={min}
        max={max}
        step={1}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-24 rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-right font-mono text-sm text-emerald-200 outline-none focus:border-emerald-500"
      />
    </label>
  );
}
