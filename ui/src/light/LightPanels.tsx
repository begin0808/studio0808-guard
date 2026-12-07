// SPDX-License-Identifier: MPL-2.0
// Unified Simple Light sub-pages: integrates all standard protection controls,
// privacy guarantees, searchable quarantine vault, Ed25519 signature updater,
// advanced anti-zip-bomb safety limits, live scan progress and localised
// activity logs in one cohesive, responsive bright design.

import { useEffect, useMemo, useState, type ReactNode } from "react";
import {
  Activity,
  BadgeCheck,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  CloudDownload,
  Cpu,
  Database,
  Download,
  ExternalLink,
  FileCheck2,
  FileKey2,
  FilePlus2,
  FolderInput,
  FolderPlus,
  Gauge,
  Globe,
  HardDrive,
  Info,
  KeyRound,
  ListChecks,
  Loader2,
  LockKeyhole,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  Trash2,
  Upload,
  UserX,
  Wrench,
  Zap,
} from "lucide-react";
import {
  dbVersionDate,
  formatBytes,
  formatDate,
  formatDateTime,
  formatDuration,
  formatUptime,
  localizeDaemonMessage,
  safeDisplay,
  threatName,
  verdictClass,
} from "../lib/format";
import { CONFIG_LIMITS, type AppConfig, type QuarantineEntry } from "../lib/types";
import { useGuard } from "../state/GuardContext";
import { CopyButton, SafeText, ShieldLogo, Toggle } from "../components/common";
import { RestoreDialog, ShredDialog } from "../components/VaultDialogs";
import { APP_VERSION } from "./LightShell";

function Section({ title, children, icon }: { title: string; children: ReactNode; icon?: ReactNode }) {
  return (
    <section className="rounded-2xl border border-slate-200/70 bg-slate-50/70 p-4 sm:p-5">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-700">
        {icon}
        {title}
      </h3>
      {children}
    </section>
  );
}

function SettingRow({
  title,
  desc,
  statusBadge,
  control,
}: {
  title: string;
  desc: string;
  statusBadge?: { label: string; active: boolean };
  control: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200/60 py-4 last:border-b-0">
      <div className="min-w-[220px] flex-1">
        <div className="flex flex-wrap items-center gap-2 font-medium text-slate-800">
          <span>{title}</span>
          {statusBadge && (
            <span
              className={[
                "rounded-full px-2.5 py-0.5 text-[11px] font-semibold",
                statusBadge.active
                  ? "bg-emerald-100 text-emerald-700"
                  : "bg-slate-200/80 text-slate-600",
              ].join(" ")}
            >
              {statusBadge.label}
            </span>
          )}
        </div>
        <div className="mt-0.5 text-sm text-slate-500">{desc}</div>
      </div>
      {control}
    </div>
  );
}

export function SensitivityPicker({ value, onChange }: { value: number; onChange: (v: number) => void }) {
  const { t, connected } = useGuard();
  const opts: Array<[number, string]> = [
    [1, t("sensConservative")],
    [2, t("sensBalanced")],
    [3, t("sensAggressive")],
  ];
  return (
    <div className="inline-flex rounded-full bg-slate-200/70 p-1" role="radiogroup">
      {opts.map(([v, label]) => (
        <button
          key={v}
          type="button"
          role="radio"
          aria-checked={value === v}
          disabled={!connected}
          onClick={() => onChange(v)}
          className={[
            "rounded-full px-4 py-1.5 text-sm transition disabled:opacity-50",
            value === v
              ? "bg-white font-semibold text-guard-green shadow-sm"
              : "text-slate-600 hover:text-slate-800",
          ].join(" ")}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function ProtectionPanel() {
  const {
    t,
    config,
    patchConfig,
    saveConfig,
    addExclusionPaths,
    removeExclusionPath,
    addCustomCanaryFolders,
    removeCustomCanaryPath,
    pauseRealtime,
    resumeRealtime,
    exportConfigBackup,
    importConfigBackup,
    connected,
    status,
  } = useGuard();
  const [limitsDraft, setLimitsDraft] = useState<Pick<
    AppConfig,
    | "max_file_size_mb"
    | "max_archive_depth"
    | "max_archive_extract_mb"
    | "quarantine_max_days"
    | "quarantine_max_size_mb"
  > | null>(null);
  const [savingLimits, setSavingLimits] = useState(false);

  useEffect(() => {
    if (config) {
      setLimitsDraft({
        max_file_size_mb: config.max_file_size_mb,
        max_archive_depth: config.max_archive_depth,
        max_archive_extract_mb: config.max_archive_extract_mb,
        quarantine_max_days: config.quarantine_max_days ?? 30,
        quarantine_max_size_mb: config.quarantine_max_size_mb ?? 2048,
      });
    }
  }, [config]);

  const limitsDirty =
    !!config &&
    !!limitsDraft &&
    (limitsDraft.max_file_size_mb !== config.max_file_size_mb ||
      limitsDraft.max_archive_depth !== config.max_archive_depth ||
      limitsDraft.max_archive_extract_mb !== config.max_archive_extract_mb ||
      limitsDraft.quarantine_max_days !== (config.quarantine_max_days ?? 30) ||
      limitsDraft.quarantine_max_size_mb !== (config.quarantine_max_size_mb ?? 2048));

  const clampInt = (raw: string, min: number, max: number) => {
    const n = Math.trunc(Number(raw));
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : min;
  };

  const cfg = config;
  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-500">{t("protectionDesc")}</p>

      <Section title={t("protectionTitle")} icon={<ShieldCheck size={16} className="text-guard-green" />}>
        <SettingRow
          title={t("usbShield")}
          desc={t("usbShieldDesc")}
          statusBadge={
            status
              ? {
                  label: status.usb_shield_active ? t("shieldActive") : t("shieldInactive"),
                  active: !!status.usb_shield_active,
                }
              : undefined
          }
          control={
            <Toggle
              label={t("usbShield")}
              checked={cfg?.usb_shield_enabled ?? true}
              disabled={!connected || !cfg}
              onChange={(v) => void patchConfig({ usb_shield_enabled: v })}
            />
          }
        />
        <SettingRow
          title={t("realtime")}
          desc={t("realtimeDesc")}
          statusBadge={
            status
              ? {
                  label: status.realtime_paused_until
                    ? t("shieldInactive")
                    : status.realtime_shield_active
                      ? t("shieldActive")
                      : t("shieldInactive"),
                  active: status.realtime_shield_active && !status.realtime_paused_until,
                }
              : undefined
          }
          control={
            <div className="flex flex-wrap items-center justify-end gap-2">
              {connected && cfg?.realtime_hot_folders_enabled && !status?.realtime_paused_until && (
                <>
                  <button
                    type="button"
                    onClick={() => void pauseRealtime(15)}
                    className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-600 hover:border-amber-400 hover:text-amber-700"
                  >
                    {t("realtimePause15m")}
                  </button>
                  <button
                    type="button"
                    onClick={() => void pauseRealtime(60)}
                    className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-600 hover:border-amber-400 hover:text-amber-700"
                  >
                    {t("realtimePause60m")}
                  </button>
                </>
              )}
              {connected && status?.realtime_paused_until && (
                <button
                  type="button"
                  onClick={() => void resumeRealtime()}
                  className="rounded-full bg-amber-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-amber-700"
                >
                  {t("realtimeResumeNow")}
                </button>
              )}
              <Toggle
                label={t("realtime")}
                checked={!!cfg?.realtime_hot_folders_enabled}
                disabled={!connected || !cfg}
                onChange={(v) => void patchConfig({ realtime_hot_folders_enabled: v })}
              />
            </div>
          }
        />
        <SettingRow
          title={t("canary")}
          desc={t("canaryDesc")}
          statusBadge={
            status
              ? {
                  label: status.canary_shield_active ? t("shieldActive") : t("shieldInactive"),
                  active: status.canary_shield_active,
                }
              : undefined
          }
          control={
            <Toggle
              label={t("canary")}
              checked={!!cfg?.canary_shield_enabled}
              disabled={!connected || !cfg}
              onChange={(v) => void patchConfig({ canary_shield_enabled: v })}
            />
          }
        />
        <SettingRow
          title={t("clipboardGuard")}
          desc={t("clipboardGuardDesc")}
          statusBadge={
            cfg
              ? {
                  label: (cfg.clipboard_guard_enabled ?? true) ? t("shieldActive") : t("shieldInactive"),
                  active: cfg.clipboard_guard_enabled ?? true,
                }
              : undefined
          }
          control={
            <Toggle
              label={t("clipboardGuard")}
              checked={cfg?.clipboard_guard_enabled ?? true}
              disabled={!connected || !cfg}
              onChange={(v) => void patchConfig({ clipboard_guard_enabled: v })}
            />
          }
        />
        <SettingRow
          title={t("autoQuarantine")}
          desc={t("autoQuarantineDesc")}
          control={
            <Toggle
              label={t("autoQuarantine")}
              checked={!!cfg?.auto_quarantine_critical}
              disabled={!connected || !cfg}
              onChange={(v) => void patchConfig({ auto_quarantine_critical: v })}
            />
          }
        />
        <SettingRow
          title={t("sensitivity")}
          desc={t("sensitivityDesc")}
          control={
            <SensitivityPicker
              value={cfg?.heuristic_sensitivity ?? 2}
              onChange={(v) => void patchConfig({ heuristic_sensitivity: v })}
            />
          }
        />
      </Section>

      {/* Scheduled automatic quick scan (v1.4.0) */}
      <Section title={t("scheduleTitle")} icon={<Clock size={16} className="text-guard-green" />}>
        <p className="mb-2 text-xs text-slate-500">{t("scheduleDesc")}</p>
        <SettingRow
          title={t("scheduleEnable")}
          desc={t("scheduleEnableDesc")}
          control={
            <Toggle
              label={t("scheduleEnable")}
              checked={!!cfg?.scheduled_scan_enabled}
              disabled={!connected || !cfg}
              onChange={(v) => void patchConfig({ scheduled_scan_enabled: v })}
            />
          }
        />
        {cfg && (
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1.5 text-xs font-medium text-slate-600">
              <span>{t("scheduleInterval")}</span>
              <select
                value={cfg.scheduled_scan_interval_days ?? 7}
                disabled={!connected || !cfg.scheduled_scan_enabled}
                onChange={(e) =>
                  void patchConfig({ scheduled_scan_interval_days: Number(e.target.value) })
                }
                className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-sm text-slate-800 focus:border-guard-green focus:outline-none disabled:opacity-50"
              >
                <option value={1}>{t("scheduleDaily")}</option>
                <option value={3}>{t("scheduleEvery3Days")}</option>
                <option value={7}>{t("scheduleWeekly")}</option>
              </select>
            </label>
            <label className="flex flex-col gap-1.5 text-xs font-medium text-slate-600">
              <span>{t("scheduleHour")}</span>
              <select
                value={cfg.scheduled_scan_hour ?? 3}
                disabled={!connected || !cfg.scheduled_scan_enabled}
                onChange={(e) => void patchConfig({ scheduled_scan_hour: Number(e.target.value) })}
                className="rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-sm text-slate-800 focus:border-guard-green focus:outline-none disabled:opacity-50"
              >
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={h}>
                    {String(h).padStart(2, "0")}:00
                  </option>
                ))}
              </select>
            </label>
          </div>
        )}
        {cfg && (
          <div className="mt-2 rounded-xl bg-white/80 px-3 py-2 text-xs text-slate-500">
            {status?.last_scheduled_scan_at
              ? t("scheduleLastRun", { time: formatDateTime(status.last_scheduled_scan_at) })
              : t("scheduleNeverRun")}
          </div>
        )}
        <div className="mt-2 border-t border-slate-200/60">
          <SettingRow
            title={t("pauseOnBattery")}
            desc={t("pauseOnBatteryDesc")}
            control={
              <Toggle
                label={t("pauseOnBattery")}
                checked={cfg?.pause_scheduled_on_battery ?? true}
                disabled={!connected || !cfg}
                onChange={(v) => void patchConfig({ pause_scheduled_on_battery: v })}
              />
            }
          />
          <SettingRow
            title={t("dndFullscreen")}
            desc={t("dndFullscreenDesc")}
            control={
              <Toggle
                label={t("dndFullscreen")}
                checked={cfg?.dnd_fullscreen_enabled ?? true}
                disabled={!connected || !cfg}
                onChange={(v) => void patchConfig({ dnd_fullscreen_enabled: v })}
              />
            }
          />
        </div>
      </Section>

      {/* Custom ransomware canary protected folders (v1.7.0) */}
      <Section title={t("canaryFoldersTitle")} icon={<LockKeyhole size={16} className="text-guard-green" />}>
        <p className="text-xs leading-relaxed text-slate-500">{t("canaryFoldersDesc")}</p>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-500">
            {t("exclusionsCount", {
              n: cfg?.custom_canary_paths?.length ?? 0,
              max: CONFIG_LIMITS.maxCustomCanaryPaths,
            })}
          </span>
          <button
            type="button"
            disabled={!connected || !cfg}
            onClick={() => void addCustomCanaryFolders()}
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-guard-green hover:text-guard-green disabled:opacity-40"
          >
            <FolderPlus size={14} />
            {t("canaryFoldersAdd")}
          </button>
        </div>
        {(cfg?.custom_canary_paths?.length ?? 0) === 0 ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("canaryFoldersEmpty")}
          </div>
        ) : (
          <ul className="mt-3 space-y-2">
            {(cfg?.custom_canary_paths ?? []).map((item) => (
              <li
                key={item}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-white px-3.5 py-2"
              >
                <SafeText
                  text={item}
                  title
                  className="selectable min-w-0 flex-1 truncate font-mono text-xs text-slate-700"
                />
                <button
                  type="button"
                  disabled={!connected}
                  onClick={() => void removeCustomCanaryPath(item)}
                  className="inline-flex shrink-0 items-center gap-1 rounded-full border border-slate-200 px-2.5 py-1 text-xs text-slate-500 transition hover:border-rose-300 hover:text-rose-600 disabled:opacity-40"
                >
                  <Trash2 size={12} />
                  {t("exclusionsRemove")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      {/* Graphical scan exclusions manager (v1.4.0) */}
      <Section title={t("exclusionsTitle")} icon={<BadgeCheck size={16} className="text-guard-green" />}>
        <p className="text-xs leading-relaxed text-slate-500">{t("exclusionsDesc")}</p>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-500">
            {t("exclusionsCount", {
              n: cfg?.excluded_paths?.length ?? 0,
              max: CONFIG_LIMITS.maxExcludedPaths,
            })}
          </span>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!connected || !cfg}
              onClick={() => void addExclusionPaths("folders")}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-guard-green hover:text-guard-green disabled:opacity-40"
            >
              <FolderPlus size={14} />
              {t("exclusionsAddFolder")}
            </button>
            <button
              type="button"
              disabled={!connected || !cfg}
              onClick={() => void addExclusionPaths("files")}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-guard-green hover:text-guard-green disabled:opacity-40"
            >
              <FilePlus2 size={14} />
              {t("exclusionsAddFile")}
            </button>
          </div>
        </div>
        {(cfg?.excluded_paths?.length ?? 0) === 0 ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("exclusionsEmpty")}
          </div>
        ) : (
          <ul className="mt-3 space-y-2">
            {(cfg?.excluded_paths ?? []).map((item) => (
              <li
                key={item}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-white px-3.5 py-2"
              >
                <SafeText
                  text={item}
                  title
                  className="selectable min-w-0 flex-1 truncate font-mono text-xs text-slate-700"
                />
                <button
                  type="button"
                  disabled={!connected}
                  onClick={() => void removeExclusionPath(item)}
                  className="inline-flex shrink-0 items-center gap-1 rounded-full border border-slate-200 px-2.5 py-1 text-xs text-slate-500 transition hover:border-rose-300 hover:text-rose-600 disabled:opacity-40"
                >
                  <Trash2 size={12} />
                  {t("exclusionsRemove")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      {/* Advanced scan & archive safety limits (unified from former dark Policy view) */}
      {cfg && limitsDraft && (
        <Section title={t("policyLimits")} icon={<SlidersHorizontal size={16} className="text-guard-green" />}>
          <div className="divide-y divide-slate-200/60">
            <NumberRow
              label={t("maxFileSize")}
              desc={t("maxFileSizeDesc")}
              value={limitsDraft.max_file_size_mb}
              min={1}
              max={CONFIG_LIMITS.maxFileSizeMb}
              disabled={!connected}
              onChange={(v) =>
                setLimitsDraft((d) =>
                  d ? { ...d, max_file_size_mb: clampInt(v, 1, CONFIG_LIMITS.maxFileSizeMb) } : d,
                )
              }
            />
            <NumberRow
              label={t("maxDepth")}
              desc={t("maxDepthDesc")}
              value={limitsDraft.max_archive_depth}
              min={1}
              max={CONFIG_LIMITS.maxArchiveDepth}
              disabled={!connected}
              onChange={(v) =>
                setLimitsDraft((d) =>
                  d ? { ...d, max_archive_depth: clampInt(v, 1, CONFIG_LIMITS.maxArchiveDepth) } : d,
                )
              }
            />
            <NumberRow
              label={t("maxExtract")}
              desc={t("maxExtractDesc")}
              value={limitsDraft.max_archive_extract_mb}
              min={1}
              max={CONFIG_LIMITS.maxArchiveExtractMb}
              disabled={!connected}
              onChange={(v) =>
                setLimitsDraft((d) =>
                  d ? { ...d, max_archive_extract_mb: clampInt(v, 1, CONFIG_LIMITS.maxArchiveExtractMb) } : d,
                )
              }
            />
            <NumberRow
              label={t("vaultMaxDays")}
              desc={t("vaultMaxDaysDesc")}
              value={limitsDraft.quarantine_max_days ?? 30}
              min={0}
              max={CONFIG_LIMITS.maxQuarantineDays}
              disabled={!connected}
              onChange={(v) =>
                setLimitsDraft((d) =>
                  d ? { ...d, quarantine_max_days: clampInt(v, 0, CONFIG_LIMITS.maxQuarantineDays) } : d,
                )
              }
            />
            <NumberRow
              label={t("vaultMaxSizeMb")}
              desc={t("vaultMaxSizeMbDesc")}
              value={limitsDraft.quarantine_max_size_mb ?? 2048}
              min={0}
              max={CONFIG_LIMITS.maxQuarantineSizeMb}
              disabled={!connected}
              onChange={(v) =>
                setLimitsDraft((d) =>
                  d ? { ...d, quarantine_max_size_mb: clampInt(v, 0, CONFIG_LIMITS.maxQuarantineSizeMb) } : d,
                )
              }
            />
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-end gap-3 border-t border-slate-200/60 pt-4">
            {limitsDirty && <span className="text-xs font-medium text-amber-600">{t("unsaved")}</span>}
            <button
              type="button"
              disabled={!limitsDirty || savingLimits}
              onClick={() =>
                setLimitsDraft({
                  max_file_size_mb: cfg.max_file_size_mb,
                  max_archive_depth: cfg.max_archive_depth,
                  max_archive_extract_mb: cfg.max_archive_extract_mb,
                  quarantine_max_days: cfg.quarantine_max_days ?? 30,
                  quarantine_max_size_mb: cfg.quarantine_max_size_mb ?? 2048,
                })
              }
              className="rounded-full border border-slate-200 bg-white px-4 py-1.5 text-sm text-slate-600 hover:border-slate-300 disabled:opacity-40"
            >
              {t("revert")}
            </button>
            <button
              type="button"
              disabled={!limitsDirty || savingLimits || !connected}
              onClick={async () => {
                setSavingLimits(true);
                await saveConfig({ ...cfg, ...limitsDraft });
                setSavingLimits(false);
              }}
              className="inline-flex items-center gap-2 rounded-full bg-guard-green px-5 py-1.5 text-sm font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-40"
            >
              {savingLimits && <Loader2 size={14} className="animate-spin" />}
              {t("save")}
            </button>
          </div>
        </Section>
      )}

      {/* Config JSON export/import backup (v1.6.0) */}
      <Section title={t("configBackupTitle")} icon={<Download size={16} className="text-guard-green" />}>
        <p className="text-xs leading-relaxed text-slate-500">{t("configBackupDesc")}</p>
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            type="button"
            disabled={!connected || !cfg}
            onClick={() => void exportConfigBackup()}
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-4 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-guard-green hover:text-guard-green disabled:opacity-40"
          >
            <Download size={14} />
            {t("configExport")}
          </button>
          <button
            type="button"
            disabled={!connected}
            onClick={() => void importConfigBackup()}
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-4 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-guard-green hover:text-guard-green disabled:opacity-40"
          >
            <Upload size={14} />
            {t("configImport")}
          </button>
        </div>
      </Section>
    </div>
  );
}

function NumberRow({
  label,
  desc,
  value,
  min,
  max,
  disabled,
  onChange,
}: {
  label: string;
  desc: string;
  value: number;
  min: number;
  max: number;
  disabled?: boolean;
  onChange: (raw: string) => void;
}) {
  return (
    <label className="flex flex-wrap items-center justify-between gap-4 py-3.5">
      <span className="min-w-[200px] flex-1">
        <span className="block text-sm font-medium text-slate-800">{label}</span>
        <span className="block text-xs text-slate-500">{desc}</span>
      </span>
      <input
        type="number"
        min={min}
        max={max}
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value)}
        className="w-28 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-right font-mono text-sm font-semibold text-slate-800 focus:border-guard-green focus:outline-none disabled:opacity-50"
      />
    </label>
  );
}

export function PrivacyPanel() {
  const { t, config, patchConfig, connected } = useGuard();
  const offline = !!config?.offline_mode;
  return (
    <div className="space-y-5">
      <div
        className={[
          "flex flex-wrap items-center gap-5 rounded-2xl border p-5 transition sm:p-6",
          offline ? "border-emerald-200 bg-emerald-50/80" : "border-slate-200 bg-white",
        ].join(" ")}
      >
        <div
          className={[
            "flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl",
            offline ? "bg-guard-green text-white" : "bg-slate-100 text-slate-500",
          ].join(" ")}
        >
          <LockKeyhole size={30} />
        </div>
        <div className="min-w-[220px] flex-1">
          <div className="text-xl font-semibold text-slate-800">{t("offlineTitle")}</div>
          <p className="mt-1 text-sm leading-relaxed text-slate-600">{t("offlineDesc")}</p>
          <div className={`mt-2 text-sm font-medium ${offline ? "text-guard-green" : "text-slate-500"}`}>
            {offline ? t("offlineOn") : t("offlineOff")}
          </div>
        </div>
        <div className="scale-110 sm:scale-125">
          <Toggle
            label={t("offlineTitle")}
            checked={offline}
            disabled={!connected || !config}
            onChange={(v) => void patchConfig({ offline_mode: v })}
          />
        </div>
      </div>

      <Section title={t("privacyRuleTitle")} icon={<UserX size={16} className="text-guard-green" />}>
        <p className="text-sm leading-relaxed text-slate-600">{t("privacyRuleDesc")}</p>
      </Section>

      {config && (
        <Section title={t("cloudEndpoint")} icon={<Info size={16} className="text-slate-400" />}>
          <dl className="space-y-2.5 text-sm">
            <div>
              <dt className="text-xs text-slate-400">{t("cloudEndpoint")}</dt>
              <dd className="selectable break-all font-mono text-slate-700">{config.cloud_endpoint_url}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-400">{t("updateEndpoint")}</dt>
              <dd className="selectable break-all font-mono text-slate-700">{config.update_manifest_url}</dd>
            </div>
          </dl>
        </Section>
      )}
    </div>
  );
}

export function VaultPanel() {
  const { t, quarantine, connected, pruneQuarantineNow, openVirusTotal } = useGuard();
  const [query, setQuery] = useState("");
  const [restoring, setRestoring] = useState<QuarantineEntry | null>(null);
  const [excluding, setExcluding] = useState<QuarantineEntry | null>(null);
  const [shredding, setShredding] = useState<QuarantineEntry | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return quarantine;
    return quarantine.filter(
      (e) =>
        e.threat_name.toLowerCase().includes(q) ||
        e.original_path.toLowerCase().includes(q) ||
        e.sha256.toLowerCase().includes(q),
    );
  }, [quarantine, query]);

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-500">{t("vaultDesc")}</p>
      {quarantine.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-slate-500">{t("vaultCount", { n: quarantine.length })}</span>
            <button
              type="button"
              disabled={!connected}
              onClick={() => void pruneQuarantineNow()}
              className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:border-guard-green hover:text-guard-green disabled:opacity-40"
            >
              <Trash2 size={12} />
              {t("vaultPruneNow")}
            </button>
          </div>
          <label className="relative flex w-full max-w-sm items-center">
            <Search size={15} className="pointer-events-none absolute left-3 text-slate-400" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("vaultSearchPlaceholder")}
              className="w-full rounded-full border border-slate-200 bg-white py-1.5 pr-3 pl-9 text-sm text-slate-700 placeholder:text-slate-400 focus:border-guard-green focus:outline-none"
            />
          </label>
        </div>
      )}

      {quarantine.length === 0 ? (
        <div className="flex flex-col items-center gap-3 rounded-2xl border border-dashed border-slate-200 py-14 text-slate-400">
          <ShieldCheck size={42} strokeWidth={1.4} />
          {t("vaultEmpty")}
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-200 py-10 text-center text-sm text-slate-400">
          {t("vaultNoMatches")}
        </div>
      ) : (
        <ul className="space-y-3">
          {filtered.map((e) => (
            <li key={e.id} className="rounded-2xl border border-slate-200/70 bg-white p-4 shadow-sm">
              <div className="flex flex-wrap items-start gap-3">
                <ShieldAlert size={20} className="mt-0.5 shrink-0 text-rose-500" />
                <div className="min-w-[200px] flex-1">
                  <div className="font-semibold text-slate-800">
                    <SafeText text={e.threat_name} />
                  </div>
                  <SafeText
                    text={e.original_path}
                    title
                    className="selectable mt-0.5 block truncate font-mono text-xs text-slate-500"
                  />
                  <div className="mt-1 flex items-center gap-1 font-mono text-[11px] text-slate-400">
                    <span className="selectable truncate">{e.sha256}</span>
                    <CopyButton text={e.sha256} />
                    <button
                      type="button"
                      onClick={() => void openVirusTotal(e.sha256)}
                      className="inline-flex shrink-0 items-center gap-1 rounded-full border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-600 hover:border-guard-green hover:text-guard-green"
                    >
                      <ExternalLink size={10} />
                      {t("openVirusTotal")}
                    </button>
                  </div>
                  <div className="mt-1 text-xs text-slate-400">
                    {formatDateTime(e.quarantined_at)} · {formatBytes(e.original_size_bytes)}
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap gap-1.5 sm:flex-col">
                  <button
                    type="button"
                    onClick={() => setRestoring(e)}
                    className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-3 py-1.5 text-xs text-slate-600 hover:border-sky-300 hover:text-sky-600"
                  >
                    <RotateCcw size={13} />
                    {t("restore")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setExcluding(e)}
                    title={t("excludeUnavailable")}
                    className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-3 py-1.5 text-xs text-slate-600 hover:border-guard-green hover:text-guard-green"
                  >
                    <BadgeCheck size={13} />
                    {t("exclude")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShredding(e)}
                    className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-3 py-1.5 text-xs text-slate-600 hover:border-rose-300 hover:text-rose-600"
                  >
                    <Trash2 size={13} />
                    {t("shred")}
                  </button>
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
      <RestoreDialog entry={restoring} onClose={() => setRestoring(null)} />
      <RestoreDialog entry={excluding} exclude onClose={() => setExcluding(null)} />
      <ShredDialog entry={shredding} onClose={() => setShredding(null)} />
    </div>
  );
}

export function UpdatePanel() {
  const {
    t,
    lang,
    status,
    config,
    lastUpdateCheck,
    updating,
    importing,
    appUpdate,
    checkingAppUpdate,
    downloadingAppUpdate,
    checkUpdates,
    importOfflineBundle,
    checkAppUpdate,
    downloadAndInstallAppUpdate,
    openReleaseUrl,
    updateLog,
    connected,
  } = useGuard();
  const offline = !!config?.offline_mode;
  const ver = status?.db_version ?? 0;

  const steps: Array<{ icon: ReactNode; title: string; desc: string }> = [
    { icon: <KeyRound size={15} />, title: t("sigStep1Title"), desc: t("sigStep1Desc") },
    { icon: <FileKey2 size={15} />, title: t("sigStep2Title"), desc: t("sigStep2Desc") },
    { icon: <ShieldCheck size={15} />, title: t("sigStep3Title"), desc: t("sigStep3Desc") },
    { icon: <Gauge size={15} />, title: t("sigStep4Title"), desc: t("sigStep4Desc") },
    { icon: <Zap size={15} />, title: t("sigStep5Title"), desc: t("sigStep5Desc") },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-5 rounded-2xl border border-emerald-200/80 bg-emerald-50/70 p-5">
        <div className="relative">
          <ShieldLogo size={54} />
          <CheckCircle2 size={20} className="absolute -right-1 -bottom-1 rounded-full bg-white text-guard-green" />
        </div>
        <div className="min-w-[220px] flex-1">
          <div className="text-lg font-semibold text-slate-800">{t("sigTitle")}</div>
          <p className="mt-0.5 text-sm text-slate-600">{t("sigDesc")}</p>
        </div>
      </div>

      {/* 5-step cryptographic verification pipeline in clear Chinese */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
        {steps.map((s, idx) => (
          <div key={idx} className="rounded-xl border border-slate-200/70 bg-slate-50/80 p-3">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-guard-green">
              {s.icon}
              <span>{s.title}</span>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-500">{s.desc}</p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="rounded-2xl border border-slate-200/70 bg-white p-4">
          <div className="text-xs text-slate-400">{t("currentDb")}</div>
          <div className="mt-1 break-all font-mono text-xl font-semibold text-slate-800 sm:text-2xl">
            {ver ? `v${ver}` : "—"}
          </div>
          <div className="mt-0.5 text-xs text-slate-400">{dbVersionDate(ver) ?? ""}</div>
        </div>
        <div className="rounded-2xl border border-slate-200/70 bg-white p-4">
          <div className="text-xs text-slate-400">{t("lastCheck")}</div>
          <div className="mt-1 text-xl font-semibold text-slate-800 sm:text-2xl">
            {lastUpdateCheck ? formatDate(lastUpdateCheck) : "—"}
          </div>
          <div className="mt-0.5 text-xs text-slate-400">{lastUpdateCheck ? formatDateTime(lastUpdateCheck) : ""}</div>
        </div>
        <div className="rounded-2xl border border-slate-200/70 bg-white p-4">
          <div className="text-xs text-slate-400">{t("modeLabel")}</div>
          <div className={`mt-1 text-xl font-semibold sm:text-2xl ${offline ? "text-amber-600" : "text-guard-green"}`}>
            {offline ? t("airGapped") : connected ? t("online") : t("offline")}
          </div>
          <div className="mt-0.5 text-xs text-slate-400">{offline ? t("offlineOn") : t("offlineOff")}</div>
        </div>
      </div>

      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          onClick={() => void checkUpdates()}
          disabled={!connected || offline || updating}
          title={offline ? t("onlineDisabledOffline") : undefined}
          className="inline-flex items-center gap-2 rounded-full bg-guard-green px-5 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
        >
          {updating ? <Loader2 size={16} className="animate-spin" /> : <CloudDownload size={16} />}
          {updating ? t("checking") : t("checkNow")}
        </button>
        <button
          type="button"
          onClick={() => void importOfflineBundle()}
          disabled={!connected || importing}
          className="inline-flex items-center gap-2 rounded-full border border-slate-300 bg-white px-5 py-2.5 text-sm font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green disabled:opacity-50"
        >
          {importing ? <Loader2 size={16} className="animate-spin" /> : <FolderInput size={16} />}
          {importing ? t("importing") : t("importOffline")}
        </button>
      </div>
      {offline && <div className="text-sm text-amber-600">{t("onlineDisabledOffline")}</div>}
      <p className="text-xs text-slate-500">{t("sigAutoUpdateHint")}</p>
      <p className="text-xs text-slate-400">{t("importDesc")}</p>

      {/* Application self-update check (offline-safe via daemon IPC) */}
      <Section title={t("appUpdateTitle")} icon={<CloudDownload size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-[220px] flex-1">
            <p className="text-sm text-slate-600">{t("appUpdateDesc")}</p>
            {appUpdate && (
              <div
                className={`mt-1.5 text-sm font-semibold ${
                  appUpdate.updateAvailable ? "text-guard-green" : "text-slate-600"
                }`}
              >
                {appUpdate.updateAvailable
                  ? t("appUpdateAvailable", {
                      latest: appUpdate.latestVersion,
                      current: appUpdate.currentVersion,
                    })
                  : t("appUpdateUpToDate", { ver: appUpdate.currentVersion })}
              </div>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {appUpdate?.updateAvailable && (
              <>
                <button
                  type="button"
                  disabled={!connected || offline || downloadingAppUpdate}
                  onClick={() => void downloadAndInstallAppUpdate(appUpdate.latestVersion)}
                  className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
                >
                  {downloadingAppUpdate ? (
                    <Loader2 size={15} className="animate-spin" />
                  ) : (
                    <Download size={15} />
                  )}
                  {downloadingAppUpdate ? t("appUpdateDownloading") : t("appUpdateAutoInstall")}
                </button>
                <button
                  type="button"
                  onClick={() => void openReleaseUrl(appUpdate.releaseUrl)}
                  className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green"
                >
                  <ExternalLink size={15} />
                  {t("appUpdateDownload")}
                </button>
              </>
            )}
            <button
              type="button"
              onClick={() => void checkAppUpdate(false)}
              disabled={!connected || offline || checkingAppUpdate}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green disabled:opacity-50"
            >
              {checkingAppUpdate && <Loader2 size={14} className="animate-spin" />}
              {checkingAppUpdate ? t("appUpdateChecking") : t("appUpdateCheck")}
            </button>
          </div>
        </div>
      </Section>

      <Section title={t("updateLog")}>
        {updateLog.length === 0 ? (
          <div className="text-sm text-slate-400">{t("updateLogEmpty")}</div>
        ) : (
          <ul className="max-h-56 space-y-2 overflow-auto text-sm">
            {updateLog.map((u, i) => (
              <li key={`${u.at}-${i}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                <span className="shrink-0 font-mono text-xs text-slate-400">{formatDateTime(u.at)}</span>
                <span
                  className={
                    u.tone === "error"
                      ? "text-rose-600"
                      : u.tone === "ok"
                        ? "font-medium text-guard-green"
                        : "text-slate-600"
                  }
                >
                  {localizeDaemonMessage(u.message, lang)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

export function ReportsPanel() {
  const g = useGuard();
  const {
    t,
    lang,
    status,
    config,
    connected,
    quarantine,
    pendingThreats,
    jobs,
    history,
    threats,
    eventLog,
    startupItems,
    auditingStartup,
    runStartupAudit,
    memoryScan,
    scanningMemory,
    runMemoryScan,
    networkAudit,
    auditingNetwork,
    runNetworkAudit,
    postureReport,
    auditingPosture,
    runPostureAudit,
    fixingPostureId,
    applyPostureFix,
    removableDrives,
    loadingDrives,
    refreshRemovableDrives,
    usbRescueResult,
    rescuingUsb,
    rescueUsbDrive,
    clipboardResult,
    inspectingClipboard,
    inspectClipboardNow,
    clearClipboardNow,
    fileAuthReport,
    inspectingFileAuth,
    pickAndInspectFileAuthenticity,
    safeCleanup,
    scanningCleanup,
    runningCleanup,
    scanSafeCleanupNow,
    runSafeCleanupNow,
    processAudit,
    auditingProcesses,
    runProcessAudit,
    hostsAudit,
    auditingHosts,
    resettingHosts,
    runHostsAudit,
    resetHostsFile,
    openVirusTotal,
    quarantineDirectFile,
    scanTypeLabel,
  } = g;
  const visibleThreats = threats.slice(0, 50);
  const offline = status?.offline_mode ?? config?.offline_mode ?? false;
  const flaggedStartupCount = (startupItems ?? []).filter((item) => {
    const cls = item.scan_verdict ? verdictClass(item.scan_verdict) : null;
    return cls === "malicious" || cls === "suspicious" || !!item.suspicious_reason;
  }).length;

  useEffect(() => {
    if (connected) void refreshRemovableDrives();
  }, [connected]);

  const eventKindLabel = (kind: string): string => {
    switch (kind) {
      case "ThreatDetected":
        return t("eventKindThreat");
      case "ScanStarted":
        return t("eventKindScanStart");
      case "ScanCompleted":
        return t("eventKindScanDone");
      case "UpdateStatus":
        return t("eventKindUpdate");
      case "ShieldAlert":
        return t("eventKindShield");
      case "Connection":
        return t("eventKindConnection");
      default:
        return kind;
    }
  };

  return (
    <div className="space-y-5">
      {/* System protection overview (replaces Dark Command Dashboard metrics with fluid responsive cards) */}
      <Section title={t("systemOverview")} icon={<Activity size={16} className="text-guard-green" />}>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <MetricCard
            icon={<ShieldCheck size={15} />}
            label={t("cardShield")}
            value={!connected ? t("offline") : pendingThreats.length > 0 ? t("degraded") : t("armed")}
            sub={offline ? t("airGapped") : connected ? t("online") : undefined}
            tone={!connected ? "muted" : pendingThreats.length > 0 ? "warn" : "green"}
          />
          <MetricCard
            icon={<Clock size={15} />}
            label={t("cardUptime")}
            value={status ? formatUptime(status.uptime_seconds, lang) : "—"}
            sub={status ? `v${status.version}` : undefined}
          />
          <MetricCard
            icon={<Database size={15} />}
            label={t("cardDb")}
            value={status && status.db_version ? `v${status.db_version}` : "—"}
            sub={dbVersionDate(status?.db_version) ?? undefined}
            mono
          />
          <MetricCard
            icon={<Cpu size={15} />}
            label={t("cardJobs")}
            value={status ? String(status.active_scan_jobs) : "—"}
            tone={(status?.active_scan_jobs ?? 0) > 0 ? "green" : "default"}
          />
          <MetricCard
            icon={<ShieldAlert size={15} />}
            label={t("cardQuarantine")}
            value={String(quarantine.length)}
            tone={quarantine.length > 0 ? "warn" : "default"}
          />
        </div>
      </Section>

      {/* Active live scan jobs (if any) */}
      {jobs.length > 0 && (
        <Section title={t("liveScanTitle")} icon={<Loader2 size={16} className="animate-spin text-guard-green" />}>
          <ul className="space-y-3">
            {jobs.map((job) => {
              const rate = job.rateHistory.length > 0 ? job.rateHistory[job.rateHistory.length - 1]! : 0;
              return (
                <li key={job.jobId} className="rounded-xl border border-emerald-200/70 bg-white p-4 shadow-sm">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-800">{scanTypeLabel(job.scanType)}</div>
                      <div className="mt-0.5 text-xs text-slate-500">
                        {t("telemetryScanned")}：{job.scannedFiles.toLocaleString()} · {t("telemetryThreats")}：{job.threatsFound} ·{" "}
                        {t("telemetryThroughput")}：{rate.toLocaleString()} /s · {t("telemetryElapsed")}：
                        {formatDuration(Date.now() - job.startedAt)}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={job.cancelling}
                      onClick={() => void g.cancelScan(job.jobId)}
                      className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-3.5 py-1.5 text-xs font-semibold text-slate-600 hover:border-rose-300 hover:text-rose-600 disabled:opacity-50"
                    >
                      <Square size={10} fill="currentColor" />
                      {t("heroStop")}
                    </button>
                  </div>
                  {job.currentPath && (
                    <div
                      className="mt-2 truncate font-mono text-xs text-slate-400"
                      title={safeDisplay(job.currentPath)}
                    >
                      {safeDisplay(job.currentPath)}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </Section>
      )}

      <Section title={t("threatListTitle")} icon={<ShieldAlert size={16} className="text-rose-500" />}>
        {visibleThreats.length === 0 ? (
          <div className="text-sm text-slate-400">{t("threatListEmpty")}</div>
        ) : (
          <ul className="space-y-2">
            {visibleThreats.map((th) => (
              <li key={th.key} className="flex flex-wrap items-center gap-3 rounded-xl bg-white p-3 shadow-sm">
                <div className="min-w-[200px] flex-1">
                  <div className="text-sm font-semibold text-slate-800">
                    <SafeText text={threatName(th.report.verdict)} />
                  </div>
                  <SafeText text={th.report.path} title className="selectable block truncate font-mono text-xs text-slate-500" />
                  {th.report.sha256 && (
                    <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-slate-400">
                      <span className="selectable truncate">{th.report.sha256}</span>
                      <button
                        type="button"
                        onClick={() => void openVirusTotal(th.report.sha256!)}
                        className="inline-flex shrink-0 items-center gap-1 rounded-full border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-600 hover:border-guard-green hover:text-guard-green"
                      >
                        <ExternalLink size={10} />
                        {t("openVirusTotal")}
                      </button>
                    </div>
                  )}
                </div>
                {th.status === "pending" ? (
                  <div className="flex shrink-0 gap-1.5">
                    <button
                      type="button"
                      disabled={th.busy}
                      onClick={() => void g.quarantineThreat(th.key)}
                      className="inline-flex items-center gap-1 rounded-full bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                    >
                      {th.busy && <Loader2 size={12} className="animate-spin" />}
                      {t("quarantine")}
                    </button>
                    <button
                      type="button"
                      onClick={() => g.ignoreThreat(th.key)}
                      className="rounded-full px-3 py-1.5 text-xs text-slate-500 hover:bg-slate-100"
                    >
                      {t("ignore")}
                    </button>
                  </div>
                ) : (
                  <span className="shrink-0 text-xs text-slate-400">
                    {th.status === "quarantined"
                      ? t("quarantined")
                      : th.status === "auto"
                        ? t("autoQuarantined")
                        : t("ignored")}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </Section>

      {/* Windows Security Posture Health Check 0-100 (v1.8.0) */}
      <Section title={t("postureTitle")} icon={<Gauge size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("postureDesc")}</p>
          </div>
          <button
            type="button"
            disabled={!connected || auditingPosture}
            onClick={() => void runPostureAudit()}
            className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
          >
            {auditingPosture ? <Loader2 size={14} className="animate-spin" /> : <Gauge size={14} />}
            {auditingPosture ? t("postureRunning") : t("postureRun")}
          </button>
        </div>

        {postureReport === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("postureEmpty")}
          </div>
        ) : (
          <div className="mt-3 space-y-3">
            <div className="flex flex-wrap items-center gap-4 rounded-xl border border-slate-200/80 bg-white p-4">
              <div
                className={[
                  "flex h-16 w-16 shrink-0 flex-col items-center justify-center rounded-2xl font-mono font-bold",
                  postureReport.score >= 85
                    ? "bg-emerald-50 text-guard-green"
                    : postureReport.score >= 70
                      ? "bg-amber-50 text-amber-700"
                      : "bg-rose-50 text-rose-600",
                ].join(" ")}
              >
                <span className="text-2xl leading-none">{postureReport.score}</span>
                <span className="mt-0.5 text-[10px] font-semibold">/ 100</span>
              </div>
              <div>
                <div className="text-sm font-bold text-slate-800">
                  {t("postureScoreLabel")} · {t("postureGradeLabel", { grade: postureReport.grade })}
                </div>
                <div className="mt-0.5 text-xs text-slate-400">{formatDateTime(postureReport.checked_at)}</div>
              </div>
            </div>
            <ul className="space-y-2">
              {postureReport.checks.map((chk) => {
                const badgeCls =
                  chk.status === "pass"
                    ? "bg-emerald-100 text-emerald-700"
                    : chk.status === "warn"
                      ? "bg-amber-100 text-amber-800"
                      : "bg-rose-100 text-rose-700";
                const badgeText =
                  chk.status === "pass"
                    ? t("posturePass")
                    : chk.status === "warn"
                      ? t("postureWarn")
                      : t("postureFail");
                const detail = lang === "zh-TW" ? chk.detail_zh : chk.detail_en;
                const remediation = lang === "zh-TW" ? chk.remediation_zh : chk.remediation_en;
                return (
                  <li
                    key={chk.id}
                    className="rounded-xl border border-slate-200/70 bg-white p-3 text-xs shadow-sm"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-800">{detail}</span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-slate-400">
                          {chk.score}/{chk.max_score}
                        </span>
                        <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${badgeCls}`}>
                          {badgeText}
                        </span>
                        {chk.fixable && chk.status !== "pass" && (
                          <button
                            type="button"
                            disabled={!connected || fixingPostureId !== null}
                            onClick={() => void applyPostureFix(chk.id)}
                            className="inline-flex items-center gap-1 rounded-full bg-guard-green px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-guard-green-dark disabled:opacity-50"
                          >
                            {fixingPostureId === chk.id ? (
                              <Loader2 size={11} className="animate-spin" />
                            ) : (
                              <Wrench size={11} />
                            )}
                            {fixingPostureId === chk.id ? t("postureFixing") : t("postureFixBtn")}
                          </button>
                        )}
                      </div>
                    </div>
                    {remediation && <div className="mt-1 font-medium text-amber-700">{remediation}</div>}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </Section>

      {/* USB Hidden-Folder One-Click Rescue (v1.10.0) */}
      <Section title={t("usbRescueTitle")} icon={<HardDrive size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("usbRescueDesc")}</p>
          </div>
          <button
            type="button"
            disabled={!connected || loadingDrives}
            onClick={() => void refreshRemovableDrives()}
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green disabled:opacity-50"
          >
            {loadingDrives ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
            {loadingDrives ? t("usbRescueRefreshing") : t("usbRescueRefresh")}
          </button>
        </div>

        {removableDrives.length === 0 ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-4 text-center text-xs text-slate-400">
            {t("usbRescueNone")}
          </div>
        ) : (
          <div className="mt-3 flex flex-wrap gap-2">
            {removableDrives.map((drive) => (
              <button
                key={drive}
                type="button"
                disabled={!connected || rescuingUsb}
                onClick={() => void rescueUsbDrive(drive)}
                className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
              >
                {rescuingUsb ? <Loader2 size={13} className="animate-spin" /> : <HardDrive size={13} />}
                {rescuingUsb ? t("usbRescueRunning") : t("usbRescueAction", { drive })}
              </button>
            ))}
          </div>
        )}

        {usbRescueResult && (
          <div className="mt-3 space-y-2">
            <div className="rounded-xl border border-emerald-200/80 bg-emerald-50/70 p-3.5 text-xs text-emerald-900">
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
                <span>
                  {usbRescueResult.unhidden_folders === 0 &&
                  usbRescueResult.unhidden_files === 0 &&
                  usbRescueResult.quarantined_lures === 0 &&
                  (usbRescueResult.detected_lures ?? 0) === 0
                    ? t("usbRescueNothingHidden")
                    : t("usbRescueSummary", {
                        drive: usbRescueResult.drive_root,
                        folders: usbRescueResult.unhidden_folders,
                        files: usbRescueResult.unhidden_files,
                        lures: usbRescueResult.quarantined_lures,
                        skipped: usbRescueResult.skipped_system,
                        ms: usbRescueResult.duration_ms,
                      })}
                </span>
              </div>
              {usbRescueResult.rescued_names.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {usbRescueResult.rescued_names.slice(0, 12).map((name, i) => (
                    <span
                      key={`${name}-${i}`}
                      className="rounded-md bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700 shadow-xs"
                    >
                      <SafeText text={name} />
                    </span>
                  ))}
                </div>
              )}
            </div>
            {(usbRescueResult.failed_lures ?? 0) > 0 && (
              <div className="rounded-xl border border-amber-300 bg-amber-50/80 p-3 text-xs text-amber-900">
                <div className="font-semibold">
                  {t("usbRescueFailedLures", { failed: usbRescueResult.failed_lures ?? 0 })}
                </div>
                {(usbRescueResult.failed_lure_paths ?? []).length > 0 && (
                  <ul className="mt-1.5 space-y-1 font-mono text-[11px] text-amber-800">
                    {(usbRescueResult.failed_lure_paths ?? []).map((p, idx) => (
                      <li key={`${p}-${idx}`}>
                        <SafeText text={p} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        )}
      </Section>

      {/* Clipboard Anti-ClickFix Inspector (v1.10.0) */}
      <Section title={t("clipboardTitle")} icon={<ClipboardCheck size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("clipboardDesc")}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!connected || inspectingClipboard}
              onClick={() => void inspectClipboardNow()}
              className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
            >
              {inspectingClipboard ? <Loader2 size={13} className="animate-spin" /> : <ClipboardCheck size={13} />}
              {inspectingClipboard ? t("clipboardInspecting") : t("clipboardInspect")}
            </button>
            <button
              type="button"
              disabled={!connected}
              onClick={() => void clearClipboardNow()}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:border-rose-300 hover:text-rose-600 disabled:opacity-50"
            >
              <Trash2 size={13} />
              {t("clipboardClear")}
            </button>
          </div>
        </div>

        {clipboardResult === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-4 text-center text-xs text-slate-400">
            {t("clipboardEmpty")}
          </div>
        ) : !clipboardResult.threat_detected ? (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-3 text-xs font-medium text-emerald-800">
            <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
            <span>{t("clipboardClean")}</span>
          </div>
        ) : (
          <div
            className={[
              "mt-3 rounded-xl border p-3.5 text-xs",
              clipboardResult.risk_level === "suspicious"
                ? "border-amber-300 bg-amber-50/70 text-amber-900"
                : "border-rose-300 bg-rose-50/70 text-rose-900",
            ].join(" ")}
          >
            <div
              className={[
                "flex flex-wrap items-center justify-between gap-2 font-semibold",
                clipboardResult.risk_level === "suspicious" ? "text-amber-800" : "text-rose-700",
              ].join(" ")}
            >
              <span>
                {lang === "en"
                  ? (clipboardResult.reason_en ?? clipboardResult.reason_zh)
                  : (clipboardResult.reason_zh ?? clipboardResult.reason_en)}
              </span>
              {clipboardResult.threat_type && (
                <span
                  className={[
                    "rounded-full px-2.5 py-0.5 font-mono text-[11px]",
                    clipboardResult.risk_level === "suspicious"
                      ? "bg-amber-100 text-amber-800"
                      : "bg-rose-100 text-rose-700",
                  ].join(" ")}
                >
                  {clipboardResult.threat_type}
                </span>
              )}
            </div>
            {clipboardResult.snippet_preview && (
              <div className="mt-1.5 rounded-lg bg-white/90 px-2.5 py-1.5 font-mono text-[11px] text-slate-700 break-all">
                <SafeText text={clipboardResult.snippet_preview} />
              </div>
            )}
            {clipboardResult.risk_level !== "suspicious" && (
              <div className="mt-2 font-medium text-rose-800">{t("clipboardDangerHint")}</div>
            )}
          </div>
        )}
      </Section>

      {/* File Authenticity Card: SHA-256 + Offline Authenticode Signer + Scan Verdict (v1.10.0) */}
      <Section title={t("fileAuthTitle")} icon={<FileCheck2 size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("fileAuthDesc")}</p>
          </div>
          <button
            type="button"
            disabled={!connected || inspectingFileAuth}
            onClick={() => void pickAndInspectFileAuthenticity()}
            className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
          >
            {inspectingFileAuth ? <Loader2 size={14} className="animate-spin" /> : <FileCheck2 size={14} />}
            {inspectingFileAuth ? t("fileAuthInspecting") : t("fileAuthPickBtn")}
          </button>
        </div>

        {fileAuthReport === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-4 text-center text-xs text-slate-400">
            {t("fileAuthEmpty")}
          </div>
        ) : (
          (() => {
            const vCls = verdictClass(fileAuthReport.scan_verdict);
            const signerTone =
              fileAuthReport.signer_status === "trusted_os" ||
              fileAuthReport.signer_status === "trusted_third_party"
                ? "bg-emerald-100 text-emerald-700"
                : fileAuthReport.signer_status === "invalid"
                  ? "bg-rose-100 text-rose-700"
                  : fileAuthReport.signer_status === "unknown"
                    ? "bg-slate-200 text-slate-700"
                    : "bg-amber-100 text-amber-800";
            const signerLabel =
              fileAuthReport.signer_status === "trusted_os"
                ? t("fileAuthSignerOs")
                : fileAuthReport.signer_status === "trusted_third_party"
                  ? t("fileAuthSignerThirdParty")
                  : fileAuthReport.signer_status === "invalid"
                    ? t("fileAuthSignerInvalid")
                    : fileAuthReport.signer_status === "unknown"
                      ? t("fileAuthSignerUnknown")
                      : t("fileAuthSignerUnsigned");
            const verdictTone =
              vCls === "malicious"
                ? "bg-rose-100 text-rose-700"
                : vCls === "suspicious" || vCls === "skipped" || vCls === "error"
                  ? "bg-amber-100 text-amber-800"
                  : "bg-emerald-100 text-emerald-700";
            const verdictText =
              vCls === "malicious"
                ? `${t("fileAuthMalicious")} (${threatName(fileAuthReport.scan_verdict)})`
                : vCls === "suspicious"
                  ? `${t("fileAuthSuspicious")} (${threatName(fileAuthReport.scan_verdict)})`
                  : vCls === "skipped"
                    ? t("fileAuthSkipped")
                    : vCls === "error"
                      ? t("fileAuthError")
                      : t("fileAuthClean");
            return (
              <div className="mt-3 space-y-2 rounded-xl border border-slate-200/80 bg-white p-3.5 text-xs shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <SafeText text={fileAuthReport.file_name} className="text-sm font-bold text-slate-800" />
                    <SafeText
                      text={fileAuthReport.path}
                      title
                      className="selectable mt-0.5 block truncate font-mono text-[11px] text-slate-500"
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${signerTone}`}>
                      {signerLabel}
                    </span>
                    <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${verdictTone}`}>
                      {verdictText}
                    </span>
                    {(vCls === "malicious" || vCls === "suspicious") && (
                      <button
                        type="button"
                        onClick={() =>
                          void quarantineDirectFile(
                            fileAuthReport.path,
                            threatName(fileAuthReport.scan_verdict),
                          )
                        }
                        className="rounded-full bg-rose-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-rose-500"
                      >
                        {t("quarantine")}
                      </button>
                    )}
                  </div>
                </div>
                {fileAuthReport.signer_subject && (
                  <div className="text-slate-600">
                    <span className="font-semibold text-slate-500">{t("fileAuthPublisher")}：</span>
                    <SafeText text={fileAuthReport.signer_subject} className="selectable font-mono text-[11px]" />
                  </div>
                )}
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-500">
                  <span className="font-semibold text-slate-400">SHA-256:</span>
                  <span className="selectable break-all text-slate-700">{fileAuthReport.sha256}</span>
                  <CopyButton text={fileAuthReport.sha256} />
                  <button
                    type="button"
                    onClick={() => void openVirusTotal(fileAuthReport.sha256)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-full border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-600 hover:border-guard-green hover:text-guard-green"
                  >
                    <ExternalLink size={10} />
                    {t("openVirusTotal")}
                  </button>
                </div>
                <div className="text-[11px] text-slate-400">
                  {formatBytes(fileAuthReport.size_bytes)} · {fileAuthReport.duration_ms} ms
                </div>
              </div>
            );
          })()
        )}
      </Section>

      {/* Safe Space Cleaner: %TEMP% & Browser Caches Only (v1.10.0) */}
      <Section title={t("cleanupTitle")} icon={<Sparkles size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("cleanupDesc")}</p>
            <p className="mt-1 text-xs font-medium text-emerald-700">{t("cleanupSafetyNote")}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!connected || scanningCleanup || runningCleanup}
              onClick={() => void scanSafeCleanupNow()}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green disabled:opacity-50"
            >
              {scanningCleanup ? <Loader2 size={13} className="animate-spin" /> : <Search size={13} />}
              {scanningCleanup ? t("cleanupScanning") : t("cleanupScanBtn")}
            </button>
            <button
              type="button"
              disabled={!connected || runningCleanup || scanningCleanup}
              onClick={() => void runSafeCleanupNow()}
              className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
            >
              {runningCleanup ? <Loader2 size={13} className="animate-spin" /> : <Sparkles size={13} />}
              {runningCleanup ? t("cleanupRunning") : t("cleanupRunBtn")}
            </button>
          </div>
        </div>

        {safeCleanup === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-4 text-center text-xs text-slate-400">
            {t("cleanupEmpty")}
          </div>
        ) : (
          <div className="mt-3 space-y-2">
            <div className="flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-2.5 text-xs font-semibold text-emerald-900">
              <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
              <span>
                {safeCleanup.total_files === 0
                  ? t("cleanupZero")
                  : safeCleanup.executed
                    ? t("cleanupDoneStats", {
                        files: safeCleanup.total_files.toLocaleString(),
                        size: formatBytes(safeCleanup.total_bytes),
                        locked: safeCleanup.skipped_locked.toLocaleString(),
                        ms: safeCleanup.duration_ms,
                      })
                    : t("cleanupPreviewStats", {
                        files: safeCleanup.total_files.toLocaleString(),
                        size: formatBytes(safeCleanup.total_bytes),
                        ms: safeCleanup.duration_ms,
                      })}
              </span>
            </div>
            <ul className="space-y-1.5">
              {safeCleanup.categories.map((cat) => (
                <li
                  key={cat.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/70 bg-white px-3.5 py-2.5 text-xs"
                >
                  <span className="font-medium text-slate-700">
                    {lang === "en" ? cat.label_en : cat.label_zh}
                  </span>
                  <span className="font-mono text-slate-600">
                    {cat.file_count.toLocaleString()} · {formatBytes(cat.total_bytes)}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </Section>

      {/* Active Outbound Network & C2 Monitor (v1.8.0) */}
      <Section title={t("netAuditTitle")} icon={<Globe size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("netAuditDesc")}</p>
            {networkAudit && (
              <div className="mt-1 text-xs font-semibold text-slate-700">
                {t("netAuditStats", {
                  total: networkAudit.total_connections,
                  flagged: networkAudit.flagged_count,
                  intel: networkAudit.c2_intel_count.toLocaleString(),
                  domains: (networkAudit.domain_intel_count ?? 0).toLocaleString(),
                  ms: networkAudit.duration_ms,
                })}
              </div>
            )}
          </div>
          <button
            type="button"
            disabled={!connected || auditingNetwork}
            onClick={() => void runNetworkAudit()}
            className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
          >
            {auditingNetwork ? <Loader2 size={14} className="animate-spin" /> : <Globe size={14} />}
            {auditingNetwork ? t("netAuditRunning") : t("netAuditRun")}
          </button>
        </div>

        {networkAudit === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("netAuditEmpty")}
          </div>
        ) : networkAudit.connections.length === 0 ? (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-3 text-xs font-medium text-emerald-800">
            <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
            <span>{t("netAuditNoActive")}</span>
          </div>
        ) : (
          <div className="mt-3 space-y-2">
            {networkAudit.flagged_count === 0 && (
              <div className="flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-2.5 text-xs font-medium text-emerald-800">
                <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
                <span>{t("netAuditClean")}</span>
              </div>
            )}
            <ul className="max-h-72 space-y-2 overflow-auto">
              {networkAudit.connections.map((conn, idx) => {
                const isDanger = conn.risk_level === "malicious";
                const isWarn = conn.risk_level === "suspicious";
                return (
                  <li
                    key={`${conn.pid}-${conn.remote_addr}-${conn.remote_port}-${idx}`}
                    className={[
                      "rounded-xl border bg-white p-3 text-xs shadow-sm",
                      isDanger
                        ? "border-rose-300 bg-rose-50/60"
                        : isWarn
                          ? "border-amber-300 bg-amber-50/40"
                          : "border-slate-200/70",
                    ].join(" ")}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-600">
                          PID {conn.pid}
                        </span>
                        <SafeText text={conn.process_name} className="font-semibold text-slate-800" />
                        <span className="font-mono text-[11px] text-slate-600">
                          {conn.remote_addr}:{conn.remote_port} ({conn.state})
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={[
                            "rounded-full px-2.5 py-0.5 text-[11px] font-semibold",
                            isDanger
                              ? "bg-rose-100 text-rose-700"
                              : isWarn
                                ? "bg-amber-100 text-amber-800"
                                : "bg-emerald-100 text-emerald-700",
                          ].join(" ")}
                        >
                          {isDanger
                            ? t("netRiskMalicious")
                            : isWarn
                              ? t("netRiskSuspicious")
                              : t("netRiskSafe")}
                        </span>
                        {(isDanger || isWarn) && conn.image_path && (
                          <button
                            type="button"
                            onClick={() =>
                              void quarantineDirectFile(
                                conn.image_path!,
                                isDanger ? "Network.C2.FeodoTracker" : "Network.SuspiciousOutbound",
                              )
                            }
                            className="rounded-full bg-rose-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-rose-500"
                          >
                            {t("quarantine")}
                          </button>
                        )}
                      </div>
                    </div>
                    {conn.image_path && (
                      <SafeText
                        text={conn.image_path}
                        title
                        className="selectable mt-1 block truncate font-mono text-[11px] text-slate-500"
                      />
                    )}
                    {conn.risk_reason && (
                      <div className={`mt-1 font-medium ${isDanger ? "text-rose-700" : "text-amber-700"}`}>
                        {conn.risk_reason}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </Section>

      {/* Fake system process hunter / masquerading detection (v1.9.0) */}
      <Section title={t("procAuditTitle")} icon={<UserX size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("procAuditDesc")}</p>
            {processAudit && (
              <div className="mt-1 text-xs font-semibold text-slate-700">
                {t("procAuditStats", {
                  total: processAudit.total_processes,
                  verified: processAudit.verified_system_processes,
                  skipped: processAudit.skipped_protected,
                  flagged: processAudit.flagged_count,
                  ms: processAudit.duration_ms,
                })}
              </div>
            )}
          </div>
          <button
            type="button"
            disabled={!connected || auditingProcesses}
            onClick={() => void runProcessAudit()}
            className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
          >
            {auditingProcesses ? <Loader2 size={14} className="animate-spin" /> : <UserX size={14} />}
            {auditingProcesses ? t("procAuditRunning") : t("procAuditRun")}
          </button>
        </div>

        {processAudit === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("procAuditEmpty")}
          </div>
        ) : processAudit.findings.length === 0 ? (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-3 text-xs font-medium text-emerald-800">
            <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
            <span>{t("procAuditClean")}</span>
          </div>
        ) : (
          <ul className="mt-3 space-y-2">
            {processAudit.findings.map((hit, idx) => {
              const isDanger = hit.risk_level === "malicious";
              return (
                <li
                  key={`${hit.pid}-${hit.process_name}-${idx}`}
                  className={[
                    "rounded-xl border p-3 text-xs shadow-sm",
                    isDanger ? "border-rose-300 bg-rose-50/60" : "border-amber-300 bg-amber-50/40",
                  ].join(" ")}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-bold text-slate-700">
                        PID {hit.pid}
                      </span>
                      <SafeText text={hit.process_name} className="font-semibold text-slate-900" />
                      <span className="font-mono text-[11px] text-slate-600">{hit.signer_status}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span
                        className={[
                          "rounded-full px-2.5 py-0.5 text-[11px] font-semibold",
                          isDanger ? "bg-rose-100 text-rose-700" : "bg-amber-100 text-amber-800",
                        ].join(" ")}
                      >
                        {isDanger ? t("procRiskMalicious") : t("procRiskSuspicious")}
                      </span>
                      {hit.image_path && (
                        <button
                          type="button"
                          onClick={() =>
                            void quarantineDirectFile(
                              hit.image_path!,
                              isDanger ? "Process.Masquerading.SystemBinary" : "Process.TypoSquat.Lookalike",
                            )
                          }
                          className="rounded-full bg-rose-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-rose-500"
                        >
                          {t("quarantine")}
                        </button>
                      )}
                    </div>
                  </div>
                  {hit.image_path && (
                    <SafeText
                      text={hit.image_path}
                      title
                      className="selectable mt-1 block truncate font-mono text-[11px] text-slate-500"
                    />
                  )}
                  <div className={`mt-1 font-medium ${isDanger ? "text-rose-700" : "text-amber-700"}`}>
                    {lang === "en" ? hit.reason_en : hit.reason_zh}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </Section>

      {/* Hosts file hijack & DNS anomaly auditor (v1.9.0) */}
      <Section title={t("hostsAuditTitle")} icon={<FileKey2 size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("hostsAuditDesc")}</p>
            {hostsAudit && (
              <div className="mt-1 text-xs font-semibold text-slate-700">
                {t("hostsAuditStats", {
                  total: hostsAudit.total_entries,
                  flagged: hostsAudit.flagged_count,
                  dns: hostsAudit.dns_servers.length,
                  domains: hostsAudit.domain_intel_count.toLocaleString(),
                  ms: hostsAudit.duration_ms,
                })}
              </div>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!connected || auditingHosts}
              onClick={() => void runHostsAudit()}
              className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
            >
              {auditingHosts ? <Loader2 size={14} className="animate-spin" /> : <FileKey2 size={14} />}
              {auditingHosts ? t("hostsAuditRunning") : t("hostsAuditRun")}
            </button>
            {hostsAudit && hostsAudit.flagged_count > 0 && (
              <button
                type="button"
                disabled={!connected || resettingHosts}
                onClick={() => void resetHostsFile()}
                className="inline-flex items-center gap-1.5 rounded-full bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-rose-500 disabled:opacity-50"
              >
                {resettingHosts ? <Loader2 size={13} className="animate-spin" /> : <RotateCcw size={13} />}
                {resettingHosts ? t("hostsResetRunning") : t("hostsResetBtn")}
              </button>
            )}
          </div>
        </div>

        {hostsAudit === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("hostsAuditEmpty")}
          </div>
        ) : (
          <div className="mt-3 space-y-2.5">
            {hostsAudit.dns_servers.length > 0 && (
              <div className="rounded-xl border border-slate-200/70 bg-white px-3.5 py-2.5 text-xs">
                <span className="font-semibold text-slate-600">{t("hostsAuditDnsLabel")}：</span>
                <span className="selectable font-mono text-slate-700">{hostsAudit.dns_servers.join(", ")}</span>
                {hostsAudit.suspicious_dns_servers.length > 0 && (
                  <div className="mt-1 font-semibold text-rose-700">
                    {t("hostsAuditDnsAlert")} ({hostsAudit.suspicious_dns_servers.join(", ")})
                  </div>
                )}
              </div>
            )}

            {hostsAudit.entries.length === 0 ? (
              <div className="flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-3 text-xs font-medium text-emerald-800">
                <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
                <span>{t("hostsAuditNoEntries")}</span>
              </div>
            ) : (
              <>
                {hostsAudit.flagged_count === 0 && hostsAudit.suspicious_dns_servers.length === 0 && (
                  <div className="flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-2.5 text-xs font-medium text-emerald-800">
                    <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
                    <span>{t("hostsAuditClean")}</span>
                  </div>
                )}
                <ul className="max-h-60 space-y-1.5 overflow-auto">
                  {hostsAudit.entries.map((entry, idx) => {
                    const isDanger = entry.risk_level === "malicious";
                    const isWarn = entry.risk_level === "suspicious";
                    return (
                      <li
                        key={`${entry.line_number}-${entry.hostname}-${idx}`}
                        className={[
                          "rounded-xl border bg-white p-2.5 text-xs shadow-sm",
                          isDanger
                            ? "border-rose-300 bg-rose-50/60"
                            : isWarn
                              ? "border-amber-300 bg-amber-50/40"
                              : "border-slate-200/70",
                        ].join(" ")}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 font-mono">
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-500">
                              L{entry.line_number}
                            </span>
                            <SafeText text={entry.ip} className="font-semibold text-slate-700" />
                            <SafeText text={entry.hostname} className="text-slate-900" />
                          </div>
                          <span
                            className={[
                              "rounded-full px-2 py-0.5 text-[11px] font-semibold",
                              isDanger
                                ? "bg-rose-100 text-rose-700"
                                : isWarn
                                  ? "bg-amber-100 text-amber-800"
                                  : "bg-emerald-100 text-emerald-700",
                            ].join(" ")}
                          >
                            {isDanger
                              ? t("postureFail")
                              : isWarn
                                ? t("netRiskSuspicious")
                                : t("netRiskSafe")}
                          </span>
                        </div>
                        {(entry.reason_zh || entry.reason_en) && (
                          <div className={`mt-1 font-medium ${isDanger ? "text-rose-700" : "text-amber-700"}`}>
                            {lang === "en" ? (entry.reason_en ?? entry.reason_zh) : (entry.reason_zh ?? entry.reason_en)}
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
          </div>
        )}
      </Section>

      {/* Live process memory fileless YARA-X scanner (v1.7.0) */}
      <Section title={t("memoryScanTitle")} icon={<Cpu size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("memoryScanDesc")}</p>
            {memoryScan && (
              <div className="mt-1 text-xs font-semibold text-slate-700">
                {t("memoryScanStats", {
                  procs: memoryScan.scanned_processes,
                  skipped: memoryScan.skipped_processes,
                  regions: memoryScan.scanned_regions,
                  bytes: formatBytes(memoryScan.scanned_bytes),
                  ms: memoryScan.duration_ms,
                })}
              </div>
            )}
          </div>
          <button
            type="button"
            disabled={!connected || scanningMemory}
            onClick={() => void runMemoryScan()}
            className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
          >
            {scanningMemory ? <Loader2 size={14} className="animate-spin" /> : <Cpu size={14} />}
            {scanningMemory ? t("memoryScanRunning") : t("memoryScanRun")}
          </button>
        </div>

        {memoryScan === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("memoryScanEmpty")}
          </div>
        ) : memoryScan.findings.length === 0 ? (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-emerald-200/70 bg-emerald-50/70 px-3.5 py-3 text-xs font-medium text-emerald-800">
            <CheckCircle2 size={15} className="shrink-0 text-guard-green" />
            <span>{t("memoryScanClean")}</span>
          </div>
        ) : (
          <ul className="mt-3 space-y-2">
            {memoryScan.findings.map((hit, idx) => (
              <li
                key={`${hit.pid}-${hit.rule_name}-${idx}`}
                className="rounded-xl border border-rose-300 bg-rose-50/60 p-3 text-xs shadow-sm"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded-md bg-rose-100 px-2 py-0.5 font-mono text-[11px] font-bold text-rose-700">
                      PID {hit.pid}
                    </span>
                    <SafeText text={hit.process_name} className="font-semibold text-slate-900" />
                    <span className="font-mono text-[11px] text-rose-700">{hit.threat_name}</span>
                  </div>
                  {hit.image_path && (
                    <button
                      type="button"
                      onClick={() => void quarantineDirectFile(hit.image_path!, hit.threat_name)}
                      className="rounded-full bg-rose-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-rose-500"
                    >
                      {t("quarantine")}
                    </button>
                  )}
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-600">
                  Rule: {hit.rule_name} · Base: 0x{hit.region_base.toString(16)} ({formatBytes(hit.region_size)})
                </div>
                {hit.image_path && (
                  <SafeText
                    text={hit.image_path}
                    title
                    className="selectable mt-0.5 block truncate font-mono text-[11px] text-slate-500"
                  />
                )}
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={t("startupAuditTitle")} icon={<ListChecks size={16} className="text-guard-green" />}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-[220px] flex-1">
            <p className="text-xs leading-relaxed text-slate-500">{t("startupAuditDesc")}</p>
            {startupItems && (
              <div className="mt-1 text-xs font-semibold text-slate-700">
                {t("startupAuditCount", { n: startupItems.length, risk: flaggedStartupCount })}
              </div>
            )}
          </div>
          <button
            type="button"
            disabled={!connected || auditingStartup}
            onClick={() => void runStartupAudit()}
            className="inline-flex items-center gap-1.5 rounded-full bg-guard-green px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-guard-green-dark disabled:opacity-50"
          >
            {auditingStartup ? <Loader2 size={14} className="animate-spin" /> : <ListChecks size={14} />}
            {auditingStartup ? t("startupAuditRunning") : t("startupAuditRun")}
          </button>
        </div>

        {startupItems === null ? (
          <div className="mt-3 rounded-xl border border-dashed border-slate-200 bg-white/70 py-5 text-center text-xs text-slate-400">
            {t("startupAuditEmpty")}
          </div>
        ) : (
          <ul className="mt-3 max-h-72 space-y-2 overflow-auto">
            {startupItems.map((item, idx) => {
              const cls = item.scan_verdict ? verdictClass(item.scan_verdict) : null;
              const isDanger = cls === "malicious";
              const isWarn = cls === "suspicious" || !!item.suspicious_reason;
              return (
                <li
                  key={`${item.source}-${item.name}-${idx}`}
                  className={[
                    "rounded-xl border bg-white p-3 text-xs shadow-sm",
                    isDanger
                      ? "border-rose-300 bg-rose-50/50"
                      : isWarn
                        ? "border-amber-300 bg-amber-50/40"
                        : "border-slate-200/70",
                  ].join(" ")}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-600">
                        {item.source}
                      </span>
                      <SafeText text={item.name} className="font-semibold text-slate-800" />
                    </div>
                    <div className="flex items-center gap-2">
                      <span
                        className={[
                          "rounded-full px-2.5 py-0.5 text-[11px] font-semibold",
                          isDanger
                            ? "bg-rose-100 text-rose-700"
                            : isWarn
                              ? "bg-amber-100 text-amber-800"
                              : item.scan_verdict
                                ? "bg-emerald-100 text-emerald-700"
                                : "bg-slate-100 text-slate-500",
                        ].join(" ")}
                      >
                        {isDanger
                          ? t("startupDanger")
                          : isWarn
                            ? t("startupWarn")
                            : item.scan_verdict
                              ? t("startupSafe")
                              : t("startupUnscanned")}
                      </span>
                      {(isDanger || isWarn) && item.resolved_path && (
                        <button
                          type="button"
                          onClick={() =>
                            void quarantineDirectFile(
                              item.resolved_path!,
                              item.scan_verdict ? threatName(item.scan_verdict) : "Startup.SuspiciousPersistence",
                            )
                          }
                          className="rounded-full bg-rose-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-rose-500"
                        >
                          {t("quarantine")}
                        </button>
                      )}
                    </div>
                  </div>
                  <SafeText
                    text={item.command}
                    title
                    className="selectable mt-1 block truncate font-mono text-[11px] text-slate-500"
                  />
                  {item.suspicious_reason && (
                    <div className="mt-1 font-medium text-amber-700">{item.suspicious_reason}</div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Section>

      <Section title={t("reportsTitle")}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => void g.exportSecurityReport("html")}
              className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green"
            >
              <Download size={12} />
              {t("exportHtml")}
            </button>
            <button
              type="button"
              onClick={() => void g.exportSecurityReport("csv")}
              className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green"
            >
              <Download size={12} />
              {t("exportCsv")}
            </button>
            <button
              type="button"
              onClick={() => void g.exportSecurityReport("json")}
              className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-semibold text-slate-700 hover:border-guard-green hover:text-guard-green"
            >
              <Download size={12} />
              {t("exportJson")}
            </button>
          </div>
          {history.length > 0 && (
            <button
              type="button"
              disabled={!connected}
              onClick={() => void g.clearScanHistory()}
              className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs text-slate-500 hover:border-rose-300 hover:text-rose-600 disabled:opacity-40"
            >
              <Trash2 size={12} />
              {t("clearHistory")}
            </button>
          )}
        </div>
        {history.length === 0 ? (
          <div className="text-sm text-slate-400">{t("reportsEmpty")}</div>
        ) : (
          <ul className="space-y-2">
            {history.map((s) => (
              <li
                key={s.job_id}
                className="grid grid-cols-2 items-center gap-3 rounded-xl bg-white p-3.5 text-sm shadow-sm sm:grid-cols-[1.5fr_repeat(5,1fr)]"
              >
                <div className="col-span-2 sm:col-span-1">
                  <div className="font-semibold text-slate-800">{scanTypeLabel(s.scan_type)}</div>
                  <div className="text-xs text-slate-400">
                    {formatDateTime(s.completed_at)} · {s.cancelled ? t("repCancelled") : t("repDone")}
                  </div>
                </div>
                <Stat label={t("repScanned")} value={s.scanned_files} />
                <Stat label={t("repThreats")} value={s.threats_found} danger={s.threats_found > 0} />
                <Stat label={t("repSuspicious")} value={s.suspicious_found} warn={s.suspicious_found > 0} />
                <Stat label={t("repSkipped")} value={s.skipped_files} />
                <Stat label={t("repDuration")} value={formatDuration(s.duration_ms)} />
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={t("eventStream")}>
        {eventLog.length === 0 ? (
          <div className="text-sm text-slate-400">{t("eventStreamEmpty")}</div>
        ) : (
          <ul className="max-h-56 space-y-1.5 overflow-auto text-sm">
            {eventLog.slice(0, 30).map((e) => (
              <li key={e.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                <span className="shrink-0 font-mono text-xs text-slate-400">{formatDateTime(e.at).slice(11)}</span>
                <span
                  className={[
                    "shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold",
                    e.tone === "danger"
                      ? "bg-rose-100 text-rose-700"
                      : e.tone === "warn"
                        ? "bg-amber-100 text-amber-700"
                        : e.tone === "ok"
                          ? "bg-emerald-100 text-emerald-700"
                          : "bg-sky-100 text-sky-700",
                  ].join(" ")}
                >
                  {eventKindLabel(e.kind)}
                </span>
                <span className="min-w-0 flex-1 break-all text-slate-600">{localizeDaemonMessage(e.text, lang)}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

function MetricCard({
  icon,
  label,
  value,
  sub,
  tone = "default",
  mono,
}: {
  icon: ReactNode;
  label: string;
  value: string;
  sub?: string;
  tone?: "default" | "green" | "warn" | "muted";
  mono?: boolean;
}) {
  const toneClass =
    tone === "green"
      ? "text-guard-green"
      : tone === "warn"
        ? "text-amber-600"
        : tone === "muted"
          ? "text-slate-400"
          : "text-slate-800";
  return (
    <div className="min-w-0 rounded-xl border border-slate-200/70 bg-white p-3.5 shadow-xs">
      <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
        <span className="truncate">{label}</span>
        <span className="shrink-0 text-slate-400">{icon}</span>
      </div>
      <div className={`mt-1.5 break-all text-lg font-semibold ${toneClass} ${mono ? "font-mono text-base" : ""}`}>
        {value}
      </div>
      {sub && <div className="mt-0.5 truncate text-[11px] text-slate-400">{sub}</div>}
    </div>
  );
}

function Stat({ label, value, danger, warn }: { label: string; value: string | number; danger?: boolean; warn?: boolean }) {
  return (
    <div>
      <div className="text-[11px] text-slate-400">{label}</div>
      <div
        className={`font-semibold tabular-nums ${danger ? "text-rose-600" : warn ? "text-amber-600" : "text-slate-700"}`}
      >
        {typeof value === "number" ? value.toLocaleString() : value}
      </div>
    </div>
  );
}

export function AboutPanel() {
  const { t, status, endpoint } = useGuard();
  return (
    <div className="space-y-5">
      <div className="flex items-center gap-4">
        <ShieldLogo size={64} />
        <div>
          <div className="text-xl font-semibold text-slate-800">Studio0808 Guard</div>
          <div className="text-sm text-slate-500">com.studio0808.guard · MPL-2.0</div>
        </div>
      </div>
      <p className="text-sm leading-relaxed text-slate-600">{t("aboutDesc")}</p>
      <Section title={t("aboutTitle")}>
        <dl className="grid grid-cols-1 gap-y-2 text-sm sm:grid-cols-[140px_1fr]">
          <dt className="text-slate-400">{t("aboutUi")}</dt>
          <dd className="font-mono text-slate-700">v{APP_VERSION}</dd>
          <dt className="text-slate-400">{t("aboutDaemon")}</dt>
          <dd className="font-mono text-slate-700">{status ? `v${status.version}` : "—"}</dd>
          <dt className="text-slate-400">{t("aboutEndpoint")}</dt>
          <dd className="selectable font-mono break-all text-slate-700">{endpoint || "—"}</dd>
        </dl>
      </Section>
      <Section title={t("aboutTipsTitle")}>
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">
          <li>{t("aboutTip1")}</li>
          <li>{t("aboutTip2")}</li>
          <li>{t("aboutTip3")}</li>
        </ul>
      </Section>
    </div>
  );
}
