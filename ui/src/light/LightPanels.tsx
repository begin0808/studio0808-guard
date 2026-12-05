// SPDX-License-Identifier: MPL-2.0
// Clean white rounded sub-pages of the Simple Light persona.

import { useState, type ReactNode } from "react";
import {
  BadgeCheck,
  CheckCircle2,
  CloudDownload,
  FolderInput,
  Info,
  Loader2,
  LockKeyhole,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserX,
} from "lucide-react";
import { dbVersionDate, formatBytes, formatDate, formatDateTime, formatDuration, threatName } from "../lib/format";
import type { QuarantineEntry } from "../lib/types";
import { useGuard } from "../state/GuardContext";
import { CopyButton, SafeText, ShieldLogo, Toggle } from "../components/common";
import { RestoreDialog, ShredDialog } from "../components/VaultDialogs";

function Section({ title, children, icon }: { title: string; children: ReactNode; icon?: ReactNode }) {
  return (
    <section className="rounded-2xl border border-slate-100 bg-slate-50/60 p-5">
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
  badge,
  control,
}: {
  title: string;
  desc: string;
  badge?: string;
  control: ReactNode;
}) {
  return (
    <div className="flex items-center gap-4 border-b border-slate-100 py-4 last:border-b-0">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2 font-medium text-slate-800">
          {title}
          {badge && (
            <span className="rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-600">{badge}</span>
          )}
        </div>
        <div className="mt-0.5 text-sm text-slate-500">{desc}</div>
      </div>
      {control}
    </div>
  );
}

export function SensitivityPicker({ value, onChange, dark }: { value: number; onChange: (v: number) => void; dark?: boolean }) {
  const { t, connected } = useGuard();
  const opts: Array<[number, string]> = [
    [1, t("sensConservative")],
    [2, t("sensBalanced")],
    [3, t("sensAggressive")],
  ];
  return (
    <div className={`inline-flex rounded-full p-1 ${dark ? "bg-slate-800" : "bg-slate-100"}`} role="radiogroup">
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
              ? dark
                ? "bg-emerald-500 font-semibold text-slate-950"
                : "bg-white font-semibold text-guard-green shadow"
              : dark
                ? "text-slate-400 hover:text-slate-200"
                : "text-slate-500 hover:text-slate-700",
          ].join(" ")}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function ProtectionPanel() {
  const { t, config, patchConfig, connected, status } = useGuard();
  const cfg = config;
  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-500">{t("protectionDesc")}</p>
      <Section title={t("protectionTitle")} icon={<ShieldCheck size={16} className="text-guard-green" />}>
        <SettingRow
          title={t("realtime")}
          desc={t("realtimeDesc")}
          badge={t("phase2")}
          control={
            <Toggle
              label={t("realtime")}
              checked={!!cfg?.realtime_hot_folders_enabled}
              disabled={!connected || !cfg}
              onChange={(v) => void patchConfig({ realtime_hot_folders_enabled: v })}
            />
          }
        />
        <SettingRow
          title={t("canary")}
          desc={t("canaryDesc")}
          badge={t("phase2")}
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
      {status && (
        <div className="flex gap-3 text-xs text-slate-500">
          <span>
            {t("realtime")}: {status.realtime_shield_active ? t("shieldActive") : t("shieldInactive")}
          </span>
          <span>·</span>
          <span>
            {t("canary")}: {status.canary_shield_active ? t("shieldActive") : t("shieldInactive")}
          </span>
        </div>
      )}
    </div>
  );
}

export function PrivacyPanel() {
  const { t, config, patchConfig, connected } = useGuard();
  const offline = !!config?.offline_mode;
  return (
    <div className="space-y-5">
      <div
        className={[
          "flex items-center gap-5 rounded-2xl border p-6 transition",
          offline ? "border-emerald-200 bg-emerald-50" : "border-slate-200 bg-white",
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
        <div className="min-w-0 flex-1">
          <div className="text-xl font-semibold text-slate-800">🔒 {t("offlineTitle")}</div>
          <p className="mt-1 text-sm leading-relaxed text-slate-600">{t("offlineDesc")}</p>
          <div className={`mt-2 text-sm font-medium ${offline ? "text-guard-green" : "text-slate-500"}`}>
            {offline ? t("offlineOn") : t("offlineOff")}
          </div>
        </div>
        <div className="scale-125">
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
          <dl className="space-y-2 text-sm">
            <div>
              <dt className="text-xs text-slate-400">{t("cloudEndpoint")}</dt>
              <dd className="selectable break-all font-mono text-slate-600">{config.cloud_endpoint_url}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-400">{t("updateEndpoint")}</dt>
              <dd className="selectable break-all font-mono text-slate-600">{config.update_manifest_url}</dd>
            </div>
          </dl>
        </Section>
      )}
    </div>
  );
}

export function VaultPanel() {
  const { t, quarantine } = useGuard();
  const [restoring, setRestoring] = useState<QuarantineEntry | null>(null);
  const [shredding, setShredding] = useState<QuarantineEntry | null>(null);
  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-500">{t("vaultDesc")}</p>
      {quarantine.length === 0 ? (
        <div className="flex flex-col items-center gap-3 rounded-2xl border border-dashed border-slate-200 py-14 text-slate-400">
          <ShieldCheck size={42} strokeWidth={1.4} />
          {t("vaultEmpty")}
        </div>
      ) : (
        <>
          <div className="text-xs text-slate-400">{t("vaultCount", { n: quarantine.length })}</div>
          <ul className="space-y-3">
            {quarantine.map((e) => (
              <li key={e.id} className="rounded-2xl border border-slate-100 bg-white p-4 shadow-sm">
                <div className="flex items-start gap-3">
                  <ShieldAlert size={20} className="mt-0.5 shrink-0 text-rose-500" />
                  <div className="min-w-0 flex-1">
                    <div className="font-semibold text-slate-800">
                      <SafeText text={e.threat_name} />
                    </div>
                    <SafeText text={e.original_path} title className="selectable mt-0.5 block truncate font-mono text-xs text-slate-500" />
                    <div className="mt-1 flex items-center gap-1 font-mono text-[11px] text-slate-400">
                      <span className="selectable truncate">{e.sha256}</span>
                      <CopyButton text={e.sha256} />
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                      {formatDateTime(e.quarantined_at)} · {formatBytes(e.original_size_bytes)}
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-col gap-1.5">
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
                      disabled
                      title={t("excludeUnavailable")}
                      className="inline-flex items-center gap-1.5 rounded-full border border-slate-100 px-3 py-1.5 text-xs text-slate-300"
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
        </>
      )}
      <RestoreDialog entry={restoring} onClose={() => setRestoring(null)} />
      <ShredDialog entry={shredding} onClose={() => setShredding(null)} />
    </div>
  );
}

export function UpdatePanel() {
  const { t, status, config, lastUpdateCheck, updating, importing, checkUpdates, importOfflineBundle, updateLog, connected } =
    useGuard();
  const offline = !!config?.offline_mode;
  const ver = status?.db_version ?? 0;
  return (
    <div className="space-y-5">
      <div className="flex items-center gap-5 rounded-2xl border border-emerald-100 bg-emerald-50/70 p-5">
        <div className="relative">
          <ShieldLogo size={56} />
          <CheckCircle2 size={22} className="absolute -right-1 -bottom-1 rounded-full bg-white text-guard-green" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-lg font-semibold text-slate-800">{t("sigTitle")}</div>
          <p className="mt-0.5 text-sm text-slate-600">{t("sigDesc")}</p>
          <div className="mt-1 text-xs font-medium text-guard-green">✓ {t("sigChecks")}</div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-100 bg-white p-4">
          <div className="text-xs text-slate-400">{t("currentDb")}</div>
          <div className="mt-1 font-mono text-2xl font-semibold text-slate-800">{ver ? `v${ver}` : "—"}</div>
          <div className="text-xs text-slate-400">{dbVersionDate(ver) ?? ""}</div>
        </div>
        <div className="rounded-2xl border border-slate-100 bg-white p-4">
          <div className="text-xs text-slate-400">{t("lastCheck")}</div>
          <div className="mt-1 text-2xl font-semibold text-slate-800">{lastUpdateCheck ? formatDate(lastUpdateCheck) : "—"}</div>
          <div className="text-xs text-slate-400">{lastUpdateCheck ? formatDateTime(lastUpdateCheck) : ""}</div>
        </div>
      </div>

      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          onClick={() => void checkUpdates()}
          disabled={!connected || offline || updating}
          title={offline ? t("onlineDisabledOffline") : undefined}
          className="inline-flex items-center gap-2 rounded-full bg-guard-green px-5 py-2.5 text-sm font-semibold text-white shadow hover:bg-guard-green-dark disabled:opacity-50"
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
      <p className="text-xs text-slate-400">{t("importDesc")}</p>

      <Section title={t("updateLog")}>
        {updateLog.length === 0 ? (
          <div className="text-sm text-slate-400">{t("updateLogEmpty")}</div>
        ) : (
          <ul className="max-h-48 space-y-1.5 overflow-auto text-sm">
            {updateLog.map((u, i) => (
              <li key={`${u.at}-${i}`} className="flex gap-3">
                <span className="shrink-0 font-mono text-xs text-slate-400">{formatDateTime(u.at)}</span>
                <span
                  className={
                    u.tone === "error" ? "text-rose-600" : u.tone === "ok" ? "text-guard-green" : "text-slate-600"
                  }
                >
                  {u.message}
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
  const { t, history, threats, scanTypeLabel } = g;
  const visibleThreats = threats.slice(0, 50);
  return (
    <div className="space-y-5">
      <Section title={t("threatListTitle")} icon={<ShieldAlert size={16} className="text-rose-500" />}>
        {visibleThreats.length === 0 ? (
          <div className="text-sm text-slate-400">{t("threatListEmpty")}</div>
        ) : (
          <ul className="space-y-2">
            {visibleThreats.map((th) => (
              <li key={th.key} className="flex items-center gap-3 rounded-xl bg-white p-3 shadow-sm">
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-slate-800">
                    <SafeText text={threatName(th.report.verdict)} />
                  </div>
                  <SafeText text={th.report.path} title className="selectable block truncate font-mono text-xs text-slate-500" />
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

      <Section title={t("reportsTitle")}>
        {history.length === 0 ? (
          <div className="text-sm text-slate-400">{t("reportsEmpty")}</div>
        ) : (
          <ul className="space-y-2">
            {history.map((s) => (
              <li key={s.job_id} className="grid grid-cols-[1.4fr_repeat(5,1fr)] items-center gap-2 rounded-xl bg-white p-3 text-sm shadow-sm">
                <div>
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
        <dl className="grid grid-cols-[140px_1fr] gap-y-2 text-sm">
          <dt className="text-slate-400">{t("aboutUi")}</dt>
          <dd className="font-mono text-slate-700">v0.1.0</dd>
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
