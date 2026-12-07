// SPDX-License-Identifier: MPL-2.0
// Unified Simple Light interface: responsive fluid layout that scales smoothly
// from compact laptops to full-screen maximised displays without ever clipping
// the footer, containing all protection, privacy, vault, update and advanced
// telemetry/reporting tools in one cohesive bright design.

import { useState, type ReactNode } from "react";
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  ArrowUpCircle,
  BarChart3,
  CheckCircle2,
  CircleHelp,
  FolderSearch,
  Globe,
  Loader2,
  LockKeyhole,
  PauseCircle,
  Play,
  RefreshCcw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  XOctagon,
} from "lucide-react";
import { dbVersionDate, formatDate, formatDateTime, safeDisplay } from "../lib/format";
import { useGuard } from "../state/GuardContext";
import { Modal, SafeText, ShieldLogo } from "../components/common";
import { DaemonBanner } from "../components/DaemonBanner";
import { HeroScan } from "./HeroScan";
import { AboutPanel, PrivacyPanel, ProtectionPanel, ReportsPanel, UpdatePanel, VaultPanel } from "./LightPanels";

type Panel = "protection" | "privacy" | "vault" | "update" | "reports" | "about";

export const APP_VERSION = "1.10.1";

export function LightShell() {
  const g = useGuard();
  const { t, status, frozenProcesses } = g;
  const [panel, setPanel] = useState<Panel | null>(null);
  const [frozenModalDismissed, setFrozenModalDismissed] = useState(false);
  const [frozenBusyPid, setFrozenBusyPid] = useState<number | null>(null);
  const activeFrozen = frozenProcesses[0] ?? null;
  const showFrozenModal = !!activeFrozen && !frozenModalDismissed;

  const titles: Record<Panel, string> = {
    protection: t("tileProtection"),
    privacy: t("tilePrivacy"),
    vault: t("tileVault"),
    update: t("tileUpdate"),
    reports: t("tileReports"),
    about: t("aboutTitle"),
  };

  const displayVersion = status?.version ?? APP_VERSION;

  return (
    <div className="flex h-screen w-full flex-col overflow-hidden bg-white text-slate-800">
      {/* Top toolbar */}
      <header className="relative z-20 flex h-14 shrink-0 items-center justify-between border-b border-slate-200/70 bg-guard-mist px-4 sm:px-6">
        <button
          type="button"
          onClick={() => setPanel(null)}
          className="flex items-center gap-2.5 rounded-xl px-1 py-1 text-left transition hover:opacity-90"
        >
          <ShieldLogo size={28} />
          <span className="text-[17px] font-semibold tracking-tight text-slate-800">Studio0808 Guard</span>
        </button>

        <div className="flex items-center gap-1.5">
          {g.appUpdate?.updateAvailable && (
            <button
              type="button"
              onClick={() => setPanel("update")}
              className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800 transition hover:bg-emerald-200"
            >
              <ArrowUpCircle size={14} />
              <span>v{g.appUpdate.latestVersion}</span>
            </button>
          )}
          <IconButton title={t("langToggleTitle")} onClick={g.toggleLang}>
            <Globe size={18} />
            <span className="ml-1 text-xs font-semibold">{t("langToggle")}</span>
          </IconButton>
          <IconButton title={t("about")} onClick={() => setPanel("about")}>
            <CircleHelp size={18} />
          </IconButton>
        </div>
      </header>

      {/* Urgent banner when ransomware canary shield has suspended a suspicious process */}
      {frozenProcesses.length > 0 && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-rose-200 bg-rose-600 px-4 py-2 text-xs font-semibold text-white sm:px-6">
          <span className="inline-flex items-center gap-2">
            <ShieldAlert size={16} className="shrink-0" />
            <span>{t("frozenBannerTitle", { n: frozenProcesses.length })}</span>
          </span>
          <button
            type="button"
            onClick={() => setFrozenModalDismissed(false)}
            className="rounded-full bg-white px-3 py-1 text-xs font-bold text-rose-700 hover:bg-rose-50"
          >
            {t("frozenBannerBtn")}
          </button>
        </div>
      )}

      {/* Amber banner when real-time folder shield is temporarily paused */}
      {status?.realtime_paused_until && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-amber-200 bg-amber-50 px-4 py-2 text-xs font-semibold text-amber-900 sm:px-6">
          <span className="inline-flex items-center gap-2">
            <PauseCircle size={15} className="shrink-0 text-amber-600" />
            <span>
              {t("realtimePausedBanner", {
                until: formatDateTime(status.realtime_paused_until),
              })}
            </span>
          </span>
          <button
            type="button"
            onClick={() => void g.resumeRealtime()}
            className="rounded-full bg-amber-600 px-3 py-1 text-xs font-semibold text-white hover:bg-amber-700"
          >
            {t("realtimeResumeNow")}
          </button>
        </div>
      )}

      {/* Drag-and-drop full-window scan overlay (v1.7.0) */}
      {g.draggingFiles && (
        <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-emerald-950/35 backdrop-blur-[2px]">
          <div className="flex flex-col items-center gap-3 rounded-3xl border-2 border-dashed border-guard-green bg-white px-10 py-8 text-center shadow-2xl">
            <FolderSearch size={42} className="text-guard-green" />
            <div className="text-lg font-bold text-slate-900">{t("dragDropOverlayTitle")}</div>
            <div className="text-xs text-slate-500">{t("dragDropOverlayDesc")}</div>
          </div>
        </div>
      )}

      {/* Fluid scrollable main workspace — never clips content on compact screens, expands gracefully when maximised */}
      <main className="relative flex-1 overflow-x-hidden overflow-y-auto">
        {panel ? (
          <div className="light-ripples min-h-full px-4 py-5 sm:px-8 sm:py-6 lg:px-12">
            <div className="mx-auto w-full max-w-6xl animate-slide-up rounded-3xl bg-white p-5 shadow-[0_18px_48px_rgba(15,23,42,0.09)] sm:p-7">
              <div className="mb-5 flex flex-wrap items-center gap-3 sm:gap-4">
                <button
                  type="button"
                  onClick={() => setPanel(null)}
                  className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-3.5 py-1.5 text-sm text-slate-600 transition hover:border-guard-green hover:text-guard-green"
                >
                  <ArrowLeft size={15} />
                  {t("back")}
                </button>
                <h2 className="text-xl font-semibold text-slate-800">{titles[panel]}</h2>
              </div>
              {!g.connected && panel !== "about" && (
                <div className="mb-5">
                  <DaemonBanner />
                </div>
              )}
              {panel === "protection" && <ProtectionPanel />}
              {panel === "privacy" && <PrivacyPanel />}
              {panel === "vault" && <VaultPanel />}
              {panel === "update" && <UpdatePanel />}
              {panel === "reports" && <ReportsPanel />}
              {panel === "about" && <AboutPanel />}
            </div>
          </div>
        ) : (
          <HomeView onOpen={setPanel} />
        )}
      </main>

      {/* Always-visible minimal footer */}
      <footer className="flex shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-slate-100 bg-white px-4 py-2.5 text-xs text-slate-500 sm:px-6">
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck size={14} className="shrink-0 text-guard-green" />
          <span>{t("footerLeft")}</span>
        </span>
        <span className="font-mono text-slate-400">{t("footerRight", { ver: displayVersion })}</span>
      </footer>

      {/* Ransomware Canary Frozen-Process Disposition Modal */}
      <Modal
        open={showFrozenModal}
        onClose={frozenBusyPid !== null ? () => undefined : () => setFrozenModalDismissed(true)}
      >
        {activeFrozen && (
          <>
            <div className="flex items-center gap-3 text-rose-600">
              <ShieldAlert size={24} className="shrink-0" />
              <h3 className="text-lg font-bold text-slate-900">{t("frozenModalTitle")}</h3>
            </div>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-600">{t("frozenModalDesc")}</p>
            <dl className="mt-4 space-y-2 rounded-xl border border-rose-100 bg-rose-50/60 p-3.5 text-xs">
              <div>
                <dt className="font-semibold text-slate-500">{t("frozenPid")}</dt>
                <dd className="mt-0.5 font-mono font-bold text-rose-700">
                  {activeFrozen.image_name} (PID {activeFrozen.pid}) · {formatDateTime(activeFrozen.frozen_at)}
                </dd>
              </div>
              <div>
                <dt className="font-semibold text-slate-500">{t("frozenImage")}</dt>
                <dd className="mt-0.5">
                  <SafeText text={activeFrozen.image_path} className="selectable block break-all font-mono text-slate-700" />
                </dd>
              </div>
              <div>
                <dt className="font-semibold text-slate-500">{t("frozenDecoy")}</dt>
                <dd className="mt-0.5">
                  <SafeText text={activeFrozen.canary_path} className="selectable block break-all font-mono text-slate-700" />
                </dd>
              </div>
            </dl>
            <div className="mt-5 flex flex-wrap justify-end gap-2">
              <button
                type="button"
                disabled={frozenBusyPid !== null}
                onClick={async () => {
                  setFrozenBusyPid(activeFrozen.pid);
                  await g.resumeFrozenProcess(activeFrozen.pid);
                  setFrozenBusyPid(null);
                }}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-50"
              >
                <Play size={13} />
                {t("frozenResume")}
              </button>
              <button
                type="button"
                disabled={frozenBusyPid !== null}
                onClick={async () => {
                  setFrozenBusyPid(activeFrozen.pid);
                  await g.terminateFrozenProcess(activeFrozen.pid, true);
                  setFrozenBusyPid(null);
                }}
                className="inline-flex items-center gap-1.5 rounded-full bg-rose-600 px-5 py-2 text-xs font-semibold text-white shadow hover:bg-rose-500 disabled:opacity-50"
              >
                {frozenBusyPid === activeFrozen.pid ? (
                  <Loader2 size={14} className="animate-spin" />
                ) : (
                  <XOctagon size={14} />
                )}
                {t("frozenTerminateQuarantine")}
              </button>
            </div>
          </>
        )}
      </Modal>
    </div>
  );
}

function HomeView({ onOpen }: { onOpen: (p: Panel) => void }) {
  const g = useGuard();
  const { t, connected, status, config, activeJob, pendingThreats, quarantine, lastUpdateCheck } = g;

  const offline = status?.offline_mode ?? config?.offline_mode ?? false;
  const scanning = !!activeJob;
  const threatCount = pendingThreats.length;
  const ver = status?.db_version;
  const date = lastUpdateCheck ? formatDate(lastUpdateCheck) : (dbVersionDate(ver) ?? "—");

  let headline: ReactNode;
  if (!connected) {
    headline = <span className="text-slate-400">{t("statusDisconnected")}</span>;
  } else if (scanning) {
    headline = <span className="text-slate-700">{t("statusScanning")}</span>;
  } else if (threatCount > 0) {
    headline = (
      <span className="inline-flex items-center gap-2 text-rose-600">
        <AlertTriangle size={28} />
        <span>{t("statusThreats", { n: threatCount })}</span>
      </span>
    );
  } else {
    headline = (
      <span className="inline-flex items-center gap-2 text-guard-green">
        <CheckCircle2 size={28} />
        <span>{offline ? t("statusProtectedOffline") : t("statusProtected")}</span>
      </span>
    );
  }

  const tiles: Array<{ id: Panel; label: string; icon: ReactNode; badge?: string | number }> = [
    { id: "protection", label: t("tileProtection"), icon: <SlidersHorizontal size={32} strokeWidth={1.5} /> },
    {
      id: "privacy",
      label: t("tilePrivacy"),
      icon: <LockKeyhole size={32} strokeWidth={1.5} />,
      badge: offline ? t("offlineBadge") : undefined,
    },
    {
      id: "vault",
      label: t("tileVault"),
      icon: <Archive size={32} strokeWidth={1.5} />,
      badge: quarantine.length > 0 ? quarantine.length : undefined,
    },
    { id: "update", label: t("tileUpdate"), icon: <RefreshCcw size={32} strokeWidth={1.5} /> },
    {
      id: "reports",
      label: t("tileReports"),
      icon: <BarChart3 size={32} strokeWidth={1.5} />,
      badge: threatCount > 0 ? threatCount : undefined,
    },
  ];

  return (
    <div className="flex min-h-full flex-col">
      {/* Upper silver-mist half with concentric ripples + 5 unified feature tiles */}
      <div className="light-ripples relative flex flex-1 flex-col items-center justify-center px-4 pt-5 pb-32 sm:px-8 sm:pt-8 sm:pb-36">
        {!connected && (
          <div className="relative z-30 mb-4 w-full max-w-5xl">
            <DaemonBanner compact />
          </div>
        )}
        <nav className="grid w-full max-w-5xl grid-cols-3 gap-2 sm:grid-cols-5 sm:gap-4">
          {tiles.map((tile) => (
            <button
              key={tile.id}
              type="button"
              onClick={() => onOpen(tile.id)}
              className="group relative mx-auto flex w-full max-w-[164px] flex-col items-center gap-2.5 rounded-2xl px-2 py-3 text-slate-600 transition hover:bg-white/60 hover:text-guard-green"
            >
              <span className="relative transition group-hover:-translate-y-0.5">
                {tile.icon}
                {tile.badge !== undefined && (
                  <span className="absolute -top-2 left-[calc(100%-6px)] rounded-full bg-guard-green px-1.5 py-0.5 text-[10px] leading-none font-semibold whitespace-nowrap text-white">
                    {tile.badge}
                  </span>
                )}
              </span>
              <span className="text-sm font-medium sm:text-[15px]">{tile.label}</span>
            </button>
          ))}
        </nav>
      </div>

      {/* Lower white arched base — normal document flow below the disc so text NEVER clips into the footer */}
      <div className="relative flex flex-1 flex-col items-center bg-white px-4 pt-32 pb-8 sm:pt-36">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-14 left-[-15%] h-32 w-[130%] rounded-[50%] bg-white shadow-[0_-10px_30px_rgba(15,23,42,0.05)]"
        />

        {/* Hero disc straddling the grey/white boundary */}
        <div className="absolute -top-[116px] left-1/2 z-20 -translate-x-1/2">
          <HeroScan onOpenSettings={() => onOpen("protection")} onOpenReports={() => onOpen("reports")} />
        </div>

        {/* Status area in normal flow */}
        <div className="relative z-10 flex w-full max-w-2xl flex-col items-center text-center">
          <div className="text-2xl font-semibold tracking-wide sm:text-[30px]">{headline}</div>
          <div className="mt-2 text-sm text-slate-500">
            {t("statusSubtitle", { ver: ver ?? "—", date })}
          </div>

          {connected && !scanning && threatCount > 0 && (
            <div className="mt-4 flex flex-wrap justify-center gap-3">
              <button
                type="button"
                onClick={() => void g.quarantineAllPending()}
                className="inline-flex items-center gap-2 rounded-full bg-rose-600 px-5 py-2.5 text-sm font-semibold text-white shadow hover:bg-rose-500"
              >
                <ShieldCheck size={16} />
                {t("quarantineAll")}
              </button>
              <button
                type="button"
                onClick={() => onOpen("reports")}
                className="rounded-full border border-slate-200 px-5 py-2.5 text-sm text-slate-600 hover:border-slate-300"
              >
                {t("reviewThreats")}
              </button>
            </div>
          )}

          {scanning && activeJob && (
            <div
              className="mt-3 max-w-full truncate px-4 font-mono text-xs text-slate-500"
              title={safeDisplay(activeJob.currentPath)}
            >
              {g.scanTypeLabel(activeJob.scanType)} · {safeDisplay(activeJob.currentPath)}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function IconButton({ title, onClick, children }: { title: string; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      aria-label={title}
      className="inline-flex h-9 items-center rounded-full px-2.5 text-slate-500 transition hover:bg-white hover:text-guard-green"
    >
      {children}
    </button>
  );
}
