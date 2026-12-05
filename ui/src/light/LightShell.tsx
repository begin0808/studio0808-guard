// SPDX-License-Identifier: MPL-2.0
// ☀️ Simple Light persona: grey ripple upper half with four outline entry
// tiles, a white arched base, the straddling "電腦健檢" hero disc and a large
// reassuring status line.

import { useState, type ReactNode } from "react";
import {
  ArrowLeft,
  Archive,
  CircleHelp,
  Globe,
  LockKeyhole,
  Moon,
  RefreshCcw,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { dbVersionDate, formatDate, safeDisplay } from "../lib/format";
import { useGuard } from "../state/GuardContext";
import { ShieldLogo } from "../components/common";
import { DaemonBanner } from "../components/DaemonBanner";
import { HeroScan } from "./HeroScan";
import { AboutPanel, PrivacyPanel, ProtectionPanel, ReportsPanel, UpdatePanel, VaultPanel } from "./LightPanels";

type Panel = "protection" | "privacy" | "vault" | "update" | "reports" | "about";

const UI_VERSION = "0.1.0";

export function LightShell() {
  const g = useGuard();
  const { t } = g;
  const [panel, setPanel] = useState<Panel | null>(null);

  const titles: Record<Panel, string> = {
    protection: t("tileProtection"),
    privacy: t("tilePrivacy"),
    vault: t("tileVault"),
    update: t("tileUpdate"),
    reports: t("recentReports"),
    about: t("aboutTitle"),
  };

  return (
    <div className="flex h-full flex-col bg-white text-slate-800">
      {/* Title toolbar */}
      <header className="relative z-20 flex h-14 shrink-0 items-center justify-between bg-guard-mist px-6">
        <div className="flex items-center gap-2.5">
          <ShieldLogo size={28} />
          <span className="text-[17px] font-semibold tracking-tight text-slate-800">Studio0808 Guard</span>
        </div>
        <div className="flex items-center gap-1">
          <IconButton title={t("toDark")} onClick={g.togglePersona}>
            <Moon size={18} />
          </IconButton>
          <IconButton title={t("langToggleTitle")} onClick={g.toggleLang}>
            <Globe size={18} />
            <span className="ml-1 text-xs font-semibold">{t("langToggle")}</span>
          </IconButton>
          <IconButton title={t("about")} onClick={() => setPanel("about")}>
            <CircleHelp size={18} />
          </IconButton>
        </div>
      </header>

      <main className="relative flex-1 overflow-hidden">
        {panel ? (
          <div className="light-ripples absolute inset-0 overflow-auto px-10 py-6">
            <div className="mx-auto max-w-4xl animate-slide-up rounded-3xl bg-white p-7 shadow-[0_18px_48px_rgba(15,23,42,0.10)]">
              <div className="mb-5 flex items-center gap-4">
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

      {/* Minimal footer */}
      <footer className="flex h-10 shrink-0 items-center justify-between border-t border-slate-100 bg-white px-6 text-xs text-slate-400">
        <span>🛡️ {t("footerLeft")}</span>
        <span>{t("footerRight", { ver: UI_VERSION })}</span>
      </footer>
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
      <span className="text-rose-600">⚠ {t("statusThreats", { n: threatCount })}</span>
    );
  } else {
    headline = (
      <span className="text-guard-green">✓ {offline ? t("statusProtectedOffline") : t("statusProtected")}</span>
    );
  }

  const tiles: Array<{ id: Panel; label: string; icon: ReactNode; badge?: string | number }> = [
    { id: "protection", label: t("tileProtection"), icon: <SlidersHorizontal size={34} strokeWidth={1.4} /> },
    {
      id: "privacy",
      label: t("tilePrivacy"),
      icon: <LockKeyhole size={34} strokeWidth={1.4} />,
      badge: offline ? t("offlineBadge") : undefined,
    },
    {
      id: "vault",
      label: t("tileVault"),
      icon: <Archive size={34} strokeWidth={1.4} />,
      badge: quarantine.length > 0 ? quarantine.length : undefined,
    },
    { id: "update", label: t("tileUpdate"), icon: <RefreshCcw size={34} strokeWidth={1.4} /> },
  ];

  return (
    <div className="absolute inset-0 flex flex-col">
      {/* Upper half: silver-grey gradient with concentric ripples + 4 tiles */}
      <div className="light-ripples relative flex min-h-[46%] shrink-0 flex-col items-center">
        {!connected && (
          <div className="relative z-30 w-full max-w-5xl px-8 pt-3">
            <DaemonBanner compact />
          </div>
        )}
        <nav className="mt-auto mb-[118px] grid w-full max-w-4xl grid-cols-4 px-8 pt-4">
          {tiles.map((tile) => (
            <button
              key={tile.id}
              type="button"
              onClick={() => onOpen(tile.id)}
              className="group relative mx-auto flex w-40 flex-col items-center gap-2.5 rounded-2xl py-3 text-slate-600 transition hover:text-guard-green"
            >
              <span className="relative transition group-hover:-translate-y-0.5">
                {tile.icon}
                {tile.badge !== undefined && (
                  <span className="absolute -top-2 left-[calc(100%-6px)] rounded-full bg-guard-green px-1.5 py-0.5 text-[10px] leading-none font-semibold whitespace-nowrap text-white">
                    {tile.badge}
                  </span>
                )}
              </span>
              <span className="text-[15px] font-medium">{tile.label}</span>
            </button>
          ))}
        </nav>
      </div>

      {/* White arched base */}
      <div className="relative min-h-[300px] flex-1">
        <div
          aria-hidden="true"
          className="absolute -top-[64px] left-[-15%] h-[200px] w-[130%] rounded-[50%] bg-white shadow-[0_-10px_30px_rgba(15,23,42,0.05)]"
        />
        <div className="absolute inset-x-0 top-[36px] bottom-0 bg-white" />

        {/* Hero disc straddling the grey/white boundary */}
        <div className="absolute left-1/2 z-20 -translate-x-1/2" style={{ top: "-118px" }}>
          <HeroScan onOpenSettings={() => onOpen("protection")} onOpenReports={() => onOpen("reports")} />
        </div>

        {/* Status */}
        <div className="absolute inset-x-0 z-10 flex flex-col items-center text-center" style={{ top: "142px" }}>
          <div className="text-[30px] font-semibold tracking-wide">{headline}</div>
          <div className="mt-2 text-sm text-slate-400">
            {t("statusSubtitle", { ver: ver ?? "—", date })}
          </div>
          {connected && !scanning && threatCount > 0 && (
            <div className="mt-4 flex gap-3">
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
            <div className="mt-3 max-w-[640px] truncate px-6 font-mono text-xs text-slate-400" title={safeDisplay(activeJob.currentPath)}>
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
