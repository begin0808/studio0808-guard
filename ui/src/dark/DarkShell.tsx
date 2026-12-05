// SPDX-License-Identifier: MPL-2.0
// 🌙 Cyber Command Center persona: obsidian sidebar + status banner + five
// high-density telemetry views.

import { useState, type ReactNode } from "react";
import { Activity, Globe, LayoutDashboard, RefreshCcw, ShieldHalf, Sun, Vault } from "lucide-react";
import { formatUptime } from "../lib/format";
import { useGuard } from "../state/GuardContext";
import { ShieldLogo } from "../components/common";
import { DaemonBanner } from "../components/DaemonBanner";
import { Led } from "./DarkParts";
import { DashboardView, PolicyView, TelemetryView, UpdaterView, VaultView, type DarkView } from "./DarkViews";

export function DarkShell() {
  const g = useGuard();
  const { t, connected, status, config, jobs, pendingThreats, quarantine, endpoint } = g;
  const [view, setView] = useState<DarkView>(jobs.length > 0 ? "telemetry" : "dashboard");
  const offline = status?.offline_mode ?? config?.offline_mode ?? false;

  const nav: Array<{ id: DarkView; label: string; sub: string; icon: ReactNode; badge?: number }> = [
    { id: "dashboard", label: t("navDashboard"), sub: t("subDashboard"), icon: <LayoutDashboard size={18} /> },
    {
      id: "telemetry",
      label: t("navTelemetry"),
      sub: t("subTelemetry"),
      icon: <Activity size={18} />,
      badge: pendingThreats.length || undefined,
    },
    { id: "vault", label: t("navVault"), sub: t("subVault"), icon: <Vault size={18} />, badge: quarantine.length || undefined },
    { id: "updater", label: t("navUpdater"), sub: t("subUpdater"), icon: <RefreshCcw size={18} /> },
    { id: "policy", label: t("navPolicy"), sub: t("subPolicy"), icon: <ShieldHalf size={18} /> },
  ];

  const banner = !connected
    ? { tone: "red" as const, text: `DAEMON ${t("offline")}` }
    : pendingThreats.length > 0
      ? { tone: "amber" as const, text: `${t("degraded")} · ${t("statusThreats", { n: pendingThreats.length })}` }
      : jobs.length > 0
        ? { tone: "sky" as const, text: `${t("heroScanning")} · ${jobs.length} job(s)` }
        : { tone: "green" as const, text: `${t("armed")} · ${offline ? t("statusProtectedOffline") : t("statusProtected")}` };

  return (
    <div className="cyber-grid flex h-full text-slate-200">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800/80 bg-obsidian/95">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <ShieldLogo size={30} mono />
          <div>
            <div className="text-[15px] font-semibold tracking-tight text-slate-100">Studio0808 Guard</div>
            <div className="font-mono text-[10px] tracking-[0.2em] text-emerald-400/80">CYBER COMMAND</div>
          </div>
        </div>
        <nav className="flex-1 space-y-1 px-3">
          {nav.map((n) => {
            const active = view === n.id;
            return (
              <button
                key={n.id}
                type="button"
                onClick={() => setView(n.id)}
                className={[
                  "group relative flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition",
                  active
                    ? "bg-emerald-500/10 text-emerald-200 shadow-[inset_2px_0_0_#34d399]"
                    : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200",
                ].join(" ")}
              >
                <span className={active ? "text-emerald-400" : "text-slate-500 group-hover:text-slate-300"}>{n.icon}</span>
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium">{n.label}</span>
                  <span className="block font-mono text-[10px] text-slate-600">{n.sub}</span>
                </span>
                {n.badge !== undefined && (
                  <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">{n.badge}</span>
                )}
              </button>
            );
          })}
        </nav>
        <div className="space-y-1.5 border-t border-slate-800/80 px-5 py-4 font-mono text-[10.5px] text-slate-500">
          <div className="flex items-center gap-2">
            <Led tone={connected ? "green" : "red"} />
            IPC {connected ? "LINKED" : "DOWN"}
          </div>
          <div className="selectable truncate" title={endpoint}>
            {endpoint || "\\\\.\\pipe\\s8guard-ipc-v1"}
          </div>
          {status && <div>uptime {formatUptime(status.uptime_seconds)}</div>}
          <div>NDJSON · 1 MiB frame cap</div>
        </div>
      </aside>

      {/* Main */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-4 border-b border-slate-800/80 bg-obsidian-2/80 px-6 backdrop-blur">
          <div className="flex items-center gap-2 font-mono text-xs tracking-wider">
            <Led tone={banner.tone} />
            <span
              className={
                banner.tone === "green"
                  ? "text-emerald-300"
                  : banner.tone === "amber"
                    ? "text-amber-300"
                    : banner.tone === "sky"
                      ? "text-sky-300"
                      : "text-rose-400"
              }
            >
              {banner.text}
            </span>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px] text-slate-500">
            <span className="rounded border border-slate-700 px-1.5 py-0.5">DB v{status?.db_version ?? "—"}</span>
            <span
              className={`rounded border px-1.5 py-0.5 ${offline ? "border-amber-500/40 text-amber-300" : "border-emerald-500/40 text-emerald-300"}`}
            >
              {offline ? t("airGapped") : t("online")}
            </span>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <button
              type="button"
              onClick={g.toggleLang}
              title={t("langToggleTitle")}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:border-emerald-500/50"
            >
              <Globe size={14} />
              {t("langToggle")}
            </button>
            <button
              type="button"
              onClick={g.togglePersona}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-400/40 bg-amber-400/10 px-3 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-400/20"
            >
              <Sun size={14} />☀️ {t("toLight")}
            </button>
          </div>
        </header>

        <main className="min-h-0 flex-1 overflow-auto p-6">
          {!connected && (
            <div className="mb-4">
              <DaemonBanner dark />
            </div>
          )}
          {view === "dashboard" && <DashboardView go={setView} />}
          {view === "telemetry" && <TelemetryView />}
          {view === "vault" && <VaultView />}
          {view === "updater" && <UpdaterView />}
          {view === "policy" && <PolicyView />}
        </main>
      </div>
    </div>
  );
}
