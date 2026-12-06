// SPDX-License-Identifier: MPL-2.0
// The "電腦健檢" hero: a raised white disc straddling the grey/white boundary
// with a green ring, a teardrop ▾ scan-type trigger on its right and two small
// shortcut buttons at its lower right.

import { useEffect, useRef, useState, type ReactNode } from "react";
import { BarChart3, ChevronDown, Cpu, FolderSearch, HardDrive, Settings2, Square, Zap } from "lucide-react";
import { useGuard } from "../state/GuardContext";

const R = 98;
const CIRC = 2 * Math.PI * R;

export function HeroScan({ onOpenSettings, onOpenReports }: { onOpenSettings: () => void; onOpenReports: () => void }) {
  const g = useGuard();
  const { t, activeJob, pendingThreats, connected } = g;
  const [menu, setMenu] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!menu) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenu(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenu(false);
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [menu]);

  const scanning = !!activeJob;
  const hasMalicious = pendingThreats.some((x) => typeof x.report.verdict !== "string" && "Malicious" in x.report.verdict);
  const ringColor = !connected
    ? "#94a3b8"
    : pendingThreats.length > 0 && !scanning
      ? hasMalicious
        ? "#dc2626"
        : "#d97706"
      : "#16a34a";

  const onMain = () => {
    if (!scanning) void g.startScan("Quick");
  };

  return (
    <div className="relative" ref={menuRef}>
      {/* Teardrop ▾ trigger tucked behind the disc's right edge. */}
      <button
        type="button"
        onClick={() => setMenu((m) => !m)}
        aria-haspopup="menu"
        aria-expanded={menu}
        title={t("scanMenu")}
        disabled={!connected}
        className="absolute top-1/2 left-[calc(100%-34px)] z-0 flex h-[60px] w-[78px] -translate-y-1/2 items-center justify-end rounded-r-full bg-white pr-3 text-slate-500 shadow-[6px_8px_22px_rgba(15,23,42,0.12)] transition hover:text-guard-green disabled:opacity-50"
      >
        <ChevronDown size={22} strokeWidth={2.4} className={menu ? "rotate-180 transition" : "transition"} />
      </button>

      {/* Idle pulse halo. */}
      {!scanning && connected && (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 animate-pulse-ring rounded-full"
          style={{ boxShadow: `0 0 0 10px ${ringColor}33` }}
        />
      )}

      <div
        role="button"
        tabIndex={0}
        onClick={onMain}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && onMain()}
        aria-label={t("heroLabel")}
        title={scanning ? undefined : t("heroHint")}
        aria-disabled={!connected}
        className={[
          "relative z-10 flex h-[232px] w-[232px] items-center justify-center rounded-full bg-white shadow-[0_22px_48px_rgba(15,23,42,0.16),inset_0_-6px_14px_rgba(15,23,42,0.05)] transition",
          scanning || !connected ? "cursor-default" : "cursor-pointer hover:scale-[1.015] active:scale-[0.99]",
        ].join(" ")}
      >
        <svg width="232" height="232" viewBox="0 0 232 232" className="absolute inset-0" aria-hidden="true">
          <circle cx="116" cy="116" r={R} fill="none" stroke="#eef2f5" strokeWidth="12" />
          {scanning ? (
            <g className="origin-center animate-spin-slow" style={{ transformOrigin: "116px 116px" }}>
              <circle
                cx="116"
                cy="116"
                r={R}
                fill="none"
                stroke={ringColor}
                strokeWidth="12"
                strokeLinecap="round"
                strokeDasharray={`${CIRC * 0.28} ${CIRC}`}
              />
            </g>
          ) : (
            <circle cx="116" cy="116" r={R} fill="none" stroke={ringColor} strokeWidth="12" />
          )}
          <circle cx="116" cy="116" r={R - 16} fill="none" stroke="#f1f5f9" strokeWidth="1" />
        </svg>

        <div className="relative flex flex-col items-center text-center">
          {scanning && activeJob ? (
            <>
              <span className="text-sm font-medium text-slate-400">{t("heroScanning")}</span>
              <span className="mt-1 text-3xl font-semibold tabular-nums text-slate-800">
                {activeJob.scannedFiles.toLocaleString()}
              </span>
              <span className="text-xs text-slate-400">{t("heroFiles", { n: "" }).trim()}</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  void g.cancelScan(activeJob.jobId);
                }}
                disabled={activeJob.cancelling}
                className="mt-3 inline-flex items-center gap-1.5 rounded-full border border-slate-200 px-3 py-1 text-xs font-medium text-slate-600 hover:border-rose-300 hover:text-rose-600 disabled:opacity-50"
              >
                <Square size={10} fill="currentColor" />
                {t("heroStop")}
              </button>
            </>
          ) : (
            <>
              <span className="text-[28px] font-semibold tracking-wide text-slate-800">{t("heroLabel")}</span>
              <span className="mt-1 text-xs text-slate-400">{t("scanTypeQuick")}</span>
            </>
          )}
        </div>
      </div>

      {/* Lower-right shortcut buttons. */}
      <div className="absolute right-[-92px] bottom-[-6px] z-10 flex gap-2.5">
        <button
          type="button"
          onClick={onOpenSettings}
          title={t("quickSettings")}
          aria-label={t("quickSettings")}
          className="flex h-11 w-11 items-center justify-center rounded-full bg-white text-slate-500 shadow-[0_6px_16px_rgba(15,23,42,0.12)] transition hover:text-guard-green"
        >
          <Settings2 size={19} />
        </button>
        <button
          type="button"
          onClick={onOpenReports}
          title={t("recentReports")}
          aria-label={t("recentReports")}
          className="flex h-11 w-11 items-center justify-center rounded-full bg-white text-slate-500 shadow-[0_6px_16px_rgba(15,23,42,0.12)] transition hover:text-guard-green"
        >
          <BarChart3 size={19} />
        </button>
      </div>

      {menu && (
        <div
          role="menu"
          className="absolute top-[calc(50%+40px)] left-[calc(100%+10px)] z-30 w-[300px] animate-slide-up rounded-2xl border border-slate-100 bg-white p-2 shadow-[0_18px_40px_rgba(15,23,42,0.18)]"
        >
          <MenuItem
            icon={<Zap size={18} />}
            title={t("scanQuick")}
            desc={t("scanQuickDesc")}
            onClick={() => {
              setMenu(false);
              void g.startScan("Quick");
            }}
          />
          <MenuItem
            icon={<HardDrive size={18} />}
            title={t("scanFull")}
            desc={t("scanFullDesc")}
            onClick={() => {
              setMenu(false);
              void g.startScan("Full");
            }}
          />
          <MenuItem
            icon={<FolderSearch size={18} />}
            title={t("scanCustom")}
            desc={t("scanCustomDesc")}
            onClick={() => {
              setMenu(false);
              void g.pickCustomScan("folders");
            }}
          />
          <button
            type="button"
            onClick={() => {
              setMenu(false);
              void g.pickCustomScan("files");
            }}
            className="ml-12 mb-1 text-xs text-guard-green hover:underline"
          >
            {t("scanCustomFiles")}
          </button>
          <div className="my-1 border-t border-slate-100" />
          <MenuItem
            icon={<Cpu size={18} />}
            title={g.scanningMemory ? t("memoryScanRunning") : t("memoryScanRun")}
            desc={t("memoryScanMenuDesc")}
            onClick={() => {
              setMenu(false);
              onOpenReports();
              void g.runMemoryScan();
            }}
          />
        </div>
      )}
    </div>
  );
}

function MenuItem({
  icon,
  title,
  desc,
  onClick,
}: {
  icon: ReactNode;
  title: string;
  desc: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role="menuitem"
      onClick={onClick}
      className="flex w-full items-start gap-3 rounded-xl px-3 py-2.5 text-left transition hover:bg-emerald-50"
    >
      <span className="mt-0.5 text-guard-green">{icon}</span>
      <span>
        <span className="block text-sm font-semibold text-slate-800">{title}</span>
        <span className="block text-xs text-slate-500">{desc}</span>
      </span>
    </button>
  );
}
