// SPDX-License-Identifier: MPL-2.0
import { Loader2, Power, ServerOff } from "lucide-react";
import { useGuard } from "../state/GuardContext";

/** Friendly "daemon not running" notice with a one-click background launch. */
export function DaemonBanner({ dark, compact }: { dark?: boolean; compact?: boolean }) {
  const { connected, tauri, launching, launchDaemon, launchInfo, t } = useGuard();
  if (connected) return null;

  const missing = tauri && launchInfo !== null && !launchInfo.executable;

  if (compact && tauri && !missing) {
    return (
      <div
        role="alert"
        className="flex animate-slide-up items-center gap-3 rounded-full border border-amber-200 bg-amber-50/95 py-2 pr-2 pl-4 text-amber-900 shadow-sm"
      >
        <ServerOff size={20} className="shrink-0 text-amber-500" />
        <span className="shrink-0 text-sm font-semibold">{t("daemonOfflineTitle")}</span>
        <span className="min-w-0 flex-1 truncate text-xs text-amber-800/80" title={t("daemonOfflineDesc")}>
          {t("daemonOfflineShort")}
        </span>
        <button
          type="button"
          onClick={() => void launchDaemon()}
          disabled={launching}
          className="inline-flex shrink-0 items-center gap-2 rounded-full bg-guard-green px-4 py-2 text-sm font-semibold text-white shadow hover:bg-guard-green-dark disabled:opacity-60"
        >
          {launching ? <Loader2 size={15} className="animate-spin" /> : <Power size={15} />}
          {launching ? t("daemonLaunching") : t("daemonLaunch")}
        </button>
      </div>
    );
  }

  return (
    <div
      role="alert"
      className={[
        "flex animate-slide-up items-start gap-4 rounded-2xl px-5 py-4",
        dark
          ? "border border-amber-500/30 bg-amber-500/10 text-amber-100"
          : "border border-amber-200 bg-amber-50 text-amber-900 shadow-sm",
      ].join(" ")}
    >
      <ServerOff size={26} className={dark ? "mt-0.5 shrink-0 text-amber-400" : "mt-0.5 shrink-0 text-amber-500"} />
      <div className="min-w-0 flex-1">
        <div className="font-semibold">{t("daemonOfflineTitle")}</div>
        <p className={dark ? "mt-1 text-sm text-amber-100/80" : "mt-1 text-sm text-amber-800/90"}>
          {tauri ? t("daemonOfflineDesc") : t("browserPreview")}
        </p>
        {missing && launchInfo && (
          <div className="mt-2 text-xs">
            <div>{t("daemonNotFound")}</div>
            <ul className="selectable mt-1 list-disc pl-5 font-mono opacity-80">
              {launchInfo.searched.map((p) => (
                <li key={p} className="break-all">
                  {p}
                </li>
              ))}
            </ul>
            <div className="mt-1 opacity-80">{t("daemonBuildHint")}</div>
          </div>
        )}
        {tauri && launchInfo?.logFile && (
          <div className="selectable mt-2 break-all text-xs opacity-70">
            {t("daemonLogHint", { path: launchInfo.logFile })}
          </div>
        )}
      </div>
      {tauri && (
        <button
          type="button"
          onClick={() => void launchDaemon()}
          disabled={launching}
          className={[
            "inline-flex shrink-0 items-center gap-2 rounded-full px-5 py-2.5 text-sm font-semibold transition disabled:opacity-60",
            dark
              ? "bg-emerald-500 text-slate-950 shadow-[0_0_18px_rgba(16,185,129,0.45)] hover:bg-emerald-400"
              : "bg-guard-green text-white shadow hover:bg-guard-green-dark",
          ].join(" ")}
        >
          {launching ? <Loader2 size={16} className="animate-spin" /> : <Power size={16} />}
          {launching ? t("daemonLaunching") : t("daemonLaunch")}
        </button>
      )}
    </div>
  );
}
