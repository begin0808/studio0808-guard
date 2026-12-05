// SPDX-License-Identifier: MPL-2.0
import type { ReactNode } from "react";
import type { ScanVerdict } from "../lib/types";
import { severityOf, sourceDetail } from "../lib/format";

export function Panel({
  title,
  sub,
  right,
  children,
  className = "",
}: {
  title?: string;
  sub?: string;
  right?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`cyber-panel rounded-xl p-4 ${className}`}>
      {(title || right) && (
        <header className="mb-3 flex items-center justify-between gap-3">
          <div>
            {title && <h3 className="text-[13px] font-semibold tracking-wide text-slate-200 uppercase">{title}</h3>}
            {sub && <div className="text-[11px] text-slate-500">{sub}</div>}
          </div>
          {right}
        </header>
      )}
      {children}
    </section>
  );
}

export function Led({ tone }: { tone: "green" | "amber" | "red" | "slate" | "sky" }) {
  const c = {
    green: "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]",
    amber: "bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.9)]",
    red: "bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.9)]",
    sky: "bg-sky-400 shadow-[0_0_8px_rgba(56,189,248,0.9)]",
    slate: "bg-slate-500",
  }[tone];
  return <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${c}`} aria-hidden="true" />;
}

export function Metric({
  label,
  value,
  hint,
  tone = "slate",
  icon,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: "green" | "amber" | "red" | "slate" | "sky";
  icon?: ReactNode;
}) {
  const color = {
    green: "text-emerald-300",
    amber: "text-amber-300",
    red: "text-rose-400",
    sky: "text-sky-300",
    slate: "text-slate-100",
  }[tone];
  return (
    <div className="cyber-panel rounded-xl p-4">
      <div className="flex items-center justify-between text-[11px] font-medium tracking-wider text-slate-500 uppercase">
        <span>{label}</span>
        <span className="text-slate-600">{icon}</span>
      </div>
      <div className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${color}`}>{value}</div>
      {hint && <div className="mt-1 text-[11px] text-slate-500">{hint}</div>}
    </div>
  );
}

export function Sparkline({ data, width = 240, height = 48 }: { data: number[]; width?: number; height?: number }) {
  if (data.length < 2) {
    return <div style={{ width, height }} className="rounded bg-slate-900/60" />;
  }
  const max = Math.max(1, ...data);
  const step = width / (data.length - 1);
  const pts = data.map((v, i) => `${(i * step).toFixed(1)},${(height - (v / max) * (height - 4) - 2).toFixed(1)}`);
  const area = `0,${height} ${pts.join(" ")} ${width},${height}`;
  return (
    <svg width={width} height={height} aria-hidden="true" className="overflow-visible">
      <defs>
        <linearGradient id="spark-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#34d399" stopOpacity="0.35" />
          <stop offset="1" stopColor="#34d399" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={area} fill="url(#spark-fill)" />
      <polyline points={pts.join(" ")} fill="none" stroke="#34d399" strokeWidth="1.6" strokeLinejoin="round" />
    </svg>
  );
}

export function SeverityBadge({ verdict }: { verdict: ScanVerdict }) {
  const sev = severityOf(verdict);
  if (!sev) return null;
  const cls =
    sev === "Critical"
      ? "border-rose-500/50 bg-rose-500/15 text-rose-300"
      : sev === "High"
        ? "border-orange-500/50 bg-orange-500/15 text-orange-300"
        : sev === "Medium"
          ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
          : sev === "Suspicious"
            ? "border-yellow-500/40 bg-yellow-500/10 text-yellow-300"
            : "border-sky-500/40 bg-sky-500/10 text-sky-300";
  return (
    <span className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${cls}`}>
      {sev}
    </span>
  );
}

export function SourceCell({ verdict }: { verdict: ScanVerdict }) {
  const d = sourceDetail(verdict);
  if (!d) return <span className="text-slate-500">—</span>;
  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">{d.label}</span>
        {d.rule && <span className="selectable truncate font-mono text-[11px] text-sky-300">{d.rule}</span>}
        {d.score !== undefined && (
          <span className="font-mono text-[11px] text-amber-300">score {d.score}</span>
        )}
      </div>
      {d.reasons.length > 0 && (
        <ul className="mt-1 space-y-0.5">
          {d.reasons.slice(0, 6).map((r, i) => (
            <li key={`${i}-${r}`} className="selectable font-mono text-[10.5px] leading-snug text-slate-400">
              › {r}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
