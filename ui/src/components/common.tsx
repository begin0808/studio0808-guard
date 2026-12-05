// SPDX-License-Identifier: MPL-2.0
// Shared presentational building blocks. Every attacker-influenced string
// (paths, file names, threat names, hashes) is rendered via React text nodes
// through <SafeText>, which also exposes Unicode bidi-spoofing characters.

import { useEffect, useState, type ReactNode } from "react";
import { AlertTriangle, Check, CheckCircle2, Copy, Info, X, XCircle } from "lucide-react";
import { hasSpoofChars, safeDisplay } from "../lib/format";
import { useGuard } from "../state/GuardContext";

/** Original Studio0808 Guard shield mark ("ring-over-check" 0808 motif). */
export function ShieldLogo({ size = 28, mono = false }: { size?: number; mono?: boolean }) {
  const gid = mono ? "s8g-mono" : "s8g-grad";
  return (
    <svg width={size} height={size} viewBox="0 0 1024 1024" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id={gid} x1="0.15" y1="0" x2="0.85" y2="1">
          <stop offset="0" stopColor={mono ? "#34d399" : "#22C55E"} />
          <stop offset="1" stopColor={mono ? "#047857" : "#0F766E"} />
        </linearGradient>
      </defs>
      <path
        d="M512 64 L860 190 C878 197 890 213 890 232 L890 468 C890 696 734 872 526 958 C517 962 507 962 498 958 C290 872 134 696 134 468 L134 232 C134 213 146 197 164 190 Z"
        fill={`url(#${gid})`}
      />
      <path d="M512 144 L810 252 L810 468 C810 654 688 798 512 876 Z" fill="#FFFFFF" fillOpacity="0.13" />
      <circle cx="512" cy="374" r="96" fill="none" stroke="#FFFFFF" strokeWidth="46" />
      <path
        d="M366 590 L468 692 L668 492"
        fill="none"
        stroke="#FFFFFF"
        strokeWidth="66"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SafeText({ text, className, title }: { text: string; className?: string; title?: boolean }) {
  const { t } = useGuard();
  const shown = safeDisplay(text);
  const spoof = hasSpoofChars(text);
  return (
    <span className={className} title={title ? shown : undefined}>
      {spoof && (
        <span className="mr-1 inline-flex align-[-2px] text-amber-500" title={t("spoofWarning")}>
          <AlertTriangle size={14} />
        </span>
      )}
      {shown}
    </span>
  );
}

export function Toggle({
  checked,
  onChange,
  disabled,
  dark,
  label,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  dark?: boolean;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={[
        "relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition-colors duration-200 disabled:opacity-40",
        checked
          ? dark
            ? "bg-emerald-500 shadow-[0_0_12px_rgba(16,185,129,0.55)]"
            : "bg-guard-green"
          : dark
            ? "bg-slate-700"
            : "bg-slate-300",
      ].join(" ")}
    >
      <span
        className={[
          "inline-block h-5 w-5 rounded-full bg-white shadow transition-transform duration-200",
          checked ? "translate-x-6" : "translate-x-1",
        ].join(" ")}
      />
    </button>
  );
}

export function CopyButton({ text, dark }: { text: string; dark?: boolean }) {
  const { copyText, t } = useGuard();
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const id = window.setTimeout(() => setDone(false), 1500);
    return () => window.clearTimeout(id);
  }, [done]);
  return (
    <button
      type="button"
      onClick={() => void copyText(text).then(setDone)}
      title={done ? t("copied") : t("copy")}
      aria-label={t("copy")}
      className={[
        "inline-flex h-7 w-7 items-center justify-center rounded-md transition",
        dark ? "text-slate-400 hover:bg-slate-800 hover:text-emerald-300" : "text-slate-500 hover:bg-slate-100",
      ].join(" ")}
    >
      {done ? <Check size={14} /> : <Copy size={14} />}
    </button>
  );
}

export function Modal({
  open,
  onClose,
  children,
  dark,
  width = "max-w-md",
}: {
  open: boolean;
  onClose: () => void;
  children: ReactNode;
  dark?: boolean;
  width?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex animate-fade-in items-center justify-center bg-black/40 p-6 backdrop-blur-[2px]"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
      role="presentation"
    >
      <div
        role="dialog"
        aria-modal="true"
        className={[
          "w-full animate-slide-up rounded-2xl p-6 shadow-2xl",
          width,
          dark ? "cyber-panel text-slate-100" : "bg-white text-slate-800",
        ].join(" ")}
      >
        {children}
      </div>
    </div>
  );
}

export function ToastStack() {
  const { toasts, dismissToast, persona } = useGuard();
  const dark = persona === "dark";
  return (
    <div className="pointer-events-none fixed bottom-14 right-5 z-[60] flex w-[380px] flex-col gap-2">
      {toasts.map((ts) => {
        const Icon =
          ts.tone === "success" ? CheckCircle2 : ts.tone === "error" ? XCircle : ts.tone === "warn" ? AlertTriangle : Info;
        const color =
          ts.tone === "success"
            ? "text-emerald-500"
            : ts.tone === "error"
              ? "text-rose-500"
              : ts.tone === "warn"
                ? "text-amber-500"
                : "text-sky-500";
        return (
          <div
            key={ts.id}
            role="status"
            className={[
              "pointer-events-auto flex animate-slide-up items-start gap-3 rounded-xl px-4 py-3 text-sm shadow-lg",
              dark ? "cyber-panel text-slate-100" : "border border-slate-200 bg-white text-slate-700",
            ].join(" ")}
          >
            <Icon size={18} className={`mt-0.5 shrink-0 ${color}`} />
            <span className="min-w-0 flex-1 break-words">{ts.text}</span>
            <button
              type="button"
              onClick={() => dismissToast(ts.id)}
              className="shrink-0 opacity-50 hover:opacity-100"
              aria-label="dismiss"
            >
              <X size={14} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
