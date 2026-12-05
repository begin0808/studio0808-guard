// SPDX-License-Identifier: MPL-2.0
// Whole-window drag & drop scanning via the native Tauri webview drag-drop
// events (gives real absolute paths; no file bytes ever enter the webview).

import { useEffect, useRef, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { ScanSearch } from "lucide-react";
import { useGuard } from "../state/GuardContext";

export function DropZone() {
  const { tauri, startScan, t, persona } = useGuard();
  const [over, setOver] = useState(false);
  const startRef = useRef(startScan);
  startRef.current = startScan;

  useEffect(() => {
    if (!tauri) return;
    let disposed = false;
    let unlisten: (() => void) | null = null;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        const p = event.payload;
        if (p.type === "enter" || p.type === "over") setOver(true);
        else if (p.type === "leave") setOver(false);
        else if (p.type === "drop") {
          setOver(false);
          if (p.paths.length > 0) void startRef.current("Custom", p.paths);
        }
      })
      .then((un) => {
        if (disposed) un();
        else unlisten = un;
      })
      .catch(() => undefined);
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [tauri]);

  if (!over) return null;
  const dark = persona === "dark";
  return (
    <div className="pointer-events-none fixed inset-0 z-[70] flex animate-fade-in items-center justify-center p-8">
      <div
        className={[
          "flex h-full w-full flex-col items-center justify-center gap-4 rounded-3xl border-4 border-dashed",
          dark ? "border-emerald-400/70 bg-slate-950/80 text-emerald-200" : "border-guard-green/70 bg-white/85 text-guard-green",
        ].join(" ")}
      >
        <ScanSearch size={72} strokeWidth={1.4} />
        <div className="text-2xl font-semibold">{t("dropTitle")}</div>
        <div className={dark ? "text-slate-400" : "text-slate-500"}>{t("dropDesc")}</div>
      </div>
    </div>
  );
}
