// SPDX-License-Identifier: MPL-2.0
import { useState } from "react";
import { BadgeCheck, Loader2, RotateCcw, Trash2 } from "lucide-react";
import type { QuarantineEntry } from "../lib/types";
import { useGuard } from "../state/GuardContext";
import { Modal, SafeText } from "./common";

export function RestoreDialog({
  entry,
  onClose,
  dark,
  exclude,
}: {
  entry: QuarantineEntry | null;
  onClose: () => void;
  dark?: boolean;
  exclude?: boolean;
}) {
  const { t, restoreEntry, restoreAndExcludeEntry } = useGuard();
  const [busy, setBusy] = useState(false);
  return (
    <Modal open={!!entry} onClose={busy ? () => undefined : onClose} dark={dark}>
      {entry && (
        <>
          <div className="flex items-center gap-3">
            {exclude ? (
              <BadgeCheck className={dark ? "text-emerald-400" : "text-guard-green"} />
            ) : (
              <RotateCcw className={dark ? "text-sky-400" : "text-sky-600"} />
            )}
            <h3 className="text-lg font-semibold">
              {exclude ? t("restoreExcludeTitle") : t("restoreTitle")}
            </h3>
          </div>
          <p className={`mt-3 text-sm ${dark ? "text-slate-300" : "text-slate-600"}`}>
            {exclude ? t("restoreExcludeDesc") : t("restoreDesc")}
          </p>
          <div
            className={`mt-4 rounded-lg p-3 text-xs ${dark ? "bg-slate-900/80 text-slate-300" : "bg-slate-50 text-slate-600"}`}
          >
            <div className="font-semibold">
              <SafeText text={entry.threat_name} />
            </div>
            <SafeText text={entry.original_path} className="selectable mt-1 block break-all font-mono" />
          </div>
          <div className="mt-6 flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              disabled={busy}
              className={`rounded-full px-4 py-2 text-sm ${dark ? "text-slate-300 hover:bg-slate-800" : "text-slate-600 hover:bg-slate-100"}`}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                const ok = exclude
                  ? await restoreAndExcludeEntry(entry.id)
                  : await restoreEntry(entry.id);
                setBusy(false);
                if (ok) onClose();
              }}
              className={[
                "inline-flex items-center gap-2 rounded-full px-5 py-2 text-sm font-semibold text-white disabled:opacity-60",
                exclude ? "bg-guard-green hover:bg-guard-green-dark" : "bg-sky-600 hover:bg-sky-500",
              ].join(" ")}
            >
              {busy ? (
                <Loader2 size={14} className="animate-spin" />
              ) : exclude ? (
                <BadgeCheck size={14} />
              ) : (
                <RotateCcw size={14} />
              )}
              {exclude ? t("exclude") : t("restore")}
            </button>
          </div>
        </>
      )}
    </Modal>
  );
}

/** Permanent shred requires a second, typed confirmation. */
export function ShredDialog({
  entry,
  onClose,
  dark,
}: {
  entry: QuarantineEntry | null;
  onClose: () => void;
  dark?: boolean;
}) {
  const { t, deleteEntry } = useGuard();
  const [busy, setBusy] = useState(false);
  const [typed, setTyped] = useState("");
  const word = t("shredWord");
  const close = () => {
    if (busy) return;
    setTyped("");
    onClose();
  };
  return (
    <Modal open={!!entry} onClose={close} dark={dark}>
      {entry && (
        <>
          <div className="flex items-center gap-3">
            <Trash2 className="text-rose-500" />
            <h3 className="text-lg font-semibold">{t("shredTitle")}</h3>
          </div>
          <p className={`mt-3 text-sm ${dark ? "text-slate-300" : "text-slate-600"}`}>{t("shredDesc")}</p>
          <div
            className={`mt-4 rounded-lg p-3 text-xs ${dark ? "bg-slate-900/80 text-slate-300" : "bg-slate-50 text-slate-600"}`}
          >
            <div className="font-semibold">
              <SafeText text={entry.threat_name} />
            </div>
            <SafeText text={entry.original_path} className="selectable mt-1 block break-all font-mono" />
            <div className="selectable mt-1 break-all font-mono opacity-70">{entry.sha256}</div>
          </div>
          <label className={`mt-4 block text-sm ${dark ? "text-slate-300" : "text-slate-600"}`}>
            {t("shredConfirmType", { word })}
            <input
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoFocus
              spellCheck={false}
              className={[
                "mt-2 block w-full rounded-lg border px-3 py-2 font-mono text-sm outline-none",
                dark
                  ? "border-slate-700 bg-slate-950 text-slate-100 focus:border-rose-500"
                  : "border-slate-300 bg-white focus:border-rose-500",
              ].join(" ")}
            />
          </label>
          <div className="mt-6 flex justify-end gap-2">
            <button
              type="button"
              onClick={close}
              disabled={busy}
              className={`rounded-full px-4 py-2 text-sm ${dark ? "text-slate-300 hover:bg-slate-800" : "text-slate-600 hover:bg-slate-100"}`}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              disabled={busy || typed.trim().toUpperCase() !== word.toUpperCase()}
              onClick={async () => {
                setBusy(true);
                const ok = await deleteEntry(entry.id);
                setBusy(false);
                if (ok) {
                  setTyped("");
                  onClose();
                }
              }}
              className="inline-flex items-center gap-2 rounded-full bg-rose-600 px-5 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-40"
            >
              {busy ? <Loader2 size={14} className="animate-spin" /> : <Trash2 size={14} />}
              {t("shred")}
            </button>
          </div>
        </>
      )}
    </Modal>
  );
}
