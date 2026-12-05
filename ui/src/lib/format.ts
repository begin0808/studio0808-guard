// SPDX-License-Identifier: MPL-2.0
import type { DetectionSource, ScanVerdict, ThreatSeverity } from "./types";

// Unicode bidi overrides / isolates and zero-width chars let a malicious file
// name masquerade (e.g. "invoice‮txt.exe" renders as "invoiceexe.txt").
// Render them as visible escape markers instead — always as plain React text.
const SPOOF_CHARS = /[​-‏‪-‮⁦-⁩﻿]/g;

export function safeDisplay(text: string | null | undefined): string {
  if (!text) return "";
  return text.replace(SPOOF_CHARS, (c) => `⟨U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}⟩`);
}

export function hasSpoofChars(text: string | null | undefined): boolean {
  return !!text && new RegExp(SPOOF_CHARS.source).test(text);
}

export function fileName(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const total = Math.floor(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (n: number) => n.toString().padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${seconds % 60}s`;
}

export function formatDate(iso: string | number | Date | null | undefined): string {
  if (iso === null || iso === undefined) return "—";
  const d = iso instanceof Date ? iso : new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`;
}

export function formatDateTime(iso: string | number | Date | null | undefined): string {
  if (iso === null || iso === undefined) return "—";
  const d = iso instanceof Date ? iso : new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${formatDate(d)} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** db_version follows YYYYMMDDNN (e.g. 2026120401); derive its publish date. */
export function dbVersionDate(version: number | null | undefined): string | null {
  if (!version) return null;
  const s = String(version);
  if (!/^\d{10}$/.test(s)) return null;
  const y = Number(s.slice(0, 4));
  const m = Number(s.slice(4, 6));
  const d = Number(s.slice(6, 8));
  if (y < 2000 || m < 1 || m > 12 || d < 1 || d > 31) return null;
  return `${s.slice(0, 4)}/${s.slice(4, 6)}/${s.slice(6, 8)}`;
}

export type VerdictClass = "malicious" | "suspicious" | "clean" | "skipped" | "error";

export function verdictKind(v: ScanVerdict): string {
  return typeof v === "string" ? v : Object.keys(v)[0] ?? "Unknown";
}

export function verdictClass(v: ScanVerdict): VerdictClass {
  if (typeof v === "string") {
    if (v === "Clean" || v === "WhitelistedCloudKillSwitch") return "clean";
    return "skipped";
  }
  if ("Malicious" in v) return "malicious";
  if ("Suspicious" in v) return "suspicious";
  if ("Error" in v) return "error";
  if ("WhitelistedTrustedSigner" in v) return "clean";
  return "skipped";
}

export function threatName(v: ScanVerdict): string {
  if (typeof v !== "string") {
    if ("Malicious" in v) return v.Malicious.threat_name;
    if ("Suspicious" in v) return v.Suspicious.threat_name;
  }
  return verdictKind(v);
}

export function severityOf(v: ScanVerdict): ThreatSeverity | "Suspicious" | null {
  if (typeof v !== "string") {
    if ("Malicious" in v) return v.Malicious.severity;
    if ("Suspicious" in v) return "Suspicious";
  }
  return null;
}

export interface SourceDetail {
  label: string;
  rule?: string;
  score?: number;
  reasons: string[];
}

export function sourceDetail(v: ScanVerdict): SourceDetail | null {
  if (typeof v === "string") return null;
  if ("Suspicious" in v) {
    return { label: "Heuristic", score: v.Suspicious.score, reasons: v.Suspicious.reasons };
  }
  if (!("Malicious" in v)) return null;
  const src: DetectionSource = v.Malicious.source;
  if (typeof src === "string") return { label: src, reasons: [] };
  if ("YaraRule" in src) return { label: "YaraRule", rule: src.YaraRule.rule_name, reasons: [] };
  return { label: "Heuristic", score: src.Heuristic.score, reasons: src.Heuristic.reasons };
}
