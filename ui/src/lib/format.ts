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

export function formatUptime(seconds: number, lang: "zh-TW" | "en" = "zh-TW"): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (lang === "zh-TW") {
    if (d > 0) return `${d} 天 ${h} 小時 ${m} 分`;
    if (h > 0) return `${h} 小時 ${m} 分`;
    if (m > 0) return `${m} 分 ${s} 秒`;
    return `${s} 秒`;
  }
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s}s`;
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

/** db_version follows YYYYMMDDNN or YYYYMMDDHHMM (10–14 digits); derive its publish date. */
export function dbVersionDate(version: number | null | undefined): string | null {
  if (!version) return null;
  const s = String(version);
  if (!/^\d{10,14}$/.test(s)) return null;
  const y = Number(s.slice(0, 4));
  const m = Number(s.slice(4, 6));
  const d = Number(s.slice(6, 8));
  if (y < 2000 || m < 1 || m > 12 || d < 1 || d > 31) return null;
  return `${s.slice(0, 4)}/${s.slice(4, 6)}/${s.slice(6, 8)}`;
}

/**
 * Translates raw English daemon status/update/event messages into natural
 * Traditional Chinese when `lang === "zh-TW"`, while preserving technical
 * versions, counts and URLs verbatim.
 */
export function localizeDaemonMessage(raw: string, lang: "zh-TW" | "en"): string {
  if (!raw || lang !== "zh-TW") return raw;
  const s = raw.trim();

  if (/^checking for signed signature database updates\.{0,3}$/i.test(s)) {
    return "正在向官方伺服器檢查已簽章的病毒碼更新…";
  }

  let m = /^updated signature database from v(\d+) to v(\d+)\s*\((\d+)\s+hashes,\s*(\d+)\s+YARA rules\)$/i.exec(s);
  if (m) {
    const hashes = Number(m[3]).toLocaleString("en-US");
    return `病毒碼已更新：v${m[1]} → v${m[2]}（共 ${hashes} 筆惡意特徵、${m[4]} 條偵測規則）`;
  }

  m = /^updated signature database from v(\d+) to v(\d+)$/i.exec(s);
  if (m) {
    return `病毒碼已更新：v${m[1]} → v${m[2]}`;
  }

  m = /^signature database is already up to date\s*\(v(\d+)\)$/i.exec(s);
  if (m) {
    return `目前病毒碼已是最新版本（v${m[1]}）`;
  }

  if (/^signature database (?:is )?already up to date/i.test(s)) {
    return "目前病毒碼已是最新版本";
  }

  if (/^applying offline signature/i.test(s)) {
    return "正在驗證數位簽章並匯入離線病毒碼更新包…";
  }

  m = /^applied offline signature.*from v(\d+) to v(\d+)/i.exec(s);
  if (m) {
    return `已匯入離線病毒碼更新包：v${m[1]} → v${m[2]}`;
  }

  if (/^connected$/i.test(s)) return "已連線至背景防護服務";
  if (/^disconnected$/i.test(s)) return "與背景防護服務的連線已中斷";

  m = /^signature update failed:\s*(.+)$/i.exec(s);
  if (m) {
    const detail = m[1]!;
    if (/offline_mode/i.test(detail)) {
      return "病毒碼更新失敗：目前已開啟純離線模式，請改用離線更新包。";
    }
    if (/HTTP request failed|error sending request|dns error|timed out/i.test(detail)) {
      return `病毒碼更新失敗：無法連線至更新伺服器，請檢查網路狀態（${detail}）`;
    }
    if (/rollback/i.test(detail)) {
      return "病毒碼更新失敗：偵測到版本降級風險，系統已自動拒絕套用。";
    }
    if (/signature verification|ed25519/i.test(detail)) {
      return "病毒碼更新失敗：Ed25519 數位簽章驗證未通過，已拒絕套用。";
    }
    return `病毒碼更新失敗：${detail}`;
  }

  if (/^s8guard-daemon is already running$/i.test(s)) {
    return "背景防護服務已在運作中";
  }

  return s;
}

/** Localizes ShieldAlert payloads (including UsbShield auto-scan alerts). */
export function localizeShieldAlert(
  shieldType: string,
  path: string,
  actionTaken: string,
  lang: "zh-TW" | "en",
): { text: string; tone: "ok" | "warn" | "danger" | "info" } {
  const cleanPath = safeDisplay(path);
  if (shieldType === "UsbShield") {
    if (actionTaken === "usb_inserted_scanning") {
      return {
        text:
          lang === "zh-TW"
            ? `偵測到隨身碟插入（${cleanPath}），正在自動掃描可疑檔案…`
            : `Removable USB drive inserted (${cleanPath}) — scanning automatically…`,
        tone: "info",
      };
    }
    let m = /^usb_scan_clean:(\d+)$/.exec(actionTaken);
    if (m) {
      return {
        text:
          lang === "zh-TW"
            ? `隨身碟安全檢查完成（${cleanPath}）：已掃描 ${Number(m[1]).toLocaleString()} 個檔案，未發現威脅`
            : `USB drive clean (${cleanPath}): ${Number(m[1]).toLocaleString()} files scanned`,
        tone: "ok",
      };
    }
    m = /^usb_scan_threats:(\d+):(\d+)$/.exec(actionTaken);
    if (m) {
      return {
        text:
          lang === "zh-TW"
            ? `隨身碟（${cleanPath}）掃描完成：在 ${Number(m[2]).toLocaleString()} 個檔案中發現 ${m[1]} 個威脅！`
            : `USB drive (${cleanPath}) scan found ${m[1]} threat(s) across ${Number(m[2]).toLocaleString()} files!`,
        tone: "danger",
      };
    }
    m = /^usb_threat_quarantined:(.+)$/.exec(actionTaken);
    if (m) {
      return {
        text:
          lang === "zh-TW"
            ? `隨身碟防護已自動隔離威脅「${m[1]}」：${cleanPath}`
            : `USB shield quarantined "${m[1]}": ${cleanPath}`,
        tone: "danger",
      };
    }
    m = /^usb_(?:threat|suspicious)_detected:(.+)$/.exec(actionTaken);
    if (m) {
      return {
        text:
          lang === "zh-TW"
            ? `隨身碟偵測到威脅「${m[1]}」：${cleanPath}`
            : `USB shield detected "${m[1]}": ${cleanPath}`,
        tone: "danger",
      };
    }
  }

  if (shieldType === "clipboard_clickfix") {
    const cleanAction = safeDisplay(actionTaken);
    return {
      text:
        lang === "zh-TW"
          ? `剪貼簿防護警報：偵測到疑似假驗證碼釣魚指令（${cleanPath}）→ ${cleanAction}。切勿貼到「執行 (Win+R)」視窗！`
          : `Clipboard Guard Alert: suspicious ClickFix shell command (${cleanPath}) detected — do NOT paste into Win+R!`,
      tone: "danger",
    };
  }

  if (shieldType === "clipboard_clickfix_suspicious") {
    const cleanAction = safeDisplay(actionTaken);
    return {
      text:
        lang === "zh-TW"
          ? `剪貼簿腳本提醒（${cleanPath}）：${cleanAction}`
          : `Clipboard Script Reminder (${cleanPath}): ${cleanAction}`,
      tone: "warn",
    };
  }

  const cleanAction = safeDisplay(actionTaken);
  const shieldLabel =
    lang === "zh-TW"
      ? shieldType === "HotFolderShield"
        ? "熱區即時監控"
        : shieldType === "CanaryShield"
          ? "勒索誘餌護盾"
          : shieldType === "BehaviorShield"
            ? "行為護盾"
            : shieldType
      : shieldType;

  return {
    text: `${shieldLabel}：${cleanPath} → ${cleanAction}`,
    tone: "danger",
  };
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
