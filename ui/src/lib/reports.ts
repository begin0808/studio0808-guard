// SPDX-License-Identifier: MPL-2.0
// Pure report formatters (HTML / CSV / JSON) for Studio0808 Guard v1.6.0.
// Every dynamic string embedded in HTML is strictly entity-escaped; exported
// files are written via the least-privilege Tauri `save_text_export` command.

import type { DaemonStatus, QuarantineEntry, ScanSummary, StartupAuditItem } from "./types";
import type { ThreatItem } from "../state/GuardContext";
import { dbVersionDate, formatBytes, formatDateTime, formatDuration, threatName } from "./format";
import type { Lang } from "./i18n";

export interface SecurityReportPayload {
  generatedAt: string;
  appVersion: string;
  lang: Lang;
  status: DaemonStatus | null;
  history: ScanSummary[];
  threats: ThreatItem[];
  quarantine: QuarantineEntry[];
  startupItems: StartupAuditItem[] | null;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function csvCell(raw: string | number | boolean): string {
  const str = String(raw);
  // Mitigate spreadsheet formula injection (`=`, `+`, `-`, `@`, tab, CR).
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function buildSecurityReportJson(data: SecurityReportPayload): string {
  return JSON.stringify(
    {
      product: "Studio0808 Guard",
      version: data.appVersion,
      generated_at: data.generatedAt,
      status: data.status,
      scan_history: data.history,
      detected_threats: data.threats.map((t) => ({
        threat: threatName(t.report.verdict),
        path: t.report.path,
        sha256: t.report.sha256,
        status: t.status,
        detected_at: new Date(t.detectedAt).toISOString(),
      })),
      quarantine_count: data.quarantine.length,
      startup_audit_count: data.startupItems?.length ?? null,
    },
    null,
    2,
  );
}

export function buildSecurityReportCsv(history: ScanSummary[], lang: Lang): string {
  const header =
    lang === "zh-TW"
      ? ["完成時間", "掃描類型", "已掃描檔案", "惡意威脅", "可疑項目", "略過檔案", "錯誤數", "耗時(毫秒)", "是否中止"]
      : ["Completed At", "Scan Type", "Files Scanned", "Threats", "Suspicious", "Skipped", "Errors", "Duration (ms)", "Cancelled"];
  const lines = [header.map(csvCell).join(",")];
  for (const s of history) {
    lines.push(
      [
        s.completed_at,
        s.scan_type,
        s.scanned_files,
        s.threats_found,
        s.suspicious_found,
        s.skipped_files,
        s.errors,
        s.duration_ms,
        s.cancelled ? "true" : "false",
      ]
        .map(csvCell)
        .join(","),
    );
  }
  // UTF-8 BOM ensures Microsoft Excel displays Traditional Chinese cleanly.
  return `\uFEFF${lines.join("\r\n")}\r\n`;
}

export function buildSecurityReportHtml(data: SecurityReportPayload): string {
  const zh = data.lang === "zh-TW";
  const dbVer = data.status?.db_version ? `v${data.status.db_version}` : "—";
  const dbDate = dbVersionDate(data.status?.db_version) ?? "";
  const title = zh ? "Studio0808 Guard 安全健檢報告" : "Studio0808 Guard Security Report";

  const historyRows =
    data.history.length === 0
      ? `<tr><td colspan="6" class="muted">${zh ? "尚無掃描紀錄" : "No scan history recorded."}</td></tr>`
      : data.history
          .map(
            (s) =>
              `<tr><td>${escapeHtml(formatDateTime(s.completed_at))}</td><td>${escapeHtml(s.scan_type)}</td><td>${s.scanned_files.toLocaleString()}</td><td class="${s.threats_found > 0 ? "danger" : ""}">${s.threats_found}</td><td>${s.suspicious_found}</td><td>${escapeHtml(formatDuration(s.duration_ms))}</td></tr>`,
          )
          .join("");

  const threatRows =
    data.threats.length === 0
      ? `<tr><td colspan="4" class="muted">${zh ? "目前無待處理威脅紀錄" : "No threats recorded."}</td></tr>`
      : data.threats
          .slice(0, 100)
          .map(
            (th) =>
              `<tr><td>${escapeHtml(threatName(th.report.verdict))}</td><td class="mono">${escapeHtml(th.report.path)}</td><td>${escapeHtml(th.status)}</td><td>${escapeHtml(formatDateTime(th.detectedAt))}</td></tr>`,
          )
          .join("");

  const vaultRows =
    data.quarantine.length === 0
      ? `<tr><td colspan="4" class="muted">${zh ? "隔離保險箱目前為空" : "Quarantine vault is empty."}</td></tr>`
      : data.quarantine
          .map(
            (q) =>
              `<tr><td>${escapeHtml(q.threat_name)}</td><td class="mono">${escapeHtml(q.original_path)}</td><td>${escapeHtml(formatBytes(q.original_size_bytes))}</td><td>${escapeHtml(formatDateTime(q.quarantined_at))}</td></tr>`,
          )
          .join("");

  return `<!DOCTYPE html>
<html lang="${zh ? "zh-Hant" : "en"}">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: "Segoe UI", "Microsoft JhengHei UI", system-ui, sans-serif; background: #F5F0E1; color: #1C261D; margin: 0; padding: 28px; line-height: 1.55; }
  .wrap { max-width: 960px; margin: 0 auto; background: #FCF9F1; border: 1px solid rgba(139,118,86,0.28); border-radius: 18px; padding: 28px; box-shadow: 0 10px 24px rgba(74,57,32,0.08); }
  h1 { margin: 0 0 6px; color: #1E5A22; font-size: 22px; }
  .meta { font-size: 13px; color: #505B4B; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: #fff; border: 1px solid rgba(139,118,86,0.22); border-radius: 12px; padding: 12px 14px; }
  .card .k { font-size: 12px; color: #505B4B; }
  .card .v { font-size: 18px; font-weight: 700; margin-top: 2px; }
  h2 { font-size: 15px; margin: 22px 0 8px; color: #1C261D; border-bottom: 1px solid rgba(139,118,86,0.22); padding-bottom: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; background: #fff; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #ECE4D0; }
  th { background: #EFE8D6; font-weight: 700; color: #374236; }
  .mono { font-family: Consolas, monospace; word-break: break-all; font-size: 12px; }
  .danger { color: #C62828; font-weight: 700; }
  .muted { color: #6B7280; text-align: center; padding: 16px; }
  @media print { body { background: #fff; padding: 0; } .wrap { box-shadow: none; border: none; } }
</style>
</head>
<body>
  <div class="wrap">
    <h1>${escapeHtml(title)}</h1>
    <div class="meta">${zh ? "產生時間" : "Generated"}: ${escapeHtml(formatDateTime(data.generatedAt))} · Studio0808 Guard v${escapeHtml(data.appVersion)}</div>
    <div class="grid">
      <div class="card"><div class="k">${zh ? "病毒碼版本" : "Signature DB"}</div><div class="v">${escapeHtml(dbVer)}</div><div class="k">${escapeHtml(dbDate)}</div></div>
      <div class="card"><div class="k">${zh ? "掃描次數" : "Scans Recorded"}</div><div class="v">${data.history.length}</div></div>
      <div class="card"><div class="k">${zh ? "檢出威脅紀錄" : "Detected Threats"}</div><div class="v">${data.threats.length}</div></div>
      <div class="card"><div class="k">${zh ? "隔離保險箱項目" : "Quarantined Items"}</div><div class="v">${data.quarantine.length}</div></div>
    </div>
    <h2>${zh ? "掃描歷史摘要" : "Scan History"}</h2>
    <table><thead><tr><th>${zh ? "完成時間" : "Completed"}</th><th>${zh ? "類型" : "Type"}</th><th>${zh ? "掃描檔數" : "Files"}</th><th>${zh ? "威脅" : "Threats"}</th><th>${zh ? "可疑" : "Suspicious"}</th><th>${zh ? "耗時" : "Duration"}</th></tr></thead><tbody>${historyRows}</tbody></table>
    <h2>${zh ? "威脅檢出明細" : "Threat Detections"}</h2>
    <table><thead><tr><th>${zh ? "威脅名稱" : "Threat"}</th><th>${zh ? "檔案路徑" : "Path"}</th><th>${zh ? "狀態" : "Status"}</th><th>${zh ? "時間" : "Detected"}</th></tr></thead><tbody>${threatRows}</tbody></table>
    <h2>${zh ? "隔離保險箱清單" : "Quarantine Vault"}</h2>
    <table><thead><tr><th>${zh ? "威脅名稱" : "Threat"}</th><th>${zh ? "原始路徑" : "Original Path"}</th><th>${zh ? "大小" : "Size"}</th><th>${zh ? "隔離時間" : "Quarantined"}</th></tr></thead><tbody>${vaultRows}</tbody></table>
  </div>
</body>
</html>`;
}
