// SPDX-License-Identifier: MPL-2.0
// FC-08 anti-XSS gate: fails the build if any frontend source uses raw HTML
// injection sinks. File names, paths and threat names are attacker-controlled
// strings and must only ever be rendered as React text nodes.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../src", import.meta.url));
const forbidden = [
  { re: /dangerouslySetInnerHTML/, why: "raw HTML injection (React)" },
  { re: /\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(/, why: "DOM HTML sink" },
  { re: /document\.write\s*\(/, why: "document.write sink" },
  { re: /\beval\s*\(|new\s+Function\s*\(/, why: "dynamic code evaluation" },
  { re: /createContextualFragment|DOMParser\s*\(/, why: "HTML parsing sink" },
  { re: /setAttribute\s*\(\s*["']on/i, why: "inline event handler attribute" },
];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else if (/\.(tsx?|jsx?|mjs)$/.test(name)) out.push(full);
  }
  return out;
}

let violations = 0;
for (const file of walk(root)) {
  const lines = readFileSync(file, "utf8").split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const { re, why } of forbidden) {
      if (re.test(line)) {
        violations += 1;
        console.error(`[audit-xss] ${relative(root, file)}:${idx + 1} — ${why}: ${line.trim()}`);
      }
    }
  });
}

if (violations > 0) {
  console.error(`[audit-xss] FAILED: ${violations} forbidden HTML/code sink(s) found.`);
  process.exit(1);
}
console.log("[audit-xss] OK: no raw HTML / dynamic-code sinks in ui/src.");
