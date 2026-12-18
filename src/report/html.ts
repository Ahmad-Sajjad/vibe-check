import type { Finding, ScanResult, Severity } from "../types.js";
import { SEVERITIES } from "../types.js";

export interface Branding {
  /** Shown as "Prepared by" in the header and footer */
  preparedBy?: string;
  /** Link for the preparedBy name (https only) */
  url?: string;
}

const LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
const e = escapeHtml;

/** Turn `code` spans in fix steps into <code>, after escaping. */
function inline(s: string): string {
  return e(s).replace(/`([^`]+)`/g, "<code>$1</code>");
}

const VERDICT_TEXT: Record<ScanResult["verdict"], string> = {
  "Not ready": "Fix the critical and high issues before you launch.",
  "Needs work": "No blockers, but a few things to clean up before launch.",
  Ready: "No issues found by this scan.",
};

const CSS = `
:root{--ink:#14161a;--muted:#5b6270;--line:#e4e6eb;--paper:#ffffff;--bg:#f4f5f7;
--critical:#b4231b;--critical-bg:#fdecea;--high:#c2500a;--high-bg:#fff1e6;--medium:#8a6100;--medium-bg:#fff8e1;--low:#2f5d8a;--low-bg:#eaf2fb;
--ok:#1d7a46;--ok-bg:#e7f6ee}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:13px}
.wrap{max-width:920px;margin:0 auto;padding:32px 20px 48px}
header.top{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.brand{font-weight:700;letter-spacing:.02em;font-size:13px;text-transform:uppercase;color:var(--muted)}
h1{font-size:28px;line-height:1.2;margin:4px 0 6px;word-break:break-word}
.meta{color:var(--muted);font-size:13px}
.prepared{font-size:13px;color:var(--muted);text-align:right}
.prepared a{color:inherit}
.verdict{border-radius:14px;padding:20px 22px;margin:8px 0 18px;display:flex;gap:16px;align-items:center;flex-wrap:wrap;border:1px solid transparent}
.verdict .label{font-size:12px;text-transform:uppercase;letter-spacing:.06em;font-weight:700;opacity:.8}
.verdict .value{font-size:26px;font-weight:800;line-height:1.1}
.verdict p{margin:0;flex:1 1 260px}
.v-not-ready{background:var(--critical-bg);color:var(--critical);border-color:#f5c6c2}
.v-needs-work{background:var(--medium-bg);color:var(--medium);border-color:#f1dfa6}
.v-ready{background:var(--ok-bg);color:var(--ok);border-color:#bfe5cf}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px}
.card{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:14px 16px;border-top:4px solid}
.card .n{font-size:28px;font-weight:800;line-height:1}
.card .t{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin-top:6px;font-weight:600}
.c-critical{border-top-color:var(--critical)}.c-critical .n{color:var(--critical)}
.c-high{border-top-color:var(--high)}.c-high .n{color:var(--high)}
.c-medium{border-top-color:var(--medium)}.c-medium .n{color:var(--medium)}
.c-low{border-top-color:var(--low)}.c-low .n{color:var(--low)}
.notes{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:12px 16px;margin-bottom:26px;font-size:13px;color:var(--muted)}
.notes ul{margin:4px 0 0;padding-left:18px}
h2{font-size:18px;margin:28px 0 12px;display:flex;align-items:center;gap:10px}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.d-critical{background:var(--critical)}.d-high{background:var(--high)}.d-medium{background:var(--medium)}.d-low{background:var(--low)}
.finding{background:var(--paper);border:1px solid var(--line);border-left:5px solid;border-radius:12px;padding:16px 18px;margin-bottom:14px;break-inside:avoid}
.f-critical{border-left-color:var(--critical)}.f-high{border-left-color:var(--high)}.f-medium{border-left-color:var(--medium)}.f-low{border-left-color:var(--low)}
.finding h3{font-size:16px;margin:0 0 6px;line-height:1.35;word-break:break-word}
.where{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center;font-size:12px;color:var(--muted);margin-bottom:10px}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:2px 8px;border-radius:999px}
.b-critical{background:var(--critical-bg);color:var(--critical)}.b-high{background:var(--high-bg);color:var(--high)}
.b-medium{background:var(--medium-bg);color:var(--medium)}.b-low{background:var(--low-bg);color:var(--low)}
.where code{background:var(--bg);padding:2px 6px;border-radius:6px;word-break:break-all}
pre{background:#0f1115;color:#e6e8ec;padding:10px 12px;border-radius:8px;overflow-x:auto;margin:0 0 12px;white-space:pre-wrap;word-break:break-word}
.why{margin:0 0 10px}
.fix-title{font-weight:700;font-size:13px;margin:0 0 4px}
ol{margin:0;padding-left:20px}
ol li{margin:3px 0}
ol code,.why code{background:var(--bg);padding:1px 5px;border-radius:5px;word-break:break-word}
.empty{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:28px;text-align:center;color:var(--muted)}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
@media (max-width:640px){
  .wrap{padding:20px 14px 36px}
  h1{font-size:22px}
  .cards{grid-template-columns:repeat(2,1fr)}
  .verdict .value{font-size:22px}
  .prepared{text-align:left}
}
@media print{
  body{background:#fff}
  .wrap{max-width:none;padding:0}
  .finding,.card,.notes{border-color:#ccc}
  pre{background:#f4f5f7;color:#14161a;border:1px solid #ddd}
  a{color:inherit;text-decoration:none}
}
`;

function findingHtml(f: Finding, n: number): string {
  const where = f.line > 0 ? `${f.file}:${f.line}` : f.file;
  return `<article class="finding f-${f.severity}">
<h3>${n}. ${e(f.title)}</h3>
<div class="where"><span class="badge b-${f.severity}">${LABEL[f.severity]}</span><code>${e(where)}</code><span>${e(f.checkId)}</span></div>
${f.snippet ? `<pre>${e(f.snippet)}</pre>` : ""}
<p class="why"><strong>Why it matters:</strong> ${inline(f.why)}</p>
<p class="fix-title">How to fix</p>
<ol>${f.fix.map((s) => `<li>${inline(s)}</li>`).join("")}</ol>
</article>`;
}

export function renderHtml(r: ScanResult, brand: Branding = {}): string {
  const date = r.scannedAt.slice(0, 10);
  const vClass = "v-" + r.verdict.toLowerCase().replace(/\s+/g, "-");
  const by = brand.preparedBy
    ? brand.url && /^https:\/\//.test(brand.url)
      ? `<a href="${e(brand.url)}">${e(brand.preparedBy)}</a>`
      : e(brand.preparedBy)
    : "";

  const notes: string[] = [];
  if (r.ignoredCount > 0) notes.push(`${r.ignoredCount} finding(s) ignored by ignore rules.`);
  for (const c of r.checks.filter((c) => c.status === "skipped")) notes.push(`Skipped ${c.id}: ${c.reason ?? ""}`);
  for (const c of r.checks.filter((c) => c.status === "ran" && c.reason)) notes.push(`Note ${c.id}: ${c.reason}`);

  let body: string;
  if (r.empty) {
    body = `<div class="empty">No supported project files found (JavaScript/TypeScript, SQL, package.json or .env).</div>`;
  } else {
    let n = 0;
    const sections = SEVERITIES.map((s) => {
      const list = r.findings.filter((f) => f.severity === s);
      if (!list.length) return "";
      return `<section><h2><span class="dot d-${s}"></span>${LABEL[s]} (${list.length})</h2>${list.map((f) => findingHtml(f, ++n)).join("\n")}</section>`;
    }).join("\n");
    body = `
<div class="verdict ${vClass}"><div><div class="label">Launch readiness</div><div class="value">${e(r.verdict)}</div></div><p>${e(VERDICT_TEXT[r.verdict])}</p></div>
<div class="cards">${SEVERITIES.map((s) => `<div class="card c-${s}"><div class="n">${r.counts[s]}</div><div class="t">${LABEL[s]}</div></div>`).join("")}</div>
${notes.length ? `<div class="notes"><strong>Notes</strong><ul>${notes.map((x) => `<li>${e(x)}</li>`).join("")}</ul></div>` : ""}
${r.findings.length ? sections : `<div class="empty">No issues found.</div>`}`;
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>Vibe Check report: ${e(r.projectName)}</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
<header class="top">
<div><div class="brand">Vibe Check · Security &amp; launch readiness</div><h1>${e(r.projectName)}</h1>
<div class="meta">Scanned ${e(date)} · ${r.filesScanned} files · ${r.findings.length} finding(s)</div></div>
${by ? `<div class="prepared">Prepared by<br><strong>${by}</strong></div>` : ""}
</header>
${body}
<footer><span>Static scan by Vibe Check ${e(r.toolVersion)}. Secrets are masked; no code left the machine.</span>${by ? `<span>Prepared by ${by}</span>` : ""}</footer>
</div>
</body>
</html>
`;
}
