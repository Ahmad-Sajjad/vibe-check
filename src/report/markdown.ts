import type { ScanResult, Severity } from "../types.js";
import { SEVERITIES } from "../types.js";

const LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const ICON: Record<Severity, string> = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵" };

/**
 * Escape text that may come from the scanned project (titles, table and policy names) so it
 * cannot become links, images, HTML or headings. `code` spans written by the tool are kept.
 */
export const md = (s: string) =>
  s
    .replace(/\r?\n/g, " ")
    .split(/(`[^`]*`)/)
    .map((part, i) =>
      i % 2
        ? part.replace(/\|/g, "\\|")
        : part
            .replace(/[\\`*_[\]<>()#!|~]/g, "\\$&")
            .replace(/&/g, "&amp;")
            // Break GitHub autolinks (https://..., www....) so project text cannot become a link
            .replace(/:\/\//g, ":&#47;&#47;")
            .replace(/\bwww\./gi, (w) => w.slice(0, 3) + "&#46;"),
    )
    .join("");
const code = (s: string) => "`" + s.replace(/`/g, "'") + "`";

export function renderMarkdown(r: ScanResult): string {
  const out: string[] = [];
  out.push(`# Vibe Check report: ${md(r.projectName)}`);
  out.push("");
  out.push(`Scanned ${r.scannedAt.slice(0, 10)} · ${r.filesScanned} files · Vibe Check ${r.toolVersion}`);
  out.push("");

  if (r.empty) {
    out.push("No supported project files found (JavaScript/TypeScript, SQL, package.json or .env).");
    return out.join("\n") + "\n";
  }

  out.push(`**Launch readiness: ${r.verdict}**`);
  out.push("");
  out.push("| Severity | Count |");
  out.push("| --- | --- |");
  for (const s of SEVERITIES) out.push(`| ${ICON[s]} ${LABEL[s]} | ${r.counts[s]} |`);
  out.push("");
  if (r.ignoredCount > 0) out.push(`_${r.ignoredCount} finding(s) ignored by ignore rules._\n`);
  const skipped = r.checks.filter((c) => c.status === "skipped");
  if (skipped.length) {
    out.push("Skipped checks:");
    for (const c of skipped) out.push(`- ${c.id}: ${md(c.reason ?? "")}`);
    out.push("");
  }
  const noted = r.checks.filter((c) => c.status === "ran" && c.reason);
  if (noted.length) {
    out.push("Notes:");
    for (const c of noted) out.push(`- ${c.id}: ${md(c.reason ?? "")}`);
    out.push("");
  }

  if (r.findings.length === 0) {
    out.push("No issues found.");
    return out.join("\n") + "\n";
  }

  let n = 0;
  for (const s of SEVERITIES) {
    const list = r.findings.filter((f) => f.severity === s);
    if (!list.length) continue;
    out.push(`## ${ICON[s]} ${LABEL[s]} (${list.length})`);
    out.push("");
    for (const f of list) {
      n++;
      out.push(`### ${n}. ${md(f.title)}`);
      out.push("");
      out.push(`${code(f.checkId)} · ${code(f.line > 0 ? `${f.file}:${f.line}` : f.file)}`);
      out.push("");
      if (f.snippet) {
        out.push("```");
        out.push(f.snippet.replace(/```/g, "'''"));
        out.push("```");
        out.push("");
      }
      out.push(`**Why it matters:** ${md(f.why)}`);
      out.push("");
      out.push("**How to fix:**");
      f.fix.forEach((step, i) => out.push(`${i + 1}. ${md(step)}`));
      out.push("");
    }
  }
  out.push("---");
  out.push("Static scan by Vibe Check. Secrets are masked; no code left the machine.");
  return out.join("\n") + "\n";
}
