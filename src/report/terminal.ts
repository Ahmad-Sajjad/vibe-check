import type { ScanResult, Severity } from "../types.js";
import { SEVERITIES } from "../types.js";

export interface Style {
  bold(s: string): string;
  dim(s: string): string;
  sev(sev: Severity, s: string): string;
  verdict(v: ScanResult["verdict"], s: string): string;
}

const esc = (code: string) => (s: string) => `\x1b[${code}m${s}\x1b[0m`;

export const COLOR: Style = {
  bold: esc("1"),
  dim: esc("2"),
  sev: (sev, s) =>
    ({ critical: esc("1;41;97"), high: esc("1;31"), medium: esc("33"), low: esc("36") })[sev](s),
  verdict: (v, s) => ({ "Not ready": esc("1;31"), "Needs work": esc("1;33"), Ready: esc("1;32") })[v](s),
};

export const PLAIN: Style = {
  bold: (s) => s,
  dim: (s) => s,
  sev: (_, s) => s,
  verdict: (_, s) => s,
};

const LABEL: Record<Severity, string> = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
};

export function renderTerminal(r: ScanResult, style: Style = PLAIN): string {
  const out: string[] = [];
  const { bold, dim } = style;
  out.push("");
  out.push(bold(`Vibe Check: ${r.projectName}`));
  out.push(dim(`${r.filesScanned} files scanned, ${r.filesSkipped} skipped`));
  out.push("");

  if (r.empty) {
    out.push("No supported project files found (JavaScript/TypeScript, SQL, package.json or .env).");
    out.push(dim("Point vibe-check at the root folder of your app, for example: vibe-check scan ./my-app"));
    out.push("");
    return out.join("\n");
  }

  out.push(`Launch readiness: ${style.verdict(r.verdict, r.verdict.toUpperCase())}`);
  out.push(
    SEVERITIES.map((s) => style.sev(s, ` ${LABEL[s]} ${r.counts[s]} `)).join("  "),
  );
  if (r.ignoredCount > 0) out.push(dim(`${r.ignoredCount} finding(s) ignored by your ignore rules`));
  const skipped = r.checks.filter((c) => c.status === "skipped");
  for (const c of skipped) out.push(dim(`Skipped ${c.id}: ${c.reason}`));
  for (const c of r.checks.filter((c) => c.status === "ran" && c.reason)) out.push(dim(`Note ${c.id}: ${c.reason}`));
  out.push("");

  if (r.findings.length === 0) {
    out.push(style.verdict("Ready", "No issues found."));
    out.push("");
    return out.join("\n");
  }

  for (const sev of SEVERITIES) {
    const list = r.findings.filter((f) => f.severity === sev);
    if (list.length === 0) continue;
    out.push(style.sev(sev, ` ${LABEL[sev]} (${list.length}) `));
    out.push("");
    list.forEach((f) => {
      const where = f.line > 0 ? `${f.file}:${f.line}` : f.file;
      out.push(`  ${bold(f.title)}`);
      out.push(`  ${dim(`${f.checkId} · ${where}`)}`);
      if (f.snippet) out.push(`  ${dim("> " + f.snippet)}`);
      out.push(`  Why: ${f.why}`);
      out.push("  Fix:");
      f.fix.forEach((step, i) => out.push(`    ${i + 1}. ${step}`));
      out.push("");
    });
  }
  return out.join("\n");
}
