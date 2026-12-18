import { existsSync, readFileSync, statSync } from "node:fs";
import { UsageError } from "./errors.js";
import { validateReport } from "./report/json.js";
import type { Style } from "./report/terminal.js";
import type { Finding, ScanResult, Severity } from "./types.js";
import { SEVERITIES } from "./types.js";
import { sanitizeDeep, sanitizeFinding } from "./util.js";

export interface Comparison {
  before: ScanResult;
  after: ScanResult;
  fixed: Finding[];
  added: Finding[];
  open: Finding[];
  /** Gone from the after scan, but the check that found them did not run there */
  unchecked: Finding[];
  /** Reasons the after scan cannot prove fixes (empty folder, more ignored findings) */
  warnings: string[];
}

export function loadReport(path: string): ScanResult {
  if (!existsSync(path) || !statSync(path).isFile()) throw new UsageError(`Report not found: ${path}`);
  let data: unknown;
  try {
    data = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, ""));
  } catch {
    throw new UsageError(`Not a JSON file: ${path}. Create reports with: vibe-check scan <folder> --json report.json`);
  }
  const errs = validateReport(data);
  if (errs.length) {
    throw new UsageError(`Not a Vibe Check report: ${path} (${errs.slice(0, 3).join("; ")}${errs.length > 3 ? "; ..." : ""})`);
  }
  // Report files can come from anyone: never let any of their text drive the terminal
  const r = sanitizeDeep(data as ScanResult);
  return { ...r, findings: r.findings.map(sanitizeFinding) };
}

/** The check a finding belongs to: SEC-KEYS -> SEC-KEYS, READY-ROBOTS -> READY. */
function checkOf(r: ScanResult, checkId: string): string | undefined {
  return r.checks.find((c) => checkId === c.id || checkId.startsWith(`${c.id}-`))?.id;
}

/** Did the after scan really look for this finding again? */
function ran(r: ScanResult, f: Finding): boolean {
  if (r.empty) return false;
  const id = checkOf(r, f.checkId);
  if (!id) return false; // check missing from this report (other version, edited file)
  const c = r.checks.find((x) => x.id === id)!;
  if (c.status !== "ran") return false;
  return !(c.notCovered ?? []).some((dir) => f.file === dir || f.file.startsWith(`${dir}/`));
}

export function compare(before: ScanResult, after: ScanResult): Comparison {
  const afterKeys = new Set(after.findings.map((f) => f.fingerprint));
  const beforeKeys = new Set(before.findings.map((f) => f.fingerprint));
  const gone = before.findings.filter((f) => !afterKeys.has(f.fingerprint));
  const warnings: string[] = [];
  if (after.empty) warnings.push("The after scan found no project files: check that it scanned the right folder.");
  if (after.ignoredCount > before.ignoredCount) {
    warnings.push(
      `${after.ignoredCount - before.ignoredCount} more finding(s) are ignored in the after scan. Ignored findings are listed as fixed here: make sure they were really fixed.`,
    );
  }
  return {
    before,
    after,
    fixed: gone.filter((f) => ran(after, f)),
    unchecked: gone.filter((f) => !ran(after, f)),
    added: after.findings.filter((f) => !beforeKeys.has(f.fingerprint)),
    open: after.findings.filter((f) => beforeKeys.has(f.fingerprint)),
    warnings,
  };
}

const LABEL: Record<Severity, string> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW" };

export function renderComparison(c: Comparison, style: Style): string {
  const { bold, dim } = style;
  const out: string[] = [];
  const total = (r: ScanResult) => r.findings.length;
  out.push("");
  out.push(bold(`Vibe Check compare: ${c.after.projectName}`));
  if (c.before.projectName !== c.after.projectName) {
    out.push(dim(`Note: comparing different projects (${c.before.projectName} -> ${c.after.projectName})`));
  }
  out.push(
    `Before (${c.before.scannedAt.slice(0, 10)}): ${total(c.before)} issue(s), ${style.verdict(c.before.verdict, c.before.verdict.toUpperCase())}`,
  );
  out.push(
    `After  (${c.after.scannedAt.slice(0, 10)}): ${total(c.after)} issue(s), ${style.verdict(c.after.verdict, c.after.verdict.toUpperCase())}`,
  );
  out.push("");
  out.push(
    `${style.verdict("Ready", `Fixed ${c.fixed.length}`)}   ${style.verdict("Not ready", `New ${c.added.length}`)}   ${style.verdict("Needs work", `Still open ${c.open.length}`)}` +
      (c.unchecked.length ? `   ${dim(`Not checked ${c.unchecked.length}`)}` : ""),
  );
  for (const w of c.warnings) out.push(style.verdict("Needs work", `Warning: ${w}`));
  for (const x of c.after.checks.filter((x) => x.status === "ran" && x.reason)) out.push(dim(`Note (after scan) ${x.id}: ${x.reason}`));
  out.push("");

  const section = (title: string, list: Finding[]) => {
    if (!list.length) return;
    out.push(bold(`${title} (${list.length})`));
    for (const s of SEVERITIES) {
      for (const f of list.filter((x) => x.severity === s)) {
        const where = f.line > 0 ? `${f.file}:${f.line}` : f.file;
        out.push(`  ${style.sev(s, ` ${LABEL[s]} `)} ${f.title} ${dim(`(${where})`)}`);
      }
    }
    out.push("");
  };
  section("Fixed", c.fixed);
  section("New", c.added);
  section("Still open", c.open);
  if (c.unchecked.length) {
    const why = [...new Set(c.unchecked.map((f) => checkOf(c.after, f.checkId)))]
      .map((id) => c.after.checks.find((x) => x.id === id))
      .filter((x) => x?.reason)
      .map((x) => `${x!.id}: ${x!.reason}`);
    out.push(dim(`The after scan did not check these again${why.length ? ` (${why.join("; ")})` : ""}, so they are not proven fixed.`));
    section("Not checked", c.unchecked);
  }
  if (!c.fixed.length && !c.added.length && !c.open.length && !c.unchecked.length) out.push("Both scans are clean.\n");
  return out.join("\n");
}
