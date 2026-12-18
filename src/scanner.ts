import { existsSync, statSync } from "node:fs";
import { basename, resolve } from "node:path";
import { openApiCheck, weakAuthCheck } from "./checks/api.js";
import { makeDepsCheck, type DepsOptions } from "./checks/deps.js";
import { envCommitCheck, envExampleCheck, envPublicCheck } from "./checks/env.js";
import { keysCheck } from "./checks/keys.js";
import { readinessCheck } from "./checks/ready.js";
import { rlsCheck } from "./checks/rls.js";
import { serviceRoleClientCheck } from "./checks/serviceRole.js";
import { UsageError } from "./errors.js";
import { applyIgnores, loadPrivateConfig } from "./ignore.js";
import type { Check, CheckStatus, Finding, ScanResult, Severity, Verdict } from "./types.js";
import { SEVERITIES } from "./types.js";
import { VERSION } from "./version.js";
import { sanitize } from "./util.js";
import { loadProject } from "./walker.js";

export function defaultChecks(deps: DepsOptions = {}): Check[] {
  return [
    keysCheck,
    envCommitCheck,
    envPublicCheck,
    envExampleCheck,
    serviceRoleClientCheck,
    rlsCheck,
    openApiCheck,
    weakAuthCheck,
    makeDepsCheck(deps),
    readinessCheck,
  ];
}

const SUPPORTED = /\.(m|c)?(j|t)sx?$|\.sql$|(^|\/)package\.json$|(^|\/)\.env(\..+)?$/;

export function verdictFor(counts: Record<Severity, number>): Verdict {
  if (counts.critical + counts.high > 0) return "Not ready";
  if (counts.medium + counts.low > 0) return "Needs work";
  return "Ready";
}

export function sortFindings(findings: Finding[]): Finding[] {
  const rank = (s: Severity) => SEVERITIES.indexOf(s);
  return [...findings].sort(
    (a, b) =>
      rank(a.severity) - rank(b.severity) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.checkId.localeCompare(b.checkId),
  );
}

export interface ScanOptions {
  checks?: Check[];
  now?: Date;
  /** Saved npm audit JSON */
  auditFile?: string;
  /** Never run npm audit (tests use this so they stay offline) */
  noAudit?: boolean;
  /** Path to the private config (config/private/vibecheck.json). Missing file is fine. */
  privateConfigPath?: string;
}

export function scan(path: string, opts: ScanOptions = {}): ScanResult {
  const root = resolve(path);
  if (!existsSync(root)) throw new UsageError(`Folder not found: ${path}`);
  if (!statSync(root).isDirectory()) {
    throw new UsageError(`Not a folder: ${path}. Give the path to your project folder, for example: vibe-check scan ./my-app`);
  }

  let privateRules;
  try {
    privateRules = loadPrivateConfig(opts.privateConfigPath);
  } catch (e) {
    throw new UsageError((e as Error).message);
  }

  const ctx = loadProject(root);
  const checks: CheckStatus[] = [];
  let findings: Finding[] = [];
  const empty = !ctx.files.some((f) => SUPPORTED.test(f.path));

  if (!empty) {
    for (const c of opts.checks ?? defaultChecks({ auditFile: opts.auditFile, noRun: opts.noAudit })) {
      const skip = c.skipFor?.(ctx);
      if (skip) {
        checks.push({ id: c.id, name: c.name, status: "skipped", reason: skip });
        continue;
      }
      const res = c.run(ctx);
      const outcome = Array.isArray(res) ? { findings: res } : res;
      if (outcome.skippedReason) {
        checks.push({ id: c.id, name: c.name, status: "skipped", reason: sanitize(outcome.skippedReason) });
      } else {
        checks.push({ id: c.id, name: c.name, status: "ran", ...(outcome.note ? { reason: sanitize(outcome.note) } : {}), ...(outcome.notCovered?.length ? { notCovered: outcome.notCovered.map(sanitize) } : {}) });
      }
      findings.push(...outcome.findings);
    }
  }

  const { kept, ignored } = applyIgnores(findings, ctx.files, privateRules);
  findings = sortFindings(kept);
  const counts = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
  for (const f of findings) counts[f.severity]++;

  return {
    schemaVersion: 1,
    tool: "vibe-check",
    toolVersion: VERSION,
    projectName: sanitize(basename(root)),
    scannedAt: (opts.now ?? new Date()).toISOString(),
    filesScanned: ctx.files.length,
    filesSkipped: ctx.skipped.length,
    stack: ctx.stack,
    checks,
    findings,
    ignoredCount: ignored,
    counts,
    verdict: verdictFor(counts),
    empty,
  };
}
