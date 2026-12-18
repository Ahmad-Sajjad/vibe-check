import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { Check, CheckOutcome, Finding, ProjectContext, Severity } from "../types.js";
import { makeFinding } from "../util.js";

const NPM_REGISTRY = "https://registry.npmjs.org/";
/** Lockfiles of big apps run to a few MB; anything far larger is not a real one. */
const MAX_PACKAGE_FILE = 50 * 1024 * 1024;

/**
 * A plain file inside the project: not a symbolic link (which could point at /dev/zero or a
 * private file outside the repo) and not absurdly large. Throws with a short reason otherwise.
 */
function plainFile(path: string, label: string): string {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st) throw new Error(`${label} not found`);
  if (st.isSymbolicLink()) throw new Error(`${label} is a symbolic link (not followed for safety)`);
  if (!st.isFile()) throw new Error(`${label} is not a file`);
  if (st.size > MAX_PACKAGE_FILE) throw new Error(`${label} is larger than 50 MB`);
  return path;
}

export interface DepsOptions {
  /** Saved `npm audit --json` output to use instead of running npm */
  auditFile?: string;
  /** Do not run `npm audit` (use only a saved file) */
  noRun?: boolean;
}

const SEVERITY: Record<string, Severity> = {
  critical: "critical",
  high: "high",
  moderate: "medium",
  low: "low",
  info: "low",
};

interface AuditVia {
  title?: string;
  url?: string;
  severity?: string;
  range?: string;
}

interface AuditVuln {
  name: string;
  severity: string;
  isDirect?: boolean;
  via: (string | AuditVia)[];
  range?: string;
  fixAvailable?: boolean | { name: string; version: string; isSemVerMajor?: boolean };
}

/** Parse npm audit v2 JSON (npm 7+). Throws with a readable message for anything else. */
export function parseAudit(json: string): AuditVuln[] {
  let data: unknown;
  try {
    data = JSON.parse(json);
  } catch {
    throw new Error("audit output is not valid JSON");
  }
  const d = data as { vulnerabilities?: Record<string, AuditVuln>; error?: { summary?: string }; auditReportVersion?: number };
  if (d.error) throw new Error(`npm audit failed: ${d.error.summary ?? "unknown error"}`);
  if (!d.vulnerabilities || typeof d.vulnerabilities !== "object") {
    throw new Error("not an npm audit v2 report (run npm 7 or newer: npm audit --json)");
  }
  return Object.values(d.vulnerabilities);
}

/**
 * Run `npm audit` on a copy of package.json + package-lock.json in a fresh private temp folder.
 * Never run npm inside the scanned repo: on Windows cmd.exe would run an npm.cmd planted there,
 * and npm would read the repo's .npmrc (which can point the audit at any registry).
 */
function runNpmAudit(root: string): string {
  const work = mkdtempSync(join(tmpdir(), "vibe-check-audit-"));
  try {
    for (const f of ["package.json", "package-lock.json"]) copyFileSync(plainFile(join(root, f), f), join(work, f));
    const opts = { cwd: work, encoding: "utf8" as const, timeout: 60_000, maxBuffer: 50 * 1024 * 1024 };
    const args = ["audit", "--json", `--registry=${NPM_REGISTRY}`];
    // npm is a .cmd shim on Windows and needs a shell; the cwd is our own temp folder and the command is fixed
    const res =
      process.platform === "win32"
        ? spawnSync(`npm ${args.join(" ")}`, { ...opts, shell: true })
        : spawnSync("npm", args, opts);
    if (res.error) throw new Error(`could not run npm audit (${res.error.message})`);
    if (!res.stdout?.trim()) throw new Error(`npm audit returned no output${res.stderr ? `: ${res.stderr.trim().split("\n")[0]}` : ""}`);
    return res.stdout;
  } finally {
    try {
      rmSync(work, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      // A leftover temp folder must not replace the audit result (or put local paths in a report)
    }
  }
}

function lineInPackageJson(ctx: ProjectContext, name: string, pkgPath = "package.json"): number {
  const pkg = ctx.files.find((f) => f.path === pkgPath);
  if (!pkg) return 0;
  const i = pkg.lines.findIndex((l) => l.includes(`"${name}"`));
  return i + 1;
}

function installedRange(ctx: ProjectContext, name: string, pkgPath = "package.json"): string | undefined {
  const pkg = ctx.files.find((f) => f.path === pkgPath);
  if (!pkg) return undefined;
  try {
    const p = JSON.parse(pkg.content);
    return p.dependencies?.[name] ?? p.devDependencies?.[name];
  } catch {
    return undefined;
  }
}

/**
 * @param dir Sub-project folder relative to the root ("" for the root). Findings point at its package.json.
 */
export function auditFindings(vulns: AuditVuln[], ctx: ProjectContext, dir = ""): Finding[] {
  const pkgPath = dir ? `${dir}/package.json` : "package.json";
  return vulns.map((v) => {
    const severity = Object.hasOwn(SEVERITY, v.severity) ? SEVERITY[v.severity] : "low";
    const advisories = v.via.filter((x): x is AuditVia => typeof x === "object");
    const via = v.via.filter((x): x is string => typeof x === "string");
    const top = advisories[0];
    const version = installedRange(ctx, v.name, pkgPath);
    const fix: string[] = [];
    if (v.fixAvailable && typeof v.fixAvailable === "object") {
      fix.push(
        `Upgrade: \`npm install ${v.fixAvailable.name}@${v.fixAvailable.version}\`` +
          (v.fixAvailable.isSemVerMajor ? " (major version: check the changelog for breaking changes)" : ""),
      );
    } else if (v.fixAvailable === true) {
      fix.push("Run `npm audit fix`.");
    } else {
      fix.push("No fixed version yet: replace the package or limit how it is used, and watch the advisory.");
    }
    if (top?.url) fix.push(`Details: ${top.url}`);
    if (via.length && !advisories.length) fix.push(`The problem comes from ${via.join(", ")}; upgrading it fixes this one.`);
    fix.push("Run `npm audit` again until it is clean.");

    return makeFinding({
      checkId: "SEC-DEPS",
      severity,
      file: pkgPath,
      line: lineInPackageJson(ctx, v.name, pkgPath),
      title: top?.title
        ? `${v.name}${version ? ` ${version}` : ""}: ${top.title}`
        : `${v.name}${version ? ` ${version}` : ""} has a known ${v.severity} vulnerability${via.length ? ` (via ${via.join(", ")})` : ""}`,
      why: `This package version has a published ${v.severity} security advisory${advisories.length > 1 ? ` (${advisories.length} advisories)` : ""}. Attackers scan for apps running it.`,
      fix,
      key: dir ? `${dir}:${v.name}` : v.name,
    });
  });
}

/** Folders (up to 2 levels deep) with their own package.json, e.g. frontend/ in a Django or monorepo project. */
export function subProjects(ctx: ProjectContext): string[] {
  return ctx.files
    .map((f) => f.path)
    .filter((p) => /^([^/]+\/){1,2}package\.json$/.test(p))
    .map((p) => p.slice(0, -"/package.json".length))
    .sort();
}

function auditSubProjects(ctx: ProjectContext, opts: DepsOptions): CheckOutcome {
  const dirs = subProjects(ctx);
  if (!dirs.length) return { findings: [], skippedReason: "no package.json in the project root or its subfolders" };
  if (opts.noRun) return { findings: [], skippedReason: "npm audit turned off (--no-audit)" };
  const findings: Finding[] = [];
  const problems: string[] = [];
  const failed: string[] = [];
  for (const dir of dirs) {
    if (!existsSync(join(ctx.root, dir, "package-lock.json"))) {
      problems.push(`${dir}: no package-lock.json`);
      failed.push(dir);
      continue;
    }
    try {
      findings.push(...auditFindings(parseAudit(runNpmAudit(join(ctx.root, dir))), ctx, dir));
    } catch (e) {
      problems.push(`${dir}: ${e instanceof Error ? e.message : String(e)}`);
      failed.push(dir);
    }
  }
  if (problems.length === dirs.length) return { findings: [], skippedReason: problems.join("; ") };
  return { findings, ...(problems.length ? { note: `not audited: ${problems.join("; ")}`, notCovered: failed } : {}) };
}

export function makeDepsCheck(opts: DepsOptions = {}): Check {
  return {
    id: "SEC-DEPS",
    name: "Vulnerable packages",
    run(ctx): CheckOutcome {
      let raw: string | undefined;
      let note: string | undefined;
      try {
        if (opts.auditFile) {
          const p = resolve(opts.auditFile);
          if (!existsSync(p)) return { findings: [], skippedReason: `audit file not found: ${opts.auditFile}` };
          raw = readFileSync(p, "utf8");
        } else if (existsSync(join(ctx.root, "npm-audit.json"))) {
          raw = readFileSync(plainFile(join(ctx.root, "npm-audit.json"), "npm-audit.json"), "utf8");
          note = "used the saved npm-audit.json in the project, not a live npm audit";
        } else if (!existsSync(join(ctx.root, "package.json"))) {
          return auditSubProjects(ctx, opts);
        } else if (!existsSync(join(ctx.root, "package-lock.json"))) {
          return { findings: [], skippedReason: "no package-lock.json (run npm install first, or pass --audit-file)" };
        } else if (opts.noRun) {
          return { findings: [], skippedReason: "npm audit turned off (--no-audit)" };
        } else {
          raw = runNpmAudit(ctx.root);
        }
        return { findings: auditFindings(parseAudit(raw), ctx), ...(note ? { note } : {}) };
      } catch (e) {
        return { findings: [], skippedReason: e instanceof Error ? e.message : String(e) };
      }
    },
  };
}
