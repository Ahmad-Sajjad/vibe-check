#!/usr/bin/env node
import { existsSync, lstatSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { compare, loadReport, renderComparison } from "./compare.js";
import { UsageError } from "./errors.js";
import { loadBranding } from "./ignore.js";
import { renderHtml } from "./report/html.js";
import { renderJson } from "./report/json.js";
import { renderMarkdown } from "./report/markdown.js";
import { COLOR, PLAIN, renderTerminal } from "./report/terminal.js";
import { scan } from "./scanner.js";
import { VERSION } from "./version.js";

export const USAGE = `vibe-check ${VERSION}
Scan an AI-built app for security problems and launch readiness.

Usage:
  vibe-check scan [path] [options]       Scan a project folder (default: current folder)
  vibe-check compare <before.json> <after.json>
                                         Show what was fixed, what is new and what is still open
  vibe-check --help                      Show this help
  vibe-check --version                   Show the version

Options for scan:
  --html <file>          Save a self-contained HTML report (for clients and demos)
  --md <file>            Save a Markdown report
  --json <file>          Save a JSON report (needed for compare)
  --audit-file <file>    Use a saved \`npm audit --json\` result for the package check
  --no-audit             Do not run npm audit
  --no-color             Plain output without colors

Ignore findings with a \`// vibe-check-ignore SEC-KEYS\` comment on or above the line,
or with a .vibecheckignore file in the project (one path glob and/or check ID per line).

Exit codes: 0 no critical/high issues, 1 critical or high issues found
(compare: still open, new or not checked), 2 usage or input error.`;

export interface IO {
  out(s: string): void;
  err(s: string): void;
  color: boolean;
  cwd: string;
  /** Override for tests */
  privateConfigPath?: string;
}

type Parsed =
  | { command: "help" }
  | { command: "version" }
  | {
      command: "scan";
      path?: string;
      color: boolean;
      auditFile?: string;
      noAudit: boolean;
      html?: string;
      md?: string;
      json?: string;
    }
  | { command: "compare"; before: string; after: string; color: boolean };

/** Private config lives next to the tool, not in the scanned project. */
export const PRIVATE_CONFIG = join(dirname(fileURLToPath(import.meta.url)), "..", "config", "private", "vibecheck.json");

export function parseArgs(argv: string[]): Parsed {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) return { command: "help" };
  if (argv.includes("--version") || argv.includes("-v")) return { command: "version" };

  const [command, ...rest] = argv;
  const value = (i: number, flag: string) => {
    const v = rest[i];
    if (!v || v.startsWith("-")) throw new UsageError(`${flag} needs a file path`);
    return v;
  };

  if (command === "compare") {
    const files: string[] = [];
    let color = true;
    for (const a of rest) {
      if (a === "--no-color") color = false;
      else if (a.startsWith("-")) throw new UsageError(`Unknown option: ${a}`);
      else files.push(a);
    }
    if (files.length !== 2) throw new UsageError("compare needs two JSON reports: vibe-check compare before.json after.json");
    return { command: "compare", before: files[0], after: files[1], color };
  }

  if (command !== "scan") throw new UsageError(`Unknown command: ${command}`);
  const p: Extract<Parsed, { command: "scan" }> = { command: "scan", color: true, noAudit: false };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--no-color") p.color = false;
    else if (a === "--no-audit") p.noAudit = true;
    else if (a === "--audit-file") p.auditFile = value(++i, a);
    else if (a === "--html") p.html = value(++i, a);
    else if (a === "--md") p.md = value(++i, a);
    else if (a === "--json") p.json = value(++i, a);
    else if (a.startsWith("-")) throw new UsageError(`Unknown option: ${a}`);
    else if (p.path === undefined) p.path = a;
    else throw new UsageError(`Too many arguments: ${a}. Give one project folder.`);
  }
  return p;
}

function save(io: IO, file: string, content: string, label: string) {
  const abs = resolve(io.cwd, file);
  const dir = dirname(abs);
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new UsageError(`Cannot save ${label}: folder does not exist: ${dirname(file)}`);
  if (existsSync(abs) && statSync(abs).isDirectory()) throw new UsageError(`Cannot save ${label}: ${file} is a folder`);
  // A link planted in an untrusted checkout must not redirect the report onto another file
  if (lstatSync(abs, { throwIfNoEntry: false })?.isSymbolicLink()) throw new UsageError(`Cannot save ${label}: ${file} is a symbolic link`);
  try {
    writeFileSync(abs, content, "utf8");
  } catch (e) {
    throw new UsageError(`Cannot save ${label} to ${file}: ${(e as Error).message}`);
  }
  io.out(`Saved ${label}: ${file}`);
}

/** Run the CLI. Returns the exit code. */
export function run(argv: string[], io: IO): number {
  let parsed: Parsed;
  try {
    parsed = parseArgs(argv);
  } catch (e) {
    if (e instanceof UsageError) {
      io.err(`Error: ${e.message}\n\n${USAGE}`);
      return 2;
    }
    throw e;
  }

  if (parsed.command === "help") {
    io.out(USAGE);
    return 0;
  }
  if (parsed.command === "version") {
    io.out(VERSION);
    return 0;
  }

  const configPath = io.privateConfigPath ?? PRIVATE_CONFIG;
  try {
    if (parsed.command === "compare") {
      const c = compare(loadReport(resolve(io.cwd, parsed.before)), loadReport(resolve(io.cwd, parsed.after)));
      io.out(renderComparison(c, io.color && parsed.color ? COLOR : PLAIN));
      const bad = [...c.added, ...c.open, ...c.unchecked].some((f) => f.severity === "critical" || f.severity === "high");
      return bad ? 1 : 0;
    }

    const result = scan(parsed.path ?? io.cwd, {
      auditFile: parsed.auditFile && resolve(io.cwd, parsed.auditFile),
      noAudit: parsed.noAudit,
      privateConfigPath: configPath,
    });
    io.out(renderTerminal(result, io.color && parsed.color ? COLOR : PLAIN));
    if (parsed.json) save(io, parsed.json, renderJson(result), "JSON report");
    if (parsed.md) save(io, parsed.md, renderMarkdown(result), "Markdown report");
    if (parsed.html) save(io, parsed.html, renderHtml(result, loadBranding(configPath)), "HTML report");
    return result.counts.critical + result.counts.high > 0 ? 1 : 0;
  } catch (e) {
    if (e instanceof UsageError) {
      io.err(`Error: ${e.message}`);
      return 2;
    }
    const msg = e instanceof Error ? e.message : String(e);
    io.err(`Error: ${parsed.command} failed: ${msg}`);
    return 2;
  }
}

function isMain(): boolean {
  try {
    return realpathSync(process.argv[1] ?? "") === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  const code = run(process.argv.slice(2), {
    out: (s) => process.stdout.write(s + "\n"),
    err: (s) => process.stderr.write(s + "\n"),
    color: (Boolean(process.stdout.isTTY) || Boolean(process.env.FORCE_COLOR)) && !process.env.NO_COLOR,
    cwd: process.cwd(),
  });
  process.exitCode = code;
}
