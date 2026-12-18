import { existsSync, readFileSync } from "node:fs";
import { globMatcher, type PathMatcher } from "./gitignore.js";
import type { Finding, SourceFile } from "./types.js";

/** One ignore rule: a path glob, a check ID (prefix with * allowed, e.g. READY-*), or both. */
export interface IgnoreRule {
  glob?: PathMatcher;
  check?: RegExp;
  source: string;
}

const CHECK_ID = /^[A-Z]+(?:-[A-Z*]+)+$|^[A-Z]+-\*$/;

function checkRegex(id: string): RegExp {
  return new RegExp("^" + id.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
}

function pathRegex(glob: string): PathMatcher {
  let g = glob.trim().replace(/^\.\//, "");
  if (g.endsWith("/")) g += "**";
  const anchored = g.startsWith("/") || g.includes("/");
  g = g.replace(/^\//, "");
  return globMatcher(g, anchored);
}

/** Parse lines like `examples/**`, `READY-*`, `legacy/** SEC-KEYS SEC-ENV-PUBLIC`. */
export function parseIgnoreLines(lines: string[], source: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length === 1 && CHECK_ID.test(parts[0])) {
      rules.push({ check: checkRegex(parts[0]), source });
      continue;
    }
    const [glob, ...checks] = parts;
    if (checks.length === 0) rules.push({ glob: pathRegex(glob), source });
    for (const c of checks) rules.push({ glob: pathRegex(glob), check: checkRegex(c), source });
  }
  return rules;
}

export interface PrivateConfig {
  ignore?: string[];
  /** HTML report branding, e.g. { "preparedBy": "Your Studio", "url": "https://example.com" } */
  report?: { preparedBy?: string; url?: string };
}

function readPrivateConfig(path: string | undefined): PrivateConfig | undefined {
  if (!path || !existsSync(path)) return undefined;
  try {
    const cfg = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, ""));
    if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) throw new Error();
    return cfg;
  } catch {
    throw new Error(`private config is not valid JSON: ${path}`);
  }
}

/** Report branding from the private config; empty when there is none. */
export function loadBranding(path: string | undefined): { preparedBy?: string; url?: string } {
  const r = readPrivateConfig(path)?.report;
  return {
    preparedBy: typeof r?.preparedBy === "string" ? r.preparedBy : undefined,
    url: typeof r?.url === "string" ? r.url : undefined,
  };
}

/** Load the private config. Missing file = no rules, no warning. Broken file = clear error. */
export function loadPrivateConfig(path: string | undefined): IgnoreRule[] {
  const cfg = readPrivateConfig(path);
  return parseIgnoreLines(Array.isArray(cfg?.ignore) ? cfg!.ignore : [], "private config");
}

const INLINE = /vibe-check-ignore(?:[ \t]+([A-Z][A-Z0-9*,\- \t]*))?/;

/** `// vibe-check-ignore [IDS]` on the finding's line or the line above. */
function inlineIgnored(f: Finding, file: SourceFile | undefined): boolean {
  if (!file || f.line < 1) return false;
  for (const l of [file.lines[f.line - 1], file.lines[f.line - 2]]) {
    const m = l === undefined ? null : INLINE.exec(l);
    if (!m) continue;
    const ids = (m[1] ?? "").split(/[\s,]+/).filter(Boolean);
    if (ids.length === 0 || ids.some((id) => checkRegex(id).test(f.checkId))) return true;
  }
  return false;
}

export function applyIgnores(
  findings: Finding[],
  files: SourceFile[],
  extraRules: IgnoreRule[],
): { kept: Finding[]; ignored: number } {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const fileRules = files
    .filter((f) => f.path === ".vibecheckignore")
    .flatMap((f) => parseIgnoreLines(f.lines, ".vibecheckignore"));
  const rules = [...fileRules, ...extraRules];

  const kept: Finding[] = [];
  let ignored = 0;
  for (const f of findings) {
    const byRule = rules.some((r) => (!r.glob || r.glob.test(f.file)) && (!r.check || r.check.test(f.checkId)));
    if (byRule || inlineIgnored(f, byPath.get(f.file))) ignored++;
    else kept.push(f);
  }
  return { kept, ignored };
}
