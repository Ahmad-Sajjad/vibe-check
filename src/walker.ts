import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { ProjectContext, SourceFile, Stack } from "./types.js";

export const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".vercel",
  ".turbo",
  ".cache",
  "dist",
  "build",
  "out",
  "coverage",
  ".output",
  // Python, PHP and other vendored or generated code (not written by the app's authors)
  "venv",
  ".venv",
  "site-packages",
  "__pycache__",
  ".tox",
  "staticfiles",
  "vendor",
  "bower_components",
]);

/** A folder that is a Python virtual environment, whatever its name. */
function isVirtualEnv(dir: string): boolean {
  return existsSync(join(dir, "pyvenv.cfg"));
}

export const MAX_FILE_BYTES = 1024 * 1024;

const TEXT_EXT = /\.(m|c)?(j|t)sx?$|\.(sql|json|toml|ya?ml|html|md|txt|vue|svelte|astro)$/i;
const ENV_NAME = /^\.env(\..+)?$/;
const EXTRA_NAMES = new Set([".gitignore", ".vibecheckignore", "robots.txt"]);

function wanted(name: string): boolean {
  return TEXT_EXT.test(name) || ENV_NAME.test(name) || EXTRA_NAMES.has(name);
}

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function looksMinified(path: string, content: string): boolean {
  if (/\.min\.(js|css|mjs)$/.test(path)) return true;
  if (!/\.(m|c)?js$/.test(path)) return false;
  const lines = content.split("\n");
  const longLines = lines.filter((l) => l.length > 1000).length;
  return content.length > 5000 && longLines > 0 && longLines / lines.length > 0.2;
}

export function toPosix(p: string): string {
  return p.split(sep).join("/");
}

/** Walk the project and load supported text files into memory. */
export function loadProject(root: string): ProjectContext {
  const files: SourceFile[] = [];
  const skipped: { path: string; reason: string }[] = [];

  const visit = (dir: string) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      skipped.push({ path: toPosix(relative(root, dir)) || ".", reason: "unreadable folder" });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const abs = join(dir, e.name);
      const rel = toPosix(relative(root, abs));
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && !isVirtualEnv(abs)) visit(abs);
        continue;
      }
      if (!e.isFile() || !wanted(e.name)) continue;
      let size: number;
      try {
        size = statSync(abs).size;
      } catch {
        skipped.push({ path: rel, reason: "unreadable" });
        continue;
      }
      if (size > MAX_FILE_BYTES) {
        skipped.push({ path: rel, reason: "larger than 1 MB" });
        continue;
      }
      let buf: Buffer;
      try {
        buf = readFileSync(abs);
      } catch {
        skipped.push({ path: rel, reason: "unreadable" });
        continue;
      }
      if (looksBinary(buf)) {
        skipped.push({ path: rel, reason: "binary" });
        continue;
      }
      const content = buf.toString("utf8").replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
      if (looksMinified(rel, content)) {
        skipped.push({ path: rel, reason: "minified" });
        continue;
      }
      files.push({ path: rel, content, lines: content.split("\n") });
    }
  };

  visit(root);
  return { root, files, skipped, stack: detectStack(files) };
}

export function detectStack(files: SourceFile[]): Stack {
  const deps = new Set<string>();
  for (const f of files) {
    if (f.path !== "package.json" && !f.path.endsWith("/package.json")) continue;
    try {
      const pkg = JSON.parse(f.content);
      for (const k of ["dependencies", "devDependencies", "peerDependencies"]) {
        Object.keys(pkg[k] ?? {}).forEach((d) => deps.add(d));
      }
    } catch {
      /* ignore broken package.json */
    }
  }
  const has = (p: (d: string) => boolean) => [...deps].some(p);
  return {
    next: deps.has("next") || files.some((f) => /(^|\/)next\.config\.(m?js|ts)$/.test(f.path)),
    vite: deps.has("vite") || files.some((f) => /(^|\/)vite\.config\.(m?js|ts)$/.test(f.path)),
    react: deps.has("react"),
    supabase:
      has((d) => d.startsWith("@supabase/")) || files.some((f) => f.path.startsWith("supabase/")),
  };
}
