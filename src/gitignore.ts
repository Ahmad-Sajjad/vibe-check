import type { SourceFile } from "./types.js";

interface Rule {
  base: string; // folder of the .gitignore, "" for root
  re: PathMatcher;
  negate: boolean;
  dirOnly: boolean;
}

type Tok = { kind: "lit"; ch: string } | { kind: "q" } | { kind: "star" } | { kind: "dstar" };

function tokenize(glob: string): Tok[] {
  const out: Tok[] = [];
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++;
        while (glob[i + 1] === "*") i++;
        if (glob[i + 1] === "/") i++;
        if (out[out.length - 1]?.kind !== "dstar") out.push({ kind: "dstar" });
      } else if (out[out.length - 1]?.kind !== "star" && out[out.length - 1]?.kind !== "dstar") out.push({ kind: "star" });
    } else if (c === "?") out.push({ kind: "q" });
    else out.push({ kind: "lit", ch: c });
  }
  return out;
}

export interface PathMatcher {
  test(path: string): boolean;
}

/**
 * Glob matcher without regular expressions, so no rule in a scanned project's
 * .gitignore or .vibecheckignore can make matching slow (dynamic programming, linear per start).
 * `*` and `?` stay inside one folder, `**` crosses folders. The glob must cover whole path segments:
 * anchored globs start at the root, others at any folder; both may end at a folder (it then covers its contents).
 */
export function globMatcher(glob: string, anchored: boolean): PathMatcher {
  const toks = tokenize(glob);
  return {
    test(path: string): boolean {
      const n = path.length;
      const starts = [0];
      if (!anchored) for (let i = 0; i < n; i++) if (path[i] === "/") starts.push(i + 1);
      for (const s of starts) {
        let row = new Uint8Array(n + 1);
        row[s] = 1;
        for (const t of toks) {
          const next = new Uint8Array(n + 1);
          for (let p = s; p <= n; p++) {
            if (t.kind === "lit") {
              if (p > s && row[p - 1] && path[p - 1] === t.ch) next[p] = 1;
            } else if (t.kind === "q") {
              if (p > s && row[p - 1] && path[p - 1] !== "/") next[p] = 1;
            } else if (t.kind === "star") {
              if (row[p] || (p > s && next[p - 1] && path[p - 1] !== "/")) next[p] = 1;
            } else if (row[p] || (p > s && next[p - 1])) next[p] = 1;
          }
          row = next;
        }
        for (let e = s; e <= n; e++) if (row[e] && (e === n || path[e] === "/")) return true;
      }
      return false;
    },
  };
}

function parse(file: SourceFile): Rule[] {
  const base = file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : "";
  const rules: Rule[] = [];
  for (let line of file.lines) {
    line = line.trim();
    if (!line || line.startsWith("#")) continue;
    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    }
    const dirOnly = line.endsWith("/");
    if (dirOnly) line = line.slice(0, -1);
    const anchored = line.includes("/");
    if (line.startsWith("/")) line = line.slice(1);
    const re = globMatcher(line, anchored);
    rules.push({ base, re, negate, dirOnly });
  }
  return rules;
}

/** Small .gitignore matcher: is `path` ignored by any .gitignore in the project? */
export function makeIgnoreMatcher(files: SourceFile[]): (path: string) => boolean {
  const rules = files
    .filter((f) => f.path === ".gitignore" || f.path.endsWith("/.gitignore"))
    .sort((a, b) => a.path.split("/").length - b.path.split("/").length)
    .flatMap(parse);

  return (path: string) => {
    let ignored = false;
    for (const r of rules) {
      if (r.base && !path.startsWith(r.base + "/")) continue;
      const rel = r.base ? path.slice(r.base.length + 1) : path;
      if (r.dirOnly) {
        // only matches if some parent folder matches
        const parts = rel.split("/");
        let hit = false;
        for (let i = 1; i < parts.length; i++) {
          if (r.re.test(parts.slice(0, i).join("/"))) hit = true;
        }
        if (!hit) continue;
      } else if (!r.re.test(rel)) continue;
      ignored = !r.negate;
    }
    return ignored;
  };
}
