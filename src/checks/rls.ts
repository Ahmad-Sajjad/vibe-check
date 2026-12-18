import type { Check, Finding, SourceFile } from "../types.js";
import { lineOf, makeFinding, snippetAt } from "../util.js";

interface Table {
  name: string;
  file: SourceFile;
  index: number;
  rls: boolean;
  policies: Policy[];
}

interface Policy {
  name: string;
  command: string; // all, select, insert, update, delete
  /** Roles from the `to` clause; empty means public (everyone) */
  roles: string[];
  using?: string;
  check?: string;
  file: SourceFile;
  index: number;
}

/** Replace comments and dollar-quoted bodies with spaces so indexes stay the same. */
export function blankSqlNoise(sql: string): string {
  const blank = (m: string) => m.replace(/[^\n]/g, " ");
  return sql
    .replace(/\$([A-Za-z_]*)\$[\s\S]*?\$\1\$/g, blank)
    // One pass so whichever comment starts first wins (a "/*" inside a "--" comment is just text)
    .replace(/--[^\n]*|\/\*(?:[^*]|\*(?!\/))*(?:\*\/|$)/g, blank);
}

/** Normalize `public."Orders"` / `"orders"` / `orders` to `orders`; return undefined for non-public schemas. */
export function tableName(raw: string): string | undefined {
  const parts = raw.replace(/"/g, "").split(".");
  if (parts.length > 1 && parts[0].toLowerCase() !== "public") return undefined;
  return parts[parts.length - 1].toLowerCase();
}

const NAME = `((?:"[^"]+"|[A-Za-z_][\\w$]*)(?:\\.(?:"[^"]+"|[A-Za-z_][\\w$]*))?)`;
const CREATE_TABLE = new RegExp(`create\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?${NAME}`, "gi");
const ENABLE_RLS = new RegExp(`alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${NAME}\\s+(enable|disable|force)\\s+row\\s+level\\s+security`, "gi");
const DROP_TABLE = new RegExp(`drop\\s+table\\s+(?:if\\s+exists\\s+)?${NAME}`, "gi");
const CREATE_POLICY = new RegExp(`create\\s+policy\\s+("[^"]+"|[\\w$]+)\\s+on\\s+${NAME}([^;]*)`, "gi");
const DROP_POLICY = new RegExp(`drop\\s+policy\\s+(?:if\\s+exists\\s+)?("[^"]+"|[\\w$]+)\\s+on\\s+${NAME}`, "gi");
const ALTER_POLICY = new RegExp(`alter\\s+policy\\s+("[^"]+"|[\\w$]+)\\s+on\\s+${NAME}([^;]*)`, "gi");
/** Postgres folds unquoted names to lowercase; quoted names keep their case. */
const policyName = (raw: string) => (raw.startsWith('"') ? raw.slice(1, -1) : raw.toLowerCase());

/** Roles in a policy's `to` clause, lowercased. */
function rolesOf(rest: string): string[] {
  const m = /\bto\s+([\w",\s]+?)(?=\s+(?:using|with\s+check)\b|\s*$)/i.exec(rest);
  return m ? m[1].split(",").map((x) => x.replace(/"/g, "").trim().toLowerCase()).filter(Boolean) : [];
}

/** Extract the balanced parenthesized expression after `keyword (`. */
function exprAfter(text: string, keyword: RegExp): string | undefined {
  const m = keyword.exec(text);
  if (!m) return undefined;
  let i = m.index + m[0].length;
  while (i < text.length && /\s/.test(text[i])) i++;
  if (text[i] !== "(") return undefined;
  let depth = 0;
  const start = i;
  for (; i < text.length; i++) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")" && --depth === 0) return text.slice(start + 1, i).trim();
  }
  return undefined;
}

/** Group SQL files by database: everything under one `supabase/` folder (or one plain folder) is one schema. */
function dbKey(path: string): string {
  const i = path.lastIndexOf("supabase/");
  if (i >= 0) return path.slice(0, i + "supabase/".length);
  return path.includes("/") ? path.slice(0, path.lastIndexOf("/") + 1) : "";
}

/** Parse migrations; returns tables keyed by `<db folder>|<table>`. */
export function parseMigrations(files: SourceFile[]): Map<string, Table> {
  const all = new Map<string, Table>();
  const sqlFiles = files.filter((f) => f.path.toLowerCase().endsWith(".sql")).sort((a, b) => a.path.localeCompare(b.path));
  const groups = new Map<string, SourceFile[]>();
  for (const f of sqlFiles) groups.set(dbKey(f.path), [...(groups.get(dbKey(f.path)) ?? []), f]);
  for (const [db, group] of groups) {
    for (const [name, t] of parseGroup(group)) all.set(db ? `${db}|${name}` : name, t);
  }
  return all;
}

function parseGroup(sqlFiles: SourceFile[]): Map<string, Table> {
  const tables = new Map<string, Table>();
  for (const file of sqlFiles) {
    const sql = blankSqlNoise(file.content);
    // Process statements in source order
    const events: { index: number; apply: () => void }[] = [];

    for (const m of sql.matchAll(CREATE_TABLE)) {
      const name = tableName(m[1]);
      if (!name) continue;
      events.push({
        index: m.index!,
        apply: () => {
          if (!tables.has(name)) tables.set(name, { name, file, index: m.index!, rls: false, policies: [] });
        },
      });
    }
    for (const m of sql.matchAll(ENABLE_RLS)) {
      const name = tableName(m[1]);
      if (!name) continue;
      const mode = m[2].toLowerCase();
      events.push({
        index: m.index!,
        apply: () => {
          const t = tables.get(name);
          if (t && mode !== "force") t.rls = mode === "enable";
        },
      });
    }
    for (const m of sql.matchAll(DROP_TABLE)) {
      const name = tableName(m[1]);
      if (name) events.push({ index: m.index!, apply: () => tables.delete(name) });
    }
    for (const m of sql.matchAll(CREATE_POLICY)) {
      const name = tableName(m[2]);
      if (!name) continue;
      const rest = m[3];
      const command = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(rest)?.[1].toLowerCase() ?? "all";
      const policy: Policy = {
        name: policyName(m[1]),
        command,
        roles: rolesOf(rest),
        using: exprAfter(rest, /\busing\b/i),
        check: exprAfter(rest, /\bwith\s+check\b/i),
        file,
        index: m.index!,
      };
      events.push({ index: m.index!, apply: () => tables.get(name)?.policies.push(policy) });
    }
    for (const m of sql.matchAll(DROP_POLICY)) {
      const name = tableName(m[2]);
      if (!name) continue;
      const pol = policyName(m[1]);
      events.push({
        index: m.index!,
        apply: () => {
          const t = tables.get(name);
          if (t) t.policies = t.policies.filter((p) => p.name !== pol);
        },
      });
    }
    for (const m of sql.matchAll(ALTER_POLICY)) {
      const name = tableName(m[2]);
      if (!name) continue;
      const pol = policyName(m[1]);
      const rest = m[3];
      const rename = /\brename\s+to\s+("[^"]+"|[\w$]+)/i.exec(rest);
      events.push({
        index: m.index!,
        apply: () => {
          const p = tables.get(name)?.policies.find((x) => x.name === pol);
          if (!p) return;
          // RENAME is its own form of ALTER POLICY: "rename to x" is not a role list
          if (rename) {
            p.name = policyName(rename[1]);
            return;
          }
          const roles = rolesOf(rest);
          if (roles.length) p.roles = roles;
          const using = exprAfter(rest, /\busing\b/i);
          const check = exprAfter(rest, /\bwith\s+check\b/i);
          if (using !== undefined) p.using = using;
          if (check !== undefined) p.check = check;
        },
      });
    }
    events.sort((a, b) => a.index - b.index).forEach((e) => e.apply());
  }
  return tables;
}

const isTrue = (expr?: string) => expr !== undefined && /^\(*\s*true\s*\)*$/i.test(expr.trim());
/** Policies only for the service role (which bypasses RLS anyway) do not open anything to users. */
const serverOnly = (p: Policy) => p.roles.length > 0 && p.roles.every((r) => r === "service_role" || r === "postgres" || r === "supabase_admin");

export const rlsCheck: Check = {
  id: "SEC-RLS",
  name: "Supabase Row Level Security",
  skipFor(ctx) {
    if (!ctx.files.some((f) => f.path.toLowerCase().endsWith(".sql"))) {
      return "no SQL migrations found (export them with `supabase db pull` to check RLS)";
    }
    return undefined;
  },
  run(ctx) {
    const out: Finding[] = [];
    for (const t of parseMigrations(ctx.files).values()) {
      const line = lineOf(t.file.content, t.index);
      if (!t.rls) {
        out.push(
          makeFinding({
            checkId: "SEC-RLS",
            severity: "high",
            file: t.file.path,
            line,
            title: `Table "${t.name}" has no Row Level Security`,
            why: "Supabase exposes every public table through its API. Without RLS, anyone with your anon key (it is in your frontend) can read, change and delete every row.",
            fix: [
              `Turn RLS on: \`alter table public.${t.name} enable row level security;\``,
              `Add policies for who may read and write, for example: \`create policy "Own rows" on public.${t.name} for all using (auth.uid() = user_id) with check (auth.uid() = user_id);\``,
              "Test as a logged-out user and as a second user that you cannot see other users' rows.",
            ],
            snippet: snippetAt(t.file, line),
            key: `no-rls:${t.name}`,
          }),
        );
        continue;
      }
      if (t.policies.length === 0) {
        out.push(
          makeFinding({
            checkId: "SEC-RLS",
            severity: "low",
            file: t.file.path,
            line,
            title: `Table "${t.name}" has RLS on but no policies`,
            why: "This is safe, but nobody except the service_role can read or write the table, so app features that use it will fail.",
            fix: [`Add the policies your app needs on public.${t.name}, or confirm it is only used from server code with the service_role key.`],
            snippet: snippetAt(t.file, line),
            key: `no-policies:${t.name}`,
          }),
        );
      }
      for (const p of t.policies) {
        if (serverOnly(p)) continue;
        const openUsing = isTrue(p.using);
        const openCheck = isTrue(p.check);
        if (!openUsing && !openCheck) continue;
        const pline = lineOf(p.file.content, p.index);
        const readOnly = p.command === "select";
        out.push(
          makeFinding({
            checkId: "SEC-RLS",
            severity: readOnly ? "low" : "high",
            file: p.file.path,
            line: pline,
            title: readOnly
              ? `Policy "${p.name}" lets anyone read every row of "${t.name}"`
              : `Policy "${p.name}" lets anyone ${p.command === "all" ? "read and write" : p.command} every row of "${t.name}"`,
            why: readOnly
              ? "USING (true) on select makes the whole table public. That is fine for public data like products, not for user data."
              : `USING (true) / WITH CHECK (true) on ${p.command} turns RLS off for that action: any visitor can change or delete other users' data.`,
            fix: [
              `Replace true with a real rule, for example: \`using (auth.uid() = user_id)${readOnly ? "" : " with check (auth.uid() = user_id)"}\`.`,
              "If only admins should do this, do it from server code with the service_role key and drop the policy.",
            ],
            snippet: snippetAt(p.file, pline),
            key: `open-policy:${t.name}:${p.name}`,
          }),
        );
      }
    }
    return out;
  },
};
