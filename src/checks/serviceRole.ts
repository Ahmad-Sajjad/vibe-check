import type { Check, Finding, ProjectContext, SourceFile } from "../types.js";
import { isCodeFile, makeFinding, snippetAt } from "../util.js";

const SERVER_PATH =
  /(^|\/)(api|server|servers|backend|functions|supabase\/functions|scripts|migrations|seed|tests?|__tests__)\//;
const SERVER_FILE = /(^|\/)(route|middleware|actions?|server)\.(m|c)?(j|t)sx?$|\.server\.(j|t)sx?$|\.(test|spec)\.(j|t)sx?$|\.config\.(m|c)?(j|t)s$/;

function hasUseClient(file: SourceFile): boolean {
  for (const raw of file.lines.slice(0, 10)) {
    const l = raw.trim();
    if (!l || l.startsWith("//") || l.startsWith("/*") || l.startsWith("*")) continue;
    return /^["']use client["'];?$/.test(l);
  }
  return false;
}

/** Is this file shipped to the browser? */
export function isClientFile(file: SourceFile, ctx: ProjectContext): boolean {
  if (!isCodeFile(file.path)) return false;
  if (SERVER_PATH.test(file.path) || SERVER_FILE.test(file.path)) return false;
  if (hasUseClient(file)) return true;
  // Vite / CRA / Lovable / Bolt: everything under src/ is bundled for the browser
  if (!ctx.stack.next && (ctx.stack.vite || ctx.stack.react)) return /(^|\/)src\//.test(file.path);
  return false;
}

const SERVICE_ROLE_RE = /service_role|SERVICE_ROLE|serviceRole(Key)?/g;

export const serviceRoleClientCheck: Check = {
  id: "SEC-SERVICE-ROLE-CLIENT",
  name: "Supabase service_role used in browser code",
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isClientFile(f, ctx)) continue;
      const lines = new Set<number>();
      f.lines.forEach((l, i) => {
        SERVICE_ROLE_RE.lastIndex = 0;
        if (SERVICE_ROLE_RE.test(l) && !/^\s*(\/\/|\*)/.test(l)) lines.add(i + 1);
      });
      const first = [...lines][0];
      if (first === undefined) continue;
      out.push(
        makeFinding({
          checkId: "SEC-SERVICE-ROLE-CLIENT",
          severity: "critical",
          file: f.path,
          line: first,
          title: `Supabase service_role key used in browser code${lines.size > 1 ? ` (${lines.size} lines)` : ""}`,
          why: "The service_role key bypasses Row Level Security. In browser code anyone can copy it from the bundle and read, change or delete every row in your database.",
          fix: [
            "Use the anon key in the browser (`createClient(url, ANON_KEY)`) and protect data with RLS policies.",
            "Move admin work into a server-only place: a Next.js route handler or server action, or a Supabase edge function.",
            "Rotate the service_role key in Supabase (Project settings > API): it has been shipped already.",
          ],
          snippet: snippetAt(f, first),
          key: "service-role",
        }),
      );
    }
    return out;
  },
};
