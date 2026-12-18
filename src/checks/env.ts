import { makeIgnoreMatcher } from "../gitignore.js";
import type { Check, Finding, SourceFile } from "../types.js";
import {
  isCodeFile,
  isEnvTemplate,
  isPlaceholder,
  isRealEnvFile,
  lineOf,
  makeFinding,
  parseEnv,
  snippetAt,
} from "../util.js";

/* ---------- SEC-ENV-COMMIT ---------- */

export const envCommitCheck: Check = {
  id: "SEC-ENV-COMMIT",
  name: ".env files not gitignored",
  run(ctx) {
    const ignored = makeIgnoreMatcher(ctx.files);
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isRealEnvFile(f.path) || ignored(f.path)) continue;
      const real = parseEnv(f).filter((v) => !isPlaceholder(v.value));
      if (real.length === 0) continue;
      const names = real.map((v) => v.name);
      out.push(
        makeFinding({
          checkId: "SEC-ENV-COMMIT",
          severity: "critical",
          file: f.path,
          line: 0,
          title: `${f.path} holds ${real.length} real value(s) and is not in .gitignore`,
          why: "The next git push uploads every secret in this file. Repos get shared, made public or cloned by AI tools, and the secrets stay in git history even after you delete the file.",
          fix: [
            `Add \`${f.path.split("/").pop()}\` (or \`.env*\` plus \`!.env.example\`) to .gitignore.`,
            `If it was already committed: \`git rm --cached ${f.path}\`, commit, and rotate every key in it (${names.slice(0, 5).join(", ")}${names.length > 5 ? ", ..." : ""}).`,
            "Keep a .env.example with the same names and empty values for other developers.",
          ],
          key: f.path,
        }),
      );
    }
    return out;
  },
};

/* ---------- SEC-ENV-PUBLIC ---------- */

const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)/;
const SECRET_HINT =
  /SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSW(OR)?D|DATABASE_URL|DB_URL|POSTGRES|OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|RESEND|SENDGRID|MAILGUN|TWILIO_AUTH|AWS_SECRET|ADMIN_KEY|STRIPE_SK|WEBHOOK_SECRET|JWT/;
const SAFE_HINT = /ANON|PUBLISHABLE|PUBLIC_KEY|_URL$|SITE_KEY|MEASUREMENT_ID|APP_ID/;

export function isPublicSecretName(name: string): boolean {
  if (!PUBLIC_PREFIX.test(name)) return false;
  const rest = name.replace(PUBLIC_PREFIX, "");
  if (SAFE_HINT.test(rest) && !/SECRET|SERVICE_ROLE|PRIVATE|PASSW|DATABASE|DB_URL|POSTGRES/.test(rest)) return false;
  return SECRET_HINT.test(rest);
}

const CODE_ENV_RE = /(?:process\.env|import\.meta\.env)(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\])/g;

export function envUsages(file: SourceFile): { name: string; index: number }[] {
  return [...file.content.matchAll(CODE_ENV_RE)].map((m) => ({
    name: m[1] ?? m[2],
    index: m.index ?? 0,
  }));
}

export const envPublicCheck: Check = {
  id: "SEC-ENV-PUBLIC",
  name: "Secrets exposed to the browser via public env vars",
  run(ctx) {
    const out: Finding[] = [];
    const seen = new Set<string>();
    const add = (file: SourceFile, line: number, name: string, value?: string) => {
      const k = `${file.path}:${name}`;
      if (seen.has(k)) return;
      seen.add(k);
      const prefix = PUBLIC_PREFIX.exec(name)?.[1] ?? "";
      const server = name.slice(prefix.length);
      out.push(
        makeFinding({
          checkId: "SEC-ENV-PUBLIC",
          severity: "high",
          file: file.path,
          line,
          title: `${name} looks like a secret but the ${prefix} prefix ships it to the browser`,
          why: `Variables starting with ${prefix} are copied into the JavaScript bundle. Anyone can open DevTools and read the value.`,
          fix: [
            `Rename it to ${server} (no public prefix) and read it only in server code.`,
            "Move the code that uses it into an API route, server action or Supabase edge function.",
            "Rotate the value: it has already been shipped in past builds.",
          ],
          snippet: snippetAt(file, line, value && !isPlaceholder(value) ? [value] : []),
          key: name,
        }),
      );
    };

    for (const f of ctx.files) {
      if (isRealEnvFile(f.path) || isEnvTemplate(f.path)) {
        for (const v of parseEnv(f)) if (isPublicSecretName(v.name)) add(f, v.line, v.name, v.value);
      } else if (isCodeFile(f.path)) {
        for (const u of envUsages(f)) {
          if (isPublicSecretName(u.name)) add(f, lineOf(f.content, u.index), u.name);
        }
      }
    }
    return out;
  },
};

/* ---------- SEC-ENV-EXAMPLE ---------- */

const BUILTIN_ENV = new Set([
  "NODE_ENV",
  "MODE",
  "DEV",
  "PROD",
  "SSR",
  "BASE_URL",
  "CI",
  "PORT",
  "HOST",
  "TZ",
  "NO_COLOR",
  "FORCE_COLOR",
  "npm_package_version",
]);

export const envExampleCheck: Check = {
  id: "SEC-ENV-EXAMPLE",
  name: "Env vars missing from .env.example",
  run(ctx) {
    const templates = ctx.files.filter((f) => isEnvTemplate(f.path));
    const documented = new Set(templates.flatMap((t) => parseEnv(t).map((v) => v.name)));
    const firstUse = new Map<string, { file: SourceFile; index: number }>();
    for (const f of ctx.files) {
      if (!isCodeFile(f.path) || /(^|\/)(tests?|__tests__)\/|\.(test|spec)\./.test(f.path)) continue;
      for (const u of envUsages(f)) {
        if (BUILTIN_ENV.has(u.name) || u.name.startsWith("VERCEL")) continue;
        if (!firstUse.has(u.name)) firstUse.set(u.name, { file: f, index: u.index });
      }
    }
    const missing = [...firstUse.entries()].filter(([name]) => !documented.has(name));
    if (missing.length === 0) return [];

    if (templates.length === 0) {
      return [
        makeFinding({
          checkId: "SEC-ENV-EXAMPLE",
          severity: "low",
          file: ".env.example",
          line: 0,
          title: `No .env.example, but the code reads ${missing.length} env var(s)`,
          why: "Without a template, the next developer (or your host) misses a variable and the app breaks at launch, or someone shares a real .env to get it working.",
          fix: [
            "Create .env.example with these names and empty values: " +
              missing.map(([n]) => n).join(", ") + ".",
            "Commit .env.example; keep .env gitignored.",
          ],
          key: "no-template",
        }),
      ];
    }

    return missing.map(([name, { file, index }]) => {
      const line = lineOf(file.content, index);
      return makeFinding({
        checkId: "SEC-ENV-EXAMPLE",
        severity: "low",
        file: file.path,
        line,
        title: `${name} is used in code but missing from ${templates[0].path}`,
        why: "Anyone deploying the app will not know this variable is needed, so the feature breaks in production.",
        fix: [`Add \`${name}=\` to ${templates[0].path} with a short comment on where to get it.`],
        snippet: snippetAt(file, line),
        key: name,
      });
    });
  },
};

