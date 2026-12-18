import type { Check, Finding, ProjectContext } from "../types.js";
import { isCodeFile, lineOf, makeFinding, snippetAt } from "../util.js";

const has = (ctx: ProjectContext, re: RegExp) => ctx.files.some((f) => re.test(f.path));
/** Code and config only: docs and saved reports (which quote these very words) must not count. */
const isCodeOrConfig = (path: string) =>
  isCodeFile(path) || /(^|\/)(package\.json|vercel\.json|netlify\.toml|_headers|firebase\.json|nginx\.conf)$/.test(path);
const anyContent = (ctx: ProjectContext, re: RegExp) => ctx.files.some((f) => isCodeOrConfig(f.path) && re.test(f.content));

function hasApi(ctx: ProjectContext): boolean {
  return has(ctx, /(^|\/)app\/(.+\/)?route\.(m|c)?(j|t)sx?$|(^|\/)pages\/api\//);
}

const CONSOLE_CALL = /console\.(log|info|debug|warn|error)\(([^)\n]*)/g;
const SECRET_WORD =
  /\b(access_?token|refresh_?token|token|password|passwd|secret|api_?key|apikey|session|authorization|service_?role)\b/gi;

/**
 * The code part of console.log arguments: text inside quotes is a message, not a value,
 * so "Invalid password" is fine. Template literal ${...} parts are kept.
 */
export function consoleArgsCode(args: string): string {
  return args
    .replace(/`(?:\\.|[^`\\])*`/g, (t) => (t.match(/\$\{[^}]*\}/g) ?? []).join(" "))
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, "\u0000")
    // The call was cut at the first ")": text after an unclosed quote is still message text
    .replace(/["'`].*$/, "")
    .replace(/\u0000/g, '""');
}

/** First console call in the file that logs a secret-looking value. */
export function findConsoleSecret(content: string): { index: number; word: string } | undefined {
  for (const m of content.matchAll(CONSOLE_CALL)) {
    // The last secret word is usually the value itself (data.session.access_token -> access_token)
    const words = [...consoleArgsCode(m[2]).matchAll(SECRET_WORD)];
    if (words.length) return { index: m.index ?? 0, word: words[words.length - 1][1] };
  }
  return undefined;
}

export const readinessCheck: Check = {
  id: "READY",
  name: "Launch readiness",
  run(ctx) {
    const out: Finding[] = [];

    // READY-CONSOLE-SECRET: logging secrets or tokens
    for (const f of ctx.files) {
      if (!isCodeFile(f.path) || /\.(test|spec)\./.test(f.path)) continue;
      const m = findConsoleSecret(f.content);
      if (!m) continue;
      const line = lineOf(f.content, m.index);
      out.push(
        makeFinding({
          checkId: "READY-CONSOLE-SECRET",
          severity: "medium",
          file: f.path,
          line,
          title: `Logs a secret (${m.word}) to the console`,
          why: "Browser consoles, server logs and error trackers keep these values. Anyone with access to the logs (or the user's screen) can reuse the token.",
          fix: ["Remove the log, or log only a non-secret part (for example the user ID)."],
          snippet: snippetAt(f, line),
          key: `console:${m.word.toLowerCase()}`,
        }),
      );
    }

    if (!ctx.stack.next) return out;

    // READY-ERROR-PAGES
    const appRouter = has(ctx, /(^|\/)app\/(.+\/)?page\.(j|t)sx?$/);
    const notFound = has(ctx, /(^|\/)app\/not-found\.(j|t)sx?$|(^|\/)pages\/404\.(j|t)sx?$/);
    const errorPage = has(ctx, /(^|\/)app\/(global-)?error\.(j|t)sx?$|(^|\/)pages\/(500|_error)\.(j|t)sx?$/);
    if (!notFound || (appRouter && !errorPage)) {
      const missing = [!notFound && "not-found page", appRouter && !errorPage && "error page"].filter(Boolean).join(" and ");
      out.push(
        makeFinding({
          checkId: "READY-ERROR-PAGES",
          severity: "low",
          file: appRouter ? "app" : "pages",
          line: 0,
          title: `Missing custom ${missing}`,
          why: "Visitors see the default error screen, and an unhandled error can show a blank page instead of a way back.",
          fix: appRouter
            ? ["Add app/not-found.tsx and app/error.tsx (a client component with a reset button)."]
            : ["Add pages/404.tsx and pages/500.tsx."],
          key: "error-pages",
        }),
      );
    }

    // READY-ROBOTS
    if (!has(ctx, /(^|\/)public\/robots\.txt$|(^|\/)app\/robots\.(j|t)s$/)) {
      out.push(
        makeFinding({
          checkId: "READY-ROBOTS",
          severity: "low",
          file: "public/robots.txt",
          line: 0,
          title: "No robots.txt",
          why: "Search engines may index pages you do not want public (dashboards, admin, API routes) and miss the ones you do.",
          fix: ["Add public/robots.txt (or app/robots.ts) that disallows /api, /dashboard and /admin and links your sitemap."],
          key: "robots",
        }),
      );
    }

    // READY-HEADERS
    const headerHint = /Content-Security-Policy|X-Frame-Options|Strict-Transport-Security|frame-ancestors|helmet/i;
    if (!anyContent(ctx, headerHint)) {
      out.push(
        makeFinding({
          checkId: "READY-HEADERS",
          severity: "low",
          file: "next.config.js",
          line: 0,
          title: "No security headers configured",
          why: "Without headers like X-Frame-Options and Content-Security-Policy, your pages can be framed for clickjacking and injected scripts run freely.",
          fix: [
            "Add an async headers() function to next.config.js that sets X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy and a Content-Security-Policy.",
            "Check the result with https://securityheaders.com after deploying.",
          ],
          key: "headers",
        }),
      );
    }

    // READY-RATE-LIMIT
    if (hasApi(ctx) && !anyContent(ctx, /ratelimit|rate-limit|rateLimit|RateLimiter|limiter|@upstash\/ratelimit|express-rate-limit/i)) {
      out.push(
        makeFinding({
          checkId: "READY-RATE-LIMIT",
          severity: "low",
          file: "package.json",
          line: 0,
          title: "API routes have no rate limiting",
          why: "Bots can hammer login, signup or AI endpoints, run up your API bill or brute-force passwords.",
          fix: [
            "Add a rate limiter to API routes that cost money or handle auth (for example @upstash/ratelimit in middleware.ts or per route).",
            "Turn on Supabase Auth rate limits and CAPTCHA for signups.",
          ],
          key: "rate-limit",
        }),
      );
    }
    return out;
  },
};
