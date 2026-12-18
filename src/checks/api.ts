import type { Check, Finding, ProjectContext, SourceFile } from "../types.js";
import { isCodeFile, lineOf, makeFinding, snippetAt } from "../util.js";
import { isClientFile } from "./serviceRole.js";

/** Signs that a handler checks who is calling. Heuristic on purpose: false negatives are worse than a missed hint. */
const AUTH_HINT =
  /\.auth\.getUser\(|\.auth\.getClaims\(|getServerSession\(|\bauth\(\)|currentUser\(|getAuth\(|requireAuth|withAuth|requireUser|requireSession|getToken\(|jwtVerify\(|jwt\.verify\(|verifyToken\(|verifyIdToken\(|validateRequest\(|getKindeServerSession|getSession\(|status:\s*401|\b401\b|Unauthorized/;

const SIGNATURE_HINT = /constructEvent|verifySignature|webhooks?\.verify|svix|x-hub-signature|stripe-signature|createHmac/i;

const ADMIN_HINT = /supabaseAdmin|service_role|SERVICE_ROLE|serviceRole/;

const APP_ROUTE = /(^|\/)app\/(.+\/)?route\.(m|c)?(j|t)sx?$/;
const PAGES_API = /(^|\/)pages\/api\/.+\.(m|c)?(j|t)sx?$/;

const MUTATING = ["POST", "PUT", "PATCH", "DELETE"];
const HANDLER = /export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE)\b/g;

function middleware(ctx: ProjectContext): SourceFile | undefined {
  return ctx.files.find((f) => /^(src\/)?(middleware|proxy)\.(m|c)?(j|t)s$/.test(f.path));
}

/** Does middleware.ts protect /api routes? (no matcher = runs on everything) */
export function middlewareCoversApi(ctx: ProjectContext): boolean {
  const mw = middleware(ctx);
  if (!mw || !AUTH_HINT.test(mw.content) && !/redirect\(|status:\s*40[13]/.test(mw.content)) return false;
  const matcher = /matcher\s*:\s*([\s\S]*?)(\}|\n\s*\n)/.exec(mw.content)?.[1];
  if (!matcher) return true;
  // "/api/...", a catch-all ("/(.*)", "/:path*"), or a negative lookahead that does not exclude api
  return /["'`]\/api\b|["'`]\/\(\.\*\)["'`]|["'`]\/:path\*["'`]|\(\(\?!(?![^)]*\bapi\b)/.test(matcher);
}

/** Does middleware.ts protect pages at all? */
function middlewareProtectsPages(ctx: ProjectContext): boolean {
  const mw = middleware(ctx);
  return Boolean(mw && (AUTH_HINT.test(mw.content) || /redirect\(/.test(mw.content)));
}

const nextOnly = (ctx: ProjectContext) => (ctx.stack.next ? undefined : "not a Next.js project");

export const openApiCheck: Check = {
  id: "SEC-OPEN-API",
  name: "API routes and server actions without auth",
  skipFor: nextOnly,
  run(ctx) {
    const out: Finding[] = [];
    const covered = middlewareCoversApi(ctx);

    for (const f of ctx.files) {
      if (!isCodeFile(f.path)) continue;
      const isRoute = APP_ROUTE.test(f.path);
      const isPagesApi = PAGES_API.test(f.path);
      const isActions = !isRoute && !isPagesApi && /^[ \t]*["']use server["']/m.test(f.content);
      if (!isRoute && !isPagesApi && !isActions) continue;
      if (AUTH_HINT.test(f.content)) continue;
      if (/webhook/i.test(f.path) && SIGNATURE_HINT.test(f.content)) continue;
      if ((isRoute || isPagesApi) && covered) continue;
      if (/\/(auth|login|signup|signin|register|callback)\//i.test(f.path + "/")) continue;

      let methods: string[];
      let index: number;
      if (isRoute) {
        const handlers = [...f.content.matchAll(HANDLER)];
        const mutating = handlers.filter((m) => MUTATING.includes(m[1]));
        const adminGets = ADMIN_HINT.test(f.content) ? handlers.filter((m) => m[1] === "GET") : [];
        const flagged = [...mutating, ...adminGets].sort((a, b) => a.index! - b.index!);
        if (flagged.length === 0) continue;
        methods = flagged.map((m) => m[1]);
        index = flagged[0].index!;
      } else if (isPagesApi) {
        methods = ["API"];
        index = Math.max(0, f.content.search(/export\s+default/));
      } else {
        const fns = [...f.content.matchAll(/export\s+(?:async\s+function|const)\s+(\w+)/g)];
        if (fns.length === 0) continue;
        methods = fns.map((m) => m[1]);
        index = fns[0].index!;
      }

      const line = lineOf(f.content, index);
      const kind = isActions ? "Server actions" : "API route";
      const route = isRoute
        ? "/" + f.path.replace(/^(src\/)?app\//, "").replace(/\/?route\.\w+$/, "").replace(/\([^)]+\)\//g, "")
        : f.path;
      out.push(
        makeFinding({
          checkId: "SEC-OPEN-API",
          severity: "high",
          file: f.path,
          line,
          title: isActions
            ? `${kind} (${methods.join(", ")}) run without checking the user`
            : `${kind} ${route} (${methods.join(", ")}) has no auth check`,
          why: `Anyone can call this ${isActions ? "action" : "endpoint"} directly with curl, without logging in. ${
            ADMIN_HINT.test(f.content) ? "It uses the admin (service_role) client, so RLS does not protect you either." : "It can create, change or delete data for any user."
          }`,
          fix: [
            "At the top of each handler, get the user on the server (for Supabase: `const { data: { user } } = await supabase.auth.getUser()`) and return 401 if there is none.",
            "Check the user may touch this record (for example `user_id = user.id`), not just that someone is logged in.",
            "Use the anon/server client with RLS instead of the service_role client where you can.",
          ],
          snippet: snippetAt(f, line),
          key: `open:${methods.join(",")}`,
        }),
      );
    }
    return out;
  },
};

export const weakAuthCheck: Check = {
  id: "SEC-WEAK-AUTH",
  name: "Weak authentication",
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isCodeFile(f.path) || /\.(test|spec)\./.test(f.path)) continue;

      // 1. Decoding a JWT without verifying it
      const decode = /\b(?:jwt\.decode|jwtDecode|decodeJwt|jwt_decode)\(/.exec(f.content);
      if (decode && !/jwt\.verify\(|jwtVerify\(|verifyToken\(/.test(f.content)) {
        const line = lineOf(f.content, decode.index);
        out.push(
          makeFinding({
            checkId: "SEC-WEAK-AUTH",
            severity: "high",
            file: f.path,
            line,
            title: "JWT is decoded but never verified",
            why: "Decoding only reads the token. Anyone can write their own token with any user ID and your code will trust it.",
            fix: [
              "Use `jwt.verify(token, secret)` (jsonwebtoken) or `jwtVerify(token, key)` (jose) and reject the request when it throws.",
              "For Supabase, call `supabase.auth.getUser(token)` instead of reading the token yourself.",
            ],
            snippet: snippetAt(f, line),
            key: "jwt-decode",
          }),
        );
      }

      // 2. Next.js page protected only in the browser
      if (ctx.stack.next && isClientFile(f, ctx) && !middlewareProtectsPages(ctx)) {
        const redirect = /(?:router\.(?:push|replace)|redirect|navigate|window\.location(?:\.href)?\s*=)\s*\(?\s*["'`]\/(?:login|signin|sign-in|auth)/i.exec(
          f.content,
        );
        if (redirect && /(^|\/)(page|layout)\.(j|t)sx?$/.test(f.path)) {
          const line = lineOf(f.content, redirect.index);
          out.push(
            makeFinding({
              checkId: "SEC-WEAK-AUTH",
              severity: "high",
              file: f.path,
              line,
              title: "Page is protected only in the browser",
              why: "The login redirect runs in the user's browser after the page and its data have loaded. Anyone can skip it (turn off JavaScript, call the API directly or edit localStorage).",
              fix: [
                "Add `middleware.ts` that checks the session and redirects to /login for protected paths (`matcher: ['/dashboard/:path*']`).",
                "Load the page's data in a server component or route that checks the user, so data never reaches a logged-out visitor.",
              ],
              snippet: snippetAt(f, line),
              key: "client-only-auth",
            }),
          );
        }
      }

      // 3. Supabase getSession() used for authorization in server code
      const serverFile =
        /(^|\/)(route|middleware|proxy|actions?)\.(m|c)?(j|t)sx?$|(^|\/)pages\/api\//.test(f.path) || /^[ \t]*["']use server["']/m.test(f.content);
      const getSession = /\.auth\.getSession\(/.exec(f.content);
      if (serverFile && getSession && !/\.auth\.(getUser|getClaims)\(/.test(f.content)) {
        const line = lineOf(f.content, getSession.index);
        out.push(
          makeFinding({
            checkId: "SEC-WEAK-AUTH",
            severity: "medium",
            file: f.path,
            line,
            title: "Server code trusts supabase.auth.getSession()",
            why: "On the server, getSession() reads the session from cookies without checking it with Supabase, so it can be faked.",
            fix: ["Use `supabase.auth.getUser()` (or `getClaims()`) on the server to authorize requests."],
            snippet: snippetAt(f, line),
            key: "get-session",
          }),
        );
      }
    }
    return out;
  },
};
