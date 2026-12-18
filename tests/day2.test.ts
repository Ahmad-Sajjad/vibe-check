import { afterAll, describe, expect, it } from "vitest";
import { join } from "node:path";
import { auditFindings, parseAudit } from "../src/checks/deps.js";
import { parseMigrations } from "../src/checks/rls.js";
import { scan } from "../src/scanner.js";
import type { SourceFile } from "../src/types.js";
import { EXAMPLES, FAKE, cleanWork, cli, fixture } from "./helpers.js";

afterAll(cleanWork);

const src = (path: string, content: string): SourceFile => ({ path, content, lines: content.split("\n") });
const NEXT = '{"dependencies":{"next":"14.2.25"}}';
const of = (dir: string, id: string) => scan(dir).findings.filter((f) => f.checkId === id);

describe("UAC-1 nextjs-supabase-broken: every planted issue", () => {
  const r = scan(join(EXAMPLES, "nextjs-supabase-broken"));
  const found = r.findings.map((f) => `${f.checkId} ${f.file}${f.line ? ":" + f.line : ""}`);

  it.each([
    "SEC-ENV-COMMIT .env",
    "SEC-KEYS lib/stripe.ts:4",
    "SEC-KEYS lib/auth.ts:3",
    "SEC-ENV-PUBLIC .env:4",
    "SEC-RLS supabase/migrations/0001_init.sql:9",
    "SEC-RLS supabase/migrations/0001_init.sql:22",
    "SEC-OPEN-API app/api/orders/route.ts:4",
    "SEC-OPEN-API app/api/ai/route.ts:3",
    "SEC-WEAK-AUTH app/dashboard/page.tsx:13",
    "SEC-WEAK-AUTH lib/auth.ts:11",
    "SEC-DEPS package.json:8",
    "SEC-DEPS package.json:7",
  ])("finds %s", (id) => {
    expect(found).toContain(id);
  });

  it("has verdict Not ready, every finding has file, severity and fix steps", () => {
    expect(r.verdict).toBe("Not ready");
    expect(r.counts.critical).toBeGreaterThan(0);
    for (const f of r.findings) {
      expect(f.file).toBeTruthy();
      expect(f.fix.length).toBeGreaterThan(0);
      expect(f.why.length).toBeGreaterThan(20);
    }
    expect(r.checks.every((c) => c.status === "ran")).toBe(true);
  });

  it("orders route lists GET (admin client), POST and DELETE", () => {
    const f = r.findings.find((x) => x.checkId === "SEC-OPEN-API" && x.file.includes("orders"))!;
    expect(f.title).toBe("API route /api/orders (GET, POST, DELETE) has no auth check");
    expect(f.why).toMatch(/service_role/);
  });
});

describe("UAC-2 nextjs-supabase-fixed", () => {
  it("is Ready with exit code 0", () => {
    const r = scan(join(EXAMPLES, "nextjs-supabase-fixed"));
    expect(r.findings).toEqual([]);
    expect(r.verdict).toBe("Ready");
    expect(cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed")]).code).toBe(0);
  });
});

describe("UAC-7 vite-react-broken", () => {
  const r = scan(join(EXAMPLES, "vite-react-broken"));
  const found = r.findings.map((f) => `${f.checkId} ${f.file}`);

  it.each([
    "SEC-KEYS src/lib/ai.ts",
    "SEC-SERVICE-ROLE-CLIENT src/lib/supabase.ts",
    "SEC-ENV-PUBLIC .env",
    "SEC-ENV-EXAMPLE src/lib/payments.ts",
    "SEC-RLS supabase/migrations/20240101000000_init.sql",
    "READY-CONSOLE-SECRET src/pages/Login.tsx",
    "SEC-DEPS package.json",
  ])("finds %s", (id) => {
    expect(found).toContain(id);
  });

  it("skips Next.js-only checks with a reason and no errors", () => {
    const open = r.checks.find((c) => c.id === "SEC-OPEN-API")!;
    expect(open.status).toBe("skipped");
    expect(open.reason).toBe("not a Next.js project");
    expect(found.some((f) => f.startsWith("READY-ROBOTS") || f.startsWith("READY-HEADERS"))).toBe(false);
    expect(cli(["scan", join(EXAMPLES, "vite-react-broken")]).stdout).toContain("Skipped SEC-OPEN-API: not a Next.js project");
  });
});

describe("SEC-RLS parser", () => {
  it("tracks tables, RLS and policies across files in order", () => {
    const t = parseMigrations([
      src("supabase/migrations/001.sql", 'create table if not exists public."Orders" (id int);\ncreate table auth.secret (id int);\ncreate table temp (id int);\ndrop table temp;'),
      src("supabase/migrations/002.sql", 'alter table only public."Orders" enable row level security;\ncreate policy "o" on "Orders" for select using ((auth.uid() = user_id));'),
    ]);
    expect([...t.values()].map((x) => x.name)).toEqual(["orders"]);
    const o = [...t.values()][0];
    expect(o.rls).toBe(true);
    expect(o.policies[0].command).toBe("select");
    expect(o.policies[0].using).toBe("(auth.uid() = user_id)");
  });

  it("keeps separate Supabase projects in one repo apart", () => {
    const dir = fixture({
      "apps/a/supabase/migrations/1.sql": "create table orders (id int);",
      "apps/b/supabase/migrations/1.sql": "create table orders (id int); alter table orders enable row level security; create policy p on orders for select using (auth.uid() = id);",
    });
    expect(of(dir, "SEC-RLS").map((f) => f.file)).toEqual(["apps/a/supabase/migrations/1.sql"]);
  });

  it("ignores comments and function bodies", () => {
    const t = parseMigrations([
      src(
        "m.sql",
        "-- create table fake1 (id int);\n/* create table fake2 (id int); */\ncreate function f() returns void as $$ begin create table fake3 (id int); end; $$ language plpgsql;",
      ),
    ]);
    expect(t.size).toBe(0);
  });

  it("reports missing RLS, disabled RLS, no policies, open write and open read", () => {
    const dir = fixture({
      "supabase/migrations/001.sql": [
        "create table a (id int);",
        "create table b (id int); alter table b enable row level security; alter table b disable row level security;",
        "create table c (id int); alter table c enable row level security;",
        "create table d (id int); alter table d enable row level security;",
        "create policy \"all open\" on d for all using (true) with check (true);",
        "create table e (id int); alter table e enable row level security;",
        "create policy \"public read\" on e for select using (true);",
        "create table f (id int); alter table f enable row level security;",
        "create policy \"insert anyone\" on f for insert with check (true);",
      ].join("\n"),
    });
    const titles = of(dir, "SEC-RLS").map((f) => `${f.severity}: ${f.title}`);
    expect(titles).toEqual(
      expect.arrayContaining([
        'high: Table "a" has no Row Level Security',
        'high: Table "b" has no Row Level Security',
        'low: Table "c" has RLS on but no policies',
        'high: Policy "all open" lets anyone read and write every row of "d"',
        'low: Policy "public read" lets anyone read every row of "e"',
        'high: Policy "insert anyone" lets anyone insert every row of "f"',
      ]),
    );
    expect(titles).toHaveLength(6);
  });

  it("is skipped with a reason when there are no SQL files", () => {
    const r = scan(fixture({ "package.json": "{}" }));
    expect(r.checks.find((c) => c.id === "SEC-RLS")?.status).toBe("skipped");
  });
});

describe("SEC-OPEN-API", () => {
  it("flags mutating routes without auth and not those with a user check", () => {
    const dir = fixture({
      "package.json": NEXT,
      "app/api/open/route.ts": "export async function POST() {}",
      "app/api/safe/route.ts": "export async function POST() { const { data: { user } } = await supabase.auth.getUser(); }",
      "app/api/read/route.ts": "export async function GET() { return Response.json([]) }",
      "app/(shop)/api/cart/route.ts": "export const DELETE = async () => {}",
      "pages/api/legacy.ts": "export default function handler(req, res) { res.json({}) }",
      "app/actions.ts": '"use server";\nexport async function deleteAll() {}',
      "app/api/webhooks/stripe/route.ts": "export async function POST(req) { stripe.webhooks.constructEvent(body, sig, secret) }",
    });
    expect(of(dir, "SEC-OPEN-API").map((f) => f.file).sort()).toEqual([
      "app/(shop)/api/cart/route.ts",
      "app/actions.ts",
      "app/api/open/route.ts",
      "pages/api/legacy.ts",
    ]);
  });

  it("route groups are removed from the shown route", () => {
    const dir = fixture({ "package.json": NEXT, "app/(shop)/api/cart/route.ts": "export const DELETE = async () => {}" });
    expect(of(dir, "SEC-OPEN-API")[0].title).toContain("/api/cart (DELETE)");
  });

  it("middleware that checks auth on /api covers the routes", () => {
    const dir = fixture({
      "package.json": NEXT,
      "middleware.ts": "export function middleware(req) { const user = await getToken({ req }); if (!user) return new Response('x', { status: 401 }) }\nexport const config = { matcher: ['/api/:path*'] };",
      "app/api/open/route.ts": "export async function POST() {}",
    });
    expect(of(dir, "SEC-OPEN-API")).toEqual([]);
  });

  it("middleware limited to /dashboard does not cover /api", () => {
    const dir = fixture({
      "package.json": NEXT,
      "middleware.ts": "export function middleware(req) { return NextResponse.redirect(new URL('/login', req.url)) }\nexport const config = { matcher: ['/dashboard/:path*'] };",
      "app/api/open/route.ts": "export async function POST() {}",
    });
    expect(of(dir, "SEC-OPEN-API")).toHaveLength(1);
  });

  it.each([
    ["catch-all lookahead", "matcher: ['/((?!_next/static|favicon.ico).*)']", 0],
    ["lookahead that excludes api", "matcher: ['/((?!api|_next/static).*)']", 1],
    ["no matcher (runs everywhere)", "", 0],
  ])("middleware with %s", (_, config, expected) => {
    const dir = fixture({
      "package.json": NEXT,
      "middleware.ts": `export async function middleware(req) { const { data: { user } } = await supabase.auth.getUser(); if (!user) return new Response('x', { status: 401 }) }\nexport const config = { ${config} };`,
      "app/api/open/route.ts": "export async function POST() {}",
    });
    expect(of(dir, "SEC-OPEN-API")).toHaveLength(expected as number);
  });
});

describe("SEC-WEAK-AUTH", () => {
  it("jwt.decode alone is flagged, with verify it is not", () => {
    expect(of(fixture({ "package.json": "{}", "a.ts": "jwt.decode(t)" }), "SEC-WEAK-AUTH")).toHaveLength(1);
    expect(of(fixture({ "package.json": "{}", "a.ts": "jwt.decode(t); jwt.verify(t, s)" }), "SEC-WEAK-AUTH")).toHaveLength(0);
  });

  it("client-only redirect is flagged unless middleware protects pages", () => {
    const page = '"use client";\nexport default function P() { useEffect(() => { if (!user) router.replace("/login") }) }';
    expect(of(fixture({ "package.json": NEXT, "app/account/page.tsx": page }), "SEC-WEAK-AUTH")).toHaveLength(1);
    const withMw = fixture({
      "package.json": NEXT,
      "app/account/page.tsx": page,
      "middleware.ts": "export async function middleware(req) { const { data: { user } } = await supabase.auth.getUser(); if (!user) return NextResponse.redirect(new URL('/login', req.url)) }",
    });
    expect(of(withMw, "SEC-WEAK-AUTH")).toHaveLength(0);
  });

  it("getSession() in server code is a medium finding", () => {
    const dir = fixture({ "package.json": NEXT, "app/api/me/route.ts": "export async function GET() { const s = await supabase.auth.getSession(); }" });
    const f = of(dir, "SEC-WEAK-AUTH");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("medium");
  });
});

describe("SEC-DEPS (UAC-12)", () => {
  const audit = (vulns: object) => JSON.stringify({ auditReportVersion: 2, vulnerabilities: vulns });

  it("maps severities and fix info", () => {
    const vulns = parseAudit(
      audit({
        a: { name: "a", severity: "moderate", via: [{ title: "Bad thing", url: "https://x" }], fixAvailable: true },
        b: { name: "b", severity: "low", via: ["a"], fixAvailable: false },
      }),
    );
    const ctx = { root: ".", files: [src("package.json", '{\n  "dependencies": {\n    "a": "1.0.0"\n  }\n}')], skipped: [], stack: { next: false, vite: false, react: false, supabase: false } };
    const f = auditFindings(vulns, ctx);
    expect(f[0]).toMatchObject({ severity: "medium", title: "a 1.0.0: Bad thing", line: 3 });
    expect(f[0].fix[0]).toBe("Run `npm audit fix`.");
    expect(f[1]).toMatchObject({ severity: "low", line: 0 });
    expect(f[1].title).toContain("via a");
  });

  it.each([
    ["not json", "audit output is not valid JSON"],
    ['{"error":{"summary":"network down"}}', "npm audit failed: network down"],
    ['{"advisories":{}}', "not an npm audit v2 report"],
  ])("bad audit output %s is skipped with a reason", (content, reason) => {
    const dir = fixture({ "package.json": "{}", "npm-audit.json": content, "a.ts": "export {}" });
    const r = scan(dir);
    const c = r.checks.find((x) => x.id === "SEC-DEPS")!;
    expect(c.status).toBe("skipped");
    expect(c.reason).toContain(reason);
    expect(r.checks.filter((x) => x.status === "ran").length).toBeGreaterThan(3);
  });

  it("no lockfile, missing audit file and --no-audit are skipped, other checks still run", () => {
    const dir = fixture({ "package.json": "{}", "a.ts": `const k = "${FAKE.aws}";` });
    expect(scan(dir).checks.find((c) => c.id === "SEC-DEPS")?.reason).toMatch(/no package-lock\.json/);
    expect(scan(dir, { auditFile: "nope.json" }).checks.find((c) => c.id === "SEC-DEPS")?.reason).toMatch(/audit file not found/);
    const withLock = fixture({ "package.json": "{}", "package-lock.json": "{}" });
    expect(scan(withLock, { noAudit: true }).checks.find((c) => c.id === "SEC-DEPS")?.reason).toMatch(/--no-audit/);
    expect(scan(dir).findings.map((f) => f.checkId)).toContain("SEC-KEYS");
  });

  it("--audit-file is used from the CLI", () => {
    const dir = fixture({ "package.json": '{"dependencies":{"a":"1"}}', "a.ts": "export {}" });
    const file = join(fixture({ "x.json": audit({ a: { name: "a", severity: "critical", via: [{ title: "RCE" }] } }) }), "x.json");
    const r = cli(["scan", dir, "--audit-file", file]);
    expect(r.stdout).toContain("a 1: RCE");
    expect(r.code).toBe(1);
    expect(cli(["scan", dir, "--audit-file"]).code).toBe(2);
  });
});

describe("READY checks", () => {
  it("Next.js app without robots, headers, error pages or rate limit gets low findings only", () => {
    const dir = fixture({ "package.json": NEXT, "app/page.tsx": "export default () => null", "app/api/x/route.ts": "export async function GET() {}" });
    const r = scan(dir);
    expect(r.findings.map((f) => f.checkId).sort()).toEqual(["READY-ERROR-PAGES", "READY-HEADERS", "READY-RATE-LIMIT", "READY-ROBOTS"]);
    expect(r.verdict).toBe("Needs work");
  });

  it("console.log of a token is medium", () => {
    const f = of(fixture({ "package.json": "{}", "a.ts": 'console.log("token", session.access_token)' }), "READY-CONSOLE-SECRET");
    expect(f[0].severity).toBe("medium");
    expect(of(fixture({ "package.json": "{}", "a.ts": 'console.log("user", user.id)' }), "READY-CONSOLE-SECRET")).toHaveLength(0);
  });
});

describe("UAC-19 ignore rules", () => {
  const key = `const k = "${FAKE.aws}";`;

  it("inline comment on the line or the line above, all checks or a matching ID", () => {
    const dir = fixture({
      "package.json": "{}",
      "a.ts": `${key} // vibe-check-ignore`,
      "b.ts": `// vibe-check-ignore SEC-KEYS\n${key}`,
      "c.ts": `// vibe-check-ignore SEC-RLS\n${key}`,
      "d.ts": `// vibe-check-ignore SEC-*\n${key}`,
    });
    const r = scan(dir);
    expect(r.findings.map((f) => f.file)).toEqual(["c.ts"]);
    expect(r.ignoredCount).toBe(3);
  });

  it(".vibecheckignore with path globs, check IDs and both", () => {
    const dir = fixture({
      "package.json": "{}",
      ".vibecheckignore": "# comments are fine\nlegacy/\nscripts/** SEC-KEYS\nREADY-*\n",
      "legacy/old.ts": key,
      "scripts/seed.ts": key,
      "src/app.ts": key,
      "src/log.ts": 'console.log("token", token)',
    });
    const r = scan(dir);
    expect(r.findings.map((f) => `${f.checkId} ${f.file}`)).toEqual(["SEC-KEYS src/app.ts"]);
    expect(r.ignoredCount).toBe(3);
    expect(cli(["scan", dir]).stdout).toContain("3 finding(s) ignored by your ignore rules");
  });

  it("private config ignore list", () => {
    const cfgDir = fixture({ "vibecheck.json": JSON.stringify({ ignore: ["SEC-KEYS"] }) });
    const dir = fixture({ "package.json": "{}", "a.ts": key });
    const r = cli(["scan", dir], process.cwd(), join(cfgDir, "vibecheck.json"));
    expect(r.stdout).toContain("No issues found");
    expect(r.stdout).toContain("1 finding(s) ignored");
  });
});

describe("UAC-20 private config", () => {
  it("missing private config: runs normally with no warning", () => {
    const r = cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed")]);
    expect(r.code).toBe(0);
    expect(r.stderr).toBe("");
    expect(r.stdout).not.toMatch(/private/i);
  });

  it("broken private config: clear error, exit 2", () => {
    const cfg = join(fixture({ "vibecheck.json": "{nope" }), "vibecheck.json");
    const r = cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed")], process.cwd(), cfg);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("private config is not valid JSON");
  });
});
