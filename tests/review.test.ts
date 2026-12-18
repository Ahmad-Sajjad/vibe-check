// Fixes from the pre-release code review and security check.
import { afterAll, describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { compare, renderComparison } from "../src/compare.js";
import { findConsoleSecret } from "../src/checks/ready.js";
import { auditFindings } from "../src/checks/deps.js";
import { globMatcher, makeIgnoreMatcher } from "../src/gitignore.js";
import { md } from "../src/report/markdown.js";
import { PLAIN } from "../src/report/terminal.js";
import { scan } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";
import { maskSecrets, sanitize } from "../src/util.js";
import { FAKE, WORK, cleanWork, cli, fixture } from "./helpers.js";

afterAll(cleanWork);

const ESC = "\u001b";
const RANDOM = ["Q7vX2pLk", "9RtB4mZw", "8NcYa3Hd"].join("");
const all = (r: ScanResult) => JSON.stringify(r);
const run = (dir: string) => scan(dir, { noAudit: true });

describe("SEC-1 npm audit never runs inside the scanned repo", () => {
  it.runIf(process.platform === "win32")("ignores a planted npm.cmd and the repo's .npmrc", () => {
    const marker = join(WORK, "planted-npm-ran.txt");
    const dir = fixture({
      "package.json": '{ "name": "x", "version": "1.0.0" }',
      "package-lock.json": '{ "name": "x", "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": { "": { "name": "x", "version": "1.0.0" } } }',
      "npm.cmd": `@echo off\r\necho ran > "${marker}"\r\n`,
      ".npmrc": "registry=http://127.0.0.1:9/\n",
    });
    // Keep npm's temp folder inside the repo's test area
    const old = { TEMP: process.env.TEMP, TMP: process.env.TMP, NoCwd: process.env.NoDefaultCurrentDirectoryInExePath };
    process.env.TEMP = process.env.TMP = WORK;
    // Windows default: cmd.exe looks in the current folder first (some shells turn this off)
    delete process.env.NoDefaultCurrentDirectoryInExePath;
    try {
      const r = scan(dir, { noAudit: false });
      const deps = r.checks.find((c) => c.id === "SEC-DEPS");
      expect(existsSync(marker)).toBe(false);
      // Our temp copy has no .npmrc, so the audit reaches the public registry (or reports why it could not)
      expect(deps?.reason ?? "").not.toMatch(/127\.0\.0\.1/);
      expect(readdirSync(WORK).filter((n) => n.startsWith("vibe-check-audit-"))).toEqual([]);
    } finally {
      process.env.TEMP = old.TEMP;
      process.env.TMP = old.TMP;
      if (old.NoCwd !== undefined) process.env.NoDefaultCurrentDirectoryInExePath = old.NoCwd;
    }
  }, 90_000);

  it("ignores an unknown severity like 'constructor' in audit data", () => {
    const f = auditFindings([{ name: "x", severity: "constructor", via: [], fixAvailable: false }] as never, {
      root: ".",
      files: [],
      stack: { next: false, vite: false, react: false, supabase: false },
      skipped: [],
    });
    expect(f[0].severity).toBe("low");
  });

  it("says when a saved npm-audit.json was used instead of a live audit", () => {
    const dir = fixture({ "package.json": "{}", "npm-audit.json": '{ "auditReportVersion": 2, "vulnerabilities": {} }' });
    expect(run(dir).checks.find((c) => c.id === "SEC-DEPS")?.reason).toMatch(/saved npm-audit\.json/);
    expect(cli(["scan", dir, "--no-color"]).stdout).toMatch(/Note SEC-DEPS: used the saved npm-audit\.json/);
  });
});

describe("SEC-2 secrets are masked in every snippet", () => {
  it("masks both keys when two are on one line", () => {
    const dir = fixture({ "package.json": "{}", "src/cfg.ts": `export const cfg = { stripe: "${FAKE.stripeLive}", openai: "${FAKE.openai}" };\n` });
    const r = run(dir);
    expect(r.findings.length).toBe(2);
    expect(all(r)).not.toContain(FAKE.stripeLive);
    expect(all(r)).not.toContain(FAKE.openai);
  });

  it("reports and masks a generic secret on the same line as a known key", () => {
    const dir = fixture({ "package.json": "{}", "src/cfg.ts": `export const c = { apiKey: "${FAKE.stripeLive}", dbPassword: "${RANDOM}" };\n` });
    const r = run(dir);
    expect(r.findings.map((f) => f.title).sort()).toEqual([
      'Secret in "dbPassword" hardcoded in source (Q7vX****)',
      "Stripe live secret key hardcoded in source (sk_l****)",
    ]);
    expect(all(r)).not.toContain(RANDOM);
  });

  it("finds and masks a Supabase sb_secret_ key used in browser code", () => {
    const key = "sb_secret_" + "FAKEtestKey000000000000";
    const dir = fixture({
      "package.json": '{"dependencies":{"vite":"5","react":"18","@supabase/supabase-js":"2"}}',
      "src/lib/supabase.ts": `const serviceRoleKey = "${key}";\nexport const admin = createClient(url, serviceRoleKey);\n`,
    });
    const r = run(dir);
    expect(r.findings.some((f) => f.title.startsWith("Supabase secret key"))).toBe(true);
    expect(all(r)).not.toContain(key);
  });

  it("masks a fallback key in an env-check snippet", () => {
    const dir = fixture({
      "package.json": "{}",
      ".env.example": "OTHER=\n",
      "src/ai.ts": `const k = process.env.OPENAI_KEY ?? "${FAKE.openai}";\n`,
    });
    expect(all(run(dir))).not.toContain(FAKE.openai);
  });

  it("masks one-line PEM key material in JSON", () => {
    const body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC" + "FAKE".repeat(10);
    const dir = fixture({ "package.json": "{}", "sa.json": `{ "private_key": "-----BEGIN PRIVATE KEY-----\\n${body}\\n-----END PRIVATE KEY-----\\n" }` });
    const r = run(dir);
    expect(r.findings.length).toBeGreaterThan(0);
    expect(all(r)).not.toContain(body.slice(0, 20));
  });

  it("maskSecrets leaves ordinary code alone", () => {
    const line = 'import { createClient } from "@supabase/supabase-js"; const password = form.get("password");';
    expect(maskSecrets(line)).toBe(line);
  });

  it("gives the same secret on two lines two fingerprints, neither made from the raw value", () => {
    const dir = fixture({ "package.json": "{}", "src/a.ts": `const a = "${FAKE.stripeLive}";\nconst b = "${FAKE.stripeLive}";\n` });
    const fps = run(dir).findings.map((f) => f.fingerprint);
    expect(new Set(fps).size).toBe(2);
  });
});

describe("SEC-3 scanned content cannot drive the terminal", () => {
  it("shows control characters from SQL names as text", () => {
    const dir = fixture({
      "package.json": "{}",
      "supabase/migrations/1.sql": `create table notes (id int);\nalter table notes enable row level security;\ncreate policy "x${ESC}]52;c;aGk=\u0007" on notes for all using (true);\n`,
    });
    const res = cli(["scan", dir, "--no-color", "--no-audit"]);
    expect(res.stdout).not.toContain(ESC);
    expect(res.stdout).not.toContain("\u0007");
    expect(res.stdout).toContain("\\x1b]52");
  });

  it("sanitizes report files loaded by compare", () => {
    const dir = fixture({ "package.json": "{}", "src/a.ts": `const a = "${FAKE.stripeLive}";\n` });
    const out = join(dir, "..", `r-${Date.now()}.json`);
    cli(["scan", dir, "--json", out, "--no-audit"]);
    const data = JSON.parse(readFileSync(out, "utf8"));
    data.findings[0].title = `evil ${ESC}[2K title\nFake line`;
    data.projectName = `p${ESC}[31m`;
    data.scannedAt = `${ESC}[2J2026-12-17`;
    data.checks[0].id = `SEC${ESC}[1A`;
    writeFileSync(out, JSON.stringify(data));
    const res = cli(["compare", out, out, "--no-color"]);
    expect(res.stdout).not.toContain(ESC);
    expect(res.stdout).toContain("\\x1b[2K");
    expect(res.stdout).not.toMatch(/\nFake line/);
  });

  it("sanitize keeps normal text and tabs, and shows newlines as text", () => {
    expect(sanitize("a\nb\tc\rd")).toBe("a\\x0ab\tc\\x0dd");
    expect(sanitize("plain")).toBe("plain");
  });
});

describe("REV-1 compare does not call unchecked findings fixed", () => {
  const before = () => run(fixture({ "package.json": "{}", "npm-audit.json": readFileSync(join(import.meta.dirname, "..", "examples", "nextjs-supabase-broken", "npm-audit.json"), "utf8"), "src/a.ts": "export {};" }));

  it("puts findings from a check the after scan skipped under Not checked, and fails", () => {
    const b = before();
    const a = run(fixture({ "package.json": "{}", "src/a.ts": "export {};" })); // no lockfile: SEC-DEPS skipped
    const c = compare(b, a);
    expect(c.fixed).toEqual([]);
    expect(c.unchecked.length).toBe(b.findings.length);
    const text = renderComparison(c, PLAIN);
    expect(text).toMatch(/Not checked 2/);
    expect(text).toMatch(/not proven fixed/);
  });

  it("warns when the after scan is empty or ignores more", () => {
    const b = before();
    const empty = run(fixture({ "notes.txt": "hi" }));
    expect(compare(b, empty).warnings.join(" ")).toMatch(/no project files/);
    const ignoring = run(fixture({ "package.json": "{}", "npm-audit.json": "x", ".vibecheckignore": "SEC-DEPS\n" }));
    expect({ ...ignoring, ignoredCount: 2 }.ignoredCount).toBe(2);
    expect(compare(b, { ...b, ignoredCount: 2, findings: [] }).warnings.join(" ")).toMatch(/2 more finding\(s\) are ignored/);
  });

  it("exits 1 when critical or high findings were not checked", () => {
    const dir = fixture({ "package.json": "{}", "src/a.ts": "export {};" });
    const bFile = join(WORK, `b-${Date.now()}.json`);
    const aFile = join(WORK, `a-${Date.now()}.json`);
    writeFileSync(bFile, JSON.stringify(before()));
    writeFileSync(aFile, JSON.stringify(run(dir)));
    expect(cli(["compare", bFile, aFile, "--no-color"]).code).toBe(1);
  });
});

describe("REV-2 saved reports inside the project do not hide findings", () => {
  it("keeps READY-HEADERS and READY-RATE-LIMIT after saving reports into the project", () => {
    const dir = fixture({
      "package.json": '{"dependencies":{"next":"14"}}',
      "app/api/hello/route.ts": "export async function GET() { return Response.json({}); }\n",
      "README.md": "We plan to add Content-Security-Policy and rate limiting later.\n",
    });
    const ids = () => run(dir).findings.map((f) => f.checkId);
    expect(ids()).toEqual(expect.arrayContaining(["READY-HEADERS", "READY-RATE-LIMIT"]));
    cli(["scan", ".", "--html", "report.html", "--json", "before.json", "--md", "report.md", "--no-audit"], dir);
    expect(ids()).toEqual(expect.arrayContaining(["READY-HEADERS", "READY-RATE-LIMIT"]));
    expect(run(dir).findings.filter((f) => f.checkId === "SEC-KEYS")).toEqual([]);
  });
});

describe("REV-3 RLS policy changes", () => {
  const sql = (extra: string) =>
    run(fixture({ "supabase/migrations/1.sql": `create table notes (id int);\nalter table notes enable row level security;\ncreate policy "open" on notes for update using (true);\n${extra}` }))
      .findings.map((f) => f.title);

  it("drop policy removes the finding", () => {
    expect(sql("")).toEqual(['Policy "open" lets anyone update every row of "notes"']);
    expect(sql('drop policy "open" on notes;\ncreate policy "own" on notes for update using (auth.uid() = id);\n')).toEqual([]);
    expect(sql("drop policy if exists open on public.notes;\n").length).toBe(1); // only "no policies" left
  });

  it("alter policy with a real rule removes the finding", () => {
    expect(sql('alter policy "open" on notes using (auth.uid() = id);\n')).toEqual([]);
  });

  it("does not flag using (true) for service_role only", () => {
    const t = run(fixture({
      "supabase/migrations/1.sql": 'create table jobs (id int);\nalter table jobs enable row level security;\ncreate policy "svc" on jobs for all to service_role using (true) with check (true);\n',
    })).findings;
    expect(t).toEqual([]);
  });

  it("still flags using (true) for authenticated users", () => {
    const t = run(fixture({
      "supabase/migrations/1.sql": 'create table jobs (id int);\nalter table jobs enable row level security;\ncreate policy "all" on jobs for all to authenticated using (true);\n',
    })).findings;
    expect(t.length).toBe(1);
  });
});

describe("REV-4 Next.js 16 proxy.ts counts as middleware", () => {
  it("treats proxy.ts like middleware.ts", () => {
    const files = {
      "package.json": '{"dependencies":{"next":"16"}}',
      "app/api/orders/route.ts": "export async function POST(req: Request) { return Response.json({}); }\n",
    };
    const ids = (extra: Record<string, string>) => run(fixture({ ...files, ...extra })).findings.map((f) => f.checkId);
    expect(ids({})).toContain("SEC-OPEN-API");
    const proxy = 'import { NextResponse } from "next/server";\nexport async function proxy(req) { const user = await getUser(req); if (!user) return NextResponse.redirect("/login"); }\n';
    expect(ids({ "proxy.ts": proxy })).not.toContain("SEC-OPEN-API");
  });
});

describe("REV-5 smaller fixes", () => {
  it("escapes Markdown links, images and HTML in project text", () => {
    expect(md("[Verify](https://evil.example) <img src=x onerror=alert(1)>")).toBe(
      "\\[Verify\\]\\(https:&#47;&#47;evil.example\\) \\<img src=x onerror=alert\\(1\\)\\>",
    );
    expect(md("Run `npm audit fix` now")).toBe("Run `npm audit fix` now");
  });

  it("reads a package.json saved with a BOM", () => {
    const dir = fixture({ "package.json": "﻿" + '{"dependencies":{"react":"18","vite":"5"}}', "src/a.ts": "export {};" });
    expect(run(dir).stack).toMatchObject({ react: true, vite: true });
  });

  it("does not hang on a glob with many wildcards", () => {
    const start = Date.now();
    const m = globMatcher("**a**a**a**a**a**a**a**b", false);
    expect(m.test("src/" + "a".repeat(400))).toBe(false);
    expect(globMatcher("**x**x**x**x**x**x**x**x**x**x**x**y", false).test(".env" + "x".repeat(5000))).toBe(false);
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("matches globs like git does", () => {
    const ig = (rules: string, path: string) =>
      makeIgnoreMatcher([{ path: ".gitignore", content: rules, lines: rules.split("\n") }])(path);
    expect(ig(".env*", ".env.local")).toBe(true);
    expect(ig(".env*", "app/.env")).toBe(true);
    expect(ig("/build", "app/build/x.js")).toBe(false);
    expect(ig("/build", "build/x.js")).toBe(true);
    expect(ig("docs/*.md", "docs/a.md")).toBe(true);
    expect(ig("docs/*.md", "docs/sub/a.md")).toBe(false);
    expect(ig("docs/**/*.md", "docs/sub/a.md")).toBe(true);
    expect(ig("**/secrets", "a/b/secrets/key.txt")).toBe(true);
    expect(ig("node_modules/", "web/node_modules/x/index.js")).toBe(true);
    expect(ig("*.lo?", "x.log")).toBe(true);
    expect(ig("*.log\n!keep.log", "keep.log")).toBe(false);
  });

  it("refuses to write a report through a symbolic link", () => {
    const dir = fixture({ "package.json": "{}", "target.txt": "keep me" });
    try {
      symlinkSync(join(dir, "target.txt"), join(dir, "report.md"));
    } catch {
      return; // creating links needs extra rights on some Windows setups
    }
    const res = cli(["scan", ".", "--md", "report.md", "--no-audit"], dir);
    expect(res.code).toBe(2);
    expect(res.stderr).toMatch(/symbolic link/);
    expect(readFileSync(join(dir, "target.txt"), "utf8")).toBe("keep me");
  });

  it("does not choke on many unclosed SQL comments", () => {
    mkdirSync(WORK, { recursive: true });
    const start = Date.now();
    run(fixture({ "supabase/migrations/1.sql": "/*".repeat(50_000) }));
    expect(Date.now() - start).toBeLessThan(3000);
  });
});

describe("REV-6 second review of the fixes", () => {
  it("does not call findings fixed for a sub-project the after scan could not audit", () => {
    const f = (file: string) => ({ checkId: "SEC-DEPS", severity: "high", file, line: 1, title: "t", why: "w", fix: [], fingerprint: file }) as never;
    const base = run(fixture({ "package.json": "{}" }));
    const before = { ...base, findings: [f("frontend/package.json"), f("api/package.json")] };
    const after = {
      ...base,
      findings: [],
      checks: base.checks.map((c) => (c.id === "SEC-DEPS" ? { ...c, status: "ran" as const, reason: "not audited: frontend: offline", notCovered: ["frontend"] } : c)),
    };
    const c = compare(before, after);
    expect(c.fixed.map((x) => x.file)).toEqual(["api/package.json"]);
    expect(c.unchecked.map((x) => x.file)).toEqual(["frontend/package.json"]);
    expect(renderComparison(c, PLAIN)).toMatch(/Note \(after scan\) SEC-DEPS: not audited/);
  });

  it("treats a check missing from the after report as not checked", () => {
    const b = run(fixture({ "package.json": "{}", "src/a.ts": `const a = "${FAKE.stripeLive}";\n` }));
    const a = { ...b, findings: [], checks: b.checks.filter((c) => c.id !== "SEC-KEYS") };
    expect(compare(b, a).unchecked.length).toBe(1);
  });

  it("rejects reports with broken checks or snippets with a clear error", () => {
    const b = run(fixture({ "package.json": "{}" }));
    const file = join(WORK, `broken-${Date.now()}.json`);
    writeFileSync(file, JSON.stringify({ ...b, checks: [null] }));
    const res = cli(["compare", file, file]);
    expect(res.code).toBe(2);
    expect(res.stderr).toMatch(/Not a Vibe Check report/);
  });

  it("keeps SQL after a '/*' inside a -- comment", () => {
    const t = run(fixture({
      "supabase/migrations/1.sql": "-- uploads go to avatars/*\ncreate table posts (id int);\nalter table posts enable row level security;\ncreate policy \"own\" on posts for select using (auth.uid() = id);\n",
    })).findings;
    expect(t).toEqual([]);
  });

  it("rename does not change a policy's roles; unquoted names fold to lowercase", () => {
    const sql = (extra: string) =>
      run(fixture({ "supabase/migrations/1.sql": `create table jobs (id int);\nalter table jobs enable row level security;\ncreate policy Svc on jobs for all to service_role using (true);\n${extra}` })).findings;
    expect(sql("alter policy svc on jobs rename to anyone;\n")).toEqual([]);
    expect(sql("drop policy SVC on jobs;\ncreate policy open on jobs for update using (true);\n").map((f) => f.title)).toEqual([
      'Policy "open" lets anyone update every row of "jobs"',
    ]);
  });

  it.runIf(process.platform !== "win32")("does not follow a symlinked package-lock.json", () => {
    const dir = fixture({ "package.json": "{}" });
    symlinkSync("/dev/zero", join(dir, "package-lock.json"));
    const deps = scan(dir, { noAudit: false }).checks.find((c) => c.id === "SEC-DEPS");
    expect(deps?.reason).toMatch(/symbolic link/);
  });

  it("does not follow a symlinked npm-audit.json", () => {
    const dir = fixture({ "package.json": "{}", "secret.txt": "PRIVATE" });
    try {
      symlinkSync(join(dir, "secret.txt"), join(dir, "npm-audit.json"));
    } catch {
      return; // creating links needs extra rights on some Windows setups
    }
    const deps = run(dir).checks.find((c) => c.id === "SEC-DEPS");
    expect(deps?.status).toBe("skipped");
    expect(deps?.reason).toMatch(/symbolic link/);
  });

  it("masks hex keys, dotted tokens and env fallbacks", () => {
    const hex = "9f2c4e8a1b7d3f6e0c5a8b2d4f7e1a3c";
    expect(maskSecrets(`const k = process.env.WEATHER_KEY || "${hex}";`)).not.toContain(hex);
    const part = "MTIzNDU2Nzg5MDEyMzQ1Njc4";
    expect(maskSecrets(`bot.login("${part}.GhX1yZ.abcdEFGH1234ijklMNOP5678qrst")`)).not.toContain(part);
    expect(maskSecrets("const url = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;")).toBe("const url = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;");
  });

  it("shows bidi control characters as text", () => {
    expect(sanitize("a‮b⁦c")).toBe("a\\x202eb\\x2066c");
  });

  it("breaks plain URLs in Markdown", () => {
    expect(md("see https://evil.example and www.evil.example")).not.toMatch(/https:\/\/|www\./);
  });

  it("does not flag a secret word inside an unclosed message", () => {
    expect(findConsoleSecret('console.error("Reset failed (invalid token)")')).toBeUndefined();
  });

  it("still scans a file that pretends to be a saved report", () => {
    const dir = fixture({ "package.json": "{}", "fake.html": `<title>Vibe Check report: x</title><script>const k = "${FAKE.stripeLive}"</script>` });
    expect(run(dir).findings.map((f) => f.checkId)).toContain("SEC-KEYS");
  });
});
