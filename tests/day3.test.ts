import { afterAll, describe, expect, it } from "vitest";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { escapeHtml, renderHtml } from "../src/report/html.js";
import { validateReport } from "../src/report/json.js";
import { md as mdEscape, renderMarkdown } from "../src/report/markdown.js";
import { scan } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";
import { EXAMPLES, FAKE, cleanWork, cli, fixture } from "./helpers.js";

afterAll(cleanWork);

const read = (p: string) => readFileSync(p, "utf8");

describe("UAC-4 report files", () => {
  const out = fixture({});
  const r = cli([
    "scan",
    join(EXAMPLES, "nextjs-supabase-broken"),
    "--md",
    join(out, "r.md"),
    "--json",
    join(out, "r.json"),
    "--html",
    join(out, "r.html"),
  ]);

  it("writes all three files and says so", () => {
    expect(r.code).toBe(1);
    for (const f of ["r.md", "r.json", "r.html"]) expect(existsSync(join(out, f))).toBe(true);
    expect(r.stdout).toContain("Saved HTML report:");
    expect(r.stdout).toContain("Saved Markdown report:");
    expect(r.stdout).toContain("Saved JSON report:");
  });

  it("JSON validates against the schema and matches the terminal findings", () => {
    const json = JSON.parse(read(join(out, "r.json")));
    expect(validateReport(json)).toEqual([]);
    for (const f of json.findings) expect(r.stdout).toContain(f.title);
  });

  it("Markdown and HTML list the same findings", () => {
    const json = JSON.parse(read(join(out, "r.json"))) as ScanResult;
    const md = read(join(out, "r.md"));
    const html = read(join(out, "r.html"));
    expect(json.findings.length).toBeGreaterThan(10);
    for (const f of json.findings) {
      expect(md).toContain(`. ${mdEscape(f.title)}`);
      expect(html).toContain(escapeHtml(f.title));
    }
    expect((html.match(/<article class="finding/g) ?? []).length).toBe(json.findings.length);
  });

  it("validateReport rejects broken reports", () => {
    expect(validateReport([])).toEqual(["not a JSON object"]);
    expect(validateReport({ tool: "other" }).length).toBeGreaterThan(3);
    const good = JSON.parse(read(join(out, "r.json")));
    good.findings[0].severity = "urgent";
    expect(validateReport(good)).toEqual(["findings[0].severity must be critical, high, medium or low"]);
  });

  it("clear error when the output folder does not exist", () => {
    const bad = cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed"), "--html", join(out, "nope", "r.html")]);
    expect(bad.code).toBe(2);
    expect(bad.stderr).toContain("Cannot save HTML report: folder does not exist");
    expect(cli(["scan", ".", "--html"]).code).toBe(2);
  });
});

describe("UAC-6 masking in every output", () => {
  it("no full secret in JSON, Markdown or HTML", () => {
    const dir = fixture({
      "package.json": "{}",
      "a.ts": Object.values(FAKE).map((k, i) => `const k${i} = "${k}";`).join("\n"),
      ".env": `NEXT_PUBLIC_OPENAI_API_KEY=${FAKE.openai}`,
    });
    const r = scan(dir);
    const outputs = [JSON.stringify(r), renderMarkdown(r), renderHtml(r)];
    for (const o of outputs) {
      for (const k of Object.values(FAKE)) {
        expect(o).not.toContain(k);
        expect(o).toContain(k.slice(0, 4) + "****");
      }
    }
  });
});

describe("UAC-5 compare", () => {
  it("shows fixed, new and still-open findings with counts", () => {
    const dir = fixture({
      "package.json": "{}",
      "a.ts": `const k = "${FAKE.aws}";`,
      "b.ts": `const k = "${FAKE.stripeLive}";`,
    });
    const before = join(dir, "..", `before-${Date.now()}.json`);
    const after = join(dir, "..", `after-${Date.now()}.json`);
    cli(["scan", dir, "--json", before]);
    // fix a.ts, move b.ts's key down a few lines (still open), add a new leak in c.ts
    writeFileSync(join(dir, "a.ts"), "export {};");
    writeFileSync(join(dir, "b.ts"), `// moved\n\nconst k = "${FAKE.stripeLive}";`);
    writeFileSync(join(dir, "c.ts"), `const k = "${FAKE.anthropic}";`);
    cli(["scan", dir, "--json", after]);

    const r = cli(["compare", before, after]);
    expect(r.stdout).toContain("Fixed 1   New 1   Still open 1");
    expect(r.stdout).toMatch(/Fixed \(1\)\n.*AWS access key ID/);
    expect(r.stdout).toMatch(/New \(1\)\n.*Anthropic API key/);
    expect(r.stdout).toMatch(/Still open \(1\)\n.*Stripe live secret key.*b\.ts:3/);
    expect(r.code).toBe(1);
  });

  it("broken -> fixed sample: everything fixed, exit 0", () => {
    const out = fixture({});
    cli(["scan", join(EXAMPLES, "nextjs-supabase-broken"), "--json", join(out, "b.json")]);
    cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed"), "--json", join(out, "a.json")]);
    const r = cli(["compare", join(out, "b.json"), join(out, "a.json")]);
    expect(r.stdout).toMatch(/Fixed \d+   New 0   Still open 0/);
    expect(r.stdout).toMatch(/After .*READY/);
    expect(r.code).toBe(0);
  });
});

describe("UAC-11 compare wrong input", () => {
  const dir = fixture({ "notjson.json": "hello", "other.json": '{"name":"x"}' });
  const good = join(fixture({}), "good.json");
  cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed"), "--json", good]);

  it.each([
    [join(dir, "missing.json"), "Report not found"],
    [join(dir, "notjson.json"), "Not a JSON file"],
    [join(dir, "other.json"), "Not a Vibe Check report"],
  ])("%s -> clear error naming the file, exit 2", (bad, msg) => {
    for (const args of [[bad, good], [good, bad]]) {
      const r = cli(["compare", ...args]);
      expect(r.code).toBe(2);
      expect(r.stderr).toContain(msg);
      expect(r.stderr).toContain(bad);
    }
  });

  it("wrong number of files", () => {
    const r = cli(["compare", good]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("compare needs two JSON reports");
  });
});

describe("UAC-23 HTML report", () => {
  const r = scan(join(EXAMPLES, "nextjs-supabase-broken"));
  const html = renderHtml(r);

  it("is self-contained: no scripts, no external resources", () => {
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/\ssrc=/i);
    expect(html).not.toMatch(/<link/i);
    expect(html).not.toMatch(/url\(/i);
    expect(html).toContain("Content-Security-Policy");
  });

  it("shows project, date, verdict, counts and fix steps", () => {
    expect(html).toContain("<h1>nextjs-supabase-broken</h1>");
    expect(html).toContain(r.scannedAt.slice(0, 10));
    expect(html).toContain("Not ready");
    expect(html).toMatch(/<div class="n">3<\/div><div class="t">Critical/);
    expect(html).toContain("How to fix");
    expect(html).toContain("<code>npm install next@14.2.25</code>");
    expect(html).toContain('name="viewport"');
    expect(html).toContain("@media (max-width:640px)");
    expect(html).toContain("@media print");
  });

  it("ready and empty projects render", () => {
    expect(renderHtml(scan(join(EXAMPLES, "nextjs-supabase-fixed")))).toContain("No issues found.");
    expect(renderHtml(scan(fixture({})))).toContain("No supported project files found");
  });

  it("branding from the private config, https links only", () => {
    const cfg = join(fixture({ "c.json": JSON.stringify({ report: { preparedBy: "Acme Studio", url: "https://example.com" } }) }), "c.json");
    const out = join(fixture({}), "r.html");
    cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed"), "--html", out], process.cwd(), cfg);
    expect(read(out)).toContain('Prepared by<br><strong><a href="https://example.com">Acme Studio</a>');
    expect(renderHtml(r, { preparedBy: "X", url: "javascript:alert(1)" })).not.toContain("javascript:");
  });
});

describe("UAC-24 HTML escaping", () => {
  it("escapes HTML in names, paths, titles and snippets", () => {
    const evil = `<script>alert("x")</script><img src=x onerror=alert(1)>`;
    const base = scan(fixture({ "package.json": "{}", "a.ts": `const k = "${FAKE.aws}";` }));
    const r: ScanResult = {
      ...base,
      projectName: evil,
      findings: base.findings.map((f) => ({ ...f, file: evil, title: evil, snippet: evil, why: evil, fix: [evil] })),
    };
    const html = renderHtml(r);
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
    const md = renderMarkdown({ ...r, findings: r.findings.map((f) => ({ ...f, snippet: "a ``` b" })) });
    expect(md).not.toContain("a ``` b");
  });
});
