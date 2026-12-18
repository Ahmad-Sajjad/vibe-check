import { afterAll, describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../src/scanner.js";
import { EXAMPLES, FAKE, cleanWork, cli, fixture } from "./helpers.js";

afterAll(cleanWork);

const ids = (path: string) => scan(path).findings.map((f) => `${f.checkId} ${f.file}`);

describe("sample apps", () => {
  it("finds the key and env issues in nextjs-supabase-broken", () => {
    const r = scan(join(EXAMPLES, "nextjs-supabase-broken"));
    const found = r.findings.map((f) => `${f.checkId} ${f.file}`);
    expect(found).toContain("SEC-ENV-COMMIT .env");
    expect(found).toContain("SEC-KEYS lib/stripe.ts");
    expect(found).toContain("SEC-KEYS lib/auth.ts");
    expect(found).toContain("SEC-ENV-PUBLIC .env");
    expect(found).toContain("SEC-ENV-PUBLIC app/api/ai/route.ts");
    expect(found).toContain("SEC-ENV-EXAMPLE lib/supabase.ts");
    expect(r.verdict).toBe("Not ready");
    expect(r.stack.next).toBe(true);
    expect(r.stack.supabase).toBe(true);
  });

  it("finds the key and env issues in vite-react-broken", () => {
    const r = scan(join(EXAMPLES, "vite-react-broken"));
    const found = r.findings.map((f) => `${f.checkId} ${f.file}`);
    expect(found).toContain("SEC-KEYS src/lib/ai.ts");
    expect(found).toContain("SEC-SERVICE-ROLE-CLIENT src/lib/supabase.ts");
    expect(found).toContain("SEC-ENV-PUBLIC .env");
    expect(found).toContain("SEC-ENV-EXAMPLE src/lib/payments.ts");
    // .env is gitignored in this app, so it must not be reported as committed
    expect(found).not.toContain("SEC-ENV-COMMIT .env");
    expect(r.stack.vite).toBe(true);
    expect(r.stack.next).toBe(false);
  });

  it("reports nothing critical or high for nextjs-supabase-fixed (UAC-2)", () => {
    const r = scan(join(EXAMPLES, "nextjs-supabase-fixed"));
    expect(r.counts.critical + r.counts.high).toBe(0);
    expect(cli(["scan", join(EXAMPLES, "nextjs-supabase-fixed")]).code).toBe(0);
  });
});

describe("UAC-3 exit codes", () => {
  it("exits 1 when critical or high findings exist", () => {
    expect(cli(["scan", join(EXAMPLES, "vite-react-broken")]).code).toBe(1);
  });
  it("exits 0 when only low findings exist", () => {
    const dir = fixture({
      "package.json": "{}",
      "src/a.ts": "export const u = process.env.SOME_URL;",
    });
    const r = cli(["scan", dir]);
    expect(r.stdout).toContain("NEEDS WORK");
    expect(r.code).toBe(0);
  });
});

describe("UAC-6 secrets are masked", () => {
  it("never prints a full secret in terminal output", () => {
    const dir = fixture({
      "package.json": "{}",
      "a.ts": `const k = "${FAKE.stripeLive}";\nconst o = "${FAKE.openai}";\nconst a = "${FAKE.anthropic}";\nconst w = "${FAKE.aws}";`,
      ".env": `OPENAI_API_KEY=${FAKE.openai}\nNEXT_PUBLIC_STRIPE_SECRET=${FAKE.stripeLive}`,
    });
    const r = cli(["scan", dir]);
    for (const secret of Object.values(FAKE)) {
      expect(r.stdout).not.toContain(secret);
      expect(r.stdout).toContain(secret.slice(0, 4) + "****");
    }
    const json = JSON.stringify(scan(dir));
    for (const secret of Object.values(FAKE)) expect(json).not.toContain(secret);
  });
});

describe("wrong input", () => {
  it("UAC-8 missing folder: clear error, exit 2, no stack trace", () => {
    const r = cli(["scan", "definitely/not/here"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Folder not found: definitely/not/here");
    expect(r.stderr).not.toMatch(/\n\s+at /);
  });

  it("UAC-9 file instead of folder: exit 2 and asks for a folder", () => {
    const dir = fixture({ "a.ts": "x" });
    const r = cli(["scan", join(dir, "a.ts")]);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/Not a folder/);
    expect(r.stderr).toMatch(/project folder/);
  });

  it("UAC-10 unknown command or flag: error + usage, exit 2", () => {
    const a = cli(["scna"]);
    expect(a.code).toBe(2);
    expect(a.stderr).toContain("Unknown command: scna");
    expect(a.stderr).toContain("Usage:");
    const b = cli(["scan", ".", "--wat"]);
    expect(b.code).toBe(2);
    expect(b.stderr).toContain("Unknown option: --wat");
  });

  it("help and version work", () => {
    expect(cli(["--help"]).stdout).toContain("Usage:");
    expect(cli([]).code).toBe(0);
    expect(cli(["--version"]).stdout).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

describe("empty input", () => {
  it("UAC-13 empty folder: friendly message, exit 0", () => {
    const dir = fixture({});
    const r = cli(["scan", dir]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("No supported project files found");
  });

  it("UAC-13 folder with only images and text: still treated as empty", () => {
    const dir = fixture({ "logo.png": Buffer.from([0x89, 0x50, 0, 0, 1]), "notes.txt": "hi" });
    expect(cli(["scan", dir]).stdout).toContain("No supported project files found");
  });

  it("UAC-14 clean project: No issues found, Ready, exit 0", () => {
    const dir = fixture({
      "package.json": '{"dependencies":{"react":"18.3.1"}}',
      ".gitignore": ".env*\n!.env.example\n",
      ".env.example": "API_URL=\n",
      "lib/a.ts": "export const u = process.env.API_URL;",
    });
    const r = cli(["scan", dir]);
    expect(r.stdout).toContain("No issues found");
    expect(r.stdout).toContain("READY");
    expect(r.code).toBe(0);
  });

  it("UAC-15 no path scans the current folder", () => {
    const r = cli(["scan"], join(EXAMPLES, "vite-react-broken"));
    expect(r.stdout).toContain("Vibe Check: vite-react-broken");
    expect(r.code).toBe(1);
  });
});

describe("edge cases", () => {
  it("UAC-16 skips node_modules, .git, .next, dist and build", () => {
    const leak = `const k = "${FAKE.stripeLive}";`;
    const dir = fixture({
      "package.json": "{}",
      "node_modules/x/index.js": leak,
      ".git/hooks/a.js": leak,
      ".next/server/a.js": leak,
      "dist/a.js": leak,
      "build/a.js": leak,
      "src/ok.ts": "export {}",
    });
    expect(scan(dir).findings).toEqual([]);
  });

  it("UAC-17 skips binary, large and minified files without errors", () => {
    const leak = `const k = "${FAKE.stripeLive}";`;
    const big = "// pad\n".repeat(160_000) + leak; // > 1 MB
    const minified = ("var a=1;".repeat(200) + leak + "\n").repeat(10);
    const dir = fixture({
      "package.json": "{}",
      "big.js": big,
      "lib/lib.min.js": leak,
      "public/bundle.js": minified,
      "bin.js": Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(leak)]),
    });
    const r = scan(dir);
    expect(r.findings).toEqual([]);
    expect(r.filesSkipped).toBe(4);
  });

  it("UAC-17 typical app with 500 files scans in under 10 seconds", () => {
    const files: Record<string, string> = { "package.json": '{"dependencies":{"next":"14"}}' };
    for (let i = 0; i < 500; i++) {
      files[`src/components/C${i}.tsx`] =
        `"use client";\nimport { useState } from "react";\nexport function C${i}() {\n  const [v] = useState(process.env.NEXT_PUBLIC_SITE_URL);\n  return <div>{v}</div>;\n}\n`.repeat(20);
    }
    const dir = fixture(files);
    const t = Date.now();
    scan(dir);
    expect(Date.now() - t).toBeLessThan(10_000);
  });

  it("UAC-18 placeholders in .env.example are not reported", () => {
    const dir = fixture({
      "package.json": "{}",
      ".env.example": [
        "OPENAI_API_KEY=your-key-here",
        "STRIPE_SECRET_KEY=sk_live_xxxxxxxxxxxxxxxxxxxxxxxx",
        "SUPABASE_SERVICE_ROLE_KEY=",
        "JWT_SECRET=<generate one>",
        'API_TOKEN="changeme"',
      ].join("\n"),
      "src/a.ts": 'const apiKey = "your_api_key_here_please_change";',
    });
    expect(scan(dir).findings.filter((f) => f.checkId === "SEC-KEYS")).toEqual([]);
  });

  it("UAC-18 a real key in .env.example IS reported", () => {
    const dir = fixture({ "package.json": "{}", ".env.example": `OPENAI_API_KEY=${FAKE.openai}` });
    expect(ids(dir)).toContain("SEC-KEYS .env.example");
  });

  it("UAC-21 paths are relative with forward slashes", () => {
    const dir = fixture({ "package.json": "{}", "deep/nested/dir/a.ts": `const k = "${FAKE.aws}";` });
    const f = scan(dir).findings[0];
    expect(f.file).toBe("deep/nested/dir/a.ts");
    expect(f.line).toBe(1);
  });

  it("CRLF files report correct line numbers", () => {
    const dir = fixture({ "package.json": "{}", "a.ts": `// one\r\n// two\r\nconst k = "${FAKE.aws}";\r\n` });
    expect(scan(dir).findings[0].line).toBe(3);
  });
});
