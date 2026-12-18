import { afterAll, describe, expect, it } from "vitest";
import { isPublicSecretName } from "../src/checks/env.js";
import { jwtPayload } from "../src/checks/keys.js";
import { makeIgnoreMatcher } from "../src/gitignore.js";
import { scan, verdictFor } from "../src/scanner.js";
import type { SourceFile } from "../src/types.js";
import { entropy, isPlaceholder, mask } from "../src/util.js";
import { FAKE, cleanWork, fixture } from "./helpers.js";

afterAll(cleanWork);

const src = (path: string, content: string): SourceFile => ({ path, content, lines: content.split("\n") });
const findings = (files: Record<string, string>) => scan(fixture({ "package.json": "{}", ...files })).findings;

describe("util", () => {
  it("masks secrets to 4 chars", () => {
    expect(mask("sk_live_abcdef")).toBe("sk_l****");
    expect(mask("abc")).toBe("****");
  });
  it("detects placeholders", () => {
    for (const v of ["", "your-key", "xxxxxxxx", "<token>", "${SECRET}", "changeme", "****"]) {
      expect(isPlaceholder(v)).toBe(true);
    }
    expect(isPlaceholder(FAKE.openai)).toBe(false);
  });
  it("entropy is higher for random strings", () => {
    expect(entropy("aaaaaaaaaaaaaaaa")).toBe(0);
    expect(entropy("Kx9vQ2mLp7RtZ4wN8bYc")).toBeGreaterThan(3.5);
  });
});

describe("SEC-KEYS", () => {
  it("finds each provider pattern", () => {
    const f = findings({
      "a.ts": [FAKE.stripeLive, FAKE.openai, FAKE.anthropic, FAKE.aws].map((k, i) => `const k${i} = "${k}";`).join("\n"),
    });
    const titles = f.map((x) => x.title).join("\n");
    expect(titles).toMatch(/Stripe live secret key/);
    expect(titles).toMatch(/OpenAI API key/);
    expect(titles).toMatch(/Anthropic API key/);
    expect(titles).toMatch(/AWS access key ID/);
    expect(f.every((x) => x.severity === "critical")).toBe(true);
  });

  it("does not report an Anthropic key as OpenAI too", () => {
    const f = findings({ "a.ts": `const k = "${FAKE.anthropic}";` });
    expect(f).toHaveLength(1);
  });

  it("reports a Supabase service_role JWT but not the anon key", () => {
    const b = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const h = b({ alg: "HS256", typ: "JWT" });
    const anon = `${h}.${b({ role: "anon", ref: "x" })}.FAKEsigFAKEsigFAKE`;
    const service = `${h}.${b({ role: "service_role", ref: "x" })}.FAKEsigFAKEsigFAKE`;
    expect(jwtPayload(service)?.role).toBe("service_role");
    const f = findings({ "a.ts": `const anon = "${anon}";\nconst admin = "${service}";` });
    expect(f).toHaveLength(1);
    expect(f[0].title).toMatch(/service_role/);
    expect(f[0].line).toBe(2);
  });

  it("finds a private key block", () => {
    const f = findings({ "key.ts": "const k = `-----BEGIN RSA PRIVATE KEY-----\nMIIE...`;" });
    expect(f[0]?.title).toMatch(/Private key/);
  });

  it("generic secret needs a secret-like name and a random value", () => {
    expect(findings({ "a.ts": 'const password = "Zq8!vN3$kLm2Pw9xT4";' })).toHaveLength(1);
    expect(findings({ "a.ts": 'const label = "Zq8!vN3$kLm2Pw9xT4";' })).toHaveLength(0);
    expect(findings({ "a.ts": 'const token = "aaaaaaaaaaaaaaaaaaaa";' })).toHaveLength(0);
  });
});

describe("SEC-ENV-COMMIT and .gitignore", () => {
  it("matches common gitignore patterns", () => {
    const m = (rules: string) => makeIgnoreMatcher([src(".gitignore", rules)]);
    expect(m(".env")(".env")).toBe(true);
    expect(m(".env*\n!.env.example")(".env.local")).toBe(true);
    expect(m(".env*\n!.env.example")(".env.example")).toBe(false);
    expect(m("*.env")("prod.env")).toBe(true);
    expect(m("/.env")("apps/web/.env")).toBe(false);
    expect(m(".env")("apps/web/.env")).toBe(true);
    expect(m("secrets/")("secrets/.env")).toBe(true);
    expect(m("node_modules")(".env")).toBe(false);
  });

  it("respects a nested .gitignore", () => {
    const m = makeIgnoreMatcher([src("apps/web/.gitignore", ".env")]);
    expect(m("apps/web/.env")).toBe(true);
    expect(m(".env")).toBe(false);
  });

  it("reports .env with real values when not ignored, skips placeholders and ignored files", () => {
    const real = `OPENAI_API_KEY=${FAKE.openai}`;
    expect(findings({ ".env": real }).map((f) => f.checkId)).toContain("SEC-ENV-COMMIT");
    expect(findings({ ".env": real, ".gitignore": ".env" }).map((f) => f.checkId)).not.toContain("SEC-ENV-COMMIT");
    expect(findings({ ".env": "OPENAI_API_KEY=\nSECRET=your-secret" })).toHaveLength(0);
  });
});

describe("SEC-ENV-PUBLIC", () => {
  it("flags secret names with public prefixes only", () => {
    for (const n of [
      "NEXT_PUBLIC_OPENAI_API_KEY",
      "VITE_SUPABASE_SERVICE_ROLE_KEY",
      "REACT_APP_STRIPE_SECRET_KEY",
      "EXPO_PUBLIC_DATABASE_URL",
      "NEXT_PUBLIC_JWT_SECRET",
    ]) {
      expect(isPublicSecretName(n), n).toBe(true);
    }
    for (const n of [
      "NEXT_PUBLIC_SUPABASE_ANON_KEY",
      "NEXT_PUBLIC_SUPABASE_URL",
      "VITE_STRIPE_PUBLISHABLE_KEY",
      "OPENAI_API_KEY",
      "NEXT_PUBLIC_SITE_URL",
    ]) {
      expect(isPublicSecretName(n), n).toBe(false);
    }
  });
});

describe("SEC-ENV-EXAMPLE", () => {
  it("one finding when there is no .env.example", () => {
    const f = findings({ "a.ts": "process.env.A_KEY; process.env['B_KEY']; process.env.NODE_ENV;" });
    expect(f).toHaveLength(1);
    expect(f[0].title).toMatch(/No \.env\.example.*2 env var/);
  });
  it("one finding per missing var otherwise", () => {
    const f = findings({ ".env.example": "A_KEY=", "a.ts": "process.env.A_KEY; import.meta.env.VITE_B;" });
    expect(f.map((x) => x.title)).toEqual(["VITE_B is used in code but missing from .env.example"]);
  });
});

describe("SEC-SERVICE-ROLE-CLIENT", () => {
  it("flags use client files in Next.js, not route handlers", () => {
    const f = scan(
      fixture({
        "package.json": '{"dependencies":{"next":"14"}}',
        "app/admin/page.tsx": '"use client";\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY;',
        "app/api/admin/route.ts": "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;",
        "lib/admin.ts": "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;",
      }),
    ).findings.filter((x) => x.checkId === "SEC-SERVICE-ROLE-CLIENT");
    expect(f.map((x) => x.file)).toEqual(["app/admin/page.tsx"]);
  });
  it("treats src/ as browser code in a Vite app, but not supabase/functions", () => {
    const f = scan(
      fixture({
        "package.json": '{"devDependencies":{"vite":"5"}}',
        "src/admin.ts": "const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
        "supabase/functions/admin/index.ts": "const k = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');",
      }),
    ).findings.filter((x) => x.checkId === "SEC-SERVICE-ROLE-CLIENT");
    expect(f.map((x) => x.file)).toEqual(["src/admin.ts"]);
  });
});

describe("verdict", () => {
  it("maps counts to verdicts", () => {
    expect(verdictFor({ critical: 1, high: 0, medium: 0, low: 0 })).toBe("Not ready");
    expect(verdictFor({ critical: 0, high: 0, medium: 0, low: 2 })).toBe("Needs work");
    expect(verdictFor({ critical: 0, high: 0, medium: 0, low: 0 })).toBe("Ready");
  });
  it("fingerprints do not depend on line numbers", () => {
    const a = findings({ "a.ts": `const k = "${FAKE.aws}";` })[0];
    const b = findings({ "a.ts": `\n\n// moved\nconst k = "${FAKE.aws}";` })[0];
    expect(a.fingerprint).toBe(b.fingerprint);
    expect(a.line).not.toBe(b.line);
  });
});
