// False positives found while scanning a real project, one test each. All values are made up.
import { afterAll, describe, expect, it } from "vitest";
import { consoleArgsCode, findConsoleSecret } from "../src/checks/ready.js";
import { auditFindings, makeDepsCheck, subProjects } from "../src/checks/deps.js";
import { scan } from "../src/scanner.js";
import { cleanWork, fixture } from "./helpers.js";

afterAll(cleanWork);

/** High-entropy value that is not a known key format, built at runtime. */
const SECRET = ["Q7vX2pLk", "9RtB4mZw", "8NcYa3Hd"].join("");
const ids = (dir: string) => scan(dir, { noAudit: true }).findings.map((f) => `${f.checkId} ${f.file}`);

describe("FP-1 vendored and generated folders are not scanned", () => {
  it("skips venv, .venv, site-packages, staticfiles, vendor and __pycache__", () => {
    const leak = `export const config = { api_key: "${SECRET}" };\n`;
    const dir = fixture({
      "package.json": "{}",
      "venv/Lib/site-packages/lib/tests/data/config.json": `{ "SAML_PRIVATE_KEY": "${SECRET}" }`,
      ".venv/lib/x.js": leak,
      "staticfiles/admin/js/a.js": 'console.log("usable password form: " + error);\n' + leak,
      "vendor/pkg/a.js": leak,
      "__pycache__/a.json": `{ "token": "${SECRET}" }`,
      "src/app.ts": "export const x = 1;\n",
    });
    expect(ids(dir)).toEqual([]);
  });

  it("skips a Python virtual environment with any folder name (pyvenv.cfg)", () => {
    const dir = fixture({
      "package.json": "{}",
      "pyenv311/pyvenv.cfg": "home = C:\\Python311\n",
      "pyenv311/Lib/x.json": `{ "secret_token": "${SECRET}" }`,
    });
    expect(ids(dir)).toEqual([]);
  });

  it("still scans an ordinary folder that contains code", () => {
    const dir = fixture({
      "package.json": "{}",
      "server/config.ts": `export const config = { api_key: "${SECRET}" };\n`,
    });
    expect(ids(dir)).toEqual(["SEC-KEYS server/config.ts"]);
  });
});

describe("FP-2 secret-looking values in mock data are low, not high", () => {
  const sev = (dir: string) => scan(dir, { noAudit: true }).findings.map((f) => `${f.severity} ${f.file}:${f.line}`);

  it("downgrades generic secrets inside a MOCK_ / fake declaration to low", () => {
    const dir = fixture({
      "package.json": "{}",
      "app/services/users.ts": [
        "export interface User { id: string; token: string }",
        "const MOCK_USERS: User[] = [",
        `  { id: '1', token: '${SECRET}' },`,
        "]",
        "export const fakeUsers: Record<string, { password: string }> = {",
        "  a: {",
        `    password: '${SECRET}x',`,
        "  },",
        "}",
      ].join("\n"),
    });
    expect(sev(dir)).toEqual(["low app/services/users.ts:3", "low app/services/users.ts:7"]);
    const f = scan(dir, { noAudit: true }).findings[0];
    expect(f.title).toBe('Possible secret in mock data ("token") hardcoded in source (Q7vX****)');
    expect(f.fix[0]).toMatch(/made up/);
  });

  it("downgrades generic secrets in mock and fixture files", () => {
    const dir = fixture({
      "package.json": "{}",
      "src/__mocks__/api.ts": `export const config = { api_key: "${SECRET}" };\n`,
      "src/data/users.fixture.ts": `export const u = { token: "${SECRET}" };\n`,
    });
    expect(sev(dir)).toEqual(["low src/__mocks__/api.ts:1", "low src/data/users.fixture.ts:1"]);
  });

  it("stays high in normal code", () => {
    const dir = fixture({
      "package.json": "{}",
      "app/services/users.ts": `const USERS = [\n  { id: '1', token: '${SECRET}' },\n]\n`,
    });
    expect(sev(dir)).toEqual(["high app/services/users.ts:2"]);
  });

  it("stays high after a mock-named value that is not a bracket (const sampleRate = 0.1)", () => {
    const dir = fixture({
      "package.json": "{}",
      "src/init.ts": `const sampleRate = 0.1;\nclient.init({ apiKey: "${SECRET}", sampleRate });\n`,
    });
    expect(sev(dir)).toEqual(["high src/init.ts:2"]);
  });

  it("stays high after a mock array has closed", () => {
    const dir = fixture({
      "package.json": "{}",
      "src/config.ts": `const MOCK_USERS = [\n  { name: "a [b]" },\n];\nexport default { token: "${SECRET}" };\n`,
    });
    expect(sev(dir)).toEqual(["high src/config.ts:4"]);
  });

  it("stays high in seed files (they often hold real admin passwords)", () => {
    const dir = fixture({
      "package.json": "{}",
      "prisma/seed/admin.ts": `export const admin = { password: "${SECRET}" };\n`,
    });
    expect(sev(dir)).toEqual(["high prisma/seed/admin.ts:1"]);
  });

  it("stays critical for a real key format even inside mock data", () => {
    const live = ["sk", "live", "FAKEtestKey0000000000000000"].join("_");
    const dir = fixture({
      "package.json": "{}",
      "src/mocks.ts": `const MOCK_STRIPE = { key: "${live}" };\n`,
    });
    expect(sev(dir)).toEqual(["critical src/mocks.ts:1"]);
  });
});

describe("FP-3 console messages that only mention a secret word", () => {
  it("ignores secret words inside quoted text", () => {
    expect(findConsoleSecret('console.log("Defaulting to javascript for usable password form: " + error);')).toBeUndefined();
    expect(findConsoleSecret("console.warn('Invalid token, please log in again')")).toBeUndefined();
    expect(findConsoleSecret("console.log(`Session expired for ${user.id}`)")).toBeUndefined();
  });

  it("still reports a logged secret value", () => {
    expect(findConsoleSecret('console.log("session token", data.session?.access_token);')?.word).toBe("access_token");
    expect(findConsoleSecret("console.log(`token: ${token}`)")?.word).toBe("token");
    expect(findConsoleSecret("console.error(password)")?.word).toBe("password");
  });

  it("checks every console call in a file, not only the first", () => {
    const src = 'console.log("password reset sent");\nconsole.log(apiKey);\n';
    const hit = findConsoleSecret(src);
    expect(hit?.word).toBe("apiKey");
  });

  it("keeps template parts and drops plain text", () => {
    expect(consoleArgsCode('"a password", x, `t ${secret} u`')).toBe('"", x, ${secret}');
  });
});

describe("MISS-1 vulnerable packages in sub-projects (frontend/, apps/web/)", () => {
  it("finds package.json folders up to two levels deep", () => {
    const paths = ["frontend/package.json", "apps/web/package.json", "a/b/c/package.json", "package.json"];
    const files = paths.map((path) => ({ path, content: "{}", lines: ["{}"], size: 2 }));
    expect(subProjects({ files } as never)).toEqual(["apps/web", "frontend"]);
  });

  it("points findings at the sub-project's package.json", () => {
    const pkg = '{\n  "dependencies": {\n    "axios": "^1.6.0"\n  }\n}';
    const ctx = {
      root: ".",
      files: [{ path: "frontend/package.json", content: pkg, lines: pkg.split("\n"), size: pkg.length }],
      stack: { next: false, vite: true, react: false, supabase: false },
      skipped: [],
    };
    const f = auditFindings(
      [{ name: "axios", severity: "high", via: [{ title: "SSRF in axios", url: "https://example.com/a" }], fixAvailable: true }] as never,
      ctx as never,
      "frontend",
    );
    expect(f[0].file).toBe("frontend/package.json");
    expect(f[0].line).toBe(3);
    expect(f[0].title).toBe("axios ^1.6.0: SSRF in axios");
  });

  it("skips with a clear reason when sub-projects have no lockfile, or audit is off", () => {
    const dir = fixture({ "manage.py": "", "frontend/package.json": "{}" });
    const deps = (noRun: boolean) => scan(dir, { noAudit: noRun }).checks.find((c) => c.id === "SEC-DEPS");
    expect(deps(true)?.reason).toBe("npm audit turned off (--no-audit)");
    expect(deps(false)?.reason).toBe("frontend: no package-lock.json");
    const none = fixture({ "manage.py": "", "src/a.ts": "export {};" });
    expect(scan(none, { noAudit: false }).checks.find((c) => c.id === "SEC-DEPS")?.reason).toBe(
      "no package.json in the project root or its subfolders",
    );
    expect(makeDepsCheck).toBeTypeOf("function");
  });
});
