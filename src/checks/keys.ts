import type { Check, Finding, Severity, SourceFile } from "../types.js";
import { entropy, isPlaceholder, isRealEnvFile, lineOf, makeFinding, mask, snippetAt } from "../util.js";

interface KeyPattern {
  name: string;
  re: RegExp;
  severity: Severity;
  /** Where to rotate or how to fix, provider specific */
  rotate: string;
}

const PATTERNS: KeyPattern[] = [
  {
    name: "Stripe live secret key",
    re: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g,
    severity: "critical",
    rotate: "Roll the key in the Stripe dashboard (Developers > API keys).",
  },
  {
    name: "Stripe test secret key",
    re: /\b(?:sk|rk)_test_[0-9A-Za-z]{16,}\b/g,
    severity: "medium",
    rotate: "Roll the test key in the Stripe dashboard.",
  },
  {
    name: "Anthropic API key",
    re: /\bsk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{20,}/g,
    severity: "critical",
    rotate: "Delete the key in the Anthropic Console and create a new one.",
  },
  {
    name: "OpenAI API key",
    re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g,
    severity: "critical",
    rotate: "Revoke the key on the OpenAI API keys page and create a new one.",
  },
  {
    name: "AWS access key ID",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    severity: "critical",
    rotate: "Deactivate the access key in AWS IAM and create a new one.",
  },
  {
    name: "GitHub token",
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g,
    severity: "critical",
    rotate: "Revoke the token in GitHub settings (Developer settings > Tokens).",
  },
  {
    name: "Google API key",
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    severity: "medium",
    rotate: "Restrict the key to your domains and APIs in Google Cloud, or regenerate it.",
  },
  {
    name: "Supabase secret key",
    re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
    severity: "critical",
    rotate: "Delete the secret key in Supabase (Project settings > API keys) and create a new one.",
  },
  {
    name: "Private key",
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
    severity: "critical",
    rotate: "Generate a new key pair and revoke the old one wherever it is trusted.",
  },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;

const GENERIC_RE =
  /\b([A-Za-z0-9_]{0,40}?(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key|access[_-]?key)[A-Za-z0-9_]{0,40})["']?\s*[:=]\s*["'`]([^"'`\s]{16,})["'`]/gi;

/** Decode the payload of a JWT, or undefined if it is not valid base64url JSON. */
export function jwtPayload(token: string): Record<string, unknown> | undefined {
  try {
    const part = token.split(".")[1];
    const json = Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    const obj = JSON.parse(json);
    return typeof obj === "object" && obj ? obj : undefined;
  } catch {
    return undefined;
  }
}

const MOCK_NAME = /mock|fake|dummy|sample|fixture|stub/i;
const MOCK_PATH = /(^|\/)(__mocks__|mocks?|fixtures?|stubs?)\/|\.(mock|mocks|fixture|fixtures|stub)\.[a-z]+$/i;
const DECLARATION = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)|^([A-Za-z_]\w*)\s*(?::[^=]*)?=/;
const OPEN = "[{(";
const CLOSE = "]})";

/** Blank out string contents so brackets inside strings are not counted. */
function blankStrings(text: string): string {
  return text.replace(/"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`/g, (m) => " ".repeat(m.length));
}

/**
 * True when a match sits in mock or sample data: a mock/fixture file, or inside the
 * brackets of a value whose declaration is named like MOCK_USERS or fakeBots.
 * Only used for the generic "secret-looking value" rule, never for real key formats.
 */
export function inMockData(file: SourceFile, index: number): boolean {
  if (MOCK_PATH.test(file.path)) return true;
  const line = lineOf(file.content, index);
  for (let i = line - 1; i >= 0 && i >= line - 200; i--) {
    const d = DECLARATION.exec(file.lines[i]);
    if (!d) continue;
    if (!MOCK_NAME.test(d[1] ?? d[2])) return false;
    // The value must open with a bracket on the declaration line, and the match must be inside it
    const lineStart = file.lines.slice(0, i).reduce((n, l) => n + l.length + 1, 0);
    const code = blankStrings(file.content.slice(lineStart, index));
    const eq = code.indexOf("=", d[0].length - 1);
    if (eq < 0) return false;
    const rest = code.slice(eq + 1);
    const first = rest.search(/\S/);
    if (first < 0 || !OPEN.includes(rest[first])) return false;
    let depth = 0;
    for (const ch of rest.slice(first)) {
      if (OPEN.includes(ch)) depth++;
      else if (CLOSE.includes(ch) && --depth === 0) return false;
    }
    return depth > 0;
  }
  return false;
}

const WHY =
  "Anyone who can read this code (a public repo, a leaked zip, or the browser bundle) can use this key to spend your money or read your data.";

function scanFile(file: SourceFile): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>(); // "line:secret" to avoid double reporting
  const occurrences = new Map<string, number>();

  const add = (index: number, secret: string, name: string, severity: Severity, rotate: string) => {
    const line = lineOf(file.content, index);
    const k = `${line}:${secret}`;
    if (seen.has(k)) return;
    seen.add(k);
    const id = `${name}:${mask(secret)}`;
    const occurrence = (occurrences.get(id) ?? 0) + 1;
    occurrences.set(id, occurrence);
    out.push(
      makeFinding({
        checkId: "SEC-KEYS",
        severity,
        file: file.path,
        line,
        title: `${name} hardcoded in source (${mask(secret)})`,
        why: WHY,
        fix: [
          rotate,
          "Move the value to an environment variable on the server (for example in .env, which must be gitignored, and in your host's env settings).",
          "Read it only in server code (API routes, server actions, edge functions), never in browser code.",
          "Remove the old value from git history (git filter-repo or BFG) if the repo was ever shared.",
        ],
        snippet: snippetAt(file, line, [secret]),
        // Never hash the raw secret: a report's fingerprint must not let anyone test a guessed value
        key: `${name}:${mask(secret)}:${occurrence}`,
      }),
    );
  };

  for (const p of PATTERNS) {
    for (const m of file.content.matchAll(p.re)) {
      if (isPlaceholder(m[0])) continue;
      add(m.index ?? 0, m[0], p.name, p.severity, p.rotate);
    }
  }

  for (const m of file.content.matchAll(JWT_RE)) {
    const payload = jwtPayload(m[0]);
    if (payload?.role === "service_role") {
      add(
        m.index ?? 0,
        m[0],
        "Supabase service_role key",
        "critical",
        "Rotate the JWT secret / service_role key in Supabase (Project settings > API).",
      );
    }
  }

  for (const m of file.content.matchAll(GENERIC_RE)) {
    const value = m[2];
    if (isPlaceholder(value)) continue;
    if (entropy(value) < 3.5) continue;
    // Already reported by a specific pattern on the same line
    const line = lineOf(file.content, m.index ?? 0);
    // Skip only if this exact value was already reported by a specific pattern
    if ([...seen].some((s) => s.startsWith(`${line}:`) && (s.includes(value) || value.includes(s.slice(s.indexOf(":") + 1))))) continue;
    const mock = inMockData(file, m.index ?? 0);
    add(
      (m.index ?? 0) + m[0].indexOf(value),
      value,
      mock ? `Possible secret in mock data ("${m[1]}")` : `Secret in "${m[1]}"`,
      mock ? "low" : "high",
      mock
        ? "Check that this value is made up. If it was ever a real key or token, rotate it and replace it with an obviously fake value (for example \"FAKE_TOKEN\")."
        : "Treat the value as leaked: rotate it with the service that issued it.",
    );
  }
  return out;
}

export const keysCheck: Check = {
  id: "SEC-KEYS",
  name: "Leaked keys in source",
  run(ctx) {
    // Real .env files are covered by SEC-ENV-COMMIT; scan everything else, including .env.example
    return ctx.files
      .filter((f) => !isRealEnvFile(f.path) && !f.path.endsWith("package-lock.json"))
      .flatMap(scanFile);
  },
};
