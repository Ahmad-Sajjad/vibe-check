import { createHash } from "node:crypto";
import type { Finding, Severity, SourceFile } from "./types.js";

/** Show the first 4 characters of a secret, hide the rest. */
export function mask(secret: string): string {
  if (secret.length <= 4) return "****";
  return secret.slice(0, 4) + "****";
}

/** 1-based line number of a character index in content. */
export function lineOf(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

const MAX_SNIPPET = 160;

/** Anything that looks like a credential. Used to mask snippets, whatever check made them. */
const SECRET_SHAPES: RegExp[] = [
  /\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{8,}/g,
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g,
  /\bAIza[0-9A-Za-z_-]{20,}/g,
  /\bxox[abposr]-[A-Za-z0-9-]{10,}/g,
  /\bsb_secret_[A-Za-z0-9_-]{8,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  // Key material after a PEM header, up to the end of the string or line
  /(?<=-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----)[^"'`]+/g,
];
/** Quoted values assigned to secret-looking names: password: "...", apiKey = '...' */
const SECRET_ASSIGNMENT =
  /([A-Za-z0-9_]{0,40}(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth)[A-Za-z0-9_]{0,40}["']?\s*[:=]\s*["'`])([^"'`]{6,})(?=["'`])/gi;
/**
 * Long random-looking tokens anywhere. Dots split tokens, so each part of a dotted token
 * (Discord-style bot tokens, for example) is checked on its own.
 */
const LONG_TOKEN = /[A-Za-z0-9_+/-]{20,}={0,2}/g;
/** Names, not values: ENV_VAR_NAMES, identifiers and paths made only of letters */
const ENV_NAME = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;
const WORDS_ONLY = /^[A-Za-z@]+(?:[_/-][A-Za-z@]+)*$/;
/** A value in quotes right after `||` or `??` (a fallback for an env var) */
const FALLBACK_LITERAL = /((?:\|\||\?\?)\s*["'`])([^"'`]{12,})(?=["'`])/g;

/** Mask every secret-looking value in a line of text. */
export function maskSecrets(text: string): string {
  let out = text;
  for (const re of SECRET_SHAPES) out = out.replace(re, (m) => mask(m));
  out = out.replace(SECRET_ASSIGNMENT, (_m, head: string, value: string) => head + (isPlaceholder(value) ? value : mask(value)));
  out = out.replace(FALLBACK_LITERAL, (_m, head: string, value: string) => head + (isPlaceholder(value) || /\s/.test(value) ? value : mask(value)));
  out = out.replace(LONG_TOKEN, (m) => {
    const core = m.replace(/=+$/, "");
    return m.includes("****") || ENV_NAME.test(core) || WORDS_ONLY.test(core) || entropy(core) < 3 ? m : mask(m);
  });
  return out;
}

/** Replace control characters (ANSI escapes, newlines, \r, bells...) so scanned content cannot drive the terminal or fake extra lines. Tabs stay. */
export function sanitize(text: string): string {
  return text.replace(/[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

/** The line at `line`, with `secrets` and anything else secret-looking masked, trimmed and shortened. */
export function snippetAt(file: SourceFile, line: number, secrets: string[] = []): string {
  let text = (file.lines[line - 1] ?? "").trim();
  for (const s of secrets) {
    if (s) text = text.split(s).join(mask(s));
  }
  text = maskSecrets(text);
  if (text.length > MAX_SNIPPET) text = text.slice(0, MAX_SNIPPET - 1) + "…";
  return text;
}

export function fingerprint(...parts: string[]): string {
  return createHash("sha1").update(parts.join("\u0000")).digest("hex").slice(0, 12);
}

export interface FindingInput {
  checkId: string;
  severity: Severity;
  file: string;
  line: number;
  title: string;
  why: string;
  fix: string[];
  snippet?: string;
  /** Something stable that identifies this finding inside the file (not the line number) */
  key: string;
}

export function makeFinding(f: FindingInput): Finding {
  const { key, ...rest } = f;
  return sanitizeFinding({ ...rest, fingerprint: fingerprint(f.checkId, f.file, key) });
}

/** Every text field of a finding, with control characters made visible and secrets in the snippet masked. */
/** Every string anywhere in a value (for report files loaded from disk). */
export function sanitizeDeep<T>(value: T): T {
  if (typeof value === "string") return sanitize(value) as T;
  if (Array.isArray(value)) return value.map(sanitizeDeep) as T;
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sanitizeDeep(v)])) as T;
  }
  return value;
}

export function sanitizeFinding(f: Finding): Finding {
  return {
    ...f,
    file: sanitize(f.file),
    title: sanitize(f.title),
    why: sanitize(f.why),
    fix: f.fix.map(sanitize),
    ...(f.snippet !== undefined ? { snippet: sanitize(maskSecrets(f.snippet)) } : {}),
  };
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER_WORDS = [
  "your",
  "xxx",
  "example",
  "placeholder",
  "changeme",
  "change_me",
  "change-me",
  "replace",
  "dummy",
  "sample",
  "redacted",
  "insert",
  "todo",
  "<",
  ">",
  "${",
  "...",
  "process.env",
  "import.meta.env",
];

/** True for values like `your-key-here`, `xxxx`, `<token>`, `${SECRET}` or empty. */
export function isPlaceholder(value: string): boolean {
  const v = value.trim().toLowerCase();
  if (v.length === 0) return true;
  if (PLACEHOLDER_WORDS.some((w) => v.includes(w))) return true;
  if (/^(.)\1+$/.test(v)) return true; // aaaa, ****, 0000
  return false;
}

/** Env files that hold real values (not templates). */
export function isRealEnvFile(path: string): boolean {
  const name = path.split("/").pop() ?? "";
  if (!/^\.env(\..+)?$/.test(name)) return false;
  return !isEnvTemplate(path);
}

export function isEnvTemplate(path: string): boolean {
  const name = path.split("/").pop() ?? "";
  return /^\.env\.(example|sample|template|dist|defaults)$/.test(name);
}

export function isCodeFile(path: string): boolean {
  return /\.(m|c)?(j|t)sx?$/.test(path);
}

/** Parse KEY=value lines from an env file. */
export function parseEnv(file: SourceFile): { name: string; value: string; line: number }[] {
  const out: { name: string; value: string; line: number }[] = [];
  file.lines.forEach((raw, i) => {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(raw);
    if (!m) return;
    let value = m[2].trim();
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, "");
    out.push({ name: m[1], value, line: i + 1 });
  });
  return out;
}
