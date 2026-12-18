export type Severity = "critical" | "high" | "medium" | "low";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export type Verdict = "Not ready" | "Needs work" | "Ready";

export interface Finding {
  /** Check ID, e.g. SEC-KEYS */
  checkId: string;
  severity: Severity;
  /** Path relative to the project root, forward slashes */
  file: string;
  /** 1-based line number, 0 when the finding is about a whole file */
  line: number;
  /** One-line problem statement */
  title: string;
  /** Why it matters, in plain language */
  why: string;
  /** Concrete fix steps */
  fix: string[];
  /** The offending line with any secret masked, trimmed and shortened */
  snippet?: string;
  /** Stable ID used by compare; does not depend on the line number */
  fingerprint: string;
}

export interface SourceFile {
  /** Relative path, forward slashes */
  path: string;
  content: string;
  /** Lines of content, split once and reused by checks */
  lines: string[];
}

export interface Stack {
  next: boolean;
  vite: boolean;
  react: boolean;
  supabase: boolean;
}

export interface ProjectContext {
  root: string;
  files: SourceFile[];
  stack: Stack;
  /** Files skipped by the walker, with the reason */
  skipped: { path: string; reason: string }[];
}

export interface CheckOutcome {
  findings: Finding[];
  /** Set when the check could not run, e.g. npm audit unavailable */
  skippedReason?: string;
  /** Set when the check ran but the reader should know something (partial result, saved audit file) */
  note?: string;
  /** Folders the check could not cover this time; compare must not call their findings fixed */
  notCovered?: string[];
}

export interface Check {
  id: string;
  name: string;
  /** Return a reason string to skip this check for the project, or undefined to run it */
  skipFor?(ctx: ProjectContext): string | undefined;
  run(ctx: ProjectContext): CheckOutcome | Finding[];
}

export interface CheckStatus {
  id: string;
  name: string;
  status: "ran" | "skipped";
  reason?: string;
  /** Folders this check could not cover (e.g. a sub-project whose npm audit failed) */
  notCovered?: string[];
}

export interface ScanResult {
  schemaVersion: 1;
  tool: "vibe-check";
  toolVersion: string;
  projectName: string;
  scannedAt: string;
  filesScanned: number;
  filesSkipped: number;
  stack: Stack;
  checks: CheckStatus[];
  findings: Finding[];
  ignoredCount: number;
  counts: Record<Severity, number>;
  verdict: Verdict;
  /** True when no supported project files were found */
  empty: boolean;
}
