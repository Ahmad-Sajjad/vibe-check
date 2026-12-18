import type { ScanResult } from "../types.js";
import { SEVERITIES } from "../types.js";

export function renderJson(r: ScanResult): string {
  return JSON.stringify(r, null, 2) + "\n";
}

/**
 * Check that a parsed object is a Vibe Check report (schema version 1).
 * Returns a list of problems; empty means valid. Documented in docs/report-schema.md.
 */
export function validateReport(x: unknown): string[] {
  const errs: string[] = [];
  const o = x as Record<string, unknown>;
  if (!o || typeof o !== "object" || Array.isArray(o)) return ["not a JSON object"];
  if (o.tool !== "vibe-check") errs.push('"tool" must be "vibe-check"');
  if (o.schemaVersion !== 1) errs.push('"schemaVersion" must be 1');
  for (const k of ["toolVersion", "projectName", "scannedAt", "verdict"]) {
    if (typeof o[k] !== "string") errs.push(`"${k}" must be a string`);
  }
  if (typeof o.verdict === "string" && !["Not ready", "Needs work", "Ready"].includes(o.verdict)) {
    errs.push('"verdict" must be "Not ready", "Needs work" or "Ready"');
  }
  for (const k of ["filesScanned", "filesSkipped", "ignoredCount"]) {
    if (typeof o[k] !== "number") errs.push(`"${k}" must be a number`);
  }
  if (typeof o.empty !== "boolean") errs.push('"empty" must be a boolean');
  const counts = o.counts as Record<string, unknown> | undefined;
  if (!counts || typeof counts !== "object") errs.push('"counts" must be an object');
  else for (const s of SEVERITIES) if (typeof counts[s] !== "number") errs.push(`"counts.${s}" must be a number`);
  if (!Array.isArray(o.checks)) errs.push('"checks" must be an array');
  else {
    o.checks.forEach((c: Record<string, unknown>, i: number) => {
      const at = `checks[${i}]`;
      if (!c || typeof c !== "object") return errs.push(`${at} must be an object`);
      if (typeof c.id !== "string" || typeof c.name !== "string") errs.push(`${at}.id and .name must be strings`);
      if (c.status !== "ran" && c.status !== "skipped") errs.push(`${at}.status must be "ran" or "skipped"`);
      if (c.reason !== undefined && typeof c.reason !== "string") errs.push(`${at}.reason must be a string`);
      if (c.notCovered !== undefined && !(Array.isArray(c.notCovered) && c.notCovered.every((d) => typeof d === "string"))) {
        errs.push(`${at}.notCovered must be a list of strings`);
      }
    });
  }
  if (!Array.isArray(o.findings)) errs.push('"findings" must be an array');
  else {
    o.findings.forEach((f: Record<string, unknown>, i: number) => {
      const at = `findings[${i}]`;
      if (!f || typeof f !== "object") return errs.push(`${at} must be an object`);
      for (const k of ["checkId", "file", "title", "why", "fingerprint"]) {
        if (typeof f[k] !== "string") errs.push(`${at}.${k} must be a string`);
      }
      if (!SEVERITIES.includes(f.severity as never)) errs.push(`${at}.severity must be critical, high, medium or low`);
      if (typeof f.line !== "number") errs.push(`${at}.line must be a number`);
      if (f.snippet !== undefined && typeof f.snippet !== "string") errs.push(`${at}.snippet must be a string`);
      if (!Array.isArray(f.fix) || !f.fix.every((s) => typeof s === "string")) errs.push(`${at}.fix must be a list of strings`);
    });
  }
  return errs;
}
