# JSON report format (schema version 1)

`vibe-check scan <folder> --json report.json` writes this object. `vibe-check compare` only accepts files that match it (`validateReport` in `src/report/json.ts`).

| Field | Type | Notes |
| --- | --- | --- |
| `schemaVersion` | `1` | Bumped on breaking changes |
| `tool` | `"vibe-check"` | |
| `toolVersion` | string | e.g. `0.1.0` |
| `projectName` | string | Name of the scanned folder |
| `scannedAt` | string | ISO 8601 time |
| `filesScanned`, `filesSkipped` | number | Skipped = binary, larger than 1 MB or minified |
| `stack` | object | `{ next, vite, react, supabase }` booleans |
| `checks` | array | `{ id, name, status: "ran" \| "skipped", reason? }`. `reason` says why a check was skipped, or adds a note to one that ran (partial audit, saved audit file). `notCovered?: string[]` lists folders the check could not cover; compare never calls their findings fixed |
| `findings` | array | See below, sorted by severity, file, line |
| `ignoredCount` | number | Findings removed by ignore rules |
| `counts` | object | `{ critical, high, medium, low }` numbers |
| `verdict` | string | `"Not ready"` (any critical/high), `"Needs work"` (only medium/low), `"Ready"` (none) |
| `empty` | boolean | True when no supported files were found |

## Finding

| Field | Type | Notes |
| --- | --- | --- |
| `checkId` | string | e.g. `SEC-KEYS`, `READY-ROBOTS` |
| `severity` | `"critical" \| "high" \| "medium" \| "low"` | |
| `file` | string | Relative to the project root, forward slashes |
| `line` | number | 1-based; `0` when the finding is about a whole file or a missing file |
| `title` | string | One line; secrets masked |
| `why` | string | Why it matters |
| `fix` | string[] | Steps; `` `code` `` spans mark commands and code |
| `snippet` | string? | The offending line, trimmed, secrets masked |
| `fingerprint` | string | Stable ID used by compare; does not change when the line moves. Never derived from a raw secret. Reports made before 2026-12-17 (pre-review) have different SEC-KEYS fingerprints, so compare them only with reports from the same version |
