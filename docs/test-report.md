# Test report

Last run: 2026-12-17 (after the code review and security check). Automated: 164 tests, 163 passing, 1 skipped on Windows (a /dev/zero symlink test that only runs on Linux/macOS) (`npm test`), on Windows 11, Node 26.
Manual: fresh clone from GitHub following the README only, HTML report checked in a browser at 375 px and 800+ px.

| UAC | Result | How it was checked |
| --- | --- | --- |
| UAC-1 | PASS | All 12 planted issues in nextjs-supabase-broken found with file, line, severity, why and fix steps; verdict Not ready (tests + manual) |
| UAC-2 | PASS | nextjs-supabase-fixed: 0 findings, Ready, exit 0 |
| UAC-3 | PASS | Exit 1 with critical/high, 0 otherwise |
| UAC-4 | PASS | `--md --json --html` write all three; JSON passes `validateReport`; Markdown and HTML contain every finding (one card per finding) |
| UAC-5 | PASS | compare shows Fixed / New / Still open with counts; a finding whose line moved stays "Still open" |
| UAC-6 | PASS | Full secrets never appear in terminal, JSON, Markdown or HTML; masked form (`sk_l****`) does |
| UAC-7 | PASS | vite-react-broken: all 7 planted issue types found; SEC-OPEN-API skipped with "not a Next.js project"; no errors |
| UAC-8 | PASS | "Folder not found", exit 2, no stack trace (tests + fresh clone) |
| UAC-9 | PASS | "Not a folder ... project folder", exit 2 |
| UAC-10 | PASS | Unknown command/option: error + usage, exit 2 (tests + fresh clone) |
| UAC-11 | PASS | compare with missing file, non-JSON, non-report JSON (either side) or wrong number of files: clear error naming the file, exit 2 |
| UAC-12 | PASS | No lockfile, missing audit file, bad JSON, npm error and non-v2 format: SEC-DEPS skipped with a reason, other checks run. Real `npm audit` run checked on Windows |
| UAC-13 | PASS | Empty folder and folder with no code: friendly message, exit 0 |
| UAC-14 | PASS | Clean project: "No issues found", Ready, exit 0 |
| UAC-15 | PASS | `scan` with no path scans the current folder |
| UAC-16 | PASS | node_modules, .git, .next, dist, build skipped |
| UAC-17 | PASS | Binary, >1 MB and minified files skipped; 500-file app well under 10 s (repo self-scan: 0.6 s) |
| UAC-18 | PASS | Placeholders not reported; a real key in .env.example is |
| UAC-19 | PASS | Inline (same line, line above, by ID, wildcard), .vibecheckignore (path, ID, both) and private config; count shown |
| UAC-20 | PASS | Missing private config: no warning; broken private config: clear error, exit 2 |
| UAC-21 | PASS | Relative paths with forward slashes; CRLF line numbers correct |
| UAC-22 | PASS | Fresh `git clone` + `npm install` + README commands: scan, `--html`, compare and `npm test` all worked first try; mistakes gave clear errors. `npm link` was not run (it changes global npm config); the README gives `node dist/cli.js` as the alternative, which was used |
| UAC-23 | PASS | HTML has no scripts or external resources (CSP `default-src 'none'`), shows project, date, verdict, counts, findings and fix steps; no horizontal overflow at 375 px, clean at desktop width; print styles included |
| UAC-24 | PASS | `<script>`, quotes and tags in names, paths, titles, snippets and fixes are escaped; branding links must be https |

**Summary: 24 of 24 PASS, 0 FAIL.**

## Code review and security check (2026-12-17)
Independent review of all source, plus a secret scan of every file. Tests in tests/review.test.ts.

| Finding | Severity | Status |
| --- | --- | --- |
| npm audit ran inside the scanned repo: on Windows a planted `npm.cmd` would run, and the repo's `.npmrc` could redirect the audit | Critical | Fixed: audit runs on a copy of the two package files in a fresh temp folder, public registry forced, temp folder removed |
| Masking only covered the reported secret: a second key on the same line, `sb_secret_` keys, env-check snippets and one-line PEM keys could appear in full | Major | Fixed: every snippet goes through one masking step; new `sb_secret_` pattern; a generic secret next to a known key is reported too |
| Terminal escape codes from scanned files, SQL names or loaded reports reached the terminal | Major | Fixed: control characters shown as `\xNN` everywhere |
| compare listed findings as Fixed when the after scan skipped the check, was empty, or ignored more | Major | Fixed: "Not checked" group (counts toward exit 1) and warnings |
| Reports saved inside the project hid READY-HEADERS / READY-RATE-LIMIT on the next scan | Major | Fixed: READY checks read only code and config |
| RLS: `drop policy` / `alter policy` ignored; `to service_role` policies flagged | Major | Fixed |
| Next.js 16 `proxy.ts` not recognised as middleware | Major | Fixed |
| Markdown injection from project text; symlinked output path; unreadable file stops the scan; UTF-8 BOM; audit severity "constructor"; partial sub-project audit hidden; saved npm-audit.json not disclosed; raw secret in fingerprint; regex slowdowns (wildcard globs, long names, unclosed SQL comments) | Minor | Fixed |
| Per-match line counting is quadratic on huge files | Minor | Open (1 MB cap keeps it bounded) |
| A route fixed for only some handlers (e.g. POST fixed, DELETE not) shows as one fixed plus one new finding in compare | Minor | Open |
| Findings hidden by a new ignore rule still count as Fixed (compare prints a warning, exit code unaffected) | Minor | Open, by design: ignores are the user's decision |
| Masking is pattern-based: an unusual secret format (e.g. a lowercase hex value passed positionally) can appear in a snippet | Minor | Open: README says to keep reports of private code private |

Verification of the fixes: the planted-`npm.cmd` test fails on the old code and passes on the new one (with Windows' default command lookup). A live audit of a copied lockfile still finds a known lodash advisory for a plain project, an npm workspace and a project with a `file:` dependency. A second review of the fix diff found 5 major and 9 minor problems in the fixes themselves; all fixed:

| Second-review finding | Severity | Status |
| --- | --- | --- |
| Glob wildcard cap still allowed exponential matching | Major | Fixed: globs now use a non-regex matcher (linear per folder start) |
| compare called findings fixed for a sub-project whose audit failed, or for a check missing from the after report | Major | Fixed: such folders are recorded (`notCovered`) and their findings go to "Not checked"; after-scan notes are printed |
| A `/*` inside a `--` SQL comment blanked the rest of the migration | Major | Fixed: one-pass comment handling |
| The dependency check followed symlinked package.json / lockfile / npm-audit.json | Major | Fixed: only plain files up to 50 MB are read or copied |
| Masking missed lowercase hex keys, dotted tokens and env fallbacks | Major | Fixed |
| `alter policy ... rename to x` changed roles; unquoted policy names not lowercased; broken `checks`/`snippet` passed validation; temp-folder cleanup could replace the audit result; saved-report detection could hide a file from SEC-KEYS; GitHub autolinks in Markdown; unclosed message text in console calls; bidi control characters | Minor | Fixed (report files are no longer skipped at all) |
| Skipped vendored folders are not listed in the report's skipped list | Minor | Open |

## Real-project test (2026-12-17)
Scanned a real mixed-stack project and checked every finding by hand against the code. What changed because of it (tests in tests/realproject.test.ts):

| Problem | Fix |
| --- | --- |
| Library code in Python virtual environments and collected static files was reported | `venv`, `.venv`, `site-packages`, `__pycache__`, `staticfiles`, `vendor`, `bower_components` and any folder with `pyvenv.cfg` are skipped |
| A console message that only mentioned the word "password" was reported | Quoted text in console calls is ignored; template `${...}` parts still count; every console call is checked |
| Secret-looking values in mock data were reported as high | Now **low** "Possible secret in mock data", not hidden. Real key formats (Stripe, AWS...) stay critical. Seed files are not treated as mock |
| No dependency check when `package.json` was only in subfolders | Sub-projects up to two folders deep are audited; findings point at their own package.json |

Python code is not checked in v1.

## Known limits (by design, static scan)
- Auth detection is a heuristic: a route that checks auth in a helper with an unusual name can be reported. Use an ignore rule.
- RLS is read from SQL migrations only. Tables created in the Supabase dashboard are not seen unless migrations are pulled (`supabase db pull`).
- `compare` matches findings by check, file and content, so renaming a file shows its issues as fixed + new.
- Dependency findings are listed per vulnerable package (including indirect ones, with line 0), so a big framework can produce 40+ lines. Grouping them by the direct package to upgrade is planned.
- If some sub-projects fail to audit, the report names them in a note and compare lists their findings as "Not checked".
- Not tested on macOS or Linux yet (paths are normalized, and no platform-specific code runs except `npm audit`).
