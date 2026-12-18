# Vibe Check

**Is your AI-built app safe to launch?** Vibe Check is a CLI that scans apps built with Lovable, Bolt, Cursor or Claude (Next.js, React, Vite, Supabase) for the security holes AI tools leave behind: leaked keys, missing Row Level Security, open API routes, weak auth, bad env handling and vulnerable packages. You get a clear report with severity and fix steps, and a before/after compare to prove the fixes.

![Vibe Check demo: scan, HTML report, compare](docs/media/demo.gif)

- No API keys, no AI calls, no account. Your code never leaves your machine. The only network call is `npm audit`, which sends your package names and versions to the public npm registry (turn it off with `--no-audit`).
- One command, plain-language results: what is wrong, why it matters, how to fix it.
- Client-ready HTML report (one self-contained file), plus Markdown and JSON.
- Exit code 1 when critical or high issues are found, so it can block a CI build.

## Quick start

Needs Node.js 20 or newer.

Vibe Check is not on npm. Run it from this GitHub repo:

```bash
git clone https://github.com/Ahmad-Sajjad/vibe-check.git
cd vibe-check
npm install                 # installs and builds
node dist/cli.js scan examples/nextjs-supabase-broken --html report.html
```

Then open `report.html` in your browser.

Scan your own app:

```bash
node dist/cli.js scan /path/to/your-app --html report.html
```

Run `npm link` once if you want the short `vibe-check` command used below. Without it, use `node dist/cli.js` in its place.

**Without cloning** (needs git), from inside your project folder:

```bash
npx github:Ahmad-Sajjad/vibe-check scan . --html report.html
```

This builds the tool from source, so it can take a few minutes with little output. Clone the repo if you plan to scan more than once.

## Commands

| Command | What it does |
| --- | --- |
| `vibe-check scan [folder]` | Scans a project (default: current folder) and prints the report |
| `--html report.html` | Also saves a self-contained HTML report (for clients, demos, printing to PDF) |
| `--md report.md` / `--json report.json` | Also saves Markdown or JSON (JSON is needed for compare) |
| `--audit-file npm-audit.json` | Use a saved `npm audit --json` result instead of running npm |
| `--no-audit` / `--no-color` | Skip npm audit / plain output |
| `vibe-check compare before.json after.json` | Shows what was fixed, what is new and what is still open. Issues from a check the after scan skipped are listed as "Not checked", not "Fixed" |

Exit codes: `0` no critical or high issues, `1` critical or high issues found (compare: still open, new or not checked), `2` usage or input error.

### Before/after

```bash
vibe-check scan ./my-app --json before.json
# ...fix things...
vibe-check scan ./my-app --json after.json
vibe-check compare before.json after.json
```

## What it checks

| Check | Finds |
| --- | --- |
| SEC-KEYS | Hardcoded Stripe, OpenAI, Anthropic, AWS, GitHub and Google keys, private keys, Supabase `service_role` JWTs and other high-entropy secrets (secret-looking values in mock data are reported as low: check they are made up) |
| SEC-ENV-COMMIT | A `.env` with real values that is not in `.gitignore` |
| SEC-ENV-PUBLIC | Secrets behind `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` or `EXPO_PUBLIC_`, which ship to the browser |
| SEC-ENV-EXAMPLE | Env vars used in code but missing from `.env.example` |
| SEC-SERVICE-ROLE-CLIENT | The Supabase `service_role` key used in browser code |
| SEC-RLS | Supabase tables without Row Level Security, RLS with no policies, and `using (true)` policies (reads your SQL migrations) |
| SEC-OPEN-API | Next.js API routes and server actions that change data (or use the admin client) without checking the user |
| SEC-WEAK-AUTH | `jwt.decode` without verify, pages protected only in the browser, `getSession()` trusted in server code |
| SEC-DEPS | Vulnerable packages from `npm audit` (or a saved `npm-audit.json`). With no `package.json` in the root, it audits sub-projects up to two folders deep (for example `frontend/` in a Django app) |
| READY-* | Tokens logged to the console, missing error pages, robots.txt, security headers and rate limiting |

Checks that don't apply are skipped with a reason (for example API route checks on a Vite app). Known key formats and secret-looking values are masked in every output (`sk_l****`). Masking is pattern-based, so treat reports of private code as private.

Not scanned: `node_modules`, build output (`dist`, `.next`, `.nuxt`, `.output`), Python virtual environments (`venv`, `.venv`, any folder with `pyvenv.cfg`), `site-packages`, Django `staticfiles`, `vendor` and `bower_components`. That code is generated or comes from libraries, not from the app's authors.

**Limits:** this is a static scan. It does not run your app or probe a live URL. Auth detection is a heuristic, and RLS is read from SQL migrations only (run `supabase db pull` first if you made tables in the dashboard). Only JavaScript/TypeScript, SQL, env and config files are read: a Python, PHP or other backend in the same repo is not checked. A clean report is not a full security audit.

## The HTML report

![HTML report](docs/media/html-report.png)

One file with inline styles and no scripts or external requests. It works offline, on mobile, and prints cleanly to PDF.

## Safe to run on code you don't trust

Vibe Check only reads files. It never runs the project's code or scripts.

- `npm audit` runs on a copy of `package.json` and `package-lock.json` in a fresh temp folder, against the public npm registry. The project's own `.npmrc` and any `npm` program inside the project are never used.
- Control characters in scanned files (terminal escape codes) are shown as text, so a file cannot change your terminal.
- Secret-looking values are masked in every snippet, title and report (pattern-based, so keep reports of private code private). Markdown and HTML reports escape everything that comes from the project.
- Reports are never written through a symbolic link.

## Ignoring a finding

- Inline: put `// vibe-check-ignore SEC-KEYS` (or `-- vibe-check-ignore SEC-RLS` in SQL) on the line or the line above. Without an ID it ignores every check on that line.
- File: add a `.vibecheckignore` to the project. One rule per line: a path (`legacy/`), a check ID (`READY-*`), or both (`scripts/** SEC-KEYS`).
- The report says how many findings were ignored.

## Sample apps

[`examples/`](examples/) has three small fake apps (all keys are fake):

| Folder | What it shows |
| --- | --- |
| `nextjs-supabase-broken` | Next.js + Supabase with leaked keys, committed `.env`, missing RLS, open API routes, weak auth and vulnerable packages |
| `vite-react-broken` | Lovable/Bolt-style Vite + React + Supabase with the `service_role` key in the browser, a hardcoded Anthropic key and more |
| `nextjs-supabase-fixed` | The first app with everything fixed (scans clean) |

## Development

```bash
npm test          # 100+ tests
npm run build     # compile TypeScript to dist/
```

- Report format: [docs/report-schema.md](docs/report-schema.md)
- Test results and known limits: [docs/test-report.md](docs/test-report.md)
- Private config (optional, gitignored): `config/private/vibecheck.json`, for example `{ "ignore": ["READY-ROBOTS"], "report": { "preparedBy": "Your Studio", "url": "https://example.com" } }`. The tool works without it.

## License

MIT. See [LICENSE](LICENSE).
