# 60-second demo script

For a screen recording (terminal on the left or full screen, browser for the HTML report). Uses the sample apps, so no real keys are shown.

**Before recording:** `npm install && npm link`, terminal font 16 px or bigger, a dark terminal theme, `cd` into the repo. Delete old `report.html`, `before.json`, `after.json`.

| Time | On screen | Say |
| --- | --- | --- |
| 0:00–0:07 | Title card: "Is your AI-built app safe to launch?" | "You built your app with Lovable, Bolt or Cursor. It works. But is it safe to launch?" |
| 0:07–0:20 | Type `vibe-check scan examples/nextjs-supabase-broken --html report.html` and press Enter. Scroll slowly through the colored output. | "Vibe Check scans the code in about a second. This app is Not ready: 3 critical and 10 high issues. A live Stripe key in the code, a committed .env file, a table without Row Level Security, API routes anyone can call." |
| 0:20–0:35 | Open `report.html` in the browser. Show the verdict and the counts, then scroll to one finding and point at "Why it matters" and "How to fix". | "Every issue comes with why it matters and exact fix steps, in a report you can hand to a client or a developer. Secrets are masked, and your code never leaves your machine." |
| 0:35–0:50 | Type `vibe-check scan examples/nextjs-supabase-broken --json before.json`, then `vibe-check scan examples/nextjs-supabase-fixed --json after.json`, then `vibe-check compare before.json after.json`. | "After the fixes, scan again and compare. All 19 issues fixed, none new, and the verdict goes from Not ready to Ready." |
| 0:50–1:00 | End card: repo link. | "Vibe Check is free and open source. Link below." |

**Good still shots:** the terminal summary, the top of the HTML report, one finding card, the compare result.
