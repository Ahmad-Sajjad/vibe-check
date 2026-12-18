# Sample apps

Small fake apps used for tests and demos. They are not runnable products, just enough code for Vibe Check to scan.

**Every key, token and password in these folders is fake.** Each app has a saved `npm-audit.json` so the package check works offline. They are shaped like real keys (and contain `FAKE`) so the scanner can find them. Do not copy any of this code into a real app.

| Folder | Stack | What is wrong |
| --- | --- | --- |
| `nextjs-supabase-broken` | Next.js App Router + Supabase | Leaked Stripe and OpenAI keys, committed `.env`, `NEXT_PUBLIC_` secret, tables without RLS, `USING (true)` write policy, open API routes, client-only auth, `jwt.decode` without verify, vulnerable package |
| `vite-react-broken` | Vite + React + Supabase (Lovable/Bolt style) | `service_role` key in browser code, `VITE_` secret, hardcoded Anthropic key, `profiles` table without RLS, token logged to the console, env vars missing from `.env.example`, vulnerable `vite` |
| `nextjs-supabase-fixed` | Same as the first app, fixed | Nothing critical or high (used for the before/after compare demo) |
