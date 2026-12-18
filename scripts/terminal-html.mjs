// Dev helper for the demo GIF: wraps captured CLI output (with ANSI colors) in a terminal-looking HTML page.
// Usage: node scripts/terminal-html.mjs "<command shown>" < output.txt > page.html
import { readFileSync } from "node:fs";

const cmd = process.argv[2] ?? "";
const input = readFileSync(0, "utf8");
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const STYLE = {
  1: "font-weight:700", 2: "opacity:.6", 31: "color:#ff6b6b", 32: "color:#3ddc84", 33: "color:#ffc857",
  36: "color:#5ec8f2", 41: "background:#c0392b", 97: "color:#fff",
};
let open = 0;
const body = esc(input).replace(/\x1b\[([0-9;]*)m/g, (_, codes) => {
  if (codes === "0" || codes === "") { const c = "</span>".repeat(open); open = 0; return c; }
  open++;
  return `<span style="${codes.split(";").map((c) => STYLE[c] ?? "").filter(Boolean).join(";")}">`;
}) + "</span>".repeat(open);

process.stdout.write(`<!DOCTYPE html><html><head><meta charset="utf-8"><style>
body{margin:0;background:#1b1e24;font:14px/1.45 Consolas,ui-monospace,monospace;color:#d8dce3}
.bar{background:#2a2e36;padding:8px 12px;display:flex;gap:6px}.bar i{width:12px;height:12px;border-radius:50%;display:inline-block}
pre{margin:0;padding:14px 18px;white-space:pre-wrap}.p{color:#3ddc84}
</style></head><body><div class="bar"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
<pre><span class="p">$</span> ${esc(cmd)}\n${body}</pre></body></html>`);
