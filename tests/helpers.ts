import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { run, type IO } from "../src/cli.js";

/** Scratch fixtures live inside the repo (gitignored) so tests never write outside it. */
export const WORK = resolve(import.meta.dirname, ".work");
export const EXAMPLES = resolve(import.meta.dirname, "..", "examples");

let counter = 0;

/** Create a fixture project from a map of relative path -> content. */
export function fixture(files: Record<string, string | Buffer>): string {
  const dir = join(WORK, `p${process.pid}-${counter++}`);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return dir;
}

export function cleanWork() {
  rmSync(WORK, { recursive: true, force: true });
}

/** Tests never read the real private config unless they pass one. */
export function cli(argv: string[], cwd = process.cwd(), privateConfigPath = join(WORK, "no-private-config.json")) {
  const out: string[] = [];
  const err: string[] = [];
  const io: IO = { out: (s) => out.push(s), err: (s) => err.push(s), color: false, cwd, privateConfigPath };
  const code = run(argv, io);
  return { code, stdout: out.join("\n"), stderr: err.join("\n") };
}

/** Fake keys built at runtime so the test source itself does not look like a leak. */
export const FAKE = {
  stripeLive: ["sk", "live", "FAKEtestKey0000000000000000"].join("_"),
  openai: "sk-" + "proj-FAKEtestKey000000000000000000000000",
  anthropic: "sk-" + "ant-api03-FAKEtestKey00000000000000000000",
  aws: "AKIA" + "FAKETESTKEY00000",
};
