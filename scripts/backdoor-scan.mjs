#!/usr/bin/env node
// Backdoor Sentinel command line: scan files and folders for backdoors in AI systems.
//
//   npm run backdoor-scan -- <file or folder> [...more]
//     --fail-on <severity>   exit with code 1 if any finding is this severe or worse (default: high)
//     --json                 print the full reports as JSON
//     --all                  also check files with unknown extensions (default: models, data, prompts, configs)
//     --text-col <name>      dataset text column (default: guessed)
//     --label-col <name>     dataset label column (default: guessed)
//     --verbose              show the agent's steps and low/info findings
//
// Nothing is loaded or executed: files are only read.
import { readFileSync, readdirSync, statSync, openSync, readSync, closeSync } from "node:fs";
import { join, relative, extname } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { agent } = require("../api/_lib/backdoor.js");
const { SEVERITIES } = require("../core/backdoor-agent.js");

const CHECKED = new Set([
  ".pkl", ".pickle", ".joblib", ".pt", ".pth", ".ckpt", ".bin", ".sav", ".npy", ".npz", ".gz", ".zip", ".keras", ".h5", ".hdf5",
  ".safetensors", ".gguf", ".onnx", ".csv", ".tsv", ".jsonl", ".ndjson", ".json", ".txt", ".md", ".prompt", ".jinja", ".j2",
  ".html", ".htm", ".yaml", ".yml",
]);
const SKIP_DIRS = new Set(["node_modules", ".git", ".venv", "venv", "__pycache__", ".vercel", ".pytest_cache"]);
const READ_LIMIT = 512 * 1024 * 1024;
const GGUF_HEAD = 64 * 1024 * 1024;

function parseArgs(argv) {
  const opts = { paths: [], failOn: "high", json: false, all: false, verbose: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--all") opts.all = true;
    else if (a === "--verbose" || a === "-v") opts.verbose = true;
    else if (a === "--fail-on") opts.failOn = argv[++i];
    else if (a === "--text-col") opts.textColumn = argv[++i];
    else if (a === "--label-col") opts.labelColumn = argv[++i];
    else if (a === "--help" || a === "-h") opts.help = true;
    else opts.paths.push(a);
  }
  if (!SEVERITIES.includes(opts.failOn) && opts.failOn !== "never") throw new Error(`--fail-on must be one of ${SEVERITIES.join(", ")} or never`);
  return opts;
}

function* walk(path, all) {
  const st = statSync(path);
  if (st.isFile()) {
    yield path;
    return;
  }
  for (const entry of readdirSync(path).sort()) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(path, entry);
    const s = statSync(full);
    if (s.isDirectory()) yield* walk(full, all);
    else if (all || CHECKED.has(extname(entry).toLowerCase())) yield full;
  }
}

function readTarget(file) {
  const size = statSync(file).size;
  const fd = openSync(file, "r");
  try {
    const head = Buffer.alloc(Math.min(size, 4));
    readSync(fd, head, 0, head.length, 0);
    const isGguf = head.toString("latin1") === "GGUF";
    const limit = isGguf ? GGUF_HEAD : READ_LIMIT;
    if (size > limit && !isGguf) return { skip: `larger than ${READ_LIMIT / 1048576} MB` };
    const bytes = Buffer.alloc(Math.min(size, limit));
    readSync(fd, bytes, 0, bytes.length, 0);
    return { bytes, truncated: size > bytes.length };
  } finally {
    closeSync(fd);
  }
}

const ICON = { critical: "✖", high: "▲", medium: "●", low: "·", info: "·" };
const VERDICT = { dangerous: "DANGEROUS", suspicious: "SUSPICIOUS", review: "REVIEW", clean: "clean" };

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.paths.length) {
    console.log("usage: npm run backdoor-scan -- <file or folder> [...] [--fail-on high] [--json] [--all] [--verbose]");
    process.exit(opts.help ? 0 : 2);
  }
  const reports = [];
  for (const p of opts.paths) {
    for (const file of walk(p, opts.all)) {
      const name = relative(process.cwd(), file) || file;
      const t = readTarget(file);
      if (t.skip) {
        reports.push({ target: name, verdict: "skipped", reason: t.skip, findings: [] });
        continue;
      }
      reports.push(await agent.run({ name, bytes: t.bytes, truncated: t.truncated }, { textColumn: opts.textColumn, labelColumn: opts.labelColumn }));
    }
  }

  const threshold = opts.failOn === "never" ? Infinity : SEVERITIES.indexOf(opts.failOn);
  const failing = reports.filter((r) => r.findings.some((f) => SEVERITIES.indexOf(f.severity) >= threshold));

  if (opts.json) {
    console.log(JSON.stringify({ failOn: opts.failOn, failed: failing.length > 0, reports }, null, 2));
  } else {
    const minShown = opts.verbose ? 0 : SEVERITIES.indexOf("medium");
    for (const r of reports) {
      if (r.verdict === "skipped") {
        console.log(`-  ${r.target}: skipped (${r.reason})`);
        continue;
      }
      console.log(`${r.verdict === "clean" ? "✓" : "!"}  ${r.target}  [${VERDICT[r.verdict]}${r.verdict === "clean" ? "" : `, risk ${r.risk}/100`}]`);
      if (opts.verbose) for (const s of r.steps) console.log(`     ${"  ".repeat(s.depth)}› ${s.tool}: ${s.outcome}`);
      for (const f of r.findings) {
        if (SEVERITIES.indexOf(f.severity) < minShown) continue;
        console.log(`   ${ICON[f.severity]} ${f.severity.toUpperCase()}: ${f.title}${f.location ? `  (${f.location})` : ""}`);
        for (const e of f.evidence.slice(0, 4)) console.log(`       ${e}`);
      }
    }
    const counts = reports.reduce((c, r) => ((c[r.verdict] = (c[r.verdict] || 0) + 1), c), {});
    console.log(`\nBackdoor Sentinel checked ${reports.length} file${reports.length === 1 ? "" : "s"}: ` +
      Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ") + ".");
    if (failing.length) console.log(`${failing.length} file${failing.length === 1 ? " has" : "s have"} findings at "${opts.failOn}" or worse.`);
  }
  process.exit(failing.length ? 1 : 0);
}

main().catch((err) => {
  console.error(err.message);
  process.exit(2);
});
