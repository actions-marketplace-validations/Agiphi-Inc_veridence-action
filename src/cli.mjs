#!/usr/bin/env node
/**
 * Veridence Air-Gap Offline CLI
 *
 * Runs 100% locally with zero network calls (compatible with `docker run --network=none`).
 *
 * Usage:
 *   node src/cli.mjs /path/to/repo --offline --format markdown
 *   node src/cli.mjs /path/to/repo --offline --format json --out manifest.json
 *   node src/cli.mjs /path/to/repo --offline --cve-db /path/to/advisories.json --fail-on-high
 */
import fs from "node:fs";
import { formatSummaryMarkdown, scanDirectory } from "./scanner.mjs";

function parseArgs(argv) {
  const opts = {
    target: ".",
    format: "markdown",
    out: "",
    cveDbPath: "",
    failOnHigh: false,
    minScore: 0,
    offline: true,
  };
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--offline") opts.offline = true;
    else if (a === "--fail-on-high") opts.failOnHigh = true;
    else if (a === "--format" && argv[i + 1]) opts.format = argv[++i];
    else if (a === "--out" && argv[i + 1]) opts.out = argv[++i];
    else if (a === "--cve-db" && argv[i + 1]) opts.cveDbPath = argv[++i];
    else if (a === "--min-score" && argv[i + 1]) opts.minScore = Number.parseInt(argv[++i], 10) || 0;
    else if (a === "--help" || a === "-h") {
      console.log("Usage: veridence-airgap [repo_path] [--offline] [--format markdown|json] [--out file] [--cve-db file] [--fail-on-high] [--min-score N]");
      process.exit(0);
    } else if (!a.startsWith("-")) {
      positional.push(a);
    }
  }
  if (positional.length > 0) opts.target = positional[0];
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const result = scanDirectory(opts.target, { cveDbPath: opts.cveDbPath, offline: opts.offline });
const passed = !(opts.failOnHigh && result.highCount > 0) && result.score >= opts.minScore;
const output = opts.format === "json" ? JSON.stringify({ passed, ...result }, null, 2) + "\n" : formatSummaryMarkdown(result, passed);

if (opts.out) {
  fs.writeFileSync(opts.out, output, "utf8");
} else {
  process.stdout.write(output);
}

if (!passed) {
  process.exit(1);
}
