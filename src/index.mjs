import fs from "node:fs";
import { formatSummaryMarkdown, scanDirectory } from "./scanner.mjs";

function getInput(name, fallback = "") {
  const hyphenKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const underscoreKey = `INPUT_${name.replace(/[\s-]+/g, "_").toUpperCase()}`;
  const v = process.env[hyphenKey] ?? process.env[underscoreKey];
  return v !== undefined && v !== "" ? v.trim() : fallback;
}

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    fs.appendFileSync(outFile, `${name}=${value}\n`, "utf8");
  }
}

function writeAnnotation(finding) {
  const level = finding.severity === "high" ? "error" : "warning";
  const loc = finding.file ? ` file=${finding.file},line=${finding.line}` : "";
  const msg = `[${finding.code}] ${finding.title} — ${finding.detail}`;
  console.log(`::${level}${loc}::${msg}`);
}

const targetPath = getInput("path", ".");
const failOnHigh = getInput("fail-on-high", "false").toLowerCase() === "true";
const minScore = Number.parseInt(getInput("min-score", "0"), 10) || 0;
const excludePaths = getInput("exclude-paths", "node_modules,.git,.venv,venv,dist,build,__pycache__,.next")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const result = scanDirectory(targetPath, { excludePaths });
const passed = !(failOnHigh && result.highCount > 0) && result.score >= minScore;

for (const finding of result.findings) {
  writeAnnotation(finding);
}

const summaryMd = formatSummaryMarkdown(result, passed);
console.log(summaryMd);

if (process.env.GITHUB_STEP_SUMMARY) {
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summaryMd, "utf8");
}

setOutput("score", String(result.score));
setOutput("findings-count", String(result.findings.length));
setOutput("high-count", String(result.highCount));
setOutput("passed", passed ? "true" : "false");

if (!passed) {
  console.error(
    `Veridence check failed (score=${result.score}, min-score=${minScore}, high=${result.highCount}, fail-on-high=${failOnHigh}).`
  );
  process.exit(1);
}
