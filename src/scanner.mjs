import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { BUNDLED_CVE_ADVISORIES, extractDependenciesFromManifest, isVersionBelow } from "./cve_db.mjs";

export const ENGINE_VERSION = "1.1.0";
export const HOURLY_RATE_USD = 175;

// Published deterministic remediation hour ranges (veridence.agiphi.com/methodology)
export const RULE_HOURS = {
  STRIPE_SECRET_IN_CODE: [4, 8],
  PRIVATE_KEY_COMMITTED: [4, 8],
  AWS_ACCESS_KEY_COMMITTED: [4, 8],
  STRIPE_UNVERIFIED_WEBHOOK: [2, 6],
  STRIPE_MISSING_IDEMPOTENCY: [4, 12],
  STRIPE_LEGACY_API_VERSION: [4, 10],
  COPYLEFT_LICENSE_SIGNAL: [8, 24],
  DEPENDENCY_CVE_HIGH: [4, 12],
  DEPENDENCY_CVE_MEDIUM: [2, 6],
  LLM_UNLOGGED_PII_EGRESS: [6, 16],
};

const CODE_EXTS = new Set([
  ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
  ".go", ".rb", ".java", ".cs", ".php", ".env.example",
]);
const MANIFEST_NAMES = new Set([
  "license", "license.md", "license.txt", "copying",
  "package.json", "package-lock.json", "requirements.txt", "pyproject.toml", "cargo.toml", "go.mod",
]);

const STRIPE_SECRET_RE = /\b(?:sk_live|rk_live|whsec)_[A-Za-z0-9]{12,}\b/;
const OLD_STRIPE_API_RE = /api_?[Vv]ersion["'\s:=]+["'](201[0-9]|202[0-3])-\d{2}-\d{2}/;
const CHARGE_CALL_RE = /(?:paymentIntents|payment_intents|charges|transfers|refunds)\.create\(/;
const IDEMPOTENCY_RE = /idempotency_?[Kk]ey/;
const WEBHOOK_ROUTE_RE = /stripe.*webhook|webhook.*stripe/i;
const CONSTRUCT_EVENT_RE = /construct_?[Ee]vent/;
const PRIVATE_KEY_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/;
const AWS_KEY_RE = /\bAKIA[0-9A-Z]{16}\b/;
const COPYLEFT_RE = /\b(?:AGPL|Affero General Public License|GPL-3\.0|GPL-2\.0|GNU GENERAL PUBLIC LICENSE)\b/i;
const LLM_CLIENT_RE = /(?:openai\.chat\.completions|anthropic\.messages|generativelanguage\.googleapis\.com)/i;
const PII_FIELD_RE = /\b(?:ssn|social_security|card_number|pan|account_number|routing_number|patient_name|dob|medical_record)\b/i;
const REDACT_GUARD_RE = /\b(?:redact|anonymize|tokenize|scrub_pii|mask_pii)\b/i;

function shouldSkipDir(name, excludeSet) {
  return excludeSet.has(name);
}

function walkFiles(rootDir, excludeSet, out = []) {
  const entries = fs.readdirSync(rootDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      if (!shouldSkipDir(entry.name, excludeSet)) {
        walkFiles(full, excludeSet, out);
      }
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function findLineNumber(text, regex) {
  const m = regex.exec(text);
  if (!m) return 1;
  return text.slice(0, m.index).split("\n").length;
}

function loadAdvisories(cveDbPath) {
  if (!cveDbPath) return BUNDLED_CVE_ADVISORIES;
  const raw = JSON.parse(fs.readFileSync(cveDbPath, "utf8"));
  return Array.isArray(raw) ? raw : (raw.advisories || BUNDLED_CVE_ADVISORIES);
}

function enrichFinding(f) {
  const [minH, maxH] = RULE_HOURS[f.code] || (f.severity === "high" ? [4, 12] : [2, 6]);
  return {
    ...f,
    fixHoursMin: minH,
    fixHoursMax: maxH,
    fixUsdMin: minH * HOURLY_RATE_USD,
    fixUsdMax: maxH * HOURLY_RATE_USD,
  };
}

export function computeManifestDigest(findings, filesScanned) {
  const canonical = findings
    .map((f) => `${f.severity}|${f.code}|${f.file}:${f.line}|${f.title}`)
    .sort()
    .join("\n");
  return crypto
    .createHash("sha256")
    .update(`veridence/${ENGINE_VERSION}\nfiles:${filesScanned}\n${canonical}\n`)
    .digest("hex");
}

export function scanDirectory(
  rootDir,
  {
    excludePaths = ["node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__", ".next"],
    cveDbPath = "",
    offline = true,
  } = {}
) {
  const absRoot = path.resolve(rootDir);
  const excludeSet = new Set(excludePaths.map((s) => s.trim()).filter(Boolean));
  const files = walkFiles(absRoot, excludeSet);
  const advisories = loadAdvisories(cveDbPath);

  const rawFindings = [];
  let filesScanned = 0;
  let sawWebhookRoute = false;
  let sawConstructEvent = false;
  let webhookFile = "";
  let webhookLine = 1;
  const seenCve = new Set();

  for (const fullPath of files) {
    const rel = path.relative(absRoot, fullPath).split(path.sep).join("/");
    const baseLower = path.basename(fullPath).toLowerCase();
    const ext = path.extname(fullPath).toLowerCase();
    const isCode = CODE_EXTS.has(ext) || baseLower.endsWith(".env.example");
    const isManifest = MANIFEST_NAMES.has(baseLower);

    if (!isCode && !isManifest) continue;

    let stat;
    try {
      stat = fs.statSync(fullPath);
    } catch {
      continue;
    }
    if (stat.size > 4 * 1024 * 1024) continue;

    let text;
    try {
      text = fs.readFileSync(fullPath, "utf8");
    } catch {
      continue;
    }
    filesScanned += 1;

    if (isManifest) {
      if (COPYLEFT_RE.test(text)) {
        rawFindings.push({
          code: "COPYLEFT_LICENSE_SIGNAL",
          severity: "medium",
          file: rel,
          line: findLineNumber(text, COPYLEFT_RE),
          title: `Copyleft license reference (GPL/AGPL) in ${rel}`,
          detail: "Review copyleft distribution obligations for commercial or M&A diligence compliance.",
        });
      }

      const deps = extractDependenciesFromManifest(baseLower, text);
      for (const dep of deps) {
        for (const adv of advisories) {
          if (adv.ecosystem !== dep.ecosystem || adv.pkg !== dep.pkg) continue;
          if (!isVersionBelow(dep.version, adv.below)) continue;
          const key = `${rel}|${adv.cve}|${dep.pkg}`;
          if (seenCve.has(key)) continue;
          seenCve.add(key);
          const sev = adv.severity === "high" ? "high" : "medium";
          rawFindings.push({
            code: sev === "high" ? "DEPENDENCY_CVE_HIGH" : "DEPENDENCY_CVE_MEDIUM",
            severity: sev,
            file: rel,
            line: dep.line,
            title: `${adv.cve}: ${dep.pkg}@${dep.version} (< ${adv.below}) in ${rel}`,
            detail: adv.summary,
          });
        }
      }
    }

    if (!isCode) continue;

    if (STRIPE_SECRET_RE.test(text)) {
      rawFindings.push({
        code: "STRIPE_SECRET_IN_CODE",
        severity: "high",
        file: rel,
        line: findLineNumber(text, STRIPE_SECRET_RE),
        title: `Hardcoded live Stripe key or webhook secret in ${rel}`,
        detail: "Move live Stripe credentials into environment secrets and rotate the exposed key.",
      });
    }

    if (PRIVATE_KEY_RE.test(text)) {
      rawFindings.push({
        code: "PRIVATE_KEY_COMMITTED",
        severity: "high",
        file: rel,
        line: findLineNumber(text, PRIVATE_KEY_RE),
        title: `Private cryptographic key block detected in ${rel}`,
        detail: "Remove private key material from source control and rotate immediately.",
      });
    }

    if (AWS_KEY_RE.test(text)) {
      rawFindings.push({
        code: "AWS_ACCESS_KEY_COMMITTED",
        severity: "high",
        file: rel,
        line: findLineNumber(text, AWS_KEY_RE),
        title: `Hardcoded AWS Access Key ID detected in ${rel}`,
        detail: "Use OIDC / IAM roles or repository secrets instead of committed AWS keys.",
      });
    }

    if (OLD_STRIPE_API_RE.test(text)) {
      rawFindings.push({
        code: "STRIPE_LEGACY_API_VERSION",
        severity: "medium",
        file: rel,
        line: findLineNumber(text, OLD_STRIPE_API_RE),
        title: `Legacy Stripe API version (<2024) pinned in ${rel}`,
        detail: "Upgrade to a current pinned Stripe API version to avoid deprecated webhook/schema behavior.",
      });
    }

    if (CHARGE_CALL_RE.test(text) && !IDEMPOTENCY_RE.test(text)) {
      rawFindings.push({
        code: "STRIPE_MISSING_IDEMPOTENCY",
        severity: "medium",
        file: rel,
        line: findLineNumber(text, CHARGE_CALL_RE),
        title: `Stripe payment/transfer call without idempotencyKey in ${rel}`,
        detail: "Pass an idempotency key on payment, charge, transfer, and refund mutations to prevent double charges on retry.",
      });
    }

    if (LLM_CLIENT_RE.test(text) && PII_FIELD_RE.test(text) && !REDACT_GUARD_RE.test(text)) {
      rawFindings.push({
        code: "LLM_UNLOGGED_PII_EGRESS",
        severity: "medium",
        file: rel,
        line: findLineNumber(text, LLM_CLIENT_RE),
        title: `External LLM call adjacent to sensitive PII/payment fields without redaction guard in ${rel}`,
        detail: "Verify zero-data-retention (ZDR) agreement and redact regulated PII before external model dispatch.",
      });
    }

    if (WEBHOOK_ROUTE_RE.test(text)) {
      sawWebhookRoute = true;
      if (!webhookFile) {
        webhookFile = rel;
        webhookLine = findLineNumber(text, WEBHOOK_ROUTE_RE);
      }
    }
    if (CONSTRUCT_EVENT_RE.test(text)) {
      sawConstructEvent = true;
    }
  }

  if (sawWebhookRoute && !sawConstructEvent) {
    rawFindings.push({
      code: "STRIPE_UNVERIFIED_WEBHOOK",
      severity: "high",
      file: webhookFile,
      line: webhookLine,
      title: "Stripe webhook handler without constructEvent signature verification",
      detail: "Verify Stripe-Signature headers with stripe.webhooks.constructEvent before acting on webhook payloads.",
    });
  }

  const findings = rawFindings.map(enrichFinding);
  const penalty = findings.reduce((acc, f) => acc + (f.severity === "high" ? 25 : 12), 0);
  const score = Math.max(0, 100 - penalty);
  const highCount = findings.filter((f) => f.severity === "high").length;
  const estimatedFixUsdMin = findings.reduce((acc, f) => acc + f.fixUsdMin, 0);
  const estimatedFixUsdMax = findings.reduce((acc, f) => acc + f.fixUsdMax, 0);
  const manifestDigestSha256 = computeManifestDigest(findings, filesScanned);

  return {
    engineVersion: ENGINE_VERSION,
    mode: offline ? "air-gapped-offline" : "local",
    hourlyRateUsd: HOURLY_RATE_USD,
    filesScanned,
    score,
    highCount,
    estimatedFixUsdMin,
    estimatedFixUsdMax,
    manifestDigestSha256,
    findings,
  };
}

export function formatSummaryMarkdown(result, passed) {
  const badge = passed ? "PASS" : "FAIL";
  const lines = [
    `## Veridence Code & Payment Verification - ${badge}`,
    "",
    `- **Engine:** \`veridence-airgap@${result.engineVersion}\` (${result.mode})`,
    `- **Score:** ${result.score}/100`,
    `- **Files scanned:** ${result.filesScanned}`,
    `- **Findings:** ${result.findings.length} (${result.highCount} high)`,
    `- **Estimated remediation (published $${result.hourlyRateUsd}/hr formula):** $${result.estimatedFixUsdMin.toLocaleString("en-US")} to $${result.estimatedFixUsdMax.toLocaleString("en-US")}`,
    `- **Deterministic SHA-256 manifest:** \`${result.manifestDigestSha256}\``,
    "",
  ];

  if (result.findings.length === 0) {
    lines.push("No deterministic security, CVE, Stripe integration, AI/PII, or copyleft license issues were detected.");
  } else {
    lines.push("| Severity | Code | Location | Est. Fix (USD) | Finding |");
    lines.push("|---|---|---|---|---|");
    for (const f of result.findings) {
      const loc = f.file ? `\`${f.file}:${f.line}\`` : "-";
      const cost = `$${f.fixUsdMin.toLocaleString("en-US")}-$${f.fixUsdMax.toLocaleString("en-US")}`;
      lines.push(`| **${f.severity.toUpperCase()}** | \`${f.code}\` | ${loc} | ${cost} | ${f.title} |`);
    }
  }

  lines.push("");
  lines.push("Methodology & air-gapped M&A diligence: [Veridence by Agiphi](https://www.veridence.agiphi.com/deterministic-vs-ai).");
  return lines.join("\n") + "\n";
}
