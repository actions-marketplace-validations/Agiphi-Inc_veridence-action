import fs from "node:fs";
import path from "node:path";

const CODE_EXTS = new Set([
  ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
  ".go", ".rb", ".java", ".cs", ".php", ".env.example",
]);
const MANIFEST_NAMES = new Set([
  "license", "license.md", "license.txt", "copying",
  "package.json", "pyproject.toml", "cargo.toml",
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

function shouldSkipDir(name, excludeSet) {
  return excludeSet.has(name);
}

function walkFiles(rootDir, excludeSet, out = []) {
  const entries = fs.readdirSync(rootDir, { withFileTypes: true });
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

export function scanDirectory(rootDir, { excludePaths = ["node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__", ".next"] } = {}) {
  const absRoot = path.resolve(rootDir);
  const excludeSet = new Set(excludePaths.map((s) => s.trim()).filter(Boolean));
  const files = walkFiles(absRoot, excludeSet);

  const findings = [];
  let filesScanned = 0;
  let sawWebhookRoute = false;
  let sawConstructEvent = false;
  let webhookFile = "";
  let webhookLine = 1;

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
    if (stat.size > 1024 * 1024) continue;

    let text;
    try {
      text = fs.readFileSync(fullPath, "utf8");
    } catch {
      continue;
    }
    filesScanned += 1;

    if (isManifest && COPYLEFT_RE.test(text)) {
      findings.push({
        code: "COPYLEFT_LICENSE_SIGNAL",
        severity: "medium",
        file: rel,
        line: findLineNumber(text, COPYLEFT_RE),
        title: `Copyleft license reference (GPL/AGPL) in ${rel}`,
        detail: "Review copyleft distribution obligations for commercial or M&A diligence compliance.",
      });
    }

    if (!isCode) continue;

    if (STRIPE_SECRET_RE.test(text)) {
      findings.push({
        code: "STRIPE_SECRET_IN_CODE",
        severity: "high",
        file: rel,
        line: findLineNumber(text, STRIPE_SECRET_RE),
        title: `Hardcoded live Stripe key or webhook secret in ${rel}`,
        detail: "Move live Stripe credentials into environment secrets and rotate the exposed key.",
      });
    }

    if (PRIVATE_KEY_RE.test(text)) {
      findings.push({
        code: "PRIVATE_KEY_COMMITTED",
        severity: "high",
        file: rel,
        line: findLineNumber(text, PRIVATE_KEY_RE),
        title: `Private cryptographic key block detected in ${rel}`,
        detail: "Remove private key material from source control and rotate immediately.",
      });
    }

    if (AWS_KEY_RE.test(text)) {
      findings.push({
        code: "AWS_ACCESS_KEY_COMMITTED",
        severity: "high",
        file: rel,
        line: findLineNumber(text, AWS_KEY_RE),
        title: `Hardcoded AWS Access Key ID detected in ${rel}`,
        detail: "Use OIDC / IAM roles or repository secrets instead of committed AWS keys.",
      });
    }

    if (OLD_STRIPE_API_RE.test(text)) {
      findings.push({
        code: "STRIPE_LEGACY_API_VERSION",
        severity: "medium",
        file: rel,
        line: findLineNumber(text, OLD_STRIPE_API_RE),
        title: `Legacy Stripe API version (<2024) pinned in ${rel}`,
        detail: "Upgrade to a current pinned Stripe API version to avoid deprecated webhook/schema behavior.",
      });
    }

    if (CHARGE_CALL_RE.test(text) && !IDEMPOTENCY_RE.test(text)) {
      findings.push({
        code: "STRIPE_MISSING_IDEMPOTENCY",
        severity: "medium",
        file: rel,
        line: findLineNumber(text, CHARGE_CALL_RE),
        title: `Stripe payment/transfer call without idempotencyKey in ${rel}`,
        detail: "Pass an idempotency key on payment, charge, transfer, and refund mutations to prevent double charges on retry.",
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
    findings.push({
      code: "STRIPE_UNVERIFIED_WEBHOOK",
      severity: "high",
      file: webhookFile,
      line: webhookLine,
      title: "Stripe webhook handler without constructEvent signature verification",
      detail: "Verify Stripe-Signature headers with stripe.webhooks.constructEvent before acting on webhook payloads.",
    });
  }

  const penalty = findings.reduce((acc, f) => acc + (f.severity === "high" ? 25 : 12), 0);
  const score = Math.max(0, 100 - penalty);
  const highCount = findings.filter((f) => f.severity === "high").length;

  return {
    filesScanned,
    score,
    highCount,
    findings,
  };
}

export function formatSummaryMarkdown(result, passed) {
  const badge = passed ? "PASS" : "FAIL";
  const lines = [
    `## Veridence Code & Payment Verification — ${badge}`,
    "",
    `- **Score:** ${result.score}/100`,
    `- **Files scanned:** ${result.filesScanned}`,
    `- **Findings:** ${result.findings.length} (${result.highCount} high)`,
    "",
  ];

  if (result.findings.length === 0) {
    lines.push("No deterministic security, Stripe integration, or copyleft license issues were detected.");
  } else {
    lines.push("| Severity | Code | Location | Finding |");
    lines.push("|---|---|---|---|");
    for (const f of result.findings) {
      const loc = f.file ? `\`${f.file}:${f.line}\`` : "-";
      lines.push(`| **${f.severity.toUpperCase()}** | \`${f.code}\` | ${loc} | ${f.title} |`);
    }
  }

  lines.push("");
  lines.push("Need full M&A technical due diligence PDF evidence packs, Slack alerts, or continuous org-wide PR verification? See [Veridence by Agiphi](https://www.veridence.agiphi.com/github).");
  return lines.join("\n") + "\n";
}
