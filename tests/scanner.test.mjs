import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { formatSummaryMarkdown, scanDirectory } from "../src/scanner.mjs";

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "veridence-action-test-"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, "utf8");
  }
  return dir;
}

test("clean repository scores 100 with zero findings and reproducible manifest digest", () => {
  const dir = makeTempRepo({
    "src/stripe.ts": `
      import Stripe from "stripe";
      const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!, { apiVersion: "2025-02-24.acacia" });
      export async function handleStripeWebhook(body: string, sig: string) {
        return stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!);
      }
      export async function charge(amount: number, key: string) {
        return stripe.paymentIntents.create({ amount, currency: "usd" }, { idempotencyKey: key });
      }
    `,
    "package.json": JSON.stringify({ name: "clean-app", license: "MIT", dependencies: { next: "15.3.0" } }),
  });

  const r1 = scanDirectory(dir);
  const r2 = scanDirectory(dir);
  assert.equal(r1.score, 100);
  assert.equal(r1.highCount, 0);
  assert.equal(r1.findings.length, 0);
  assert.equal(r1.filesScanned, 2);
  assert.equal(r1.estimatedFixUsdMin, 0);
  assert.equal(r1.estimatedFixUsdMax, 0);
  assert.equal(r1.manifestDigestSha256, r2.manifestDigestSha256);
});

test("detects unverified webhook, missing idempotency, legacy API, secrets, copyleft, CVEs, and PII egress", () => {
  const dir = makeTempRepo({
    "src/payments.js": `
      const key = "sk_live_TESTFAKEKEY1234567890";
      const api_version = "2022-11-15";
      app.post("/stripe/webhook", (req, res) => res.send("ok"));
      stripe.charges.create({ amount: 500, currency: "usd" });
    `,
    "src/triage.py": `
      def triage(patient_name, ssn):
          return openai.chat.completions.create(model="gpt-4o", messages=[{"role":"user","content": ssn}])
    `,
    "requirements.txt": "cryptography==42.0.5\nrequests==2.32.3\n",
    "package-lock.json": JSON.stringify({
      packages: {
        "node_modules/next": { version: "15.1.0" },
        "node_modules/axios": { version: "1.7.9" },
      },
    }),
    "LICENSE": "GNU GENERAL PUBLIC LICENSE Version 3 (AGPL-3.0)",
  });

  const result = scanDirectory(dir);
  const codes = new Set(result.findings.map((f) => f.code));
  assert.ok(codes.has("STRIPE_SECRET_IN_CODE"));
  assert.ok(codes.has("STRIPE_LEGACY_API_VERSION"));
  assert.ok(codes.has("STRIPE_MISSING_IDEMPOTENCY"));
  assert.ok(codes.has("STRIPE_UNVERIFIED_WEBHOOK"));
  assert.ok(codes.has("COPYLEFT_LICENSE_SIGNAL"));
  assert.ok(codes.has("DEPENDENCY_CVE_HIGH"));
  assert.ok(codes.has("LLM_UNLOGGED_PII_EGRESS"));
  assert.equal(result.highCount, 4); // stripe secret, unverified webhook, cryptography CVE, next CVE
  assert.ok(result.estimatedFixUsdMin > 0);
  assert.ok(result.estimatedFixUsdMax > result.estimatedFixUsdMin);
  assert.equal(result.manifestDigestSha256.length, 64);

  const md = formatSummaryMarkdown(result, false);
  assert.ok(md.includes("Veridence Code & Payment Verification - FAIL"));
  assert.ok(md.includes("CVE-2025-29927"));
  assert.ok(md.includes("CVE-2024-26130"));
  assert.ok(md.includes("$175/hr"));
});

test("air-gap offline CLI outputs deterministic JSON and honors custom --cve-db", () => {
  const dir = makeTempRepo({
    "requirements.txt": "customfin==1.2.0\n",
  });
  const customDb = path.join(dir, "osv.json");
  fs.writeFileSync(
    customDb,
    JSON.stringify([{ ecosystem: "pypi", pkg: "customfin", below: "1.5.0", cve: "CVE-2026-99999", severity: "high", summary: "Test advisory" }]),
    "utf8"
  );

  const cliPath = path.resolve("src/cli.mjs");
  const raw = execFileSync(process.execPath, [cliPath, dir, "--offline", "--format", "json", "--cve-db", customDb], {
    encoding: "utf8",
  });
  const parsed = JSON.parse(raw);
  assert.equal(parsed.mode, "air-gapped-offline");
  assert.equal(parsed.highCount, 1);
  assert.ok(parsed.findings[0].title.includes("CVE-2026-99999"));
});
