import test from "node:test";
import assert from "node:assert/strict";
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

test("clean repository scores 100 with zero findings", () => {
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
    "package.json": JSON.stringify({ name: "clean-app", license: "MIT" }),
  });

  const result = scanDirectory(dir);
  assert.equal(result.score, 100);
  assert.equal(result.highCount, 0);
  assert.equal(result.findings.length, 0);
  assert.equal(result.filesScanned, 2);
});

test("detects unverified webhook, missing idempotency, legacy API, secrets, and copyleft", () => {
  const dir = makeTempRepo({
    "src/payments.js": `
      const key = "sk_live_TESTFAKEKEY1234567890";
      const api_version = "2022-11-15";
      app.post("/stripe/webhook", (req, res) => res.send("ok"));
      stripe.charges.create({ amount: 500, currency: "usd" });
    `,
    "LICENSE": "GNU GENERAL PUBLIC LICENSE Version 3 (AGPL-3.0)",
  });

  const result = scanDirectory(dir);
  const codes = new Set(result.findings.map((f) => f.code));
  assert.ok(codes.has("STRIPE_SECRET_IN_CODE"));
  assert.ok(codes.has("STRIPE_LEGACY_API_VERSION"));
  assert.ok(codes.has("STRIPE_MISSING_IDEMPOTENCY"));
  assert.ok(codes.has("STRIPE_UNVERIFIED_WEBHOOK"));
  assert.ok(codes.has("COPYLEFT_LICENSE_SIGNAL"));
  assert.equal(result.highCount, 2);
  assert.ok(result.score < 50);

  const md = formatSummaryMarkdown(result, false);
  assert.ok(md.includes("Veridence Code & Payment Verification — FAIL"));
  assert.ok(md.includes("STRIPE_UNVERIFIED_WEBHOOK"));
});
