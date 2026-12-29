# Veridence Code, CVE & Payment Verification (GitHub Action + Air-Gapped Offline CLI)

In capital markets, determinism is the entry bar. Veridence runs fixed, reproducible static rules over any repository with zero LLM calls, zero token limits, zero outbound network requirements, and a published `$175/hr` remediation formula backed by a SHA-256 evidence manifest.

Every run on the same commit SHA produces bit-for-bit identical findings and dollar ranges.

## What It Verifies Deterministically
- **Payment & Webhook Integrity:** Unverified Stripe webhook handlers (missing `constructEvent`), missing `idempotencyKey` on payment/refund mutations, legacy pinned Stripe API versions (`<2024`).
- **Codebase-Level CVEs (Offline Lockfile Matcher):** Deterministic pinned dependency checks across `package-lock.json`, `package.json`, `requirements.txt`, and `go.mod` using a bundled offline advisory index or your own local OSV JSON file via `--cve-db`.
- **Secret & AI/PII Boundaries:** Hardcoded live Stripe keys (`sk_live_*`, `rk_live_*`, `whsec_*`), committed PEM private keys, AWS access keys, and external LLM calls adjacent to sensitive PII/payment fields without redaction guards.
- **Open-Source Copyleft Exposure:** GPL / AGPL license signals across manifests and license files.
- **Tamper-Evident Evidence & Published Cost Formula:** Every finding carries published remediation hour ranges at `$175/hr` (`veridence.agiphi.com/methodology`) and a deterministic SHA-256 manifest digest.

---

## Mode 1: Air-Gapped Offline CLI (Zero Outbound Network)

Built for M&A clean rooms, VDR virtual machines, and regulated financial VPCs where proprietary code cannot cross a third-party model boundary:

```bash
# Run directly with Node 20 (zero npm installs, zero network sockets)
node src/cli.mjs /path/to/target-repo --offline --format markdown

# Write full JSON evidence manifest + SHA-256 digest
node src/cli.mjs /path/to/target-repo --offline --format json --out manifest.json

# Supply a custom local OSV/advisory JSON bundle inside an air-gapped environment
node src/cli.mjs /path/to/target-repo --offline --cve-db /cleanroom/osv-advisories.json --fail-on-high
```

### Air-Gapped Docker Container (`--network=none`)
```bash
docker build -f Dockerfile.airgap -t veridence-airgap .
docker run --rm --network=none -v "$PWD:/repo:ro" veridence-airgap /repo --offline --format markdown
```

---

## Mode 2: GitHub Actions Workflow

```yaml
name: Veridence Verification
on: [pull_request]

jobs:
  veridence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Agiphi-Inc/veridence-action@v1.1.0
        with:
          path: '.'
          fail-on-high: 'true'
          min-score: '80'
```

## Links
- **Why Deterministic Verification Beats AI Code Review in Capital Markets:** https://www.veridence.agiphi.com/deterministic-vs-ai
- **Published Methodology & Cost Formula:** https://www.veridence.agiphi.com/methodology
- **Veridence for GitHub, Slack & Stripe:** https://www.veridence.agiphi.com
