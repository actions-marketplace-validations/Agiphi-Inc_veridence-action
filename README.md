# Veridence Code & Payment Verification (GitHub Action)

Deterministic technical due diligence, Stripe payment/webhook hygiene, copyleft license, and secret-boundary verification on every pull request — running **100% locally inside your GitHub Actions runner** with zero external code upload.

Built by [Agiphi, Inc.](https://agiphi.com) · [Veridence for GitHub](https://www.veridence.agiphi.com/github) · [Sample Evidence Pack](https://www.veridence.agiphi.com/sample-report)

## What It Checks

| Check Code | Severity | What It Catches |
|---|---|---|
| `STRIPE_SECRET_IN_CODE` | `HIGH` | Committed live Stripe keys (`sk_live_`, `rk_live_`, `whsec_`) |
| `STRIPE_UNVERIFIED_WEBHOOK` | `HIGH` | Stripe webhook handlers without `constructEvent` signature verification |
| `PRIVATE_KEY_COMMITTED` | `HIGH` | Committed RSA / EC / OpenSSH private key blocks |
| `AWS_ACCESS_KEY_COMMITTED` | `HIGH` | Hardcoded AWS Access Key IDs (`AKIA...`) |
| `STRIPE_LEGACY_API_VERSION` | `MEDIUM` | Pinned Stripe API versions older than 2024 |
| `STRIPE_MISSING_IDEMPOTENCY` | `MEDIUM` | Stripe payment, charge, transfer, or refund mutations without `idempotencyKey` |
| `COPYLEFT_LICENSE_SIGNAL` | `MEDIUM` | Strong copyleft (`GPL`/`AGPL`) references in manifests or license files for M&A review |

## Quick Start

Add `.github/workflows/veridence.yml` to any repository:

```yaml
name: Veridence Verification
on: [pull_request, push]

jobs:
  veridence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Agiphi-Inc/veridence-action@v1
        with:
          fail-on-high: 'true'
          min-score: '80'
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Repository root path to scan |
| `fail-on-high` | `false` | Fail the workflow step if any `HIGH` finding is detected |
| `min-score` | `0` | Minimum passing score (`0–100`; `0` disables threshold failure) |
| `exclude-paths` | `node_modules,.git,.venv,venv,dist,build,__pycache__,.next` | Comma-separated directory names to skip |

## Outputs

- `score`: Deterministic Veridence score (`0–100`)
- `findings-count`: Total number of findings
- `high-count`: Number of `HIGH` severity findings
- `passed`: `true` or `false`

## Full M&A Diligence & Continuous Org-Wide Verification

For full investor-grade PDF evidence packs, Slack alerts, Stripe Dashboard inspection, and continuous multi-repo diligence watches, see **[Veridence by Agiphi](https://www.veridence.agiphi.com/github)** or contact `contact@agiphi.com`.

## License

MIT — see [LICENSE](./LICENSE).
