# NHI-as-Code GitHub Action

> **Status: Free, Frozen Open-Source Artifact (MIT License).** Commercial SaaS billing has been retired; this zero-dependency GitHub Action and `@nhiascode/cli` remain freely available "AS IS" with no paid plans or commercial SLAs.

Zero-dependency (`dependencies: {}`) native Node 24 GitHub Action for:

1. **GhostAction & CI Supply-Chain Auditing:** Scans GitHub Actions workflows, Terraform OIDC policies (zero-wildcard `StringEquals` verification), and Dockerfiles for static credentials and mutable Action tags.
2. **Agentic CI Runtime Detonation (`detonate: "true"`):** Runs a hard-abort zero-secret preflight gate + 3 orthogonal runtime oracles (`canary-leak`, `taint-on-read`, `persistence-write`) + 10 built-in CVE/injection probes (`FP-01`..`FP-10`) against `claude-code-action`, `codex-action`, `run-gemini-cli`, `CLAUDE.md`, `AGENTS.md`, `.claude/settings*.json`, `.git/config`, and `.mcp.json`.
3. **SARIF 2.1.0 & Zero-Secret Metadata Digest:** Emits SARIF 2.1.0 for GitHub Code Scanning and optionally uploads strictly metadata-only digests to [`https://nhiascode.dev`](https://nhiascode.dev) (raw secrets rejected with `HTTP 422`).

## Usage (Pin to Full 40-Char Commit SHA)

```yaml
name: NHI Supply-Chain & Agentic CI Audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  nhi-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Run NHI-as-Code Action (Static + Agentic CI Detonation)
        uses: theperipetycompany/nhi-as-code-action@v1.1.0
        with:
          detonate: "true"
          fail-on: high
          sarif-output: nhi-as-code.sarif.json
```

## Outputs

- `blast-radius-score`, `posture-score`, `grade`, `finding-count`, `static-key-count`, `files-scanned`, `sarif-path`, `digest-uploaded`
- `detonation-failed-probes`, `detonation-oracles-triggered` (when `detonate: "true"`)

Local CLI (`npx @nhiascode/cli detonate . --json`) · Agent Docs: [`https://nhiascode.dev/llms.txt`](https://nhiascode.dev/llms.txt) · Monorepo: [`theperipetycompany/nhi-as-code`](https://github.com/theperipetycompany/nhi-as-code) · Security: [`https://nhiascode.dev/security`](https://nhiascode.dev/security)
