# NHI-as-Code GitHub Action

Zero-dependency (`dependencies: {}`) native Node 24 GitHub Action for scanning GitHub Actions workflows, Terraform OIDC policies, and Dockerfiles for Non-Human Identity (NHI) & CI supply-chain risks, emitting SARIF 2.1.0 for GitHub Code Scanning, and optionally uploading metadata-only digests to [`https://nhiascode.dev`](https://nhiascode.dev).

## Usage

```yaml
name: NHI Supply-Chain Audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  nhi-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9b6831 # v4.2.2
      - name: Run NHI-as-Code Action
        uses: theperipetycompany/nhi-as-code-action@v1.0.0
        with:
          fail-on: critical
          sarif-output: nhi-as-code.sarif.json
```

Source monorepo: [`theperipetycompany/nhi-as-code`](https://github.com/theperipetycompany/nhi-as-code) · Security Policy: [`https://nhiascode.dev/security`](https://nhiascode.dev/security)
