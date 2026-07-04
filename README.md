# ComplyLayer Code Scan — in-pipeline (deep) scanner

Finds the AI you build into your product — dependencies, provider endpoints,
model IDs, LLM call-sites, agents, self-hosted models and AI deployments (IaC) —
and reports it to ComplyLayer so each system gets classified and its EU AI Act /
GDPR documents generated.

**Your source code never leaves your infrastructure.** The scanner runs in your
CI, reads files locally, and sends only findings (signal type + identifier + file
path) — never source content.

## GitHub Action

1. In ComplyLayer → **Code Scan → In-pipeline scanning**, create a token.
2. Add it as a repo secret named `COMPLYLAYER_TOKEN`.
3. Add `.github/workflows/complylayer.yml`:

```yaml
name: ComplyLayer Code Scan
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: complylayer/code-scan@v1
        with:
          token: ${{ secrets.COMPLYLAYER_TOKEN }}
```

Every push re-scans and keeps your AI inventory current — continuous governance.

## CLI (any CI, or locally)

```bash
COMPLYLAYER_TOKEN=cls_xxx python3 complylayer_scan.py --repo owner/name
```

No dependencies — standard-library Python 3 only.
