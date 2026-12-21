# Workflow reference

## Deploy on push to main

```yaml
name: Deploy to Portainer

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: stackship-${{ github.ref }}
  cancel-in-progress: false

jobs:
  deploy:
    runs-on: ubuntu-latest            # or [self-hosted, stackship] for private networks
    environment: production           # optional, for manual approval
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
      - uses: Anvid31/stackship@v1
        with:
          portainer-url: ${{ secrets.PORTAINER_URL }}
          portainer-api-key: ${{ secrets.PORTAINER_API_KEY }}
          tls-fingerprint: ${{ secrets.PORTAINER_TLS_FINGERPRINT }}
          env: ${{ secrets.STACKSHIP_ENV }}
          auto-rollback: "true"
```

## Scan pull requests (no deploy, no secrets)

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Anvid31/stackship@v1
        with:
          command: scan
```

## Scan behind login

Set the variables on the step (see `cli.md`); the action inherits them. Use a
credential of the app running on the runner, never a production one.

```yaml
      - uses: Anvid31/stackship@v1
        env:
          STACKSHIP_ZAP_AUTH: ${{ secrets.ZAP_TEST_AUTH }}   # e.g. "Bearer <token>"
        with:
          command: scan
```

## Variants

| Need | Change |
|---|---|
| Deploy on release tags only | `on: push: tags: ['v*']` |
| Manual only | `on: workflow_dispatch:` |
| Staging and production | One job per environment, each with its own `environment:` and secrets; production `needs: staging`. |
| Compose file in a subfolder | `project-dir: deploy/` |
| No HTTP service to scan | `args: --no-zap` |
| Deeper DAST | `args: --full` (ZAP active scan against the runner's local copy) |
| Several Portainer environments | `endpoint-id: ${{ secrets.PORTAINER_ENDPOINT_ID }}` |

## Inputs

| Input | Default | Notes |
|---|---|---|
| `command` | `deploy` | `deploy`, `scan` or `plan` |
| `portainer-url` | — | required for `deploy` |
| `portainer-api-key` | — | required for `deploy`; always from a secret |
| `tls-fingerprint` | — | SHA-256 for self-signed certificates |
| `endpoint-id` | auto | only when Portainer has several environments |
| `env` | — | contents of `.env.deploy`; from a secret |
| `project-dir` | `.` | folder with the compose file |
| `allow-vulns` | — | recorded reason; deliberate use only |
| `auto-rollback` | `false` | roll back if the new version is unhealthy |
| `args` | — | extra stackship flags |

Output: `report-dir`. Artifact: `stackship-reports`. Job summary: result by exit code.

## How the action handles files

- `env` is written to a `0600` file in `$RUNNER_TEMP` (outside the Docker build context)
  and deleted after the run.
- `.stackship/` is added to `.git/info/exclude`, so the version
  stays the clean commit hash (no `-dirty` suffix).
- Trivy and ZAP run as Docker containers on the runner; the Trivy image is pinned
  (never `latest`) since the March 2026 supply-chain attack on Trivy's releases.
