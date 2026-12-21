---
name: stackship-actions
description: Set up a GitHub Actions workflow that builds, scans (Trivy + OWASP ZAP) and deploys a docker-compose project to Portainer CE with stackship, including secrets, runner choice and the security gate. Use when the user wants automatic deploys to Portainer on push or release, CI/CD with Portainer, or to add stackship to a GitHub repository.
---

# stackship — GitHub Actions mode

Same engine as local mode, run by GitHub Actions through `Anvid31/stackship@v1`:
build → Trivy → smoke test → ZAP → upload to Portainer, only if the gate passes.
The security reports are attached to every run as the `stackship-reports` artifact.

Your job: produce a working `.github/workflows/deploy.yml`, get the secrets in
place, and make sure the runner can actually reach Portainer.

## 1. Gather facts (discover first, ask last)

Inspect the repository before asking anything:

- The compose file and Dockerfiles. If it looks like a dev setup (source bind-mounted,
  `--reload`, `npm run dev`), fix that first with the `stackship-local` skill — CI
  will run the same checks.
- Is there a `stackship.json`? Which variables does the stack need? (`stackship plan --json`
  lists them in `variables`; `missing` and `development` ones must go in the
  `STACKSHIP_ENV` secret.)
- Default branch, existing `.github/workflows/`, and `gh auth status`.

Then ask, in one message, only what is left:

1. **Is Portainer reachable from the internet?**
2. **When should it deploy?** push to the default branch / release tags / manual only.
3. **Should production need a manual approval?**

## 2. Choose the runner

| Portainer is… | Runner |
|---|---|
| Reachable from the internet | `ubuntu-latest` (Docker and Compose are preinstalled). Pin the certificate if it is self-signed. |
| On a private / corporate network | A **self-hosted runner** inside that network: Linux, Docker + Compose, runner user in the `docker` group. *Settings → Actions → Runners → New self-hosted runner*, label it `stackship`, then `runs-on: [self-hosted, stackship]`. |
| Private and Actions not allowed | Use local mode (`stackship-local` skill). Don't tunnel Portainer to the internet. |

Self-hosted runners on public repos run code from pull requests: keep the deploy
workflow on `push`/`workflow_dispatch` only, never `pull_request`.
Behind a corporate proxy, set `HTTPS_PROXY`/`NO_PROXY` in the runner's `.env`
(`NO_PROXY` must include the Portainer host); the scanners pull images through it.

## 3. Secrets

| Secret | Value |
|---|---|
| `PORTAINER_URL` | `https://portainer.example.com:9443` |
| `PORTAINER_API_KEY` | Portainer → *My account* → *Access tokens* |
| `PORTAINER_TLS_FINGERPRINT` | Only for self-signed certificates. The user gets it on the server: `openssl s_client -connect localhost:9443 </dev/null 2>/dev/null \| openssl x509 -noout -fingerprint -sha256` |
| `STACKSHIP_ENV` | The stack's variables, `.env.deploy` format (one `KEY=value` per line) |

Let the user type secrets into the prompt themselves — never ask for them in chat:

```bash
gh secret set PORTAINER_URL
gh secret set PORTAINER_API_KEY
gh secret set STACKSHIP_ENV < .env.deploy
```

For approvals, create an environment (*Settings → Environments → production →
Required reviewers*) and store the secrets there instead.

## 4. Workflow

Start from `references/workflow.md`, adapt trigger, `runs-on`, `project-dir` and
`environment`, and show the file to the user before committing. Keep:
`permissions: contents: read`, `concurrency` with `cancel-in-progress: false`,
and `auto-rollback: "true"` for production.

Optionally add the scan-only workflow for pull requests (no secrets needed).

## 5. First run

1. Commit, push (or `gh workflow run deploy.yml`) and watch: `gh run watch`.
2. Read the job summary and, if needed, the `stackship-reports` artifact
   (`gh run download <run-id> -n stackship-reports`, then `<version>/summary.json`):
   - **❌ exit 1** → blocked before touching the server: security gate, a missing
     variable (add it to `STACKSHIP_ENV`), or connection/TLS/key problems.
   - **⚠️ exit 2** → deployed but unhealthy; logs are in the job output.
   - **🛑 exit 3** (scan) → blocking findings: fix as in local mode (upgrade, or a
     justified `.trivyignore` / `.zap/rules.tsv` entry committed to the repo).
3. `allow-vulns` exists as an input, but it must be a deliberate, reviewed change
   with a real reason — never a default.

## Rules

- Never print or echo secrets in workflow steps; never commit them.
- Pin `Anvid31/stackship` to a release tag (`@v1`) or a commit SHA.
- No deploy jobs on `pull_request` from forks.
- Don't set `allow-vulns` without the user's explicit decision.
