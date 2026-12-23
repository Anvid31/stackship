<div align="center">

# 🚢 stackship

**Deploy any docker-compose project to Portainer CE — only after it passes a local security gate.**

Build · smoke-test · scan with Trivy + OWASP ZAP · ship to Portainer through its API.
No registry, no CI required. Works from your laptop or from GitHub Actions.

[![CI](https://github.com/Anvid31/stackship/actions/workflows/ci.yml/badge.svg)](https://github.com/Anvid31/stackship/actions/workflows/ci.yml)
[![E2E](https://github.com/Anvid31/stackship/actions/workflows/e2e.yml/badge.svg)](https://github.com/Anvid31/stackship/actions/workflows/e2e.yml)
[![PyPI](https://img.shields.io/pypi/v/stackship-portainer)](https://pypi.org/project/stackship-portainer/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Español](README.es.md)

</div>

![How stackship works: the compose project is scanned, built and tested on your machine or CI runner. If the security gate blocks, it stops and the server is untouched. If it passes, images and stack go to Portainer through its API, followed by a health check and, if needed, a rollback.](https://raw.githubusercontent.com/Anvid31/stackship/main/docs/images/how-it-works.png)

![Terminal demo: stackship blocks a deploy because of two HIGH CVEs in gunicorn; after updating it, the deploy passes and the app is healthy on Portainer.](https://raw.githubusercontent.com/Anvid31/stackship/main/docs/images/demo.gif)

## Why

Most Portainer deploy tools assume a CI pipeline, a container registry and a
Portainer reachable from the internet. Plenty of teams have none of that: an
on-premise server, a private network, sometimes no CI allowed — and a manual
routine of `docker save`, uploading `.tar` files and pasting YAML into the UI.

stackship turns that routine into one command and adds the checks a manual
deploy usually skips:

- **Reads your existing compose file.** No templates: `build:` services become
  versioned images, `env_file` entries become stack variables, relative folders
  become named volumes, and anything that can't work on the server (file mounts,
  `configs: file:`, WSL paths) is flagged before you deploy.
- **Local security gate.** Trivy scans code, secrets, Dockerfiles and the built
  images; OWASP ZAP scans the running app (and its OpenAPI, auto-detected).
  Fixable CRITICAL/HIGH CVEs, secrets or ZAP High alerts block the deploy.
- **No registry.** Images are streamed straight into Portainer's Docker endpoint;
  external images (postgres, redis…) are sent only if the server doesn't have them.
- **Real versions.** Every deploy is the git commit — never `latest` — with
  health checks on the server, one-command rollback (or automatic), and pruning.
- **Evidence.** An HTML security report per version, and the result recorded in
  the stack itself (`DEPLOY_SCAN`), including who overrode the gate and why.
- **Safe by default.** Self-signed Portainer certificates are trusted by pinned
  SHA-256 fingerprint, never by turning verification off. Servers can require
  typed confirmation and refuse development values.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/Anvid31/stackship/main/install.sh | bash
```

Installs the CLI with `pipx` and the [agent skills](#agent-skills). Or just the
CLI: `pipx install stackship-portainer`.

> The `stackship` package on PyPI is an unrelated project.

You need Python 3.9+, Docker with `docker compose`, and git (recommended).
**Trivy and ZAP are not installed**: they run from their official Docker images.

## Quick start

```bash
stackship setup        # once per machine: Portainer URL, TLS pinning, API key
cd my-project
stackship init         # optional: stackship.json with every default
stackship plan         # what was detected and the exact stack it would send
stackship diff         # what a deploy would change in the stack on the server
stackship scan         # build + smoke test + Trivy + ZAP, no deploy
stackship              # the same checks as scan, then deploy
```

| Command | What it does |
|---|---|
| `stackship` | Full flow; the version is the git commit |
| `stackship diff` | What a deploy would change in the stack on the server; changes nothing |
| `stackship scan [--full]` | Local tests and security only; exit code 3 if something blocks. `--full` = ZAP active scan |
| `stackship scan --url URL` | Passive ZAP scan of an app that is already published |
| `stackship ui` | Browse the security reports of every scanned version in a local, read-only page |
| `stackship --allow-vulns "reason"` | Deploy despite blocking findings; reason and author are recorded |
| `stackship --auto-rollback` | If the new version is unhealthy on the server, go back automatically |
| `stackship -t production` | Deploy to another configured server |
| `stackship status` | Current/previous version, security result, containers, versions on the server |
| `stackship logs [service...]` | Recent logs of the stack's containers on the server (`-n` = lines per container) |
| `stackship rollback [version]` | Back to the previous (or a given) version, without uploading anything |

Full reference: [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md).

## GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: Anvid31/stackship@v1
  with:
    portainer-url: ${{ secrets.PORTAINER_URL }}
    portainer-api-key: ${{ secrets.PORTAINER_API_KEY }}
    env: ${{ secrets.STACKSHIP_ENV }}   # your .env.deploy
    auto-rollback: "true"
```

Complete workflows: [deploy on push](examples/workflows/deploy.yml) ·
[scan pull requests](examples/workflows/pr-check.yml). Portainer on a private
network? Use a self-hosted runner inside it — see the
[Actions reference](skills/stackship-actions/references/workflow.md).

Outside CI, the same environment variables work anywhere:
`PORTAINER_URL`, `PORTAINER_API_KEY`, `PORTAINER_TLS_FINGERPRINT`, `PORTAINER_ENDPOINT_ID`.

## Agent skills

Two skills let an AI coding agent set everything up and interpret the results:

| Skill | Does |
|---|---|
| `stackship-local` | Checks the machine, guides `setup`, reads `plan`, fixes blocked scans and deploys. |
| `stackship-actions` | Picks the runner, creates the secrets, writes the workflow, debugs the first run. |

**Claude Code:**

```
/plugin marketplace add Anvid31/stackship
/plugin install stackship@stackship
```

Other agents that read `SKILL.md` folders: the installer copies them to
`~/.claude/skills` (change it with `--skills-dir`).

For agents and scripts, `plan`, `diff` and `status` accept `--json`, and every scan writes a
`summary.json`: [formats](docs/CLI-CONTRACT.md#json-output).

## Security

| Step | Tool | Looks for |
|---|---|---|
| Before the build | **Trivy fs** | Vulnerable dependencies (`requirements.txt`, `package-lock.json`, `poetry.lock`…), **secrets** in the code, Dockerfile misconfigurations |
| After the build | **Trivy image** | OS packages and libraries **inside** each built image |
| App running | **ZAP baseline** | Security headers, cookies, information disclosure… on every published HTTP port |
| App running | **ZAP API scan** | Every endpoint, when the service exposes OpenAPI/Swagger (auto-detected) |

By default everything runs against your **local** copy, so ZAP's active mode (`--full`, which
sends SQLi/XSS payloads) only touches your local database.

**Default policy** (configurable in `stackship.json` → `security`):
blocks fixable CRITICAL/HIGH vulnerabilities, secrets, ZAP High alerts and any
tool that could not run — if it couldn't be verified, it isn't deployed. Unfixed
vulnerabilities, Medium/Low and Dockerfile misconfigurations are warnings.

**Justified exceptions**, versioned with the project:

```
# .trivyignore
# CVE-2023-0001: the affected function is not used; revisit with 2.1 (Jane, 2026-11)
CVE-2023-0001
```

```
# .zap/rules.tsv — pluginid <TAB> IGNORE|INFO|WARN|FAIL <TAB> (justification)
10038	IGNORE	(CSP is added by the reverse proxy, not the app)
40012	WARN	(false positive: the parameter is escaped in the template, reviewed 2026-11)
10020	FAIL	(anti-clickjacking is mandatory in this project)
```

**Reports**: `.stackship/reports/<version>/summary.html` (and `summary.json`) plus the raw Trivy JSON and
ZAP HTML/JSON. The last 20 versions are kept. `stackship ui` shows them all in the browser;
on a remote machine use `stackship ui --no-open --port 8123` and an SSH tunnel
(`ssh -L 8123:127.0.0.1:8123 HOST`).

Good to know:

- **ZAP reaches your app as `host.docker.internal`.** If your framework validates
  the host (Django `ALLOWED_HOSTS`, Vite `server.allowedHosts`…), allow it locally,
  or ZAP will only see HTTP 400s.
- **Authenticated areas:** by default ZAP sees what an anonymous user sees. Give it a
  test credential of your **local** app and it sends it on every request:
  `STACKSHIP_ZAP_AUTH="Bearer <token>" stackship scan` (for a session cookie add
  `STACKSHIP_ZAP_AUTH_HEADER=Cookie`). There is no login flow, so use a token that
  outlives the scan, and check the report lists your protected URLs: an expired
  token doesn't fail the scan.
- **Published apps:** `stackship scan --url https://app.example.com` checks what your local
  copy can't show: the headers, cookies and TLS redirects your reverse proxy adds. It is passive,
  but it does follow links, so with a credential use a test account with few permissions.
  That credential goes in `STACKSHIP_ZAP_URL_AUTH`; the local one is never sent there.
  Adding `--full` sends real attacks that can change data: it asks you to type the domain
  first. Only scan apps you are authorized to test.
- **Trivy needs internet** the first time and to update its database. Behind a
  proxy that blocks it you'll get an `ERROR`, and the deploy stops.
- **Secrets in git history** aren't detected (only the current code). If one was
  ever committed, rotate it.
- The Trivy image is **pinned** (never `latest`) after the March 2026 supply-chain
  attack on Trivy releases ([CVE-2026-33634](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).

## How the stack is generated

- `build:` → image `<stack>-<service>:${DEPLOY_TAG}`; `DEPLOY_TAG` and
  `DEPLOY_PREV_TAG` live in the stack's variables, which is what makes rollback
  instant. `DEPLOY_HISTORY` keeps the stack file of the replaced versions (compressed),
  so a rollback also undoes compose changes. It doesn't undo database migrations.
- `env_file:` → stack variables. Values: **server** (already in Portainer) →
  `.env.deploy` → local values (warned; refused on servers with confirmation).
- Relative folder bind mounts → named volumes (`bind_mounts: volume | keep | error`).
- Services with `profiles:` aren't started or checked; `restart: "no"` /
  `on-failure` services may exit with 0 (migrations, init jobs).

## Exit codes

`0` ok · `1` error or blocked, **server untouched** · `2` deployed but unhealthy ·
`3` (`scan`) blocking findings

## Contributing

Issues and PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Juan David Mendoza Díaz
