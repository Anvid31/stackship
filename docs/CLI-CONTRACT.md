# CLI reference

This is the public interface that the **skills**, the **GitHub Action** and the
**README** rely on. Any change here must be reflected in all three
(`scripts/sync-skill-refs.sh` copies this file into each skill).

## Commands

| Command | What it does | Touches the server |
|---|---|---|
| `stackship setup` | Interactive: adds a Portainer server (URL, TLS pinning, confirmation, API key) to `~/.stackship/config.json`. Run once per machine and server. | reads only |
| `stackship init` | Creates `stackship.json` with every default and adds `.stackship/` and `.env.deploy` to `.gitignore`. Never overwrites. | no |
| `stackship plan` | Shows what was detected (built/external images, ports, profiles, warnings), where each variable comes from, and the exact stack that would be sent. | no |
| `stackship diff` | Compares the stack on the server with the one a deploy would send: a diff of the stack file, plus the names of the variables that are new, changed, missing, kept or unused. Variable values are never shown, but values written directly in the compose file are. Doesn't compare the code inside the images. | reads only |
| `stackship scan` | Trivy (code) → build → Trivy (images) → local smoke test → ZAP. Writes the report. | no |
| `stackship scan --url URL` | Only ZAP, against a published app: follows its links and checks the responses, without attacking. Doesn't build, run Trivy or scan the API. Uses the project's ZAP policy and `.zap/rules.tsv`; the report goes to `.stackship/reports/url-<host>-<date>/`. | requests to the app |
| `stackship ui` | Opens a local page with the security reports of every scanned version. Read-only, served on `127.0.0.1` until Ctrl+C. | no |
| `stackship` / `stackship deploy` | Everything in `scan`, then uploads the images and creates/updates the stack, checks it on the server and prunes old versions. | yes |
| `stackship status` | Current and previous version, security result, containers, versions available on the server. | reads only |
| `stackship logs [SERVICE...]` | Last lines (100 by default) of each container of the stack, or only of the given services, including stopped containers. Doesn't follow new output. Prints what the app wrote, unfiltered: it may contain secrets. Exits `1` if the stack or a service doesn't exist, or if any log can't be read. | reads only |
| `stackship rollback [VERSION]` | Redeploys the previous version (or `VERSION`) with its own stack file, without uploading anything. Variables keep their current values. | yes |

## Flags

Common to `deploy`, `status`, `rollback`: `-C DIR` (project folder), `-t NAME`
(server from `setup`), `-y/--yes` (skip the confirmation prompt).
`diff` and `logs` accept `-C DIR` and `-t NAME`.
`plan`, `scan`, `ui`, `init` accept `-C DIR`.

| Flag | Commands | Meaning |
|---|---|---|
| `--json` | plan, diff, status | One JSON object on stdout; the text output goes to stderr. See [JSON output](#json-output). |
| `-n N` / `--tail N` | logs | Lines per container. Default: 100. |
| `--tag VERSION` | deploy, scan | Explicit version. Default: short git commit (`-dirty-<date>` if there are uncommitted changes). |
| `--allow-vulns "REASON"` | deploy | Deploy despite blocking findings. Reason + author (git email or `GITHUB_ACTOR`) go to the report and to the stack's `DEPLOY_SCAN` variable. |
| `--skip-security` | deploy | No Trivy or ZAP (recorded as `disabled`). |
| `--no-trivy` / `--no-zap` | deploy, scan | Skip one tool. |
| `--full` | deploy, scan | ZAP active scan instead of baseline. With `--url` it attacks the published app and may change its data: it always asks you to type the domain, so it needs a terminal. |
| `--url URL` | scan | Scan this published app instead of the local copy. Not with `--no-zap`, `--tag` or `--keep-local`. `zap_mode: full` in `stackship.json` is ignored here; only `--full` attacks. |
| `--skip-local` | deploy | Don't build or start locally (Trivy still runs; ZAP can't). |
| `--keep-local` | deploy, scan | Leave the local containers running. |
| `--port N` | ui | Local port. Default: any free port. |
| `--no-open` | ui | Print the URL without opening a browser. |
| `--auto-rollback` | deploy | If the new version is unhealthy on the server, go back automatically to the previous stack file, images and variables. |
| `--env-override` | deploy, diff | `.env.deploy` replaces variables already set on the server (`diff` only shows the effect). |

## Servers

Resolution order:

1. `-t NAME` → that server from `~/.stackship/config.json`.
2. `PORTAINER_URL` set → a server defined only by environment variables (CI).
3. The default server from `setup`.

| Environment variable | Meaning |
|---|---|
| `PORTAINER_URL` | Portainer URL (enables the environment-only server). |
| `PORTAINER_API_KEY` | API key for any server. `PORTAINER_API_KEY_<NAME>` overrides it for one server (`prod-eu` → `PORTAINER_API_KEY_PROD_EU`). |
| `PORTAINER_TLS_FINGERPRINT` | Pinned SHA-256 of the certificate (`AB:CD:…` or plain hex). |
| `PORTAINER_ENDPOINT_ID` | Portainer environment ID, when there are several. |
| `PORTAINER_VERIFY_TLS` | `true` to validate against the system CAs even if a fingerprint is set. Without a fingerprint the CAs are always used. |
| `STACKSHIP_ZAP_AUTH` | Value ZAP sends to the local app to scan behind login, e.g. `Bearer <token>`. Sent only to the local app. Never put it in `stackship.json`. |
| `STACKSHIP_ZAP_AUTH_HEADER` | Header name for that value. Default: `Authorization` (use `Cookie` for session cookies). |
| `STACKSHIP_ZAP_URL_AUTH` | The same, for `scan --url`: sent to that host (and hosts whose name contains it). `STACKSHIP_ZAP_AUTH` is never sent there. |
| `STACKSHIP_ZAP_URL_AUTH_HEADER` | Header name for that value. Default: `Authorization`. |
| `STACKSHIP_ENV_FILE` | Path that replaces `env_deploy_file` (the action uses it to keep secrets out of the build context). |

## Project files

| File | Purpose | Commit it? |
|---|---|---|
| `stackship.json` | Project settings (optional; see below). | yes |
| `.env.deploy` | Real values for the server's stack variables. List it in `.dockerignore` if a Dockerfile does `COPY . .`. | **no** |
| `.trivyignore` | Accepted CVEs, each with a justification comment. | yes |
| `.zap/rules.tsv` | `pluginid<TAB>IGNORE\|INFO\|WARN\|FAIL<TAB>(justification)` | yes |
| `.stackship/` | Work folder: reports per version, last image package. | **no** |

`stackship.json` keys: `stack_name`, `compose_file`, `target`, `skip_services`,
`ship_images` (`auto`/`always`/`never`), `health_paths` (`{"service": "/health"}`),
`health_timeout`, `bind_mounts` (`volume`/`keep`/`error`), `keep_versions`,
`env_deploy_file`, `require_clean_git`, `security` (`trivy_image`, `trivy_fail_on`,
`trivy_ignore_unfixed`, `trivy_secrets_block`, `trivy_misconfig_block`, `skip_paths`,
`zap_image`, `zap_fail_on`, `zap_mode`, `zap_minutes`, `zap_ajax_spider`,
`zap_targets`, `zap_api_specs`, `zap_timeout_minutes`). `stackship init` writes
them all with their defaults.

Stack variable precedence: value already on the server → `.env.deploy` → shell
environment (for variables also defined locally) → local `.env` / `env_file` values (flagged `[!]`; refused on servers
with confirmation).

## JSON output

For scripts and AI agents. New keys may be added; existing ones don't change meaning.

- `stackship plan --json`: `stack_name`, `compose_file`, `build`, `images`, `skipped`,
  `profiles`, `ports`, `variables` (`name`, `source`, `status`: `ok` / `development` /
  `missing`), `warnings`, `errors`. Never includes variable values. Compose errors still
  exit `1`, with the details in `errors`. It doesn't include the generated stack.
- `stackship diff --json`: `stack_name`, `target`, `exists`, `version` (on the server, or `null`),
  `changes` (`true` if the stack file or its variables would change, or a variable is missing),
  `services` (`added`, `removed`, `changed`), `sections` (other top-level keys that change, such
  as `volumes`) and `variables`, lists of names: `new`, `changed`, `missing`, `kept` (`.env.deploy`
  has another value, but the server's wins) and `unused`. Never includes values or the diff text.
  The exit code is `0` with or without changes.
- `stackship status --json`: `stack_name`, `target`, `exists` and, if it exists, `version`,
  `previous_version`, `security`, `containers` (`service`, `healthy`, `status`),
  `available_versions`.
- `.stackship/reports/<version>/summary.json`, written by `scan` and `deploy` next to
  `summary.html`: `project`, `version`, `status` (`ok`/`warn`/`fail`/`error`), `allowed_by`
  and `results`, one per tool and target: `tool`, `target`, `status`, `summary`, `report`
  (file in the same folder, or `null`), `blocking` (`kind`, `sev`, `id`, `detail`, `where`,
  `url`…) and `non_blocking` (a count).
  Not written if the build or the smoke test fails first (exit `1`).

Other failures (configuration, connection) print `ERROR: …` on stderr and may leave stdout empty.

## Without a terminal

`setup`, `scan --url --full`, and `deploy`/`rollback` on servers with confirmation, ask questions. With no
interactive input (CI, AI agents) they stop with exit code `1` and change nothing.
`--yes` skips the deploy confirmation: use it only if the person responsible approved
that deployment.

## Default security policy

- **Blocks:** CRITICAL/HIGH vulnerabilities **with a fix available**, secrets in
  the code, ZAP **High** alerts, and any tool that could not run.
- **Warns:** unfixed vulnerabilities, Medium/Low, Dockerfile misconfigurations.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Error or blocked (security, compose, variables, config) — **the server was not touched** |
| `2` | Deployed, but the new version is not healthy on the server (rolled back if `--auto-rollback`) |
| `3` | `scan` only: blocking findings or a tool that could not run |
| `130` | Cancelled (Ctrl+C) |
