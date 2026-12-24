# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/).

## [1.4.1] - 2026-12-24

### Changed
- The GitHub Action uses `setup-python` v7 and `upload-artifact` v7, which run on Node.js 24.
  Self-hosted runners need version 2.327.1 or later.

### Fixed
- The ZAP image is pinned to 2.17.1 by digest instead of the moving `stable` tag, as
  `SECURITY.md` promises. Override it with `zap_image` in `stackship.json`.

## [1.4.0] - 2026-12-23

### Added
- `stackship logs [SERVICE...]`: recent logs of the stack's containers on the server.
- `stackship scan --url URL`: passive ZAP scan of a published app, with its own credential
  (`STACKSHIP_ZAP_URL_AUTH`). `--full` attacks it, after typing the domain.

## [1.3.0] - 2026-12-23

### Added
- `stackship diff`: what a deploy would change in the stack on the server, with `--json`.
- `stackship ui`: a local, read-only page with the security reports of every scanned version.

### Fixed
- `rollback` and `--auto-rollback` restore the stack file of the version they go back to, not
  only its images. Replaced stack files are kept in the stack's `DEPLOY_HISTORY` variable.
  `--auto-rollback` also restores the variables; `rollback` keeps the current ones.

## [1.2.0] - 2026-12-21

### Added
- `--json` for `plan` and `status`, and a `summary.json` next to each security report,
  so scripts and AI agents don't have to parse text or HTML.

### Changed
- Agent skills: JSON output, long-running commands, confirmations and scanning behind login.

### Fixed
- `setup` and confirmations without a terminal stop with a clear error instead of a traceback.

## [1.1.0] - 2026-12-21

### Added
- Scan behind login: `STACKSHIP_ZAP_AUTH` (and `STACKSHIP_ZAP_AUTH_HEADER`) make ZAP
  send a test credential to the local app.

## [1.0.1] - 2026-12-20

### Changed
- README: how-it-works diagram and terminal demo, now also shown on PyPI.

## [1.0.0] - 2026-12-07

First public release, based on the author's internal tool (3.1).

### Added
- `setup`, `init`, `plan`, `scan`, `deploy`, `status`, `rollback`.
- Local security gate: Trivy (code, secrets, Dockerfile, images) and OWASP ZAP
  (baseline/full + OpenAPI scan), with justified exceptions and per-version HTML reports.
- Portainer TLS pinning by SHA-256 fingerprint; confirmation and dev-value refusal
  for protected servers; `--allow-vulns` records reason and author.
- Environment-only server configuration (`PORTAINER_URL`, …) for CI and containers.
- GitHub Action `Anvid31/stackship@v1`, agent skills (`stackship-local`,
  `stackship-actions`) with a Claude Code plugin manifest, one-command installer.
- Unit tests, a fake-Portainer end-to-end test and a real Portainer CE E2E workflow.

### Changed
- CLI messages, reports and code in English.
- Trivy image pinned to a known-good version instead of `latest`.
