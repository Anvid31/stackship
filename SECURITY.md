# Security policy

stackship handles Portainer API keys and decides what reaches your servers, so
security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting:
*Security* tab → *Report a vulnerability*. You should get a first reply within
7 days.

## Supported versions

Only the latest minor release receives security fixes.

## Design principles

- The Portainer API key is never logged. It is read from `PORTAINER_API_KEY`
  or, only if the user enters it in `stackship setup`, stored in
  `~/.stackship/config.json` with `0600` permissions.
- TLS verification is never disabled; self-signed certificates are trusted by
  pinned SHA-256 fingerprint.
- Scanner images are pinned to explicit versions (never `latest`); third-party
  GitHub Actions are pinned by commit SHA in releases.
- If a scanner cannot run, the deploy is blocked: unverified means not deployed.
- A published app (`scan --url`) is only attacked with `--full` and after typing its
  domain, and never receives the credential of the local app.
- Overriding the security gate (`--allow-vulns`) requires a reason, which is
  recorded with the deployed version.
