# Contributing

Thanks for helping! Bug reports, docs fixes and features are all welcome.

## Setup

```bash
git clone https://github.com/Anvid31/stackship && cd stackship
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

Tests must not need a real Portainer, Docker daemon, Trivy or ZAP: use the fakes
in `tests/`.

## Rules of thumb

- The public interface is [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md). If you
  change a command, flag or exit code, update the contract, both skills and
  `action.yml` in the same PR.
- Never weaken a default safety check; add an explicit, logged opt-out instead.
- Keep examples generic (`example.com`, `my-app`).
- One topic per PR, with a line in `CHANGELOG.md` under *Unreleased*.
