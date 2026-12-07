#!/usr/bin/env bash
# Copies docs/CLI-CONTRACT.md into each skill's references/cli.md, so every skill
# is self-contained when installed on its own.
#   scripts/sync-skill-refs.sh          # write
#   scripts/sync-skill-refs.sh --check  # fail if out of date (CI)
set -euo pipefail
cd "$(dirname "$0")/.."

src="docs/CLI-CONTRACT.md"
status=0
for skill in skills/*/; do
  dest="${skill}references/cli.md"
  if [ "${1:-}" = "--check" ]; then
    if ! cmp -s "$src" "$dest"; then
      echo "out of date: $dest (run scripts/sync-skill-refs.sh)"; status=1
    fi
  else
    mkdir -p "${skill}references"
    cp "$src" "$dest"
    echo "updated $dest"
  fi
done
exit "$status"
