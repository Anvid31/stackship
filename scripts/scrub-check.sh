#!/usr/bin/env bash
# Pre-publish check: finds secrets and any term that must not appear in the public
# repo (company names, internal hosts, IPs, project names…).
#
# Put one case-insensitive regex per line in .scrub-patterns (git-ignored, local only):
#   my-company
#   internal\.example\.corp
#   10\.\d+\.\d+\.\d+
#
#   scripts/scrub-check.sh            # working tree
#   scripts/scrub-check.sh --history  # also every commit (run before the first push)
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
patterns=".scrub-patterns"

echo "== Private patterns ($patterns)"
if [ -f "$patterns" ]; then
  while IFS= read -r p || [ -n "$p" ]; do
    [ -z "$p" ] && continue
    case "$p" in \#*) continue ;; esac
    if grep -rInP -i --exclude-dir=.git --exclude-dir=.venv --exclude="$patterns" -- "$p" . ; then
      echo "   ^ matches: $p"; fail=1
    fi
    if [ "${1:-}" = "--history" ] && git rev-parse HEAD >/dev/null 2>&1; then
      if git log -p --all | grep -inP -- "$p" >/dev/null; then
        echo "   in git history: $p"; fail=1
      fi
    fi
  done < "$patterns"
else
  echo "   (no $patterns file — skipping; create one before publishing)"
fi

echo "== Generic secret patterns"
generic='(api[_-]?key|secret|token|passw(or)?d)\s*[:=]\s*["'\'']?[A-Za-z0-9_\-/+=]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ptr_[A-Za-z0-9+/=]{20,}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}'
if grep -rInP -i --exclude-dir=.git --exclude-dir=.venv --exclude="scrub-check.sh" -- "$generic" . ; then
  fail=1
fi

echo "== Private IPv4 addresses"
if grep -rInP --exclude-dir=.git --exclude-dir=.venv -- '\b(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b' . ; then
  echo "   ^ review: private IPs should not appear in examples"; fail=1
fi

if command -v gitleaks >/dev/null; then
  echo "== gitleaks"
  gitleaks detect --no-banner --redact ${1:+--log-opts=--all} || fail=1
else
  echo "== gitleaks not installed — CI will run it"
fi

if [ "$fail" = 0 ]; then echo "OK — nothing found"; else echo "FOUND ISSUES — fix before publishing"; fi
exit "$fail"
