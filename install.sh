#!/usr/bin/env bash
# stackship installer
#
#   curl -fsSL https://raw.githubusercontent.com/Anvid31/stackship/main/install.sh | bash
#
# Options (after `bash -s --` when piping):
#   --ref REF          git tag/branch to install (default: main)
#   --no-skills        install only the CLI
#   --skills-only      install only the agent skills
#   --skills-dir DIR   where to put skills (default: ~/.claude/skills)
set -euo pipefail

REPO="Anvid31/stackship"
REF="main"
INSTALL_CLI=1
INSTALL_SKILLS=1
SKILLS_DIR="${HOME}/.claude/skills"

usage() {
  cat <<'USAGE'
Usage: install.sh [--ref REF] [--no-skills | --skills-only] [--skills-dir DIR]
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF="$2"; shift 2 ;;
    --no-skills) INSTALL_SKILLS=0; shift ;;
    --skills-only) INSTALL_CLI=0; shift ;;
    --skills-dir) SKILLS_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m  %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx\033[0m  %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1; }

# --- CLI ---------------------------------------------------------------------
if [ "$INSTALL_CLI" = 1 ]; then
  need python3 || die "python3 is required (3.9+)."
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)' \
    || die "Python 3.9+ is required (found $(python3 -V))."

  if ! need pipx; then
    say "pipx not found — installing it for this user"
    if need apt-get && [ -w /var/lib/dpkg ] 2>/dev/null; then
      apt-get install -y pipx
    elif need brew; then
      brew install pipx
    else
      python3 -m pip install --user pipx 2>/dev/null \
        || python3 -m pip install --user --break-system-packages pipx \
        || die "Could not install pipx. Install it manually: https://pipx.pypa.io"
    fi
    python3 -m pipx ensurepath >/dev/null 2>&1 || true
    export PATH="$HOME/.local/bin:$PATH"
  fi

  say "Installing stackship ($REF) with pipx"
  pipx install --force "git+https://github.com/${REPO}@${REF}"
fi

# --- Skills ------------------------------------------------------------------
if [ "$INSTALL_SKILLS" = 1 ]; then
  say "Installing agent skills into $SKILLS_DIR"
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  curl -fsSL "https://codeload.github.com/${REPO}/tar.gz/${REF}" | tar -xz -C "$tmp"
  src="$(find "$tmp" -maxdepth 2 -type d -name skills | head -n1)"
  [ -n "$src" ] || die "skills/ folder not found in the downloaded archive."
  mkdir -p "$SKILLS_DIR"
  for d in "$src"/*/; do
    name="$(basename "$d")"
    rm -rf "${SKILLS_DIR:?}/$name"
    cp -R "$d" "$SKILLS_DIR/$name"
    echo "    - $name"
  done
fi

# --- Done --------------------------------------------------------------------
echo
say "Done."
[ "$INSTALL_CLI" = 1 ] && echo "    stackship --version   # if not found, open a new shell (PATH was updated)"
need docker || warn "Docker not found — stackship needs Docker (Trivy and ZAP run as containers)."
need docker && ! docker compose version >/dev/null 2>&1 && warn "docker compose not found — stackship needs Compose v2."
echo "    Next: stackship setup   then, in your project:  stackship plan"
