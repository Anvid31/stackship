"""Console output, subprocess helper and the shared error type."""

from __future__ import annotations

import subprocess
import sys

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except Exception:  # noqa: S110 - best effort on odd terminals
        pass


class DeployError(Exception):
    """Expected failure: printed as 'ERROR: ...' and exits with code 1."""


def step(msg: str) -> None:
    print(f"\n==> {msg}", flush=True)


def info(msg: str = "") -> None:
    print(f"    {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"    [!] {msg}", flush=True)


def run(cmd, capture=False, cwd=None, check=True, quiet=False):
    if not quiet:
        info("$ " + " ".join(str(c) for c in cmd))
    try:
        res = subprocess.run(
            [str(c) for c in cmd], cwd=cwd, check=False,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True, encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        raise DeployError(f"Command '{cmd[0]}' not found. Is it installed and on the PATH?") from None
    if check and res.returncode != 0:
        if capture:
            print((res.stdout or "") + (res.stderr or ""))
        raise DeployError(f"Failed (exit code {res.returncode}): {' '.join(str(c) for c in cmd)}")
    return res
