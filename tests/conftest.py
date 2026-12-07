from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml

from stackship import cli


@pytest.fixture
def project(tmp_path, monkeypatch):
    """Factory: writes a compose file (+ extra files) and returns the loaded project config."""
    monkeypatch.setattr(cli, "GLOBAL_DIR", tmp_path / "home" / ".stackship")
    monkeypatch.setattr(cli, "GLOBAL_CFG", tmp_path / "home" / ".stackship" / "config.json")
    for var in ("PORTAINER_URL", "PORTAINER_API_KEY", "PORTAINER_ENDPOINT_ID", "PORTAINER_TLS_FINGERPRINT"):
        monkeypatch.delenv(var, raising=False)

    def make(compose: dict, files: dict | None = None, name: str = "my-app"):
        base = tmp_path / name
        base.mkdir(exist_ok=True)
        (base / "docker-compose.yml").write_text(yaml.safe_dump(compose))
        for rel, content in (files or {}).items():
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                p.mkdir(exist_ok=True)
            else:
                p.write_text(textwrap.dedent(content))
        return cli.load_project(base)

    return make


@pytest.fixture
def base_of():
    return lambda cfg: Path(cfg["_base"])
