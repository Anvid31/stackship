import json
import os
import stat
import subprocess
import sys

import pytest

from stackship import __version__, cli
from stackship.common import DeployError

from . import fake_portainer
from .fake_portainer import API_KEY

FAKE_DOCKER = """#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if args[:2] == ["image", "inspect"]:
    sys.exit(0)
if args[0] == "save":
    open(args[args.index("-o") + 1], "wb").write(b"fake-tar" * 100)
    sys.exit(0)
if args[0] == "pull":
    sys.exit(0)
sys.exit(1)
"""


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def server():
    srv, state, url = fake_portainer.start()
    yield state, url
    srv.shutdown()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A committed project with one built service and one external image, plus a fake docker on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(cli, "GLOBAL_CFG", tmp_path / "home" / "config.json")
    for var in ("PORTAINER_URL", "PORTAINER_API_KEY", "PORTAINER_ENDPOINT_ID", "PORTAINER_TLS_FINGERPRINT"):
        monkeypatch.delenv(var, raising=False)

    base = tmp_path / "shop"
    base.mkdir()
    (base / "docker-compose.yml").write_text(
        "services:\n"
        "  web:\n    build: .\n    environment:\n      DATABASE_URL: ${DATABASE_URL}\n"
        "  cache:\n    image: redis:7\n"
        "  migrate:\n    build: .\n    restart: \"no\"\n")
    (base / ".gitignore").write_text(".stackship/\n.env.deploy\n")
    (base / ".env.deploy").write_text("DATABASE_URL=postgres://db/shop\n")
    git(base, "init", "-q")
    git(base, "-c", "user.email=dev@example.com", "-c", "user.name=Dev", "add", ".")
    git(base, "-c", "user.email=dev@example.com", "-c", "user.name=Dev", "commit", "-qm", "init")
    return base


def deploy(base, *extra):
    return cli.main(["deploy", "-C", str(base), "--skip-local", "--skip-security", *extra])


def head(base):
    return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=base, capture_output=True, text=True,
                          check=True).stdout.strip()


def test_version_flag(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_deploy_update_status_and_rollback(repo, server, monkeypatch, capsys):
    state, url = server
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)
    v1 = head(repo)
    state.pending_images = [f"shop-web:{v1}", f"shop-migrate:{v1}"]

    # first deploy: creates the stack, uploads own images + redis (not on the server yet)
    assert deploy(repo) == 0
    stack = state.stacks[1]
    env = {e["name"]: e["value"] for e in stack["Env"]}
    assert env["DEPLOY_TAG"] == v1 and env["DATABASE_URL"] == "postgres://db/shop"
    assert env["DEPLOY_SCAN"] == "disabled"
    assert "shop-web:${DEPLOY_TAG}" in stack["file"] and "build" not in stack["file"]
    assert len(state.uploads) == 1

    # second deploy on a new commit: updates the stack and records the previous version
    (repo / "README.md").write_text("v2")
    git(repo, "-c", "user.email=dev@example.com", "-c", "user.name=Dev", "add", ".")
    git(repo, "-c", "user.email=dev@example.com", "-c", "user.name=Dev", "commit", "-qm", "v2")
    v2 = head(repo)
    state.images.add("redis:7")
    state.pending_images = [f"shop-web:{v2}", f"shop-migrate:{v2}"]
    assert deploy(repo) == 0
    env = {e["name"]: e["value"] for e in state.stacks[1]["Env"]}
    assert (env["DEPLOY_TAG"], env["DEPLOY_PREV_TAG"]) == (v2, v1)
    assert "already on the server" in capsys.readouterr().out

    assert cli.main(["status", "-C", str(repo)]) == 0
    out = capsys.readouterr().out
    assert f"current version:  {v2}" in out and f"previous version: {v1}" in out
    assert cli.main(["status", "-C", str(repo), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["exists"], data["version"], data["previous_version"]) == (True, v2, v1)
    assert data["containers"] and all(c["healthy"] for c in data["containers"])

    assert cli.main(["rollback", "-C", str(repo)]) == 0
    env = {e["name"]: e["value"] for e in state.stacks[1]["Env"]}
    assert env["DEPLOY_TAG"] == v1


def test_unhealthy_server_returns_2_and_auto_rollback(repo, server, monkeypatch):
    state, url = server
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)
    monkeypatch.setitem(cli.PROJECT_DEFAULTS, "health_timeout", 1)
    v1 = head(repo)
    state.pending_images = [f"shop-web:{v1}", f"shop-migrate:{v1}"]
    assert deploy(repo) == 0
    git(repo, "-c", "user.email=dev@example.com", "-c", "user.name=Dev", "commit", "--allow-empty", "-qm", "v2")
    state.unhealthy = {"web"}
    assert deploy(repo, "--tag", "broken", "--auto-rollback") == 2
    env = {e["name"]: e["value"] for e in state.stacks[1]["Env"]}
    assert env["DEPLOY_TAG"] == v1


def commit_all(base, message):
    git(base, "add", ".")
    git(base, "-c", "user.email=dev@example.com", "-c", "user.name=Dev", "commit", "-qm", message)


def server_env(state):
    return {e["name"]: e["value"] for e in state.stacks[1]["Env"]}


@pytest.fixture
def two_versions(repo, server, monkeypatch):
    """v1 is deployed; v2, committed but not deployed, changes a command and adds a built service."""
    state, url = server
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)
    monkeypatch.setitem(cli.PROJECT_DEFAULTS, "health_timeout", 1)
    v1 = head(repo)
    state.pending_images = [f"shop-web:{v1}", f"shop-migrate:{v1}"]
    assert deploy(repo) == 0
    compose = repo / "docker-compose.yml"
    compose.write_text(compose.read_text() + "    command: migrate --v2\n  worker:\n    build: .\n")
    commit_all(repo, "v2")
    v2 = head(repo)
    state.pending_images = [f"shop-{s}:{v2}" for s in ("web", "migrate", "worker")]
    return repo, state, v1, v2


def test_rollback_restores_the_stack_file_of_that_version(two_versions):
    repo, state, v1, v2 = two_versions
    file_v1 = state.stacks[1]["file"]
    assert deploy(repo) == 0
    file_v2 = state.stacks[1]["file"]
    assert "worker" in file_v2 and "worker" not in file_v1

    # shop-worker:v1 never existed: only the images of the v1 stack matter
    assert cli.main(["rollback", "-C", str(repo)]) == 0
    assert (state.stacks[1]["file"], server_env(state)["DEPLOY_TAG"]) == (file_v1, v1)
    # and forward again
    assert cli.main(["rollback", "-C", str(repo), v2]) == 0
    assert (state.stacks[1]["file"], server_env(state)["DEPLOY_TAG"]) == (file_v2, v2)


def test_auto_rollback_restores_stack_file_and_variables(two_versions):
    repo, state, _v1, _v2 = two_versions
    file_v1, env_v1 = state.stacks[1]["file"], server_env(state)
    (repo / ".env.deploy").write_text("DATABASE_URL=postgres://wrong/shop\n")
    state.unhealthy = {"worker"}
    assert deploy(repo, "--env-override", "--auto-rollback") == 2
    assert state.stacks[1]["file"] == file_v1
    assert server_env(state) == env_v1


def test_rollback_without_recorded_stack_file(two_versions, capsys):
    """Stacks deployed by an older stackship have no DEPLOY_HISTORY; a hand-edited one may be damaged."""
    repo, state, v1, _v2 = two_versions
    assert deploy(repo) == 0
    state.images.add(f"shop-worker:{v1}")
    for e in state.stacks[1]["Env"]:
        if e["name"] == "DEPLOY_HISTORY":
            e["value"] = "damaged"
    assert cli.main(["rollback", "-C", str(repo)]) == 0
    captured = capsys.readouterr()
    assert "was not recorded" in captured.out + captured.err
    assert server_env(state)["DEPLOY_TAG"] == v1


def test_rollback_stops_if_a_variable_is_gone(two_versions, capsys):
    repo, state, _v1, v2 = two_versions
    assert deploy(repo) == 0
    state.stacks[1]["Env"] = [e for e in state.stacks[1]["Env"] if e["name"] != "DATABASE_URL"]
    assert cli.main(["rollback", "-C", str(repo)]) == 1
    assert "DATABASE_URL" in capsys.readouterr().err
    assert server_env(state)["DEPLOY_TAG"] == v2


def test_history_is_bounded():
    history = {f"v{i}": f"file {i}" for i in range(9)}
    assert list(cli.read_history({"DEPLOY_HISTORY": cli.pack_history(history, 3)})) == ["v6", "v7", "v8"]
    big = {"old": os.urandom(60_000).hex(), "new": os.urandom(30_000).hex()}
    value = cli.pack_history(big, 5)
    assert len(value) <= 100_000 and list(cli.read_history({"DEPLOY_HISTORY": value})) == ["new"]


def test_failed_background_deployment_is_not_reported_as_done(repo, server, monkeypatch, capsys):
    """Recent Portainer versions (seen in 2.45) answer 200 and deploy later; the old containers look healthy meanwhile."""
    state, url = server
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)
    monkeypatch.setattr("stackship.portainer.time.sleep", lambda s: None)
    v1 = head(repo)
    state.pending_images = [f"shop-web:{v1}", f"shop-migrate:{v1}"]
    assert deploy(repo) == 0
    # lookup before deploying, deploying, failed | rollback: deploying, active
    state.deploy_statuses = [1, 3, 4, 3, 1]
    assert deploy(repo, "--tag", "broken", "--auto-rollback") == 2
    assert "port is already allocated" in capsys.readouterr().out
    assert state.deploy_statuses == []
    env = {e["name"]: e["value"] for e in state.stacks[1]["Env"]}
    assert env["DEPLOY_TAG"] == v1


def test_missing_variable_blocks_before_upload(repo, server, monkeypatch, capsys):
    state, url = server
    (repo / ".env.deploy").unlink()
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)
    assert deploy(repo) == 1
    assert "DATABASE_URL" in capsys.readouterr().err
    assert state.uploads == [] and state.stacks == {}


def test_env_file_override(repo, monkeypatch, tmp_path):
    f = tmp_path / "outside.env"
    monkeypatch.setenv("STACKSHIP_ENV_FILE", str(f))
    assert cli.load_project(repo)["env_deploy_file"] == str(f)


def test_no_server_configured(repo, capsys):
    assert deploy(repo) == 1
    assert "stackship setup" in capsys.readouterr().err


def test_env_target_and_named_targets(monkeypatch, tmp_path):
    monkeypatch.setenv("PORTAINER_URL", "https://ci.example.com:9443/")
    monkeypatch.setenv("PORTAINER_API_KEY", "k")
    monkeypatch.setenv("PORTAINER_ENDPOINT_ID", "3")
    monkeypatch.setenv("PORTAINER_TLS_FINGERPRINT", "AA:BB")
    gcfg = {"default_target": "staging", "targets": {
        "staging": {"portainer_url": "https://staging:9443", "confirm": True},
        "prod-eu": {"portainer_url": "https://prod:9443"}}}
    t = cli.resolve_target(gcfg, None)
    assert (t["name"], t["portainer_url"], t["endpoint_id"], t["tls_fingerprint"]) == \
        ("env", "https://ci.example.com:9443", 3, "aabb")
    assert t["confirm"] is False
    t = cli.resolve_target(gcfg, "prod-eu")
    assert t["portainer_url"] == "https://prod:9443" and t["api_key"] == "k"
    monkeypatch.setenv("PORTAINER_API_KEY_PROD_EU", "specific")
    assert cli.resolve_target(gcfg, "prod-eu")["api_key"] == "specific"
    monkeypatch.delenv("PORTAINER_URL")
    assert cli.resolve_target(gcfg, None)["name"] == "staging"
    with pytest.raises(DeployError, match="not configured"):
        cli.resolve_target(gcfg, "nope")
    monkeypatch.setenv("PORTAINER_URL", "https://x")
    monkeypatch.setenv("PORTAINER_ENDPOINT_ID", "abc")
    with pytest.raises(DeployError, match="must be a number"):
        cli.resolve_target(gcfg, None)


def test_confirmation_required(monkeypatch, repo):
    cfg = cli.load_project(repo)
    monkeypatch.setattr("builtins.input", lambda _prompt: "wrong")
    with pytest.raises(DeployError, match="Wrong confirmation"):
        cli.confirm_if_needed({"name": "prod", "confirm": True}, cfg, yes=False)
    cli.confirm_if_needed({"name": "prod", "confirm": True}, cfg, yes=True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "shop")
    cli.confirm_if_needed({"name": "prod", "confirm": True}, cfg, yes=False)


def test_init_and_plan(repo, capsys):
    (repo / "stackship.json").unlink(missing_ok=True)
    (repo / ".gitignore").write_text("node_modules/\n")
    assert cli.main(["init", "-C", str(repo)]) == 0
    cfg = json.loads((repo / "stackship.json").read_text())
    assert cfg["stack_name"] == "shop" and cfg["security"]["trivy_image"].startswith("aquasec/trivy:")
    assert ".stackship/" in (repo / ".gitignore").read_text()
    assert cli.main(["init", "-C", str(repo)]) == 1  # never overwrites
    capsys.readouterr()
    assert cli.main(["plan", "-C", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "shop-web:<version>" in out and "DATABASE_URL" in out and ".env.deploy" in out


def test_plan_json(repo, capsys):
    (repo / ".env.deploy").write_text("DATABASE_URL=postgres://s3cret\n")
    assert cli.main(["plan", "-C", str(repo), "--json"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["build"]["web"] == "shop-web" and data["images"] == {"cache": "redis:7"}
    assert data["variables"] == [{"name": "DATABASE_URL", "source": ".env.deploy", "status": "ok"}]
    assert "s3cret" not in out

    (repo / ".env.deploy").unlink()
    assert cli.main(["plan", "-C", str(repo), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["variables"][0]["status"] == "missing"
    (repo / ".env").write_text("DATABASE_URL=dev\n")
    assert cli.main(["plan", "-C", str(repo), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["variables"][0]["status"] == "development"

    (repo / "docker-compose.yml").write_text("services:\n  web: {}\n")
    assert cli.main(["plan", "-C", str(repo), "--json"]) == 1
    assert "neither build nor image" in json.loads(capsys.readouterr().out)["errors"][0]


def test_prompt_without_terminal_is_a_clean_error(repo, monkeypatch, capsys):
    cli.GLOBAL_CFG.parent.mkdir(parents=True)
    cli.GLOBAL_CFG.write_text(json.dumps({"default_target": "prod", "targets": {
        "prod": {"portainer_url": "https://prod:9443", "confirm": True, "api_key": "k"}}}))

    def no_terminal(_prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", no_terminal)
    assert deploy(repo) == 1
    assert "interactive terminal" in capsys.readouterr().err


def test_compute_tag_dirty_and_clean_requirement(repo):
    cfg = cli.load_project(repo)
    assert cli.compute_tag(cfg, None) == head(repo)
    (repo / "new.txt").write_text("x")
    assert "-dirty-" in cli.compute_tag(cfg, None)
    cfg["require_clean_git"] = True
    with pytest.raises(DeployError, match="uncommitted"):
        cli.compute_tag(cfg, None)
    assert cli.compute_tag(cfg, "release 1.0/rc") == "release-1.0-rc"


def test_module_entry_point():
    r = subprocess.run([sys.executable, "-m", "stackship", "--version"], capture_output=True, text=True)
    assert r.returncode == 0 and __version__ in r.stdout


def test_diff(repo, server, monkeypatch, capsys):
    state, url = server
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)

    def diff(*extra):
        assert cli.main(["diff", "-C", str(repo), *extra]) == 0
        return capsys.readouterr().out

    data = json.loads(diff("--json"))
    assert (data["exists"], data["changes"], data["version"]) == (False, True, None)
    assert data["services"]["added"] == ["web", "cache", "migrate"]
    assert data["variables"]["new"] == ["DATABASE_URL"]

    v1 = head(repo)
    state.pending_images = [f"shop-web:{v1}", f"shop-migrate:{v1}"]
    assert deploy(repo) == 0
    capsys.readouterr()
    data = json.loads(diff("--json"))
    assert (data["exists"], data["changes"], data["version"]) == (True, False, v1)
    assert not any(data["variables"].values())
    assert "does not change" in diff()

    state.stacks[1]["Env"].append({"name": "OLD_KEY", "value": "old-secret"})
    (repo / ".env.deploy").write_text("DATABASE_URL=postgres://other/shop\nTOKEN=new-secret\n")
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  web:\n    build: .\n    environment:\n      DATABASE_URL: ${DATABASE_URL}\n"
        "      TOKEN: ${TOKEN}\n      GONE: ${GONE}\n"
        "  cache:\n    image: redis:8\n"
        "  db:\n    image: postgres:17\n    volumes: [data:/var/lib/postgresql/data]\n"
        "volumes:\n  data:\n")
    state.calls.clear()
    before = json.dumps(state.stacks)
    out = diff("--json")
    data = json.loads(out)
    assert data["services"] == {"added": ["db"], "removed": ["migrate"], "changed": ["web", "cache"]}
    assert data["sections"] == ["volumes"]
    assert data["variables"] == {"new": ["TOKEN"], "changed": [], "missing": ["GONE"],
                                 "kept": ["DATABASE_URL"], "unused": ["OLD_KEY"]}
    text = diff()
    assert "-    image: redis:7" in text and "+    image: redis:8" in text
    for value in ("postgres://", "new-secret", "old-secret"):
        assert value not in out + text

    data = json.loads(diff("--json", "--env-override"))
    assert (data["variables"]["changed"], data["variables"]["kept"]) == (["DATABASE_URL"], [])
    assert {method for method, _ in state.calls} == {"GET"} and json.dumps(state.stacks) == before

    for broken in ("services: [", "just text", "services: [a]"):
        state.stacks[1]["file"] = broken
        assert cli.main(["diff", "-C", str(repo)]) == 1
        assert "not a valid compose file" in capsys.readouterr().err


def test_logs(repo, server, monkeypatch, capsys):
    state, url = server
    monkeypatch.setenv("PORTAINER_URL", url)
    monkeypatch.setenv("PORTAINER_API_KEY", API_KEY)

    def logs(*extra):
        code = cli.main(["logs", *extra, "-C", str(repo)])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    code, _, err = logs()
    assert code == 1 and "does not exist" in err

    v1 = head(repo)
    state.pending_images = [f"shop-web:{v1}", f"shop-migrate:{v1}"]
    assert deploy(repo) == 0
    capsys.readouterr()
    state.calls.clear()
    state.log_tails.clear()

    code, out, _ = logs()
    assert code == 0 and out.count("boom") == 3
    assert state.log_tails == [("cache-id", "100"), ("migrate-id", "100"), ("web-id", "100")]

    state.log_tails.clear()
    code, out, _ = logs("web", "-n", "5")
    assert code == 0 and "---- web: Up" in out and "cache" not in out
    assert state.log_tails == [("web-id", "5")]

    code, _, err = logs("web", "nope")
    assert code == 1 and "nope" in err and "cache, migrate, web" in err

    state.unreadable_logs.add("cache-id")
    code, out, _ = logs()
    assert code == 1 and "could not read them" in out and out.count("boom") == 2
    assert {method for method, _ in state.calls} == {"GET"}

    for bad in ("0", "-1", "x"):
        with pytest.raises(SystemExit):
            logs("--tail", bad)


def test_scan_url(repo, monkeypatch, capsys):
    scanned = []

    def zap_url(self, url):
        scanned.append((url, self.sec["zap_mode"], self.tag))
        self.results.append({"tool": "ZAP", "target": url, "status": zap_url.status, "summary": "",
                             "findings": [], "report": None})

    monkeypatch.setattr(cli.Scan, "zap_url", zap_url)
    monkeypatch.setattr(cli, "redirect_origin", lambda url: "https://www.example.com")
    monkeypatch.setenv("STACKSHIP_ZAP_URL_AUTH", "Bearer s3cret")
    # "full" in the project settings is for the local copy: a published app is never attacked because of it
    (repo / "stackship.json").write_text(json.dumps({"security": {"zap_mode": "full"}}))

    def scan(url, *extra):
        return cli.main(["scan", "-C", str(repo), "--url", url, *extra])

    zap_url.status = "warn"
    assert scan("http://example.com") == 0
    out = capsys.readouterr().out
    assert scanned[0][:2] == ("http://example.com", "baseline") and scanned[0][2].startswith("url-example.com-")
    assert (repo / ".stackship" / "reports" / scanned[0][2] / "summary.json").is_file()
    assert "unencrypted" in out and "--url https://www.example.com" in out and "s3cret" not in out
    zap_url.status = "fail"
    assert scan("https://example.com") == 3
    zap_url.status = "error"
    assert scan("https://example.com") == 3

    scanned.clear()
    for bad in ("example.com", "ftp://example.com", "https://", "https://user:pw@example.com",
                "https://example.com:99999", "https://exa mple.com"):
        assert scan(bad) == 1
    for flag in (["--no-zap"], ["--keep-local"], ["--tag", "v1"]):
        assert scan("https://example.com", *flag) == 1

    def no_terminal(_prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", no_terminal)
    assert scan("https://example.com", "--full") == 1
    monkeypatch.setattr("builtins.input", lambda _prompt: "yes")
    assert scan("https://example.com", "--full") == 1
    assert scanned == []
    monkeypatch.setattr("builtins.input", lambda _prompt: "example.com")
    zap_url.status = "ok"
    assert scan("https://example.com", "--full") == 0
    assert scanned[0][1] == "full"
