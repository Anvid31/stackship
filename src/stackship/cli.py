"""stackship — deploy any docker-compose project to Portainer CE.

Reads the project's compose file and runs the whole flow, with no per-project templates:

  1. Detects services, images to build, ports, env_file entries and volumes.
  2. Builds locally with a version tag (git commit), runs Trivy (code and images),
     a smoke test (containers + ports) and ZAP against the local app. If the security
     policy is not met, nothing is uploaded.
  3. Generates the server stack (no build:, images tagged ${DEPLOY_TAG}, env_file entries
     turned into stack variables, relative bind mounts -> volumes).
  4. `docker save`s every image into one .tar.gz and uploads it to Portainer.
     External images (postgres, nginx...) are only sent if the server doesn't have them.
  5. Creates or updates the stack, keeping the variables already set in Portainer.
  6. Checks containers and ports on the server; on failure shows logs and can roll back.
  7. Removes old versions from the server (keeps the last N).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import gzip
import http.client
import json
import os
import re
import shutil
import socket
import sys
import time
import urllib.parse
import zlib
from pathlib import Path

import yaml

from . import __version__, ui
from .common import DeployError, info, run, step, warn
from .compose import (
    LOCAL_ORIGIN,
    analyse_deployed,
    diff_stacks,
    dump_stack,
    generate_stack,
    read_env_file,
    resolve_variables,
    slug,
)
from .portainer import Portainer, env_dict, env_list, normalize_fingerprint, tls_fingerprint
from .security import SEC_DEFAULTS, URL_AUTH, Scan, prune_old_reports, redirect_origin, security_config, zap_auth

GLOBAL_DIR = Path.home() / ".stackship"
GLOBAL_CFG = GLOBAL_DIR / "config.json"
PROJECT_CFG = "stackship.json"
WORK_DIR = ".stackship"
COMPOSE_NAMES = ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"]
ENV_TARGET = "env"
STACKSHIP_VARS = {"DEPLOY_TAG", "DEPLOY_PREV_TAG", "DEPLOY_SCAN", "DEPLOY_HISTORY"}

PROJECT_DEFAULTS = {
    "stack_name": None,            # default: folder name
    "compose_file": None,          # default: autodetect
    "target": None,                # default: the global default_target
    "skip_services": [],           # services that are not deployed (e.g. dev tools)
    "ship_images": "auto",         # external images: auto | always | never
    "health_paths": {},            # {"service": "/health"} to check over HTTP
    "health_timeout": 120,
    "bind_mounts": "volume",       # relative bind mounts: volume | keep | error
    "keep_versions": 5,            # versions kept on the server (0 = don't prune)
    "env_deploy_file": ".env.deploy",
    "require_clean_git": False,
    "security": {},                # see SEC_DEFAULTS in security.py
}


# --------------------------------------------------------------------------- #
# Global config (servers) and project config
# --------------------------------------------------------------------------- #

def read_global():
    if not GLOBAL_CFG.is_file():
        return {"default_target": None, "targets": {}}
    with GLOBAL_CFG.open(encoding="utf-8") as f:
        return json.load(f)


def save_global(data):
    GLOBAL_DIR.mkdir(parents=True, exist_ok=True)
    GLOBAL_CFG.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(GLOBAL_CFG, 0o600)
    except OSError:
        pass


def target_from_env():
    """Server defined only by environment variables (CI, containers). None if PORTAINER_URL is unset."""
    url = os.environ.get("PORTAINER_URL")
    if not url:
        return None
    endpoint = os.environ.get("PORTAINER_ENDPOINT_ID", "").strip()
    if endpoint and not endpoint.isdigit():
        raise DeployError("PORTAINER_ENDPOINT_ID must be a number.")
    return {
        "portainer_url": url,
        "verify_tls": os.environ.get("PORTAINER_VERIFY_TLS", "").lower() in ("1", "true", "yes"),
        "tls_fingerprint": normalize_fingerprint(os.environ.get("PORTAINER_TLS_FINGERPRINT")),
        "endpoint_id": int(endpoint) if endpoint else None,
        "confirm": False,
    }


def resolve_target(gcfg, name):
    """-t NAME -> that server from setup. Otherwise PORTAINER_URL (env) or the default server."""
    targets = gcfg.get("targets", {})
    env_target = target_from_env()
    if not name and env_target:
        t, name = env_target, ENV_TARGET
    else:
        name = name or gcfg.get("default_target")
        if not name or name not in targets:
            if not targets and not env_target:
                raise DeployError("No server configured. Run  stackship setup  or set PORTAINER_URL "
                                  "and PORTAINER_API_KEY.")
            raise DeployError(f"Server '{name}' is not configured. Available: {', '.join(targets) or 'none'}")
        t = dict(targets[name])
    t["name"] = name
    t["portainer_url"] = t["portainer_url"].rstrip("/")
    key = (os.environ.get(f"PORTAINER_API_KEY_{slug(name).upper().replace('-', '_')}")
           or os.environ.get("PORTAINER_API_KEY") or t.get("api_key"))
    if not key:
        raise DeployError(f"No API key for '{name}'. Set PORTAINER_API_KEY or run stackship setup.")
    t["api_key"] = key
    return t


def find_compose(base):
    for n in COMPOSE_NAMES:
        if (base / n).is_file():
            return base / n
    raise DeployError(f"Could not find {' / '.join(COMPOSE_NAMES)} in {base}")


def load_project(base):
    cfg = dict(PROJECT_DEFAULTS)
    p = base / PROJECT_CFG
    if p.is_file():
        with p.open(encoding="utf-8") as f:
            cfg.update(json.load(f))
    cfg["env_deploy_file"] = os.environ.get("STACKSHIP_ENV_FILE") or cfg["env_deploy_file"]
    cfg["_base"] = base
    cfg["compose_path"] = (base / cfg["compose_file"]) if cfg["compose_file"] else find_compose(base)
    if not cfg["compose_path"].is_file():
        raise DeployError(f"{cfg['compose_path']} does not exist")
    cfg["stack_name"] = slug(cfg["stack_name"] or base.name)
    if cfg["bind_mounts"] not in ("volume", "keep", "error"):
        raise DeployError("bind_mounts must be volume, keep or error")
    if cfg["ship_images"] not in ("auto", "always", "never"):
        raise DeployError("ship_images must be auto, always or never")
    try:
        cfg["sec"] = security_config(cfg)
    except ValueError as e:
        raise DeployError(str(e)) from None
    with cfg["compose_path"].open(encoding="utf-8") as f:
        cfg["compose"] = yaml.safe_load(f) or {}
    if not isinstance(cfg["compose"].get("services"), dict) or not cfg["compose"]["services"]:
        raise DeployError(f"{cfg['compose_path'].name} has no services")
    return cfg


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #

def probe_port(host, port, path=None):
    try:
        with socket.create_connection((host, port), timeout=4):
            pass
    except OSError as e:
        return False, f"port closed ({e.__class__.__name__})"
    conn = http.client.HTTPConnection(host, port, timeout=6)
    try:
        conn.request("GET", path or "/")
        st = conn.getresponse().status
        if st >= 500 or (path and st >= 400):
            return False, f"HTTP {st}"
        return True, f"HTTP {st}"
    except (http.client.HTTPException, OSError):
        if path:
            return False, "no HTTP answer"
        return True, "TCP open"
    finally:
        conn.close()


def is_unhealthy(state, status_or_health, may_exit=False):
    s = (status_or_health or "").lower()
    if state == "exited" and may_exit and s.startswith("exited (0)"):
        return False
    return state != "running" or "unhealthy" in s or "starting" in s


def wait_for_ports(host, ports, health_paths, timeout, label):
    """Returns (ok, [(service, port)] that answered HTTP)."""
    pending = [(svc, ip, p) for svc, lst in ports.items() for ip, p in lst]
    if label == "server":
        pending = [x for x in pending if x[1] not in ("127.0.0.1", "localhost")]
    http_ok = []
    if not pending:
        return True, http_ok
    deadline, last = time.time() + timeout, {}
    while pending and time.time() < deadline:
        for item in list(pending):
            svc, _, p = item
            ok, detail = probe_port(host, p, health_paths.get(svc))
            if ok:
                info(f"OK   {svc}  {host}:{p}{health_paths.get(svc, '')}  ({detail})")
                pending.remove(item)
                if detail.startswith("HTTP"):
                    http_ok.append((svc, p))
            else:
                last[item] = detail
        if pending:
            time.sleep(3)
    for item in pending:
        info(f"BAD  {item[0]}  {host}:{item[2]}{health_paths.get(item[0], '')}  ({last.get(item)})")
    return not pending, http_ok


# --------------------------------------------------------------------------- #
# Local steps
# --------------------------------------------------------------------------- #

def compute_tag(cfg, cli_tag):
    if cli_tag:
        tag = cli_tag
    else:
        base = cfg["_base"]
        r = run(["git", "rev-parse", "--short", "HEAD"], capture=True, cwd=base, check=False, quiet=True)
        if r.returncode != 0:
            warn("Not a git repo (or no commits yet); using the date as version.")
            return time.strftime("v%Y%m%d-%H%M%S")
        tag = r.stdout.strip()
        dirty = run(["git", "status", "--porcelain"], capture=True, cwd=base, quiet=True).stdout.strip()
        if dirty:
            if cfg["require_clean_git"]:
                raise DeployError("There are uncommitted changes and require_clean_git is on.")
            tag += time.strftime("-dirty-%Y%m%d%H%M")
            warn(f"There are uncommitted changes; the version will be {tag}")
    tag = re.sub(r"[^A-Za-z0-9_.-]", "-", tag)[:120]
    return tag


def compose_local(cfg, override):
    return ["docker", "compose", "-f", cfg["compose_path"], "-f", override,
            "-p", f"{cfg['stack_name']}-local", "--project-directory", cfg["compose_path"].parent]


def write_override(cfg, analysis, tag):
    wd = cfg["_base"] / WORK_DIR
    wd.mkdir(exist_ok=True)
    ov = {"services": {s: {"image": f"{repo}:{tag}"} for s, repo in analysis["built"].items()}}
    p = wd / "local-override.yml"
    p.write_text(yaml.safe_dump(ov, sort_keys=False), encoding="utf-8")
    return p


def local_ps(cmd):
    r = run(cmd + ["ps", "-a", "--format", "json"], capture=True, quiet=True)
    txt = r.stdout.strip()
    if not txt:
        return []
    if txt.startswith("["):
        return json.loads(txt)
    return [json.loads(line) for line in txt.splitlines() if line.strip()]


def own_images(analysis, tag):
    return [f"{repo}:{tag}" for repo in analysis["built"].values()]


def build_and_test_local(cfg, analysis, tag, keep, scan=None):
    override = write_override(cfg, analysis, tag)
    cmd = compose_local(cfg, override)
    if scan and scan.sec["trivy"]:
        step("Security: Trivy on the code (dependencies, secrets, Dockerfile)")
        scan.trivy_code()

    step(f"Local build (version {tag})")
    if analysis["built"]:
        run(cmd + ["build"] + list(analysis["built"]))
    else:
        info("No services with build; nothing to build.")

    if scan and scan.sec["trivy"] and analysis["built"]:
        step("Security: Trivy on the built images")
        scan.trivy_images(own_images(analysis, tag))

    step("Local smoke test")
    run(cmd + ["up", "-d", "--force-recreate", "--remove-orphans"])
    try:
        deadline = time.time() + cfg["health_timeout"]

        def bad_of(conts):
            return [c for c in conts if is_unhealthy(c.get("State"), c.get("Health") or c.get("Status"),
                                                     c.get("Service") in analysis["one_shot"])]

        while time.time() < deadline:
            conts = local_ps(cmd)
            if conts and not bad_of(conts):
                break
            time.sleep(3)
        conts = local_ps(cmd)
        bad = bad_of(conts)
        for c in conts:
            info(f"{'BAD' if c in bad else 'OK '}  {c.get('Service')}: {c.get('State')} {c.get('Health') or ''}")
        ok, http_ok = bool(conts) and not bad, []
        if ok:
            ok, http_ok = wait_for_ports("127.0.0.1", analysis["ports"], cfg["health_paths"],
                                         cfg["health_timeout"], "local")
        if not ok:
            print("\n---- local logs (last 60 lines) ----")
            run(cmd + ["logs", "--tail", "60"], check=False, quiet=True)
            raise DeployError("The local smoke test failed. Nothing was uploaded to the server.")
        if scan and scan.sec["zap"]:
            step(f"Security: ZAP ({scan.sec['zap_mode']}) against the local app")
            scan.zap(http_ok)
    finally:
        if not keep:
            run(cmd + ["down", "--remove-orphans"], check=False, quiet=True)
            info("Local containers stopped.")


def build_package(cfg, pt, analysis, tag):
    step("Preparing images")
    refs = [f"{repo}:{tag}" for repo in analysis["built"].values()]
    for r in refs:
        if run(["docker", "image", "inspect", r], capture=True, check=False, quiet=True).returncode != 0:
            raise DeployError(f"Image {r} does not exist locally. Run without --skip-local to build it.")
        info(f"own       {r}")
    for _svc, img in analysis["external"].items():
        if cfg["ship_images"] == "never":
            info(f"external  {img}  (not sent: ship_images=never)")
            continue
        if cfg["ship_images"] == "auto" and pt.image_exists(img):
            info(f"external  {img}  (already on the server)")
            continue
        if run(["docker", "image", "inspect", img], capture=True, check=False, quiet=True).returncode != 0:
            run(["docker", "pull", img])
        info(f"external  {img}  (will be sent)")
        refs.append(img)
    if not refs:
        return None
    wd = cfg["_base"] / WORK_DIR / "dist"
    wd.mkdir(parents=True, exist_ok=True)
    tar = wd / f"{cfg['stack_name']}_{tag}.tar"
    target = tar.with_suffix(".tar.gz")
    run(["docker", "save", "-o", tar] + refs)
    with open(tar, "rb") as fi, gzip.open(target, "wb", compresslevel=6) as fo:
        shutil.copyfileobj(fi, fo, 1024 * 1024)
    tar.unlink()
    info(f"{target.name}: {target.stat().st_size // 1048576} MB")
    for old in wd.glob("*.tar.gz"):  # keep only the latest package
        if old != target:
            old.unlink()
    return target


# --------------------------------------------------------------------------- #
# Server steps
# --------------------------------------------------------------------------- #

def check_server(cfg, pt, analysis, host):
    step("Checking the server")
    project = cfg["stack_name"]
    expected = set(analysis["stack"]["services"]) - analysis["with_profile"]
    error = pt.wait_deployed(project)
    if error:
        info(f"BAD  deployment failed: {error}")
    deadline = time.time() + (0 if error else cfg["health_timeout"])

    def svc_of(c):
        return c.get("Labels", {}).get("com.docker.compose.service")

    while True:
        conts = pt.containers(project)
        services = {svc_of(c) for c in conts}
        bad = [c for c in conts if is_unhealthy(c.get("State"), c.get("Status"), svc_of(c) in analysis["one_shot"])]
        if conts and not bad and expected <= services:
            break
        if time.time() > deadline:
            break
        time.sleep(4)
    for c in conts:
        n = svc_of(c) or c.get("Names", ["?"])[0]
        info(f"{'BAD' if c in bad else 'OK '}  {n}: {c.get('Status')}")
    missing = expected - services
    for m in missing:
        info(f"BAD  {m}: container was not created")
    ok = not error and bool(conts) and not bad and not missing
    if ok:
        ok, _ = wait_for_ports(host, analysis["ports"], cfg["health_paths"], cfg["health_timeout"], "server")
    if not ok:
        for c in bad:
            n = svc_of(c) or c.get("Id", "")[:12]
            print(f"\n---- logs of {n} on the server ----")
            try:
                print(pt.logs(c["Id"]).rstrip())
            except DeployError as e:
                print(f"(could not read them: {e})")
    return ok


def read_history(env):
    """{version: stack file} of the versions that were replaced, oldest first."""
    value = env.get("DEPLOY_HISTORY")
    if not value:
        return {}
    try:
        history = json.loads(gzip.decompress(base64.b64decode(value)))
        if isinstance(history, dict):
            return history
    except (ValueError, OSError, EOFError, zlib.error):
        pass
    warn("DEPLOY_HISTORY in the Portainer stack is damaged; the stack files of old versions are lost.")
    return {}


def pack_history(history, limit):
    """Newest `limit` versions, in a value that fits in one environment variable (128 KiB on Linux)."""
    items = list(history.items())[-limit:]
    while items:
        value = base64.b64encode(gzip.compress(json.dumps(dict(items)).encode(), mtime=0)).decode()
        if len(value) <= 100_000:
            return value
        items.pop(0)
    return ""


def apply_version(cfg, pt, stack, content, env, tag):
    previous = env.get("DEPLOY_TAG")
    env = dict(env)
    if previous and previous != tag:
        env["DEPLOY_PREV_TAG"] = previous
        if stack:  # rollback needs the stack file of each version, not only its images
            history = read_history(env)
            history.pop(previous, None)
            history[previous] = pt.stack_file(stack["Id"])
            env["DEPLOY_HISTORY"] = pack_history(history, cfg["keep_versions"] if cfg["keep_versions"] > 0 else 20)
    env["DEPLOY_TAG"] = tag
    if stack:
        step(f"Updating stack '{cfg['stack_name']}': {previous or '?'} -> {tag}")
        pt.update_stack(stack["Id"], content, env_list(env))
    else:
        step(f"Creating stack '{cfg['stack_name']}' with version {tag}")
        pt.create_stack(cfg["stack_name"], content, env_list(env))
    return previous


def prune_versions(cfg, pt, analysis, keep_tags):
    n = cfg["keep_versions"]
    if not n or n <= 0:
        return
    deleted = 0
    for repo in analysis["built"].values():
        imgs = sorted(pt.repo_images(repo), key=lambda i: i.get("Created", 0), reverse=True)
        seen = 0
        for img in imgs:
            tags = [t for t in img.get("RepoTags") or [] if t.startswith(repo + ":")]
            if any(t.split(":", 1)[1] in keep_tags for t in tags):
                continue
            seen += 1
            if seen <= max(n - len(keep_tags), 0):
                continue
            for t in tags:
                if pt.delete_image(t):
                    deleted += 1
    if deleted:
        info(f"Cleanup: {deleted} old version(s) removed from the server (keeping {n}).")


def author(cfg):
    try:
        r = run(["git", "config", "user.email"], capture=True, cwd=cfg["_base"], check=False, quiet=True)
        email = (r.stdout or "").strip()
    except DeployError:  # git not installed
        email = ""
    return email or os.environ.get("GITHUB_ACTOR") or getpass.getuser()


def confirm_if_needed(target, cfg, yes):
    if not target.get("confirm") or yes:
        return
    print(f"\n    Server '{target['name']}' requires confirmation.")
    r = input(f"    Type the stack name ({cfg['stack_name']}) to continue: ").strip()
    if r != cfg["stack_name"]:
        raise DeployError("Wrong confirmation; nothing was deployed.")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def show_analysis(cfg, analysis):
    step(f"Project '{cfg['stack_name']}'  ({cfg['compose_path'].name})")
    for s, repo in analysis["built"].items():
        info(f"build     {s:<20} -> {repo}:<version>")
    for s, img in analysis["external"].items():
        info(f"image     {s:<20} -> {img}")
    for s in cfg["skip_services"]:
        info(f"skipped   {s}")
    for s in sorted(analysis["with_profile"]):
        info(f"profile   {s:<20} (not started or checked without --profile)")
    for s, pp in analysis["ports"].items():
        info(f"ports     {s:<20} {', '.join(str(p) for _, p in pp)}")
    for w in analysis["warnings"]:
        warn(w)
    if analysis["errors"]:
        for e in analysis["errors"]:
            print(f"    [X] {e}")
        raise DeployError("The compose file has problems that prevent generating the stack (see above).")


def cmd_plan(args):
    cfg = load_project(Path(args.dir).resolve())
    analysis = generate_stack(cfg)
    _env, origin, missing = resolve_variables(cfg, analysis, {}, False)
    # Names and origins only, never values. Set before show_analysis so compose errors reach the JSON too.
    args.result = {
        "stack_name": cfg["stack_name"],
        "compose_file": cfg["compose_path"].name,
        "build": analysis["built"],
        "images": analysis["external"],
        "skipped": cfg["skip_services"],
        "profiles": sorted(analysis["with_profile"]),
        "ports": {s: [p for _, p in pp] for s, pp in analysis["ports"].items()},
        "variables": [{"name": k, "source": origin.get(k),
                       "status": "missing" if k in missing
                       else "development" if origin.get(k) == LOCAL_ORIGIN else "ok"}
                      for k in analysis["vars"]],
        "warnings": analysis["warnings"],
        "errors": analysis["errors"],
    }
    show_analysis(cfg, analysis)
    if args.json:
        return 0
    if analysis["vars"]:
        step("Stack variables (on the server, existing values take precedence)")
        for k in analysis["vars"]:
            if k in origin:
                mark = "[!]" if origin[k] == LOCAL_ORIGIN else "   "
                info(f"{mark} {k:<28} <- {origin[k]}")
            elif k in missing:
                info(f"[X] {k:<28} <- no value (set it in {cfg['env_deploy_file']} or in Portainer)")
            else:
                info(f"    {k:<28} <- compose default")
    step("Stack that would be sent to Portainer")
    print(dump_stack(analysis["stack"], cfg))
    return 0


def local_phase(cfg, analysis, tag, args):
    """Build, scans and smoke test locally. Returns the Scan (or None if disabled)."""
    sec = dict(cfg["sec"])
    if getattr(args, "no_zap", False):
        sec["zap"] = False
    if getattr(args, "no_trivy", False):
        sec["trivy"] = False
    if getattr(args, "full", False):
        sec["zap_mode"] = "full"
    active = sec["enabled"] and not getattr(args, "skip_security", False) and (sec["zap"] or sec["trivy"])
    scan = Scan(cfg["_base"], tag, sec) if active else None
    if not args.skip_local:
        build_and_test_local(cfg, analysis, tag, args.keep_local, scan)
    elif scan:
        warn("--skip-local: ZAP does not run (it needs the app running locally).")
        step("Security: Trivy on the code and the existing images")
        scan.trivy_code()
        scan.trivy_images(own_images(analysis, tag))
    if not scan:
        warn("Security scans disabled for this run.")
    return scan


def evaluate_security(cfg, scan, allowed, deploying):
    """Writes the summary and applies the policy. Returns the overall status."""
    status = scan.overall_status()
    blocks = status in ("fail", "error")
    allowed_by = allowed if (blocks and allowed) else None
    report = scan.write_html(cfg["stack_name"], allowed_by)
    summary = scan.write_json(cfg["stack_name"], allowed_by)
    prune_old_reports(cfg["_base"])
    step(f"Security: {status.upper()}   report: {report}")
    info(f"As JSON: {summary}")
    if blocks:
        reason = ("there are blocking findings" if status == "fail"
                  else "a tool could not run, so the build could not be verified")
        if allowed:
            warn(f"Security: {reason}; continuing because of --allow-vulns (\"{allowed}\"), recorded.")
        elif deploying:
            raise DeployError(
                f"Security: {reason}. Nothing was uploaded to the server.\n"
                f"       Review {report}\n"
                "       Fix it, add justified exceptions (.trivyignore / .zap/rules.tsv) "
                "or use --allow-vulns \"reason\".")
    elif status == "warn":
        warn("There are non-blocking findings (see report).")
    return status


def scan_url(cfg, args):
    """ZAP against a published app: passive, unless --full is given here and confirmed."""
    if args.no_zap or args.tag or args.keep_local:
        raise DeployError("--url only runs ZAP: it can't be combined with --no-zap, --tag or --keep-local.")
    url = urllib.parse.urlsplit(args.url)
    try:
        valid = url.scheme in ("http", "https") and url.hostname and url.port != 0
    except ValueError:  # port out of range
        valid = False
    if not valid or re.search(r"\s", args.url):
        raise DeployError("--url needs a full address, like https://app.example.com")
    if "@" in url.netloc:
        raise DeployError(f"Don't put credentials in the URL, the reports would show them: use {URL_AUTH}.")
    host = url.hostname
    if args.full:
        warn(f"--full sends real attacks (SQL injection, XSS...) to {host}: it can change or delete data and "
             "trigger alerts. Only for apps you are authorized to test.")
        if input(f"    Type the domain ({host}) to continue: ").strip().lower() != host:
            raise DeployError("Wrong confirmation; nothing was scanned.")
    if url.scheme == "http" and zap_auth(URL_AUTH):
        warn(f"The credential in {URL_AUTH} will travel unencrypted (http).")
    other = redirect_origin(args.url)
    if other:
        warn(f"{args.url} redirects to {other}, which ZAP will not scan. If the app is there, use --url {other}")
    # zap_mode from stackship.json is meant for the local copy: it never starts an attack here.
    sec = dict(cfg["sec"], zap_mode="full" if args.full else "baseline")
    tag = re.sub(r"[^A-Za-z0-9_.-]", "-", f"url-{host}")[:100] + time.strftime("-%Y%m%d-%H%M%S")
    step(f"Security: ZAP ({sec['zap_mode']}) against {args.url}")
    scan = Scan(cfg["_base"], tag, sec)
    scan.zap_url(args.url)
    return scan


def cmd_scan(args):
    cfg = load_project(Path(args.dir).resolve())
    if args.url:
        status = evaluate_security(cfg, scan_url(cfg, args), None, deploying=False)
        return 3 if status in ("fail", "error") else 0
    analysis = generate_stack(cfg)
    show_analysis(cfg, analysis)
    tag = compute_tag(cfg, args.tag)
    args.skip_local, args.skip_security = False, False
    scan = local_phase(cfg, analysis, tag, args)
    if not scan:
        return 0
    status = evaluate_security(cfg, scan, None, deploying=False)
    return 3 if status in ("fail", "error") else 0


def cmd_deploy(args):
    cfg = load_project(Path(args.dir).resolve())
    if args.target:
        cfg["target"] = args.target
    target = resolve_target(read_global(), cfg["target"])
    analysis = generate_stack(cfg)
    show_analysis(cfg, analysis)
    confirm_if_needed(target, cfg, args.yes)
    tag = compute_tag(cfg, args.tag)
    if args.allow_vulns:
        args.allow_vulns = f"{args.allow_vulns} (authorized by {author(cfg)})"

    scan = local_phase(cfg, analysis, tag, args)
    scan_summary = "disabled"
    if scan:
        evaluate_security(cfg, scan, args.allow_vulns, deploying=True)
        scan_summary = scan.short_summary() + (f" ALLOW: {args.allow_vulns}" if args.allow_vulns else "")

    pt = Portainer(target)
    pt.connect()
    host = urllib.parse.urlparse(target["portainer_url"]).hostname
    info(f"Server '{target['name']}': {target['portainer_url']} (environment {pt.endpoint})")

    stack = pt.stack(cfg["stack_name"])
    server_env = env_dict(stack.get("Env")) if stack else {}
    server_file = pt.stack_file(stack["Id"]) if stack else None
    env, origin, missing = resolve_variables(cfg, analysis, server_env, args.env_override)
    if missing:
        raise DeployError(f"Variables without a value: {', '.join(missing)}. "
                          f"Set them in {cfg['env_deploy_file']} or in the Portainer stack.")
    local_only = [k for k, o in origin.items() if o == LOCAL_ORIGIN]
    if local_only and target.get("confirm"):
        raise DeployError(f"'{target['name']}' is a server with confirmation and these variables only have "
                          f"a development value: {', '.join(local_only)}. "
                          f"Set them in {cfg['env_deploy_file']} or in the Portainer stack.")
    if local_only:
        warn(f"Using development values for: {', '.join(local_only)}. "
             f"Put the server values in {cfg['env_deploy_file']} or adjust them in Portainer.")

    package = build_package(cfg, pt, analysis, tag)
    if package:
        step("Uploading images to Portainer")
        pt.upload_images(package)

    content = dump_stack(analysis["stack"], cfg)
    env["DEPLOY_SCAN"] = scan_summary[:250]
    previous = apply_version(cfg, pt, stack, content, env, tag)
    ok = check_server(cfg, pt, analysis, host)

    if not ok:
        if previous and previous != tag and args.auto_rollback:
            step(f"Automatic rollback to {previous}")
            # exactly what was running before: stack file and variables
            apply_version(cfg, pt, stack, server_file, server_env, previous)
            if check_server(cfg, pt, analyse_deployed(cfg, server_file), host):
                print(f"\n!! Version {tag} failed; the server is back on {previous}.")
            else:
                print(f"\n!! Version {tag} failed, and {previous} is not healthy after the rollback either.")
        else:
            print("\n!! The deployment has problems on the server.")
            if previous and previous != tag:
                print("   To go back to the previous version:  stackship rollback")
        return 2

    prune_versions(cfg, pt, analysis, {tag, previous} - {None})
    step(f"Done: '{cfg['stack_name']}' on '{target['name']}' with version {tag}")
    if previous and previous != tag:
        info(f"Previous version: {previous}  (stackship rollback)")
    return 0


def cmd_rollback(args):
    cfg = load_project(Path(args.dir).resolve())
    target = resolve_target(read_global(), args.target or cfg["target"])
    confirm_if_needed(target, cfg, args.yes)
    pt = Portainer(target)
    pt.connect()
    stack = pt.stack(cfg["stack_name"])
    if not stack:
        raise DeployError(f"Stack '{cfg['stack_name']}' does not exist on '{target['name']}'.")
    env = env_dict(stack.get("Env"))
    version = args.version or env.get("DEPLOY_PREV_TAG")
    if not version:
        raise DeployError("No previous version recorded. Pass one: stackship rollback <version>")
    content = read_history(env).get(version) if version != env.get("DEPLOY_TAG") else None
    if not content:
        content = pt.stack_file(stack["Id"])
        if version != env.get("DEPLOY_TAG"):
            warn(f"The stack file of {version} was not recorded; using the current one with the images of {version}.")
    analysis = analyse_deployed(cfg, content)
    missing = [k for k, optional in analysis["vars"].items() if not optional and k not in env]
    if missing:
        raise DeployError(f"Version {version} needs variables that the stack no longer has: {', '.join(missing)}. "
                          "Add them to the Portainer stack.")
    for repo in analysis["built"].values():
        if not pt.image_exists(f"{repo}:{version}"):
            raise DeployError(f"Image {repo}:{version} is no longer on the server.")
    env["DEPLOY_SCAN"] = f"rollback to {version}: see .stackship/reports/{version}"
    apply_version(cfg, pt, stack, content, env, version)
    host = urllib.parse.urlparse(target["portainer_url"]).hostname
    return 0 if check_server(cfg, pt, analysis, host) else 2


def cmd_status(args):
    cfg = load_project(Path(args.dir).resolve())
    target = resolve_target(read_global(), args.target or cfg["target"])
    analysis = generate_stack(cfg)
    pt = Portainer(target)
    pt.connect()
    stack = pt.stack(cfg["stack_name"])
    step(f"'{cfg['stack_name']}' on '{target['name']}'")
    args.result = {"stack_name": cfg["stack_name"], "target": target["name"], "exists": bool(stack)}
    if not stack:
        info("The stack does not exist yet.")
        return 0
    env = env_dict(stack.get("Env"))
    info(f"current version:  {env.get('DEPLOY_TAG', '?')}")
    info(f"previous version: {env.get('DEPLOY_PREV_TAG', '-')}")
    info(f"security:         {env.get('DEPLOY_SCAN', '-')}")
    args.result.update(version=env.get("DEPLOY_TAG"), previous_version=env.get("DEPLOY_PREV_TAG"),
                       security=env.get("DEPLOY_SCAN"), containers=[], available_versions={})
    for c in pt.containers(cfg["stack_name"]):
        n = c.get("Labels", {}).get("com.docker.compose.service")
        bad = is_unhealthy(c.get("State"), c.get("Status"), n in analysis["one_shot"])
        info(f"{'BAD' if bad else 'OK '}  {n}: {c.get('Status')}")
        args.result["containers"].append({"service": n, "healthy": not bad, "status": c.get("Status")})
    for repo in analysis["built"].values():
        tags = []
        for img in sorted(pt.repo_images(repo), key=lambda i: i.get("Created", 0), reverse=True):
            tags += [t.split(":", 1)[1] for t in img.get("RepoTags") or [] if t.startswith(repo + ":")]
        info(f"versions of {repo} on the server: {', '.join(tags) or '-'}")
        args.result["available_versions"][repo] = tags
    return 0


def cmd_logs(args):
    cfg = load_project(Path(args.dir).resolve())
    target = resolve_target(read_global(), args.target or cfg["target"])
    pt = Portainer(target)
    pt.connect()
    if not pt.stack(cfg["stack_name"]):
        raise DeployError(f"The stack '{cfg['stack_name']}' does not exist on '{target['name']}'.")
    found = [(c.get("Labels", {}).get("com.docker.compose.service") or c["Id"][:12], c)
             for c in pt.containers(cfg["stack_name"])]
    names = sorted({n for n, _ in found})
    unknown = [s for s in args.services if s not in names]
    if unknown:
        raise DeployError(f"No containers on the server for: {', '.join(unknown)}. "
                          f"Available: {', '.join(names) or '-'}")
    step(f"'{cfg['stack_name']}' on '{target['name']}': last {args.tail} lines per container")
    if not found:
        info("The stack has no containers.")
    failed = False
    for n, c in sorted(found, key=lambda item: item[0]):
        if args.services and n not in args.services:
            continue
        print(f"\n---- {n}: {c.get('Status')} ----")
        try:
            print(pt.logs(c["Id"], args.tail).rstrip() or "(no output)")
        except DeployError as e:  # e.g. a logging driver that can't be read: still show the others
            print(f"(could not read them: {e})")
            failed = True
    return 1 if failed else 0


def cmd_diff(args):
    cfg = load_project(Path(args.dir).resolve())
    target = resolve_target(read_global(), args.target or cfg["target"])
    analysis = generate_stack(cfg)
    show_analysis(cfg, analysis)
    pt = Portainer(target)
    pt.connect()
    stack = pt.stack(cfg["stack_name"])
    server_env = env_dict(stack.get("Env")) if stack else {}
    diff = diff_stacks(pt.stack_file(stack["Id"]) if stack else None, analysis["stack"])
    env, origin, missing = resolve_variables(cfg, analysis, server_env, args.env_override)
    deploy_vals = read_env_file(cfg["_base"] / cfg["env_deploy_file"])
    # Names only, never values
    variables = {
        "new": [k for k in analysis["vars"] if k in env and k not in server_env],
        "changed": [k for k in analysis["vars"] if k in server_env and env[k] != server_env[k]],
        "missing": missing,
        "kept": [k for k in analysis["vars"] if k in server_env and k in deploy_vals
                 and env[k] == server_env[k] != deploy_vals[k]],
        "unused": [k for k in server_env if k not in analysis["vars"] and k not in STACKSHIP_VARS],
    }
    changes = bool(diff["text"] or variables["new"] or variables["changed"] or missing)
    args.result = {"stack_name": cfg["stack_name"], "target": target["name"], "exists": bool(stack),
                   "version": server_env.get("DEPLOY_TAG"), "changes": changes,
                   "services": diff["services"], "sections": diff["sections"], "variables": variables}

    step(f"'{cfg['stack_name']}' on '{target['name']}': "
         + (f"version {server_env.get('DEPLOY_TAG', '?')}" if stack else "the stack does not exist yet"))
    if args.json:
        return 0
    print(diff["text"] or "    The stack file does not change.")
    notes = {"new": "", "changed": f"replaced with the value in {cfg['env_deploy_file']}",
             "missing": f"no value: the deploy will stop (set it in {cfg['env_deploy_file']} or in Portainer)",
             "kept": f"{cfg['env_deploy_file']} has another value; the server's is kept without --env-override",
             "unused": "on the server, but the stack no longer uses it"}
    if any(variables.values()):
        step("Stack variables (values are not shown)")
        for kind, names in variables.items():
            for k in names:
                info(f"{kind:<8} {k:<28} <- {notes[kind] or origin[k]}")
    if analysis["built"]:
        info("Code changes inside the images you build are not compared.")
    return 0


def cmd_ui(args):
    return ui.serve(args.dir, args.port, not args.no_open)


def cmd_setup(args):
    data = read_global()
    print(f"Configuration in {GLOBAL_CFG}")
    if data["targets"]:
        print(f"Current servers: {', '.join(data['targets'])} (default: {data.get('default_target')})")
    name = slug(input("Server name [staging]: ").strip() or "staging")
    prev = data["targets"].get(name, {})
    url = input(f"Portainer URL [{prev.get('portainer_url', 'https://HOST:9443')}]: ").strip() \
        or prev.get("portainer_url")
    if not url or "HOST" in url:
        raise DeployError("The Portainer URL is required.")
    verify = (input("Verify the TLS certificate? (y/N): ").strip().lower() == "y")
    confirm = (input("Ask for confirmation before deploying here? (useful for production) (y/N): ")
               .strip().lower() == "y")
    key = getpass.getpass("API key (Portainer > My account > Access tokens) [Enter = use environment variable]: ")
    key = key.strip()
    t = {"portainer_url": url.rstrip("/"), "verify_tls": verify, "confirm": confirm,
         "endpoint_id": prev.get("endpoint_id")}
    u = urllib.parse.urlparse(t["portainer_url"])
    if u.scheme == "https" and not verify:
        try:
            fp = tls_fingerprint(u.hostname, u.port or 443)
        except OSError as e:
            raise DeployError(f"Could not read the certificate of {u.hostname}: {e}") from None
        print(f"Certificate SHA-256: {':'.join(fp[i:i + 2] for i in range(0, 64, 2)).upper()}")
        print("  Compare it on the server with:  openssl s_client -connect localhost:"
              f"{u.port or 443} </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256")
        if input("Does it match? (y/N): ").strip().lower() != "y":
            raise DeployError("Certificate not confirmed; nothing was saved.")
        t["tls_fingerprint"] = fp
    if key:
        t["api_key"] = key
    elif prev.get("api_key"):
        t["api_key"] = prev["api_key"]
    pt = Portainer(dict(t, api_key=key or t.get("api_key") or os.environ.get("PORTAINER_API_KEY", "")))
    try:
        eps = pt.get("/api/endpoints") or []
        print("Connection OK. Environments: " + ", ".join(f"{e['Id']}={e['Name']}" for e in eps))
        if len(eps) > 1:
            ids, t["endpoint_id"] = {e["Id"] for e in eps}, None
            while t["endpoint_id"] not in ids:
                r = input("Environment Id to use: ").strip()
                t["endpoint_id"] = int(r) if r.isdigit() else None
        elif eps:
            t["endpoint_id"] = eps[0]["Id"]
    except DeployError as e:
        print(f"[!] Could not validate the connection: {e}\n    Saving the configuration anyway.")
    data["targets"][name] = t
    if not data.get("default_target") or input(f"Use '{name}' as default? (Y/n): ").strip().lower() != "n":
        data["default_target"] = name
    save_global(data)
    print(f"Saved. Default server: {data['default_target']}")
    return 0


def cmd_init(args):
    base = Path(args.dir).resolve()
    p = base / PROJECT_CFG
    if p.exists():
        raise DeployError(f"{p} already exists")
    compose = find_compose(base)
    cfg = dict(PROJECT_DEFAULTS)
    cfg["stack_name"] = slug(base.name)
    cfg["compose_file"] = compose.name
    cfg["security"] = dict(SEC_DEFAULTS)
    p.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    gi = base / ".gitignore"
    current = gi.read_text(encoding="utf-8") if gi.exists() else ""
    added = [line for line in (WORK_DIR + "/", ".env.deploy") if line not in current.splitlines()]
    if added:
        with gi.open("a", encoding="utf-8") as f:
            f.write(("\n" if current and not current.endswith("\n") else "") + "\n".join(added) + "\n")
    print(f"Created {p.name}. Added to .gitignore: {', '.join(added) or 'nothing'}")
    print("Review the plan with:  stackship plan")
    return 0


def positive_int(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def build_parser():
    ap = argparse.ArgumentParser(prog="stackship", description="Deploy docker-compose projects to Portainer CE.")
    ap.add_argument("--version", action="version", version=f"stackship {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    def security_args(p):
        p.add_argument("--no-zap", action="store_true", help="skip ZAP")
        p.add_argument("--no-trivy", action="store_true", help="skip Trivy")
        p.add_argument("--full", action="store_true", help="ZAP active scan (full) instead of baseline")

    def common(p):
        p.add_argument("-C", "--dir", default=".", help="project folder (default: current)")
        p.add_argument("-t", "--target",
                       help="server configured with setup (default: PORTAINER_URL or the default server)")
        p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")

    d = sub.add_parser("deploy", help="full flow (default)")
    common(d)
    d.add_argument("--tag", help="version (default: git commit)")
    d.add_argument("--skip-local", action="store_true", help="don't build or test locally")
    d.add_argument("--keep-local", action="store_true", help="leave the local containers running")
    d.add_argument("--auto-rollback", action="store_true",
                   help="if it fails on the server, go back to the previous version")
    d.add_argument("--env-override", action="store_true",
                   help=".env.deploy replaces variables already set on the server")
    d.add_argument("--skip-security", action="store_true", help="don't run Trivy or ZAP (recorded)")
    d.add_argument("--allow-vulns", metavar="REASON",
                   help="deploy despite blocking findings; the reason is recorded")
    security_args(d)
    d.set_defaults(fn=cmd_deploy)

    sc = sub.add_parser("scan", help="build + Trivy + smoke test + ZAP locally, no deploy")
    sc.add_argument("-C", "--dir", default=".")
    sc.add_argument("--tag", help="version (default: git commit)")
    sc.add_argument("--keep-local", action="store_true", help="leave the local containers running")
    sc.add_argument("--url", help="scan a published app with ZAP instead of the local copy "
                                  "(passive; --full attacks it, after confirmation)")
    security_args(sc)
    sc.set_defaults(fn=cmd_scan)

    p = sub.add_parser("plan", help="show what was detected and the generated stack, without changing anything")
    p.add_argument("-C", "--dir", default=".")
    p.add_argument("--json", action="store_true", help="machine-readable output on stdout")
    p.set_defaults(fn=cmd_plan)

    r = sub.add_parser("rollback", help="go back to the previous version or a specific one")
    common(r)
    r.add_argument("version", nargs="?")
    r.set_defaults(fn=cmd_rollback)

    s = sub.add_parser("status", help="stack state and versions on the server")
    common(s)
    s.add_argument("--json", action="store_true", help="machine-readable output on stdout")
    s.set_defaults(fn=cmd_status)

    lg = sub.add_parser("logs", help="recent logs of the stack's containers on the server")
    lg.add_argument("services", nargs="*", metavar="SERVICE", help="only these services (default: all)")
    lg.add_argument("-C", "--dir", default=".", help="project folder (default: current)")
    lg.add_argument("-t", "--target",
                    help="server configured with setup (default: PORTAINER_URL or the default server)")
    lg.add_argument("-n", "--tail", type=positive_int, default=100, metavar="N",
                    help="lines per container (default: 100)")
    lg.set_defaults(fn=cmd_logs)

    df = sub.add_parser("diff", help="what a deploy would change in the stack on the server, without changing anything")
    df.add_argument("-C", "--dir", default=".", help="project folder (default: current)")
    df.add_argument("-t", "--target",
                    help="server configured with setup (default: PORTAINER_URL or the default server)")
    df.add_argument("--env-override", action="store_true", help="compare as deploy --env-override would")
    df.add_argument("--json", action="store_true", help="machine-readable output on stdout")
    df.set_defaults(fn=cmd_diff)

    u = sub.add_parser("ui", help="open the security reports in the browser (read-only, this machine only)")
    u.add_argument("-C", "--dir", default=".", help="project folder (default: current)")
    u.add_argument("--port", type=int, default=0, help="local port (default: any free port)")
    u.add_argument("--no-open", action="store_true", help="only print the URL")
    u.set_defaults(fn=cmd_ui)

    sub.add_parser("setup", help="configure Portainer servers").set_defaults(fn=cmd_setup)
    i = sub.add_parser("init", help="create stackship.json in the project")
    i.add_argument("-C", "--dir", default=".")
    i.set_defaults(fn=cmd_init)
    return ap


def main(argv=None):
    ap = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version"):
        argv = ["deploy"] + list(argv)
    args = ap.parse_args(argv)
    try:
        if not getattr(args, "json", False):
            return args.fn(args)
        args.result = None
        try:
            with contextlib.redirect_stdout(sys.stderr):  # stdout carries only the JSON
                return args.fn(args)
        finally:
            if args.result is not None:
                print(json.dumps(args.result, indent=2, ensure_ascii=False))
    except DeployError as e:
        print(f"\nERROR: {e}", file=sys.stderr)
        return 1
    except EOFError:  # input() without a terminal: CI, AI agents
        print("\nERROR: This step needs a person at an interactive terminal; nothing was changed. "
              "Run the command yourself in a terminal.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
