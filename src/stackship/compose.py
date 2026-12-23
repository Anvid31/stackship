"""Compose analysis: turns a docker-compose file into a Portainer stack.

- services with ``build:`` become images tagged ``${DEPLOY_TAG}``
- ``env_file`` entries become stack variables (the files don't exist on the server)
- relative bind mounts become named volumes (or are kept / rejected, per config)
"""

from __future__ import annotations

import copy
import difflib
import os
import re
from pathlib import Path

import yaml

from . import __version__
from .common import DeployError

VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-?+][^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)")

LOCAL_ORIGIN = "LOCAL (development)"


def slug(text) -> str:
    s = re.sub(r"[^a-z0-9_-]+", "-", str(text).lower()).strip("-_")
    return s or "app"


def read_env_file(path: Path) -> dict:
    values = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:]
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        values[k] = v
    return values


def normalize_env(env) -> dict:
    if env is None:
        return {}
    if isinstance(env, dict):
        return {k: ("" if v is None else v) for k, v in env.items()}
    out = {}
    for item in env:
        k, _, v = str(item).partition("=")
        out[k] = v if "=" in str(item) else "${" + k + "}"
    return out


def published_ports(svc: dict) -> list:
    """[(host_ip, host_port)] for ports published on a fixed host port."""
    res = []
    for p in svc.get("ports") or []:
        if isinstance(p, dict):
            pub = str(p.get("published", "")).split("-")[0]
            if pub.isdigit() and p.get("protocol", "tcp") == "tcp":
                res.append((p.get("host_ip") or "", int(pub)))
            continue
        s = str(p)
        if "/" in s:
            s, proto = s.split("/", 1)
            if proto != "tcp":
                continue
        parts = s.split(":")
        if len(parts) == 2:
            ip, hp = "", parts[0]
        elif len(parts) == 3:
            ip, hp = parts[0], parts[1]
        else:
            continue
        hp = hp.split("-")[0]
        if hp.isdigit():
            res.append((ip, int(hp)))
    return res


def is_bind(src: str) -> bool:
    return bool(re.match(r"^(\.{1,2}([\\/]|$)|~|/|\\|[A-Za-z]:[\\/])", src))


def split_volume(v: str):
    """'src:dst:mode' -> (src, dst, [mode...]); handles Windows paths like C:\\data."""
    m = re.match(r"^([A-Za-z]:[\\/][^:]*)(:.*)?$", v)
    if m:
        rest = (m.group(2) or "")[1:].split(":") if m.group(2) else []
        return m.group(1), (rest[0] if rest else ""), rest[1:] if len(rest) > 1 else []
    parts = v.split(":")
    if len(parts) == 1:
        return None, parts[0], []
    return parts[0], parts[1], parts[2:]


def generate_stack(cfg: dict, tag_var: str = "${DEPLOY_TAG}") -> dict:
    """Analyse the compose file.

    Returns a dict with: stack, built, external, vars, env_file_values, warnings,
    errors, ports, with_profile, one_shot.
    """
    raw = cfg["compose"]
    base = cfg["compose_path"].parent
    project = cfg["stack_name"]
    skip = set(cfg["skip_services"])
    warnings, errors = [], []
    built, external, ports = {}, {}, {}
    with_profile, one_shot = set(), set()
    env_file_values = {}
    new_volumes = {}
    services = {}

    for name, svc0 in raw["services"].items():
        if name in skip:
            continue
        svc = copy.deepcopy(svc0 or {})

        if "build" in svc:
            repo = f"{project}-{slug(name)}"
            built[name] = repo
            svc.pop("build")
            svc.pop("pull_policy", None)
            svc["image"] = f"{repo}:{tag_var}"
        elif svc.get("image"):
            external[name] = svc["image"]
        else:
            errors.append(f"Service '{name}' has neither build nor image.")

        # env_file -> stack variables (the files don't exist on the server)
        env_files = svc.pop("env_file", None)
        if env_files:
            env = normalize_env(svc.get("environment"))
            items = env_files if isinstance(env_files, list) else [env_files]
            for ef in items:
                path = ef.get("path") if isinstance(ef, dict) else ef
                values = read_env_file(base / path)
                if not values and not (base / path).is_file():
                    warnings.append(f"{name}: env_file '{path}' does not exist locally.")
                for k, v in values.items():
                    env.setdefault(k, "${" + k + "}")
                    env_file_values.setdefault(k, v)
            svc["environment"] = env

        # volumes
        vols = []
        for v in svc.get("volumes") or []:
            if isinstance(v, dict):
                src, dst = v.get("source", ""), v.get("target", "")
                kind = v.get("type", "volume")
                if kind == "bind" and not src.startswith("/"):
                    new = convert_bind(cfg, name, src, dst, base, new_volumes, warnings, errors)
                    if new:
                        v = dict(v, type="volume", source=new)
                        v.pop("bind", None)
                vols.append(v)
                continue
            src, dst, mode = split_volume(str(v))
            if src and is_bind(src) and not src.startswith("/"):
                new = convert_bind(cfg, name, src, dst, base, new_volumes, warnings, errors)
                if new:
                    v = ":".join([new, dst] + mode)
            elif src and re.match(r"^/mnt/[a-z]/", src):
                warnings.append(f"{name}: mounts '{src}', a path on this PC (WSL). "
                                "That folder does not exist on the server, so the container will see it empty.")
            vols.append(v)
        if vols:
            svc["volumes"] = vols

        # dependencies on skipped services
        dep = svc.get("depends_on")
        if isinstance(dep, list):
            svc["depends_on"] = [d for d in dep if d not in skip] or None
        elif isinstance(dep, dict):
            svc["depends_on"] = {k: d for k, d in dep.items() if k not in skip} or None
        if svc.get("depends_on") is None:
            svc.pop("depends_on", None)

        if svc.get("profiles"):
            with_profile.add(name)  # `compose up` without --profile doesn't start them
        elif published_ports(svc):
            ports[name] = published_ports(svc)
        if svc.get("restart") is False:  # YAML 1.1 reads `restart: no` as a boolean
            svc["restart"] = "no"
        if str(svc.get("restart", "no")).split(":")[0] in ("no", "on-failure"):
            one_shot.add(name)  # may exit with code 0 (migrations, init...)
        if "image" in svc:  # image first, easier to read in Portainer
            svc = dict([("image", svc.pop("image"))] + list(svc.items()))
        services[name] = svc

    stack = {"services": services}
    for key in ("networks", "volumes", "configs", "secrets"):
        if raw.get(key):
            stack[key] = copy.deepcopy(raw[key])
    if new_volumes:
        stack.setdefault("volumes", {})
        stack["volumes"] = stack["volumes"] or {}
        for k in new_volumes:
            stack["volumes"].setdefault(k, None)
    for key in ("configs", "secrets"):
        for n, d in (stack.get(key) or {}).items():
            if isinstance(d, dict) and d.get("file"):
                errors.append(f"{key}.{n} uses 'file: {d['file']}', which does not exist on the server.")

    # ${VAR} variables the stack needs
    text = yaml.safe_dump(stack, sort_keys=False)
    required = {}
    for m in VAR_RE.finditer(text):
        n = m.group(1) or m.group(3)
        if n == "DEPLOY_TAG":
            continue
        has_default = bool(m.group(2) and m.group(2).lstrip(":").startswith("-"))
        required[n] = required.get(n, False) or has_default

    return {
        "stack": stack, "built": built, "external": external,
        "vars": required, "env_file_values": env_file_values,
        "warnings": warnings, "errors": errors, "ports": ports,
        "with_profile": with_profile, "one_shot": one_shot,
    }


def analyse_deployed(cfg: dict, content: str) -> dict:
    """Same analysis as generate_stack, for a stack file that stackship already generated."""
    analysis = generate_stack({**cfg, "compose": yaml.safe_load(content), "skip_services": []})
    suffix = ":${DEPLOY_TAG}"
    analysis["built"] = {n: image[:-len(suffix)] for n, image in analysis["external"].items()
                         if image.endswith(suffix)}
    return analysis


def convert_bind(cfg, service, src, dst, base, new, warnings, errors):
    policy = cfg["bind_mounts"]
    if policy == "keep":
        warnings.append(f"{service}: relative bind mount '{src}' kept as is (bind_mounts=keep); "
                        "Portainer will resolve it inside its data folder.")
        return None
    if policy == "error":
        errors.append(f"{service}: relative bind mount '{src}:{dst}' (bind_mounts=error).")
        return None
    local = (base / src).resolve() if not re.match(r"^[A-Za-z]:", src) else Path(src)
    if local.is_file():
        errors.append(
            f"{service}: mounts the FILE '{src}' at '{dst}'. That file does not exist on the server. "
            "Copy it into the image (COPY in the Dockerfile), or use an absolute path on the server.")
        return None
    name = f"{slug(service)}_{slug(dst)}"[:60]
    new[name] = True
    warnings.append(f"{service}: local folder '{src}' -> volume '{name}' on the server (starts empty).")
    return name


def dump_stack(stack: dict, cfg: dict) -> str:
    header = (f"# Generated by stackship {__version__} from {cfg['compose_path'].name}\n"
              f"# Do not edit it in Portainer: it is replaced on every deploy. "
              f"Change the project's compose file or the stack variables instead.\n")
    return header + yaml.safe_dump(stack, sort_keys=False, allow_unicode=True, default_flow_style=False)


def diff_stacks(content, stack: dict) -> dict:
    """What changes between the stack file on the server (None: no stack yet) and `stack`."""
    try:
        old = yaml.safe_load(content or "") or {}
    except yaml.YAMLError:
        old = None
    if not isinstance(old, dict) or not isinstance(old.get("services") or {}, dict):
        raise DeployError("The stack file on the server is not a valid compose file.")
    # sorted and without comments, so that only real changes show up
    before, after = (yaml.safe_dump(s, allow_unicode=True, default_flow_style=False, width=1000).splitlines()
                     if s else [] for s in (old, stack))
    a, b = old.get("services") or {}, stack["services"]
    return {
        "text": "\n".join(difflib.unified_diff(before, after, "server", "local", lineterm="")),
        "services": {"added": [s for s in b if s not in a], "removed": [s for s in a if s not in b],
                     "changed": [s for s in b if s in a and a[s] != b[s]]},
        "sections": sorted(k for k in {*old, *stack} - {"services"} if old.get(k) != stack.get(k)),
    }


def resolve_variables(cfg: dict, analysis: dict, server_env: dict, override: bool):
    """Server > .env.deploy > local values. Returns (env, origin, missing)."""
    base = cfg["_base"]
    deploy_vals = read_env_file(base / cfg["env_deploy_file"])
    local_vals = dict(analysis["env_file_values"])
    local_vals.update(read_env_file(cfg["compose_path"].parent / ".env"))
    env, origin, missing = {}, {}, []
    for k, optional in analysis["vars"].items():
        if k in server_env and not (override and k in deploy_vals):
            env[k], origin[k] = server_env[k], "server"
        elif k in deploy_vals:
            env[k], origin[k] = deploy_vals[k], cfg["env_deploy_file"]
        elif k in os.environ and k in local_vals:
            env[k], origin[k] = os.environ[k], "local environment"
        elif k in local_vals:
            env[k], origin[k] = local_vals[k], LOCAL_ORIGIN
        elif not optional:
            missing.append(k)
    # extra variables already on the server are kept
    for k, v in server_env.items():
        env.setdefault(k, v)
        origin.setdefault(k, "server")
    return env, origin, missing
