"""Local security scans. Everything runs in Docker containers, nothing to install:

- Trivy (aquasec/trivy): the project's code -> vulnerable dependencies, secrets and
  misconfigurations (Dockerfile); and every built image -> OS packages and libraries.
- ZAP (ghcr.io/zaproxy): DAST against the app running locally: baseline (passive) or
  full (active) on every HTTP port, plus an API scan when the service exposes OpenAPI.
  `scan --url` points it at a published app instead.

Results are printed, saved per version in .stackship/reports/<version>/ (each tool's
JSON/HTML + summary.html and summary.json) and evaluated against the project's policy.
"""

from __future__ import annotations

import functools
import html
import json
import os
import platform
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .common import info, warn

SEC_DEFAULTS = {
    "enabled": True,
    # Trivy
    "trivy": True,
    # Pinned on purpose: never `latest`. In March 2026 the Trivy release pipeline was
    # compromised and malicious images were published (CVE-2026-33634). Bump deliberately.
    "trivy_image": "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
    "trivy_fail_on": ["CRITICAL", "HIGH"],      # severities that block
    "trivy_ignore_unfixed": True,               # no fix available: reported, doesn't block
    "trivy_secrets_block": True,                # secrets in the code block
    "trivy_misconfig_block": False,             # misconfigurations: warning only
    "skip_paths": ["**/node_modules", "**/.venv", "**/venv", "**/__pycache__", ".git"],
    # ZAP
    "zap": True,
    "zap_image": "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c",
    "zap_fail_on": "high",                      # high | medium | low | none
    "zap_mode": "baseline",                     # baseline (passive) | full (active)
    "zap_minutes": 1,                           # spider minutes
    "zap_ajax_spider": False,                   # true for SPAs (Vue/React) -> slower
    "zap_targets": {},                          # {"service": "/path"}; empty = every HTTP port
    "zap_api_specs": {},                        # {"service": "/openapi.json"}; empty = autodetect
    "zap_timeout_minutes": 20,
}

RISK = {"high": 3, "medium": 2, "low": 1, "none": 99}
RISK_NAME = {3: "High", 2: "Medium", 1: "Low", 0: "Info"}
OPENAPI_CANDIDATES = ["/openapi.json", "/api/openapi.json", "/docs/openapi.json", "/swagger.json",
                      "/api/swagger.json", "/v3/api-docs", "/api/schema/?format=json", "/swagger/?format=openapi"]


def security_config(project_cfg: dict) -> dict:
    sec = dict(SEC_DEFAULTS)
    sec.update(project_cfg.get("security") or {})
    sec["trivy_fail_on"] = [s.upper() for s in sec["trivy_fail_on"]]
    if sec["zap_fail_on"] not in RISK:
        raise ValueError("security.zap_fail_on must be high, medium, low or none")
    if sec["zap_mode"] not in ("baseline", "full"):
        raise ValueError("security.zap_mode must be baseline or full")
    return sec


LOCAL_AUTH = "STACKSHIP_ZAP_AUTH"
URL_AUTH = "STACKSHIP_ZAP_URL_AUTH"     # separate, so the local credential never reaches a published app


def zap_auth(var=LOCAL_AUTH):
    """(header, value) for authenticated scans, or None. Environment only: a token never goes in stackship.json."""
    value = os.environ.get(var, "").strip()
    return (os.environ.get(f"{var}_HEADER") or "Authorization", value) if value else None


class Scan:
    """Collects the results of every tool for one version."""

    def __init__(self, base, tag, sec):
        self.base = Path(base)
        self.tag = tag
        self.sec = sec
        self.dir = self.base / ".stackship" / "reports" / tag
        if self.dir.exists():
            shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.auth_var, self.auth_site = LOCAL_AUTH, "host.docker.internal"
        self.results = []   # dicts: tool, target, status, summary, findings, report

    # ------------------------------------------------------------------ Trivy
    def _trivy(self, args, filename, extra_mounts=()):
        output = self.dir / filename
        cmd = ["-v", "stackship-trivy-cache:/root/.cache/", "-v", f"{docker_path(self.base)}:/src:ro",
               "-v", f"{docker_path(self.dir)}:/out", *extra_mounts, self.sec["trivy_image"], *args,
               "--quiet", "--format", "json", "--output", f"/out/{filename}",
               "--severity", "LOW,MEDIUM,HIGH,CRITICAL"]
        if self.sec["trivy_ignore_unfixed"]:
            cmd.append("--ignore-unfixed")
        if (self.base / ".trivyignore").is_file():
            cmd += ["--ignorefile", "/src/.trivyignore"]
        info("$ docker run " + " ".join(cmd[:10]) + " ...")
        code, log = docker_run(cmd)
        if code != 0 or not output.is_file():
            return None, (log or "no output").strip()[-600:]
        try:
            return json.loads(output.read_text(encoding="utf-8")), None
        except ValueError:
            return None, "Trivy did not return valid JSON"

    def trivy_code(self):
        if not (self.sec["enabled"] and self.sec["trivy"]):
            return
        args = ["fs", "/src", "--scanners", "vuln,secret,misconfig",
                "--skip-dirs", "/src/.stackship", "--skip-files", "**/.env", "--skip-files", "**/.env.*"]
        for p in self.sec["skip_paths"]:
            args += ["--skip-dirs", p if p.startswith("**") else f"/src/{p}"]
        data, err = self._trivy(args, "trivy-code.json")
        self._record_trivy("Trivy code", "project (dependencies, secrets, Dockerfile)", data, err, "trivy-code.json")

    def trivy_images(self, images):
        if not (self.sec["enabled"] and self.sec["trivy"]):
            return
        sock = ["-v", "/var/run/docker.sock:/var/run/docker.sock"]
        for img in images:
            name = "trivy-image-" + img.replace("/", "_").replace(":", "_") + ".json"
            data, err = self._trivy(["image", img], name, sock)
            self._record_trivy("Trivy image", img, data, err, name)

    def _record_trivy(self, tool, target, data, err, filename):
        if data is None:
            self.results.append({"tool": tool, "target": target, "status": "error",
                                 "summary": err, "findings": [], "report": None})
            warn(f"{tool} could not run: {err.splitlines()[-1] if err else ''}")
            return
        fail_on = set(self.sec["trivy_fail_on"])
        findings, count = [], {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        secrets = misconf = 0
        blocks = False
        for res in data.get("Results") or []:
            where = res.get("Target", "")
            for v in res.get("Vulnerabilities") or []:
                sev = v.get("Severity", "UNKNOWN")
                count[sev] = count.get(sev, 0) + 1
                b = sev in fail_on and (bool(v.get("FixedVersion")) or not self.sec["trivy_ignore_unfixed"])
                blocks |= b
                findings.append({"kind": "vuln", "sev": sev, "blocks": b, "id": v.get("VulnerabilityID"),
                                 "detail": f"{v.get('PkgName')} {v.get('InstalledVersion')} -> "
                                           f"{v.get('FixedVersion') or 'no fix'}",
                                 "where": where, "title": v.get("Title") or "", "url": v.get("PrimaryURL") or ""})
            for s in res.get("Secrets") or []:
                secrets += 1
                b = self.sec["trivy_secrets_block"]
                blocks |= b
                findings.append({"kind": "secret", "sev": s.get("Severity", "HIGH"), "blocks": b,
                                 "id": s.get("RuleID"), "detail": s.get("Title", ""),
                                 "where": f"{where}:{s.get('StartLine', '?')}", "title": "", "url": ""})
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") == "PASS":
                    continue
                misconf += 1
                sev = m.get("Severity", "LOW")
                b = self.sec["trivy_misconfig_block"] and sev in fail_on
                blocks |= b
                findings.append({"kind": "config", "sev": sev, "blocks": b, "id": m.get("ID") or m.get("AVDID"),
                                 "detail": m.get("Title", ""), "where": where,
                                 "title": m.get("Message", ""), "url": m.get("PrimaryURL") or ""})
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda h: (not h["blocks"], order.get(h["sev"], 9)))
        summary = (f"{count['CRITICAL']} crit · {count['HIGH']} high · {count['MEDIUM']} med · "
                   f"{count['LOW']} low · {secrets} secrets · {misconf} config")
        status = "fail" if blocks else ("warn" if findings else "ok")
        self.results.append({"tool": tool, "target": target, "status": status,
                             "summary": summary, "findings": findings, "report": filename})
        self._print(tool, target, status, summary, findings)

    # ------------------------------------------------------------------ ZAP
    def zap(self, http_targets):
        """http_targets: [(service, port)] whose ports answered HTTP locally."""
        if not (self.sec["enabled"] and self.sec["zap"]):
            return
        explicit = self.sec["zap_targets"]
        if explicit:
            targets = [(s, p, explicit[s]) for s, p in http_targets if s in explicit]
        else:
            targets = [(s, p, "/") for s, p in http_targets]
        if not targets:
            warn("ZAP: no published HTTP ports to scan (skipped).")
            return
        self._zap_prepare()
        for svc, port, path in targets:
            self._zap_spider(f"http://host.docker.internal:{port}{path}", f"{svc} :{port}{path}", f"zap-{svc}-{port}")

            spec = self.sec["zap_api_specs"].get(svc) or detect_openapi(port)
            if spec:
                args = ["zap-api-scan.py", "-t", f"http://host.docker.internal:{port}{spec}", "-f", "openapi",
                        "-O", f"http://host.docker.internal:{port}", "-I"]
                self._zap_run("ZAP API", f"{svc} :{port}{spec}", f"zap-api-{svc}-{port}", args)

    def zap_url(self, url):
        """A published app. No API scan here: zap-api-scan.py always attacks, even in baseline mode."""
        self.auth_var, self.auth_site = URL_AUTH, urlsplit(url).hostname
        self._zap_prepare()
        self._zap_spider(url, url, "zap-url")

    def _zap_prepare(self):
        if platform.system() != "Windows":
            os.chmod(self.dir, 0o777)  # noqa: S103 - the ZAP container writes as user 'zap'
        rules = self.base / ".zap" / "rules.tsv"
        if rules.is_file():
            shutil.copy(rules, self.dir / "rules.tsv")
        auth = zap_auth(self.auth_var)
        if auth:
            info(f"ZAP: authenticated scan, sending the {auth[0]} header from {self.auth_var}.")

    def _zap_spider(self, url, target, name):
        script = "zap-full-scan.py" if self.sec["zap_mode"] == "full" else "zap-baseline.py"
        args = [script, "-t", url, "-m", str(self.sec["zap_minutes"]), "-I"]
        if self.sec["zap_ajax_spider"]:
            args.append("-j")
        self._zap_run(f"ZAP {self.sec['zap_mode']}", target, name, args)

    def _zap_run(self, tool, target, name, args):
        args = args + ["-J", f"{name}.json", "-r", f"{name}.html"]
        if (self.dir / "rules.tsv").is_file():
            args += ["-c", "rules.tsv"]
        env, auth_args, auth = None, [], zap_auth(self.auth_var)
        if auth:
            # ZAP reads these itself. `-e NAME` without a value keeps the token out of the command line.
            # SITE limits the header to the scanned app, so it isn't sent to third-party hosts.
            env = dict(os.environ, ZAP_AUTH_HEADER=auth[0], ZAP_AUTH_HEADER_VALUE=auth[1],
                       ZAP_AUTH_HEADER_SITE=self.auth_site)
            for var in ("ZAP_AUTH_HEADER", "ZAP_AUTH_HEADER_VALUE", "ZAP_AUTH_HEADER_SITE"):
                auth_args += ["-e", var]
        cmd = ["--add-host=host.docker.internal:host-gateway", *auth_args,
               "-v", f"{docker_path(self.dir)}:/zap/wrk:rw", self.sec["zap_image"], *args]
        info(f"$ docker run ... {args[0]} -t {args[2]}")
        code, output = docker_run(cmd, timeout=self.sec["zap_timeout_minutes"] * 60, env=env)
        report = self.dir / f"{name}.json"
        if code not in (0, 1, 2) or not report.is_file():
            last = "\n".join(output.strip().splitlines()[-6:])
            self.results.append({"tool": tool, "target": target, "status": "error",
                                 "summary": last, "findings": [], "report": None})
            warn(f"{tool} failed on {target}:\n{last}")
            return
        data = json.loads(report.read_text(encoding="utf-8"))
        threshold = RISK[self.sec["zap_fail_on"]]
        rules = read_zap_rules(self.base / ".zap" / "rules.tsv")
        findings, count = [], {3: 0, 2: 0, 1: 0, 0: 0}
        for site in data.get("site") or []:
            for a in site.get("alerts") or []:
                risk = int(a.get("riskcode", 0))
                rule = rules.get(str(a.get("pluginid")))
                if rule == "IGNORE":
                    continue
                count[risk] = count.get(risk, 0) + 1
                blocks = (rule == "FAIL") or (risk >= threshold and rule not in ("WARN", "INFO"))
                findings.append({"kind": "dast", "sev": RISK_NAME.get(risk, "?"), "blocks": blocks,
                                 "id": a.get("pluginid"), "detail": a.get("alert") or a.get("name"),
                                 "where": f"{a.get('count', '?')} URL(s)" + (f" · rule {rule}" if rule else ""),
                                 "title": "",
                                 "url": f"https://www.zaproxy.org/docs/alerts/{a.get('pluginid')}/"})
        levels = ["Info", "Low", "Medium", "High"]
        findings.sort(key=lambda h: (not h["blocks"], -levels.index(h["sev"]) if h["sev"] in levels else 0))
        summary = f"{count[3]} high · {count[2]} med · {count[1]} low · {count[0]} info"
        blocks = any(h["blocks"] for h in findings)
        status = "fail" if blocks else ("warn" if count[2] or count[3] else "ok")
        self.results.append({"tool": tool, "target": target, "status": status,
                             "summary": summary, "findings": findings, "report": f"{name}.html"})
        self._print(tool, target, status, summary, findings)

    # ------------------------------------------------------------------ output
    def _print(self, tool, target, status, summary, findings):
        mark = {"ok": "OK   ", "warn": "WARN ", "fail": "FAIL ", "error": "ERROR"}[status]
        info(f"{mark} {tool} · {target}: {summary}")
        for h in [h for h in findings if h["blocks"]][:8]:
            info(f"       [blocks] {h['sev']:<8} {h['id']}  {h['detail']}  ({h['where']})")
        rest = len([h for h in findings if h["blocks"]]) - 8
        if rest > 0:
            info(f"       ... and {rest} more (see report)")

    def overall_status(self):
        statuses = [r["status"] for r in self.results]
        for s in ("error", "fail", "warn"):
            if s in statuses:
                return s
        return "ok"

    def short_summary(self):
        """Short text saved as a stack variable (traceability in Portainer)."""
        parts = [f"{r['tool'].split()[0].lower()}:{r['status']}" for r in self.results]
        return f"{self.overall_status()} [{', '.join(parts)}] {time.strftime('%Y-%m-%d %H:%M')}"

    def write_html(self, project, allowed_by=None):
        rows = []
        color = {"ok": "#1f7a3d", "warn": "#9a6700", "fail": "#b42318", "error": "#6b21a8"}
        for r in self.results:
            link = f'<a href="{html.escape(r["report"])}">report</a>' if r["report"] else ""
            rows.append(f'<tr><td>{html.escape(r["tool"])}</td><td>{html.escape(r["target"])}</td>'
                        f'<td style="color:{color[r["status"]]};font-weight:600">{r["status"].upper()}</td>'
                        f'<td>{html.escape(r["summary"] or "")}</td><td>{link}</td></tr>')
        details = []
        for r in self.results:
            if not r["findings"]:
                continue
            items = "".join(
                f'<tr{" class=b" if h["blocks"] else ""}><td>{html.escape(str(h["sev"]))}</td>'
                f'<td>{"yes" if h["blocks"] else ""}</td><td>{html.escape(str(h["id"]))}</td>'
                f'<td>{html.escape(str(h["detail"]))}</td><td>{html.escape(str(h["where"]))}</td>'
                f'<td>{("<a href=" + chr(34) + html.escape(h["url"]) + chr(34) + ">ref</a>") if h["url"] else ""}</td></tr>'
                for h in r["findings"][:300])
            details.append(f'<h3>{html.escape(r["tool"])} · {html.escape(r["target"])}</h3>'
                           f'<table><tr><th>Severity</th><th>Blocks</th><th>ID</th><th>Finding</th>'
                           f'<th>Where</th><th></th></tr>{items}</table>')
        policy = (f"Trivy blocks: {', '.join(self.sec['trivy_fail_on'])}"
                  f"{' with a fix' if self.sec['trivy_ignore_unfixed'] else ''}"
                  f"{' + secrets' if self.sec['trivy_secrets_block'] else ''}"
                  f"{' + config' if self.sec['trivy_misconfig_block'] else ''} · "
                  f"ZAP blocks: {self.sec['zap_fail_on']} or above ({self.sec['zap_mode']}"
                  f"{', authenticated' if zap_auth(self.auth_var) else ''})")
        exception = (f'<p class="exc">Deployed with blocking findings, authorized with --allow-vulns: '
                     f'{html.escape(allowed_by)}</p>') if allowed_by else ""
        overall = self.overall_status()
        doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Security · {html.escape(project)} · {html.escape(self.tag)}</title>
<style>body{{font:14px system-ui,sans-serif;margin:2rem;color:#1d2433}}table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}
td,th{{border-bottom:1px solid #e3e6ec;padding:.35rem .5rem;text-align:left;vertical-align:top}}th{{background:#f4f6f9}}
tr.b td{{background:#fdecea}}.meta{{color:#5b6475}}.exc{{background:#fff4e5;padding:.6rem;border-left:4px solid #9a6700}}</style></head>
<body><h1>Security · {html.escape(project)}</h1>
<p class="meta">Version <b>{html.escape(self.tag)}</b> · {time.strftime('%Y-%m-%d %H:%M')} · Result:
<b style="color:{color[overall]}">{overall.upper()}</b><br>Policy: {html.escape(policy)}</p>
{exception}<table><tr><th>Tool</th><th>Target</th><th>Status</th><th>Summary</th><th></th></tr>{''.join(rows)}</table>
{''.join(details)}</body></html>"""
        p = self.dir / "summary.html"
        p.write_text(doc, encoding="utf-8")
        return p

    def write_json(self, project, allowed_by=None):
        """Short summary for scripts and AI agents. Non-blocking findings are only counted; see each `report`."""
        doc = {
            "project": project, "version": self.tag, "status": self.overall_status(), "allowed_by": allowed_by,
            "results": [{"tool": r["tool"], "target": r["target"], "status": r["status"], "summary": r["summary"],
                         "report": r["report"], "blocking": [h for h in r["findings"] if h["blocks"]],
                         "non_blocking": sum(not h["blocks"] for h in r["findings"])} for r in self.results],
        }
        p = self.dir / "summary.json"
        p.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return p


@functools.lru_cache(maxsize=None)
def _docker_translates_paths():
    """Docker Desktop accepts Windows paths; a dockerd inside WSL or a remote one doesn't."""
    if platform.system() != "Windows":
        return True
    r = subprocess.run(["docker", "info", "--format", "{{.OperatingSystem}}"], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    return "Docker Desktop" in r.stdout or "Windows" in r.stdout


def docker_path(path):
    """Host path as the daemon sees it (D:\\x -> /mnt/d/x with dockerd inside WSL)."""
    p = Path(path).resolve()
    if _docker_translates_paths() or not p.drive:
        return str(p)
    return f"/mnt/{p.drive.rstrip(':').lower()}{p.as_posix()[len(p.drive):]}"


def docker_run(args, timeout=None, env=None):
    """Detached `docker run` + `docker logs`: doesn't depend on attaching to the container,
    which fails with some remote daemons or WSL exposed over TCP. Returns (exit code, logs)."""
    r = subprocess.run(["docker", "run", "-d", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, encoding="utf-8", errors="replace", env=env)
    if r.returncode != 0:
        return r.returncode, r.stderr or r.stdout
    cid = r.stdout.strip()
    try:
        w = subprocess.run(["docker", "wait", cid], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=timeout)
        code = int(w.stdout.strip()) if w.stdout.strip().lstrip("-").isdigit() else 125
        logs = subprocess.run(["docker", "logs", cid], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace").stdout
        return code, logs
    except subprocess.TimeoutExpired:
        return 3, "timed out"
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def read_zap_rules(path):
    """.zap/rules.tsv:  <pluginid> TAB <IGNORE|INFO|WARN|FAIL> TAB (comment/justification)"""
    rules = {}
    if not path.is_file():
        return rules
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t") if "\t" in line else line.split()
        if len(parts) >= 2 and parts[1].strip().upper() in ("IGNORE", "INFO", "WARN", "FAIL"):
            rules[parts[0].strip()] = parts[1].strip().upper()
    return rules


def detect_openapi(port):
    auth = zap_auth()
    for path in OPENAPI_CANDIDATES:
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")  # noqa: S310
            if auth:
                req.add_unredirected_header(*auth)  # never follow a redirect with the token
            with urllib.request.urlopen(req, timeout=4) as r:  # noqa: S310
                if r.status != 200:
                    continue
                body = r.read(400000)
            data = json.loads(body)
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                return path
        except Exception:  # noqa: S112 - probing candidates, failures are expected
            continue
    return None


def redirect_origin(url):
    """Origin the URL ends up at if it isn't its own, or None. ZAP doesn't leave the origin it is given."""
    try:
        with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310 - http(s) checked by the caller
            final = r.geturl()
    except urllib.error.HTTPError as e:
        final = e.geturl()
    except Exception:  # certificate, DNS...: ZAP reports it if it can't get there either
        return None
    old, new = urlsplit(url), urlsplit(final)
    return None if (old.scheme, old.netloc) == (new.scheme, new.netloc) else f"{new.scheme}://{new.netloc}"


def prune_old_reports(base, keep=20):
    d = Path(base) / ".stackship" / "reports"
    if not d.is_dir():
        return
    folders = sorted((p for p in d.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime, reverse=True)
    for p in folders[keep:]:
        shutil.rmtree(p, ignore_errors=True)
