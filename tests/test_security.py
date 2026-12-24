import json
import re

import pytest

from stackship import security
from stackship.security import SEC_DEFAULTS, Scan, read_zap_rules, security_config


@pytest.mark.parametrize("key", ["trivy_image", "zap_image"])
def test_scanner_images_are_pinned(key):
    assert re.fullmatch(r"[\w./-]+:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}", SEC_DEFAULTS[key])


def test_security_config_validation():
    assert security_config({"security": {"trivy_fail_on": ["critical"]}})["trivy_fail_on"] == ["CRITICAL"]
    with pytest.raises(ValueError):
        security_config({"security": {"zap_fail_on": "extreme"}})
    with pytest.raises(ValueError):
        security_config({"security": {"zap_mode": "aggressive"}})


def _scan(tmp_path, **overrides):
    return Scan(tmp_path, "v1", dict(SEC_DEFAULTS, **overrides))


def test_trivy_blocks_only_fixable_high_and_critical(tmp_path, capsys):
    scan = _scan(tmp_path)
    data = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "a", "InstalledVersion": "1", "FixedVersion": "2"},
        {"VulnerabilityID": "CVE-2", "Severity": "HIGH", "PkgName": "b", "InstalledVersion": "1", "FixedVersion": ""},
        {"VulnerabilityID": "CVE-3", "Severity": "MEDIUM", "PkgName": "c", "InstalledVersion": "1", "FixedVersion": "2"},
    ]}]}
    scan._record_trivy("Trivy code", "project", data, None, "trivy-code.json")
    r = scan.results[0]
    assert r["status"] == "fail"
    assert [(f["id"], f["blocks"]) for f in r["findings"]] == [("CVE-1", True), ("CVE-2", False), ("CVE-3", False)]
    assert "[blocks]" in capsys.readouterr().out
    strict = _scan(tmp_path, trivy_ignore_unfixed=False)
    strict._record_trivy("Trivy code", "project", data, None, "trivy-code.json")
    assert {f["id"] for f in strict.results[0]["findings"] if f["blocks"]} == {"CVE-1", "CVE-2"}


def test_trivy_secrets_and_misconfig_policy(tmp_path):
    data = {"Results": [{"Target": "Dockerfile",
                         "Secrets": [{"RuleID": "aws-access-key-id", "Title": "AWS", "StartLine": 4}],
                         "Misconfigurations": [{"ID": "DS002", "Severity": "HIGH", "Status": "FAIL"},
                                               {"ID": "DS001", "Severity": "HIGH", "Status": "PASS"}]}]}
    scan = _scan(tmp_path, trivy_secrets_block=False)
    scan._record_trivy("Trivy code", "p", data, None, "f.json")
    assert scan.results[0]["status"] == "warn"
    assert len(scan.results[0]["findings"]) == 2
    scan = _scan(tmp_path, trivy_secrets_block=False, trivy_misconfig_block=True)
    scan._record_trivy("Trivy code", "p", data, None, "f.json")
    assert scan.results[0]["status"] == "fail"


def test_tool_error_blocks(tmp_path):
    scan = _scan(tmp_path)
    scan._record_trivy("Trivy image", "img:1", None, "pull access denied", "x.json")
    assert scan.overall_status() == "error"


def test_zap_rules_file(tmp_path):
    p = tmp_path / "rules.tsv"
    p.write_text("10038\tIGNORE\t(CSP added by the proxy)\n40012 WARN (reviewed)\n# comment\n\n10020\tFAIL\t(x)\nbad line\n")
    assert read_zap_rules(p) == {"10038": "IGNORE", "40012": "WARN", "10020": "FAIL"}


def test_zap_policy_with_rules(tmp_path, monkeypatch):
    (tmp_path / ".zap").mkdir()
    (tmp_path / ".zap" / "rules.tsv").write_text("10038\tIGNORE\t(x)\n40012\tWARN\t(y)\n10020\tFAIL\t(z)\n")
    report = {"site": [{"alerts": [
        {"pluginid": "10038", "riskcode": "3", "alert": "CSP"},           # ignored
        {"pluginid": "40012", "riskcode": "3", "alert": "XSS"},           # high but WARN
        {"pluginid": "10020", "riskcode": "1", "alert": "Clickjacking"},  # low but FAIL
        {"pluginid": "10021", "riskcode": "2", "alert": "Nosniff"},
    ]}]}

    def fake_docker_run(args, timeout=None, env=None):
        wrk = next(a for a in args if a.endswith(":/zap/wrk:rw")).rsplit(":/zap/wrk", 1)[0]
        name = args[args.index("-J") + 1]
        (tmp_path / wrk / name).write_text(json.dumps(report)) if not wrk.startswith("/") else \
            open(f"{wrk}/{name}", "w").write(json.dumps(report))
        return 2, ""

    monkeypatch.setattr(security, "docker_run", fake_docker_run)
    monkeypatch.setattr(security, "detect_openapi", lambda port: None)
    scan = _scan(tmp_path)
    scan.zap([("web", 8080)])
    r = scan.results[0]
    assert r["status"] == "fail"
    assert [(f["id"], f["blocks"]) for f in r["findings"]] == [("10020", True), ("40012", False), ("10021", False)]
    html_path = scan.write_html("my-app", "accepted risk (authorized by dev@example.com)")
    text = html_path.read_text()
    assert "authorized with --allow-vulns" in text and "FAIL" in text
    data = json.loads(scan.write_json("my-app").read_text())
    assert data["status"] == "fail" and data["results"][0]["non_blocking"] == 2
    assert [f["id"] for f in data["results"][0]["blocking"]] == ["10020"]


def test_zap_auth_header_stays_out_of_the_command_line(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(security, "docker_run", lambda args, timeout=None, env=None: calls.append((args, env)) or (3, ""))
    monkeypatch.setattr(security, "detect_openapi", lambda port: None)
    monkeypatch.delenv("STACKSHIP_ZAP_AUTH", raising=False)
    _scan(tmp_path).zap([("web", 8080)])
    monkeypatch.setenv("STACKSHIP_ZAP_AUTH", "Bearer s3cret")
    _scan(tmp_path).zap([("web", 8080)])
    (anon_args, anon_env), (args, env) = calls
    assert anon_env is None and "-e" not in anon_args
    assert env["ZAP_AUTH_HEADER_VALUE"] == "Bearer s3cret" and env["ZAP_AUTH_HEADER"] == "Authorization"
    assert "ZAP_AUTH_HEADER_VALUE" in args and not any("s3cret" in a for a in args)


def test_zap_without_http_targets_is_skipped(tmp_path, capsys):
    scan = _scan(tmp_path)
    scan.zap([])
    assert scan.results == [] and "no published HTTP ports" in capsys.readouterr().out


def test_short_summary(tmp_path):
    scan = _scan(tmp_path)
    scan._record_trivy("Trivy code", "p", {"Results": []}, None, "f.json")
    assert scan.short_summary().startswith("ok [trivy:ok]")


def test_prune_old_reports(tmp_path):
    import os
    import time

    reports = tmp_path / ".stackship" / "reports"
    for i in range(25):
        d = reports / f"v{i}"
        d.mkdir(parents=True)
        os.utime(d, (time.time() - 1000 + i, time.time() - 1000 + i))
    security.prune_old_reports(tmp_path)
    left = sorted(p.name for p in reports.iterdir())
    assert len(left) == 20 and "v0" not in left and "v24" in left


def test_zap_url_uses_its_own_credential_and_never_the_api_scan(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(security, "docker_run", lambda args, timeout=None, env=None: calls.append((args, env)) or (3, ""))
    monkeypatch.setenv("STACKSHIP_ZAP_AUTH", "Bearer local")
    monkeypatch.delenv("STACKSHIP_ZAP_URL_AUTH", raising=False)
    _scan(tmp_path, zap_api_specs={"web": "/openapi.json"}).zap_url("https://app.example.com/x")
    monkeypatch.setenv("STACKSHIP_ZAP_URL_AUTH", "Bearer public")
    _scan(tmp_path).zap_url("https://app.example.com/x")
    (anon_args, anon_env), (args, env) = calls  # one call each: no zap-api-scan.py
    assert anon_env is None and "-e" not in anon_args
    assert "zap-baseline.py" in args and "https://app.example.com/x" in args
    assert env["ZAP_AUTH_HEADER_VALUE"] == "Bearer public" and env["ZAP_AUTH_HEADER_SITE"] == "app.example.com"
    assert not any("Bearer" in a for a in args)


def test_redirect_origin():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            port = self.server.server_port
            to = {"/away": f"http://localhost:{port}/end", "/same": "/end"}.get(self.path)
            self.send_response(302 if to else 404)
            if to:
                self.send_header("Location", to)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as srv:
        Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_port}"
        assert security.redirect_origin(f"{base}/away") == f"http://localhost:{srv.server_port}"
        assert security.redirect_origin(f"{base}/same") is None
        srv.shutdown()
    assert security.redirect_origin(base) is None  # nobody answers: ZAP reports it
