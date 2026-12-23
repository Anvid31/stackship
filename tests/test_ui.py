import http.client
import json
import os
import threading

import pytest

from stackship import cli, ui
from stackship.common import DeployError

FINDING = {"kind": "vuln", "sev": "HIGH", "blocks": True, "id": "CVE-1", "detail": "<script>alert(1)</script>",
           "where": "app", "title": "", "url": "javascript:alert(1)"}


def summary(status="fail", blocking=(FINDING,), allowed_by=None):
    return json.dumps({"project": "shop", "version": "v", "status": status, "allowed_by": allowed_by, "results": [
        {"tool": "Trivy code", "target": "project", "status": status, "summary": "1 high",
         "report": "trivy-code.json", "blocking": list(blocking), "non_blocking": 0}]})


@pytest.fixture
def add(tmp_path):
    """Adds a version folder; each one is newer than the previous."""
    def make(version, **files):
        d = tmp_path / ".stackship" / "reports" / version
        d.mkdir(parents=True)
        for name, content in files.items():
            (d / name.replace("_", ".")).write_text(content, encoding="utf-8")
        make.clock += 60
        os.utime(d, (make.clock, make.clock))
        return d
    make.clock = 1_700_000_000
    return make


@pytest.fixture
def get(tmp_path):
    server = ui.make_server(tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(path="/", host="127.0.0.1", method="GET"):
        c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        c.request(method, path, headers={"Host": host})
        r = c.getresponse()
        body = r.read().decode("utf-8")
        c.close()
        return r, body

    yield request
    server.shutdown()
    server.server_close()


def test_no_reports(get):
    r, body = get()
    assert r.status == 200 and "stackship scan" in body


def test_escapes_findings_and_drops_unsafe_links(add, get):
    add("a1", summary_json=summary(allowed_by="<b>ok</b> (jane)"))
    r, body = get()
    assert "CVE-1" in body and "1 blocking" in body and "FAIL" in body
    assert "<script" not in body and "javascript:" not in body and "<b>ok" not in body
    assert "default-src 'none'" in r.getheader("Content-Security-Policy")


def test_every_folder_state_newest_first(add, get):
    add("older-release", summary_html="<p>full</p>")
    add("damaged", summary_json="{")
    add("wrong-shape", summary_json='{"status": "odd", "results": []}')
    add("running")
    add("newest", summary_json=summary("ok", ()))
    _, body = get()
    names = ["newest", "running", "wrong-shape", "damaged", "older-release"]
    positions = [body.index(f'<span class="version">{n}</span>') for n in names]
    assert positions == sorted(positions)
    assert body.count("UNREADABLE") == 2 and body.count("INCOMPLETE") == 1 and body.count("NO SUMMARY") == 1
    assert 'href="/older-release/summary.html"' in body


def test_new_scan_shows_on_reload(add, get):
    assert "fresh" not in get()[1]
    add("fresh", summary_json=summary("ok", ()))
    assert "fresh" in get()[1]


def test_serves_only_report_files(tmp_path, add, get):
    d = add("a1", summary_html="<p>full</p>")
    (tmp_path / "secret.txt").write_text("private")
    (d / "link.txt").symlink_to(tmp_path / "secret.txt")
    assert get("/a1/summary.html")[1] == "<p>full</p>"
    for path in ("/a1/", "/a1", "/nope", "/../../secret.txt", "/%2e%2e/%2e%2e/secret.txt", "/a1/link.txt"):
        r, body = get(path)
        assert r.status == 404 and "private" not in body, path


@pytest.mark.parametrize("host,status", [("evil.example", 403), ("evil.example:80", 403), ("", 403),
                                         ("localhost:9000", 200), ("127.0.0.1", 200)])
def test_host_header(get, host, status):
    assert get(host=host)[0].status == status


def test_head_and_write_methods(get):
    r, body = get(method="HEAD")
    assert r.status == 200 and body == ""
    assert get(method="POST")[0].status == 501


def test_port_in_use_and_bad_folder(tmp_path, capsys):
    with ui.make_server(tmp_path) as server:
        assert cli.main(["ui", "-C", str(tmp_path), "--no-open", "--port", str(server.server_port)]) == 1
    assert "Could not open port" in capsys.readouterr().err
    with pytest.raises(DeployError):
        ui.make_server(tmp_path / "missing")


def test_command_options(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ui, "serve", lambda *a: calls.append(a) or 0)
    assert cli.main(["ui", "-C", str(tmp_path), "--no-open", "--port", "8123"]) == 0
    assert calls == [(str(tmp_path), 8123, False)]
