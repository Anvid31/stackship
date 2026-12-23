"""`stackship ui`: read-only local page with the security reports of one project.

Serves .stackship/reports on the loopback interface only. The page is rendered on every
request from each version's summary.json, so reloading shows new scans.
"""

from __future__ import annotations

import io
import json
import threading
import time
import webbrowser
from html import escape
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

from .common import DeployError, info, step

LABEL = {"ok": "OK", "warn": "WARN", "fail": "FAIL", "error": "ERROR"}
# Reports contain text from the scanned app: no scripts, no external resources, no forms.
CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
       "form-action 'none'; frame-ancestors 'none'")

STYLE = """
:root{color-scheme:light dark;--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#475569;--line:#cbd5e1;--link:#1d4ed8;
--ok:#166534;--warn:#854d0e;--fail:#b91c1c;--error:#7e22ce;--none:#475569}
@media(prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1b2336;--fg:#f8fafc;--muted:#a3b1c6;--line:#475569;
--link:#93c5fd;--ok:#4ade80;--warn:#facc15;--fail:#fca5a5;--error:#d8b4fe;--none:#a3b1c6}}
*{box-sizing:border-box}
body{margin:0 auto;padding:1.5rem 1rem 3rem;max-width:72rem;background:var(--bg);color:var(--fg);
font:16px/1.5 system-ui,sans-serif}
h1{font-size:1.5rem;margin:0}h2{font-size:1.125rem;margin:2rem 0 .75rem}h3{font-size:1rem;margin:1.25rem 0 .25rem}
p{margin:.5rem 0}a{color:var(--link)}code,.version{font-family:ui-monospace,monospace}
.muted{color:var(--muted)}
.card,details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:.5rem}
.card,.body{padding:.75rem 1rem}
.head{display:flex;flex-wrap:wrap;gap:.25rem 1rem;align-items:center}
summary{padding:.65rem 1rem;cursor:pointer}summary .head{display:inline-flex}
:focus-visible{outline:3px solid var(--link);outline-offset:2px}
.version{font-weight:600;overflow-wrap:anywhere}
.badge{border:1px solid;border-radius:4px;padding:0 .5rem;font-size:.875rem;font-weight:600;white-space:nowrap}
.ok{color:var(--ok)}.warn{color:var(--warn)}.fail{color:var(--fail)}.error{color:var(--error)}.none{color:var(--none)}
.note{border-left:4px solid var(--warn);padding-left:.75rem;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.9375rem}
th,td{border-top:1px solid var(--line);padding:.5rem .75rem .5rem 0;text-align:left;vertical-align:top}
th{border-top:0;color:var(--muted);font-weight:600}td{overflow-wrap:break-word;white-space:pre-line}
"""


def _link(url, text):
    """External link, only for http(s): the URL comes from the tools' output."""
    text = escape(str(text))
    if urlsplit(str(url or "")).scheme not in ("http", "https"):
        return text
    return f'<a href="{escape(str(url))}" target="_blank" rel="noopener noreferrer">{text}</a>'


def _table(label, columns, rows):
    head = "".join(f'<th scope="col">{c}</th>' for c in columns)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return (f'<div class="scroll" role="region" aria-label="{escape(label)}" tabindex="0">'
            f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>")


def _badge(status):
    return f'<span class="badge {status}">{LABEL[status]}</span>'


def _summary(folder):
    """(header, body) HTML from summary.json. Raises if the file is damaged."""
    doc = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    results = doc["results"]
    blocking = [(r, f) for r in results for f in r["blocking"]]
    head = f"{_badge(doc['status'])}<span>{len(blocking)} blocking</span>"
    body = ""
    if doc.get("allowed_by"):
        body += f'<p class="note">Allowed with --allow-vulns: {escape(str(doc["allowed_by"]))}</p>'
    rows = []
    for r in results:
        report = (f'<a href="/{quote(folder.name)}/{quote(str(r["report"]))}">Open'
                  f'<span class="muted"> {escape(str(r["report"]).rsplit(".", 1)[-1].upper())}</span></a>'
                  if r["report"] else "-")
        rows.append((escape(str(r["tool"])), escape(str(r["target"])), _badge(r["status"]),
                     escape(str(r["summary"] or "")), report))
    if rows:
        body += "<h3>Tools</h3>" + _table(
            f"Tools of {folder.name}", ("Tool", "Target", "Status", "Summary", "Report"), rows)
    if blocking:
        body += "<h3>Blocking findings</h3>" + _table(
            f"Blocking findings of {folder.name}", ("Severity", "ID", "Finding", "Where", "Tool"),
            [(escape(str(f["sev"])), _link(f.get("url"), f["id"]), escape(str(f["detail"])),
              escape(str(f["where"])), escape(str(r["tool"]))) for r, f in blocking])
    return head, body


def _version(folder, modified):
    """(header, body) HTML of one version, whatever state its folder is in."""
    full = (folder / "summary.html").is_file()
    if (folder / "summary.json").is_file():
        try:
            head, body = _summary(folder)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            head = '<span class="badge none">UNREADABLE</span>'
            body = "<p>summary.json is damaged. Run the scan again.</p>"
    elif full:
        head = '<span class="badge none">NO SUMMARY</span>'
        body = "<p>Scanned with a stackship version older than 1.2.0. Open the full report.</p>"
    else:
        head = '<span class="badge none">INCOMPLETE</span>'
        body = "<p>Incomplete or still running: the build or the smoke test may have failed.</p>"
    if full:
        body += f'<p><a href="/{quote(folder.name)}/summary.html">Full report with every finding</a></p>'
    date = time.strftime("%Y-%m-%d %H:%M", time.localtime(modified))
    head = (f'<span class="head"><span class="version">{escape(folder.name)}</span>{head}'
            f'<span class="muted">{date}</span></span>')
    return head, body


def render(project, reports):
    folders = []
    for p in reports.iterdir() if reports.is_dir() else ():
        try:
            if p.is_dir():
                folders.append((p.stat().st_mtime, p))
        except OSError:  # a running scan can replace the folder at any moment
            continue
    versions = [_version(p, modified) for modified, p in sorted(folders, reverse=True)]
    if versions:
        head, body = versions[0]
        main = f'<h2>Latest version</h2><section class="card">{head}{body}</section>'
        if versions[1:]:
            main += "<h2>Previous versions</h2>" + "".join(
                f'<details><summary>{h}</summary><div class="body">{b}</div></details>' for h, b in versions[1:])
    else:
        main = '<p class="card">No reports yet. Run <code>stackship scan</code> and reload this page.</p>'
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(project)} · stackship</title><style>{STYLE}</style></head>
<body><header><h1>{escape(project)}</h1><p class="muted">Security reports. Reload to see new scans.</p></header>
<main>{main}</main></body></html>"""


class Handler(SimpleHTTPRequestHandler):
    def send_head(self):  # used by GET and HEAD
        # A website could point its own domain at 127.0.0.1 to read the reports (DNS rebinding).
        # Only the name is checked, so an SSH tunnel on another port still works.
        if self.headers.get("Host", "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
            self.send_error(403)
            return None
        reports = Path(self.directory)
        if urlsplit(self.path).path == "/":
            page = render(self.server.project, reports).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            return io.BytesIO(page)
        path = Path(self.translate_path(self.path)).resolve()  # resolve: no symlinks out of the folder
        if not path.is_file() or reports not in path.parents:
            self.send_error(404)
            return None
        return super().send_head()

    def end_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *args):
        pass


def make_server(base, port=0):
    base = Path(base).resolve()
    if not base.is_dir():
        raise DeployError(f"{base} is not a folder")
    reports = base / ".stackship" / "reports"

    def handler(*args):
        return Handler(*args, directory=str(reports.resolve()))

    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    except (OSError, OverflowError) as e:
        raise DeployError(f"Could not open port {port}: {e}") from None
    server.project = base.name
    return server


def serve(base, port=0, open_browser=True):
    with make_server(base, port) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        step(f"Security reports: {url}")
        info("Ctrl+C to stop.")
        if open_browser:  # in a thread: a text-mode browser blocks until it closes
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print()
    return 0
