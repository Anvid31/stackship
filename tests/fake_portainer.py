"""In-process fake of the Portainer CE API — just enough for stackship's calls."""

from __future__ import annotations

import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = "test-token"


class State:
    def __init__(self):
        self.stacks = {}          # id -> {"Id", "Name", "EndpointId", "Env", "file"}
        self.images = set()       # "repo:tag" present on the server
        self.uploads = []         # sizes of uploaded archives
        self.legacy_create = False  # emulate Portainer < 2.19
        self.load_error = None    # make /images/load fail inside a 200 response
        self.unhealthy = set()    # services reported as exited
        self.deploy_statuses = []  # stack Status values that successive GET /api/stacks report
        self.calls = []
        self.log_tails = []       # (container, tail) of each logs request
        self.unreadable_logs = set()  # containers whose logs answer 500
        self.pending_images = []  # images that the next upload "contains"


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body=None, raw=None):
            data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def _route(self, method):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            state.calls.append((method, u.path))
            if self.headers.get("X-API-Key") != API_KEY:
                return self._send(401, {"message": "Unauthorized"})
            p = u.path
            if method == "GET" and p == "/api/endpoints":
                return self._send(200, [{"Id": 1, "Name": "local"}])
            if method == "GET" and p == "/api/stacks":
                if state.stacks and state.deploy_statuses:
                    status = state.deploy_statuses.pop(0)
                    for s in state.stacks.values():
                        s["Status"] = status
                        s["DeploymentStatus"] = [{"Status": status, "Message": "port is already allocated"}]
                return self._send(200, [{k: v for k, v in s.items() if k != "file"} for s in state.stacks.values()])
            if method == "POST" and p == "/api/stacks/create/standalone/string":
                if state.legacy_create:
                    return self._send(404, {"message": "not found"})
                b = json.loads(self._body())
                return self._create(b["name"], b["stackFileContent"], b["env"])
            if method == "POST" and p == "/api/stacks" and q.get("type") == ["2"]:
                b = json.loads(self._body())
                return self._create(b["Name"], b["StackFileContent"], b["Env"])
            m = re.fullmatch(r"/api/stacks/(\d+)(/file)?", p)
            if m:
                s = state.stacks[int(m.group(1))]
                if method == "GET" and m.group(2):
                    return self._send(200, {"StackFileContent": s["file"]})
                if method == "PUT":
                    b = json.loads(self._body())
                    s["file"], s["Env"] = b["stackFileContent"], b["env"]
                    return self._send(200, {k: v for k, v in s.items() if k != "file"})
            m = re.fullmatch(r"/api/endpoints/1/docker(/.*)", p)
            if m:
                return self._docker(method, urllib.parse.unquote(m.group(1)), q)
            return self._send(404, {"message": f"no route {method} {p}"})

        def _create(self, name, content, env):
            sid = len(state.stacks) + 1
            state.stacks[sid] = {"Id": sid, "Name": name, "EndpointId": 1, "Env": env, "file": content}
            return self._send(200, {"Id": sid})

        def _docker(self, method, p, q):
            if method == "POST" and p == "/images/load":
                state.uploads.append(len(self._body()))
                if state.load_error:
                    return self._send(200, raw=json.dumps({"errorDetail": {"message": state.load_error},
                                                           "error": state.load_error}).encode() + b"\n")
                state.images.update(state.pending_images)
                return self._send(200, raw=b'{"stream":"Loaded image"}\n')
            m = re.fullmatch(r"/images/(.+)/json", p)
            if method == "GET" and m:
                return self._send(200 if m.group(1) in state.images else 404, {})
            if method == "GET" and p == "/images/json":
                repo = json.loads(q["filters"][0])["reference"][0]
                return self._send(200, [{"RepoTags": [t], "Created": i}
                                        for i, t in enumerate(sorted(state.images)) if t.startswith(repo + ":")])
            m = re.fullmatch(r"/images/(.+)", p)
            if method == "DELETE" and m:
                state.images.discard(m.group(1))
                return self._send(200, [])
            if method == "GET" and p == "/containers/json":
                project = json.loads(q["filters"][0])["label"][0].split("=", 1)[1]
                out = []
                for s in state.stacks.values():
                    if s["Name"] != project:
                        continue
                    import yaml

                    for svc in yaml.safe_load(s["file"])["services"]:
                        bad = svc in state.unhealthy
                        out.append({"Id": f"{svc}-id", "State": "exited" if bad else "running",
                                    "Status": "Exited (1)" if bad else "Up 5 seconds",
                                    "Labels": {"com.docker.compose.service": svc}})
                return self._send(200, out)
            if method == "GET" and p.endswith("/logs"):
                cid = p.split("/")[2]
                state.log_tails.append((cid, q["tail"][0]))
                if cid in state.unreadable_logs:
                    return self._send(500, {"message": "logging driver does not support reading"})
                return self._send(200, raw=b"\x01\x00\x00\x00\x00\x00\x00\x05boom\n")
            return self._send(404, {"message": f"no docker route {method} {p}"})

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def do_PUT(self):
            self._route("PUT")

        def do_DELETE(self):
            self._route("DELETE")

    return Handler


def start(ssl_context=None):
    state = State()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    srv.handle_error = lambda *args: None  # rejected TLS handshakes are expected in pinning tests
    if ssl_context:
        srv.socket = ssl_context.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    scheme = "https" if ssl_context else "http"
    return srv, state, f"{scheme}://127.0.0.1:{srv.server_address[1]}"
