"""Minimal Portainer CE API client (stdlib only) with TLS certificate pinning."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .common import DeployError, warn


class PortainerHTTPError(DeployError):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


def tls_fingerprint(host: str, port: int) -> str:
    """SHA-256 of the certificate the server presents (without validating it)."""
    pem = ssl.get_server_certificate((host, port))
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def normalize_fingerprint(value):
    """Accepts 'AB:CD:...' or 'abcd...'; returns lowercase hex without separators."""
    if not value:
        return None
    return value.replace(":", "").replace(" ", "").strip().lower()


class PinnedConnection(http.client.HTTPSConnection):
    """HTTPS that only accepts the certificate whose fingerprint was saved in setup."""

    def __init__(self, *args, fingerprint=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fingerprint = fingerprint

    def connect(self):
        super().connect()
        if self.fingerprint:
            actual = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
            if actual != self.fingerprint:
                self.close()
                raise DeployError(
                    f"The certificate of {self.host} does not match the saved one (fingerprint {actual[:16]}...). "
                    "If Portainer renewed its certificate, run stackship setup again; otherwise someone "
                    "may be intercepting the connection.")


class _PinnedHandler(urllib.request.HTTPSHandler):
    def __init__(self, ctx, fingerprint):
        super().__init__(context=ctx)
        self.fingerprint = fingerprint

    def https_open(self, req):
        return self.do_open(PinnedConnection, req, context=self._context, fingerprint=self.fingerprint)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would resend X-API-Key to whatever host the redirect names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise DeployError(f"Portainer answered with a redirect to {newurl}; not followed, to protect the API key. "
                          "Set the final Portainer URL.")


class Portainer:
    def __init__(self, target: dict):
        self.url = target["portainer_url"]
        self.key = target["api_key"]
        self.ctx = ssl.create_default_context()
        self.fingerprint = None
        if urllib.parse.urlparse(self.url).scheme != "https":
            warn("Portainer over HTTP: the API key travels unencrypted.")
        elif not target.get("verify_tls", False):
            self.fingerprint = normalize_fingerprint(target.get("tls_fingerprint"))
            if self.fingerprint:  # the pin replaces CA validation; without a pin, the CAs decide
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(_PinnedHandler(self.ctx, self.fingerprint), _NoRedirect)
        self.endpoint = None
        self._endpoint_cfg = target.get("endpoint_id")

    def _req(self, method, path, body=None, params=None, ok=(200, 201, 204), raw=False, timeout=120):
        url = self.url + path + ("?" + urllib.parse.urlencode(params) if params else "")
        data, headers = None, {"X-API-Key": self.key, "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with self.opener.open(req, timeout=timeout) as r:
                content, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            content, status = e.read(), e.code
        except urllib.error.URLError as e:
            hint = (" Self-signed certificate? Pin it with stackship setup or PORTAINER_TLS_FINGERPRINT."
                    if isinstance(e.reason, ssl.SSLCertVerificationError) else "")
            raise DeployError(f"Could not connect to Portainer ({self.url}): {e.reason}{hint}") from None
        if status not in ok:
            raise PortainerHTTPError(status, f"{method} {path} -> HTTP {status}: "
                                             f"{content.decode('utf-8', 'replace')[:400]}")
        if raw:
            return content
        if not content:
            return None
        try:
            return json.loads(content)
        except ValueError:
            return content.decode("utf-8", "replace")

    def get(self, p, **kw):
        return self._req("GET", p, **kw)

    def connect(self):
        eps = self.get("/api/endpoints") or []
        available = ", ".join("{}={}".format(e.get("Id"), e.get("Name")) for e in eps)
        if self._endpoint_cfg is not None:
            if not any(e.get("Id") == self._endpoint_cfg for e in eps):
                raise DeployError(f"endpoint_id {self._endpoint_cfg} does not exist. Available: {available}")
            self.endpoint = self._endpoint_cfg
        elif len(eps) == 1:
            self.endpoint = eps[0]["Id"]
        else:
            raise DeployError("Portainer has several environments; set endpoint_id with stackship setup "
                              f"(or PORTAINER_ENDPOINT_ID). Available: {available}")
        return eps

    def docker(self, method, path, **kw):
        return self._req(method, f"/api/endpoints/{self.endpoint}/docker{path}", **kw)

    def image_exists(self, name):
        try:
            self.docker("GET", f"/images/{urllib.parse.quote(name, safe='/:@')}/json")
            return True
        except PortainerHTTPError as e:
            if e.status == 404:
                return False
            raise

    def upload_images(self, archive):
        u = urllib.parse.urlparse(self.url)
        path = f"{u.path}/api/endpoints/{self.endpoint}/docker/images/load?quiet=1"
        size = os.path.getsize(archive)
        conn = (PinnedConnection(u.hostname, u.port or 443, context=self.ctx, timeout=900,
                                 fingerprint=self.fingerprint)
                if u.scheme == "https" else http.client.HTTPConnection(u.hostname, u.port or 80, timeout=900))
        try:
            conn.putrequest("POST", path)
            conn.putheader("X-API-Key", self.key)
            conn.putheader("Content-Type", "application/x-tar")
            conn.putheader("Content-Length", str(size))
            conn.endheaders()
            sent, t0 = 0, time.time()
            with open(archive, "rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    conn.send(chunk)
                    sent += len(chunk)
                    speed = sent / max(time.time() - t0, 0.001) / 1048576
                    print(f"\r    uploading {sent * 100 // max(size, 1)}%  "
                          f"({sent // 1048576}/{size // 1048576} MB, {speed:.1f} MB/s)   ", end="", flush=True)
            print()
            r = conn.getresponse()
            body = r.read().decode("utf-8", "replace")
        except OSError as e:
            raise DeployError(f"Error uploading images to Portainer: {e}") from None
        finally:
            conn.close()
        if r.status != 200:
            raise DeployError(f"Portainer rejected the images: HTTP {r.status} {body[:400]}")
        # Docker answers 200 even when the load fails: the error is in the JSON lines.
        for line in body.splitlines():
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("error") or m.get("errorDetail"):
                raise DeployError(f"Docker could not load the images: {m.get('error') or m.get('errorDetail')}")

    def stack(self, name):
        for s in self.get("/api/stacks") or []:
            if s.get("Name") == name and s.get("EndpointId") == self.endpoint:
                return s
        return None

    def stack_file(self, stack_id):
        r = self.get(f"/api/stacks/{stack_id}/file") or {}
        return r.get("StackFileContent", "")

    def create_stack(self, name, content, env):
        body = {"name": name, "stackFileContent": content, "env": env}
        try:
            return self._req("POST", "/api/stacks/create/standalone/string", body=body,
                             params={"endpointId": self.endpoint}, timeout=600)
        except PortainerHTTPError as e:
            if e.status not in (404, 405):
                raise
        # Portainer < 2.19
        return self._req("POST", "/api/stacks", body={"Name": name, "StackFileContent": content, "Env": env},
                         params={"type": 2, "method": "string", "endpointId": self.endpoint}, timeout=600)

    def update_stack(self, stack_id, content, env):
        return self._req("PUT", f"/api/stacks/{stack_id}", timeout=600,
                         body={"stackFileContent": content, "env": env, "prune": True, "pullImage": False},
                         params={"endpointId": self.endpoint})

    def wait_deployed(self, name, timeout=600):
        """Recent Portainer versions answer create/update at once and deploy in the background.

        Returns None once the deployment finished, or the reason it failed. Until then the
        containers of the previous version are still up, so they say nothing about the new one.
        """
        deadline = time.time() + timeout
        while True:
            s = self.stack(name)
            if not s:
                return "the stack no longer exists in Portainer"
            status = s.get("Status")
            if status == 4:  # error
                history = s.get("DeploymentStatus") or [{}]
                return history[-1].get("Message") or "Portainer reported a failed deployment"
            if status != 3:  # 3 = deploying; older versions deploy before answering
                return None
            if time.time() > deadline:
                raise DeployError(f"Portainer is still deploying '{name}' after {timeout} s. "
                                  "Check it with stackship status.")
            time.sleep(2)

    def containers(self, project):
        f = json.dumps({"label": [f"com.docker.compose.project={project}"]})
        return self.docker("GET", "/containers/json", params={"all": 1, "filters": f}) or []

    def logs(self, cid, lines=40):
        data = self.docker("GET", f"/containers/{cid}/logs",
                           params={"stdout": 1, "stderr": 1, "tail": lines}, raw=True)
        return demux_logs(data)

    def repo_images(self, repo):
        f = json.dumps({"reference": [repo]})
        return self.docker("GET", "/images/json", params={"filters": f}) or []

    def delete_image(self, ref):
        try:
            self.docker("DELETE", f"/images/{urllib.parse.quote(ref, safe='/:@')}")
            return True
        except PortainerHTTPError:
            return False


def demux_logs(data: bytes) -> str:
    """Docker multiplexes stdout/stderr with 8-byte headers when there is no TTY."""
    if len(data) >= 8 and data[0] in (0, 1, 2) and data[1:4] == b"\x00\x00\x00":
        out, i = [], 0
        while i + 8 <= len(data):
            n = int.from_bytes(data[i + 4:i + 8], "big")
            out.append(data[i + 8:i + 8 + n])
            i += 8 + n
        data = b"".join(out)
    return data.decode("utf-8", "replace")


def env_list(d: dict) -> list:
    return [{"name": k, "value": str(v)} for k, v in d.items()]


def env_dict(items) -> dict:
    return {e.get("name"): e.get("value") for e in items or []}
