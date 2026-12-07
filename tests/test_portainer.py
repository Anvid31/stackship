import datetime
import hashlib
import http.server
import ssl
import threading

import pytest

from stackship.common import DeployError
from stackship.portainer import Portainer, PortainerHTTPError, demux_logs, normalize_fingerprint, tls_fingerprint

from . import fake_portainer
from .fake_portainer import API_KEY


@pytest.fixture
def http_server():
    srv, state, url = fake_portainer.start()
    yield state, url
    srv.shutdown()


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "portainer.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    d = tmp_path_factory.mktemp("tls")
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return d / "cert.pem", d / "key.pem", fp


@pytest.fixture
def https_server(tls_files):
    cert, key, fp = tls_files
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv, state, url = fake_portainer.start(ctx)
    yield state, url, fp
    srv.shutdown()


def test_connect_picks_the_only_endpoint(http_server):
    _, url = http_server
    pt = Portainer({"portainer_url": url, "api_key": API_KEY})
    pt.connect()
    assert pt.endpoint == 1


def test_wrong_endpoint_and_bad_key(http_server):
    _, url = http_server
    with pytest.raises(DeployError, match="does not exist"):
        Portainer({"portainer_url": url, "api_key": API_KEY, "endpoint_id": 7}).connect()
    with pytest.raises(PortainerHTTPError) as e:
        Portainer({"portainer_url": url, "api_key": "wrong"}).connect()
    assert e.value.status == 401


def test_create_stack_falls_back_to_legacy_api(http_server):
    state, url = http_server
    state.legacy_create = True
    pt = Portainer({"portainer_url": url, "api_key": API_KEY})
    pt.connect()
    pt.create_stack("app", "services: {}", [])
    assert ("POST", "/api/stacks") in state.calls
    assert pt.stack("app")["Name"] == "app"


def test_upload_detects_load_error_inside_200(http_server, tmp_path):
    state, url = http_server
    archive = tmp_path / "x.tar.gz"
    archive.write_bytes(b"0" * 2048)
    pt = Portainer({"portainer_url": url, "api_key": API_KEY})
    pt.connect()
    pt.upload_images(archive)
    assert state.uploads == [2048]
    state.load_error = "unexpected EOF"
    with pytest.raises(DeployError, match="unexpected EOF"):
        pt.upload_images(archive)


def test_tls_fingerprint_matches_certificate(https_server):
    _, url, fp = https_server
    port = int(url.rsplit(":", 1)[1])
    assert tls_fingerprint("127.0.0.1", port) == fp


@pytest.mark.parametrize("fmt", [str.lower, lambda f: ":".join(f[i:i + 2] for i in range(0, 64, 2)).upper()])
def test_pinned_certificate_is_accepted(https_server, tmp_path, fmt):
    state, url, fp = https_server
    pt = Portainer({"portainer_url": url, "api_key": API_KEY, "tls_fingerprint": fmt(fp)})
    pt.connect()
    archive = tmp_path / "x.tar.gz"
    archive.write_bytes(b"1" * 10)
    pt.upload_images(archive)  # the streaming upload uses its own connection: must be pinned too
    assert state.uploads == [10]


def test_wrong_pinned_certificate_is_rejected(https_server, tmp_path):
    _, url, _ = https_server
    pt = Portainer({"portainer_url": url, "api_key": API_KEY, "tls_fingerprint": "00" * 32})
    with pytest.raises(DeployError, match="does not match"):
        pt.connect()
    pt.endpoint = 1
    archive = tmp_path / "x.tar.gz"
    archive.write_bytes(b"1")
    with pytest.raises(DeployError, match="does not match"):
        pt.upload_images(archive)


def test_verify_tls_rejects_self_signed(https_server):
    _, url, _ = https_server
    with pytest.raises(DeployError, match="Could not connect"):
        Portainer({"portainer_url": url, "api_key": API_KEY, "verify_tls": True}).connect()


def test_no_fingerprint_still_verifies_tls(https_server):
    _, url, _ = https_server
    with pytest.raises(DeployError, match="Pin it"):
        Portainer({"portainer_url": url, "api_key": API_KEY}).connect()


def test_redirects_are_not_followed():
    hits = []

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Redirect) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with pytest.raises(DeployError, match="redirect"):
            Portainer({"portainer_url": f"http://127.0.0.1:{srv.server_port}", "api_key": API_KEY}).connect()
        srv.shutdown()
    assert hits == ["/api/endpoints"]


def test_helpers():
    assert normalize_fingerprint("AB:cd ef") == "abcdef"
    assert normalize_fingerprint("") is None
    framed = b"\x01\x00\x00\x00\x00\x00\x00\x03abc\x02\x00\x00\x00\x00\x00\x00\x02de"
    assert demux_logs(framed) == "abcde"
    assert demux_logs(b"plain") == "plain"
