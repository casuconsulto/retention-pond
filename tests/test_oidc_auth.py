"""unified auth slice 2: pond oidc client cutover.

synthetic IdP stub (pure-python ES256) + real app.py subprocess in a
temp dir. covers unauthed redirect, callback session minting
(__Host- cookie attrs), read-only scope cannot write, csrf required
on session mutations, old passcode-era cookie refused, passcode
login endpoint gone. seeded-session coverage of the rest of the api
lives in the other test files; machine/delegate bearers unchanged.
"""
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)


# synthetic IdP stub for unified-auth tests: authorize/token/
# userinfo/introspect/jwks over local http, es256 id_tokens signed
# with a fixed test key (pure-python sign; the helper verifies).
# grant_scopes=None grants everything requested; set a list to
# simulate a read-only principal. revoke() flips introspection.
import base64, hashlib, json, secrets, threading, time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import oidc_auth

_D = 0x1F2E3D4C5B6A79880123456789ABCDEF0F1E2D3C4B5A69788796A5B4C3D2E1F0
_PRIME, _A, _GX, _GY, _N = oidc_auth._P256
_PUB = oidc_auth._ec_mul(_D, (_GX, _GY), _PRIME, _A)


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _sign_id_token(issuer, client_id, nonce, principal_id, username):
    head = _b64u(json.dumps({"alg": "ES256", "kid": "stub1",
                             "typ": "JWT"}).encode())
    now = int(time.time())
    pay = _b64u(json.dumps({
        "iss": issuer, "sub": principal_id, "aud": client_id,
        "exp": now + 600, "iat": now, "nonce": nonce,
        "preferred_username": username, "name": username}).encode())
    z = int.from_bytes(
        hashlib.sha256(f"{head}.{pay}".encode()).digest(), "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r = oidc_auth._ec_mul(k, (_GX, _GY), _PRIME, _A)[0] % _N
        if r:
            s = pow(k, -1, _N) * (z + r * _D) % _N
            if s:
                break
    sig = _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return f"{head}.{pay}.{sig}"


class StubIdP:
    def __init__(self, client_id, client_secret,
                 principal_id="principal-test-1", username="oz"):
        self.client_id = client_id
        self.client_secret = client_secret
        self.principal_id = principal_id
        self.username = username
        self.grant_scopes = None
        self.codes = {}
        self.tokens = {}
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = urllib.parse.urlparse(self.path)
                q = {k: v[0] for k, v in
                     urllib.parse.parse_qs(u.query).items()}
                if u.path == "/authorize":
                    code = secrets.token_urlsafe(24)
                    stub.codes[code] = {
                        "challenge": q.get("code_challenge"),
                        "nonce": q.get("nonce"),
                        "scope": q.get("scope", ""),
                        "redirect_uri": q.get("redirect_uri"),
                        "client_id": q.get("client_id")}
                    loc = q["redirect_uri"] + "?" + \
                        urllib.parse.urlencode(
                            {"code": code, "state": q.get("state", "")})
                    self.send_response(303)
                    self.send_header("location", loc)
                    self.send_header("content-length", "0")
                    self.end_headers()
                elif u.path == "/jwks.json":
                    self._json(200, {"keys": [{
                        "kty": "EC", "crv": "P-256", "kid": "stub1",
                        "alg": "ES256", "use": "sig",
                        "x": _b64u(_PUB[0].to_bytes(32, "big")),
                        "y": _b64u(_PUB[1].to_bytes(32, "big"))}]})
                elif u.path == "/userinfo":
                    tok = (self.headers.get("authorization") or "")[7:]
                    if tok not in stub.tokens:
                        return self._json(401, {"error": "invalid_token"})
                    self._json(200, {
                        "sub": stub.principal_id,
                        "preferred_username": stub.username,
                        "name": stub.username, "roles": ["admin"]})
                else:
                    self._json(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                form = {k: v[0] for k, v in urllib.parse.parse_qs(
                    self.rfile.read(n).decode()).items()}
                u = urllib.parse.urlparse(self.path)
                if u.path == "/token":
                    row = stub.codes.pop(form.get("code"), None)
                    challenge = _b64u(hashlib.sha256(
                        form.get("code_verifier", "").encode()).digest())
                    if (not row or form.get("client_id") != stub.client_id
                            or form.get("client_secret")
                            != stub.client_secret
                            or form.get("redirect_uri")
                            != row["redirect_uri"]
                            or challenge != row["challenge"]):
                        return self._json(400, {"error": "invalid_grant"})
                    requested = row["scope"].split()
                    granted = requested if stub.grant_scopes is None \
                        else [s for s in requested
                              if s in stub.grant_scopes
                              or s in ("openid", "profile")]
                    access = secrets.token_urlsafe(32)
                    stub.tokens[access] = {"scope": " ".join(granted),
                                           "active": True}
                    self._json(200, {
                        "access_token": access, "token_type": "Bearer",
                        "expires_in": 3600, "scope": " ".join(granted),
                        "id_token": _sign_id_token(
                            stub.issuer, stub.client_id, row["nonce"],
                            stub.principal_id, stub.username)})
                elif u.path == "/introspect":
                    if form.get("client_secret") != stub.client_secret:
                        return self._json(401,
                                          {"error": "invalid_client"})
                    row = stub.tokens.get(form.get("token"))
                    if not row or not row["active"]:
                        return self._json(200, {"active": False})
                    self._json(200, {
                        "active": True, "sub": stub.principal_id,
                        "client_id": stub.client_id,
                        "scope": row["scope"]})
                else:
                    self._json(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def revoke_all(self):
        for row in self.tokens.values():
            row["active"] = False

    def stop(self):
        self.server.shutdown()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PondOidcTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pond-oidc-test-")
        shutil.copy(os.path.join(REPO, "app.py"),
                    os.path.join(cls.tmp, "app.py"))
        shutil.copy(os.path.join(REPO, "oidc_auth.py"),
                    os.path.join(cls.tmp, "oidc_auth.py"))
        cls.port = free_port()
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.stub = StubIdP("pond", "test-client-secret")
        env = {
            "AUTH_ISSUER": cls.stub.issuer,
            "AUTH_CLIENT_POND_SECRET": "test-client-secret",
            "POND_OIDC_REDIRECT_URI": cls.base + "/auth/callback",
            "PORT": str(cls.port),
            "AUDIO_ROOT": os.path.join(cls.tmp, "audio"),
        }
        with open(os.path.join(cls.tmp, ".env"), "w") as f:
            for k, v in env.items():
                f.write("%s=%s\n" % (k, v))
        cls.proc = subprocess.Popen(
            [sys.executable, "app.py"], cwd=cls.tmp,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        cls.base + "/api/status", timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("test server did not come up")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.stub.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def req(self, method, path, body=None, cookie=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        h = dict(headers or {})
        if cookie:
            h["Cookie"] = cookie
        data = None
        if body is not None:
            data = json.dumps(body)
            h["Content-Type"] = "application/json"
        conn.request(method, path, data, h)
        resp = conn.getresponse()
        raw = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        headers["set-cookie-all"] = resp.msg.get_all("Set-Cookie") or []
        conn.close()
        return resp.status, headers, raw

    def login(self, grant_scopes=None):
        self.stub.grant_scopes = grant_scopes
        status, headers, _ = self.req("GET", "/login?next=/")
        self.assertEqual(status, 303)
        authorize = headers["location"]
        self.assertTrue(authorize.startswith(
            self.stub.issuer + "/authorize?"))
        q = urllib.parse.parse_qs(
            urllib.parse.urlparse(authorize).query)
        self.assertEqual(q["client_id"], ["pond"])
        self.assertEqual(q["code_challenge_method"], ["S256"])
        self.assertIn("pond:library:write", q["scope"][0])
        pending = headers["set-cookie"].split(";", 1)[0]
        conn = http.client.HTTPConnection(
            "127.0.0.1", int(self.stub.issuer.rsplit(":",1)[1]), timeout=10)
        conn.request("GET", urllib.parse.urlparse(authorize).path
                     + "?" + urllib.parse.urlparse(authorize).query)
        resp = conn.getresponse()
        resp.read()
        callback = resp.getheader("Location")
        conn.close()
        self.assertEqual(resp.status, 303)
        parts = urllib.parse.urlparse(callback)
        status, headers, _ = self.req(
            "GET", parts.path + "?" + parts.query, cookie=pending)
        self.assertEqual(status, 303, headers)
        set_cookie = [c for c in headers["set-cookie-all"]
                      if c.startswith("__Host-pond_session=")][0]
        for attr in ("__Host-pond_session=", "Secure", "HttpOnly",
                     "SameSite=Lax", "Path=/"):
            self.assertIn(attr, set_cookie)
        self.assertNotIn("SameSite=None", set_cookie)
        return set_cookie.split(";", 1)[0]

    def test_unauthed_and_old_cookie_refused(self):
        status, _, body = self.req("GET", "/api/queue")
        self.assertEqual(status, 401)
        self.assertIn("/login", body.decode())
        status, _, _ = self.req(
            "GET", "/api/queue",
            cookie="tunes-add-session=whatever")
        self.assertEqual(status, 401)
        status, _, _ = self.req(
            "POST", "/api/login", {"passcode": "x"})
        self.assertEqual(status, 410)

    def test_full_login_write_and_csrf(self):
        cookie = self.login()
        status, _, body = self.req("GET", "/api/session",
                                   cookie=cookie)
        info = json.loads(body)
        self.assertTrue(info["authed"])
        self.assertEqual(info["principal_id"], "principal-test-1")
        status, _, _ = self.req("GET", "/api/queue", cookie=cookie)
        self.assertEqual(status, 200)
        # mutation without csrf refused
        status, _, _ = self.req(
            "POST", "/api/clear-done", {}, cookie=cookie)
        self.assertEqual(status, 403)
        status, _, _ = self.req(
            "POST", "/api/clear-done", {}, cookie=cookie,
            headers={"X-CSRF-Token": info["csrf"]})
        self.assertEqual(status, 200)

    def test_read_only_cannot_write(self):
        cookie = self.login(grant_scopes=[
            "openid", "profile", "pond:queue:read"])
        status, _, body = self.req("GET", "/api/session",
                                   cookie=cookie)
        csrf = json.loads(body)["csrf"]
        status, _, _ = self.req("GET", "/api/queue", cookie=cookie)
        self.assertEqual(status, 200)
        for path in ("/api/clear-done", "/api/delete", "/api/tags"):
            status, _, _ = self.req(
                "POST", path, {}, cookie=cookie,
                headers={"X-CSRF-Token": csrf})
            self.assertEqual(status, 403, path)


if __name__ == "__main__":
    unittest.main()
