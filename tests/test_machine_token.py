"""Machine bearer auth for casu-mcp (Dec 11, 2026)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app


class FakeHandler:
    def __init__(self, headers):
        self.headers = headers


class MachineTokenTest(unittest.TestCase):
    def setUp(self):
        self.old = app.POND_MACHINE_TOKEN
        app.POND_MACHINE_TOKEN = "test-machine-token"

    def tearDown(self):
        app.POND_MACHINE_TOKEN = self.old

    def test_bearer_accepted(self):
        h = FakeHandler({"Authorization": "Bearer test-machine-token"})
        self.assertTrue(app.authed(h))

    def test_wrong_bearer_rejected(self):
        h = FakeHandler({"Authorization": "Bearer nope"})
        self.assertFalse(app.authed(h))

    def test_disabled_when_unset(self):
        app.POND_MACHINE_TOKEN = ""
        h = FakeHandler({"Authorization": "Bearer test-machine-token"})
        self.assertFalse(app.authed(h))

    def test_cookie_still_works(self):
        # seeded unified-auth property session
        import hashlib, json, tempfile, time
        tmp = tempfile.mkdtemp()
        rec = {"principal_id": "principal-test-1", "username": "oz",
               "scopes": ["pond:queue:read"], "csrf": "test-csrf",
               "created_at": int(time.time()),
               "expires_at": int(time.time()) + 86400,
               "introspected_at": int(time.time())}
        path = os.path.join(tmp, "oidc-sessions.json")
        with open(path, "w") as f:
            json.dump({hashlib.sha256(
                b"test-session-token").hexdigest(): rec}, f)
        os.environ["POND_OIDC_SESSION_FILE"] = path
        try:
            h = FakeHandler(
                {"Cookie": "__Host-pond_session=test-session-token"})
            self.assertTrue(app.authed(h))
            # old passcode-era cookie never accepted
            h = FakeHandler(
                {"Cookie": "tunes-add-session=whatever"})
            self.assertFalse(app.authed(h))
        finally:
            del os.environ["POND_OIDC_SESSION_FILE"]


if __name__ == "__main__":
    unittest.main()
