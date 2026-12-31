#!/usr/bin/env python3
"""GET /.deploy-token serves driver token file, 404 when absent."""
import hashlib, os, shutil, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DeployTokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="retention-pond-token-")
        shutil.copy(os.path.join(REPO, "app.py"),
                    os.path.join(cls.tmp, "app.py"))
        shutil.copy(os.path.join(REPO, "oidc_auth.py"),
                    os.path.join(cls.tmp, "oidc_auth.py"))
        cls.port = _free_port()
        env = dict(os.environ)
        with open(os.path.join(cls.tmp, ".env"), "w") as f:
            f.write("AUTH_CLIENT_POND_SECRET=test-client-secret\n"
                    "PORT=%d\nAUDIO_ROOT=%s\n" % (
                        cls.port,
                        os.path.join(cls.tmp, "audio")))
        cls.proc = subprocess.Popen(
            [sys.executable, "app.py"], cwd=cls.tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(50):
            try:
                urllib.request.urlopen(cls.base + "/api/status", timeout=2)
                break
            except Exception:
                time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_absent_404_then_served(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(self.base + "/.deploy-token", timeout=5)
        self.assertEqual(cm.exception.code, 404)
        with open(os.path.join(self.tmp, ".deploy-token"), "w") as f:
            f.write("pond-testtoken\n")
        with urllib.request.urlopen(self.base + "/.deploy-token",
                                    timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual(r.read().decode(), "pond-testtoken\n")


if __name__ == "__main__":
    unittest.main()
