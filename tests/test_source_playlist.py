#!/usr/bin/env python3
"""source-playlist facts for retention-pond 1.9.0 (oz 2026-12-22).

pond downloads music; playlists are la.playa's job. pond only
records the facts: which source playlist a track came from
(name/url/key/position/total), stamped on the job at enqueue and
persisted onto the library entry at completion, so la.playa can
derive the playlist automatically.

Run:  python3 tests/test_source_playlist.py
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import urllib.error

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import app



def seed_oidc_session(tmp):
    """seeded unified-auth property session beside the copied app
    (real oidc flow: test_oidc_auth.py)."""
    rec = {"principal_id": "principal-test-1", "username": "oz",
           "scopes": ["openid", "profile", "pond:queue:read",
                      "pond:queue:write", "pond:library:write"],
           "csrf": "test-csrf", "created_at": int(time.time()),
           "expires_at": int(time.time()) + 86400,
           "introspected_at": int(time.time())}
    with open(os.path.join(tmp, "oidc-sessions.json"), "w") as f:
        json.dump({hashlib.sha256(
            b"test-session-token").hexdigest(): rec}, f)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CleanPlaylistTest(unittest.TestCase):
    def test_absent_is_none(self):
        self.assertEqual(app._clean_playlist(None), (None, None))

    def test_valid(self):
        pl, err = app._clean_playlist(
            {"name": "  mexican starter ", "id": "PLabc",
             "url": "https://www.youtube.com/playlist?list=PLabc"})
        self.assertIsNone(err)
        self.assertEqual(pl["name"], "mexican starter")
        self.assertEqual(pl["id"], "PLabc")

    def test_invalid_rejected_not_dropped(self):
        for raw in ("x", [], {}, {"name": ""}, {"name": "  "},
                    {"name": 7}, {"name": "x" * 201},
                    {"name": "ok", "url": 7},
                    {"name": "ok", "id": "x" * 501}):
            pl, err = app._clean_playlist(raw)
            self.assertIsNone(pl, raw)
            self.assertTrue(err, raw)

    def test_key_prefers_id_then_url_list_param_then_name(self):
        self.assertEqual(
            app._playlist_key("youtube", {"name": "n", "id": "PL1",
                                          "url": ""}),
            "youtube:PL1")
        self.assertEqual(
            app._playlist_key("youtube", {
                "name": "n", "id": "",
                "url": "https://www.youtube.com/playlist?list=PL2"}),
            "youtube:PL2")
        k = app._playlist_key("youtube", {"name": "n", "id": "",
                                          "url": ""})
        self.assertTrue(k.startswith("youtube:name:"), k)
        self.assertEqual(k, app._playlist_key(
            "youtube", {"name": "n", "id": "", "url": ""}))


class HttpTest(unittest.TestCase):
    """Real app.py; stub yt-dlp expands a fake playlist with
    playlist_title/playlist_id, downloads sleep (jobs stay queued)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pond-source-playlist-")
        shutil.copy(os.path.join(REPO, "app.py"),
                    os.path.join(cls.tmp, "app.py"))
        shutil.copy(os.path.join(REPO, "oidc_auth.py"),
                    os.path.join(cls.tmp, "oidc_auth.py"))
        env = {
            "AUTH_CLIENT_POND_SECRET": "test-client-secret",
            "PORT": str(_free_port()),
            "AUDIO_ROOT": os.path.join(cls.tmp, "audio"),
        }
        with open(os.path.join(cls.tmp, ".env"), "w") as f:
            for k, v in env.items():
                f.write("%s=%s\n" % (k, v))
        cls.base = "http://127.0.0.1:%s" % env["PORT"]
        os.makedirs(os.path.join(cls.tmp, "audio", "youtube"),
                    exist_ok=True)
        # one track already in the library, unstamped
        with open(os.path.join(cls.tmp, "library.json"), "w") as f:
            json.dump([{
                "id": "yt:present1", "title": "Present",
                "artist": "A", "album": "", "duration": 60,
                "audio_url": "https://audio.casuconsulto.click/"
                             "youtube/x.mp3",
                "cover_url": None,
                "added_at": "2026-12-09T00:00:00Z",
                "origin_url": "https://www.youtube.com/watch?v=present1",
                "source": "youtube", "lyrics": "",
                "synced_lyrics": "",
            }], f)
        venv_bin = os.path.join(cls.tmp, "venv", "bin")
        os.makedirs(venv_bin, exist_ok=True)
        stub = os.path.join(venv_bin, "yt-dlp")
        with open(stub, "w") as f:
            f.write(
                "#!/bin/sh\n"
                "for a in \"$@\"; do\n"
                "  if [ \"$a\" = \"--flat-playlist\" ]; then\n"
                "    echo '{\"id\": \"exp1\", \"title\": \"E1\", "
                "\"webpage_url\": \"https://www.youtube.com/watch?v=exp1\", "
                "\"playlist_title\": \"derived list\", "
                "\"playlist_id\": \"PLderived\"}'\n"
                "    echo '{\"id\": \"exp2\", \"title\": \"E2\", "
                "\"webpage_url\": \"https://www.youtube.com/watch?v=exp2\", "
                "\"playlist_title\": \"derived list\", "
                "\"playlist_id\": \"PLderived\"}'\n"
                "    exit 0\n"
                "  fi\n"
                "done\n"
                "sleep 60; exit 0\n")
        os.chmod(stub, 0o755)
        cls.proc = subprocess.Popen(
            [sys.executable, "app.py"], cwd=cls.tmp,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(cls.base + "/api/status",
                                            timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("test server did not come up")
        seed_oidc_session(cls.tmp)
        cls.cookie = "__Host-pond_session=test-session-token"

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()

    @classmethod
    def _post_raw(cls, path, obj, cookie=None):
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie

            headers["X-CSRF-Token"] = "test-csrf"
        req = urllib.request.Request(
            cls.base + path, data=json.dumps(obj).encode(),
            headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def _post(self, path, obj):
        status, _, body = self._post_raw(path, obj, cookie=self.cookie)
        return status, json.loads(body) if body else {}

    def _get(self, path):
        req = urllib.request.Request(
            self.base + path, headers={"Cookie": self.cookie, "X-CSRF-Token": "test-csrf"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())

    def _jobs_by_origin(self):
        return {j["origin_id"]: j for j in self._get("/api/queue")}

    def test_batch_stamps_jobs_and_fills_present(self):
        status, out = self._post("/api/enqueue", {
            "source": "youtube",
            "playlist": {"name": "mexican starter", "id": "PLmex",
                         "url": "https://www.youtube.com/playlist"
                                "?list=PLmex"},
            "entries": [
                {"id": "present1", "title": "Present"},
                {"id": "new1", "title": "N1"},
                {"id": "new2", "title": "N2"},
            ]})
        self.assertEqual(status, 200, out)
        self.assertEqual(out["queued"], 2)
        self.assertEqual(out["skipped_present"], 1)
        jobs = self._jobs_by_origin()
        sp = jobs["new1"]["source_playlist"]
        self.assertEqual(sp, {
            "key": "youtube:PLmex", "name": "mexican starter",
            "url": "https://www.youtube.com/playlist?list=PLmex",
            "position": 2, "total": 3})
        self.assertEqual(
            jobs["new2"]["source_playlist"]["position"], 3)
        # present track: stamp filled in place, position preserved
        lib = self._get("/api/library.json")
        entry = [e for e in lib if e["id"] == "yt:present1"][0]
        self.assertEqual(entry["source_playlist"]["key"],
                         "youtube:PLmex")
        self.assertEqual(entry["source_playlist"]["position"], 1)

    def test_playlist_url_derives_name_and_id(self):
        status, out = self._post("/api/enqueue", {
            "playlist_url":
                "https://www.youtube.com/playlist?list=PLderived"})
        self.assertEqual(status, 200, out)
        self.assertEqual(out["queued"], 2)
        jobs = self._jobs_by_origin()
        sp = jobs["exp1"]["source_playlist"]
        self.assertEqual(sp["key"], "youtube:PLderived")
        self.assertEqual(sp["name"], "derived list")
        self.assertEqual(sp["position"], 1)
        self.assertEqual(sp["total"], 2)

    def test_invalid_playlist_400s_and_queues_nothing(self):
        status, out = self._post("/api/enqueue", {
            "source": "youtube", "playlist": {"name": ""},
            "entries": [{"id": "never1", "title": "X"}]})
        self.assertEqual(status, 400, out)
        self.assertNotIn("never1", self._jobs_by_origin())

    def test_no_playlist_no_stamp(self):
        status, out = self._post("/api/enqueue", {
            "source": "youtube",
            "entries": [{"id": "plain1", "title": "P"}]})
        self.assertEqual(status, 200, out)
        self.assertNotIn("source_playlist",
                         self._jobs_by_origin()["plain1"])


if __name__ == "__main__":
    unittest.main()
