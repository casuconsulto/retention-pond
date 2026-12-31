#!/usr/bin/env python3
"""suno share links (retention-pond 1.7.1).

oz dec 18 2026: pasting https://suno.com/s/uWtR4eT6J2Mw2zoo into
/add 400'd "not a suno song, playlist or album URL" -- the share
button's /s/<code> shape carries no clip id and redirects to the
canonical /song/<uuid>. enqueue now resolves it server-side in
every field it can arrive in (playlist_url paste box, {url}
single-track shape, id/url single shape), following redirects
only while they stay on suno hosts.

in-process server, temp state, resolver stubbed -- no network.

Run:  python3 tests/test_suno_share.py
"""
import hashlib
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from http.server import ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import app

SONG_ID = "1a5f882c-b97d-4759-84d0-709d57ea7f49"
SHARE = "https://suno.com/s/uWtR4eT6J2Mw2zoo"
SONG_URL = "https://suno.com/song/" + SONG_ID


class _FakeResponse:
    def __init__(self, url):
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeOpener:
    def __init__(self, final=None, error=None):
        self.final = final
        self.error = error
        self.seen = []

    def open(self, req, timeout=None):
        self.seen.append(req.full_url)
        if self.error:
            raise self.error
        return _FakeResponse(self.final)


class ResolveUnitTest(unittest.TestCase):
    def test_share_code_strict(self):
        self.assertEqual(app._suno_share_code(SHARE),
                         "uWtR4eT6J2Mw2zoo")
        self.assertEqual(
            app._suno_share_code("https://www.suno.com/s/AbC123x/"),
            "AbC123x")
        for bad in ("https://suno.com/song/" + SONG_ID,
                    "https://evil.example/s/uWtR4eT6J2Mw2zoo",
                    "https://suno.com.evil.example/s/uWtR4eT6J2Mw2zoo",
                    "https://user@suno.com/s/uWtR4eT6J2Mw2zoo",
                    "https://suno.com:8443/s/uWtR4eT6J2Mw2zoo",
                    "https://suno.com/s/short",
                    "https://suno.com/s/has-dash-code1",
                    "ftp://suno.com/s/uWtR4eT6J2Mw2zoo",
                    None, 42, ""):
            self.assertIsNone(app._suno_share_code(bad), bad)

    def test_resolves_to_song(self):
        opener = _FakeOpener(final=SONG_URL + "?sh=abc")
        url, error, status = app._resolve_suno_share_url(
            SHARE, opener=opener)
        self.assertEqual((url, error, status), (SONG_URL, None, None))
        self.assertEqual(opener.seen, [SHARE])

    def test_resolves_to_playlist(self):
        pl = "https://suno.com/playlist/" + SONG_ID
        url, error, status = app._resolve_suno_share_url(
            SHARE, opener=_FakeOpener(final=pl))
        self.assertEqual((url, error, status), (pl, None, None))

    def test_non_share_untouched_no_fetch(self):
        opener = _FakeOpener(error=AssertionError("fetched"))
        url, error, status = app._resolve_suno_share_url(
            SONG_URL, opener=opener)
        self.assertEqual((url, error, status),
                         (SONG_URL, None, None))
        self.assertEqual(opener.seen, [])

    def test_dead_link_400_unreachable_502(self):
        for code, want in ((404, 400), (410, 400), (500, 502)):
            err = urllib.error.HTTPError(SHARE, code, "x", {}, None)
            url, error, status = app._resolve_suno_share_url(
                SHARE, opener=_FakeOpener(error=err))
            self.assertIsNone(url)
            self.assertEqual(status, want)
        url, error, status = app._resolve_suno_share_url(
            SHARE, opener=_FakeOpener(error=OSError("down")))
        self.assertEqual(status, 502)

    def test_lands_elsewhere_400(self):
        for final in ("https://suno.com/create",
                      "https://evil.example/song/" + SONG_ID):
            url, error, status = app._resolve_suno_share_url(
                SHARE, opener=_FakeOpener(final=final))
            self.assertIsNone(url)
            self.assertEqual(status, 400)


class EnqueueShareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pond-suno-share-")
        for name in ("QUEUE_FILE", "LIBRARY_FILE", "HISTORY_FILE",
                     "LEDGER_FILE", "DELEGATES_FILE"):
            setattr(app, name,
                    os.path.join(cls.tmp, name.lower() + ".json"))
        app.STAGED_DIR = os.path.join(cls.tmp, "staged")
        app.TMP_DIR = os.path.join(cls.tmp, "tmp")
        app.AUDIO_ROOT = os.path.join(cls.tmp, "audio")
        app.YT_DIR = os.path.join(app.AUDIO_ROOT, "youtube")
        app.SC_DIR = os.path.join(app.AUDIO_ROOT, "soundcloud")
        app.SUNO_DIR = os.path.join(app.AUDIO_ROOT, "suno-added")
        for d in (app.STAGED_DIR, app.YT_DIR, app.SC_DIR,
                  app.SUNO_DIR):
            os.makedirs(d, exist_ok=True)
        rec = {"principal_id": "principal-test-1",
               "username": "oz",
               "scopes": ["openid", "profile", "pond:queue:read",
                          "pond:queue:write",
                          "pond:library:write"],
               "csrf": "test-csrf",
               "created_at": int(time.time()),
               "expires_at": int(time.time()) + 86400,
               "introspected_at": int(time.time())}
        with open(os.path.join(cls.tmp, "oidc-sessions.json"),
                  "w") as f:
            json.dump({hashlib.sha256(
                b"test-session-token").hexdigest(): rec}, f)
        os.environ["POND_OIDC_SESSION_FILE"] = os.path.join(
            cls.tmp, "oidc-sessions.json")
        app.ZERO_SOURCES = ["suno"]
        cls.real_resolve = app._resolve_suno_share_url
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever,
                         daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        app._resolve_suno_share_url = cls.real_resolve
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        with app.state_lock:
            app.queue = []
            app.library = []
            app.history = []
            app.ledger = []
        app._resolve_suno_share_url = \
            lambda url, opener=None: (
                (SONG_URL, None, None)
                if app._suno_share_code(url)
                else (url, None, None))

    def _post(self, body):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        conn.request("POST", "/api/enqueue", json.dumps(body),
                     {"Content-Type": "application/json",
                      "X-CSRF-Token": "test-csrf",
                      "Cookie": "__Host-pond_session="
                      "test-session-token"})
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        conn.close()
        return resp.status, data

    def test_playlist_url_paste_box(self):
        status, data = self._post(
            {"source": "youtube", "playlist_url": SHARE})
        self.assertEqual(status, 200, data)
        with app.state_lock:
            self.assertEqual(len(app.queue), 1)
            job = app.queue[0]
        self.assertEqual(job["source"], "suno")
        self.assertEqual(job["origin_id"], SONG_ID)
        self.assertEqual(job["origin_url"], SONG_URL)

    def test_url_shape(self):
        status, data = self._post({"url": SHARE, "origin": "irc:oz"})
        self.assertEqual(status, 200, data)
        with app.state_lock:
            self.assertEqual(app.queue[0]["origin_id"], SONG_ID)

    def test_dead_share_link_400_nothing_queued(self):
        app._resolve_suno_share_url = lambda url, opener=None: (
            (None, "suno share link not found", 400)
            if app._suno_share_code(url) else (url, None, None))
        status, data = self._post({"playlist_url": SHARE})
        self.assertEqual(status, 400)
        self.assertIn("share link", data["error"])
        with app.state_lock:
            self.assertEqual(app.queue, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
