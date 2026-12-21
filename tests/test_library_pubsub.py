#!/usr/bin/env python3
"""library pubsub contract tests (retention-pond 1.8.0).

oz dec 20 2026: no polling library.json. caps shape -- sync a
snapshot once, cache it, apply versioned deltas from sse; resync
on epoch change, version gap, or cache ttl expiry.

Run:  python3 tests/test_library_pubsub.py
"""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import app


def _entry(lib_id, title="Title"):
    return {"id": lib_id, "title": title, "artist": "A", "album": "",
            "duration": 60, "audio_url": "https://audio.example/x.mp3",
            "cover_url": None, "added_at": "2026-12-20T00:00:00Z",
            "origin_url": "https://example.com/", "source": "youtube"}


class LibraryPubsubTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pond-pubsub-test-")
        app.LIBRARY_FILE = os.path.join(cls.tmp, "library.json")
        app.LIBRARY_SSE_HEARTBEAT = 0.2
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever,
                         daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        with app.state_lock:
            app.library = [_entry("yt:one")]
            app._lib_baseline_locked()

    def get(self, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request("GET", path, headers=headers or {})
        r = conn.getresponse()
        body = r.read()
        conn.close()
        return r.status, dict(r.getheaders()), body

    def read_sse(self, path, want_events, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request("GET", path, headers=headers or {})
        r = conn.getresponse()
        self.assertEqual(r.status, 200)
        self.assertIn("text/event-stream",
                      r.getheader("Content-Type"))
        events, cur = [], {}
        while len(events) < want_events:
            line = r.readline().decode().rstrip("\n")
            if line == "":
                if cur:
                    events.append(cur)
                    cur = {}
            elif line.startswith(":"):
                cur.setdefault("comment", line[1:].strip())
                events.append(cur)
                cur = {}
            elif ": " in line:
                k, v = line.split(": ", 1)
                cur[k] = json.loads(v) if k == "data" else v
        conn.close()
        return events

    def test_snapshot_sync_once_shape(self):
        status, _, body = self.get("/api/library/snapshot")
        self.assertEqual(status, 200)
        snap = json.loads(body)
        self.assertEqual(snap["epoch"], app.LIBRARY_EPOCH)
        self.assertEqual(snap["version"], 0)
        self.assertGreater(snap["ttl_seconds"], 0)
        self.assertEqual([e["id"] for e in snap["entries"]],
                         ["yt:one"])

    def test_upsert_and_delete_publish_versioned_deltas(self):
        with app.state_lock:
            app.library.append(_entry("yt:two", "Two"))
        app.save_library()
        with app.state_lock:
            app.library[:] = [e for e in app.library
                              if e["id"] != "yt:one"]
            app.library[0]["title"] = "Two (edited)"
        app.save_library()
        events, resync = app.library_events_since(app.LIBRARY_EPOCH, 0)
        self.assertIsNone(resync)
        self.assertEqual([e["version"] for e in events], [1, 2])
        self.assertEqual(events[0]["changes"][0]["op"], "upsert")
        self.assertEqual(events[0]["changes"][0]["entry"]["title"],
                         "Two")
        ops = {(c["op"], c["id"]) for c in events[1]["changes"]}
        self.assertEqual(ops, {("delete", "yt:one"),
                               ("upsert", "yt:two")})
        # no-change save publishes nothing
        app.save_library()
        events, _ = app.library_events_since(app.LIBRARY_EPOCH, 2)
        self.assertEqual(events, [])

    def test_sse_replay_then_live_delta_and_heartbeat(self):
        with app.state_lock:
            app.library.append(_entry("yt:two"))
        app.save_library()

        def publish_later():
            import time
            time.sleep(0.5)
            with app.state_lock:
                app.library.append(_entry("yt:three"))
            app.save_library()

        threading.Thread(target=publish_later, daemon=True).start()
        path = ("/api/library/events?epoch=%s&since=0"
                % app.LIBRARY_EPOCH)
        events = self.read_sse(path, 6)  # hello, replay, heartbeats, live
        kinds = [e.get("event") or "comment" for e in events]
        self.assertEqual(kinds[0], "hello")
        deltas = [e for e in events if e.get("event") == "delta"]
        self.assertEqual([d["data"]["version"] for d in deltas],
                         [1, 2])
        self.assertEqual(deltas[0]["id"],
                         "%s:1" % app.LIBRARY_EPOCH)

    def test_sse_resync_on_epoch_gap_and_ahead(self):
        for path, reason in (
                ("/api/library/events?epoch=deadbeef&since=0", "epoch"),
                ("/api/library/events?epoch=%s&since=99"
                 % app.LIBRARY_EPOCH, "ahead")):
            events = self.read_sse(path, 1)
            self.assertEqual(events[0]["event"], "resync")
            self.assertEqual(events[0]["data"]["reason"], reason)
        # gap: shrink the retained window past the client's version
        with app.state_lock:
            app.library.append(_entry("yt:two"))
        app.save_library()
        with app.state_lock:
            app.library.append(_entry("yt:three"))
        app.save_library()
        with app._lib_cond:
            app._lib_events = app._lib_events[-1:]
        events, resync = app.library_events_since(app.LIBRARY_EPOCH, 0)
        self.assertEqual(resync, "gap")

    def test_last_event_id_reconnect(self):
        with app.state_lock:
            app.library.append(_entry("yt:two"))
        app.save_library()
        events = self.read_sse(
            "/api/library/events", 2,
            headers={"Last-Event-ID": "%s:0" % app.LIBRARY_EPOCH})
        self.assertEqual(events[1]["event"], "delta")
        self.assertEqual(events[1]["data"]["version"], 1)

    def test_replay_closes_after_deltas(self):
        with app.state_lock:
            app.library.append(_entry("yt:two"))
        app.save_library()
        status, headers, body = self.get(
            "/api/library/events?epoch=%s&since=0&replay=1"
            % app.LIBRARY_EPOCH)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("event: hello", text)
        self.assertIn("event: delta", text)
        self.assertIn('"version": 1', text)

    def test_library_json_etag_304(self):
        status, headers, body = self.get("/api/library.json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)[0]["id"], "yt:one")
        etag = headers["ETag"]
        self.assertEqual(headers["X-Library-Epoch"],
                         app.LIBRARY_EPOCH)
        status, _, body = self.get("/api/library.json",
                                   {"If-None-Match": etag})
        self.assertEqual(status, 304)
        self.assertEqual(body, b"")
        with app.state_lock:
            app.library.append(_entry("yt:two"))
        app.save_library()
        status, headers, _ = self.get("/api/library.json",
                                      {"If-None-Match": etag})
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)


if __name__ == "__main__":
    unittest.main(verbosity=2)
