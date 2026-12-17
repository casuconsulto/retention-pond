#!/usr/bin/env python3
""":music.pond v1 pond-side api gaps (dec 17, 2026).

the tcpbot plugin contract, machine-token bearer auth throughout:
- GET /api/status: public payload leaks no queue contents/titles;
  authed payload adds counts (queued/running/failed/done), oldest
  queued age, delegates online/walled summary, worker state.
- GET /api/queue: items carry id/status/artist/title/source/
  created_at/requester/origin/error/position (additive aliases on
  the legacy job shape).
- GET /api/search: results annotated state
  in_library|queued|tombstoned|null via ledger+queue lookup.
- POST /api/enqueue {url, origin}: distinct dedupe statuses
  queued|in_library|already_queued|tombstoned, origin persisted on
  job+history, tombstone override only with override_tombstone.
  legacy single shape keeps status queued|already|deleted and gains
  dedupe_status + id/position additively.
- POST /api/retry + /api/cancel accept {id} (job_id alias kept),
  machine-token auth, return job status.

real app.py in a temp dir, stub yt-dlp (search/resolve answers from
files, downloads sleep), POND_ZERO_SOURCES=suno so youtube/soundcloud
jobs stay queued deterministically. no network.

Run:  python3 tests/test_music_pond_api.py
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
from datetime import datetime, timedelta, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_PASSCODE = "test-passcode-only-for-tests"
TEST_MACHINE = "test-machine-token-only-for-tests"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _lib(origin_id, title, artist="Lib Artist", source="youtube"):
    prefix = {"youtube": "yt", "soundcloud": "sc"}[source]
    return {"id": "%s:%s" % (prefix, origin_id), "title": title,
            "artist": artist, "album": "", "duration": 60,
            "audio_url": "https://audio.example/%s/%s.mp3"
                         % (source, origin_id),
            "cover_url": None, "added_at": "2026-12-09T00:00:00Z",
            "origin_url": "https://www.youtube.com/watch?v=" + origin_id,
            "source": source, "lyrics": "", "synced_lyrics": ""}


def _job(job_id, origin_id, status, added_at, title=None, **extra):
    job = {"job_id": job_id, "source": "youtube",
           "origin_id": origin_id, "title": title or ("Title " + origin_id),
           "origin_url": "https://www.youtube.com/watch?v=" + origin_id,
           "album": "", "status": status,
           "error": "boom" if status == "failed" else None,
           "added_at": added_at, "finished_at": None,
           "tag_source": None}
    job.update(extra)
    return job


STUB = r'''
import json, os, sys, time
args = sys.argv[1:]
term = next((a for a in args if a.startswith(("ytsearch", "scsearch"))), None)
if term:
    with open(os.path.join(os.getcwd(), "search.json")) as f:
        rows = json.load(f)
    for r in rows:
        print(json.dumps(r))
    sys.exit(0)
if "--flat-playlist" in args:
    url = args[-1]
    with open(os.path.join(os.getcwd(), "resolve.json")) as f:
        rows = json.load(f)
    for r in rows.get(url, []):
        print(json.dumps(r))
    sys.exit(0)
time.sleep(30)
'''


class MusicPondApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="retention-pond-pondapi-")
        shutil.copy(os.path.join(REPO, "app.py"),
                    os.path.join(cls.tmp, "app.py"))
        now = datetime.now(timezone.utc)
        cls.oldest = _iso(now - timedelta(hours=2))
        env = {
            "PASSCODE_SHA256":
                hashlib.sha256(TEST_PASSCODE.encode()).hexdigest(),
            "SESSION_SECRET": "test-session-secret-only-for-tests",
            "POND_MACHINE_TOKEN": TEST_MACHINE,
            "POND_ZERO_SOURCES": "suno",
            "PORT": str(_free_port()),
            "AUDIO_ROOT": os.path.join(cls.tmp, "audio"),
        }
        with open(os.path.join(cls.tmp, ".env"), "w") as f:
            for k, v in env.items():
                f.write("%s=%s\n" % (k, v))
        cls.port = int(env["PORT"])
        cls.base = "http://127.0.0.1:%d" % cls.port
        os.makedirs(os.path.join(cls.tmp, "audio", "youtube"),
                    exist_ok=True)
        venv_bin = os.path.join(cls.tmp, "venv", "bin")
        os.makedirs(venv_bin, exist_ok=True)
        stub = os.path.join(venv_bin, "yt-dlp")
        with open(stub, "w") as f:
            f.write("#!/usr/bin/env python3\n" + STUB)
        os.chmod(stub, 0o755)

        with open(os.path.join(cls.tmp, "library.json"), "w") as f:
            json.dump([_lib("present1", "Present Song")], f)
        with open(os.path.join(cls.tmp, "ledger.json"), "w") as f:
            json.dump([
                {"id": "yt:present1", "source": "youtube",
                 "origin_id": "present1", "title": "Present Song",
                 "artist": "Lib Artist",
                 "origin_url": "https://www.youtube.com/watch?v=present1",
                 "downloaded_at": "2026-12-09T00:00:00Z",
                 "deleted_at": None, "state": "present",
                 "inferred": False},
                {"id": "yt:gone1", "source": "youtube",
                 "origin_id": "gone1", "title": "Gone Song",
                 "artist": "Gone Artist",
                 "origin_url": "https://www.youtube.com/watch?v=gone1",
                 "downloaded_at": "2026-12-08T00:00:00Z",
                 "deleted_at": "2026-12-10T00:00:00Z",
                 "state": "deleted", "inferred": False},
            ], f)
        queue = [
            _job("job-queued1", "queued1", "queued", cls.oldest,
                 title="Queued Song", origin="irc:alice",
                 requester="irc:alice", supplied_artist="Q Artist"),
            _job("job-queued2", "queued2", "queued",
                 _iso(now - timedelta(hours=1))),
            _job("job-failed1", "failed1", "failed",
                 _iso(now - timedelta(minutes=30)),
                 finished_at=_iso(now - timedelta(minutes=29))),
            _job("job-done1", "done1", "done",
                 _iso(now - timedelta(minutes=20)),
                 finished_at=_iso(now)),
        ]
        with open(os.path.join(cls.tmp, "queue.json"), "w") as f:
            json.dump(queue, f)
        with open(os.path.join(cls.tmp, "history.json"), "w") as f:
            json.dump([_job("job-hist1", "hist1", "done",
                            _iso(now - timedelta(days=1)),
                            origin="irc:bob", requester="irc:bob")], f)
        with open(os.path.join(cls.tmp, "search.json"), "w") as f:
            json.dump([
                {"id": "present1", "title": "Present Song",
                 "uploader": "Lib Artist", "duration": 61,
                 "webpage_url":
                     "https://www.youtube.com/watch?v=present1"},
                {"id": "queued1", "title": "Queued Song",
                 "uploader": "Q Artist", "duration": 62,
                 "webpage_url":
                     "https://www.youtube.com/watch?v=queued1"},
                {"id": "gone1", "title": "Gone Song",
                 "uploader": "Gone Artist", "duration": 63,
                 "webpage_url":
                     "https://www.youtube.com/watch?v=gone1"},
                {"id": "fresh1", "title": "Fresh Song",
                 "uploader": "Fresh Artist", "duration": 64,
                 "webpage_url":
                     "https://www.youtube.com/watch?v=fresh1"},
            ], f)
        with open(os.path.join(cls.tmp, "resolve.json"), "w") as f:
            json.dump({
                "https://soundcloud.com/sc-artist/sc-track": [
                    {"id": "98765", "title": "SC Track",
                     "webpage_url":
                         "https://soundcloud.com/sc-artist/sc-track"}],
            }, f)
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

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _req(self, method, path, obj=None, auth="machine"):
        headers = {"Content-Type": "application/json"}
        if auth == "machine":
            headers["Authorization"] = "Bearer " + TEST_MACHINE
        elif auth == "wrong":
            headers["Authorization"] = "Bearer not-the-token"
        data = json.dumps(obj).encode() if obj is not None else None
        req = urllib.request.Request(self.base + path, data=data,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            body = e.read()
            return e.code, json.loads(body) if body else {}

    # ---------------------------------------------------------- status
    def test_a_public_status_leaks_no_queue_contents(self):
        status, out = self._req("GET", "/api/status", auth=None)
        self.assertEqual(status, 200)
        blob = json.dumps(out)
        for secret_title in ("Queued Song", "Present Song", "Gone Song"):
            self.assertNotIn(secret_title, blob)
        self.assertNotIn("oldest_queued_at", out)
        self.assertNotIn("workers", out)
        # counts were already public; running is additive
        self.assertEqual(out["queue"]["queued"], 2)
        self.assertEqual(out["queue"]["running"], 0)
        self.assertEqual(out["queue"]["failed"], 1)
        self.assertEqual(out["queue"]["done"], 1)

    def test_b_authed_status_counts_oldest_delegates_workers(self):
        status, out = self._req("GET", "/api/status")
        self.assertEqual(status, 200, out)
        self.assertEqual(out["counts"]["queued"], 2)
        self.assertEqual(out["counts"]["running"], 0)
        self.assertEqual(out["counts"]["failed"], 1)
        self.assertEqual(out["counts"]["done"], 1)
        self.assertEqual(out["oldest_queued_at"], self.oldest)
        self.assertGreater(out["oldest_queued_age_seconds"], 7000)
        self.assertLess(out["oldest_queued_age_seconds"], 7400)
        self.assertGreaterEqual(out["delegates_online"], 1)
        self.assertEqual(out["delegates_walled"], [])
        self.assertTrue(any(d["online"] for d in out["delegates"]))
        self.assertEqual(out["workers"]["max_workers"],
                         out["max_workers"])
        self.assertEqual(out["workers"]["running"], 0)
        self.assertEqual(out["worker_state"], "idle")
        # wrong bearer is just public, not authed, not an error
        _, out = self._req("GET", "/api/status", auth="wrong")
        self.assertNotIn("counts", out)

    # ----------------------------------------------------------- queue
    def test_c_queue_shape_and_auth(self):
        status, _ = self._req("GET", "/api/queue", auth=None)
        self.assertEqual(status, 401)
        status, jobs = self._req("GET", "/api/queue")
        self.assertEqual(status, 200)
        by_id = {j["id"]: j for j in jobs}
        q1 = by_id["job-queued1"]
        self.assertEqual(q1["job_id"], "job-queued1")   # legacy key
        self.assertEqual(q1["status"], "queued")
        self.assertEqual(q1["title"], "Queued Song")
        self.assertEqual(q1["artist"], "Q Artist")
        self.assertEqual(q1["source"], "youtube")
        self.assertEqual(q1["created_at"], self.oldest)
        self.assertEqual(q1["added_at"], self.oldest)   # legacy key
        self.assertEqual(q1["origin"], "irc:alice")
        self.assertEqual(q1["requester"], "irc:alice")
        self.assertIsNone(q1["error"])
        self.assertEqual(q1["position"], 1)
        self.assertEqual(by_id["job-queued2"]["position"], 2)
        self.assertIsNone(by_id["job-queued2"]["origin"])
        failed = by_id["job-failed1"]
        self.assertEqual(failed["error"], "boom")
        self.assertIsNone(failed["position"])
        # history carries origin too
        _, hist = self._req("GET", "/api/history")
        self.assertEqual(hist[0]["origin"], "irc:bob")
        self.assertEqual(hist[0]["id"], "job-hist1")
        self.assertIn("created_at", hist[0])

    # ---------------------------------------------------------- search
    def test_d_search_annotation(self):
        status, _ = self._req(
            "GET", "/api/search?q=x&source=youtube&limit=8", auth=None)
        self.assertEqual(status, 401)
        status, out = self._req(
            "GET", "/api/search?q=song&source=youtube&limit=8")
        self.assertEqual(status, 200, out)
        states = {r["id"]: r["state"] for r in out}
        self.assertEqual(states, {"present1": "in_library",
                                  "queued1": "queued",
                                  "gone1": "tombstoned",
                                  "fresh1": None})
        for r in out:
            for key in ("id", "title", "uploader", "duration", "url"):
                self.assertIn(key, r)
        queued = [r for r in out if r["id"] == "queued1"][0]
        self.assertEqual(queued["position"], 1)
        # unknown provider: no silent youtube fallback
        status, out = self._req(
            "GET", "/api/search?q=x&source=bandcamp")
        self.assertEqual(status, 400)
        self.assertIn("youtube", out["error"])

    # --------------------------------------------------------- enqueue
    def test_e_enqueue_url_distinct_statuses_and_origin(self):
        # fresh youtube url queues, origin persisted
        status, out = self._req("POST", "/api/enqueue", {
            "url": "https://www.youtube.com/watch?v=fresh1",
            "origin": "irc:carol", "title": "Fresh Song"})
        self.assertEqual(status, 200, out)
        self.assertEqual(out["status"], "queued")
        self.assertTrue(out["id"])
        self.assertEqual(out["job_id"], out["id"])
        self.assertEqual(out["position"], 3)
        self.assertEqual(out["origin"], "irc:carol")
        _, jobs = self._req("GET", "/api/queue")
        job = [j for j in jobs if j["id"] == out["id"]][0]
        self.assertEqual(job["origin"], "irc:carol")
        self.assertEqual(job["requester"], "irc:carol")
        self.assertEqual(job["position"], 3)
        # persisted on disk, not just in memory
        with open(os.path.join(self.tmp, "queue.json")) as f:
            disk = {j["job_id"]: j for j in json.load(f)}
        self.assertEqual(disk[out["id"]]["origin"], "irc:carol")

        # same url again: already_queued with the existing job
        status, out = self._req("POST", "/api/enqueue", {
            "url": "https://youtu.be/fresh1", "origin": "irc:dave"})
        self.assertEqual(out["status"], "already_queued")
        self.assertEqual(out["position"], 3)
        self.assertEqual(out["id"], job["id"])

        # in library / tombstoned are distinct, nothing queues
        _, out = self._req("POST", "/api/enqueue", {
            "url": "https://www.youtube.com/watch?v=present1",
            "origin": "irc:carol"})
        self.assertEqual(out["status"], "in_library")
        self.assertEqual(out["library_id"], "yt:present1")
        self.assertEqual(out["title"], "Present Song")
        _, out = self._req("POST", "/api/enqueue", {
            "url": "https://www.youtube.com/watch?v=gone1",
            "origin": "irc:carol"})
        self.assertEqual(out["status"], "tombstoned")
        self.assertEqual(out["library_id"], "yt:gone1")
        self.assertEqual(out["title"], "Gone Song")
        # explicit alone does NOT override in the url shape...
        _, out = self._req("POST", "/api/enqueue", {
            "url": "https://www.youtube.com/watch?v=gone1",
            "origin": "irc:carol", "explicit": True})
        self.assertEqual(out["status"], "tombstoned")
        # ...only override_tombstone does (tcpbot acl100 gate)
        _, out = self._req("POST", "/api/enqueue", {
            "url": "https://www.youtube.com/watch?v=gone1",
            "origin": "irc:oz", "override_tombstone": True})
        self.assertEqual(out["status"], "queued")
        self.assertEqual(out["position"], 4)

    def test_f_enqueue_soundcloud_url_resolves_and_dedupes(self):
        status, out = self._req("POST", "/api/enqueue", {
            "url": "https://soundcloud.com/sc-artist/sc-track",
            "origin": "irc:carol"})
        self.assertEqual(status, 200, out)
        self.assertEqual(out["status"], "queued")
        self.assertEqual(out["source"], "soundcloud")
        self.assertEqual(out["origin_id"], "98765")
        _, out = self._req("POST", "/api/enqueue", {
            "url": "https://soundcloud.com/sc-artist/sc-track",
            "origin": "irc:dave"})
        self.assertEqual(out["status"], "already_queued")

    def test_g_enqueue_url_rejects_unknown_and_playlist(self):
        for url in ("https://bandcamp.com/track/x",
                    "https://www.youtube.com/playlist?list=PLx",
                    "not a url"):
            status, out = self._req("POST", "/api/enqueue",
                                    {"url": url, "origin": "irc:x"})
            self.assertEqual(status, 400, (url, out))
        status, _ = self._req("POST", "/api/enqueue",
                              {"url": "https://youtu.be/zzz1"},
                              auth=None)
        self.assertEqual(status, 401)
        # bad origin types rejected, nothing queued
        status, _ = self._req("POST", "/api/enqueue", {
            "url": "https://youtu.be/zzz2", "origin": ["irc:x"]})
        self.assertEqual(status, 400)

    def test_h_legacy_single_shape_keeps_status_gains_dedupe(self):
        _, out = self._req("POST", "/api/enqueue", {
            "source": "youtube", "id": "present1",
            "title": "Present Song"})
        self.assertEqual(out["status"], "already")          # legacy
        self.assertEqual(out["dedupe_status"], "in_library")
        _, out = self._req("POST", "/api/enqueue", {
            "source": "youtube", "id": "queued1", "title": "Queued Song"})
        self.assertEqual(out["status"], "already")          # legacy
        self.assertEqual(out["dedupe_status"], "already_queued")
        self.assertEqual(out["id"], "job-queued1")
        self.assertEqual(out["position"], 1)
        _, out = self._req("POST", "/api/enqueue", {
            "source": "youtube", "id": "legacy1", "title": "Legacy",
            "origin": "irc:erin"})
        self.assertEqual(out["status"], "queued")
        self.assertEqual(out["dedupe_status"], "queued")
        self.assertTrue(out["id"])
        _, jobs = self._req("GET", "/api/queue")
        job = [j for j in jobs if j["origin_id"] == "legacy1"][0]
        self.assertEqual(job["origin"], "irc:erin")

    # ---------------------------------------------------- retry/cancel
    def test_i_retry_and_cancel_machine_token_id_alias(self):
        status, _ = self._req("POST", "/api/retry",
                              {"id": "job-failed1"}, auth=None)
        self.assertEqual(status, 401)
        status, out = self._req("POST", "/api/retry",
                                {"id": "job-failed1"})
        self.assertEqual(status, 200, out)
        self.assertTrue(out["ok"])
        self.assertEqual(out["id"], "job-failed1")
        self.assertEqual(out["status"], "queued")
        self.assertIsNotNone(out["position"])
        # retrying a non-failed job still 400s, unknown 404s
        status, _ = self._req("POST", "/api/retry",
                              {"job_id": "job-failed1"})
        self.assertEqual(status, 400)
        status, _ = self._req("POST", "/api/retry", {"id": "nope"})
        self.assertEqual(status, 404)

        status, out = self._req("POST", "/api/cancel",
                                {"id": "job-queued2"})
        self.assertEqual(status, 200, out)
        self.assertTrue(out["ok"])
        self.assertEqual(out["id"], "job-queued2")
        self.assertEqual(out["status"], "cancelled")
        _, jobs = self._req("GET", "/api/queue")
        self.assertNotIn("job-queued2", [j["id"] for j in jobs])
        status, _ = self._req("POST", "/api/cancel", {"id": "nope"})
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
