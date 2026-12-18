#!/usr/bin/env python3
"""tcpbot :yt pond-side slice (oz dec 18, 2026): GET /api/yt/channel.

- channel input: @handle | UC-id | youtube channel url (/@, /channel/,
  /c/, /user/, any tab, scheme optional) | bare name (channel-filter
  search, first channel entry wins, none -> 404).
- ssrf guard: youtube.com hosts only, handle/id charset validated,
  anything url-ish off-host or non-channel 400s before yt-dlp runs.
- videos flat-playlist paged with --playlist-items offset+1..offset+limit,
  results annotated state/position/library_id like /api/search, plus
  view_count/channel_id (also additive on /api/search results).
- 429 surfaces as 429 like _search (backoff zeroed via
  POND_YTDLP_429_BACKOFF so the retry loop doesn't sleep the suite).

real app.py in a temp dir, stub yt-dlp answering from json files and
logging every invocation to calls.log. no network.

Run:  python3 tests/test_yt_channel.py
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
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_PASSCODE = "test-passcode-only-for-tests"
TEST_MACHINE = "test-machine-token-only-for-tests"
CHAN_ID = "UC" + "a" * 22


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _video(vid, title, views):
    return {"id": vid, "title": title, "uploader": "Test Chan",
            "channel": "Test Chan", "channel_id": CHAN_ID,
            "uploader_id": "@testchan", "duration": 61,
            "view_count": views,
            "webpage_url": "https://www.youtube.com/watch?v=" + vid,
            "thumbnail": "https://i.ytimg.example/%s.jpg" % vid}


VIDEOS = [_video("present1", "Present Song", 100),
          _video("queued1", "Queued Song", 200),
          _video("gone1", "Gone Song", 300),
          _video("fresh1", "Fresh Song", 400),
          _video("vid5", "Fifth", 500),
          _video("vid6", "Sixth", 600),
          _video("vid7", "Seventh", 700),
          _video("vid8", "Eighth", 800)]

STUB = r'''
import json, os, sys, urllib.parse
args = sys.argv[1:]
with open(os.path.join(os.getcwd(), "calls.log"), "a") as f:
    f.write(json.dumps(args) + "\n")
joined = " ".join(args)
if "@ratelimit" in joined:
    sys.stderr.write("ERROR: HTTP Error 429: Too Many Requests\n")
    sys.exit(1)
term = next((a for a in args if a.startswith("ytsearch")), None)
if term:
    with open(os.path.join(os.getcwd(), "search.json")) as f:
        rows = json.load(f)
    for r in rows:
        print(json.dumps(r))
    sys.exit(0)
url = args[-1]
if url.startswith("https://www.youtube.com/results?"):
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    with open(os.path.join(os.getcwd(), "channel_search.json")) as f:
        by_name = json.load(f)
    for r in by_name.get((q.get("search_query") or [""])[0], []):
        print(json.dumps(r))
    sys.exit(0)
with open(os.path.join(os.getcwd(), "channels.json")) as f:
    by_url = json.load(f)
rows = by_url.get(url)
if rows is None:
    sys.stderr.write("ERROR: [youtube:tab] %s: not found\n" % url)
    sys.exit(1)
if "--playlist-items" in args:
    lo, hi = args[args.index("--playlist-items") + 1].split("-")
    rows = rows[int(lo) - 1:int(hi)]
for r in rows:
    print(json.dumps(r))
'''


class YtChannelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="retention-pond-ytchan-")
        shutil.copy(os.path.join(REPO, "app.py"),
                    os.path.join(cls.tmp, "app.py"))
        env = {
            "PASSCODE_SHA256":
                hashlib.sha256(TEST_PASSCODE.encode()).hexdigest(),
            "SESSION_SECRET": "test-session-secret-only-for-tests",
            "POND_MACHINE_TOKEN": TEST_MACHINE,
            "POND_ZERO_SOURCES": "suno",
            "POND_YTDLP_429_BACKOFF": "0",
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
            json.dump([{"id": "yt:present1", "title": "Present Song",
                        "artist": "Test Chan", "album": "",
                        "duration": 61,
                        "audio_url": "https://audio.example/present1.mp3",
                        "cover_url": None,
                        "added_at": "2026-12-09T00:00:00Z",
                        "origin_url":
                            "https://www.youtube.com/watch?v=present1",
                        "source": "youtube", "lyrics": "",
                        "synced_lyrics": ""}], f)
        with open(os.path.join(cls.tmp, "ledger.json"), "w") as f:
            json.dump([{"id": "yt:gone1", "source": "youtube",
                        "origin_id": "gone1", "title": "Gone Song",
                        "artist": "Test Chan",
                        "origin_url":
                            "https://www.youtube.com/watch?v=gone1",
                        "downloaded_at": "2026-12-08T00:00:00Z",
                        "deleted_at": "2026-12-10T00:00:00Z",
                        "state": "deleted", "inferred": False}], f)
        with open(os.path.join(cls.tmp, "queue.json"), "w") as f:
            json.dump([{"job_id": "job-queued1", "source": "youtube",
                        "origin_id": "queued1", "title": "Queued Song",
                        "origin_url":
                            "https://www.youtube.com/watch?v=queued1",
                        "album": "", "status": "queued", "error": None,
                        "added_at": "2026-12-18T00:00:00Z",
                        "finished_at": None, "tag_source": None}], f)
        with open(os.path.join(cls.tmp, "history.json"), "w") as f:
            json.dump([], f)
        with open(os.path.join(cls.tmp, "channels.json"), "w") as f:
            json.dump({
                "https://www.youtube.com/@testchan/videos": VIDEOS,
                "https://www.youtube.com/channel/%s/videos" % CHAN_ID:
                    VIDEOS,
                "https://www.youtube.com/c/TestChan/videos": VIDEOS[:2],
                "https://www.youtube.com/user/testuser/videos":
                    VIDEOS[:1],
            }, f)
        with open(os.path.join(cls.tmp, "channel_search.json"), "w") as f:
            json.dump({
                # a video entry first: the picker must skip non-channel
                # entries and take the first channel entry
                "daft punk": [
                    {"_type": "url", "ie_key": "Youtube", "id": "vidX",
                     "title": "some video",
                     "url": "https://www.youtube.com/watch?v=vidX"},
                    {"_type": "url", "ie_key": "YoutubeTab",
                     "id": CHAN_ID, "title": "Test Chan",
                     "url": "https://www.youtube.com/channel/"
                            + CHAN_ID}],
                "nobody xyz": [],
            }, f)
        with open(os.path.join(cls.tmp, "search.json"), "w") as f:
            json.dump([{"id": "fresh1", "title": "Fresh Song",
                        "uploader": "Test Chan", "duration": 64,
                        "view_count": 4242, "channel_id": CHAN_ID,
                        "webpage_url":
                            "https://www.youtube.com/watch?v=fresh1"}], f)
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

    def _req(self, path, auth="machine"):
        headers = {}
        if auth == "machine":
            headers["Authorization"] = "Bearer " + TEST_MACHINE
        req = urllib.request.Request(self.base + path,
                                     headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            body = e.read()
            return e.code, json.loads(body) if body else {}

    def _chan(self, channel, extra=""):
        return self._req("/api/yt/channel?channel=%s%s"
                         % (urllib.parse.quote(channel, safe=""), extra))

    def _calls(self):
        path = os.path.join(self.tmp, "calls.log")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    # ------------------------------------------------------------- auth
    def test_a_auth_and_missing_channel(self):
        status, _ = self._req("/api/yt/channel?channel=%40testchan",
                              auth=None)
        self.assertEqual(status, 401)
        status, out = self._req("/api/yt/channel")
        self.assertEqual(status, 400)
        self.assertIn("channel", out["error"])
        status, out = self._req("/api/status")
        self.assertEqual(out.get("version"), "1.7.0")

    # ----------------------------------------------------------- handle
    def test_b_handle_resolution_shape_annotation(self):
        before = len(self._calls())
        status, out = self._chan("@testchan")
        self.assertEqual(status, 200, out)
        self.assertEqual(out["channel"]["name"], "Test Chan")
        self.assertEqual(out["channel"]["id"], CHAN_ID)
        self.assertEqual(out["channel"]["url"],
                         "https://www.youtube.com/channel/" + CHAN_ID)
        self.assertEqual(out["channel"]["handle"], "@testchan")
        states = {r["id"]: r["state"] for r in out["results"]}
        self.assertEqual(states["present1"], "in_library")
        self.assertEqual(states["queued1"], "queued")
        self.assertEqual(states["gone1"], "tombstoned")
        self.assertIsNone(states["fresh1"])
        by_id = {r["id"]: r for r in out["results"]}
        self.assertEqual(by_id["present1"]["library_id"], "yt:present1")
        self.assertEqual(by_id["queued1"]["position"], 1)
        self.assertEqual(by_id["fresh1"]["view_count"], 400)
        self.assertEqual(by_id["fresh1"]["channel_id"], CHAN_ID)
        self.assertEqual(by_id["fresh1"]["source"], "youtube")
        self.assertEqual(by_id["fresh1"]["uploader"], "Test Chan")
        self.assertEqual(by_id["fresh1"]["url"],
                         "https://www.youtube.com/watch?v=fresh1")
        calls = self._calls()[before:]
        self.assertEqual(len(calls), 1)
        self.assertIn("--flat-playlist", calls[0])
        self.assertEqual(calls[0][calls[0].index("--playlist-items") + 1],
                         "1-10")
        self.assertEqual(calls[0][-1],
                         "https://www.youtube.com/@testchan/videos")

    def test_c_limit_offset(self):
        before = len(self._calls())
        status, out = self._chan("@testchan", "&limit=2&offset=2")
        self.assertEqual(status, 200, out)
        self.assertEqual([r["id"] for r in out["results"]],
                         ["gone1", "fresh1"])
        call = self._calls()[before]
        self.assertEqual(call[call.index("--playlist-items") + 1], "3-4")

    # -------------------------------------------------------- id + urls
    def test_d_uc_id_and_url_variants(self):
        cases = [
            (CHAN_ID,
             "https://www.youtube.com/channel/%s/videos" % CHAN_ID),
            ("https://www.youtube.com/@testchan",
             "https://www.youtube.com/@testchan/videos"),
            ("https://www.youtube.com/@testchan/streams?x=1",
             "https://www.youtube.com/@testchan/videos"),
            ("https://m.youtube.com/channel/%s/about" % CHAN_ID,
             "https://www.youtube.com/channel/%s/videos" % CHAN_ID),
            ("https://www.youtube.com/c/TestChan",
             "https://www.youtube.com/c/TestChan/videos"),
            ("https://www.youtube.com/user/testuser/videos",
             "https://www.youtube.com/user/testuser/videos"),
            ("www.youtube.com/@testchan/videos",
             "https://www.youtube.com/@testchan/videos"),
        ]
        for given, fetched in cases:
            before = len(self._calls())
            status, out = self._chan(given)
            self.assertEqual(status, 200, (given, out))
            self.assertTrue(out["results"], given)
            calls = self._calls()[before:]
            self.assertEqual(len(calls), 1, given)
            self.assertEqual(calls[0][-1], fetched, given)

    # -------------------------------------------------------- bare name
    def test_e_bare_name_search_and_404(self):
        before = len(self._calls())
        status, out = self._chan("daft punk")
        self.assertEqual(status, 200, out)
        self.assertEqual(out["channel"]["id"], CHAN_ID)
        self.assertTrue(out["results"])
        calls = self._calls()[before:]
        self.assertEqual(len(calls), 2)
        search_url = calls[0][-1]
        self.assertTrue(search_url.startswith(
            "https://www.youtube.com/results?"), search_url)
        q = urllib.parse.parse_qs(
            urllib.parse.urlparse(search_url).query)
        self.assertEqual(q["search_query"], ["daft punk"])
        self.assertEqual(q["sp"], ["EgIQAg=="])   # channel filter
        self.assertEqual(calls[1][-1],
                         "https://www.youtube.com/channel/%s/videos"
                         % CHAN_ID)
        status, out = self._chan("nobody xyz")
        self.assertEqual(status, 404)
        self.assertIn("error", out)

    # ------------------------------------------------------------- ssrf
    def test_f_ssrf_and_invalid_rejected_before_ytdlp(self):
        bad = [
            "https://evil.com/@testchan",
            "evil.com/@testchan",
            "https://youtube.com.evil.com/@testchan",
            "https://www.youtube.com@evil.com/@testchan",
            "https://www.youtube.com:8443/@testchan",
            "http://169.254.169.254/latest/meta-data",
            "https://www.youtube.com/watch?v=fresh1",
            "https://www.youtube.com/playlist?list=PLx",
            "https://youtu.be/fresh1",
            "javascript:alert(1)",
            "@bad handle!",
            "@ab",
            "@" + "a" * 31,
            "UC" + "a" * 21,          # 23 chars, one short
            "UC" + "a" * 23,          # 25 chars, one long
        ]
        before = len(self._calls())
        for given in bad:
            status, out = self._chan(given)
            self.assertEqual(status, 400, (given, out))
            self.assertIn("error", out)
        self.assertEqual(len(self._calls()), before,
                         "rejected input must never reach yt-dlp")

    # -------------------------------------------------------------- 429
    def test_g_rate_limited(self):
        status, out = self._chan("@ratelimit")
        self.assertEqual(status, 429, out)
        self.assertIn("rate-limited", out["error"])

    # ------------------------------------------- search additive fields
    def test_h_search_gains_view_count_channel_id(self):
        status, out = self._req("/api/search?q=fresh&source=youtube")
        self.assertEqual(status, 200, out)
        self.assertEqual(out[0]["view_count"], 4242)
        self.assertEqual(out[0]["channel_id"], CHAN_ID)
        self.assertIsNone(out[0]["state"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
