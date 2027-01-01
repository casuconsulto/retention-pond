#!/usr/bin/env bun
// differential parity harness: python app.py vs js app.mjs in twin
// temp dirs with identical seeded state + stub yt-dlp, same
// request sequence, normalized responses compared deep-equal.
// run: bun tests-js/differential.mjs
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { createHash } from "node:crypto";

const REPO = path.dirname(path.dirname(new URL(import.meta.url)
  .pathname));
const MACHINE = "test-machine-token";
let failures = 0;
let checks = 0;

function sha(s) { return createHash("sha256").update(s).digest("hex"); }

const STUB = `#!/usr/bin/env python3
import json, os, subprocess, sys
args = sys.argv[1:]
def emit(obj): print(json.dumps(obj))
if "--write-auto-sub" in args:
    sys.exit(1)
if "--dump-json" in args:
    joined = " ".join(args)
    if "ytsearch" in joined:
        emit({"id": "vid00000001", "title": "Lib Artist - Present Song",
              "uploader": "Lib Artist", "duration": 61,
              "view_count": 10, "channel_id": "UC" + "a" * 22,
              "webpage_url": "https://www.youtube.com/watch?v=vid00000001"})
        emit({"id": "vid00000002", "title": "Other - New Song",
              "uploader": "Other", "duration": 62,
              "webpage_url": "https://www.youtube.com/watch?v=vid00000002"})
    elif "scsearch" in joined:
        emit({"id": 12345, "title": "SC Song", "uploader": "SC Artist",
              "duration": 63,
              "webpage_url": "https://soundcloud.com/sc/song"})
    elif "list=PLtest" in joined:
        for vid, title in [("vid00000001", "Present Song"),
                           ("vid00000003", "Deleted Song"),
                           ("vid00000004", "Fresh Song")]:
            emit({"id": vid, "title": title, "uploader": "Lib Artist",
                  "webpage_url": "https://www.youtube.com/watch?v=" + vid,
                  "playlist_title": "Test Playlist",
                  "playlist_id": "PLtest"})
    elif "/videos" in joined:
        emit({"id": "vid00000005", "title": "Channel Song",
              "uploader": "Chan", "channel": "Chan",
              "channel_id": "UC" + "b" * 22, "uploader_id": "@chan",
              "duration": 64,
              "webpage_url": "https://www.youtube.com/watch?v=vid00000005"})
    elif "soundcloud.com/sc/song" in joined:
        emit({"id": 12345, "title": "SC Song",
              "webpage_url": "https://soundcloud.com/sc/song"})
    else:
        emit({"id": "vid00000009", "title": "Fallback",
              "webpage_url": "https://www.youtube.com/watch?v=vid00000009"})
    sys.exit(0)
# download: -o template
out = args[args.index("-o") + 1]
mp3 = out.replace("%(ext)s", "mp3")
subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
                "-i", "sine=frequency=440:duration=1",
                "-codec:a", "libmp3lame", "-b:a", "192k", mp3],
               check=True)
info = {"title": "DL Artist - DL Song", "uploader": "DL Artist",
        "upload_date": "20260101", "thumbnail": None, "duration": 1}
with open(out.replace("%(ext)s", "info.json"), "w") as f:
    json.dump(info, f)
`;

function seed_state(dir) {
  const lib_entry = {
    id: "yt:vid00000001", title: "Present Song", artist: "Lib Artist",
    album: "Lib Album", duration: 61,
    audio_url: "https://audio.example/youtube/" +
      "Lib%20Artist%20-%20Present%20Song%20%5Bvid00000001%5D.mp3",
    cover_url: null, added_at: "2026-12-01T00:00:00Z",
    origin_url: "https://www.youtube.com/watch?v=vid00000001",
    source: "youtube", lyrics: "", synced_lyrics: "",
    tag_source: "supplied", tag_confidence: 1.0, tag_review: null,
    mb_recording_id: null, acoustid_id: null,
    supplied_artist: "Lib Artist", origin: null,
    source_playlist: null, manual_fields: [], year: 2026,
    track_number: null };
  const queue = [
    { job_id: "job-failed-1", source: "youtube",
      origin_id: "vid00000007", title: "Failed Song",
      origin_url: "https://www.youtube.com/watch?v=vid00000007",
      album: "", supplied_artist: "", supplied_title: "",
      supplied_album: "", status: "failed", error: "boom",
      attempt: 3, added_at: "2026-12-02T00:00:00Z",
      finished_at: "2026-12-02T01:00:00Z", tag_source: null },
    { job_id: "job-done-old", source: "youtube",
      origin_id: "vid00000001", title: "Present Song",
      origin_url: "https://www.youtube.com/watch?v=vid00000001",
      album: "", supplied_artist: "", supplied_title: "",
      supplied_album: "", status: "done", error: null, attempt: 0,
      added_at: "2026-12-01T00:00:00Z",
      finished_at: "2026-12-01T01:00:00Z", tag_source: "supplied" },
  ];
  const ledger = [
    { id: "yt:vid00000001", source: "youtube",
      origin_id: "vid00000001", title: "Present Song",
      artist: "Lib Artist",
      origin_url: "https://www.youtube.com/watch?v=vid00000001",
      downloaded_at: "2026-12-01T00:00:00Z", deleted_at: null,
      state: "present", inferred: false },
    { id: "yt:vid00000003", source: "youtube",
      origin_id: "vid00000003", title: "Deleted Song",
      artist: "Lib Artist",
      origin_url: "https://www.youtube.com/watch?v=vid00000003",
      downloaded_at: "2026-11-01T00:00:00Z",
      deleted_at: "2026-11-02T00:00:00Z", state: "deleted",
      inferred: false },
  ];
  const delegates = [{
    delegate_id: "dlg_seed000001", name: "seedling",
    token_hash: sha("seed-delegate-token"),
    created_at: "2026-12-01T00:00:00Z", last_seen_at: null,
    last_seen_epoch: null, revoked: false, is_zero: false,
    sources: ["youtube", "soundcloud"], concurrency: 2,
    hostname: null, version: null, wall: {} }];
  // negative mb cache so correct_tags never touches the network:
  // keys are norm_artist|norm_title|duration//5
  const mb = {};
  for (const [a, t, d] of [["lib artist", "present song", 12],
                           ["dl artist", "dl song", 0],
                           ["delegate artist", "delegate song", 0],
                           ["lib artist", "present song edited", 12]]) {
    mb[`${a}|${t}|${d}`] = { ts: Date.now() / 1000, value: null };
  }
  fs.writeFileSync(path.join(dir, "library.json"),
                   JSON.stringify([lib_entry], null, 2));
  fs.writeFileSync(path.join(dir, "queue.json"),
                   JSON.stringify(queue, null, 2));
  fs.writeFileSync(path.join(dir, "history.json"), "[]");
  fs.writeFileSync(path.join(dir, "ledger.json"),
                   JSON.stringify(ledger, null, 2));
  fs.writeFileSync(path.join(dir, "delegates.json"),
                   JSON.stringify(delegates, null, 2));
  fs.writeFileSync(path.join(dir, "tag-cache.json"),
                   JSON.stringify({ mb, acoustid: {} }, null, 2));
}

async function make_side(kind, port, zero_sources) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),
                                       `pond-diff-${kind}-`));
  const audio = path.join(dir, "audio");
  fs.mkdirSync(path.join(audio, "youtube"), { recursive: true });
  fs.mkdirSync(path.join(dir, "venv", "bin"), { recursive: true });
  fs.writeFileSync(path.join(dir, "venv", "bin", "yt-dlp"), STUB,
                   { mode: 0o755 });
  for (const f of ["catalog_artists.json"]) {
    fs.copyFileSync(path.join(REPO, f), path.join(dir, f));
  }
  if (kind === "py") {
    for (const f of ["app.py", "oidc_auth.py"]) {
      fs.copyFileSync(path.join(REPO, f), path.join(dir, f));
    }
  } else {
    for (const f of ["app.mjs", "oidc_auth.mjs", "id3.mjs"]) {
      fs.copyFileSync(path.join(REPO, f), path.join(dir, f));
    }
  }
  seed_state(dir);
  // real mp3 for the seeded library entry
  const mp3 = path.join(audio, "youtube",
    "Lib Artist - Present Song [vid00000001].mp3");
  const ff = Bun.spawnSync(["ffmpeg", "-y", "-v", "error", "-f",
    "lavfi", "-i", "sine=frequency=330:duration=1", "-codec:a",
    "libmp3lame", "-b:a", "192k", mp3]);
  if (ff.exitCode !== 0) throw new Error("ffmpeg seed failed");
  fs.writeFileSync(path.join(dir, ".env"), [
    `PORT=${port}`, `AUDIO_ROOT=${audio}`,
    "AUDIO_HOST=https://audio.example",
    `POND_MACHINE_TOKEN=${MACHINE}`,
    `POND_ZERO_SOURCES=${zero_sources}`,
    "AUTH_CLIENT_POND_SECRET=test-secret",
    "POND_SSE_HEARTBEAT=1", "POND_YTDLP_429_BACKOFF=0",
  ].join("\n") + "\n");
  const cmd = kind === "py" ? ["python3", "app.py"]
                            : ["bun", "app.mjs"];
  const proc = Bun.spawn(cmd, { cwd: dir, stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, PYTHONPATH: "/tmp/pylibs" } });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 50; i++) {
    try {
      const r = await fetch(base + "/api/status");
      if (r.ok) { await r.text(); break; }
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  return { kind, dir, audio, base, proc };
}

const VOLATILE_KEYS = new Set([
  "version", "epoch", "job_id", "id", "delegate_id", "token",
  "lease_id", "expires_at", "added_at", "finished_at",
  "created_at", "edited_at", "claimed_at", "claimed_epoch",
  "lease_expires_at", "last_seen_at", "last_seen_epoch",
  "revoked_at", "uploaded_at", "disk", "oldest_queued_age_seconds",
  "music_audio_bytes", "wall_excluded_until", "next_claim_at",
  "open_until", "reported_cooldown_until", "cooldown_until",
  "ts", "state", // sse hello handled separately; queue state kept
]);
function normalize(v, key = "") {
  if (Array.isArray(v)) return v.map((x) => normalize(x));
  if (v && typeof v === "object") {
    const out = {};
    for (const [k, val] of Object.entries(v)) {
      if (["version", "epoch", "lease_id", "token", "disk",
           "oldest_queued_age_seconds", "ts"].includes(k)) {
        out[k] = "<volatile>";
      } else if (k === "id" && typeof val === "string" &&
                 (/^\d{13}-/.test(val) || val.startsWith("retag-"))) {
        out[k] = "<job-id>";
      } else if (k === "job_id") out[k] = "<job-id>";
      else if (k === "delegate_id" && val !== "dlg_zero") {
        out[k] = "<delegate-id>";
      } else if (["added_at", "finished_at", "created_at",
                  "edited_at", "claimed_at", "expires_at",
                  "last_seen_at", "revoked_at", "deleted_at",
                  "downloaded_at", "last_success_at"].includes(k) &&
                 val !== null) {
        out[k] = "<iso>";
      } else if (["claimed_epoch", "lease_expires_at",
                  "last_seen_epoch", "next_claim_at", "open_until",
                  "reported_cooldown_until", "wall_excluded_until"]
                 .includes(k) && typeof val === "number" && val > 0) {
        out[k] = "<epoch>";
      } else out[k] = normalize(val, k);
    }
    return out;
  }
  if (typeof v === "string") {
    return v.replace(/\d{13}-[0-9a-f]{8}/g, "<job-id>")
            .replace(/dlg_[0-9a-f]{12}/g, "<delegate-id>")
            .replace(/retag-[0-9a-f]{12}/g, "<retag-id>");
  }
  return v;
}

async function req(side, method, p, { body, headers = {},
                                      raw = null } = {}) {
  const r = await fetch(side.base + p, {
    method,
    headers: { ...(body !== undefined
      ? { "Content-Type": "application/json" } : {}), ...headers },
    body: raw !== null ? raw
      : body !== undefined ? JSON.stringify(body) : undefined,
    redirect: "manual",
  });
  const text = await r.text();
  let parsed;
  try { parsed = JSON.parse(text); } catch { parsed = text; }
  return { status: r.status, body: parsed, headers: r.headers,
           text };
}

const AUTH = { Authorization: `Bearer ${MACHINE}` };

async function both(label, py, js, method, p, opts = {}) {
  checks += 1;
  const a = await req(py, method, p, opts);
  const b = await req(js, method, p, opts);
  const na = JSON.stringify(normalize(a.body));
  const nb = JSON.stringify(normalize(b.body));
  if (a.status !== b.status || na !== nb) {
    failures += 1;
    console.log(`DIFF ${label}: py=${a.status} js=${b.status}`);
    console.log("  py:", na.slice(0, 600));
    console.log("  js:", nb.slice(0, 600));
  } else {
    console.log(`ok ${label} (${a.status})`);
  }
  return [a, b];
}

async function main() {
  const py = await make_side("py", 18481, "suno");
  const js = await make_side("js", 18482, "suno");
  try {
    await both("status public", py, js, "GET", "/api/status");
    await both("status authed", py, js, "GET", "/api/status",
               { headers: AUTH });
    await both("session anon", py, js, "GET", "/api/session");
    await both("library.json", py, js, "GET", "/api/library.json");
    await both("snapshot", py, js, "GET", "/api/library/snapshot");
    await both("queue unauth", py, js, "GET", "/api/queue");
    await both("queue authed (sweep)", py, js, "GET", "/api/queue",
               { headers: AUTH });
    await both("history", py, js, "GET", "/api/history",
               { headers: AUTH });
    await both("search yt", py, js, "GET", "/api/search?q=song",
               { headers: AUTH });
    await both("search sc", py, js, "GET",
               "/api/search?q=song&source=soundcloud",
               { headers: AUTH });
    await both("search suno 501", py, js, "GET",
               "/api/search?q=song&source=suno", { headers: AUTH });
    await both("search bad source", py, js, "GET",
               "/api/search?q=song&source=nope", { headers: AUTH });
    await both("search missing q", py, js, "GET", "/api/search",
               { headers: AUTH });
    await both("yt channel handle", py, js, "GET",
               "/api/yt/channel?channel=@chan", { headers: AUTH });
    await both("yt channel bad", py, js, "GET",
               "/api/yt/channel?channel=https://evil.example/@x",
               { headers: AUTH });
    await both("enqueue url present", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: {
        url: "https://www.youtube.com/watch?v=vid00000001",
        origin: "irc:test" } });
    await both("enqueue url tombstoned", py, js, "POST",
      "/api/enqueue", { headers: AUTH, body: {
        url: "https://youtu.be/vid00000003", origin: "irc:test" } });
    await both("enqueue url new", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: {
        url: "https://youtu.be/vid00000002", origin: "irc:test" } });
    await both("enqueue url again queued", py, js, "POST",
      "/api/enqueue", { headers: AUTH, body: {
        url: "https://youtu.be/vid00000002", origin: "irc:test" } });
    await both("enqueue legacy deleted no explicit", py, js, "POST",
      "/api/enqueue", { headers: AUTH, body: {
        source: "youtube", id: "vid00000003", title: "Deleted Song" } });
    await both("enqueue playlist", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: {
        playlist_url:
          "https://www.youtube.com/playlist?list=PLtest" } });
    await both("enqueue batch", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: { source: "youtube", entries: [
        { id: "vid00000010", title: "Batch One", artist: "Batcher" },
        { id: "vid00000001", title: "Present Song" },
        { id: "vid00000003", title: "Deleted Song" },
        { id: "vid00000010", title: "Batch One dup" }] } });
    await both("enqueue batch bad", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: { source: "nope", entries: [] } });
    await both("enqueue missing", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: {} });
    await both("enqueue bad origin", py, js, "POST", "/api/enqueue",
      { headers: AUTH, body: { url: "https://youtu.be/vid00000002",
                               origin: 42 } });
    await both("enqueue sc url resolve", py, js, "POST",
      "/api/enqueue", { headers: AUTH, body: {
        url: "https://soundcloud.com/sc/song" } });
    await both("queue after enqueues", py, js, "GET", "/api/queue",
               { headers: AUTH });
    await both("retry failed", py, js, "POST", "/api/retry",
      { headers: AUTH, body: { id: "job-failed-1" } });
    await both("retry not failed", py, js, "POST", "/api/retry",
      { headers: AUTH, body: { id: "job-failed-1" } });
    await both("retry missing", py, js, "POST", "/api/retry",
      { headers: AUTH, body: {} });
    await both("cancel queued", py, js, "POST", "/api/cancel",
      { headers: AUTH, body: { id: "job-failed-1" } });
    await both("cancel unknown", py, js, "POST", "/api/cancel",
      { headers: AUTH, body: { id: "nope" } });
    await both("clear-done", py, js, "POST", "/api/clear-done",
      { headers: AUTH, body: {} });
    await both("delegates list", py, js, "GET", "/api/delegates",
               { headers: AUTH });
    await both("delegate bearer on status", py, js, "GET",
      "/api/status",
      { headers: { Authorization: "Bearer seed-delegate-token" } });
    await both("delegate hello floor", py, js, "POST",
      "/api/delegate/hello",
      { headers: { Authorization: "Bearer seed-delegate-token" },
        body: { version: "0.9.0" } });
    await both("delegate hello", py, js, "POST",
      "/api/delegate/hello",
      { headers: { Authorization: "Bearer seed-delegate-token" },
        body: { version: "1.4.1", hostname: "seedbox",
                sources: ["youtube"], concurrency: 2 } });
    await both("delegate heartbeat", py, js, "POST",
      "/api/delegate/heartbeat",
      { headers: { Authorization: "Bearer seed-delegate-token" },
        body: { load: 0.5, disk_free_bytes: 123,
                wall: { youtube: { state: "healthy",
                                   cooldown_until: null } } } });
    // claim: seedling takes queued youtube jobs (zero is suno-only)
    const [claim_py, claim_js] = await both("delegate claim", py, js,
      "POST", "/api/delegate/claim",
      { headers: { Authorization: "Bearer seed-delegate-token" },
        body: { max_jobs: 2 } });
    const lease_py = claim_py.body.leases[0];
    const lease_js = claim_js.body.leases[0];
    // upload + complete the first claimed job on each side
    const mp3_bytes = fs.readFileSync(path.join(py.audio, "youtube",
      "Lib Artist - Present Song [vid00000001].mp3"));
    const mp3_sha = createHash("sha256").update(mp3_bytes)
      .digest("hex");
    for (const [side, lease] of [[py, lease_py], [js, lease_js]]) {
      const up = await req(side, "PUT",
        `/api/delegate/jobs/${lease.job_id}/artifact`,
        { headers: { Authorization: "Bearer seed-delegate-token",
                     "X-Lease-Id": lease.lease_id,
                     "X-Artifact-Sha256": mp3_sha },
          raw: mp3_bytes });
      console.log(`upload ${side.kind}: ${up.status}`,
                  JSON.stringify(normalize(up.body)));
      const complete = await req(side, "POST",
        `/api/delegate/jobs/${lease.job_id}/complete`,
        { headers: { Authorization: "Bearer seed-delegate-token" },
          body: { lease_id: lease.lease_id, sha256: mp3_sha,
                  metadata: { title: "Delegate Song",
                              artist: "Delegate Artist",
                              album: "Delegate Album",
                              duration: 1, lyrics: "la la" } } });
      console.log(`complete ${side.kind}: ${complete.status}`,
                  JSON.stringify(normalize(complete.body)));
      checks += 2;
      if (up.status !== 200 || complete.status !== 200) {
        failures += 1;
      }
    }
    await both("library after complete", py, js, "GET",
               "/api/library.json");
    await both("tags edit", py, js, "POST", "/api/tags",
      { headers: AUTH, body: { id: "yt:vid00000001",
        title: "Present Song Edited", year: 2027,
        track_number: 3, lyrics: "words" } });
    await both("tags unknown field", py, js, "POST", "/api/tags",
      { headers: AUTH, body: { id: "yt:vid00000001", nope: 1 } });
    await both("tags bulk", py, js, "POST", "/api/tags",
      { headers: AUTH, body: { ids: ["yt:vid00000001", "yt:nope"],
                               set: { album: "Bulk Album" } } });
    await both("retag dry", py, js, "POST", "/api/retag",
      { headers: AUTH, body: { ids: ["yt:vid00000001"],
                               dry_run: true } });
    await new Promise((r) => setTimeout(r, 800));
    // retag job ids differ; fetch via each side's queue of jobs is
    // not listed, so compare state files' results instead below.
    await both("delete present", py, js, "POST", "/api/delete",
      { headers: AUTH, body: { id: "yt:vid00000001" } });
    await both("delete again 404", py, js, "POST", "/api/delete",
      { headers: AUTH, body: { id: "yt:vid00000001" } });
    await both("enqueue deleted after delete", py, js, "POST",
      "/api/enqueue", { headers: AUTH, body: {
        source: "youtube", id: "vid00000001",
        title: "Present Song" } });
    await both("unknown route", py, js, "GET", "/api/nope");
    await both("login post 410", py, js, "POST", "/api/login",
               { body: {} });
    await both("deploy token absent", py, js, "GET",
               "/.deploy-token");
    // state files compare (normalized)
    for (const f of ["queue.json", "library.json", "history.json",
                     "ledger.json", "delegates.json"]) {
      checks += 1;
      const a = normalize(JSON.parse(fs.readFileSync(
        path.join(py.dir, f), "utf8")));
      const b = normalize(JSON.parse(fs.readFileSync(
        path.join(js.dir, f), "utf8")));
      // delegate wall next_claim_at etc already volatile; sort
      // queue by origin for stable compare
      const sortq = (x) => Array.isArray(x)
        ? [...x].sort((p, q) => JSON.stringify(p) <
                                JSON.stringify(q) ? -1 : 1) : x;
      if (JSON.stringify(sortq(a)) !== JSON.stringify(sortq(b))) {
        failures += 1;
        console.log(`STATE DIFF ${f}`);
        console.log("  py:", JSON.stringify(sortq(a)).slice(0, 800));
        console.log("  js:", JSON.stringify(sortq(b)).slice(0, 800));
      } else console.log(`ok state ${f}`);
    }
  } finally {
    py.proc.kill();
    js.proc.kill();
  }

  // phase 2: process_job download path, zero claims youtube
  const py2 = await make_side("py", 18483, "youtube,soundcloud,suno");
  const js2 = await make_side("js", 18484, "youtube,soundcloud,suno");
  try {
    for (const side of [py2, js2]) {
      await req(side, "POST", "/api/enqueue",
        { headers: AUTH, body: {
          url: "https://youtu.be/vid00000020", origin: "irc:dl" } });
    }
    for (let i = 0; i < 60; i++) {
      const a = await req(py2, "GET", "/api/library.json");
      const b = await req(js2, "GET", "/api/library.json");
      if (a.body.length >= 2 && b.body.length >= 2) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    await both("library after download", py2, js2, "GET",
               "/api/library.json");
    await both("queue after download", py2, js2, "GET", "/api/queue",
               { headers: AUTH });
    for (const side of [py2, js2]) {
      const files = fs.readdirSync(path.join(side.audio, "youtube"))
        .sort();
      console.log(`audio files ${side.kind}:`, files);
    }
  } finally {
    py2.proc.kill();
    js2.proc.kill();
  }
  console.log(`\n${checks - failures}/${checks} differential checks ok`);
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
