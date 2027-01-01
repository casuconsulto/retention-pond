// bun tests for the javascript port (app.mjs / oidc_auth.mjs /
// id3.mjs). http integration spawns the real service in a temp dir
// with a stub yt-dlp, mirroring the python suite's shape.
// run: bun test tests-js/
import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { createHash, createCipheriv, randomBytes } from "node:crypto";
import * as app from "../app.mjs";
import { OIDCClient, scope_allowed, _sha } from "../oidc_auth.mjs";
import { parse_id3, read_id3_fields, write_id3_file }
  from "../id3.mjs";

const REPO = path.dirname(path.dirname(new URL(import.meta.url)
  .pathname));

describe("pure helpers", () => {
  test("split_artist_title direction-aware", () => {
    expect(app.split_artist_title("Song - Mr CL", "Mr CL"))
      .toEqual(["Mr CL", "Song"]);
    expect(app.split_artist_title("Mr CL - Song (Official Video)",
                                  "Someone"))
      .toEqual(["Mr CL", "Song"]);
    expect(app.split_artist_title("2013 - Song", "Up"))
      .toEqual(["Up", "2013 - Song"]);
    expect(app.split_artist_title("Song ~ Rucka Rucka Ali",
                                  "itsRucka"))
      .toEqual(["Rucka Rucka Ali", "Song"]);
  });
  test("clean_title + sanitize", () => {
    expect(app.clean_title("Song (Official Audio) [HD]"))
      .toBe("Song");
    expect(app.sanitize('a/b:c*d?e"f<g>h|i')).toBe("abcdefghi");
  });
  test("parse_track_url", () => {
    expect(app._parse_track_url("https://youtu.be/abc123XYZ_1")[1])
      .toBe("abc123XYZ_1");
    expect(app._parse_track_url(
      "https://soundcloud.com/a/b")[0]).toBe("soundcloud");
    expect(app._parse_track_url(
      "https://soundcloud.com/a/sets/b")[3]).toContain("sets");
    expect(app._parse_track_url("https://evil.example/x")[3])
      .toContain("unsupported");
  });
  test("suno share code strictness", () => {
    expect(app._suno_share_code("https://suno.com/s/AbC123xY"))
      .toBe("AbC123xY");
    expect(app._suno_share_code("https://suno.com.evil.example/s/AbC123"))
      .toBeNull();
    expect(app._suno_share_code("https://user@suno.com/s/AbC123"))
      .toBeNull();
  });
  test("yt channel input", () => {
    expect(app._resolve_yt_channel_input("@chan")[0]).toBe("direct");
    expect(app._resolve_yt_channel_input("AC/DC")[0]).toBe("search");
    expect(app._resolve_yt_channel_input(
      "https://evil.example/@chan")[3]).toContain("youtube.com");
    expect(app._resolve_yt_channel_input("@bad!")[3])
      .toContain("invalid youtube handle");
  });
  test("wall vs age gate", () => {
    expect(app._is_youtube_wall(
      "ERROR: Sign in to confirm you're not a bot")).toBe(true);
    expect(app._is_youtube_wall(
      "Sign in to confirm your age")).toBe(false);
    expect(app._is_youtube_age_gate("age-restricted video"))
      .toBe(true);
  });
  test("plan_enqueue filter before cap + explicit single", () => {
    const entries = [
      { id: "a", title: "A", url: "u" },
      { id: "b", title: "B", url: "u" },
      { id: "c", title: "C", url: "u" },
      { id: "c", title: "C dup", url: "u" },
    ];
    const [to_queue, counts] = app._plan_enqueue(entries, "youtube",
      new Set(["youtube\0a"]), new Set(), new Set(),
      new Map([["youtube\0b", { title: "B", origin_url: "u" }]]),
      false);
    expect(to_queue.map((e) => e.id)).toEqual(["c"]);
    expect(counts.skipped_present).toBe(1);
    expect(counts.skipped_deleted.length).toBe(1);
    const [q2] = app._plan_enqueue([entries[1]], "youtube",
      new Set(), new Set(), new Set(),
      new Map([["youtube\0b", {}]]), true);
    expect(q2.length).toBe(1); // explicit single bypasses tombstone
  });
  test("batch validation", () => {
    expect(app._validate_batch_entries(
      { source: "youtube", entries: [{ id: "x" }] })[1][0].url)
      .toBe("https://www.youtube.com/watch?v=x");
    expect(app._validate_batch_entries(
      { entries: [{ id: "x" }] })[2]).toContain("source must be");
    expect(app._validate_batch_entries(
      { source: "youtube", entries: [] })[2])
      .toContain("non-empty");
  });
  test("tag field validation", () => {
    expect(app._validate_tag_fields({ year: "2026" },
      ["year"])[0]).toEqual({ year: 2026 });
    expect(app._validate_tag_fields({ year: true }, ["year"])[1])
      .toContain("int or yyyy");
    expect(app._validate_tag_fields({ artist: " " }, ["artist"])[1])
      .toContain("non-empty");
    expect(app._validate_tag_fields({ nope: 1 }, ["artist"])[1])
      .toContain("unknown field");
  });
  test("correct_tags supplied lock + manual, offline", async () => {
    const r = await app.correct_tags({
      source: "youtube", origin_id: "nope1",
      raw_title: "itsRucka - Song ~ Rucka Rucka Ali",
      uploader: "itsRucka", native_artist: "itsRucka",
      native_title: "Song ~ Rucka Rucka Ali",
      supplied: { artist: "Rucka Rucka Ali" },
      allow_network: false });
    expect(r.tags.artist).toBe("Rucka Rucka Ali");
    expect(r.tags.title).toBe("Song");
    expect(r.tag_source).toBe("supplied");
    const m = await app.correct_tags({
      source: "youtube", origin_id: "nope2", raw_title: "A - B",
      uploader: "A", native_artist: "A", native_title: "B",
      manual: { artist: "Manual Artist" }, allow_network: false });
    expect(m.tags.artist).toBe("Manual Artist");
    expect(m.tag_source).toBe("manual");
  });
  test("suno_decrypt synthetic roundtrip", () => {
    // build rights the way suno does: sha256(glt) wraps key+iv
    // with AES-256-GCM (aad = clip id), payload AES-128-CTR.
    const clip_id = "123e4567-e89b-12d3-a456-426614174000";
    const glt = "test-glt";
    const user_key = createHash("sha256").update(glt).digest();
    const wrap = (plain) => {
      const nonce = randomBytes(12);
      const c = createCipheriv("aes-256-gcm", user_key, nonce);
      c.setAAD(Buffer.from(clip_id));
      const ct = Buffer.concat([c.update(plain), c.final()]);
      return Buffer.concat([nonce, ct, c.getAuthTag()])
        .toString("base64");
    };
    const key = randomBytes(16);
    const iv = randomBytes(16);
    const plain = Buffer.from("fake m4a bytes ".repeat(100));
    const c = createCipheriv("aes-128-ctr", key, iv);
    const enc = Buffer.concat([c.update(plain), c.final()]);
    const out = app.suno_decrypt(enc,
      { glt, key: wrap(key), iv: wrap(iv) }, clip_id);
    expect(out.equals(plain)).toBe(true);
  });
});

describe("suno_public backfill", () => {
  test("no-op when every suno entry already carries a boolean", async () => {
    const before = app._state.library;
    app._state.library = [
      { id: "suno:aaa", source: "suno", suno_public: true },
      { id: "suno:bbb", source: "suno", suno_public: false },
      { id: "yt:ccc", source: "youtube", suno_public: null },
    ];
    try {
      expect(await app.backfill_suno_public()).toBe(0);
    } finally {
      app._state.library = before;
    }
  });
});

describe("id3", () => {
  function make_mp3() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pond-id3-"));
    const mp3 = path.join(dir, "x.mp3");
    const ff = Bun.spawnSync(["ffmpeg", "-y", "-v", "error", "-f",
      "lavfi", "-i", "sine=frequency=440:duration=1", "-codec:a",
      "libmp3lame", "-b:a", "192k", mp3]);
    expect(ff.exitCode).toBe(0);
    return mp3;
  }
  test("write/read roundtrip + clear", () => {
    const mp3 = make_mp3();
    app._write_id3(mp3, { artist: "Artïst", title: "Tïtle",
      album: "Album", year: 2026, track_number: 3,
      lyrics: "la\nla" });
    const read = app._read_id3(mp3);
    expect(read).toEqual({ artist: "Artïst", title: "Tïtle",
      album: "Album", year: 2026, track_number: 3,
      lyrics: "la\nla" });
    app._write_id3(mp3, { album: "", year: null, lyrics: "" });
    const read2 = app._read_id3(mp3);
    expect(read2.album).toBe("");
    expect(read2.year).toBeNull();
    expect(read2.lyrics).toBe("");
    expect(read2.artist).toBe("Artïst");
  });
  test("unknown frames preserved", () => {
    const mp3 = make_mp3();
    write_id3_file(mp3, { set: { TIT2: "One" } });
    // inject an APIC-ish unknown frame by hand, rewrite, check kept
    const buf = fs.readFileSync(mp3);
    const { frames, audio } = parse_id3(buf);
    frames.push({ id: "APIC",
                  payload: Buffer.from([0, 1, 2, 3, 4, 5]) });
    const { serialize_id3 } = { serialize_id3: null };
    // use write path: append frame via low-level serialize import
    return import("../id3.mjs").then((id3) => {
      fs.writeFileSync(mp3, id3.serialize_id3(frames, audio));
      app._write_id3(mp3, { artist: "Two" });
      const after = parse_id3(fs.readFileSync(mp3));
      expect(after.frames.some((f) => f.id === "APIC")).toBe(true);
      expect(read_id3_fields(fs.readFileSync(mp3)).artist)
        .toBe("Two");
    });
  });
  test("mutagen reads js-written tags (when available)", () => {
    const mp3 = make_mp3();
    app._write_id3(mp3, { artist: "Cross Artist",
      title: "Cross Title", album: "Cross Album", year: 2025,
      track_number: 7, lyrics: "cross lyrics" });
    const script = `
import sys
try:
    from mutagen.easyid3 import EasyID3
    from mutagen.id3 import ID3
except ImportError:
    print("SKIP"); sys.exit(0)
a = EasyID3(sys.argv[1])
print(a["artist"][0], a["title"][0], a["album"][0],
      a["date"][0], a["tracknumber"][0])
print(ID3(sys.argv[1]).getall("USLT")[0].text)`;
    const env = { ...process.env,
                  PYTHONPATH: "/tmp/pylibs:" +
                    (process.env.PYTHONPATH || "") };
    const r = Bun.spawnSync(["python3", "-c", script, mp3], { env });
    const out = r.stdout.toString();
    if (out.includes("SKIP")) return; // mutagen not installed here
    expect(out).toContain(
      "Cross Artist Cross Title Cross Album 2025 7");
    expect(out).toContain("cross lyrics");
  });
});

describe("oidc client", () => {
  test("scope matching", () => {
    expect(scope_allowed(["pond:queue:read"], "pond:queue:read"))
      .toBe(true);
    expect(scope_allowed(["pond:*:read"], "pond:queue:read"))
      .toBe(true);
    expect(scope_allowed(["*:*"], "anything:at:all")).toBe(true);
    expect(scope_allowed(["pond:queue:read"], "pond:queue:write"))
      .toBe(false);
  });
  test("session file compat: python-shaped record reads back", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pond-oidc-"));
    const file = path.join(dir, "oidc-sessions.json");
    const token = "test-session-token";
    const record = { principal_id: "oz", username: "oz",
      display: "oz", scopes: ["pond:queue:read"], roles: [],
      access_token: "at", csrf: "csrf123",
      created_at: 1, expires_at: Math.floor(Date.now() / 1000) + 3600,
      introspected_at: Math.floor(Date.now() / 1000) };
    fs.writeFileSync(file, JSON.stringify({ [_sha(token)]: record }));
    const client = new OIDCClient({
      client_id: "pond", secret_var: "S",
      redirect_uri: "https://add.example/auth/callback",
      scopes: ["pond:queue:read"], cookie: "__Host-pond_session",
      session_file: file, env: { S: "secret" } });
    const sess = client.session(`__Host-pond_session=${token}`);
    expect(sess.principal_id).toBe("oz");
    expect(OIDCClient.csrf_ok(sess, "csrf123")).toBe(true);
    expect(client.session("tunes-add-session=" + token)).toBeNull();
  });
  test("begin_login shape + pending roundtrip", () => {
    const client = new OIDCClient({
      client_id: "pond", secret_var: "S",
      redirect_uri: "https://add.example/auth/callback",
      scopes: ["pond:queue:read"], cookie: "__Host-pond_session",
      env: { S: "secret" } });
    const [status, headers] = client.begin_login("/add");
    expect(status).toBe(303);
    const loc = headers.find(([k]) => k === "location")[1];
    expect(loc).toContain("client_id=pond");
    expect(loc).toContain("code_challenge_method=S256");
    const cookie = headers.find(([k]) => k === "set-cookie")[1];
    expect(cookie).toContain("__Host-pond_session_pending=");
    expect(cookie).toContain("SameSite=Lax");
    const pending = cookie.split("=")[1].split(";")[0];
    expect(client._read_pending(pending).return_to).toBe("/add");
    const unconfigured = new OIDCClient({
      client_id: "pond", secret_var: "S", redirect_uri: "x",
      scopes: [], cookie: "c", env: {} });
    expect(unconfigured.begin_login("/")[0]).toBe(503);
  });
});

describe("http integration", () => {
  let side;
  const AUTH = { Authorization: "Bearer test-machine" };
  beforeAll(async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pond-http-"));
    fs.mkdirSync(path.join(dir, "venv", "bin"), { recursive: true });
    fs.mkdirSync(path.join(dir, "audio"), { recursive: true });
    fs.writeFileSync(path.join(dir, "venv", "bin", "yt-dlp"),
      "#!/bin/sh\necho '{\"id\":\"vid1\",\"title\":\"A - B\"," +
      "\"uploader\":\"A\"}'\n", { mode: 0o755 });
    for (const f of ["app.mjs", "oidc_auth.mjs", "id3.mjs",
                     "catalog_artists.json"]) {
      fs.copyFileSync(path.join(REPO, f), path.join(dir, f));
    }
    fs.writeFileSync(path.join(dir, ".env"), [
      "PORT=18491", `AUDIO_ROOT=${path.join(dir, "audio")}`,
      "POND_MACHINE_TOKEN=test-machine", "POND_ZERO_SOURCES=suno",
      "AUTH_CLIENT_POND_SECRET=test-secret",
      "POND_SSE_HEARTBEAT=1",
    ].join("\n") + "\n");
    const proc = Bun.spawn(["bun", "app.mjs"],
      { cwd: dir, stdout: "pipe", stderr: "pipe" });
    side = { dir, proc, base: "http://127.0.0.1:18491" };
    for (let i = 0; i < 50; i++) {
      try {
        const r = await fetch(side.base + "/api/status");
        if (r.ok) { await r.text(); break; }
      } catch {}
      await new Promise((r) => setTimeout(r, 200));
    }
  });
  afterAll(() => side.proc.kill());

  async function req(method, p, { body, headers = {} } = {}) {
    const r = await fetch(side.base + p, { method,
      headers: { ...(body !== undefined
        ? { "Content-Type": "application/json" } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: "manual" });
    const text = await r.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch { parsed = text; }
    return { status: r.status, body: parsed, headers: r.headers };
  }

  test("status/session/library + etag 304", async () => {
    const st = await req("GET", "/api/status");
    expect(st.body.version).toBe(app.VERSION);
    expect(st.body.delegates[0].delegate_id).toBe("dlg_zero");
    const lib = await req("GET", "/api/library.json");
    const etag = lib.headers.get("etag");
    expect(etag).toContain(":");
    const again = await req("GET", "/api/library.json",
      { headers: { "If-None-Match": etag } });
    expect(again.status).toBe(304);
    const snap = await req("GET", "/api/library/snapshot");
    expect(snap.body.entries).toEqual([]);
  });
  test("sse replay resync + hello", async () => {
    const snap = await req("GET", "/api/library/snapshot");
    const r = await fetch(side.base +
      `/api/library/events?epoch=${snap.body.epoch}` +
      `&since=${snap.body.version}&replay=1`);
    const text = await r.text();
    expect(text).toContain("event: hello");
    const bad = await fetch(side.base +
      "/api/library/events?epoch=nope&since=0&replay=1");
    expect(await bad.text()).toContain("event: resync");
  });
  test("enqueue batch + queue + cancel", async () => {
    const enq = await req("POST", "/api/enqueue", { headers: AUTH,
      body: { source: "youtube",
              entries: [{ id: "vid00000042", title: "T" }] } });
    expect(enq.body.queued).toBe(1);
    const q = await req("GET", "/api/queue", { headers: AUTH });
    expect(q.body[0].origin_id).toBe("vid00000042");
    expect(q.body[0].position).toBe(1);
    const cancel = await req("POST", "/api/cancel",
      { headers: AUTH, body: { id: q.body[0].job_id } });
    expect(cancel.body.status).toBe("cancelled");
  });
  test("delegate lifecycle: create/claim/upload/complete", async () => {
    const created = await req("POST", "/api/delegates",
      { headers: AUTH, body: { name: "tester",
                               sources: ["youtube"] } });
    expect(created.status).toBe(201);
    const token = created.body.token;
    const dh = { Authorization: `Bearer ${token}` };
    await req("POST", "/api/enqueue", { headers: AUTH,
      body: { source: "youtube", id: "vid00000043",
              title: "Delegate Song", artist: "Delegate Artist",
              explicit: true } });
    const claim = await req("POST", "/api/delegate/claim",
      { headers: dh, body: { max_jobs: 1 } });
    expect(claim.body.leases.length).toBe(1);
    const lease = claim.body.leases[0];
    // make a real mp3 artifact
    const mp3 = path.join(side.dir, "artifact.mp3");
    Bun.spawnSync(["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
      "-i", "sine=frequency=440:duration=1", "-codec:a",
      "libmp3lame", mp3]);
    const bytes = fs.readFileSync(mp3);
    const sha = createHash("sha256").update(bytes).digest("hex");
    const up = await fetch(side.base +
      `/api/delegate/jobs/${lease.job_id}/artifact`, {
        method: "PUT",
        headers: { ...dh, "X-Lease-Id": lease.lease_id,
                   "X-Artifact-Sha256": sha },
        body: bytes });
    expect(up.status).toBe(200);
    const complete = await req("POST",
      `/api/delegate/jobs/${lease.job_id}/complete`,
      { headers: dh, body: { lease_id: lease.lease_id, sha256: sha,
        metadata: { title: "Delegate Song",
                    artist: "Delegate Artist", duration: 1 } } });
    expect(complete.body.status).toBe("done");
    const lib = await req("GET", "/api/library.json");
    expect(lib.body.some((e) => e.id === "yt:vid00000043"))
      .toBe(true);
    // delegate token rejected elsewhere
    const rejected = await req("GET", "/api/status",
                               { headers: dh });
    expect(rejected.status).toBe(401);
  });
  test("cors preflight allowlist", async () => {
    const ok = await fetch(side.base + "/api/status", {
      method: "OPTIONS",
      headers: { Origin: "https://tunes.casuconsulto.click" } });
    expect(ok.headers.get("access-control-allow-origin"))
      .toBe("https://tunes.casuconsulto.click");
    const no = await fetch(side.base + "/api/status", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example" } });
    expect(no.headers.get("access-control-allow-origin")).toBeNull();
  });
});
