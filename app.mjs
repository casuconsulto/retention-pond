#!/usr/bin/env bun
// tunes-add: download/tag service for the tunes player.
//
// javascript (bun) port 2026-12-31 of app.py (v1.9.0 -> v2.0.0);
// semantics, routes, auth cookies, state json shapes and worker
// behavior unchanged; app.py + oidc_auth.py + venv stay on the box
// as rollback (restore tunes-add.service.pre-js-port). the one
// retained python-ecosystem piece is yt-dlp itself, invoked as a
// subprocess binary from venv/bin/yt-dlp exactly as before (its
// yt-dlp-ejs plugin lives in that venv; node solves the
// n-signature). mutagen is replaced by id3.mjs; requests/websockets
// were never imported by the master. ffmpeg/ffprobe/fpcalc/du stay
// system subprocesses.
//
// single-process service (bun http + 3 async workers, the
// delegate-zero claim path). endpoints on 127.0.0.1:8471 by
// default. human login is unified auth: oidc-lite code+PKCE
// against auth.casuconsulto.click, client `pond`, scopes
// pond:queue:read/write + pond:library:write. delegate + machine
// bearers unchanged.
//
// concurrency note: python used a state_lock around mutations and
// released it for io. here, mutation sections are synchronous
// (atomic on the event loop) and every await sits outside them,
// which is the same discipline; *_locked names are kept from the
// python source to mark those sections.
import { createHash, createDecipheriv, randomBytes,
         timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as oidc_auth from "./oidc_auth.mjs";
import { read_id3_fields, write_id3_file } from "./id3.mjs";

export const VERSION = "2.1.0";
const BASE = path.dirname(fileURLToPath(import.meta.url));
const QUEUE_FILE = path.join(BASE, "queue.json");
const LIBRARY_FILE = path.join(BASE, "library.json");
const HISTORY_FILE = path.join(BASE, "history.json");
const LEDGER_FILE = path.join(BASE, "ledger.json");
const DELEGATES_FILE = path.join(BASE, "delegates.json");
// tagging correction (1.5.0): persistent lookup cache + retag job
// records + the approved-catalog ground truth shipped in the repo.
const TAG_CACHE_FILE = path.join(BASE, "tag-cache.json");
const RETAG_JOBS_FILE = path.join(BASE, "retag-jobs.json");
const CATALOG_FILE = path.join(BASE, "catalog_artists.json");
// delegate artifact staging (1.4.0): uploads land here, outside the
// audio dir, and only move into the library at complete-time after
// sha256 + ffprobe verification. see the delegate section below.
const STAGED_DIR = path.join(BASE, "staged");
// playlist expansion queues at most this many NEW tracks per
// submission (oz, Dec 11, 2026): already-present, already-queued
// and ledger-deleted tracks are filtered out BEFORE the cap
// applies, so resubmitting the same playlist pages through it
// batch by batch instead of re-offering the same first 200
// forever.
const PLAYLIST_BATCH_CAP = 200;
// batch enqueue (1.3.0): a caller that already knows the entries
// (id/title/url per track) can submit them directly instead of a
// playlist_url, and the service queues them with NO lookup at
// enqueue time. per-track lookup still happens in the download
// workers, where the 3-worker pool + cooldown pace it.
// classification is the same _plan_enqueue as playlist expansion,
// so present/queued/deleted filter before the same 200 batch cap
// and resubmitting pages. the entries list itself is
// sanity-capped at BATCH_ENTRIES_MAX.
const BATCH_ENTRIES_MAX = 5000;
const KNOWN_SOURCES = ["youtube", "soundcloud", "suno"];
// history: done jobs leave the active queue after this long (1h)
// into history.json, newest first, capped at this many entries.
const HISTORY_AGE_SECONDS = 3600;
const HISTORY_CAP = 100;
const TMP_DIR = path.join(BASE, "tmp");
let AUDIO_ROOT = "/home/ubuntu/music-audio";
let YT_DIR = path.join(AUDIO_ROOT, "youtube");
let SC_DIR = path.join(AUDIO_ROOT, "soundcloud");
let SUNO_DIR = path.join(AUDIO_ROOT, "suno-added");
let SEED_DIRS = [path.join(AUDIO_ROOT, "suno", "v45-originals"),
                 path.join(AUDIO_ROOT, "suno", "published")];
const SUNO_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
const SUNO_CLIP_API = "https://studio-api-prod.suno.com/api/clip/%s";
const SUNO_PLAYLIST_API =
  "https://studio-api-prod.suno.com/api/playlist/%s";
const SUNO_STREAM = "https://d2lwuy8qc234o3.cloudfront.net/1/clip/%s.m4a";
const SUNO_RIGHTS = "https://studio-api-prod.suno.com/api/mango/rights";
const LRCLIB_API = "https://lrclib.net/api/get";
let AUDIO_HOST = "https://audio.casuconsulto.click";
// absolute: systemd's PATH does not include the venv. yt-dlp is a
// subprocess binary (see header); POND_YTDLP_BIN overrides the path
// for hosts with a standalone yt-dlp install (additive, 2.0.0).
const COOKIES_FILE = path.join(BASE, "cookies.txt");

// ---------------------------------------------------------------- env
const ENV = {};
{
  const env_path = path.join(BASE, ".env");
  if (fs.existsSync(env_path)) {
    for (const raw_line of fs.readFileSync(env_path, "utf8")
             .split("\n")) {
      const line = raw_line.trim();
      if (!line || line.startsWith("#") || !line.includes("=")) continue;
      const i = line.indexOf("=");
      ENV[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
  }
}
const YTDLP = ENV.POND_YTDLP_BIN || path.join(BASE, "venv", "bin",
                                              "yt-dlp");
// YouTube auth (Dec 9, 2026): cookies beat the bot-check, the local
// yt-dlp-ejs package + node runtime solve the n-signature
// challenge. local package only -- no --remote-components. applied
// to EVERY yt-dlp invocation (search, flat-extract, download,
// captions); harmless for SoundCloud (cookies are youtube.com-
// scoped).
const YTDLP_FLAGS = ["--cookies", COOKIES_FILE, "--js-runtimes", "node"];

// unified auth (slice 2): client secret from .env / environment,
// distributed by the registry env_files. AUTH_ISSUER overrides the
// IdP base (tests/stub only).
function _oidc_env() {
  return { ...process.env, ...ENV };
}
const ACOUSTID_KEY = ENV.ACOUSTID_KEY || "";
// machine bearer for casu-mcp (Dec 11, 2026): lets the shared MCP
// server call authed routes without a human session. empty =
// disabled, cookie auth unchanged.
const POND_MACHINE_TOKEN = ENV.POND_MACHINE_TOKEN || "";
// yt-dlp proxy lever (1.5.5): POND_YTDLP_PROXY routes ONLY master
// youtube downloads through that proxy. unset = direct.
const YTDLP_PROXY = (ENV.POND_YTDLP_PROXY || "").trim();

function _ytdlp_proxy_flags(source) {
  // [--proxy, url] for youtube downloads when POND_YTDLP_PROXY is
  // set, else []. youtube-only by design (see above).
  if (source === "youtube" && YTDLP_PROXY) {
    return ["--proxy", YTDLP_PROXY];
  }
  return [];
}

// ---------------------------------------------------------------- config
// retention-pond 1.0.0: env vars with the old hardcoded values as
// defaults, so an instance with no .env change behaves identically.
AUDIO_ROOT = ENV.AUDIO_ROOT || AUDIO_ROOT;
YT_DIR = path.join(AUDIO_ROOT, "youtube");
SC_DIR = path.join(AUDIO_ROOT, "soundcloud");
SUNO_DIR = path.join(AUDIO_ROOT, "suno-added");
AUDIO_HOST = ENV.AUDIO_HOST || AUDIO_HOST;
const PORT = parseInt(ENV.PORT || "8471", 10);
// delegate-zero source restriction (1.4.0): comma-separated sources
// the master's own workers may claim. unset = all. the operator
// lever for taking a walled master egress out of rotation for a
// source without waiting for its breaker to trip.
const ZERO_SOURCES = (ENV.POND_ZERO_SOURCES || "").split(",")
  .map((x) => x.trim()).filter((x) => KNOWN_SOURCES.includes(x));
if (!ZERO_SOURCES.length) ZERO_SOURCES.push(...KNOWN_SOURCES);
// one-shot youtube probe (1.5.3): POND_ZERO_YOUTUBE_PROBE=1 grants
// delegate-zero exactly ONE youtube claim at startup even when
// youtube is not in POND_ZERO_SOURCES. consumed atomically in
// claim_jobs only when a youtube job is actually claimed. state is
// exposed additively in /api/status as youtube_probe:
// available|consumed|off.
const _zero_youtube_probe = {
  granted: ["1", "true", "yes"].includes(
    (ENV.POND_ZERO_YOUTUBE_PROBE || "").trim()) &&
    !ZERO_SOURCES.includes("youtube"),
  consumed: false,
};

function _youtube_probe_state() {
  if (!_zero_youtube_probe.granted) return "off";
  return _zero_youtube_probe.consumed ? "consumed" : "available";
}
if ((ENV.SEED_DIRS || "").trim()) {
  SEED_DIRS = ENV.SEED_DIRS.split(",").map((d) => d.trim())
    .filter(Boolean);
}

const COOKIE_NAME = "__Host-pond_session"; // unified-auth session
const OLD_COOKIE_NAME = "tunes-add-session"; // pre-cutover, never accepted
const MB_UA = `retention-pond/${VERSION} ` +
  "(https://tunes.casuconsulto.click; oz)";

// ------------------------------------------------------------- py-compat
// small python-semantics helpers where js defaults would drift:
// json.dumps formatting, repr/str in error strings, url parsing,
// quote/parse_qs, difflib ratio.
function py_json_string(s) {
  // json.dumps ensure_ascii: \uXXXX for non-ascii, surrogate pairs
  // for astral planes (JSON.stringify already emits those pairs).
  return JSON.stringify(String(s)).replace(/[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}
function py_json_number(n) {
  if (Number.isNaN(n)) return "NaN";
  if (n === Infinity) return "Infinity";
  if (n === -Infinity) return "-Infinity";
  return String(n);
}
function py_json_dumps(obj, indent = null, sort_keys = false) {
  // json.dumps(obj) / json.dump(obj, indent=2) /
  // json.dumps(obj, sort_keys=True, separators=(",", ":"))
  const compact = indent === null && sort_keys;
  const sep_item = compact ? "," : ",";
  const sep_kv = compact ? ":" : ": ";
  function enc(v, level) {
    if (v === null || v === undefined) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") return py_json_number(v);
    if (typeof v === "string") return py_json_string(v);
    if (Array.isArray(v)) {
      if (!v.length) return "[]";
      const items = v.map((x) => enc(x, level + 1));
      if (indent === null) {
        return "[" + items.join(compact ? "," : ", ") + "]";
      }
      const pad = " ".repeat(indent * (level + 1));
      const pad_end = " ".repeat(indent * level);
      return "[\n" + items.map((x) => pad + x).join(",\n") +
             "\n" + pad_end + "]";
    }
    let keys = Object.keys(v);
    if (sort_keys) keys = keys.sort();
    if (!keys.length) return "{}";
    const items = keys.map((k) =>
      py_json_string(k) + sep_kv + enc(v[k], level + 1));
    if (indent === null) {
      return "{" + items.join(compact ? "," : ", ") + "}";
    }
    const pad = " ".repeat(indent * (level + 1));
    const pad_end = " ".repeat(indent * level);
    return "{\n" + items.map((x) => pad + x).join(",\n") +
           "\n" + pad_end + "}";
  }
  return enc(obj, 0);
}
function py_repr(v) {
  if (typeof v === "string") {
    const q = v.includes("'") && !v.includes('"') ? '"' : "'";
    let out = q;
    for (const c of v) {
      if (c === q || c === "\\") out += "\\" + c;
      else if (c === "\n") out += "\\n";
      else if (c === "\r") out += "\\r";
      else if (c === "\t") out += "\\t";
      else if (c < " " || c === "\x7f") {
        out += "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0");
      } else out += c;
    }
    return out + q;
  }
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  return String(v);
}
function py_str(v) {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  return String(v);
}
function py_int(v) {
  // int(v): throws on garbage; bool is an int; float truncates;
  // string must be a plain integer literal (spaces ok).
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("int() non-finite");
    return Math.trunc(v);
  }
  if (typeof v === "string" && /^[+-]?\d+$/.test(v.trim())) {
    return parseInt(v.trim(), 10);
  }
  throw new Error(`int() invalid: ${py_repr(v)}`);
}
function is_int(v) {
  return typeof v === "number" && Number.isInteger(v) &&
         typeof v !== "boolean";
}
function truthy(v) {
  // python truthiness for json-shaped values
  if (v === null || v === undefined || v === false || v === 0 ||
      v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v).length > 0;
  return true;
}
function cmp_str(a, b) {
  a = String(a ?? ""); b = String(b ?? "");
  return a < b ? -1 : a > b ? 1 : 0;
}
function sha256_hex(s) {
  return createHash("sha256").update(s).digest("hex");
}
function compare_digest(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}
function token_hex(n) { return randomBytes(n).toString("hex"); }
function token_urlsafe(n) {
  return randomBytes(n).toString("base64url");
}
const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));

// urllib.parse.urlparse, lax like python's: never throws on most
// garbage; port access throws on invalid port (python raises
// ValueError there too).
function urlparse(url) {
  const s = String(url ?? "");
  const out = { scheme: "", netloc: "", path: "", query: "",
                fragment: "", hostname: null, username: null,
                password: null };
  let rest = s;
  const hash_i = rest.indexOf("#");
  if (hash_i >= 0) {
    out.fragment = rest.slice(hash_i + 1);
    rest = rest.slice(0, hash_i);
  }
  const scheme_m = rest.match(/^([A-Za-z][A-Za-z0-9+.-]*):/);
  if (scheme_m) {
    out.scheme = scheme_m[1].toLowerCase();
    rest = rest.slice(scheme_m[0].length);
  }
  if (rest.startsWith("//")) {
    rest = rest.slice(2);
    const end = rest.search(/[/?]/);
    if (end < 0) { out.netloc = rest; rest = ""; }
    else { out.netloc = rest.slice(0, end); rest = rest.slice(end); }
  }
  const q_i = rest.indexOf("?");
  if (q_i >= 0) {
    out.query = rest.slice(q_i + 1);
    out.path = rest.slice(0, q_i);
  } else out.path = rest;
  if (out.netloc) {
    let hostport = out.netloc;
    const at = hostport.lastIndexOf("@");
    if (at >= 0) {
      const userinfo = hostport.slice(0, at);
      hostport = hostport.slice(at + 1);
      const ci = userinfo.indexOf(":");
      if (ci >= 0) {
        out.username = userinfo.slice(0, ci);
        out.password = userinfo.slice(ci + 1);
      } else out.username = userinfo;
    }
    if (hostport.startsWith("[")) {
      const close = hostport.indexOf("]");
      out.hostname = hostport.slice(1, close).toLowerCase();
      out._port_str = hostport.slice(close + 1).replace(/^:/, "");
    } else {
      const ci = hostport.lastIndexOf(":");
      if (ci >= 0) {
        out.hostname = hostport.slice(0, ci).toLowerCase();
        out._port_str = hostport.slice(ci + 1);
      } else {
        out.hostname = hostport.toLowerCase();
        out._port_str = "";
      }
    }
    if (!out.hostname) out.hostname = null;
  }
  Object.defineProperty(out, "port", {
    get() {
      if (!this._port_str) return null;
      if (!/^\d+$/.test(this._port_str)) {
        throw new Error("port could not be cast");
      }
      const p = parseInt(this._port_str, 10);
      if (p > 65535) throw new Error("port out of range");
      return p;
    },
  });
  return out;
}
function parse_qs(query) {
  // urllib.parse.parse_qs: blank values dropped by default
  const out = {};
  for (const pair of String(query || "").split("&")) {
    if (!pair) continue;
    const i = pair.indexOf("=");
    const k = unquote_plus(i < 0 ? pair : pair.slice(0, i));
    const v = i < 0 ? "" : unquote_plus(pair.slice(i + 1));
    if (v === "") continue;
    (out[k] ||= []).push(v);
  }
  return out;
}
function unquote(s) {
  return String(s).replace(/%([0-9A-Fa-f]{2})/g, (_, h) =>
    String.fromCharCode(parseInt(h, 16)))
    .replace(/[\xc0-\xff][\x80-\xbf]+/g, (seq) => {
      try {
        return Buffer.from([...seq].map((c) => c.charCodeAt(0)))
          .toString("utf8");
      } catch { return seq; }
    });
}
function unquote_plus(s) {
  return unquote(String(s).replace(/\+/g, " "));
}
function py_quote(s, safe = "/") {
  // urllib.parse.quote: unreserved + safe pass, rest %XX utf-8
  let out = "";
  for (const byte of Buffer.from(String(s), "utf8")) {
    const c = String.fromCharCode(byte);
    if (/[A-Za-z0-9_.\-~]/.test(c) || safe.includes(c)) out += c;
    else out += "%" + byte.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}
function quote_plus(s) {
  return py_quote(String(s), "").replace(/%20/g, "+");
}
function urlencode(fields) {
  return Object.entries(fields)
    .map(([k, v]) => `${quote_plus(k)}=${quote_plus(v)}`).join("&");
}
function re_escape(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
// difflib.SequenceMatcher(None, a, b).ratio() — matching-blocks
// algorithm without the autojunk heuristic (titles are short;
// autojunk only engages past 200 chars).
function sequence_ratio(a, b) {
  const total = a.length + b.length;
  if (!total) return 1;
  const b2j = new Map();
  for (let i = 0; i < b.length; i++) {
    if (!b2j.has(b[i])) b2j.set(b[i], []);
    b2j.get(b[i]).push(i);
  }
  function longest_match(alo, ahi, blo, bhi) {
    let best = [alo, blo, 0];
    let j2len = new Map();
    for (let i = alo; i < ahi; i++) {
      const newj2len = new Map();
      for (const j of b2j.get(a[i]) || []) {
        if (j < blo) continue;
        if (j >= bhi) break;
        const k = (j2len.get(j - 1) || 0) + 1;
        newj2len.set(j, k);
        if (k > best[2]) best = [i - k + 1, j - k + 1, k];
      }
      j2len = newj2len;
    }
    return best;
  }
  let matches = 0;
  const queue = [[0, a.length, 0, b.length]];
  while (queue.length) {
    const [alo, ahi, blo, bhi] = queue.pop();
    const [i, j, k] = longest_match(alo, ahi, blo, bhi);
    if (k) {
      matches += k;
      if (alo < i && blo < j) queue.push([alo, i, blo, j]);
      if (i + k < ahi && j + k < bhi) {
        queue.push([i + k, ahi, j + k, bhi]);
      }
    }
  }
  return (2 * matches) / total;
}

// ---------------------------------------------------------------- state
let queue = [];      // list of job dicts
let library = [];    // list of completed entries
let history = [];    // done jobs moved out of the queue, newest first
let ledger = [];     // download ledger: one entry per track ever
                     // downloaded, present or tombstoned
let delegates = [];  // delegate records (1.4.0): token hashes, wall
                     // state per source, last-seen. delegate-zero
                     // (the master's own workers) is one of them.
// library pubsub (1.8.0, oz dec 20 2026: no polling library.json).
// caps shape: client syncs a snapshot once, caches it, then applies
// versioned deltas published over sse. epoch identifies this boot;
// version increments once per published change batch.
const LIBRARY_EPOCH = token_hex(8);
const LIBRARY_SNAPSHOT_TTL = 86400;
const LIBRARY_EVENT_WINDOW = 512;
const LIBRARY_SSE_HEARTBEAT =
  parseFloat(ENV.POND_SSE_HEARTBEAT || "25");
let _lib_version = 0;
let _lib_events = [];    // [{version, changes:[{op,id,entry?}]}]
let _lib_published = {}; // id -> canonical json of last published entry
const _lib_waiters = new Set(); // sse wake callbacks
let _du_cache = { ts: 0, bytes: 0 };

function load_json(p, fallback) {
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch { return fallback; }
}

function save_json(p, data) {
  // state files are 0600 (1.4.1): delegates.json holds token
  // hashes, queue/library/history/ledger hold the operator's
  // collection. fchmod because a leftover .tmp from an older
  // version may already exist with looser mode. the atomic replace
  // then carries 0600 to the target.
  const tmp = p + ".tmp";
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, py_json_dumps(data, 2));
  } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, p);
}

function load_state() {
  queue = load_json(QUEUE_FILE, []);
  library = load_json(LIBRARY_FILE, []);
  history = load_json(HISTORY_FILE, []);
  ledger = load_json(LEDGER_FILE, []);
  delegates = load_json(DELEGATES_FILE, []);
  _lib_baseline_locked();
  // one-time migration, then a no-op: fill in ledger entries for
  // tracks downloaded before the ledger existed. only ever ADDS
  // missing entries (see _backfill_ledger_locked).
  const backfilled = _backfill_ledger_locked();
  _zero_delegate_locked();
  // jobs left downloading/tagging by a previous process are not
  // running anymore (their worker died with it; external
  // delegates' leases may still be live, so only unleased or
  // expired-lease jobs reset).
  const reset = _expire_leases_locked(Date.now() / 1000, true);
  _sweep_staged_locked();
  if (backfilled) save_ledger();
  if (reset) save_queue();
  save_delegates();
  _load_retag_jobs();
}

function save_queue() { save_json(QUEUE_FILE, queue); }

function save_library() {
  save_json(LIBRARY_FILE, library);
  _publish_library_diff_locked();
}

function _lib_canonical(entry) {
  return py_json_dumps(entry, null, true);
}

function _lib_baseline_locked() {
  // snapshot the loaded library as already-published (version 0):
  // boot state is what a fresh snapshot sync returns, not a delta.
  _lib_version = 0;
  _lib_events = [];
  _lib_published = {};
  for (const e of library) {
    if (e && typeof e === "object" && e.id) {
      _lib_published[e.id] = _lib_canonical(e);
    }
  }
}

function _publish_library_diff_locked() {
  // diff library against last published state; publish one
  // versioned delta batch if anything changed. centralized here so
  // every mutation site publishes without each remembering to.
  const current = {};
  const changes = [];
  for (const e of library) {
    if (!e || typeof e !== "object" || !e.id) continue;
    const canon = _lib_canonical(e);
    current[e.id] = canon;
    if (_lib_published[e.id] !== canon) {
      changes.push({ op: "upsert", id: e.id, entry: JSON.parse(canon) });
    }
  }
  for (const lib_id of Object.keys(_lib_published)) {
    if (!(lib_id in current)) changes.push({ op: "delete", id: lib_id });
  }
  _lib_published = current;
  if (!changes.length) return null;
  _lib_version += 1;
  const event = { epoch: LIBRARY_EPOCH, version: _lib_version, changes };
  _lib_events.push(event);
  _lib_events = _lib_events.slice(-LIBRARY_EVENT_WINDOW);
  for (const wake of [..._lib_waiters]) wake();
  return event;
}

function library_snapshot() {
  // {epoch, version, ttl_seconds, entries} -- the sync-once
  // payload. entries sorted like /api/library.json.
  const entries = library
    .filter((e) => e && typeof e === "object" && e.id)
    .map((e) => JSON.parse(_lib_canonical(e)))
    .sort((a, b) => cmp_str(a.added_at || "", b.added_at || ""));
  return { epoch: LIBRARY_EPOCH, version: _lib_version,
           ttl_seconds: LIBRARY_SNAPSHOT_TTL, entries };
}

function library_events_since(epoch, since) {
  // [events, resync_reason]. resync when epoch mismatched or the
  // client's version fell out of the retained window (gap).
  if (epoch !== LIBRARY_EPOCH) return [[], "epoch"];
  if (since > _lib_version) return [[], "ahead"];
  if (_lib_events.length && since < _lib_events[0].version - 1) {
    return [[], "gap"];
  }
  return [_lib_events.filter((e) => e.version > since), null];
}

function save_history() { save_json(HISTORY_FILE, history); }
function save_ledger() { save_json(LEDGER_FILE, ledger); }
function save_delegates() { save_json(DELEGATES_FILE, delegates); }

// ---------------------------------------------------------------- ledger
// the download ledger (1.2.0, oz Dec 11, 2026): a persistent record
// of every track this service has ever successfully downloaded.
// one entry per track, keyed by (source, origin_id):
//   {"id": "yt:<origin-id>", "source": ..., "origin_id": ...,
//    "title", "artist", "origin_url", "downloaded_at",
//    "deleted_at", "state": "present"|"deleted", "inferred": bool}
// deleting a track leaves a tombstone: bulk/playlist submissions
// skip tombstoned tracks, only an explicit single-track submission
// brings one back, and the tombstone flips back to present only
// when that redownload COMPLETES. failed downloads are never
// ledgered as handled.
const LIBRARY_ID_PREFIX = { youtube: "yt", soundcloud: "sc",
                            suno: "suno" };
const PREFIX_SOURCE = Object.fromEntries(
  Object.entries(LIBRARY_ID_PREFIX).map(([k, v]) => [v, k]));

function _library_id(source, origin_id) {
  return `${LIBRARY_ID_PREFIX[source] || source}:${origin_id}`;
}

function _split_library_id(lib_id) {
  // [source, origin_id]; source null when prefix is not known.
  const s = lib_id || "";
  const i = s.indexOf(":");
  const prefix = i < 0 ? s : s.slice(0, i);
  const origin_id = i < 0 ? "" : s.slice(i + 1);
  return [PREFIX_SOURCE[prefix] || null, origin_id];
}

function _ledger_find_locked(source, origin_id) {
  for (const e of ledger) {
    if (e.source === source && e.origin_id === origin_id) return e;
  }
  return null;
}

function _ledger_upsert_locked(source, origin_id, fields = {}) {
  // create or update; fields left null do not overwrite an
  // existing value, so a sparse record cannot blank a fuller one.
  let entry = _ledger_find_locked(source, origin_id);
  if (entry === null) {
    entry = { id: _library_id(source, origin_id), source, origin_id,
              title: "", artist: "", origin_url: "",
              downloaded_at: null, deleted_at: null,
              state: "present", inferred: false };
    ledger.push(entry);
  }
  for (const [k, v] of Object.entries(fields)) {
    if (v !== null && v !== undefined) entry[k] = v;
  }
  return entry;
}

function _ledger_record_present_locked(lib_entry) {
  // mark present after a successful download. the ONLY place a
  // tombstone flips back: download completion, never enqueue.
  const source = lib_entry.source;
  const [, origin_id] = _split_library_id(lib_entry.id);
  if (!source || !origin_id) return null;
  const entry = _ledger_upsert_locked(source, origin_id, {
    title: lib_entry.title || null,
    artist: lib_entry.artist || null,
    origin_url: lib_entry.origin_url || null,
    downloaded_at: lib_entry.added_at || now_iso(),
    state: "present", inferred: false });
  // cleared explicitly: a null field in upsert means "leave alone",
  // the opposite of what flipping a tombstone back needs.
  entry.deleted_at = null;
  return entry;
}

function record_download(lib_entry) {
  _ledger_record_present_locked(lib_entry);
  save_ledger();
}

function _backfill_ledger_locked() {
  // fill in ledger entries for tracks downloaded before the ledger
  // existed. returns true when anything was added. inference: a
  // track in library.json is present; a DONE job whose track is
  // NOT in the library was downloaded and deleted (inferred=true,
  // deleted_at = backfill moment); failed jobs prove nothing.
  // only ADDS missing entries, never modifies: idempotent, and a
  // tombstone cannot resurrect on restart.
  const known = new Set(ledger.map((e) => `${e.source}\0${e.origin_id}`));
  let changed = false;
  const library_keys = new Set();
  for (const e of library) {
    const [prefix_source, origin_id] = _split_library_id(e.id);
    const source = e.source || prefix_source;
    if (!source || !origin_id) continue;
    const key = `${source}\0${origin_id}`;
    library_keys.add(key);
    if (known.has(key)) continue;
    _ledger_upsert_locked(source, origin_id, {
      title: e.title || null, artist: e.artist || null,
      origin_url: e.origin_url || null,
      downloaded_at: e.added_at ?? null,
      state: "present", inferred: true });
    known.add(key);
    changed = true;
  }
  // done jobs still in the queue are newer evidence than history
  // rows, so they are read first; history is newest-first.
  const done_rows = [
    ...queue.filter((j) => j.status === "done"),
    ...history.filter((j) => j.status === "done")];
  for (const j of done_rows) {
    const key = `${j.source}\0${j.origin_id}`;
    if (!j.source || !j.origin_id) continue;
    if (known.has(key) || library_keys.has(key)) continue;
    _ledger_upsert_locked(j.source, j.origin_id, {
      title: j.title || null, origin_url: j.origin_url || null,
      downloaded_at: j.finished_at || j.added_at || null,
      deleted_at: now_iso(), state: "deleted", inferred: true });
    known.add(key);
    changed = true;
  }
  return changed;
}

function _parse_iso(s) {
  // datetime.fromisoformat-ish -> epoch seconds or null
  if (s === null || s === undefined) return null;
  const t = Date.parse(String(s).replace("Z", "+00:00"));
  return Number.isNaN(t) ? null : t / 1000;
}

function _history_prepend_locked(jobs) {
  // prepend job records to history, newest first, capped.
  const ordered = [...jobs].sort((a, b) => {
    const ka = _parse_iso(a.finished_at) ?? _parse_iso(a.added_at) ?? 0;
    const kb = _parse_iso(b.finished_at) ?? _parse_iso(b.added_at) ?? 0;
    return kb - ka;
  });
  history = [...ordered, ...history].slice(0, HISTORY_CAP);
}

function sweep_done_to_history() {
  // move done jobs older than HISTORY_AGE_SECONDS into history.
  // called on GET /api/queue read. only status done moves. a done
  // job with no finished_at gets stamped now and stays. returns
  // the number moved.
  const now = Date.now() / 1000;
  const movers = [];
  let changed = false;
  const keep = [];
  for (const j of queue) {
    if (j.status !== "done") { keep.push(j); continue; }
    const fin = _parse_iso(j.finished_at);
    if (fin === null) {
      j.finished_at = now_iso();
      changed = true;
      keep.push(j);
      continue;
    }
    if (now - fin > HISTORY_AGE_SECONDS) movers.push(j);
    else keep.push(j);
  }
  if (movers.length || changed) {
    queue = keep;
    _history_prepend_locked(movers);
  }
  if (movers.length || changed) {
    save_queue();
    save_history();
  }
  return movers.length;
}

function clear_done_to_history() {
  // move ALL done jobs to history immediately. returns moved count.
  const movers = queue.filter((j) => j.status === "done");
  if (movers.length) {
    queue = queue.filter((j) => j.status !== "done");
    for (const j of movers) {
      if (_parse_iso(j.finished_at) === null) {
        j.finished_at = now_iso();
      }
    }
    _history_prepend_locked(movers);
    save_queue();
    save_history();
  }
  return movers.length;
}

function now_iso() {
  // datetime.now(timezone.utc).isoformat() with Z: microseconds
  const d = new Date();
  const base = d.toISOString().slice(0, 19);
  const micros = String(d.getMilliseconds() * 1000).padStart(6, "0");
  return `${base}.${micros}Z`;
}
function _iso_from_epoch(ts) {
  const d = new Date(ts * 1000);
  if (d.getMilliseconds() === 0 && Number.isInteger(ts)) {
    return d.toISOString().slice(0, 19) + "Z";
  }
  const base = d.toISOString().slice(0, 19);
  const micros = String(Math.round((ts % 1) * 1e6)).padStart(6, "0");
  return `${base}.${micros}Z`;
}

// ------------------------------------------------- :music.pond api (1.6.0)
// requester attribution, distinct dedupe statuses, search-result
// annotation, authed status detail. everything additive.
const ORIGIN_MAX = 128;
const ACTIVE_STATUSES = ["queued", "downloading", "tagging"];

function _clean_origin(value) {
  // [origin_or_null, error_or_null]. absent/empty is fine.
  if (value === null || value === undefined) return [null, null];
  if (typeof value !== "string") return [null, "origin must be a string"];
  const origin = value.trim();
  if (!origin) return [null, null];
  if (origin.length > ORIGIN_MAX || /[\x00-\x1f\x7f]/.test(origin)) {
    return [null, "origin too long or contains control chars"];
  }
  return [origin, null];
}

function _clean_playlist(value) {
  // validate an enqueue source-playlist tag (1.9.0): {name, url?,
  // id?}. [playlist_or_null, error_or_null]. present-but-invalid is
  // an error, never silently dropped.
  if (value === null || value === undefined) return [null, null];
  if (typeof value !== "object" || Array.isArray(value)) {
    return [null, "playlist must be an object {name, url?, id?}"];
  }
  let name = value.name;
  if (typeof name !== "string" || !name.trim()) {
    return [null, "playlist.name must be a non-empty string"];
  }
  name = name.trim();
  if (name.length > 200) {
    return [null, "playlist.name too long (max 200)"];
  }
  const out = { name, url: "", id: "" };
  for (const field of ["url", "id"]) {
    let v = value[field];
    if (v === null || v === undefined) continue;
    if (typeof v !== "string") {
      return [null, `playlist.${field} must be a string`];
    }
    v = v.trim();
    if (v.length > 500) {
      return [null, `playlist.${field} too long (max 500)`];
    }
    out[field] = v;
  }
  return [out, null];
}

function _playlist_key(source, playlist) {
  // stable identity: explicit/derived id, then a youtube list=
  // param from the url, then a name hash.
  let pid = (playlist.id || "").trim();
  if (!pid && playlist.url) {
    try {
      const qs = parse_qs(urlparse(playlist.url).query);
      pid = ((qs.list || [""])[0] || "").trim();
    } catch { pid = ""; }
  }
  if (pid) return `${source}:${pid}`;
  const digest = sha256_hex(playlist.name).slice(0, 16);
  return `${source}:name:${digest}`;
}

function _source_playlist_stamp(source, playlist, position, total) {
  return { key: _playlist_key(source, playlist),
           name: playlist.name, url: playlist.url || "",
           position, total };
}

function _queue_position_locked(job_id) {
  // 1-based position among queued jobs in claim order, or null.
  let pos = 0;
  for (const j of queue) {
    if (j.status === "queued" && !j.cancelled) {
      pos += 1;
      if (j.job_id === job_id) return pos;
    }
  }
  return null;
}

function _track_state_locked(source, origin_id) {
  // where one track stands: in_library | queued | tombstoned |
  // null, with evidence. precedence: library > active job >
  // tombstone > stale ledger-present.
  origin_id = origin_id !== null && origin_id !== undefined
    ? String(origin_id) : null;
  if (!source || !origin_id) return { state: null };
  for (const e of library) {
    const [prefix_source, e_origin] = _split_library_id(e.id);
    if ((e.source || prefix_source) === source &&
        String(e_origin) === origin_id) {
      return { state: "in_library", library_entry: e };
    }
  }
  if (source === "suno" && seed_clip_ids().has(origin_id)) {
    return { state: "in_library", library_entry: null };
  }
  for (const j of queue) {
    if (j.source === source && String(j.origin_id) === origin_id &&
        ACTIVE_STATUSES.includes(j.status)) {
      return { state: "queued", job: j,
               position: _queue_position_locked(j.job_id) };
    }
  }
  const entry = _ledger_find_locked(source, origin_id);
  if (entry !== null && entry.state === "deleted") {
    return { state: "tombstoned", ledger_entry: entry };
  }
  return { state: null };
}

function _annotate_results(out, source) {
  // stamp search/channel results with state/position/library_id.
  for (const item of out) {
    const track = _track_state_locked(source, item.id);
    item.state = track.state;
    item.position = track.position ?? null;
    item.library_id =
      (track.state === "in_library" || track.state === "tombstoned") &&
      item.id ? _library_id(source, item.id) : null;
  }
}

function _job_view(job, position = null) {
  // legacy job dict plus additive aliases (id, created_at, artist,
  // origin/requester, position). legacy keys untouched.
  const view = { ...job };
  view.id = job.job_id ?? null;
  view.created_at = job.added_at ?? null;
  view.artist = job.artist || job.supplied_artist || "";
  view.title = job.title || "";
  view.error = job.error ?? null;
  const origin = job.origin || job.requester || null;
  view.origin = origin;
  view.requester = origin;
  view.position = position;
  return view;
}

function _job_views_locked(jobs) {
  return jobs.map((j) => _job_view(j,
    j.status === "queued" ? _queue_position_locked(j.job_id) : null));
}

const _YT_ID_RE = /^[A-Za-z0-9_-]{3,64}$/;
const _SUNO_ID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// suno share links: suno.com/s/<code> redirects to canonical
// /song/<uuid> (or playlist/album). the code carries no clip id,
// so enqueue resolves it server-side before classification.
const _SUNO_HOSTS = ["suno.com", "www.suno.com"];
const _SUNO_SHARE_RE = /^\/s\/([A-Za-z0-9]{6,32})\/?$/;
const _SUNO_CANONICAL_RE =
  /^\/(song|playlist|album)\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/?$/i;

function _suno_share_code(url) {
  // strict host/scheme/userinfo/port: the resolved url is fetched
  // server-side, anything looser is an ssrf invitation.
  if (typeof url !== "string") return null;
  let p, port;
  try {
    p = urlparse(url.trim());
    port = p.port;
  } catch { return null; }
  if (!["http", "https"].includes(p.scheme) ||
      !_SUNO_HOSTS.includes((p.hostname || "").toLowerCase()) ||
      p.username || p.password || port) return null;
  const m = (p.path || "").match(_SUNO_SHARE_RE);
  return m ? m[1] : null;
}

async function _resolve_suno_share_url(url) {
  // [canonical_url, error, status]. non-share urls return
  // [url, null, null] untouched. redirects followed only while
  // they stay on suno hosts (max 5 hops).
  const code = _suno_share_code(url);
  if (!code) return [url, null, null];
  let current = "https://suno.com/s/" + code;
  let final = null;
  try {
    for (let hop = 0; hop <= 5; hop++) {
      const r = await fetch(current, {
        headers: { "User-Agent": SUNO_UA },
        redirect: "manual",
        signal: AbortSignal.timeout(15000),
      });
      await r.arrayBuffer().catch(() => {});
      if ([301, 302, 303, 307, 308].includes(r.status)) {
        const loc = r.headers.get("location");
        if (!loc) return [null, "suno share link lookup failed", 502];
        const next = new URL(loc, current).toString();
        const p = urlparse(next);
        if (!["http", "https"].includes(p.scheme) ||
            !_SUNO_HOSTS.includes((p.hostname || "").toLowerCase())) {
          return [null, "suno share link lookup failed", 502];
        }
        current = next;
        continue;
      }
      if (r.status >= 400) {
        if ([400, 404, 410].includes(r.status)) {
          return [null, "suno share link not found", 400];
        }
        return [null, "suno share link lookup failed", 502];
      }
      final = current;
      break;
    }
    if (final === null) {
      return [null, "suno share link lookup failed", 502];
    }
  } catch {
    return [null, "suno share link lookup failed", 502];
  }
  const p = urlparse(final || "");
  const m = (p.path || "").match(_SUNO_CANONICAL_RE);
  if (!_SUNO_HOSTS.includes((p.hostname || "").toLowerCase()) || !m) {
    return [null, "suno share link did not resolve to a song, " +
                  "playlist or album", 400];
  }
  return [`https://suno.com/${m[1].toLowerCase()}/${m[2].toLowerCase()}`,
          null, null];
}

function _parse_track_url(url) {
  // classify a single-track url: [source, origin_id|null,
  // canonical_url, error]. origin_id null for soundcloud (numeric
  // id not in url; caller resolves via yt-dlp). playlist/set urls
  // are an error here, not a silent expansion.
  if (typeof url !== "string" || !url.trim()) {
    return [null, null, null, "missing url"];
  }
  url = url.trim();
  let p;
  try { p = urlparse(url); } catch { return [null, null, null, "not a url"]; }
  const host = (p.netloc || "").toLowerCase().split("@").pop()
    .split(":")[0];
  const path_ = p.path || "";
  if (["youtube.com", "www.youtube.com", "m.youtube.com",
       "music.youtube.com", "youtu.be", "www.youtu.be"]
      .includes(host)) {
    const qs = parse_qs(p.query);
    let vid = (qs.v || [null])[0];
    if (!vid) {
      const m = path_.match(/^\/(?:shorts|live|embed|v)\/([^/]+)/);
      if (m) vid = m[1];
      else if (host.endsWith("youtu.be")) {
        vid = path_.replace(/^\/+|\/+$/g, "").split("/")[0] || null;
      }
    }
    if (vid && _YT_ID_RE.test(vid)) {
      return ["youtube", vid,
              "https://www.youtube.com/watch?v=" + vid, null];
    }
    return [null, null, null,
            "not a youtube track url (playlist urls go through " +
            "playlist_url)"];
  }
  if (["suno.com", "www.suno.com"].includes(host)) {
    const m = path_.match(/\/song\/([0-9a-f-]{36})/i);
    if (m && _SUNO_ID_RE.test(m[1])) {
      return ["suno", m[1], "https://suno.com/song/" + m[1], null];
    }
    return [null, null, null,
            "not a suno song url (playlist/album urls go " +
            "through playlist_url)"];
  }
  if (["soundcloud.com", "www.soundcloud.com", "m.soundcloud.com"]
      .includes(host)) {
    const parts = path_.split("/").filter(Boolean);
    if (parts.length === 2 && parts[1] !== "sets") {
      return ["soundcloud", null,
              `https://soundcloud.com/${parts[0]}/${parts[1]}`, null];
    }
    return [null, null, null,
            "not a soundcloud track url (sets go through " +
            "playlist_url)"];
  }
  return [null, null, null,
          "unsupported url: youtube, soundcloud and suno track " +
          "urls only"];
}

// ------------------------------------------------- :yt channel (1.7.0)
const _YT_HANDLE_RE = /^@[A-Za-z0-9._-]{3,30}$/;
const _YT_CHANNEL_ID_RE = /^UC[A-Za-z0-9_-]{22}$/;
const _YT_SLUG_RE = /^[\w.-]{1,100}$/;
const _YT_HOSTS = ["youtube.com", "www.youtube.com", "m.youtube.com",
                   "music.youtube.com"];
const _YT_CHANNEL_SEARCH = "https://www.youtube.com/results" +
  "?search_query=%s&sp=EgIQAg%3D%3D";

function _resolve_yt_channel_input(raw) {
  // [kind, videos_url, hints, error]: 'direct' with normalized
  // /videos url, or 'search' with hints.name. validated strictly
  // BEFORE yt-dlp runs -- youtube.com hosts only (ssrf with
  // credentials otherwise).
  if (typeof raw !== "string" || !raw.trim()) {
    return [null, null, {}, "missing channel"];
  }
  raw = raw.trim();
  if (raw.length > 200 || /[\x00-\x1f\x7f]/.test(raw)) {
    return [null, null, {}, "invalid channel"];
  }
  if (_YT_HANDLE_RE.test(raw)) {
    const base = "https://www.youtube.com/" + raw;
    return ["direct", base + "/videos", { handle: raw, url: base }, null];
  }
  if (raw.startsWith("@")) {
    return [null, null, {}, `invalid youtube handle ${py_repr(raw)}`];
  }
  if (_YT_CHANNEL_ID_RE.test(raw)) {
    const base = "https://www.youtube.com/channel/" + raw;
    return ["direct", base + "/videos", { id: raw, url: base }, null];
  }
  const urlish = raw.includes("://") || raw.startsWith("//") ||
    /^[A-Za-z][A-Za-z0-9+.-]*:/.test(raw) ||
    /^[\w-]+(\.[\w-]+)+(\/|$)/.test(raw);
  if (!urlish) {
    if (/^UC[\w-]{18,}$/.test(raw)) {
      return [null, null, {},
              `invalid youtube channel id ${py_repr(raw)}`];
    }
    return ["search", null, { name: raw }, null];
  }
  const url = raw.includes("://") ? raw
    : "https://" + raw.replace(/^\/+/, "");
  let p, port;
  try {
    p = urlparse(url);
    port = p.port;
  } catch { return [null, null, {}, "not a youtube channel url"]; }
  const host = (p.hostname || "").toLowerCase();
  if (!["http", "https"].includes(p.scheme) ||
      !_YT_HOSTS.includes(host) || p.username || p.password || port) {
    return [null, null, {},
            "not a youtube channel url (youtube.com hosts only)"];
  }
  const parts = (p.path || "").split("/").filter(Boolean)
    .map((x) => unquote(x));
  let base, hints;
  if (parts.length && _YT_HANDLE_RE.test(parts[0])) {
    base = "https://www.youtube.com/" + parts[0];
    hints = { handle: parts[0], url: base };
  } else if (parts.length >= 2 && parts[0] === "channel" &&
             _YT_CHANNEL_ID_RE.test(parts[1])) {
    base = "https://www.youtube.com/channel/" + parts[1];
    hints = { id: parts[1], url: base };
  } else if (parts.length >= 2 && ["c", "user"].includes(parts[0]) &&
             _YT_SLUG_RE.test(parts[1])) {
    base = `https://www.youtube.com/${parts[0]}/${parts[1]}`;
    hints = { url: base };
  } else {
    return [null, null, {},
            "not a youtube channel url (/@handle, /channel/UC..., " +
            "/c/name, /user/name)"];
  }
  // any tab normalizes to /videos; query/fragment dropped
  return ["direct", base + "/videos", hints, null];
}

function _pick_yt_channel_entry(results) {
  // first channel entry in channel-filter search results:
  // [videos_url, hints] or [null, {}].
  for (const r of results) {
    const url = r.url || r.webpage_url || "";
    const [kind, videos_url, hints0, error] =
      _resolve_yt_channel_input(url);
    if (error || kind !== "direct") continue;
    const ie_key = r.ie_key || "";
    if (r._type !== "url" && !ie_key.includes("Tab") &&
        !ie_key.includes("Channel") &&
        !String(r.id || "").startsWith("UC")) continue;
    const hints = { ...hints0 };
    hints.name = r.title || r.channel || hints.name || null;
    if (_YT_CHANNEL_ID_RE.test(String(r.id || ""))) {
      if (!("id" in hints)) hints.id = r.id;
    }
    return [videos_url, hints];
  }
  return [null, {}];
}

// ---------------------------------------------------------------- helpers
function sanitize(name) {
  name = String(name).replace(/[/\\:*?"<>|]/g, "");
  name = name.replace(/[\x00-\x1f\x7f]/g, "");
  name = name.replace(/\s+/g, " ").trim();
  return name.slice(0, 150);
}

const SUFFIXES = [
  "official video", "official music video", "official audio",
  "official lyric video", "lyric video", "lyrics", "official lyrics",
  "audio", "music video", "4k remaster", "4k remastered", "remaster",
  "remastered", "remastered hd", "hd", "hq", "official hd video",
  "visualizer", "official visualizer",
];

function clean_title(t) {
  // strip trailing known parenthetical/bracket suffixes, repeatedly.
  t = (t || "").trim();
  let changed = true;
  while (changed) {
    changed = false;
    const m = t.match(/^(.*?)\s*[\(\[]\s*([^\)\]]+?)\s*[\)\]]\s*$/);
    if (m && SUFFIXES.includes(m[2].trim().toLowerCase())) {
      t = m[1].trim();
      changed = true;
    }
  }
  return t;
}

// uploader/channel aliases (1.5.0): keys are _norm_artist form.
const ARTIST_ALIASES = {
  itsrucka: "Rucka Rucka Ali",
  kevingatestv: "Kevin Gates",
};

function canonical_artist(name) {
  name = (name || "").trim();
  return ARTIST_ALIASES[_norm_artist(name)] || name;
}

function _artist_side_matches(side, uploader) {
  if (!side || !uploader) return false;
  return artist_matches(uploader, side) ||
    artist_matches(canonical_artist(uploader), side) ||
    artist_matches(side, canonical_artist(uploader));
}

function _strip_artist_affixes(title, artist) {
  // deterministic title cleanup given a known artist: strip
  // leading 'artist - ' / trailing ' - artist' / ' ~ artist',
  // then clean_title.
  let t = clean_title(title);
  const a = (artist || "").trim();
  if (a) {
    t = t.replace(new RegExp("^" + re_escape(a) + "\\s*[-–—~:]\\s*",
                             "i"), "");
    t = t.replace(new RegExp("\\s*[-–—~]\\s*" + re_escape(a) +
                             "\\s*$", "i"), "");
    for (const [alias, canon] of Object.entries(ARTIST_ALIASES)) {
      if (_norm_artist(canon) === _norm_artist(a)) {
        t = t.replace(new RegExp("\\s*[-–—~]\\s*" + re_escape(alias) +
                                 "\\s*$", "i"), "");
      }
    }
  }
  return clean_title(t.replace(/^[\s\-–—~]+|[\s\-–—~]+$/g, "")) ||
    clean_title(title);
}

function split_artist_title(title, uploader) {
  // best-effort artist/title split (1.5.0 direction-aware): when
  // one side names the uploader (or its alias) that side is the
  // artist. numeric left side is not an artist. no evidence:
  // left-is-artist. fallback: canonicalized uploader.
  const t = clean_title(title);
  const up = (uploader || "").trim();
  if (t.includes(" - ")) {
    const i = t.indexOf(" - ");
    const left = t.slice(0, i).trim();
    const right = t.slice(i + 3).trim();
    if (_artist_side_matches(right, up) &&
        !_artist_side_matches(left, up)) {
      return [canonical_artist(up), clean_title(left)];
    }
    if (_artist_side_matches(left, up)) {
      return [canonical_artist(up), clean_title(right)];
    }
    if (/^\d+$/.test(left)) return [canonical_artist(up), t];
    return [canonical_artist(left), clean_title(right)];
  }
  if (up) {
    const stripped = _strip_artist_affixes(t, canonical_artist(up));
    if (stripped !== t) return [canonical_artist(up), stripped];
  }
  return [canonical_artist(up), t];
}

function _normalize_playlist_url(url) {
  // soundcloud set urls need a trailing slash for yt-dlp's flat
  // extractor; tracking params dropped. other hosts untouched.
  let p;
  try { p = urlparse((url || "").trim()); } catch { return url; }
  if (!(p.netloc || "").toLowerCase().includes("soundcloud.com")) {
    return url;
  }
  let path_ = p.path || "";
  if (/\/sets\/[^/]+$/.test(path_)) path_ += "/";
  return `${p.scheme}://${p.netloc}${path_}`;
}

// ------------------------------------------------------------ subprocess
class TimeoutExpired extends Error {
  constructor(cmd, timeout) {
    super(`command timed out after ${timeout}s: ${cmd[0]}`);
    this.name = "TimeoutExpired";
  }
}
async function run(cmd, timeout = 60) {
  // subprocess.run(cmd, capture_output=True, text=True, timeout=)
  // -> {returncode, stdout, stderr}; throws TimeoutExpired.
  const proc = Bun.spawn(cmd, { stdout: "pipe", stderr: "pipe" });
  let timed_out = false;
  const timer = setTimeout(() => {
    timed_out = true;
    try { proc.kill(); } catch {}
  }, timeout * 1000);
  try {
    const [stdout, stderr, returncode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    if (timed_out) throw new TimeoutExpired(cmd, timeout);
    return { returncode, stdout, stderr };
  } finally { clearTimeout(timer); }
}

async function yt_dlp_json(args, timeout = 120) {
  // run yt-dlp --dump-json; return [parsed objects, proc].
  // retries on 429 with backoff (logged); other failures as-is.
  // no --no-playlist: search results ARE playlists and
  // --no-playlist hits youtube's bot-check path. warnings stay on
  // (stderr): they name the cause when youtube walls the box.
  const cmd = [YTDLP, "--dump-json", "--no-download",
               ...YTDLP_FLAGS, ...args];
  let backoff = parseFloat(ENV.POND_YTDLP_429_BACKOFF || "5");
  if (Number.isNaN(backoff)) backoff = 5.0;
  backoff = Math.max(0, backoff);
  let p = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    p = await run(cmd, timeout);
    const err = (p.stderr || "").toLowerCase();
    if (p.returncode === 0 ||
        (!err.includes("429") && !err.includes("too many requests"))) {
      break;
    }
    const wait = backoff * (2 ** attempt);
    console.log(`rate-limit: yt-dlp 429, sleeping ${wait.toFixed(1)}s ` +
                `(attempt ${attempt + 1}/3)`);
    await sleep(wait);
  }
  if (p.returncode !== 0) {
    for (let ln of (p.stderr || "").split("\n")) {
      ln = ln.trim();
      if (ln.startsWith("WARNING:") || ln.startsWith("ERROR:")) {
        console.log(`yt-dlp: ${ln.slice(0, 300)}`);
      }
    }
  }
  const out = [];
  for (let line of (p.stdout || "").split("\n")) {
    line = line.trim();
    if (line.startsWith("{")) {
      try { out.push(JSON.parse(line)); } catch {}
    }
  }
  return [out, p];
}

let _du_inflight = null;
async function music_audio_bytes() {
  const now = Date.now() / 1000;
  if (now - _du_cache.ts < 60) return _du_cache.bytes;
  if (_du_inflight) return _du_inflight;
  _du_inflight = (async () => {
    let n = 0;
    try {
      const p = await run(["du", "-sb", AUDIO_ROOT], 120);
      n = parseInt(p.stdout.split(/\s+/)[0], 10);
      if (Number.isNaN(n)) n = 0;
    } catch { n = 0; }
    _du_cache = { ts: Date.now() / 1000, bytes: n };
    _du_inflight = null;
    return n;
  })();
  return _du_inflight;
}

// per-host pacing chains: python held _host_lock across the sleep,
// serializing callers per host; a promise chain per host is the
// same shape without blocking the loop.
const _host_chains = new Map();
const _host_last = {};
function pace(host, min_wait, label) {
  // sleep so at least min_wait seconds pass between calls to one
  // host. min_wait may be [low, high] for a randomized wait.
  const wait_for = Array.isArray(min_wait)
    ? min_wait[0] + Math.random() * (min_wait[1] - min_wait[0])
    : min_wait;
  const prev = _host_chains.get(host) || Promise.resolve();
  const next = prev.then(async () => {
    const last = _host_last[host] || 0;
    const wait = wait_for - (Date.now() / 1000 - last);
    if (wait > 0) {
      console.log(`rate-limit: sleeping ${wait.toFixed(1)}s before ` +
                  label);
      await sleep(wait);
    }
    _host_last[host] = Date.now() / 1000;
  });
  _host_chains.set(host, next.catch(() => {}));
  return next;
}

async function fetch_with_retry(url, label, { headers = null,
    data = null, timeout = 30, tries = 4, expect_json = true } = {}) {
  // GET (or POST when data given) with 429/Retry-After +
  // exponential backoff. returns parsed json, raw bytes (Buffer),
  // or throws Error.
  let last_err = null;
  for (let attempt = 0; attempt < tries; attempt++) {
    try {
      const r = await fetch(url, {
        method: data !== null ? "POST" : "GET",
        headers: headers || {},
        body: data !== null ? data : undefined,
        signal: AbortSignal.timeout(timeout * 1000),
      });
      const raw = Buffer.from(await r.arrayBuffer());
      if (r.status >= 400) {
        const body = raw.subarray(0, 200);
        if (r.status === 429 || r.status >= 500) {
          const ra = r.headers.get("retry-after");
          let wait = ra ? parseFloat(ra) : 2.0 * (2 ** attempt);
          if (Number.isNaN(wait)) wait = 2.0 * (2 ** attempt);
          console.log(`rate-limit: HTTP ${r.status} on ${label}, ` +
                      `sleeping ${wait.toFixed(1)}s ` +
                      `(attempt ${attempt + 1}/${tries})`);
          await sleep(wait);
          last_err = new Error(`HTTP ${r.status} from ${label}`);
          continue;
        }
        const e = new Error(`HTTP ${r.status} from ${label}: ` +
                            body.toString("utf8"));
        e.non_retryable = true;
        throw e;
      }
      return expect_json ? JSON.parse(raw.toString("utf8")) : raw;
    } catch (e) {
      if (e.non_retryable) throw e;
      last_err = e;
      const wait = 2.0 * (2 ** attempt);
      console.log(`rate-limit: ${label} failed (${e}), sleeping ` +
                  `${wait.toFixed(1)}s (attempt ${attempt + 1}/${tries})`);
      await sleep(wait);
    }
  }
  throw new Error(`${label} failed after ${tries} attempts: ${last_err}`);
}

async function lrclib_lookup(artist, title, duration) {
  // LRCLIB plain + synced lyrics; null when nothing found. >=1s
  // pacing. tries artist/title, then 'Track - Artist' swapped.
  if (!artist || !title) return null;
  const cands = [[artist, title]];
  if (title.includes(" - ")) {
    const i = title.lastIndexOf(" - ");
    cands.push([title.slice(i + 3).trim(), title.slice(0, i).trim()]);
  }
  for (const [cand_artist, cand_title] of cands) {
    await pace("lrclib", 1.0,
               `LRCLIB lookup for ${cand_artist} - ${cand_title}`);
    const qs = urlencode({
      artist_name: cand_artist, track_name: cand_title,
      duration: duration ? Math.trunc(duration) : "",
    });
    let data;
    try {
      data = await fetch_with_retry(LRCLIB_API + "?" + qs,
        `LRCLIB ${cand_artist} - ${cand_title}`,
        { headers: { "User-Agent": MB_UA }, tries: 2 });
    } catch (e) {
      console.log(`lrclib: lookup failed for ${cand_artist} - ` +
                  `${cand_title}: ${e}`);
      continue;
    }
    if (data && data.plainLyrics) {
      return { plain: data.plainLyrics || "",
               synced: data.syncedLyrics || "" };
    }
  }
  return null;
}

async function yt_auto_caption_lyrics(video_id) {
  // best-effort youtube auto-captions as plain lyrics; never throws.
  const tmpdir = path.join(TMP_DIR, "cap-" + video_id);
  try {
    fs.mkdirSync(tmpdir, { recursive: true });
    const p = await run([YTDLP, "--skip-download", "--write-auto-sub",
      "--sub-lang", "en", "--sub-format", "vtt", ...YTDLP_FLAGS,
      "-o", path.join(tmpdir, "cap.%(ext)s"),
      "https://www.youtube.com/watch?v=" + video_id], 90);
    if (p.returncode !== 0) return null;
    for (const fn of fs.readdirSync(tmpdir)) {
      if (fn.endsWith(".vtt")) {
        const text = fs.readFileSync(path.join(tmpdir, fn), "utf8");
        const lines = [];
        const seen = new Set();
        for (let line of text.split("\n")) {
          line = line.trim();
          if (!line || line.startsWith("WEBVTT") ||
              line.startsWith("Kind:") || line.startsWith("Language:") ||
              line.includes("-->") ||
              (/^\d/.test(line) && line.includes(":"))) continue;
          line = line.replace(/<[^>]+>/g, "").trim();
          if (line && !seen.has(line)) {
            seen.add(line);
            lines.push(line);
          }
        }
        return lines.join("\n") || null;
      }
    }
  } catch { return null; }
  finally {
    fs.rmSync(tmpdir, { recursive: true, force: true });
  }
  return null;
}

// ---------------------------------------------------------------- suno
async function suno_clip(clip_id) {
  await pace("suno", [2.0, 5.0], `Suno clip metadata for ${clip_id}`);
  return fetch_with_retry(SUNO_CLIP_API.replace("%s", clip_id),
    `Suno clip ${clip_id}`, { headers: { "User-Agent": SUNO_UA } });
}

// one-time-per-entry backfill (2.1.0): suno entries ingested
// before suno_public existed get it from the clip api at boot,
// paced like every other suno call. failures leave null (the
// track stays in suno-added) and retry next boot; only an
// explicit boolean is_public is recorded.
async function backfill_suno_public() {
  const missing = library.filter((e) => e && e.source === "suno"
    && typeof e.suno_public !== "boolean"
    && typeof e.id === "string" && e.id.startsWith("suno:"));
  if (!missing.length) return 0;
  let filled = 0;
  for (const entry of missing) {
    try {
      const clip = await suno_clip(entry.id.slice(5));
      if (typeof clip.is_public === "boolean") {
        entry.suno_public = clip.is_public;
        filled += 1;
      }
    } catch (e) {
      console.log(`suno_public backfill ${entry.id}: ${e}`);
    }
  }
  if (filled) {
    save_library();
    console.log(`suno_public backfill: ${filled}/${missing.length} ` +
                "entries updated");
  }
  return filled;
}

async function suno_playlist(playlist_id) {
  await pace("suno", [2.0, 5.0], `Suno playlist ${playlist_id}`);
  return fetch_with_retry(SUNO_PLAYLIST_API.replace("%s", playlist_id),
    `Suno playlist ${playlist_id}`,
    { headers: { "User-Agent": SUNO_UA } });
}

async function suno_rights(clip_id) {
  await pace("suno", [2.0, 5.0], `Suno rights for ${clip_id}`);
  const body = py_json_dumps({ content_params: {
    content_id: clip_id, content_type: "clip" } });
  return fetch_with_retry(SUNO_RIGHTS, `Suno rights ${clip_id}`, {
    headers: { "User-Agent": SUNO_UA,
               "Content-Type": "application/json",
               "Origin": "https://suno.com",
               "Referer": "https://suno.com/song/" + clip_id },
    data: body });
}

function _suno_unwrap(b64, user_key, content_id) {
  const buf = Buffer.from(b64, "base64");
  const decipher = createDecipheriv("aes-256-gcm", user_key,
                                    buf.subarray(0, 12));
  decipher.setAAD(Buffer.from(content_id, "utf8"));
  decipher.setAuthTag(buf.subarray(buf.length - 16));
  return Buffer.concat([
    decipher.update(buf.subarray(12, buf.length - 16)),
    decipher.final()]);
}

function suno_decrypt(enc, rights, clip_id) {
  // SHA-256(glt) + AES-256-GCM unwrap, then AES-128-CTR over the
  // encrypted .m4a bytes.
  const user_key = createHash("sha256").update(rights.glt, "utf8")
    .digest();
  const key = _suno_unwrap(rights.key, user_key, clip_id);
  const iv = _suno_unwrap(rights.iv, user_key, clip_id);
  const decipher = createDecipheriv("aes-128-ctr", key, iv);
  return Buffer.concat([decipher.update(enc), decipher.final()]);
}

function seed_clip_ids() {
  // clip ids present in the seed Suno dirs (filenames contain
  // [clip-id]).
  const ids = new Set();
  for (const d of SEED_DIRS) {
    try {
      for (const fn of fs.readdirSync(d)) {
        const m = fn.match(/\[([0-9a-f-]{36})\]/);
        if (m) ids.add(m[1]);
      }
    } catch {}
  }
  return ids;
}

// ---------------------------------------------------------------- auth
function oidc() {
  // unified-auth client for this surface (registry: client pond).
  const env = _oidc_env();
  return new oidc_auth.OIDCClient({
    client_id: env.POND_OIDC_CLIENT_ID || "pond",
    secret_var: env.POND_OIDC_SECRET_VAR || "AUTH_CLIENT_POND_SECRET",
    redirect_uri: env.POND_OIDC_REDIRECT_URI ||
      "https://add.casuconsulto.click/auth/callback",
    scopes: ["pond:queue:read", "pond:queue:write",
             "pond:library:write"],
    cookie: COOKIE_NAME,
    session_file: path.join(BASE, "oidc-sessions.json"),
    session_file_var: "POND_OIDC_SESSION_FILE",
    old_cookies: [OLD_COOKIE_NAME],
    env });
}

async function principal(ctx) {
  // ['machine', null] | ['session', session] | [null, null].
  // machine bearer first (casu-mcp), then the oidc property
  // session; the old tunes-add-session cookie is never read.
  if (POND_MACHINE_TOKEN) {
    const auth = ctx.headers.get("authorization") || "";
    if (auth.startsWith("Bearer ") &&
        compare_digest(auth.slice("Bearer ".length),
                       POND_MACHINE_TOKEN)) {
      return ["machine", null];
    }
  }
  const sess = await oidc().live_session(
    ctx.headers.get("cookie") || "");
  return sess ? ["session", sess] : [null, null];
}

async function authed(ctx) {
  return (await principal(ctx))[0] !== null;
}

// ---------------------------------------------------------------- tagging
// correction precedence (1.5.0), per field: manual > supplied
// (batch/single/catalog) > acoustid fingerprint > musicbrainz text
// search > heuristic split > uploader fallback. runs ONCE after
// download, and after that only on manual trigger (POST
// /api/retag). below threshold: keep best existing tags and flag
// tag_review rather than silently mistagging. a network failure in
// correction never fails a download.
const ACOUSTID_MIN_SCORE = 0.7;
const ACOUSTID_OVERRIDE_SCORE = 0.85;
const MB_MIN_SCORE = 75;
const MB_TITLE_SCORE = 85;
const MB_OVERRIDE_SCORE = 90;
const MB_TIMEOUT = 8;
const ACOUSTID_TIMEOUT = 10;
const FPCALC_TIMEOUT = 30;
const TAG_CACHE_NEGATIVE_TTL = 7 * 86400;
const COVER_MARKER_RE =
  /\(\s*cover\s*\)|\[\s*cover\s*\]|\bcover\s+(?:version|song)\b/i;

function _norm_artist(s) {
  s = (s || "").toLowerCase().trim();
  s = s.replace(/^the\s+/, "");
  s = s.replace(/[^a-z0-9]+/g, " ").trim();
  return s;
}

function artist_matches(native, candidate) {
  const n = _norm_artist(native);
  const c = _norm_artist(candidate);
  if (!n || !c) return false;
  return n === c || c.includes(n) || n.includes(c);
}

function _clean_title(artist, title) {
  // strip parenthetical/bracketed suffixes + leading 'artist - '
  // for MusicBrainz queries. original case kept.
  let t = (title || "").trim();
  t = t.replace(/\([^)]*\)/g, " ");
  t = t.replace(/\[[^\]]*\]/g, " ");
  const a = (artist || "").trim();
  if (a) {
    t = t.replace(new RegExp("^" + re_escape(a) + "\\s*[-–—:]\\s*",
                             "i"), " ");
  }
  return t.split(/\s+/).filter(Boolean).join(" ");
}

function _norm_title(artist, title) {
  const s = _clean_title(artist, title).toLowerCase();
  return s.replace(/[^a-z0-9]+/g, " ").trim();
}

function title_matches(native, candidate, artist = "") {
  // substring or a 0.55 sequence ratio passes (see python note:
  // unquoted Lucene matched a remix at score 100 once).
  const n = _norm_title(artist, native);
  const c = _norm_title(artist, candidate);
  if (!n || !c) return false;
  if (n === c || c.includes(n) || n.includes(c)) return true;
  return sequence_ratio(n, c) >= 0.55;
}

// ---- lookup cache (persistent; positive forever, negative 7d) ----
let _tag_cache = null;

function _load_tag_cache() {
  if (_tag_cache === null) {
    _tag_cache = load_json(TAG_CACHE_FILE, {});
    if (!_tag_cache || typeof _tag_cache !== "object" ||
        Array.isArray(_tag_cache)) _tag_cache = {};
    _tag_cache.mb ||= {};
    _tag_cache.acoustid ||= {};
  }
  return _tag_cache;
}

function _cache_get(kind, key) {
  // [hit, value]: hit true means answer from cache (value may be
  // null = cached no-match, within its ttl).
  const ent = _load_tag_cache()[kind][key];
  if (!ent) return [false, null];
  if ((ent.value === null || ent.value === undefined) &&
      Date.now() / 1000 - (ent.ts || 0) > TAG_CACHE_NEGATIVE_TTL) {
    return [false, null];
  }
  return [true, ent.value ?? null];
}

function _cache_put(kind, key, value) {
  const cache = _load_tag_cache();
  cache[kind][key] = { ts: Date.now() / 1000, value };
  try { save_json(TAG_CACHE_FILE, cache); } catch {}
  // cache is an optimization, never load-bearing
}

// musicbrainz 1 req/s, serialized across corrections.
let _mb_last = 0;
let _mb_chain = Promise.resolve();
function _with_mb_lock(fn) {
  const run_fn = _mb_chain.then(async () => {
    const wait = 1.05 - (Date.now() / 1000 - _mb_last);
    if (wait > 0) await sleep(wait);
    _mb_last = Date.now() / 1000;
    return fn();
  });
  _mb_chain = run_fn.catch(() => {});
  return run_fn;
}

async function _mb_query(artist, title) {
  const esc = (s) => s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const q = `artist:"${esc(artist)}" AND ` +
            `recording:"${esc(_clean_title(artist, title))}"`;
  const url = "https://musicbrainz.org/ws/2/recording/?query=" +
    py_quote(q) + "&fmt=json&limit=5";
  for (const attempt of [0, 1]) {
    try {
      const r = await fetch(url, {
        headers: { "User-Agent": MB_UA },
        signal: AbortSignal.timeout(MB_TIMEOUT * 1000) });
      if (r.status >= 400) {
        await r.arrayBuffer().catch(() => {});
        if (r.status !== 503 || attempt) return null;
        await sleep(1.5); // transient under load; one retry
        continue;
      }
      return await r.json();
    } catch { return null; }
  }
  return null;
}

async function mb_search(artist, title, duration = null) {
  // MusicBrainz recording search, confidence-gated + cached.
  // first hit at/above MB_MIN_SCORE whose artist matches AND title
  // resembles AND length within max(15s, 12%) -- or null.
  if (!artist || !title) return null;
  const key = `${_norm_artist(artist)}|${_norm_title(artist, title)}|` +
    (duration ? Math.floor(duration / 5) : "");
  const [hit, value] = _cache_get("mb", key);
  if (hit) return value;
  const data = await _with_mb_lock(() => _mb_query(artist, title));
  let result = null;
  if (data) {
    for (const rec of data.recordings || []) {
      const score = rec.score || 0;
      if (score < MB_MIN_SCORE) continue;
      const ac = rec["artist-credit"] || [];
      const artist_name = ac.length
        ? (ac[0].artist || {}).name : null;
      if (!artist_matches(artist, artist_name)) continue;
      if (!title_matches(title, rec.title, artist)) continue;
      const length = rec.length;
      if (length && duration) {
        if (Math.abs(length / 1000.0 - duration) >
            Math.max(15.0, 0.12 * duration)) continue;
      }
      let album = null, date = null, release_id = null;
      const rels = rec.releases || [];
      if (rels.length) {
        album = rels[0].title ?? null;
        date = rels[0].date ?? null;
        release_id = rels[0].id ?? null;
      }
      result = { artist: artist_name, title: rec.title ?? null,
                 album, date, score,
                 mb_recording_id: rec.id ?? null,
                 mb_release_id: release_id };
      break;
    }
  }
  _cache_put("mb", key, result);
  return result;
}

async function acoustid_lookup(mp3_path) {
  // fpcalc + AcoustID, cached by fingerprint hash. best recording
  // at/above ACOUSTID_MIN_SCORE, or null. disabled-but-wired when
  // ACOUSTID_KEY unset or fpcalc missing.
  if (!ACOUSTID_KEY || !mp3_path) return null;
  let duration, fingerprint;
  try {
    const p = await run(["fpcalc", "-json", mp3_path], FPCALC_TIMEOUT);
    const fp = JSON.parse(p.stdout);
    duration = fp.duration;
    fingerprint = fp.fingerprint;
    if (!duration || !fingerprint) return null;
  } catch { return null; }
  const key = sha256_hex(fingerprint);
  const [hit, value] = _cache_get("acoustid", key);
  if (hit) return value;
  const body = urlencode({
    client: ACOUSTID_KEY, meta: "recordings+releases",
    duration: Math.trunc(duration), fingerprint });
  let data = null;
  try {
    const r = await fetch("https://api.acoustid.org/v2/lookup", {
      method: "POST", body,
      headers: { "User-Agent": MB_UA,
                 "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(ACOUSTID_TIMEOUT * 1000) });
    if (r.status < 400) data = await r.json();
    else await r.arrayBuffer().catch(() => {});
  } catch { data = null; }
  let result = null;
  if (data) {
    let best = null;
    for (const res of data.results || []) {
      if ((res.score || 0) >= ACOUSTID_MIN_SCORE &&
          truthy(res.recordings)) {
        if (best === null || res.score > best[0].score) {
          best = [res, res.recordings[0]];
        }
      }
    }
    if (best) {
      const [res, rec] = best;
      const artists = rec.artists || [];
      let album = null, date = null, release_id = null;
      const rels = rec.releases || [];
      if (rels.length) {
        album = rels[0].title ?? null;
        date = rels[0].date ?? null;
        release_id = rels[0].id ?? null;
      }
      result = {
        artist: artists.length ? (artists[0].name ?? null) : null,
        title: rec.title ?? null, album, date,
        score: res.score ?? null, acoustid_id: res.id ?? null,
        mb_recording_id: rec.id ?? null, mb_release_id: release_id };
    }
  }
  _cache_put("acoustid", key, result);
  return result;
}

// ---- approved-catalog ground truth ----
let _catalog = null;

function catalog_entry(source, origin_id) {
  if (_catalog === null) {
    const data = load_json(CATALOG_FILE, {});
    _catalog = (data && typeof data === "object" && !Array.isArray(data))
      ? (data.entries || {}) : {};
  }
  const ent = _catalog[origin_id || ""];
  if (ent && (ent.source || source) === source) return ent;
  return null;
}

async function correct_tags({ source, origin_id, raw_title, uploader,
    native_artist, native_title, native_album = "", native_date = "",
    native_genre = "", supplied = null, manual = null,
    mp3_path = null, duration = null, force = false,
    allow_network = true }) {
  // the correction pass. pure decision logic over lookups.
  // supplied locks: artist/album lock the field, title locks title
  // identity (deterministic cleanup only). manual never overwritten
  // unless force; force also lifts supplied locks. cover guard: a
  // '(cover)' marker means the named original artist is NOT the
  // performer. returns tags + audit fields.
  supplied = supplied || {};
  manual = manual || {};
  const cat = catalog_entry(source, origin_id);
  if (cat) {
    supplied = { ...supplied };
    if (!supplied.artist) supplied.artist = cat.artist ?? null;
    if (!supplied.title) supplied.title = cat.title ?? null;
    supplied._catalog = true;
  }
  const locks = {};
  if (!force) {
    for (const field of ["artist", "title", "album"]) {
      if (supplied[field]) locks[field] = supplied[field];
    }
  }
  const [h_artist, h_title] = split_artist_title(
    raw_title || native_title, uploader);
  let artist = native_artist || h_artist;
  let title = native_title || h_title;
  let album = native_album || "";
  let date = native_date || "";
  const genre = native_genre || "";
  const cover = COVER_MARKER_RE.test(raw_title || "");
  let review = null;
  let mb_id = null;
  let acoustid_id = null;
  const source_of = { artist: h_artist ? "heuristic" : "uploader",
                      title: "heuristic", album: "native" };
  let confidence = 0.5;

  // authoritative names (1.5.1): manual > supplied/catalog lock.
  // every lookup queries with these, never pre-lock names.
  const auth_artist = ((truthy(manual) && !force)
    ? manual.artist : null) || locks.artist || null;
  const auth_title = ((truthy(manual) && !force)
    ? manual.title : null) || locks.title || null;

  // fingerprint (actual recording identity)
  let fp = (allow_network && mp3_path)
    ? await acoustid_lookup(mp3_path) : null;
  if (fp && cover && fp.artist) {
    const left = (raw_title || "").split(" - ")[0];
    if (artist_matches(left, fp.artist) &&
        !artist_matches(locks.artist || "", fp.artist)) {
      fp = null;
      review = "cover-marker fingerprint named original artist";
    }
  }
  if (fp) {
    acoustid_id = fp.acoustid_id ?? null;
    const fp_foreign = Boolean(auth_artist && fp.artist &&
      !artist_matches(auth_artist, fp.artist));
    if (!fp_foreign) mb_id = fp.mb_recording_id ?? null;
    const strong = (fp.score || 0) >= ACOUSTID_OVERRIDE_SCORE;
    if (fp.artist && !("artist" in locks) &&
        (strong || artist_matches(artist, fp.artist))) {
      source_of.artist = "fingerprint";
      artist = fp.artist;
      confidence = Math.max(confidence, fp.score || 0);
    }
    if (fp.title && !("title" in locks) && !fp_foreign &&
        (strong || title_matches(title, fp.title,
                                 auth_artist || artist))) {
      title = fp.title;
      source_of.title = "fingerprint";
    }
    if (fp.album && !("album" in locks) && !album && !fp_foreign) {
      album = fp.album;
      source_of.album = "fingerprint";
    }
    if (fp.date && !date && !fp_foreign) date = fp.date;
  }

  // musicbrainz text search (see python 1.5.1 notes: authoritative
  // query names; swapped orientation only as unswap fallback when
  // artist is not authoritative; cover+no-auth blocks text search).
  const need_text = allow_network &&
    (!("artist" in locks) || !album || !mb_id);
  if (need_text && !(cover && !auth_artist)) {
    const query_artist = auth_artist || artist;
    let query_title;
    if (auth_title) {
      query_title = _strip_artist_affixes(auth_title, query_artist);
    } else if (auth_artist) {
      query_title = _strip_artist_affixes(title, auth_artist);
    } else query_title = title;
    const candidates = [[query_artist, query_title, false]];
    if (!auth_artist) {
      const raw = clean_title(raw_title || "");
      if (raw.includes(" - ")) {
        const i = raw.indexOf(" - ");
        const left = raw.slice(0, i).trim();
        const right = raw.slice(i + 3).trim();
        if (_norm_artist(right) !== _norm_artist(query_artist)) {
          candidates.push(
            [right, auth_title ? query_title : left, true]);
        }
      }
    }
    const seen = new Set();
    for (const [cand_artist, cand_title, swapped] of candidates) {
      const key = _norm_artist(cand_artist) + "\0" +
                  _norm_title(cand_artist, cand_title);
      if (seen.has(key)) continue;
      seen.add(key);
      const mb = await mb_search(cand_artist, cand_title, duration);
      if (!mb) continue;
      if (swapped && mb.score < MB_OVERRIDE_SCORE) continue;
      if (!("artist" in locks) && mb.artist &&
          (!swapped || mb.score >= MB_OVERRIDE_SCORE)) {
        if (swapped || !artist_matches(artist, mb.artist)) {
          source_of.artist = "musicbrainz-search";
          confidence = Math.max(confidence, mb.score / 100.0);
        }
        artist = mb.artist;
      }
      if (!("title" in locks) && mb.title &&
          mb.score >= MB_TITLE_SCORE) {
        title = mb.title;
        source_of.title = "musicbrainz-search";
      }
      if (!("album" in locks) && !album && mb.album) {
        album = mb.album;
        source_of.album = "musicbrainz-search";
      }
      if (!date && mb.date) date = mb.date;
      mb_id = mb_id || mb.mb_recording_id || null;
      break;
    }
  } else if (cover && !auth_artist && !fp) {
    review = review || "cover marker, no supplied/fingerprint artist";
  }

  // supplied locks win over everything automated
  if (locks.artist) {
    artist = locks.artist;
    source_of.artist = supplied._catalog ? "supplied-catalog"
                                         : "supplied";
    confidence = 1.0;
  }
  if (locks.title) {
    title = _strip_artist_affixes(locks.title, artist);
    source_of.title = supplied._catalog ? source_of.artist
                                        : "supplied";
  } else {
    title = _strip_artist_affixes(title, artist);
  }
  if (locks.album) {
    album = locks.album;
    source_of.album = "supplied";
  }
  artist = canonical_artist(artist);
  if (["heuristic", "uploader"].includes(source_of.artist)) {
    if (!artist || /^\d+$/.test(artist || "")) {
      review = review || "garbage/empty artist candidate";
    } else if (clean_title(raw_title || "").includes(" - ") &&
               uploader &&
               !_artist_side_matches(
                 clean_title(raw_title).split(" - ")[0], uploader) &&
               !_artist_side_matches(
                 clean_title(raw_title).split(" - ")[1], uploader)) {
      review = review || "dash title, neither side is uploader";
    }
  }

  const tags = { artist, title, album, date, genre };
  if (truthy(manual) && !force) {
    for (const [field, value] of Object.entries(manual)) {
      if (field in tags) tags[field] = value;
    }
    if ("artist" in manual) {
      source_of.artist = "manual";
      confidence = 1.0;
    }
  }
  const proposed = {};
  for (const [field, native] of [["artist", native_artist],
                                 ["title", native_title],
                                 ["album", native_album]]) {
    if (tags[field] !== (native || "")) proposed[field] = tags[field];
  }
  let category;
  if (supplied._catalog && truthy(proposed)) {
    category = "supplied-catalog";
  } else if (proposed.artist &&
             canonical_artist(native_artist) === tags.artist &&
             native_artist !== tags.artist) {
    category = "alias";
  } else if (source_of.artist === "fingerprint" && truthy(proposed)) {
    category = "fingerprint";
  } else if (source_of.artist === "musicbrainz-search" &&
             truthy(proposed)) {
    category = "text-match";
  } else if (proposed.artist && h_artist &&
             _norm_artist(h_artist) !== _norm_artist(native_artist)) {
    category = "unswap";
  } else if (truthy(proposed)) category = "heuristic";
  else if (review) category = "flagged-review";
  else category = "unchanged";
  return { tags, tag_source: source_of.artist,
           tag_sources: source_of, tag_confidence: confidence,
           tag_review: review, mb_recording_id: mb_id,
           acoustid_id, category, proposed,
           supplied_artist: supplied.artist || null };
}

// ---------------------------------------------------------------- worker
function set_job(job_id, fields) {
  for (const j of queue) {
    if (j.job_id === job_id) { Object.assign(j, fields); break; }
  }
  save_queue();
}

function find_job(job_id) {
  for (const j of queue) {
    if (j.job_id === job_id) return { ...j };
  }
  return null;
}

class _Cancelled extends Error {}

function job_cancelled(job_id) {
  for (const j of queue) {
    if (j.job_id === job_id) return Boolean(j.cancelled);
  }
  return false;
}

function _check_cancelled(job_id) {
  if (job_cancelled(job_id)) throw new _Cancelled(job_id);
}

function _remove_partial_files(source, origin_id) {
  try {
    const subdir = { youtube: YT_DIR, soundcloud: SC_DIR,
                     suno: SUNO_DIR }[source];
    for (const fn of fs.readdirSync(subdir)) {
      if (fn.endsWith(`[${origin_id}].mp3`) ||
          fn.endsWith(`[${origin_id}].jpg`)) {
        fs.unlinkSync(path.join(subdir, fn));
      }
    }
  } catch {}
}

function _raw_image_complete(raw) {
  // truncated downloads decode into green-bottom jpgs; check the
  // container's own length markers.
  if (raw.subarray(0, 4).toString("latin1") === "RIFF" &&
      raw.subarray(8, 12).toString("latin1") === "WEBP") {
    return raw.length >= raw.readUInt32LE(4) + 8;
  }
  if (raw[0] === 0xff && raw[1] === 0xd8) { // jpeg ends with EOI
    const trimmed = raw.subarray(0,
      raw.length - [...raw].reverse()
        .findIndex((b) => ![9, 10, 11, 12, 13, 32].includes(b)));
    return trimmed[trimmed.length - 2] === 0xff &&
           trimmed[trimmed.length - 1] === 0xd9;
  }
  if (raw.subarray(0, 8).equals(
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return raw.subarray(-16).includes(Buffer.from("IEND"));
  }
  return true;
}

async function _cover_green_bottom(jpg_path) {
  // uninitialized-yuv green filling the bottom strip: uniform luma
  // with a green chroma cast (hue ~45).
  try {
    const p = await run(["ffmpeg", "-i", jpg_path, "-vf",
      "crop=iw:ih/20:0:ih-ih/20,format=yuv420p,signalstats," +
      "metadata=print", "-f", "null", "-"], 30);
    const stats = {};
    for (const line of (p.stderr || "").split("\n")) {
      if (line.includes("lavfi.signalstats.") && line.includes("=")) {
        const i = line.lastIndexOf("=");
        stats[line.slice(0, i).split(".").pop()] =
          parseFloat(line.slice(i + 1));
      }
    }
    return stats.YMIN === stats.YMAX &&
           (stats.UAVG ?? 128) < 100 &&
           (stats.HUEAVG ?? -1) >= 35 && (stats.HUEAVG ?? -1) <= 55;
  } catch { return false; }
}

async function fetch_cover(thumb, subdir, stem, tmpdir, source) {
  // download cover art to <stem>.jpg; return [cover_url, jpg_path].
  if (!thumb) return [null, null];
  const candidates = [thumb];
  if (source === "youtube" && stem.includes("[") &&
      stem.endsWith("]")) {
    const vid = stem.slice(stem.lastIndexOf("[") + 1, -1);
    for (const q of ["sddefault", "hqdefault"]) {
      candidates.push(`https://i.ytimg.com/vi/${vid}/${q}.jpg`);
    }
  }
  for (const cand of candidates) {
    const got = await _fetch_cover_one(cand, subdir, stem, tmpdir,
                                       source);
    if (got[0]) return got;
  }
  return [null, null];
}

async function _fetch_cover_one(thumb, subdir, stem, tmpdir, source) {
  try {
    const raw = await fetch_with_retry(thumb, "cover art", {
      headers: { "User-Agent": MB_UA }, expect_json: false,
      timeout: 30, tries: 2 });
    if (!_raw_image_complete(raw)) {
      console.log(`cover: truncated download from ${thumb} ` +
                  `(${raw.length} bytes)`);
      return [null, null];
    }
    const raw_path = path.join(tmpdir, "cover_raw");
    fs.writeFileSync(raw_path, raw);
    const jpg_path = path.join(subdir, stem + ".jpg");
    const p = await run(["ffmpeg", "-y", "-v", "error", "-i", raw_path,
                         jpg_path], 60);
    if (p.returncode === 0 && fs.existsSync(jpg_path)) {
      if (await _cover_green_bottom(jpg_path)) {
        console.log(`cover: green-bottom decode from ${thumb}, ` +
                    "rejecting");
        fs.unlinkSync(jpg_path);
        return [null, null];
      }
      fs.chmodSync(jpg_path, 0o644);
      const prefix = { youtube: "/youtube/", soundcloud: "/soundcloud/",
                       suno: "/suno-added/" }[source];
      return [AUDIO_HOST + prefix + py_quote(path.basename(jpg_path)),
              jpg_path];
    }
  } catch (e) {
    console.log(`cover: failed for ${thumb}: ${e}`);
  }
  return [null, null];
}

// ---- youtube wall circuit breaker (1.3.1, Dec 11, 2026) ----
// after YT_WALL_THRESHOLD consecutive wall failures, youtube jobs
// stop being claimed for a pause (30m doubling to 4h cap); queued
// jobs stay queued, other sources keep flowing. half-open probe
// after the pause. in-memory only: restart resets it.
const YT_WALL_THRESHOLD = 5;
const YT_WALL_PAUSE_START = 1800.0;
const YT_WALL_PAUSE_CAP = 14400.0;
const _yt_breaker = { streak: 0, open_until: 0.0,
                      pause: YT_WALL_PAUSE_START, probing: false };

const _YT_WALL_PATTERNS = [
  "requested format is not available",
  "only images are available",
  "sign in to confirm",
  "unable to download api page: http error 403",
];

// age-gate is per-track terminal, NOT an egress wall; checked
// BEFORE the wall patterns.
const _YT_AGE_GATE_PATTERNS = [
  "confirm your age", "age-restricted", "age restricted",
  "inappropriate for some users",
];

function _is_youtube_age_gate(text) {
  const low = (text || "").toLowerCase();
  return _YT_AGE_GATE_PATTERNS.some((p) => low.includes(p));
}

function _is_youtube_wall(text) {
  if (_is_youtube_age_gate(text)) return false;
  const low = (text || "").toLowerCase();
  return _YT_WALL_PATTERNS.some((p) => low.includes(p));
}

function _yt_claim_allowed_locked(now = null) {
  now = now === null ? Date.now() / 1000 : now;
  if (_yt_breaker.open_until > now) return false;
  if (_yt_breaker.streak >= YT_WALL_THRESHOLD) {
    if (_yt_breaker.probing) return false;
    _yt_breaker.probing = true;
  }
  return true;
}

function _yt_record_success() {
  Object.assign(_yt_breaker, { streak: 0, open_until: 0.0,
    pause: YT_WALL_PAUSE_START, probing: false });
}

function _yt_record_failure(wall, now = null) {
  now = now === null ? Date.now() / 1000 : now;
  _yt_breaker.probing = false;
  if (!wall) return null;
  _yt_breaker.streak += 1;
  if (_yt_breaker.streak < YT_WALL_THRESHOLD) return null;
  const pause = _yt_breaker.pause;
  _yt_breaker.open_until = now + pause;
  _yt_breaker.pause = Math.min(pause * 2, YT_WALL_PAUSE_CAP);
  console.log(`youtube-wall: breaker open, pausing youtube jobs ` +
              `${pause.toFixed(0)}s (streak ${_yt_breaker.streak})`);
  return pause;
}

function _yt_breaker_status(now = null) {
  now = now === null ? Date.now() / 1000 : now;
  const open_until = _yt_breaker.open_until;
  return {
    open: open_until > now,
    cooldown_until: open_until > now ? _iso_from_epoch(open_until)
                                     : null,
    wall_streak: _yt_breaker.streak,
  };
}

// ---- delegates (1.4.0, Dec 11, 2026) ----
// master/delegate: this pond stays authority for queue, library
// and ledger; delegate processes on other egresses claim jobs
// under leases, download there, ship finished artifacts back for
// verification + atomic registration. wall state per delegate per
// source. the master's own workers are delegate-zero: same claim
// path, same pacing, same wall table (its youtube entry mirrors
// the 1.3.1 breaker). a delegate token claims jobs and submits
// artifacts for jobs it holds, nothing else; only sha256 hashes
// are stored.
const LEASE_SECS = 600;
const HEARTBEAT_SECS = 30;
const DELEGATE_OFFLINE_SECS = 120;
const ARTIFACT_MAX_BYTES = 50 * 1024 * 1024;
const COVER_MAX_BYTES = 2 * 1024 * 1024;
const MIN_DELEGATE_VERSION = "1.0.0";
const DELEGATE_SOURCE_CONCURRENCY = 2;
const DELEGATE_COOLDOWN_SECS = 5.0;
const DELEGATE_COOLDOWN_JITTER_SECS = 5.0;
// wall re-claim exclusion (1.4.1): a delegate that just
// wall-failed a job may not re-claim THAT job for this long
// (half-open probe overrides). per job, not per source.
const WALL_EXCLUSION_SECS = 900.0;
// ordinary failures requeue until this many attempts, then failed.
// wall failures never consume attempts.
const MAX_JOB_ATTEMPTS = 3;
const ZERO_DELEGATE_ID = "dlg_zero";
const MAX_WORKERS = 3;

function _wall_entry() {
  return { streak: 0, open_until: 0.0, pause: YT_WALL_PAUSE_START,
           probing: false, last_success_at: null, next_claim_at: 0.0,
           reported_state: null, reported_cooldown_until: 0.0 };
}

function _zero_delegate_locked() {
  for (const d of delegates) {
    if (d.delegate_id === ZERO_DELEGATE_ID) {
      d.sources = [...ZERO_SOURCES];
      return d;
    }
  }
  const zero = { delegate_id: ZERO_DELEGATE_ID, name: "master",
    token_hash: null, created_at: now_iso(), last_seen_at: null,
    revoked: false, is_zero: true, sources: [...ZERO_SOURCES],
    concurrency: MAX_WORKERS, hostname: "master", version: VERSION,
    wall: {} };
  delegates.push(zero);
  return zero;
}

function _delegate_by_id_locked(delegate_id) {
  for (const d of delegates) {
    if (d.delegate_id === delegate_id) return d;
  }
  return null;
}

function _sync_zero_wall_locked() {
  const zero = _zero_delegate_locked();
  zero.wall ||= {};
  const entry = zero.wall.youtube ||= _wall_entry();
  entry.streak = _yt_breaker.streak;
  entry.open_until = _yt_breaker.open_until;
  entry.pause = _yt_breaker.pause;
  entry.probing = _yt_breaker.probing;
  return entry;
}

function _bearer_token(ctx) {
  const auth = ctx.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ") && auth.slice(7).trim()) {
    return auth.slice(7).trim();
  }
  return null;
}

function _delegate_for_token(token) {
  // constant-time-compare against every stored hash (no early
  // exit on match position).
  if (!token) return null;
  const digest = sha256_hex(token);
  let found = null;
  for (const d of delegates) {
    const stored = d.token_hash;
    if (stored && compare_digest(digest, stored)) found = d;
  }
  return found;
}

function _expire_leases_locked(now, reset_unleased = false) {
  // return jobs whose lease expired to queued (attempt unchanged).
  // returns how many jobs were reset.
  let reset = 0;
  const touched = new Set();
  for (const j of queue) {
    if (!["downloading", "tagging"].includes(j.status)) continue;
    const expires = j.lease_expires_at;
    if (expires !== null && expires !== undefined && expires > now) {
      continue;
    }
    if ((expires === null || expires === undefined) &&
        !reset_unleased) continue;
    touched.add(j.delegate_id + "\0" + j.source);
    if (j.cancelled) {
      j.status = "cancelled-drop";
      reset += 1;
      continue;
    }
    j.status = "queued";
    for (const k of ["delegate_id", "lease_id", "lease_expires_at",
                     "claimed_at", "claimed_epoch"]) delete j[k];
    reset += 1;
  }
  queue = queue.filter((j) => j.status !== "cancelled-drop");
  if (touched.size) {
    // a half-open probe whose lease expired must not block its
    // source forever: release probing where no active lease for
    // that delegate+source remains.
    for (const pair of touched) {
      const [delegate_id, source] = pair.split("\0");
      const active = queue.some((j) =>
        j.delegate_id === (delegate_id === "undefined"
          ? undefined : delegate_id) &&
        j.source === source &&
        ["downloading", "tagging"].includes(j.status));
      if (active) continue;
      const d = _delegate_by_id_locked(delegate_id);
      if (d !== null) {
        const entry = (d.wall || {})[source];
        if (entry) entry.probing = false;
      }
      if (delegate_id === ZERO_DELEGATE_ID && source === "youtube") {
        _yt_breaker.probing = false;
      }
    }
  }
  return reset;
}

function _sweep_staged_locked() {
  // delete staged uploads no live lease can still complete.
  let names;
  try { names = fs.readdirSync(STAGED_DIR); } catch { return; }
  const live = new Set(queue
    .filter((j) => ["downloading", "tagging"].includes(j.status) &&
                   (j.lease_expires_at || 0) > Date.now() / 1000)
    .map((j) => j.job_id));
  for (const name of names) {
    const job_id = name.includes(".")
      ? name.slice(0, name.lastIndexOf(".")) : name;
    if (live.has(job_id) &&
        (name.endsWith(".mp3") || name.endsWith(".json"))) continue;
    try { fs.unlinkSync(path.join(STAGED_DIR, name)); } catch {}
  }
}

function _wall_state_name(entry, now) {
  if (!entry) return "healthy";
  if ((entry.open_until || 0) > now ||
      (entry.reported_cooldown_until || 0) > now) return "walled";
  if ((entry.streak || 0) >= YT_WALL_THRESHOLD) return "cooldown";
  if ((entry.streak || 0) > 0) return "suspect";
  return "healthy";
}

function _source_claimable_locked(delegate, source, now) {
  // marks the half-open probe when it lets one through: callers
  // must only ask when they will actually claim.
  if (delegate.delegate_id === ZERO_DELEGATE_ID &&
      source === "youtube") {
    return _yt_claim_allowed_locked(now);
  }
  const entry = (delegate.wall || {})[source];
  if (!entry) return true;
  if ((entry.open_until || 0) > now) return false;
  if ((entry.reported_cooldown_until || 0) > now) return false;
  if ((entry.streak || 0) >= YT_WALL_THRESHOLD) {
    if (entry.probing) return false;
    entry.probing = true;
  }
  return true;
}

function _probe_eligible_locked(delegate, source, now) {
  // pure check, marks nothing.
  if (delegate.delegate_id === ZERO_DELEGATE_ID &&
      source === "youtube") {
    return _yt_breaker.streak >= YT_WALL_THRESHOLD &&
      _yt_breaker.open_until <= now && !_yt_breaker.probing;
  }
  const entry = (delegate.wall || {})[source];
  if (!entry) return false;
  return (entry.streak || 0) >= YT_WALL_THRESHOLD &&
    (entry.open_until || 0) <= now &&
    (entry.reported_cooldown_until || 0) <= now && !entry.probing;
}

function _wall_excluded_locked(delegate, job, now) {
  if (job.wall_excluded_delegate_id !== delegate.delegate_id) {
    return false;
  }
  if ((job.wall_excluded_until || 0) <= now) return false;
  return !_probe_eligible_locked(delegate, job.source, now);
}

function claim_jobs(delegate_id, max_jobs, now = null) {
  // claim up to max_jobs queued jobs under 600s leases. the one
  // claim path: external delegates and delegate-zero alike.
  // returns lease dicts, or null when unknown/revoked.
  now = now === null ? Date.now() / 1000 : now;
  const leases = [];
  let probe_consumed_now = false;
  if (delegate_id === ZERO_DELEGATE_ID) _zero_delegate_locked();
  const delegate = _delegate_by_id_locked(delegate_id);
  if (delegate === null || delegate.revoked) return null;
  _expire_leases_locked(now);
  // cancelled queued jobs are dropped on sight (with partial files)
  const cancelled = queue.filter((j) => j.status === "queued" &&
                                        j.cancelled);
  if (cancelled.length) {
    const drop = new Set(cancelled);
    queue = queue.filter((j) => !drop.has(j));
    for (const j of cancelled) {
      _remove_partial_files(j.source, j.origin_id);
    }
  }
  const sources = truthy(delegate.sources) ? delegate.sources
                                           : [...KNOWN_SOURCES];
  let cap = delegate.concurrency || DELEGATE_SOURCE_CONCURRENCY;
  cap = Math.max(1, Math.min(py_int(cap), 8));
  const active = queue.filter((j) =>
    j.delegate_id === delegate_id &&
    ["downloading", "tagging"].includes(j.status));
  const room = Math.min(max_jobs, cap - active.length);
  if (room <= 0) {
    if (cancelled.length) save_json(QUEUE_FILE, queue);
    return [];
  }
  const per_source = {};
  for (const j of active) {
    per_source[j.source] = (per_source[j.source] || 0) + 1;
  }
  for (const j of queue) {
    if (leases.length >= room) break;
    if (j.status !== "queued" || j.cancelled) continue;
    const source = j.source;
    // one-shot probe (1.5.3): candidacy only; consumed after gates
    // pass and the lease is actually assigned.
    const probe_candidate = delegate_id === ZERO_DELEGATE_ID &&
      source === "youtube" && !sources.includes(source) &&
      _zero_youtube_probe.granted && !_zero_youtube_probe.consumed;
    if (!sources.includes(source) && !probe_candidate) continue;
    let source_cap = DELEGATE_SOURCE_CONCURRENCY;
    if (!delegate.is_zero) {
      source_cap = Math.max(DELEGATE_SOURCE_CONCURRENCY, cap);
    }
    if ((per_source[source] || 0) >= source_cap) continue;
    const entry = (delegate.wall || {})[source];
    if (entry && (entry.next_claim_at || 0) > now) continue;
    if (_wall_excluded_locked(delegate, j, now)) continue;
    if (!_source_claimable_locked(delegate, source, now)) continue;
    if (probe_candidate) {
      _zero_youtube_probe.consumed = true;
      probe_consumed_now = true;
    }
    const lease_id = token_hex(16);
    delete j.wall_excluded_delegate_id;
    delete j.wall_excluded_until;
    j.status = "downloading";
    j.delegate_id = delegate_id;
    j.lease_id = lease_id;
    j.lease_expires_at = now + LEASE_SECS;
    j.claimed_at = _iso_from_epoch(now);
    j.claimed_epoch = now;
    per_source[source] = (per_source[source] || 0) + 1;
    leases.push({
      job_id: j.job_id, lease_id,
      expires_at: _iso_from_epoch(now + LEASE_SECS),
      source, origin_id: j.origin_id ?? null,
      title: j.title || "",
      url: j.origin_url || _default_origin_url(source, j.origin_id),
      album: j.album || "",
      artist: j.supplied_artist || "",
      attempt: py_int(j.attempt || 0) + 1,
    });
  }
  const name = delegate.name;
  if (leases.length || cancelled.length) {
    save_queue();
    save_delegates();
    for (const lease of leases) {
      console.log(`delegate: ${name} claimed job ${lease.job_id} ` +
                  `(${lease.source} ${lease.origin_id})`);
    }
    if (probe_consumed_now) {
      console.log("delegate: master one-shot youtube probe consumed " +
                  "(POND_ZERO_YOUTUBE_PROBE); zero youtube claims " +
                  "stop here");
    }
  }
  return leases;
}

function record_delegate_outcome(delegate_id, source, success,
                                 wall = false, now = null) {
  // feed a finished job's outcome into the per-source wall table +
  // pacing cooldown.
  now = now === null ? Date.now() / 1000 : now;
  const cooldown = now + DELEGATE_COOLDOWN_SECS +
    Math.random() * DELEGATE_COOLDOWN_JITTER_SECS;
  const delegate = _delegate_by_id_locked(delegate_id);
  if (delegate === null) return;
  delegate.wall ||= {};
  const entry = delegate.wall[source] ||= _wall_entry();
  entry.next_claim_at = cooldown;
  entry.probing = false;
  if (success) {
    Object.assign(entry, { streak: 0, open_until: 0.0,
      pause: YT_WALL_PAUSE_START,
      last_success_at: _iso_from_epoch(now),
      reported_state: "healthy", reported_cooldown_until: 0.0 });
  } else if (wall) {
    entry.streak = (entry.streak || 0) + 1;
    if (entry.streak >= YT_WALL_THRESHOLD) {
      const pause = entry.pause || YT_WALL_PAUSE_START;
      entry.open_until = now + pause;
      entry.pause = Math.min(pause * 2, YT_WALL_PAUSE_CAP);
      console.log(`delegate: ${delegate.name} walled on ${source}, ` +
                  `pausing ${pause.toFixed(0)}s ` +
                  `(streak ${entry.streak})`);
    }
  }
  if (delegate_id === ZERO_DELEGATE_ID && source === "youtube") {
    if (success) _yt_record_success();
    else _yt_record_failure(wall, now);
    const zero_entry = _sync_zero_wall_locked();
    zero_entry.next_claim_at = cooldown;
    if (success) zero_entry.last_success_at = _iso_from_epoch(now);
  }
  save_delegates();
}

function apply_wall_exclusion(job_id, delegate_id, now = null) {
  // stamp a wall-requeued job with its re-claim exclusion. call
  // AFTER record_delegate_outcome so a breaker trip extends the
  // exclusion to the breaker's open_until.
  now = now === null ? Date.now() / 1000 : now;
  let job = null;
  for (const j of queue) {
    if (j.job_id === job_id) { job = j; break; }
  }
  if (job === null || job.status !== "queued") return;
  let until = now + WALL_EXCLUSION_SECS;
  const delegate = _delegate_by_id_locked(delegate_id);
  if (delegate !== null) {
    const entry = (delegate.wall || {})[job.source] || {};
    until = Math.max(until, entry.open_until || 0);
  }
  job.wall_excluded_delegate_id = delegate_id;
  job.wall_excluded_until = until;
  save_queue();
}

function _staged_paths(job_id) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(job_id) ||
      job_id.includes("..")) return [null, null];
  return [path.join(STAGED_DIR, job_id + ".mp3"),
          path.join(STAGED_DIR, job_id + ".json")];
}

async function _probe_audio(p) {
  // ffprobe a staged artifact: duration seconds when it decodes as
  // audio, else null. the master never registers unverified bytes.
  try {
    const proc = await run(["ffprobe", "-v", "error", "-show_entries",
      "format=duration", "-show_entries", "stream=codec_type",
      "-of", "json", p], 60);
    if (proc.returncode !== 0) return null;
    const info = JSON.parse(proc.stdout || "{}");
    if (!(info.streams || []).some((s) => s.codec_type === "audio")) {
      return null;
    }
    const duration = parseFloat((info.format || {}).duration);
    return duration > 0 ? duration : null;
  } catch { return null; }
}

function _delegate_status_locked(now) {
  _sync_zero_wall_locked();
  const out = [];
  for (const d of delegates) {
    const wall = {};
    for (const source of d.sources || []) {
      const entry = (d.wall || {})[source];
      let cooldown = 0.0;
      if (entry) {
        cooldown = Math.max(entry.open_until || 0,
                            entry.reported_cooldown_until || 0);
      }
      wall[source] = {
        state: _wall_state_name(entry, now),
        streak: (entry || {}).streak || 0,
        cooldown_until: cooldown > now ? _iso_from_epoch(cooldown)
                                       : null,
      };
    }
    const last_seen = d.last_seen_epoch;
    out.push({
      delegate_id: d.delegate_id ?? null,
      name: d.name ?? null,
      online: Boolean(d.is_zero) ||
        (last_seen !== null && last_seen !== undefined &&
         now - last_seen <= DELEGATE_OFFLINE_SECS),
      sources: d.sources || [],
      active_leases: queue.filter((j) =>
        j.delegate_id === d.delegate_id &&
        ["downloading", "tagging"].includes(j.status)).length,
      is_zero: Boolean(d.is_zero),
      revoked: Boolean(d.revoked),
      wall,
    });
  }
  return out;
}

async function process_job(job) {
  const job_id = job.job_id;
  const source = job.source;
  const origin_id = job.origin_id;
  const tmpdir = path.join(TMP_DIR, job_id);
  try {
    set_job(job_id, { status: "downloading" });
    _check_cancelled(job_id);
    fs.mkdirSync(tmpdir, { recursive: true });
    let lyrics_plain = "";
    let lyrics_synced = "";
    let raw_title = job.title || "";
    let uploader = "";
    let artist, title, album, date, genre, thumb, origin_url, info;
    let stem, subdir, mp3_path, cover_url, jpg_path;
    // suno visibility at ingest (2.1.0, oz 2027-01-01): la.playa
    // groups public pond-added suno with the published section and
    // keeps private takes (the simlish set) in suno-added. the
    // clip api's is_public is the authority; unknown stays null.
    let suno_public = null;
    if (source === "suno") {
      // suno: public clip API + no-credit decrypt route
      const clip_id = origin_id;
      const clip = await suno_clip(clip_id);
      suno_public = typeof clip.is_public === "boolean"
        ? clip.is_public : null;
      const md = clip.metadata || {};
      artist = clip.display_name || clip.handle || "";
      title = clip.title || "";
      raw_title = title;
      uploader = artist;
      album = job.album || "";
      date = (clip.created_at || "").slice(0, 4);
      genre = (md.tags || "").trim();
      lyrics_plain = (md.prompt || "").trim();
      thumb = clip.image_large_url || clip.image_url;
      origin_url = "https://suno.com/song/" + clip_id;
      info = { duration: md.duration ?? null };
      if (library.some((e) => e.id === "suno:" + clip_id)) {
        throw new Error("already in library");
      }
      if (seed_clip_ids().has(clip_id)) {
        throw new Error("already in seed library");
      }
      stem = sanitize(`${artist || "Unknown Artist"} - ` +
                      `${title || clip_id} [${clip_id}]`);
      subdir = SUNO_DIR;
      fs.mkdirSync(subdir, { recursive: true });
      mp3_path = path.join(subdir, stem + ".mp3");
      if (!fs.existsSync(mp3_path)) {
        await pace("suno", [2.0, 5.0], `Suno stream for ${clip_id}`);
        const enc = await fetch_with_retry(
          SUNO_STREAM.replace("%s", clip_id), `Suno stream ${clip_id}`,
          { headers: { "User-Agent": SUNO_UA }, expect_json: false,
            timeout: 120 });
        const rights = await suno_rights(clip_id);
        const plain = suno_decrypt(enc, rights, clip_id);
        const tmp_m4a = path.join(tmpdir, "audio.m4a");
        fs.writeFileSync(tmp_m4a, plain);
        const p = await run(["ffmpeg", "-y", "-v", "error", "-i",
          tmp_m4a, "-vn", "-codec:a", "libmp3lame", "-b:a", "192k",
          mp3_path], 300);
        if (p.returncode !== 0 || !fs.existsSync(mp3_path)) {
          throw new Error("ffmpeg failed: " +
                          (p.stderr || "").slice(0, 200));
        }
      }
      fs.chmodSync(mp3_path, 0o644);
      [cover_url, jpg_path] = await fetch_cover(thumb, subdir, stem,
                                                tmpdir, source);
    } else {
      const url = source === "youtube"
        ? "https://www.youtube.com/watch?v=" + origin_id
        : job.origin_url || ("https://soundcloud.com/" + origin_id);
      // 1. download best audio + metadata. no --no-warnings: the
      // warnings name the real cause when youtube walls the box.
      const out_tmpl = path.join(tmpdir, "audio.%(ext)s");
      const cmd = [YTDLP, "--no-playlist", ...YTDLP_FLAGS,
                   ..._ytdlp_proxy_flags(source),
                   "-f", "bestaudio/best", "--write-info-json",
                   "-o", out_tmpl, url];
      let p = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          p = await run(cmd, 600);
        } catch (e) {
          if (e instanceof TimeoutExpired) {
            throw new Error("download timed out");
          }
          throw e;
        }
        const err = (p.stderr || "").toLowerCase();
        if (p.returncode === 0 ||
            (!err.includes("429") &&
             !err.includes("too many requests"))) break;
        const wait = 10.0 * (2 ** attempt);
        console.log(`rate-limit: yt-dlp download 429, sleeping ` +
                    `${wait.toFixed(1)}s (attempt ${attempt + 1}/3)`);
        await sleep(wait);
      }
      // a cancel that landed while yt-dlp ran aborts here.
      _check_cancelled(job_id);
      if (p.returncode !== 0) {
        const lines = (p.stderr || "").split("\n")
          .map((ln) => ln.trim()).filter(Boolean);
        for (const ln of lines) {
          if (ln.startsWith("WARNING:") || ln.startsWith("ERROR:")) {
            console.log(`yt-dlp: ${ln.slice(0, 300)}`);
          }
        }
        const warn = lines.find((ln) => ln.startsWith("WARNING:")) || "";
        const err = lines.length ? lines[lines.length - 1]
                                 : "yt-dlp failed";
        let msg = "download failed: " + err.slice(0, 160);
        if (warn) msg += " | " + warn.slice(0, 120);
        throw new Error(msg.slice(0, 290));
      }
      const info_path = path.join(tmpdir, "audio.info.json");
      info = {};
      if (fs.existsSync(info_path)) {
        info = JSON.parse(fs.readFileSync(info_path, "utf8"));
      }
      let audio_file = null;
      for (const fn of fs.readdirSync(tmpdir)) {
        if (fn.startsWith("audio.") && !fn.endsWith(".info.json")) {
          audio_file = path.join(tmpdir, fn);
          break;
        }
      }
      if (!audio_file) throw new Error("no audio file downloaded");

      // 2. native metadata
      raw_title = info.title || raw_title;
      uploader = info.uploader || "";
      if (source === "youtube") {
        [artist, title] = split_artist_title(info.title || "",
                                             info.uploader || "");
        album = "";
        date = (info.upload_date || "").slice(0, 4);
        genre = "";
        thumb = info.thumbnail;
        origin_url = url;
      } else {
        artist = info.artist || info.uploader || "";
        title = info.title || "";
        album = info.album || "";
        date = (info.upload_date || "").slice(0, 4);
        genre = info.genre || "";
        thumb = info.thumbnail;
        origin_url = info.webpage_url || url;
      }

      // 3. ffmpeg -> mp3 192k, final filename
      stem = sanitize(`${artist || "Unknown Artist"} - ` +
                      `${title || origin_id} [${origin_id}]`);
      subdir = source === "youtube" ? YT_DIR : SC_DIR;
      fs.mkdirSync(subdir, { recursive: true });
      mp3_path = path.join(subdir, stem + ".mp3");
      if (!fs.existsSync(mp3_path)) {
        const p2 = await run(["ffmpeg", "-y", "-v", "error", "-i",
          audio_file, "-vn", "-codec:a", "libmp3lame", "-b:a",
          "192k", mp3_path], 300);
        if (p2.returncode !== 0 || !fs.existsSync(mp3_path)) {
          throw new Error("ffmpeg failed: " +
                          (p2.stderr || "").slice(0, 200));
        }
      }
      fs.chmodSync(mp3_path, 0o644);

      // 4. cover art
      [cover_url, jpg_path] = await fetch_cover(thumb, subdir, stem,
                                                tmpdir, source);
    }

    // 5. tagging: the correction pass (1.5.0), once, right after
    // download. a cancel during download/ffmpeg aborts here.
    _check_cancelled(job_id);
    set_job(job_id, { status: "tagging" });
    let duration = null;
    const probed = await _probe_audio(mp3_path);
    duration = probed !== null ? Math.trunc(probed)
                               : (info.duration ?? null);
    const correction = await correct_tags({
      source, origin_id, raw_title, uploader,
      native_artist: artist, native_title: title,
      native_album: album, native_date: date, native_genre: genre,
      supplied: { artist: job.supplied_artist ?? null,
                  title: job.supplied_title ?? null,
                  album: job.supplied_album || album },
      mp3_path, duration });
    const tags = correction.tags;
    const tag_source = correction.tag_source;
    set_job(job_id, { tag_source });
    // filename follows corrected tags (best-effort rename)
    const new_stem = sanitize(`${tags.artist || "Unknown Artist"} - ` +
      `${tags.title || origin_id} [${origin_id}]`);
    if (new_stem !== stem) {
      const new_mp3 = path.join(subdir, new_stem + ".mp3");
      if (!fs.existsSync(new_mp3)) {
        try {
          fs.renameSync(mp3_path, new_mp3);
          mp3_path = new_mp3;
          if (jpg_path && fs.existsSync(jpg_path)) {
            const new_jpg = path.join(subdir, new_stem + ".jpg");
            fs.renameSync(jpg_path, new_jpg);
            jpg_path = new_jpg;
            if (cover_url) {
              cover_url = cover_url.slice(
                0, cover_url.lastIndexOf("/")) + "/" +
                py_quote(new_stem + ".jpg");
            }
          }
          stem = new_stem;
        } catch {}
      }
    }

    // lyrics: suno from metadata; yt/sc via LRCLIB (youtube
    // auto-captions as best-effort fallback)
    if (source !== "suno") {
      const lr = await lrclib_lookup(tags.artist || artist,
                                     tags.title || title, duration);
      if (lr) {
        lyrics_plain = lr.plain;
        lyrics_synced = lr.synced;
        console.log(`lyrics: LRCLIB hit for ${tags.artist} - ` +
          `${tags.title} (${lyrics_plain.length} plain chars, ` +
          `${lyrics_synced ? lyrics_synced.split("\n").length : 0} ` +
          "synced lines)");
      } else if (source === "youtube") {
        const cap = await yt_auto_caption_lyrics(origin_id);
        if (cap) {
          lyrics_plain = cap;
          console.log(`lyrics: YouTube auto-captions for ${origin_id}`);
        }
      }
    }

    // id3 write (id3.mjs, was mutagen EasyID3 + COMM/USLT)
    const set = {};
    if (tags.title) set.TIT2 = tags.title;
    if (tags.artist) set.TPE1 = tags.artist;
    set.TALB = tags.album || "";
    if (tags.date) set.TDRC = tags.date;
    if (tags.genre) set.TCON = tags.genre;
    write_id3_file(mp3_path, { set, comm: origin_url,
      uslt: lyrics_plain ? lyrics_plain : undefined });

    const entry = {
      id: { youtube: "yt:", soundcloud: "sc:",
            suno: "suno:" }[source] + origin_id,
      title: tags.title || title || origin_id,
      artist: tags.artist || artist || "",
      album: tags.album || album || "",
      duration,
      audio_url: AUDIO_HOST + { youtube: "/youtube/",
        soundcloud: "/soundcloud/", suno: "/suno-added/" }[source] +
        py_quote(path.basename(mp3_path)),
      cover_url,
      added_at: now_iso(),
      origin_url,
      source,
      suno_public: source === "suno" ? suno_public : null,
      lyrics: lyrics_plain,
      synced_lyrics: lyrics_synced,
      tag_source,
      tag_confidence: correction.tag_confidence,
      tag_review: correction.tag_review,
      mb_recording_id: correction.mb_recording_id,
      acoustid_id: correction.acoustid_id,
      supplied_artist: correction.supplied_artist,
      origin: job.origin || job.requester || null,
      source_playlist: job.source_playlist ?? null,
      manual_fields: [],
      year: /^\d{4}$/.test((tags.date || "").slice(0, 4))
        ? parseInt(tags.date.slice(0, 4), 10) : null,
      track_number: null,
    };
    // last gate: a cancel during tagging leaves no finished entry.
    _check_cancelled(job_id);
    if (!library.some((e) => e.id === entry.id)) library.push(entry);
    _ledger_record_present_locked(entry);
    save_library();
    save_ledger();
    set_job(job_id, { status: "done", finished_at: now_iso(),
                      tag_source, completed_sha: null });
    record_delegate_outcome(job.delegate_id || ZERO_DELEGATE_ID,
                            source, true);
  } catch (e) {
    if (e instanceof _Cancelled) {
      queue = queue.filter((j) => j.job_id !== job_id);
      save_queue();
      _remove_partial_files(source, origin_id);
      record_delegate_outcome(job.delegate_id || ZERO_DELEGATE_ID,
                              source, false, false);
      console.log(`cancelled: job ${job_id} abandoned`);
    } else {
      // failure semantics (1.4.0): wall failure requeues without
      // consuming an attempt; ordinary failure consumes one of
      // MAX_JOB_ATTEMPTS, then failed.
      const wall = source === "youtube" &&
        _is_youtube_wall(String(e.message || e));
      const attempts = py_int(job.attempt || 0);
      const err_text = String(e.message || e).slice(0, 300);
      let disposition;
      if (wall) {
        set_job(job_id, { status: "queued", error: err_text,
          finished_at: null, delegate_id: null, lease_id: null,
          lease_expires_at: null });
        disposition = "requeued (wall)";
      } else if (attempts + 1 >= MAX_JOB_ATTEMPTS) {
        set_job(job_id, { status: "failed", error: err_text,
          finished_at: now_iso(), attempt: attempts + 1,
          delegate_id: null, lease_id: null,
          lease_expires_at: null });
        disposition = "failed";
      } else {
        set_job(job_id, { status: "queued", error: err_text,
          finished_at: null, attempt: attempts + 1,
          delegate_id: null, lease_id: null,
          lease_expires_at: null });
        disposition = `requeued (attempt ${attempts + 1})`;
      }
      console.log(`job ${job_id} ${disposition}: ` +
                  String(e.message || e).slice(0, 200));
      record_delegate_outcome(job.delegate_id || ZERO_DELEGATE_ID,
                              source, false, wall);
      if (wall) {
        apply_wall_exclusion(job_id,
                             job.delegate_id || ZERO_DELEGATE_ID);
      }
      // no ledger write on failure; clean partial output.
      _remove_partial_files(source, origin_id);
    }
  } finally {
    fs.rmSync(tmpdir, { recursive: true, force: true });
  }
}

async function worker_loop() {
  // delegate-zero: the master's own workers claim through the same
  // claim_jobs path as external delegates.
  while (true) {
    const leases = claim_jobs(ZERO_DELEGATE_ID, 1) || [];
    if (!leases.length) {
      await sleep(2);
      continue;
    }
    const job = find_job(leases[0].job_id);
    if (job === null) continue;
    // keep delegate-zero's lease alive while process_job runs
    const renewer = setInterval(() => {
      for (const j of queue) {
        if (j.job_id === job.job_id &&
            j.lease_id === leases[0].lease_id) {
          j.lease_expires_at = Date.now() / 1000 + LEASE_SECS;
        }
      }
      save_queue();
    }, (LEASE_SECS / 2) * 1000);
    try {
      await process_job(job);
    } finally { clearInterval(renewer); }
    console.log("rate-limit: sleeping 5.0s cooldown before next job");
    await sleep(5);
  }
}

function _default_origin_url(source, origin_id) {
  if (source === "youtube") {
    return "https://www.youtube.com/watch?v=" + origin_id;
  }
  if (source === "suno") return "https://suno.com/song/" + origin_id;
  return "https://soundcloud.com/" + origin_id;
}

function _validate_batch_entries(data) {
  // [source, entries, error]. one source per batch (required,
  // known), entries non-empty list of at most BATCH_ENTRIES_MAX
  // dicts with non-empty string id. title/url/album/artist
  // optional strings; url defaults per source. duplicates are
  // classified by _plan_enqueue, not rejected here.
  const source = data.source;
  if (!KNOWN_SOURCES.includes(source)) {
    return [null, null,
            "source must be one of: " + KNOWN_SOURCES.join(", ")];
  }
  const raw = data.entries;
  if (!Array.isArray(raw) || !raw.length) {
    return [null, null, "entries must be a non-empty list"];
  }
  if (raw.length > BATCH_ENTRIES_MAX) {
    return [null, null,
            `entries list too large (max ${BATCH_ENTRIES_MAX})`];
  }
  const entries = [];
  for (let i = 0; i < raw.length; i++) {
    const e = raw[i];
    if (!e || typeof e !== "object" || Array.isArray(e)) {
      return [null, null, `entries[${i}] must be an object`];
    }
    let origin_id = e.id;
    if (typeof origin_id !== "string" || !origin_id.trim()) {
      return [null, null,
              `entries[${i}].id must be a non-empty string`];
    }
    origin_id = origin_id.trim();
    const entry = { id: origin_id };
    for (const field of ["title", "url", "album", "artist"]) {
      let value = e[field];
      if (value === null || value === undefined) value = "";
      if (typeof value !== "string") {
        return [null, null, `entries[${i}].${field} must be a string`];
      }
      entry[field] = value;
    }
    if (!entry.url) entry.url = _default_origin_url(source, origin_id);
    entries.push(entry);
  }
  return [source, entries, null];
}

function _plan_enqueue(entries, source, present_keys, active_keys,
                       seed_ids, deleted, explicit) {
  // classify one submission's entries BEFORE the batch cap applies.
  // explicit bypasses the tombstone skip only for a single-entry
  // submission. returns [to_queue, counts].
  const bypass_deleted = Boolean(explicit) && entries.length === 1;
  const to_queue = [];
  let skipped = 0;
  let skipped_present = 0;
  let truncated = 0;
  const skipped_deleted = [];
  const seen = new Set();
  for (const e of entries) {
    const origin_id = e.id;
    if (!origin_id) { skipped += 1; continue; }
    const key = source + "\0" + origin_id;
    if (seen.has(key)) { skipped += 1; continue; }
    seen.add(key);
    if (present_keys.has(key) || seed_ids.has(origin_id)) {
      skipped += 1;
      skipped_present += 1;
      continue;
    }
    if (active_keys.has(key)) { skipped += 1; continue; }
    const tombstone = deleted.get(key);
    if (tombstone !== undefined && !bypass_deleted) {
      skipped += 1;
      skipped_deleted.push({
        id: origin_id,
        title: tombstone.title || e.title || "",
        source,
        origin_url: tombstone.origin_url || e.url || "",
      });
      continue;
    }
    if (to_queue.length >= PLAYLIST_BATCH_CAP) {
      truncated += 1;
      continue;
    }
    to_queue.push(e);
  }
  const counts = { queued: to_queue.length, skipped,
                   skipped_present, truncated, skipped_deleted };
  return [to_queue, counts];
}

function _write_id3(mp3_path, fields) {
  // write ID3 frames for the given tag fields. empty/null clears
  // album/year/track_number/lyrics frames. throws on failure.
  const set = {};
  const del = [];
  const frame_for = { artist: "TPE1", title: "TIT2", album: "TALB" };
  for (const key of ["artist", "title", "album"]) {
    if (key in fields) {
      if (fields[key]) set[frame_for[key]] = fields[key];
      else del.push(frame_for[key]);
    }
  }
  if ("year" in fields) {
    if (fields.year) set.TDRC = String(fields.year);
    else del.push("TDRC", "TYER");
  }
  if ("track_number" in fields) {
    if (fields.track_number) set.TRCK = String(fields.track_number);
    else del.push("TRCK");
  }
  const ops = { set, del };
  if ("lyrics" in fields) {
    ops.uslt = fields.lyrics ? fields.lyrics : null;
  }
  write_id3_file(mp3_path, ops);
}

function _read_id3(mp3_path) {
  // read back the editable ID3 fields; {} when unreadable.
  try {
    const f = read_id3_fields(fs.readFileSync(mp3_path));
    const date = f.date || "";
    const track = f.tracknumber || "";
    return {
      artist: f.artist || "", title: f.title || "",
      album: f.album || "",
      year: /^\d{4}/.test(date.slice(0, 4))
        ? parseInt(date.slice(0, 4), 10) : null,
      track_number: /^\d+$/.test(track.split("/")[0])
        ? parseInt(track.split("/")[0], 10) : null,
      lyrics: f.lyrics || "",
    };
  } catch { return {}; }
}

// ---------------------------------------------------------------- tags api
const TAG_EDIT_FIELDS = ["artist", "title", "album", "year",
                         "track_number", "lyrics"];
const TAG_BULK_FIELDS = ["artist", "album"];
const TAG_BULK_MAX_IDS = 500;
const RETAG_MAX_IDS = 5000;

function entry_file_path(url) {
  // resolve a stored audio/cover URL to a disk path inside the
  // audio dir (known prefix, plain basename, inside subdir), or
  // null. the URL comes from the library entry, still validated.
  if (!url) return null;
  let path_;
  try { path_ = urlparse(url).path; } catch { return null; }
  const prefix_dirs = { "/youtube/": YT_DIR, "/soundcloud/": SC_DIR,
                        "/suno-added/": SUNO_DIR };
  for (const [prefix, subdir] of Object.entries(prefix_dirs)) {
    if (path_.startsWith(prefix)) {
      const name = unquote(path_.slice(prefix.length));
      if (!name || name.includes("/") || name === "." ||
          name === "..") return null;
      const full = path.join(subdir, name);
      if (path.dirname(full) !== subdir) return null;
      return full;
    }
  }
  return null;
}

function _validate_tag_fields(data, allowed) {
  // [fields, error]. unknown fields rejected. strings trimmed;
  // empty clears album/lyrics, artist/title stay non-empty. year
  // int or 'yyyy'; track_number int >= 1; bools are not ints.
  if (!data || typeof data !== "object" || Array.isArray(data) ||
      !Object.keys(data).length) {
    return [null, "no tag fields supplied"];
  }
  const unknown = Object.keys(data).filter((k) => !allowed.includes(k));
  if (unknown.length) {
    return [null, "unknown field(s): " + unknown.sort().join(", ")];
  }
  const fields = {};
  for (const [key, value0] of Object.entries(data)) {
    let value = value0;
    if (["artist", "title", "album"].includes(key)) {
      if (typeof value !== "string") {
        return [null, `${key} must be a string`];
      }
      value = value.trim();
      if (value.length > 300) {
        return [null, `${key} too long (max 300)`];
      }
      if (["artist", "title"].includes(key) && !value) {
        return [null, `${key} must stay non-empty`];
      }
      fields[key] = value;
    } else if (key === "lyrics") {
      if (typeof value !== "string") {
        return [null, "lyrics must be a string"];
      }
      if (value.length > 200000) {
        return [null, "lyrics too long (max 200000)"];
      }
      fields[key] = value;
    } else if (key === "year") {
      if (value === null || value === "") fields[key] = null;
      else if (typeof value === "boolean") {
        return [null, "year must be an int or yyyy string"];
      } else if (is_int(value)) {
        if (!(value >= 1000 && value <= 9999)) {
          return [null, "year out of range"];
        }
        fields[key] = value;
      } else if (typeof value === "string" &&
                 /^\d{4}$/.test(value.trim())) {
        fields[key] = parseInt(value.trim(), 10);
      } else return [null, "year must be an int or yyyy string"];
    } else if (key === "track_number") {
      if (value === null || value === "") fields[key] = null;
      else if (typeof value === "boolean" || !is_int(value) ||
               !(value >= 1 && value <= 999)) {
        return [null, "track_number must be an int 1-999"];
      } else fields[key] = value;
    }
  }
  return [fields, null];
}

function apply_tag_edit(lib_id, fields, manual = true) {
  // atomically apply tag fields to one library track: ID3 write
  // (temp copy, write, read-back verify, replace) and library
  // update both land or neither. synchronous: no await inside, so
  // the section is atomic on the event loop (python's
  // _tag_write_lock). returns [entry_copy, null] or
  // [null, [code, error]].
  let entry = null;
  for (const e of library) {
    if (e.id === lib_id) { entry = e; break; }
  }
  if (entry === null) return [null, [404, "not in library"]];
  const before = { ...entry };
  const mp3_path = entry_file_path(before.audio_url);
  if (!mp3_path || !fs.existsSync(mp3_path)) {
    return [null, [500, "audio file not found; entry left alone"]];
  }
  const tmp_path = mp3_path + ".tagtmp-" + token_hex(6);
  const backup_path = mp3_path + ".tagbak-" + token_hex(6);
  try {
    fs.copyFileSync(mp3_path, tmp_path);
    _write_id3(tmp_path, fields);
    const readback = _read_id3(tmp_path);
    for (const [key, value] of Object.entries(fields)) {
      if (readback[key] !== value) {
        throw new Error(`id3 verify mismatch on ${key}`);
      }
    }
    fs.copyFileSync(mp3_path, backup_path);
    fs.renameSync(tmp_path, mp3_path);
    let updated;
    try {
      let live = null;
      for (const e of library) {
        if (e.id === lib_id) { live = e; break; }
      }
      if (live === null) throw new Error("entry vanished mid-edit");
      for (const [key, value] of Object.entries(fields)) {
        live[key] = value;
      }
      if (manual) {
        const mf = new Set(live.manual_fields || []);
        for (const k of Object.keys(fields)) mf.add(k);
        live.manual_fields = [...mf].sort();
        live.tag_source = "manual";
        live.edited_at = now_iso();
      }
      updated = { ...live };
      save_library();
    } catch (e) {
      fs.renameSync(backup_path, mp3_path);
      for (const e2 of library) {
        if (e2.id === lib_id) {
          for (const k of Object.keys(e2)) delete e2[k];
          Object.assign(e2, before);
        }
      }
      throw e;
    }
    return [updated, null];
  } catch (e) {
    return [null, [500, "tag write failed: " +
                        String(e.message || e).slice(0, 200)]];
  } finally {
    for (const p of [tmp_path, backup_path]) {
      try { if (fs.existsSync(p)) fs.unlinkSync(p); } catch {}
    }
  }
}

// ---- manual retag jobs ----
let _retag_jobs = {};

function _load_retag_jobs() {
  const data = load_json(RETAG_JOBS_FILE, {});
  if (data && typeof data === "object" && !Array.isArray(data)) {
    _retag_jobs = data;
    for (const job of Object.values(_retag_jobs)) {
      if (["queued", "running"].includes(job.state)) {
        // restart mid-retag: manual-only, does not resume itself.
        job.state = "interrupted";
      }
    }
  }
}

function _save_retag_jobs() {
  const jobs = Object.values(_retag_jobs)
    .sort((a, b) => cmp_str(b.created_at || "", a.created_at || ""))
    .slice(0, 20);
  try {
    save_json(RETAG_JOBS_FILE,
              Object.fromEntries(jobs.map((j) => [j.job_id, j])));
  } catch {}
}

async function _retag_one(entry, force, dry_run) {
  const lib_id = entry.id;
  const [prefix_source, origin_id] = _split_library_id(lib_id);
  const source = entry.source || prefix_source;
  const manual_fields = entry.manual_fields || [];
  const manual = {};
  for (const f of manual_fields) {
    if (["artist", "title", "album"].includes(f)) {
      manual[f] = entry[f] ?? null;
    }
  }
  const mp3_path = entry_file_path(entry.audio_url);
  const correction = await correct_tags({
    source, origin_id, raw_title: entry.title || "",
    uploader: entry.artist || "",
    native_artist: entry.artist || "",
    native_title: entry.title || "",
    native_album: entry.album || "",
    supplied: { artist: entry.supplied_artist ?? null },
    manual, mp3_path, duration: entry.duration ?? null, force });
  const tags = correction.tags;
  const proposed = {};
  for (const field of ["artist", "title", "album"]) {
    if (tags[field] !== (entry[field] || "")) {
      proposed[field] = tags[field];
    }
  }
  let blocked = [];
  if (truthy(manual) && !force) {
    const auto = await correct_tags({
      source, origin_id, raw_title: entry.title || "",
      uploader: entry.artist || "",
      native_artist: entry.artist || "",
      native_title: entry.title || "",
      native_album: entry.album || "",
      supplied: { artist: entry.supplied_artist ?? null },
      manual: {}, mp3_path: null,
      duration: entry.duration ?? null, force,
      allow_network: false });
    for (const field of Object.keys(manual)) {
      if (auto.tags[field] !== entry[field]) blocked.push(field);
    }
  }
  const result = { id: lib_id, category: correction.category,
    tag_source: correction.tag_source,
    tag_confidence: correction.tag_confidence,
    tag_review: correction.tag_review, proposed,
    blocked_manual: blocked, changed: false, error: null };
  if (mp3_path && fs.existsSync(mp3_path)) {
    const id3 = _read_id3(mp3_path);
    const div = {};
    for (const f of ["artist", "title", "album"]) {
      if ((id3[f] || "") !== (entry[f] || "")) {
        div[f] = { id3: id3[f] ?? null, library: entry[f] ?? null };
      }
    }
    if (truthy(div)) result.id3_divergence = div;
  }
  if (dry_run || (!truthy(proposed) && !result.id3_divergence)) {
    if (blocked.length && !truthy(proposed)) {
      result.category = "manual-excluded";
    }
    return result;
  }
  const fields = { ...proposed };
  if (result.id3_divergence) {
    for (const field of ["artist", "title", "album"]) {
      fields[field] = tags[field];
    }
    result.id3_sync = true;
  }
  const [, err] = apply_tag_edit(lib_id, fields, false);
  if (err) {
    result.error = err[1];
    return result;
  }
  for (const e of library) {
    if (e.id === lib_id) {
      e.tag_source = correction.tag_source;
      e.tag_confidence = correction.tag_confidence;
      e.tag_review = correction.tag_review;
      if (correction.mb_recording_id) {
        e.mb_recording_id = correction.mb_recording_id;
      }
      if (correction.acoustid_id) {
        e.acoustid_id = correction.acoustid_id;
      }
      if (correction.supplied_artist) {
        e.supplied_artist = correction.supplied_artist;
      }
    }
  }
  save_library();
  result.changed = true;
  return result;
}

async function _run_retag_job(job_id) {
  const job = _retag_jobs[job_id];
  if (!job) return;
  job.state = "running";
  _save_retag_jobs();
  for (const lib_id of job._ids) {
    let entry = null;
    for (const e of library) {
      if (e.id === lib_id) { entry = { ...e }; break; }
    }
    let result;
    if (entry === null) {
      result = { id: lib_id, category: "error", changed: false,
                 error: "not in library", proposed: {},
                 blocked_manual: [] };
    } else {
      try {
        result = await _retag_one(entry, job.force, job.dry_run);
      } catch (e) {
        result = { id: lib_id, category: "error", changed: false,
                   error: String(e.message || e).slice(0, 200),
                   proposed: {}, blocked_manual: [] };
      }
    }
    job.results.push(result);
    job.done += 1;
    if (result.changed ||
        (job.dry_run && truthy(result.proposed))) job.changed += 1;
    if (truthy(result.blocked_manual)) job.skipped_manual += 1;
    if (result.error) job.errors += 1;
    if (result.tag_review) job.flagged_review += 1;
    const cat = result.category || "unchanged";
    job.categories[cat] = (job.categories[cat] || 0) + 1;
    _save_retag_jobs();
  }
  job.state = "done";
  job.finished_at = now_iso();
  _save_retag_jobs();
}

function start_retag(ids, force = false, dry_run = false) {
  // [job, null] or [null, error]. one retag at a time.
  for (const job of Object.values(_retag_jobs)) {
    if (["queued", "running"].includes(job.state)) {
      return [null, "retag already running: " + job.job_id];
    }
  }
  const job_id = "retag-" + token_hex(6);
  const job = { job_id, state: "queued", done: 0, total: ids.length,
    changed: 0, skipped_manual: 0, errors: 0, flagged_review: 0,
    categories: {}, force: Boolean(force), dry_run: Boolean(dry_run),
    created_at: now_iso(), finished_at: null, results: [],
    _ids: [...ids] };
  _retag_jobs[job_id] = job;
  _save_retag_jobs();
  _run_retag_job(job_id).catch((e) =>
    console.log(`retag job ${job_id} failed: ${e}`));
  return [job, null];
}

function retag_job_view(job) {
  const out = {};
  for (const k of ["job_id", "state", "done", "total", "changed",
                   "skipped_manual", "errors", "flagged_review",
                   "categories", "force", "dry_run", "created_at",
                   "finished_at", "results"]) {
    out[k] = job[k] ?? null;
  }
  return out;
}

// ---------------------------------------------------------------- HTTP
// cors allowlist from CORS_ORIGINS; `*` glob = one dns label.
const _DEFAULT_CORS_ORIGINS = [
  "https://tunes.casuconsulto.click",
  "https://audio.casuconsulto.click",
  "https://player-phi-ochre.vercel.app",
  "https://player-*.vercel.app",
];

function _origin_regex(origins) {
  const parts = [];
  for (let o of origins) {
    o = o.trim();
    if (o) parts.push(re_escape(o).replace(/\\\*/g, "[a-z0-9-]+"));
  }
  return new RegExp("^(" + parts.join("|") + ")$");
}

const _cors_origins = ENV.CORS_ORIGINS || "";
const ALLOWED_ORIGIN_RE = _origin_regex(
  _cors_origins.split(",").filter((o) => o.trim()).length
    ? _cors_origins.split(",").filter((o) => o.trim())
    : _DEFAULT_CORS_ORIGINS);

// request context: the Handler shape the route functions use.
class Ctx {
  constructor(req) {
    this.req = req;
    this.command = req.method;
    this.headers = req.headers;
    const u = new URL(req.url);
    this.path = u.pathname;
    this.qs = parse_qs(u.search.replace(/^\?/, ""));
    this._session = null;
    this._body_cache = undefined;
    this._raw_cache = undefined;
  }
  _cors_headers(headers) {
    const origin = this.headers.get("origin") || "";
    if (origin && ALLOWED_ORIGIN_RE.test(origin)) {
      headers.set("Access-Control-Allow-Origin", origin);
      headers.set("Access-Control-Allow-Credentials", "true");
      headers.set("Vary", "Origin");
    }
  }
  _json(code, obj, extra_headers = null) {
    const body = py_json_dumps(obj);
    const headers = new Headers();
    this._cors_headers(headers);
    headers.set("Content-Type", "application/json");
    if (extra_headers) {
      for (const [k, v] of Object.entries(extra_headers)) {
        headers.set(k, v);
      }
    }
    return new Response(body, { status: code, headers });
  }
  async _raw_body() {
    if (this._raw_cache === undefined) {
      this._raw_cache = Buffer.from(await this.req.arrayBuffer());
    }
    return this._raw_cache;
  }
  async _body() {
    if (this._body_cache === undefined) {
      const raw = await this._raw_body();
      try {
        this._body_cache = JSON.parse(raw.toString("utf8") || "{}");
      } catch { this._body_cache = {}; }
      if (!this._body_cache || typeof this._body_cache !== "object") {
        // python: json.loads may return a list/str; handlers call
        // .get on it and 500. keep the value; _body_dict guards.
      }
    }
    return this._body_cache;
  }
  async _require_auth(scope = null) {
    // [ok, response_when_refused]. machine bearer passes; a human
    // session needs scope (when named) + csrf on mutations.
    const [who, sess] = await principal(this);
    if (who === "machine") return [true, null];
    if (sess && (scope === null ||
        oidc_auth.OIDCClient.require_scope(sess, scope))) {
      if (this.command === "GET" ||
          oidc_auth.OIDCClient.csrf_ok(
            sess, this.headers.get("x-csrf-token"))) {
        this._session = sess;
        return [true, null];
      }
      await this._body();
      return [false, this._json(403, { error: "csrf required" })];
    }
    await this._body();
    if (sess) {
      return [false, this._json(403,
        { error: (scope || "auth") + " required" })];
    }
    return [false, this._json(401, { error: "unauthorized",
                                     login_url: "/login" })];
  }
  _send_headers(status, header_list, body = "") {
    const headers = new Headers();
    this._cors_headers(headers);
    for (const [k, v] of header_list) headers.append(k, v);
    return new Response(body, { status, headers });
  }
  async _session_info() {
    const [who, sess] = await principal(this);
    return { ok: true, authed: who !== null, who,
             principal_id: sess ? sess.principal_id : null,
             username: sess ? (sess.username ?? null) : null,
             scopes: sess ? (sess.scopes ?? null) : [],
             csrf: sess ? (sess.csrf ?? null) : null,
             login_url: "/login" };
  }
  _reject_delegate_bearer(path_) {
    // a delegate token is scoped to /api/delegate/* only.
    if (path_.startsWith("/api/delegate/")) return null;
    if (_delegate_for_token(_bearer_token(this)) !== null) {
      return this._json(401,
        { error: "delegate token not valid here" });
    }
    return null;
  }
}

function _library_events(ctx) {
  // sse delta stream (1.8.0). ?epoch=&since= or Last-Event-ID
  // 'epoch:version'. replay=1 closes after retained deltas.
  const qs = ctx.qs;
  let epoch = (qs.epoch || [""])[0];
  let since_raw = (qs.since || [""])[0];
  const last_id = ctx.headers.get("last-event-id") || "";
  if (last_id.includes(":")) {
    const i = last_id.lastIndexOf(":");
    epoch = last_id.slice(0, i);
    since_raw = last_id.slice(i + 1);
  }
  let since;
  try { since = py_int(since_raw); } catch { since = -1; }
  const headers = new Headers();
  ctx._cors_headers(headers);
  headers.set("Content-Type", "text/event-stream");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Accel-Buffering", "no");
  const replay = (qs.replay || [""])[0] === "1";
  let wake = null;
  let closed = false;
  const stream = new ReadableStream({
    async start(controller) {
      const enc = new TextEncoder();
      const send = (event, data, event_id = null) => {
        const lines = [];
        if (event_id) lines.push("id: " + event_id);
        lines.push("event: " + event);
        lines.push("data: " + py_json_dumps(data));
        controller.enqueue(enc.encode(lines.join("\n") + "\n\n"));
      };
      try {
        let [events, resync] = library_events_since(epoch, since);
        if (resync) {
          send("resync", { reason: resync, epoch: LIBRARY_EPOCH });
          controller.close();
          return;
        }
        send("hello", { epoch: LIBRARY_EPOCH, version: since,
                        ttl_seconds: LIBRARY_SNAPSHOT_TTL });
        if (replay) {
          for (const e of events) {
            send("delta", e, `${e.epoch}:${e.version}`);
          }
          controller.close();
          return;
        }
        let cursor = since;
        while (!closed) {
          for (const e of events) {
            send("delta", e, `${e.epoch}:${e.version}`);
            cursor = e.version;
          }
          await new Promise((resolve) => {
            const timer = setTimeout(resolve,
                                     LIBRARY_SSE_HEARTBEAT * 1000);
            wake = () => { clearTimeout(timer); resolve(); };
            _lib_waiters.add(wake);
          });
          _lib_waiters.delete(wake);
          if (closed) break;
          [events, resync] = library_events_since(epoch, cursor);
          if (resync) {
            send("resync", { reason: resync, epoch: LIBRARY_EPOCH });
            controller.close();
            return;
          }
          if (!events.length) {
            controller.enqueue(enc.encode(": heartbeat\n\n"));
          }
        }
      } catch {
        // client went away mid-stream
        try { controller.close(); } catch {}
      }
    },
    cancel() {
      closed = true;
      if (wake) wake();
    },
  });
  return new Response(stream, { status: 200, headers });
}

async function do_GET(ctx) {
  const path_ = ctx.path;
  const qs = ctx.qs;
  if (path_ === "/.deploy-token") {
    // driver deploy proof (public nonce, grants nothing)
    const token_file = process.env.DEPLOY_TOKEN_FILE ||
      path.join(BASE, ".deploy-token");
    let body;
    try { body = fs.readFileSync(token_file); }
    catch { return ctx._json(404, { error: "no deploy token" }); }
    return new Response(body, { status: 200, headers: {
      "Content-Type": "text/plain; charset=utf-8" } });
  }
  const rejected = ctx._reject_delegate_bearer(path_);
  if (rejected) return rejected;
  if (path_ === "/login") {
    const [, sess] = await principal(ctx);
    if (sess) {
      const next = (qs.next || ["/"])[0];
      return ctx._send_headers(303, [["Location",
        next.startsWith("/") && !next.startsWith("//") ? next : "/"]]);
    }
    const [status, headers, body] =
      oidc().begin_login((qs.next || ["/"])[0]);
    return ctx._send_headers(status, headers, body);
  }
  if (path_ === "/auth/callback") {
    const [status, headers, body, sess] = await oidc()
      .handle_callback(qs, ctx.headers.get("cookie") || "");
    if (sess) {
      console.log(`oidc login pond principal=${sess.principal_id}`);
    }
    return ctx._send_headers(status, headers, body);
  }
  if (path_ === "/logout") {
    const [status, headers, body] = oidc()
      .end_session(ctx.headers.get("cookie") || "", "/");
    return ctx._send_headers(status, headers, body);
  }
  if (path_ === "/api/session") {
    return ctx._json(200, await ctx._session_info());
  }
  if (path_ === "/api/delegates") {
    const [ok, refused] = await ctx._require_auth("pond:queue:read");
    if (!ok) return refused;
    return _list_delegates(ctx);
  }
  if (path_ === "/api/status") return _status(ctx);
  if (path_ === "/api/library.json") {
    const etag = `"${LIBRARY_EPOCH}:${_lib_version}"`;
    const headers = { "ETag": etag, "Cache-Control": "no-cache",
                      "X-Library-Epoch": LIBRARY_EPOCH,
                      "X-Library-Version": String(_lib_version) };
    if (ctx.headers.get("if-none-match") === etag) {
      const h = new Headers();
      ctx._cors_headers(h);
      for (const [k, v] of Object.entries(headers)) h.set(k, v);
      return new Response(null, { status: 304, headers: h });
    }
    const lib = [...library].sort((a, b) =>
      cmp_str(a.added_at || "", b.added_at || ""));
    return ctx._json(200, lib, headers);
  }
  if (path_ === "/api/library/snapshot") {
    return ctx._json(200, library_snapshot(),
                     { "Cache-Control": "no-store" });
  }
  if (path_ === "/api/library/events") return _library_events(ctx);
  if (path_ === "/api/login") {
    return ctx._json(200, await ctx._session_info());
  }
  if (path_ === "/api/search") {
    const [ok, refused] = await ctx._require_auth("pond:queue:read");
    if (!ok) return refused;
    return _search(ctx, qs);
  }
  if (path_ === "/api/yt/channel") {
    const [ok, refused] = await ctx._require_auth("pond:queue:read");
    if (!ok) return refused;
    return _yt_channel(ctx, qs);
  }
  if (path_ === "/api/queue") {
    const [ok, refused] = await ctx._require_auth("pond:queue:read");
    if (!ok) return refused;
    sweep_done_to_history();
    const jobs = [...queue].sort((a, b) =>
      cmp_str(b.added_at || "", a.added_at || ""));
    return ctx._json(200, _job_views_locked(jobs));
  }
  let m = path_.match(/^\/api\/retag\/([^/]+)$/);
  if (m) {
    const [ok, refused] = await ctx._require_auth("pond:queue:read");
    if (!ok) return refused;
    const job = _retag_jobs[unquote(m[1])];
    if (!job) return ctx._json(404, { error: "no such retag job" });
    return ctx._json(200, retag_job_view(job));
  }
  if (path_ === "/api/history") {
    const [ok, refused] = await ctx._require_auth("pond:queue:read");
    if (!ok) return refused;
    return ctx._json(200, _job_views_locked([...history]));
  }
  return ctx._json(404, { error: "not found" });
}

async function do_POST(ctx) {
  const path_ = ctx.path;
  if (!path_.startsWith("/api/delegate/") &&
      _delegate_for_token(_bearer_token(ctx)) !== null) {
    await ctx._body();
    return ctx._json(401, { error: "delegate token not valid here" });
  }
  if (path_ === "/api/delegates") {
    const [ok, refused] = await ctx._require_auth("pond:queue:write");
    if (!ok) return refused;
    return _create_delegate(ctx);
  }
  if (path_ === "/api/delegate/hello") return _delegate_hello(ctx);
  if (path_ === "/api/delegate/heartbeat") {
    return _delegate_heartbeat(ctx);
  }
  if (path_ === "/api/delegate/claim") return _delegate_claim(ctx);
  if (path_ === "/api/delegate/lease/renew") {
    return _delegate_renew(ctx);
  }
  let m = path_.match(/^\/api\/delegate\/jobs\/([^/]+)\/(complete|fail)$/);
  if (m) {
    const job_id = unquote(m[1]);
    return m[2] === "complete" ? _delegate_complete(ctx, job_id)
                               : _delegate_fail(ctx, job_id);
  }
  if (path_ === "/api/login") {
    await ctx._body();
    return ctx._json(410, { error: "login moved to /login " +
                                   "(unified auth)",
                            login_url: "/login" });
  }
  if (path_ === "/logout") {
    const [, sess] = await principal(ctx);
    if (sess && !oidc_auth.OIDCClient.csrf_ok(
          sess, ctx.headers.get("x-csrf-token"))) {
      await ctx._body();
      return ctx._json(403, { error: "csrf required" });
    }
    await ctx._body();
    const [status, headers, body] = oidc()
      .end_session(ctx.headers.get("cookie") || "", "/");
    return ctx._send_headers(status, headers, body);
  }
  const routes = [
    ["/api/enqueue", "pond:queue:write", _enqueue],
    ["/api/retry", "pond:queue:write", _retry],
    ["/api/delete", "pond:library:write", _delete],
    ["/api/tags", "pond:library:write", _tags],
    ["/api/retag", "pond:library:write", _retag],
    ["/api/cancel", "pond:queue:write", _cancel],
    ["/api/clear-done", "pond:queue:write", _clear_done],
  ];
  for (const [route, scope, fn] of routes) {
    if (path_ === route) {
      const [ok, refused] = await ctx._require_auth(scope);
      if (!ok) return refused;
      return fn(ctx);
    }
  }
  await ctx._body();
  return ctx._json(404, { error: "not found" });
}

async function do_PUT(ctx) {
  const m = ctx.path.match(/^\/api\/delegate\/jobs\/([^/]+)\/artifact$/);
  if (m) return _delegate_upload(ctx, unquote(m[1]));
  return ctx._json(404, { error: "not found" });
}

async function do_DELETE(ctx) {
  const rejected = ctx._reject_delegate_bearer(ctx.path);
  if (rejected) return rejected;
  const m = ctx.path.match(/^\/api\/delegates\/([^/]+)$/);
  if (m) {
    const [ok, refused] = await ctx._require_auth("pond:queue:write");
    if (!ok) return refused;
    return _revoke_delegate(ctx, unquote(m[1]));
  }
  return ctx._json(404, { error: "not found" });
}

async function do_PATCH(ctx) {
  const rejected = ctx._reject_delegate_bearer(ctx.path);
  if (rejected) return rejected;
  const m = ctx.path.match(/^\/api\/delegates\/([^/]+)$/);
  if (m) {
    const [ok, refused] = await ctx._require_auth("pond:queue:write");
    if (!ok) return refused;
    return _patch_delegate(ctx, unquote(m[1]));
  }
  await ctx._body();
  return ctx._json(404, { error: "not found" });
}

function do_OPTIONS(ctx) {
  const origin = ctx.headers.get("origin") || "";
  const headers = new Headers();
  if (origin && ALLOWED_ORIGIN_RE.test(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Access-Control-Allow-Methods",
                "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers",
                "Content-Type, Authorization, X-Lease-Id, " +
                "X-Artifact-Sha256, X-CSRF-Token");
    headers.set("Vary", "Origin");
  }
  return new Response(null, { status: 204, headers });
}

// -- delegates: operator management (1.4.0) --
async function _create_delegate(ctx) {
  const data = await ctx._body();
  const name = String(data.name || "").trim();
  if (!name || name.length > 64) {
    return ctx._json(400, { error: "missing or overlong name" });
  }
  const sources = truthy(data.sources) ? data.sources
                                       : [...KNOWN_SOURCES];
  if (!Array.isArray(sources) || !sources.length ||
      sources.some((s) => !KNOWN_SOURCES.includes(s))) {
    return ctx._json(400, { error: "bad sources" });
  }
  let concurrency;
  try {
    concurrency = Math.max(1, Math.min(8, py_int(
      data.concurrency || DELEGATE_SOURCE_CONCURRENCY)));
  } catch {
    return ctx._json(400, { error: "bad concurrency" });
  }
  if (delegates.some((d) => d.name === name && !d.revoked)) {
    return ctx._json(409, { error: "delegate name already exists" });
  }
  const token = token_urlsafe(32);
  const record = {
    created_by_principal: (ctx._session || {}).principal_id ?? null,
    delegate_id: "dlg_" + token_hex(6),
    name,
    token_hash: sha256_hex(token),
    created_at: now_iso(), last_seen_at: null,
    last_seen_epoch: null, revoked: false, is_zero: false,
    sources, concurrency, hostname: null, version: null, wall: {},
  };
  delegates.push(record);
  save_delegates();
  console.log(`delegate: created ${name} (${record.delegate_id})`);
  // token shown once, here; only its hash is stored.
  return ctx._json(201, { delegate_id: record.delegate_id, token });
}

function _list_delegates(ctx) {
  const out = delegates.map((d) => {
    const copy = { ...d };
    delete copy.token_hash;
    return copy;
  });
  return ctx._json(200, { delegates: out });
}

async function _patch_delegate(ctx, delegate_id) {
  // operator PATCH (1.5.4): {concurrency: 1-8} only.
  const data = await ctx._body();
  if (!data || typeof data !== "object" || Array.isArray(data) ||
      Object.keys(data).length !== 1 ||
      !("concurrency" in data)) {
    return ctx._json(400, { error: "body must be {concurrency}" });
  }
  const value = data.concurrency;
  if (typeof value === "boolean" || !is_int(value) ||
      !(value >= 1 && value <= 8)) {
    return ctx._json(400, { error: "concurrency must be int 1-8" });
  }
  _zero_delegate_locked();
  const record = _delegate_by_id_locked(delegate_id);
  if (record === null) {
    return ctx._json(404, { error: "no such delegate" });
  }
  if (record.is_zero) {
    return ctx._json(400, { error: "delegate-zero concurrency " +
                                   "is not patchable" });
  }
  if (record.revoked) {
    return ctx._json(409, { error: "delegate is revoked" });
  }
  record.concurrency = value;
  const name = record.name;
  save_delegates();
  console.log(`delegate: patched ${name} (${delegate_id}) ` +
              `concurrency=${value}`);
  return ctx._json(200, { ok: true, delegate_id,
                          concurrency: value });
}

function _revoke_delegate(ctx, delegate_id) {
  _zero_delegate_locked();
  const record = _delegate_by_id_locked(delegate_id);
  if (record === null) {
    return ctx._json(404, { error: "no such delegate" });
  }
  if (record.is_zero) {
    return ctx._json(400,
      { error: "delegate-zero cannot be revoked" });
  }
  record.revoked = true;
  record.revoked_at = now_iso();
  const name = record.name;
  save_delegates();
  // existing leases left to expire (or complete/fail under the
  // revoked token); new claims/hello/heartbeat get 401.
  console.log(`delegate: revoked ${name} (${delegate_id})`);
  return ctx._json(200, { ok: true, delegate_id });
}

// -- delegates: protocol endpoints --
async function _delegate_auth(ctx, allow_revoked_lease = false) {
  // [record, null] or [null, refusal response].
  const record = _delegate_for_token(_bearer_token(ctx));
  if (record === null || (record.revoked && !allow_revoked_lease)) {
    if (ctx.command === "POST") await ctx._body();
    return [null, ctx._json(401, { error: "unauthorized delegate" })];
  }
  return [record, null];
}

function _touch_delegate(record) {
  const now = Date.now() / 1000;
  record.last_seen_epoch = now;
  record.last_seen_at = _iso_from_epoch(now);
}

async function _delegate_hello(ctx) {
  const [record, refused] = await _delegate_auth(ctx);
  if (refused) return refused;
  const data = await ctx._body();
  const version = String(data.version || "0.0.0");
  const _ver = (v) => {
    const parts = [];
    for (const piece of v.split(".").slice(0, 3)) {
      const n = parseInt(piece, 10);
      parts.push(Number.isNaN(n) || !/^[+-]?\d+$/.test(piece.trim())
        ? 0 : n);
    }
    while (parts.length < 3) parts.push(0);
    return parts;
  };
  const cmp_ver = (a, b) => {
    for (let i = 0; i < 3; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  };
  if (cmp_ver(_ver(version), _ver(MIN_DELEGATE_VERSION)) < 0) {
    return ctx._json(426, {
      error: `delegate version ${version} below protocol floor ` +
             `${MIN_DELEGATE_VERSION}; upgrade the delegate program`,
      min_delegate_version: MIN_DELEGATE_VERSION });
  }
  const sources = data.sources;
  if (Array.isArray(sources) && sources.length &&
      sources.every((s) => KNOWN_SOURCES.includes(s))) {
    // hello narrows, never widens, operator-granted sources.
    const granted = truthy(record.sources) ? record.sources
                                           : [...KNOWN_SOURCES];
    const narrowed = sources.filter((s) => granted.includes(s));
    record.sources = narrowed.length ? narrowed : granted;
  }
  let concurrency;
  try { concurrency = py_int(data.concurrency || 0); }
  catch { concurrency = 0; }
  if (concurrency > 0) {
    record.concurrency = Math.max(1, Math.min(
      py_int(record.concurrency || concurrency), concurrency));
  }
  record.hostname = String(data.hostname || "").slice(0, 128) ||
    record.hostname || null;
  record.version = version.slice(0, 32);
  _touch_delegate(record);
  save_delegates();
  console.log(`delegate: hello from ${record.name} ` +
              `(${record.hostname}, v${version})`);
  return ctx._json(200, { delegate_id: record.delegate_id,
    heartbeat_secs: HEARTBEAT_SECS, lease_secs: LEASE_SECS,
    min_delegate_version: MIN_DELEGATE_VERSION });
}

async function _delegate_heartbeat(ctx) {
  const [record, refused] = await _delegate_auth(ctx);
  if (refused) return refused;
  const data = await ctx._body();
  record.load = data.load ?? null;
  record.disk_free_bytes = data.disk_free_bytes ?? null;
  const wall = data.wall;
  if (wall && typeof wall === "object" && !Array.isArray(wall)) {
    for (const [source, reported] of Object.entries(wall)) {
      if (!KNOWN_SOURCES.includes(source) ||
          !reported || typeof reported !== "object") continue;
      record.wall ||= {};
      const entry = record.wall[source] ||= _wall_entry();
      entry.reported_state =
        String(reported.state || "").slice(0, 32) || null;
      const cooldown = _parse_iso(reported.cooldown_until);
      entry.reported_cooldown_until = cooldown ?? 0.0;
    }
  }
  _touch_delegate(record);
  save_delegates();
  return ctx._json(200, { ok: true });
}

async function _delegate_claim(ctx) {
  const [record, refused] = await _delegate_auth(ctx);
  if (refused) return refused;
  const data = await ctx._body();
  let max_jobs;
  try {
    max_jobs = Math.max(1, Math.min(8, py_int(data.max_jobs || 1)));
  } catch { max_jobs = 1; }
  _touch_delegate(record);
  const leases = claim_jobs(record.delegate_id, max_jobs);
  if (leases === null) {
    return ctx._json(401, { error: "unauthorized delegate" });
  }
  return ctx._json(200, { leases });
}

function _leased_job(record, job_id, lease_id) {
  // [job, null] when this delegate holds a live lease, else
  // [null, [code, error]]. expired leases reset on sight.
  const now = Date.now() / 1000;
  let job = null;
  for (const j of queue) {
    if (j.job_id === job_id) { job = j; break; }
  }
  if (job === null) return [null, [404, "job not found"]];
  if (job.status === "done") return [{ ...job }, null];
  if (job.delegate_id !== record.delegate_id || !lease_id ||
      !compare_digest(String(job.lease_id || ""), String(lease_id))) {
    return [null, [403, "job not leased to this delegate"]];
  }
  if ((job.lease_expires_at || 0) <= now) {
    _expire_leases_locked(now);
    return [null, [409, "lease expired"]];
  }
  return [{ ...job }, null];
}

async function _delegate_renew(ctx) {
  const [record, refused] = await _delegate_auth(ctx, true);
  if (refused) return refused;
  const data = await ctx._body();
  const lease_id = data.lease_id;
  const now = Date.now() / 1000;
  let job = null;
  for (const j of queue) {
    if (j.lease_id === lease_id &&
        j.delegate_id === record.delegate_id) { job = j; break; }
  }
  if (job === null) return ctx._json(404, { error: "no such lease" });
  if ((job.lease_expires_at || 0) <= now) {
    _expire_leases_locked(now);
    return ctx._json(409, { error: "lease expired" });
  }
  job.lease_expires_at = now + LEASE_SECS;
  save_queue();
  _touch_delegate(record);
  return ctx._json(200, { ok: true,
    expires_at: _iso_from_epoch(now + LEASE_SECS) });
}

async function _delegate_upload(ctx, job_id) {
  const [record, refused] = await _delegate_auth(ctx, true);
  if (refused) return refused;
  const lease_id = ctx.headers.get("x-lease-id") || "";
  const want_sha = (ctx.headers.get("x-artifact-sha256") || "")
    .trim().toLowerCase();
  const [staged_path, meta_path] = _staged_paths(job_id);
  if (staged_path === null) {
    return ctx._json(400, { error: "bad job id" });
  }
  const [job, err] = _leased_job(record, job_id, lease_id);
  if (err !== null) return ctx._json(err[0], { error: err[1] });
  if (job.status === "done") {
    if (want_sha && want_sha === job.completed_sha) {
      return ctx._json(200, { ok: true, sha256: want_sha,
                              status: "already_done" });
    }
    return ctx._json(409, { error: "job already done" });
  }
  if (!/^[0-9a-f]{64}$/.test(want_sha)) {
    return ctx._json(400, { error: "bad X-Artifact-Sha256" });
  }
  let length;
  try {
    length = py_int(ctx.headers.get("content-length") ?? -1);
  } catch { length = -1; }
  if (length < 0) {
    return ctx._json(411, { error: "content-length required" });
  }
  if (length > ARTIFACT_MAX_BYTES) {
    return ctx._json(413, { error: "artifact over 50mb cap" });
  }
  fs.mkdirSync(STAGED_DIR, { recursive: true });
  const tmp_path = staged_path + ".tmp-" + token_hex(6);
  const digest = createHash("sha256");
  let received = 0;
  // stream, cap enforced while reading: a lying content-length
  // cannot buffer 50mb+ in ram or fill the disk past the cap.
  const fd = fs.openSync(tmp_path, "w");
  try {
    const reader = ctx.req.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > ARTIFACT_MAX_BYTES) {
        try { await reader.cancel(); } catch {}
        fs.closeSync(fd);
        try { fs.unlinkSync(tmp_path); } catch {}
        return ctx._json(413, { error: "artifact over 50mb cap" });
      }
      digest.update(value);
      fs.writeSync(fd, value);
    }
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
  if (received !== length) {
    try { fs.unlinkSync(tmp_path); } catch {}
    return ctx._json(400, { error: "truncated upload" });
  }
  const sha = digest.digest("hex");
  if (sha !== want_sha) {
    fs.unlinkSync(tmp_path);
    return ctx._json(422, { error: "sha256 mismatch" });
  }
  // idempotent per (job, sha)
  const existing = load_json(meta_path, {});
  if (existing.sha256 === sha && fs.existsSync(staged_path)) {
    fs.unlinkSync(tmp_path);
    return ctx._json(200, { ok: true, bytes: received, sha256: sha });
  }
  const duration = await _probe_audio(tmp_path);
  if (duration === null) {
    fs.unlinkSync(tmp_path);
    return ctx._json(422,
      { error: "artifact failed ffprobe verification" });
  }
  fs.renameSync(tmp_path, staged_path);
  save_json(meta_path, { sha256: sha, bytes: received, duration,
    delegate_id: record.delegate_id, uploaded_at: now_iso() });
  _touch_delegate(record);
  console.log(`delegate: ${record.name} uploaded artifact for job ` +
              `${job_id} (${received} bytes)`);
  return ctx._json(200, { ok: true, bytes: received, sha256: sha });
}

async function _delegate_complete(ctx, job_id) {
  const [record, refused] = await _delegate_auth(ctx, true);
  if (refused) return refused;
  const data = await ctx._body();
  const lease_id = data.lease_id;
  const sha = String(data.sha256 || "").trim().toLowerCase();
  const [job, err] = _leased_job(record, job_id, lease_id);
  if (err !== null) return ctx._json(err[0], { error: err[1] });
  if (job.status === "done") {
    // complete is idempotent; first complete wins.
    if (sha && sha === job.completed_sha) {
      return ctx._json(200, { ok: true, status: "done",
        library_id: _library_id(job.source, job.origin_id) });
    }
    return ctx._json(200, { ok: true, status: "already_done" });
  }
  const [staged_path, meta_path] = _staged_paths(job_id);
  const meta = meta_path ? load_json(meta_path, {}) : {};
  if (!sha || meta.sha256 !== sha ||
      !fs.existsSync(staged_path || "")) {
    return ctx._json(409, { error: "no staged artifact for that " +
                                   "sha; upload first" });
  }
  const metadata = data.metadata || {};
  if (typeof metadata !== "object" || Array.isArray(metadata)) {
    return ctx._json(400, { error: "bad metadata" });
  }
  // delegate-supplied metadata is untrusted: strings capped,
  // duration range-checked against ffprobe (±10%), filename
  // derived master-side.
  const _s = (key, cap) => String(metadata[key] || "").slice(0, cap);
  let title = _s("title", 300) || job.title || job.origin_id;
  let artist = _s("artist", 300);
  let album = _s("album", 300) || job.album || "";
  const lyrics = _s("lyrics", 200000);
  const synced = _s("synced_lyrics", 200000);
  let duration;
  try { duration = py_int(metadata.duration || 0) || null; }
  catch { duration = null; }
  const probed = meta.duration;
  if (duration !== null && probed) {
    if (Math.abs(duration - probed) > Math.max(2.0, probed * 0.10)) {
      return ctx._json(422, { error: "metadata duration disagrees " +
                                     "with ffprobe" });
    }
  }
  duration = duration || (probed ? Math.trunc(probed) : null);
  let cover_bytes = null;
  const cover = data.cover;
  if (cover) {
    try {
      const b64 = (cover && cover.bytes_base64) || "";
      if (typeof b64 !== "string" ||
          !/^[A-Za-z0-9+/]*={0,2}$/.test(b64.replace(/\s/g, "")) ||
          b64.replace(/\s/g, "").length % 4 === 1) {
        throw new Error("bad b64");
      }
      cover_bytes = Buffer.from(b64, "base64");
      // validate=True in python rejects non-alphabet chars
      if (cover_bytes.toString("base64").replace(/=+$/, "") !==
          b64.replace(/\s/g, "").replace(/=+$/, "")) {
        throw new Error("bad b64");
      }
    } catch {
      return ctx._json(422, { error: "bad cover base64" });
    }
    if (cover_bytes.length > COVER_MAX_BYTES ||
        !(cover_bytes[0] === 0xff && cover_bytes[1] === 0xd8)) {
      return ctx._json(422,
        { error: "cover is not a jpeg under cap" });
    }
    const cover_sha = String((cover && cover.sha256) || "")
      .toLowerCase();
    if (cover_sha && cover_sha !== sha256_hex(cover_bytes)) {
      return ctx._json(422, { error: "cover sha256 mismatch" });
    }
  }
  const source = job.source;
  const origin_id = job.origin_id;
  // correction at registration (1.5.0): delegate metadata is
  // native input, never authority.
  const correction = await correct_tags({
    source, origin_id, raw_title: job.title || title,
    uploader: artist, native_artist: artist, native_title: title,
    native_album: album,
    supplied: { artist: job.supplied_artist ?? null,
                title: job.supplied_title ?? null,
                album: job.supplied_album ?? null },
    mp3_path: staged_path, duration });
  artist = correction.tags.artist || artist;
  title = correction.tags.title || title;
  album = correction.tags.album || album;
  const subdir = { youtube: YT_DIR, soundcloud: SC_DIR,
                   suno: SUNO_DIR }[source];
  const stem = sanitize(`${artist || "Unknown Artist"} - ` +
                        `${title || origin_id} [${origin_id}]`);
  fs.mkdirSync(subdir, { recursive: true });
  const mp3_path = path.join(subdir, stem + ".mp3");
  if (path.dirname(mp3_path) !== subdir) {
    return ctx._json(400, { error: "bad derived filename" });
  }
  const lib_id = _library_id(source, origin_id);
  const now = Date.now() / 1000;
  let discarded = null;
  // re-check: the world may have moved while validating. this
  // section is synchronous (atomic registration).
  let live = null;
  for (const j of queue) {
    if (j.job_id === job_id) { live = j; break; }
  }
  if (live === null) return ctx._json(404, { error: "job not found" });
  if (live.status === "done") {
    return ctx._json(200, { ok: true, status: "already_done" });
  }
  if (live.cancelled) {
    queue = queue.filter((j) => j.job_id !== job_id);
    discarded = "cancelled";
  } else {
    const ledger_entry = _ledger_find_locked(source, origin_id);
    const deleted_at = _parse_iso(
      (ledger_entry || {}).deleted_at);
    const claimed_epoch = live.claimed_epoch || 0;
    if (ledger_entry !== null && ledger_entry.state === "deleted" &&
        deleted_at !== null && deleted_at > claimed_epoch) {
      // tombstone newer than the claim wins.
      discarded = "tombstoned";
    } else if (library.some((e) => e.id === lib_id)) {
      discarded = "already_in_library";
    }
  }
  if (discarded) {
    if (discarded !== "cancelled") {
      live.status = "done";
      live.finished_at = now_iso();
      live.discarded = discarded;
      live.completed_sha = sha;
    }
    for (const k of ["delegate_id", "lease_id",
                     "lease_expires_at"]) delete live[k];
  } else {
    if (fs.existsSync(mp3_path)) fs.unlinkSync(staged_path);
    else fs.renameSync(staged_path, mp3_path);
    fs.chmodSync(mp3_path, 0o644);
    let cover_url = null;
    if (cover_bytes) {
      const jpg_path = path.join(subdir, stem + ".jpg");
      fs.writeFileSync(jpg_path, cover_bytes);
      fs.chmodSync(jpg_path, 0o644);
      const prefix = { youtube: "/youtube/",
                       soundcloud: "/soundcloud/",
                       suno: "/suno-added/" }[source];
      cover_url = AUDIO_HOST + prefix +
        py_quote(path.basename(jpg_path));
    }
    // master-side ID3 rewrite with corrected tags
    try {
      _write_id3(mp3_path, { artist, title, album, lyrics });
    } catch (e) {
      console.log(`delegate complete: id3 rewrite failed for ` +
                  `${lib_id}: ${e}`);
    }
    const entry = {
      id: lib_id, title, artist, album, duration,
      audio_url: AUDIO_HOST + { youtube: "/youtube/",
        soundcloud: "/soundcloud/", suno: "/suno-added/" }[source] +
        py_quote(path.basename(mp3_path)),
      cover_url, added_at: now_iso(),
      origin_url: job.origin_url ||
        _default_origin_url(source, origin_id),
      source,
      // delegate metadata is untrusted, but a boolean visibility
      // claim only moves a track between la.playa sections; the
      // boot backfill re-checks nulls against the clip api.
      suno_public: source === "suno"
        && typeof metadata.suno_public === "boolean"
        ? metadata.suno_public : null,
      lyrics, synced_lyrics: synced,
      tag_source: correction.tag_source,
      tag_confidence: correction.tag_confidence,
      tag_review: correction.tag_review,
      mb_recording_id: correction.mb_recording_id,
      acoustid_id: correction.acoustid_id,
      supplied_artist: correction.supplied_artist,
      origin: job.origin || job.requester || null,
      source_playlist: job.source_playlist ?? null,
      manual_fields: [],
      year: /^\d+$/.test((correction.tags.date || "").slice(0, 4))
        ? parseInt(correction.tags.date.slice(0, 4), 10) : null,
      track_number: null,
    };
    library.push(entry);
    _ledger_record_present_locked(entry);
    live.status = "done";
    live.finished_at = now_iso();
    live.completed_sha = sha;
    for (const k of ["delegate_id", "lease_id",
                     "lease_expires_at"]) delete live[k];
  }
  for (const p of [staged_path, meta_path]) {
    try { if (p && fs.existsSync(p)) fs.unlinkSync(p); } catch {}
  }
  save_queue();
  if (!discarded) {
    save_library();
    save_ledger();
  }
  record_delegate_outcome(record.delegate_id, source, true, false,
                          now);
  _touch_delegate(record);
  console.log(`delegate: ${record.name} completed job ${job_id} ` +
              `(${lib_id})` +
              (discarded ? " discarded=" + discarded : ""));
  if (discarded === "already_in_library") {
    return ctx._json(200, { ok: true, status: "already_done",
                            library_id: lib_id });
  }
  const body = { ok: true, status: "done", library_id: lib_id };
  if (discarded) body.discarded = discarded;
  return ctx._json(200, body);
}

async function _delegate_fail(ctx, job_id) {
  const [record, refused] = await _delegate_auth(ctx, true);
  if (refused) return refused;
  const data = await ctx._body();
  const [job, err] = _leased_job(record, job_id, data.lease_id);
  if (err !== null) return ctx._json(err[0], { error: err[1] });
  if (job.status === "done") {
    return ctx._json(200, { ok: true, status: "already_done" });
  }
  const error = String(data.error || "delegate reported failure");
  // master re-derives the wall signature for youtube.
  const wall = Boolean(data.wall_signature) &&
    (job.source !== "youtube" || _is_youtube_wall(error));
  const attempts = py_int(job.attempt || 0);
  let live = null;
  for (const j of queue) {
    if (j.job_id === job_id) { live = j; break; }
  }
  if (live === null) return ctx._json(404, { error: "job not found" });
  let disposition;
  if (live.cancelled) {
    queue = queue.filter((j) => j.job_id !== job_id);
    disposition = "cancelled";
  } else if (wall) {
    Object.assign(live, { status: "queued",
      error: error.slice(0, 300), finished_at: null });
    disposition = "requeued";
  } else if (attempts + 1 >= MAX_JOB_ATTEMPTS) {
    Object.assign(live, { status: "failed",
      error: error.slice(0, 300), finished_at: now_iso(),
      attempt: attempts + 1 });
    disposition = "failed";
  } else {
    Object.assign(live, { status: "queued",
      error: error.slice(0, 300), finished_at: null,
      attempt: attempts + 1 });
    disposition = "requeued";
  }
  if (disposition !== "cancelled") {
    for (const k of ["delegate_id", "lease_id",
                     "lease_expires_at"]) delete live[k];
  }
  const [staged_path, meta_path] = _staged_paths(job_id);
  for (const p of [staged_path, meta_path]) {
    try { if (p && fs.existsSync(p)) fs.unlinkSync(p); } catch {}
  }
  save_queue();
  record_delegate_outcome(record.delegate_id, job.source, false,
                          wall);
  if (wall && disposition === "requeued") {
    apply_wall_exclusion(job_id, record.delegate_id);
  }
  _touch_delegate(record);
  console.log(`delegate: ${record.name} failed job ${job_id} ` +
              `(${disposition}, wall=${wall ? "True" : "False"}): ` +
              error.slice(0, 200));
  return ctx._json(200, { ok: true, disposition });
}

async function _status(ctx) {
  // public payload: counts/delegates/disk only. authed variant
  // adds tcpbot names, oldest-queued age, delegate summary,
  // worker state. wrong/absent credential gets the public payload.
  const st = fs.statfsSync(AUDIO_ROOT);
  const usage = {
    total: st.blocks * st.bsize,
    used: (st.blocks - st.bfree) * st.bsize,
    free: st.bavail * st.bsize,
  };
  const is_authed = await authed(ctx);
  const now = Date.now() / 1000;
  const counts = { queued: 0, downloading: 0, tagging: 0,
                   running: 0, done: 0, failed: 0 };
  let oldest_queued_at = null;
  for (const j of queue) {
    const s = j.status;
    if (s === "queued") {
      counts.queued += 1;
      const added = j.added_at;
      if (added && (oldest_queued_at === null ||
                    added < oldest_queued_at)) {
        oldest_queued_at = added;
      }
    } else if (s === "downloading" || s === "tagging") {
      counts[s] += 1;
      counts.running += 1;
    } else if (s === "done") counts.done += 1;
    else if (s === "failed") counts.failed += 1;
  }
  const delegate_status = _delegate_status_locked(now);
  const probe_state = _youtube_probe_state();
  const payload = {
    version: VERSION,
    max_workers: MAX_WORKERS,
    disk: { total_bytes: usage.total, free_bytes: usage.free,
            used_bytes: usage.used,
            music_audio_bytes: await music_audio_bytes() },
    queue: counts,
    youtube_wall: _yt_breaker_status(),
    youtube_probe: probe_state,
    delegates: delegate_status,
  };
  if (is_authed) {
    const oldest_dt = _parse_iso(oldest_queued_at);
    const walled = [];
    for (const d of delegate_status) {
      const sources = Object.entries(d.wall || {})
        .filter(([, w]) => ["walled", "cooldown"].includes(w.state))
        .map(([src]) => src);
      if (sources.length) walled.push({ name: d.name, sources });
    }
    const master = delegate_status.find((d) => d.is_zero) || {};
    Object.assign(payload, {
      authed: true,
      counts: { ...counts, total: counts.queued + counts.running +
                                  counts.done + counts.failed },
      oldest_queued_at,
      oldest_queued_age_seconds: oldest_dt !== null
        ? Math.max(0.0, now - oldest_dt) : null,
      delegates_online: delegate_status
        .filter((d) => d.online).length,
      delegates_walled: walled,
      workers: {
        max_workers: MAX_WORKERS,
        running: counts.running,
        state: counts.running ? "busy" : "idle",
        master_online: Boolean(master.online),
        master_sources: master.sources || [],
      },
      worker_state: counts.running ? "busy" : "idle",
    });
  }
  return ctx._json(200, payload);
}

async function _search(ctx, qs) {
  const q = (qs.q || [""])[0].trim();
  const source = (qs.source || ["youtube"])[0];
  let offset, limit;
  try { offset = Math.max(0, py_int((qs.offset || ["0"])[0])); }
  catch { offset = 0; }
  try {
    limit = Math.min(20, Math.max(1, py_int((qs.limit || ["10"])[0])));
  } catch { limit = 10; }
  offset = Math.min(offset, 190);
  if (!q) return ctx._json(400, { error: "missing q" });
  if (source === "suno") {
    return ctx._json(501, { error: "suno search needs a signed-in " +
      "session; paste a suno.com song, playlist or album URL " +
      "instead" });
  }
  if (!["youtube", "soundcloud"].includes(source)) {
    return ctx._json(400, { error:
      `unsupported source ${py_repr(source)}: youtube, ` +
      "soundcloud (suno is url-paste only)" });
  }
  const term = (source === "soundcloud"
    ? `scsearch${offset + limit}:` : `ytsearch${offset + limit}:`) + q;
  const args = ["--flat-playlist", term];
  if (offset) {
    args.push("--playlist-items", `${offset + 1}-${offset + limit}`);
  }
  let results, p;
  try {
    [results, p] = await yt_dlp_json(args, 40);
  } catch (e) {
    if (e instanceof TimeoutExpired) {
      return ctx._json(504, { error: "search timed out" });
    }
    throw e;
  }
  if (p.returncode !== 0 && !results.length) {
    const err = (p.stderr || "").toLowerCase();
    if (err.includes("429") || err.includes("too many requests")) {
      return ctx._json(429,
        { error: "youtube rate-limited, retry in a bit" });
    }
    return ctx._json(502, { error: "search failed" });
  }
  const out = [];
  for (const r of results.slice(0, limit)) {
    let thumb = r.thumbnail;
    if (!thumb) {
      const thumbs = r.thumbnails || [];
      if (thumbs.length) thumb = thumbs[thumbs.length - 1].url;
    }
    out.push({
      id: r.id !== null && r.id !== undefined ? String(r.id) : null,
      title: r.title ?? null,
      uploader: r.uploader || r.channel || null,
      duration: r.duration ?? null,
      view_count: r.view_count ?? null,
      channel_id: r.channel_id ?? null,
      thumbnail: thumb ?? null,
      url: r.webpage_url ?? null,
      source,
    });
  }
  _annotate_results(out, source);
  return ctx._json(200, out);
}

async function _yt_channel(ctx, qs) {
  // GET /api/yt/channel (1.7.0): a channel's videos, paged and
  // annotated like search. limit cap 50, offset cap 1000.
  const raw = (qs.channel || [""])[0];
  let offset, limit;
  try { offset = Math.max(0, py_int((qs.offset || ["0"])[0])); }
  catch { offset = 0; }
  try {
    limit = Math.min(50, Math.max(1, py_int((qs.limit || ["10"])[0])));
  } catch { limit = 10; }
  offset = Math.min(offset, 1000);
  let [kind, videos_url, hints, error] =
    _resolve_yt_channel_input(raw);
  if (error) return ctx._json(400, { error });
  if (kind === "search") {
    const search_url = _YT_CHANNEL_SEARCH.replace("%s",
      quote_plus(hints.name));
    let found, p;
    try {
      [found, p] = await yt_dlp_json(
        ["--flat-playlist", search_url], 40);
    } catch (e) {
      if (e instanceof TimeoutExpired) {
        return ctx._json(504, { error: "channel search timed out" });
      }
      throw e;
    }
    if (p.returncode !== 0 && !found.length) {
      const err = (p.stderr || "").toLowerCase();
      if (err.includes("429") || err.includes("too many requests")) {
        return ctx._json(429,
          { error: "youtube rate-limited, retry in a bit" });
      }
      return ctx._json(502, { error: "channel search failed" });
    }
    [videos_url, hints] = _pick_yt_channel_entry(found);
    if (!videos_url) {
      return ctx._json(404,
        { error: `no channel found for ${py_repr(raw.trim())}` });
    }
  }
  const args = ["--flat-playlist", "--playlist-items",
                `${offset + 1}-${offset + limit}`, videos_url];
  let results, p;
  try {
    [results, p] = await yt_dlp_json(args, 40);
  } catch (e) {
    if (e instanceof TimeoutExpired) {
      return ctx._json(504, { error: "channel lookup timed out" });
    }
    throw e;
  }
  if (p.returncode !== 0 && !results.length) {
    const err = (p.stderr || "").toLowerCase();
    if (err.includes("429") || err.includes("too many requests")) {
      return ctx._json(429,
        { error: "youtube rate-limited, retry in a bit" });
    }
    return ctx._json(502, { error: "channel lookup failed" });
  }
  const out = [];
  for (const r of results.slice(0, limit)) {
    let thumb = r.thumbnail;
    if (!thumb) {
      const thumbs = r.thumbnails || [];
      if (thumbs.length) thumb = thumbs[thumbs.length - 1].url;
    }
    const vid = r.id !== null && r.id !== undefined
      ? String(r.id) : null;
    out.push({
      id: vid,
      title: r.title ?? null,
      uploader: r.uploader || r.channel || null,
      duration: r.duration ?? null,
      view_count: r.view_count ?? null,
      channel_id: r.channel_id ?? null,
      thumbnail: thumb ?? null,
      url: r.webpage_url ||
        (vid ? "https://www.youtube.com/watch?v=" + vid : null),
      source: "youtube",
    });
  }
  _annotate_results(out, "youtube");
  const first = results.length ? results[0] : {};
  let channel_id = first.channel_id || hints.id || null;
  if (!_YT_CHANNEL_ID_RE.test(String(channel_id || ""))) {
    channel_id = null;
  }
  let handle = first.uploader_id ?? null;
  if (!_YT_HANDLE_RE.test(String(handle || ""))) {
    handle = hints.handle ?? null;
  }
  const channel = {
    name: first.channel || first.uploader || hints.name || handle ||
          null,
    id: channel_id,
    url: channel_id
      ? "https://www.youtube.com/channel/" + channel_id
      : (hints.url ?? null),
    handle,
  };
  return ctx._json(200, { channel, results: out });
}

async function _enqueue(ctx) {
  const data = await ctx._body();
  let source = data.source !== undefined ? data.source : "youtube";
  let origin_id = data.id ?? null;
  const title = data.title !== undefined ? data.title : "";
  const single_artist = data.artist || "";
  const single_album = data.album || "";
  if (typeof single_artist !== "string" ||
      typeof single_album !== "string") {
    return ctx._json(400, { error: "artist/album must be strings" });
  }
  let origin_url = data.url || data.origin_url || "";
  let playlist_url = data.playlist_url ?? null;
  let entries = [];
  let album_name = "";
  // :music.pond shape (1.6.0): {url, origin, ...} distinct dedupe
  // statuses; legacy shapes keep theirs + dedupe_status additive.
  let [origin, origin_error] = _clean_origin(data.origin ?? null);
  if (origin_error) return ctx._json(400, { error: origin_error });
  if (!origin && ctx._session) {
    origin = "oidc:" + String(ctx._session.principal_id);
  }
  let [playlist_tag, playlist_error] =
    _clean_playlist(data.playlist ?? null);
  if (playlist_error) return ctx._json(400, { error: playlist_error });
  const override_tombstone = Boolean(data.override_tombstone);
  // suno share links resolve first, whichever field they arrived in.
  let track_url = data.url ?? null;
  if (playlist_url) {
    const [resolved, share_error, share_status] =
      await _resolve_suno_share_url(playlist_url);
    if (share_error) {
      return ctx._json(share_status, { error: share_error });
    }
    playlist_url = resolved;
  }
  if (track_url && !origin_id && !playlist_url &&
      !("entries" in data)) {
    const [resolved, share_error, share_status] =
      await _resolve_suno_share_url(track_url);
    if (share_error) {
      return ctx._json(share_status, { error: share_error });
    }
    if (resolved !== track_url &&
        /^https:\/\/suno\.com\/(?:playlist|album)\//.test(resolved)) {
      playlist_url = resolved;
      track_url = null;
    } else track_url = resolved;
  }
  if (origin_id && _suno_share_code(origin_url)) {
    const [resolved, share_error, share_status] =
      await _resolve_suno_share_url(origin_url);
    if (share_error) {
      return ctx._json(share_status, { error: share_error });
    }
    origin_url = resolved;
  }
  if (origin_id && _suno_share_code(origin_id)) {
    const [resolved, share_error, share_status] =
      await _resolve_suno_share_url(origin_id);
    if (share_error) {
      return ctx._json(share_status, { error: share_error });
    }
    origin_url = resolved;
    source = "suno";
  }
  const url_shape = Boolean(track_url) && !origin_id &&
    !playlist_url && !("entries" in data);
  // batch enqueue (1.3.0): exclusive shape, no lookup at all.
  const is_batch = "entries" in data;
  if (is_batch) {
    if (playlist_url || origin_id) {
      return ctx._json(400, { error: "entries cannot be combined " +
                                     "with playlist_url or id" });
    }
    let error;
    [source, entries, error] = _validate_batch_entries(data);
    if (error) return ctx._json(400, { error });
  }
  // the URL itself is the authority on source.
  if (playlist_url) {
    const _u = playlist_url.toLowerCase();
    if (_u.includes("suno.com")) source = "suno";
    else if (_u.includes("soundcloud.com")) source = "soundcloud";
    else if (_u.includes("youtube.com") || _u.includes("youtu.be")) {
      source = "youtube";
    }
  }
  if (is_batch) {
    // entries already validated; no lookup
  } else if (url_shape) {
    let [src2, track_id, canonical_url, url_error] =
      _parse_track_url(track_url);
    if (url_error) return ctx._json(400, { error: url_error });
    source = src2;
    let resolved_title = typeof title === "string" ? title : "";
    if (track_id === null) {
      // soundcloud: resolve the numeric track id via flat lookup.
      let results, p;
      try {
        [results, p] = await yt_dlp_json(
          ["--flat-playlist", canonical_url], 60);
      } catch (e) {
        if (e instanceof TimeoutExpired) {
          return ctx._json(504, { error: "track lookup timed out" });
        }
        throw e;
      }
      if (!results.length) {
        if ((p.stderr || "").includes("429")) {
          return ctx._json(429,
            { error: "rate-limited, retry in a bit" });
        }
        return ctx._json(502, { error: "track lookup failed" });
      }
      if (results.length !== 1) {
        return ctx._json(400, { error:
          `url resolved to ${results.length} tracks; playlist/set ` +
          "urls go through playlist_url" });
      }
      track_id = String(results[0].id || "");
      if (!track_id) {
        return ctx._json(502, { error: "track lookup failed" });
      }
      resolved_title = resolved_title || results[0].title || "";
      canonical_url = results[0].webpage_url || canonical_url;
    }
    entries.push({ id: track_id, title: resolved_title,
                   url: canonical_url,
                   artist: single_artist.trim(),
                   album: single_album.trim(), _title_hint: true });
  } else if (source === "suno" && playlist_url) {
    const m = playlist_url.match(
      /suno\.com\/(?:playlist|album)\/([0-9a-f-]{36})/);
    if (m) {
      let pl;
      try {
        pl = await suno_playlist(m[1]);
      } catch (e) {
        return ctx._json(502, { error: "suno playlist lookup " +
          `failed: ${String(e.message || e).slice(0, 200)}` });
      }
      album_name = pl.name || "";
      if (playlist_tag === null && album_name) {
        playlist_tag = { name: album_name, url: playlist_url,
                         id: m[1] };
      }
      for (const pc of pl.playlist_clips || []) {
        const c = pc.clip || {};
        if (c.id) {
          entries.push({ id: c.id, title: c.title || "",
                         url: "https://suno.com/song/" + c.id });
        }
      }
    } else {
      const m2 = playlist_url.match(/([0-9a-f-]{36})/);
      if (m2 && (playlist_url.toLowerCase().includes("suno.com") ||
                 /^[0-9a-f-]{36}$/.test(playlist_url.trim()))) {
        entries.push({ id: m2[1], title: "",
                       url: "https://suno.com/song/" + m2[1] });
      } else {
        return ctx._json(400, { error: "not a suno song, playlist " +
                                       "or album URL" });
      }
    }
  } else if (playlist_url) {
    playlist_url = _normalize_playlist_url(playlist_url);
    let results, p;
    try {
      [results, p] = await yt_dlp_json(
        ["--flat-playlist", playlist_url], 120);
    } catch (e) {
      if (e instanceof TimeoutExpired) {
        return ctx._json(504,
          { error: "playlist lookup timed out" });
      }
      throw e;
    }
    if (!results.length && !playlist_url.endsWith("/")) {
      try {
        [results, p] = await yt_dlp_json(
          ["--flat-playlist", playlist_url + "/"], 120);
      } catch (e) {
        if (e instanceof TimeoutExpired) {
          return ctx._json(504,
            { error: "playlist lookup timed out" });
        }
        throw e;
      }
    }
    if (p.returncode !== 0 && !results.length) {
      const err = (p.stderr || "").toLowerCase();
      if (err.includes("429")) {
        return ctx._json(429,
          { error: "youtube rate-limited, retry in a bit" });
      }
      return ctx._json(502, { error: "playlist lookup failed" });
    }
    if (playlist_tag === null && results.length) {
      const first = results[0];
      const derived_name = (first.playlist_title || "").trim();
      if (derived_name && !playlist_url.includes("search_query=") &&
          !playlist_url.includes("/results")) {
        playlist_tag = { name: derived_name, url: playlist_url,
                         id: String(first.playlist_id || "") };
      }
    }
    for (const r of results) {
      entries.push({ id: r.id ?? null, title: r.title || "",
                     url: r.webpage_url || "" });
    }
  } else if (origin_id) {
    if (source === "suno") {
      const m = ((origin_id || "") + " " + (origin_url || ""))
        .match(/([0-9a-f-]{36})/);
      if (!m) {
        return ctx._json(400,
          { error: "not a suno clip id or song URL" });
      }
      origin_id = m[1];
      origin_url = "https://suno.com/song/" + origin_id;
    }
    entries.push({ id: origin_id, title, url: origin_url,
                   artist: single_artist.trim(),
                   album: single_album.trim(), _title_hint: true });
  } else {
    return ctx._json(400,
      { error: "missing id, playlist_url or entries" });
  }
  // explicit (1.2.0): "this one track, deliberately". url shape:
  // only override_tombstone bypasses. batch: never bypasses.
  let explicit = Boolean(data.explicit);
  if (url_shape) explicit = override_tombstone;
  else if (override_tombstone) explicit = true;
  if (is_batch) explicit = false;
  const seed_ids = source === "suno" ? seed_clip_ids() : new Set();
  let sp_filled = false;
  // --- synchronous classification + queue mutation section ---
  const present_keys = new Set();
  for (const e of library) {
    const [prefix_source, e_origin] = _split_library_id(e.id);
    const e_source = e.source || prefix_source;
    if (e_source && e_origin) {
      present_keys.add(e_source + "\0" + e_origin);
    }
  }
  const active_keys = new Set(queue
    .filter((j) => ["queued", "downloading", "tagging"]
      .includes(j.status))
    .map((j) => j.source + "\0" + j.origin_id));
  const deleted = new Map(ledger
    .filter((e) => e.state === "deleted")
    .map((e) => [e.source + "\0" + e.origin_id, { ...e }]));
  const single = entries.length === 1 && !is_batch && !playlist_url
    ? entries[0] : null;
  const track_before = single
    ? _track_state_locked(source, single.id) : { state: null };
  if (playlist_tag !== null) {
    entries.forEach((e, i) => {
      e._sp_stamp = _source_playlist_stamp(source, playlist_tag,
                                           i + 1, entries.length);
    });
    const by_origin = {};
    for (const e of entries) {
      if (e.id && !(e.id in by_origin)) by_origin[e.id] = e._sp_stamp;
    }
    for (const lib_entry of library) {
      if (lib_entry.source_playlist) continue;
      const [_pfx, lib_origin] = _split_library_id(lib_entry.id);
      const lib_source = lib_entry.source || _pfx;
      if (lib_source === source && lib_origin in by_origin) {
        lib_entry.source_playlist = by_origin[lib_origin];
        sp_filled = true;
      }
    }
  }
  const [to_queue, counts] = _plan_enqueue(
    entries, source, present_keys, active_keys, seed_ids, deleted,
    explicit);
  const created = [];
  for (const e of to_queue) {
    const job = {
      job_id: `${Math.trunc(Date.now())}-` +
        sha256_hex(source + String(e.id)).slice(0, 8),
      source, origin_id: e.id,
      title: e.title || "",
      origin_url: e.url || "",
      album: e.album || album_name,
      supplied_artist: (e.artist || "").trim(),
      supplied_title: e._title_hint ? "" : (e.title || ""),
      supplied_album: (e.album || "").trim(),
      status: "queued", error: null, attempt: 0,
      added_at: now_iso(), finished_at: null, tag_source: null,
    };
    if (e._sp_stamp) job.source_playlist = e._sp_stamp;
    if (origin) {
      job.origin = origin;
      job.requester = origin;
    }
    queue.push(job);
    created.push(job);
  }
  const created_position = created.length === 1
    ? _queue_position_locked(created[0].job_id) : null;
  save_queue();
  if (sp_filled) save_library();
  if (playlist_url || is_batch) {
    return ctx._json(200, counts);
  }
  let dedupe;
  if (created.length) dedupe = "queued";
  else if (["in_library", "tombstoned"].includes(track_before.state)) {
    dedupe = track_before.state;
  } else if (track_before.state === "queued") dedupe = "already_queued";
  else if (counts.skipped_deleted.length) dedupe = "tombstoned";
  else dedupe = "in_library";
  const detail = { dedupe_status: dedupe, source,
    origin_id: single ? single.id : null, origin, position: null,
    library_id: single ? _library_id(source, single.id) : null };
  if (created.length) {
    Object.assign(detail, { id: created[0].job_id,
      job_id: created[0].job_id, position: created_position,
      title: created[0].title || "" });
  } else if (dedupe === "already_queued") {
    const job = track_before.job || {};
    Object.assign(detail, { id: job.job_id ?? null,
      job_id: job.job_id ?? null, job_status: job.status ?? null,
      position: track_before.position ?? null,
      title: job.title || "",
      origin: job.origin || job.requester || null });
  } else if (dedupe === "in_library") {
    const entry = track_before.library_entry || {};
    Object.assign(detail, { id: detail.library_id,
      title: entry.title || (single ? single.title : "") || "",
      artist: entry.artist || "" });
  } else if (dedupe === "tombstoned") {
    const entry = track_before.ledger_entry || {};
    Object.assign(detail, { id: detail.library_id,
      title: entry.title || (single ? single.title : "") || "",
      artist: entry.artist || "",
      deleted_at: entry.deleted_at ?? null });
  }
  if (url_shape) {
    return ctx._json(200, { ...counts, status: dedupe, ...detail });
  }
  if (counts.queued === 0) {
    const status = counts.skipped_deleted.length ? "deleted"
                                                 : "already";
    return ctx._json(200, { ...counts, status, ...detail });
  }
  return ctx._json(200, { ...counts, status: "queued", ...detail });
}

async function _retry(ctx) {
  const data = await ctx._body();
  const job_id = data.id || data.job_id;
  if (!job_id) return ctx._json(400, { error: "missing id" });
  let found = null;
  for (const j of queue) {
    if (j.job_id === job_id) { found = j; break; }
  }
  if (!found) return ctx._json(404, { error: "job not found" });
  if (found.status !== "failed") {
    return ctx._json(400,
      { error: "only failed jobs can be retried" });
  }
  set_job(job_id, { status: "queued", error: null,
                    finished_at: null, attempt: 0 });
  const position = _queue_position_locked(job_id);
  return ctx._json(200, { ok: true, id: job_id, job_id,
                          status: "queued", position });
}

async function _delete(ctx) {
  const data = await ctx._body();
  const lib_id = data.id;
  if (!lib_id) return ctx._json(400, { error: "missing id" });
  let entry = null;
  for (const e of library) {
    if (e.id === lib_id) { entry = { ...e }; break; }
  }
  if (entry === null) {
    return ctx._json(404, { error: "not in library" });
  }
  const mp3_path = entry_file_path(entry.audio_url);
  if (mp3_path === null) {
    return ctx._json(500, { error: "cannot resolve audio file " +
                                   "location; entry left alone" });
  }
  const jpg_path = entry_file_path(entry.cover_url);
  const deleted = [];
  for (const p of [mp3_path, jpg_path]) {
    if (p && fs.existsSync(p)) {
      try {
        fs.unlinkSync(p);
        deleted.push(path.basename(p));
      } catch {}
    }
  }
  // delete is also a statement about the future: purge history
  // rows, tombstone in the ledger.
  const [prefix_source, origin_id] = _split_library_id(lib_id);
  const source = entry.source || prefix_source;
  library = library.filter((e) => e.id !== lib_id);
  const history_before = history.length;
  history = history.filter((j) =>
    !(j.source === source && j.origin_id === origin_id));
  const history_purged = history_before - history.length;
  const queue_before = queue.length;
  queue = queue.filter((j) =>
    !(j.status === "done" && j.source === source &&
      j.origin_id === origin_id));
  const queue_purged = queue_before - queue.length;
  if (source && origin_id) {
    _ledger_upsert_locked(source, origin_id, {
      title: entry.title || null, artist: entry.artist || null,
      origin_url: entry.origin_url || null,
      downloaded_at: entry.added_at ?? null,
      deleted_at: now_iso(), state: "deleted" });
  }
  save_library();
  save_history();
  save_queue();
  save_ledger();
  return ctx._json(200, { ok: true, id: lib_id, deleted,
                          history_purged, queue_purged });
}

async function _tags(ctx) {
  const data = await ctx._body();
  if ("ids" in data || "set" in data) {
    const ids = data.ids;
    if (!Array.isArray(ids) || !ids.length ||
        !ids.every((i) => typeof i === "string" && i)) {
      return ctx._json(400, { error: "ids must be a non-empty " +
                                     "list of strings" });
    }
    if (ids.length > TAG_BULK_MAX_IDS) {
      return ctx._json(400,
        { error: `ids capped at ${TAG_BULK_MAX_IDS}` });
    }
    const [fields, error] = _validate_tag_fields(
      data.set || {}, TAG_BULK_FIELDS);
    if (error) return ctx._json(400, { error });
    const results = [];
    for (const lib_id of [...new Set(ids)]) {
      const [entry, err] = apply_tag_edit(lib_id, fields);
      if (err) results.push({ id: lib_id, ok: false, error: err[1] });
      else results.push({ id: lib_id, ok: true, entry });
    }
    return ctx._json(200, { results });
  }
  const lib_id = data.id;
  if (!lib_id || typeof lib_id !== "string") {
    return ctx._json(400, { error: "missing id" });
  }
  const rest = { ...data };
  delete rest.id;
  const [fields, error] = _validate_tag_fields(rest, TAG_EDIT_FIELDS);
  if (error) return ctx._json(400, { error });
  const [entry, err] = apply_tag_edit(lib_id, fields);
  if (err) return ctx._json(err[0], { error: err[1] });
  return ctx._json(200, { ok: true, entry });
}

async function _retag(ctx) {
  const data = await ctx._body();
  const force = Boolean(data.force);
  const dry_run = Boolean(data.dry_run);
  let ids;
  if (data.all) {
    ids = library.map((e) => e.id);
  } else {
    ids = data.ids;
    if (!Array.isArray(ids) || !ids.length ||
        !ids.every((i) => typeof i === "string" && i)) {
      return ctx._json(400, { error: "ids must be a non-empty " +
        "list, or send all:true" });
    }
    if (ids.length > RETAG_MAX_IDS) {
      return ctx._json(400,
        { error: `ids capped at ${RETAG_MAX_IDS}` });
    }
    ids = [...new Set(ids)];
  }
  const [job, error] = start_retag(ids, force, dry_run);
  if (error) return ctx._json(409, { error });
  return ctx._json(200, { job_id: job.job_id, queued: job.total });
}

async function _clear_done(ctx) {
  await ctx._body();
  const moved = clear_done_to_history();
  return ctx._json(200, { ok: true, moved });
}

async function _cancel(ctx) {
  const data = await ctx._body();
  const job_id = data.id || data.job_id;
  if (!job_id) return ctx._json(400, { error: "missing id" });
  let found = null;
  for (const j of queue) {
    if (j.job_id === job_id) { found = { ...j }; break; }
  }
  if (found === null) return ctx._json(404, { error: "job not found" });
  const status = found.status;
  if (status === "queued" || status === "failed") {
    queue = queue.filter((j) => j.job_id !== job_id);
    save_queue();
    return ctx._json(200, { ok: true, id: job_id, job_id,
                            status: "cancelled" });
  }
  if (status === "downloading" || status === "tagging") {
    set_job(job_id, { cancelled: true });
    return ctx._json(200, { ok: true, id: job_id, job_id,
                            status: "cancelling" });
  }
  return ctx._json(400, { error: `job already ${status}` });
}

async function handle(req) {
  const ctx = new Ctx(req);
  const addr = req.headers.get("x-forwarded-for") || "127.0.0.1";
  console.log(`${addr} "${req.method} ${ctx.path}"`);
  try {
    switch (req.method) {
      case "GET": return await do_GET(ctx);
      case "POST": return await do_POST(ctx);
      case "PUT": return await do_PUT(ctx);
      case "DELETE": return await do_DELETE(ctx);
      case "PATCH": return await do_PATCH(ctx);
      case "OPTIONS": return do_OPTIONS(ctx);
      default:
        // BaseHTTPRequestHandler answered 501 for unimplemented
        // methods; keep the status, body shape is not contracted.
        return ctx._json(501, { error: "not implemented" });
    }
  } catch (e) {
    console.log(`${req.method} error: ${e && e.stack || e}`);
    try {
      return ctx._json(500, { error: "internal error" });
    } catch {
      return new Response("internal error", { status: 500 });
    }
  }
}

function main() {
  fs.mkdirSync(YT_DIR, { recursive: true });
  fs.mkdirSync(SC_DIR, { recursive: true });
  fs.mkdirSync(SUNO_DIR, { recursive: true });
  fs.mkdirSync(TMP_DIR, { recursive: true });
  fs.mkdirSync(STAGED_DIR, { recursive: true });
  load_state();
  backfill_suno_public()
    .catch((e) => console.log(`suno_public backfill died: ${e}`));
  for (let i = 0; i < MAX_WORKERS; i++) {
    worker_loop().catch((e) => console.log(`worker died: ${e}`));
  }
  Bun.serve({ hostname: "127.0.0.1", port: PORT, fetch: handle,
              idleTimeout: 0 });
  console.log(`tunes-add ${VERSION} listening on 127.0.0.1:${PORT}`);
}

if (import.meta.main) main();

// exports for tests (unit + differential harness)
export {
  _annotate_results, _backfill_ledger_locked, _clean_origin,
  _clean_playlist, _delegate_for_token, _is_youtube_age_gate,
  _is_youtube_wall, _job_view, _ledger_find_locked,
  _ledger_record_present_locked, _library_id, _parse_track_url,
  _pick_yt_channel_entry, _plan_enqueue, _read_id3,
  _resolve_yt_channel_input, _split_library_id, _suno_share_code,
  _track_state_locked, _validate_batch_entries,
  _validate_tag_fields, _write_id3, _yt_breaker_status,
  apply_tag_edit, artist_matches, backfill_suno_public,
  canonical_artist, claim_jobs,
  clean_title, clear_done_to_history, correct_tags,
  entry_file_path, library_events_since, library_snapshot,
  load_state, now_iso, record_delegate_outcome, sanitize,
  split_artist_title, suno_decrypt, sweep_done_to_history,
  title_matches,
};
export const _state = {
  get queue() { return queue; }, set queue(v) { queue = v; },
  get library() { return library; }, set library(v) { library = v; },
  get history() { return history; }, set history(v) { history = v; },
  get ledger() { return ledger; }, set ledger(v) { ledger = v; },
  get delegates() { return delegates; },
  set delegates(v) { delegates = v; },
};
