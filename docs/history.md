# tunes-add — history / design notes

design notes and the condensed contract: lineage, the operator's
checklist, and the semantics of the ledger, tagging correction, and
delegates. the [readme](../README.md) summarizes the current shape;
[api-reference.md](api-reference.md) carries the full contract;
CHANGELOG.md has the version-by-version record.

## lineage

v1.7.1 at the time of the pass. it descends from tunes-add 1.1.2, the
service that powers the `/add` page of the tunes player — it started
as a verbatim copy of that live service, plus the packaging
(requirements, systemd unit, caddy snippet) it never had, and has
grown additively since (delete, cancel, download history, the
download ledger, batch enqueue, delegates, tagging correction).

the author's instance deploys through the deployment driver in the
deploy-budget repo (slug `retention-pond`, service channel), not by
hand: a deploy counts only when the driver's per-deploy token is
observed live at `/.deploy-token`. state jsons, `cookies.txt`, and
`.env` are box data, never in sync sets, so deploys leave the live
`.env` untouched. the bare-metal install in the readme stays the
documented path for anyone running their own pond.

## the operator's checklist (the honest part)

- **the host has to be on.** no host, no downloads.
- **the disk has to have room.** check the disk meter on the client.
- **the YouTube cookies expire every few months** and must be
  re-exported from a desktop chrome. when YouTube downloads start
  failing, stale cookies are the first thing to check.
- **yt-dlp needs updating when YouTube changes** —
  `venv/bin/pip install -U yt-dlp yt-dlp-ejs` + restart, and bump the
  pins in `requirements.txt` to match. check roughly monthly and
  whenever YouTube downloads start failing. the box also needs a js
  runtime (`node` on PATH) for yt-dlp's n-challenge solving.
- **YouTube can wall the box** (player-api 403 for every client,
  cookies or not — dec 11, 2026: a 323-job batch all failed "requested
  format is not available" because only storyboards were offered).
  yt-dlp warnings naming the cause are logged and appended to the job
  error. after 5 consecutive wall-signature failures the service
  pauses YouTube jobs (30m, doubling to 4h; `youtube_wall` in
  `/api/status`), then lets one probe job through. queued jobs stay
  queued; other sources keep flowing. if the wall persists, the levers
  are operator calls: fresh cookies, a po-token provider, a different
  egress ip, or waiting it out — do not bulk-resubmit against it.
- **po-token provider (ec2, dec 12, 2026).** bgutil-ytdlp-pot-provider
  server + plugin, same version pinned, bound `127.0.0.1:4416` only
  (unauthenticated — never expose it). verdict on that egress: tokens
  mint and the wall does not care. provider left running (localhost,
  harmless); update provider and plugin together — mismatched versions
  are the classic breakage.
- **warp proxy egress (ec2, dec 12, 2026).** cloudflare-warp in proxy
  mode (socks5 `127.0.0.1:40000`), per-app only, never whole-box
  tunnel. `POND_YTDLP_PROXY=socks5://127.0.0.1:40000` in `.env` routes
  YouTube downloads (only) through it; unset is direct. verdict: warp
  egress was not walled where the server's direct egress was; a probe
  job completed in ~35s.
- **restart the service after config changes** (`.env`, `cookies.txt`).
- **the passcode is shared.** anyone holding it can make the box
  download arbitrary urls and write files. keep it with staff only.

## the api contract (frozen — v1.0.0, additive since)

| method + path | auth | what it does |
|---|---|---|
| `GET /api/status` | public; richer with session/machine bearer | version, workers, disk, queue counts; public payload carries no queue contents/titles |
| `GET /api/library.json` | public | completed downloads, oldest first |
| `POST /api/login` | passcode in body | sha-256 compare; sets the session cookie |
| `GET /api/search?q=…&source=youtube\|soundcloud\|suno&offset=…&limit=…` | session or machine bearer | paged results annotated `state: in_library\|queued\|tombstoned\|null`; Suno search returns 501 (url paste is the route); unknown source 400s |
| `GET /api/yt/channel?channel=…` | session or machine bearer | a YouTube channel's videos; strict input validation before any fetch; 429 surfaces as 429 |
| `GET /api/queue` | session or machine bearer | all jobs newest first; reading it sweeps done jobs older than 1 hour into history |
| `GET /api/history` | session | done jobs that left the queue, newest first, capped at 100 |
| `POST /api/clear-done` | session | move all done jobs to history now |
| `POST /api/enqueue` | session or machine bearer | single track, `{playlist_url}` expansion, batch `{source, entries:[…]}`, or machine shape `{url, origin}`; dedup by origin id; counts + status in reply |
| `POST /api/retry` / `POST /api/cancel` | session or machine bearer | re-queue a failed job / cancel a job (partial files deleted) |
| `POST /api/delete` | session | delete a library track: mp3 + cover + history rows removed, ledger tombstone left |
| `POST /api/tags` | session | manual id3 editor, single or bulk (ids cap 500), each track atomic |
| `POST /api/retag`, `GET /api/retag/<job_id>` | session | manual correction re-trigger (async, auditable, dry-run supported) |

job lifecycle: `queued → downloading → tagging → done | failed`.
3 workers, 5s cooldown per worker after each job; wall failures
requeue without consuming attempts, ordinary failures requeue until
attempt 3. a cancelled job leaves the queue entirely — no ghost, no
partial file. delete is library-only, which is also what keeps seed
tracks out of reach.

**download history.** on every `GET /api/queue` read, done jobs older
than 1 hour move into `history.json` (newest first, capped at 100).
only `done` moves; failed jobs stay until retried or cleared.

**the download ledger (1.2.0).** `ledger.json` records every track the
service has ever successfully downloaded, one entry per track, so a
deliberate delete sticks: delete purges history/queue rows and leaves
a tombstone (`state: "deleted"`). bulk submissions skip tombstoned
tracks and report them; bringing one back takes an explicit
single-track submission (`explicit: true`, honoured only when the
submission expands to exactly one entry), and the tombstone flips
back only when that redownload completes. failed downloads are never
ledgered. on first startup with no ledger, it is backfilled from
library + history (a done job whose track is not in the library is
inferred deleted, `inferred: true`); backfill is idempotent. if
ledger and library disagree, library presence wins.

**playlist paging (1.2.0).** the 200-track cap is a per-submission
batch of newly queued tracks, not a slice of the playlist: every
entry is classified first (present / queued / ledger-deleted), only
queueable tracks count against the cap, and resubmitting pages
through the rest. the response carries `truncated`,
`skipped_present`, and `skipped_deleted` (with origin ids, exactly
what an explicit redownload sends back).

**batch enqueue (1.3.0).** a caller that already knows the tracks
submits `{source, entries: [{id, title, url}]}` with no lookup at
enqueue time (per-track lookup still happens in the workers, paced).
classification and paging match the playlist path. `source` is
required, `entries` non-empty and at most 5000, `explicit` is ignored
for this shape, malformed batches answer 400 and queue nothing.

**tagging correction (1.5.0).** runs once immediately after download,
and after that only when manually triggered via `POST /api/retag` —
no periodic retag, ever. precedence per field: (1) manual edits,
never overwritten unless `force: true`; (2) supplied metadata
(artist/album on the submission, plus the shipped
`catalog_artists.json`); (3) acoustid fingerprint (score ≥ 0.7 fills,
≥ 0.85 may replace; needs `ACOUSTID_KEY` + `fpcalc`, off without them); (4) MusicBrainz text search (score thresholds per
field, duration must agree, a `(cover)` marker blocks confirming the
named original artist); (5) direction-aware heuristic title split;
(6) uploader fallback through an alias map. below threshold the best
existing tags stay and the entry is flagged `tag_review` with a
reason. every entry carries the audit trail (`tag_source`,
`tag_confidence`, `tag_review`, ids, `manual_fields`). MusicBrainz is
paced 1 req/s; lookups are cached in `tag-cache.json`. honest limit:
MusicBrainz/acoustid coverage is thin for parody/nerdcore, which is
why supplied artist exists.

**delegates (1.4.0).** other machines download on this service's
behalf while queue/library/ledger stay authoritative here — egress
reputation per source is the scarce resource, and delegates turn a
wall into routing. the master's own workers are "delegate-zero"
through the same claim path. operator endpoints create/list/patch/
revoke delegates (token shown once, only its sha256 stored); delegate
endpoints (bearer token, scoped to exactly these) are hello,
heartbeat, claim (600s leases), lease renew, artifact upload
(sha256 + ffprobe verified, 50mb cap), complete (atomic and
idempotent; a tombstone newer than the claim wins and the bytes are
discarded), and fail (wall failures requeue without consuming
attempts). wall state is per delegate per source with the same
breaker (5 wall failures → pause 30m doubling to 4h, one probe);
pacing is at most 2 concurrent jobs per delegate per source by
default (an explicit operator grant above 2 raises that delegate's
cap) plus a cooldown after each job. operator levers:
`POND_ZERO_SOURCES=soundcloud,suno` takes the master's workers out of
rotation for a source; `POND_ZERO_YOUTUBE_PROBE=1` grants exactly one
probe claim at startup. install/run guide: `delegate/README.md`.

**machine contract (1.6.0).** server-to-server callers authenticate
with the machine bearer (`POND_MACHINE_TOKEN`, value in `.env` only)
on the same authed routes; delegate tokens stay scoped to
`/api/delegate/*`. shapes: richer `GET /api/status` (counts, oldest
queued age, delegates online/walled, worker state), queue/history
items with `id`/`created_at`/`artist`/`origin`/`position` aliases,
search results with state annotation, `POST /api/enqueue {url,
origin}` answering exactly one of `queued` / `already_queued` /
`in_library` / `tombstoned` (tombstone bypass only via
`override_tombstone: true`), and retry/cancel by id.
pause/bump/delete/drain are deliberately not in this contract.

**library sync (1.8.0).** clients sync once from
`GET /api/library/snapshot` (`{epoch, version, ttl_seconds,
entries}`), then follow `GET /api/library/events?epoch=&since=`
(server-sent events; `Last-Event-ID` as `epoch:version` also works)
for versioned delta batches. an epoch change, a version gap, or ttl
expiry answers `event: resync` and the client snapshot-syncs again.
`/api/library.json` keeps its legacy array shape with an
`epoch:version` etag; polling it is deprecated.

**source-playlist facts (1.9.0).** the pond records where a track
came from and leaves playlists themselves to the player: any enqueue
shape accepts an optional `"playlist": {name, url?, id?}`, and a
`playlist_url` expansion derives it when unnamed. queued jobs carry
`source_playlist: {key, name, url, position, total}`, which persists
onto the library entry and into history; resubmitting a playlist
fills the stamp in on tracks already present, never overwriting it.
full semantics in [api-reference.md](api-reference.md).

a library entry: `id` (`yt:<video-id>` / `sc:<track-id>` /
`suno:<clip-id>`), `title`, `artist`, `album`, `duration`,
`audio_url`, `cover_url`, `added_at`, `origin_url`, `source`,
`lyrics`, `synced_lyrics`. one wrinkle: search errors come back as
`{error: ...}` in the body — check the body, not just the status
code. url handling: the pasted url's host is the authority on source;
supported inputs are bare Suno clip id, `suno.com/song|playlist|album`,
YouTube video/playlist, SoundCloud track/set.

## running a second instance / moving the service

a second instance is a second pond: build the client with
`add_service_url=https://their-service` (baked in at build time), and
give the new instance its own passcode, cookies, and cors entry.

moving house: carry six files — `queue.json` + `library.json` +
`history.json` + `ledger.json` + `cookies.txt` + `.env` — plus the
audio dir. leave `ledger.json` behind and deliberately deleted tracks
will redownload on the next playlist resubmit.
