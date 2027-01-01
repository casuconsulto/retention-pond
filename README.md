# tunes-add (the retention pond)

a small music download-and-tag service with, unfortunately for
everyone involved, opinions about metadata. paste a YouTube,
SoundCloud, or Suno link (or search YouTube and SoundCloud), and it
downloads the audio, tags it properly, fetches lyrics and cover art,
and drops a finished mp3 in a folder. one javascript (bun) file
(app.mjs; python app.py kept as rollback), json state, no
database, no local accounts — unified auth (oidc client of
https://auth.casuconsulto.click, scopes pond:queue:read/write +
pond:library:write), operated by staff, not by end users. a pond, technically: things go in, tagged
mp3s come out.

it powers the `/add` page of la.playa, the author's music player
([player](https://github.com/casuconsulto/player) repo), and runs
standalone just as well for anyone who wants their own pond.
this is v2.0.0; version history: [CHANGELOG.md](CHANGELOG.md).

## what the operator does

1. open the client, log in once through unified auth (property
   session 24h, silent re-authorize while the IdP session lives).
2. type an artist/song, or paste a YouTube / SoundCloud / Suno link.
   tap queue. several search results can be queued at once.
3. watch the queue. failed jobs show an error and a retry button.
4. finished files land in the media folder as tagged mp3s with cover
   art: `artist - title [id].mp3`.

two behaviors worth knowing: a playlist queues at most 200 new tracks
per submit — submit the same playlist again to get the next batch —
and deleting a track sticks: resubmitting a playlist it came from
skips it instead of quietly downloading it again. bringing a deleted
track back is a deliberate click on that track, never a side effect
of a playlist. (the mechanism is a download ledger with tombstones;
see [docs/history.md](docs/history.md).)

## what the host needs

- a machine that is on when downloading: a cheap vps, an old laptop, a
  mini-pc. not a phone.
- disk: mp3s at 192k run ~4–8 mb per track, so ~5 gb per 1,000 tracks,
  plus headroom. the client shows free disk on the page.
- bun, ffmpeg, node (v22), and fpcalc (chromaprint, for acoustid
  fingerprinting). yt-dlp runs as a subprocess binary from the
  retained venv (`venv/bin/yt-dlp`, pinned in `requirements.txt`
  with its yt-dlp-ejs plugin); the service itself is javascript
  with no npm dependencies.
- a YouTube cookies export (`cookies.txt`, from a desktop chrome) —
  YouTube downloads fail without valid cookies, and they expire every
  few months.
- a domain or ip with tls if reachable from outside; on a lan, plain
  http is fine. the primary shape is an intranet service: a box in
  the office, reachable on the lan, nothing exposed to the internet.

## install

```sh
git clone https://github.com/casuconsulto/retention-pond.git
cd retention-pond
python3.12 -m venv venv
venv/bin/pip install -r requirements.txt
# put AUTH_CLIENT_POND_SECRET=<oidc client secret> in `.env`
# (distributed by the registry env_files; never committed)
```

then place your YouTube cookies export as `cookies.txt` next to
`app.py`, and tighten permissions on both secret files
(`chmod 600 .env cookies.txt`). run it:

```sh
bun app.mjs                     # listens on 127.0.0.1:8471 by default
# rollback: venv/bin/python app.py (same state files)
```

or as a service (edit the paths in `tunes-add.service` to match your
box first):

```sh
sudo cp tunes-add.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tunes-add
```

put caddy (or any reverse proxy) in front for anything public —
`caddy/tunes-add.caddyfile` is the template: one hostname
reverse-proxies the service, another serves the finished mp3s. never
expose the service port directly; it binds localhost only.

configuration is by environment, all optional (defaults reproduce the
author's instance): `PORT` (8471), `AUDIO_ROOT` (where mp3s land),
`AUDIO_HOST` (public base url baked into library entries),
`CORS_ORIGINS` (comma-separated client origins allowed to call the
api, `*` glob for one dns label — **your client's origin must be in
this list or the browser will refuse the calls**, the most common
"it doesn't work" after a fresh install), and `SEED_DIRS` (seed mp3
dirs for Suno dedup). more knobs for delegates and egress routing are
documented in [docs/history.md](docs/history.md).

## how it works

`app.mjs` is the whole service: bun http, a job queue
(`queued → downloading → tagging → done | failed`, 3 workers, paced
with cooldowns), and json state files (`queue.json`, `library.json`,
`history.json`, `ledger.json`) beside it. downloads run through
yt-dlp; tagging runs a correction pass that resolves artist/title/
album from, in precedence order, manual edits, metadata supplied with
the submission, acoustid fingerprinting, MusicBrainz text search, and
heuristics — below threshold the entry is flagged for review rather
than silently mistagged. lyrics come from lrclib.

other machines can help download: **delegates** are worker processes
on other networks (other egress ips) that claim jobs under leases and
return finished mp3s, while queue, library, and ledger stay
authoritative here. that exists because YouTube sometimes walls one
ip while the same tracks extract cleanly from another. the delegate
program is in `delegate/` with its own install guide.

the web client is in `ui/`; tests are in `tests-js/`
(`bun test tests-js/`, plus the py-vs-js differential harness
`bun tests-js/differential.mjs`) and the python rollback suite in
`tests/` (`python3 -m unittest discover -s tests`).

## api summary

the api contract is frozen at v1.0.0 and only grows additively. the
full contract, semantics, and machine-to-machine shapes are in
[docs/api-reference.md](docs/api-reference.md), with a condensed
version in [docs/history.md](docs/history.md); the shape:

- `GET /api/status`, `GET /api/library.json` — public status/library
- `GET /api/library/snapshot`, `GET /api/library/events` — sync once,
  then follow versioned library deltas over server-sent events
  instead of polling `library.json`
- `GET /login` — unified-auth redirect; `GET /auth/callback`
  mints the session; `GET /api/session` — auth + csrf
- `GET /api/search`, `GET /api/yt/channel` — search / channel listing
- `GET /api/queue`, `GET /api/history`, `POST /api/clear-done`
- `POST /api/enqueue` — one track, a playlist url, or a batch of
  known entries; deduped against library, queue, and tombstones.
  any shape may carry `"playlist": {name, url?, id?}` source facts,
  which persist onto the job and the finished library entry
- `POST /api/retry`, `POST /api/cancel`, `POST /api/delete`
- `POST /api/tags`, `POST /api/retag` — manual tag editing and
  correction re-runs
- `/api/delegates…`, `/api/delegate/…` — delegate management and the
  delegate protocol (token-scoped)

## running a second instance

a second instance is a second pond: build the client with
`add_service_url=https://their-service` (baked in at build time — one
build, one service), and give the new instance its own oidc client,
YouTube cookies, and cors allowlist entry for the client's origin.
moving an existing pond, and what to carry, is in
[docs/history.md](docs/history.md).

## privacy — say it plainly

`/api/library.json` is public by design, and the mp3s are served by
the file server with no auth: anyone who knows the service's url can
list the library and fetch any track. on a lan that audience is the
office, not the internet — but if the downloads must be private, serve
the audio behind auth instead. unified-auth scopes keep strangers
from queueing downloads on your box; anyone granted
pond:queue:write can make the box download arbitrary urls. keep
that grant with staff only.

## fragility worth knowing

- YouTube downloads depend on the operator's cookies and on yt-dlp
  being current; YouTube changes break old versions, and it can wall
  an ip outright (the service detects the wall signature, pauses that
  source with backoff, and routes around it via delegates/proxy).
- the Suno route depends on Suno not closing its rights endpoint.
  it works today; it is not a contract with Suno.
- SoundCloud, lrclib, and MusicBrainz are third-party services with
  their own rate limits and outages.
- outside the current scope: bulk zip export, a cookie health check,
  and Spotify (metadata-match only, if it ever lands).

the operator checklist, incident history, and the full reference:
[docs/api-reference.md](docs/api-reference.md) and
[docs/history.md](docs/history.md).

## glossary

| term | meaning |
|---|---|
| la.* | modules of the local agent (the program on the maintainer's own machine) |
