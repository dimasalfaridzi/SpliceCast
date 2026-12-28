# SpliceCast

Open-source **Server-Side Audio Insertion (SSAI)** engine for live **ICY (Icecast / Shoutcast)** and **HLS (SGAI Interstitials)** audio streams.

SpliceCast is built to splice *any* dynamic audio content seamlessly into live streams — advertisements, promos, station IDs, public announcements, or news bulletins — using Node.js and FFmpeg with a clean modular architecture.

## Key Features

### Audio Splicing & Delivery
- **1:1 Mute & Splice**: Keeps the upstream origin socket open during breaks so upstream listener counts stay continuous and there is no post-break reconnect storm.
- **Real-Time Bitrate Pacing**: Streams transcoded audio with a 1.5s decode cushion followed by 1x pacing (and `process.hrtime.bigint()` frame pacing for AAC).
- **ISO/IEC 14496-3 ADTS Integrity**: Strict ADTS parsing, sync confirmation, frame validation, and separation of core vs. SBR/PS output rates.
- **HE-AAC / HE-AACv2 Profile Guard**: Uses `libfdk_aac` when available and safely skips incompatible AAC-LC transcodes for HE-AAC/HE-AACv2 origins (unless `SSAI_ALLOW_AAC_PROFILE_MISMATCH=1`).
- **Make-Before-Break Resume & MP3 Sync Alignment**: Buffers bounded frame-aligned resume audio before a break finishes; aligns MP3 resumes on valid MPEG syncwords with zero arbitrary padding bytes.
- **HLS + SGAI Interstitials**: Optional shared FFmpeg HLS packager with `#EXT-X-DATERANGE` interstitial signaling and cached asset-list decisions.

### VAST & Multi-Source Routing
- **Multi-VAST Routing Modes**: Per-output `cascade` (primary → fallback on no-fill), `weighted` (configurable percentage split with optional no-fill cascade), and `primary_only`.
- **Per-Output Pre-Roll Controls**: Enable/disable per output, reuse main VAST or assign a dedicated pre-roll VAST URL (isolated from mid-roll fallback), with configurable per-output cooldown (`0` to `604800` seconds / 7 days).
- **Custom Break Cues**: Trigger mid-rolls from ICY `StreamTitle` using configurable comma-separated substrings (`break_trigger_cues`), `ADBREAK_LENGTH_<ms>`, or HTTP `/trigger_break`.
- **Universal VAST Parsing**: `<VASTAdTagURI>` wrapper chasing (up to depth 4), XML entity decoding, 4-tier `<MediaFile>` selection (matching codec → any audio → video extraction via FFmpeg → fallback), and explicit no-fill bypass.
- **Socket-Tied Milestone Beacons**: Fires `start`, `impression`, quartiles, and `complete` strictly from bytes written to an open listener socket.

### Open & Configurable Audience Context
- No vendor-locked normalizers or hardcoded taxonomies.
- Configure `audience` globally in `config/outputs.json`:
  - `gender_aliases` — map aliases to canonical values (e.g. `male`, `female`, `non_binary`).
  - `source_domains` / `source_aliases` — extend global directory detection (TuneIn, Radio Garden, OnlineRadioBox, Streema, myTuner) with your own apps/sites.
  - `custom_fields` — declare custom query fields with `aliases`, `multi`, `uppercase`/`lowercase`, `allowed`, `pattern`, and `maxLength`.
- Ad-hoc `ctx_<name>` query parameters are also accepted automatically.
- Substitute any field in VAST URLs using `[MACRO]`, `[CUSTOM:<key>]`, or opt-in per-output `vast_forward_params`.

### Security, Caching & Telemetry
- **SSRF Protection**: `validateOutboundUrl` blocks loopback, RFC1918, CGNAT, cloud metadata (`169.254.169.254`), non-HTTP(S) schemes, and embedded URL credentials (set `SSAI_ALLOW_PRIVATE=1` for local lab testing).
- **RAM-First LRU + Async Disk Cache**: Bounded 100-entry RAM LRU cache backed by async disk caching and single-flight transcode deduplication (`creative:`, `url:`, and `signed:` identities).
- **Optional SQLite Telemetry**: Uses Node's built-in `node:sqlite` (Node 22.5+) in WAL mode with batched writes, 30-day raw retention (`listener_sessions`, `ad_events`), and persistent `hourly_stats` rollups.
- **Optional GA4 Measurement Protocol**: Per-output `ga4_measurement_id` and `ga4_api_secret`.
- **Optional PHP `/control` Panel**: AJAX admin UI with live listeners, multi-user ACL + historical analytics (when `pdo_sqlite` is enabled), single-admin fallback mode, and VAST decision tester.

## Architecture

```text
splicecast/
├── index.js                         # Entrypoint, graceful shutdown & public exports
├── src/
│   ├── config/
│   │   ├── env.js                   # Environment config, HTTP agents & FFmpeg probe
│   │   └── runtime-config.js        # Hot-reloading outputs.json + audience config
│   ├── security/
│   │   └── ssrf.js                  # IP/DNS SSRF filter & safe fetchUrl
│   ├── context/
│   │   ├── geo.js                   # Real client IP extraction + geoip-lite wrapper
│   │   └── listener-context.js      # Open configurable audience & source/device context
│   ├── vast/
│   │   ├── xml.js                   # XML/CDATA/entity helpers
│   │   ├── macros.js                # [MACRO] substitution & opt-in vast_forward_params
│   │   ├── router.js                # cascade / weighted / primary_only / pre-roll routing
│   │   ├── decision.js              # Wrapper chasing & 4-tier MediaFile selection
│   │   └── beacons.js               # SSRF-safe fire-and-forget tracking beacons
│   ├── audio/
│   │   ├── adts.js                  # ISO/IEC 14496-3 ADTS parse/build & AdtsParser
│   │   ├── mp3.js                   # MPEG syncword alignment & ID3v2 stripping
│   │   ├── profile.js               # ffprobe runner & TTL codec profile cache
│   │   ├── ffmpeg.js                # FFmpeg runner & optional validated silence
│   │   └── ad-cache.js              # Cache identity, RAM LRU, disk cache & single-flight
│   ├── stream/
│   │   ├── icy.js                   # ICY muxing, break-cue matcher & now-playing parser
│   │   ├── breaks.js                # Active break window manager
│   │   ├── diagnostics.js           # AAC counters & SPLICE_DEBUG logger
│   │   └── proxy.js                 # 1:1 Mute & Splice proxy + real-time pacing
│   ├── hls/
│   │   ├── pipeline.js              # Shared FFmpeg HLS packager & metadata monitor
│   │   └── sgai.js                  # HLS Interstitial rewriter & asset-list builder
│   ├── telemetry/
│   │   ├── sqlite-telemetry.js      # Batched WAL SQLite telemetry recorder
│   │   ├── stats.js                 # Active listener registry & session counters
│   │   └── ga4.js                   # Optional GA4 Measurement Protocol sender
│   └── http/
│       ├── handlers.js              # /health, /reload, /outputs, /trigger_break, /decision, /debug, /clear_cache
│       └── server.js                # HTTP server & route dispatcher
├── control/                         # Optional PHP AJAX control panel
├── config/outputs.json.example      # Sample configuration
├── nginx/splicecast.conf.example    # Sample NGINX reverse-proxy config
├── scripts/check-syntax.js          # Cross-platform syntax checker
├── test/                            # Unit, AAC splice/FFmpeg & feature tests
├── deploy-update.sh                 # Safe in-place updater preserving live config
└── ecosystem.config.js              # PM2 process definition
```

## Quick Start

### Requirements
- Node.js `>= 18.0.0` (Node `>= 22.5` recommended for built-in `node:sqlite` telemetry)
- `ffmpeg` and `ffprobe` on `PATH` (`libfdk_aac` required for HE-AAC / HE-AACv2 origins)
- Optional: PHP 8.1+ with PHP-FPM (and `php-sqlite3` for ACL & analytics) for `/control`

### Install & Run

```bash
npm install --omit=dev
cp config/outputs.json.example config/outputs.json
# Edit config/outputs.json with your origin stream(s) and VAST/break source(s)
npm start
```

### Verify

```bash
npm run check
npm test
```

## Configuration (`config/outputs.json`)

Only outputs explicitly configured in `config/outputs.json` are routed. See [`config/outputs.json.example`](config/outputs.json.example) for a complete template.

### `vast_forward_params`

Opt-in per output to append listener context values as query parameters (in addition to `[MACRO]` substitution inside your URL template). Accepts an array, comma-separated string, or object map:

- `["age", "gender", "city", "listenerId"]` — appends using the same key name.
- `["seg=custom.segment", "PageUrl=pageUrl"]` — maps a custom target parameter name to a context field.

Values are encoded with `URLSearchParams` (e.g., `+` → `%2B`, `,` → `%2C`), and empty values are omitted.

## HTTP Endpoints

| Endpoint | Description |
|---|---|
| `GET /health`, `/ping` | Engine health, uptime, memory, active listeners, cache & SQLite status |
| `GET /reload`, `/admin/reload` | Reload `config/outputs.json` immediately |
| `GET /outputs` | Sanitized list of configured outputs and active counts |
| `GET /trigger_break?station=<slug>&dur=<sec>` | Manually open a break window for mid-roll insertion |
| `GET /decision?output=<slug>&trigger=<url\|meta\|preroll>` | Test VAST decision & listener context without playback |
| `GET /debug` | Active breaks, cache keys, and AAC diagnostics |
| `GET /clear_cache` | Clear RAM and disk ad caches |
| `GET <public_path>` | Live ICY stream with inline splice |
| `GET /hls/<station>/<mount>/<file>` | Shared HLS output with SGAI interstitials |

Restrict administrative endpoints (`/health`, `/reload`, `/outputs`, `/decision`, `/debug`, `/clear_cache`, `/trigger_break`) to localhost in NGINX. See [`nginx/splicecast.conf.example`](nginx/splicecast.conf.example).

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `9000` | HTTP listen port |
| `SSAI_CONFIG_FILE` | `./config/outputs.json` | Path to runtime config |
| `SSAI_ALLOW_PRIVATE` | `0` | Set to `1` to allow private/loopback URLs (lab testing only) |
| `SSAI_CACHE_DIR` | `./ad_cache` | Transcoded audio disk cache directory |
| `SSAI_SQLITE_FILE` | `<config dir>/ssai.sqlite` | SQLite telemetry database path |
| `SSAI_SQLITE_ENABLED` | `1` | Set to `0` to disable SQLite telemetry |
| `SSAI_SQLITE_FLUSH_MS` | `3000` | SQLite batched flush interval (ms) |
| `SSAI_TELEMETRY_RETENTION_DAYS` | `30` | Raw session/event retention days |
| `VAST_REQUEST_TIMEOUT_MS` | `3000` | Outbound VAST HTTP timeout (ms) |
| `SSAI_BREAK_COOLDOWN_MS` | `90000` | Cooldown between inline metadata breaks |
| `SSAI_PREROLL_COOLDOWN_SEC` | `900` | Default per-output pre-roll cooldown (s) |
| `SSAI_PROFILE_TTL_MS` | `900000` | Stream codec profile cache TTL (ms) |
| `SSAI_PREROLL_PROBE_WAIT_MS` | `2500` | Max wait to verify AAC config before pre-roll |
| `SSAI_ORIGIN_PREPARE_WINDOW_MS` | `1500` | Make-before-break origin buffer lead window |
| `SSAI_MAX_PREPARED_ORIGIN_MS` | `800` | Max buffered resume audio duration |
| `SSAI_MAX_PREPARED_ORIGIN_BYTES` | `65536` | Max buffered resume audio bytes |
| `SSAI_ORIGIN_RECONNECT_MAX_MS` | `15000` | Max origin reconnect duration before closing session |
| `SSAI_ALLOW_AAC_PROFILE_MISMATCH` | `0` | Override strict HE-AAC/HE-AACv2 profile guard |
| `SSAI_ENABLE_VALIDATED_AAC_SILENCE` | `0` | Enable optional FFmpeg-generated profile-matched silence |
| `SSAI_SPLICE_DEBUG` | `0` | Log detailed AAC splice frame diagnostics |
| `SSAI_SPLICE_HEX_DUMP` | `0` | Include first 32 bytes hex dump in splice diagnostics |

## Optional `/control` Panel & PM2

See [`deploy-update.sh`](deploy-update.sh) and [`ecosystem.config.js`](ecosystem.config.js). Change the default credentials in `control/control-config.php` (`admin` / `change-me-now`) before exposing `/control`:

```bash
php -r "echo password_hash('YOUR-NEW-PASSWORD', PASSWORD_DEFAULT), PHP_EOL;"
```

## Roadmap

- **v1.0 (Current)** — Modular ICY (MP3 / AAC-LC / HE-AAC / HE-AACv2) inline SSAI + HLS audio SGAI, multi-VAST routing, open configurable audience context, SQLite telemetry, and optional `/control` panel.
- **v1.1 — HLS Video Manifest Proxy (SGAI + SCTE-35)** — Lightweight `.m3u8` manifest proxy in front of existing HLS video origins, upstream SCTE-35 (`#EXT-X-CUE-OUT` / `#EXT-X-DATERANGE`) break triggers, and video+audio HLS interstitial packaging.
- **v1.2 — Classic HLS SSAI & Segment-Level Beacons** — `#EXT-X-DISCONTINUITY` playlist stitching for legacy players, ABR variant matching, and server-side quartile tracking for HLS.
- **v2.0 — MPEG-DASH Multi-Period SSAI & Shared CMAF Packaging** — `.mpd` manifest proxy with SCTE-35 `<EventStream>` triggers, multi-period insertion, and shared CMAF (fMP4) creative packaging serving both HLS and DASH.

## License

SpliceCast is released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [`LICENSE`](LICENSE) for the full license text.
