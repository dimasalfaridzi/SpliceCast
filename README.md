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
- Node.js `>= 22.5.0` (required for built-in `node:sqlite` telemetry and feature tests)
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

| Endpoint | Method | Auth | Description |
|---|---|---|---|
| `GET /health`, `/ping` | `GET`/`HEAD` | Admin token (`SPLICECAST_PUBLIC_LIVENESS=1` opens `/ping`) | Engine health, uptime, memory, active listeners, concurrency & SQLite status |
| `POST /reload`, `/admin/reload` | `POST` | Admin token | Reload `config/outputs.json` immediately |
| `GET /outputs` | `GET` | Admin token | Sanitized list of configured outputs (secrets & query tokens redacted) |
| `POST /trigger_break` | `POST` | Admin token | Manually open a break window (`station` & `dur` via JSON body or query string) |
| `GET /decision?output=<slug>&trigger=<url\|meta\|preroll>` | `GET` | Admin token | Test VAST decision & listener context (redacted URLs & tracking event names) |
| `POST /clear_cache` | `POST` | Admin token | Clear RAM and disk ad caches |
| `GET /debug` | `GET` | Admin token | Active breaks, cache count, concurrency & AAC diagnostics |
| `GET <public_path>` | `GET`/`HEAD` | Public | Live ICY stream with inline splice |
| `GET /hls/<station>/<mount>/<file>` | `GET`/`HEAD` | Public | Shared HLS output with SGAI interstitials |

Restrict administrative endpoints (`/health`, `/reload`, `/outputs`, `/decision`, `/debug`, `/clear_cache`, `/trigger_break`) to localhost in NGINX. See [`nginx/splicecast.conf.example`](nginx/splicecast.conf.example).

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `9000` | Public/combined HTTP listen port |
| `SPLICECAST_BIND_HOST` | `127.0.0.1` | Bind address for the main HTTP server (set `0.0.0.0` for containers) |
| `SPLICECAST_ADMIN_PORT` | `0` | Optional dedicated admin API port (`>0` separates admin from public server) |
| `SPLICECAST_ADMIN_BIND_HOST` | `127.0.0.1` | Bind address for the dedicated admin server |
| `SPLICECAST_ADMIN_TOKEN` | *(empty)* | Bearer token for admin endpoints (fail-closed `503` when unset) |
| `SPLICECAST_ADMIN_TOKEN_FILE` | *(empty)* | Read admin token from a secret file instead of env var |
| `SPLICECAST_ALLOW_INSECURE_LOCAL_ADMIN` | `0` | Opt-in: allow direct loopback admin access without a token |
| `SPLICECAST_PUBLIC_LIVENESS` | `0` | Set to `1` to allow unauthenticated `GET /ping` liveness probes |
| `SPLICECAST_TRUSTED_PROXIES` | `loopback` | Comma-separated IP/CIDR list (`loopback`, `none`, or CIDRs) trusted for forwarding headers |
| `SPLICECAST_TRUST_CF_HEADERS` | `1` | Honor `CF-Connecting-IP` / `True-Client-IP` when peer is a trusted proxy |
| `SPLICECAST_PUBLIC_BASE_URL` | *(empty)* | Explicit external origin URL for HLS SGAI `X-ASSET-LIST` / `/adasset/` links |
| `SPLICECAST_INSECURE_TLS` | `0` | Opt-in override disabling upstream TLS verification (logs warning) |
| `SPLICECAST_TLS_CA_FILE` | *(empty)* | Path to a custom trusted CA bundle PEM file |
| `SSAI_ALLOW_PRIVATE` / `SPLICECAST_ALLOW_PRIVATE` | `0` | Set to `1` to allow private/loopback outbound URLs (lab/private deployments) |
| `SPLICECAST_ALLOWED_PRIVATE_HOSTS` | *(empty)* | Comma-separated allowlist of private hostnames/IPs |
| `SPLICECAST_MAX_REDIRECTS` | `3` | Max outbound HTTP redirects (`0..5`), re-validated per hop |
| `SPLICECAST_MAX_AD_BYTES` | `15728640` | Max downloaded ad creative size (15 MB) |
| `SPLICECAST_AD_FETCH_TIMEOUT_MS` | `10000` | Ad creative download timeout (ms) |
| `SPLICECAST_MAX_FFMPEG_CONCURRENCY` | `4` | Max concurrent FFmpeg transcode/packaging processes |
| `SPLICECAST_MAX_FFPROBE_CONCURRENCY` | `4` | Max concurrent ffprobe inspections |
| `SPLICECAST_MAX_DISK_CACHE_MB` | `512` | Disk ad cache ceiling (MB) before LRU eviction |
| `SPLICECAST_MAX_LISTENERS` | `0` | Max concurrent listeners (`0` = unlimited) |
| `SPLICECAST_HLS_IDLE_TTL_MS` | `600000` | Stop idle HLS packager pipelines after inactivity (ms) |
| `SPLICECAST_PRIVACY_IP_MODE` | `masked` | IP storage/logging mode: `masked`, `hashed`, `full`, or `none` |
| `SPLICECAST_PRIVACY_STORE_UA` | `1` | Set to `0` to omit User-Agent from logs/SQLite/GA4 |
| `SPLICECAST_FORWARD_IP_TO_VAST` | `1` | Set to `0` to stop forwarding listener IP to third-party VAST/beacons |
| `SPLICECAST_IP_HASH_SALT` | *(random/process)* | Stable salt when `SPLICECAST_PRIVACY_IP_MODE=hashed` |
| `SPLICECAST_HLS_SID_SECRET` | *(random/process)* | HMAC secret for SGAI session IDs |
| `SPLICECAST_AUDIT_RETENTION_DAYS` | `90` | SQLite admin audit log retention days |
| `SSAI_CONFIG_FILE` | `./config/outputs.json` | Path to runtime config |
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

Run SpliceCast under a dedicated unprivileged account (e.g., `splicecast`), never as `root`.

Initialize `control/control-config.php` via CLI before exposing `/control`:

```bash
php control/setup.php
```

Copy the generated `SPLICECAST_ADMIN_TOKEN` into your PM2/systemd environment (or `SPLICECAST_ADMIN_TOKEN_FILE` with mode `0600`/`0640`).

## Migration Guide: v1.0.0 → v1.0.1

1. **Bind Address**: Defaults to `127.0.0.1` instead of all interfaces. Set `SPLICECAST_BIND_HOST=0.0.0.0` in Docker/distributed setups.
2. **Admin Authentication**: All admin routes fail closed (`503`) unless `SPLICECAST_ADMIN_TOKEN` (or `SPLICECAST_ADMIN_TOKEN_FILE`) is configured. Send `Authorization: Bearer <token>` (or `X-Admin-Token`).
3. **HTTP Methods**: Change scripts calling `/reload`, `/admin/reload`, `/trigger_break`, or `/clear_cache` from `GET` to `POST`.
4. **Upstream TLS Verification**: Enabled by default (`TLSv1.2+`). Supply internal CAs via `SPLICECAST_TLS_CA_FILE`, or explicitly set `SPLICECAST_INSECURE_TLS=1` only as a temporary override.
5. **Trusted Reverse Proxies**: Configure `SPLICECAST_TRUSTED_PROXIES` (default `loopback`) when behind a non-loopback proxy or Docker bridge. Set `SPLICECAST_PUBLIC_BASE_URL` for explicit HLS SGAI URLs.
6. **Private Network Origins**: Use `SPLICECAST_ALLOWED_PRIVATE_HOSTS` for specific internal hosts instead of globally enabling `SSAI_ALLOW_PRIVATE=1` where possible.
7. **PHP `/control` Setup**: Default `change-me-now` credentials are rejected. Run `php control/setup.php` (or update `control/control-config.php` with a new `password_hash` and `admin_api_token`) and update NGINX using `nginx/splicecast.conf.example`.
8. **Listener Privacy**: Stored/logged IPs now default to `masked` (`/24` IPv4, `/48` IPv6). Set `SPLICECAST_PRIVACY_IP_MODE=full` if you explicitly need full IP persistence.
9. **Node.js Version**: Updated minimum `engines.node` to `>=22.5.0` to match built-in `node:sqlite`.

## Listener Privacy

SpliceCast processes listener IP address, User-Agent, optional geolocation (derived via local `geoip-lite`), optional query/header audience parameters (`age`, `gender`, `city`, `interests`, custom fields), and optional `Referer`. By default, IPs are masked before logging or SQLite storage (`SPLICECAST_PRIVACY_IP_MODE=masked`), raw session/ad logs expire after 30 days, and audit logs expire after 90 days. See [`SECURITY.md`](SECURITY.md) for full details.

## Roadmap

- **v1.0 (Current)** — Modular ICY (MP3 / AAC-LC / HE-AAC / HE-AACv2) inline SSAI + HLS audio SGAI, multi-VAST routing, open configurable audience context, SQLite telemetry, and optional `/control` panel.
- **v1.1 — HLS Video Manifest Proxy (SGAI + SCTE-35)** — Lightweight `.m3u8` manifest proxy in front of existing HLS video origins, upstream SCTE-35 (`#EXT-X-CUE-OUT` / `#EXT-X-DATERANGE`) break triggers, and video+audio HLS interstitial packaging.
- **v1.2 — Classic HLS SSAI & Segment-Level Beacons** — `#EXT-X-DISCONTINUITY` playlist stitching for legacy players, ABR variant matching, and server-side quartile tracking for HLS.
- **v2.0 — MPEG-DASH Multi-Period SSAI & Shared CMAF Packaging** — `.mpd` manifest proxy with SCTE-35 `<EventStream>` triggers, multi-period insertion, and shared CMAF (fMP4) creative packaging serving both HLS and DASH.

## License

SpliceCast is released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [`LICENSE`](LICENSE) for the full license text.
