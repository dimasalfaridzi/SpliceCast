# Changelog

All notable changes to SpliceCast are documented in this file.

## [1.0.1] — Security Hardening

### Added
- Loopback default binding (`SPLICECAST_BIND_HOST=127.0.0.1`) and optional separate admin server (`SPLICECAST_ADMIN_PORT`, `SPLICECAST_ADMIN_BIND_HOST`).
- Centralized admin authentication (`src/security/admin-auth.js`) supporting `SPLICECAST_ADMIN_TOKEN` / `SPLICECAST_ADMIN_TOKEN_FILE`, constant-time comparison, and fail-closed `503` behaviour.
- Explicit TLS configuration module (`src/security/tls.js`) with `TLSv1.2+`, default certificate verification, `SPLICECAST_TLS_CA_FILE`, and opt-in `SPLICECAST_INSECURE_TLS=1` warning.
- Trusted reverse proxy module (`src/security/proxy-trust.js`) with IPv4/IPv6 CIDR matching, right-to-left `X-Forwarded-For` resolution, and safe `resolvePublicBaseUrl`.
- Privacy & redaction helpers (`src/security/privacy.js`) with `SPLICECAST_PRIVACY_IP_MODE` (`masked` default, `hashed`, `full`, `none`), `SPLICECAST_PRIVACY_STORE_UA`, `SPLICECAST_FORWARD_IP_TO_VAST`, and URL credential/token redaction.
- Child-process tracking and concurrency semaphores (`src/audio/concurrency.js`) for FFmpeg and ffprobe, plus disk cache size pruning (`SPLICECAST_MAX_DISK_CACHE_MB`), `SPLICECAST_MAX_LISTENERS`, and idle HLS pipeline reaping (`SPLICECAST_HLS_IDLE_TTL_MS`).
- CLI-only PHP control panel setup utility (`control/setup.php`).
- Automated security regression test suite (`test/security_test.js`).
- `SECURITY.md`, `CHANGELOG.md`, and `package-lock.json`.

### Changed
- **Breaking**: State-changing admin endpoints (`/reload`, `/admin/reload`, `/trigger_break`, `/clear_cache`) now require `POST` (return `405` on `GET`).
- **Breaking**: All admin endpoints require `SPLICECAST_ADMIN_TOKEN` (fail closed with `503` if unset unless `SPLICECAST_ALLOW_INSECURE_LOCAL_ADMIN=1`).
- **Breaking**: Upstream TLS verification is now enabled by default (previously `rejectUnauthorized: false` on origin HTTPS agent).
- **Breaking**: `control/index.php` no longer falls back to `control-config.php.example` or accepts the legacy default `change-me-now` password; run `php control/setup.php` on fresh installs.
- Strengthened SSRF protections in `src/security/ssrf.js` with full IPv4/IPv6/IPv4-mapped IPv6 blocking, DNS pinning (`lookup`), per-redirect validation, and `SPLICECAST_ALLOWED_PRIVATE_HOSTS`.
- Hardened `src/audio/ad-cache.js` and `src/hls/sgai.js` to fetch remote ad creatives via Node's SSRF-protected client into temp files and run FFmpeg with `-protocol_whitelist file,pipe`.
- Hardened HLS/SGAI path containment and added per-process HMAC session ID verification on `/sgai_assetlist/`.
- Aligned `package.json` `engines.node` to `>=22.5.0` (matching built-in `node:sqlite`) and made `test/features_test.js` explicitly `[SKIP]` if `node:sqlite` is absent.
- Hardened `control/index.php` with CSP/security headers, `SameSite=Strict` + conditional `Secure` cookies, POST+CSRF logout, login rate limiting (5 failures / 15 min), prepared statements, credential-rejecting URL checks, and masked GA4 secrets.
- Hardened `nginx/splicecast.conf.example`, `ecosystem.config.js`, and `deploy-update.sh`.

## [1.0.0] — Initial Open-Source Release
- Modular Node.js/FFmpeg SSAI engine for ICY inline splicing (MP3, AAC-LC, HE-AAC, HE-AACv2) and HLS SGAI interstitials.
- Multi-VAST routing (`cascade`, `weighted`, `primary_only`), per-output pre-roll controls & cooldowns, open configurable audience context, optional SQLite telemetry & GA4, and optional PHP `/control` panel.
