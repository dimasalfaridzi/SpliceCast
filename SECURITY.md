# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use GitHub's **Private Vulnerability Reporting** feature on the repository (`Security` → `Report a vulnerability`) or contact the maintainer directly. Please include:

- Affected version and deployment configuration (ICY / HLS / `/control`).
- Minimal reproduction steps or proof-of-concept.
- Expected vs. actual security behaviour.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Model & Defaults (v1.0.1+)

- **Loopback Bind by Default**: `SPLICECAST_BIND_HOST` defaults to `127.0.0.1`.
- **Authenticated Admin API (Fail-Closed)**: All administrative endpoints (`/health`, `/outputs`, `/decision`, `/debug`, `/reload`, `/admin/reload`, `/trigger_break`, `/clear_cache`) require `Authorization: Bearer <token>` (or `X-Admin-Token`) matching `SPLICECAST_ADMIN_TOKEN` / `SPLICECAST_ADMIN_TOKEN_FILE`. If no token is configured, admin routes return `503` unless `SPLICECAST_ALLOW_INSECURE_LOCAL_ADMIN=1` is explicitly set for direct loopback access.
- **State-Changing Methods**: `/reload`, `/admin/reload`, `/trigger_break`, and `/clear_cache` require `POST`.
- **TLS Verification On by Default**: Upstream HTTPS origins, VAST endpoints, tracking beacons, and ad media downloads verify certificates using TLS >= 1.2. Custom CAs are supported via `SPLICECAST_TLS_CA_FILE`. `SPLICECAST_INSECURE_TLS=1` is an explicit opt-in override that logs a startup warning.
- **SSRF Protection**: Outbound URLs validate IPv4, IPv6, and IPv4-mapped IPv6 addresses, pin DNS resolution via custom `lookup`, re-validate every HTTP redirect hop, and restrict `ffmpeg`/`ffprobe` protocol whitelists. Ad media is downloaded via Node's SSRF-protected client to a temporary local file before FFmpeg transcoding.
- **Trusted Reverse Proxies**: Forwarding headers (`CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`) are trusted only when the direct socket peer matches `SPLICECAST_TRUSTED_PROXIES` (default: `loopback`).
- **HLS / SGAI Isolation**: Strict slug/mount/filename/asset-ID validation, `path.resolve` containment checks, and per-process HMAC session IDs verified on `/sgai_assetlist/`.
- **PHP `/control` Panel**: No default password; first-run CLI setup via `php control/setup.php`, `Strict` + `HttpOnly` + conditional `Secure` cookies, CSRF on all mutations including logout, login rate limiting (5 failures / 15 min), strict security headers, and masked GA4 secrets.
- **Privacy by Default**: Listener IPs are masked (`/24` IPv4, `/48` IPv6) before logging or SQLite storage (`SPLICECAST_PRIVACY_IP_MODE=masked`).

## Remaining Limitations

- `ffmpeg` and `ffprobe` for live origin connections still perform their own TLS/DNS connections after Node's pre-flight `validateOutboundUrl` check; DNS rebinding during the brief window between validation and FFmpeg connect is mitigated by protocol whitelists and timeouts, not eliminated inside FFmpeg itself.
- In-memory rate limiting / HMAC session keys (`HLS_SID_SECRET`) reset on process restart unless `SPLICECAST_HLS_SID_SECRET` is explicitly set.
- Operators running multiple instances behind a load balancer must configure shared secrets (`SPLICECAST_ADMIN_TOKEN`, `SPLICECAST_HLS_SID_SECRET`, `SPLICECAST_IP_HASH_SALT`).
- PHP `/control` file-based login rate limiting (used only when `pdo_sqlite` is absent) is per-host in `sys_get_temp_dir()`.
