<?php
declare(strict_types=1);

// Send baseline security headers on every response.
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");

function isControlHttpsRequest(array $panelCfg = []): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    $trusted = is_array($panelCfg['trusted_proxies'] ?? null) ? $panelCfg['trusted_proxies'] : ['127.0.0.1', '::1'];
    if ($remote !== '' && in_array($remote, $trusted, true)) {
        $fwdProto = strtolower(trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
        if ($fwdProto === 'https') return true;
    }
    return false;
}

function renderSetupRequired(string $reason): never {
    http_response_code(503);
    header('Content-Type: text/html; charset=utf-8');
    $safeReason = htmlspecialchars($reason, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>SpliceCast Control — Setup Required</title>"
        . "<style>:root{font-family:Inter,system-ui,sans-serif;color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c0e12;color:#f5f5f5}.card{width:min(540px,calc(100% - 32px));background:#161920;border:1px solid #2c303a;border-radius:18px;padding:28px}pre{background:#0b0d11;border:1px solid #2c303a;border-radius:10px;padding:12px;overflow:auto}</style></head>"
        . "<body><div class=\"card\"><h1>SpliceCast Control — Setup Required</h1><p>{$safeReason}</p><p>Run the CLI setup utility on the server:</p><pre>php control/setup.php</pre><p>Then configure the printed <code>SPLICECAST_ADMIN_TOKEN</code> for the Node.js engine and reload PHP-FPM/PM2.</p></div></body></html>";
    exit;
}

$panelConfigFile = __DIR__ . '/control-config.php';
if (!is_file($panelConfigFile)) {
    renderSetupRequired('control/control-config.php does not exist. Default credentials are disabled in SpliceCast v1.0.1.');
}
$panel = require $panelConfigFile;
if (!is_array($panel)) {
    renderSetupRequired('control/control-config.php must return a configuration array.');
}
$configuredHash = (string)($panel['password_hash'] ?? '');
if ($configuredHash === '' || password_verify('change-me-now', $configuredHash)) {
    renderSetupRequired('Admin password hash is empty or uses the deprecated default password.');
}
$adminApiToken = trim((string)($panel['admin_api_token'] ?? ''));
if ($adminApiToken === '') {
    $adminApiToken = trim((string)(getenv('SPLICECAST_ADMIN_TOKEN') ?: ''));
}

session_name('splicecast_control');
session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Strict',
    'cookie_secure' => isControlHttpsRequest($panel),
    'use_strict_mode' => true,
    'use_only_cookies' => true,
]);

$configFile = (string)($panel['config_file'] ?? (dirname(__DIR__) . '/config/outputs.json'));
$sqliteFile = (string)($panel['sqlite_file'] ?? (dirname($configFile) . '/ssai.sqlite'));
$ssaiInternalUrl = rtrim((string)($panel['ssai_internal_url'] ?? 'http://127.0.0.1:9000'), '/');

const MAX_PREROLL_COOLDOWN_SEC = 604800; // 7 days
const DEFAULT_PREROLL_COOLDOWN_SEC = 900;

function h(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirectSelf(): never {
    header('Location: ./');
    exit;
}

function csrfToken(): string {
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function verifyCsrf(?string $override = null): void {
    $provided = $override ?? ($_POST['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    if (!is_string($provided) || !hash_equals(csrfToken(), $provided)) {
        http_response_code(400);
        exit('Invalid CSRF token');
    }
}

function sendJson(array $payload, int $status = 200): never {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    exit;
}

function readRequestInput(): array {
    $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
    if (str_contains($ct, 'application/json')) {
        $raw = file_get_contents('php://input');
        if (is_string($raw) && trim($raw) !== '') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
    }
    return $_POST;
}

function loadConfig(string $file): array {
    $sourceFile = is_file($file) ? $file : ($file . '.example');
    if (!is_file($sourceFile)) {
        return ['outputs' => []];
    }
    $raw = file_get_contents($sourceFile);
    if ($raw === false) {
        throw new RuntimeException('Unable to read configuration file.');
    }
    $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    if (!isset($data['outputs']) || !is_array($data['outputs'])) {
        $data['outputs'] = [];
    }
    return $data;
}

function saveConfig(string $file, array $data): void {
    $dir = dirname($file);
    if (!is_dir($dir) && !mkdir($dir, 0770, true) && !is_dir($dir)) {
        throw new RuntimeException('Unable to create configuration directory.');
    }
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    $tmp = $file . '.tmp.' . bin2hex(random_bytes(6));
    if (file_put_contents($tmp, $json, LOCK_EX) === false) {
        throw new RuntimeException('Unable to write temporary configuration file.');
    }
    @chmod($tmp, 0660);
    if (!rename($tmp, $file)) {
        @unlink($tmp);
        throw new RuntimeException('Unable to replace configuration file.');
    }
}

function validHttpUrl(string $url): bool {
    if (!filter_var($url, FILTER_VALIDATE_URL)) return false;
    $parts = parse_url($url);
    if (!is_array($parts)) return false;
    $scheme = strtolower((string)($parts['scheme'] ?? ''));
    if (!in_array($scheme, ['http', 'https'], true)) return false;
    if (isset($parts['user']) || isset($parts['pass'])) return false;
    return true;
}

function getControlClientIp(array $panel): string {
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
    $trusted = is_array($panel['trusted_proxies'] ?? null) ? $panel['trusted_proxies'] : ['127.0.0.1', '::1'];
    if (in_array($remote, $trusted, true)) {
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_REAL_IP'] as $hKey) {
            $cand = trim((string)($_SERVER[$hKey] ?? ''));
            if ($cand !== '' && filter_var($cand, FILTER_VALIDATE_IP)) {
                return $cand;
            }
        }
        $xff = trim((string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''));
        if ($xff !== '') {
            $parts = array_reverse(array_map('trim', explode(',', $xff)));
            foreach ($parts as $cand) {
                if ($cand !== '' && filter_var($cand, FILTER_VALIDATE_IP) && !in_array($cand, $trusted, true)) {
                    return $cand;
                }
            }
        }
    }
    return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '0.0.0.0';
}

function destroyControlSession(): void {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 42000,
            'path' => $params['path'] ?: '/',
            'domain' => $params['domain'] ?: '',
            'secure' => (bool)$params['secure'],
            'httponly' => (bool)$params['httponly'],
            'samesite' => $params['samesite'] ?: 'Strict',
        ]);
    }
    session_destroy();
}

function ssaiInternalRequest(string $url, string $method = 'GET', string $adminToken = '', ?array $jsonBody = null, int $timeoutSec = 3): array {
    $headers = [
        'Accept: application/json',
        'Connection: close',
    ];
    if ($adminToken !== '') {
        $headers[] = 'Authorization: Bearer ' . $adminToken;
    }
    $httpOpts = [
        'method' => strtoupper($method),
        'timeout' => $timeoutSec,
        'ignore_errors' => true,
    ];
    if ($jsonBody !== null) {
        $encoded = json_encode($jsonBody, JSON_UNESCAPED_SLASHES);
        $headers[] = 'Content-Type: application/json';
        $httpOpts['content'] = $encoded === false ? '{}' : $encoded;
    }
    $httpOpts['header'] = implode("\r\n", $headers) . "\r\n";

    $ctx = stream_context_create(['http' => $httpOpts]);
    $raw = @file_get_contents($url, false, $ctx);
    $status = 0;
    if (isset($http_response_header) && is_array($http_response_header)) {
        foreach ($http_response_header as $hdr) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#i', $hdr, $m)) {
                $status = (int)$m[1];
                break;
            }
        }
    }
    if ($raw === false) {
        return ['ok' => false, 'status' => $status, 'data' => null, 'error' => 'Unable to reach SpliceCast Node engine'];
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        return ['ok' => false, 'status' => $status, 'data' => null, 'error' => 'Invalid JSON response from SpliceCast engine'];
    }
    $errMsg = '';
    if ($status < 200 || $status >= 300) {
        $errMsg = (string)($decoded['error'] ?? ('Engine returned HTTP ' . $status));
    }
    return ['ok' => ($status >= 200 && $status < 300), 'status' => $status, 'data' => $decoded, 'error' => $errMsg];
}

function ssaiInternalGet(string $url, int $timeoutSec = 3, string $adminToken = ''): array {
    return ssaiInternalRequest($url, 'GET', $adminToken, null, $timeoutSec);
}

function ssaiInternalPost(string $url, int $timeoutSec = 3, string $adminToken = '', ?array $jsonBody = null): array {
    return ssaiInternalRequest($url, 'POST', $adminToken, $jsonBody, $timeoutSec);
}

// ---------- LOGIN RATE LIMITING ----------
const LOGIN_MAX_FAILURES = 5;
const LOGIN_WINDOW_SEC = 900;

function loginRateLimitKey(string $ip, string $username): string {
    return hash('sha256', strtolower($ip) . '|' . strtolower($username));
}

function checkLoginRateLimit(?PDO $pdo, string $ip, string $username): int {
    $key = loginRateLimitKey($ip, $username);
    $cutoff = time() - LOGIN_WINDOW_SEC;

    if ($pdo) {
        $stmt = $pdo->prepare('SELECT attempts, first_attempt_ts FROM login_attempts WHERE key_hash = ? LIMIT 1');
        $stmt->execute([$key]);
        $row = $stmt->fetch();
        if (!$row) return 0;
        if ((int)$row['first_attempt_ts'] < $cutoff) {
            $pdo->prepare('DELETE FROM login_attempts WHERE key_hash = ?')->execute([$key]);
            return 0;
        }
        if ((int)$row['attempts'] >= LOGIN_MAX_FAILURES) {
            return max(1, ((int)$row['first_attempt_ts'] + LOGIN_WINDOW_SEC) - time());
        }
        return 0;
    }

    $rlFile = sys_get_temp_dir() . '/splicecast_login_rl.json';
    if (!is_file($rlFile)) return 0;
    $data = json_decode((string)@file_get_contents($rlFile), true);
    if (!is_array($data) || !isset($data[$key])) return 0;
    $rec = $data[$key];
    if ((int)($rec['first'] ?? 0) < $cutoff) return 0;
    if ((int)($rec['count'] ?? 0) >= LOGIN_MAX_FAILURES) {
        return max(1, ((int)$rec['first'] + LOGIN_WINDOW_SEC) - time());
    }
    return 0;
}

function recordLoginFailure(?PDO $pdo, string $ip, string $username): void {
    $key = loginRateLimitKey($ip, $username);
    $now = time();
    $cutoff = $now - LOGIN_WINDOW_SEC;

    if ($pdo) {
        $stmt = $pdo->prepare('SELECT attempts, first_attempt_ts FROM login_attempts WHERE key_hash = ? LIMIT 1');
        $stmt->execute([$key]);
        $row = $stmt->fetch();
        if (!$row || (int)$row['first_attempt_ts'] < $cutoff) {
            $pdo->prepare('INSERT OR REPLACE INTO login_attempts (key_hash, attempts, first_attempt_ts) VALUES (?, 1, ?)')->execute([$key, $now]);
        } else {
            $pdo->prepare('UPDATE login_attempts SET attempts = attempts + 1 WHERE key_hash = ?')->execute([$key]);
        }
        return;
    }

    $rlFile = sys_get_temp_dir() . '/splicecast_login_rl.json';
    $data = is_file($rlFile) ? (json_decode((string)@file_get_contents($rlFile), true) ?: []) : [];
    foreach ($data as $k => $v) {
        if ((int)($v['first'] ?? 0) < $cutoff) unset($data[$k]);
    }
    if (!isset($data[$key])) {
        $data[$key] = ['count' => 1, 'first' => $now];
    } else {
        $data[$key]['count'] = (int)$data[$key]['count'] + 1;
    }
    @file_put_contents($rlFile, json_encode($data), LOCK_EX);
    @chmod($rlFile, 0600);
}

function clearLoginFailures(?PDO $pdo, string $ip, string $username): void {
    $key = loginRateLimitKey($ip, $username);
    if ($pdo) {
        $pdo->prepare('DELETE FROM login_attempts WHERE key_hash = ?')->execute([$key]);
        return;
    }
    $rlFile = sys_get_temp_dir() . '/splicecast_login_rl.json';
    if (!is_file($rlFile)) return;
    $data = json_decode((string)@file_get_contents($rlFile), true);
    if (is_array($data) && isset($data[$key])) {
        unset($data[$key]);
        @file_put_contents($rlFile, json_encode($data), LOCK_EX);
    }
}

// ---------- SQLITE INIT & FALLBACK ----------
function sqliteSchemaSql(): string {
    return <<<'SQL'
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  all_outputs INTEGER NOT NULL DEFAULT 0,
  permissions_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS user_outputs (
  user_id INTEGER NOT NULL,
  output_slug TEXT NOT NULL,
  PRIMARY KEY (user_id, output_slug),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  username TEXT NOT NULL,
  action TEXT NOT NULL,
  target_output TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at);

CREATE TABLE IF NOT EXISTS listener_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  station TEXT NOT NULL,
  mount_path TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  duration_sec INTEGER NOT NULL DEFAULT 0,
  bytes_sent INTEGER NOT NULL DEFAULT 0,
  ads_injected INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  listener_id TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  province TEXT NOT NULL DEFAULT '',
  country TEXT NOT NULL DEFAULT '',
  geo_source TEXT NOT NULL DEFAULT 'unknown',
  device_type TEXT NOT NULL DEFAULT 'unknown',
  source_platform TEXT NOT NULL DEFAULT 'unknown',
  referer_host TEXT NOT NULL DEFAULT '',
  age_group TEXT NOT NULL DEFAULT '',
  gender TEXT NOT NULL DEFAULT '',
  custom_attrs_json TEXT NOT NULL DEFAULT '{}',
  interests TEXT NOT NULL DEFAULT '',
  end_reason TEXT NOT NULL DEFAULT 'client_close'
);
CREATE INDEX IF NOT EXISTS idx_listener_sessions_station_ended ON listener_sessions (station, ended_at);
CREATE INDEX IF NOT EXISTS idx_listener_sessions_ended ON listener_sessions (ended_at);

CREATE TABLE IF NOT EXISTS ad_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  station TEXT NOT NULL,
  trigger_type TEXT NOT NULL DEFAULT 'url',
  outcome TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',
  creative_id TEXT NOT NULL DEFAULT '',
  duration_sec INTEGER NOT NULL DEFAULT 0,
  ad_url TEXT NOT NULL DEFAULT '',
  listener_ip TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ad_events_station_created ON ad_events (station, created_at);
CREATE INDEX IF NOT EXISTS idx_ad_events_created ON ad_events (created_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  key_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  first_attempt_ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hourly_stats (
  bucket_hour TEXT NOT NULL,
  station TEXT NOT NULL,
  sessions INTEGER NOT NULL DEFAULT 0,
  total_duration_sec INTEGER NOT NULL DEFAULT 0,
  total_bytes_sent INTEGER NOT NULL DEFAULT 0,
  ads_played INTEGER NOT NULL DEFAULT 0,
  ads_no_fill INTEGER NOT NULL DEFAULT 0,
  ads_skipped_cooldown INTEGER NOT NULL DEFAULT 0,
  ads_skipped_other INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_hour, station)
);
SQL;
}

function initSqliteStore(string $sqliteFile, array $panel): array {
    if (!extension_loaded('pdo_sqlite')) {
        return [
            'enabled' => false,
            'pdo' => null,
            'notice' => 'SQLite extension (pdo_sqlite) is not installed in PHP. Running in JSON/single-admin fallback mode (multi-user ACL and historical analytics are disabled). Install php-sqlite3 and reload PHP-FPM to enable them.',
        ];
    }

    try {
        $dir = dirname($sqliteFile);
        if (!is_dir($dir) && !mkdir($dir, 0770, true) && !is_dir($dir)) {
            throw new RuntimeException('Unable to create SQLite directory: ' . $dir);
        }

        $pdo = new PDO('sqlite:' . $sqliteFile, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $pdo->exec('PRAGMA journal_mode = WAL');
        $pdo->exec('PRAGMA synchronous = NORMAL');
        $pdo->exec('PRAGMA busy_timeout = 5000');
        $pdo->exec('PRAGMA foreign_keys = ON');
        $pdo->exec(sqliteSchemaSql());

        foreach ([$sqliteFile, $sqliteFile . '-wal', $sqliteFile . '-shm'] as $p) {
            if (is_file($p)) @chmod($p, 0660);
        }

        $count = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        if ($count === 0) {
            $seedUser = strtolower(trim((string)($panel['username'] ?? 'admin')));
            if ($seedUser === '') $seedUser = 'admin';
            $seedHash = (string)($panel['password_hash'] ?? '');
            if ($seedHash === '' || password_verify('change-me-now', $seedHash)) {
                throw new RuntimeException('Refusing to seed SQLite admin without a secure password hash. Run php control/setup.php.');
            }
            $now = gmdate('c');
            $stmt = $pdo->prepare(
                'INSERT INTO users (username, display_name, password_hash, role, all_outputs, permissions_json, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                $seedUser,
                'Administrator',
                $seedHash,
                'admin',
                1,
                json_encode(defaultPermissionsForRole('admin')),
                1,
                $now,
                $now,
            ]);
        }

        return ['enabled' => true, 'pdo' => $pdo, 'notice' => ''];
    } catch (Throwable $e) {
        return [
            'enabled' => false,
            'pdo' => null,
            'notice' => 'SQLite unavailable (' . $e->getMessage() . '). Running in JSON/single-admin fallback mode.',
        ];
    }
}

// ---------- ACL & PERMISSIONS ----------
function allPermissionKeys(): array {
    return [
        'create_outputs',
        'edit_outputs',
        'delete_outputs',
        'toggle_outputs',
        'test_vast',
        'view_listeners',
        'view_analytics',
        'view_audit',
        'manage_engine',
        'manage_users',
    ];
}

function defaultPermissionsForRole(string $role): array {
    $role = strtolower(trim($role));
    if ($role === 'admin') {
        $all = [];
        foreach (allPermissionKeys() as $k) $all[$k] = true;
        return $all;
    }
    if ($role === 'operator') {
        return [
            'create_outputs' => false,
            'edit_outputs' => true,
            'delete_outputs' => false,
            'toggle_outputs' => true,
            'test_vast' => true,
            'view_listeners' => true,
            'view_analytics' => true,
            'view_audit' => false,
            'manage_engine' => false,
            'manage_users' => false,
        ];
    }
    return [
        'create_outputs' => false,
        'edit_outputs' => false,
        'delete_outputs' => false,
        'toggle_outputs' => false,
        'test_vast' => false,
        'view_listeners' => true,
        'view_analytics' => true,
        'view_audit' => false,
        'manage_engine' => false,
        'manage_users' => false,
    ];
}

function effectivePermissions(string $role, ?string $rawJson): array {
    $role = in_array($role, ['admin', 'operator', 'viewer'], true) ? $role : 'viewer';
    $defaults = defaultPermissionsForRole($role);
    if ($role === 'admin') return $defaults;

    $decoded = is_string($rawJson) && $rawJson !== '' ? json_decode($rawJson, true) : null;
    if (!is_array($decoded)) return $defaults;

    $effective = $defaults;
    foreach (allPermissionKeys() as $key) {
        if (array_key_exists($key, $decoded)) {
            $effective[$key] = !empty($decoded[$key]);
        }
    }
    $effective['manage_users'] = false;
    return $effective;
}

function hashFingerprint(string $passwordHash): string {
    return substr(hash('sha256', $passwordHash), 0, 16);
}

function loadUserRecordById(PDO $pdo, int $userId): ?array {
    $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$userId]);
    $row = $stmt->fetch();
    if (!$row) return null;

    $outStmt = $pdo->prepare('SELECT output_slug FROM user_outputs WHERE user_id = ? ORDER BY output_slug ASC');
    $outStmt->execute([$userId]);
    $allowedOutputs = array_map(static fn($r) => (string)$r['output_slug'], $outStmt->fetchAll());
    $role = (string)($row['role'] ?? 'viewer');
    $allOutputs = ($role === 'admin') ? true : !empty($row['all_outputs']);

    return [
        'id' => (int)$row['id'],
        'username' => (string)$row['username'],
        'display_name' => (string)($row['display_name'] ?: $row['username']),
        'password_hash' => (string)$row['password_hash'],
        'role' => $role,
        'all_outputs' => $allOutputs,
        'allowed_outputs' => $allOutputs ? ['*'] : $allowedOutputs,
        'permissions' => effectivePermissions($role, (string)($row['permissions_json'] ?? '{}')),
        'enabled' => !empty($row['enabled']),
        'created_at' => (string)$row['created_at'],
        'updated_at' => (string)$row['updated_at'],
        'last_login_at' => $row['last_login_at'] ? (string)$row['last_login_at'] : null,
        'fallback_mode' => false,
    ];
}

function publicUserShape(array $user): array {
    return [
        'id' => $user['id'] ?? 0,
        'username' => $user['username'],
        'display_name' => $user['display_name'],
        'role' => $user['role'],
        'all_outputs' => !empty($user['all_outputs']),
        'allowed_outputs' => $user['allowed_outputs'] ?? [],
        'permissions' => $user['permissions'] ?? [],
        'enabled' => !empty($user['enabled']),
        'created_at' => $user['created_at'] ?? null,
        'updated_at' => $user['updated_at'] ?? null,
        'last_login_at' => $user['last_login_at'] ?? null,
        'fallback_mode' => !empty($user['fallback_mode']),
    ];
}

function loadAuthenticatedUser(?PDO $pdo, array $panel, bool $sqliteEnabled): ?array {
    if (empty($_SESSION['authenticated'])) {
        return null;
    }

    if (!$sqliteEnabled || !$pdo) {
        $sessUser = (string)($_SESSION['auth_username'] ?? '');
        $panelUser = (string)($panel['username'] ?? 'admin');
        if ($sessUser !== '' && !hash_equals($panelUser, $sessUser)) {
            return null;
        }
        return [
            'id' => 0,
            'username' => $panelUser,
            'display_name' => 'Administrator',
            'role' => 'admin',
            'all_outputs' => true,
            'allowed_outputs' => ['*'],
            'permissions' => defaultPermissionsForRole('admin'),
            'enabled' => true,
            'fallback_mode' => true,
        ];
    }

    $uid = (int)($_SESSION['auth_user_id'] ?? 0);
    if ($uid <= 0) return null;
    $user = loadUserRecordById($pdo, $uid);
    if (!$user || !$user['enabled']) {
        return null;
    }
    $fp = (string)($_SESSION['auth_hash_fp'] ?? '');
    if ($fp !== '' && !hash_equals($fp, hashFingerprint($user['password_hash']))) {
        return null;
    }
    return $user;
}

function hasPerm(array $user, string $perm): bool {
    if (($user['role'] ?? '') === 'admin') return true;
    return !empty($user['permissions'][$perm]);
}

function requirePerm(array $user, string $perm): void {
    if (!hasPerm($user, $perm)) {
        sendJson(['ok' => false, 'error' => "Forbidden: missing permission '{$perm}'."], 403);
    }
}

function canAccessOutput(array $user, string $slug): bool {
    if (($user['role'] ?? '') === 'admin' || !empty($user['all_outputs'])) return true;
    return in_array($slug, $user['allowed_outputs'] ?? [], true);
}

function filterOutputsForUser(array $outputs, array $user): array {
    if (($user['role'] ?? '') === 'admin' || !empty($user['all_outputs'])) {
        return $outputs;
    }
    $filtered = [];
    foreach ($outputs as $k => $v) {
        if (canAccessOutput($user, (string)$k)) {
            $filtered[$k] = $v;
        }
    }
    return $filtered;
}

function recordAudit(?PDO $pdo, array $user, string $action, string $targetOutput = '', string $summary = ''): void {
    if (!$pdo) return;
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO audit_logs (created_at, username, action, target_output, summary, ip) VALUES (?, ?, ?, ?, ?, ?)'
        );
        $stmt->execute([
            gmdate('c'),
            (string)($user['username'] ?? 'unknown'),
            substr($action, 0, 64),
            substr($targetOutput, 0, 128),
            substr($summary, 0, 512),
            substr((string)($_SERVER['REMOTE_ADDR'] ?? ''), 0, 128),
        ]);
    } catch (Throwable $e) {
        // Never fail a control mutation due to audit write
    }
}

// ---------- OUTPUT NORMALIZATION & VALIDATION ----------
function normalizeOutputsForUi(array $outputs): array {
    $result = [];
    foreach ($outputs as $key => $out) {
        if (!is_array($out)) continue;
        $k = (string)$key;
        $prerollEnabled = !empty($out['preroll_enabled']);
        $prerollMode = strtolower((string)($out['preroll_vast_mode'] ?? 'main')) === 'custom' ? 'custom' : 'main';
        $routingMode = strtolower((string)($out['vast_routing_mode'] ?? 'cascade'));
        if (!in_array($routingMode, ['cascade', 'weighted', 'primary_only'], true)) {
            $routingMode = 'cascade';
        }
        $primaryWeight = isset($out['vast_primary_weight']) ? (int)$out['vast_primary_weight'] : 70;
        $primaryWeight = max(0, min(100, $primaryWeight));

        $cooldownEnabled = true;
        $cooldownSec = DEFAULT_PREROLL_COOLDOWN_SEC;
        if (array_key_exists('preroll_cooldown_enabled', $out) && empty($out['preroll_cooldown_enabled'])) {
            $cooldownEnabled = false;
            $cooldownSec = 0;
        } elseif (array_key_exists('preroll_cooldown_sec', $out) && $out['preroll_cooldown_sec'] !== '' && $out['preroll_cooldown_sec'] !== null) {
            $rawCd = (int)$out['preroll_cooldown_sec'];
            if ($rawCd <= 0) {
                $cooldownEnabled = false;
                $cooldownSec = 0;
            } else {
                $cooldownEnabled = true;
                $cooldownSec = min(MAX_PREROLL_COOLDOWN_SEC, $rawCd);
            }
        }

        $result[$k] = [
            'name' => (string)($out['name'] ?? $k),
            'enabled' => !isset($out['enabled']) || !empty($out['enabled']),
            'public_path' => (string)($out['public_path'] ?? ('/live/' . $k)),
            'origin_url' => (string)($out['origin_url'] ?? ''),
            'vast_url' => (string)($out['vast_url'] ?? ''),
            'fallback_vast_url' => (string)($out['fallback_vast_url'] ?? ''),
            'vast_routing_mode' => $routingMode,
            'vast_primary_weight' => $primaryWeight,
            'vast_cascade_on_no_fill' => !array_key_exists('vast_cascade_on_no_fill', $out) || !empty($out['vast_cascade_on_no_fill']),
            'vast_forward_params' => is_array($out['vast_forward_params'] ?? null)
                ? implode(',', array_map('strval', $out['vast_forward_params']))
                : (string)($out['vast_forward_params'] ?? ''),
            'break_trigger_cues' => (string)($out['break_trigger_cues'] ?? 'AdBreaks'),
            'preroll_enabled' => $prerollEnabled,
            'preroll_vast_mode' => $prerollMode,
            'preroll_vast_url' => (string)($out['preroll_vast_url'] ?? ''),
            'preroll_cooldown_enabled' => $cooldownEnabled,
            'preroll_cooldown_sec' => $cooldownSec,
            'ga4_measurement_id' => (string)($out['ga4_measurement_id'] ?? ''),
            'ga4_secret_set' => ((string)($out['ga4_api_secret'] ?? '')) !== '',
            'ga4_api_secret' => '',
        ];
    }
    return $result;
}

function validateAndSaveOutput(array $input, string $configFile, string $ssaiInternalUrl, string $adminApiToken, array $user, ?PDO $pdo): array {
    $config = loadConfig($configFile);
    $originalKey = strtolower(trim((string)($input['original_key'] ?? '')));
    $key = strtolower(trim((string)($input['key'] ?? '')));
    $name = trim((string)($input['name'] ?? ''));
    $publicPath = trim((string)($input['public_path'] ?? ''));
    $origin = trim((string)($input['origin_url'] ?? ''));
    $vast = trim((string)($input['vast_url'] ?? ''));
    $fallback = trim((string)($input['fallback_vast_url'] ?? ''));
    $vastRoutingMode = strtolower(trim((string)($input['vast_routing_mode'] ?? 'cascade')));
    $vastPrimaryWeight = (int)($input['vast_primary_weight'] ?? 70);
    $vastCascadeOnNoFill = !empty($input['vast_cascade_on_no_fill']);
    $vastForwardRaw = $input['vast_forward_params'] ?? '';
    if (is_array($vastForwardRaw)) {
        $vastForwardParams = array_values(array_filter(array_map(static fn($v) => trim((string)$v), $vastForwardRaw), static fn($v) => $v !== ''));
    } else {
        $vastForwardParams = array_values(array_filter(array_map('trim', explode(',', (string)$vastForwardRaw)), static fn($v) => $v !== ''));
    }
    $breakTriggerCues = trim((string)($input['break_trigger_cues'] ?? 'AdBreaks'));
    if ($breakTriggerCues === '') $breakTriggerCues = 'AdBreaks';
    $prerollEnabled = !empty($input['preroll_enabled']);
    $prerollVastMode = strtolower(trim((string)($input['preroll_vast_mode'] ?? 'main')));
    $prerollVast = trim((string)($input['preroll_vast_url'] ?? ''));
    $prerollCooldownEnabled = !array_key_exists('preroll_cooldown_enabled', $input) || !empty($input['preroll_cooldown_enabled']);
    $prerollCooldownSecRaw = $input['preroll_cooldown_sec'] ?? DEFAULT_PREROLL_COOLDOWN_SEC;
    $prerollCooldownSec = $prerollCooldownEnabled ? (int)$prerollCooldownSecRaw : 0;
    $gaId = trim((string)($input['ga4_measurement_id'] ?? ''));
    $gaSecret = trim((string)($input['ga4_api_secret'] ?? ''));
    $enabled = !empty($input['enabled']);

    $isCreate = ($originalKey === '');
    if ($isCreate) {
        requirePerm($user, 'create_outputs');
    } else {
        requirePerm($user, 'edit_outputs');
        if (!canAccessOutput($user, $originalKey)) {
            sendJson(['ok' => false, 'error' => 'Forbidden: output not assigned to your account.'], 403);
        }
        if ($originalKey !== $key && ($user['role'] ?? '') !== 'admin' && !hasPerm($user, 'create_outputs')) {
            sendJson(['ok' => false, 'error' => 'Forbidden: renaming output slugs requires create/admin permission.'], 403);
        }
    }

    if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/', $key)) {
        throw new RuntimeException('Output slug must use lowercase letters, numbers, hyphen, or underscore.');
    }
    if ($isCreate && isset($config['outputs'][$key])) {
        throw new RuntimeException("An output with slug '{$key}' already exists.");
    }
    if ($publicPath === '' || $publicPath[0] !== '/') {
        throw new RuntimeException('Public endpoint must begin with /.');
    }
    if (str_contains($publicPath, '?') || str_contains($publicPath, '#')) {
        throw new RuntimeException('Public endpoint must contain only a URL path, without query strings or fragments.');
    }
    $publicPath = (string)preg_replace('#/+#', '/', $publicPath);
    if (strlen($publicPath) > 1) $publicPath = rtrim($publicPath, '/');
    if (preg_match('#^/(control|outputs|debug|decision|clear_cache|trigger_break|hls|sgai_assetlist|adasset|health|ping|reload|admin)(/|$)#', $publicPath)) {
        throw new RuntimeException('That public endpoint is reserved by the SSAI server.');
    }
    foreach (($config['outputs'] ?? []) as $existingKey => $existingOutput) {
        if ($existingKey === $originalKey) continue;
        $existingPath = (string)($existingOutput['public_path'] ?? ('/live/' . $existingKey));
        $existingPath = (string)preg_replace('#/+#', '/', $existingPath);
        if (strlen($existingPath) > 1) $existingPath = rtrim($existingPath, '/');
        if ($existingPath === $publicPath) {
            throw new RuntimeException('That public endpoint is already assigned to another output.');
        }
    }
    if (!validHttpUrl($origin)) throw new RuntimeException('Origin stream URL must be a valid HTTP or HTTPS URL.');
    if ($vast !== '' && !validHttpUrl($vast)) throw new RuntimeException('Primary VAST URL is invalid.');
    if ($fallback !== '' && !validHttpUrl($fallback)) throw new RuntimeException('Fallback VAST URL is invalid.');
    if (!in_array($vastRoutingMode, ['cascade', 'weighted', 'primary_only'], true)) {
        throw new RuntimeException('VAST routing mode must be cascade, weighted, or primary_only.');
    }
    $vastPrimaryWeight = max(0, min(100, $vastPrimaryWeight));
    if (!in_array($prerollVastMode, ['main', 'custom'], true)) {
        throw new RuntimeException('Pre-roll VAST source must be either main or custom.');
    }
    if ($prerollVast !== '' && !validHttpUrl($prerollVast)) {
        throw new RuntimeException('Custom pre-roll VAST URL is invalid.');
    }
    if ($prerollEnabled && $prerollVastMode === 'custom' && $prerollVast === '') {
        throw new RuntimeException('Custom pre-roll VAST URL is required when custom pre-roll VAST is selected.');
    }
    if ($prerollCooldownEnabled) {
        if ($prerollCooldownSec < 1 || $prerollCooldownSec > MAX_PREROLL_COOLDOWN_SEC) {
            throw new RuntimeException('Pre-roll cooldown duration must be between 1 and 604800 seconds (7 days), or uncheck cooldown for no cooldown.');
        }
    } else {
        $prerollCooldownSec = 0;
    }

    $existingItem = [];
    if ($originalKey !== '' && isset($config['outputs'][$originalKey]) && is_array($config['outputs'][$originalKey])) {
        $existingItem = $config['outputs'][$originalKey];
    }
    if ($originalKey !== '' && $originalKey !== $key) unset($config['outputs'][$originalKey]);

    $config['outputs'][$key] = array_merge($existingItem, [
        'name' => $name !== '' ? $name : $key,
        'enabled' => $enabled,
        'public_path' => $publicPath,
        'origin_url' => $origin,
        'vast_url' => $vast,
        'fallback_vast_url' => $fallback,
        'vast_routing_mode' => $vastRoutingMode,
        'vast_primary_weight' => $vastPrimaryWeight,
        'vast_cascade_on_no_fill' => $vastCascadeOnNoFill,
        'vast_forward_params' => $vastForwardParams,
        'break_trigger_cues' => $breakTriggerCues,
        'preroll_enabled' => $prerollEnabled,
        'preroll_vast_mode' => $prerollVastMode,
        'preroll_vast_url' => $prerollVast,
        'preroll_cooldown_enabled' => $prerollCooldownEnabled,
        'preroll_cooldown_sec' => $prerollCooldownSec,
        'ga4_measurement_id' => $gaId,
        'ga4_api_secret' => $gaSecret !== '' ? $gaSecret : (string)($existingItem['ga4_api_secret'] ?? ''),
    ]);
    ksort($config['outputs']);
    saveConfig($configFile, $config);

    // Maintain user_outputs ACL on rename or create
    if ($pdo && ($user['id'] ?? 0) > 0) {
        if ($originalKey !== '' && $originalKey !== $key) {
            $pdo->prepare('UPDATE OR IGNORE user_outputs SET output_slug = ? WHERE output_slug = ?')->execute([$key, $originalKey]);
            $pdo->prepare('DELETE FROM user_outputs WHERE output_slug = ?')->execute([$originalKey]);
        }
        if ($isCreate && empty($user['all_outputs'])) {
            $pdo->prepare('INSERT OR IGNORE INTO user_outputs (user_id, output_slug) VALUES (?, ?)')->execute([(int)$user['id'], $key]);
            $user['allowed_outputs'][] = $key;
        }
    }

    recordAudit(
        $pdo,
        $user,
        $isCreate ? 'output_create' : 'output_update',
        $key,
        sprintf('path=%s preroll=%s cooldown=%s', $publicPath, $prerollEnabled ? 'on' : 'off', $prerollCooldownEnabled ? ($prerollCooldownSec . 's') : 'none')
    );

    $reloadRes = ssaiInternalPost($ssaiInternalUrl . '/reload', 2, $adminApiToken);

    return [
        'saved_key' => $key,
        'outputs' => normalizeOutputsForUi(filterOutputsForUser($config['outputs'], $user)),
        'engine_reloaded' => !empty($reloadRes['ok']),
    ];
}

// ---------- ANALYTICS QUERIES ----------
function buildStationAclClause(array $user, string $column, array &$params): string {
    if (($user['role'] ?? '') === 'admin' || !empty($user['all_outputs'])) {
        return '1=1';
    }
    $allowed = array_values(array_filter($user['allowed_outputs'] ?? [], static fn($v) => $v !== '*'));
    if (count($allowed) === 0) {
        return '1=0';
    }
    $placeholders = implode(',', array_fill(0, count($allowed), '?'));
    foreach ($allowed as $slug) $params[] = $slug;
    return "{$column} IN ({$placeholders})";
}

function queryAnalyticsPayload(PDO $pdo, array $user, string $range, string $stationFilter): array {
    $hours = match ($range) {
        '7d' => 168,
        '30d' => 720,
        default => 24,
    };
    $cutoffIso = gmdate('c', time() - ($hours * 3600));

    if ($stationFilter !== '' && !canAccessOutput($user, $stationFilter)) {
        sendJson(['ok' => false, 'error' => 'Forbidden: station not assigned to your account.'], 403);
    }

    $makeWhere = static function (string $timeCol, string $stationCol) use ($user, $cutoffIso, $stationFilter): array {
        $params = [$cutoffIso];
        $clauses = ["{$timeCol} >= ?"];
        if ($stationFilter !== '') {
            $clauses[] = "{$stationCol} = ?";
            $params[] = $stationFilter;
        } else {
            $clauses[] = buildStationAclClause($user, $stationCol, $params);
        }
        return [implode(' AND ', $clauses), $params];
    };

    // 1) Session KPIs
    [$sessWhere, $sessParams] = $makeWhere('ended_at', 'station');
    $sessKpiStmt = $pdo->prepare(
        "SELECT COUNT(*) AS sessions, COALESCE(SUM(duration_sec), 0) AS total_duration_sec, COALESCE(AVG(duration_sec), 0) AS avg_duration_sec, COALESCE(SUM(bytes_sent), 0) AS total_bytes_sent, COALESCE(SUM(ads_injected), 0) AS total_session_ads FROM listener_sessions WHERE {$sessWhere}"
    );
    $sessKpiStmt->execute($sessParams);
    $sessKpi = $sessKpiStmt->fetch() ?: [];

    // 2) Ad event KPIs
    [$adWhere, $adParams] = $makeWhere('created_at', 'station');
    $adKpiStmt = $pdo->prepare(
        "SELECT outcome, COUNT(*) AS cnt FROM ad_events WHERE {$adWhere} GROUP BY outcome"
    );
    $adKpiStmt->execute($adParams);
    $adOutcomeCounts = [];
    foreach ($adKpiStmt->fetchAll() as $r) {
        $adOutcomeCounts[(string)$r['outcome']] = (int)$r['cnt'];
    }
    $adsPlayed = $adOutcomeCounts['played'] ?? 0;
    $adsNoFill = $adOutcomeCounts['no_fill'] ?? 0;
    $adsCooldown = $adOutcomeCounts['skipped_cooldown'] ?? 0;
    $adsOther = ($adOutcomeCounts['skipped_unverified'] ?? 0) + ($adOutcomeCounts['skipped_incompatible'] ?? 0);
    $adAttempts = $adsPlayed + $adsNoFill;
    $fillRatePct = $adAttempts > 0 ? round(($adsPlayed / $adAttempts) * 100, 1) : 0.0;

    // 3) Per-station breakdown (hourly_stats covers both sessions and ad outcomes cleanly)
    [$hrWhere, $hrParams] = $makeWhere('bucket_hour', 'station');
    $stStmt = $pdo->prepare(
        "SELECT station, SUM(sessions) AS sessions, SUM(total_duration_sec) AS total_duration_sec, SUM(total_bytes_sent) AS total_bytes_sent, SUM(ads_played) AS ads_played, SUM(ads_no_fill) AS ads_no_fill, SUM(ads_skipped_cooldown) AS ads_skipped_cooldown, SUM(ads_skipped_other) AS ads_skipped_other FROM hourly_stats WHERE {$hrWhere} GROUP BY station ORDER BY sessions DESC, ads_played DESC"
    );
    $stStmt->execute($hrParams);
    $byStation = $stStmt->fetchAll();

    // 4) Top cities
    $cityStmt = $pdo->prepare(
        "SELECT COALESCE(NULLIF(city, ''), 'Unknown') AS city, COALESCE(NULLIF(country, ''), '') AS country, COUNT(*) AS sessions, SUM(duration_sec) AS listen_sec FROM listener_sessions WHERE {$sessWhere} GROUP BY city, country ORDER BY sessions DESC LIMIT 10"
    );
    $cityStmt->execute($sessParams);
    $topCities = $cityStmt->fetchAll();

    // 5) Devices & platforms
    $devStmt = $pdo->prepare(
        "SELECT COALESCE(NULLIF(device_type, ''), 'unknown') AS device_type, COALESCE(NULLIF(source_platform, ''), 'unknown') AS source_platform, COUNT(*) AS sessions FROM listener_sessions WHERE {$sessWhere} GROUP BY device_type, source_platform ORDER BY sessions DESC LIMIT 10"
    );
    $devStmt->execute($sessParams);
    $topDevices = $devStmt->fetchAll();

    // 6) Recent sessions (full IP + UA)
    $recSessStmt = $pdo->prepare(
        "SELECT id, station, started_at, ended_at, duration_sec, bytes_sent, ads_injected, ip, user_agent, listener_id, city, province, country, device_type, source_platform, age_group, gender, custom_attrs_json, end_reason FROM listener_sessions WHERE {$sessWhere} ORDER BY ended_at DESC, id DESC LIMIT 50"
    );
    $recSessStmt->execute($sessParams);
    $recentSessions = $recSessStmt->fetchAll();

    // 7) Recent ad events
    $recAdStmt = $pdo->prepare(
        "SELECT id, created_at, station, trigger_type, outcome, provider, creative_id, duration_sec, listener_ip, reason FROM ad_events WHERE {$adWhere} ORDER BY created_at DESC, id DESC LIMIT 50"
    );
    $recAdStmt->execute($adParams);
    $recentAdEvents = $recAdStmt->fetchAll();

    return [
        'range' => $range,
        'cutoff_at' => $cutoffIso,
        'summary' => [
            'sessions' => (int)($sessKpi['sessions'] ?? 0),
            'total_duration_sec' => (int)($sessKpi['total_duration_sec'] ?? 0),
            'avg_duration_sec' => (int)round((float)($sessKpi['avg_duration_sec'] ?? 0)),
            'total_bytes_sent' => (int)($sessKpi['total_bytes_sent'] ?? 0),
            'ads_played' => $adsPlayed,
            'ads_no_fill' => $adsNoFill,
            'ads_skipped_cooldown' => $adsCooldown,
            'ads_skipped_other' => $adsOther,
            'fill_rate_pct' => $fillRatePct,
        ],
        'by_station' => $byStation,
        'top_cities' => $topCities,
        'top_devices' => $topDevices,
        'recent_sessions' => $recentSessions,
        'recent_ad_events' => $recentAdEvents,
    ];
}

// ---------- INIT DB + AUTH ----------
$sqliteInit = initSqliteStore($sqliteFile, $panel);
$sqliteEnabled = (bool)$sqliteInit['enabled'];
/** @var ?PDO $pdo */
$pdo = $sqliteInit['pdo'];
$sqliteNotice = (string)$sqliteInit['notice'];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && (string)($_POST['action'] ?? '') === 'logout') {
    verifyCsrf();
    destroyControlSession();
    redirectSelf();
}

$currentUser = loadAuthenticatedUser($pdo, $panel, $sqliteEnabled);
if (!empty($_SESSION['authenticated']) && !$currentUser) {
    // Session user was disabled, deleted, or had password changed
    $_SESSION = [];
    if (isset($_GET['api'])) {
        sendJson(['ok' => false, 'error' => 'Session invalidated. Please sign in again.'], 401);
    }
}

// ---------- AUTHENTICATED JSON AJAX API ----------
if (isset($_GET['api'])) {
    $api = (string)$_GET['api'];
    if (!$currentUser) {
        sendJson(['ok' => false, 'error' => 'Session expired. Please sign in again.'], 401);
    }

    try {
        if ($api === 'state' && $_SERVER['REQUEST_METHOD'] === 'GET') {
            $config = loadConfig($configFile);
            $filtered = filterOutputsForUser($config['outputs'], $currentUser);
            sendJson([
                'ok' => true,
                'csrf' => csrfToken(),
                'outputs' => normalizeOutputsForUi($filtered),
                'all_output_keys' => array_values(array_keys($config['outputs'] ?? [])),
                'user' => publicUserShape($currentUser),
                'sqlite_enabled' => $sqliteEnabled,
                'sqlite_notice' => $sqliteNotice,
            ]);
        }

        if ($api === 'stats' && $_SERVER['REQUEST_METHOD'] === 'GET') {
            $res = ssaiInternalGet($ssaiInternalUrl . '/health', 3, $adminApiToken);
            $health = $res['data'];
            if (is_array($health)) {
                $isAllOutputs = (($currentUser['role'] ?? '') === 'admin' || !empty($currentUser['all_outputs']));
                $canViewClients = hasPerm($currentUser, 'view_listeners');

                if (!$isAllOutputs) {
                    $activeByOut = [];
                    foreach (($health['active_listeners_by_output'] ?? []) as $k => $v) {
                        if (canAccessOutput($currentUser, (string)$k)) $activeByOut[$k] = $v;
                    }
                    $statsByOut = [];
                    foreach (($health['stats_by_output'] ?? []) as $k => $v) {
                        if (canAccessOutput($currentUser, (string)$k)) $statsByOut[$k] = $v;
                    }
                    $clientsByOut = [];
                    if ($canViewClients) {
                        foreach (($health['active_clients_by_output'] ?? []) as $k => $v) {
                            if (canAccessOutput($currentUser, (string)$k)) $clientsByOut[$k] = $v;
                        }
                    }
                    $health['active_listeners_by_output'] = $activeByOut;
                    $health['stats_by_output'] = $statsByOut;
                    $health['active_clients_by_output'] = $clientsByOut;
                    $health['total_active_listeners'] = array_sum(array_map('intval', $activeByOut));
                } elseif (!$canViewClients) {
                    $health['active_clients_by_output'] = [];
                }
            }
            sendJson([
                'ok' => true,
                'engine_online' => !empty($res['ok']),
                'health' => $health,
                'error' => $res['ok'] ? '' : $res['error'],
            ]);
        }

        if ($api === 'analytics' && $_SERVER['REQUEST_METHOD'] === 'GET') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'Analytics unavailable: SQLite is not enabled.'], 503);
            }
            requirePerm($currentUser, 'view_analytics');
            $range = (string)($_GET['range'] ?? '24h');
            if (!in_array($range, ['24h', '7d', '30d'], true)) $range = '24h';
            $stationFilter = strtolower(trim((string)($_GET['station'] ?? '')));
            sendJson([
                'ok' => true,
                'analytics' => queryAnalyticsPayload($pdo, $currentUser, $range, $stationFilter),
            ]);
        }

        if ($api === 'audit_logs' && $_SERVER['REQUEST_METHOD'] === 'GET') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'Audit logs unavailable: SQLite is not enabled.'], 503);
            }
            requirePerm($currentUser, 'view_audit');
            $rows = $pdo->query('SELECT id, created_at, username, action, target_output, summary, ip FROM audit_logs ORDER BY id DESC LIMIT 150')->fetchAll();
            sendJson(['ok' => true, 'logs' => $rows]);
        }

        if ($api === 'users_list' && $_SERVER['REQUEST_METHOD'] === 'GET') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'User management unavailable: SQLite is not enabled.'], 503);
            }
            requirePerm($currentUser, 'manage_users');
            $rows = $pdo->query('SELECT id FROM users ORDER BY username ASC')->fetchAll();
            $users = [];
            foreach ($rows as $r) {
                $u = loadUserRecordById($pdo, (int)$r['id']);
                if ($u) $users[] = publicUserShape($u);
            }
            $config = loadConfig($configFile);
            sendJson([
                'ok' => true,
                'users' => $users,
                'all_output_keys' => array_values(array_keys($config['outputs'] ?? [])),
            ]);
        }

        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            sendJson(['ok' => false, 'error' => 'Method not allowed'], 405);
        }

        $input = readRequestInput();
        verifyCsrf(isset($input['csrf']) && is_string($input['csrf']) ? $input['csrf'] : null);

        if ($api === 'save') {
            $saved = validateAndSaveOutput($input, $configFile, $ssaiInternalUrl, $adminApiToken, $currentUser, $pdo);
            $msg = "Output '{$saved['saved_key']}' saved." . ($saved['engine_reloaded'] ? ' Engine reloaded.' : ' Saved to disk.');
            sendJson([
                'ok' => true,
                'notice' => $msg,
                'saved_key' => $saved['saved_key'],
                'outputs' => $saved['outputs'],
                'user' => publicUserShape($currentUser),
                'engine_reloaded' => $saved['engine_reloaded'],
            ]);
        }

        if ($api === 'toggle') {
            requirePerm($currentUser, 'toggle_outputs');
            $key = strtolower(trim((string)($input['key'] ?? '')));
            if ($key === '' || !canAccessOutput($currentUser, $key)) {
                sendJson(['ok' => false, 'error' => 'Forbidden: output not assigned to your account.'], 403);
            }
            $config = loadConfig($configFile);
            if (!isset($config['outputs'][$key])) {
                sendJson(['ok' => false, 'error' => 'Output not found.'], 404);
            }
            $currentlyEnabled = !isset($config['outputs'][$key]['enabled']) || !empty($config['outputs'][$key]['enabled']);
            $config['outputs'][$key]['enabled'] = !$currentlyEnabled;
            saveConfig($configFile, $config);
            $stateLabel = !$currentlyEnabled ? 'enabled' : 'disabled';
            recordAudit($pdo, $currentUser, 'output_toggle', $key, "state={$stateLabel}");
            $reloadRes = ssaiInternalPost($ssaiInternalUrl . '/reload', 2, $adminApiToken);
            sendJson([
                'ok' => true,
                'notice' => "Output '{$key}' {$stateLabel}.",
                'outputs' => normalizeOutputsForUi(filterOutputsForUser($config['outputs'], $currentUser)),
                'engine_reloaded' => !empty($reloadRes['ok']),
            ]);
        }

        if ($api === 'delete') {
            requirePerm($currentUser, 'delete_outputs');
            $key = strtolower(trim((string)($input['key'] ?? '')));
            if ($key === '' || !canAccessOutput($currentUser, $key)) {
                sendJson(['ok' => false, 'error' => 'Forbidden: output not assigned to your account.'], 403);
            }
            $config = loadConfig($configFile);
            if (!isset($config['outputs'][$key])) {
                sendJson(['ok' => false, 'error' => 'Output not found.'], 404);
            }
            unset($config['outputs'][$key]);
            saveConfig($configFile, $config);
            if ($pdo) {
                $pdo->prepare('DELETE FROM user_outputs WHERE output_slug = ?')->execute([$key]);
            }
            recordAudit($pdo, $currentUser, 'output_delete', $key, 'Deleted output configuration');
            $reloadRes = ssaiInternalPost($ssaiInternalUrl . '/reload', 2, $adminApiToken);
            sendJson([
                'ok' => true,
                'notice' => "Output '{$key}' deleted.",
                'outputs' => normalizeOutputsForUi(filterOutputsForUser($config['outputs'], $currentUser)),
                'engine_reloaded' => !empty($reloadRes['ok']),
            ]);
        }

        if ($api === 'test_decision') {
            requirePerm($currentUser, 'test_vast');
            $output = strtolower(trim((string)($input['output'] ?? '')));
            if ($output === '' || !canAccessOutput($currentUser, $output)) {
                sendJson(['ok' => false, 'error' => 'Forbidden: output not assigned to your account.'], 403);
            }
            $trigger = strtolower(trim((string)($input['trigger'] ?? 'url')));
            if (!in_array($trigger, ['url', 'meta', 'preroll'], true)) $trigger = 'url';
            $query = ['output' => $output, 'trigger' => $trigger];
            foreach (['age', 'gender', 'city', 'interests', 'listenerId', 'src', 'genre'] as $ctxKey) {
                $val = trim((string)($input[$ctxKey] ?? ''));
                if ($val !== '') $query[$ctxKey] = $val;
            }
            $customPairs = trim((string)($input['custom_params'] ?? ''));
            if ($customPairs !== '') {
                parse_str($customPairs, $parsedCustom);
                if (is_array($parsedCustom)) {
                    foreach ($parsedCustom as $ck => $cv) {
                        $ckClean = trim((string)$ck);
                        if ($ckClean === '' || is_array($cv)) continue;
                        $cvClean = trim((string)$cv);
                        if ($cvClean !== '' && !array_key_exists($ckClean, $query)) {
                            $query[$ckClean] = $cvClean;
                        }
                    }
                }
            }
            $res = ssaiInternalGet($ssaiInternalUrl . '/decision?' . http_build_query($query), 6, $adminApiToken);
            if (!$res['ok']) {
                sendJson(['ok' => false, 'error' => $res['error'] ?: 'Failed to query decision endpoint'], 502);
            }
            sendJson(['ok' => true, 'decision' => $res['data']]);
        }

        if ($api === 'clear_cache') {
            requirePerm($currentUser, 'manage_engine');
            $res = ssaiInternalPost($ssaiInternalUrl . '/clear_cache', 4, $adminApiToken);
            if (!$res['ok']) {
                sendJson(['ok' => false, 'error' => $res['error'] ?: 'Failed to clear cache'], 502);
            }
            $mem = (int)($res['data']['cleared_memory_entries'] ?? 0);
            $disk = (int)($res['data']['cleared_disk_files'] ?? 0);
            recordAudit($pdo, $currentUser, 'clear_cache', '', "cleared_ram={$mem} cleared_disk={$disk}");
            sendJson([
                'ok' => true,
                'notice' => "Cache cleared ({$mem} RAM, {$disk} disk).",
                'result' => $res['data'],
            ]);
        }

        if ($api === 'reload') {
            requirePerm($currentUser, 'manage_engine');
            $res = ssaiInternalPost($ssaiInternalUrl . '/reload', 3, $adminApiToken);
            if (!$res['ok']) {
                sendJson(['ok' => false, 'error' => $res['error'] ?: 'Failed to reload engine'], 502);
            }
            $count = (int)($res['data']['outputs_count'] ?? 0);
            recordAudit($pdo, $currentUser, 'engine_reload', '', "outputs_count={$count}");
            sendJson([
                'ok' => true,
                'notice' => "SSAI engine reloaded ({$count} outputs).",
                'result' => $res['data'],
            ]);
        }

        if ($api === 'change_password') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'Password changes require SQLite mode. Update control-config.php in fallback mode.'], 400);
            }
            $curr = (string)($input['current_password'] ?? '');
            $next = (string)($input['new_password'] ?? '');
            $confirm = (string)($input['confirm_password'] ?? '');
            if (!password_verify($curr, (string)$currentUser['password_hash'])) {
                throw new RuntimeException('Current password is incorrect.');
            }
            if (strlen($next) < 8) {
                throw new RuntimeException('New password must be at least 8 characters.');
            }
            if (!hash_equals($next, $confirm)) {
                throw new RuntimeException('New password confirmation does not match.');
            }
            $newHash = password_hash($next, PASSWORD_DEFAULT);
            $pdo->prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
                ->execute([$newHash, gmdate('c'), (int)$currentUser['id']]);
            $_SESSION['auth_hash_fp'] = hashFingerprint($newHash);
            recordAudit($pdo, $currentUser, 'password_change', '', 'User updated own password');
            sendJson(['ok' => true, 'notice' => 'Password updated successfully.']);
        }

        if ($api === 'users_save') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'User management unavailable: SQLite is not enabled.'], 503);
            }
            requirePerm($currentUser, 'manage_users');

            $editId = (int)($input['id'] ?? 0);
            $username = strtolower(trim((string)($input['username'] ?? '')));
            $displayName = trim((string)($input['display_name'] ?? ''));
            $role = strtolower(trim((string)($input['role'] ?? 'viewer')));
            $enabled = !empty($input['enabled']);
            $allOutputs = ($role === 'admin') ? true : !empty($input['all_outputs']);
            $allowedOutputs = is_array($input['allowed_outputs'] ?? null)
                ? array_values(array_unique(array_filter(array_map(static fn($s) => strtolower(trim((string)$s)), $input['allowed_outputs']))))
                : [];
            $password = (string)($input['password'] ?? '');

            if (!preg_match('/^[a-z0-9][a-z0-9_.-]{1,47}$/', $username)) {
                throw new RuntimeException('Username must be 2–48 chars using lowercase letters, numbers, dot, hyphen, or underscore.');
            }
            if (!in_array($role, ['admin', 'operator', 'viewer'], true)) {
                throw new RuntimeException('Role must be admin, operator, or viewer.');
            }
            $rawPerms = is_array($input['permissions'] ?? null) ? $input['permissions'] : [];
            $normalizedPerms = effectivePermissions($role, json_encode($rawPerms));

            $now = gmdate('c');
            if ($editId > 0) {
                $existing = loadUserRecordById($pdo, $editId);
                if (!$existing) {
                    sendJson(['ok' => false, 'error' => 'User not found.'], 404);
                }
                if ($editId === (int)$currentUser['id'] && !$enabled) {
                    throw new RuntimeException('You cannot disable your own account.');
                }
                $wasActiveAdmin = ($existing['role'] === 'admin' && $existing['enabled']);
                $willRemainActiveAdmin = ($role === 'admin' && $enabled);
                if ($wasActiveAdmin && !$willRemainActiveAdmin) {
                    $stmtAdmins = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?");
                    $stmtAdmins->execute([$editId]);
                    $otherAdmins = (int)$stmtAdmins->fetchColumn();
                    if ($otherAdmins === 0) {
                        throw new RuntimeException('Cannot remove or disable the last enabled administrator.');
                    }
                }
                if ($password !== '' && strlen($password) < 8) {
                    throw new RuntimeException('Reset password must be at least 8 characters.');
                }

                $dupCheck = $pdo->prepare('SELECT id FROM users WHERE username = ? AND id != ? LIMIT 1');
                $dupCheck->execute([$username, $editId]);
                if ($dupCheck->fetch()) {
                    throw new RuntimeException("Username '{$username}' is already taken.");
                }

                $pdo->beginTransaction();
                try {
                    $newHash = $password !== '' ? password_hash($password, PASSWORD_DEFAULT) : $existing['password_hash'];
                    $stmt = $pdo->prepare(
                        'UPDATE users SET username = ?, display_name = ?, password_hash = ?, role = ?, all_outputs = ?, permissions_json = ?, enabled = ?, updated_at = ? WHERE id = ?'
                    );
                    $stmt->execute([
                        $username,
                        $displayName !== '' ? $displayName : $username,
                        $newHash,
                        $role,
                        $allOutputs ? 1 : 0,
                        json_encode($normalizedPerms),
                        $enabled ? 1 : 0,
                        $now,
                        $editId,
                    ]);
                    $pdo->prepare('DELETE FROM user_outputs WHERE user_id = ?')->execute([$editId]);
                    if (!$allOutputs) {
                        $insOut = $pdo->prepare('INSERT OR IGNORE INTO user_outputs (user_id, output_slug) VALUES (?, ?)');
                        foreach ($allowedOutputs as $slug) {
                            if ($slug !== '*') $insOut->execute([$editId, $slug]);
                        }
                    }
                    $pdo->commit();
                    if ($editId === (int)$currentUser['id'] && $password !== '') {
                        $_SESSION['auth_hash_fp'] = hashFingerprint($newHash);
                    }
                } catch (Throwable $e) {
                    $pdo->rollBack();
                    throw $e;
                }
                recordAudit($pdo, $currentUser, 'user_update', '', "user={$username} role={$role} enabled=" . ($enabled ? '1' : '0'));
                $notice = "User '{$username}' updated.";
            } else {
                if (strlen($password) < 8) {
                    throw new RuntimeException('Password must be at least 8 characters when creating a user.');
                }
                $dupCheck = $pdo->prepare('SELECT id FROM users WHERE username = ? LIMIT 1');
                $dupCheck->execute([$username]);
                if ($dupCheck->fetch()) {
                    throw new RuntimeException("Username '{$username}' already exists.");
                }
                $pdo->beginTransaction();
                try {
                    $stmt = $pdo->prepare(
                        'INSERT INTO users (username, display_name, password_hash, role, all_outputs, permissions_json, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
                    );
                    $stmt->execute([
                        $username,
                        $displayName !== '' ? $displayName : $username,
                        password_hash($password, PASSWORD_DEFAULT),
                        $role,
                        $allOutputs ? 1 : 0,
                        json_encode($normalizedPerms),
                        $enabled ? 1 : 0,
                        $now,
                        $now,
                    ]);
                    $newId = (int)$pdo->lastInsertId();
                    if (!$allOutputs) {
                        $insOut = $pdo->prepare('INSERT OR IGNORE INTO user_outputs (user_id, output_slug) VALUES (?, ?)');
                        foreach ($allowedOutputs as $slug) {
                            if ($slug !== '*') $insOut->execute([$newId, $slug]);
                        }
                    }
                    $pdo->commit();
                } catch (Throwable $e) {
                    $pdo->rollBack();
                    throw $e;
                }
                recordAudit($pdo, $currentUser, 'user_create', '', "user={$username} role={$role}");
                $notice = "User '{$username}' created.";
            }

            $rows = $pdo->query('SELECT id FROM users ORDER BY username ASC')->fetchAll();
            $users = [];
            foreach ($rows as $r) {
                $u = loadUserRecordById($pdo, (int)$r['id']);
                if ($u) $users[] = publicUserShape($u);
            }
            sendJson(['ok' => true, 'notice' => $notice, 'users' => $users]);
        }

        if ($api === 'users_toggle') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'User management unavailable: SQLite is not enabled.'], 503);
            }
            requirePerm($currentUser, 'manage_users');
            $targetId = (int)($input['id'] ?? 0);
            $target = loadUserRecordById($pdo, $targetId);
            if (!$target) sendJson(['ok' => false, 'error' => 'User not found.'], 404);
            if ($targetId === (int)$currentUser['id']) {
                throw new RuntimeException('You cannot disable your own account.');
            }
            $nextEnabled = !$target['enabled'];
            if (!$nextEnabled && $target['role'] === 'admin') {
                $stmtAdmins = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?");
                $stmtAdmins->execute([$targetId]);
                $otherAdmins = (int)$stmtAdmins->fetchColumn();
                if ($otherAdmins === 0) {
                    throw new RuntimeException('Cannot disable the last enabled administrator.');
                }
            }
            $pdo->prepare('UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?')->execute([$nextEnabled ? 1 : 0, gmdate('c'), $targetId]);
            recordAudit($pdo, $currentUser, 'user_toggle', '', "user={$target['username']} enabled=" . ($nextEnabled ? '1' : '0'));
            sendJson(['ok' => true, 'notice' => "User '{$target['username']}' " . ($nextEnabled ? 'enabled.' : 'disabled.')]);
        }

        if ($api === 'users_delete') {
            if (!$sqliteEnabled || !$pdo) {
                sendJson(['ok' => false, 'error' => 'User management unavailable: SQLite is not enabled.'], 503);
            }
            requirePerm($currentUser, 'manage_users');
            $targetId = (int)($input['id'] ?? 0);
            $target = loadUserRecordById($pdo, $targetId);
            if (!$target) sendJson(['ok' => false, 'error' => 'User not found.'], 404);
            if ($targetId === (int)$currentUser['id']) {
                throw new RuntimeException('You cannot delete your own account.');
            }
            if ($target['role'] === 'admin' && $target['enabled']) {
                $stmtAdmins = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?");
                $stmtAdmins->execute([$targetId]);
                $otherAdmins = (int)$stmtAdmins->fetchColumn();
                if ($otherAdmins === 0) {
                    throw new RuntimeException('Cannot delete the last enabled administrator.');
                }
            }
            $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$targetId]);
            recordAudit($pdo, $currentUser, 'user_delete', '', "user={$target['username']}");
            sendJson(['ok' => true, 'notice' => "User '{$target['username']}' deleted."]);
        }

        sendJson(['ok' => false, 'error' => 'Unknown API route'], 404);
    } catch (Throwable $e) {
        sendJson(['ok' => false, 'error' => $e->getMessage()], 400);
    }
}

$error = '';
if (!$currentUser) {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        verifyCsrf();
        $username = strtolower(trim((string)($_POST['username'] ?? '')));
        $password = (string)($_POST['password'] ?? '');

        $loginIp = getControlClientIp($panel);
        $retryAfter = checkLoginRateLimit($pdo, $loginIp, $username);
        if ($retryAfter > 0) {
            http_response_code(429);
            header('Retry-After: ' . $retryAfter);
            $error = 'Too many failed login attempts. Try again in ' . ceil($retryAfter / 60) . ' minute(s).';
        } elseif ($sqliteEnabled && $pdo) {
            $stmt = $pdo->prepare('SELECT id, username, password_hash, enabled FROM users WHERE username = ? LIMIT 1');
            $stmt->execute([$username]);
            $row = $stmt->fetch();
            if ($row && !empty($row['enabled']) && password_verify($password, (string)$row['password_hash'])) {
                clearLoginFailures($pdo, $loginIp, $username);
                session_regenerate_id(true);
                $_SESSION['authenticated'] = true;
                $_SESSION['auth_user_id'] = (int)$row['id'];
                $_SESSION['auth_username'] = (string)$row['username'];
                $_SESSION['auth_hash_fp'] = hashFingerprint((string)$row['password_hash']);
                $pdo->prepare('UPDATE users SET last_login_at = ? WHERE id = ?')->execute([gmdate('c'), (int)$row['id']]);
                recordAudit($pdo, ['username' => $row['username']], 'login', '', 'Authenticated via SQLite ACL');
                redirectSelf();
            }
            recordLoginFailure($pdo, $loginIp, $username);
            $error = $row && empty($row['enabled'])
                ? 'This user account is disabled.'
                : 'Invalid username or password.';
        } else {
            if (hash_equals(strtolower((string)$panel['username']), $username) && password_verify($password, (string)$panel['password_hash'])) {
                clearLoginFailures($pdo, $loginIp, $username);
                session_regenerate_id(true);
                $_SESSION['authenticated'] = true;
                $_SESSION['auth_username'] = (string)$panel['username'];
                redirectSelf();
            }
            recordLoginFailure($pdo, $loginIp, $username);
            $error = 'Invalid username or password.';
        }
    }
    ?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SpliceCast Control Login</title>
<style>
:root{font-family:Inter,system-ui,sans-serif;color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c0e12;color:#f5f5f5}.card{width:min(420px,calc(100% - 32px));background:#161920;border:1px solid #2c303a;border-radius:18px;padding:28px;box-shadow:0 20px 60px #0007}h1{margin:0 0 8px;font-size:1.45rem}p{color:#9ca3af;margin:0 0 18px}label{display:block;margin:14px 0 6px;font-weight:600;font-size:.92rem}input{width:100%;padding:12px 14px;border:1px solid #353b47;border-radius:10px;background:#0f1116;color:#fff}button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:10px;background:#fff;color:#111;font-weight:700;cursor:pointer}.error{background:#4b1f25;color:#ffd7dc;padding:10px 12px;border-radius:10px;margin-bottom:14px}.mode-note{font-size:.78rem;color:#93c5fd;margin-top:12px}
</style></head><body><form class="card" method="post"><h1>SpliceCast Control</h1><p>Sign in to manage stream outputs and monitor listeners.</p><?php if($error): ?><div class="error"><?=h($error)?></div><?php endif; ?><input type="hidden" name="csrf" value="<?=h(csrfToken())?>"><label>Username</label><input name="username" autocomplete="username" required><label>Password</label><input type="password" name="password" autocomplete="current-password" required><button>Sign in</button><?php if(!$sqliteEnabled): ?><div class="mode-note">Fallback single-admin mode (SQLite not active).</div><?php endif; ?></form></body></html>
<?php exit; }

$initialOutputs = [];
$allOutputKeys = [];
try {
    $config = loadConfig($configFile);
    $allOutputKeys = array_values(array_keys($config['outputs'] ?? []));
    $initialOutputs = normalizeOutputsForUi(filterOutputsForUser($config['outputs'], $currentUser));
} catch (Throwable $e) {
    $error = $e->getMessage();
}
$initialBootstrapJson = json_encode([
    'csrf' => csrfToken(),
    'outputs' => $initialOutputs,
    'all_output_keys' => $allOutputKeys,
    'user' => publicUserShape($currentUser),
    'sqlite_enabled' => $sqliteEnabled,
    'sqlite_notice' => $sqliteNotice,
], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SpliceCast Control</title>
<style>
:root{font-family:Inter,system-ui,-apple-system,sans-serif;color-scheme:dark;--bg:#0b0d11;--panel:#151820;--card:#101319;--border:#292e39;--muted:#9ba3b2;--text:#f3f5f8;--accent:#3b82f6;--ok:#10b981;--warn:#f59e0b;--danger:#ef4444}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);line-height:1.45}
a{color:inherit}
header{display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:center;padding:14px clamp(16px,4vw,36px);border-bottom:1px solid var(--border);background:#12151c;position:sticky;top:0;z-index:20}
.brand{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.brand strong{font-size:1.05rem;letter-spacing:-.01em}
.engine-pill{display:inline-flex;align-items:center;gap:7px;padding:5px 11px;border-radius:999px;font-size:.8rem;font-weight:600;border:1px solid var(--border);background:var(--card);color:var(--muted)}
.engine-pill .dot{width:8px;height:8px;border-radius:50%;background:#6b7280}
.engine-pill.online{border-color:#1e4635;background:#10291e;color:#a7f3d0}
.engine-pill.online .dot{background:#10b981}
.engine-pill.offline{border-color:#5b232a;background:#2f1317;color:#fecaca}
.engine-pill.offline .dot{background:#ef4444}
.user-pill{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;font-size:.78rem;font-weight:650;border:1px solid #303a4f;background:#182032;color:#dbeafe}
.top-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.wrap{max-width:1320px;margin:0 auto;padding:22px 18px 64px}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:14px 16px}
.kpi .label{font-size:.78rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi .value{font-size:1.55rem;font-weight:750;margin-top:4px}
.kpi .sub{font-size:.78rem;color:var(--muted);margin-top:2px}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:18px;border-bottom:1px solid var(--border);padding-bottom:10px}
.tab-btn{border:1px solid var(--border);background:var(--panel);color:var(--muted);padding:9px 16px;border-radius:10px;font-weight:650;cursor:pointer;font-size:.9rem}
.tab-btn.active{background:#f3f5f8;color:#0e1116;border-color:#f3f5f8}
.grid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(340px,.85fr);gap:20px;align-items:start}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:20px}
.panel-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px}
.panel-head h2{margin:0;font-size:1.15rem}
.cards{display:grid;gap:12px}
.output{display:grid;grid-template-columns:1fr auto;gap:14px;padding:16px;border:1px solid var(--border);border-radius:12px;background:var(--card)}
.output h3{margin:0 0 8px;font-size:1.02rem;display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.muted{color:var(--muted)}
.url{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.82rem;overflow-wrap:anywhere;margin-top:3px}
.badges{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;background:#1f3528;color:#a7f3d0;font-size:.75rem;font-weight:600}
.badge.off{background:#3b2427;color:#fecaca}
.badge.info{background:#1d2b44;color:#bfdbfe}
.badge.warn{background:#412b10;color:#fde68a}
.badge.neutral{background:#232834;color:#d1d5db}
.actions{display:flex;flex-wrap:wrap;gap:7px;align-content:start;justify-content:flex-end}
.btn,button{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:0;border-radius:9px;padding:9px 13px;background:#f3f5f8;color:#0e1116;font-weight:680;font-size:.85rem;text-decoration:none;cursor:pointer}
.btn:disabled,button:disabled{opacity:.55;cursor:not-allowed}
.btn.sm,button.sm{padding:7px 10px;font-size:.8rem}
.btn.secondary,button.secondary{background:#262b36;color:#f3f5f8;border:1px solid #343b49}
.btn.danger,button.danger{background:#7f1d27;color:#fff}
label{display:block;margin:13px 0 5px;font-weight:620;font-size:.88rem}
input,select{width:100%;padding:10px 12px;border:1px solid #353b48;border-radius:9px;background:#0d1015;color:#fff;font-size:.9rem}
input[type=number]{max-width:160px}
.check{display:flex;gap:9px;align-items:center;margin-top:12px;cursor:pointer}
.check input{width:auto}
.check-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(175px,1fr));gap:6px;margin-top:8px}
.check-grid .check{margin-top:0;font-size:.82rem;font-weight:500}
.subpanel{margin-top:16px;padding:14px;border:1px solid var(--border);border-radius:12px;background:var(--card)}
.subpanel h3{margin:0 0 6px;font-size:.95rem}
.help{font-size:.81rem;color:var(--muted);margin:4px 0 0}
.form-row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.hidden{display:none!important}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:14px}
.toolbar-group{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.notice-banner{padding:11px 14px;border-radius:10px;background:#192338;border:1px solid #2b3d63;color:#cfe2ff;font-size:.86rem;margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px}
.notice-banner.warn{background:#342611;border-color:#694919;color:#fde68a}
.preset-row{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:12px;background:var(--card)}
table{width:100%;border-collapse:collapse;font-size:.84rem}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #212530;vertical-align:top}
th{background:#171b24;color:var(--muted);font-weight:650;font-size:.77rem;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap}
tr:last-child td{border-bottom:0}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.8rem}
.split-2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px}
.toast-wrap{position:fixed;right:18px;bottom:18px;display:grid;gap:8px;z-index:60;max-width:380px}
.toast{padding:12px 15px;border-radius:11px;font-size:.88rem;font-weight:600;box-shadow:0 12px 32px #0008;border:1px solid transparent}
.toast.ok{background:#123826;border-color:#1f6845;color:#d1fae5}
.toast.err{background:#481920;border-color:#842a37;color:#fee2e2}
.modal-backdrop{position:fixed;inset:0;background:#000a;display:grid;place-items:center;z-index:50;padding:16px}
.modal{width:min(680px,100%);max-height:90vh;overflow:auto;background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:20px}
.modal pre{background:#0b0d11;border:1px solid var(--border);border-radius:10px;padding:12px;overflow:auto;font-size:.8rem;max-height:300px}
@media(max-width:960px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.grid,.split-2{grid-template-columns:1fr}.output{grid-template-columns:1fr}.actions{justify-content:flex-start}}
</style>
</head>
<body>
<header>
  <div class="brand">
    <strong>SpliceCast Control</strong>
    <span id="engine_pill" class="engine-pill"><span class="dot"></span><span id="engine_status_text">Connecting...</span></span>
    <span id="user_pill" class="user-pill"></span>
  </div>
  <div class="top-actions">
    <button type="button" class="secondary sm hidden" id="btn_reload_engine">Reload Engine</button>
    <button type="button" class="secondary sm hidden" id="btn_clear_cache">Clear Ad Cache</button>
    <button type="button" class="secondary sm hidden" id="btn_change_pw">Password</button>
    <form method="post" style="margin:0;display:inline">
      <input type="hidden" name="csrf" value="<?=h(csrfToken())?>">
      <input type="hidden" name="action" value="logout">
      <button type="submit" class="secondary sm">Log out</button>
    </form>
  </div>
</header>

<main class="wrap">
  <?php if($error): ?><div class="notice-banner" style="background:#481920;border-color:#842a37;color:#fee2e2"><?=h($error)?></div><?php endif; ?>
  <div id="sqlite_fallback_banner" class="notice-banner warn hidden">
    <span id="sqlite_fallback_text"></span>
    <button type="button" class="secondary sm" id="btn_dismiss_sqlite_banner">Dismiss</button>
  </div>

  <section class="kpis">
    <div class="kpi"><div class="label">Concurrent Listeners</div><div class="value" id="kpi_listeners">—</div><div class="sub" id="kpi_listeners_sub">Across visible outputs</div></div>
    <div class="kpi"><div class="label">Visible Outputs</div><div class="value" id="kpi_outputs">—</div><div class="sub" id="kpi_outputs_sub">Enabled / Total</div></div>
    <div class="kpi"><div class="label">Ads Injected (Session)</div><div class="value" id="kpi_ads">—</div><div class="sub" id="kpi_ads_sub">Since engine start</div></div>
    <div class="kpi"><div class="label">Engine Memory (RSS)</div><div class="value" id="kpi_memory">—</div><div class="sub" id="kpi_cache_sub">RAM cache entries</div></div>
  </section>

  <nav class="tabs">
    <button type="button" class="tab-btn active" data-tab="outputs">Outputs &amp; Routing</button>
    <button type="button" class="tab-btn" data-tab="listeners" id="tab_btn_listeners">Live Listeners <span id="tab_listener_count"></span></button>
    <button type="button" class="tab-btn hidden" data-tab="analytics" id="tab_btn_analytics">Analytics &amp; Logs</button>
    <button type="button" class="tab-btn hidden" data-tab="users" id="tab_btn_users">Users &amp; ACL</button>
  </nav>

  <!-- TAB 1: OUTPUTS -->
  <section id="tab_outputs" class="grid">
    <div class="panel">
      <div class="panel-head">
        <h2>Managed Outputs</h2>
        <button type="button" class="secondary sm hidden" id="btn_new_output">+ New Output</button>
      </div>
      <p class="muted" style="margin-top:0;font-size:.88rem">All changes save atomically and reload the Node SSAI engine without interrupting active listeners.</p>
      <div id="outputs_list" class="cards"></div>
    </div>

    <div class="panel" id="output_form_panel">
      <div class="panel-head">
        <h2 id="form_title">Add output</h2>
        <button type="button" class="secondary sm hidden" id="btn_cancel_edit">Cancel Edit</button>
      </div>
      <div id="readonly_notice" class="notice-banner hidden">Read-only access: select an output or inspect stats; your role cannot modify output configurations.</div>
      <form id="output_form">
        <input type="hidden" name="original_key" id="f_original_key" value="">

        <div class="form-row">
          <div>
            <label for="f_key">Output slug</label>
            <input name="key" id="f_key" placeholder="example-station" required>
          </div>
          <div>
            <label for="f_name">Display name</label>
            <input name="name" id="f_name" placeholder="Example Radio">
          </div>
        </div>

        <label for="f_public_path">Public endpoint</label>
        <input name="public_path" id="f_public_path" placeholder="/live/example-station" required>

        <label for="f_origin_url">Origin stream URL</label>
        <input type="url" name="origin_url" id="f_origin_url" placeholder="https://origin.example.com/live.mp3" required>

        <div class="subpanel">
          <h3>VAST &amp; Mid-roll Routing</h3>
          <label for="f_vast_url">Primary VAST URL</label>
          <input type="url" name="vast_url" id="f_vast_url" placeholder="https://ads.example.com/vast?ip=[IP]&amp;cb=[CB]">
          <label for="f_fallback_vast_url">Secondary / Fallback VAST URL</label>
          <input type="url" name="fallback_vast_url" id="f_fallback_vast_url" placeholder="https://fallback-ads.example.com/vast?cb=[CB]">

          <label for="f_vast_routing_mode">Routing mode</label>
          <select name="vast_routing_mode" id="f_vast_routing_mode">
            <option value="cascade">Cascade (Primary → Fallback on no-fill)</option>
            <option value="weighted">Weighted split (Primary % vs Secondary %)</option>
            <option value="primary_only">Primary only (No fallback)</option>
          </select>

          <div id="weighted_wrap" class="hidden" style="margin-top:10px">
            <label for="f_vast_primary_weight">Primary VAST weight (%)</label>
            <input type="number" name="vast_primary_weight" id="f_vast_primary_weight" min="0" max="100" value="70">
            <label class="check"><input type="checkbox" name="vast_cascade_on_no_fill" id="f_vast_cascade_on_no_fill" checked> Cascade to secondary VAST on no-fill</label>
          </div>

          <label for="f_vast_forward_params">Forward query params (optional, comma-separated)</label>
          <input name="vast_forward_params" id="f_vast_forward_params" placeholder="age,gender,city,listenerId,seg=custom.segment">
          <p class="help">Appends non-empty context fields to the VAST URL (use <code>param=field</code> to rename or <code>custom.&lt;key&gt;</code> for custom audience fields).</p>

          <label for="f_break_trigger_cues">Custom metadata break cues (comma-separated)</label>
          <input name="break_trigger_cues" id="f_break_trigger_cues" value="AdBreaks" placeholder="AdBreaks,Commercial,[AD],Promo">
          <p class="help">StreamTitle substrings that trigger mid-roll breaks (alongside <code>ADBREAK_LENGTH_&lt;ms&gt;</code>).</p>
        </div>

        <div class="subpanel">
          <h3>Pre-roll &amp; Cooldown</h3>
          <p class="help">Runs once when a listener connects, optionally gated by a per-station listener cooldown.</p>
          <label class="check"><input type="checkbox" name="preroll_enabled" id="f_preroll_enabled"> Enable pre-roll for this output</label>
          <label for="f_preroll_vast_mode">Pre-roll VAST source</label>
          <select name="preroll_vast_mode" id="f_preroll_vast_mode">
            <option value="main">Use main VAST URL</option>
            <option value="custom">Use dedicated pre-roll VAST URL</option>
          </select>
          <div id="preroll_custom_wrap" class="hidden">
            <label for="f_preroll_vast_url">Dedicated pre-roll VAST URL</label>
            <input type="url" name="preroll_vast_url" id="f_preroll_vast_url" placeholder="https://ads.example.com/preroll-vast?cb=[CB]">
            <p class="help">Pre-roll uses only this URL and does not fall back to the mid-roll fallback VAST.</p>
          </div>

          <label class="check"><input type="checkbox" name="preroll_cooldown_enabled" id="f_preroll_cooldown_enabled" checked> Enable pre-roll cooldown for this station</label>
          <div id="preroll_cooldown_wrap">
            <label for="f_preroll_cooldown_sec">Cooldown duration (seconds) <span id="preroll_cooldown_human" class="muted"></span></label>
            <input type="number" name="preroll_cooldown_sec" id="f_preroll_cooldown_sec" min="1" max="604800" value="900">
            <div class="preset-row">
              <button type="button" class="secondary sm cd-preset" data-sec="300">5m</button>
              <button type="button" class="secondary sm cd-preset" data-sec="900">15m</button>
              <button type="button" class="secondary sm cd-preset" data-sec="1800">30m</button>
              <button type="button" class="secondary sm cd-preset" data-sec="3600">1h</button>
            </div>
          </div>
          <p id="preroll_no_cooldown_help" class="help hidden">No cooldown: pre-roll runs on every new connection from the same listener.</p>
        </div>

        <div class="subpanel">
          <h3>GA4 Measurement Protocol (Optional)</h3>
          <div class="form-row">
            <div>
              <label for="f_ga4_id">Measurement ID</label>
              <input name="ga4_measurement_id" id="f_ga4_id" placeholder="G-XXXXXXXXXX">
            </div>
            <div>
              <label for="f_ga4_secret">API secret</label>
              <input name="ga4_api_secret" id="f_ga4_secret" autocomplete="off" placeholder="Leave blank to keep existing">
            </div>
          </div>
        </div>

        <label class="check"><input type="checkbox" name="enabled" id="f_enabled" checked> Output enabled</label>
        <div style="display:flex;gap:8px;margin-top:18px">
          <button type="submit" id="btn_save_output">Add output</button>
        </div>
      </form>
    </div>
  </section>

  <!-- TAB 2: LIVE LISTENERS -->
  <section id="tab_listeners" class="panel hidden">
    <div class="notice-banner">
      <span>Live active listener telemetry (real-time from SSAI memory). Historical session &amp; ad logs are available under <strong>Analytics &amp; Logs</strong> when SQLite is enabled.</span>
    </div>

    <div class="toolbar">
      <div class="toolbar-group">
        <select id="filter_output" style="width:auto;min-width:170px">
          <option value="">All visible outputs</option>
        </select>
        <input id="filter_search" placeholder="Filter IP, city, source, UA, listenerId..." style="width:260px">
      </div>
      <div class="toolbar-group">
        <label class="check" style="margin:0"><input type="checkbox" id="auto_refresh_stats" checked> Auto-refresh (5s)</label>
        <button type="button" class="secondary sm" id="btn_refresh_stats">Refresh now</button>
      </div>
    </div>

    <div id="output_stats_chips" class="badges" style="margin-bottom:14px"></div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Output</th>
            <th>Listener IP / ID</th>
            <th>Location</th>
            <th>Platform &amp; Device</th>
            <th>Audience Context</th>
            <th>Duration</th>
            <th>Streamed</th>
            <th>Ads</th>
          </tr>
        </thead>
        <tbody id="listeners_tbody">
          <tr><td colspan="8" class="muted">Loading live listener data...</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <!-- TAB 3: ANALYTICS & LOGS (SQLITE) -->
  <section id="tab_analytics" class="panel hidden">
    <div class="toolbar">
      <div class="toolbar-group">
        <select id="an_range" style="width:auto">
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
          <option value="30d">Last 30 days</option>
        </select>
        <select id="an_station" style="width:auto;min-width:170px">
          <option value="">All allowed outputs</option>
        </select>
        <button type="button" class="secondary sm" id="btn_refresh_analytics">Refresh</button>
      </div>
      <span class="help" style="margin:0">Raw listener &amp; ad logs are retained for 30 days; hourly rollups remain stored.</span>
    </div>

    <div class="kpis" style="margin-bottom:14px">
      <div class="kpi"><div class="label">Sessions</div><div class="value" id="an_kpi_sessions">—</div><div class="sub" id="an_kpi_avg_dur">Avg duration: —</div></div>
      <div class="kpi"><div class="label">Total Listen Time</div><div class="value" id="an_kpi_listen">—</div><div class="sub" id="an_kpi_bytes">Bytes streamed: —</div></div>
      <div class="kpi"><div class="label">Ads Played</div><div class="value" id="an_kpi_ads">—</div><div class="sub" id="an_kpi_fill">Fill rate: —</div></div>
      <div class="kpi"><div class="label">Skipped / No-Fill</div><div class="value" id="an_kpi_nofill">—</div><div class="sub" id="an_kpi_cooldown">Cooldown skips: —</div></div>
    </div>

    <div class="subpanel" style="margin-top:0">
      <h3>Station Rollup</h3>
      <div class="table-wrap" style="margin-top:8px">
        <table>
          <thead><tr><th>Station</th><th>Sessions</th><th>Listen Time</th><th>Traffic</th><th>Ads Played</th><th>No-Fill</th><th>Cooldown Skip</th><th>Other Skip</th></tr></thead>
          <tbody id="an_station_tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="split-2">
      <div class="subpanel" style="margin-top:0">
        <h3>Top Cities</h3>
        <div class="table-wrap" style="margin-top:8px">
          <table><thead><tr><th>City</th><th>Country</th><th>Sessions</th><th>Listen Time</th></tr></thead><tbody id="an_cities_tbody"></tbody></table>
        </div>
      </div>
      <div class="subpanel" style="margin-top:0">
        <h3>Devices &amp; Platforms</h3>
        <div class="table-wrap" style="margin-top:8px">
          <table><thead><tr><th>Device</th><th>Platform</th><th>Sessions</th></tr></thead><tbody id="an_devices_tbody"></tbody></table>
        </div>
      </div>
    </div>

    <div class="subpanel">
      <h3>Recent Listener Sessions (Full IP &amp; UA)</h3>
      <div class="table-wrap" style="margin-top:8px">
        <table>
          <thead><tr><th>Ended</th><th>Station</th><th>IP &amp; ID</th><th>User-Agent</th><th>Location</th><th>Duration</th><th>Traffic</th><th>Ads</th><th>Reason</th></tr></thead>
          <tbody id="an_sessions_tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="subpanel">
      <h3>Recent Ad Break Events</h3>
      <div class="table-wrap" style="margin-top:8px">
        <table>
          <thead><tr><th>Time</th><th>Station</th><th>Trigger</th><th>Outcome</th><th>Provider</th><th>Creative</th><th>Listener IP</th><th>Reason</th></tr></thead>
          <tbody id="an_events_tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="subpanel hidden" id="audit_logs_panel">
      <div class="panel-head" style="margin-bottom:6px">
        <h3>Admin Audit Log</h3>
        <button type="button" class="secondary sm" id="btn_refresh_audit">Refresh Audit</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Output</th><th>Summary</th><th>IP</th></tr></thead>
          <tbody id="an_audit_tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 4: USERS & ACL (ADMIN + SQLITE) -->
  <section id="tab_users" class="grid hidden">
    <div class="panel">
      <div class="panel-head">
        <h2>Users &amp; Station ACL</h2>
        <button type="button" class="secondary sm" id="btn_new_user">+ New User</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>User</th><th>Role</th><th>Stations</th><th>Status</th><th>Last Login</th><th>Actions</th></tr></thead>
          <tbody id="users_tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h2 id="user_form_title">Add User</h2>
        <button type="button" class="secondary sm hidden" id="btn_cancel_user_edit">Cancel</button>
      </div>
      <form id="user_form">
        <input type="hidden" id="u_id" value="0">
        <div class="form-row">
          <div>
            <label for="u_username">Username</label>
            <input id="u_username" placeholder="station_op" required>
          </div>
          <div>
            <label for="u_display_name">Display Name</label>
            <input id="u_display_name" placeholder="Station Operator">
          </div>
        </div>
        <div class="form-row">
          <div>
            <label for="u_role">Role</label>
            <select id="u_role">
              <option value="viewer">Viewer (Read-only)</option>
              <option value="operator">Operator (Edit assigned)</option>
              <option value="admin">Admin (Full control)</option>
            </select>
          </div>
          <div>
            <label for="u_password" id="u_pw_label">Password (min 8 chars)</label>
            <input type="password" id="u_password" autocomplete="new-password" placeholder="Required on create">
          </div>
        </div>

        <div class="subpanel">
          <h3>Station Scope</h3>
          <label class="check"><input type="checkbox" id="u_all_outputs"> Allow all stations (*)</label>
          <div id="u_outputs_wrap" class="check-grid"></div>
        </div>

        <div class="subpanel" id="u_perms_panel">
          <h3>Permissions</h3>
          <div class="check-grid" id="u_perms_grid">
            <label class="check"><input type="checkbox" class="u-perm" data-perm="create_outputs"> Create outputs</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="edit_outputs"> Edit outputs</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="delete_outputs"> Delete outputs</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="toggle_outputs"> Enable/Disable outputs</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="test_vast"> Test VAST decision</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="view_listeners"> View live listeners</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="view_analytics"> View analytics/logs</label>
            <label class="check"><input type="checkbox" class="u-perm" data-perm="manage_engine"> Reload / Clear cache</label>
          </div>
        </div>

        <label class="check"><input type="checkbox" id="u_enabled" checked> Account enabled</label>
        <div style="display:flex;gap:8px;margin-top:16px">
          <button type="submit" id="btn_save_user">Create User</button>
        </div>
      </form>
    </div>
  </section>
</main>

<!-- TEST VAST DECISION MODAL -->
<div id="test_modal" class="modal-backdrop hidden">
  <div class="modal">
    <div class="panel-head">
      <h2 id="test_modal_title">Test VAST Decision</h2>
      <button type="button" class="secondary sm" id="btn_close_modal">Close</button>
    </div>
    <p class="help" style="margin-bottom:12px">Simulates VAST resolution with optional audience and custom query parameters (without triggering real playback).</p>
    <form id="test_decision_form">
      <input type="hidden" id="t_output">
      <div class="form-row">
        <div>
          <label for="t_trigger">Break trigger</label>
          <select id="t_trigger">
            <option value="url">Mid-roll (url)</option>
            <option value="preroll">Pre-roll (preroll)</option>
          </select>
        </div>
        <div>
          <label for="t_listener_id">listenerId</label>
          <input id="t_listener_id" placeholder="listener-001">
        </div>
      </div>
      <div class="form-row">
        <div>
          <label for="t_age">age</label>
          <input id="t_age" placeholder="25-34 or 21 or 55+">
        </div>
        <div>
          <label for="t_gender">gender</label>
          <select id="t_gender">
            <option value="">(omit)</option>
            <option value="male">male</option>
            <option value="female">female</option>
          </select>
        </div>
      </div>
      <div class="form-row">
        <div>
          <label for="t_city">city</label>
          <input id="t_city" placeholder="New York">
        </div>
        <div>
          <label for="t_genre">genre</label>
          <input id="t_genre" placeholder="pop,jazz">
        </div>
      </div>
      <div class="form-row">
        <div>
          <label for="t_interests">interests</label>
          <input id="t_interests" placeholder="music,comedy">
        </div>
        <div>
          <label for="t_src">src</label>
          <input id="t_src" placeholder="web-player">
        </div>
      </div>
      <div>
        <label for="t_custom_params">Custom audience params (<code>key=value&amp;...</code>)</label>
        <input id="t_custom_params" placeholder="segment=A+,B&amp;tier=premium&amp;ctx_plan=family">
      </div>
      <div style="margin-top:14px;display:flex;gap:8px">
        <button type="submit" id="btn_run_decision">Run VAST Decision</button>
      </div>
    </form>
    <div id="test_decision_result" class="hidden" style="margin-top:14px">
      <label>Decision Response</label>
      <pre id="test_decision_json"></pre>
    </div>
  </div>
</div>

<!-- CHANGE PASSWORD MODAL -->
<div id="pw_modal" class="modal-backdrop hidden">
  <div class="modal" style="width:min(440px,100%)">
    <div class="panel-head">
      <h2>Change My Password</h2>
      <button type="button" class="secondary sm" id="btn_close_pw_modal">Close</button>
    </div>
    <form id="pw_form">
      <label for="pw_current">Current Password</label>
      <input type="password" id="pw_current" autocomplete="current-password" required>
      <label for="pw_new">New Password (min 8 chars)</label>
      <input type="password" id="pw_new" autocomplete="new-password" required>
      <label for="pw_confirm">Confirm New Password</label>
      <input type="password" id="pw_confirm" autocomplete="new-password" required>
      <div style="margin-top:16px">
        <button type="submit" id="btn_submit_pw">Update Password</button>
      </div>
    </form>
  </div>
</div>

<div id="toast_wrap" class="toast-wrap"></div>

<script>
(() => {
  const BOOT = <?= $initialBootstrapJson ?: '{"csrf":"","outputs":{},"all_output_keys":[],"user":{},"sqlite_enabled":false,"sqlite_notice":""}' ?>;
  let csrf = BOOT.csrf || '';
  let outputs = BOOT.outputs || {};
  let allOutputKeys = BOOT.all_output_keys || Object.keys(outputs);
  let currentUser = BOOT.user || { role: 'admin', permissions: {}, all_outputs: true, fallback_mode: true };
  let sqliteEnabled = !!BOOT.sqlite_enabled;
  let sqliteNotice = BOOT.sqlite_notice || '';
  let latestHealth = null;
  let editingKey = '';
  let usersList = [];

  const ROLE_DEFAULTS = {
    admin: { create_outputs: true, edit_outputs: true, delete_outputs: true, toggle_outputs: true, test_vast: true, view_listeners: true, view_analytics: true, manage_engine: true },
    operator: { create_outputs: false, edit_outputs: true, delete_outputs: false, toggle_outputs: true, test_vast: true, view_listeners: true, view_analytics: true, manage_engine: false },
    viewer: { create_outputs: false, edit_outputs: false, delete_outputs: false, toggle_outputs: false, test_vast: false, view_listeners: true, view_analytics: true, manage_engine: false },
  };

  const el = (id) => document.getElementById(id);

  function hasPerm(perm) {
    if (currentUser && currentUser.role === 'admin') return true;
    return Boolean(currentUser && currentUser.permissions && currentUser.permissions[perm]);
  }

  function escHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg, isError = false) {
    const wrap = el('toast_wrap');
    const div = document.createElement('div');
    div.className = 'toast ' + (isError ? 'err' : 'ok');
    div.textContent = msg;
    wrap.appendChild(div);
    setTimeout(() => { div.remove(); }, 4200);
  }

  async function apiGet(name) {
    const res = await fetch('?api=' + encodeURIComponent(name), { credentials: 'same-origin' });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  async function apiPost(name, bodyObj) {
    const res = await fetch('?api=' + encodeURIComponent(name), {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf,
      },
      body: JSON.stringify({ ...bodyObj, csrf }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}h ${m}m ${r}s`;
    if (m > 0) return `${m}m ${r}s`;
    return `${r}s`;
  }

  function formatShortCooldown(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    if (s <= 0) return 'No cooldown';
    if (s % 3600 === 0) return `${s / 3600}h`;
    if (s % 60 === 0) return `${s / 60}m`;
    return `${s}s`;
  }

  function applyAclChrome() {
    el('user_pill').textContent = `${currentUser.username || 'admin'} (${currentUser.role || 'admin'}${currentUser.fallback_mode ? ' · fallback' : ''})`;
    el('btn_reload_engine').classList.toggle('hidden', !hasPerm('manage_engine'));
    el('btn_clear_cache').classList.toggle('hidden', !hasPerm('manage_engine'));
    el('btn_change_pw').classList.toggle('hidden', !sqliteEnabled || !!currentUser.fallback_mode);
    el('btn_new_output').classList.toggle('hidden', !hasPerm('create_outputs'));
    el('tab_btn_listeners').classList.toggle('hidden', !hasPerm('view_listeners'));
    el('tab_btn_analytics').classList.toggle('hidden', !(sqliteEnabled && hasPerm('view_analytics')));
    el('tab_btn_users').classList.toggle('hidden', !(sqliteEnabled && hasPerm('manage_users')));
    el('audit_logs_panel').classList.toggle('hidden', !(sqliteEnabled && hasPerm('view_audit')));

    if (!sqliteEnabled && sqliteNotice && localStorage.getItem('splicecast_hide_sqlite_notice') !== '1') {
      el('sqlite_fallback_text').textContent = sqliteNotice;
      el('sqlite_fallback_banner').classList.remove('hidden');
    } else {
      el('sqlite_fallback_banner').classList.add('hidden');
    }

    const canSubmitForm = editingKey ? hasPerm('edit_outputs') : hasPerm('create_outputs');
    el('readonly_notice').classList.toggle('hidden', canSubmitForm);
    Array.from(el('output_form').elements).forEach((inputEl) => {
      if (inputEl && inputEl.tagName) {
        inputEl.disabled = !canSubmitForm;
      }
    });
    el('f_key').readOnly = Boolean(editingKey && currentUser.role !== 'admin' && !hasPerm('create_outputs'));
  }

  function syncConditionalFields() {
    el('weighted_wrap').classList.toggle('hidden', el('f_vast_routing_mode').value !== 'weighted');
    el('preroll_custom_wrap').classList.toggle('hidden', el('f_preroll_vast_mode').value !== 'custom');

    const cdOn = el('f_preroll_cooldown_enabled').checked;
    el('preroll_cooldown_wrap').classList.toggle('hidden', !cdOn);
    el('preroll_no_cooldown_help').classList.toggle('hidden', cdOn);
    const cdVal = parseInt(el('f_preroll_cooldown_sec').value || '900', 10);
    el('preroll_cooldown_human').textContent = cdOn && cdVal > 0 ? `(${formatDuration(cdVal)})` : '';
  }

  function resetForm() {
    editingKey = '';
    el('form_title').textContent = 'Add output';
    el('btn_save_output').textContent = 'Add output';
    el('btn_cancel_edit').classList.add('hidden');
    el('f_original_key').value = '';
    el('f_key').value = '';
    el('f_name').value = '';
    el('f_public_path').value = '';
    el('f_origin_url').value = '';
    el('f_vast_url').value = '';
    el('f_fallback_vast_url').value = '';
    el('f_vast_routing_mode').value = 'cascade';
    el('f_vast_primary_weight').value = '70';
    el('f_vast_cascade_on_no_fill').checked = true;
    el('f_vast_forward_params').value = '';
    el('f_break_trigger_cues').value = 'AdBreaks';
    el('f_preroll_enabled').checked = false;
    el('f_preroll_vast_mode').value = 'main';
    el('f_preroll_vast_url').value = '';
    el('f_preroll_cooldown_enabled').checked = true;
    el('f_preroll_cooldown_sec').value = '900';
    el('f_ga4_id').value = '';
    el('f_ga4_secret').value = '';
    el('f_ga4_secret').placeholder = 'Optional GA4 API secret';
    el('f_enabled').checked = true;
    syncConditionalFields();
    applyAclChrome();
  }

  function loadIntoForm(key) {
    const out = outputs[key];
    if (!out) return;
    editingKey = key;
    el('form_title').textContent = 'Edit output: ' + key;
    el('btn_save_output').textContent = 'Save changes';
    el('btn_cancel_edit').classList.remove('hidden');
    el('f_original_key').value = key;
    el('f_key').value = key;
    el('f_name').value = out.name || key;
    el('f_public_path').value = out.public_path || ('/live/' + key);
    el('f_origin_url').value = out.origin_url || '';
    el('f_vast_url').value = out.vast_url || '';
    el('f_fallback_vast_url').value = out.fallback_vast_url || '';
    el('f_vast_routing_mode').value = out.vast_routing_mode || 'cascade';
    el('f_vast_primary_weight').value = String(out.vast_primary_weight ?? 70);
    el('f_vast_cascade_on_no_fill').checked = out.vast_cascade_on_no_fill !== false;
    el('f_vast_forward_params').value = out.vast_forward_params || '';
    el('f_break_trigger_cues').value = out.break_trigger_cues || 'AdBreaks';
    el('f_preroll_enabled').checked = !!out.preroll_enabled;
    el('f_preroll_vast_mode').value = out.preroll_vast_mode === 'custom' ? 'custom' : 'main';
    el('f_preroll_vast_url').value = out.preroll_vast_url || '';
    const cdEnabled = out.preroll_cooldown_enabled !== false;
    el('f_preroll_cooldown_enabled').checked = cdEnabled;
    el('f_preroll_cooldown_sec').value = cdEnabled ? String(out.preroll_cooldown_sec > 0 ? out.preroll_cooldown_sec : 900) : '900';
    el('f_ga4_id').value = out.ga4_measurement_id || '';
    el('f_ga4_secret').value = '';
    el('f_ga4_secret').placeholder = out.ga4_secret_set ? 'Configured (leave blank to keep)' : 'Optional GA4 API secret';
    el('f_enabled').checked = out.enabled !== false;
    syncConditionalFields();
    applyAclChrome();
  }

  function renderOutputs() {
    const list = el('outputs_list');
    const keys = Object.keys(outputs).sort();
    const activeByOut = (latestHealth && latestHealth.active_listeners_by_output) || {};
    const statsByOut = (latestHealth && latestHealth.stats_by_output) || {};

    ['filter_output', 'an_station'].forEach((selId) => {
      const sel = el(selId);
      if (!sel) return;
      const prev = sel.value;
      sel.innerHTML = `<option value="">All visible outputs</option>` +
        keys.map(k => `<option value="${escHtml(k)}">${escHtml(outputs[k].name || k)} (${escHtml(k)})</option>`).join('');
      sel.value = keys.includes(prev) ? prev : '';
    });

    const enabledCount = keys.filter(k => outputs[k].enabled !== false).length;
    el('kpi_outputs').textContent = `${enabledCount} / ${keys.length}`;

    if (keys.length === 0) {
      list.innerHTML = '<p class="muted">No outputs visible for this account.</p>';
      return;
    }

    const canEdit = hasPerm('edit_outputs');
    const canToggle = hasPerm('toggle_outputs');
    const canTest = hasPerm('test_vast');
    const canDelete = hasPerm('delete_outputs');

    list.innerHTML = keys.map((key) => {
      const out = outputs[key];
      const liveCount = activeByOut[key] || 0;
      const st = statsByOut[key] || {};
      const adsCount = st.total_ads_injected || 0;
      const routingLabel = out.vast_routing_mode === 'weighted'
        ? `Weighted ${out.vast_primary_weight ?? 70}/${100 - (out.vast_primary_weight ?? 70)}`
        : (out.vast_routing_mode === 'primary_only' ? 'Primary Only' : 'Cascade');
      const cdLabel = out.preroll_cooldown_enabled ? `${formatShortCooldown(out.preroll_cooldown_sec)} cooldown` : 'No cooldown';
      const prerollBadge = out.preroll_enabled
        ? `Pre-roll: ${out.preroll_vast_mode === 'custom' ? 'Custom VAST' : 'Main VAST'} · ${cdLabel}`
        : 'Pre-roll: Off';

      return `
        <article class="output">
          <div>
            <h3>
              ${escHtml(out.name || key)}
              <span class="badge ${out.enabled ? '' : 'off'}">${out.enabled ? 'Enabled' : 'Disabled'}</span>
              <span class="badge info">${liveCount} listening</span>
            </h3>
            <div class="url">Public: ${escHtml(out.public_path)}</div>
            <div class="url muted">Origin: ${escHtml(out.origin_url)}</div>
            <div class="url muted">Primary VAST: ${escHtml(out.vast_url || '—')}</div>
            ${out.fallback_vast_url ? `<div class="url muted">Fallback VAST: ${escHtml(out.fallback_vast_url)}</div>` : ''}
            <div class="badges">
              <span class="badge neutral">${escHtml(routingLabel)}</span>
              <span class="badge ${out.preroll_enabled && !out.preroll_cooldown_enabled ? 'warn' : 'neutral'}">${escHtml(prerollBadge)}</span>
              <span class="badge neutral">Cues: ${escHtml(out.break_trigger_cues || 'AdBreaks')}</span>
              ${out.vast_forward_params ? `<span class="badge neutral">Fwd: ${escHtml(out.vast_forward_params)}</span>` : ''}
              <span class="badge neutral">Ads: ${adsCount}</span>
            </div>
          </div>
          <div class="actions">
            ${canEdit ? `<button type="button" class="secondary sm" data-act="edit" data-key="${escHtml(key)}">Edit</button>` : ''}
            ${canToggle ? `<button type="button" class="secondary sm" data-act="toggle" data-key="${escHtml(key)}">${out.enabled ? 'Disable' : 'Enable'}</button>` : ''}
            ${canTest ? `<button type="button" class="secondary sm" data-act="test" data-key="${escHtml(key)}">Test VAST</button>` : ''}
            ${canDelete ? `<button type="button" class="danger sm" data-act="delete" data-key="${escHtml(key)}">Delete</button>` : ''}
          </div>
        </article>`;
    }).join('');
  }

  function renderStats(data) {
    const pill = el('engine_pill');
    const statusTxt = el('engine_status_text');

    if (!data || !data.engine_online || !data.health) {
      latestHealth = null;
      pill.className = 'engine-pill offline';
      statusTxt.textContent = 'Engine Offline';
      el('kpi_listeners').textContent = '0';
      el('kpi_ads').textContent = '—';
      el('kpi_memory').textContent = '—';
      el('kpi_cache_sub').textContent = 'Engine unreachable';
      el('tab_listener_count').textContent = '';
      renderOutputs();
      renderListenersTable();
      return;
    }

    const h = data.health;
    latestHealth = h;
    pill.className = 'engine-pill online';
    statusTxt.textContent = `Online · up ${formatDuration(h.uptime_sec)}`;

    const totalListeners = Number(h.total_active_listeners || 0);
    el('kpi_listeners').textContent = String(totalListeners);
    el('tab_listener_count').textContent = `(${totalListeners})`;

    const statsByOut = h.stats_by_output || {};
    let totalAds = 0;
    let totalNoFill = 0;
    for (const s of Object.values(statsByOut)) {
      totalAds += Number(s.total_ads_injected || 0);
      totalNoFill += Number(s.total_vast_nofills || 0);
    }
    el('kpi_ads').textContent = String(totalAds);
    el('kpi_ads_sub').textContent = `${totalNoFill} no-fills recorded`;

    const rssMb = h.memory && h.memory.rss ? (h.memory.rss / (1024 * 1024)).toFixed(1) + ' MB' : '—';
    el('kpi_memory').textContent = rssMb;
    const ramEntries = h.cache ? `${h.cache.ram_entries}/${h.cache.ram_limit} ad cache` : '';
    el('kpi_cache_sub').textContent = ramEntries || 'Active';

    renderOutputs();
    renderListenersTable();
  }

  function renderListenersTable() {
    const tbody = el('listeners_tbody');
    const chipsWrap = el('output_stats_chips');

    if (!latestHealth) {
      chipsWrap.innerHTML = '';
      tbody.innerHTML = '<tr><td colspan="8" class="muted">SSAI Node engine is offline or unreachable from PHP.</td></tr>';
      return;
    }

    const statsByOut = latestHealth.stats_by_output || {};
    const chipItems = Object.entries(statsByOut).map(([k, s]) =>
      `<span class="badge neutral">${escHtml(k)}: ${s.active_listeners || 0} live · ${s.total_connections || 0} conn · ${s.total_ads_injected || 0} ads · ${formatBytes(s.total_bytes_sent || 0)}</span>`
    );
    chipsWrap.innerHTML = chipItems.join('');

    const filterOut = el('filter_output').value;
    const q = el('filter_search').value.trim().toLowerCase();
    const clientsByOut = latestHealth.active_clients_by_output || {};
    const rows = [];

    for (const [station, clients] of Object.entries(clientsByOut)) {
      if (filterOut && station !== filterOut) continue;
      for (const c of (clients || [])) {
        const customText = c.custom_attrs && typeof c.custom_attrs === 'object'
          ? Object.entries(c.custom_attrs).map(([k, v]) => `${k}:${v}`).join(' ')
          : '';
        const haystack = [
          station, c.ip, c.city, c.province, c.country, c.source_platform,
          c.referer_host, c.device_type, c.user_agent, c.listener_id, c.interests, customText
        ].join(' ').toLowerCase();
        if (q && !haystack.includes(q)) continue;
        rows.push({ station, ...c });
      }
    }

    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">No active listeners matching current filter.</td></tr>';
      return;
    }

    tbody.innerHTML = rows.map((r) => {
      const locParts = [r.city, r.province, r.country].filter(Boolean).join(', ') || 'Unknown';
      const audParts = [];
      if (r.age_group) audParts.push('age:' + r.age_group);
      if (r.gender) audParts.push('gender:' + r.gender);
      if (r.interests) audParts.push('interests:' + r.interests);
      if (r.custom_attrs && typeof r.custom_attrs === 'object') {
        for (const [ck, cv] of Object.entries(r.custom_attrs)) {
          if (cv !== undefined && cv !== null && String(cv) !== '') {
            audParts.push(`${ck}:${cv}`);
          }
        }
      }

      return `
        <tr>
          <td><strong>${escHtml(r.station)}</strong></td>
          <td>
            <div class="mono">${escHtml(r.ip)}</div>
            ${r.listener_id ? `<div class="mono muted">id:${escHtml(r.listener_id)}</div>` : ''}
          </td>
          <td>
            <div>${escHtml(locParts)}</div>
            <div class="muted" style="font-size:.76rem">via ${escHtml(r.geo_source || 'unknown')}</div>
          </td>
          <td>
            <div>${escHtml(r.source_platform || 'unknown')} (${escHtml(r.device_type || 'unknown')})</div>
            ${r.referer_host ? `<div class="muted" style="font-size:.76rem">${escHtml(r.referer_host)}</div>` : ''}
            <div class="muted" style="font-size:.74rem;max-width:240px;overflow-wrap:anywhere">${escHtml(r.user_agent || '')}</div>
          </td>
          <td>${audParts.length ? audParts.map(p => `<span class="badge neutral" style="margin:1px">${escHtml(p)}</span>`).join(' ') : '<span class="muted">—</span>'}</td>
          <td>${escHtml(formatDuration(r.duration_seconds))}</td>
          <td>${escHtml(formatBytes(r.bytes_sent))}</td>
          <td>${escHtml(String(r.ads_injected || 0))}</td>
        </tr>`;
    }).join('');
  }

  async function refreshStats(quiet = true) {
    try {
      const data = await apiGet('stats');
      renderStats(data);
    } catch (err) {
      if (!quiet) showToast(err.message, true);
      renderStats({ engine_online: false });
    }
  }

  async function refreshAnalytics() {
    if (!(sqliteEnabled && hasPerm('view_analytics'))) return;
    try {
      const range = el('an_range').value || '24h';
      const station = el('an_station').value || '';
      const res = await apiGet('analytics&range=' + encodeURIComponent(range) + '&station=' + encodeURIComponent(station));
      const a = res.analytics || {};
      const sum = a.summary || {};

      el('an_kpi_sessions').textContent = String(sum.sessions || 0);
      el('an_kpi_avg_dur').textContent = 'Avg duration: ' + formatDuration(sum.avg_duration_sec || 0);
      el('an_kpi_listen').textContent = formatDuration(sum.total_duration_sec || 0);
      el('an_kpi_bytes').textContent = 'Bytes streamed: ' + formatBytes(sum.total_bytes_sent || 0);
      el('an_kpi_ads').textContent = String(sum.ads_played || 0);
      el('an_kpi_fill').textContent = `Fill rate: ${sum.fill_rate_pct ?? 0}%`;
      el('an_kpi_nofill').textContent = `${(sum.ads_no_fill || 0) + (sum.ads_skipped_other || 0)}`;
      el('an_kpi_cooldown').textContent = `Cooldown skips: ${sum.ads_skipped_cooldown || 0}`;

      el('an_station_tbody').innerHTML = (a.by_station && a.by_station.length)
        ? a.by_station.map(r => `<tr>
            <td><strong>${escHtml(r.station)}</strong></td>
            <td>${escHtml(r.sessions)}</td>
            <td>${escHtml(formatDuration(r.total_duration_sec))}</td>
            <td>${escHtml(formatBytes(r.total_bytes_sent))}</td>
            <td>${escHtml(r.ads_played)}</td>
            <td>${escHtml(r.ads_no_fill)}</td>
            <td>${escHtml(r.ads_skipped_cooldown)}</td>
            <td>${escHtml(r.ads_skipped_other)}</td>
          </tr>`).join('')
        : '<tr><td colspan="8" class="muted">No station telemetry recorded in this window yet.</td></tr>';

      el('an_cities_tbody').innerHTML = (a.top_cities && a.top_cities.length)
        ? a.top_cities.map(r => `<tr><td>${escHtml(r.city)}</td><td>${escHtml(r.country || '—')}</td><td>${escHtml(r.sessions)}</td><td>${escHtml(formatDuration(r.listen_sec))}</td></tr>`).join('')
        : '<tr><td colspan="4" class="muted">No city data yet.</td></tr>';

      el('an_devices_tbody').innerHTML = (a.top_devices && a.top_devices.length)
        ? a.top_devices.map(r => `<tr><td>${escHtml(r.device_type)}</td><td>${escHtml(r.source_platform)}</td><td>${escHtml(r.sessions)}</td></tr>`).join('')
        : '<tr><td colspan="3" class="muted">No device data yet.</td></tr>';

      el('an_sessions_tbody').innerHTML = (a.recent_sessions && a.recent_sessions.length)
        ? a.recent_sessions.map(r => `<tr>
            <td class="mono">${escHtml((r.ended_at || '').replace('T', ' ').slice(0, 19))}</td>
            <td><strong>${escHtml(r.station)}</strong></td>
            <td><div class="mono">${escHtml(r.ip)}</div>${r.listener_id ? `<div class="mono muted">${escHtml(r.listener_id)}</div>` : ''}</td>
            <td style="max-width:260px;overflow-wrap:anywhere;font-size:.76rem" class="muted">${escHtml(r.user_agent || '—')}</td>
            <td>${escHtml([r.city, r.province, r.country].filter(Boolean).join(', ') || 'Unknown')}</td>
            <td>${escHtml(formatDuration(r.duration_sec))}</td>
            <td>${escHtml(formatBytes(r.bytes_sent))}</td>
            <td>${escHtml(r.ads_injected)}</td>
            <td class="muted">${escHtml(r.end_reason || '')}</td>
          </tr>`).join('')
        : '<tr><td colspan="9" class="muted">No completed sessions recorded yet.</td></tr>';

      el('an_events_tbody').innerHTML = (a.recent_ad_events && a.recent_ad_events.length)
        ? a.recent_ad_events.map(r => `<tr>
            <td class="mono">${escHtml((r.created_at || '').replace('T', ' ').slice(0, 19))}</td>
            <td><strong>${escHtml(r.station)}</strong></td>
            <td>${escHtml(r.trigger_type)}</td>
            <td><span class="badge ${r.outcome === 'played' ? '' : (r.outcome === 'skipped_cooldown' ? 'warn' : 'off')}">${escHtml(r.outcome)}</span></td>
            <td>${escHtml(r.provider || '—')}</td>
            <td class="mono">${escHtml(r.creative_id || '—')}</td>
            <td class="mono">${escHtml(r.listener_ip || '—')}</td>
            <td class="muted">${escHtml(r.reason || '—')}</td>
          </tr>`).join('')
        : '<tr><td colspan="8" class="muted">No ad events recorded yet.</td></tr>';

      if (hasPerm('view_audit')) {
        await refreshAuditLogs();
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function refreshAuditLogs() {
    if (!(sqliteEnabled && hasPerm('view_audit'))) return;
    try {
      const res = await apiGet('audit_logs');
      const logs = res.logs || [];
      el('an_audit_tbody').innerHTML = logs.length
        ? logs.map(r => `<tr>
            <td class="mono">${escHtml((r.created_at || '').replace('T', ' ').slice(0, 19))}</td>
            <td><strong>${escHtml(r.username)}</strong></td>
            <td><span class="badge neutral">${escHtml(r.action)}</span></td>
            <td>${escHtml(r.target_output || '—')}</td>
            <td class="muted">${escHtml(r.summary || '—')}</td>
            <td class="mono">${escHtml(r.ip || '—')}</td>
          </tr>`).join('')
        : '<tr><td colspan="6" class="muted">No audit entries yet.</td></tr>';
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderUserStationCheckboxes(selected = []) {
    const keys = Array.from(new Set([...allOutputKeys, ...Object.keys(outputs)])).sort();
    const wrap = el('u_outputs_wrap');
    if (keys.length === 0) {
      wrap.innerHTML = '<span class="help">No outputs configured yet.</span>';
      return;
    }
    wrap.innerHTML = keys.map(k => `
      <label class="check"><input type="checkbox" class="u-out-chk" value="${escHtml(k)}" ${selected.includes(k) ? 'checked' : ''}> ${escHtml(k)}</label>
    `).join('');
  }

  function syncUserFormState() {
    const role = el('u_role').value;
    const isAdmin = role === 'admin';
    if (isAdmin) {
      el('u_all_outputs').checked = true;
    }
    el('u_all_outputs').disabled = isAdmin;
    el('u_outputs_wrap').classList.toggle('hidden', el('u_all_outputs').checked);
    el('u_perms_panel').classList.toggle('hidden', isAdmin);
  }

  function resetUserForm() {
    el('u_id').value = '0';
    el('user_form_title').textContent = 'Add User';
    el('btn_save_user').textContent = 'Create User';
    el('btn_cancel_user_edit').classList.add('hidden');
    el('u_username').value = '';
    el('u_display_name').value = '';
    el('u_role').value = 'operator';
    el('u_password').value = '';
    el('u_pw_label').textContent = 'Password (min 8 chars)';
    el('u_password').placeholder = 'Required on create';
    el('u_all_outputs').checked = false;
    el('u_enabled').checked = true;
    renderUserStationCheckboxes([]);
    const defs = ROLE_DEFAULTS.operator;
    document.querySelectorAll('.u-perm').forEach((chk) => {
      chk.checked = Boolean(defs[chk.dataset.perm]);
    });
    syncUserFormState();
  }

  function loadUserIntoForm(u) {
    el('u_id').value = String(u.id);
    el('user_form_title').textContent = 'Edit User: ' + u.username;
    el('btn_save_user').textContent = 'Save User';
    el('btn_cancel_user_edit').classList.remove('hidden');
    el('u_username').value = u.username;
    el('u_display_name').value = u.display_name || u.username;
    el('u_role').value = u.role || 'viewer';
    el('u_password').value = '';
    el('u_pw_label').textContent = 'New Password (leave blank to keep)';
    el('u_password').placeholder = 'Leave blank to keep unchanged';
    el('u_all_outputs').checked = !!u.all_outputs;
    el('u_enabled').checked = !!u.enabled;
    renderUserStationCheckboxes(Array.isArray(u.allowed_outputs) ? u.allowed_outputs : []);
    document.querySelectorAll('.u-perm').forEach((chk) => {
      chk.checked = Boolean(u.permissions && u.permissions[chk.dataset.perm]);
    });
    syncUserFormState();
  }

  function renderUsersTable() {
    const tbody = el('users_tbody');
    if (!usersList.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">No users loaded.</td></tr>';
      return;
    }
    tbody.innerHTML = usersList.map((u) => {
      const scope = u.all_outputs ? 'All (*)' : ((u.allowed_outputs || []).join(', ') || 'None');
      const isSelf = Number(u.id) === Number(currentUser.id);
      return `
        <tr>
          <td>
            <strong>${escHtml(u.username)}</strong>${isSelf ? ' <span class="badge info">you</span>' : ''}
            <div class="muted" style="font-size:.78rem">${escHtml(u.display_name || '')}</div>
          </td>
          <td><span class="badge neutral">${escHtml(u.role)}</span></td>
          <td style="max-width:190px;overflow-wrap:anywhere">${escHtml(scope)}</td>
          <td><span class="badge ${u.enabled ? '' : 'off'}">${u.enabled ? 'Enabled' : 'Disabled'}</span></td>
          <td class="mono muted">${escHtml(u.last_login_at ? u.last_login_at.replace('T', ' ').slice(0, 19) : 'Never')}</td>
          <td>
            <div style="display:flex;flex-wrap:wrap;gap:5px">
              <button type="button" class="secondary sm" data-uact="edit" data-uid="${u.id}">Edit</button>
              ${!isSelf ? `<button type="button" class="secondary sm" data-uact="toggle" data-uid="${u.id}">${u.enabled ? 'Disable' : 'Enable'}</button>` : ''}
              ${!isSelf ? `<button type="button" class="danger sm" data-uact="delete" data-uid="${u.id}">Delete</button>` : ''}
            </div>
          </td>
        </tr>`;
    }).join('');
  }

  async function refreshUsers() {
    if (!(sqliteEnabled && hasPerm('manage_users'))) return;
    try {
      const res = await apiGet('users_list');
      usersList = res.users || [];
      allOutputKeys = res.all_output_keys || allOutputKeys;
      renderUsersTable();
      if (el('u_id').value === '0') {
        renderUserStationCheckboxes([]);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // Event bindings
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.dataset.tab;
      el('tab_outputs').classList.toggle('hidden', target !== 'outputs');
      el('tab_listeners').classList.toggle('hidden', target !== 'listeners');
      el('tab_analytics').classList.toggle('hidden', target !== 'analytics');
      el('tab_users').classList.toggle('hidden', target !== 'users');
      if (target === 'analytics') refreshAnalytics();
      if (target === 'users') refreshUsers();
    });
  });

  el('btn_dismiss_sqlite_banner').addEventListener('click', () => {
    localStorage.setItem('splicecast_hide_sqlite_notice', '1');
    el('sqlite_fallback_banner').classList.add('hidden');
  });

  el('f_vast_routing_mode').addEventListener('change', syncConditionalFields);
  el('f_preroll_vast_mode').addEventListener('change', syncConditionalFields);
  el('f_preroll_cooldown_enabled').addEventListener('change', syncConditionalFields);
  el('f_preroll_cooldown_sec').addEventListener('input', syncConditionalFields);
  document.querySelectorAll('.cd-preset').forEach((btn) => {
    btn.addEventListener('click', () => {
      el('f_preroll_cooldown_enabled').checked = true;
      el('f_preroll_cooldown_sec').value = btn.dataset.sec || '900';
      syncConditionalFields();
    });
  });

  el('btn_new_output').addEventListener('click', resetForm);
  el('btn_cancel_edit').addEventListener('click', resetForm);
  el('filter_output').addEventListener('change', renderListenersTable);
  el('filter_search').addEventListener('input', renderListenersTable);
  el('btn_refresh_stats').addEventListener('click', () => refreshStats(false));
  el('an_range').addEventListener('change', refreshAnalytics);
  el('an_station').addEventListener('change', refreshAnalytics);
  el('btn_refresh_analytics').addEventListener('click', refreshAnalytics);
  el('btn_refresh_audit').addEventListener('click', refreshAuditLogs);

  el('u_role').addEventListener('change', () => {
    const defs = ROLE_DEFAULTS[el('u_role').value] || ROLE_DEFAULTS.viewer;
    document.querySelectorAll('.u-perm').forEach((chk) => {
      chk.checked = Boolean(defs[chk.dataset.perm]);
    });
    syncUserFormState();
  });
  el('u_all_outputs').addEventListener('change', syncUserFormState);
  el('btn_new_user').addEventListener('click', resetUserForm);
  el('btn_cancel_user_edit').addEventListener('click', resetUserForm);

  el('btn_reload_engine').addEventListener('click', async () => {
    try {
      const res = await apiPost('reload', {});
      showToast(res.notice || 'Engine reloaded');
      refreshStats(true);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('btn_clear_cache').addEventListener('click', async () => {
    try {
      const res = await apiPost('clear_cache', {});
      showToast(res.notice || 'Cache cleared');
      refreshStats(true);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('btn_change_pw').addEventListener('click', () => {
    el('pw_current').value = '';
    el('pw_new').value = '';
    el('pw_confirm').value = '';
    el('pw_modal').classList.remove('hidden');
  });
  el('btn_close_pw_modal').addEventListener('click', () => el('pw_modal').classList.add('hidden'));
  el('pw_modal').addEventListener('click', (e) => { if (e.target === el('pw_modal')) el('pw_modal').classList.add('hidden'); });
  el('pw_form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = el('btn_submit_pw');
    btn.disabled = true;
    try {
      const res = await apiPost('change_password', {
        current_password: el('pw_current').value,
        new_password: el('pw_new').value,
        confirm_password: el('pw_confirm').value,
      });
      showToast(res.notice || 'Password changed');
      el('pw_modal').classList.add('hidden');
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  el('output_form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = el('btn_save_output');
    btn.disabled = true;
    try {
      const cdOn = el('f_preroll_cooldown_enabled').checked;
      const payload = {
        original_key: el('f_original_key').value,
        key: el('f_key').value,
        name: el('f_name').value,
        public_path: el('f_public_path').value,
        origin_url: el('f_origin_url').value,
        vast_url: el('f_vast_url').value,
        fallback_vast_url: el('f_fallback_vast_url').value,
        vast_routing_mode: el('f_vast_routing_mode').value,
        vast_primary_weight: parseInt(el('f_vast_primary_weight').value || '70', 10),
        vast_cascade_on_no_fill: el('f_vast_cascade_on_no_fill').checked,
        vast_forward_params: el('f_vast_forward_params').value,
        break_trigger_cues: el('f_break_trigger_cues').value,
        preroll_enabled: el('f_preroll_enabled').checked,
        preroll_vast_mode: el('f_preroll_vast_mode').value,
        preroll_vast_url: el('f_preroll_vast_url').value,
        preroll_cooldown_enabled: cdOn,
        preroll_cooldown_sec: cdOn ? parseInt(el('f_preroll_cooldown_sec').value || '900', 10) : 0,
        ga4_measurement_id: el('f_ga4_id').value,
        ga4_api_secret: el('f_ga4_secret').value,
        enabled: el('f_enabled').checked,
      };
      const res = await apiPost('save', payload);
      outputs = res.outputs || outputs;
      if (res.user) currentUser = res.user;
      showToast(res.notice || 'Output saved');
      loadIntoForm(res.saved_key);
      renderOutputs();
      refreshStats(true);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  el('outputs_list').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    const key = btn.dataset.key;
    if (!key) return;

    if (act === 'edit') {
      loadIntoForm(key);
      return;
    }
    if (act === 'test') {
      el('t_output').value = key;
      el('test_modal_title').textContent = 'Test VAST Decision: ' + key;
      el('test_decision_result').classList.add('hidden');
      el('test_modal').classList.remove('hidden');
      return;
    }
    if (act === 'toggle') {
      btn.disabled = true;
      try {
        const res = await apiPost('toggle', { key });
        outputs = res.outputs || outputs;
        showToast(res.notice);
        renderOutputs();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
      return;
    }
    if (act === 'delete') {
      if (!confirm(`Delete output '${key}'?`)) return;
      btn.disabled = true;
      try {
        const res = await apiPost('delete', { key });
        outputs = res.outputs || outputs;
        if (editingKey === key) resetForm();
        showToast(res.notice);
        renderOutputs();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    }
  });

  el('user_form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = el('btn_save_user');
    btn.disabled = true;
    try {
      const perms = {};
      document.querySelectorAll('.u-perm').forEach((chk) => {
        perms[chk.dataset.perm] = chk.checked;
      });
      const allowedOutputs = Array.from(document.querySelectorAll('.u-out-chk'))
        .filter(c => c.checked)
        .map(c => c.value);

      const res = await apiPost('users_save', {
        id: parseInt(el('u_id').value || '0', 10),
        username: el('u_username').value,
        display_name: el('u_display_name').value,
        role: el('u_role').value,
        password: el('u_password').value,
        all_outputs: el('u_all_outputs').checked,
        allowed_outputs: allowedOutputs,
        permissions: perms,
        enabled: el('u_enabled').checked,
      });
      usersList = res.users || usersList;
      showToast(res.notice || 'User saved');
      resetUserForm();
      renderUsersTable();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  el('users_tbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-uact]');
    if (!btn) return;
    const act = btn.dataset.uact;
    const uid = parseInt(btn.dataset.uid || '0', 10);
    const target = usersList.find(u => Number(u.id) === uid);
    if (!uid || !target) return;

    if (act === 'edit') {
      loadUserIntoForm(target);
      return;
    }
    if (act === 'toggle') {
      btn.disabled = true;
      try {
        const res = await apiPost('users_toggle', { id: uid });
        showToast(res.notice || 'Updated user status');
        await refreshUsers();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
      return;
    }
    if (act === 'delete') {
      if (!confirm(`Delete user '${target.username}'?`)) return;
      btn.disabled = true;
      try {
        const res = await apiPost('users_delete', { id: uid });
        showToast(res.notice || 'User deleted');
        if (parseInt(el('u_id').value || '0', 10) === uid) resetUserForm();
        await refreshUsers();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    }
  });

  el('btn_close_modal').addEventListener('click', () => el('test_modal').classList.add('hidden'));
  el('test_modal').addEventListener('click', (e) => {
    if (e.target === el('test_modal')) el('test_modal').classList.add('hidden');
  });

  el('test_decision_form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = el('btn_run_decision');
    btn.disabled = true;
    try {
      const res = await apiPost('test_decision', {
        output: el('t_output').value,
        trigger: el('t_trigger').value,
        age: el('t_age').value,
        gender: el('t_gender').value,
        city: el('t_city').value,
        genre: el('t_genre').value,
        interests: el('t_interests').value,
        listenerId: el('t_listener_id').value,
        src: el('t_src').value,
        custom_params: el('t_custom_params').value,
      });
      el('test_decision_json').textContent = JSON.stringify(res.decision, null, 2);
      el('test_decision_result').classList.remove('hidden');
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  setInterval(() => {
    if (el('auto_refresh_stats').checked) {
      refreshStats(true);
    }
  }, 5000);

  resetForm();
  resetUserForm();
  renderOutputs();
  refreshStats(true);
})();
</script>
</body>
</html>
