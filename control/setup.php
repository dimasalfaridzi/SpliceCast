<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Forbidden: setup.php can only be executed from the command line.\n");
}

function parseCliArgs(array $argv): array {
    $opts = [];
    foreach (array_slice($argv, 1) as $arg) {
        if (str_starts_with($arg, '--')) {
            $eq = strpos($arg, '=');
            if ($eq !== false) {
                $opts[substr($arg, 2, $eq - 2)] = substr($arg, $eq + 1);
            } else {
                $opts[substr($arg, 2)] = '1';
            }
        }
    }
    return $opts;
}

function promptLine(string $label, string $default = ''): string {
    $suffix = $default !== '' ? " [{$default}]" : '';
    echo "{$label}{$suffix}: ";
    $line = fgets(STDIN);
    $val = $line === false ? '' : trim($line);
    return $val !== '' ? $val : $default;
}

$opts = parseCliArgs($argv);
$configPath = __DIR__ . '/control-config.php';
$force = isset($opts['force']);

if (is_file($configPath) && !$force) {
    fwrite(STDERR, "control-config.php already exists. Re-run with --force to overwrite.\n");
    exit(1);
}

$username = strtolower(trim((string)($opts['username'] ?? promptLine('Admin username', 'admin'))));
if (!preg_match('/^[a-z0-9][a-z0-9_.-]{1,47}$/', $username)) {
    fwrite(STDERR, "Invalid username. Use 2-48 lowercase letters, digits, dot, hyphen, or underscore.\n");
    exit(1);
}

$password = (string)($opts['password'] ?? '');
if ($password === '') {
    $password = promptLine('Admin password (min 12 chars)');
}
if (strlen($password) < 12) {
    fwrite(STDERR, "Password must be at least 12 characters.\n");
    exit(1);
}
if ($password === 'change-me-now') {
    fwrite(STDERR, "Refusing to use the deprecated default password.\n");
    exit(1);
}

$adminToken = trim((string)($opts['token'] ?? ''));
if ($adminToken === '') {
    $adminToken = bin2hex(random_bytes(32));
}
if (strlen($adminToken) < 16) {
    fwrite(STDERR, "admin_api_token must be at least 16 characters.\n");
    exit(1);
}

$ssaiUrl = rtrim((string)($opts['ssai-url'] ?? 'http://127.0.0.1:9000'), '/');
$hash = password_hash($password, PASSWORD_DEFAULT);

$exported = [
    'username' => $username,
    'password_hash' => $hash,
    'admin_api_token' => $adminToken,
    'config_file' => dirname(__DIR__) . '/config/outputs.json',
    'sqlite_file' => dirname(__DIR__) . '/config/ssai.sqlite',
    'ssai_internal_url' => $ssaiUrl,
    'trusted_proxies' => ['127.0.0.1', '::1'],
];

$phpContent = "<?php\nreturn " . var_export($exported, true) . ";\n";
$tmpPath = $configPath . '.tmp.' . bin2hex(random_bytes(6));
if (file_put_contents($tmpPath, $phpContent, LOCK_EX) === false) {
    fwrite(STDERR, "Failed to write {$tmpPath}\n");
    exit(1);
}
@chmod($tmpPath, 0640);
if (!rename($tmpPath, $configPath)) {
    @unlink($tmpPath);
    fwrite(STDERR, "Failed to move temporary file to {$configPath}\n");
    exit(1);
}

echo "Created {$configPath} (mode 0640).\n";
echo "Set the matching token for the Node.js engine:\n";
echo "  SPLICECAST_ADMIN_TOKEN={$adminToken}\n";
