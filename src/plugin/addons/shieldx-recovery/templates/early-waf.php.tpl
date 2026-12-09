<?php
/**
 * SHIELD-X Recovery early WAF helper.
 *
 * Optional private helper intended for auto_prepend_file. It must not require
 * WordPress, the database, or the SHIELD-X plugin runtime.
 */

declare(strict_types=1);

if (defined('SHIELDX_RECOVERY_EARLY_WAF_RAN')) {
    return;
}
define('SHIELDX_RECOVERY_EARLY_WAF_RAN', true);

function shieldx_recovery_encode_json(array $payload, int $flags): string
{
    $encoded = call_user_func('json_encode', $payload, $flags);

    return is_string($encoded) ? $encoded : '';
}

$shieldxRecoveryVault = __DIR__;
$shieldxRecoveryConfig = $shieldxRecoveryVault . '/config.json';
$shieldxRecoveryDisable = $shieldxRecoveryVault . '/.disable';
if (is_file($shieldxRecoveryDisable) || !is_file($shieldxRecoveryConfig)) {
    return;
}

// Pre-WordPress bootstrap: WP sanitization functions are unavailable here.
// $_SERVER values are scalar-cast, substr-bounded, and used only for
// probe-path matching and heartbeat JSON — never echoed to HTML.
$shieldxRecoveryUri = isset($_SERVER['REQUEST_URI']) && is_scalar($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
$shieldxRecoveryPath = strtolower((string) parse_url($shieldxRecoveryUri, PHP_URL_PATH));
$shieldxRecoveryHeartbeat = $shieldxRecoveryVault . '/early-waf-heartbeat.json';
$shieldxRecoveryNow = time();
$shieldxRecoveryHeartbeatApcu = function_exists('apcu_add') && filter_var((string) ini_get('apc.enabled'), FILTER_VALIDATE_BOOLEAN);
$shieldxRecoveryHeartbeatDue = false;
if ($shieldxRecoveryHeartbeatApcu) {
    $shieldxRecoveryHeartbeatDue = (bool) @apcu_add('shieldx_recovery_early_waf_heartbeat_' . md5($shieldxRecoveryHeartbeat), 1, 60);
} else {
    clearstatcache(true, $shieldxRecoveryHeartbeat);
    $shieldxRecoveryHeartbeatDue = !is_file($shieldxRecoveryHeartbeat) || (int) filemtime($shieldxRecoveryHeartbeat) < $shieldxRecoveryNow - 60;
}
if ($shieldxRecoveryHeartbeatDue) {
    $shieldxRecoveryMethod = isset($_SERVER['REQUEST_METHOD']) && is_scalar($_SERVER['REQUEST_METHOD']) ? (string) $_SERVER['REQUEST_METHOD'] : '';
    $shieldxRecoveryHeartbeatLine = shieldx_recovery_encode_json([
        'time' => gmdate('c', $shieldxRecoveryNow),
        'timestamp' => $shieldxRecoveryNow,
        'method' => substr($shieldxRecoveryMethod, 0, 12),
        'path' => substr($shieldxRecoveryPath, 0, 180),
    ], JSON_UNESCAPED_SLASHES);
    if (is_string($shieldxRecoveryHeartbeatLine)) {
        @file_put_contents($shieldxRecoveryHeartbeat, $shieldxRecoveryHeartbeatLine . PHP_EOL, LOCK_EX);
        @chmod($shieldxRecoveryHeartbeat, 0600);
    }
}

$shieldxRecoveryProbe = preg_match('#/(?:wp-config\.php|\.env|\.git/|composer\.(?:json|lock)|vendor/phpunit)#', $shieldxRecoveryPath) === 1;
if (!$shieldxRecoveryProbe) {
    return;
}

$shieldxRecoveryLogDir = $shieldxRecoveryVault . '/logs';
if (is_dir($shieldxRecoveryLogDir) || mkdir($shieldxRecoveryLogDir, 0750, true)) {
    $shieldxRecoveryLine = shieldx_recovery_encode_json([
        'time' => gmdate('c'),
        'event' => 'early_waf.block',
        'path' => substr($shieldxRecoveryPath, 0, 180),
    ], JSON_UNESCAPED_SLASHES);
    if (is_string($shieldxRecoveryLine)) {
        file_put_contents($shieldxRecoveryLogDir . '/early-waf.jsonl', $shieldxRecoveryLine . PHP_EOL, FILE_APPEND | LOCK_EX);
    }
}

http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
echo 'Not found';
exit;
