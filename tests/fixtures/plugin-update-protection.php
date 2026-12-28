<?php

use ShieldX\Core\PluginUpdateProtection;

// Run in the disposable WordPress ZIP test container after wp-load.php, without WP_CLI.
if (PHP_SAPI !== 'cli' || !defined('SHIELDX_ZIP_FIXTURE') || SHIELDX_ZIP_FIXTURE !== true
    || defined('WP_CLI') || ABSPATH !== '/var/www/html/' || admin_url() !== 'http://localhost/wp-admin/') {
    throw new RuntimeException('Requires a disposable local WordPress installation.');
}

$root = ABSPATH . '.htaccess';
$admin = ABSPATH . 'wp-admin/.htaccess';
$check = static function (bool $ok, string $reason): void {
    if (!$ok) {
        throw new RuntimeException($reason);
    }
};
$check(!file_exists($admin) && !is_link($admin) && is_file($root), 'Unexpected fixture configuration.');
$original = file_get_contents($root);
$check(strpos($original, 'SHIELD-X plugin updates') === false, 'Start from an unmanaged root.');
$cache = 'shieldx_plugin_update_routes';
$mode = 'normal';
$requests = 0;
$preflights = 0;
$rounds = 0;
$filter = static function ($reply, $args, $url) use (&$mode, &$requests, &$preflights, &$rounds, $admin, $check) {
    ++$requests;
    $check(strpos($url, 'http://localhost/') === 0, 'Unexpected destination.');
    $response = static function (int $code, string $body = ''): array {
        return ['response' => ['code' => $code], 'headers' => [], 'body' => $body];
    };
    if (strpos($url, '/shieldx-config-check-') !== false) {
        ++$preflights;
        return $mode === 'sandbox-failed' ? $response(500) : $reply;
    }
    $installed = is_file($admin) && strpos(file_get_contents($admin), '# BEGIN SHIELD-X admin plugin updates') !== false;
    $page = basename(parse_url($url, PHP_URL_PATH));
    if (in_array($page, ['load-styles.php', 'load-scripts.php'], true)) {
        return $response(($mode === 'unrestricted' || ($mode === 'lost-deny' && $installed)) ? 200 : 403);
    }
    $check(in_array($page, ['admin-ajax.php', 'update.php'], true), 'Unexpected route.');
    $check(empty($args['cookies']) && $args['redirection'] === 0 && $args['method'] === 'POST', 'Unsafe loopback.');
    $check(!isset($args['body']['plugin']) && !isset($args['body']['_wpnonce']), 'Probe supplied update data.');
    [$time, $random, $signature] = explode('.', $args['headers']['X-ShieldX-Route']);
    $challenge = "$time.$random";
    $check(hash_equals(wp_hash("shieldx-route:$page:$challenge"), $signature), 'Unsigned probe.');
    if ($mode === 'blocked') {
        return $response(403);
    }
    if ($mode === 'concurrent' && $installed) {
        file_put_contents($admin, "# local edit\n", FILE_APPEND);
        return $response(503);
    }
    $flag = $mode === 'normal' || ($installed && ($mode !== 'partial' || $page === 'update.php'));
    if ($installed && $mode === 'delayed') {
        if ($page === 'update.php') {
            ++$rounds;
        }
        $flag = $rounds > 1;
    }
    if ($mode === 'stale') {
        $challenge = 'old-response';
    }
    return $response(200, wp_json_encode(['success' => true, 'data' => ['challenge' => $challenge, 'protected' => $flag]]));
};
add_filter('pre_http_request', $filter, 10, 3);
$prepare = static function () use ($cache): bool {
    delete_transient($cache);
    PluginUpdateProtection::prepare();
    return get_transient($cache)['ok'] ?? false;
};
try {
    $_SERVER['SERVER_SOFTWARE'] = 'Apache';
    $check(!$prepare() && !$requests, 'Non-LiteSpeed configuration changed.');
    $_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed';
    wp_set_current_user(0);
    $check(!$prepare() && !$requests, 'Unauthorised changes.');
    wp_set_current_user(1);
    $check($prepare() && !file_exists($admin), 'Root-only host received an admin file.');
    $count = $requests;
    PluginUpdateProtection::prepare();
    $check($count === $requests, 'Positive verification was not cached.');
    foreach (['blocked', 'stale', 'unrestricted', 'sandbox-failed', 'partial', 'lost-deny'] as $mode) {
        $check(!$prepare() && !file_exists($admin), "Unexpected fallback retained for $mode.");
    }
    $mode = 'delayed';
    $check($prepare() && $rounds === 2, 'Delayed directory rules were discarded or not rechecked.');
    $mode = 'toolkit';
    $check($prepare() && is_file($admin), 'Missing WP Toolkit fallback.');
    $installed = file_get_contents($admin);
    $check(substr_count($installed, '[E=noabort:1]') === 2 && strpos($installed, '(load-styles|load-scripts)') !== false,
        'Unexpected rule scope.');
    $check($prepare() && file_get_contents($admin) === $installed, 'Repeated setup changed managed rules.');
    // An earlier release may have written these rules with other line endings.
    $linux = file_get_contents($root);
    foreach ([[$root, $linux], [$admin, $installed]] as [$file, $text]) {
        file_put_contents($file, preg_replace_callback('/# BEGIN SHIELD-X (?:admin )?plugin updates.*?# END [^\n]*\n/s', static function (array $match): string {
            return str_replace("\n", "\r\n", $match[0]);
        }, $text));
    }
    $windows = [file_get_contents($root), file_get_contents($admin)];
    $check($windows[0] !== $linux && $windows[1] !== $installed, 'Line endings were not changed.');
    $check($prepare() && [file_get_contents($root), file_get_contents($admin)] === $windows, 'Rules with other line endings were not recognised.');
    PluginUpdateProtection::remove();
    $check(!file_exists($admin) && file_get_contents($root) === $original, 'Created file not removed.');
    $mode = 'concurrent';
    $check(!$prepare() && file_get_contents($admin) === $installed . "# local edit\n", 'Concurrent changes lost during rollback.');
    PluginUpdateProtection::remove();
    $check(file_get_contents($admin) === "# local edit\n", 'Cleanup lost a later edit.');
    $custom = "# Hosting rules\r\nOptions -Indexes\r\n";
    file_put_contents($admin, $custom);
    chmod($admin, 0640);
    $mode = 'partial';
    $check(!$prepare() && file_get_contents($admin) === $custom, 'Rollback changed host rules.');
    $mode = 'toolkit';
    $check($prepare() && (fileperms($admin) & 0777) === 0640, 'Permissions changed.');
    PluginUpdateProtection::remove();
    $check(file_get_contents($admin) === $custom, 'Deactivation changed unrelated rules.');
    $check($prepare(), 'Reinstallation failed.');
    $edited = str_replace('noabort:1', 'noabort:0', file_get_contents($admin));
    file_put_contents($admin, $edited);
    PluginUpdateProtection::remove();
    $check(file_get_contents($admin) === $edited, 'Deactivation removed a local edit.');
    unlink($admin);
    symlink($root, $admin);
    $check(!$prepare() && is_link($admin), 'Followed a symlink.');
    $check($preflights > 1, 'Missing sandbox test.');
    echo "WP Toolkit route detection, rollback, cache, ownership and cleanup passed.\n";
} finally {
    remove_filter('pre_http_request', $filter, 10);
    if (is_link($admin) || is_file($admin)) {
        unlink($admin);
    }
    file_put_contents($root, $original);
    delete_transient($cache);
}
