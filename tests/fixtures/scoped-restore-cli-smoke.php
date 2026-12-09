<?php

declare(strict_types=1);

use ShieldX\Database\SetupLock;
use ShieldX\Maintenance\SetupScopeRestore;

require '/var/www/html/wp-load.php';

if (!preg_match('/^shieldx_cas_[a-z0-9_]+$/D', DB_NAME) || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME) {
    throw new RuntimeException('Use the explicitly named disposable CAS database.');
}

global $wpdb;
if (get_option(SetupScopeRestore::OPTION) !== false || wp_next_scheduled(SetupScopeRestore::HOOK)) {
    throw new RuntimeException('Use a fresh disposable site without a restore.');
}

function shieldx_fixture_cli_step(bool $json, bool $locked): void {
    $args = ['wp', 'shield-x', 'db', 'restore-setup', 'step', '--user=admin'];
    if ($json) {
        $args[] = '--format=json';
    }
    $child = proc_open($args, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($child)) {
        throw new RuntimeException('Could not launch WP-CLI.');
    }
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($child);
    if (($locked && $code === 0) || (!$locked && $code !== 0)) {
        throw new RuntimeException('Unexpected WP-CLI exit code ' . $code . ': ' . $stderr);
    }
    if ($json) {
        $doc = json_decode(trim($stdout), true);
        if ((!$locked && ($doc['result']['phase'] ?? '') !== 'download') || ($doc['subcommand'] ?? '') !== 'restore-setup' || ($doc['result']['lock_failure'] ?? '') !== ($locked ? 'contention' : '')) {
            throw new RuntimeException('Unexpected JSON response: ' . $stdout);
        }
    } elseif ($locked && strpos($stderr, 'Another setup operation') === false) {
        throw new RuntimeException('The text diagnostic did not identify contention.');
    }
    printf("PASS %s step, %s, exit %d.\n", $json ? 'JSON' : 'text', $locked ? 'contended' : 'available', $code);
}

$lock = SetupLock::name($wpdb);
if (SetupLock::acquire($wpdb, $lock) !== true) {
    throw new RuntimeException('Could not hold the fixture lock.');
}
$held = true;
$checkpoint = [
    'restore_id' => 'restore-20261207-000000-' . str_repeat('a', 32),
    'status' => 'running', 'phase' => 'prepare', 'source' => 'google',
    'user_id' => (int) get_user_by('login', 'admin')->ID,
];
try {
    update_option(SetupScopeRestore::OPTION, $checkpoint, false);
    shieldx_fixture_cli_step(false, true);
    shieldx_fixture_cli_step(true, true);
    SetupLock::release($wpdb, $lock);
    $held = false;
    $retry = get_option(SetupScopeRestore::RETRY_OPTION);
    $wait = (int) ($retry['next'] ?? 0) - time();
    if ($wait < 0 || $wait > 10) {
        throw new RuntimeException('Expected a ten-second retry on the original checkpoint.');
    }
    sleep($wait + 1);
    foreach ([true, false] as $json) {
        wp_cache_delete(SetupScopeRestore::OPTION, 'options');
        update_option(SetupScopeRestore::OPTION, $checkpoint, false);
        shieldx_fixture_cli_step($json, false);
        wp_cache_delete(SetupScopeRestore::OPTION, 'options');
        if (get_option(SetupScopeRestore::OPTION)['phase'] !== 'download') {
            throw new RuntimeException('The successful CLI step did not advance the stored checkpoint.');
        }
    }
} finally {
    if ($held) {
        SetupLock::release($wpdb, $lock);
    }
    // Child processes committed the last checkpoint and cron schedule in independent caches.
    wp_cache_flush();
    delete_option(SetupScopeRestore::OPTION);
    delete_option(SetupScopeRestore::RETRY_OPTION);
    wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
}

