<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') { throw new RuntimeException('Disposable database required.'); }
$root = getenv('SHIELDX_BROWSER_FAKE_DRIVE_DIR');
if (!is_string($root) || preg_match('~^/tmp/shieldx-browser-fake-[a-f0-9]{16}$~D', $root) !== 1) { throw new RuntimeException('Disposable fake Drive required.'); }
if (!is_dir($root) && !mkdir($root, 0700, true) && !is_dir($root)) { throw new RuntimeException('Fixture storage unavailable.'); }
$stateFile = $root . '/fixture-originals';
$action = $argv[1] ?? '';
$names = [\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, \ShieldX\Security\RateLimitSettings::OPTION_NAME];
global $wpdb;
if ($action === 'rate-import-payload') {
    $limit = filter_var($argv[2] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 500]]);
    if ($limit === false) { throw new RuntimeException('Fixture rate limit is invalid.'); }
    wp_set_current_user(1);
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => ['rate_limit' => ['request_limit' => $limit]]];
    $sign = new ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'signatureFor');
    $sign->setAccessible(true);
    $payload['signature'] = $sign->invoke(null, $payload);
    echo wp_json_encode($payload);
    exit;
}
if ($action === 'setup') {
    if (file_exists($stateFile)) { throw new RuntimeException('Fixture originals already exist.'); }
    $_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
    wp_set_current_user(1);
    \ShieldX\Storage\FileStorage::fromWordPress()->ensure();
    if (!\ShieldXRecovery\RecoveryRepository::fromWordPress()->ensure()) { throw new RuntimeException('Fixture recovery vault unavailable.'); }
    \ShieldX\Maintenance\TargetedMutationFence::initializeFromWordPress();
    $originals = [];
    foreach ($names as $name) {
        $originals[$name] = $wpdb->get_row($wpdb->prepare("SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name=%s", $name), ARRAY_A);
    }
    if (file_put_contents($stateFile, serialize($originals), LOCK_EX) === false || !chmod($stateFile, 0600)) { throw new RuntimeException('Fixture originals could not be saved.'); }
    $rate = \ShieldX\Security\RateLimitOptionStore::read();
    $normalized = (new \ShieldX\Security\RateLimitSettings(is_array($rate['value']) ? $rate['value'] : []))->all();
    if ($normalized['request_rate_mode'] !== 'log_only') { throw new RuntimeException('Fixture must already use log-only mode.'); }
    update_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, ['mode' => 'google'], false);
    file_put_contents($root . '/pause-once', '1');
} elseif ($action === 'rearm') {
    $originals = @unserialize((string) @file_get_contents($stateFile), ['allowed_classes' => false]);
    if (!is_array($originals) || array_keys($originals) !== $names) { throw new RuntimeException('Fixture originals are unavailable.'); }
    update_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, ['mode' => 'google'], false);
    file_put_contents($root . '/pause-once', '1');
} elseif ($action === 'pause') {
    file_put_contents($root . '/pause-once', '1');
} elseif ($action === 'pause-list') {
    file_put_contents($root . '/pause-list-once', '1');
} elseif ($action === 'delegate') {
    $_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
    if (!isset($argv[2])) { throw new RuntimeException('A receipt is required.'); }
    \ShieldX\Maintenance\TargetedOptionJournal::fromWordPress()->takeOverRemoteController($argv[2], 42);
} elseif (in_array($action, ['seed-absent', 'set-unrelated', 'set-conflict'], true)) {
    $name = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
    if ($action === 'seed-absent') {
        $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name=%s", $name));
    } else {
        $value = get_option($name, []);
        if (!is_array($value)) { throw new RuntimeException('Fixture rate settings are invalid.'); }
        if ($action === 'set-unrelated') { $value['login_failure_limit'] = 19; }
        else { $value['request_limit'] = 499; }
        $wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->options} (option_name,option_value,autoload) VALUES (%s,%s,'off') ON DUPLICATE KEY UPDATE option_value=VALUES(option_value)", $name, serialize($value)));
    }
    wp_cache_delete($name, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
} elseif ($action === 'cleanup') {
    $originals = @unserialize((string) @file_get_contents($stateFile), ['allowed_classes' => false]);
    if (!is_array($originals) || array_keys($originals) !== $names) { throw new RuntimeException('Fixture originals are unavailable.'); }
    foreach ($originals as $name => $row) {
        if ($row === null) {
            $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name=%s", $name));
        } else {
            $wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->options} (option_name,option_value,autoload) VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE option_value=VALUES(option_value),autoload=VALUES(autoload)", $name, $row['option_value'], $row['autoload']));
        }
        wp_cache_delete($name, 'options');
    }
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
} elseif ($action !== 'check') {
    throw new RuntimeException('Unknown fixture action.');
}
$rate = \ShieldX\Security\RateLimitOptionStore::read();
$settings = (new \ShieldX\Security\RateLimitSettings(is_array($rate['value']) ? $rate['value'] : []))->all();
$paths = [ABSPATH . '.htaccess', ABSPATH . 'wp-admin/.htaccess', ABSPATH . 'wp-includes/.htaccess', WP_CONTENT_DIR . '/.htaccess', WP_CONTENT_DIR . '/uploads/.htaccess'];
$files = [];
foreach ($paths as $path) { $files[$path] = is_file($path) ? hash_file('sha256', $path) : null; }
$result = ['option_exists' => $rate['exists'], 'request_limit' => $settings['request_limit'], 'login_failure_limit' => $settings['login_failure_limit'], 'request_rate_mode' => $settings['request_rate_mode'], 'request_rate_enabled' => $settings['request_rate_enabled'], 'htaccess' => $files];
$databaseBackupDir = \ShieldX\Storage\FileStorage::fromWordPress()->baseDir() . '/db-backups';
$databaseEntries = is_dir($databaseBackupDir) ? array_values(array_diff(scandir($databaseBackupDir), ['.', '..'])) : [];
sort($databaseEntries);
$result['db_backup_entries_hash'] = hash('sha256', implode("\n", $databaseEntries));
$fakeState = is_file($root . '/state.json') ? json_decode((string) file_get_contents($root . '/state.json'), true) : [];
$result['remote_files'] = is_array($fakeState) && is_array($fakeState['files'] ?? null) ? count($fakeState['files']) : 0;
if (isset($argv[2])) {
    $_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
    $journal = \ShieldX\Maintenance\TargetedOptionJournal::fromWordPress();
    $receipt = $journal->read($argv[2]);
    $catalog = new \ShieldX\Maintenance\TargetedReceiptCatalog(\ShieldX\Storage\FileStorage::fromWordPress(), (string) wp_salt('auth'), $journal->siteIdentity());
    $entry = $catalog->find($argv[2]);
    $result['receipt_status'] = $receipt['status'];
    $result['receipt_generation'] = $receipt['generation'];
    $result['remote_generation'] = $entry['generation'] ?? null;
    $result['remote_status'] = $entry['status'] ?? null;
    $result['target_paths'] = array_map(static function (array $target): string { return implode('.', $target['path']); }, $receipt['targets']);
    $result['redo_id'] = $receipt['restore_redo']['id'] ?? '';
    $pins = new \ShieldX\Maintenance\ArchivePinRegistry(\ShieldX\Storage\FileStorage::fromWordPress(), (string) wp_salt('auth'));
    $result['remote_sync_pinned'] = $pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $locked) use ($argv): bool {
        return $locked->hasPin($argv[2], substr(hash('sha256', 'shieldx-remote-restore-sync:' . $argv[2]), 0, 32));
    });
}
echo wp_json_encode($result) . "\n";
