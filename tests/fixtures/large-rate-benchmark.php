<?php
declare(strict_types=1);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify'
    || get_option('siteurl') !== 'http://127.0.0.1:18097' || !defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('A disposable local benchmark site is required.');
}
$run = (string) ($argv[2] ?? '');
if (preg_match('/^[a-f0-9]{16}$/D', $run) !== 1) { throw new RuntimeException('Invalid benchmark identity.'); }
$table = 'shieldx_benchmark_' . $run;
$stateFile = '/tmp/shieldx-rate-benchmark-' . $run;
global $wpdb;
wp_set_current_user(1);
$mode = $argv[1] ?? '';
if ($mode === 'seed') {
    if (file_exists($stateFile) || $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) !== null) { throw new RuntimeException('Benchmark identity already exists.'); }
    $rateKey = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
    $policyKey = \ShieldX\Maintenance\RestorePointSettings::OPTION_NAME;
    $state = serialize(['rate' => get_option($rateKey, null), 'policy' => get_option($policyKey, null)]);
    if (file_put_contents($stateFile, $state, LOCK_EX) !== strlen($state)) { throw new RuntimeException('Cannot preserve fixture settings.'); }
    chmod($stateFile, 0600);
    if ($wpdb->query("CREATE TABLE `{$table}` (id INT PRIMARY KEY, payload LONGBLOB NOT NULL) ENGINE=InnoDB") === false) { throw new RuntimeException('Cannot create benchmark table.'); }
    $numbers = '(SELECT 0 n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7)';
    for ($batch = 0; $batch < 8; $batch++) {
        $start = $batch * 64;
        if ($wpdb->query("INSERT INTO `{$table}` SELECT {$start}+a.n*8+b.n, REPEAT(SHA2(CONCAT({$start},a.n,b.n),256),4096) FROM {$numbers} a CROSS JOIN {$numbers} b") === false) {
            throw new RuntimeException('Cannot populate benchmark table: ' . $wpdb->last_error);
        }
    }
    $wpdb->query("ANALYZE TABLE `{$table}`");
    $storage = \ShieldX\Storage\FileStorage::fromWordPress();
    $storage->ensure();
    if (!\ShieldXRecovery\RecoveryRepository::fromWordPress()->ensure()) { throw new RuntimeException('Cannot initialize recovery fixture.'); }
    \ShieldX\Maintenance\TargetedMutationFence::initializeFromWordPress();
    $settings = \ShieldX\Security\RateLimitSettings::fromWordPress()->all();
    $settings['request_rate_enabled'] = true;
    $settings['request_rate_mode'] = 'log_only';
    $settings['request_limit'] = 120;
    update_option($rateKey, $settings, false);
    $policy = get_option($policyKey, []);
    $policy = is_array($policy) ? $policy : [];
    $policy['enabled'] = true;
    $policy['include_database'] = true;
    update_option($policyKey, $policy, false);
    echo wp_json_encode(['rows' => (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}`"),
        'payload_bytes' => (int) $wpdb->get_var("SELECT SUM(OCTET_LENGTH(payload)) FROM `{$table}`")]);
    exit;
}
if ($mode === 'status') {
    $settings = get_option(\ShieldX\Security\RateLimitSettings::OPTION_NAME, []);
    $catalog = \ShieldX\Maintenance\TargetedOptionJournal::fromWordPress()->catalog();
    $files = glob('/var/www/shield-x-storage/db-backups/*');
    echo wp_json_encode(['rate' => $settings, 'catalog' => $catalog, 'db_backups' => is_array($files) ? count($files) : -1,
        'htaccess' => is_file(ABSPATH . '.htaccess') ? hash_file('sha256', ABSPATH . '.htaccess') : 'missing']);
    exit;
}
if ($mode === 'grow') {
    if (!is_file($stateFile) || is_link($stateFile) || $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === null) { throw new RuntimeException('The benchmark table is unavailable.'); }
    $numbers = '(SELECT 0 n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7)';
    for ($batch = 8; $batch < 32; $batch++) {
        $start = $batch * 64;
        if ($wpdb->query("INSERT INTO `{$table}` SELECT {$start}+a.n*8+b.n, REPEAT(SHA2(CONCAT({$start},a.n,b.n),256),4096) FROM {$numbers} a CROSS JOIN {$numbers} b") === false) {
            throw new RuntimeException('Cannot grow benchmark table: ' . $wpdb->last_error);
        }
    }
    echo wp_json_encode(['rows' => (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}`"),
        'payload_bytes' => (int) $wpdb->get_var("SELECT SUM(OCTET_LENGTH(payload)) FROM `{$table}`")]);
    exit;
}
if ($mode === 'cleanup') {
    if (!is_file($stateFile) || is_link($stateFile)) { throw new RuntimeException('Benchmark state unavailable.'); }
    $state = unserialize((string) file_get_contents($stateFile), ['allowed_classes' => false]);
    if (!is_array($state) || !array_key_exists('rate', $state) || !array_key_exists('policy', $state)) { throw new RuntimeException('Benchmark state invalid.'); }
    foreach ([\ShieldX\Security\RateLimitSettings::OPTION_NAME => $state['rate'], \ShieldX\Maintenance\RestorePointSettings::OPTION_NAME => $state['policy']] as $key => $value) {
        if ($value === null) { delete_option($key); } else { update_option($key, $value, false); }
    }
    if ($wpdb->query("DROP TABLE `{$table}`") === false) { throw new RuntimeException('Cannot remove benchmark table.'); }
    unlink($stateFile);
    echo "cleaned\n";
    exit;
}
if ($mode === 'verify-cleanup') {
    if (file_exists($stateFile) || $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) !== null) { throw new RuntimeException('Benchmark data remains.'); }
    echo "cleaned\n";
    exit;
}
throw new RuntimeException('Invalid benchmark operation.');
