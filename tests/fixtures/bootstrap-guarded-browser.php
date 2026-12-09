<?php
declare(strict_types=1);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify'
    || get_option('siteurl') !== 'http://127.0.0.1:18098') {
    throw new RuntimeException('This fixture only applies to the disposable local browser site.');
}
$mode = $argv[1] ?? '';
if ($mode === 'install') {
    $directory = WP_CONTENT_DIR . '/mu-plugins';
    if (!is_dir($directory) && !mkdir($directory, 0755, true)) { throw new RuntimeException('Could not create fixture MU directory.'); }
    $path = $directory . '/shieldx-targeted-gate-fixture.php';
    if (file_exists($path) || is_link($path)) { throw new RuntimeException('The browser fixture already exists.'); }
    $contents = <<<'PHP'
<?php
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', true);
define('SHIELDX_STORAGE_DIR', '/var/www/shield-x-storage');
define('SHIELDX_RECOVERY_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
PHP;
    if (file_put_contents($path, $contents, LOCK_EX) !== strlen($contents)) { throw new RuntimeException('Could not install fixture flags.'); }
    echo "PASS disposable browser flags installed\n";
    exit;
}
if (!in_array($mode, ['initialize', 'seed', 'later-unrelated', 'later-conflict', 'status'], true) || !defined('SHIELDX_RECOVERY_DIR')) { throw new RuntimeException('Fixture flags are unavailable.'); }
wp_set_current_user(1);
if (!current_user_can('manage_options')) { throw new RuntimeException('Fixture administrator is unavailable.'); }
if ($mode === 'seed') {
    update_option(\ShieldX\Security\RateLimitSettings::OPTION_NAME, ['request_limit' => 120, 'login_failure_limit' => 9], false);
    echo "PASS disposable browser rate state seeded\n";
    exit;
}
if (in_array($mode, ['later-unrelated', 'later-conflict'], true)) {
    $settings = get_option(\ShieldX\Security\RateLimitSettings::OPTION_NAME, []);
    if (!is_array($settings)) { throw new RuntimeException('Fixture rate option is invalid.'); }
    if ($mode === 'later-unrelated') { $settings['login_failure_limit'] = 10; }
    else { $settings['request_limit'] = 123; }
    update_option(\ShieldX\Security\RateLimitSettings::OPTION_NAME, $settings, false);
    echo "PASS disposable unrelated rate field changed\n";
    exit;
}
if ($mode === 'status') {
    $rate = get_option(\ShieldX\Security\RateLimitSettings::OPTION_NAME, []);
    $catalog = \ShieldX\Maintenance\TargetedOptionBackup::fromWordPress()->catalog();
    $targets = [];
    foreach ($catalog as $entry) {
        $targets[] = ['id' => $entry['restore_id'] ?? '', 'status' => $entry['status'] ?? '', 'targets' => $entry['targets'] ?? []];
    }
    $backups = glob('/var/www/shield-x-storage/db-backups/*');
    echo json_encode(['rate' => ['request_limit' => $rate['request_limit'] ?? null, 'login_failure_limit' => $rate['login_failure_limit'] ?? null],
        'receipts' => $targets, 'db_backup_files' => is_array($backups) ? count($backups) : -1,
        'htaccess_sha256' => is_file(ABSPATH . '.htaccess') ? hash_file('sha256', ABSPATH . '.htaccess') : 'missing']) . "\n";
    exit;
}
$storage = \ShieldX\Storage\FileStorage::fromWordPress();
$storage->ensure();
$repo = \ShieldXRecovery\RecoveryRepository::fromWordPress();
if (!$repo->ensure()) { throw new RuntimeException('Could not initialize the disposable recovery vault.'); }
\ShieldX\Maintenance\TargetedMutationFence::initializeFromWordPress();
echo "PASS disposable browser recovery initialized\n";
