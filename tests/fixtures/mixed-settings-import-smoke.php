<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\FileTypeSettings;
use ShieldX\Core\NotificationSettings;
use ShieldX\Core\RequestCache;
use ShieldX\Core\SettingsPortability;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Maintenance\ScheduledRestorePointSettings;
use ShieldX\Maintenance\SettingsImportBackup;
use ShieldX\Maintenance\SetupDatabaseSnapshot;
use ShieldX\Maintenance\SetupFieldDiff;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\WafSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable mixed import staging is required.');
}
wp_set_current_user(1);
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only simulated Drive is in scope.');
});
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$keys = array_merge(SettingsImportBackup::OPTIONS, [GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron']);
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$archiveDir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$archives = glob($archiveDir . '/db-*.zip') ?: [];
$config = ABSPATH . 'wp-config.php';
$configBefore = hash_file('sha256', $config);
$root = ABSPATH . '.htaccess';
$rootBefore = is_file($root) ? hash_file('sha256', $root) : null;
$db = SetupDatabaseSnapshot::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$storage = getenv('SHIELDX_IMPORT_STORAGE_MODE') ?: 'local';
$driveMode = in_array($storage, ['google', 'both'], true);
$sign = new ReflectionMethod(SettingsPortability::class, 'signatureFor');
$sign->setAccessible(true);

try {
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $storage], false);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true, 'retention_days' => 30], false);
    update_option(HardeningSettings::OPTION_NAME, ['disable_file_edit' => false, 'admin_gate_key' => 'fixture-admin-gate'], false);
    update_option(WafSettings::OPTION_NAME, ['mode' => 'log_only', 'anomaly_challenge_threshold' => 6], false);
    update_option(RateLimitSettings::OPTION_NAME, ['request_rate_mode' => 'log_only', 'request_limit' => 111, 'burst_limit' => 40], false);
    update_option(LockdownSettings::OPTION_NAME, ['enabled' => true, 'last_action' => 'fixture-state', 'policy' => ['directory_index_off' => true]], false);
    update_option(LoginSecuritySettings::OPTION_NAME, ['session_idle_timeout' => 7200], false);
    update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => ['database' => ['recurrence' => 'daily']]], false);
    update_option(ScheduledBackupSettings::OPTION_NAME, ['recurrence' => 'daily'], false);
    update_option(ScheduledRestorePointSettings::OPTION_NAME, ['recurrence' => 'daily'], false);
    update_option(NotificationSettings::OPTION_NAME, ['recipients' => ['old@example.test']], false);
    (new HumanChallengeSettings())->save(['timeout_seconds' => 5, 'secret_key' => 'fixture-existing-secret']);
    update_option(FileTypeSettings::OPTION_NAME, [FileTypeSettings::CONTEXT_MALWARE => ['php']], false);
    delete_option(SetupScopeRestore::OPTION);
    if ($driveMode) {
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not initialize simulated Drive.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    }
    RequestCache::clear();
    $export = SettingsPortability::export();
    $pointFiles = static function () use ($manager): array {
        return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
    };
    $perform = static function (array $modules) use ($export, $sign): array {
        RequestCache::clear();
        $export['settings'] = $modules;
        $export['signature'] = $sign->invoke(null, $export);
        return SettingsPortability::import(wp_json_encode($export), 'merge', 'shieldx_import_settings', wp_create_nonce('shieldx_import_settings'));
    };
    $before = $db->captureOptions(SettingsImportBackup::OPTIONS);
    $points = $pointFiles();
    $noChange = $perform([
        'hardening' => ['disable_file_edit' => false],
        'scheduled_backups' => ['recurrence' => 'daily'],
        'backup_storage' => ['mode' => $storage],
    ]);
    $assert(!empty($noChange['ok']) && $db->captureOptions(SettingsImportBackup::OPTIONS) === $before && $pointFiles() === $points,
        'An unchanged mixed import created a backup or rewrote settings.');

    $newMode = ['local' => 'both', 'google' => 'google', 'both' => 'local'][$storage];
    $modules = [
        'waf' => ['anomaly_challenge_threshold' => 7],
        'hardening' => ['disable_file_edit' => true],
        'lockdown' => ['policy' => ['directory_index_off' => false]],
        'rate_limit' => ['request_limit' => 117],
        'scheduled_scans' => ['sections' => ['database' => ['recurrence' => 'weekly']]],
        'scheduled_backups' => ['recurrence' => 'weekly'],
        'scheduled_restore_points' => ['recurrence' => 'weekly'],
        'backup_storage' => ['mode' => $newMode],
        'login_security' => ['session_idle_timeout' => 7500],
        'human_challenge' => ['timeout_seconds' => 6, 'secret_key' => 'ignored-import-key'],
        'restore_policy' => ['retention_days' => 33, 'enabled' => $storage !== 'both'],
        'file_types' => [FileTypeSettings::CONTEXT_MALWARE => ['php', 'js']],
        'notifications' => ['recipients' => ['changed@example.test']],
    ];
    $result = $perform($modules);
    $assert(!empty($result['ok']), 'The signed mixed settings import failed. ' . ($result['message'] ?? ''));
    if ($driveMode) {
        $id = $result['rate_save_id'] ?? '';
        $assert($id !== '' && $result['modules'] === [], 'The import did not wait for its required Drive backup.');
        $advance = static function (string $id, bool $stopBeforeApply) use ($assert, $db, $before, $config, $configBefore): array {
            $state = RemoteSettingsSave::status($id, 1);
            for ($step = 0; $step < 70 && ($state['status'] ?? '') === 'running'; $step++) {
                if ($stopBeforeApply && $state['phase'] === 'apply') {
                    break;
                }
                $assert($db->captureOptions(SettingsImportBackup::OPTIONS) === $before && hash_file('sha256', $config) === $configBefore, 'A mixed import applied before Drive verification.');
                RequestCache::clear();
                wp_clear_scheduled_hook(RemoteSettingsSave::HOOK, [$id]);
                wp_set_current_user(0);
                try {
                    do_action(RemoteSettingsSave::HOOK, $id);
                } finally {
                    wp_set_current_user(1);
                }
                $state = RemoteSettingsSave::status($id, 1);
            }
            return $state;
        };
        $drive->checksumFailure = true;
        $assert($advance($id, false)['status'] === 'failed' && $db->captureOptions(SettingsImportBackup::OPTIONS) === $before,
            'Invalid Drive data did not stop all imported settings.');
        $drive->checksumFailure = false;
        $result = $perform($modules);
        $id = $result['rate_save_id'];
        $assert($advance($id, true)['phase'] === 'apply', 'The mixed import did not reach the post-upload checkpoint.');
        $state = $advance($id, false);
        $assert($state['status'] === 'completed', 'The verified import did not apply. ' . ($state['last_error'] ?? ''));
        $manifest = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id);
    } else {
        $newPoints = array_values(array_diff($pointFiles(), $points));
        $assert(count($newPoints) === 1, 'The mixed import did not make exactly one backup.');
        $id = basename(dirname($newPoints[0]));
        $manifest = $manager->verifiedSetupRestorePoint($id, 'local');
    }
    $fields = $manifest['scope_import_option_fields'] ?? [];
    $storageChanged = $newMode !== $storage;
    $assert(count($fields) === ($storageChanged ? 13 : 12)
        && isset($fields[BackupStorageSettings::OPTION_NAME]) === $storageChanged && ($manifest['scope_file_targets'] ?? []) === ['file.config'],
        'The backup did not identify the changed import modules and managed file.');
    foreach ($db->captureOptions(SettingsImportBackup::OPTIONS) as $name => $row) {
        $previous = unserialize(base64_decode($before[$name]['value'], true), ['allowed_classes' => false]);
        $intended = unserialize(base64_decode($row['value'], true), ['allowed_classes' => false]);
        unset($previous[RateLimitSettings::TARGETED_FIELD_REVISIONS], $intended[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        $paths = array_map(static function (array $change): string { return implode('.', $change['path']); }, SetupFieldDiff::capture($previous, $intended));
        $covered = $fields[$name] ?? [];
        sort($paths);
        sort($covered);
        $assert($paths === $covered && $row['autoload'] === $before[$name]['autoload'], 'The import wrote an option field outside its backup scope.');
    }
    $assert(BackupStorageSettings::fromWordPress()->mode() === $newMode
        && RestorePointSettings::fromWordPress()->enabled() === ($storage !== 'both'), 'The verified import did not apply its own backup policy changes.');
    $assert($fields[RateLimitSettings::OPTION_NAME] === ['request_limit'] && $fields[HumanChallengeSettings::OPTION_NAME] === ['timeout_seconds'],
        'The import backup included unrelated rate or credential fields.');
    $assert(LockdownSettings::fromWordPress()->enabled() && HumanChallengeSettings::fromWordPress()->secretKey() === 'fixture-existing-secret',
        'Import changed the active Lockdown state or an excluded local credential.');
    $assert(WafSettings::fromWordPress()->mode() === 'log_only' && RateLimitSettings::fromWordPress()->all()['request_rate_mode'] === 'log_only',
        'The staging import enabled enforcement.');
    $assert(hash_file('sha256', $config) !== $configBefore && (glob($archiveDir . '/db-*.zip') ?: []) === $archives
        && (is_file($root) ? hash_file('sha256', $root) : null) === $rootBefore, 'The import touched unrelated files or exported the database.');
    $rate = RateLimitSettings::fromWordPress();
    $rate->save(array_replace($rate->all(), ['burst_limit' => 71]));
    $restore = static function () use ($id, $driveMode): array {
        RequestCache::clear();
        $job = new SetupScopeRestore();
        $state = $job->start($id, $driveMode ? 'google' : 'local', 1);
        for ($step = 0; $step < 80 && $state['status'] === 'running'; $step++) {
            $state = $job->step();
        }
        return $state;
    };
    $sameWaf = get_option(WafSettings::OPTION_NAME);
    update_option(WafSettings::OPTION_NAME, array_replace($sameWaf, ['anomaly_challenge_threshold' => 9]), false);
    $conflict = $db->captureOptions(SettingsImportBackup::OPTIONS);
    $appliedConfig = hash_file('sha256', $config);
    $state = $restore();
    $assert($state['status'] === 'failed' && $db->captureOptions(SettingsImportBackup::OPTIONS) === $conflict
        && hash_file('sha256', $config) === $appliedConfig, 'A conflicting restore touched an imported option or managed file.');
    update_option(WafSettings::OPTION_NAME, $sameWaf, false);
    $state = $restore();
    $assert($state['status'] === 'completed', 'The mixed import restore did not finish. ' . ($state['message'] ?? ''));
    RequestCache::clear();
    $assert(RateLimitSettings::fromWordPress()->all()['request_limit'] === 111 && RateLimitSettings::fromWordPress()->all()['burst_limit'] === 71
        && ScheduledScanSettings::fromWordPress()->section('database')['recurrence'] === 'daily'
        && BackupStorageSettings::fromWordPress()->mode() === $storage && RestorePointSettings::fromWordPress()->enabled()
        && hash_file('sha256', $config) === $configBefore, 'The import restore did not restore its targets and keep the later rate edit.');
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => false], false);
    $beforeOptOut = $pointFiles();
    $result = $perform(['waf' => ['anomaly_challenge_threshold' => 8], 'rate_limit' => ['request_limit' => 119]]);
    $assert(!empty($result['ok']) && ($result['targeted_status'] ?? '') === 'unprotected' && $pointFiles() === $beforeOptOut,
        'The opted-out import created a backup or omitted its status.');
    echo 'Verified one exact mixed import backup, no database export, clean no-op and opt-out, a conflict-safe restore, and preserved local state using ' . $storage . ".\n";
} finally {
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value, false);
        }
    }
}
