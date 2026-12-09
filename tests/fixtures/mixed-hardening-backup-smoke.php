<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\HardeningOptionChange;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\ScopedOptionChange;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\RateLimitSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable mixed Hardening staging is required.');
}

wp_set_current_user(1);
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Offline mixed Hardening fixture.');
});
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$hardName = HardeningSettings::OPTION_NAME;
$rateName = RateLimitSettings::OPTION_NAME;
$keys = [$hardName, $rateName, RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$archiveDir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$archives = glob($archiveDir . '/db-*.zip') ?: [];
$manager = RestorePointManager::fromWordPress();
$config = ABSPATH . 'wp-config.php';
$originalConfig = hash_file('sha256', $config);
$rootPath = ABSPATH . '.htaccess';
$rootBefore = is_file($rootPath) ? hash_file('sha256', $rootPath) : null;
$nonce = wp_create_nonce('shieldx_save_hardening_settings');
$baseRate = ['request_limit' => 111, 'request_rate_mode' => 'log_only', 'burst_limit' => 40];
$baseHardening = ['disable_file_edit' => false, 'hide_wordpress_signature' => false, 'admin_gate_key' => 'fixture-admin-gate'];
$storageMode = getenv('SHIELDX_MIXED_STORAGE_MODE') ?: 'local';
$remote = in_array($storageMode, ['google', 'both'], true);
$restore = static function (string $id) use ($remote): array {
    $job = new SetupScopeRestore();
    $state = $job->start($id, $remote ? 'google' : 'local', 1);
    for ($i = 0; $i < 80 && ($state['status'] ?? '') === 'running'; $i++) {
        $state = $job->step();
    }
    return $state;
};

try {
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $storageMode], false);
    if ($remote) {
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not configure simulated Drive.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    }
    update_option($hardName, $baseHardening, false);
    update_option($rateName, $baseRate, false);
    delete_option(SetupScopeRestore::OPTION);
    RequestCache::clear();
    $current = HardeningSettings::fromWordPress();
    $proposed = new HardeningSettings(array_replace($current->all(), ['disable_file_edit' => true]));
    $hardPlan = HardeningOptionChange::plan($current, $proposed);
    $rates = RateLimitSettings::fromWordPress()->all();
    $rateScope = ScopedOptionChange::planRate($rates, array_replace($rates, ['request_limit' => 120]))['scope'];
    $filePlan = Hardening::planFileWrites($proposed, true, false, '', '', '', true);
    $assert(array_column($filePlan['files'], 'kind') === ['config'], 'The fixture did not select exactly wp-config.php.');
    if ($remote) {
        $unchanged = static function () use ($assert, $config, $originalConfig, $rateName, $baseRate, $hardName, $baseHardening): void {
            $assert(hash_file('sha256', $config) === $originalConfig && get_option($rateName) === $baseRate
                && get_option($hardName) === $baseHardening, 'The mixed save changed the site before Drive verification.');
        };
        $queue = static function () use ($filePlan, $hardPlan, $rateScope): string {
            return RemoteSettingsSave::queueHardening($filePlan, $hardPlan['scope'], $rateScope, [], 1);
        };
        $tick = static function (string $id): array {
            RequestCache::clear();
            wp_clear_scheduled_hook(RemoteSettingsSave::HOOK, [$id]);
            wp_set_current_user(0);
            try {
                do_action(RemoteSettingsSave::HOOK, $id);
            } finally {
                wp_set_current_user(1);
            }
            return RemoteSettingsSave::status($id, 1);
        };
        $advance = static function (string $id) use ($tick, $unchanged): array {
            $state = RemoteSettingsSave::status($id, 1);
            for ($step = 0; $step < 75 && $state['status'] === 'running' && $state['phase'] !== 'apply'; $step++) {
                $state = $tick($id);
                $unchanged();
            }
            return $state;
        };
        $id = $queue();
        $drive->checksumFailure = true;
        $assert($advance($id)['status'] === 'failed', 'An invalid Drive copy did not stop the mixed save.');
        $drive->checksumFailure = false;
        $unchanged();

        $id = $queue();
        $assert($advance($id)['phase'] === 'apply', 'The blocked mixed save did not reach its apply checkpoint.');
        $laterRate = array_replace($baseRate, ['request_limit' => 112]);
        update_option($rateName, $laterRate, false);
        $assert($tick($id)['status'] === 'failed' && get_option($rateName) === $laterRate
            && get_option($hardName) === $baseHardening && hash_file('sha256', $config) === $originalConfig,
            'A conflicting queued setting change modified another part of the site.');
        update_option($rateName, $baseRate, false);
        RequestCache::clear();

        $id = $queue();
        $drive->interruptAfterFinalChunk = true;
        $assert($advance($id)['phase'] === 'apply', 'Drive verification did not reach the apply checkpoint.');
        $assert($drive->interrupted && $drive->probes > 0, 'The mixed upload could not resume after a lost acknowledgement.');
        $manifest = $manager->nativeUpdateRemoteManifest($id, RestorePointManager::HARDENING_FILES);
        $unchanged();
        $state = $tick($id);
        $assert($state['status'] === 'completed', 'The verified mixed Hardening change did not apply. ' . ($state['last_error'] ?? ''));
        $localDir = $manager->restoreDirectory() . '/' . $id;
        if ($storageMode === 'both') {
            $catalog = BackupStorageManager::requiredNativeUpdateStorage()->verifiedNativeUpdateObjects($id);
            $assert(($catalog[0]['hash'] ?? '') === hash_file('sha256', $localDir . '/manifest.json')
                && ($catalog[1]['hash'] ?? '') === hash_file('sha256', $localDir . '/setup-scope.receipt'),
                'Local and Drive copies of the completed mixed point disagreed.');
        } else {
            $assert(!is_dir($localDir), 'The mixed Drive-only point kept a local copy.');
        }
        $summary = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id);
        $assert(($summary['scope_rate_option_fields'] ?? []) === ['request_limit']
            && ($summary['scope_file_targets'] ?? []) === ['file.config'], 'The Drive catalog did not preserve the exact mixed scope.');
        $jobState = SHIELDX_STORAGE_DIR . '/jobs-v2/remote-rate-save/' . hash('sha256', $id) . '/state.json';
        $assert(rename($jobState, $jobState . '.held'), 'Could not stage the missing commit-evidence check.');
        try {
            $appliedConfig = hash_file('sha256', $config);
            $blocked = $restore($id);
            $assert($blocked['status'] === 'failed' && strpos($blocked['message'], 'confirmed settings change') !== false
                && get_option($rateName)['request_limit'] === 120 && hash_file('sha256', $config) === $appliedConfig,
                'A projected Drive restore ran without confirmation that the save applied.');
        } finally {
            rename($jobState . '.held', $jobState);
        }
    } else {
        $signature = new HardeningSettings(array_replace($current->all(), ['hide_wordpress_signature' => true]));
        $signaturePlan = HardeningOptionChange::plan($current, $signature);
        $failed = ScopedChangeBackup::prepare([], 1, $signaturePlan['scope'], [], RestorePointManager::HARDENING_FILES, null, $rateScope);
        $rejectRate = static function ($new, $old) { return $old; };
        add_filter('pre_update_option_' . $rateName, $rejectRate, 10, 2);
        try {
            ScopedChangeBackup::applyHardening(['files' => [], 'guards' => []], $signature, $signaturePlan, $failed, 'shieldx_save_hardening_settings', $nonce, [], $rateScope);
            throw new RuntimeException('The failed second option write did not roll back the mixed settings save.');
        } catch (RuntimeException $expected) {
            $assert(strpos($expected->getMessage(), 'WordPress filter changed the settings') !== false
                && get_option($hardName) === $baseHardening && get_option($rateName) === $baseRate, 'The mixed options were only partially committed.');
        } finally {
            remove_filter('pre_update_option_' . $rateName, $rejectRate, 10);
            fclose($failed['lock']);
        }
        $point = ScopedChangeBackup::prepare($filePlan['files'], 1, $hardPlan['scope'], [], RestorePointManager::HARDENING_FILES, null, $rateScope);
        try {
            $assert(hash_file('sha256', $config) === $originalConfig && get_option($rateName) === $baseRate, 'Preparing the backup changed the site.');
            $result = ScopedChangeBackup::applyHardening($filePlan, $proposed, $hardPlan, $point, 'shieldx_save_hardening_settings', $nonce, [], $rateScope);
            $assert(!empty($result['ok']), 'The mixed Hardening changes did not apply.');
        } finally {
            fclose($point['lock']);
        }
        $id = $point['id'];
        $manifest = $manager->completedSetupManifest($id);
    }
    $assert(($manifest['scope_file_targets'] ?? []) === ['file.config']
        && ($manifest['scope_option_fields'] ?? []) === ['disable_file_edit']
        && ($manifest['scope_rate_option_fields'] ?? []) === ['request_limit']
        && empty($manifest['database_backup']) && empty($manifest['scope_rate_backup'])
        && (glob($archiveDir . '/db-*.zip') ?: []) === $archives, 'The mixed restore scope included unrelated data or required another backup.');
    $assert(hash_file('sha256', $config) !== $originalConfig && get_option($rateName)['request_limit'] === 120, 'The expected changes did not reach the host.');

    $afterHardening = get_option($hardName);
    $afterRate = get_option($rateName);
     ShieldX\Core\RequestCache::clear();
    RateLimitSettings::fromWordPress()->save(array_replace(RateLimitSettings::fromWordPress()->all(), ['request_limit' => 135]));
    $conflict = $restore($id);
    $assert($conflict['status'] === 'failed' && get_option($hardName) === $afterHardening && hash_file('sha256', $config) !== $originalConfig, 'A conflicting restore touched another part of the save.');

    update_option($rateName, array_replace($afterRate, ['burst_limit' => 71]), false);
    update_option($hardName, array_replace($afterHardening, ['hide_wordpress_signature' => true]), false);
    RequestCache::clear();
    $state = $restore($id);
    $assert($state['status'] === 'completed' && get_option($rateName)['request_limit'] === 111
        && get_option($rateName)['burst_limit'] === 71 && get_option($hardName)['hide_wordpress_signature'] === true
        && get_option($hardName)['disable_file_edit'] === false && hash_file('sha256', $config) === $originalConfig,
        'The single mixed restore did not undo precisely the recorded changes. ' . ($state['message'] ?? ''));
    $assert((is_file($rootPath) ? hash_file('sha256', $rootPath) : null) === $rootBefore, 'The mixed operation touched unrelated .htaccess rules.');
    echo 'Verified a single mixed backup and restore for wp-config.php and two option fields, conflict rejection and unrelated changes'
        . ($remote ? " using simulated Drive.\n" : " using local storage.\n");
} finally {
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ($saved as $key => $value) {
        if ($value === null) {
            delete_option($key);
        } else {
            update_option($key, $value, false);
        }
    }
}
