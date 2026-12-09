<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\LockdownSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable Lockdown staging is required.');
}
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only simulated Drive is available.');
});
wp_set_current_user(1);
$assert = static function (bool $ok, string $message, array $state = []): void {
    if (!$ok) {
        throw new RuntimeException($message . ' ' . ($state['message'] ?? ''));
    }
};
$mode = getenv('SHIELDX_FILE_REPAIR_STORAGE') ?: 'google';
$plugin = Plugin::instance();
$lockdown = $plugin->lockdown();
$settings = LockdownSettings::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$root = ABSPATH . '.htaccess';
$uploads = ABSPATH . 'wp-content/uploads/.htaccess';
$oldBytes = "# Existing staging rule.\n";
$backupDir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$dbExports = glob($backupDir . '/db-*.zip') ?: [];
$assert(!$lockdown->manifestExists() && !is_link($root) && !file_exists($uploads), 'A fresh Lockdown staging site is required.');
$assert(wp_mkdir_p(dirname($uploads)), 'Could not prepare the disposable uploads directory.');
$initialRoot = is_file($root) ? file_get_contents($root) : null;
$saved = [];
foreach ([BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME,
    SetupScopeRestore::OPTION, LockdownSettings::OPTION_NAME, 'cron'] as $name) {
    $saved[$name] = get_option($name, null);
}
$action = 'shieldx_save_lockdown_settings';
$nonce = wp_create_nonce($action);
$storage = static function (string $type): void {
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $type], false);
    RequestCache::clear();
};
$run = static function (string $id, bool $verifyOnly = false): array {
    wp_set_current_user(0);
    try {
        for ($step = 0; $step < 100; $step++) {
            $state = RemoteSettingsSave::status($id, 1);
            if (($state['status'] ?? '') !== 'running' || ($verifyOnly && $state['phase'] === 'apply')) {
                return $state;
            }
            RemoteSettingsSave::run($id);
        }
    } finally {
        wp_set_current_user(1);
    }
    throw new RuntimeException('The Lockdown worker did not reach the expected step.');
};
$undo = static function (string $id): array {
    $restore = new SetupScopeRestore();
    $state = $restore->start($id, 'google', 1);
    for ($step = 0; $step < 100 && $state['status'] === 'running'; $step++) {
        $state = $restore->step();
    }
    return $state;
};
$submit = static function (string $operation) use ($action, $nonce, $assert): string {
    $_POST = $_REQUEST = ['lockdown_submit' => $operation, '_wpnonce' => $nonce];
    $location = '';
    $stop = new RuntimeException('Fixture captured Lockdown redirect.');
    $hook = static function (string $url) use (&$location, $stop): string {
        $location = $url;
        throw $stop;
    };
    add_filter('wp_redirect', $hook);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $stop) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $hook);
    }
    parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
    $assert(($query['page'] ?? '') === 'shield-x-lockdown' && !empty($query['shieldx_rate_save'])
        && !isset($query['shieldx_lockdown_applied']) && !isset($query['shieldx_lockdown_reverted']), 'Lockdown did not show its pending backup.');
    return $query['shieldx_rate_save'];
};

try {
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not configure simulated Drive.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    $drive = new ShieldXNativeUpdateFakeDrive();
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    $storage('local');
    file_put_contents($root, $oldBytes);
    $oldPolicy = array_replace(LockdownSettings::defaultPolicy(), ['read_only_enabled' => false, 'no_exec_enabled' => false]);
    $newPolicy = array_replace($oldPolicy, ['directory_index_off' => false, 'no_exec_enabled' => true]);
    $active = $plugin->applyLockdown($oldPolicy, true, true, $action, $nonce);
    $assert(!empty($active['ok']) && !is_file($uploads), 'Could not seed initial Lockdown.', $active);
    $original = $lockdown->captureSetupState();
    $lockedBytes = file_get_contents($root);
    $policy = $plugin->saveLockdownPolicy($newPolicy);
    $assert(!empty($policy['ok']), 'Could not save policy to reapply.', $policy);
    $savedPolicy = get_option(LockdownSettings::OPTION_NAME)['policy'];
    $storage($mode);

    $drive->checksumFailure = true;
    $failed = $run($submit('reapply'));
    $assert($failed['status'] === 'failed' && $lockdown->captureSetupState() === $original
        && file_get_contents($root) === $lockedBytes && !is_file($uploads), 'Failed Drive backup altered Lockdown.', $failed);
    $drive->checksumFailure = false;
    $reapply = $submit('reapply');
    $ready = $run($reapply, true);
    $assert($ready['phase'] === 'apply' && $lockdown->captureSetupState() === $original && !is_file($uploads),
        'Lockdown reapplied before verification.', $ready);
    $done = $run($reapply);
    $scope = $manager->details($reapply);
    $assert($done['status'] === 'completed' && $scope['scope_mode'] === RestorePointManager::LOCKDOWN_REAPPLY
        && !empty($scope['scope_lockdown_change']['rules']) && file_get_contents($root) === $oldBytes && is_file($uploads)
        && $lockdown->manifest()['policy'] === $newPolicy && ($manager->completedSetupManifest($reapply) !== []) === ($mode === 'both')
        && count(BackupStorageManager::fromWordPress()->verifiedNativeUpdateObjects($reapply)) === 2,
        'Reapply did not record and apply its exact scope.', $done);
    $undoReapply = $undo($reapply);
    $assert($undoReapply['status'] === 'completed', 'Undo of reapply did not complete.', $undoReapply);
    $assert($lockdown->captureSetupState() === $original, 'Undo of reapply did not restore the signed manifest.');
    clearstatcache();
    $assert(!is_file($uploads) && file_get_contents($root) === $lockedBytes, 'Undo of reapply did not restore the original rules.');
    $assert(get_option(LockdownSettings::OPTION_NAME)['policy'] === $savedPolicy
        && LockdownSettings::normalizePolicy($savedPolicy) === $newPolicy, 'Undo of reapply altered the saved policy.');

    $conflict = $submit('disable');
    $ready = $run($conflict, true);
    $assert($ready['phase'] === 'apply' && $lockdown->manifestExists(), 'Disable was not waiting for backup verification.', $ready);
    file_put_contents($root, $lockedBytes . "# Concurrent edit.\n");
    $failed = $run($conflict);
    $assert($failed['status'] === 'failed' && $lockdown->manifestExists() && !empty(get_option(LockdownSettings::OPTION_NAME)['enabled']),
        'Disable ignored a concurrent rule change.', $failed);
    file_put_contents($root, $lockedBytes);
    $disable = $submit('disable');
    $done = $run($disable);
    $scope = $manager->details($disable);
    $assert($done['status'] === 'completed' && $scope['scope_mode'] === RestorePointManager::LOCKDOWN_DISABLE
        && !empty($scope['scope_lockdown_change']['rules']) && !$lockdown->manifestExists() && file_get_contents($root) === $oldBytes
        && empty(get_option(LockdownSettings::OPTION_NAME)['enabled']), 'Disable did not record and apply its exact scope.', $done);
    $stored = get_option(LockdownSettings::OPTION_NAME);
    update_option(LockdownSettings::OPTION_NAME, $stored + ['fixture_unrelated' => 'preserve'], false);
    $undoDisable = $undo($disable);
    $stored = get_option(LockdownSettings::OPTION_NAME);
    $assert($undoDisable['status'] === 'completed' && $lockdown->captureSetupState() === $original
        && file_get_contents($root) === $lockedBytes && !empty($stored['enabled']) && $stored['fixture_unrelated'] === 'preserve'
        && (glob($backupDir . '/db-*.zip') ?: []) === $dbExports, 'Undo of disable affected unrelated settings or created a database export.', $undoDisable);
    $emergency = $plugin->forceRevertLockdownWithoutManifest(true, $action, $nonce);
    $assert(!empty($emergency['ok']) && !empty($emergency['restore_point_warning']) && !$lockdown->manifestExists(),
        'Emergency recovery waited for a remote backup.', $emergency);
    $beforeEnable = get_option(LockdownSettings::OPTION_NAME);
    $beforeRules = file_get_contents($root);
    $requested = $plugin->applyLockdown($oldPolicy, true, true, $action, $nonce);
    $assert(($requested['status'] ?? '') === 'backup_pending' && !empty($requested['backup_job_id'])
        && !$lockdown->manifestExists(), 'Activation did not wait for Drive.', $requested);
    $enable = $requested['backup_job_id'];
    $ready = $run($enable, true);
    $assert($ready['phase'] === 'apply' && !$lockdown->manifestExists() && file_get_contents($root) === $beforeRules
        && get_option(LockdownSettings::OPTION_NAME) === $beforeEnable, 'Activation changed before Drive verification.', $ready);
    $done = $run($enable);
    $scope = $manager->details($enable);
    $assert($done['status'] === 'completed' && $scope['scope_mode'] === RestorePointManager::LOCKDOWN_ENABLE
        && !empty($scope['scope_lockdown_change']['rules']) && $lockdown->manifest()['policy'] === $oldPolicy
        && LockdownSettings::normalize(get_option(LockdownSettings::OPTION_NAME))['policy'] === $oldPolicy
        && file_get_contents($root) !== $beforeRules,
        'Drive activation did not apply the selected policy.', $done);
    $undoEnable = $undo($enable);
    $assert($undoEnable['status'] === 'completed' && !$lockdown->manifestExists() && file_get_contents($root) === $beforeRules
        && get_option(LockdownSettings::OPTION_NAME) == $beforeEnable
        && (glob($backupDir . '/db-*.zip') ?: []) === $dbExports,
        'Drive undo did not restore the state before activation.', $undoEnable);
    echo 'Verified Drive Lockdown enable, reapply and disable, conflicts, exact undo and backup ordering using ' . $mode . ".\n";
} finally {
    $settings->rememberStoredState(get_option(LockdownSettings::OPTION_NAME));
    if ($lockdown->manifestExists()) {
        $plugin->forceRevertLockdownWithoutManifest(true, $action, $nonce);
    }
    if ($initialRoot !== null) {
        file_put_contents($root, $initialRoot);
    } elseif (is_file($root)) {
        unlink($root);
    }
    if (is_file($uploads)) {
        unlink($uploads);
    }
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
