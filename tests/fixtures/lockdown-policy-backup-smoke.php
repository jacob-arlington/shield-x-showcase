<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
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
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\ScopedOptionChange;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\LockdownSettings;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable Lockdown staging is required.');
}

add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only simulated Drive is in scope.');
});
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$storage = getenv('SHIELDX_LOCKDOWN_STORAGE_MODE') ?: 'local';
$driveMode = in_array($storage, ['google', 'both'], true);
$name = LockdownSettings::OPTION_NAME;
$original = ['enabled' => false, 'last_action' => 'fixture', 'policy' => LockdownSettings::defaultPolicy()];
$saved = [];
foreach ([$name, BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'] as $key) {
    $saved[$key] = get_option($key, null);
}
$manager = RestorePointManager::fromWordPress();
$pointFiles = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$archives = DatabaseBackupManager::fromWordPress()->backupDirectory();
$databaseBackups = glob($archives . '/db-*.zip') ?: [];
$files = [];
foreach ([ABSPATH . 'wp-config.php', ABSPATH . '.htaccess', WP_CONTENT_DIR . '/uploads/.htaccess'] as $file) {
    $files[$file] = is_file($file) ? hash_file('sha256', $file) : null;
}

try {
    wp_set_current_user(1);
    update_option($name, $original, false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $storage], false);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    if ($driveMode) {
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not seed simulated Drive credentials.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    }
    $save = static function (array $policy): array {
        RequestCache::clear();
        $plugin = Plugin::instance();
        // The fixture runs several requests inside one WordPress process.
        foreach (['lockdownSettings', 'lockdown'] as $name) {
            $property = new ReflectionProperty(Plugin::class, $name);
            $property->setAccessible(true);
            $property->setValue($plugin, null);
        }
        return $plugin->saveLockdownPolicy($policy);
    };
    $advance = static function (string $id, bool $stopAtApply = false): array {
        wp_set_current_user(0);
        try {
            for ($step = 0; $step < 60; $step++) {
                $state = RemoteSettingsSave::status($id, 1);
                if ($state['status'] !== 'running' || ($stopAtApply && $state['phase'] === 'apply')) {
                    return $state;
                }
                RemoteSettingsSave::run($id);
            }
        } finally {
            wp_set_current_user(1);
        }
        throw new RuntimeException('The Lockdown backup worker did not reach its expected checkpoint.');
    };
    $points = $pointFiles();
    $noop = $save(['directory_index_off' => true]);
    $assert(!empty($noop['ok']) && empty($noop['job_id']) && $pointFiles() === $points && get_option($name) === $original,
        'An unchanged Lockdown policy prepared a backup or changed settings.');
    if ($driveMode) {
        $drive->checksumFailure = true;
        $result = $save(['directory_index_off' => false]);
        $failedId = (string) ($result['job_id'] ?? '');
        $assert($failedId !== '' && get_option($name) === $original, 'The policy did not wait for Drive.');
        $assert($advance($failedId)['status'] === 'failed' && get_option($name) === $original,
            'A failed required upload let the policy change.');
        $drive->checksumFailure = false;
        $conflict = $save(['directory_index_off' => false]);
        $conflictId = (string) ($conflict['job_id'] ?? '');
        $assert($conflictId !== '' && $advance($conflictId, true)['phase'] === 'apply', 'The conflict case did not reach the apply checkpoint.');
        $independent = $original;
        $independent['policy']['directory_index_off'] = false;
        update_option($name, $independent, false);
        $assert($advance($conflictId)['status'] === 'failed' && get_option($name) === $independent
            && !RemoteSettingsSave::hasAppliedChange($conflictId, RestorePointManager::LOCKDOWN_POLICY),
            'An independent policy save was attributed to the backup job.');
        update_option($name, $original, false);
    }
    $result = $save(['directory_index_off' => false]);
    $assert(!empty($result['ok']), 'The Lockdown policy save failed. ' . ($result['message'] ?? ''));
    if ($driveMode) {
        $id = (string) ($result['job_id'] ?? '');
        $assert($id !== '' && $advance($id, true)['phase'] === 'apply' && get_option($name) === $original,
            'The policy changed before its remote backup was verified.');
        $current = $original;
        $current['policy']['no_exec_enabled'] = false;
        update_option($name, $current, false);
        if ($storage === 'both') {
            // Simulate termination between publishing the scoped receipt and its manifest.
            $journal = SetupScopeJournal::fromWordPress();
            $component = $journal->read($id)['components']['option.' . $name];
            $mode = RestorePointManager::LOCKDOWN_POLICY;
            $copy = $manager->nativeUpdateRemoteManifest($id, $mode);
            $jobs = new ResumableJobStore(FileStorage::fromWordPress());
            $type = (new ReflectionClass(RemoteSettingsSave::class))->getConstant('TYPE');
            $assert($jobs->checkpoint($type, $id, ['mutation_started' => true]), 'Could not prepare the interrupted commit.');
            ScopedChangeBackup::applyOption(ScopedOptionChange::planPrepared($name, $component['before']), ['id' => $id]);
            $journal->publishPreparedProjection($id, $copy['scope_receipt']);
            $assert($manager->completedSetupManifest($id) === [] && ($manager->nativeUpdateRemoteManifest($id, $mode)['scope_receipt'] ?? []) === $copy['scope_receipt'],
                'Interrupted publication lost the verified staging receipt.');
        }
        $state = $advance($id);
        $assert($state['status'] === 'completed' && get_option($name)['policy']['no_exec_enabled'] === false,
            'The verified save lost a later unrelated edit. ' . ($state['last_error'] ?? ''));
        $remote = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id);
        $assert(count(BackupStorageManager::fromWordPress()->verifiedNativeUpdateObjects($id)) === 2
            && ($remote['scope_mode'] ?? '') === RestorePointManager::LOCKDOWN_POLICY,
            'The remote Lockdown backup is missing or has an invalid scope.');
        $assert(($manager->completedSetupManifest($id) !== []) === ($storage === 'both'),
            'The local Lockdown backup copy does not match the selected storage mode.');
        $assert(!is_dir($manager->restoreDirectory() . '/' . $id . '/.pre-write-remote'), 'The completed backup retained its upload stage.');
        $manifest = $storage === 'both' ? $manager->completedSetupManifest($id) : $remote;
    } else {
        $new = array_values(array_diff($pointFiles(), $points));
        $assert(count($new) === 1, 'The local policy save did not make exactly one point.');
        $id = basename(dirname($new[0]));
        $manifest = $manager->completedSetupManifest($id);
        $current = get_option($name);
        $current['policy']['no_exec_enabled'] = false;
        update_option($name, $current, false);
    }
    $assert(get_option($name)['policy']['directory_index_off'] === false, 'The requested policy field was not saved.');
    $assert(($manifest['scope_option_fields'] ?? []) === ['policy.directory_index_off']
        && empty($manifest['scope_file_targets']) && empty($manifest['include_database']),
        'Additional scope was included in the Lockdown policy backup.');
    $restore = new SetupScopeRestore();
    $state = $restore->start($id, $driveMode ? 'google' : 'local', 1);
    for ($step = 0; $step < 60 && $state['status'] === 'running'; $step++) {
        $state = $restore->step();
    }
    $expected = $original;
    $expected['policy']['no_exec_enabled'] = false;
    $assert($state['status'] === 'completed' && get_option($name) === $expected, 'Restore changed fields outside the policy save.');
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => false], false);
    $points = $pointFiles();
    $unprotected = $save(['directory_index_off' => false]);
    $assert(!empty($unprotected['ok']) && empty($unprotected['job_id']) && $pointFiles() === $points
        && get_option($name)['policy']['directory_index_off'] === false, 'The Lockdown save did not honor automatic backup opt-out.');
    foreach ($files as $path => $hash) {
        $assert((is_file($path) ? hash_file('sha256', $path) : null) === $hash, 'The policy workflow wrote a managed file.');
    }
    $assert((glob($archives . '/db-*.zip') ?: []) === $databaseBackups, 'The policy workflow exported the database.');
    echo 'Verified exact Lockdown policy save, selective restore, unrelated edit, no-op and opt-out using ' . $storage . ".\n";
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
