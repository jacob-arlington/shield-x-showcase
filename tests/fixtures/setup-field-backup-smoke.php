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

use ShieldX\Core\RequestCache;
use ShieldX\Core\SetupModeJob;
use ShieldX\Core\SetupScopedWorkflow;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\LockdownChangeBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupDatabaseSnapshot;
use ShieldX\Maintenance\SetupOptionBackupFailure;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\Hardening;
use ShieldX\Security\Lockdown;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\RateLimitSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('A disposable Setup staging site is required.');
}

wp_set_current_user(1);
add_filter('pre_http_request', static function ($response, array $request, string $url) {
    $parts = wp_parse_url($url);
    if (($parts['host'] ?? '') === '127.0.0.1' && preg_match('~^/(shieldx-config-check-[a-f0-9]{24})/(?:index.php)?$~D', $parts['path'] ?? '', $match) === 1) {
        $dir = ABSPATH . $match[1];
        $page = file_get_contents($dir . '/index.php');
        $rules = file_get_contents($dir . '/.htaccess');
        if (is_string($page) && is_string($rules) && preg_match('/shield-x htaccess preflight ([a-f0-9]{32})/', $page, $token) === 1
            && strpos($rules, $token[1]) !== false) {
            return ['response' => ['code' => 200], 'body' => $page, 'headers' => []];
        }
    }
    return new WP_Error('fixture_offline', 'Only the disposable WordPress site is in scope.');
}, 10, 3);

$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$keys = array_merge(SetupDatabaseSnapshot::optionNames(), [
    RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME,
    GoogleDriveSettings::OPTION_NAME, SetupModeJob::OPTION, SetupScopeRestore::OPTION, 'cron',
]);
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$manager = RestorePointManager::fromWordPress();
$archiveDir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$archives = glob($archiveDir . '/db-*.zip') ?: [];
$rateName = RateLimitSettings::OPTION_NAME;
$options = SetupDatabaseSnapshot::fromWordPress();
$remote = getenv('SHIELDX_SETUP_DRIVE_TEST') === '1';
$storageMode = $remote ? (getenv('SHIELDX_SETUP_STORAGE_MODE') ?: 'both') : 'local';
$profileMode = getenv('SHIELDX_SETUP_PROFILE') ?: 'normal';
$applyLockdown = $profileMode === 'panic';
$profile = \ShieldX\Core\SetupModeManager::profile($profileMode);
$lockdown = Lockdown::fromWordPress();

try {
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $storageMode], false);
    if ($remote) {
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not initialize the simulated Drive account.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    }
    update_option($rateName, [
        'request_rate_enabled' => true, 'request_rate_mode' => 'log_only',
        'request_limit' => 111, 'fixture_unrelated' => 'original',
    ], false);
    delete_option(SetupModeJob::OPTION);
    delete_option(SetupScopeRestore::OPTION);
    RequestCache::clear();
    $setup = SetupModeJob::fromWordPress();
    $beforeSetup = $options->captureOptions();
    $beforeFiles = Hardening::captureSetupFileState();
    $beforeLockdown = $lockdown->captureSetupState();
    if ($remote) {
        $drive->checksumFailure = true;
        $attempt = $setup->start($profileMode, $applyLockdown, 1);
        for ($i = 0; $i < 80 && in_array($attempt['status'] ?? '', ['queued', 'running'], true); $i++) {
            $attempt = $setup->step();
        }
        $assert(($attempt['status'] ?? '') === 'failed' && $options->captureOptions() === $beforeSetup
            && Hardening::captureSetupFileState() === $beforeFiles && $lockdown->captureSetupState() === $beforeLockdown,
            'Setup made changes even though its required Drive backup failed.');
        $drive->checksumFailure = false;
        $drive->objects = [];
        $attempt = $setup->start($profileMode, $applyLockdown, 1);
        for ($i = 0; $i < 80; $i++) {
            $attempt = $setup->step();
            $pending = \ShieldX\Maintenance\RemoteSettingsSave::status((string) ($attempt['restore_id'] ?? ''), 1);
            if (($pending['phase'] ?? '') === 'apply' || ($attempt['status'] ?? '') !== 'running') {
                break;
            }
        }
        $assert(($pending['phase'] ?? '') === 'apply', 'Could not verify the backup without applying the profile.');
        $late = get_option($rateName);
        update_option($rateName, array_replace($late, ['request_limit' => 128]), false);
        RequestCache::clear();
        $attempt = $setup->step();
        $assert(($attempt['status'] ?? '') === 'failed' && get_option($rateName)['request_limit'] === 128
            && Hardening::captureSetupFileState() === $beforeFiles && $lockdown->captureSetupState() === $beforeLockdown,
            'Setup applied part of its profile after a backed-up field changed.');
        update_option($rateName, $late, false);
        RequestCache::clear();
        $drive->objects = [];
    }
    $state = $setup->start($profileMode, $applyLockdown, 1);
    for ($i = 0; $i < 80 && ($state['status'] ?? '') !== 'completed'; $i++) {
        if (in_array($state['status'] ?? '', ['failed', 'uncertain', 'paused'], true)) {
            break;
        }
        $state = $setup->step();
        if (($state['status'] ?? '') === 'running') {
            $assert($options->captureOptions() === $beforeSetup && Hardening::captureSetupFileState() === $beforeFiles
                && $lockdown->captureSetupState() === $beforeLockdown, 'A running Setup job changed its targets before its backup was verified.');
            if ($applyLockdown) {
                $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4 on the resume worker';
            }
        }
    }
    $child = \ShieldX\Maintenance\RemoteSettingsSave::status((string) ($state['restore_id'] ?? ''), 1);
    $assert(($state['status'] ?? '') === 'completed', 'Setup did not finish. ' . ($state['message'] ?? '') . ' ' . ($child['last_error'] ?? ''));
    $id = $state['restore_id'];
    if ($storageMode === 'google') {
        $assert($manager->completedSetupManifest($id) === [], 'Drive-only Setup retained an active local copy.');
        $summary = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id);
        $assert(in_array('request_limit', $summary['scope_setup_option_fields'][$rateName] ?? [], true)
            && $summary['scope_mode'] === RestorePointManager::SETUP_PROFILE, 'Drive-only Setup lost its catalog scope.');
        $assert(BackupStorageManager::fromWordPress()->ensureRestorePointLocal($id), 'Could not recover the staged Drive-only backup for inspection.');
    }
    $manifest = $manager->verifiedSetupRestorePoint($id, 'local');
    $components = SetupScopeJournal::fromWordPress()->read($id)['components'];
    $component = $components['option.' . $rateName];
    $paths = array_column($component['before']['fields'], 'path');
    $assert(in_array(['request_limit'], $paths, true)
        && strpos(serialize($component), 'fixture_unrelated') === false, 'The Setup backup omitted a changed field or captured unrelated values.');
    $assert(in_array('request_limit', $manifest['scope_setup_option_fields'][$rateName] ?? [], true)
        && $manifest['setup_mode'] === RestorePointManager::SETUP_PROFILE
        && empty($manifest['database_backup']) && (glob($archiveDir . '/db-*.zip') ?: []) === $archives,
        'Setup did not expose its precise fields or exported unrelated database data.');
    $applied = get_option($rateName);
    $assert($applied['request_limit'] === $profile['settings']['request_limit']
        && RateLimitSettings::fromWordPress()->all()['request_rate_mode'] === $profile['settings']['waf_mode'],
        'Setup did not apply the selected rate settings.');
    if ($applyLockdown) {
        clearstatcache(true, ABSPATH . 'wp-config.php');
        $assert(!empty($state['result']['lockdown_applied']) && $lockdown->captureSetupState()['present']
            && LockdownSettings::fromWordPress()->enabled() && in_array(LockdownChangeBackup::COMPONENT, $manifest['scope_file_targets'], true)
            && isset($components[LockdownChangeBackup::COMPONENT]['before']['permissions'][ABSPATH . 'wp-config.php'])
            && (fileperms(ABSPATH . 'wp-config.php') & 0777) === 0444,
            'The Panic backup did not include the actual Lockdown rule and permission changes.');
    }

    $existingPoints = glob($manager->restoreDirectory() . '/restore-*', GLOB_ONLYDIR) ?: [];
    $again = $setup->start($profileMode, $applyLockdown, 1);
    $again = $setup->step();
    $assert(($again['status'] ?? '') === 'completed' && !empty($again['unchanged']) && $again['restore_id'] === ''
        && (glob($manager->restoreDirectory() . '/restore-*', GLOB_ONLYDIR) ?: []) === $existingPoints,
        'Repeating an already applied Setup profile created another backup.');

    if ($remote) {
        $assert(array_column($drive->objects, 'name') === ['manifest.json', 'setup-scope.receipt'], 'Setup uploaded unrelated backup files.');
        $summary = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id);
        $assert(in_array('request_limit', $summary['scope_setup_option_fields'][$rateName] ?? [], true), 'The Drive catalog omitted the changed Setup fields.');
        $assert(!empty($manager->deleteById($id)['ok']), 'Could not remove the disposable local copy before Drive restore.');
    }
    $restore = static function () use ($id, $remote): array {
        RequestCache::clear();
        $job = new SetupScopeRestore();
        $state = $job->start($id, $remote ? 'google' : 'local', 1);
        for ($i = 0; $i < 80 && ($state['status'] ?? '') === 'running'; $i++) {
            $state = $job->step();
        }
        return $state;
    };
    update_option($rateName, array_replace($applied, ['request_limit' => 135, 'fixture_unrelated' => 'later']), false);
    $conflict = $options->captureOptions();
    $state = $restore();
    $assert(($state['status'] ?? '') === 'failed' && $options->captureOptions() === $conflict,
        'The conflicting Setup restore changed another setting or overwrote the newer rate limit.');

    update_option($rateName, array_replace($applied, ['fixture_unrelated' => 'later']), false);
    $state = $restore();
    $restored = get_option($rateName);
    $assert(($state['status'] ?? '') === 'completed' && $restored['request_limit'] === 111 && $restored['fixture_unrelated'] === 'later'
        && Hardening::captureSetupFileState() === $beforeFiles && $lockdown->captureSetupState() === $beforeLockdown,
        'Setup did not restore the previous limit while keeping the later field edit. ' . ($state['message'] ?? ''));

    $loginName = LoginSecuritySettings::OPTION_NAME;
    $login = ['enabled' => false];
    update_option($loginName, $login, false);
    RequestCache::clear();
    $workflow = new SetupScopedWorkflow();
    $point = $workflow->prepare('normal', false, 1, 'retain');
    update_option($loginName, $login + ['fixture_unrelated' => 'concurrent'], false);
    RequestCache::clear();
    $beforeFailure = $options->captureOptions();
    try {
        $workflow->apply($point['restore_id'], 'normal', false, 1, 'retain');
        throw new RuntimeException('Setup accepted a changed option after it prepared its backup.');
    } catch (SetupOptionBackupFailure $expected) {
        $assert($options->captureOptions() === $beforeFailure, 'Setup continued changing settings after its required backup failed.');
    }
    echo 'Verified ' . $profileMode . ' Setup field capture, no database export, conflict rejection, unrelated field preservation, and fail-closed Setup'
        . ($remote ? " with restore from simulated Drive.\n" : " with local restore.\n");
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
