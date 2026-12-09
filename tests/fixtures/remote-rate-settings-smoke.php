<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\RequestCache;
use ShieldX\Core\SettingsPortability;
use ShieldX\Admin\AdminPage;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedOptionChange;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\RateLimitSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable remote rate settings fixture required.');
}

wp_set_current_user(1);
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only the simulated Drive provider is available.');
});
$drive = new ShieldXNativeUpdateFakeDrive();
add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
$manager = RestorePointManager::fromWordPress();
$database = DatabaseBackupManager::fromWordPress();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$keys = [
    RestorePointSettings::OPTION_NAME,
    BackupStorageSettings::OPTION_NAME,
    GoogleDriveSettings::OPTION_NAME,
    RateLimitSettings::OPTION_NAME,
    SetupScopeRestore::OPTION,
];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$scheduled = wp_next_scheduled(SetupScopeRestore::HOOK);
$ids = [];
$fileState = static function (): array {
    return array_map(static function (array $file) {
        return is_file($file['path']) ? hash_file('sha256', $file['path']) : null;
    }, Hardening::setupFileTargets());
};
$initialFiles = $fileState();
$slowestTick = 0.0;
$tick = static function (string $id) use (&$slowestTick): array {
    $started = microtime(true);
    wp_clear_scheduled_hook(RemoteSettingsSave::HOOK, [$id]);
    RequestCache::clear();
    $userId = get_current_user_id();
    wp_set_current_user(0);
    try {
        do_action(RemoteSettingsSave::HOOK, $id);
    } finally {
        wp_set_current_user($userId);
        $slowestTick = max($slowestTick, microtime(true) - $started);
    }
    return RemoteSettingsSave::status($id, 1);
};
$ajaxRequest = static function (string $action, array $payload): array {
    $post = $_POST;
    $request = $_REQUEST;
    $_POST = $_REQUEST = $payload;
    $die = static function (): callable {
        return static function (): void {
            throw new DomainException('Fixture AJAX response.');
        };
    };
    add_filter('wp_doing_ajax', '__return_true');
    add_filter('wp_die_ajax_handler', $die);
    ob_start();
    try {
        do_action('wp_ajax_' . $action);
    } catch (DomainException $response) {
        if ($response->getMessage() !== 'Fixture AJAX response.') {
            throw $response;
        }
    } finally {
        $body = (string) ob_get_clean();
        remove_filter('wp_doing_ajax', '__return_true');
        remove_filter('wp_die_ajax_handler', $die);
        $_POST = $post;
        $_REQUEST = $request;
    }
    return json_decode($body, true) ?: [];
};
$ajaxTick = static function (string $id, string $nonce) use ($ajaxRequest): array {
    return $ajaxRequest('shieldx_rate_save_step', ['job_id' => $id, '_wpnonce' => $nonce]);
};
$advance = static function (string $id, string $phase = '') use ($tick): array {
    $state = RemoteSettingsSave::status($id, 1);
    for ($step = 0; $step < 50 && $state['status'] === 'running' && ($phase === '' || $state['phase'] !== $phase); $step++) {
        $state = $tick($id);
    }
    return $state;
};
$queue = static function (array $changes) use (&$ids): string {
    $rate = RateLimitSettings::fromWordPress()->all();
    $id = RemoteSettingsSave::queueRate($rate, array_replace($rate, $changes), 1);
    if ($id !== '') {
        $ids[] = $id;
    }
    return $id;
};
$undo = static function (string $id, string $source): array {
    $job = new SetupScopeRestore();
    $status = $job->start($id, $source, 1);
    for ($step = 0; $step < 50 && $status['status'] === 'running'; $step++) {
        $status = $job->step();
    }
    return $status;
};
$details = static function (string $id) use ($manager): string {
    $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
    $render = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
    $render->setAccessible(true);
    ob_start();
    try {
        $render->invoke($page, $manager->details($id), false);
        return (string) ob_get_contents();
    } finally {
        ob_end_clean();
    }
};

$largeTable = '';
$rejectUnrelatedQuery = null;
$unrelatedBytes = 0;
try {
    if (getenv('SHIELDX_TEST_LARGE_RATE_DATABASE') === '1') {
        $largeTable = $wpdb->prefix . 'sx_rate_large_' . bin2hex(random_bytes(6));
        $assert($wpdb->query("CREATE TABLE `{$largeTable}` (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, body LONGBLOB NOT NULL, PRIMARY KEY (id)) ENGINE=InnoDB") !== false,
            'Could not create the disposable load fixture.');
        $assert($wpdb->query("INSERT INTO `{$largeTable}` (body) VALUES (REPEAT('x', 65536))") === 1,
            'Could not initialize the disposable load fixture.');
        for ($round = 0; $round < 11; $round++) {
            $assert($wpdb->query("INSERT INTO `{$largeTable}` (body) SELECT body FROM `{$largeTable}`") !== false,
                'Could not populate the disposable load fixture.');
        }
        $unrelatedBytes = (int) $wpdb->get_var("SELECT SUM(OCTET_LENGTH(body)) FROM `{$largeTable}`");
        $assert($unrelatedBytes === 134217728, 'The staged database is missing the expected unrelated data.');
        $rejectUnrelatedQuery = static function (string $query) use ($largeTable): string {
            if (stripos($query, $largeTable) !== false) {
                throw new RuntimeException('The rate-only operation queried the unrelated load fixture.');
            }
            return $query;
        };
        add_filter('query', $rejectUnrelatedQuery, PHP_INT_MAX);
    }
    $assert(has_action(RemoteSettingsSave::HOOK) !== false, 'The standard worker hook was not registered.');
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'google'], false);
    delete_option(RateLimitSettings::OPTION_NAME);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'The simulated Drive setup failed.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    RequestCache::clear();

    $hardening = HardeningSettings::fromWordPress();
    $revision = new ReflectionMethod(AdminPage::class, 'hardeningSettingsRevision');
    $revision->setAccessible(true);
    $rateRevision = new ReflectionMethod(AdminPage::class, 'hardeningRateRevision');
    $rateRevision->setAccessible(true);
    $currentRate = RateLimitSettings::fromWordPress()->all();
    $flags = array_map(static function (): string { return '1'; }, array_filter($hardening->all(), static function ($setting): bool {
        return $setting === true;
    }));
    $action = 'shieldx_prepare_hardening_preflight';
    $preflight = $ajaxRequest($action, $flags + [
        '_ajax_nonce' => wp_create_nonce($action),
        'shieldx_hardening_settings_revision' => $revision->invoke(null, $hardening->all()),
        'shieldx_rate_settings_revision' => $rateRevision->invoke(null, $currentRate),
        'response_headers' => array_keys(array_filter($hardening->responseHeaders())),
        'request_rate_mode' => 'enforce',
        'request_limit' => '121',
    ]);
    $assert(!empty($preflight['success']) && $preflight['data']['status'] === 'not_needed' && $preflight['data']['probes'] === []
        && RateLimitSettings::fromWordPress()->all() === $currentRate, 'Rate-only preflight did not skip file checks. Status '
        . ($preflight['data']['status'] ?? 'missing') . '.');

    $assert($queue([]) === '' && $drive->objects === [], 'A no-change request prepared a Drive backup.');
    $drive->interruptAfterFinalChunk = true;
    $id = $queue(['request_limit' => 121]);
    $assert($id !== '' && wp_next_scheduled(RemoteSettingsSave::HOOK, [$id]) !== false, 'The rate settings save was not scheduled.');
    $assert(get_option(RateLimitSettings::OPTION_NAME, null) === null && $drive->objects === [], 'Queueing changed the settings or contacted Drive.');
    $scope = SetupScopeJournal::fromWordPress()->read($id)['components']['option.' . RateLimitSettings::OPTION_NAME]['before'];
    $assert(!$scope['row_existed'] && array_column($scope['fields'], 'path') === [['request_limit']], 'The backup included fields outside the save scope.');
    $assert(strpos($details($id), 'The save is pending.') !== false, 'Backup did not identify the pending rate save.');
    $assert($undo($id, 'local')['status'] === 'failed', 'A pending save could be restored before applying.');
    $assert($ajaxTick($id, 'invalid') === [] && $drive->objects === [], 'The progress endpoint accepted an invalid nonce.');
    $progress = $ajaxTick($id, wp_create_nonce('shieldx_rate_save_step'));
    $assert(!empty($progress['success']) && ($progress['data']['status'] ?? '') === 'running', 'The browser could not advance the protected save.');
    $state = $advance($id, 'apply');
    $assert($state['phase'] === 'apply' && get_option(RateLimitSettings::OPTION_NAME, null) === null, 'The save ran before the verified upload completed.');
    $assert(array_column($drive->objects, 'name') === ['manifest.json', 'setup-scope.receipt'], 'The upload contained records outside the rate settings backup.');
    $assert($drive->interrupted && $drive->probes > 0, 'The upload did not safely recover a lost acknowledgement.');
    $assert($tick($id)['status'] === 'completed' && RateLimitSettings::fromWordPress()->all()['request_limit'] === 121, 'The verified job did not apply the rate change.');
    $assert(!is_dir($manager->restoreDirectory() . '/' . $id), 'Drive-only retention kept a local restore copy.');
    $summary = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id);
    $assert(($summary['scope_option_fields'] ?? []) === ['request_limit'], 'The Drive catalog did not report the exact field.');
    $restoreHtml = $details($id);
    $assert(strpos($restoreHtml, '<code>request_limit</code>') !== false
        && preg_match('/name="restore_source" value="google"[^>]*>Restore from Google Drive/', $restoreHtml) === 1, 'Backup did not offer a Google Drive restore for the rate field.');
    update_option(RateLimitSettings::OPTION_NAME, get_option(RateLimitSettings::OPTION_NAME) + ['burst_limit' => 41], false);
    RequestCache::clear();
    $restored = $undo($id, 'google');
    $assert($restored['status'] === 'completed', 'Drive restore failed. ' . ($restored['message'] ?? ''));
    $assert(get_option(RateLimitSettings::OPTION_NAME) === ['burst_limit' => 41], 'Restore touched an unrelated setting or retained a backup marker.');

    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'both'], false);
    RequestCache::clear();
    $id = $queue(['login_failure_limit' => 7]);
    $assert($advance($id, 'apply')['phase'] === 'apply', 'The login setting backup was not ready.');
    $rate = RateLimitSettings::fromWordPress();
    $rate->save(array_replace($rate->all(), ['request_limit' => 130]));
    $assert($tick($id)['status'] === 'completed', 'An unrelated rate edit prevented the login settings save.');
    $rate = RateLimitSettings::fromWordPress();
    $assert($rate->all()['request_limit'] === 130 && $rate->all()['login_failure_limit'] === 7, 'The queued save overwrote an unrelated change.');
    $rate->save(array_replace($rate->all(), ['login_failure_limit' => 8]));
    $rate->save(array_replace($rate->all(), ['login_failure_limit' => 7]));
    $assert($undo($id, 'local')['status'] === 'failed', 'A later edit returning to the same value allowed a conflicting restore.');

    $id = $queue(['request_limit' => 140]);
    $drive->checksumFailure = true;
    $assert($advance($id)['status'] === 'failed', 'The invalid Drive backup did not stop the job.');
    $assert(RateLimitSettings::fromWordPress()->all()['request_limit'] === 130, 'An invalid Drive backup still changed settings.');
    $drive->checksumFailure = false;

    $id = $queue(['request_limit' => 145]);
    $assert($advance($id, 'apply')['phase'] === 'apply', 'The conflicting save backup was not ready.');
    $rate = RateLimitSettings::fromWordPress();
    $rate->save(array_replace($rate->all(), ['request_limit' => 150]));
    $assert($tick($id)['status'] === 'failed' && RateLimitSettings::fromWordPress()->all()['request_limit'] === 150, 'The pending job overwrote a later edit to its target.');

    $export = SettingsPortability::export();
    $export['settings'] = ['rate_limit' => ['burst_limit' => 42]];
    $signature = new ReflectionMethod(SettingsPortability::class, 'signatureFor');
    $signature->setAccessible(true);
    $export['signature'] = $signature->invoke(null, $export);
    $import = SettingsPortability::import(wp_json_encode($export), 'merge', 'shieldx_import_settings', wp_create_nonce('shieldx_import_settings'));
    $id = $import['rate_save_id'] ?? '';
    $assert(!empty($import['ok']) && $id !== '', 'The signed rate import did not queue a Drive backup.');
    $ids[] = $id;
    $assert(RateLimitSettings::fromWordPress()->all()['burst_limit'] === 41 && $import['modules'] === [], 'The rate import reported or performed a premature write.');
    $assert($advance($id, 'apply')['phase'] === 'apply', 'The imported field backup was not ready.');
    // Simulate losing the worker after its settings CAS but before its job checkpoint.
    $scope = SetupScopeJournal::fromWordPress()->read($id)['components']['option.' . RateLimitSettings::OPTION_NAME]['before'];
    ScopedOptionChange::applyPreparedRate($scope, $id);
    $assert($tick($id)['status'] === 'completed' && RateLimitSettings::fromWordPress()->all()['burst_limit'] === 42, 'The rate import did not resume after its settings commit.');

    $id = $queue(['request_limit' => 152]);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => false], false);
    $assert($tick($id)['status'] === 'failed' && RateLimitSettings::fromWordPress()->all()['request_limit'] === 150, 'The pending job applied after the administrator changed the backup policy.');

    $assert($fileState() === $initialFiles && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives, 'A scoped rate save or restore altered a hardening file or exported the database.');
    echo "Verified Drive-only rate save and restore, Backup controls, exact scope, queued login and import changes, unrelated edits, late conflicts, and interrupted and invalid Drive uploads.\n";
    if ($unrelatedBytes > 0) {
        echo sprintf("Skipped %d MiB of unrelated tables. Longest simulated Drive worker step %.3f seconds.\n", $unrelatedBytes / 1048576, $slowestTick);
    }
} finally {
    if ($largeTable !== '') {
        if ($rejectUnrelatedQuery !== null) {
            remove_filter('query', $rejectUnrelatedQuery, PHP_INT_MAX);
        }
        $wpdb->query("DROP TABLE IF EXISTS `{$largeTable}`");
    }
    foreach ($ids as $id) {
        wp_clear_scheduled_hook(RemoteSettingsSave::HOOK, [$id]);
    }
    wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    if ($scheduled !== false) {
        wp_schedule_single_event($scheduled, SetupScopeRestore::HOOK);
    }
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
