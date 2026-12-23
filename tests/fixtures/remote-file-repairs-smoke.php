<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\CoreFileRepairBackup;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\ShadowRestoreBackup;
use ShieldX\Scanner\CoreFileVerifier;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Storage\FileStorage;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable file repair staging is required.');
}
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only simulated Drive is available.');
});
wp_set_current_user(1);
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$mode = getenv('SHIELDX_FILE_REPAIR_STORAGE') ?: 'google';
$saved = [];
foreach ([BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'] as $name) {
    $saved[$name] = get_option($name, null);
}
$token = bin2hex(random_bytes(6));
$dir = 'wp-includes/repair-fixtures-' . $token;
$core = $dir . '/selected.php';
$missing = $dir . '/missing.php';
$outer = 'wp-content/shadow-source-' . $token;
$shadowed = $outer . '/selected.txt';
$other = $outer . '/unrelated.txt';
$release = SHIELDX_STORAGE_DIR . '/source-' . $token;
mkdir(ABSPATH . $dir, 0700);
mkdir(ABSPATH . $outer, 0700);
mkdir($release . '/' . $dir, 0700, true);
copy(ABSPATH . 'wp-includes/version.php', $release . '/wp-includes/version.php');
$manager = RestorePointManager::fromWordPress();
$archives = DatabaseBackupManager::fromWordPress()->backupDirectory();
$dbExports = glob($archives . '/db-*.zip') ?: [];
$repository = ScanRepository::fromWordPress();
$history = [];

try {
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not configure simulated Drive.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    $drive = new ShieldXNativeUpdateFakeDrive();
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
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
        throw new RuntimeException('The file repair worker did not reach the expected step.');
    };
    $undo = static function (string $id): array {
        $restore = new SetupScopeRestore();
        $state = $restore->start($id, 'google', 1);
        for ($step = 0; $step < 100 && $state['status'] === 'running'; $step++) {
            $state = $restore->step();
        }
        return $state;
    };
    $queued = static function (array $response) use ($assert): string {
        $assert(!empty($response['backup_job_id']) && empty($response['restore_id']), 'A repair did not return a pending backup job.');
        return $response['backup_job_id'];
    };
    $verifyScope = static function (string $id, string $name, string $component, string $scope, string $path) use ($manager, $mode, $assert): array {
        $remote = BackupStorageManager::fromWordPress();
        $detail = $manager->details($id);
        $assert(($detail['scope_mode'] ?? '') === $name && $detail['scope_file_targets'] === [$component]
            && $detail[$scope]['path'] === $path && ($manager->completedSetupManifest($id) !== []) === ($mode === 'both')
            && count($remote->verifiedNativeUpdateObjects($id)) === 2, 'Backup did not list the exact repair scope or storage.');
        return $detail[$scope];
    };
    $addFinding = static function (string $path) use ($repository, &$history): string {
        $id = 'sx-' . bin2hex(random_bytes(12));
        $history[] = $id;
        $repository->upsertIssue(['threat_id' => $id, 'affected_path' => $path, 'type' => 'scanner', 'description' => 'Disposable repair finding']);
        return $id;
    };
    $before = "<?php\n// Local fixture before repair.\n";
    $official = "<?php\n" . str_repeat("// Approved test core line.\n", 18000);
    foreach ([$core, $missing] as $path) {
        file_put_contents($release . '/' . $path, $official);
    }
    file_put_contents(ABSPATH . $core, $before);
    chmod(ABSPATH . $core, 0640);
    $repository->recordFileBaseline(['path' => $core, 'hash' => hash('sha256', $before), 'size' => strlen($before),
        'modified_at' => gmdate('Y-m-d H:i:s', filemtime(ABSPATH . $core)), 'is_core' => true]);
    $finding = $addFinding($core);
    $verifier = new CoreFileVerifier(FileStorage::fromWordPress(), ABSPATH, 'fixture-' . $token, '', $release);
    $repair = static function (string $path) use ($verifier): array {
        $action = 'shieldx_restore_core_file';
        return $verifier->replaceFile($path, $action, wp_create_nonce($action), 1);
    };
    $drive->checksumFailure = true;
    $failed = $queued($repair($core));
    $assert($run($failed)['status'] === 'failed' && file_get_contents(ABSPATH . $core) === $before
        && $repository->issueByThreatId($finding)['status'] === 'active', 'Core repair wrote before a failed required backup.');
    $drive->checksumFailure = false;
    $id = $queued($repair($core));
    $assert($run($id, true)['phase'] === 'apply' && file_get_contents(ABSPATH . $core) === $before, 'Core repair wrote before its verified backup.');
    $siteVersion = $GLOBALS['wp_version'];
    $GLOBALS['wp_version'] = $siteVersion . '-changed';
    try {
        $assert($run($id)['status'] === 'failed' && file_get_contents(ABSPATH . $core) === $before, 'A queued repair crossed a WordPress version change.');
    } finally {
        $GLOBALS['wp_version'] = $siteVersion;
    }
    $drive->interruptAfterFinalChunk = true;
    $id = $queued($repair($core));
    $assert($run($id, true)['phase'] === 'apply' && $drive->interrupted
        && $repository->issueByThreatId($finding)['status'] === 'active', 'The interrupted core backup did not resume safely.');
    $wpdb->update($wpdb->prefix . 'shieldx_threats', ['description' => 'Later editable description'], ['threat_id' => $finding]);
    $work = $run($id);
    $assert($work['status'] === 'completed' && file_get_contents(ABSPATH . $core) === $official
        && $repository->issueByThreatId($finding)['status'] === 'resolved', 'The verified repair did not apply. ' . ($work['last_error'] ?? ''));
    $scope = $verifyScope($id, RestorePointManager::CORE_FILE_REPAIR, CoreFileRepairBackup::COMPONENT, 'scope_core_repair', $core);
    $assert($scope['file_changed'] && $scope['baseline'] && $scope['findings'] === [$finding], 'Backup omitted the affected core records.');
    $noop = $repair($core);
    $assert(empty($noop['changed']) && empty($noop['backup_job_id']), 'A no-op core repair queued a backup.');
    $GLOBALS['wp_version'] = $siteVersion . '-changed';
    try {
        $assert($undo($id)['status'] === 'failed' && file_get_contents(ABSPATH . $core) === $official, 'Core undo crossed a WordPress version change.');
    } finally {
        $GLOBALS['wp_version'] = $siteVersion;
    }
    $wpdb->update($wpdb->prefix . 'shieldx_threats', ['resolved_by' => 99], ['threat_id' => $finding]);
    $assert($undo($id)['status'] === 'failed' && file_get_contents(ABSPATH . $core) === $official, 'Core undo overwrote a conflicting finding.');
    $wpdb->update($wpdb->prefix . 'shieldx_threats', ['resolved_by' => 1], ['threat_id' => $finding]);
    chmod(ABSPATH . $core, 0644);
    $assert($undo($id)['status'] === 'completed' && file_get_contents(ABSPATH . $core) === $before
        && (fileperms(ABSPATH . $core) & 0777) === 0644 && $repository->issueByThreatId($finding)['description'] === 'Later editable description',
        'Core undo did not preserve later unrelated edits.');
    $created = $queued($repair($missing));
    $assert($run($created, true)['phase'] === 'apply' && !is_file(ABSPATH . $missing)
        && $run($created)['status'] === 'completed' && file_get_contents(ABSPATH . $missing) === $official, 'Verified repair did not create the missing file.');
    $metadataFinding = $addFinding($missing);
    $recordOnly = $queued($repair($missing));
    $receipt = SetupScopeJournal::fromWordPress()->read($recordOnly)['components'][CoreFileRepairBackup::COMPONENT];
    $assert(!$receipt['before']['file_changed'] && !isset($receipt['before']['bytes']) && !isset($receipt['intent']['bytes']),
        'A scanner-only core repair captured executable file bytes.');
    $assert($run($recordOnly)['status'] === 'completed', 'Scanner-only core repair failed.');
    $metadata = $verifyScope($recordOnly, RestorePointManager::CORE_FILE_REPAIR, CoreFileRepairBackup::COMPONENT, 'scope_core_repair', $missing);
    $assert(!$metadata['file_changed'] && !$metadata['baseline'] && $metadata['findings'] === [$metadataFinding]
        && $undo($recordOnly)['status'] === 'completed' && file_get_contents(ABSPATH . $missing) === $official,
        'Scanner-only core restore touched content or unrelated metadata.');
    $assert($undo($created)['status'] === 'completed' && !is_file(ABSPATH . $missing), 'Core undo did not remove the newly created file.');

    $shadow = FileShadowCopyManager::fromWordPress();
    $trusted = "Trusted test copy.\n";
    $changed = "Changed live copy.\n";
    $known = hash('sha256', $trusted);
    foreach ([$shadowed, $other] as $file) {
        file_put_contents(ABSPATH . $file, $trusted);
        $assert($shadow->ensureTrusted($file, ABSPATH . $file, $known)['ok'], 'Could not prepare a trusted shadow copy.');
    }
    file_put_contents(ABSPATH . $shadowed, $changed);
    $shadow->markChanged($shadowed, ABSPATH . $shadowed, $known, hash('sha256', $changed));
    $index = $shadow->shadowDirectory() . '/index.json';
    $entry = static function (string $file) use ($index): array {
        return json_decode(file_get_contents($index), true)['items'][$file];
    };
    $changeIndex = static function (array $changes) use ($shadow, $shadowed): void {
        $shadow->withRestoreEntry($shadowed, static function (array $item, string $source, callable $store) use ($changes): array {
            $store(array_replace($item, $changes));
            return [];
        });
    };
    $shadowBefore = $entry($shadowed);
    $otherBefore = $entry($other);
    $id = $queued(ShadowRestoreBackup::apply($shadowed, 1));
    $assert($run($id, true)['phase'] === 'apply' && $entry($shadowed) === $shadowBefore
        && file_get_contents(ABSPATH . $shadowed) === $changed, 'The shadow restore applied before the backup was verified.');
    file_put_contents($shadowBefore['shadow_path'], "A different shadow copy.\n");
    $assert($run($id)['status'] === 'failed' && $entry($shadowed) === $shadowBefore
        && file_get_contents(ABSPATH . $shadowed) === $changed, 'A changed trusted source was published.');
    file_put_contents($shadowBefore['shadow_path'], $trusted);
    $action = 'shieldx_restore_shadow_copy';
    $_POST = $_REQUEST = ['file_path' => $shadowed, '_wpnonce' => wp_create_nonce($action)];
    $query = [];
    $stop = new RuntimeException('Fixture captured the WordPress admin redirect.');
    $redirect = static function (string $url) use (&$query, $stop): string {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        throw $stop;
    };
    add_filter('wp_redirect', $redirect);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $stop) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $redirect);
        $_POST = $_REQUEST = [];
    }
    $id = $query['shieldx_rate_save'] ?? '';
    $assert($id !== '' && empty($query['shieldx_shadow_restored']) && $run($id, true)['phase'] === 'apply',
        'The shadow admin action did not report a pending backup.');
    $changeIndex(['reviewer_note' => 'Later unrelated index annotation']);
    $work = $run($id);
    $assert($work['status'] === 'completed' && file_get_contents(ABSPATH . $shadowed) === $trusted && $entry($other) === $otherBefore,
        'The verified shadow restore failed. ' . ($work['last_error'] ?? ''));
    $scope = $verifyScope($id, RestorePointManager::SHADOW_RESTORE, ShadowRestoreBackup::COMPONENT, 'scope_shadow_restore', $shadowed);
    $assert($scope['file_changed'] && in_array('status', $scope['index_fields'], true) && !in_array('reviewer_note', $scope['index_fields'], true),
        'Backup did not list only the changed index fields.');
    $changeIndex(['status' => 'conflicting']);
    $assert($undo($id)['status'] === 'failed' && file_get_contents(ABSPATH . $shadowed) === $trusted, 'Shadow undo ignored an index conflict.');
    $changeIndex(['status' => 'trusted']);
    $assert($undo($id)['status'] === 'completed' && file_get_contents(ABSPATH . $shadowed) === $changed
        && $entry($shadowed) == $shadowBefore + ['reviewer_note' => 'Later unrelated index annotation'] && $entry($other) === $otherBefore,
        'Shadow undo did not preserve unrelated index fields.');
    file_put_contents(ABSPATH . $shadowed, $trusted);
    $recordsOnly = $queued(ShadowRestoreBackup::apply($shadowed, 1));
    $receipt = SetupScopeJournal::fromWordPress()->read($recordsOnly)['components'][ShadowRestoreBackup::COMPONENT];
    $assert(!$receipt['before']['file_changed'] && !isset($receipt['before']['bytes']) && !isset($receipt['intent']['bytes']),
        'An index-only shadow restore backed up the live file contents.');
    $assert($run($recordsOnly)['status'] === 'completed' && file_get_contents(ABSPATH . $shadowed) === $trusted,
        'An index-only shadow restore did not update the index.');
    $metadata = $verifyScope($recordsOnly, RestorePointManager::SHADOW_RESTORE, ShadowRestoreBackup::COMPONENT, 'scope_shadow_restore', $shadowed);
    $assert(!$metadata['file_changed'] && $undo($recordsOnly)['status'] === 'completed'
        && file_get_contents(ABSPATH . $shadowed) === $trusted && $entry($shadowed)['status'] === 'pending',
        'Index-only undo changed the live file.');
    unlink(ABSPATH . $shadowed);
    $newShadow = $queued(ShadowRestoreBackup::apply($shadowed, 1));
    $assert($run($newShadow, true)['phase'] === 'apply' && !is_file(ABSPATH . $shadowed)
        && $run($newShadow)['status'] === 'completed' && file_get_contents(ABSPATH . $shadowed) === $trusted,
        'Shadow restore did not create the missing file after backup verification.');
    $assert($undo($newShadow)['status'] === 'completed' && !is_file(ABSPATH . $shadowed), 'Shadow undo did not remove the newly created file.');
    $assert((glob($archives . '/db-*.zip') ?: []) === $dbExports, 'A file repair exported the database.');
    foreach ($drive->objects as $object) {
        $sample = substr($official, 0, 30);
        $assert(strpos($object['bytes'], $sample) === false && strpos($object['bytes'], base64_encode($sample)) === false,
            'A Drive backup exposed executable source bytes.');
    }
    echo 'Verified Drive backup ordering, conflicts and scoped restore for core and shadow repairs using ' . $mode . ".\n";
} finally {
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ([$core, $missing, $shadowed, $other] as $file) {
        if (is_file(ABSPATH . $file)) {
            unlink(ABSPATH . $file);
        }
        $wpdb->delete($wpdb->prefix . 'shieldx_files', ['file_path' => $file]);
    }
    foreach ($history as $id) {
        $wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $id]);
    }
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
