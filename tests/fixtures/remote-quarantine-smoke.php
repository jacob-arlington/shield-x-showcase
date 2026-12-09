<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Admin\AdminPage;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\QuarantineBackup;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\ScannerRemediation;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable quarantine staging is required.');
}
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only simulated Drive is allowed.');
});
wp_set_current_user(1);
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$storage = getenv('SHIELDX_QUARANTINE_STORAGE') ?: 'google';
$saved = [];
foreach ([BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'] as $name) {
    $saved[$name] = get_option($name, null);
}
$repository = ScanRepository::fromWordPress();
$scan = ScannerRemediation::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$archives = DatabaseBackupManager::fromWordPress()->backupDirectory();
$databaseExports = glob($archives . '/db-*.zip') ?: [];
$subdir = 'wp-content/fixtures-quarantine-' . bin2hex(random_bytes(5));
$dir = ABSPATH . $subdir;
mkdir($dir, 0700);
$created = [];

try {
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $storage], false);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not prepare simulated Drive.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    $drive = new ShieldXNativeUpdateFakeDrive();
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    $seed = static function (string $name, string $bytes) use ($subdir, &$created, $repository): array {
        $id = 'sx-' . bin2hex(random_bytes(12));
        $path = $subdir . '/' . $name . '.txt';
        file_put_contents(ABSPATH . $path, $bytes);
        chmod(ABSPATH . $path, 0640);
        $repository->upsertIssue(['threat_id' => $id, 'affected_path' => $path, 'rule_id' => 'fixture', 'description' => $name,
            'type' => 'scanner', 'severity' => 'low']);
        $created[$id] = $path;
        return ['finding' => $id, 'path' => $path, 'absolute' => ABSPATH . $path, 'bytes' => $bytes];
    };
    $run = static function (string $id, bool $stopAtApply = false, ?callable $observe = null): array {
        wp_set_current_user(0);
        try {
            for ($step = 0; $step < 160; $step++) {
                $state = RemoteSettingsSave::status($id, 1);
                if ($observe !== null) {
                    $observe($state);
                }
                if (($state['status'] ?? '') !== 'running' || ($stopAtApply && $state['phase'] === 'apply')) {
                    return $state;
                }
                RemoteSettingsSave::run($id);
            }
        } finally {
            wp_set_current_user(1);
        }
        throw new RuntimeException('The quarantine worker did not reach its expected step.');
    };
    $submit = static function (array $row) use ($scan, $assert): string {
        $action = 'shieldx_quarantine_scan_issue';
        $result = $scan->quarantine($row['finding'], 1, $action, wp_create_nonce($action), hash('sha256', $row['bytes']));
        $assert(!empty($result['ok']) && !empty($result['backup_job_id']) && empty($result['restore_id']), 'Could not queue quarantine. ' . ($result['message'] ?? ''));
        return $result['backup_job_id'];
    };
    $points = static function () use ($manager): array {
        return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
    };
    $active = static function (array $row) use ($repository): bool {
        return is_file($row['absolute']) && $repository->issueByThreatId($row['finding'])['status'] === 'active';
    };
    $file = $seed('selected', str_repeat("Quarantine fixture content.\n", 15000));
    $other = $seed('unselected', "Other fixture content.\n");
    $drive->checksumFailure = true;
    $id = $submit($file);
    $assert($active($file) && $run($id)['status'] === 'failed' && $active($file)
        && file_get_contents($file['absolute']) === $file['bytes'], 'A failed upload let quarantine change its file or finding.');
    $drive->checksumFailure = false;
    $id = $submit($file);
    $assert($run($id, true)['phase'] === 'apply' && $active($file), 'Quarantine wrote before verifying the ready backup.');
    $component = SetupScopeJournal::fromWordPress()->read($id)['components'][QuarantineBackup::COMPONENT];
    $assert(base64_decode($component['before']['bytes'], true) === $file['bytes']
        && array_keys($component['before']['row']) === ['status', 'resolved_at', 'resolved_by']
        && $component['intent']['file'] === null, 'The backup captured unrelated finding state or file data.');
    file_put_contents($file['absolute'], 'A later file edit');
    $assert($run($id)['status'] === 'failed' && $active($file) && file_get_contents($file['absolute']) === 'A later file edit',
        'A stale quarantine removed a later file edit.');
    file_put_contents($file['absolute'], $file['bytes']);
    $drive->interruptAfterFinalChunk = true;
    $id = $submit($file);
    $assert($run($id, true)['phase'] === 'apply' && $drive->interrupted && $active($file), 'An interrupted upload could not resume safely.');
    $wpdb->update($wpdb->prefix . 'shieldx_threats', ['description' => 'Later unrelated finding description'], ['threat_id' => $file['finding']]);
    $state = $run($id);
    $assert($state['status'] === 'completed' && !is_file($file['absolute']) && $active($other)
        && $repository->issueByThreatId($file['finding'])['status'] === 'quarantined',
        'The verified quarantine failed or affected another file. ' . ($state['last_error'] ?? ''));
    $details = $manager->details($id);
    $assert($details['scope_quarantine']['path'] === $file['path'] && $details['scope_quarantine']['finding'] === $file['finding']
        && $details['scope_file_targets'] === [QuarantineBackup::COMPONENT]
        && ($manager->completedSetupManifest($id) !== []) === ($storage === 'both')
        && count(BackupStorageManager::fromWordPress()->verifiedNativeUpdateObjects($id)) === 2,
        'Backup did not display the exact quarantine scope or storage.');
    if ($storage === 'both') {
        $assert(empty($manager->deleteById($id)['ok']), 'Explicit deletion could remove an active quarantine point.');
    }
    $undo = 'shieldx_restore_quarantined_issue';
    $result = $scan->restore($file['finding'], 1, $undo, wp_create_nonce($undo));
    if ($storage === 'google') {
        $assert(($result['restore_job_id'] ?? '') === $id && !is_file($file['absolute']), 'Scanner restore did not start the verified Drive restore.');
        $restore = new SetupScopeRestore();
        $state = $restore->status();
        for ($step = 0; $step < 80 && $state['status'] === 'running'; $step++) {
            $state = $restore->step();
        }
        $assert($state['status'] === 'completed', 'Drive restore failed. ' . ($state['message'] ?? ''));
    }
    $finding = $repository->issueByThreatId($file['finding']);
    $assert(!empty($result['ok']) && file_get_contents($file['absolute']) === $file['bytes'] && (fileperms($file['absolute']) & 0777) === 0640
        && $finding['status'] === 'active' && $finding['description'] === 'Later unrelated finding description',
        'Quarantine restore did not preserve the file metadata and unrelated finding fields.');
    foreach ($drive->objects as $object) {
        $sample = substr($file['bytes'], 0, 30);
        $assert(strpos($object['bytes'], $sample) === false && strpos($object['bytes'], base64_encode($sample)) === false,
            'A Drive object exposed the quarantine file contents.');
    }

    $first = $seed('batch-first', "First batch file.\n");
    $second = $seed('batch-second', "Second batch file.\n");
    $third = $seed('batch-third', "Third batch file.\n");
    $batch = [$first, $second, $third];
    $action = 'shieldx_bulk_scan_action';
    $initial = $points();
    $query = [];
    $redirected = new RuntimeException('Fixture captured the bulk quarantine redirect.');
    $redirect = static function (string $location) use (&$query, $redirected): string {
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        throw $redirected;
    };
    $_POST = $_REQUEST = ['_wpnonce' => wp_create_nonce($action), 'bulk_scan_action' => 'quarantine', 'bulk_threat_ids' => array_column($batch, 'finding')];
    add_filter('wp_redirect', $redirect);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $redirected) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $redirect);
        $_POST = $_REQUEST = [];
    }
    $batchId = $query['shieldx_rate_save'] ?? '';
    $assert($batchId !== '' && $points() === $initial && $active($first) && $active($second) && $active($third),
        'The bulk POST created backups or changed files before starting its bounded job.');
    $replacement = 'Later bulk conflict';
    $assert(strlen($replacement) === strlen($second['bytes']), 'The bulk conflict case should overwrite content at the same size.');
    file_put_contents($second['absolute'], $replacement);
    $assert($active($third), 'The last batch file was not active.');
    $firstStage = substr($batchId, 0, -32) . substr(hash('sha256', $batchId . '/0'), 0, 32);
    $thirdStage = substr($batchId, 0, -32) . substr(hash('sha256', $batchId . '/2'), 0, 32);
    // Simulate interruption after one restore receipt was prepared and before its upload was scheduled.
    $initialFile = ScopedLocalFile::read($first['absolute']);
    $originalRow = $wpdb->get_row($wpdb->prepare(
        "SELECT status, resolved_at, resolved_by FROM {$wpdb->prefix}shieldx_threats WHERE threat_id = %s", $first['finding']
    ), ARRAY_A);
    $identity = ['path' => $first['path'], 'finding' => $first['finding']];
    $receipt = $identity + ['parent' => ScopedLocalFile::parentIdentity($first['absolute']), 'file' => $initialFile['state'],
        'identity' => $initialFile['identity'], 'bytes' => base64_encode($initialFile['bytes']), 'row' => $originalRow];
    $intent = $identity + ['file' => null, 'row' => ['status' => 'quarantined', 'resolved_at' => current_time('mysql', true), 'resolved_by' => 1]];
    $prepared = ScopedChangeBackup::prepareSingleTarget(RestorePointManager::SCANNER_QUARANTINE, QuarantineBackup::COMPONENT, $receipt, $intent, 1, $firstStage);
    fclose($prepared['lock']);
    $assert(RemoteSettingsSave::status($firstStage, 1) === [], 'The interrupted point already had an upload job.');
    $batchState = $run($batchId, false, static function (array $state) use ($assert, $active, $third, $manager, $thirdStage): void {
        if ((int) ($state['item'] ?? 0) < 2) {
            $assert($active($third) && !is_dir($manager->restoreDirectory() . '/' . $thirdStage), 'The batch prepared a second file in the same step.');
        }
    });
    $assert($batchState['status'] === 'completed' && $batchState['done_count'] === 2 && $batchState['failed_count'] === 1
        && !is_file($first['absolute']) && !is_file($third['absolute']) && $active($second)
        && file_get_contents($second['absolute']) === $replacement && $active($other),
        'Bulk quarantine did not isolate its successful and stale files. ' . ($batchState['last_error'] ?? ''));
    foreach ([$firstStage => $first, $thirdStage => $third] as $child => $target) {
        $assert($manager->details($child)['scope_quarantine']['finding'] === $target['finding'], 'A bulk backup included a different finding.');
    }
    ob_start();
    AdminPage::renderRemoteChangeJob('shield-x-scan', $batchId);
    $html = ob_get_clean();
    $assert(strpos($html, 'Files quarantined 2. Files skipped or failed 1.') !== false
        && strpos($html, 'View restore points in Backup') !== false, 'The bulk notice did not report the actual result.');
    $assert((glob($archives . '/db-*.zip') ?: []) === $databaseExports
        && (glob(SHIELDX_STORAGE_DIR . '/quarantine/*/*.quarantine') ?: []) === [], 'Protected quarantine exported the database or made plaintext file copies.');
    echo 'Verified single and bounded bulk quarantine, encrypted scope, conflict rejection, and selective restore using ' . $storage . ".\n";
} finally {
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ($created as $id => $path) {
        if (is_file(ABSPATH . $path)) {
            unlink(ABSPATH . $path);
        }
        $wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $id]);
    }
    rmdir($dir);
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
