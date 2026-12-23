<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScannerTrustBackup;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Scanner\ScanRepository;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable scanner trust staging is required.');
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
$saved = [];
foreach ([BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'] as $name) {
    $saved[$name] = get_option($name, null);
}
$dir = 'wp-content/uploads/trust-remote-' . bin2hex(random_bytes(6));
mkdir(ABSPATH . $dir, 0700, true);
$path = $dir . '/selected.txt';
$fresh = $dir . '/new.txt';
$stale = $dir . '/stale.txt';
$old = "Before reviewed trust.\n";
$live = "Current reviewed trust.\n";
$oldHash = hash('sha256', $old);
$liveHash = hash('sha256', $live);
$threat = 'sx-' . bin2hex(random_bytes(12));
$manager = RestorePointManager::fromWordPress();
$repository = ScanRepository::fromWordPress();
$scanner = ScannerRemediation::fromWordPress();
$shadow = FileShadowCopyManager::fromWordPress();
$backupDir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$dbExports = glob($backupDir . '/db-*.zip') ?: [];
$shadowPath = static function (string $file) use ($shadow): string {
    return $shadow->withRestoreEntry($file, static function (?array $entry, string $target): array {
        return [$target];
    })[0];
};
$run = static function (string $id, bool $verifyOnly = false): array {
    wp_set_current_user(0);
    try {
        for ($step = 0; $step < 120; $step++) {
            $state = RemoteSettingsSave::status($id, 1);
            if (($state['status'] ?? '') !== 'running' || ($verifyOnly && $state['phase'] === 'apply')) {
                return $state;
            }
            RemoteSettingsSave::run($id);
        }
    } finally {
        wp_set_current_user(1);
    }
    throw new RuntimeException('The trust worker did not reach the expected step.');
};
$undo = static function (string $id): array {
    $restore = new SetupScopeRestore();
    $state = $restore->start($id, 'google', 1);
    for ($step = 0; $step < 100 && $state['status'] === 'running'; $step++) {
        $state = $restore->step();
    }
    return $state;
};
$queue = static function (array $response) use ($assert): string {
    $assert(!empty($response['ok']) && !empty($response['backup_job_id']) && empty($response['restore_id']), 'Trust did not queue a backup.', $response);
    return $response['backup_job_id'];
};
$trust = static function (string $file) use ($scanner, $queue, $liveHash): string {
    $action = 'shieldx_trust_scanner_file';
    return $queue($scanner->trustCurrentFile($file, 1, $action, wp_create_nonce($action), $liveHash));
};
$ack = static function (string $file) use ($scanner, $queue): string {
    $action = 'shieldx_confirm_shadow_copy';
    return $queue($scanner->acknowledgeMissingFile($file, 1, $action, wp_create_nonce($action)));
};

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

    file_put_contents(ABSPATH . $path, $old);
    $assert($shadow->ensureTrusted($path, ABSPATH . $path, $oldHash)['ok'], 'Could not seed previous trust.');
    $repository->recordFileBaseline(['path' => $path, 'hash' => $oldHash, 'size' => strlen($old),
        'modified_at' => gmdate('Y-m-d H:i:s', (int) filemtime(ABSPATH . $path))]);
    foreach ([$path, $fresh, $stale] as $file) {
        file_put_contents(ABSPATH . $file, $live);
    }
    $assert($shadow->markChanged($path, ABSPATH . $path, $oldHash, $liveHash)['ok'], 'Could not prepare pending trust.');
    $repository->upsertIssue(['threat_id' => $threat, 'affected_path' => $path, 'rule_id' => 'trust-fixture',
        'severity' => 'medium', 'description' => 'Staging trust finding', 'type' => 'scanner']);
    $copy = $shadowPath($path);
    $drive->checksumFailure = true;
    $failed = $run($trust($path));
    $assert($failed['status'] === 'failed' && file_get_contents($copy) === $old
        && $repository->issueByThreatId($threat)['status'] === 'active', 'A failed upload changed trust.', $failed);
    $drive->checksumFailure = false;
    $conflict = $trust($path);
    $ready = $run($conflict, true);
    $assert($ready['phase'] === 'apply' && file_get_contents($copy) === $old
        && $repository->issueByThreatId($threat)['status'] === 'active', 'Trust changed before its upload was verified.', $ready);
    file_put_contents(ABSPATH . $path, str_repeat('x', strlen($live)));
    $failed = $run($conflict);
    $assert($failed['status'] === 'failed' && file_get_contents($copy) === $old
        && $shadow->pendingItem($path)['status'] === 'pending', 'A changed live file was trusted.', $failed);
    file_put_contents(ABSPATH . $path, $live);
    $id = $trust($path);
    $done = $run($id);
    $detail = $manager->details($id);
    $scope = $detail['scope_scanner_trust'] ?? [];
    $assert($done['status'] === 'completed' && ($detail['scope_file_targets'] ?? []) === [ScannerTrustBackup::COMPONENT]
        && ($scope['path'] ?? '') === $path && $scope['shadow'] && $scope['baseline']
        && ($manager->completedSetupManifest($id) !== []) === ($mode === 'both')
        && count(BackupStorageManager::fromWordPress()->verifiedNativeUpdateObjects($id)) === 2
        && file_get_contents($copy) === $live && $repository->issueByThreatId($threat)['status'] === 'resolved',
        'The completed backup did not describe and protect the scanner trust changes.', $done);
    $wpdb->update($wpdb->prefix . 'shieldx_threats', ['description' => 'Later unrelated finding edit'], ['threat_id' => $threat]);
    $restored = $undo($id);
    $assert($restored['status'] === 'completed' && file_get_contents($copy) === $old && file_get_contents(ABSPATH . $path) === $live
        && $repository->issueByThreatId($threat)['status'] === 'active'
        && $repository->issueByThreatId($threat)['description'] === 'Later unrelated finding edit',
        'Drive undo did not preserve unrelated changes.', $restored);

    unlink(ABSPATH . $path);
    $conflict = $ack($path);
    $ready = $run($conflict, true);
    $assert($ready['phase'] === 'apply', 'Acknowledgement was not ready to apply.', $ready);
    file_put_contents(ABSPATH . $path, $live);
    $failed = $run($conflict);
    $assert($failed['status'] === 'failed' && $shadow->pendingItem($path)['status'] === 'pending',
        'Acknowledgement ignored a reappeared file.', $failed);
    unlink(ABSPATH . $path);
    $action = 'shieldx_confirm_shadow_session';
    $batch = $queue($scanner->trustCurrentFiles([$path, $fresh, $stale], 1, $action, wp_create_nonce($action), true,
        [$fresh => $liveHash, $stale => $liveHash]));
    $assert(!is_file($shadowPath($fresh)) && $shadow->pendingItem($path)['status'] === 'pending', 'Batch wrote files before its backups.');
    file_put_contents(ABSPATH . $stale, 'Later unreviewed change.');
    $done = $run($batch);
    $assert($done['status'] === 'completed' && $done['done_count'] === 2 && $done['failed_count'] === 1
        && file_get_contents($shadowPath($fresh)) === $live && !is_file($shadowPath($stale)),
        'Batch did not separate approved changes from the stale selection.', $done);
    $child = static function (int $item) use ($batch): string {
        return substr($batch, 0, -32) . substr(hash('sha256', $batch . '/' . $item), 0, 32);
    };
    $missingId = $child(0);
    $freshId = $child(1);
    $scope = $manager->details($missingId)['scope_scanner_trust'];
    $assert($scope['missing_acknowledgement'] && !$scope['shadow'] && !$scope['baseline'] && $scope['findings'] === []
        && file_get_contents($copy) === $old, 'Missing acknowledgement backed up other data.');
    $restored = $undo($missingId);
    $assert($restored['status'] === 'completed' && $shadow->pendingItem($path)['status'] === 'pending'
        && !is_file(ABSPATH . $path), 'Drive undo did not reinstate pending review.', $restored);
    $restored = $undo($freshId);
    $assert($restored['status'] === 'completed' && !is_file($shadowPath($fresh)) && file_get_contents(ABSPATH . $fresh) === $live,
        'Drive undo did not remove only the newly created trust data.', $restored);
    $assert((glob($backupDir . '/db-*.zip') ?: []) === $dbExports, 'Scanner trust exported a database archive.');
    echo 'Verified Drive scanner trust, missing acknowledgement, batch processing and exact undo using ' . $mode . ".\n";
} finally {
    foreach ([$path, $fresh, $stale] as $file) {
        if (is_file(ABSPATH . $file)) {
            unlink(ABSPATH . $file);
        }
        $wpdb->delete($wpdb->prefix . 'shieldx_files', ['file_path' => $file]);
    }
    $wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $threat]);
    rmdir(ABSPATH . $dir);
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
