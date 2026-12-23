<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\DatabaseRestoreMaintenance;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Support\CryptoBox;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable database restore staging is required.');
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
$prior = [];
foreach ([BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME] as $key) {
    $prior[$key] = get_option($key, null);
}
$suffix = bin2hex(random_bytes(6));
$table = $wpdb->prefix . 'sx_db_drive_' . $suffix;
$other = $wpdb->prefix . 'sx_db_other_' . $suffix;
$db = DatabaseBackupManager::fromWordPress();
$ids = [];
$prepare = static function (string $source) use (&$ids, $db, $assert): string {
    $start = $db->startRestoreFromBackupPage($source, 1);
    $assert(($start['status'] ?? '') === 'running' && !empty($start['prepare_restore_apply']), 'Could not start the protected restore.', $start);
    $id = $start['backup_id'];
    $ids[] = $id;
    for ($index = 0; $index < 90; $index++) {
        $progress = $db->runProgressiveBackupBatch($id);
        if (($progress['status'] ?? '') !== 'running') {
            $assert($progress['status'] === 'completed', 'The selected backup did not complete.', $progress);
            return $id;
        }
    }
    throw new RuntimeException('The database backup did not complete in bounded steps.');
};
$run = static function (string $id, bool $beforeApply = false) use ($db): array {
    for ($index = 0; $index < 160; $index++) {
        $step = $db->finishRestoreFromBackupPage($id, 1);
        if (($step['status'] ?? '') !== 'running' || ($beforeApply && $step['backup_phase'] === 'apply_ready')) {
            return $step;
        }
    }
    throw new RuntimeException('The protected restore did not reach its expected step.');
};
$body = static function (string $name) use ($wpdb): string {
    return (string) $wpdb->get_var("SELECT body FROM `{$name}` WHERE id = 1");
};

try {
    foreach ([$table, $other] as $name) {
        $assert($wpdb->query("CREATE TABLE `{$name}` (id BIGINT UNSIGNED NOT NULL, body VARBINARY(6000) NOT NULL, PRIMARY KEY (id)) ENGINE=InnoDB") !== false,
            'Could not create staged database tables.');
        $wpdb->insert($name, ['id' => 1, 'body' => 'Archive contents']);
    }
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not configure simulated Drive.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    $drive = new ShieldXNativeUpdateFakeDrive();
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    $source = $db->create([$table], 0, false);
    $assert(!empty($source['ok']), 'Could not create the source archive.', $source);
    $sourceId = $source['backup_id'];
    $ids[] = $sourceId;
    $wpdb->update($table, ['body' => 'Live pre-restore contents'], ['id' => 1]);

    $mismatch = $prepare($sourceId);
    $drive->checksumFailure = true;
    $drive->checksumFailureName = $mismatch . '.zip';
    $failed = $run($mismatch);
    $assert(empty($failed['ok']) && $body($table) === 'Live pre-restore contents', 'A failed checksum allowed table overwrite.', $failed);
    $drive->checksumFailure = false;
    DatabaseRestoreMaintenance::end($mismatch);
    $stale = $prepare($sourceId);
    $ready = $run($stale, true);
    $assert($ready['backup_phase'] === 'apply_ready' && $body($table) === 'Live pre-restore contents', 'Drive verification changed the table.', $ready);
    // The site was open again before this step, so the edit may belong to a visitor.
    DatabaseRestoreMaintenance::end($stale);
    $wpdb->update($table, ['body' => 'Concurrent table edit'], ['id' => 1]);
    $failed = $run($stale);
    $assert(empty($failed['ok']) && $body($table) === 'Concurrent table edit', 'The restore overwrote an edit made after its backup.', $failed);
    $assert(strpos((string) $failed['message'], $table) !== false, 'The refusal did not name the changed table.', $failed);

    // While the site is closed, only the restore steps can write. Such rows are saved again before they are replaced.
    $closed = $prepare($sourceId);
    $run($closed, true);
    $assert(DatabaseRestoreMaintenance::active($closed), 'The restore did not close the site.');
    $wpdb->update($table, ['body' => 'Late plugin write'], ['id' => 1]);
    $before = array_column($db->recent(100), 'backup_id');
    $done = $run($closed);
    $assert(!empty($done['ok']) && !empty($done['late_backup']) && $body($table) === 'Archive contents', 'The closed-site restore did not apply.', $done);
    $late = array_values(array_diff(array_column($db->recent(100), 'backup_id'), $before));
    $assert(count($late) === 1, 'The late rows have no separate safety copy.');
    $ids[] = $late[0];
    $undo = $db->startRestoreFromBackupPage($late[0], 1);
    $assert(!empty($undo['ok']) && $body($table) === 'Late plugin write', 'The late safety copy did not keep the exact rows.', $undo);
    DatabaseRestoreMaintenance::end($closed);
    $wpdb->update($table, ['body' => 'Live pre-restore contents'], ['id' => 1]);

    $rows = $mode === 'google' ? 1160 : 0;
    for ($row = 2; $row <= $rows + 1; $row++) {
        $wpdb->insert($table, ['id' => $row, 'body' => bin2hex(random_bytes(2500))]);
    }
    $id = $prepare($sourceId);
    $saved = $db->backupById($id, false);
    $zip = new ZipArchive();
    $assert(array_column($saved['tables'], 'name') === [$table] && $saved['rows_exported'] === $rows + 1
        && $zip->open($saved['_path']) === true, 'The archive did not cover exactly the overwritten table.');
    for ($part = 0; $part < $zip->numFiles; $part++) {
        $assert(CryptoBox::isV3((string) $zip->getFromIndex($part)), 'A backup entry was stored unencrypted.');
    }
    $zip->close();
    $drive->interruptAfterFinalChunk = true;
    $ready = $run($id, true);
    $assert($ready['backup_phase'] === 'apply_ready' && $drive->interrupted && $body($table) === 'Live pre-restore contents',
        'The resumable worker did not recover the acknowledged bytes before allowing restore.', $ready);
    $chunks = array_values(array_filter($drive->chunks, static function (array $chunk) use ($id): bool {
        return $chunk[0] === $id . '.zip';
    }));
    $assert(count($chunks) === ($mode === 'google' ? 2 : 1), 'The upload did not use bounded chunks.');
    $done = $run($id);
    clearstatcache();
    $assert(!empty($done['ok']) && $body($table) === 'Archive contents' && is_file($saved['_path']) === ($mode === 'both')
        && (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}`") === 1, 'The verified restore did not apply correctly.', $done);
    $wpdb->update($other, ['body' => 'Later unrelated table edit'], ['id' => 1]);
    $undo = $db->startRestoreFromBackupPage($id, 1);
    $assert(!empty($undo['ok']) && $body($table) === 'Live pre-restore contents' && $body($other) === 'Later unrelated table edit'
        && (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}`") === $rows + 1 && is_file($saved['_path']) === ($mode === 'both'),
        'Drive undo did not recover only the selected table or left an extra archive.', $undo);

    // A later edit makes undo save the table again first. Only a copy that this undo downloaded may be removed afterwards.
    $wpdb->update($table, ['body' => 'Edit after the undo'], ['id' => 1]);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'google'], false);
    foreach ([true, false] as $refused) {
        $again = $prepare($id);
        $assert(is_file($saved['_path']), 'The undo source is not available.');
        if ($refused) {
            DatabaseRestoreMaintenance::end($again);
            $wpdb->update($table, ['body' => 'Visitor edit'], ['id' => 1]);
        }
        $result = $run($again);
        clearstatcache();
        $assert(empty($result['ok']) === $refused && $body($table) === ($refused ? 'Visitor edit' : 'Live pre-restore contents'),
            'The undo after a later edit gave the wrong result.', $result);
        $assert(is_file($saved['_path']) === ($mode === 'both'), 'The undo removed a kept archive or left its download.', $result);
    }
    echo 'Verified bounded database restore backup, Drive ordering, failure, interruption and undo using ' . $mode . ".\n";
} finally {
    foreach ($ids as $id) {
        DatabaseRestoreMaintenance::end($id);
    }
    foreach ([$table, $other] as $name) {
        $wpdb->query("DROP TABLE IF EXISTS `{$name}`");
    }
    foreach ($ids as $id) {
        foreach (['.zip', '.meta.json'] as $extension) {
            $file = $db->backupDirectory() . '/' . $id . $extension;
            if (is_file($file)) {
                unlink($file);
            }
        }
    }
    foreach ($prior as $key => $value) {
        if ($value === null) {
            delete_option($key);
        } else {
            update_option($key, $value);
        }
    }
    RequestCache::clear();
}
