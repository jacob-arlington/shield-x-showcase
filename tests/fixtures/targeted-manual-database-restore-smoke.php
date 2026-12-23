<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\DatabaseRestoreMaintenance;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Support\CryptoBox;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== '/var/www/shield-x-hardening-files-fixture') {
    throw new RuntimeException('Disposable WordPress fixture required.');
}

$assert = static function (bool $passed, string $message): void {
    if (!$passed) {
        throw new RuntimeException($message);
    }
};
wp_set_current_user(1);
$suffix = bin2hex(random_bytes(6));
$target = (string) $wpdb->prefix . 'sx_restore_target_' . $suffix;
$untouched = (string) $wpdb->prefix . 'sx_restore_other_' . $suffix;
$settings = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME];
$original = [];
foreach ($settings as $name) {
    $original[$name] = get_option($name, null);
}
$manager = DatabaseBackupManager::fromWordPress();
$archiveDirectory = $manager->backupDirectory();
$originalPoints = glob(RestorePointManager::fromWordPress()->restoreDirectory() . '/restore-*/manifest.json') ?: [];
$created = [];
$sourcePath = '';
try {
    foreach ([$target, $untouched] as $name) {
        $assert($wpdb->query("CREATE TABLE `{$name}` (id BIGINT UNSIGNED NOT NULL, body VARCHAR(100) NOT NULL, PRIMARY KEY (id)) ENGINE=InnoDB") !== false, 'Could not create a fixture table.');
        $assert($wpdb->insert($name, ['id' => 1, 'body' => 'Archive contents']) === 1, 'Could not seed a fixture row.');
    }
    update_option($settings[0], ['enabled' => true, 'include_database' => true], false);
    update_option($settings[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $source = $manager->create([$target], 0, false);
    $assert(!empty($source['ok']) && ($source['status'] ?? '') === 'completed', 'Source archive creation failed.');
    $sourceId = (string) $source['backup_id'];
    $created[] = $sourceId;
    $sourcePath = (string) $source['path'];
    $assert($wpdb->update($target, ['body' => 'Original live value'], ['id' => 1]) === 1, 'Could not seed the pre-change value.');
    $started = $manager->startRestoreFromBackupPage($sourceId, 1);
    $id = (string) ($started['backup_id'] ?? '');
    $created[] = $id;
    $assert(($started['status'] ?? '') === 'running' && !empty($started['prepare_restore_apply'])
        && $manager->finishRestoreFromBackupPage($id, 1) === null
        && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Original live value', 'The table changed before the backup worker ran.');
    $worker = DatabaseBackupManager::fromWordPress();
    $captureLock = fopen($manager->backupJobDirectory() . '/' . $id . '.capture.lock', 'c+b');
    $assert(is_resource($captureLock) && flock($captureLock, LOCK_EX | LOCK_NB), 'Could not reserve the concurrent worker fixture.');
    try {
        $busy = $worker->runProgressiveBackupBatch($id);
        $assert(($busy['status'] ?? '') === 'running' && $manager->backupById($id, false) === null, 'A second worker advanced a locked capture.');
    } finally {
        fclose($captureLock);
    }
    $progress = $worker->runProgressiveBackupBatch($id);
    $assert(($progress['status'] ?? '') === 'completed'
        && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Original live value', 'Backup completion applied the restore unexpectedly.');
    $wrongOwner = $worker->finishRestoreFromBackupPage($id, 2);
    $assert(empty($wrongOwner['ok']) && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Original live value', 'Another user applied the prepared restore.');
    $restored = $worker->finishRestoreFromBackupPage($id, 1);
    $assert(!empty($restored['ok']) && ($restored['pre_change_backup_id'] ?? '') === $id, (string) ($restored['message'] ?? 'Protected restore failed.'));
    $protected = $manager->backupById($id, false);
    $assert(is_array($protected) && array_column($protected['tables'], 'name') === [$target], 'Protected archive includes an unrelated table.');
    $assert(array_keys($protected['restore_intent']['tables']) === [$target], 'Protected archive is missing its intended-value digest.');
    $zip = new ZipArchive();
    $assert($zip->open($protected['_path']) === true && $zip->numFiles === 2, 'Expected one encrypted manifest and one encrypted page.');
    for ($index = 0; $index < $zip->numFiles; $index++) {
        $assert(CryptoBox::isV3((string) $zip->getFromIndex($index)), 'A protected archive entry was readable without the site key.');
    }
    $zip->close();
    $assert($wpdb->get_var("SELECT body FROM `{$target}`") === 'Archive contents', 'The source rows were not restored.');
    $assert((glob(RestorePointManager::fromWordPress()->restoreDirectory() . '/restore-*/manifest.json') ?: []) === $originalPoints, 'The database restore created a site or filesystem backup.');

    $wpdb->update($untouched, ['body' => 'Later edit in unrelated table'], ['id' => 1]);
    $wpdb->update($target, ['body' => 'Conflicting later edit'], ['id' => 1]);
    $assert(!empty($worker->finishRestoreFromBackupPage($id, 1)['ok'])
        && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Conflicting later edit', 'A completed preparation replay repeated the restore.');
    $conflict = $manager->startRestoreFromBackupPage($id, 1);
    $created[] = (string) $conflict['backup_id'];
    DatabaseRestoreMaintenance::end((string) $conflict['backup_id']);
    $assert(($conflict['status'] ?? '') === 'running' && !empty($conflict['prepare_restore_apply']) && $conflict['backup_id'] !== $id
        && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Conflicting later edit', 'Undo replaced a later edit before saving it.');
    $wpdb->update($target, ['body' => 'Archive contents'], ['id' => 1]);
    $assert(rename($sourcePath, $sourcePath . '.unused-fixture'), 'Could not remove dependence on the source archive for the test.');
    $undo = $manager->startRestoreFromBackupPage($id, 1);
    $assert(!empty($undo['ok']) && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Original live value'
        && $wpdb->get_var("SELECT body FROM `{$untouched}`") === 'Later edit in unrelated table', (string) ($undo['message'] ?? 'Undo failed.'));
    $assert(rename($sourcePath . '.unused-fixture', $sourcePath), 'Could not restore the source archive name.');

    $second = $manager->startRestoreFromBackupPage($sourceId, 1);
    $secondId = (string) ($second['backup_id'] ?? '');
    $created[] = $secondId;
    $assert(($second['status'] ?? '') === 'running' && ($worker->runProgressiveBackupBatch($secondId)['status'] ?? '') === 'completed', 'Second backup did not finish.');
    // The site was open again, so the edit may belong to a visitor.
    DatabaseRestoreMaintenance::end($secondId);
    $wpdb->update($target, ['body' => 'Edit during preparation'], ['id' => 1]);
    $rejected = $worker->finishRestoreFromBackupPage($secondId, 1);
    $assert(empty($rejected['ok']) && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Edit during preparation', 'A restore overwrote a change made after its backup.');

    $count = count(glob($archiveDirectory . '/db-*.zip') ?: []);
    update_option($settings[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $blockedRemote = $manager->startRestoreFromBackupPage($sourceId, 1);
    $assert(empty($blockedRemote['ok']) && strpos((string) $blockedRemote['message'], 'required Google Drive backup') !== false
        && $wpdb->get_var("SELECT body FROM `{$target}`") === 'Edit during preparation', 'The restore wrote data without its required remote protection.');
    update_option($settings[1], ['mode' => 'local'], false);
    update_option($settings[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $optOut = $manager->startRestoreFromBackupPage($sourceId, 1);
    $assert(!empty($optOut['ok']) && !empty($optOut['automatic_backup_disabled'])
        && count(glob($archiveDirectory . '/db-*.zip') ?: []) === $count, 'The restore did not honor automatic backup opt-out.');
    echo "PASS protected database restore prepared in separate steps, captured only selected rows, encrypted its archive, refused conflicts, undid the restore independently, and honored opt-out.\n";
} finally {
    if ($sourcePath !== '' && is_file($sourcePath . '.unused-fixture')) {
        rename($sourcePath . '.unused-fixture', $sourcePath);
    }
    foreach ([$target, $untouched] as $name) {
        $wpdb->query("DROP TABLE IF EXISTS `{$name}`");
    }
    foreach ($created as $id) {
        DatabaseRestoreMaintenance::end($id);
        if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) === 1) {
            $metadata = $archiveDirectory . '/' . $id . '.meta.json';
            $archive = $archiveDirectory . '/' . $id . '.zip';
            if (is_file($archive)) {
                unlink($archive);
            }
            if (is_file($metadata)) {
                unlink($metadata);
            }
        }
    }
    foreach ($original as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
