<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-core-repair-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\CoreFileRepairBackup;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\CoreFileVerifier;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Storage\FileStorage;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable core repair fixture required.');
}

$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
wp_set_current_user(1);
$token = bin2hex(random_bytes(10));
$path = 'wp-includes/shieldx-core-fixtures/core-' . $token . '.php';
$missing = 'wp-includes/shieldx-core-fixtures/missing-' . $token . '.php';
$other = 'wp-includes/shieldx-core-fixtures/independent-' . $token . '.php';
$threat = 'sx-' . $token;
$otherThreat = 'sx-' . bin2hex(random_bytes(10));
$before = "<?php\n// Disposable local core copy.\n";
$official = "<?php\n// Disposable official core copy.\n";
$release = SHIELDX_STORAGE_DIR . '/release';
$dbFiles = $wpdb->prefix . 'shieldx_files';
$dbThreats = $wpdb->prefix . 'shieldx_threats';
$database = DatabaseBackupManager::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$repository = ScanRepository::fromWordPress();
$action = 'shieldx_restore_core_file';
$nonce = wp_create_nonce($action);
$policies = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION];
$oldOptions = [];
foreach ($policies as $name) {
    $oldOptions[$name] = get_option($name, null);
}
$listPoints = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$archiveFiles = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$restore = static function (string $id): array {
    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($id, 'local', 1);
    for ($step = 0; $step < 8 && ($progress['status'] ?? '') === 'running'; $step++) {
        $progress = $workflow->step();
    }
    return $progress;
};
try {
    $assert(file_put_contents(ABSPATH . $path, $before) === strlen($before) && chmod(ABSPATH . $path, 0640)
        && file_put_contents(ABSPATH . $other, $before) === strlen($before), 'Could not seed the disposable files.');
    foreach ([$path, $missing] as $file) {
        $assert(file_put_contents($release . '/' . $file, $official) === strlen($official), 'Could not seed the approved source.');
    }
    $assert(copy(ABSPATH . 'wp-includes/version.php', $release . '/wp-includes/version.php'), 'Could not seed the local core version fixture.');
    foreach ([$threat => $path, $otherThreat => $other] as $id => $file) {
        $assert($wpdb->insert($dbThreats, [
            'threat_id' => $id, 'source' => 'scanner', 'rule_id' => 'fixture', 'type' => 'fixture', 'severity' => 'low',
            'status' => 'active', 'description' => 'Core fixture', 'affected_path' => $file,
            'first_detected' => current_time('mysql', true), 'last_detected' => current_time('mysql', true),
        ]) === 1, 'Could not seed the scanner finding.');
    }
    $repository->recordFileBaseline([
        'path' => $path, 'hash' => hash('sha256', $before), 'size' => strlen($before),
        'modified_at' => gmdate('Y-m-d H:i:s', (int) filemtime(ABSPATH . $path)), 'is_core' => true,
    ]);
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    update_option($policies[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $verifier = new CoreFileVerifier(FileStorage::fromWordPress(), ABSPATH, 'fixture-' . $token, '', $release);
    $blocked = false;
    $reason = '';
    try {
        $verifier->replaceFile($path, $action, $nonce, 1);
    } catch (RuntimeException $error) {
        $reason = $error->getMessage();
        $blocked = strpos($error->getMessage(), 'required Google Drive backup') !== false;
    }
    $assert($blocked && file_get_contents(ABSPATH . $path) === $before
        && $repository->issueByThreatId($threat)['status'] === 'active', 'Required remote protection did not block the repair. ' . $reason);
    update_option($policies[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $repair = $verifier->replaceFile($path, $action, $nonce, 1);
    $assert(!empty($repair['restore_id']) && file_get_contents(ABSPATH . $path) === $official
        && $repository->issueByThreatId($threat)['status'] === 'resolved'
        && $repository->issueByThreatId($otherThreat)['status'] === 'active',
        'The repair did not write exactly the selected core file and finding.');
    $id = (string) $repair['restore_id'];
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][CoreFileRepairBackup::COMPONENT];
    $manifest = $manager->verifiedSetupRestorePoint($id, 'local');
    $assert($manifest['scope_core_repair'] === ['path' => $path, 'file_changed' => true, 'baseline' => true, 'findings' => [$threat]]
        && $manifest['include_database'] === false && array_keys($receipt['before']['rows']['findings']) === [$threat],
        'The restore point scope is broader than the core repair.');
    $points = $listPoints();
    $noop = $verifier->replaceFile($path, $action, $nonce, 1);
    $assert(empty($noop['changed']) && $listPoints() === $points, 'An already repaired core file created another backup.');

    $repository->markIssueStatus($threat, 'active');
    $metadataOnly = $verifier->replaceFile($path, $action, $nonce, 1);
    $metadataId = (string) ($metadataOnly['restore_id'] ?? '');
    $metadataScope = $manager->verifiedSetupRestorePoint($metadataId, 'local')['scope_core_repair'];
    $assert(empty($metadataOnly['file_changed']) && $metadataScope === ['path' => $path, 'file_changed' => false, 'baseline' => false, 'findings' => [$threat]],
        'A metadata-only core operation captured file content or an unrelated baseline.');
    $undoMetadata = $restore($metadataId);
    $assert(($undoMetadata['status'] ?? '') === 'completed' && file_get_contents(ABSPATH . $path) === $official
        && $repository->issueByThreatId($threat)['status'] === 'active', 'A metadata-only restore changed file content or failed to reopen the finding.');
    $wpdb->update($dbThreats, $receipt['intent']['rows']['findings'][$threat], ['threat_id' => $threat]);

    $wpdb->update($dbThreats, ['resolved_by' => 99], ['threat_id' => $threat]);
    $conflict = $restore($id);
    $assert(($conflict['status'] ?? '') === 'failed' && file_get_contents(ABSPATH . $path) === $official,
        'Undo ignored a conflicting finding status field.');
    $wpdb->update($dbThreats, ['resolved_by' => 1, 'description' => 'Later finding edit'], ['threat_id' => $threat]);
    chmod(ABSPATH . $path, 0644);
    $undo = $restore($id);
    $row = $repository->issueByThreatId($threat);
    $assert(($undo['status'] ?? '') === 'completed' && file_get_contents(ABSPATH . $path) === $before
        && (fileperms(ABSPATH . $path) & 0777) === 0644 && $row['status'] === 'active' && $row['description'] === 'Later finding edit'
        && file_get_contents(ABSPATH . $other) === $before,
        (string) ($undo['message'] ?? 'Core repair undo failed.'));

    $interrupted = ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::CORE_FILE_REPAIR, CoreFileRepairBackup::COMPONENT, $receipt['before'], $receipt['intent'], 1
    );
    $interruptedId = $interrupted['id'];
    unset($interrupted);
    file_put_contents(ABSPATH . $path, $official);
    $busy = false;
    $fileLock = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), $path);
    try {
        ScopedChangeBackup::verify($interruptedId, RestorePointManager::CORE_FILE_REPAIR);
    } catch (\RuntimeException $error) {
        $busy = $error->getMessage() === 'Another operation is using the selected file.';
    } finally {
        fclose($fileLock);
    }
    $assert($busy && $repository->issueByThreatId($threat)['status'] === 'active',
        'Interrupted repair recovery ran while another writer owned the file lock.');
    ScopedChangeBackup::verify($interruptedId, RestorePointManager::CORE_FILE_REPAIR);
    $assert($manager->verifiedSetupRestorePoint($interruptedId, 'local')['scope_status'] === 'sealed'
        && $repository->issueByThreatId($threat)['status'] === 'resolved', 'The interrupted repair could not complete its exact metadata changes.');

    $created = $verifier->replaceFile($missing, $action, $nonce, 1);
    $assert(!empty($created['restore_id']) && is_file(ABSPATH . $missing), 'The repair did not create a missing core file.');
    $undoCreated = $restore((string) $created['restore_id']);
    $assert(($undoCreated['status'] ?? '') === 'completed' && !is_file(ABSPATH . $missing)
        && $wpdb->get_var($wpdb->prepare("SELECT file_hash FROM `{$dbFiles}` WHERE file_path = %s", $missing)) === null,
        (string) ($undoCreated['message'] ?? 'Undo did not remove only the file and baseline created by repair.'));
    $assert((glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archiveFiles, 'Core repair triggered a database export.');
    $points = $listPoints();
    update_option($policies[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $optedOut = $verifier->replaceFile($missing, $action, $nonce, 1);
    $assert(!empty($optedOut['automatic_backup_disabled']) && is_file(ABSPATH . $missing) && $listPoints() === $points,
        'The core repair did not respect automatic backup opt-out.');
    echo "PASS core repair covered file, records-only and missing-file cases, honored opt-out, and recovered after interruption.\n";
} finally {
    foreach ([$path, $missing, $other] as $file) {
        if (is_file(ABSPATH . $file)) {
            unlink(ABSPATH . $file);
        }
        if (is_file($release . '/' . $file)) {
            unlink($release . '/' . $file);
        }
        $wpdb->delete($dbFiles, ['file_path' => $file]);
    }
    foreach ([$threat, $otherThreat] as $id) {
        $wpdb->delete($dbThreats, ['threat_id' => $id]);
    }
    foreach ($oldOptions as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
