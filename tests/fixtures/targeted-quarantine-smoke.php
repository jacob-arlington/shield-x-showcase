<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-quarantine-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\QuarantineBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\ScannerRemediation;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable quarantine fixture required.');
}

$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
wp_set_current_user(1);
$threatId = 'sx-' . bin2hex(random_bytes(12));
$path = 'wp-content/fixtures/' . $threatId . '.txt';
$target = ABSPATH . $path;
$data = 'Disposable quarantine sample ' . $threatId . "\n";
$table = $wpdb->prefix . 'shieldx_threats';
$repository = ScanRepository::fromWordPress();
$remediation = ScannerRemediation::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$policies = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION];
$original = [];
foreach ($policies as $name) {
    $original[$name] = get_option($name, null);
}
$nonceAction = 'shieldx_quarantine_scan_issue';
$undoAction = 'shieldx_restore_quarantined_issue';
$archives = glob(DatabaseBackupManager::fromWordPress()->backupDirectory() . '/db-*.zip') ?: [];
$assert($wpdb->insert($table, [
    'threat_id' => $threatId, 'source' => 'scanner', 'rule_id' => 'fixture', 'type' => 'fixture',
    'severity' => 'low', 'status' => 'active', 'description' => 'Quarantine fixture',
    'affected_path' => $path, 'first_detected' => current_time('mysql', true), 'last_detected' => current_time('mysql', true),
]) === 1, 'Could not create a disposable scanner finding.');
try {
    $assert(file_put_contents($target, $data) === strlen($data) && chmod($target, 0640), 'Could not create the fixture file.');
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    update_option($policies[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $blocked = $remediation->quarantine($threatId, 1, $nonceAction, wp_create_nonce($nonceAction));
    $assert(empty($blocked['ok']) && is_file($target) && $repository->issueByThreatId($threatId)['status'] === 'active',
        'Required remote protection did not block the quarantine.');

    update_option($policies[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $stale = $remediation->quarantine($threatId, 1, $nonceAction, wp_create_nonce($nonceAction), str_repeat('a', 64));
    $assert(empty($stale['ok']) && is_file($target), 'Quarantine ignored a stale review.');
    $quarantined = $remediation->quarantine($threatId, 1, $nonceAction, wp_create_nonce($nonceAction), hash('sha256', $data));
    $assert(!empty($quarantined['ok']) && !is_file($target), (string) ($quarantined['message'] ?? 'Quarantine failed.'));
    $id = (string) $quarantined['restore_id'];
    $point = $manager->verifiedSetupRestorePoint($id, 'local');
    $scope = $manager->details($id);
    $component = SetupScopeJournal::fromWordPress()->read($id)['components'][QuarantineBackup::COMPONENT];
    $assert($point['scope_quarantine'] === ['path' => $path, 'finding' => $threatId]
        && $scope['scope_file_targets'] === [QuarantineBackup::COMPONENT] && $point['include_database'] === false
        && $component['before']['row']['status'] === 'active' && $component['intent']['row']['status'] === 'quarantined',
        'The encrypted restore point did not list its one file and one finding.');
    $assert((glob(DatabaseBackupManager::fromWordPress()->backupDirectory() . '/db-*.zip') ?: []) === $archives
        && (glob(SHIELDX_STORAGE_DIR . '/quarantine/' . $threatId . '/*.quarantine') ?: []) === [],
        'The quarantine created a database export or duplicated the file as a plaintext backup.');
    $assert($repository->issueByThreatId($threatId)['status'] === 'quarantined', 'Quarantine did not update the finding.');
    $assert(QuarantineBackup::requiresRetention($point), 'The only quarantined copy could expire automatically.');

    $wpdb->update($table, ['description' => 'Later finding description'], ['threat_id' => $threatId]);
    file_put_contents($target, "Later fixture data\n");
    $conflict = $remediation->restore($threatId, 1, $undoAction, wp_create_nonce($undoAction));
    $assert(empty($conflict['ok']) && file_get_contents($target) === "Later fixture data\n", 'Quarantine undo overwrote an occupied path.');
    unlink($target);
    $undone = $remediation->restore($threatId, 1, $undoAction, wp_create_nonce($undoAction));
    $row = $repository->issueByThreatId($threatId);
    $assert(!empty($undone['ok']) && file_get_contents($target) === $data && (fileperms($target) & 0777) === 0640
        && $row['status'] === 'active' && $row['description'] === 'Later finding description',
        (string) ($undone['message'] ?? 'Quarantine undo failed.'));
    $assert(!QuarantineBackup::requiresRetention($point), 'The point was still required after its file and finding were restored.');

    $wpdb->update($table, $component['intent']['row'], ['threat_id' => $threatId]);
    $retry = $remediation->restore($threatId, 1, $undoAction, wp_create_nonce($undoAction));
    $assert(!empty($retry['ok']) && $repository->issueByThreatId($threatId)['status'] === 'active',
        'Restore recovery failed: ' . (string) ($retry['message'] ?? 'no result'));
    $prepared = ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::SCANNER_QUARANTINE,
        QuarantineBackup::COMPONENT,
        $component['before'],
        $component['intent'],
        1
    );
    $interrupted = $prepared['id'];
    unset($prepared);
    unlink($target);
    ScopedChangeBackup::verify($interrupted, RestorePointManager::SCANNER_QUARANTINE);
    $assert($manager->verifiedSetupRestorePoint($interrupted, 'local')['scope_status'] === 'sealed'
        && $repository->issueByThreatId($threatId)['status'] === 'quarantined', 'Interrupted quarantine was not recovered from its exact intended state.');

    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($interrupted, 'local', 1);
    for ($step = 0; $step < 10 && ($progress['status'] ?? '') === 'running'; $step++) {
        $progress = $workflow->step();
    }
    $assert(($progress['status'] ?? '') === 'completed' && file_get_contents($target) === $data
        && $repository->issueByThreatId($threatId)['status'] === 'active',
        (string) ($progress['message'] ?? 'The Backup restore workflow failed.'));

    update_option($policies[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $optOut = $remediation->quarantine($threatId, 1, $nonceAction, wp_create_nonce($nonceAction));
    $assert(!empty($optOut['ok']) && empty($optOut['restore_id']) && strpos($optOut['message'], 'disabled') !== false,
        'Quarantine created an automatic restore point after opt-out.');
    $assert(!empty($remediation->restore($threatId, 1, $undoAction, wp_create_nonce($undoAction))['ok']), 'Quarantine opt-out retained no recoverable file.');
    echo "PASS scoped quarantine, collision protection, interrupted recovery, Backup restore, retention, and opt-out.\n";
} finally {
    if (is_file($target)) {
        unlink($target);
    }
    $wpdb->delete($table, ['threat_id' => $threatId]);
    foreach ($original as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
