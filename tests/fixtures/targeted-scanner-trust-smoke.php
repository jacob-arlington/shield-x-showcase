<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-scanner-trust-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScannerTrustBackup;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Scanner\ScanRepository;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable scanner trust fixture required.');
}

wp_set_current_user(1);
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$base = 'wp-content/uploads/shieldx-trust-fixtures/';
$path = $base . 'selected-' . bin2hex(random_bytes(8)) . '.txt';
$fresh = $base . 'new-' . bin2hex(random_bytes(8)) . '.txt';
$other = $base . 'unrelated-' . bin2hex(random_bytes(8)) . '.txt';
$previous = "Previously trusted sample.\n";
$candidate = "Current reviewed sample.\n";
$hash = hash('sha256', $candidate);
$threats = array_map(static function (): string { return 'sx-' . bin2hex(random_bytes(10)); }, range(0, 3));
$shadow = FileShadowCopyManager::fromWordPress();
$remediation = ScannerRemediation::fromWordPress();
$repository = ScanRepository::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$database = DatabaseBackupManager::fromWordPress();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$filesTable = $wpdb->prefix . 'shieldx_files';
$findingsTable = $wpdb->prefix . 'shieldx_threats';
$options = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION];
$prior = [];
foreach ($options as $key) {
    $prior[$key] = get_option($key, null);
}
$scheduled = wp_next_scheduled(SetupScopeRestore::HOOK);
$points = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$shadowPath = static function (string $relative) use ($shadow): string {
    return $shadow->withRestoreEntry($relative, static function (?array $item, string $path): array { return [$path]; })[0];
};
$restore = static function (string $id): array {
    $job = new SetupScopeRestore();
    $result = $job->start($id, 'local', 1);
    for ($phase = 0; $phase < 8 && ($result['status'] ?? '') === 'running'; $phase++) {
        $result = $job->step();
    }
    return $result;
};
$trust = static function (string $path, string $expected = '') use ($remediation): array {
    $action = 'shieldx_trust_scanner_file';
    return $remediation->trustCurrentFile($path, 1, $action, wp_create_nonce($action), $expected);
};
try {
    update_option($options[0], ['enabled' => true, 'include_database' => true], false);
    update_option($options[1], ['mode' => 'local'], false);
    RequestCache::clear();
    file_put_contents(ABSPATH . $path, $previous);
    $oldHash = hash('sha256', $previous);
    $assert($shadow->ensureTrusted($path, ABSPATH . $path, $oldHash)['ok'], 'Could not seed the previous trusted copy.');
    $repository->recordFileBaseline(['path' => $path, 'hash' => $oldHash, 'size' => strlen($previous),
        'modified_at' => gmdate('Y-m-d H:i:s', filemtime(ABSPATH . $path))]);
    foreach ([$path, $fresh, $other] as $file) {
        $assert(file_put_contents(ABSPATH . $file, $candidate) === strlen($candidate), 'Could not seed the live fixture.');
    }
    $assert($shadow->markChanged($path, ABSPATH . $path, $oldHash, $hash)['ok'], 'Could not create a pending shadow review.');
    foreach ([$path, $path, $fresh, $other] as $index => $file) {
        $repository->upsertIssue(['threat_id' => $threats[$index], 'affected_path' => $file, 'rule_id' => 'fixture-rule-' . $index,
            'severity' => 'medium', 'description' => 'Scanner trust staging fixture', 'type' => 'scanner']);
    }
    $copy = $shadowPath($path);
    $newCopy = $shadowPath($fresh);
    $initial = $points();
    $stale = $trust($path, $oldHash);
    $assert(empty($stale['ok']) && $points() === $initial && file_get_contents($copy) === $previous,
        'A stale reviewed hash changed the scanner trust state.');
    update_option($options[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $blocked = $trust($path, $hash);
    $assert(empty($blocked['ok']) && $points() === $initial && file_get_contents($copy) === $previous
        && $repository->issueByThreatId($threats[0])['status'] === 'active', 'Required remote backup failure allowed partial file trust.');
    update_option($options[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $dir = $manager->restoreDirectory();
    if (!is_dir($dir)) {
        mkdir($dir, 0700);
    }
    $assert(chmod($dir, 0500), 'Could not make local backup storage unwritable.');
    try {
        $blocked = $trust($path, $hash);
        $assert(empty($blocked['ok']) && $points() === $initial && file_get_contents($copy) === $previous
            && $repository->issueByThreatId($threats[0])['status'] === 'active', 'Local backup failure allowed partial file trust.');
    } finally {
        chmod($dir, 0700);
    }
    $action = 'shieldx_bulk_scan_action';
    $_POST = ['bulk_scan_action' => 'trust_current', '_wpnonce' => wp_create_nonce($action), 'bulk_threat_ids' => array_slice($threats, 0, 3)];
    $_REQUEST = $_POST;
    $redirect = '';
    $captured = new RuntimeException('Fixture captured the scanner redirect.');
    $hook = static function (string $location) use (&$redirect, $captured): string {
        $redirect = $location;
        throw $captured;
    };
    add_filter('wp_redirect', $hook);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $captured) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $hook);
    }
    $created = array_values(array_diff($points(), $initial));
    $assert(strpos($redirect, 'page=shield-x-scan') !== false && count($created) === 2 && file_get_contents($copy) === $candidate
        && file_get_contents($newCopy) === $candidate && file_get_contents(ABSPATH . $path) === $candidate,
        'Admin bulk trust did not protect each distinct selected path.');
    $ids = [];
    foreach ($created as $manifestFile) {
        $id = basename(dirname($manifestFile));
        $point = $manager->verifiedSetupRestorePoint($id, 'local');
        $scope = $point['scope_scanner_trust'];
        $assert($point['include_database'] === false && $scope['shadow'] && $scope['baseline'] && !empty($scope['index_fields']),
            'The restore point scope did not describe the affected shadow and scanner rows.');
        $ids[$scope['path']] = $id;
    }
    $id = $ids[$path];
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][ScannerTrustBackup::COMPONENT];
    $assert($receipt['before']['shadow']['bytes'] === base64_encode($previous)
        && count($receipt['before']['rows']['findings']) === 2 && $repository->issueByThreatId($threats[3])['status'] === 'active',
        'The restore point captured the wrong shadow or unrelated findings.');
    $initial = $points();
    $noop = $trust($path, $hash);
    $assert(!empty($noop['ok']) && empty($noop['changed']) && $points() === $initial, 'A current trust created a new backup.');

    $wpdb->update($findingsTable, ['resolved_by' => 999], ['threat_id' => $threats[0]]);
    $assert($restore($id)['status'] === 'failed' && file_get_contents($copy) === $candidate, 'Undo ignored a conflicting finding edit.');
    $wpdb->update($findingsTable, ['resolved_by' => 1, 'description' => 'Later unrelated field'], ['threat_id' => $threats[0]]);
    $shadow->withRestoreEntry($path, static function (array $item, string $target, callable $store): array {
        $item['reviewer_note'] = 'Later unrelated entry field';
        $store($item);
        return [];
    });
    $undo = $restore($id);
    $assert($undo['status'] === 'completed' && file_get_contents($copy) === $previous && file_get_contents(ABSPATH . $path) === $candidate
        && $repository->issueByThreatId($threats[0])['status'] === 'active'
        && $repository->issueByThreatId($threats[0])['description'] === 'Later unrelated field'
        && $repository->issueByThreatId($threats[2])['status'] === 'resolved'
        && file_get_contents($newCopy) === $candidate, (string) ($undo['message'] ?? 'Undo did not preserve unrelated state.'));
    $assert($shadow->pendingItem($path)['status'] === 'pending', 'Undo did not reinstate shadow review status.');
    $assert($restore($ids[$fresh])['status'] === 'completed' && !is_file($newCopy)
        && $wpdb->get_var($wpdb->prepare("SELECT file_hash FROM `{$filesTable}` WHERE file_path = %s", $fresh)) === null,
        'Undo did not remove the new shadow and baseline created for the other file.');

    $interrupted = ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::SCANNER_TRUST, ScannerTrustBackup::COMPONENT, $receipt['before'], $receipt['intent'], 1
    );
    $interruptedId = $interrupted['id'];
    unset($interrupted);
    file_put_contents($copy, $candidate);
    ScopedChangeBackup::verify($interruptedId, RestorePointManager::SCANNER_TRUST);
    $assert($manager->verifiedSetupRestorePoint($interruptedId, 'local')['scope_status'] === 'sealed'
        && $repository->issueByThreatId($threats[0])['status'] === 'resolved', 'Interrupted trust did not complete its recorded scanner changes.');
    file_put_contents(ABSPATH . $path, $previous);
    $assert($shadow->markChanged($path, ABSPATH . $path, $hash, $oldHash)['ok'], 'Could not prepare missing-file acknowledgement.');
    unlink(ABSPATH . $path);
    $action = 'shieldx_confirm_shadow_copy';
    $ack = $remediation->acknowledgeMissingFile($path, 1, $action, wp_create_nonce($action));
    $ackId = (string) ($ack['restore_id'] ?? '');
    $assert($ackId !== '' && !empty($ack['ok']), (string) ($ack['message'] ?? 'Missing-file acknowledgement failed.'));
    $scope = $manager->verifiedSetupRestorePoint($ackId, 'local')['scope_scanner_trust'];
    $ackReceipt = SetupScopeJournal::fromWordPress()->read($ackId)['components'][ScannerTrustBackup::COMPONENT];
    $assert($scope['missing_acknowledgement'] && !$scope['shadow'] && !$scope['baseline'] && $scope['findings'] === []
        && $ackReceipt['before']['rows'] === null && file_get_contents($copy) === $candidate,
        'Missing-file acknowledgement captured contents or unrelated records.');
    $assert($restore($ackId)['status'] === 'completed' && FileShadowCopyManager::fromWordPress()->pendingItem($path)['status'] === 'pending'
        && !is_file(ABSPATH . $path) && file_get_contents($copy) === $candidate, 'Undo did not restore only the prior missing-file review.');
    $initial = $points();
    update_option($options[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $optOut = $trust($other, $hash);
    $assert(!empty($optOut['ok']) && !empty($optOut['automatic_backup_disabled']) && $points() === $initial
        && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives, 'Trust did not honor opt-out or exported the database.');
    echo "PASS exact bulk trust, protected undo, missing previous state, conflicts, interruption, required backup failure and opt-out.\n";
} finally {
    foreach ([$path, $fresh, $other] as $file) {
        if (is_file(ABSPATH . $file)) {
            unlink(ABSPATH . $file);
        }
        $wpdb->delete($filesTable, ['file_path' => $file]);
    }
    foreach ($threats as $threat) {
        $wpdb->delete($findingsTable, ['threat_id' => $threat]);
    }
    foreach ($prior as $key => $value) {
        if ($value === null) {
            delete_option($key);
        } else {
            update_option($key, $value);
        }
    }
    if ($scheduled === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
}
