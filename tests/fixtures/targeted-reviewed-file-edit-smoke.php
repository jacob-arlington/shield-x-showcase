<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-file-edit-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ReviewedFileBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScannerRemediation;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable reviewed-file fixture required.');
}

$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
wp_set_current_user(1);
$slug = 'shieldx-reviewed-' . bin2hex(random_bytes(6));
$relative = 'wp-content/plugins/' . $slug . '/fixture.php';
$target = ABSPATH . $relative;
$before = "<?php\n// Disposable file before the edit.\n";
$after = "<?php\n// Disposable file after the edit.\n";
$neighbor = dirname($target) . '/unrelated.txt';
$policies = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION];
$original = [];
foreach ($policies as $name) {
    $original[$name] = get_option($name, null);
}
$database = DatabaseBackupManager::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$pointFiles = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$points = $pointFiles();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$remediation = ScannerRemediation::fromWordPress();
$action = 'shieldx_save_compared_plugin_file';
$nonce = wp_create_nonce($action);
$save = static function (string $expected, string $next) use ($remediation, $relative, $action, $nonce): array {
    return $remediation->replaceCurrentTextFile($relative, hash('sha256', $expected), $next, 1, $action, $nonce);
};
$assert(mkdir(dirname($target), 0700), 'Could not reserve a new disposable plugin directory.');
try {
    $assert(file_put_contents($target, $before) === strlen($before) && chmod($target, 0640)
        && file_put_contents($neighbor, 'Other file') === 10, 'Could not create the disposable files.');
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    update_option($policies[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $unchanged = $save($before, $before);
    $assert(!empty($unchanged['ok']) && $pointFiles() === $points, 'An unchanged file triggered a backup.');
    $unavailable = $save($before, $after);
    $assert(empty($unavailable['ok']) && file_get_contents($target) === $before && $pointFiles() === $points,
        'The edit proceeded without its required remote backup.');
    update_option($policies[1], ['mode' => 'local'], false);
    RequestCache::clear();

    $saved = $save($before, $after);
    $assert(!empty($saved['ok']) && file_get_contents($target) === $after && !empty($saved['restore_id']),
        (string) ($saved['message'] ?? 'Scoped file save failed.'));
    $id = (string) $saved['restore_id'];
    $point = $manager->verifiedSetupRestorePoint($id, 'local');
    $component = SetupScopeJournal::fromWordPress()->read($id)['components'][ReviewedFileBackup::COMPONENT];
    $assert($point['scope_file_targets'] === [ReviewedFileBackup::COMPONENT] && $point['scope_reviewed_file'] === $relative
        && $point['include_database'] === false && base64_decode($component['before']['bytes'], true) === $before
        && $component['intent']['sha256'] === hash('sha256', $after) && !isset($component['intent']['bytes']),
        'The restore point does not match the selected file and its intended content.');
    $assert((glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives, 'The file edit triggered a database export.');

    $restore = static function () use ($id): array {
        $workflow = new SetupScopeRestore();
        $state = $workflow->start($id, 'local', 1);
        for ($step = 0; $step < 8 && ($state['status'] ?? '') === 'running'; $step++) {
            $state = $workflow->step();
        }
        return $state;
    };
    file_put_contents($target, 'Later content at the same path');
    file_put_contents($neighbor, 'Later unrelated file');
    $conflict = $restore();
    $assert(($conflict['status'] ?? '') === 'failed' && file_get_contents($target) === 'Later content at the same path',
        'Restore overwrote a later edit to the target.');
    file_put_contents($target, $after);
    chmod($target, 0644);
    $restored = $restore();
    $assert(($restored['status'] ?? '') === 'completed' && file_get_contents($target) === $before
        && (fileperms($target) & 0777) === 0644 && file_get_contents($neighbor) === 'Later unrelated file',
        (string) ($restored['message'] ?? 'Scoped file restore failed.'));

    $points = $pointFiles();
    update_option($policies[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $optOut = $save($before, $after);
    $assert(!empty($optOut['ok']) && !empty($optOut['automatic_backup_disabled']) && $pointFiles() === $points
        && file_get_contents($target) === $after, 'The file editor ignored the automatic backup opt-out.');
    echo "PASS reviewed file saves create one encrypted scope, skip no-op and opted-out backups, and undo only matching content.\n";
} finally {
    foreach ([$target, $neighbor] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    rmdir(dirname($target));
    foreach ($original as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
