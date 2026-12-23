<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-shadow-restore-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Admin\AdminPage;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\ShadowRestoreBackup;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable shadow restore fixture required.');
}

$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
wp_set_current_user(1);
$token = bin2hex(random_bytes(10));
$path = 'wp-content/shieldx-shadow-fixtures/selected-' . $token . '.txt';
$other = 'wp-content/shieldx-shadow-fixtures/later-' . $token . '.txt';
$trusted = "Trusted fixture content.\n";
$change = "Changed fixture content.\n";
$shadow = FileShadowCopyManager::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$index = $shadow->shadowDirectory() . '/index.json';
$database = DatabaseBackupManager::fromWordPress();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$policies = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION];
$saved = [];
foreach ($policies as $name) {
    $saved[$name] = get_option($name, null);
}
$points = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$fields = static function (string $path) use ($index): array {
    return json_decode(file_get_contents($index), true)['items'][$path];
};
$undo = static function (string $id): array {
    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($id, 'local', 1);
    for ($step = 0; $step < 8 && ($progress['status'] ?? '') === 'running'; $step++) {
        $progress = $workflow->step();
    }
    return $progress;
};
try {
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    update_option($policies[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $known = hash('sha256', $trusted);
    foreach ([$path, $other] as $file) {
        $assert(file_put_contents(ABSPATH . $file, $trusted) === strlen($trusted), 'Could not seed the shadow fixture.');
        $assert($shadow->ensureTrusted($file, ABSPATH . $file, $known)['ok'], 'Could not seed the trusted shadow.');
    }
    file_put_contents(ABSPATH . $path, $change);
    $assert($shadow->markChanged($path, ABSPATH . $path, $known, hash('sha256', $change))['ok'], 'Could not mark the file changed.');
    $before = $fields($path);
    $initial = $points();
    $shadow->beginIndexBatch();
    try {
        $busy = false;
        try {
            ShadowRestoreBackup::apply($path, 1);
        } catch (RuntimeException $error) {
            $busy = $error->getMessage() === 'The shadow index is busy.';
        }
        $assert($busy && $fields($path) === $before && $points() === $initial && file_get_contents(ABSPATH . $path) === $change,
            'A concurrent index writer did not block the selected action.');
    } finally {
        $shadow->commitIndexBatch();
    }
    update_option($policies[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $blocked = false;
    try {
        ShadowRestoreBackup::apply($path, 1);
    } catch (RuntimeException $error) {
        $blocked = strpos($error->getMessage(), 'required Google Drive backup') !== false;
    }
    $assert($blocked && $points() === $initial && $fields($path) === $before && file_get_contents(ABSPATH . $path) === $change,
        'Required remote backup failure allowed a shadow restore.');
    update_option($policies[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $backupDirectory = $manager->restoreDirectory();
    if (!is_dir($backupDirectory)) {
        mkdir($backupDirectory, 0700);
    }
    $assert(chmod($backupDirectory, 0500), 'Could not simulate an unavailable backup directory.');
    try {
        $blocked = false;
        try {
            ShadowRestoreBackup::apply($path, 1);
        } catch (RuntimeException $error) {
            $blocked = $error->getMessage() === 'Could not initialize the private backup lock.';
        }
        $assert($blocked && $points() === $initial && $fields($path) === $before && file_get_contents(ABSPATH . $path) === $change,
            'A local backup write failure allowed a shadow restore.');
    } finally {
        chmod($backupDirectory, 0700);
    }

    $action = 'shieldx_restore_shadow_copy';
    $_POST = ['file_path' => $path, '_wpnonce' => wp_create_nonce($action)];
    $_REQUEST = $_POST;
    $redirect = '';
    $stop = new RuntimeException('Fixture captured the admin redirect.');
    $hook = static function (string $location) use (&$redirect, $stop): string {
        $redirect = $location;
        throw $stop;
    };
    add_filter('wp_redirect', $hook);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $stop) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $hook);
    }
    $new = array_values(array_diff($points(), $initial));
    $assert(strpos($redirect, 'page=shield-x-backup') !== false && count($new) === 1 && file_get_contents(ABSPATH . $path) === $trusted,
        'The admin shadow restore did not use the targeted backup.');
    $id = basename(dirname($new[0]));
    $manifest = $manager->verifiedSetupRestorePoint($id, 'local');
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][ShadowRestoreBackup::COMPONENT];
    $assert($manifest['scope_shadow_restore']['path'] === $path && $manifest['scope_shadow_restore']['file_changed'] === true
        && $manifest['include_database'] === false && $receipt['before']['bytes'] === base64_encode($change)
        && !isset($receipt['before']['index']['trusted_hash']) && !isset($receipt['before']['index']['detections'])
        && $manifest['scope_shadow_restore']['index_fields'] === array_keys($receipt['before']['index']),
        'The targeted manifest does not describe the exact shadow change.');
    $sealed = file_get_contents(dirname($new[0]) . '/setup-scope.receipt');
    $assert(strpos($sealed, base64_encode($change)) === false, 'The backup exposed the previous file in its private receipt.');
    $details = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
    $details->setAccessible(true);
    ob_start();
    try {
        $details->invoke(new AdminPage(Plugin::instance()), $manager->details($id), false);
        $html = ob_get_contents();
    } finally {
        ob_end_clean();
    }
    $assert(strpos($html, 'Shadow-copy restore point') !== false && strpos($html, 'Undo shadow restore') !== false
        && strpos($html, $path) !== false && strpos($html, '<code>status</code>') !== false,
        'Backup details did not show the selected file and shadow index fields.');
    $initial = $points();
    $assert(empty(ShadowRestoreBackup::apply($path, 1)['changed']) && $points() === $initial, 'A no-op created a restore point.');

    file_put_contents(ABSPATH . $other, $change);
    $shadow->markChanged($other, ABSPATH . $other, $known, hash('sha256', $change));
    $laterOther = $fields($other);
    $updateIndex = static function (array $changes) use ($shadow, $path): void {
        $shadow->withRestoreEntry($path, static function (array $item, string $source, callable $store) use ($changes): array {
            $store(array_replace($item, $changes));
            return [];
        });
    };
    $updateIndex(['status' => 'conflicting', 'reviewer_note' => 'unrelated later edit']);
    $conflict = $undo($id);
    $assert(($conflict['status'] ?? '') === 'failed' && file_get_contents(ABSPATH . $path) === $trusted, 'Restore overwrote a conflicted index field.');
    $updateIndex(['status' => 'trusted']);
    chmod(ABSPATH . $path, 0640);
    $restored = $undo($id);
    $assert(($restored['status'] ?? '') === 'completed' && file_get_contents(ABSPATH . $path) === $change
        && (fileperms(ABSPATH . $path) & 0777) === 0640 && $fields($path) == $before + ['reviewer_note' => 'unrelated later edit']
        && $fields($other) === $laterOther, (string) ($restored['message'] ?? 'Undo failed.'));

    $interrupted = ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::SHADOW_RESTORE, ShadowRestoreBackup::COMPONENT, $receipt['before'], $receipt['intent'], 1
    );
    $interruptedId = $interrupted['id'];
    unset($interrupted);
    file_put_contents(ABSPATH . $path, $trusted);
    ScopedChangeBackup::verify($interruptedId, RestorePointManager::SHADOW_RESTORE);
    $assert($manager->verifiedSetupRestorePoint($interruptedId, 'local')['scope_status'] === 'sealed'
        && $fields($path)['status'] === 'trusted' && $fields($other) === $laterOther, 'Interrupted shadow restore failed to reconcile.');
    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($interruptedId, 'local', 1);
    for ($step = 0; $step < 6 && $progress['status'] === 'running' && $progress['phase'] !== 'files'; $step++) {
        $progress = $workflow->step();
    }
    $assert($progress['phase'] === 'files', 'The undo did not advance to its file step.');
    update_option(SetupScopeRestore::OPTION, array_replace($progress, ['phase' => 'files_applying', 'shadow_restore_recoverable' => true]), false);
    file_put_contents(ABSPATH . $path, $change);
    $progress = $workflow->step();
    $assert(($progress['status'] ?? '') === 'completed' && file_get_contents(ABSPATH . $path) === $change
        && $fields($path)['status'] === 'pending' && $fields($other) === $laterOther, 'Interrupted undo failed to restore the selected fields.');

    $assert(!empty(ShadowRestoreBackup::apply($path, 1)['changed']), 'Could not prepare the metadata-only test.');
    $updateIndex(['status' => 'pending']);
    $metadataOnly = ShadowRestoreBackup::apply($path, 1);
    $metadataManifest = $manager->verifiedSetupRestorePoint($metadataOnly['restore_id'], 'local');
    $assert($metadataManifest['scope_shadow_restore']['file_changed'] === false
        && !isset(SetupScopeJournal::fromWordPress()->read($metadataOnly['restore_id'])['components'][ShadowRestoreBackup::COMPONENT]['before']['bytes']),
        'An index-only restore backed up the live file.');
    $status = $undo($metadataOnly['restore_id']);
    $assert(($status['status'] ?? '') === 'completed' && $fields($path)['status'] === 'pending'
        && file_get_contents(ABSPATH . $path) === $trusted, 'Index-only undo changed the file.');

    unlink(ABSPATH . $path);
    $created = ShadowRestoreBackup::apply($path, 1);
    $status = $undo($created['restore_id']);
    $assert(($status['status'] ?? '') === 'completed' && !is_file(ABSPATH . $path), 'Undo did not remove the file created by shadow restore.');
    $initial = $points();
    update_option($policies[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $disabled = ShadowRestoreBackup::apply($path, 1);
    $assert(!empty($disabled['automatic_backup_disabled']) && is_file(ABSPATH . $path) && $points() === $initial,
        'Automatic backup opt-out was ignored.');
    $assert((glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives, 'Shadow restore exported the database.');
    echo "PASS admin shadow restore, scoped undo, no-op, locking, interruption, remote failure and opt-out.\n";
} finally {
    foreach ([$path, $other] as $file) {
        if (is_file(ABSPATH . $file)) {
            unlink(ABSPATH . $file);
        }
    }
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
