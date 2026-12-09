<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-lockdown-disable-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Admin\AdminPage;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\LockdownChangeBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\LockdownSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable Lockdown disable fixture required.');
}
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
wp_set_current_user(1);
$manager = RestorePointManager::fromWordPress();
$db = DatabaseBackupManager::fromWordPress();
$plugin = Plugin::instance();
$lockdown = $plugin->lockdown();
$settings = LockdownSettings::fromWordPress();
$action = 'shieldx_save_lockdown_settings';
$nonce = wp_create_nonce($action);
$rule = ABSPATH . '.htaccess';
$uploadsRule = ABSPATH . 'wp-content/uploads/.htaccess';
$config = ABSPATH . 'wp-config.php';
$other = ABSPATH . 'keep-local.txt';
$configHash = hash_file('sha256', $config);
$preservedRule = "# Existing unrelated Apache comment.\n";
$archives = glob($db->backupDirectory() . '/db-*.zip') ?: [];
$optionNames = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION, LockdownSettings::OPTION_NAME];
$initialOptions = [];
foreach ($optionNames as $name) {
    $initialOptions[$name] = get_option($name, null);
}
$scheduled = wp_next_scheduled(SetupScopeRestore::HOOK);
$points = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$undo = static function (string $id): array {
    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($id, 'local', 1);
    for ($step = 0; $step < 8 && ($progress['status'] ?? '') === 'running'; $step++) {
        $progress = $workflow->step();
    }
    return $progress;
};
$setStorage = static function (string $mode): void {
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    RequestCache::clear();
};
$submitLockdown = static function (string $submit) use ($action, $nonce): string {
    $_POST = ['lockdown_submit' => $submit, '_wpnonce' => $nonce];
    $_REQUEST = $_POST;
    $redirect = '';
    $redirected = new RuntimeException('Fixture captured the WordPress Lockdown redirect.');
    $hook = static function (string $location) use (&$redirect, $redirected): string {
        $redirect = $location;
        throw $redirected;
    };
    add_filter('wp_redirect', $hook);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $redirected) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $hook);
    }
    return $redirect;
};
try {
    $settings->save(['enabled' => false]);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    $setStorage('local');
    $assert(!file_exists($rule) && !file_exists($uploadsRule) && !file_exists($other) && !$lockdown->manifestExists(),
        'The staging installation is not fresh.');
    $initialPoints = $points();
    $noop = $plugin->revertLockdown(true);
    $assert(($noop['status'] ?? '') === 'no_manifest' && $points() === $initialPoints && !file_exists($rule),
        'A no-op created a backup or rule file.');
    file_put_contents($rule, $preservedRule);
    file_put_contents($other, 'Unrelated local file');
    chmod($config, 0640);
    $activated = $plugin->applyLockdown(LockdownSettings::defaultPolicy(), true, true, $action, $nonce);
    $assert(!empty($activated['ok']) && $lockdown->manifestExists() && is_file($uploadsRule), (string) ($activated['message'] ?? 'Could not activate fixture.'));
    // The staging chmod probe runs in storage outside the WordPress root.
    clearstatcache(true, $config);
    if ((fileperms($config) & 0777) !== 0444) {
        $manifest = $lockdown->captureSetupState(true)['manifest'];
        $manifest['perms'][$config] = '0640';
        $write = new ReflectionMethod($lockdown, 'persistManifest');
        $write->setAccessible(true);
        $write->invokeArgs($lockdown, [&$manifest]);
        $assert(chmod($config, 0444), 'Could not seed the signed permission-only Lockdown change.');
    }
    clearstatcache(true, $config);
    $assert((fileperms($config) & 0777) === 0444, 'The fixture did not apply a permission-only Lockdown change.');
    $locked = file_get_contents($rule);
    $manifestBefore = $lockdown->captureSetupState(true);
    $pointFiles = $points();
    $setStorage('google');
    $blocked = $plugin->revertLockdown(true);
    $assert(empty($blocked['ok']) && $lockdown->manifestExists() && file_get_contents($rule) === $locked && $points() === $pointFiles,
        'Required remote backup failure allowed the ordinary disable.');
    $setStorage('local');
    $restoreDirectory = $manager->restoreDirectory();
    if (!is_dir($restoreDirectory)) {
        mkdir($restoreDirectory, 0700);
    }
    $assert(chmod($restoreDirectory, 0500), 'Could not simulate a backup write error.');
    try {
        $blocked = $plugin->revertLockdown(true);
        $assert(empty($blocked['ok']) && $lockdown->manifestExists() && file_get_contents($rule) === $locked && $points() === $pointFiles,
            'Local backup write failure allowed the ordinary disable.');
    } finally {
        chmod($restoreDirectory, 0700);
    }
    $redirect = $submitLockdown('disable');
    clearstatcache();
    $created = array_values(array_diff($points(), $pointFiles));
    $id = count($created) === 1 ? basename(dirname($created[0])) : '';
    $assert(strpos($redirect, 'page=shield-x-lockdown') !== false && $id !== '' && !$lockdown->manifestExists() && !is_file($uploadsRule)
        && strpos(file_get_contents($rule), 'SHIELD-X LOCKDOWN') === false && strpos(file_get_contents($rule), trim($preservedRule)) !== false
        && (fileperms($config) & 0777) === 0640 && hash_file('sha256', $config) === $configHash,
        'Scoped admin disable did not change the planned targets.');
    $scope = $manager->verifiedSetupRestorePoint($id, 'local');
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][LockdownChangeBackup::COMPONENT];
    $assert($scope['include_database'] === false && !empty($scope['scope_lockdown_change']['rules'])
        && !empty($scope['scope_lockdown_change']['permissions']) && in_array('enabled', $scope['scope_lockdown_change']['fields'], true)
        && isset($receipt['before']['permissions'][$config]) && !isset($receipt['before']['rules'][$config])
        && !isset($receipt['before']['rules'][$other]) && $receipt['before']['manifest'] === $manifestBefore
        && count(array_diff($points(), $pointFiles)) === 1, 'The disabled Lockdown backup scope was too broad or incomplete.');

    $disabledRule = file_get_contents($rule);
    file_put_contents($rule, $disabledRule . "# Later administrator rule edit.\n");
    $conflict = $undo($id);
    $assert($conflict['status'] === 'failed' && !$lockdown->manifestExists() && !is_file($uploadsRule),
        'A rule conflict partially reapplied Lockdown.');
    file_put_contents($rule, $disabledRule);
    file_put_contents($other, 'Later unrelated local file');
    $stored = get_option(LockdownSettings::OPTION_NAME);
    $stored['custom_fixture_field'] = 'Later unrelated setting';
    update_option(LockdownSettings::OPTION_NAME, $stored, false);
    chmod($rule, 0600);
    $restored = $undo($id);
    clearstatcache();
    $assert($restored['status'] === 'completed' && $lockdown->captureSetupState(true) === $manifestBefore
        && file_get_contents($rule) === $locked && (fileperms($rule) & 0777) === 0600 && (fileperms($config) & 0777) === 0444
        && file_get_contents($other) === 'Later unrelated local file' && get_option(LockdownSettings::OPTION_NAME)['custom_fixture_field'] === 'Later unrelated setting',
        (string) ($restored['message'] ?? 'Scoped undo did not restore Lockdown safely.'));

    $settings->rememberStoredState(get_option(LockdownSettings::OPTION_NAME));
    $interrupted = ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::LOCKDOWN_DISABLE, LockdownChangeBackup::COMPONENT, $receipt['before'], $receipt['intent'], 1
    );
    $interruptedId = $interrupted['id'];
    unset($interrupted);
    chmod($config, 0640);
    ScopedChangeBackup::verify($interruptedId, RestorePointManager::LOCKDOWN_DISABLE);
    $assert($manager->verifiedSetupRestorePoint($interruptedId, 'local')['scope_status'] === 'sealed' && !$lockdown->manifestExists()
        && empty(get_option(LockdownSettings::OPTION_NAME)['enabled']), 'Verification did not finish an interrupted disable of known targets.');
    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($interruptedId, 'local', 1);
    for ($step = 0; $step < 6 && $progress['status'] === 'running' && $progress['phase'] !== 'files'; $step++) {
        $progress = $workflow->step();
    }
    $assert($progress['phase'] === 'files', 'Could not reach the Lockdown restore step.');
    update_option(SetupScopeRestore::OPTION, array_replace($progress, ['phase' => 'files_applying', 'lockdown_change_recoverable' => true]), false);
    chmod($config, 0444);
    $progress = $workflow->step();
    $assert($progress['status'] === 'completed' && $lockdown->manifestExists(), 'Could not finish a partially applied Lockdown restore.');

    $settings->rememberStoredState(get_option(LockdownSettings::OPTION_NAME));
    $pointFiles = $points();
    $setStorage('google');
    $emergency = $plugin->forceRevertLockdownWithoutManifest(true, $action, $nonce);
    $assert(!empty($emergency['ok']) && !empty($emergency['restore_point_warning']) && !$lockdown->manifestExists()
        && $points() === $pointFiles && (glob($db->backupDirectory() . '/db-*.zip') ?: []) === $archives,
        'Emergency revert required a backup or exported the database.');
    $activated = $plugin->applyLockdown(array_replace(LockdownSettings::defaultPolicy(), ['read_only_enabled' => false]), true, false, $action, $nonce);
    $assert(!empty($activated['ok']), 'Could not prepare the backup opt-out case.');
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $disabled = $plugin->revertLockdown(true);
    $assert(!empty($disabled['ok']) && !empty($disabled['restore_point_warning']) && !$lockdown->manifestExists() && $points() === $pointFiles,
        'Ordinary disable did not respect backup opt-out.');

    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    $setStorage('local');
    file_put_contents($rule, $preservedRule);
    chmod($config, 0640);
    $oldPolicy = array_replace(LockdownSettings::defaultPolicy(), ['no_exec_enabled' => false]);
    $newPolicy = array_replace($oldPolicy, ['no_exec_enabled' => true, 'read_only_enabled' => false, 'directory_index_off' => false]);
    $activated = $plugin->applyLockdown($oldPolicy, true, true, $action, $nonce);
    $assert(!empty($activated['ok']) && !file_exists($uploadsRule), (string) ($activated['message'] ?? 'Could not prepare reapply.'));
    clearstatcache(true, $config);
    if ((fileperms($config) & 0777) !== 0444) {
        $manifest = $lockdown->captureSetupState(true)['manifest'];
        $manifest['perms'][$config] = '0640';
        $write = new ReflectionMethod($lockdown, 'persistManifest');
        $write->setAccessible(true);
        $write->invokeArgs($lockdown, [&$manifest]);
        $assert(chmod($config, 0444), 'Could not seed a read-only target in the prior signed policy.');
    }
    $manifestBefore = $lockdown->captureSetupState(true);
    $oldRule = file_get_contents($rule);
    $assert(!empty($plugin->saveLockdownPolicy($newPolicy)['ok']), 'Could not save the policy to reapply.');
    $pointFiles = $points();
    $setStorage('google');
    $blocked = $plugin->reapplyLockdownForAuthorizedRequest(true, $action, $nonce);
    $assert(empty($blocked['ok']) && $lockdown->captureSetupState(true) === $manifestBefore
        && !file_exists($uploadsRule) && file_get_contents($rule) === $oldRule && $points() === $pointFiles,
        'A failed required reapply backup changed the active rules or manifest.');
    $setStorage('local');
    $assert(chmod($restoreDirectory, 0500), 'Could not simulate unavailable reapply storage.');
    try {
        $blocked = $plugin->reapplyLockdownForAuthorizedRequest(true, $action, $nonce);
        $assert(empty($blocked['ok']) && $lockdown->captureSetupState(true) === $manifestBefore
            && !file_exists($uploadsRule) && file_get_contents($rule) === $oldRule && $points() === $pointFiles,
            'Local backup write failure allowed the reapply.');
    } finally {
        chmod($restoreDirectory, 0700);
    }
    $redirect = $submitLockdown('reapply');
    $created = array_values(array_diff($points(), $pointFiles));
    $id = count($created) === 1 ? basename(dirname($created[0])) : '';
    $assert(strpos($redirect, 'page=shield-x-lockdown') !== false && $id !== '' && is_file($uploadsRule)
        && file_get_contents($rule) === $preservedRule && $lockdown->manifest()['policy'] === $newPolicy
        && (fileperms($config) & 0777) === 0640,
        'Reapply did not perform the planned in-place transition.');
    $scope = $manager->verifiedSetupRestorePoint($id, 'local');
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][LockdownChangeBackup::COMPONENT];
    $assert($scope['setup_mode'] === RestorePointManager::LOCKDOWN_REAPPLY && $scope['include_database'] === false
        && isset($receipt['before']['rules'][$rule], $receipt['before']['rules'][$uploadsRule])
        && $receipt['before']['rules'][$uploadsRule]['hash'] === null && !isset($receipt['before']['rules'][$other])
        && isset($receipt['before']['permissions'][$config]) && !isset($receipt['before']['rules'][$config])
        && !in_array('policy', $scope['scope_lockdown_change']['fields'], true),
        'Reapply did not capture exactly the affected rules and selected settings.');
    $render = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
    $render->setAccessible(true);
    ob_start();
    try {
        $render->invoke(new AdminPage($plugin), $manager->details($id), false);
        $html = ob_get_contents();
    } finally {
        ob_end_clean();
    }
    $assert(strpos($html, 'Undo Lockdown reapply') !== false && strpos($html, 'Permission mode changes') !== false
        && strpos($html, 'Previous Lockdown manifest') !== false, 'Backup did not display the scope and undo action.');
    $pointFiles = $points();
    $noop = $plugin->reapplyLockdownForAuthorizedRequest(true, $action, $nonce);
    $assert(($noop['status'] ?? '') === 'unchanged' && $points() === $pointFiles, 'An already current policy created a new reapply backup.');

    file_put_contents($rule, $preservedRule . "# Conflicting later edit.\n");
    $assert($undo($id)['status'] === 'failed' && is_file($uploadsRule), 'A conflicting edit partially restored the old Lockdown.');
    file_put_contents($rule, $preservedRule);
    $stored = get_option(LockdownSettings::OPTION_NAME);
    $stored['custom_fixture_field'] = 'Reapply fixture kept this setting';
    update_option(LockdownSettings::OPTION_NAME, $stored, false);
    $restored = $undo($id);
    $assert($restored['status'] === 'completed' && $lockdown->captureSetupState(true) === $manifestBefore
        && file_get_contents($rule) === $oldRule && !file_exists($uploadsRule) && (fileperms($config) & 0777) === 0444
        && get_option(LockdownSettings::OPTION_NAME)['policy'] === $newPolicy
        && get_option(LockdownSettings::OPTION_NAME)['custom_fixture_field'] === 'Reapply fixture kept this setting',
        (string) ($restored['message'] ?? 'The reapply undo did not restore the previous runtime policy.'));

    $interrupted = ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::LOCKDOWN_REAPPLY, LockdownChangeBackup::COMPONENT, $receipt['before'], $receipt['intent'], 1
    );
    $interruptedId = $interrupted['id'];
    unset($interrupted);
    file_put_contents($rule, $preservedRule);
    ScopedChangeBackup::verify($interruptedId, RestorePointManager::LOCKDOWN_REAPPLY);
    $assert($manager->verifiedSetupRestorePoint($interruptedId, 'local')['scope_status'] === 'sealed'
        && is_file($uploadsRule) && $lockdown->manifest()['policy'] === $newPolicy && (fileperms($config) & 0777) === 0640
        && (glob($db->backupDirectory() . '/db-*.zip') ?: []) === $archives,
        'The interrupted reapply did not complete its recorded targets or triggered a database export.');
    $settings->rememberStoredState(get_option(LockdownSettings::OPTION_NAME));
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => false], false);
    RequestCache::clear();
    $settings->savePolicy($oldPolicy);
    $pointFiles = $points();
    $optOut = $plugin->reapplyLockdownForAuthorizedRequest(true, $action, $nonce);
    $assert(!empty($optOut['ok']) && !empty($optOut['restore_point_warning']) && $lockdown->manifest()['policy'] === $oldPolicy
        && $points() === $pointFiles, 'Reapply did not respect automatic backup opt-out.');

    echo "PASS scoped Lockdown disable, active reapply, exact undo, interrupted changes, failed backups, opt-out and emergency recovery.\n";
} finally {
    if ($lockdown->manifestExists()) {
        $plugin->forceRevertLockdownWithoutManifest(true, $action, $nonce);
    }
    foreach ([$rule, $uploadsRule, $other] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    foreach ($initialOptions as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
    if ($scheduled === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
}
