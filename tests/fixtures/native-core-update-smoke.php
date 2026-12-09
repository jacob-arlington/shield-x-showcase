<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

use ShieldX\Core\UpdateCoordinator;
use ShieldX\Core\Plugin;
use ShieldX\Admin\AdminPage;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\NativeCoreUpdateBackup;
use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\PackageUpdateBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable native core update fixture required.');
}
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
add_filter('pre_http_request', static function () { return new WP_Error('fixture_offline', 'The core fixture runs without network access.'); });
wp_set_current_user(1);
$points = static function (): array {
    return glob(RestorePointManager::fromWordPress()->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$keys = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'shieldx_update_coordination'];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$savedCoreOffer = get_site_transient('update_core');
$savedRestore = wp_next_scheduled(SetupScopeRestore::HOOK);
$jobs = new ResumableJobStore(FileStorage::fromWordPress());
$known = [];
$capture = NativePackageCapture::fromWordPress();
$core = NativeCoreUpdateBackup::fromWordPress();
$tick = static function (string $hook, string $id): bool {
    $time = wp_next_scheduled($hook, [$id]);
    if (!is_int($time) || !wp_unschedule_event($time, $hook, [$id])) {
        return false;
    }
    do_action($hook, $id);
    return true;
};
$upgrade = static function (string $path) {
    $offer = (object) ['response' => 'reinstall', 'version' => $GLOBALS['wp_version'], 'locale' => 'en_US',
        'packages' => (object) ['full' => $path, 'partial' => false, 'no_content' => false, 'new_bundled' => false, 'rollback' => false]];
    $upgrader = new Core_Upgrader(new Automatic_Upgrader_Skin());
    return $upgrader->upgrade($offer, ['pre_check_md5' => false]);
};
$queue = static function (string $path) use ($upgrade, $assert, &$known): string {
    $result = $upgrade($path);
    $id = (string) (UpdateCoordinator::status()['core_job_id'] ?? '');
    $assert(is_wp_error($result) && $result->get_error_code() === 'shieldx_update_backup_pending' && $id !== '',
        is_wp_error($result) ? $result->get_error_message() : 'WordPress did not pause before its first core write.');
    $known[] = $id;
    return $id;
};
$ready = static function (string $id) use ($tick, $assert, $core): array {
    for ($i = 0; $i < 1100; $i++) {
        $state = $core->status($id);
        if (($state['phase'] ?? '') === 'ready' || ($state['status'] ?? '') === 'failed') {
            break;
        }
        $tick(NativeCoreUpdateBackup::HOOK, $id);
        $tick(NativePackageCapture::HOOK, (string) ($state['capture'] ?? ''));
    }
    $assert(($state['phase'] ?? '') === 'ready' && $i > 1, ($state['last_error'] ?? '') ?: 'The bounded core capture did not finish.');
    return $state;
};
$newFile = 'wp-admin/shieldx-native-core-new.txt';
$obsolete = 'wp-includes/Requests/Exception/Transport/shieldx-native-old.txt';
$readme = (string) file_get_contents(ABSPATH . 'readme.html');
$rulesHash = hash_file('sha256', ABSPATH . '.htaccess');
$configHash = hash_file('sha256', ABSPATH . 'wp-config.php');
$makeZip = static function (string $path, string $body) use ($assert, $newFile): void {
    $zip = new ZipArchive();
    $assert($zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE) === true
        && $zip->addFile(ABSPATH . 'wp-admin/includes/update-core.php', 'wordpress/wp-admin/includes/update-core.php')
        && $zip->addFile(ABSPATH . 'wp-includes/version.php', 'wordpress/wp-includes/version.php')
        && $zip->addFromString('wordpress/readme.html', $body)
        && $zip->addFromString('wordpress/' . $newFile, 'The new native core fixture file') && $zip->close(), 'Could not construct the local core distribution.');
};

try {
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'local'], false);
    wp_mkdir_p(dirname(ABSPATH . $obsolete));
    file_put_contents(ABSPATH . $obsolete, 'An obsolete installed core file');
    $original = $points();
    $beforeArchives = glob(FileStorage::fromWordPress()->baseDir() . '/db-backups/db-*.zip') ?: [];
    $zip = SHIELDX_STORAGE_DIR . '/native-core-test.zip';
    $makeZip($zip, 'Changed readme from the native fixture');
    $id = $queue($zip);
    $repair = $ready($id);
    $assert(!is_file(ABSPATH . $newFile) && is_file(ABSPATH . $obsolete) && file_get_contents(ABSPATH . 'readme.html') === $readme,
        'Core writes happened before final acceptance.');

    $makeZip($zip, 'A different readme from a changed package');
    $changed = $upgrade($zip);
    $assert(is_wp_error($changed) && $changed->get_error_code() === 'shieldx_update_backup_failed'
        && file_get_contents(ABSPATH . 'readme.html') === $readme && !is_file(ABSPATH . $newFile),
        'A changed core ZIP reused the earlier backup.');
    $original = $points();
    $id = $queue($zip);
    $repair = $ready($id);
    $pluginBase = substr(WP_PLUGIN_DIR, strlen(ABSPATH));
    $pluginLock = PackageUpdateBackup::lock(ScopedLocalFile::stagingDirectory(), ['base' => $pluginBase]);
    try {
        $busy = $upgrade($zip);
        $assert(is_wp_error($busy) && $busy->get_error_code() === 'shieldx_update_backup_failed' && !is_file(ABSPATH . $newFile),
            'A core update raced with an active component update.');
    } finally {
        fclose($pluginLock);
    }
    $result = $upgrade($zip);
    $state = UpdateCoordinator::status();
    $point = (string) ($state['restore_id'] ?? '');
    $assert(is_string($result) && $result === $GLOBALS['wp_version'] && ($state['restore_status'] ?? '') === 'created'
        && $point !== '' && count(array_diff($points(), $original)) === 1
        && file_get_contents(ABSPATH . 'readme.html') === 'A different readme from a changed package'
        && is_file(ABSPATH . $newFile) && !file_exists(ABSPATH . $obsolete),
        is_wp_error($result) ? $result->get_error_message() : (string) ($state['restore_message'] ?? 'Native core installation did not complete with its exact backup.'));
    $scope = RestorePointManager::fromWordPress()->details($point)['scope_package_update'];
    $assert(($scope['stream']['scope']['archive_sha256'] ?? '') === hash_file('sha256', $zip) && $scope['package'] === 'core/' . $GLOBALS['wp_version'],
        'The verified native backup did not identify the installed core archive.');
    $render = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
    ob_start();
    try {
        $render->invoke(new AdminPage(Plugin::instance()), RestorePointManager::fromWordPress()->details($point), false);
        $html = (string) ob_get_contents();
    } finally {
        ob_end_clean();
    }
    $assert(strpos($html, 'Restore previous WordPress core files') !== false && strpos($html, 'WordPress database upgrades are outside this file backup') !== false,
        'The Backup screen did not explain the core restore scope.');
    for ($loop = 0; $loop < 100 && ($core->status($id)['status'] ?? '') === 'running'; $loop++) {
        $tick(NativeCoreUpdateBackup::HOOK, $id);
    }
    $assert(($core->status($id)['status'] ?? '') === 'completed' && ($capture->status($repair['capture'])['status'] ?? '') === 'completed',
        'Retirement of the staged release did not retain the authenticated file backup.');
    // A rollback may already have put some files back before the restore runs.
    file_put_contents(ABSPATH . 'readme.html', $readme);
    $restore = new SetupScopeRestore();
    $outcome = $restore->start($point, 'local', 1);
    for ($i = 0; $i < 150 && $outcome['status'] === 'running'; $i++) {
        $outcome = $restore->step();
    }
    $assert($outcome['status'] === 'completed' && file_get_contents(ABSPATH . 'readme.html') === $readme
        && file_get_contents(ABSPATH . $obsolete) === 'An obsolete installed core file' && !is_file(ABSPATH . $newFile)
        && hash_file('sha256', ABSPATH . '.htaccess') === $rulesHash && hash_file('sha256', ABSPATH . 'wp-config.php') === $configHash
        && (glob(FileStorage::fromWordPress()->baseDir() . '/db-backups/db-*.zip') ?: []) === $beforeArchives,
        ($outcome['message'] ?? '') ?: 'Scoped restore of the native core update failed.');
    echo "PASS native Core_Upgrader blocked writes until a verified backup, rejected a changed ZIP, then installed and restored exact core files.\n";
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => false, 'include_database' => true], false);
    $beforeOptOut = $points();
    $optOut = SHIELDX_STORAGE_DIR . '/native-core-opt-out.zip';
    $makeZip($optOut, 'Core update with automatic backups disabled');
    $skipped = $upgrade($optOut);
    $assert(is_string($skipped) && $points() === $beforeOptOut && (UpdateCoordinator::status()['restore_status'] ?? '') === 'disabled'
        && file_get_contents(ABSPATH . 'readme.html') === 'Core update with automatic backups disabled',
        is_wp_error($skipped) ? $skipped->get_error_message() : 'The core updater ignored the automatic backup opt-out.');
    echo "PASS core update opt-out installs without creating a restore point and records the reason.\n";
} finally {
    foreach ($known as $coreId) {
        wp_clear_scheduled_hook(NativeCoreUpdateBackup::HOOK, [$coreId]);
        $job = $jobs->read('native-core', $coreId);
        if (!is_array($job)) {
            continue;
        }
        if (get_option($job['binding'], '') === $coreId) {
            delete_option($job['binding']);
        }
        wp_clear_scheduled_hook(NativePackageCapture::HOOK, [$job['capture']]);
        $capture->release($job['capture']);
        delete_option('shieldx_native_package_point_' . $job['capture']);
    }
    foreach ($saved as $key => $value) {
        if ($value === null) {
            delete_option($key);
        } else {
            update_option($key, $value, false);
        }
    }
    if ($savedCoreOffer === false) {
        delete_site_transient('update_core');
    } else {
        set_site_transient('update_core', $savedCoreOffer);
    }
    if ($savedRestore === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
}
