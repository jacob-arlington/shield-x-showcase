<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\NativeCoreUpdateBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;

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
$keys = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, 'shieldx_update_coordination'];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$savedCoreOffer = get_site_transient('update_core');
$upgrade = static function (string $path) {
    $offer = (object) ['response' => 'reinstall', 'version' => $GLOBALS['wp_version'], 'locale' => 'en_US',
        'packages' => (object) ['full' => $path, 'partial' => false, 'no_content' => false, 'new_bundled' => false, 'rollback' => false]];
    $upgrader = new Core_Upgrader(new Automatic_Upgrader_Skin());
    return $upgrader->upgrade($offer, ['pre_check_md5' => false]);
};
$newFile = 'wp-admin/shieldx-native-core-new.txt';
$readme = file_get_contents(ABSPATH . 'readme.html');
$makeZip = static function (string $path, string $body) use ($assert, $newFile): void {
    $zip = new ZipArchive();
    $assert($zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE) === true
        && $zip->addFile(ABSPATH . 'wp-admin/includes/update-core.php', 'wordpress/wp-admin/includes/update-core.php')
        && $zip->addFile(ABSPATH . 'wp-includes/version.php', 'wordpress/wp-includes/version.php')
        && $zip->addFromString('wordpress/readme.html', $body)
        && $zip->addFromString('wordpress/' . $newFile, 'The new native core fixture file') && $zip->close(), 'Could not construct the local core distribution.');
};

try {
    $assert(is_plugin_active('xerotact-shield-x-security/shield-x.php'), 'SHIELD-X must be active during the core update.');
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    $before = $points();
    $beforeCron = _get_cron_array();
    $zip = SHIELDX_STORAGE_DIR . '/native-core-test.zip';
    $makeZip($zip, 'Updated without a SHIELD-X backup');
    $result = $upgrade($zip);
    $assert(is_string($result) && $result === $GLOBALS['wp_version']
        && file_get_contents(ABSPATH . 'readme.html') === 'Updated without a SHIELD-X backup'
        && is_file(ABSPATH . $newFile), is_wp_error($result) ? $result->get_error_message() : 'Core update failed.');
    $assert($points() === $before, 'Core update created a restore point.');
    foreach (_get_cron_array() as $time => $hooks) {
        $assert(($hooks[NativeCoreUpdateBackup::HOOK] ?? []) === ($beforeCron[$time][NativeCoreUpdateBackup::HOOK] ?? []),
            'Core update queued a backup.');
    }
    echo "PASS native core update completed with backups enabled and no backup created or queued.\n";
} finally {
    file_put_contents(ABSPATH . 'readme.html', $readme);
    if (is_file(ABSPATH . $newFile)) {
        unlink(ABSPATH . $newFile);
    }
    if (isset($zip) && is_file($zip)) {
        unlink($zip);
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
}
