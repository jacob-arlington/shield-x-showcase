<?php

use ShieldX\Core\UpdateCoordinator;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativePackageRestore;
use ShieldX\Maintenance\NativeUpdateRemoteBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupRestorePointUpload;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Security\Lockdown;
use ShieldX\Storage\FileStorage;

if (!defined('WP_CLI') || !WP_CLI || !defined('SHIELDX_ZIP_FIXTURE') || SHIELDX_ZIP_FIXTURE !== true) {
    throw new RuntimeException('Run this only in the disposable plugin ZIP fixture.');
}
$_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

spl_autoload_register(static function (string $class): void {
    if (strpos($class, 'ShieldX\\') === 0) {
        $file = '/plugin/includes/' . str_replace('\\', '/', substr($class, 8)) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    }
});

function assertPluginZipFixture(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

wp_set_current_user(1);
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'This update uses a local plugin package.');
});
update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true], false);
update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'local'], false);
$coordinator = UpdateCoordinator::fromWordPress(Lockdown::fromWordPress());
$coordinator->register();
WP_Filesystem();

$archive = static function (string $path, string $slug, array $files): void {
    $zip = new ZipArchive();
    assertPluginZipFixture($zip->open($path, ZipArchive::CREATE | ZipArchive::EXCL) === true, 'Cannot open fixture ZIP.');
    foreach ($files as $name => $data) {
        if ($data === null) {
            assertPluginZipFixture($zip->addEmptyDir($slug . '/' . $name), 'Cannot write empty fixture directory.');
        } else {
            assertPluginZipFixture($zip->addFromString($slug . '/' . $name, $data), 'Cannot write fixture file.');
        }
    }
    assertPluginZipFixture($zip->close(), 'Cannot finish fixture ZIP.');
};

$update = static function (string $item, string $zip, string $version, string $type = 'plugin', bool $install = false): array {
    if (!$install) {
        $offer = ['package' => $zip, 'new_version' => $version];
        $offer = $type === 'theme' ? $offer + ['theme' => $item]
            : (object) ($offer + ['id' => $item, 'plugin' => $item, 'slug' => dirname($item)]);
        set_site_transient('update_' . $type . 's', (object) [
            'last_checked' => time(), 'translations' => [], 'response' => [$item => $offer],
        ]);
    }
    $skin = new Automatic_Upgrader_Skin();
    $upgrader = $type === 'theme' ? new Theme_Upgrader($skin) : new Plugin_Upgrader($skin);
    $start = 0.0;
    $elapsed = 0.0;
    $begin = static function ($reply) use (&$start) {
        $start = microtime(true);
        return $reply;
    };
    $finish = static function ($scheduled, object $event) use (&$start, &$elapsed) {
        if ($event->hook === NativePackageCapture::HOOK && $start > 0 && $elapsed === 0.0) {
            $elapsed = microtime(true) - $start;
        }
        return $scheduled;
    };
    add_filter('upgrader_pre_download', $begin, 1);
    add_filter('pre_schedule_event', $finish, 10, 2);
    try {
        $result = $install ? $upgrader->install($zip, ['clear_update_cache' => false])
            : $upgrader->upgrade($item, ['clear_update_cache' => false]);
        $outcome = $skin->result ?? $result;
        assertPluginZipFixture(!is_wp_error($outcome) && !empty($result), is_wp_error($outcome) ? $outcome->get_error_message() : 'WordPress update failed.');
        foreach (['restore_temp_backup', 'delete_temp_backup'] as $method) {
            $priority = has_action('shutdown', [$upgrader, $method]);
            if ($priority !== false) {
                $upgrader->{$method}();
                remove_action('shutdown', [$upgrader, $method], $priority);
            }
        }
    } finally {
        remove_filter('upgrader_pre_download', $begin, 1);
        remove_filter('pre_schedule_event', $finish, 10);
    }
    $status = UpdateCoordinator::status();
    $id = (string) ($status['restore_id'] ?? '');
    assertPluginZipFixture(($status['restore_status'] ?? '') === 'zip_verifying', 'Update did not use the ZIP path.');
    $capture = NativePackageCapture::fromWordPress()->status($id);
    assertPluginZipFixture(($capture['phase'] ?? '') === 'zip_extract' && $capture['items_completed'] === 0, 'Client waited for per-file verification.');
    assertPluginZipFixture(is_int(wp_next_scheduled(NativePackageCapture::HOOK, [$id])) && NativePackageRestore::linkedPoint($id) === '', 'The durable verification job is missing or published early.');
    return [$id, $elapsed];
};

$undo = static function (string $id, int $maxSteps = 45): array {
    for ($attempt = 0; $attempt < 10 && NativePackageRestore::linkedPoint($id) === ''; $attempt++) {
        NativePackageCapture::run($id);
        $status = NativePackageCapture::fromWordPress()->status($id);
        assertPluginZipFixture(($status['status'] ?? '') !== 'failed', (string) ($status['last_error'] ?? 'Verification failed.'));
    }
    $point = NativePackageRestore::linkedPoint($id);
    assertPluginZipFixture($point !== '' && is_array(RestorePointManager::fromWordPress()->completedSetupManifest($point)), 'Background verification did not publish an authenticated restore point.');
    assertPluginZipFixture(UpdateCoordinator::status()['restore_id'] === $point && UpdateCoordinator::status()['restore_status'] === 'created', 'Update status did not switch to the verified restore point.');
    $restore = new SetupScopeRestore();
    $status = $restore->start($point, 'local', 1);
    for ($step = 0; $step < $maxSteps && $status['status'] === 'running'; $step++) {
        $status = $restore->step();
    }
    return $status;
};

FileStorage::fromWordPress()->ensure();
$root = FileStorage::fromWordPress()->baseDir();
$splitVolume = getenv('SHIELDX_ZIP_SPLIT_VOLUME') === '1';
$interruptedPublication = false;
$splitCheck = static function ($oldState, array $state) use (&$interruptedPublication): void {
    $stage = $state['package_cursor']['stage'] ?? [];
    if ($interruptedPublication || ($stage['phase'] ?? '') !== 'publish_on_target_volume' || $stage['target'] !== null) {
        return;
    }
    $target = WP_PLUGIN_DIR . '/zip-fixture/.removed';
    $temporary = dirname($target) . '/.ht-shieldx-restore-' . $stage['name'];
    assertPluginZipFixture(is_file($temporary) && !is_readable($temporary) && !file_exists($target),
        'A staged file was readable or published before its checkpoint.');
    assertPluginZipFixture(link($temporary, $target), 'Could not simulate an interruption immediately after publication.');
    $interruptedPublication = true;
};
if ($splitVolume) {
    $stageDirectory = ScopedLocalFile::stagingDirectory();
    assertPluginZipFixture(ScopedLocalFile::canStageOnTargetVolume($stageDirectory, $root . '/.mount-check', stat($stageDirectory))
        && !ScopedLocalFile::canStageOnTargetVolume($stageDirectory, WP_PLUGIN_DIR . '/.mount-check', stat($stageDirectory)),
        'The separate-volume fixture unexpectedly permits cross-mount publication.');
    add_action('update_option_' . SetupScopeRestore::OPTION, $splitCheck, 10, 2);
}
$old = "<?php\n/* Plugin Name: ZIP Fixture\nVersion: 1.0 */\n";
$new = "<?php\n/* Plugin Name: ZIP Fixture\nVersion: 2.0 */\n";
if (getenv('SHIELDX_ZIP_LOCK_TEST') === '1') {
    require __DIR__ . '/native-plugin-lock-contention.php';
}
$archive($root . '/zip-fixture-old.zip', 'zip-fixture', ['main.php' => $old, '.removed' => 'old bytes', 'empty' => null]);
$archive($root . '/zip-fixture-new.zip', 'zip-fixture', ['main.php' => $new, 'added.txt' => 'new bytes']);
assertPluginZipFixture(unzip_file($root . '/zip-fixture-old.zip', WP_PLUGIN_DIR) === true, 'Cannot seed old test plugin.');
[$id] = $update('zip-fixture/main.php', $root . '/zip-fixture-new.zip', '2.0');
$workspace = $root . '/jobs-v2/native-package/' . hash('sha256', $id);
assertPluginZipFixture(is_file($workspace . '/before.zip') && is_file($workspace . '/intent.zip'), 'ZIP was not saved before install.');
$archiveRestored = '';
$observeRestoreZip = static function ($previous, array $state) use (&$archiveRestored, $root): void {
    $file = $root . '/targeted-file-stage/restore-package-' . $state['restore_id'] . '/zip-tree/wp-content/plugins/zip-fixture/main.php';
    if ($archiveRestored === '' && is_file($file) && !is_link($file)) {
        $archiveRestored = hash_file('sha256', $file);
    }
};
add_action('update_option_' . SetupScopeRestore::OPTION, $observeRestoreZip, 10, 2);
$status = $undo($id);
remove_action('update_option_' . SetupScopeRestore::OPTION, $observeRestoreZip, 10);
remove_action('update_option_' . SetupScopeRestore::OPTION, $splitCheck, 10);
$zipReference = NativePackageCapture::fromWordPress()->reference($id)['rollback_zip'] ?? [];
assertPluginZipFixture(!empty($zipReference['snapshot']) && $archiveRestored === hash('sha256', $old)
    && !is_dir($root . '/targeted-file-stage/restore-package-' . $status['restore_id'] . '/zip-tree'),
    'Rollback did not use the authenticated ZIP or left its plaintext copy behind.');
$directory = WP_PLUGIN_DIR . '/zip-fixture';
assertPluginZipFixture($status['status'] === 'completed' && file_get_contents($directory . '/main.php') === $old
    && file_get_contents($directory . '/.removed') === 'old bytes' && is_dir($directory . '/empty')
    && !file_exists($directory . '/added.txt'), 'Rollback did not recover the complete prior package. ' . wp_json_encode([
        'status' => $status['status'], 'phase' => $status['phase'] ?? '', 'message' => $status['message'] ?? '',
        'files' => array_values(array_diff(scandir($directory) ?: [], ['.', '..'])),
    ]));
if ($splitVolume) {
    assertPluginZipFixture($interruptedPublication && glob($directory . '/.ht-shieldx-restore-*') === [],
        'The restore failed to resume publication or left a staged copy behind.');
    echo "Separate volumes verified. Interrupted publication resumed and cleared the staged file.\n";
}
echo "Native update, deferred verification, and full-folder rollback passed.\n";

$theme = 'zip-theme-fixture';
$themeOld = "/* Theme Name: ZIP Theme Fixture\nVersion: 1.0 */\n";
$themeNew = "/* Theme Name: ZIP Theme Fixture\nVersion: 2.0 */\n";
$archive($root . '/zip-theme-old.zip', $theme, ['style.css' => $themeOld, 'index.php' => '<?php']);
$archive($root . '/zip-theme-new.zip', $theme, ['style.css' => $themeNew, 'index.php' => '<?php', 'added.txt' => 'theme addition']);
assertPluginZipFixture(unzip_file($root . '/zip-theme-old.zip', get_theme_root()) === true, 'Cannot seed the old theme.');
[$themeId] = $update($theme, $root . '/zip-theme-new.zip', '2.0', 'theme');
$themePath = get_theme_root() . '/' . $theme;
assertPluginZipFixture(file_get_contents($themePath . '/style.css') === $themeNew, 'The new theme was not installed.');
$status = $undo($themeId);
assertPluginZipFixture($status['status'] === 'completed' && file_get_contents($themePath . '/style.css') === $themeOld
    && !is_file($themePath . '/added.txt'), 'ZIP-first theme rollback failed. ' . ($status['message'] ?? ''));

$standalone = 'zip-standalone.php';
file_put_contents(WP_PLUGIN_DIR . '/' . $standalone, $old);
$archive($root . '/zip-standalone-new.zip', 'zip-standalone', [$standalone => $new]);
[$standaloneId] = $update($standalone, $root . '/zip-standalone-new.zip', '2.0');
$status = $undo($standaloneId);
assertPluginZipFixture($status['status'] === 'completed'
    && file_get_contents(WP_PLUGIN_DIR . '/' . $standalone) === $old
    && !is_dir(WP_PLUGIN_DIR . '/zip-standalone'), 'ZIP-first single-file plugin rollback failed. ' . ($status['message'] ?? ''));

$archive($root . '/zip-new-install.zip', 'zip-fresh', ['main.php' => $new]);
[$freshId] = $update('zip-fresh/main.php', $root . '/zip-new-install.zip', '2.0', 'plugin', true);
assertPluginZipFixture(is_file(WP_PLUGIN_DIR . '/zip-fresh/main.php'), 'The fresh package was not installed.');
$status = $undo($freshId);
assertPluginZipFixture($status['status'] === 'completed' && !is_dir(WP_PLUGIN_DIR . '/zip-fresh'),
    'ZIP-first fresh install rollback failed. ' . ($status['message'] ?? ''));
echo "Theme, single-file plugin, and fresh installation used deferred ZIP verification and passed rollback.\n";

// With Drive selected the update still needs only the local ZIP. The Drive copy follows and is enough for a rollback.
require_once __DIR__ . '/native-update-fake-drive.php';
$googleSettings = GoogleDriveSettings::fromWordPress();
assertPluginZipFixture($googleSettings->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not initialize the offline Drive fixture.');
$googleSettings->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
$drive = new ShieldXNativeUpdateFakeDrive();
add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
add_action(NativeUpdateRemoteBackup::HOOK, [NativeUpdateRemoteBackup::class, 'advance'], 10, 3);
foreach (['both', 'google'] as $mode) {
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    \ShieldX\Core\RequestCache::clear();
    $slug = 'zip-drive-' . $mode;
    $archive($root . '/' . $slug . '-old.zip', $slug, ['main.php' => $old, '.removed' => 'old bytes', 'empty' => null]);
    $archive($root . '/' . $slug . '-new.zip', $slug, ['main.php' => $new, 'added.txt' => 'new bytes']);
    assertPluginZipFixture(unzip_file($root . '/' . $slug . '-old.zip', WP_PLUGIN_DIR) === true, 'Cannot seed the Drive test plugin.');
    $drive->chunks = [];
    [$driveCapture] = $update($slug . '/main.php', $root . '/' . $slug . '-new.zip', '2.0');
    $installed = WP_PLUGIN_DIR . '/' . $slug;
    assertPluginZipFixture($drive->chunks === [] && file_get_contents($installed . '/main.php') === $new, 'The update waited for Google Drive.');
    for ($i = 0; $i < 20 && NativePackageRestore::linkedPoint($driveCapture) === ''; $i++) {
        NativePackageCapture::run($driveCapture);
    }
    $point = NativePackageRestore::linkedPoint($driveCapture);
    $args = [];
    foreach (_get_cron_array() as $events) {
        foreach ($events[NativeUpdateRemoteBackup::HOOK] ?? [] as $event) {
            $args = ($event['args'][0] ?? '') === $point ? $event['args'] : $args;
        }
    }
    assertPluginZipFixture($point !== '' && $args !== [], 'The verified ZIP backup was not queued for Drive.');
    for ($i = 0; $i < 300 && ($when = wp_next_scheduled(NativeUpdateRemoteBackup::HOOK, $args)) !== false; $i++) {
        wp_unschedule_event($when, NativeUpdateRemoteBackup::HOOK, $args);
        do_action_ref_array(NativeUpdateRemoteBackup::HOOK, $args);
    }
    $sent = SetupRestorePointUpload::fromWordPress(RestorePointManager::PACKAGE_UPDATE)->nativeUpdateStatus($point);
    assertPluginZipFixture(($sent['status'] ?? '') === 'completed' && get_option($args[2], false) === false,
        'The queued ZIP backup did not reach Drive. ' . ($sent['message'] ?? ''));
    // Hide everything local that belongs to this backup.
    $local = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $point;
    assertPluginZipFixture(is_dir($local), 'The upload removed the local copy of an update backup.');
    $capture = NativePackageCapture::fromWordPress();
    $held = array_filter([$local, $root . '/jobs-v2/native-package/' . hash('sha256', $driveCapture)], 'is_dir');
    if (is_dir($root . '/jobs-v2/native-package/' . hash('sha256', $driveCapture))) {
        $reference = $capture->reference($driveCapture);
        $snapshots = [(string) ($reference['rollback_zip']['snapshot'] ?? '')];
        for ($i = 0; $i < $reference['entries']; $i++) {
            $snapshots[] = (string) ($capture->record($driveCapture, $i)['snapshot'] ?? '');
        }
        foreach (array_filter(array_unique($snapshots)) as $snapshot) {
            $held[] = dirname($local) . '/targeted-files/' . $snapshot;
        }
    }
    foreach (array_filter($held, 'is_dir') as $path) {
        assertPluginZipFixture(rename($path, $path . '.fixture-held'), 'Could not hide the local backup.');
    }
    $restore = new SetupScopeRestore();
    $status = $restore->start($point, 'google', 1);
    for ($step = 0; $step < 300 && $status['status'] === 'running'; $step++) {
        $status = $restore->step();
    }
    assertPluginZipFixture($status['status'] === 'completed' && file_get_contents($installed . '/main.php') === $old
        && file_get_contents($installed . '/.removed') === 'old bytes' && is_dir($installed . '/empty') && !file_exists($installed . '/added.txt'),
        'The Drive copy alone could not restore the ZIP backup. ' . ($status['message'] ?? ''));
}
remove_filter('pre_http_request', [$drive, 'respond'], 99);
update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'local'], false);
echo "Updates with Google Drive used the local ZIP, uploaded it afterwards, and restored from Drive alone.\n";

if (is_file('/archives/woocommerce.11.3.1.zip') && is_file('/archives/woocommerce.11.3.2.zip')) {
    assertPluginZipFixture(unzip_file('/archives/woocommerce.11.3.1.zip', WP_PLUGIN_DIR) === true, 'Cannot seed WooCommerce 11.3.1.');
    $fingerprint = static function (string $directory): array {
        $files = [];
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
        foreach ($iterator as $item) {
            $path = $item->getPathname();
            $files[substr($path, strlen($directory) + 1)] = $item->isDir() ? null : hash_file('sha256', $path);
        }
        ksort($files, SORT_STRING);
        return $files;
    };
    $prior = $splitVolume ? $fingerprint(WP_PLUGIN_DIR . '/woocommerce') : [];
    [$woo, $seconds] = $update('woocommerce/woocommerce.php', '/archives/woocommerce.11.3.2.zip', '11.3.2');
    $entry = WP_PLUGIN_DIR . '/woocommerce/woocommerce.php';
    $job = $root . '/jobs-v2/native-package/' . hash('sha256', $woo);
    $zip = new ZipArchive();
    assertPluginZipFixture($zip->open($job . '/before.zip', ZipArchive::CHECKCONS) === true, 'Cannot read the WooCommerce before ZIP.');
    $before = $zip->getFromName('wp-content/plugins/woocommerce/woocommerce.php');
    assertPluginZipFixture(is_string($before) && strpos($before, '11.3.1') !== false, 'WooCommerce before ZIP has the wrong version.');
    assertPluginZipFixture(get_file_data($entry, ['version' => 'Version'])['version'] === '11.3.2', 'WordPress did not publish WooCommerce 11.3.2.');
    printf("WooCommerce 11.3.1 to 11.3.2 native backup gate: %.3f seconds, %d ZIP entries, %d archive bytes.\n", $seconds, $zip->numFiles, filesize($job . '/before.zip'));
    $zip->close();
    assertPluginZipFixture($seconds > 0 && $seconds <= 15, 'WooCommerce exceeded the 15-second backup target in Docker.');
    $deadline = microtime(true) + 300;
    do {
        $when = wp_next_scheduled(NativePackageCapture::HOOK, [$woo]);
        assertPluginZipFixture(is_int($when) && wp_unschedule_event($when, NativePackageCapture::HOOK, [$woo]), 'WooCommerce background work stopped being scheduled.');
        do_action(NativePackageCapture::HOOK, $woo);
        $state = NativePackageCapture::fromWordPress()->status($woo);
        assertPluginZipFixture($state['status'] !== 'failed', (string) ($state['last_error'] ?? 'WooCommerce background verification failed.'));
        $point = NativePackageRestore::linkedPoint($woo);
    } while ($point === '' && microtime(true) < $deadline);
    assertPluginZipFixture($point !== '' && is_array(RestorePointManager::fromWordPress()->completedSetupManifest($point)), 'WooCommerce backup was not published after verification.');
    printf("WooCommerce background worker completed %d records and published a restore point.\n", $state['items_completed']);
    if ($splitVolume) {
        $status = $undo($woo, 12000);
        assertPluginZipFixture($status['status'] === 'completed' && $fingerprint(WP_PLUGIN_DIR . '/woocommerce') === $prior,
            'WooCommerce rollback did not recover the original package. ' . ($status['message'] ?? ''));
        printf("WooCommerce rollback restored all %d original file and directory fingerprints across separate volumes.\n", count($prior));
    }
}
