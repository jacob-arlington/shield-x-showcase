<?php

use ShieldX\Maintenance\PackageUpdateBackup;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeRestore;

defined('SHIELDX_ZIP_FIXTURE') && SHIELDX_ZIP_FIXTURE === true || exit;

// Model the progress dialog's sequential upgrades with a verifier active at item three.
$storage = ScopedLocalFile::stagingDirectory();
$scope = ['base' => 'wp-content/plugins'];
$captures = [];
for ($index = 1; $index <= 9; $index++) {
    $slug = 'lock-fixture-' . $index;
    $file = WP_PLUGIN_DIR . '/' . $slug . '/main.php';
    $zip = $root . '/' . $slug . '.zip';
    assertPluginZipFixture(mkdir(dirname($file)) && file_put_contents($file, $old) === strlen($old), 'Cannot seed bulk fixture.');
    $archive($zip, $slug, ['main.php' => $new]);
    $worker = null;
    if ($index === 3) {
        $script = <<<'PHP'
define('ABSPATH', '/var/www/html/');
require '/plugin/includes/Maintenance/ScopedLocalFile.php';
require '/plugin/includes/Maintenance/PackageUpdateBackup.php';
$lock = ShieldX\Maintenance\PackageUpdateBackup::lock($argv[1], ['base' => 'wp-content/plugins']);
echo "ready\n";
usleep(800000);
fclose($lock);
PHP;
        $worker = proc_open([PHP_BINARY, '-r', $script, $storage], [1 => ['pipe', 'w']], $pipes);
        assertPluginZipFixture(is_resource($worker) && fgets($pipes[1]) === "ready\n", 'Could not hold verifier lock.');
    }
    try {
        [$capture] = $update($slug . '/main.php', $zip, '2.0');
        $captures[$file] = $capture;
        assertPluginZipFixture(file_get_contents($file) === $new, 'Protected update failed.');
    } finally {
        if (is_resource($worker)) {
            fclose($pipes[1]);
            proc_close($worker);
        }
    }
}
foreach ($captures as $capture) {
    ShieldX\Maintenance\NativePackageCapture::run($capture);
    $point = ShieldX\Maintenance\NativePackageRestore::linkedPoint($capture);
    assertPluginZipFixture($point !== '' && is_array(ShieldX\Maintenance\RestorePointManager::fromWordPress()->completedSetupManifest($point)), 'Missing verified bulk restore point.');
}
assertPluginZipFixture(count(array_unique($captures)) === 9, 'Updates reused a capture.');
$third = WP_PLUGIN_DIR . '/lock-fixture-3/main.php';
$restore = new SetupScopeRestore();
$state = $restore->start(ShieldX\Maintenance\NativePackageRestore::linkedPoint($captures[$third]), 'local', 1);
for ($step = 0; $step < 45 && $state['status'] === 'running'; $step++) {
    $state = $restore->step();
}
assertPluginZipFixture($state['status'] === 'completed' && file_get_contents($third) === $old, 'Contended update did not roll back.');
$blocked = false;
$held = PackageUpdateBackup::lock($storage, $scope);
try {
    $archive($root . '/busy.zip', $slug, ['main.php' => $old]);
    $update($slug . '/main.php', $root . '/busy.zip', '3.0');
} catch (RuntimeException $error) {
    $blocked = strpos($error->getMessage(), 'Another operation is using the selected file.') !== false;
} finally {
    fclose($held);
}
assertPluginZipFixture($blocked && file_get_contents($file) === $new, 'Persistent contention must prevent installation.');
echo "Nine protected updates verified, third plugin restored, persistent contention blocked.\n";

// Exercise the same active-plugin bulk path as wp_ajax_update_plugin().
$previousAbort = ignore_user_abort(false);
$screen = $GLOBALS['pagenow'] ?? '';
try {
    $GLOBALS['pagenow'] = 'update.php';
    do_action('check_admin_referer', 'bulk-update-plugins', false);
    do_action('check_admin_referer', 'bulk-update-themes', 1);
    assertPluginZipFixture(!ignore_user_abort(), 'Unrelated or unverified requests received disconnect protection.');
    do_action('check_admin_referer', 'bulk-update-plugins', 1);
    assertPluginZipFixture((bool) ignore_user_abort(), 'Verified bulk update could stop on disconnect.');
} finally {
    $GLOBALS['pagenow'] = $screen;
    ignore_user_abort((bool) $previousAbort);
}
$item = 'lock-fixture-9/main.php';
$active = get_option('active_plugins');
update_option('active_plugins', array_merge($active, [$item]));
$denied = static function ($reply) {
    assertPluginZipFixture(is_file(ABSPATH . '.maintenance'), 'The active plugin did not enter maintenance.');
    return new WP_Error('license_expired', 'Vendor licence expired.');
};
add_filter('upgrader_pre_download', $denied, 1);
try {
    set_site_transient('update_plugins', (object) ['response' => [
        $item => (object) ['package' => $root . '/busy.zip', 'new_version' => '3.0', 'slug' => dirname($item), 'plugin' => $item],
    ], 'last_checked' => time(), 'checked' => [$item => '2.0']]);
    $skin = new WP_Ajax_Upgrader_Skin();
    (new Plugin_Upgrader($skin))->bulk_upgrade([$item], ['clear_update_cache' => false]);
    assertPluginZipFixture($skin->get_errors()->get_error_code() === 'license_expired'
        && !file_exists(ABSPATH . '.maintenance') && file_get_contents($file) === $new,
        'Vendor denial must leave files unchanged and maintenance off.');
} finally {
    remove_filter('upgrader_pre_download', $denied, 1);
    update_option('active_plugins', $active);
}
echo "Active plugin licence denial preserved files and cleared maintenance.\n";
