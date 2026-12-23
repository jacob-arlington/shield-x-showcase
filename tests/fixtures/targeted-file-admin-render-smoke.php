<?php
declare(strict_types=1);
$suffix = bin2hex(random_bytes(8));
$base = '/tmp/shieldx-file-admin-' . $suffix;
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_STORAGE_DIR', $base . '/shield-x-storage');
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('A disposable test database is required.');
}
global $wpdb;
$relative = 'wp-content/shieldx-file-admin-' . $suffix . '.php';
$target = ABSPATH . $relative;
$id = '';
$ownsStorage = false;
try {
    if (file_exists($target) || file_put_contents($target, 'fixture before') !== strlen('fixture before')) { throw new RuntimeException('Could not create disposable file.'); }
    $storage = \ShieldX\Storage\FileStorage::fromWordPress();
    if ($storage->baseDir() !== SHIELDX_STORAGE_DIR) { throw new RuntimeException('The disposable storage override was not accepted.'); }
    $ownsStorage = true;
    $storage->ensure();
    $catalog = \ShieldX\Maintenance\TargetedFileCatalog::fromWordPress();
    $snapshots = new \ShieldX\Maintenance\TargetedFileSnapshot($storage, ABSPATH, (string) wp_salt('auth'), null, $catalog);
    $result = $snapshots->start($relative);
    $id = $result['id'];
    while ($result['status'] !== 'ready') { $result = $snapshots->step($id); }
    wp_set_current_user(1);
    $page = (new ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
    $renderer = new ReflectionMethod($page, 'renderTargetedFileBackups');
    $renderer->setAccessible(true);
    ob_start(); $renderer->invoke($page); $html = (string) ob_get_clean();
    if (strpos($html, $relative) === false || strpos($html, $id) === false || strpos($html, 'Ready') === false
        || strpos($html, 'data-shieldx-file-backup-restore') !== false) { throw new RuntimeException('The gated file backup rendering is incorrect.'); }
    wp_set_current_user(0);
    ob_start(); $renderer->invoke($page); $unprivileged = (string) ob_get_clean();
    if ($unprivileged !== '') { throw new RuntimeException('An unauthenticated user saw the file catalog.'); }
    echo "PASS targeted file backup admin rendering and capability gate\n";
} finally {
    if ($id !== '') {
        $wpdb->delete($wpdb->options, ['option_name' => 'shieldx_targeted_file_' . $id], ['%s']);
    }
    if ($ownsStorage && isset($storage)) { $storage->remove(); }
    if (is_file($target)) { unlink($target); }
    @rmdir($base);
}
