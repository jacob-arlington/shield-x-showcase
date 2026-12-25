<?php

declare(strict_types=1);

// A site whose wp-content folder is not inside the main site folder. Usage: outside-content-site.php <base> <content folder>
[, $base, $content] = $argv;
define('ABSPATH', $base . '/html/');
define('WP_CONTENT_DIR', $content);
define('WP_PLUGIN_DIR', $content . '/plugins');
define('WPMU_PLUGIN_DIR', $content . '/mu-plugins');
$GLOBALS['shieldx_test_options'] = ['home' => 'http://example.test', 'siteurl' => 'http://example.test'];
require dirname(__DIR__) . '/bootstrap.php';

use ShieldX\Core\FileTypeSettings;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Storage\FileStorage;

$storage = new FileStorage($base . '/storage');
$storage->ensure();
$settings = new RestorePointSettings(['include_database' => false]);
$manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage), '', $settings);
$result = ['outside' => RestorePointManager::foldersOutsideSite()];
foreach ([false, true] as $full) {
    $made = $manager->create('manual', [], 1, false, $full);
    $manifest = json_decode((string) file_get_contents($storage->restoreManifest($made['path'])), true);
    $old = ['snapshot_scope' => 'full_site'] + $manifest;
    unset($old['folders_outside']);
    $result[$full ? 'full' : 'default'] = ['scope' => $manifest['snapshot_scope'], 'message' => $made['message'], 'files' => array_column($manifest['files'], 'relative_path'),
        'old' => RestorePointManager::effectiveScope($old), 'whole' => array_map([RestorePointManager::class, 'copiedWholeFolder'],
            [$manifest, array_diff_key($old, ['whole_folder' => 1]), ['snapshot_scope' => 'important_files']]), 'notice' => RestorePointManager::coverageNotice($manager->details($made['restore_id'])),
        'mode' => $manifest['snapshot_mode'], 'phase' => $full ? '' : $manager->startProgressiveCreate('space', [], 1, false)['stage_label']];
}
$catalog = new ReflectionMethod(BackupStorageManager::class, 'entryScope');
PHP_VERSION_ID < 80100 && $catalog->setAccessible(true);
$result['catalog'] = $catalog->invoke(null, ['snapshot_scope' => 'full_site', 'indexed_files_count' => 5000]);
$result['elsewhere'] = RestorePointManager::effectiveScope(['snapshot_scope' => 'full_site', 'full_root_export' => true, 'root' => $base . '/other']);
echo json_encode($result);
