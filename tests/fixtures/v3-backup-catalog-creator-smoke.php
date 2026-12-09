<?php

declare(strict_types=1);

define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_V3_BACKUP_CATALOG', true);
require '/var/www/html/wp-load.php';
require __DIR__ . '/v3-catalog-drain-fixture.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\ExperimentalBackupCatalog;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Storage\DurableJobStore;
use ShieldX\Storage\FileStorage;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$base = '/tmp/shieldx-v3-creator-' . bin2hex(random_bytes(10));
$storage = new FileStorage($base);
$storage->ensure();
$table = $wpdb->prefix . 'shieldx_cat_' . bin2hex(random_bytes(5));
$databaseId = '';
$fullDatabaseId = '';
$restoreId = '';
$anchorName = '';
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void { $count++; if (!$ok) { throw new RuntimeException($message); } };
try {
    $manager = new DatabaseBackupManager($wpdb, $storage);
    $blocked = $manager->startProgressiveBackup([], 0, false);
    $assert(empty($blocked['ok']) && empty($blocked['backup_id']), 'An uninitialized catalog allowed a backup job.');
    wp_set_current_user(1);
    if (!current_user_can('manage_options')) { throw new RuntimeException('The disposable fixture administrator is unavailable.'); }
    $pins = new ArchivePinRegistry($storage, wp_salt('auth'));
    $catalog = new ExperimentalBackupCatalog($storage, $pins, wp_salt('auth'), ABSPATH);
    $catalog->initialize(wp_create_nonce('shieldx_initialize_v3_backup_catalog'), shieldx_fixture_catalog_drain($catalog));
    $anchor = new ReflectionMethod(ExperimentalBackupCatalog::class, 'anchorName');
    $anchor->setAccessible(true);
    $anchorName = $anchor->invoke($catalog);
    if ($wpdb->query("CREATE TABLE `{$table}` (id int NOT NULL PRIMARY KEY) ENGINE=InnoDB") === false) { throw new RuntimeException('Fixture table creation failed.'); }
    $job = $manager->startProgressiveBackup([$table], 0, false);
    $databaseId = (string) ($job['backup_id'] ?? '');
    $assert(!empty($job['ok']) && $databaseId !== '', 'A registered database backup did not start.');
    $pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($catalog, $databaseId, $assert): void {
        $assert($catalog->contains('database', $databaseId) && !$catalog->isFullDatabase($databaseId), 'Selected-table archive scope was not registered.');
    });
    $full = $manager->startProgressiveBackup([], 0, false);
    $fullDatabaseId = (string) ($full['backup_id'] ?? '');
    $assert(!empty($full['ok']) && $fullDatabaseId !== '', 'A full database backup did not start.');
    $pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($catalog, $fullDatabaseId, $assert): void {
        $assert($catalog->isFullDatabase($fullDatabaseId), 'Full database scope was not registered.');
    });
    $restore = new RestorePointManager($storage, $manager, ABSPATH, new RestorePointSettings(['enabled' => true, 'include_database' => false]));
    $point = $restore->startProgressiveCreate('fixture', ['wp-config.php'], 1, false);
    $restoreId = (string) ($point['restore_id'] ?? '');
    $assert(!empty($point['ok']) && $restoreId !== '', 'A registered restore point did not start.');
    $pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($catalog, $restoreId, $assert): void {
        $assert($catalog->contains('restore', $restoreId), 'The new restore point was not registered.');
    });
    $old = $manager->runProgressiveBackupBatch('db-20200101-000000-' . str_repeat('c', 32));
    $assert(empty($old['ok']) && strpos((string) ($old['message'] ?? ''), 'not registered') !== false,
        'An unindexed earlier backup job was allowed to resume.');
    echo "PASS {$count} v3 catalog creator checks\n";
} finally {
    if ($databaseId !== '') { (new DurableJobStore())->delete('database_backup', $databaseId); }
    if ($fullDatabaseId !== '') { (new DurableJobStore())->delete('database_backup', $fullDatabaseId); }
    if ($restoreId !== '') { (new DurableJobStore())->delete('restore_point', $restoreId); }
    if ($anchorName !== '') { delete_option($anchorName); }
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $storage->remove();
}
