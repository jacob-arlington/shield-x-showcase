<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';
require __DIR__ . '/v3-catalog-drain-fixture.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || site_url() !== 'http://127.0.0.1:18106') { throw new RuntimeException('This is not the disposable cleanup browser site.'); }

use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\ExperimentalBackupCatalog;
use ShieldX\Storage\FileStorage;

global $wpdb;
wp_set_current_user(1);
if (!current_user_can('manage_options')) { throw new RuntimeException('Fixture administrator is unavailable.'); }
$storage = FileStorage::fromWordPress();
$storage->ensure();
$pins = new ArchivePinRegistry($storage, wp_salt('auth'));
$catalog = new ExperimentalBackupCatalog($storage, $pins, wp_salt('auth'), ABSPATH);
$catalog->initialize(wp_create_nonce('shieldx_initialize_v3_backup_catalog'), shieldx_fixture_catalog_drain($catalog));
$manager = new DatabaseBackupManager($wpdb, $storage);
$sign = new ReflectionMethod(DatabaseBackupManager::class, 'signPayload');
$sign->setAccessible(true);
$ids = getenv('V3_CLEANUP_EXTRA') === '1'
    ? ['db-20200103-000000-' . str_repeat('c', 32)]
    : ['db-20200101-000000-' . str_repeat('a', 32), 'db-20200102-000000-' . str_repeat('b', 32)];
foreach ($ids as $id) {
    $page = json_encode([['id' => '1']]);
    $part = 'parts/table-000000-page-000000000000.json';
    $manifest = ['backup_id' => $id, 'format' => 'shieldx-db-json-v2', 'row_export_mode' => 'complete',
        'truncated_tables' => 0, 'warning_count' => 0, 'table_count' => 1, 'rows_exported' => 1,
        'tables' => [['name' => 'wp_fixture', 'create_sql' => 'CREATE TABLE wp_fixture (id int)', 'rows_exported' => 1,
            'pages' => [['path' => $part, 'bytes' => strlen($page), 'rows' => 1, 'sha256' => hash('sha256', $page)]]]]];
    $manifest['signature'] = ['alg' => 'hmac-sha256-parts-v1', 'value' => $sign->invoke($manager, $manifest)];
    $zip = new ZipArchive();
    if ($zip->open($storage->baseDir() . '/db-backups/' . $id . '.zip', ZipArchive::CREATE | ZipArchive::EXCL) !== true) { throw new RuntimeException('Fixture archive already exists.'); }
    $zip->addFromString($id . '.json', json_encode($manifest));
    $zip->addFromString($part, $page);
    $zip->close();
    file_put_contents($storage->baseDir() . '/db-backups/' . $id . '.meta.json', json_encode([
        'backup_id' => $id, 'setup_restore_id' => '', 'table_count' => 1, 'rows_exported' => 1, 'warning_count' => 0,
    ]));
    $pins->withExclusiveLock(static function () use ($catalog, $id): void { $catalog->append('database', $id, 'all'); });
}
echo 'Seeded ' . count($ids) . " local indexed test archives.\n";
