<?php

declare(strict_types=1);

use ShieldX\Database\SchemaInstaller;
use ShieldX\Scanner\ScanRepository;

if (getenv('WORDPRESS_DB_NAME') !== 'shieldx_schema_fixture') {
    throw new RuntimeException('Run this fixture only in the disposable schema database.');
}
define('WP_INSTALLING', true);
$_SERVER['HTTP_HOST'] = 'localhost';
require '/var/www/html/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
if (DB_NAME !== 'shieldx_schema_fixture') {
    throw new RuntimeException('Unexpected fixture database.');
}
require_once dirname(__DIR__, 2) . '/src/plugin/includes/Database/SetupLock.php';
require_once dirname(__DIR__, 2) . '/src/plugin/includes/Database/SchemaInstaller.php';
require_once dirname(__DIR__, 2) . '/src/plugin/includes/Scanner/ScanRepository.php';

function schemaExpect(bool $met, string $message): void
{
    if (!$met) {
        throw new RuntimeException($message);
    }
}

dbDelta(wp_get_db_schema('all'));
update_option('siteurl', 'http://localhost');
$installer = SchemaInstaller::fromWordPress();
$files = $wpdb->prefix . 'shieldx_files';
$threats = $wpdb->prefix . 'shieldx_threats';
$installer->uninstall();
delete_option(SchemaInstaller::RETRY_OPTION);
update_option('shieldx_schema_version', '11');
foreach ($installer->schemaSql() as $definition) {
    $definition = str_replace(['file_path text NOT NULL,', 'path_digest char(64) NOT NULL,', 'uk_path_digest (path_digest)'],
        ['file_path varchar(500) NOT NULL,', '', 'uk_path (file_path(255))'], $definition);
    dbDelta($definition);
}
$parent = str_repeat('nested/files/', 20);
$first = $parent . 'first.txt';
$second = $parent . 'second.txt';
$short = 'assets/file.txt';
foreach ([$short, $first] as $path) {
    schemaExpect($wpdb->insert($files, ['file_path' => $path, 'file_hash' => hash('sha256', $path), 'engine_version' => 'old']) === 1, 'Old baseline missing.');
}
schemaExpect($wpdb->query($wpdb->prepare('ALTER TABLE %i DROP COLUMN content_hash', $threats)) !== false, 'Fixture drift failed.');
$deny = static function ($sql) use ($threats) {
    if (stripos($sql, 'ALTER TABLE') === 0 && strpos($sql, $threats) !== false && stripos($sql, 'ADD COLUMN content_hash') !== false) {
        return 'ALTER TABLE missing_fixture_table ADD COLUMN fixture_value INTEGER';
    }
    return $sql;
};
add_filter('query', $deny);
$wpdb->suppress_errors(true);
$denyIndexRemoval = static function ($sql) use ($files) {
    return stripos($sql, 'ALTER TABLE') === 0 && strpos($sql, $files) !== false && strpos($sql, 'DROP INDEX uk_path') !== false
        ? 'ALTER TABLE missing_fixture_table DROP INDEX uk_path' : $sql;
};
add_filter('query', $denyIndexRemoval);
$installer->install();
remove_filter('query', $denyIndexRemoval);
schemaExpect($installer->installedVersion() === '11' && $installer->retryStatus() !== [], 'Failed index migration incorrectly marked ready.');
delete_option(SchemaInstaller::RETRY_OPTION);
$installer->install();
remove_filter('query', $deny);
schemaExpect($installer->installedVersion() === '11' && $installer->retryStatus() !== [], 'Partial DDL incorrectly marked ready.');
$repo = new ScanRepository($wpdb);
schemaExpect($repo->fileRecord($first) === null, 'A partially migrated baseline was trusted.');
$installer->install();
schemaExpect($installer->installedVersion() === '11', 'Backoff was ignored.');
delete_option(SchemaInstaller::RETRY_OPTION);
$installer->install();
schemaExpect($installer->installedVersion() === SchemaInstaller::SCHEMA_VERSION, 'Upgrade did not converge: ' . wp_json_encode($installer->retryStatus()));
schemaExpect($repo->fileRecord($short)['file_hash'] === hash('sha256', $short), 'Short historical hash was lost.');
schemaExpect($repo->fileRecord($first)['file_hash'] === '', 'Ambiguous legacy hash was retained.');
$paths = [$first, $second, 'assets/Case.txt', 'assets/case.txt', str_repeat('deep/', 105) . 'file.txt'];
foreach ($paths as $path) {
    $repo->recordFileBaseline(['path' => $path, 'hash' => hash('sha256', $path)]);
}
$records = $repo->fileRecords($paths);
schemaExpect(count($records) === count($paths), 'Distinct baseline paths collided.');
foreach ($paths as $path) {
    schemaExpect($repo->fileRecord($path)['file_hash'] === hash('sha256', $path) && $records[$path]['file_hash'] === hash('sha256', $path), 'Wrong baseline hash.');
}
echo "Schema migration recovered after partial DDL; long, case-distinct, and existing path baselines verified.\n";
