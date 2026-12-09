<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedWriteConnection;

global $wpdb;
$database = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($database) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $database) !== 1 || $database !== DB_NAME) {
    throw new RuntimeException('This fixture requires an explicitly named disposable shieldx_cas_* database.');
}
$parent = $wpdb;
$originalOptions = (string) $parent->options;
$table = 'wp_shieldx_stale_' . bin2hex(random_bytes(8));
if (preg_match('/^wp_shieldx_stale_[a-f0-9]{16}$/D', $table) !== 1 || preg_match('/^[A-Za-z0-9_]+$/D', $originalOptions) !== 1) {
    throw new RuntimeException('Invalid disposable options table.');
}
$tableSql = '`' . $table . '`';
$option = 'shieldx_audit_database_tables_cache_version';
$connections = [];
$assert = static function (bool $condition, string $message): void {
    if (!$condition) { throw new RuntimeException($message); }
};
$raw = static function () use ($parent, $tableSql, $option): string {
    $value = $parent->get_var($parent->prepare("SELECT option_value FROM {$tableSql} WHERE option_name = %s", $option));
    if (!is_string($value)) { throw new RuntimeException('Could not read fixture version.'); }
    return $value;
};
try {
    if ($parent->query("CREATE TABLE {$tableSql} LIKE `{$originalOptions}`") === false
        || $parent->query("ALTER TABLE {$tableSql} ENGINE=InnoDB") === false
        || $parent->query($parent->prepare("INSERT INTO {$tableSql} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", $option, '3')) !== 1) {
        throw new RuntimeException('Could not create the disposable version row.');
    }
    $parent->options = $table;
    wp_cache_delete($option, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    $stale = get_option($option);
    $assert((string) $stale === '3', 'Could not cache the initial version.');
    for ($i = 0; $i < 2; $i++) {
        $connection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
        $connections[] = $connection;
        $id = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $assert(GuardedCacheInvalidationSql::apply($connection, $table, $id, 'fixture-only-key') === 'applied', 'Dedicated invalidation failed.');
    }
    $assert($raw() === '5', 'The independent invalidations did not both commit.');
    $assert((string) get_option($option) === '3', 'The test did not retain the stale process cache.');
    update_option($option, (int) $stale + 1, false);
    $assert($raw() === '4', 'Expected demonstration of the stale WordPress writer overwriting version 5 with 4.');
    echo "PASS reproduced stale cache version overwrite (3 -> 5 -> 4)\n";
} finally {
    $parent->query('ROLLBACK');
    foreach ($connections as $connection) { $connection->close(); }
    $parent->options = $originalOptions;
    wp_cache_delete($option, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    $parent->query("DROP TABLE IF EXISTS {$tableSql}");
}
