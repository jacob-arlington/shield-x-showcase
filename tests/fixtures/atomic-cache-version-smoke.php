<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\ExperimentalAtomicCacheVersion;
use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedWriteConnection;

global $wpdb;
$database = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($database) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $database) !== 1 || $database !== DB_NAME) {
    throw new RuntimeException('This fixture requires an explicitly named disposable shieldx_cas_* database.');
}
$parent = $wpdb;
$originalOptions = (string) $parent->options;
$table = 'wp_shieldx_version_' . bin2hex(random_bytes(8));
if (preg_match('/^wp_shieldx_version_[a-f0-9]{16}$/D', $table) !== 1 || preg_match('/^[A-Za-z0-9_]+$/D', $originalOptions) !== 1) {
    throw new RuntimeException('Invalid disposable options table.');
}
$tableSql = '`' . $table . '`';
$option = 'shieldx_audit_database_tables_cache_version';
$connections = [];
$checks = 0;
$assert = static function (bool $condition, string $message) use (&$checks): void {
    $checks++;
    if (!$condition) { throw new RuntimeException($message); }
};
$raw = static function () use ($parent, $tableSql, $option): string {
    $value = $parent->get_var($parent->prepare("SELECT option_value FROM {$tableSql} WHERE option_name = %s", $option));
    if (!is_string($value)) { throw new RuntimeException('Could not read fixture version.'); }
    return $value;
};
$snapshot = static function () use ($parent, $tableSql): array {
    $rows = $parent->get_results("SELECT option_name, option_value, autoload FROM {$tableSql} ORDER BY option_name", ARRAY_A);
    if (!is_array($rows) || !empty($parent->last_error)) { throw new RuntimeException('Could not inspect fixture rows.'); }
    return $rows;
};
$externalCacheWasEnabled = wp_using_ext_object_cache();

try {
    if ($externalCacheWasEnabled || $parent->query("CREATE TABLE {$tableSql} LIKE `{$originalOptions}`") === false
        || $parent->query("ALTER TABLE {$tableSql} ENGINE=InnoDB") === false
        || $parent->query($parent->prepare("INSERT INTO {$tableSql} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", $option, '3')) !== 1) {
        throw new RuntimeException('Could not create the fixture under the local process cache.');
    }
    $parent->options = $table;
    wp_cache_delete($option, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    $assert((string) get_option($option) === '3', 'Could not cache the initial version.');
    for ($i = 0; $i < 2; $i++) {
        $connection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
        $connections[] = $connection;
        $id = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $assert(GuardedCacheInvalidationSql::apply($connection, $table, $id, 'fixture-only-key') === 'applied', 'Dedicated invalidation failed.');
    }
    $assert($raw() === '5' && (string) get_option($option) === '3', 'The stale-cache race was not staged.');
    ExperimentalAtomicCacheVersion::increment();
    $assert($raw() === '6', 'The first-party atomic writer did not advance the latest version.');
    $assert((string) get_option($option) === '6', 'The first-party atomic writer did not invalidate the stale cache.');

    if ($parent->query('START TRANSACTION') === false) { throw new RuntimeException('Could not start the parent transaction.'); }
    ExperimentalAtomicCacheVersion::increment();
    $assert($raw() === '7', 'The increment did not participate in the outer transaction.');
    $assert((string) get_option($option) === '7', 'The transactional version was not cached for the rollback check.');
    $assert($parent->query('ROLLBACK') !== false && $raw() === '6', 'The increment committed the outer transaction.');
    $assert((string) get_option($option) === '7', 'Expected to reproduce the process-local stale cache after rollback.');
    wp_cache_delete($option, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');

    $before = $snapshot();
    $optionFilter = static function ($value) { return $value; };
    add_filter('pre_option_' . $option, $optionFilter);
    try {
        ExperimentalAtomicCacheVersion::requireCompatibleHooks();
        ExperimentalAtomicCacheVersion::increment();
        throw new RuntimeException('An unknown option filter was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'Option hooks are incompatible') === false) { throw $error; }
    } finally { remove_filter('pre_option_' . $option, $optionFilter); }
    $assert($snapshot() === $before, 'A rejected option filter modified the table.');

    $queryFilter = static function ($query) { return $query; };
    add_filter('query', $queryFilter, 99);
    try {
        ExperimentalAtomicCacheVersion::requireCompatibleHooks();
        ExperimentalAtomicCacheVersion::increment();
        throw new RuntimeException('An unknown query filter was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'query filters are incompatible') === false) { throw $error; }
    } finally { remove_filter('query', $queryFilter, 99); }
    $assert($snapshot() === $before, 'A rejected query filter modified the table.');

    wp_using_ext_object_cache(true);
    try {
        ExperimentalAtomicCacheVersion::increment();
        throw new RuntimeException('A persistent object cache was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'standard local WordPress database and cache') === false) { throw $error; }
    } finally { wp_using_ext_object_cache(false); }
    $assert($snapshot() === $before, 'A rejected persistent cache modified the table.');

    if ($parent->query("ALTER TABLE {$tableSql} ENGINE=MyISAM") === false) { throw new RuntimeException('Could not prepare a MyISAM table.'); }
    $beforeMyisam = $snapshot();
    try {
        ExperimentalAtomicCacheVersion::increment();
        throw new RuntimeException('A nontransactional table was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'requires a transactional table') === false) { throw $error; }
    }
    $assert($snapshot() === $beforeMyisam, 'A rejected MyISAM table was changed.');
    echo "PASS {$checks} direct first-party cache-version checks\n";
} finally {
    wp_using_ext_object_cache($externalCacheWasEnabled);
    $parent->query('ROLLBACK');
    foreach ($connections as $connection) { $connection->close(); }
    $parent->options = $originalOptions;
    wp_cache_delete($option, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    $parent->query("DROP TABLE IF EXISTS {$tableSql}");
}
