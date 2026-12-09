<?php
declare(strict_types=1);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', true);
require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\ExperimentalGuardedRateFactory;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$original = $wpdb->options;
$table = 'wp_shieldx_observer_' . bin2hex(random_bytes(8));
$tableSql = '`' . $table . '`';
$observer = static function (): void {};
$queryFilter = static function ($query) { return $query; };
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
try {
    if ($wpdb->query("CREATE TABLE {$tableSql} LIKE `{$original}`") === false) { throw new RuntimeException('Fixture table creation failed.'); }
    $wpdb->options = $table;
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    add_filter('updated_option', $observer, 99, 3);
    $assert(add_option('shieldx_fixture_observer', 'before', '', false), 'Ordinary option creation failed.');
    $assert(update_option('shieldx_fixture_observer', 'after', false), 'An unknown observer broke an ordinary option update.');
    $assert($wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$tableSql} WHERE option_name=%s", 'shieldx_fixture_observer')) === 'after', 'The ordinary option update was not persisted.');
    try {
        ExperimentalGuardedRateFactory::supportedEnvironment($table);
        throw new RuntimeException('The guarded workflow accepted an unknown option observer.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'Option hooks are incompatible') === false) { throw $error; }
    }
    $assert(true, 'The guarded workflow rejected the option observer.');
    remove_filter('updated_option', $observer, 99);
    add_filter('query', $queryFilter, 99);
    $assert(update_option('shieldx_fixture_observer', 'final', false), 'An unknown query observer broke an ordinary option update.');
    try {
        ExperimentalGuardedRateFactory::supportedEnvironment($table);
        throw new RuntimeException('The guarded workflow accepted an unknown query observer.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'query filters are unsupported') === false) { throw $error; }
    }
    $assert(true, 'The guarded workflow rejected the query observer.');
    remove_filter('query', $queryFilter, 99);
    wp_using_ext_object_cache(true);
    try {
        $assert(update_option('shieldx_fixture_observer', 'external', false), 'An unsupported cache broke an ordinary option update.');
        try {
            ExperimentalGuardedRateFactory::supportedEnvironment($table);
            throw new RuntimeException('The guarded workflow accepted an external cache.');
        } catch (RuntimeException $error) {
            if (strpos($error->getMessage(), 'standard WordPress database') === false) { throw $error; }
        }
        $assert(true, 'The guarded workflow rejected the external cache.');
    } finally { wp_using_ext_object_cache(false); }
    echo "PASS {$count} atomic cache observer checks\n";
} finally {
    remove_filter('updated_option', $observer, 99);
    remove_filter('query', $queryFilter, 99);
    $wpdb->options = $original;
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    $wpdb->query("DROP TABLE IF EXISTS {$tableSql}");
}
