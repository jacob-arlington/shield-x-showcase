<?php
declare(strict_types=1);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', true);
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\ExperimentalGuardedRateFactory;
use ShieldX\Security\RateLimitSettings;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$table = $wpdb->options;
$checks = 0;
$assert = static function (bool $value, string $message) use (&$checks): void {
    $checks++;
    if (!$value) { throw new RuntimeException($message); }
};
$assert(ExperimentalGuardedRateFactory::supportedEnvironment($table), 'The standard environment was rejected.');
$assert(ExperimentalGuardedRateFactory::restore() instanceof \ShieldX\Maintenance\ExperimentalGuardedRateRestore,
    'The real guarded restore factory did not construct its dependencies.');
try {
    ExperimentalGuardedRateFactory::supportedEnvironment($table . '_other');
    throw new RuntimeException('A different options table was accepted.');
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'standard WordPress database') === false) { throw $error; }
}
$assert(true, 'A different options table was rejected.');
$filter = static function ($value) { return $value; };
add_filter('pre_update_option_' . RateLimitSettings::OPTION_NAME, $filter, 99);
try {
    ExperimentalGuardedRateFactory::supportedEnvironment($table);
    throw new RuntimeException('An unknown rate hook was accepted.');
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'Rate-settings hooks') === false) { throw $error; }
} finally { remove_filter('pre_update_option_' . RateLimitSettings::OPTION_NAME, $filter, 99); }
$assert(true, 'An unknown rate hook was rejected.');
add_filter('query', $filter, 99);
try {
    ExperimentalGuardedRateFactory::supportedEnvironment($table);
    throw new RuntimeException('An unknown query hook was accepted.');
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'query filters are unsupported') === false) { throw $error; }
} finally { remove_filter('query', $filter, 99); }
$assert(true, 'An unknown query hook was rejected.');
wp_using_ext_object_cache(true);
try {
    ExperimentalGuardedRateFactory::supportedEnvironment($table);
    throw new RuntimeException('An external object cache was accepted.');
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'standard WordPress database') === false) { throw $error; }
} finally { wp_using_ext_object_cache(false); }
$assert(true, 'An external cache was rejected.');
echo "PASS {$checks} guarded factory environment checks\n";
