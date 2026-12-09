<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Security\RateLimitOptionStore;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test only runs against the disposable fixture database.');
}
$oldTable = $wpdb->options;
$table = 'wp_shieldx_proof_' . bin2hex(random_bytes(8));
$sqlTable = '`' . $table . '`';
$trigger = 'shieldx_proof_' . bin2hex(random_bytes(8));
$expected = ['exists' => false, 'raw' => null, 'autoload' => null];
$desired = serialize(['request_limit' => 121]);
$job = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
$key = 'fixture-key';
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
$open = static function (): TargetedWriteConnection {
    $connection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $connection->suppress_errors(true);
    if (empty($connection->ready)) { throw new RuntimeException('Fixture connection failed.'); }
    return $connection;
};
try {
    if ($wpdb->query("CREATE TABLE {$sqlTable} LIKE `{$oldTable}`") === false) {
        throw new RuntimeException('Fixture table creation failed.');
    }
    $wpdb->options = $table;
    $connection = $open();
    $session = $connection->reserveForGuardedWrite();
    $marker = GuardedCacheInvalidationSql::rateCommitMarker($table, $job, $key, $expected, $desired);
    $digest = GuardedCacheInvalidationSql::rateIntentDigest($table, $expected, $desired, $key);
    $assert(strlen($digest) === 64, 'The intent digest is invalid.');
    $assert($digest !== GuardedCacheInvalidationSql::rateIntentDigest($table, $expected, serialize(['request_limit' => 122]), $key), 'Different desired bytes shared a digest.');
    $assert($digest !== GuardedCacheInvalidationSql::rateIntentDigest($table, $expected, $desired, 'other-key'), 'A different key shared a digest.');
    $assert(!RateLimitOptionStore::committedMarkerExists($session, $marker), 'An absent marker was treated as committed.');
    try {
        $assert(GuardedCacheInvalidationSql::applyRate($connection, $table, $job, $key, $expected, $desired) === 'applied', 'The transaction did not commit.');
    } finally { $connection->close(); }
    $assert(RateLimitOptionStore::committedMarkerExists($session, $marker), 'The committed marker was not verified independently.');
    $used = $open();
    try {
        $used->reserveForGuardedWrite();
        $used->query('SELECT 1');
        try {
            GuardedCacheInvalidationSql::applyRate($used, $table, $job, $key, $expected, $desired);
            throw new RuntimeException('The reserved session accepted an intervening query.');
        } catch (RuntimeException $error) {
            if (strpos($error->getMessage(), 'not pristine') === false) { throw $error; }
        }
    } finally { $used->close(); }
    $assert(true, 'An intervening query invalidated the reservation.');
    $wrong = $marker;
    $wrong['value'] = str_repeat('0', 64);
    try {
        RateLimitOptionStore::committedMarkerExists($session, $wrong);
        throw new RuntimeException('A wrong marker was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'marker is invalid') === false) { throw $error; }
    }
    $assert(true, 'Wrong marker was rejected.');
    $filter = static function ($query) { return $query; };
    add_filter('query', $filter, 99);
    try {
        RateLimitOptionStore::committedMarkerExists($session, $marker);
        throw new RuntimeException('An unknown query filter was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'query filters are unsupported') === false) { throw $error; }
    } finally { remove_filter('query', $filter, 99); }
    $assert(true, 'Unknown query filter was rejected.');
    if ($wpdb->query("CREATE TRIGGER `{$trigger}` BEFORE INSERT ON {$sqlTable} FOR EACH ROW SET NEW.option_value = NEW.option_value") === false) {
        throw new RuntimeException('Could not stage the fixture trigger.');
    }
    $connection = $open();
    try {
        GuardedCacheInvalidationSql::applyRate($connection, $table, 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)), $key, $expected, $desired);
        throw new RuntimeException('A trigger was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'triggers cannot be verified') === false) { throw $error; }
    } finally { $connection->close(); }
    $assert(true, 'Table trigger was rejected.');
    $wpdb->query("DROP TRIGGER `{$trigger}`");
    $current = ['exists' => true, 'raw' => $desired, 'autoload' => 'off'];
    $deleteJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $deleteMarker = GuardedCacheInvalidationSql::rateDeleteCommitMarker($table, $deleteJob, $key, $current);
    $deleteDigest = GuardedCacheInvalidationSql::rateDeleteIntentDigest($table, $current, $key);
    $assert($deleteDigest !== GuardedCacheInvalidationSql::rateIntentDigest($table, $current, serialize([]), $key), 'Deletion and an empty option shared a digest.');
    $deleteConnection = $open();
    $deleteSession = $deleteConnection->reserveForGuardedWrite();
    try {
        $assert(GuardedCacheInvalidationSql::applyRateDelete($deleteConnection, $table, $deleteJob, $key, $current) === 'applied', 'Guarded deletion did not apply.');
    } finally { $deleteConnection->close(); }
    $assert(RateLimitOptionStore::committedMarkerExists($deleteSession, $deleteMarker), 'Guarded deletion was not proven committed.');
    $assert(RateLimitOptionStore::read()['exists'] === false, 'The guarded deletion left the option behind.');
    echo "PASS {$count} guarded rate commit proof checks\n";
} finally {
    $wpdb->options = $oldTable;
    $wpdb->query("DROP TRIGGER IF EXISTS `{$trigger}`");
    $wpdb->query("DROP TABLE IF EXISTS {$sqlTable}");
}
