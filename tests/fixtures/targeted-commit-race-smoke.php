<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$oldTable = $wpdb->options;
$table = 'wp_shieldx_race_' . bin2hex(random_bytes(8));
$tableSql = '`' . $table . '`';
$writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$writer->suppress_errors(true);
$triggered = false;
$filter = null;
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
try {
    if ($wpdb->query("CREATE TABLE {$tableSql} LIKE `{$oldTable}`") === false) {
        throw new RuntimeException('Fixture table creation failed.');
    }
    $wpdb->options = $table;
    $session = $writer->reserveForGuardedWrite();
    if ($writer->query('START TRANSACTION') === false || $writer->query($writer->prepare(
        "INSERT INTO {$tableSql} (option_name, option_value, autoload) VALUES (%s, %s, 'off')",
        RateLimitSettings::OPTION_NAME, serialize(['request_limit' => 121])
    )) !== 1) {
        throw new RuntimeException('Could not stage an uncommitted rate change.');
    }
    // Commit and close exactly when the observer inspects processlist. A state
    // read before this point would observe the old value and misclassify abort.
    $filter = static function ($query) use ($writer, &$triggered) {
        if (!$triggered && stripos($query, 'information_schema.processlist') !== false) {
            $triggered = true;
            if ($writer->query('COMMIT') === false || !$writer->close()) {
                throw new RuntimeException('Fixture writer could not commit and close.');
            }
        }
        return $query;
    };
    add_filter('query', $filter, 99);
    try {
        RateLimitOptionStore::readCommittedIndependent($session);
        throw new RuntimeException('A query filter was accepted for committed verification.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'query filters are unsupported') === false) { throw $error; }
    }
    $assert(!$triggered, 'A rejected query filter still ran the writer.');
    // Stage the same commit at the processlist boundary, then remove the
    // instrumenting filter before invoking the protected verifier.
    $wpdb->get_results('SELECT ID FROM information_schema.processlist WHERE 1 = 0', ARRAY_A);
    remove_filter('query', $filter, 99);
    $filter = null;
    $proof = RateLimitOptionStore::readCommittedIndependent($session);
    $assert($triggered && $proof['writer_closed'], 'The fixture did not observe a closed writer.');
    $assert($proof['state']['exists'] && $proof['state']['value']['request_limit'] === 121, 'The final committed state was read before the writer closed.');

    // A live session using the alleged old ID must never be reported closed.
    $sameId = RateLimitOptionStore::sessionIdentity();
    $live = RateLimitOptionStore::readCommittedIndependent($sameId);
    $assert(!$live['writer_closed'], 'An extant or reused writer session ID was treated as closed.');
    $wrongServer = $session;
    $wrongServer['host'] .= '-different-replica';
    try {
        RateLimitOptionStore::readCommittedIndependent($wrongServer);
        throw new RuntimeException('A different database host was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'does not match the writing database') === false) { throw $error; }
    }
    $assert(true, 'The different database host was rejected.');
    $wrongReplica = $session;
    $wrongReplica['server_uuid'] = '00000000-0000-0000-0000-000000000000';
    try {
        RateLimitOptionStore::readCommittedIndependent($wrongReplica);
        throw new RuntimeException('A different database instance was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'does not match the writing database') === false) { throw $error; }
    }
    $assert(true, 'A different database instance with the same host was rejected.');
    echo "PASS {$count} targeted commit race checks\n";
} finally {
    if ($filter !== null) { remove_filter('query', $filter, 99); }
    $writer->close();
    $wpdb->options = $oldTable;
    $wpdb->query("DROP TABLE IF EXISTS {$tableSql}");
}
