<?php
declare(strict_types=1);

require '/var/www/html/wp-load.php';
require_once '/var/www/html/wp-content/plugins/xerotact-shield-x-security/includes/Maintenance/TargetedWriteConnection.php';

if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This fixture must run only against the isolated test database.');
}

global $wpdb;
$table = 'shieldx_write_test_' . bin2hex(random_bytes(8));
$parent = $wpdb;
$writer = null;
$observer = null;
try {
    if ($parent->query("CREATE TABLE `{$table}` (id INT PRIMARY KEY) ENGINE=InnoDB") === false) {
        throw new RuntimeException('Could not create isolated test table.');
    }
    $writer = new ShieldX\Maintenance\TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $observer = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $parent->suppress_errors(true);
    $writer->suppress_errors(true);
    $observer->suppress_errors(true);
    if (!$writer->ready || !$observer->ready || $writer->query('SET autocommit = 1') === false
        || $parent->query('START TRANSACTION') === false
        || $parent->query("INSERT INTO `{$table}` (id) VALUES (1)") !== 1
        || $writer->query("INSERT INTO `{$table}` (id) VALUES (2)") !== 1) {
        throw new RuntimeException('Could not establish independent write test.');
    }
    $rows = $observer->get_col("SELECT id FROM `{$table}` ORDER BY id");
    if ($rows !== ['2'] || $parent->query('ROLLBACK') === false
        || $observer->get_col("SELECT id FROM `{$table}` ORDER BY id") !== ['2']) {
        throw new RuntimeException('The outer transaction was committed or the independent write was lost.');
    }
    if ($writer->query('SELECT * FROM shieldx_nonexistent_connection_test') !== false || !$writer->hasFailedQuery()) {
        throw new RuntimeException('The connection did not retain its query failure.');
    }
    $id = (int) $writer->get_var('SELECT CONNECTION_ID()');
    if ($id < 1 || $observer->query('KILL CONNECTION ' . $id) === false
        || $writer->query('SELECT 1') !== false || $writer->db_connect(false) !== false || !$writer->hasFailedQuery()) {
        throw new RuntimeException('The connection unexpectedly retried after disconnect.');
    }
    echo "PASS: independent commit, outer rollback, sticky failure, and no reconnect.\n";
} finally {
    $parent->query('ROLLBACK');
    if ($writer instanceof wpdb) {
        $writer->close();
    }
    if ($observer instanceof wpdb) {
        remove_filter('query', [$observer, 'remove_placeholder_escape'], 0);
        $observer->close();
    }
    $parent->query("DROP TABLE IF EXISTS `{$table}`");
}
