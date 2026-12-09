<?php
declare(strict_types=1);

$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require_once '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify'
    || !filter_var(getenv('SHIELDX_SCANNER_OTHER_HOST'), FILTER_VALIDATE_IP)) {
    throw new RuntimeException('Two disposable database instances are required.');
}

use ShieldX\Maintenance\ExperimentalScannerRevisionTracker;
use ShieldX\Maintenance\ExperimentalScannerRowJournal;
use ShieldX\Maintenance\ExperimentalScannerRowTransaction;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Storage\FileStorage;

$base = '/tmp/shieldx-scanner-database-identity-' . bin2hex(random_bytes(8));
$storage = new FileStorage($base);
$storage->ensure();
$prefix = 'wp_idcheck_' . bin2hex(random_bytes(5)) . '_';
$table = $prefix . 'shieldx_threats';
$key = 'scanner-database-identity-fixture';
$guard = static function (callable $operation) { return $operation(); };
try {
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-database-identity', $key, ABSPATH);
    $initial = $fence->initialize();
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-database-identity');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $tracker = new ExperimentalScannerRevisionTracker($writer, $fence);
    $foreign = static function (): TargetedWriteConnection {
        $db = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, (string) getenv('SHIELDX_SCANNER_OTHER_HOST'));
        $db->suppress_errors(true);
        return $db;
    };
    $db = $foreign();
    $db->reserveForGuardedWrite();
    try {
        $tracker->updateExisting($db, $table, '7', ['status' => 'active'], ['status' => 'resolved']);
        throw new RuntimeException('A foreign tracker database must be rejected.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'does not match') === false) { throw $error; }
    }
    $job = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $id = $journal->prepare($table, ['id' => '7'], ['id' => '7', 'status' => 'active'], ['status' => 'resolved'], ['status' => 0], $job, $initial);
    $db = $foreign();
    $session = $db->reserveForGuardedWrite();
    $journal->bindWriter($id, $session, $initial, $token, $fence, $guard);
    try {
        $writer->commit($id, $token, $db, $guard);
        throw new RuntimeException('A foreign scanner writer database must be rejected.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'session changed') === false) { throw $error; }
    }
    $state = $fence->snapshot();
    if (($state['active_job_id'] ?? '') !== $job) { throw new RuntimeException('The rejected writer did not retain its recovery lease.'); }
    echo "PASS scanner writer and tracker reject another database instance\n";
} finally { $storage->remove(); }
