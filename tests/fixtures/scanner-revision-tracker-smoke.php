<?php
declare(strict_types=1);

$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require_once '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This fixture requires the disposable database.');
}

use ShieldX\Maintenance\ExperimentalScannerRevisionTracker;
use ShieldX\Maintenance\ExperimentalScannerRowJournal;
use ShieldX\Maintenance\ExperimentalScannerRowTransaction;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Storage\FileStorage;

$base = '/tmp/shieldx-scanner-tracker-' . bin2hex(random_bytes(8));
$prefix = 'wp_sctrack_' . bin2hex(random_bytes(5)) . '_';
$table = $prefix . 'shieldx_threats';
$storage = new FileStorage($base);
$storage->ensure();
$key = 'scanner-tracker-fixture-key';
$names = [];
$markers = [];
$connection = static function (): TargetedWriteConnection {
    $db = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $db->suppress_errors(true);
    $db->reserveForGuardedWrite();
    return $db;
};
$guard = static function (callable $operation) { return $operation(); };
try {
    if ($wpdb->query("CREATE TABLE `{$table}` (id BIGINT UNSIGNED PRIMARY KEY, status VARCHAR(32), description TEXT, resolved_by BIGINT NULL) ENGINE=InnoDB") === false
        || $wpdb->query("INSERT INTO `{$table}` VALUES (7, 'active', 'original', NULL), (8, 'resolved', 'private', 42)") !== 2) {
        throw new RuntimeException('The scanner tracker fixture could not be created.');
    }
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-tracker', $key, ABSPATH);
    $initial = $fence->initialize();
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-tracker');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $tracker = new ExperimentalScannerRevisionTracker($writer, $fence);
    $statusName = $writer->versionName($table, ['id' => '7'], 'status');
    $descriptionName = $writer->versionName($table, ['id' => '7'], 'description');
    $privacyName = $writer->versionName($table, ['id' => '8'], 'resolved_by');
    $names = [$statusName, $descriptionName, $privacyName];
    $capture = $tracker->registerAndRead($connection(), $table, '7', ['status'], $initial, $guard);
    if (($capture['versions']['status'] ?? null) !== 0 || ($capture['row']['status'] ?? '') !== 'active') {
        throw new RuntimeException('The selected scanner field was not registered atomically.');
    }
    $job = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $receipt = $journal->prepare($table, ['id' => '7'], $capture['row'], ['status' => 'resolved'], $capture['versions'], $job, $initial);
    $db = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $db->suppress_errors(true);
    $binding = $journal->bindWriter($receipt, $db->reserveForGuardedWrite(), $initial, $token, $fence, $guard);
    $markers[] = $binding['marker']['name'];
    $writer->commit($receipt, $token, $db, $guard);
    $tracker->updateExisting($connection(), $table, '7', ['description' => 'original'], ['description' => 'later']);
    if ($wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $descriptionName)) !== null) {
        throw new RuntimeException('An unrelated untracked scanner field created a revision.');
    }
    $row = $wpdb->get_row("SELECT * FROM `{$table}` WHERE id = 7", ARRAY_A);
    if ($journal->previewRestoreColumns($receipt, $row, ['status' => 1]) !== ['status' => 'active']) {
        throw new RuntimeException('An unrelated scanner edit blocked the scoped restore.');
    }
    $tracker->updateExisting($connection(), $table, '7', ['status' => 'resolved'], ['status' => 'ignored']);
    $tracker->updateExisting($connection(), $table, '7', ['status' => 'ignored'], ['status' => 'resolved']);
    if ($wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $statusName)) !== '3') {
        throw new RuntimeException('The scanner change-and-revert did not advance its tracked revision.');
    }
    try {
        $journal->previewRestoreColumns($receipt, $wpdb->get_row("SELECT * FROM `{$table}` WHERE id = 7", ARRAY_A), ['status' => 3]);
        throw new RuntimeException('A change-and-revert must invalidate the restore.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed') === false) { throw $error; }
    }
    $privacy = $tracker->registerAndRead($connection(), $table, '8', ['resolved_by'], $fence->current(), $guard);
    if (($privacy['versions']['resolved_by'] ?? null) !== 0) { throw new RuntimeException('The privacy test revision was not registered.'); }
    $pathsBefore = glob($base . '/restore-points/targeted-scanner-rows/*');
    $tracker->updateExisting($connection(), $table, '8', ['resolved_by' => '42'], ['resolved_by' => null]);
    $pathsAfter = glob($base . '/restore-points/targeted-scanner-rows/*');
    if ($wpdb->get_var("SELECT resolved_by FROM `{$table}` WHERE id = 8") !== null
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $privacyName)) !== '1'
        || $pathsBefore !== $pathsAfter) {
        throw new RuntimeException('An erasure-like update did not advance its existing revision without another backup.');
    }
    try {
        $tracker->updateExisting($connection(), $table, '7', ['status' => 'wrong'], ['status' => 'active']);
        throw new RuntimeException('A stale observed scanner update was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed') === false) { throw $error; }
    }
    echo "PASS sparse scanner revision registration, unrelated edits, ABA conflicts and erasure-like updates\n";
} finally {
    foreach (array_merge($names, $markers) as $name) { $wpdb->delete($wpdb->options, ['option_name' => $name]); }
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $storage->remove();
}
