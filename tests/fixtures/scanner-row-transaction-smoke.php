<?php
declare(strict_types=1);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require_once '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This fixture requires the disposable database.');
}
use ShieldX\Maintenance\ExperimentalScannerRowJournal;
use ShieldX\Maintenance\ExperimentalScannerRowTransaction;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Storage\FileStorage;

$base = '/tmp/shieldx-scanner-transaction-' . bin2hex(random_bytes(8));
$storage = new FileStorage($base);
$storage->ensure();
$prefix = 'wp_scanfixture_' . bin2hex(random_bytes(5)) . '_';
$table = $prefix . 'shieldx_threats';
$autoTable = $prefix . 'shieldx_files';
$key = 'scanner-fixture-key';
$id = '7';
$receiptId = '';
$binding = [];
$inverseBinding = [];
$version = '';
$extraMarkers = [];
$extraVersions = [];
try {
    if ($wpdb->query("CREATE TABLE `{$table}` (id BIGINT UNSIGNED PRIMARY KEY, status VARCHAR(32), description TEXT) ENGINE=InnoDB") === false
        || $wpdb->query("INSERT INTO `{$table}` VALUES (7, 'active', 'untouched')") === false) {
        throw new RuntimeException('The scanner fixture table could not be created.');
    }
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-fixture', $key, ABSPATH);
    $fence->initialize();
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-fixture');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $job = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $receiptId = $journal->prepare($table, ['id' => $id], ['id' => $id, 'status' => 'active', 'description' => 'untouched'],
        ['status' => 'resolved'], ['status' => 0], $job, $fence->current());
    $connection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $connection->suppress_errors(true);
    $session = $connection->reserveForGuardedWrite();
    $binding = $journal->bindWriter($receiptId, $session, $fence->current(), $token, $fence, static function (callable $operation) { return $operation(); });
    $version = $writer->versionName($table, ['id' => $id], 'status');
    $result = $writer->commit($receiptId, $token, $connection, static function (callable $operation) { return $operation(); });
    $row = $wpdb->get_row("SELECT status, description FROM `{$table}` WHERE id = 7", ARRAY_A);
    if (($result['status'] ?? '') !== 'committed' || !$journal->hasCommittedWriter($receiptId, $token)
        || !is_array($row) || $row['status'] !== 'resolved' || $row['description'] !== 'untouched'
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $version)) !== '1') {
        throw new RuntimeException('The scanner row or independent commit proof did not verify.');
    }
    $fence->current();
    $wpdb->update($table, ['description' => 'later unrelated'], ['id' => 7]);
    $current = $wpdb->get_row("SELECT * FROM `{$table}` WHERE id = 7", ARRAY_A);
    $undoJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $undoToken = bin2hex(random_bytes(32));
    $inverseId = $writer->prepareInverse($receiptId, $token, $current, ['status' => 1], $undoJob);
    $undoConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $undoConnection->suppress_errors(true);
    $inverseBinding = $journal->bindWriter($inverseId, $undoConnection->reserveForGuardedWrite(), $fence->current(), $undoToken, $fence, static function (callable $operation) { return $operation(); });
    $undo = $writer->commit($inverseId, $undoToken, $undoConnection, static function (callable $operation) { return $operation(); });
    $after = $wpdb->get_row("SELECT status, description FROM `{$table}` WHERE id = 7", ARRAY_A);
    if (($undo['status'] ?? '') !== 'committed' || $after['status'] !== 'active' || $after['description'] !== 'later unrelated'
        || !$journal->hasCommittedWriter($inverseId, $undoToken)) {
        throw new RuntimeException('Scanner inverse restore did not preserve the unrelated later column.');
    }
    try {
        $writer->prepareInverse($receiptId, $token, ['id' => '7', 'status' => 'resolved'], ['status' => 2], $undoJob);
        throw new RuntimeException('A later revision must not permit restoring the original receipt.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed') === false) { throw $error; }
    }
    $createdRow = ['id' => '8', 'status' => 'active', 'description' => 'created'];
    $versions = ['status' => 0, 'description' => 0, '__exists' => 0];
    foreach ($versions as $column => $_) { $extraVersions[] = $writer->versionName($table, ['id' => '8'], $column); }
    $createJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $createToken = bin2hex(random_bytes(32));
    $createId = $journal->prepareExistenceChange($table, ['id' => '8'], null, $createdRow, $versions, $createJob, $fence->current());
    $createConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $createConnection->suppress_errors(true);
    $createBinding = $journal->bindWriter($createId, $createConnection->reserveForGuardedWrite(), $fence->current(), $createToken, $fence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $createBinding['marker']['name'];
    $writer->commit($createId, $createToken, $createConnection, static function (callable $operation) { return $operation(); });
    $created = $wpdb->get_row("SELECT * FROM `{$table}` WHERE id = 8", ARRAY_A);
    if ($created !== $createdRow) { throw new RuntimeException('The previously absent row was not created.'); }

    $deleteJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $deleteToken = bin2hex(random_bytes(32));
    $deleteId = $writer->prepareExistenceInverse($createId, $createToken, $created, array_fill_keys(array_keys($versions), 1), $deleteJob);
    $deleteConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $deleteConnection->suppress_errors(true);
    $deleteBinding = $journal->bindWriter($deleteId, $deleteConnection->reserveForGuardedWrite(), $fence->current(), $deleteToken, $fence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $deleteBinding['marker']['name'];
    $writer->commit($deleteId, $deleteToken, $deleteConnection, static function (callable $operation) { return $operation(); });
    if ($wpdb->get_row("SELECT * FROM `{$table}` WHERE id = 8", ARRAY_A) !== null) {
        throw new RuntimeException('The created row was not removed during inverse restore.');
    }

    $reinstateJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $reinstateToken = bin2hex(random_bytes(32));
    $reinstateId = $writer->prepareExistenceInverse($deleteId, $deleteToken, null, array_fill_keys(array_keys($versions), 2), $reinstateJob);
    $reinstateConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $reinstateConnection->suppress_errors(true);
    $reinstateBinding = $journal->bindWriter($reinstateId, $reinstateConnection->reserveForGuardedWrite(), $fence->current(), $reinstateToken, $fence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $reinstateBinding['marker']['name'];
    $writer->commit($reinstateId, $reinstateToken, $reinstateConnection, static function (callable $operation) { return $operation(); });
    if ($wpdb->get_row("SELECT * FROM `{$table}` WHERE id = 8", ARRAY_A) !== $createdRow) {
        throw new RuntimeException('The deleted row was not restored from its inverse receipt.');
    }
    try {
        $writer->prepareExistenceInverse($createId, $createToken, $createdRow, array_fill_keys(array_keys($versions), 3), $deleteJob);
        throw new RuntimeException('A later row revision must prevent deleting the row.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed') === false) { throw $error; }
    }
    $parentJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $parentToken = bin2hex(random_bytes(32));
    $parentFence = $fence->current();
    $childOne = $journal->prepare($table, ['id' => '7'], ['id' => '7', 'status' => 'active'], ['status' => 'resolved'], ['status' => 2], $parentJob, $parentFence);
    $childTwo = $journal->prepare($table, ['id' => '8'], ['id' => '8', 'status' => 'active'], ['status' => 'resolved'], ['status' => 3], $parentJob, $parentFence);
    $stray = $journal->prepare($table, ['id' => '7'], ['id' => '7', 'status' => 'active'], ['status' => 'ignored'], ['status' => 2], $parentJob, $parentFence);
    $strayIndependent = $journal->prepare($table, ['id' => '7'], ['id' => '7', 'status' => 'active'], ['status' => 'ignored'], ['status' => 2], $parentJob, $parentFence);
    $strayConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $strayConnection->suppress_errors(true);
    $straySession = $strayConnection->reserveForGuardedWrite();
    $strayBinding = $journal->bindWriter($stray, $straySession, $parentFence, $parentToken, $fence, static function (callable $operation) { return $operation(); });
    $independentConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $independentConnection->suppress_errors(true);
    $independentSession = $independentConnection->reserveForGuardedWrite();
    $independentBinding = $journal->bindWriter($strayIndependent, $independentSession, $parentFence, $parentToken, $fence, static function (callable $operation) { return $operation(); });
    $writer->prepareParent($parentJob, $parentToken, $parentFence, [$childOne, $childTwo], static function (callable $operation) { return $operation(); });
    $writer->prepareParent($parentJob, $parentToken, $parentFence, [$childOne, $childTwo], static function (callable $operation) { return $operation(); });
    $firstConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $secondConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $firstConnection->suppress_errors(true);
    $secondConnection->suppress_errors(true);
    $firstBinding = $journal->bindWriter($childOne, $firstConnection->reserveForGuardedWrite(), $parentFence, $parentToken, $fence, static function (callable $operation) { return $operation(); });
    $writer->prepareParent($parentJob, $parentToken, $parentFence, [$childOne, $childTwo], static function (callable $operation) { return $operation(); });
    try {
        $writer->prepareParent($parentJob, $parentToken, $parentFence, [$childOne, $stray], static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A prepared parent must not change its scope.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'different scanner parent') === false) { throw $error; }
    }
    try {
        $writer->reconcileCommitted($childOne, $parentToken, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A child must not reconcile and release a parent independently.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'parent-owned') === false) { throw $error; }
    }
    $fence->current();
    $parentPath = $base . '/restore-points/targeted-scanner-rows/parent-' . hash_hmac('sha256', $parentJob, $key) . '/parent.enc';
    $parentCipher = file_get_contents($parentPath);
    if (!is_string($parentCipher) || strpos($parentCipher, $childOne) !== false) { throw new RuntimeException('The scanner parent is not private.'); }
    file_put_contents($parentPath, 'corrupt');
    try {
        $journal->assertParentChild($parentJob, $parentToken, $childOne, $parentFence);
        throw new RuntimeException('A corrupt parent must not authorize a child.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'authentication') === false) { throw $error; }
    } finally { file_put_contents($parentPath, $parentCipher); }
    try {
        $writer->commit($strayIndependent, $parentToken, $independentConnection, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A child must not commit and release a parent independently.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'parent-owned') === false) { throw $error; }
    }
    if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $independentSession['id'])) !== 0
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $independentBinding['marker']['name'])) !== null) {
        throw new RuntimeException('The independently rejected child was not closed cleanly.');
    }
    $extraMarkers[] = $firstBinding['marker']['name'];
    $rejectedConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $rejectedConnection->suppress_errors(true);
    $rejectedSession = $rejectedConnection->reserveForGuardedWrite();
    try {
        $writer->commitUnderOwnedLease($childOne, bin2hex(random_bytes(32)), $rejectedConnection,
            static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A wrong owner must not access a scanner receipt.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'authentication') === false) { throw $error; }
    }
    if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $rejectedSession['id'])) !== 0) {
        throw new RuntimeException('An unowned rejected scanner session remained open.');
    }
    $fence->beginGuardedWrite($parentFence, $parentJob, $parentToken);
    try {
        $journal->bindWriter($childTwo, $firstBinding['session'], $parentFence, bin2hex(random_bytes(32)), $fence, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A different administrator token must not bind an active child.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'owner cannot be verified') === false) { throw $error; }
    }
    $secondBinding = $journal->bindWriter($childTwo, $secondConnection->reserveForGuardedWrite(), $parentFence, $parentToken, $fence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $secondBinding['marker']['name'];
    try {
        $writer->commitUnderOwnedLease($stray, $parentToken, $strayConnection, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A child excluded from the parent must not write.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'not authorized') === false) { throw $error; }
    }
    if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $straySession['id'])) !== 0
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $strayBinding['marker']['name'])) !== null) {
        throw new RuntimeException('The excluded child was not closed cleanly.');
    }
    $writer->commitUnderOwnedLease($childOne, $parentToken, $firstConnection, static function (callable $operation) { return $operation(); });
    $reconciled = $writer->reconcileUnderOwnedLease($childOne, $parentToken, static function (callable $operation) { return $operation(); });
    if (($reconciled['status'] ?? '') !== 'committed') { throw new RuntimeException('The owned child could not be reconciled.'); }
    try {
        $fence->current();
        throw new RuntimeException('A child commit released its parent lease.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'active') === false) { throw $error; }
    }
    try {
        $writer->finishParent($parentJob, $parentToken, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('An incomplete parent must retain its lease.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'terminal') === false) { throw $error; }
    }
    $writer->commitUnderOwnedLease($childTwo, $parentToken, $secondConnection, static function (callable $operation) { return $operation(); });
    $writer->finishParent($parentJob, $parentToken, static function (callable $operation) { return $operation(); });
    $staleFence = $fence->current();
    $staleJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $staleId = $journal->prepare($table, ['id' => '7'], ['id' => '7', 'status' => 'resolved'],
        ['status' => 'active'], ['status' => 3], $staleJob, $staleFence);
    $staleToken = bin2hex(random_bytes(32));
    $staleConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $staleConnection->suppress_errors(true);
    $staleSession = $staleConnection->reserveForGuardedWrite();
    $staleBinding = $journal->bindWriter($staleId, $staleSession, $staleFence, $staleToken, $fence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $staleBinding['marker']['name'];
    $fence->withMutation(static function (): void {});
    try {
        $journal->bindWriter($staleId, $firstBinding['session'], $fence->current(), bin2hex(random_bytes(32)), $fence, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A broad mutation must invalidate the captured scanner receipt.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'invalidated') === false) { throw $error; }
    }
    try {
        $writer->commit($staleId, $staleToken, $staleConnection, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('A writer bound to a stale epoch must not commit.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'invalidated') === false) { throw $error; }
    }
    if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $staleSession['id'])) !== 0
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $staleBinding['marker']['name'])) !== null) {
        throw new RuntimeException('The stale writer was not closed cleanly.');
    }
    try {
        $writer->prepareInverse($childOne, $parentToken, ['id' => '7', 'status' => 'resolved'], ['status' => 3], $staleJob);
        throw new RuntimeException('A broad mutation must invalidate the earlier scanner restore.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'invalidated') === false) { throw $error; }
    }
    if ($wpdb->get_var("SELECT status FROM `{$table}` WHERE id = 7") !== 'resolved') {
        throw new RuntimeException('Stale scanner recovery changed the row.');
    }
    $conflictJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $conflictToken = bin2hex(random_bytes(32));
    $conflictId = $journal->prepare($table, ['id' => '7'], ['id' => '7', 'status' => 'resolved'],
        ['status' => 'active'], ['status' => 3], $conflictJob, $fence->current());
    $conflictConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $conflictConnection->suppress_errors(true);
    $conflictBinding = $journal->bindWriter($conflictId, $conflictConnection->reserveForGuardedWrite(), $fence->current(), $conflictToken, $fence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $conflictBinding['marker']['name'];
    $wpdb->update($table, ['status' => 'ignored'], ['id' => 7]);
    try {
        $writer->commit($conflictId, $conflictToken, $conflictConnection, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('The conflicting row was overwritten.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed') === false) { throw $error; }
    }
    if ($wpdb->get_var("SELECT status FROM `{$table}` WHERE id = 7") !== 'ignored'
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $conflictBinding['marker']['name'])) !== null
        || $journal->hasCommittedWriter($conflictId, $conflictToken)) {
        throw new RuntimeException('The conflicting write was not safely rolled back.');
    }
    try {
        $fence->current();
        throw new RuntimeException('The uncertain conflict must retain its mutation lease.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'active') === false) { throw $error; }
    }
    if ($wpdb->query("CREATE TABLE `{$autoTable}` (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, status VARCHAR(32)) ENGINE=InnoDB") === false) {
        throw new RuntimeException('The scanner auto-increment fixture could not be created.');
    }
    $autoFence = new TargetedMutationFence($storage, ABSPATH, 'scanner-auto-fixture', $key, ABSPATH);
    $autoFence->initialize();
    $autoWriter = new ExperimentalScannerRowTransaction($journal, $autoFence, $prefix, $key);
    if ($wpdb->query("INSERT INTO `{$autoTable}` (id, status) VALUES (5, 'active')") !== 1) {
        throw new RuntimeException('The scanner auto-increment row could not be seeded.');
    }
    $autoUpdateJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $autoUpdateToken = bin2hex(random_bytes(32));
    $autoUpdateId = $journal->prepare($autoTable, ['id' => '5'], ['id' => '5', 'status' => 'active'],
        ['status' => 'resolved'], ['status' => 0], $autoUpdateJob, $autoFence->current());
    $autoUpdateConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $autoUpdateConnection->suppress_errors(true);
    $autoUpdateBinding = $journal->bindWriter($autoUpdateId, $autoUpdateConnection->reserveForGuardedWrite(), $autoFence->current(),
        $autoUpdateToken, $autoFence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $autoUpdateBinding['marker']['name'];
    $extraVersions[] = $autoWriter->versionName($autoTable, ['id' => '5'], 'status');
    $autoWriter->commit($autoUpdateId, $autoUpdateToken, $autoUpdateConnection, static function (callable $operation) { return $operation(); });
    if ($wpdb->get_var("SELECT status FROM `{$autoTable}` WHERE id = 5") !== 'resolved') {
        throw new RuntimeException('An existing auto-increment scanner row was not updated.');
    }
    $autoJob = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $autoToken = bin2hex(random_bytes(32));
    $autoId = $journal->prepareExistenceChange($autoTable, ['id' => '9'], null, ['id' => '9', 'status' => 'active'],
        ['status' => 0, '__exists' => 0], $autoJob, $autoFence->current());
    $autoConnection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $autoConnection->suppress_errors(true);
    $autoBinding = $journal->bindWriter($autoId, $autoConnection->reserveForGuardedWrite(), $autoFence->current(), $autoToken, $autoFence, static function (callable $operation) { return $operation(); });
    $extraMarkers[] = $autoBinding['marker']['name'];
    try {
        $autoWriter->commit($autoId, $autoToken, $autoConnection, static function (callable $operation) { return $operation(); });
        throw new RuntimeException('Auto-increment creation must remain unsupported.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'sequence handling') === false) { throw $error; }
    }
    if ($wpdb->get_var("SELECT COUNT(*) FROM `{$autoTable}` WHERE id = 9") !== '0') {
        throw new RuntimeException('The unsupported auto-increment target was changed.');
    }
    echo "PASS scanner row commit, inverse restore, create/delete restore and conflict checks\n";
} finally {
    if ($version !== '') { $wpdb->delete($wpdb->options, ['option_name' => $version]); }
    if (isset($binding['marker']['name'])) { $wpdb->delete($wpdb->options, ['option_name' => $binding['marker']['name']]); }
    if (isset($inverseBinding['marker']['name'])) { $wpdb->delete($wpdb->options, ['option_name' => $inverseBinding['marker']['name']]); }
    foreach ($extraMarkers as $name) { $wpdb->delete($wpdb->options, ['option_name' => $name]); }
    foreach ($extraVersions as $name) { $wpdb->delete($wpdb->options, ['option_name' => $name]); }
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $wpdb->query("DROP TABLE IF EXISTS `{$autoTable}`");
    $storage->remove();
}
