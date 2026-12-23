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

$key = 'scanner-postcommit-fixture-key';
if (getenv('SHIELDX_SCANNER_POSTCOMMIT_CHILD') === '1') {
    $base = (string) getenv('SHIELDX_SCANNER_POSTCOMMIT_BASE');
    $prefix = (string) getenv('SHIELDX_SCANNER_POSTCOMMIT_PREFIX');
    $storage = new FileStorage($base);
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-postcommit', $key, ABSPATH);
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-postcommit');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $job = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $id = $journal->prepare($prefix . 'shieldx_threats', ['id' => '7'], ['id' => '7', 'status' => 'active'],
        ['status' => 'resolved'], ['status' => 0], $job, $fence->current());
    $db = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $db->suppress_errors(true);
    $session = $db->reserveForGuardedWrite();
    $journal->bindWriter($id, $session, $fence->current(), $token, $fence, static function (callable $operation) { return $operation(); });
    echo json_encode(['receipt' => $id, 'token' => $token, 'session' => $session['id']]) . "\n";
    flush();
    $writer->commit($id, $token, $db, static function (callable $operation) { return $operation(); });
    throw new RuntimeException('The post-commit child did not stop.');
}

$base = '/tmp/shieldx-scanner-postcommit-' . bin2hex(random_bytes(8));
$prefix = 'wp_scpost_' . bin2hex(random_bytes(5)) . '_';
$table = $prefix . 'shieldx_threats';
$storage = new FileStorage($base);
$storage->ensure();
$proc = null;
$pipes = [];
$writerSession = 0;
$version = '';
$marker = '';
try {
    if ($wpdb->query("CREATE TABLE `{$table}` (id BIGINT UNSIGNED PRIMARY KEY, status VARCHAR(32)) ENGINE=InnoDB") === false
        || $wpdb->query("INSERT INTO `{$table}` VALUES (7, 'active')") === false) {
        throw new RuntimeException('The isolated post-commit fixture could not be created.');
    }
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-postcommit', $key, ABSPATH);
    $fence->initialize();
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-postcommit');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $version = $writer->versionName($table, ['id' => '7'], 'status');
    $sourcePath = (new ReflectionClass(ExperimentalScannerRowTransaction::class))->getFileName();
    $source = is_string($sourcePath) ? file_get_contents($sourcePath) : false;
    $needle = '$this->writeTransaction($db, $record, $binding);';
    if (!is_string($source) || substr_count($source, $needle) !== 1) {
        throw new RuntimeException('The disposable crash injection point is unavailable.');
    }
    $patched = str_replace($needle, $needle . "\n            echo \"AFTER_COMMIT\\n\"; flush(); posix_kill(getmypid(), 19);", $source);
    $copy = $base . '/postcommit-fixture-class.php';
    $bootstrap = $base . '/postcommit-fixture-bootstrap.php';
    $journalSourcePath = (new ReflectionClass(ExperimentalScannerRowJournal::class))->getFileName();
    if (file_put_contents($copy, $patched, LOCK_EX) !== strlen($patched)
        || !is_string($journalSourcePath)
        || file_put_contents($bootstrap, "<?php\nrequire_once '/var/www/html/wp-load.php';\nrequire_once " . var_export($journalSourcePath, true)
            . ";\nrequire_once " . var_export($copy, true) . ";\n", LOCK_EX) === false) {
        throw new RuntimeException('The disposable crash fixture could not be created.');
    }
    $environment = getenv();
    $environment['SHIELDX_SCANNER_POSTCOMMIT_CHILD'] = '1';
    $environment['SHIELDX_SCANNER_POSTCOMMIT_BASE'] = $base;
    $environment['SHIELDX_SCANNER_POSTCOMMIT_PREFIX'] = $prefix;
    $proc = proc_open(['php', '-d', 'auto_prepend_file=' . $bootstrap, __FILE__],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $environment);
    if (!is_resource($proc)) { throw new RuntimeException('The post-commit process could not start.'); }
    fclose($pipes[0]);
    stream_set_timeout($pipes[1], 10);
    $info = json_decode((string) fgets($pipes[1]), true);
    if (!is_array($info) || !is_int($info['session'] ?? null) || !is_string($info['receipt'] ?? null)
        || !is_string($info['token'] ?? null) || trim((string) fgets($pipes[1])) !== 'AFTER_COMMIT') {
        throw new RuntimeException('The scanner writer did not stop after committing.');
    }
    $writerSession = $info['session'];
    $binding = $journal->readWriter($info['receipt'], $info['token']);
    $marker = $binding['marker']['name'];
    proc_terminate($proc, 9);
    proc_close($proc);
    $proc = null;
    if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $writerSession)) > 0) {
        $wpdb->query('KILL CONNECTION ' . (int) $writerSession);
    }
    for ($attempt = 0; $attempt < 80; $attempt++) {
        if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $writerSession)) === 0) { break; }
        usleep(100000);
    }
    if ((int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $writerSession)) !== 0
        || $wpdb->get_var("SELECT status FROM `{$table}` WHERE id = 7") !== 'resolved'
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $marker)) !== $binding['marker']['value']
        || $journal->hasCommittedWriter($info['receipt'], $info['token'])) {
        throw new RuntimeException('The post-commit crash state was not preserved.');
    }
    $writerSession = 0;
    try {
        $fence->current();
        throw new RuntimeException('The interrupted commit must retain its lease until reconciliation.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'active') === false) { throw $error; }
    }
    $result = $writer->reconcileCommitted($info['receipt'], $info['token'], static function (callable $operation) { return $operation(); });
    if (($result['status'] ?? '') !== 'committed' || !$journal->hasCommittedWriter($info['receipt'], $info['token'])) {
        throw new RuntimeException('The committed scanner transaction could not be reconciled.');
    }
    $fence->current();
    echo "PASS post-commit killed scanner writer reconciles only from its durable marker and closed session\n";
} finally {
    if (is_resource($proc)) { proc_terminate($proc, 9); proc_close($proc); }
    foreach ($pipes as $pipe) { if (is_resource($pipe)) { fclose($pipe); } }
    if ($writerSession > 0 && (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.processlist WHERE ID = %d', $writerSession)) > 0) {
        $wpdb->query('KILL CONNECTION ' . (int) $writerSession);
    }
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    if ($version !== '') { $wpdb->delete($wpdb->options, ['option_name' => $version]); }
    if ($marker !== '') { $wpdb->delete($wpdb->options, ['option_name' => $marker]); }
    $storage->remove();
}
