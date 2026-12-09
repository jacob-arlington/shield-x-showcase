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

$key = 'scanner-revision-race-fixture';
$role = (string) getenv('SHIELDX_SCANNER_REVISION_RACE_ROLE');
if ($role !== '') {
    $base = (string) getenv('SHIELDX_SCANNER_REVISION_RACE_BASE');
    $prefix = (string) getenv('SHIELDX_SCANNER_REVISION_RACE_PREFIX');
    $storage = new FileStorage($base);
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-revision-race', $key, ABSPATH);
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-revision-race');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $tracker = new ExperimentalScannerRevisionTracker($writer, $fence);
    $db = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $db->suppress_errors(true);
    $session = $db->reserveForGuardedWrite();
    if ($role === 'capture') {
        $result = $tracker->registerAndRead($db, $prefix . 'shieldx_threats', '7', ['status'], $fence->current(),
            static function (callable $operation) { return $operation(); });
        if (($result['versions']['status'] ?? null) !== 0 || ($result['row']['status'] ?? null) !== 'active') {
            throw new RuntimeException('The initial scanner capture is invalid.');
        }
        echo "CAPTURED\n";
        exit(0);
    }
    echo 'WRITER_SESSION=' . $session['id'] . "\n";
    flush();
    $result = $tracker->updateExisting($db, $prefix . 'shieldx_threats', '7', ['status' => 'active'], ['status' => 'resolved']);
    if (($result['status'] ?? '') !== 'updated') { throw new RuntimeException('The ordinary writer did not complete.'); }
    echo "UPDATED\n";
    exit(0);
}

$base = '/tmp/shieldx-scanner-registration-race-' . bin2hex(random_bytes(8));
$prefix = 'wp_scrace_' . bin2hex(random_bytes(5)) . '_';
$table = $prefix . 'shieldx_threats';
$storage = new FileStorage($base);
$storage->ensure();
$processes = [];
$pipes = [];
$name = '';
try {
    if ($wpdb->query("CREATE TABLE `{$table}` (id BIGINT UNSIGNED PRIMARY KEY, status VARCHAR(32)) ENGINE=InnoDB") === false
        || $wpdb->query("INSERT INTO `{$table}` VALUES (7, 'active')") !== 1) {
        throw new RuntimeException('The registration race table could not be created.');
    }
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-revision-race', $key, ABSPATH);
    $fence->initialize();
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-revision-race');
    $writer = new ExperimentalScannerRowTransaction($journal, $fence, $prefix, $key);
    $name = $writer->versionName($table, ['id' => '7'], 'status');
    $sourcePath = (new ReflectionClass(ExperimentalScannerRevisionTracker::class))->getFileName();
    $source = is_string($sourcePath) ? file_get_contents($sourcePath) : false;
    $needle = '$row = $this->lockedRow($db, $table, $id);';
    if (!is_string($source) || substr_count($source, $needle) !== 2) { throw new RuntimeException('The disposable registration pause point is unavailable.'); }
    $pos = strpos($source, $needle);
    $patched = substr_replace($source, $needle . "\n                        echo \"CAPTURE_LOCKED\\n\"; flush(); posix_kill(getmypid(), 19);", $pos, strlen($needle));
    $copy = $base . '/registration-race-fixture-class.php';
    $bootstrap = $base . '/registration-race-fixture-bootstrap.php';
    if (file_put_contents($copy, $patched, LOCK_EX) !== strlen($patched)
        || file_put_contents($bootstrap, "<?php\nrequire_once '/var/www/html/wp-load.php';\nrequire_once " . var_export($copy, true) . ";\n", LOCK_EX) === false) {
        throw new RuntimeException('The registration race fixture could not be created.');
    }
    $env = getenv();
    $env['SHIELDX_SCANNER_REVISION_RACE_BASE'] = $base;
    $env['SHIELDX_SCANNER_REVISION_RACE_PREFIX'] = $prefix;
    $env['SHIELDX_SCANNER_REVISION_RACE_ROLE'] = 'capture';
    $processes['capture'] = proc_open(['php', '-d', 'auto_prepend_file=' . $bootstrap, __FILE__],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes['capture'], null, $env);
    if (!is_resource($processes['capture'])) { throw new RuntimeException('The capturing process could not start.'); }
    fclose($pipes['capture'][0]);
    stream_set_timeout($pipes['capture'][1], 10);
    if (trim((string) fgets($pipes['capture'][1])) !== 'CAPTURE_LOCKED') { throw new RuntimeException('The capture did not lock its row.'); }
    $env['SHIELDX_SCANNER_REVISION_RACE_ROLE'] = 'writer';
    $processes['writer'] = proc_open(['php', __FILE__], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes['writer'], null, $env);
    if (!is_resource($processes['writer'])) { throw new RuntimeException('The ordinary writer could not start.'); }
    fclose($pipes['writer'][0]);
    stream_set_timeout($pipes['writer'][1], 10);
    $sessionLine = trim((string) fgets($pipes['writer'][1]));
    if (preg_match('/^WRITER_SESSION=([1-9][0-9]*)$/D', $sessionLine, $match) !== 1) { throw new RuntimeException('The ordinary writer session is unavailable.'); }
    $waiting = false;
    for ($attempt = 0; $attempt < 80; $attempt++) {
        $query = $wpdb->get_var($wpdb->prepare('SELECT INFO FROM information_schema.processlist WHERE ID = %d', (int) $match[1]));
        if (is_string($query) && strpos($query, "SELECT * FROM `{$table}`") !== false && strpos($query, 'FOR UPDATE') !== false) {
            $waiting = true;
            break;
        }
        usleep(100000);
    }
    if (!$waiting) { throw new RuntimeException('The competing writer did not wait on the captured row.'); }
    $status = proc_get_status($processes['capture']);
    if (empty($status['pid']) || !posix_kill((int) $status['pid'], 18)) { throw new RuntimeException('The capturing process could not resume.'); }
    if (trim((string) fgets($pipes['capture'][1])) !== 'CAPTURED' || trim((string) fgets($pipes['writer'][1])) !== 'UPDATED') {
        throw new RuntimeException('The concurrent scanner operations did not complete.');
    }
    if ($wpdb->get_var("SELECT status FROM `{$table}` WHERE id = 7") !== 'resolved'
        || $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$wpdb->options}` WHERE option_name = %s", $name)) !== '1') {
        throw new RuntimeException('The ordinary write was not registered after the atomic capture.');
    }
    foreach ($processes as $which => $process) {
        foreach ($pipes[$which] as $pipe) { if (is_resource($pipe)) { fclose($pipe); } }
        if (proc_close($process) !== 0) { throw new RuntimeException('A registration race process failed.'); }
        unset($processes[$which]);
    }
    echo "PASS scanner revision registration and concurrent writer are serialized\n";
} finally {
    foreach ($processes as $process) { if (is_resource($process)) { proc_terminate($process, 9); proc_close($process); } }
    foreach ($pipes as $group) { foreach ($group as $pipe) { if (is_resource($pipe)) { fclose($pipe); } } }
    if ($name !== '') { $wpdb->delete($wpdb->options, ['option_name' => $name]); }
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $storage->remove();
}
