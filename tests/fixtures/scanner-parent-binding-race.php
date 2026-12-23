<?php
declare(strict_types=1);

$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require_once '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This fixture requires the disposable database.');
}

use ShieldX\Maintenance\ExperimentalScannerRowJournal;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;

$key = 'scanner-parent-race-fixture';
$role = (string) getenv('SHIELDX_SCANNER_PARENT_RACE_ROLE');
if ($role !== '') {
    $base = (string) getenv('SHIELDX_SCANNER_PARENT_RACE_BASE');
    $job = (string) getenv('SHIELDX_SCANNER_PARENT_RACE_JOB');
    $token = (string) getenv('SHIELDX_SCANNER_PARENT_RACE_TOKEN');
    $id = (string) getenv('SHIELDX_SCANNER_PARENT_RACE_ID');
    $storage = new FileStorage($base);
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-parent-race', $key, ABSPATH);
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-parent-race');
    try { $current = $fence->current(); }
    catch (RuntimeException $error) {
        if ($role !== 'binder' || strpos($error->getMessage(), 'busy or unavailable') === false) { throw $error; }
        echo "BIND_BUSY\n";
        exit(0);
    }
    $guard = static function (callable $operation) { return $operation(); };
    if ($role === 'parent') {
        $journal->prepareParent($job, $token, $current, [$id], $fence, $guard);
        echo "PARENT_PUBLISHED\n";
        exit(0);
    }
    $session = ['id' => 12, 'host' => 'fixture', 'server_uuid' => 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
        'port' => 3306, 'account' => 'fixture@localhost', 'database' => 'fixture', 'isolation' => 'REPEATABLE-READ'];
    try {
        $journal->bindWriter($id, $session, $current, $token, $fence, $guard);
        throw new RuntimeException('An excluded child was bound.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'not authorized') === false) { throw $error; }
    }
    echo "BIND_REJECTED\n";
    exit(0);
}

$base = '/tmp/shieldx-scanner-parent-race-' . bin2hex(random_bytes(8));
$storage = new FileStorage($base);
$storage->ensure();
$procs = [];
$pipes = [];
try {
    $fence = new TargetedMutationFence($storage, ABSPATH, 'scanner-parent-race', $key, ABSPATH);
    $initial = $fence->initialize();
    $journal = new ExperimentalScannerRowJournal($storage, $key, 'scanner-parent-race');
    $job = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $first = $journal->prepare('wp_threats', ['id' => '7'], ['id' => '7', 'status' => 'active'],
        ['status' => 'resolved'], ['status' => 0], $job, $initial);
    $excluded = $journal->prepare('wp_threats', ['id' => '8'], ['id' => '8', 'status' => 'active'],
        ['status' => 'resolved'], ['status' => 0], $job, $initial);
    $sourcePath = (new ReflectionClass(ExperimentalScannerRowJournal::class))->getFileName();
    $source = is_string($sourcePath) ? file_get_contents($sourcePath) : false;
    $needle = "        if (!@mkdir(\$path, 0700) || is_link(\$path))";
    if (!is_string($source) || substr_count($source, $needle) !== 1) { throw new RuntimeException('The disposable parent pause point is unavailable.'); }
    $patched = str_replace($needle, "        echo \"PARENT_LOCKED\\n\"; flush(); posix_kill(getmypid(), 19);\n" . $needle, $source);
    $copy = $base . '/parent-race-fixture-class.php';
    $bootstrap = $base . '/parent-race-fixture-bootstrap.php';
    if (file_put_contents($copy, $patched, LOCK_EX) !== strlen($patched)
        || file_put_contents($bootstrap, "<?php\nrequire_once '/var/www/html/wp-load.php';\nrequire_once " . var_export($copy, true) . ";\n", LOCK_EX) === false) {
        throw new RuntimeException('The disposable race fixture could not be created.');
    }
    $environment = getenv();
    $environment['SHIELDX_SCANNER_PARENT_RACE_BASE'] = $base;
    $environment['SHIELDX_SCANNER_PARENT_RACE_JOB'] = $job;
    $environment['SHIELDX_SCANNER_PARENT_RACE_TOKEN'] = $token;
    $environment['SHIELDX_SCANNER_PARENT_RACE_ID'] = $first;
    $environment['SHIELDX_SCANNER_PARENT_RACE_ROLE'] = 'parent';
    $procs['parent'] = proc_open(['php', '-d', 'auto_prepend_file=' . $bootstrap, __FILE__],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes['parent'], null, $environment);
    if (!is_resource($procs['parent'])) { throw new RuntimeException('The parent process could not start.'); }
    fclose($pipes['parent'][0]);
    stream_set_timeout($pipes['parent'][1], 10);
    if (trim((string) fgets($pipes['parent'][1])) !== 'PARENT_LOCKED') { throw new RuntimeException('The parent did not reach its guarded pause.'); }
    $environment['SHIELDX_SCANNER_PARENT_RACE_ROLE'] = 'binder';
    $environment['SHIELDX_SCANNER_PARENT_RACE_ID'] = $excluded;
    $procs['binder'] = proc_open(['php', __FILE__], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes['binder'], null, $environment);
    if (!is_resource($procs['binder'])) { throw new RuntimeException('The competing binder could not start.'); }
    fclose($pipes['binder'][0]);
    stream_set_timeout($pipes['binder'][1], 10);
    if (trim((string) fgets($pipes['binder'][1])) !== 'BIND_BUSY') { throw new RuntimeException('The competing binder did not respect the parent lock.'); }
    foreach ($pipes['binder'] as $pipe) { if (is_resource($pipe)) { fclose($pipe); } }
    if (proc_close($procs['binder']) !== 0) { throw new RuntimeException('The competing binder failed.'); }
    unset($procs['binder'], $pipes['binder']);
    $parentStatus = proc_get_status($procs['parent']);
    if (empty($parentStatus['pid']) || !posix_kill((int) $parentStatus['pid'], 18)) { throw new RuntimeException('The guarded parent could not resume.'); }
    stream_set_timeout($pipes['parent'][1], 10);
    if (trim((string) fgets($pipes['parent'][1])) !== 'PARENT_PUBLISHED') { throw new RuntimeException('The scanner parent was not published.'); }
    $procs['binder'] = proc_open(['php', __FILE__], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes['binder'], null, $environment);
    if (!is_resource($procs['binder'])) { throw new RuntimeException('The competing binder could not retry.'); }
    fclose($pipes['binder'][0]);
    stream_set_timeout($pipes['binder'][1], 10);
    if (trim((string) fgets($pipes['binder'][1])) !== 'BIND_REJECTED') {
        throw new RuntimeException('The parent/binder race did not reject the excluded child.');
    }
    foreach ($procs as $name => $process) {
        foreach ($pipes[$name] as $pipe) { if (is_resource($pipe)) { fclose($pipe); } }
        if (proc_close($process) !== 0) { throw new RuntimeException('A scanner race process failed.'); }
        unset($procs[$name]);
    }
    $fence->current();
    echo "PASS parent publication serializes concurrent child binding\n";
} finally {
    foreach ($procs as $process) { if (is_resource($process)) { proc_terminate($process, 9); proc_close($process); } }
    foreach ($pipes as $group) { foreach ($group as $pipe) { if (is_resource($pipe)) { fclose($pipe); } } }
    $storage->remove();
}
