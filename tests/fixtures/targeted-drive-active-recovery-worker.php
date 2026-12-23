<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';
require dirname(__DIR__) . '/unit/ExperimentalTargetedDriveTest.php';

use ShieldX\Maintenance\ExperimentalTargetedDrive;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Storage\FileStorage;
use ShieldX\Tests\FakeTargetedReceiptDrive;

define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
$base = $argv[1];
$id = $argv[2];
$files = json_decode((string) file_get_contents($argv[3]), true);
if (!is_array($files)) { throw new RuntimeException('The fake remote snapshot is invalid.'); }
$provider = new FakeTargetedReceiptDrive();
$provider->restoreSnapshot($files);
$original = new FileStorage($base . '/storage');
$copy = new FileStorage($base . '/copy-storage');
$journal = new TargetedOptionJournal($copy, 'test-secret');
$catalog = new TargetedReceiptCatalog($copy, 'test-secret', $journal->siteIdentity());
$jobs = new GuardedWriteJob($copy, $base . '/site', 'scope', 'test-secret', $base . '/site');
$fence = new TargetedMutationFence($original, $base . '/site', 'scope', 'test-secret', $base . '/site');
$worker = new ExperimentalTargetedDrive($copy, $journal, $catalog, $fence, $provider, 'test-secret', 'folder', static function (callable $operation) { return $operation(); }, $jobs);
$job = $worker->startRecoveryDownload($id)['id'];
for ($i = 0; $i < 1000; $i++) {
    if ($worker->step($job)['status'] === 'completed') { echo "completed\n"; exit(0); }
}
throw new RuntimeException('The active-owner recovery transfer did not finish.');
