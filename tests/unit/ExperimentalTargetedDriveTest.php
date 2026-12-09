<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ExperimentalTargetedDrive;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Storage\FileStorage;

final class ExperimentalTargetedDriveTest extends TestCase
{
    private $base;
    private $storage;
    private $journal;
    private $catalog;
    private $fence;
    private $provider;
    private $worker;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) { self::markTestSkipped('Requires POSIX durable filesystem operations.'); }
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE')) { define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true); }
        $this->base = sys_get_temp_dir() . '/shieldx-drive-receipt-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site', 0700, true);
        $this->storage = new FileStorage($this->base . '/storage');
        $this->storage->ensure();
        $this->fence = new TargetedMutationFence($this->storage, $this->base . '/site', 'scope', 'test-secret');
        $this->fence->initialize();
        $this->journal = new TargetedOptionJournal($this->storage, 'test-secret');
        $this->catalog = new TargetedReceiptCatalog($this->storage, 'test-secret', $this->journal->siteIdentity());
        $this->provider = new FakeTargetedReceiptDrive();
        $this->worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine']);
    }

    protected function tearDown(): void
    {
        $this->storage->remove();
        @rmdir($this->base . '/site');
        @rmdir($this->base);
    }

    /** @runInSeparateProcess */
    public function testInterruptedUploadAndRemoteRecovery(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $before = $this->journal->exportReceipt($id);
        $job = $this->worker->startUpload($id)['id'];
        (new ArchivePinRegistry($this->storage, 'test-secret'))->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $job): void {
            self::assertTrue($pins->hasPin($id, $job));
        });
        self::assertSame($job, $this->worker->startUpload($id)['id']);
        $this->worker->step($job);
        try {
            $this->worker->step($job);
            self::fail('An ambiguous upload response must pause for a probe.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('interrupted', $error->getMessage());
        }
        $this->worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine']);
        $this->finish($job);
        (new ArchivePinRegistry($this->storage, 'test-secret'))->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $job): void {
            self::assertFalse($pins->hasPin($id, $job));
        });
        self::assertSame('completed', $this->worker->startUpload($id)['status']);
        $record = $this->catalog->find($id);
        self::assertSame($before['generation'], $record['generation']);
        self::assertSame($before['sha256'], $record['remote']['sha256']);
        self::assertSame(strlen($before['receipt']), $record['remote']['bytes']);
        self::assertSame(1, $this->provider->sendCount);
        self::assertGreaterThan(1, $this->provider->downloadCount);
        self::assertSame($id, $this->worker->discover()['items'][0]['restore_id']);
        self::assertTrue($this->worker->discover()['items'][0]['verification_required']);
        unlink($this->base . '/storage/restore-points/targeted-options/' . $id . '/options.receipt');
        $download = $this->worker->startDownload($id)['id'];
        $this->worker->step($download);
        $this->worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine']);
        $this->finish($download);
        self::assertSame($before, $this->journal->exportReceipt($id));
        self::assertSame($before['generation'], $this->catalog->find($id)['generation']);
    }

    /** @runInSeparateProcess */
    public function testStaleReceiptDuringUploadNeverRecordsRemoteCopy(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        $this->worker->step($job);
        $this->fence->withGuard($fence, function () use ($id): void { $this->journal->seal($id, [['exists' => true, 'value' => 'after']]); });
        try {
            $this->worker->step($job);
            self::fail('A stale generation must not be marked as backed up.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed during upload', $error->getMessage());
        }
        self::assertSame([], $this->catalog->find($id));
    }

    /** @runInSeparateProcess */
    public function testAmbiguousDuplicateRemoteObjectIsNotAccepted(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        $this->provider->duplicate();
        try {
            $this->finish($job);
            self::fail('Duplicate remote IDs must not be silently selected.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('Conflicting remote', $error->getMessage());
        }
        self::assertSame([], $this->catalog->find($id));
    }

    /** @runInSeparateProcess */
    public function testFailedRemoteReadbackCannotAcknowledgeBackup(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        self::assertSame('running', $this->worker->step($job)['status']);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        self::assertSame([], $this->catalog->find($id));
        $this->provider->corrupt();
        try {
            $this->finish($job);
            self::fail('A corrupt remote copy must not complete the backup.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('failed remote verification', $error->getMessage());
        }
        self::assertSame([], $this->catalog->find($id));
    }

    /** @runInSeparateProcess */
    public function testTombstoneIsVerifiedBeforeCatalogUpdateAndSurvivesCatalogLoss(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string {
            $id = $this->journal->create('rate_save', [$this->target()], $fence);
            $this->journal->seal($id, [['exists' => true, 'value' => 'after']]);
            return $id;
        });
        $upload = $this->worker->startUpload($id)['id'];
        $this->worker->step($upload);
        try { $this->worker->step($upload); } catch (\RuntimeException $error) {}
        $this->finish($upload);
        try {
            $this->worker->startTombstone($id, false);
            self::fail('Deletion needs explicit confirmation.');
        } catch (\InvalidArgumentException $error) {
            self::assertStringContainsString('Confirm deletion', $error->getMessage());
        }
        $job = $this->worker->startTombstone($id, true)['id'];
        self::assertSame($job, $this->worker->startTombstone($id, true)['id']);
        try {
            $this->worker->startUpload($id);
            self::fail('A receipt reserved for deletion cannot be published again.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('reserved for remote deletion', $error->getMessage());
        }
        $otherJournalHandle = new TargetedOptionJournal($this->storage, 'test-secret');
        try {
            $otherJournalHandle->beginRestore($id, str_repeat('a', 32), []);
            self::fail('A resumable deletion must block concurrent restoration.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('reserved for remote deletion', $error->getMessage());
        }
        $pipes = [];
        $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/targeted-tombstone-restore-worker.php', $this->base . '/storage', $id],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $errors = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), (string) $errors);
        self::assertSame("blocked\n", $output);
        $this->worker->step($job);
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        self::assertFalse($this->catalog->find($id)['tombstone']);
        $this->worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine']);
        $this->finish($job);
        $entry = $this->catalog->find($id);
        self::assertTrue($entry['tombstone']);
        self::assertSame(3, $entry['generation']);
        self::assertSame('completed', $this->worker->step($job)['status']);
        self::assertSame('sealed', $this->journal->read($id)['status']); // Last local copy is retained.

        $otherStorage = new FileStorage($this->base . '/other-storage');
        $otherStorage->ensure();
        $otherJournal = new TargetedOptionJournal($otherStorage, 'test-secret');
        $otherCatalog = new TargetedReceiptCatalog($otherStorage, 'test-secret', $otherJournal->siteIdentity());
        $otherWorker = new ExperimentalTargetedDrive($otherStorage, $otherJournal, $otherCatalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine']);
        $download = $otherWorker->startDownload($id)['id'];
        try {
            for ($i = 0; $i < 1000; $i++) { $otherWorker->step($download); }
            self::fail('The remote tombstone must prevent rehydrating an older generation.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('intentionally deleted', $error->getMessage());
        }
        self::assertSame([], $otherCatalog->find($id));
        $otherStorage->remove();
    }

    /** @runInSeparateProcess */
    public function testTombstoneRequiresTerminalAndVerifiedCopy(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $this->expectException(\RuntimeException::class);
        $this->worker->startTombstone($id, true);
    }

    /** @runInSeparateProcess */
    public function testTombstoneWaitsForOtherPinnedConsumers(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string {
            $id = $this->journal->create('rate_save', [$this->target()], $fence);
            $this->journal->seal($id, [['exists' => true, 'value' => 'after']]);
            return $id;
        });
        $upload = $this->worker->startUpload($id)['id'];
        $this->worker->step($upload);
        try { $this->worker->step($upload); } catch (\RuntimeException $error) {}
        $this->finish($upload);
        $owner = 'job-20261201-120000-' . str_repeat('c', 32);
        $pins = new ArchivePinRegistry($this->storage, 'test-secret');
        $pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($id, $owner): void { $locked->pin($id, $owner, 'restore'); });
        try {
            $this->worker->startTombstone($id, true);
            self::fail('Another pinned consumer must prevent deletion.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('Another operation', $error->getMessage());
        }
        self::assertFileDoesNotExist($this->base . '/storage/restore-points/targeted-options/' . $id . '/remote-tombstone.lease');
        $pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($id, $owner): void { $locked->release($id, $owner); });
        $job = $this->worker->startTombstone($id, true)['id'];
        $this->worker->step($job);
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        $this->finish($job);
        self::assertTrue($this->catalog->find($id)['tombstone']);
    }

    /** @runInSeparateProcess */
    public function testRemoteOutageKeepsTombstoneLeaseUntilResume(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string {
            $id = $this->journal->create('rate_save', [$this->target()], $fence);
            $this->journal->seal($id, [['exists' => true, 'value' => 'after']]);
            return $id;
        });
        $upload = $this->worker->startUpload($id)['id'];
        $this->worker->step($upload);
        try { $this->worker->step($upload); } catch (\RuntimeException $error) {}
        $this->finish($upload);
        $job = $this->worker->startTombstone($id, true)['id'];
        $this->worker->step($job);
        $this->provider->unavailable = true;
        try {
            $this->worker->step($job);
            self::fail('A remote outage must not complete deletion.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('could not be started', $error->getMessage());
        }
        self::assertFalse($this->catalog->find($id)['tombstone']);
        try {
            $this->journal->beginRestore($id, str_repeat('a', 32), []);
            self::fail('The receipt must remain reserved through an outage.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('reserved for remote deletion', $error->getMessage());
        }
        $this->provider->unavailable = false;
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        $this->finish($job);
        self::assertTrue($this->catalog->find($id)['tombstone']);
    }

    /** @runInSeparateProcess */
    public function testRecoveryQuarantineBlocksEachTransferStep(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $blocked = false;
        $worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder',
            static function (callable $operation) use (&$blocked) {
                if ($blocked) { throw new \RuntimeException('Recovery quarantine active.'); }
                return $operation();
            });
        $job = $worker->startUpload($id)['id'];
        $blocked = true;
        try {
            $worker->step($job);
            self::fail('Recovery quarantine must block a running remote job.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('quarantine active', $error->getMessage());
        }
        self::assertSame(0, $this->provider->sendCount);
        self::assertSame([], $this->catalog->find($id));
    }

    /** @runInSeparateProcess */
    public function testMissingActiveJobPinStopsTransfer(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        (new ArchivePinRegistry($this->storage, 'test-secret'))->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $job): void {
            $pins->release($id, $job);
        });
        try {
            $this->worker->step($job);
            self::fail('A job without a durable pin must not transfer.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('no durable pin', $error->getMessage());
        }
        self::assertSame(0, $this->provider->sendCount);
    }

    /** @runInSeparateProcess */
    public function testActualRecoveryVaultQuarantineBlocksRemoteJob(): void
    {
        require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/targeted-quarantine.php.tpl';
        $vault = $this->base . '/storage/test-vault';
        mkdir($vault, 0700);
        $guard = new \ShieldXRecoveryRuntime\TargetedQuarantine($vault, str_repeat('a', 64), $this->base . '/site');
        $guard->initialize();
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$guard, 'withAllowed']);
        $job = $worker->startUpload($id)['id'];
        $guard->latch('job-20261201-120000-' . str_repeat('b', 32));
        try {
            $worker->step($job);
            self::fail('A latched Recovery vault must block remote transfers.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('Recovery quarantine is active', $error->getMessage());
        }
        self::assertSame(0, $this->provider->sendCount);
        self::assertSame([], $this->catalog->find($id));
    }

    /** @runInSeparateProcess */
    public function testStaleFenceAndIncompleteDiscoveryFailClosed(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        $this->finish($job);
        $this->provider->incomplete = true;
        $incomplete = $this->worker->startDownload($id)['id'];
        try {
            $this->worker->step($incomplete);
            $this->worker->step($incomplete);
            self::fail('An incomplete remote listing cannot authorize recovery.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('cyclic or too large', $error->getMessage());
        }
        $this->provider->incomplete = false;
        $download = $this->worker->startDownload($id)['id'];
        $this->fence->withMutation(static function (): void {});
        $this->expectException(\RuntimeException::class);
        $this->worker->step($download);
    }

    /** @runInSeparateProcess */
    public function testTamperedRemoteManifestDoesNotRehydrate(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        $this->finish($job);
        $this->provider->corrupt();
        $path = $this->base . '/storage/restore-points/targeted-options/' . $id . '/options.receipt';
        unlink($path);
        $download = $this->worker->startDownload($id)['id'];
        try {
            $this->finish($download);
            self::fail('A modified encrypted manifest must not be installed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authenticated descriptor', $error->getMessage());
        }
        self::assertFileDoesNotExist($path);
    }

    /** @runInSeparateProcess */
    public function testLeaseAndAuthenticatedJobStateProtectUploads(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        $this->worker->step($job);
        $statePath = $this->base . '/storage/remote-storage/experimental-targeted-jobs/' . $job . '/state';
        self::assertStringNotContainsString('upload_id=secret', (string) file_get_contents($statePath));
        $leaseJob = 'job-20261201-120000-' . str_repeat('a', 32);
        $token = str_repeat('b', 64);
        $this->fence->beginLongMutation($leaseJob, $token);
        try {
            $this->worker->step($job);
            self::fail('An active broad mutation must block remote receipt work.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('broader mutation', $error->getMessage());
        }
        $this->fence->finishLongMutation($leaseJob, $token, static function (): bool { return true; });
        file_put_contents($statePath, 'tampered');
        $this->expectException(\RuntimeException::class);
        $this->worker->step($job);
    }

    /** @runInSeparateProcess */
    public function testNewerManifestAppearingDuringDownloadRejectsOldGeneration(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $first = $this->worker->startUpload($id)['id'];
        $this->worker->step($first);
        try { $this->worker->step($first); } catch (\RuntimeException $error) {}
        $this->finish($first);
        $download = $this->worker->startDownload($id)['id'];
        $this->worker->step($download);
        $this->fence->withGuard($fence, function () use ($id): void { $this->journal->seal($id, [['exists' => true, 'value' => 'after']]); });
        try {
            $this->worker->step($first);
            self::fail('Completion of an earlier generation must not authorize the current receipt.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('no longer matches', $error->getMessage());
        }
        $second = $this->worker->startUpload($id)['id'];
        $this->worker->step($second);
        try { $this->worker->step($second); } catch (\RuntimeException $error) {}
        $this->finish($second);
        try {
            $this->finish($download);
            self::fail('A newer remote generation must prevent importing the earlier receipt.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('newer remote', $error->getMessage());
        }
        self::assertSame(2, $this->journal->exportReceipt($id)['generation']);
    }

    /** @runInSeparateProcess */
    public function testUnfencedReceiptAndOtherSiteCannotBeUsed(): void
    {
        $unfenced = $this->journal->create('rate_save', [$this->target()]);
        try {
            $this->worker->startUpload($unfenced);
            self::fail('A receipt without its capture fence cannot be uploaded.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('current mutation fence', $error->getMessage());
        }
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $job = $this->worker->startUpload($id)['id'];
        $this->worker->step($job);
        try { $this->worker->step($job); } catch (\RuntimeException $error) {}
        $this->finish($job);
        $otherJournal = new TargetedOptionJournal($this->storage, 'test-secret', null, static function (): string { return 'another-site'; });
        $otherCatalog = new TargetedReceiptCatalog($this->storage, 'test-secret', $otherJournal->siteIdentity());
        $other = new ExperimentalTargetedDrive($this->storage, $otherJournal, $otherCatalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine']);
        self::assertSame([], $other->discover()['items']);
        $download = $other->startDownload($id)['id'];
        $this->expectException(\RuntimeException::class);
        $other->step($download);
    }

    public function allowQuarantine(callable $operation)
    {
        return $operation();
    }

    /** @runInSeparateProcess */
    public function testRemoteCopyRehydratesBoundJobAfterLocalLoss(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $jobs = new GuardedWriteJob($this->storage, $this->base . '/site', 'scope', 'test-secret', $this->base . '/site');
        $digest = str_repeat('a', 64);
        $job = $jobs->prepareRate($fence, $id, $digest);
        $jobs->attachCommitMarker($job['id'], ['name' => '_shieldx_cache_inv_' . hash('sha256', $job['id']), 'value' => str_repeat('b', 64)]);
        $session = ['host' => 'fixture', 'server_uuid' => '12345678-1234-1234-1234-123456789abc', 'port' => 3306,
            'id' => 3, 'account' => 'fixture@localhost', 'database' => 'fixture', 'isolation' => 'READ-COMMITTED'];
        $jobs->attachPrimaryIdentity($job['id'], $session);
        $this->journal->bindWriteJob($id, $job['id'], $digest);
        $worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine'], $jobs);
        $upload = $worker->startUpload($id)['id'];
        $worker->step($upload);
        try { $worker->step($upload); } catch (\RuntimeException $error) {}
        for ($i = 0; $i < 1000 && $worker->step($upload)['status'] !== 'completed'; $i++) {}
        $entry = $this->catalog->find($id);
        self::assertSame($job['id'], $entry['remote']['job_id']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/D', $entry['remote']['job_sha256']);
        $this->fence->beginGuardedWrite($fence, $job['id'], $job['token']);
        $otherStorage = new FileStorage($this->base . '/copy-storage');
        $otherStorage->ensure();
        $otherJournal = new TargetedOptionJournal($otherStorage, 'test-secret');
        $otherCatalog = new TargetedReceiptCatalog($otherStorage, 'test-secret', $otherJournal->siteIdentity());
        $otherJobs = new GuardedWriteJob($otherStorage, $this->base . '/site', 'scope', 'test-secret', $this->base . '/site');
        $other = new ExperimentalTargetedDrive($otherStorage, $otherJournal, $otherCatalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine'], $otherJobs);
        try {
            $other->startDownload($id);
            self::fail('Ordinary remote import must not bypass an active lease.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('active', $error->getMessage());
        }
        $remoteState = $this->base . '/fake-remote.json';
        file_put_contents($remoteState, json_encode($this->provider->snapshot()));
        $pipes = [];
        $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/targeted-drive-active-recovery-worker.php', $this->base, $id, $remoteState],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $errors = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), (string) $errors);
        self::assertSame("completed\n", $output);
        unlink($remoteState);
        $restoredJob = $otherJobs->read($job['id']);
        self::assertSame($job['token'], $restoredJob['token']);
        self::assertSame($id, $restoredJob['receipt_id']);
        self::assertArrayNotHasKey('writer_session', $restoredJob);
        self::assertSame($digest, $otherJournal->read($id)['write_job']['intent_digest']);
        self::assertSame($job['id'], $this->fence->snapshot()['active_job_id']);
        $otherStorage->remove();

        $this->fence->finishLongMutation($job['id'], $job['token'], static function (): bool { return true; });
        $this->fence->beginGuardedWrite($fence, $job['id'], str_repeat('f', 64));
        $badStorage = new FileStorage($this->base . '/bad-storage');
        $badStorage->ensure();
        $badJournal = new TargetedOptionJournal($badStorage, 'test-secret');
        $badCatalog = new TargetedReceiptCatalog($badStorage, 'test-secret', $badJournal->siteIdentity());
        $badJobs = new GuardedWriteJob($badStorage, $this->base . '/site', 'scope', 'test-secret', $this->base . '/site');
        $bad = new ExperimentalTargetedDrive($badStorage, $badJournal, $badCatalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine'], $badJobs);
        $download = $bad->startRecoveryDownload($id)['id'];
        try {
            for ($i = 0; $i < 1000; $i++) { $bad->step($download); }
            self::fail('A mismatched active owner token must not permit import.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('guarded owner cannot be verified', $error->getMessage());
        }
        self::assertSame([], $badCatalog->find($id));
        self::assertDirectoryDoesNotExist($this->base . '/bad-storage/restore-points/targeted-options/' . $id);
        $badStorage->remove();
    }

    /** @runInSeparateProcess */
    public function testSealedGenerationIsResumablySynchronizedAfterPreparedCopy(): void
    {
        $fence = $this->fence->current();
        $id = $this->fence->withGuard($fence, function () use ($fence): string { return $this->journal->create('rate_save', [$this->target()], $fence); });
        $jobs = new GuardedWriteJob($this->storage, $this->base . '/site', 'scope', 'test-secret', $this->base . '/site');
        $job = $jobs->prepareRate($fence, $id, str_repeat('a', 64));
        $jobs->attachCommitMarker($job['id'], ['name' => '_shieldx_cache_inv_' . hash('sha256', $job['id']), 'value' => str_repeat('b', 64)]);
        $jobs->attachPrimaryIdentity($job['id'], ['host' => 'fixture', 'server_uuid' => '12345678-1234-1234-1234-123456789abc', 'port' => 3306,
            'id' => 3, 'account' => 'fixture@localhost', 'database' => 'fixture', 'isolation' => 'READ-COMMITTED']);
        $this->journal->bindWriteJob($id, $job['id'], str_repeat('a', 64));
        $worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine'], $jobs);
        $upload = $worker->startUpload($id)['id'];
        $worker->step($upload);
        try { $worker->step($upload); } catch (\RuntimeException $error) {}
        for ($i = 0; $i < 1000 && $worker->step($upload)['status'] !== 'completed'; $i++) {}
        $initial = $this->catalog->find($id);
        $this->fence->withGuard($fence, function () use ($id): void { $this->journal->seal($id, [['exists' => true, 'value' => 'after']]); });
        $terminal = $worker->startUpload($id)['id'];
        $worker->step($terminal);
        try { $worker->step($terminal); } catch (\RuntimeException $error) {}
        $worker = new ExperimentalTargetedDrive($this->storage, $this->journal, $this->catalog, $this->fence, $this->provider, 'test-secret', 'folder', [$this, 'allowQuarantine'], $jobs);
        for ($i = 0; $i < 1000 && $worker->step($terminal)['status'] !== 'completed'; $i++) {}
        $synced = $this->catalog->find($id);
        self::assertGreaterThan($initial['generation'], $synced['generation']);
        self::assertSame('sealed', $synced['status']);
        self::assertSame($job['id'], $synced['remote']['job_id']);
        self::assertNotSame($initial['remote']['file_id'], $synced['remote']['file_id']);
    }

    private function finish(string $job): void
    {
        for ($i = 0; $i < 1000; $i++) {
            if ($this->worker->step($job)['status'] === 'completed') { return; }
        }
        self::fail('The resumable receipt job did not finish.');
    }

    private function target(): array
    {
        return ['option' => 'shieldx_rate_limit_settings', 'path' => ['request_rate_mode'],
            'before' => ['exists' => true, 'value' => 'before'], 'after' => ['exists' => true, 'value' => 'after']];
    }
}

final class FakeTargetedReceiptDrive
{
    public $sendCount = 0;
    public $downloadCount = 0;
    public $incomplete = false;
    public $unavailable = false;
    private $name = '';
    private $files = [];
    private $lastId = '';

    public function startUploadSession(int $bytes, string $name, string $folder): array
    {
        if ($this->unavailable) { return ['ok' => false]; }
        $this->name = $name;
        return ['ok' => true, 'session_url' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=secret'];
    }

    public function uploadSessionChunk(string $path, string $session, int $size, int $offset): array
    {
        $this->sendCount++;
        $this->lastId = 'remote-file-' . $this->sendCount;
        $this->files[$this->lastId] = ['name' => $this->name, 'bytes' => (string) file_get_contents($path)];
        return ['ok' => false, 'status' => 'paused'];
    }

    public function probeUploadSession(string $session, int $size): array
    {
        return ['ok' => true, 'status' => 'completed', 'id' => $this->lastId, 'size' => strlen($this->files[$this->lastId]['bytes'])];
    }

    public function downloadFileRange(string $id, int $offset, int $size): array
    {
        $this->downloadCount++;
        $data = substr($this->files[$id]['bytes'], $offset, 128);
        return ['ok' => true, 'body' => $data, 'next_offset' => $offset + strlen($data)];
    }

    public function listExperimentalTargetedManifests(string $folder, string $id, string $pageToken = ''): array
    {
        $files = [];
        foreach ($this->files as $fileId => $file) {
            if ($id === '' || strpos($file['name'], 't-' . $id . '-') === 0) {
                $files[] = ['id' => $fileId, 'name' => $file['name'], 'size' => strlen($file['bytes'])];
            }
        }
        return ['ok' => true, 'next_page_token' => $this->incomplete ? 'next' : '', 'files' => $files];
    }

    public function corrupt(): void
    {
        $this->files[$this->lastId]['bytes'][10] = $this->files[$this->lastId]['bytes'][10] === 'x' ? 'y' : 'x';
    }

    public function duplicate(): void
    {
        $this->files['duplicate-file'] = $this->files[$this->lastId];
    }

    public function snapshot(): array { return $this->files; }
    public function restoreSnapshot(array $files): void { $this->files = $files; }
}
