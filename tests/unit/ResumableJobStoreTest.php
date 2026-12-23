<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

final class ResumableJobStoreTest extends TestCase
{
    /** @var string */
    private $storageDir;

    protected function setUp(): void
    {
        $this->storageDir = sys_get_temp_dir() . '/shieldx-resumable-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->storageDir))->remove();
    }

    public function testPartsAndCheckpointsAreIdempotentAndSurviveNewStoreInstance(): void
    {
        $jobId = 'backup-' . bin2hex(random_bytes(8));
        $store = new ResumableJobStore(new FileStorage($this->storageDir));

        $state = $store->start('database_backup', $jobId, [
            'phase' => 'tables',
            'cursor' => ['table' => 'wp_posts', 'key' => 0],
        ]);

        self::assertSame(ResumableJobStore::FORMAT_VERSION, $state['format_version']);
        self::assertSame('running', $state['status']);
        self::assertTrue($store->appendPart('database_backup', $jobId, 'page-0001', "{\"id\":1}\n", ['items' => 1]));
        self::assertTrue($store->appendPart('database_backup', $jobId, 'page-0001', "{\"id\":1}\n", ['items' => 1]));
        self::assertFalse($store->appendPart('database_backup', $jobId, 'page-0001', "{\"id\":2}\n", ['items' => 1]));
        self::assertTrue($store->checkpoint('database_backup', $jobId, [
            'phase' => 'tables',
            'cursor' => ['table' => 'wp_posts', 'key' => 1],
        ]));

        $fresh = new ResumableJobStore(new FileStorage($this->storageDir));
        $reloaded = $fresh->read('database_backup', $jobId);
        self::assertIsArray($reloaded);
        self::assertSame(1, $reloaded['items_completed']);
        self::assertSame(9, $reloaded['bytes_completed']);
        self::assertCount(1, $reloaded['part_manifest']);
        self::assertSame("{\"id\":1}\n", $fresh->readPart('database_backup', $jobId, 'page-0001'));
        self::assertSame(['table' => 'wp_posts', 'key' => 1], $reloaded['cursor']);
    }

    public function testLiveOwnerAndCheckpointCannotBeReplacedByCompetingStore(): void
    {
        $a = new ResumableJobStore(new FileStorage($this->storageDir));
        $b = new ResumableJobStore(new FileStorage($this->storageDir));
        $a->start('scan', 'race');
        $lock = fopen($this->storageDir . '/jobs-v2/scan/' . hash('sha256', 'race') . '/state.lock', 'c');
        self::assertTrue(flock($lock, LOCK_EX));
        self::assertFalse($b->lease('scan', 'race', 'second'));
        fclose($lock);
        self::assertTrue($a->lease('scan', 'race', 'first'));
        self::assertFalse($b->checkpoint('scan', 'race', ['cursor' => 10]));
        self::assertTrue($a->pause('scan', 'race', 'yield'));
        self::assertTrue($b->lease('scan', 'race', 'second'));
        self::assertFalse($a->appendPart('scan', 'race', 'part', 'stale'));
        self::assertFalse($a->complete('scan', 'race'));
        self::assertSame('second', $b->read('scan', 'race')['lease_id']);
    }

    public function testLeasePauseResumeCompleteFailAndCancelTransitions(): void
    {
        $store = new ResumableJobStore(new FileStorage($this->storageDir));
        $jobId = 'scan-' . bin2hex(random_bytes(8));
        $store->start('scan', $jobId);

        self::assertTrue($store->lease('scan', $jobId, 'worker-a', 60));
        self::assertFalse($store->lease('scan', $jobId, 'worker-b', 60));
        self::assertTrue($store->pause('scan', $jobId, 'Storage is temporarily unavailable.'));
        self::assertSame('paused', $store->read('scan', $jobId)['status']);
        self::assertTrue($store->resume('scan', $jobId));
        self::assertTrue($store->complete('scan', $jobId));
        self::assertFalse($store->checkpoint('scan', $jobId, ['phase' => 'after-complete']));

        $failedId = 'restore-' . bin2hex(random_bytes(8));
        $store->start('restore_point', $failedId);
        self::assertTrue($store->fail('restore_point', $failedId, 'Worker stopped.'));
        self::assertFalse($store->resume('restore_point', $failedId));

        $cancelledId = 'import-' . bin2hex(random_bytes(8));
        $store->start('import', $cancelledId);
        self::assertTrue($store->cancel('import', $cancelledId));
        self::assertSame('cancelled', $store->read('import', $cancelledId)['status']);
    }

    public function testLargePartManifestIsShardedWithoutLosingIdempotence(): void
    {
        $jobId = 'export-' . bin2hex(random_bytes(8));
        $store = new ResumableJobStore(new FileStorage($this->storageDir));
        $store->start('export', $jobId);

        for ($index = 0; $index < 130; $index++) {
            $partId = 'page-' . sprintf('%04d', $index);
            self::assertTrue($store->appendPart('export', $jobId, $partId, 'part-' . $index, ['items' => 1]));
        }

        $state = $store->read('export', $jobId);
        self::assertIsArray($state);
        self::assertLessThan(70, count((array) ($state['part_manifest'] ?? [])));
        self::assertNotEmpty($state['part_manifest_parts'] ?? []);
        self::assertTrue($store->appendPart('export', $jobId, 'page-0001', 'part-1', ['items' => 1]));
        self::assertSame($state, $store->read('export', $jobId));
        self::assertSame('part-1', $store->readPart('export', $jobId, 'page-0001'));
        self::assertSame('part-129', $store->readPart('export', $jobId, 'page-0129'));
    }

    public function testReadRequiresCommittedIntactPartsAndManifestShards(): void
    {
        $store = new ResumableJobStore(new FileStorage($this->storageDir));
        $store->start('feed', 'job');
        $root = $this->storageDir . '/jobs-v2/feed/' . hash('sha256', 'job') . '/parts/';
        file_put_contents($root . 'orphan.part', 'bytes');
        self::assertNull($store->readPart('feed', 'job', 'orphan'));
        self::assertTrue($store->appendPart('feed', 'job', 'first', 'saved'));
        file_put_contents($root . 'first.part', 'other');
        self::assertNull($store->readPart('feed', 'job', 'first'));
        file_put_contents($root . 'first.part', 'saved');
        for ($i = 1; $i < 64; ++$i) {
            self::assertTrue($store->appendPart('feed', 'job', 'item-' . $i, 'data'));
        }
        self::assertSame('saved', $store->readPart('feed', 'job', 'first'));
        file_put_contents($root . 'manifest-00000000.jsonl', "\n", FILE_APPEND);
        self::assertNull($store->readPart('feed', 'job', 'first'));
        self::assertFalse($store->appendPart('feed', 'job', 'first', 'saved'));
    }

    public function testRejectedAppendDoesNotPublishReplacementOrOrphanParts(): void
    {
        $store = new ResumableJobStore(new FileStorage($this->storageDir));
        $store->start('feed', 'job');
        $root = $this->storageDir . '/jobs-v2/feed/' . hash('sha256', 'job') . '/parts/';
        self::assertTrue($store->appendPart('feed', 'job', 'first', 'saved'));
        unlink($root . 'first.part');
        self::assertFalse($store->appendPart('feed', 'job', 'first', 'wrong'));
        self::assertFileDoesNotExist($root . 'first.part');
        self::assertTrue($store->appendPart('feed', 'job', 'first', 'saved'));
        self::assertSame(5, $store->read('feed', 'job')['bytes_completed']);
        self::assertTrue($store->complete('feed', 'job'));
        self::assertFalse($store->appendPart('feed', 'job', 'late', 'bytes'));
        self::assertFileDoesNotExist($root . 'late.part');
    }

    public function testStartDoesNotResetUnreadableCheckpoint(): void
    {
        $store = new ResumableJobStore(new FileStorage($this->storageDir));
        $store->start('feed', 'job', ['cursor' => 5]);
        $path = $this->storageDir . '/jobs-v2/feed/' . hash('sha256', 'job') . '/state.json';
        file_put_contents($path, '{"cursor":5');
        self::assertSame([], $store->start('feed', 'job', ['cursor' => 0]));
        self::assertSame('{"cursor":5', file_get_contents($path));
    }
}
