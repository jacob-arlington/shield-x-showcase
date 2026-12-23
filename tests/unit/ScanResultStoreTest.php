<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ScanResultStore;

final class ScanResultStoreTest extends TestCase
{
    public function testCountSeesOtherWriter(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6)));
        $reader = new ScanResultStore($storage, str_repeat('a', 32));
        $writer = new ScanResultStore($storage, str_repeat('a', 32));
        try {
            self::assertSame(0, $reader->count('issues'));
            $writer->put('issues', 'one', ['id' => 1]);
            $writer->put('issues', 'one', ['id' => 2]);
            self::assertSame(1, $reader->count('issues'));
        } finally {
            $storage->remove();
        }
    }

    public function testPurgeInvalidatesCounts(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6)));
        $store = new ScanResultStore($storage, str_repeat('a', 32));
        try {
            $store->put('issues', 'demo', ['id' => 1]);
            self::assertSame(1, $store->count('issues'));
            self::assertTrue($store->purge(microtime(true) + 3, 'rmdir'));
            self::assertSame(0, $store->count('issues'));
        } finally {
            $storage->remove();
        }
    }

    public function testRecordsAreIdempotentPagedAndAuthenticated(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6)));
        $store = new ScanResultStore($storage, str_repeat('a', 32));
        try {
            self::assertSame(0, $store->count('issues'));
            for ($i = 0; $i < 350; $i++) {
                $store->put('issues', (string) $i, ['id' => $i, 'evidence' => str_repeat('x', 2048)]);
            }
            $store->put('issues', '0', ['id' => 0, 'evidence' => str_repeat('x', 2048)]);
            self::assertSame(350, $store->count('issues'));
            $fresh = new ScanResultStore($storage, str_repeat('a', 32));
            self::assertSame(350, $fresh->count('issues'));
            $records = array_merge(iterator_to_array($fresh->records('issues', 0, 200)), iterator_to_array($fresh->records('issues', 200, 200)));
            self::assertCount(350, $records);
            self::assertCount(350, array_unique(array_column($records, 'id')));
            self::assertTrue($fresh->contains('issues', '0'));
            self::assertFalse($fresh->contains('issues', 'missing'));

            $path = $storage->baseDir() . '/scan-results/' . str_repeat('a', 32) . '/issues/' . hash('sha256', '0') . '.json';
            file_put_contents($path, str_replace('xxxx', 'evil', (string) file_get_contents($path)));
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('integrity');
            $fresh->contains('issues', '0');
        } finally {
            $storage->remove();
        }
    }

    public function testOversizedRecordFailsWithoutReplacingCommittedData(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6)));
        $store = new ScanResultStore($storage, str_repeat('b', 32));
        try {
            $store->put('issues', 'one', ['id' => 'original']);
            try {
                $store->put('issues', 'one', ['data' => str_repeat('x', 2097152)]);
                self::fail('Oversized record should fail.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('budget', $error->getMessage());
            }
            self::assertSame([['id' => 'original']], iterator_to_array($store->records('issues')));
            self::assertSame([], glob($storage->baseDir() . '/scan-results/' . str_repeat('b', 32) . '/issues/.record-*') ?: []);
        } finally {
            $storage->remove();
        }
    }

    public function testInterruptedTemporaryWriteCannotReplaceACommittedRecord(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6)));
        try {
            $store = new ScanResultStore($storage, str_repeat('c', 32));
            $store->put('issues', 'one', ['id' => 'committed']);
            $directory = $storage->baseDir() . '/scan-results/' . str_repeat('c', 32) . '/issues';
            file_put_contents($directory . '/.record-interrupted', '{partial uncommitted state');
            $resumed = new ScanResultStore($storage, str_repeat('c', 32));
            self::assertSame(1, $resumed->count('issues'));
            self::assertSame([['id' => 'committed']], iterator_to_array($resumed->records('issues')));
            self::assertTrue($resumed->contains('issues', 'one'));
        } finally {
            $storage->remove();
        }
    }
}
