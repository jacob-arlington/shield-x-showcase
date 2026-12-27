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

    public function testProtectedRecordNamesAreStillFoundAfterStorageStopsBeingExposed(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6));
        $storage = new FileStorage($base);
        $scanId = str_repeat('a', 32);
        update_option(FileStorage::FALLBACK_NAMES_OPTION, 1, false);
        try {
            $exposed = new ScanResultStore(new FileStorage($base, true), $scanId);
            $exposed->put('paths', 'old.php', ['path' => 'old.php']);
            $path = $base . '/scan-results/' . $scanId . '/paths/' . hash('sha256', 'old.php') . '.json';
            self::assertFileDoesNotExist($path);
            // A restored database can lack the option that names the file.
            delete_option('shieldx_private_name_' . hash('sha256', $path));

            $private = new ScanResultStore($storage, $scanId);
            self::assertTrue($private->contains('paths', 'old.php'));
            $private->put('paths', 'old.php', ['path' => 'old.php']);
            $private->put('paths', 'new.php', ['path' => 'new.php']);
            $private->put('issues', 'one', ['id' => 1]);
            self::assertSame(2, $private->count('paths'));
            self::assertTrue($private->contains('paths', 'new.php'));
            self::assertTrue($private->contains('issues', 'one'));
            self::assertFileExists($base . '/scan-results/' . $scanId . '/issues/' . hash('sha256', 'one') . '.json');
        } finally {
            delete_option(FileStorage::FALLBACK_NAMES_OPTION);
            $storage->remove();
        }
    }

    public function testOneFolderListingServesEveryNewRecord(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6));
        $storage = new FileStorage($base);
        update_option(FileStorage::FALLBACK_NAMES_OPTION, 1, false);
        try {
            self::assertTrue($storage->hasOnlyPlainNames($base . '/missing'));
            self::assertFalse((new FileStorage($base, true))->hasOnlyPlainNames($base . '/missing'));
            $store = new ScanResultStore($storage, str_repeat('a', 32));
            $store->put('paths', 'one', ['path' => 'one']);
            // A stopped request can leave its staging file behind.
            touch($base . '/scan-results/' . str_repeat('a', 32) . '/paths/' . str_repeat('c', 32) . '-.record-.tmp');
            self::assertTrue($storage->hasOnlyPlainNames($base . '/scan-results/' . str_repeat('a', 32) . '/paths'));
            // Only a folder search could find this protected name, so the plain name proves that none ran.
            $folder = $base . '/scan-results/' . str_repeat('a', 32) . '/paths/';
            touch($folder . str_repeat('b', 32) . '-' . hash('sha256', 'two') . '.json');
            self::assertFalse($storage->hasOnlyPlainNames($folder));
            $store->put('paths', 'two', ['path' => 'two']);
            self::assertFileExists($folder . hash('sha256', 'two') . '.json');
        } finally {
            delete_option(FileStorage::FALLBACK_NAMES_OPTION);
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

    public function testPurgeRemovesStagingFilesOfInterruptedWrites(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-records-' . bin2hex(random_bytes(6)));
        $store = new ScanResultStore($storage, str_repeat('a', 32));
        try {
            $store->put('issues', 'demo', ['id' => 1]);
            $folder = $storage->baseDir() . '/scan-results/' . str_repeat('a', 32);
            touch($folder . '/issues/notes.tmp');
            self::assertFalse($store->purge(microtime(true) + 3, 'rmdir'), 'Other files still stop the purge.');
            unlink($folder . '/issues/notes.tmp');
            $store->put('issues', 'demo', ['id' => 1]);
            FileStorage::temporaryFile($folder . '/issues', '.record-');
            $freed = null;
            self::assertTrue($store->purge(microtime(true) + 3, 'rmdir', $freed));
            self::assertSame(2, $freed['files']);
            self::assertDirectoryDoesNotExist($folder);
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
