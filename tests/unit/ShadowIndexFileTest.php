<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\ShadowIndexFile;
use ShieldX\Storage\FileStorage;

final class ShadowIndexFileTest extends TestCase
{
    private const FOLDER = 'wp-content/plugins/example/';

    /** @var string */
    private $base;

    /** @var string */
    private $root;

    /** @var FileStorage */
    private $storage;

    /** @var string */
    private $index;

    /** @var string */
    private $changes;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-index-file-' . bin2hex(random_bytes(6));
        $this->root = $this->base . '/site';
        mkdir($this->root . '/' . self::FOLDER, 0777, true);
        $this->storage = new FileStorage($this->base . '/storage');
        $this->index = $this->base . '/storage/shadow/index.json';
        $this->changes = $this->base . '/storage/shadow/index-changes.jsonl';
    }

    protected function tearDown(): void
    {
        $this->storage->remove();
        foreach (glob($this->root . '/' . self::FOLDER . '*') ?: [] as $file) {
            unlink($file);
        }
        foreach ([self::FOLDER, 'wp-content/plugins', 'wp-content', ''] as $folder) {
            @rmdir($this->root . '/' . $folder);
        }
        @rmdir($this->base);
    }

    private function manager(): FileShadowCopyManager
    {
        return new FileShadowCopyManager($this->storage, $this->root);
    }

    private function file(string $name, string $content): string
    {
        file_put_contents($this->root . '/' . self::FOLDER . $name, $content);

        return hash('sha256', $content);
    }

    private function trust(FileShadowCopyManager $manager, string $name, string $content): bool
    {
        $hash = $this->file($name, $content);

        return !empty($manager->ensureTrusted(self::FOLDER . $name, $this->root . '/' . self::FOLDER . $name, $hash)['ok']);
    }

    /** An index of more than 1 MB, with names that are hard to read. */
    private function largeIndex(int $entries = 2500): void
    {
        $manager = $this->manager();
        $write = new \ReflectionMethod(FileShadowCopyManager::class, 'writeIndex');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        $items = [];
        for ($i = 0; $i < $entries; ++$i) {
            $path = self::FOLDER . '{"' . $i . '"}, [ünï] \'' . $i . '.php';
            $items[$path] = json_encode($manager->trustedItem($path, null, hash('sha256', (string) $i), $i, '2026-01-01 00:00:00', 0));
        }
        $manager->beginIndexBatch();
        $write->invoke($manager, $items);
        $manager->commitIndexBatch();
        clearstatcache();
        self::assertGreaterThan(1048576, filesize($this->index));
    }

    /** @return array<string,array<string,mixed>> */
    private function all(): array
    {
        $method = new \ReflectionMethod(FileShadowCopyManager::class, 'indexedWith');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $items = $method->invoke($this->manager(), '');
        ksort($items);

        return $items;
    }

    public function testScanBatchSavesOnlyItsOwnEntriesAndEveryReaderSeesThem(): void
    {
        $this->largeIndex();
        $before = hash_file('sha256', $this->index);
        $manager = $this->manager();
        gc_collect_cycles();
        $memory = memory_get_usage();
        $manager->beginScanBatch();
        self::assertTrue($this->trust($manager, 'one.php', 'one'));
        self::assertTrue($this->trust($manager, 'two.php', 'two'));
        self::assertFalse($manager->needsTrustedCopy(self::FOLDER . 'one.php', hash('sha256', 'one')));
        self::assertLessThan(filesize($this->index), memory_get_usage() - $memory, 'The entries themselves must not be in memory.');
        $manager->commitIndexBatch();

        $new = $this->file('two.php', 'changed');
        $scan = str_repeat('a', 32);
        $manager->beginScanBatch();
        $manager->markChanged(self::FOLDER . 'two.php', $this->root . '/' . self::FOLDER . 'two.php', hash('sha256', 'two'), $new, ['scan_id' => $scan]);
        $manager->commitIndexBatch();

        self::assertSame($before, hash_file('sha256', $this->index), 'The large file was not written again.');
        self::assertFileExists($this->changes);
        $fresh = $this->manager();
        self::assertSame([self::FOLDER . 'two.php'], array_column($fresh->allPending(), 'path'));
        self::assertSame([self::FOLDER . 'two.php'], array_column($fresh->allChangedForScan($scan), 'path'));
        self::assertSame(hash('sha256', 'two'), $fresh->pendingItem(self::FOLDER . 'two.php')['trusted_hash']);
        self::assertTrue($fresh->hasTrustedCopy(self::FOLDER . 'one.php'));
        self::assertCount(2502, $this->all());

        // An administrator approves one file. The complete index then has all changes.
        self::assertTrue($fresh->confirmCurrent(self::FOLDER . 'two.php', 1, $new)['ok']);
        self::assertFileDoesNotExist($this->changes);
        self::assertCount(2502, json_decode((string) file_get_contents($this->index), true)['items']);
        self::assertSame([], $this->manager()->allPending());
        self::assertTrue($this->manager()->hasTrustedCopy(self::FOLDER . 'one.php'));
    }

    public function testMergeKeepsEveryEntryAndTheirContent(): void
    {
        $this->largeIndex();
        $manager = $this->manager();
        for ($i = 0; $i < 3; ++$i) {
            $manager->beginScanBatch();
            self::assertTrue($this->trust($manager, 'file-' . $i . '.php', 'text ' . $i));
            $manager->commitIndexBatch();
        }
        $expected = $this->all();
        $manager->mergeScanChanges();
        self::assertFileDoesNotExist($this->changes);
        self::assertSame($expected, $this->all());
        self::assertCount(2503, json_decode((string) file_get_contents($this->index), true)['items']);

        // The same writer goes on with the new file.
        $manager->beginScanBatch();
        self::assertFalse($manager->needsTrustedCopy(self::FOLDER . 'file-1.php', hash('sha256', 'text 1')));
        self::assertTrue($this->trust($manager, 'later.php', 'later'));
        $manager->commitIndexBatch();
        self::assertCount(2504, $this->all());
        self::assertSame([], glob($this->base . '/storage/shadow/.index-*.tmp') ?: []);
    }

    public function testManyChangesAreMergedByThemselves(): void
    {
        $this->largeIndex();
        $file = new ShadowIndexFile();
        self::assertTrue($file->open($this->index, $this->changes, true, 'is_string'));
        $removed = self::FOLDER . '{"7"}, [ünï] \'7.php';
        self::assertNotNull($file->get($removed));
        $file->save([$removed => null]);
        self::assertNull($file->get($removed));
        for ($i = 0; $i < 30; ++$i) {
            $file->save(['big-' . $i => json_encode(['path' => 'big-' . $i, 'text' => str_repeat('}{"', 30000)])]);
            clearstatcache();
            self::assertLessThanOrEqual(2097152, is_file($this->changes) ? filesize($this->changes) : 0);
        }
        self::assertNull($file->get($removed));
        self::assertSame('big-0', json_decode((string) $file->get('big-0'), true)['path']);
        $file->mergeChanges();
        $items = json_decode((string) file_get_contents($this->index), true)['items'];
        self::assertCount(2529, $items);
        self::assertArrayNotHasKey($removed, $items);
        foreach (array_keys($items) as $path) {
            self::assertSame($path, json_decode((string) $file->get($path), true)['path']);
        }
    }

    public function testStoppedWriterLosesOnlyItsHalfLine(): void
    {
        $this->largeIndex();
        $manager = $this->manager();
        $manager->beginScanBatch();
        $this->trust($manager, 'one.php', 'one');
        $manager->commitIndexBatch();
        file_put_contents($this->changes, '"wp-content\/plugins\/example\/half.php":{"path":"wp-con', FILE_APPEND);

        self::assertCount(2501, $this->all());
        $next = $this->manager();
        $next->beginScanBatch();
        self::assertTrue($this->trust($next, 'two.php', 'two'));
        $next->commitIndexBatch();
        self::assertCount(2502, $this->all());
        self::assertStringNotContainsString('half.php', (string) file_get_contents($this->changes));
    }

    public function testOldChangesNeverReplaceANewerIndex(): void
    {
        $this->largeIndex();
        $manager = $this->manager();
        $manager->beginScanBatch();
        $this->trust($manager, 'one.php', 'one');
        $manager->commitIndexBatch();
        $old = (string) file_get_contents($this->changes);
        $new = $this->file('one.php', 'approved');
        self::assertTrue($this->manager()->confirmCurrent(self::FOLDER . 'one.php', 1, $new)['ok']);
        // The server stopped after the new index was in place and before the old changes were removed.
        file_put_contents($this->changes, $old);

        self::assertSame($new, $this->all()[self::FOLDER . 'one.php']['trusted_hash']);
        $manager->beginScanBatch();
        self::assertTrue($manager->needsTrustedCopy(self::FOLDER . 'two.php', hash('sha256', 'two')));
        self::assertTrue($this->trust($manager, 'two.php', 'two'));
        $manager->commitIndexBatch();
        self::assertSame($new, $this->all()[self::FOLDER . 'one.php']['trusted_hash']);
        self::assertCount(2502, $this->all());
    }

    public function testDroppedScanBatchRestoresTheCopy(): void
    {
        $this->largeIndex();
        $manager = $this->manager();
        $manager->beginScanBatch();
        self::assertTrue($this->trust($manager, 'one.php', 'one'));
        unset($manager);
        self::assertCount(2500, $this->all());
        self::assertFalse($this->manager()->hasTrustedCopy(self::FOLDER . 'one.php'));
        self::assertSame([], glob($this->base . '/storage/shadow/files/*/*') ?: []);
    }

    public function testTwoWritersSeeEachOther(): void
    {
        $this->largeIndex();
        $first = $this->manager();
        $second = $this->manager();
        foreach (['a' => $first, 'b' => $second, 'c' => $first, 'd' => $second] as $name => $manager) {
            $manager->beginScanBatch();
            self::assertTrue($this->trust($manager, $name . '.php', $name));
            $manager->commitIndexBatch();
            if ($name === 'b') {
                $second->mergeScanChanges();
            }
        }
        $first->beginScanBatch();
        foreach (['a', 'b', 'c', 'd'] as $name) {
            self::assertFalse($first->needsTrustedCopy(self::FOLDER . $name . '.php', hash('sha256', $name)), $name);
        }
        $first->commitIndexBatch();
        self::assertCount(2504, $this->all());
    }

    public function testBatchThatNeedsAllEntriesKeepsItsEarlierChanges(): void
    {
        $this->largeIndex();
        $manager = $this->manager();
        $manager->beginScanBatch();
        self::assertTrue($this->trust($manager, 'one.php', 'one'));
        self::assertSame(2501, $manager->summary()['total']);
        self::assertTrue($this->trust($manager, 'two.php', 'two'));
        $manager->commitIndexBatch();
        self::assertCount(2502, $this->all());
    }

    public function testCutIndexIsRefused(): void
    {
        $this->largeIndex();
        file_put_contents($this->index, substr((string) file_get_contents($this->index), 0, 1200000));
        $manager = $this->manager();
        $manager->beginScanBatch();
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('corrupt');
        $this->trust($manager, 'one.php', 'one');
    }
}
