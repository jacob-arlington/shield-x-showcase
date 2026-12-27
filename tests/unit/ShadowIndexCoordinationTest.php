<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

final class ShadowIndexCoordinationTest extends TestCase
{
    public function testInvalidCapturePositionIsRejectedBeforeOpeningTheArchive(): void
    {
        $jobs = new ResumableJobStore(new FileStorage(sys_get_temp_dir() . '/shieldx-unused'));
        $advance = new \ReflectionMethod(RemoteSettingsSave::class, 'advanceTrustSession');
        if (PHP_VERSION_ID < 80100) {
            $advance->setAccessible(true);
        }
        foreach ([-1, 5, 'invalid'] as $cursor) {
            try {
                $advance->invoke(null, 'review', $jobs, ['target_count' => 4, 'capture_cursor' => $cursor]);
                self::fail('Invalid progress must stop the review.');
            } catch (\RuntimeException $error) {
                self::assertSame('The queued shadow review position is invalid.', $error->getMessage());
            }
        }
    }

    public function testKeptIndexIsReusedOnlyForIdenticalBytes(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-shadow-index-' . bin2hex(random_bytes(8));
        mkdir($base . '/site', 0700, true);
        foreach (['a', 'b', 'c'] as $name) {
            file_put_contents($base . '/site/' . $name . '.php', $name);
        }
        $storage = new FileStorage($base . '/storage');
        $storage->ensure();
        $trust = static function (FileShadowCopyManager $manager, string $name) use ($base): bool {
            $manager->beginIndexBatch();
            try {
                return !empty($manager->ensureTrusted($name . '.php', $base . '/site/' . $name . '.php', hash('sha256', $name))['ok']);
            } finally {
                $manager->commitIndexBatch();
            }
        };
        try {
            $first = new FileShadowCopyManager($storage, $base . '/site');
            self::assertTrue($trust($first, 'a'));
            // Another worker writes between two batches of the first one.
            self::assertTrue($trust(new FileShadowCopyManager($storage, $base . '/site'), 'b'));
            self::assertTrue($trust($first, 'c'));
            $fresh = new FileShadowCopyManager($storage, $base . '/site');
            foreach (['a', 'b', 'c'] as $name) {
                self::assertTrue($fresh->hasTrustedCopy($name . '.php'));
            }

            // Damage with the same size and time must still stop the next batch.
            $index = $base . '/storage/shadow/index.json';
            $time = filemtime($index);
            file_put_contents($index, str_repeat('x', (int) filesize($index)));
            touch($index, $time);
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('corrupt');
            $trust($first, 'a');
        } finally {
            $storage->remove();
        }
    }

    public function testKeptIndexServesReadsAndNeverHoldsUncheckedEntries(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-shadow-index-' . bin2hex(random_bytes(8));
        mkdir($base . '/site', 0700, true);
        foreach (['a', 'b', 'c'] as $name) {
            file_put_contents($base . '/site/' . $name . '.php', $name);
        }
        $storage = new FileStorage($base . '/storage');
        $storage->ensure();
        $trust = static function (FileShadowCopyManager $manager, string $name) use ($base): void {
            self::assertTrue($manager->ensureTrusted($name . '.php', $base . '/site/' . $name . '.php', hash('sha256', $name))['ok']);
        };
        $kept = new \ReflectionProperty(FileShadowCopyManager::class, 'committedIndex');
        $index = new \ReflectionMethod(FileShadowCopyManager::class, 'index');
        if (PHP_VERSION_ID < 80100) {
            $kept->setAccessible(true);
            $index->setAccessible(true);
        }
        try {
            $manager = new FileShadowCopyManager($storage, $base . '/site');
            $trust($manager, 'a');
            $trust($manager, 'b');
            self::assertSame(['a.php', 'b.php'], array_keys($kept->getValue($manager)['items']));
            self::assertTrue($manager->hasTrustedCopy('b.php'));

            // The memory is free after a run, and the next run reads the same entries again.
            $manager->releaseMemory();
            self::assertNull($kept->getValue($manager));
            self::assertTrue($manager->hasTrustedCopy('b.php'));
            $trust($manager, 'b');
            self::assertSame(['a.php', 'b.php'], array_keys($kept->getValue($manager)['items']));

            // A read without the lock sees another worker's change and drops the old copy first.
            $trust(new FileShadowCopyManager($storage, $base . '/site'), 'c');
            $reader = new FileShadowCopyManager($storage, $base . '/site');
            $kept->setValue($reader, $kept->getValue($manager));
            self::assertTrue($reader->hasTrustedCopy('c.php'));
            self::assertNull($kept->getValue($reader));

            // The restore step works on raw entries. They must be checked again before the next use.
            $manager->withRestoreEntry('a.php', static function (?array $entry, string $path, callable $store): array {
                $store(['shadow_path' => '/elsewhere/a.php'] + (array) $entry);
                return [];
            });
            self::assertNull($kept->getValue($manager));
            $items = array_map(static function (string $entry): string {
                return json_decode($entry, true)['shadow_path'];
            }, $index->invoke($manager));
            self::assertStringStartsWith($base, $items['a.php']);
        } finally {
            $storage->remove();
        }
    }

    /** @runInSeparateProcess */
    public function testConcurrentManagersCannotOverwriteUnrelatedShadowEntries(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) { self::markTestSkipped('The coordinated index requires POSIX sync.'); }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-shadow-index-' . bin2hex(random_bytes(8));
        mkdir($base . '/site', 0700, true);
        file_put_contents($base . '/site/a.php', 'first');
        file_put_contents($base . '/site/b.php', 'second');
        $storage = new FileStorage($base . '/storage');
        $storage->ensure();
        try {
            $first = new FileShadowCopyManager($storage, $base . '/site');
            $second = new FileShadowCopyManager($storage, $base . '/site');
            $first->summary();
            $second->summary();
            $first->beginIndexBatch();
            $first->ensureTrusted('a.php', $base . '/site/a.php', hash('sha256', 'first'));
            try {
                $second->ensureTrusted('b.php', $base . '/site/b.php', hash('sha256', 'second'));
                self::fail('A second writer must not enter an active index batch.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('busy', $error->getMessage());
            }
            $first->commitIndexBatch();
            self::assertTrue($second->ensureTrusted('b.php', $base . '/site/b.php', hash('sha256', 'second'))['ok']);
            $third = new FileShadowCopyManager($storage, $base . '/site');
            self::assertTrue($third->hasTrustedCopy('a.php'));
            self::assertTrue($third->hasTrustedCopy('b.php'));
            $pipes = [];
            $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/shadow-index-lock-worker.php', $base],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($process);
            try {
                self::assertSame("locked\n", fgets($pipes[1]));
                try {
                    $third->ensureTrusted('a.php', $base . '/site/a.php', hash('sha256', 'first'));
                    self::fail('A separate process must not enter a held index lock.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('busy', $error->getMessage());
                }
                fwrite($pipes[0], "release\n");
                self::assertSame("released\n", fgets($pipes[1]));
            } finally {
                foreach ($pipes as $pipe) { fclose($pipe); }
                proc_close($process);
            }
            self::assertTrue($third->ensureTrusted('a.php', $base . '/site/a.php', hash('sha256', 'first'))['ok']);
            file_put_contents($base . '/storage/shadow/index.json', 'corrupt');
            try {
                (new FileShadowCopyManager($storage, $base . '/site'))->summary();
                self::fail('A corrupt initialized index must not be treated as empty.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('corrupt', $error->getMessage()); }
            unlink($base . '/storage/shadow/index.json');
            try {
                (new FileShadowCopyManager($storage, $base . '/site'))->ensureTrusted('a.php', $base . '/site/a.php', hash('sha256', 'first'));
                self::fail('A missing initialized index must not be recreated.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('partially initialized', $error->getMessage()); }
        } finally {
            $storage->remove();
            unlink($base . '/site/a.php');
            unlink($base . '/site/b.php');
            rmdir($base . '/site');
            rmdir($base);
        }
    }
}
