<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\BackupSync;
use ShieldX\Storage\FileStorage;

final class ArchivePinRegistryTest extends TestCase
{
    private const ARCHIVE = 'db-20261130-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const OPERATION = 'restore-20261130-120000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    /** @var string */
    private $base;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-archive-pins-' . bin2hex(random_bytes(8));
        (new FileStorage($this->base))->ensure();
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->base))->remove();
    }

    public function testBackupSyncUsesFsyncOrTheOlderPhpFallback(): void
    {
        self::assertSame(function_exists('fsync') || PHP_VERSION_ID < 80100, BackupSync::available());
        $path = $this->base . '/sync-test';
        $file = fopen($path, 'xb');
        $directory = fopen($this->base, 'rb');
        try {
            self::assertTrue(BackupSync::sync($file) === BackupSync::available());
            self::assertSame(4, fwrite($file, 'test'));
            self::assertSame(BackupSync::available(), BackupSync::sync($file));
            self::assertSame(BackupSync::available(), BackupSync::sync($directory));
            self::assertSame('test', file_get_contents($path));
        } finally {
            fclose($file);
            fclose($directory);
        }
    }

    public function testOlderPhpFallbackRefusesAFileItCannotReadBack(): void
    {
        if (function_exists('fsync')) {
            self::markTestSkipped('Requires PHP without fsync.');
        }
        $path = $this->base . '/sync-test';
        $file = fopen($path, 'xb');
        $pipe = fopen('php://temp', 'w+b');
        try {
            self::assertSame(4, fwrite($file, 'test'));
            self::assertFalse(BackupSync::sync($pipe));
            rename($path, $path . '-moved');
            self::assertFalse(BackupSync::sync($file));
            file_put_contents($path, 'test');
            self::assertFalse(BackupSync::sync($file));
            unlink($path);
            symlink($path . '-moved', $path);
            self::assertFalse(BackupSync::sync($file));
        } finally {
            fclose($file);
            fclose($pipe);
        }
    }

    public function testLinuxSyncFailureCannotBeAcknowledged(): void
    {
        if (PHP_OS_FAMILY !== 'Linux') {
            self::markTestSkipped('Requires the Linux null device.');
        }
        $handle = fopen('/dev/null', 'wb');
        try {
            self::assertFalse(@BackupSync::sync($handle));
        } finally {
            fclose($handle);
        }
    }

    public function testPinsSurviveReopenAndRequireExplicitRelease(): void
    {
        $registry = $this->registry();
        $registry->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            self::assertSame([], $locked->pinnedArchiveIds());
            $locked->pin(self::ARCHIVE, self::OPERATION, 'restore');
            $locked->pin(self::ARCHIVE, self::OPERATION, 'restore');
        });
        $bytes = (string) file_get_contents($this->base . '/archive-pins/registry.enc');
        self::assertStringNotContainsString(self::ARCHIVE, $bytes);
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            self::assertSame([self::ARCHIVE], $locked->pinnedArchiveIds());
            $locked->release(self::ARCHIVE, self::OPERATION);
            self::assertSame([], $locked->pinnedArchiveIds());
        });
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            self::assertSame([], $locked->pinnedArchiveIds());
        });
    }

    public function testTargetedReceiptPinsSurviveReopen(): void
    {
        $id = 'target-20261201-120000-' . str_repeat('c', 32);
        $job = 'job-20261201-120000-' . str_repeat('d', 32);
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked) use ($id, $job): void {
            self::assertFalse($locked->hasPin($id, $job));
            $locked->pin($id, $job, 'remote_upload');
        });
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked) use ($id, $job): void {
            self::assertTrue($locked->hasPin($id, $job));
            self::assertSame([$id], $locked->pinnedArchiveIds());
            $locked->release($id, $job);
        });
    }

    public function testRejectsInvalidIdentifiersAndMutationWithoutLock(): void
    {
        $registry = $this->registry();
        try {
            $registry->pinnedArchiveIds();
            self::fail('Unlocked access must fail.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('lock', $error->getMessage());
        }
        $registry->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            foreach ([['../backup', self::OPERATION, 'restore'], [self::ARCHIVE, '../owner', 'restore'], [self::ARCHIVE, self::OPERATION, 'anything'], [self::ARCHIVE, 'restore-20261399-250000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'restore']] as $arguments) {
                try {
                    $locked->pin($arguments[0], $arguments[1], $arguments[2]);
                    self::fail('Invalid pin scope must fail.');
                } catch (\InvalidArgumentException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
            self::assertSame([], $locked->pinnedArchiveIds());
        });
    }

    public function testTamperingWrongKeyAndMissingRegistryFailClosed(): void
    {
        $registry = $this->registry();
        $registry->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            $locked->pin(self::ARCHIVE, self::OPERATION, 'restore');
        });
        try {
            (new ArchivePinRegistry(new FileStorage($this->base), 'wrong-key'))->withExclusiveLock(static function (): void {});
            self::fail('The wrong key must fail.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        $path = $this->base . '/archive-pins/registry.enc';
        file_put_contents($path, (string) file_get_contents($path) . 'x');
        try {
            $this->registry()->withExclusiveLock(static function (): void {});
            self::fail('Tampering must fail.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        touch($this->base . '/.archive-pins-initialized', time() - 60);
        unlink($path);
        $this->expectException(\RuntimeException::class);
        $this->registry()->withExclusiveLock(static function (): void {});
    }

    public function testCompetingProcessCannotAcquireHeldLock(): void
    {
        $this->registry()->withExclusiveLock(function (): void {
            [$process, $pipes] = $this->startWorker('try');
            fclose($pipes[0]);
            $output = stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            self::assertSame(0, proc_close($process), $error);
            self::assertSame('busy', $output);
        });
        [$process, $pipes] = $this->startWorker('try');
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), $error);
        self::assertSame('acquired', $output);
    }

    public function testInterruptedInitializationAndMissingPinDirectoryFailClosed(): void
    {
        file_put_contents($this->base . '/.archive-pins-initialized', 'shieldx-archive-pins-v1');
        try {
            $this->registry()->withExclusiveLock(static function (): void {});
            self::fail('A missing initialized directory must fail.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('missing', $error->getMessage());
        }
        touch($this->base . '/.archive-pins-initialized', time() - 60);
        mkdir($this->base . '/archive-pins');
        $this->expectException(\RuntimeException::class);
        $this->registry()->withExclusiveLock(static function (): void {});
    }

    /** Earlier releases left the marker and the lock, but no registry, on PHP without fsync. */
    public function testSetupStoppedBeforeItsFirstRegistryIsCompleted(): void
    {
        $directory = $this->base . '/archive-pins';
        mkdir($directory, 0700);
        touch($directory . '/registry.lock');
        file_put_contents($this->base . '/.archive-pins-initialized', 'shieldx-archive-pins-v1');
        touch($directory, time() - 60);
        touch($this->base . '/.archive-pins-initialized', time() - 60);
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            self::assertSame([], $locked->pinnedArchiveIds());
            $locked->pin(self::ARCHIVE, self::OPERATION, 'restore');
        });
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            self::assertSame([self::ARCHIVE], $locked->pinnedArchiveIds());
        });
    }

    public function testLinkedParentFolderCanBeConfirmed(): void
    {
        mkdir($this->base . '/real');
        symlink($this->base . '/real', $this->base . '/link');
        $directory = fopen($this->base . '/link', 'rb');
        try {
            self::assertSame(BackupSync::available(), BackupSync::sync($directory));
        } finally {
            fclose($directory);
            unlink($this->base . '/link');
        }
    }

    public function testInterruptedWorkerLeavesPinAndReleasesLock(): void
    {
        [$process, $pipes] = $this->startWorker('pin');
        fclose($pipes[0]);
        stream_set_timeout($pipes[1], 10);
        self::assertSame("pinned\n", fgets($pipes[1]));
        proc_terminate($process);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        $this->registry()->withExclusiveLock(function (ArchivePinRegistry $locked): void {
            self::assertSame([self::ARCHIVE], $locked->pinnedArchiveIds());
        });
    }

    /** @return array{0:resource,1:array<int,resource>} */
    private function startWorker(string $action): array
    {
        $source = <<<'PHP'
define('ABSPATH', __DIR__ . '/');
$_SERVER['DOCUMENT_ROOT'] = $argv[1];
function wp_json_encode($value, $flags = 0, $depth = 512) { return json_encode($value, $flags, $depth); }
require $argv[1] . '/vendor/autoload.php';
$registry = new \ShieldX\Maintenance\ArchivePinRegistry(new \ShieldX\Storage\FileStorage($argv[2]), 'test-secret');
try {
    $registry->withExclusiveLock(function ($locked) use ($argv) {
        if ($argv[3] === 'pin') {
            $locked->pin($argv[4], $argv[5], 'restore');
            echo "pinned\n";
            flush();
            sleep(30);
        } else {
            echo 'acquired';
        }
    });
} catch (\RuntimeException $error) {
    if (strpos($error->getMessage(), 'busy') === false) { throw $error; }
    echo 'busy';
}
PHP;
        $pipes = [];
        $process = proc_open([PHP_BINARY, '-r', $source, dirname(__DIR__, 2), $this->base, $action, self::ARCHIVE, self::OPERATION], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) {
            throw new \RuntimeException('Could not start the pin registry worker.');
        }
        return [$process, $pipes];
    }

    private function registry(): ArchivePinRegistry
    {
        return new ArchivePinRegistry(new FileStorage($this->base), 'test-secret');
    }
}
