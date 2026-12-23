<?php

declare(strict_types=1);

namespace {
    function wp_timezone(): DateTimeZone
    {
        return new DateTimeZone('Asia/Kuala_Lumpur');
    }
}

namespace ShieldX\Maintenance {
    // Simulate quota exhaustion and streams which accept only a partial chunk.
    function fwrite($handle, string $bytes)
    {
        return ftell($handle) >= 6 ? 0 : \fwrite($handle, substr($bytes, 0, 2));
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\DatabaseBackupManager;

    final class BackupBoundaryTest extends TestCase
    {
        public function testMidnightUsesTheSiteCalendar(): void
        {
            self::assertSame(strtotime('2025-11-30 16:00:00 UTC'), DatabaseBackupManager::backupCleanupCutoff('2025-12-01'));
            self::assertNull(DatabaseBackupManager::backupCleanupCutoff('2025-02-29'));
        }

        public function testShortWritesCompleteAndZeroProgressStopsTheWriter(): void
        {
            $manager = (new \ReflectionClass(DatabaseBackupManager::class))->newInstanceWithoutConstructor();
            $write = new \ReflectionMethod($manager, 'writeStreamChunk');
            $write->setAccessible(true);
            $stream = fopen('php://memory', 'w+b');
            try {
                $write->invoke($manager, $stream, 'abcdef');
                rewind($stream);
                self::assertSame('abcdef', stream_get_contents($stream));
                $this->expectException(\RuntimeException::class);
                $write->invoke($manager, $stream, 'g');
            } finally {
                fclose($stream);
            }
        }
    }
}
