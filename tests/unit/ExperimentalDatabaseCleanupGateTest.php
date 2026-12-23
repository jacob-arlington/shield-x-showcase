<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Storage\FileStorage;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\RestorePointManager;

final class ExperimentalDatabaseCleanupGateTest extends TestCase
{
    /** @runInSeparateProcess */
    public function testCleanupStopsBeforeDeletingArchivesWhenTargetedCoverageIsUnavailable(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-db-cleanup-gate-' . bin2hex(random_bytes(6));
        mkdir($base . '/db-backups', 0700, true);
        $archive = $base . '/db-backups/db-20200101-000000-' . str_repeat('a', 32) . '.sql';
        file_put_contents($archive, 'original');
        $result = (new DatabaseBackupManager(null, new FileStorage($base)))->deleteBeforeDate(gmdate('Y-m-d'));
        self::assertFalse($result['ok']);
        self::assertSame(0, $result['deleted_files']);
        self::assertSame('original', file_get_contents($archive));
        self::assertFalse((new DatabaseBackupManager(null, new FileStorage($base)))->deleteSetupEventBackup('db-unused', 'restore-unused', 1));
        unlink($archive);
        rmdir($base . '/db-backups');
        rmdir($base);
    }

    public function testAdminGuardRunsBeforeConfirmedDatabaseBackupCleanup(): void
    {
        $method = new \ReflectionMethod(\ShieldX\Admin\AdminPage::class, 'deleteDatabaseBackupsBefore');
        $lines = file($method->getFileName());
        $source = implode('', array_slice($lines, $method->getStartLine() - 1, $method->getEndLine() - $method->getStartLine() + 1));
        self::assertLessThan(strpos($source, '->deleteConfirmedBackupsBefore('), strpos($source, 'self::targetedBackupsEnabled()'));
    }

    /** @runInSeparateProcess */
    public function testRestorePointReferenceIsPinnedDurablyBeforePublication(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-restore-pin-' . bin2hex(random_bytes(6));
        mkdir($base . '/site', 0700, true);
        $_SERVER['DOCUMENT_ROOT'] = $base . '/site';
        $storage = new FileStorage($base . '/storage');
        $storage->ensure();
        $reflection = new \ReflectionClass(RestorePointManager::class);
        $manager = $reflection->newInstanceWithoutConstructor();
        $property = $reflection->getProperty('storage');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue($manager, $storage);
        $retain = $reflection->getMethod('retainDatabaseArchiveForRestorePoint');
        if (PHP_VERSION_ID < 80100) {
            $retain->setAccessible(true);
        }
        $archive = 'db-20261201-010203-' . str_repeat('a', 32);
        $owner = 'restore-20261201-010203-' . str_repeat('b', 32);
        $retain->invoke($manager, $archive, $owner);
        $retain->invoke($manager, $archive, $owner);
        $registry = new ArchivePinRegistry($storage, wp_salt('auth'));
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($archive, $owner): void {
            self::assertTrue($pins->hasPin($archive, $owner));
        });
        $batch = $reflection->getMethod('runProgressiveCreateBatchFromState');
        $lines = file($batch->getFileName());
        $source = implode('', array_slice($lines, $batch->getStartLine() - 1, $batch->getEndLine() - $batch->getStartLine() + 1));
        self::assertLessThan(strpos($source, "\$job['database_backup_id'] = \$dbBackupId"), strpos($source, '$this->retainDatabaseArchiveForRestorePoint('));
        $cleanup = $reflection->getMethod('cleanupSetupEventStage');
        $lines = file($cleanup->getFileName());
        $cleanupSource = implode('', array_slice($lines, $cleanup->getStartLine() - 1, $cleanup->getEndLine() - $cleanup->getStartLine() + 1));
        self::assertLessThan(strpos($cleanupSource, '->deleteEventStage('), strpos($cleanupSource, 'SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS'));
        $storage->remove();
        rmdir($base . '/site');
        rmdir($base);
    }
}
