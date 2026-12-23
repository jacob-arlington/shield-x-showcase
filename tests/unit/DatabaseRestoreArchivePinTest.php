<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\SetupDownloadPin;
use ShieldX\Storage\FileStorage;

final class DatabaseRestoreArchivePinTest extends TestCase
{
    /** @runInSeparateProcess */
    public function testArchiveReadRequiresTheCallersOwnDurablePin(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-read-pin-' . bin2hex(random_bytes(8)));
        $storage->ensure();
        try {
            $backup = 'db-20261201-010203-' . str_repeat('a', 32);
            $owner = str_repeat('b', 32);
            $other = str_repeat('c', 32);
            $manager = new DatabaseBackupManager(null, $storage);
            $method = new \ReflectionMethod($manager, 'archiveReadProtected');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            self::assertFalse($method->invoke($manager, $backup, ''));
            $pins = new ArchivePinRegistry($storage, (string) wp_salt('auth'));
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backup, $other): void { $registry->pin($backup, $other, 'restore'); });
            self::assertFalse($method->invoke($manager, $backup, $owner));
            try { $manager->backupByIdUnderArchiveLock($backup, $pins); self::fail('An unlocked registry was accepted.'); }
            catch (\RuntimeException $error) { self::assertStringContainsString('lock', $error->getMessage()); }
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($manager, $backup, $owner): void {
                try { $manager->backupByIdUnderArchiveLock($backup, $registry, $owner); self::fail('An unowned archive pin was accepted.'); }
                catch (\RuntimeException $error) { self::assertStringContainsString('does not own', $error->getMessage()); }
                self::assertNull($manager->backupByIdUnderArchiveLock($backup, $registry));
            });
            $otherStorage = new FileStorage(sys_get_temp_dir() . '/shieldx-other-read-pin-' . bin2hex(random_bytes(8)));
            $otherStorage->ensure();
            try {
                $otherRegistry = new ArchivePinRegistry($otherStorage, (string) wp_salt('auth'));
                $otherRegistry->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($manager, $backup): void {
                    try { $manager->backupByIdUnderArchiveLock($backup, $registry); self::fail('A different storage registry was accepted.'); }
                    catch (\RuntimeException $error) { self::assertStringContainsString('does not match', $error->getMessage()); }
                });
            } finally { $otherStorage->remove(); }
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backup, $owner): void { $registry->pin($backup, $owner, 'restore'); });
            self::assertTrue($method->invoke($manager, $backup, $owner));
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backup, $owner): void { $registry->release($backup, $owner); });
            self::assertFalse($method->invoke($manager, $backup, $owner));
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backup, $other): void { $registry->release($backup, $other); });
            $manager->withPinnedArchiveRead($backup, false, static function ($archive) use ($pins, $backup): void {
                self::assertNull($archive);
                self::assertContains($backup, $pins->withExclusiveLock(static function (ArchivePinRegistry $registry): array { return $registry->pinnedArchiveIds(); }));
            });
            self::assertNotContains($backup, $pins->withExclusiveLock(static function (ArchivePinRegistry $registry): array { return $registry->pinnedArchiveIds(); }));
        } finally { $storage->remove(); }
    }

    /** @runInSeparateProcess */
    public function testMissingArchiveStillHasDurablePinAfterRestoreStops(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $directory = sys_get_temp_dir() . '/shieldx-restore-pin-' . bin2hex(random_bytes(8));
        define('SHIELDX_STORAGE_DIR', $directory);
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        try {
            $backupId = 'db-20261201-010203-' . str_repeat('a', 32);
            $manager = new DatabaseBackupManager((object) ['prefix' => 'wp_'], $storage);
            $result = $manager->restore($backupId, null, false, false);
            self::assertFalse($result['ok']);
            self::assertStringContainsString('interlock', $result['message']);
            $pins = ArchivePinRegistry::fromWordPress()->withExclusiveLock(static function (ArchivePinRegistry $registry): array {
                return $registry->pinnedArchiveIds();
            });
            self::assertContains($backupId, $pins);
        } finally { $storage->remove(); }
    }

    /** @runInSeparateProcess */
    public function testSetupManifestPinsItsCapturedEventArchive(): void
    {
        $directory = sys_get_temp_dir() . '/shieldx-setup-pin-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($directory);
        $storage->ensure();
        try {
            $backupId = 'db-20261201-010203-' . str_repeat('a', 32);
            $restoreId = 'restore-20261201-010203-' . str_repeat('b', 32);
            $scope = new SetupScopeRestore();
            $method = new \ReflectionMethod($scope, 'pinSetupManifestArchive');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $registry = new ArchivePinRegistry($storage, wp_salt('auth'));
            $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($method, $scope, $backupId, $restoreId): void {
                $pins->pin($backupId, $restoreId, 'restore_point');
                $method->invoke($scope, $pins, ['scope_events' => ['status' => 'captured'], 'database_backup' => ['backup_id' => $backupId]], $restoreId);
                self::assertTrue($pins->hasPin($backupId, SetupScopeRestore::setupArchivePinOwner($restoreId)));
                self::assertTrue($pins->hasPin($backupId, $restoreId));
            });
            $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($backupId, $restoreId): void {
                self::assertTrue($pins->hasPin($backupId, SetupScopeRestore::setupArchivePinOwner($restoreId)));
            });
        } finally { $storage->remove(); }
    }

    /** @runInSeparateProcess */
    public function testSetupDownloadHandoffRetainsMismatchesAndTransfersOnlyVerifiedArchive(): void
    {
        $directory = sys_get_temp_dir() . '/shieldx-setup-handoff-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($directory);
        $storage->ensure();
        try {
            $backup = 'db-20261201-010203-' . str_repeat('a', 32);
            $other = 'db-20261201-010203-' . str_repeat('c', 32);
            $restore = 'restore-20261201-010203-' . str_repeat('b', 32);
            $download = SetupDownloadPin::operationId($restore);
            $registry = new ArchivePinRegistry($storage, wp_salt('auth'));
            $scope = new SetupScopeRestore();
            $handoff = new \ReflectionMethod($scope, 'handoffSetupDownloadPin');
            if (PHP_VERSION_ID < 80100) {
                $handoff->setAccessible(true);
            }
            $manifest = ['scope_events' => ['status' => 'captured'], 'database_backup' => ['backup_id' => $backup]];
            try {
                $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($handoff, $scope, $manifest, $restore, $backup): void {
                    $handoff->invoke($scope, $pins, $manifest, $restore, $backup);
                });
                self::fail('A missing download pin must fail closed.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('protection is unavailable', $error->getMessage());
            }
            $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($backup, $download): void { $pins->pin($backup, $download, 'remote_restore'); });
            try {
                $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($handoff, $scope, $manifest, $restore, $other): void {
                    $handoff->invoke($scope, $pins, $manifest, $restore, $other);
                });
                self::fail('The download must match the verified manifest.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('does not match', $error->getMessage());
            }
            $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($handoff, $scope, $manifest, $restore, $backup, $download): void {
                self::assertTrue($pins->hasPin($backup, $download));
                $handoff->invoke($scope, $pins, $manifest, $restore, $backup);
                self::assertFalse($pins->hasPin($backup, $download));
                self::assertTrue($pins->hasPin($backup, SetupScopeRestore::setupArchivePinOwner($restore)));
                $handoff->invoke($scope, $pins, $manifest, $restore, $backup);
            });
        } finally { $storage->remove(); }
    }
}
