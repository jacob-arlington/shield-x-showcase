<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\BackupInventoryCursorProvider;
use ShieldX\Maintenance\ExperimentalBackupReferenceInventory;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\ExperimentalBackupCatalog;
use ShieldX\Maintenance\BackupSurvivorImmutability;
use ShieldX\Maintenance\FsVerityBackupSurvivor;
use ShieldX\Maintenance\CooperativeBackupSurvivor;
use ShieldX\Maintenance\BackupCleanupExclusion;
use ShieldX\Maintenance\BackupCleanupExclusionLease;
use ShieldX\Storage\FileStorage;

require_once dirname(__DIR__) . '/fixtures/v3-catalog-drain-fixture.php';
require_once dirname(__DIR__, 2) . '/scripts/FsVerityBackupSurvivor.php';

final class ReferenceInventoryCursorFixture implements BackupInventoryCursorProvider
{
    public $ids = [];
    public $identity = 'epoch-1';
    public function begin(): array { return ['identity' => $this->identity, 'cursor' => '0']; }
    public function assertCurrent(string $identity): void
    {
        if ($identity !== $this->identity) { throw new \RuntimeException('Inventory changed.'); }
    }
    public function next(string $identity, string $cursor): array
    {
        $i = (int) $cursor;
        return isset($this->ids[$i]) ? ['done' => false, 'cursor' => (string) ($i + 1), 'restore_id' => $this->ids[$i]]
            : ['done' => true, 'cursor' => $cursor];
    }
}

/** Test-only content measurement; production requires kernel-backed immutability. */
final class ReferenceInventoryImmutableFixture implements BackupSurvivorImmutability
{
    public function measure(string $path): string { return 'sha256:' . hash_file('sha256', $path); }
}

/** Test-only stub; it does not establish exclusion of any real recovery. */
final class ReferenceInventoryExclusionFixture implements BackupCleanupExclusion, BackupCleanupExclusionLease
{
    public $failAt = 0;
    public $checks = 0;
    public $defer = false;
    public $suppress = false;
    public $deferred;
    private $held = '';
    public function withExclusion(string $backupId, callable $operation): void
    {
        if ($this->defer) { $this->deferred = $operation; return; }
        $this->held = $backupId;
        try { $operation($this); }
        catch (\Throwable $error) { if (!$this->suppress) { throw $error; } }
        finally { $this->held = ''; }
    }
    public function assertHeld(string $backupId): void
    {
        $this->checks++;
        if ($this->held !== $backupId || $this->checks === $this->failAt) { throw new \RuntimeException('Fixture exclusion was lost.'); }
    }
}

final class ExperimentalBackupReferenceInventoryTest extends TestCase
{
    private $base;
    private $storage;
    private $manager;
    private $cursor;
    private $pins;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) { self::markTestSkipped('Requires durable POSIX storage.'); }
        $this->base = sys_get_temp_dir() . '/shieldx-reference-inventory-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site', 0700, true);
        mkdir($this->base . '/jobs', 0700, true);
        $_SERVER['DOCUMENT_ROOT'] = $this->base . '/site';
        $this->storage = new FileStorage($this->base . '/storage');
        $this->storage->ensure();
        $class = new \ReflectionClass(RestorePointManager::class);
        $this->manager = $class->newInstanceWithoutConstructor();
        $property = $class->getProperty('storage');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue($this->manager, $this->storage);
        $this->pins = new ArchivePinRegistry($this->storage, wp_salt('auth'));
        $this->cursor = new ReferenceInventoryCursorFixture();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_valid_nonces']['shieldx_v3_database_cleanup']);
        $remove = static function (string $path) use (&$remove): void {
            if (!is_dir($path) || is_link($path)) { @unlink($path); return; }
            foreach (new \FilesystemIterator($path) as $child) { $remove($child->getPathname()); }
            @rmdir($path);
        };
        $remove($this->base);
    }

    private function inventory(?BackupInventoryCursorProvider $provider = null): ExperimentalBackupReferenceInventory
    {
        return new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $provider ?: $this->cursor,
            $this->manager, $this->pins, $this->base . '/site', new DatabaseBackupManager(null, $this->storage), $this->storage,
            new ReferenceInventoryImmutableFixture(), new ReferenceInventoryExclusionFixture());
    }

    private function manifest(string $id, ?string $archive): string
    {
        $dir = $this->base . '/storage/restore-points/' . $id;
        mkdir($dir, 0700);
        $manifest = ['format' => 'shieldx-restore-point-v2', 'restore_id' => $id, 'include_database' => $archive !== null,
            'database_backup' => $archive === null ? null : ['ok' => true, 'backup_id' => $archive]];
        $hmac = new \ReflectionMethod(RestorePointManager::class, 'manifestHmac');
        if (PHP_VERSION_ID < 80100) {
            $hmac->setAccessible(true);
        }
        $manifest['manifest_hmac'] = $hmac->invoke($this->manager, $manifest);
        file_put_contents($dir . '/manifest.json', json_encode($manifest));
        return $dir . '/manifest.json';
    }

    public function testResumesAndPinsOnlyAuthenticatedReferences(): void
    {
        $restore = 'restore-20261201-010203-' . str_repeat('a', 32);
        $other = 'restore-20261201-010204-' . str_repeat('b', 32);
        $archive = 'db-20261201-010203-' . str_repeat('c', 32);
        $this->manifest($restore, $archive);
        $this->manifest($other, null);
        $this->cursor->ids = [$restore, $other];
        $state = $this->inventory()->start();
        $state = $this->inventory()->step($state['id']);
        $state = $this->inventory()->step($state['id']);
        $state = $this->inventory()->step($state['id']);
        self::assertSame('complete', $state['status']);
        self::assertSame(2, $state['count']);
        self::assertSame(1, $state['pinned']);
        self::assertFalse($state['cleanup_ready']);
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($archive, $restore): void {
            self::assertTrue($pins->hasPin($archive, $restore));
        });
    }

    public function testChangedAndCorruptInventoriesCannotComplete(): void
    {
        $restore = 'restore-20261201-010203-' . str_repeat('a', 32);
        $path = $this->manifest($restore, 'db-20261201-010203-' . str_repeat('c', 32));
        $this->cursor->ids = [$restore];
        $state = $this->inventory()->start();
        file_put_contents($path, '{}');
        try { $this->inventory()->step($state['id']); self::fail('Invalid manifest must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('authenticated', $error->getMessage()); }
        $this->cursor->identity = 'epoch-2';
        $this->expectExceptionMessage('changed');
        $this->inventory()->step($state['id']);
    }

    public function testInventoryCannotRaceAnActiveConsumerPinLock(): void
    {
        $state = $this->inventory()->start();
        $this->pins->withExclusiveLock(function () use ($state): void {
            $otherPins = new ArchivePinRegistry($this->storage, wp_salt('auth'));
            $inventory = new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $this->cursor,
                $this->manager, $otherPins, $this->base . '/site');
            try { $inventory->step($state['id']); self::fail('Registry lock must exclude concurrent work.'); }
            catch (\RuntimeException $error) { self::assertStringContainsString('busy', $error->getMessage()); }
        });
    }

    public function testUnrecognizedReferenceAndTamperedCheckpointFailClosed(): void
    {
        $this->cursor->ids = ['unknown-manifest'];
        $state = $this->inventory()->start();
        try { $this->inventory()->step($state['id']); self::fail('Unknown reference must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('unrecognized', $error->getMessage()); }
        file_put_contents($this->base . '/jobs/' . $state['id'] . '/state', 'corrupt');
        $this->expectExceptionMessage('authentication');
        $this->inventory()->step($state['id']);
    }

    /** @runInSeparateProcess */
    public function testNewLargeManifestUsesBoundedAuthenticatedReferencePage(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $restore = 'restore-20261201-010203-' . str_repeat('a', 32);
        $archive = 'db-20261201-010203-' . str_repeat('c', 32);
        $manifest = ['format' => 'shieldx-restore-point-v2', 'restore_id' => $restore, 'include_database' => true,
            'database_backup' => ['ok' => true, 'backup_id' => $archive], 'large_field' => str_repeat('x', 1200000)];
        $writer = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $writer->setAccessible(true);
        }
        self::assertTrue($writer->invoke($this->manager, $restore, $manifest));
        $dir = $this->base . '/storage/restore-points/' . $restore;
        self::assertGreaterThan(1048576, filesize($dir . '/manifest.json'));
        self::assertLessThan(8192, filesize($dir . '/db-reference-v3.json'));
        $this->cursor->ids = [$restore];
        $state = $this->inventory()->start();
        for ($i = 0; $i < 12 && $state['pinned'] === 0; $i++) { $state = $this->inventory()->step($state['id']); }
        self::assertSame(1, $state['pinned']);
        file_put_contents($dir . '/replacement', '{}');
        rename($dir . '/replacement', $dir . '/manifest.json');
        $this->expectExceptionMessage('stale');
        $this->manager->prepareDatabaseReferenceInventory($restore);
    }

    /** @runInSeparateProcess */
    public function testSameSizeSameSecondInPlaceEditFailsDigestVerification(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $restore = 'restore-20261201-010203-' . str_repeat('a', 32);
        $archive = 'db-20261201-010203-' . str_repeat('c', 32);
        $manifest = ['format' => 'shieldx-restore-point-v2', 'restore_id' => $restore, 'include_database' => true,
            'database_backup' => ['ok' => true, 'backup_id' => $archive], 'large_field' => str_repeat('x', 300000)];
        $writer = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $writer->setAccessible(true);
        }
        $path = $this->base . '/storage/restore-points/' . $restore . '/manifest.json';
        for ($attempt = 0; $attempt < 5; $attempt++) {
            self::assertTrue($writer->invoke($this->manager, $restore, $manifest));
            clearstatcache(true, $path);
            $before = stat($path);
            $contents = file_get_contents($path);
            $offset = strpos($contents, str_repeat('x', 10));
            $handle = fopen($path, 'r+b');
            fseek($handle, $offset);
            fwrite($handle, 'y');
            fclose($handle);
            touch($path, $before['mtime']);
            clearstatcache(true, $path);
            $after = stat($path);
            if ($before['ino'] === $after['ino'] && $before['size'] === $after['size']
                && $before['mtime'] === $after['mtime'] && $before['ctime'] === $after['ctime']) { break; }
        }
        self::assertSame($before['ino'], $after['ino']);
        self::assertSame($before['size'], $after['size']);
        self::assertSame($before['mtime'], $after['mtime']);
        self::assertSame($before['ctime'], $after['ctime']);
        $this->cursor->ids = [$restore];
        $state = $this->inventory()->start();
        $this->expectExceptionMessage('digest authentication');
        for ($i = 0; $i < 8; $i++) { $state = $this->inventory()->step($state['id']); }
    }

    public function testActualDeletionWaitsForConsumerAndPreservesVerifiedSurvivor(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('Requires ZIP support.'); }
        $candidate = 'db-20200101-000000-' . str_repeat('a', 32);
        $survivor = 'db-20200102-000000-' . str_repeat('b', 32);
        $this->signedDatabaseBackup($candidate);
        $this->signedDatabaseBackup($survivor);
        $catalog = $this->catalogWithBackups($candidate, $survivor);
        $inventory = new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $catalog, $this->manager,
            $this->pins, $this->base . '/site', new DatabaseBackupManager(null, $this->storage), $this->storage,
            new CooperativeBackupSurvivor());
        $state = $inventory->start();
        for ($i = 0; $i < 5 && $state['status'] !== 'complete'; $i++) { $state = $inventory->step($state['id']); }
        $state = $inventory->beginSurvivorVerification($state['id'], $survivor);
        for ($i = 0; $i < 5 && $state['survivor_status'] !== 'verified'; $i++) {
            $state = $inventory->stepSurvivorVerification($state['id']);
        }
        self::assertSame('verified', $state['survivor_status']);
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate] = 'valid';
        $error = null;
        try {
            $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate);
        } catch (\RuntimeException $caught) { $error = $caught; }
        self::assertInstanceOf(\RuntimeException::class, $error, 'Deletion must refuse to run without emergency recovery exclusion.');
        self::assertStringContainsString('emergency recovery exclusion', $error->getMessage());
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $exclusion = new ReferenceInventoryExclusionFixture();
        $inventory = new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $catalog, $this->manager,
            $this->pins, $this->base . '/site', new DatabaseBackupManager(null, $this->storage), $this->storage,
            new CooperativeBackupSurvivor(), $exclusion);
        $exclusion->defer = true;
        try { $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate); self::fail('Deferred exclusion must not run deletion.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('did not complete', $error->getMessage()); }
        try { ($exclusion->deferred)($exclusion); self::fail('A callback cannot run after its lease ends.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('exclusion is invalid', $error->getMessage()); }
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $exclusion->defer = false;
        $exclusion->suppress = true;
        $exclusion->failAt = 2;
        try { $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate); self::fail('A suppressed lease error must not report success.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('did not complete', $error->getMessage()); }
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $exclusion->suppress = false;
        $exclusion->checks = 0;
        $exclusion->failAt = 2;
        try { $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate); self::fail('Lost exclusion must stop deletion.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('Fixture exclusion was lost', $error->getMessage()); }
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $exclusion->checks = 0;
        $exclusion->failAt = 0;
        $pipes = [];
        $worker = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/v3-cleanup-race-worker.php', $this->base, $candidate],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        self::assertIsResource($worker);
        try {
            $deadline = microtime(true) + 5;
            while (!is_file($this->base . '/worker-ready') && microtime(true) < $deadline) { usleep(20000); }
            self::assertFileExists($this->base . '/worker-ready');
            try {
                $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate);
                self::fail('Deletion must wait for a concurrent registry holder.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('busy', $error->getMessage()); }
        } finally {
            file_put_contents($this->base . '/worker-release', 'release');
            foreach ($pipes as $pipe) { fclose($pipe); }
            $exit = proc_close($worker);
        }
        self::assertSame(0, $exit);
        $owner = str_repeat('d', 32);
        try {
            $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate);
            self::fail('A consumer pin must prevent deletion.');
        } catch (\RuntimeException $error) { self::assertStringContainsString('in use', $error->getMessage()); }
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($candidate, $owner): void { $pins->release($candidate, $owner); });
        $result = $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate);
        self::assertSame(1, $result['deleted']);
        self::assertFileDoesNotExist($this->base . '/storage/db-backups/' . $candidate . '.zip');
        self::assertFileExists($this->base . '/storage/db-backups/' . $survivor . '.zip');
        unset($GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate]);
    }

    public function testCorruptSurvivorPagePreventsDeletion(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('Requires ZIP support.'); }
        $candidate = 'db-20200101-000000-' . str_repeat('a', 32);
        $survivor = 'db-20200102-000000-' . str_repeat('b', 32);
        $this->signedDatabaseBackup($candidate);
        $this->signedDatabaseBackup($survivor);
        $catalog = $this->catalogWithBackups($candidate, $survivor);
        $inventory = $this->inventory($catalog);
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($this->base . '/storage/db-backups/' . $survivor . '.zip'));
        $zip->addFromString('parts/table-000000-page-000000000000.json', '[{"id":2}]');
        $zip->close();
        $state = $inventory->start();
        for ($i = 0; $i < 5 && $state['status'] !== 'complete'; $i++) { $state = $inventory->step($state['id']); }
        $state = $inventory->beginSurvivorVerification($state['id'], $survivor);
        try {
            $inventory->stepSurvivorVerification($state['id']);
            self::fail('A corrupted survivor page must fail verification.');
        } catch (\RuntimeException $error) { self::assertStringContainsString('failed verification', $error->getMessage()); }
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        self::assertFileExists($this->base . '/storage/db-backups/' . $survivor . '.zip');
    }

    public function testInterruptedDeletionIsReconciledWithoutReplacementCopy(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('Requires ZIP support.'); }
        $candidate = 'db-20200101-000000-' . str_repeat('a', 32);
        $survivor = 'db-20200102-000000-' . str_repeat('b', 32);
        $this->signedDatabaseBackup($candidate);
        $this->signedDatabaseBackup($survivor);
        $inventory = $this->inventory($this->catalogWithBackups($candidate, $survivor));
        $state = $inventory->start();
        for ($i = 0; $i < 5 && $state['status'] !== 'complete'; $i++) { $state = $inventory->step($state['id']); }
        $directory = $this->base . '/jobs/' . $state['id'];
        $read = new \ReflectionMethod(ExperimentalBackupReferenceInventory::class, 'read');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
        }
        $write = new \ReflectionMethod(ExperimentalBackupReferenceInventory::class, 'write');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        $identity = new \ReflectionMethod(ExperimentalBackupReferenceInventory::class, 'backupIdentity');
        if (PHP_VERSION_ID < 80100) {
            $identity->setAccessible(true);
        }
        $persisted = $read->invoke($inventory, $directory, $state['id']);
        $persisted['deletion'] = ['backup_id' => $candidate, 'identity' => $identity->invoke($inventory, $candidate)];
        $write->invoke($inventory, $directory, $persisted);
        unlink($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate] = 'valid';
        $result = $inventory->reconcileDeletion($state['id'], $candidate, 'valid', $candidate);
        self::assertSame('deleted', $result['outcome']);
        self::assertSame(1, $result['deleted']);
        self::assertFileDoesNotExist($this->base . '/storage/db-backups/' . $candidate . '.zip');
        self::assertFileExists($this->base . '/storage/db-backups/' . $survivor . '.zip');
        unset($GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate]);
    }

    public function testCleanupRequiresARealImmutabilityProvider(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('Requires ZIP support.'); }
        $candidate = 'db-20200101-000000-' . str_repeat('a', 32);
        $survivor = 'db-20200102-000000-' . str_repeat('b', 32);
        $this->signedDatabaseBackup($candidate);
        $this->signedDatabaseBackup($survivor);
        $catalog = $this->catalogWithBackups($candidate, $survivor);
        $inventory = new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $catalog, $this->manager,
            $this->pins, $this->base . '/site', new DatabaseBackupManager(null, $this->storage), $this->storage);
        $GLOBALS['shieldx_test_current_user_id'] = 21;
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_v3_database_cleanup'] = 'start';
        $state = $inventory->startForAdmin(21, $candidate, $survivor, gmdate('Y-m-d'), 'start');
        for ($i = 0; $i < 5 && $state['status'] !== 'complete'; $i++) { $state = $inventory->advanceForAdmin($state['id'], 21); }
        try { $inventory->beginSurvivorVerification($state['id'], $survivor); self::fail('Missing immutability provider must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('immutable survivor', $error->getMessage()); }
        $owner = substr($state['id'], strlen('inventory-'));
        self::assertSame('cancelled', $inventory->cancelForAdmin($state['id'], 21)['phase']);
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($survivor, $owner): void {
            self::assertFalse($pins->hasPin($survivor, $owner));
        });
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $this->expectException(\RuntimeException::class);
        (new FsVerityBackupSurvivor())->measure($this->base . '/storage/db-backups/' . $survivor . '.zip');
    }

    public function testLeaseFailureAfterUnlinkRetainsAReconciliationRecord(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('Requires ZIP support.'); }
        $candidate = 'db-20200101-000000-' . str_repeat('a', 32);
        $survivor = 'db-20200102-000000-' . str_repeat('b', 32);
        $this->signedDatabaseBackup($candidate);
        $this->signedDatabaseBackup($survivor);
        file_put_contents($this->base . '/storage/db-backups/' . $candidate . '.meta.json', '{}');
        $catalog = $this->catalogWithBackups($candidate, $survivor);
        $exclusion = new ReferenceInventoryExclusionFixture();
        $inventory = new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $catalog, $this->manager,
            $this->pins, $this->base . '/site', new DatabaseBackupManager(null, $this->storage), $this->storage,
            new CooperativeBackupSurvivor(), $exclusion);
        $state = $inventory->start();
        while ($state['status'] !== 'complete') { $state = $inventory->step($state['id']); }
        $state = $inventory->beginSurvivorVerification($state['id'], $survivor);
        while ($state['survivor_status'] !== 'verified') { $state = $inventory->stepSurvivorVerification($state['id']); }
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate] = 'valid';
        $exclusion->failAt = 3;
        try { $inventory->deleteCandidate($state['id'], $candidate, gmdate('Y-m-d'), 'valid', $candidate); self::fail('A lost lease must not report completion.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('Fixture exclusion was lost', $error->getMessage()); }
        self::assertFileDoesNotExist($this->base . '/storage/db-backups/' . $candidate . '.zip');
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.meta.json');
        self::assertSame('deleted', $inventory->reconcileDeletion($state['id'], $candidate, 'valid', $candidate)['outcome']);
        self::assertFileExists($this->base . '/storage/db-backups/' . $survivor . '.zip');
        unset($GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate]);
    }

    public function testAdminJobRequiresOwnerAndExplicitDeletionConfirmation(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('Requires ZIP support.'); }
        $candidate = 'db-20200101-000000-' . str_repeat('a', 32);
        $survivor = 'db-20200102-000000-' . str_repeat('b', 32);
        $this->signedDatabaseBackup($candidate);
        $this->signedDatabaseBackup($survivor);
        $catalog = $this->catalogWithBackups($candidate, $survivor);
        $inventory = new ExperimentalBackupReferenceInventory($this->base . '/jobs', 'inventory-key', $catalog, $this->manager,
            $this->pins, $this->base . '/site', new DatabaseBackupManager(null, $this->storage), $this->storage,
            new CooperativeBackupSurvivor(), new ReferenceInventoryExclusionFixture());
        $GLOBALS['shieldx_test_current_user_id'] = 21;
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_v3_database_cleanup'] = 'start';
        $state = $inventory->startForAdmin(21, $candidate, $survivor, gmdate('Y-m-d'), 'start');
        $GLOBALS['shieldx_test_current_user_id'] = 22;
        try { $inventory->advanceForAdmin($state['id'], 22); self::fail('Another administrator cannot take over this job.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('another administrator', $error->getMessage()); }
        $GLOBALS['shieldx_test_current_user_id'] = 21;
        for ($i = 0; $i < 12 && ($state['phase'] ?? '') !== 'ready'; $i++) { $state = $inventory->advanceForAdmin($state['id'], 21); }
        self::assertSame('ready', $state['phase']);
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate] = 'delete';
        try { $inventory->deleteForAdmin($state['id'], 21, 'delete', ''); self::fail('Explicit confirmation is required.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('Confirm', $error->getMessage()); }
        self::assertFileExists($this->base . '/storage/db-backups/' . $candidate . '.zip');
        $inventory->deleteForAdmin($state['id'], 21, 'delete', $candidate);
        self::assertSame('completed', $inventory->advanceForAdmin($state['id'], 21)['phase']);
        $owner = substr($state['id'], strlen('inventory-'));
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($survivor, $owner): void {
            self::assertFalse($pins->hasPin($survivor, $owner));
        });
        $third = 'db-20200103-000000-' . str_repeat('c', 32);
        $this->signedDatabaseBackup($third);
        $this->pins->withExclusiveLock(static function () use ($catalog, $third): void { $catalog->append('database', $third, 'all'); });
        $cancelled = $inventory->startForAdmin(21, $survivor, $third, gmdate('Y-m-d'), 'start');
        for ($i = 0; $i < 12 && ($cancelled['phase'] ?? '') !== 'ready'; $i++) { $cancelled = $inventory->advanceForAdmin($cancelled['id'], 21); }
        self::assertSame('cancelled', $inventory->cancelForAdmin($cancelled['id'], 21)['phase']);
        $cancelOwner = substr($cancelled['id'], strlen('inventory-'));
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($third, $cancelOwner): void {
            self::assertFalse($pins->hasPin($third, $cancelOwner));
        });
        self::assertFileExists($this->base . '/storage/db-backups/' . $survivor . '.zip');
        unset($GLOBALS['shieldx_test_valid_nonces']['shieldx_delete_inventoried_backup_' . $candidate]);
    }

    private function catalogWithBackups(string $first, string $second): ExperimentalBackupCatalog
    {
        $catalog = new ExperimentalBackupCatalog($this->storage, $this->pins, wp_salt('auth'), $this->base . '/site');
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_initialize_v3_backup_catalog'] = 'valid';
        $catalog->initialize('valid', \shieldx_fixture_catalog_drain($catalog));
        $this->pins->withExclusiveLock(static function () use ($catalog, $first, $second): void {
            $catalog->append('database', $first, 'all');
            $catalog->append('database', $second, 'all');
        });
        unset($GLOBALS['shieldx_test_valid_nonces']['shieldx_initialize_v3_backup_catalog']);
        return $catalog;
    }

    private function signedDatabaseBackup(string $id): void
    {
        $page = json_encode([['id' => 1]]);
        $entry = 'parts/table-000000-page-000000000000.json';
        $manifest = ['backup_id' => $id, 'format' => 'shieldx-db-json-v2', 'row_export_mode' => 'complete',
            'truncated_tables' => 0, 'warning_count' => 0, 'table_count' => 1, 'rows_exported' => 1,
            'tables' => [['name' => 'wp_test', 'create_sql' => 'CREATE TABLE wp_test (id int)', 'rows_exported' => 1, 'pages' => [
                ['path' => $entry, 'bytes' => strlen($page), 'rows' => 1, 'sha256' => hash('sha256', $page)],
            ]]]];
        $manager = new DatabaseBackupManager(null, $this->storage);
        $sign = new \ReflectionMethod(DatabaseBackupManager::class, 'signPayload');
        if (PHP_VERSION_ID < 80100) {
            $sign->setAccessible(true);
        }
        $manifest['signature'] = ['alg' => 'hmac-sha256-parts-v1', 'value' => $sign->invoke($manager, $manifest)];
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($this->base . '/storage/db-backups/' . $id . '.zip', \ZipArchive::CREATE));
        $zip->addFromString($id . '.json', json_encode($manifest));
        $zip->addFromString($entry, $page);
        $zip->close();
    }
}
