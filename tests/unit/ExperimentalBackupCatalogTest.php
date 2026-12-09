<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\ExperimentalBackupCatalog;
use ShieldX\Storage\FileStorage;
use ShieldX\Maintenance\BackupCatalogActivationGuard;
use ShieldX\Maintenance\BackupCatalogDrainLease;
use ShieldX\Maintenance\BackupCatalogDrainProvider;

require_once dirname(__DIR__) . '/fixtures/v3-catalog-drain-fixture.php';

final class ExperimentalBackupCatalogTest extends TestCase
{
    private $base;
    private $storage;
    private $pins;
    private $catalog;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) { self::markTestSkipped('Requires durable POSIX storage.'); }
        $this->base = sys_get_temp_dir() . '/shieldx-catalog-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site', 0700, true);
        $_SERVER['DOCUMENT_ROOT'] = $this->base . '/site';
        $this->storage = new FileStorage($this->base . '/storage');
        $this->storage->ensure();
        $this->pins = new ArchivePinRegistry($this->storage, wp_salt('auth'));
        $this->catalog = new ExperimentalBackupCatalog($this->storage, $this->pins, wp_salt('auth'), $this->base . '/site');
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_initialize_v3_backup_catalog'] = 'valid';
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_valid_nonces']['shieldx_initialize_v3_backup_catalog']);
        $remove = static function (string $path) use (&$remove): void {
            if (!is_dir($path) || is_link($path)) { @unlink($path); return; }
            foreach (new \FilesystemIterator($path) as $child) { $remove($child->getPathname()); }
            @rmdir($path);
        };
        $remove($this->base);
    }

    public function testPagedCatalogRequiresInitializationAndDetectsChanges(): void
    {
        $restore = 'restore-20261201-010203-' . str_repeat('a', 32);
        $backup = 'db-20261201-010203-' . str_repeat('b', 32);
        try { $this->pins->withExclusiveLock(function () use ($restore): void { $this->catalog->append('restore', $restore); }); self::fail('Uninitialized catalog must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('unavailable', $error->getMessage()); }
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
        $this->pins->withExclusiveLock(function () use ($restore, $backup): void {
            $this->catalog->append('restore', $restore);
            $this->catalog->append('restore', $restore);
            $this->catalog->append('database', $backup, 'all');
            $start = $this->catalog->begin();
            $first = $this->catalog->next($start['identity'], $start['cursor']);
            self::assertSame($restore, $first['restore_id']);
            $second = $this->catalog->next($start['identity'], $first['cursor']);
            self::assertTrue($second['skip']);
            self::assertTrue($this->catalog->next($start['identity'], $second['cursor'])['done']);
            self::assertTrue($this->catalog->contains('database', $backup));
            $this->catalog->append('database', 'db-20261201-010204-' . str_repeat('c', 32), 'selected');
            try { $this->catalog->assertCurrent($start['identity']); self::fail('Catalog drift must fail.'); }
            catch (\RuntimeException $error) { self::assertStringContainsString('changed', $error->getMessage()); }
        });
    }

    public function testMissingOrTamperedCatalogCannotBeReinitialized(): void
    {
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
        file_put_contents($this->base . '/storage/v3-backup-index/state', 'tampered');
        $this->expectExceptionMessage('authentication');
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
    }

    public function testCatalogRollbackAndCompleteFilesystemLossFailClosed(): void
    {
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
        $old = file_get_contents($this->base . '/storage/v3-backup-index/state');
        $this->pins->withExclusiveLock(function (): void {
            $this->catalog->append('database', 'db-20261201-010203-' . str_repeat('a', 32), 'all');
        });
        file_put_contents($this->base . '/storage/v3-backup-index/state', $old);
        try {
            $this->pins->withExclusiveLock(function (): void { $this->catalog->begin(); });
            self::fail('A rolled-back catalog must fail.');
        } catch (\RuntimeException $error) { self::assertStringContainsString('anchor', $error->getMessage()); }
        $dir = $this->base . '/storage/v3-backup-index';
        foreach (new \FilesystemIterator($dir) as $entry) { unlink($entry->getPathname()); }
        rmdir($dir);
        unlink($this->base . '/storage/.v3-backup-index-initialized');
        $this->expectExceptionMessage('missing backup catalog or anchor');
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
    }

    public function testMissingOrExpiredHostDrainProofCannotInitialize(): void
    {
        try { $this->catalog->initialize('valid'); self::fail('Host drain proof must be required.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('writer-drain provider', $error->getMessage()); }
        try {
            $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog,
                ['issued_at' => time() - 120, 'expires_at' => time() - 1]));
            self::fail('An expired host proof must fail.');
        } catch (\RuntimeException $error) { self::assertStringContainsString('attestation', $error->getMessage()); }
        self::assertFileDoesNotExist($this->base . '/storage/.v3-backup-index-initialized');
        try {
            $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog, ['scope' => str_repeat('f', 64)]));
            self::fail('A proof for another scope must fail.');
        } catch (\RuntimeException $error) { self::assertStringContainsString('attestation', $error->getMessage()); }
        $forged = \shieldx_fixture_catalog_drain($this->catalog);
        $key = new \ReflectionProperty(BackupCatalogActivationGuard::class, 'hostKey');
        $key->setAccessible(true);
        $key->setValue($forged, str_repeat('x', 40));
        try { $this->catalog->initialize('valid', $forged); self::fail('A forged host proof must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('attestation', $error->getMessage()); }
        $identity = $this->catalog->activationIdentity();
        $provider = new class implements BackupCatalogDrainProvider {
            public function withWriterDrain(callable $operation) {
                $lease = new class implements BackupCatalogDrainLease {
                    public function attestation(): array { return []; }
                    public function assertHeld(): void { throw new \RuntimeException('Fixture lease lost.'); }
                };
                return $operation($lease);
            }
        };
        $guard = new BackupCatalogActivationGuard($provider, str_repeat('x', 40), $identity['scope'], $identity['deployment']);
        try { $this->catalog->initialize('valid', $guard); self::fail('A lost host lease must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('lease lost', $error->getMessage()); }
        $silent = new class implements BackupCatalogDrainProvider {
            public function withWriterDrain(callable $operation) { return null; }
        };
        $guard = new BackupCatalogActivationGuard($silent, str_repeat('x', 40), $identity['scope'], $identity['deployment']);
        try { $this->catalog->initialize('valid', $guard); self::fail('A provider that skips the callback must fail.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('did not complete', $error->getMessage()); }
        self::assertFileDoesNotExist($this->base . '/storage/.v3-backup-index-initialized');
    }

    public function testLostDrainAfterWritingStateDoesNotActivateCatalog(): void
    {
        $guard = \shieldx_fixture_catalog_drain($this->catalog);
        $property = new \ReflectionProperty(BackupCatalogActivationGuard::class, 'provider');
        $property->setAccessible(true);
        $delegate = $property->getValue($guard);
        $provider = new class($delegate) implements BackupCatalogDrainProvider {
            private $delegate;
            public function __construct(BackupCatalogDrainProvider $delegate) { $this->delegate = $delegate; }
            public function withWriterDrain(callable $operation) {
                return $this->delegate->withWriterDrain(static function (BackupCatalogDrainLease $original) use ($operation) {
                    $lease = new class($original) implements BackupCatalogDrainLease {
                        private $original;
                        private $checks = 0;
                        public function __construct(BackupCatalogDrainLease $original) { $this->original = $original; }
                        public function attestation(): array { return $this->original->attestation(); }
                        public function assertHeld(): void { if (++$this->checks === 3) { throw new \RuntimeException('Fixture lease lost after write.'); } }
                    };
                    return $operation($lease);
                });
            }
        };
        $property->setValue($guard, $provider);
        try { $this->catalog->initialize('valid', $guard); self::fail('Lease loss must fail activation.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('lease lost', $error->getMessage()); }
        self::assertFileDoesNotExist($this->base . '/storage/v3-backup-index/activation');
        try {
            $this->pins->withExclusiveLock(function (): void { $this->catalog->begin(); });
            self::fail('Incomplete activation must remain unavailable.');
        } catch (\RuntimeException $error) { self::assertStringContainsString('missing', $error->getMessage()); }
        $this->catalog->initialize('valid', \shieldx_fixture_catalog_drain($this->catalog));
        $this->pins->withExclusiveLock(function (): void { self::assertSame('0', $this->catalog->begin()['cursor']); });
    }
}
