<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeDownload;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\SetupDatabaseSnapshot;
use ShieldX\Storage\FileStorage;

final class SetupScopeDownloadTest extends TestCase
{
    public function testAutoRestoreFallsBackForCorruptLocalVisitorArchive(): void
    {
        [$storage, $id, $backupId, $plan] = $this->pointWithEventArchive();
        file_put_contents($storage->baseDir() . '/db-backups/' . $backupId . '.zip', 'corrupt');
        $base = new \ReflectionProperty(FileStorage::class, 'wordpressBaseDir');
        if (PHP_VERSION_ID < 80100) {
            $base->setAccessible(true);
        }
        $previousBase = $base->getValue();
        $base->setValue(null, $storage->baseDir());
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? [];
        $previousDb = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['wpdb'] = (object) ['prefix' => 'wp_', 'options' => 'wp_options'];
        try {
            $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
            self::assertNotSame([], $manager->completedLocalManifest($id, true));
            self::assertFalse((new DatabaseBackupManager($GLOBALS['wpdb'], $storage))->inspectSetupEventBackup($backupId, $id, 1)['ok']);
            $settings = GoogleDriveSettings::fromWordPress();
            self::assertTrue($settings->saveOAuthCredentials('test-client', 'test-secret'));
            $settings->saveConnected('test-refresh', 'test@example.test');
            $catalog = new BackupStorageManager($storage);
            $files = [];
            foreach (array_slice($plan, 0, 2) as $item) {
                $files[] = ['relative_path' => $item['name'], 'google_file_id' => $item['id'], 'size' => $item['size'], 'sha256' => $item['hash'], 'md5_checksum' => str_repeat('a', 32)];
            }
            $write = new \ReflectionMethod($catalog, 'writeCatalog');
            if (PHP_VERSION_ID < 80100) {
                $write->setAccessible(true);
            }
            $entry = [
                'snapshot_scope' => 'setup_changes', 'files_count' => 2, 'files' => $files,
                'database_backup_id' => $backupId, 'database_google_file_id' => $plan[2]['id'],
                'database_size' => $plan[2]['size'], 'database_md5_checksum' => $plan[2]['hash'], 'database_archive_format' => 'zip',
            ];
            self::assertTrue($write->invoke($catalog, ['restore_points' => [$id => $entry], 'database_backups' => []]));
            self::assertSame('md5', $catalog->scopedSetupDownloadPlan($id)[2]['algorithm']);
            $entry['database_sha256_checksum'] = str_repeat('b', 64);
            self::assertTrue($write->invoke($catalog, ['restore_points' => [$id => $entry], 'database_backups' => []]));
            $archive = $catalog->scopedSetupDownloadPlan($id)[2];
            self::assertSame('sha256', $archive['algorithm']);
            self::assertSame($entry['database_sha256_checksum'], $archive['hash']);
            $advance = new \ReflectionMethod(SetupScopeRestore::class, 'advance');
            if (PHP_VERSION_ID < 80100) {
                $advance->setAccessible(true);
            }
            $result = $advance->invoke(new SetupScopeRestore(), ['restore_id' => $id, 'source' => 'auto', 'phase' => 'prepare', 'status' => 'running']);
            self::assertSame('download', $result['phase']);
            self::assertSame([], $result['download_cursor']);
            self::assertSame('corrupt', file_get_contents($storage->baseDir() . '/db-backups/' . $backupId . '.zip'));
            $entry['database_sha256_checksum'] = 'invalid';
            self::assertTrue($write->invoke($catalog, ['restore_points' => [$id => $entry], 'database_backups' => []]));
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('archive catalog is invalid');
            $catalog->scopedSetupDownloadPlan($id);
        } finally {
            $storage->remove();
            $base->setValue(null, $previousBase);
            $GLOBALS['shieldx_test_options'] = $previousOptions;
            $GLOBALS['wpdb'] = $previousDb;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testCorruptLocalVisitorArchiveIsPreservedAndReplacedFromDrive(): void
    {
        [$storage, $id, $backupId, $plan, $remote] = $this->pointWithEventArchive();
        $target = $storage->baseDir() . '/db-backups/' . $backupId . '.zip';
        $corrupt = str_repeat('x', strlen($remote));
        file_put_contents($target, $corrupt);
        $requests = 0;
        $pause = true;
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()), static function () use ($plan): array {
            return $plan;
        }, static function (string $fileId, int $offset) use (&$requests, &$pause, $remote): array {
            $requests++;
            if ($offset > 0 && $pause) {
                $pause = false;
                return ['ok' => false];
            }
            return ['ok' => true, 'body' => substr($remote, $offset, 1048576)];
        });
        try {
            $state = $download->step($id, []);
            self::assertSame('running', $state['status']);
            self::assertSame(0, $requests);
            $state = $download->step($id, $state['cursor']);
            self::assertSame('download', $state['cursor']['phase']);
            self::assertSame($corrupt, file_get_contents($target));
            for ($i = 0; $i < 10 && $state['status'] !== 'completed'; $i++) {
                $state = $download->step($id, $state['cursor']);
                if ($state['status'] === 'paused') {
                    self::assertSame($corrupt, file_get_contents($target));
                    self::assertSame(1048576, $state['cursor']['offset']);
                }
            }
            self::assertSame('completed', $state['status']);
            self::assertSame($remote, file_get_contents($target));
            self::assertSame($corrupt, file_get_contents($storage->baseDir() . '/restore-points/.scope-download-' . $id . '/' . $backupId . '.zip.previous'));
            self::assertGreaterThan(0, $requests);
            self::assertFalse($pause);
        } finally {
            $storage->remove();
        }
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testExperimentalDownloadPinsArchiveAndRejectsMissingResumePin(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        [$storage, $id, $backupId, $plan, $remote] = $this->pointWithEventArchive();
        file_put_contents($storage->baseDir() . '/db-backups/' . $backupId . '.zip', $remote);
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()), static function () use ($plan): array { return $plan; });
        try {
            $state = $download->step($id, []);
            self::assertSame($backupId, $state['cursor']['download_pinned_database_id']);
            $pins = new \ShieldX\Maintenance\ArchivePinRegistry($storage, (string) wp_salt('auth'));
            $operation = \ShieldX\Maintenance\SetupDownloadPin::operationId($id);
            self::assertTrue($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($backupId, $operation): bool { return $registry->hasPin($backupId, $operation); }));
            \ShieldX\Maintenance\SetupDownloadPin::withLock($storage, $id, function () use ($download, $id, $state): void {
                try { $download->step($id, $state['cursor']); self::fail('Concurrent setup download was accepted.'); }
                catch (\RuntimeException $error) { self::assertStringContainsString('busy', $error->getMessage()); }
            });
            $pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($backupId, $operation): void { $registry->release($backupId, $operation); });
            try { $download->step($id, $state['cursor']); self::fail('A missing download pin was accepted.'); }
            catch (\RuntimeException $error) { self::assertStringContainsString('pin is unavailable', $error->getMessage()); }
        } finally { $storage->remove(); }
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testExperimentalDownloadWillNotReplaceAnArchivePinnedByAnotherOperation(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        [$storage, $id, $backupId, $plan, $remote] = $this->pointWithEventArchive();
        $target = $storage->baseDir() . '/db-backups/' . $backupId . '.zip';
        file_put_contents($target, 'old');
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()),
            static function () use ($plan): array { return $plan; },
            static function (string $fileId, int $offset) use ($remote): array { return ['ok' => true, 'body' => substr($remote, $offset, 1048576)]; });
        try {
            $state = $download->step($id, []);
            for ($i = 0; $i < 10 && ($state['cursor']['index'] ?? 0) < 3; $i++) { $state = $download->step($id, $state['cursor']); }
            self::assertSame(3, $state['cursor']['index']);
            $pins = new \ShieldX\Maintenance\ArchivePinRegistry($storage, (string) wp_salt('auth'));
            $other = str_repeat('d', 32);
            $owner = SetupScopeRestore::setupArchivePinOwner($id);
            $pins->withExclusiveLock(static function ($registry) use ($backupId, $owner): void {
                $registry->pin($backupId, $owner, 'setup');
            });
            $pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($backupId, $other): void { $registry->pin($backupId, $other, 'restore'); });
            try { $download->step($id, $state['cursor']); self::fail('An in-use archive was replaced.'); }
            catch (\RuntimeException $error) { self::assertStringContainsString('in use', $error->getMessage()); }
            self::assertSame('old', file_get_contents($target));
            $pins->withExclusiveLock(static function ($registry) use ($backupId, $other): void {
                $registry->release($backupId, $other);
            });
            self::assertSame('completed', $download->step($id, $state['cursor'])['status']);
            self::assertSame($remote, file_get_contents($target));
            $pins->withExclusiveLock(static function ($registry) use ($backupId, $owner): void {
                self::assertTrue($registry->hasPin($backupId, $owner));
            });
        } finally { $storage->remove(); }
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testExperimentalDownloadReplacesOnlyAnUncontendedCorruptArchive(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $this->testCorruptLocalVisitorArchiveIsPreservedAndReplacedFromDrive();
    }

    public function testMatchingLocalVisitorArchiveIsCheckedWithoutDownloading(): void
    {
        [$storage, $id, $backupId, $plan, $remote] = $this->pointWithEventArchive();
        file_put_contents($storage->baseDir() . '/db-backups/' . $backupId . '.zip', $remote);
        $requests = 0;
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()), static function () use ($plan): array {
            return $plan;
        }, static function () use (&$requests): array {
            $requests++;
            return ['ok' => false];
        });
        try {
            $state = $download->step($id, []);
            self::assertSame('running', $state['status']);
            $state = $download->step($id, $state['cursor']);
            self::assertSame('completed', $state['status']);
            self::assertSame(0, $requests);
        } finally {
            $storage->remove();
        }
    }

    public function testEncryptedFileIsPreservedUntilItsReplacementIsVerified(): void
    {
        [$storage, $id, , $plan] = $this->pointWithEventArchive();
        $name = \ShieldX\Maintenance\ScopedFileStream::FILE;
        $dir = $storage->baseDir() . '/restore-points/';
        $target = $dir . $id . '/' . $name;
        $remote = 'verified bytes';
        $damaged = str_repeat('x', strlen($remote));
        $plan[2] = ['name' => $name, 'id' => 'three', 'size' => strlen($remote), 'algorithm' => 'sha256', 'hash' => hash('sha256', $remote)];
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $write = new \ReflectionMethod($manager, 'writeManifest');
        if (PHP_VERSION_ID < 80100) { $write->setAccessible(true); }
        try {
            self::assertTrue($write->invoke($manager, $id, [
                'format' => 'shieldx-restore-point-v2', 'restore_id' => $id, 'snapshot_scope' => 'setup_changes',
                'setup_mode' => RestorePointManager::REVIEWED_FILE_EDIT, 'scope_status' => 'sealed',
                'scope_receipt' => ['size' => $plan[1]['size'], 'sha256' => $plan[1]['hash']],
                'scope_file_archive' => ['size' => strlen($remote), 'sha256' => hash('sha256', $remote)],
                'scope_events' => ['status' => 'unchanged'], 'include_database' => false, 'files' => [], 'file_index' => [],
            ]));
            $path = $dir . $id . '/manifest.json';
            $plan[0]['hash'] = hash_file('sha256', $path);
            $plan[0]['size'] = filesize($path);
            file_put_contents($target, $damaged);
            $calls = 0;
            $worker = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()),
                static function () use ($plan): array { return $plan; },
                static function () use ($remote, &$calls): array { return ++$calls === 1 ? ['ok' => false] : ['ok' => true, 'body' => $remote]; });
            $state = ['cursor' => []];
            for ($i = 0; $i < 8; $i++) {
                $state = $worker->step($id, $state['cursor']);
                if ($state['status'] === 'completed') { break; }
                self::assertSame($damaged, file_get_contents($target));
            }
            self::assertSame('completed', $state['status']);
            self::assertSame($remote, file_get_contents($target));
            self::assertSame($damaged, file_get_contents($dir . '.scope-download-' . $id . '/' . $name . '.previous'));
            self::assertSame('completed', $worker->step($id, [])['status']);
            self::assertSame(2, $calls);
        } finally { $storage->remove(); }
    }

    public function testLocalZipCannotChangeInAnAlreadyCheckedRange(): void
    {
        [$storage, $id, $db, $plan, $remote] = $this->pointWithEventArchive();
        $target = $storage->baseDir() . '/db-backups/' . $db . '.zip';
        $worker = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()),
            static function () use ($plan): array { return $plan; });
        try {
            file_put_contents($target, $remote);
            $state = $worker->step($id, []);
            self::assertSame(1048576, $state['cursor']['offset']);
            file_put_contents($target, 'x' . substr($remote, 1));
            // Model a filesystem whose timestamps cannot distinguish the two writes.
            clearstatcache(true, $target);
            $identity = new \ReflectionMethod($worker, 'fileIdentity');
            if (PHP_VERSION_ID < 80100) { $identity->setAccessible(true); }
            $state['cursor']['local_identity'] = $identity->invoke(null, stat($target));
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('integrity check');
            $worker->step($id, $state['cursor']);
        } finally { $storage->remove(); }
    }

    public function testUpgradeRestartsOldZipDigestOnlyForTheSameCatalog(): void
    {
        [$storage, $id, $db, $plan, $remote] = $this->pointWithEventArchive();
        $plan[2]['md5'] = $plan[2]['hash'];
        $requests = [];
        $worker = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()),
            static function () use (&$plan): array { return $plan; },
            static function ($file, $offset) use ($remote, &$requests): array {
                $requests[] = $offset;
                return ['ok' => true, 'body' => substr($remote, $offset, 1048576)];
            });
        try {
            $state = $worker->step($id, []);
            $state = $worker->step($id, $state['cursor']);
            self::assertSame(1048576, $state['cursor']['offset']);
            $legacy = $state['cursor'];
            $plan[2]['algorithm'] = 'sha256';
            $plan[2]['hash'] = hash('sha256', $remote);
            for ($i = 0; $i < 8 && $state['status'] !== 'completed'; ++$i) {
                $state = $worker->step($id, $state['cursor']);
            }
            self::assertSame('completed', $state['status']);
            self::assertSame([0, 0, 1048576], $requests);
            self::assertSame($remote, file_get_contents($storage->baseDir() . '/db-backups/' . $db . '.zip'));
            $plan[2]['id'] = 'changed';
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('checkpoint is invalid');
            $worker->step($id, $legacy);
        } finally { $storage->remove(); }
    }

    public static function interruptedDownloads(): array
    {
        return [['chunk'], ['staged'], ['receipt'], ['manifest'], ['newer'], ['matching'], ['conflict'], ['sha_mismatch']];
    }

    /** @dataProvider interruptedDownloads */
    public function testPublicationRechecksTheLocalFiles(string $scenario): void
    {
        [$storage, $id, $db, $plan, $remote] = $this->pointWithEventArchive();
        $root = $storage->baseDir() . '/restore-points/';
        $final = $root . $id;
        $stage = $root . '.scope-download-' . $id;
        $target = $storage->baseDir() . '/db-backups/' . $db . '.zip';
        $source = $stage . '/' . $db . '.zip';
        $data = ['one' => file_get_contents($final . '/manifest.json'), 'two' => file_get_contents($final . '/setup-scope.receipt'), 'three' => $remote];
        $full = in_array($scenario, ['matching', 'receipt', 'manifest', 'conflict'], true);
        $plan[2]['algorithm'] = 'sha256';
        $plan[2]['md5'] = md5($remote);
        $plan[2]['hash'] = $scenario === 'sha_mismatch' ? str_repeat('0', 64) : hash('sha256', $remote);
        $requests = [];
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()),
            static function () use ($plan): array { return $plan; },
            static function (string $file, int $offset) use ($data, &$requests): array {
                $requests[] = $file;
                return ['ok' => true, 'body' => substr($data[$file], $offset, 1048576)];
            });
        try {
            if ($full) {
                self::assertTrue(rename($final, $final . '-copy'));
            }
            if (!$full || $scenario === 'matching' || $scenario === 'conflict') {
                file_put_contents($target, $scenario === 'matching' ? $remote : 'old');
            }
            $state = ['cursor' => []];
            $error = '';
            try {
                for ($i = 0; $i < 16; ++$i) {
                    $state = $download->step($id, $state['cursor']);
                    if ($state['status'] === 'completed') { break; }
                    $cursor = $state['cursor'];
                    if ($scenario === 'chunk' && $cursor['offset'] > 0 && is_file($source)) {
                        file_put_contents($source, str_repeat('x', $cursor['offset']));
                    }
                    if ($cursor['index'] === 3) {
                        if ($scenario === 'staged') { file_put_contents($source, str_repeat('x', strlen($remote))); }
                        if ($scenario === 'newer') { file_put_contents($target, 'new'); }
                        if ($scenario === 'receipt') { file_put_contents($stage . '/setup-scope.receipt', 'bad'); }
                        if ($scenario === 'manifest') { file_put_contents($stage . '/manifest.json', '{}'); }
                    }
                }
            } catch (\RuntimeException $failure) {
                $error = $failure->getMessage();
            }
            if ($scenario === 'matching') {
                self::assertSame('', $error);
                self::assertSame('completed', $state['status']);
                self::assertSame(['one', 'two'], $requests);
                self::assertSame($remote, file_get_contents($target));
                self::assertFileExists($final . '/manifest.json');
                return;
            }
            self::assertNotSame('', $error);
            self::assertFileDoesNotExist($source . '.previous');
            if ($scenario === 'conflict') {
                self::assertDirectoryDoesNotExist($final);
                self::assertSame('old', file_get_contents($target));
                self::assertSame(['one', 'two'], $requests);
                return;
            }
            if ($full) {
                self::assertDirectoryDoesNotExist($final);
                self::assertFileDoesNotExist($target);
                $state = ['cursor' => []];
                for ($i = 0; $i < 12 && ($state['status'] ?? '') !== 'completed'; ++$i) {
                    $state = $download->step($id, $state['cursor']);
                }
                self::assertSame('completed', $state['status']);
            } else {
                self::assertSame($scenario === 'newer' ? 'new' : 'old', file_get_contents($target));
            }
        } finally {
            $storage->remove();
        }
    }

    /** @return array{FileStorage,string,string,array<int,array<string,mixed>>,string} */
    private function pointWithEventArchive(): array
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scope-existing-' . bin2hex(random_bytes(8)));
        $storage->ensure();
        $id = 'restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $backupId = 'db-20261121-120000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        mkdir($storage->baseDir() . '/restore-points/' . $id, 0700, true);
        $journal = new SetupScopeJournal($storage, (string) wp_salt('auth'));
        $journal->create($id, ['option.test' => ['row' => null]]);
        $journal->confirmUnchanged($id, 'option.test', ['row' => null]);
        $journal->seal($id);
        $receipt = $journal->sealedArtifact($id);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $write = new \ReflectionMethod($manager, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        self::assertTrue($write->invoke($manager, $id, [
            'format' => 'shieldx-restore-point-v2', 'restore_id' => $id, 'snapshot_scope' => 'setup_changes',
            'scope_status' => 'sealed', 'scope_receipt' => ['size' => $receipt['size'], 'sha256' => $receipt['sha256']],
            'scope_events' => ['status' => 'captured', 'event_count' => 1, 'stage' => (new SetupDatabaseSnapshot((object) ['prefix' => 'wp_', 'options' => 'wp_options']))->eventStageName($id)], 'include_database' => true,
            'database_backup' => ['ok' => true, 'backup_id' => $backupId], 'files' => [], 'file_index' => [],
        ]));
        $manifest = $storage->baseDir() . '/restore-points/' . $id . '/manifest.json';
        $remote = str_repeat('b', 1048576) . 'tail';
        $plan = [
            ['name' => 'manifest.json', 'id' => 'one', 'size' => filesize($manifest), 'algorithm' => 'sha256', 'hash' => hash_file('sha256', $manifest)],
            ['name' => 'setup-scope.receipt', 'id' => 'two', 'size' => $receipt['size'], 'algorithm' => 'sha256', 'hash' => $receipt['sha256']],
            ['name' => $backupId . '.zip', 'id' => 'three', 'size' => strlen($remote), 'algorithm' => 'md5', 'hash' => md5($remote)],
        ];
        return [$storage, $id, $backupId, $plan, $remote];
    }

    public function testInterruptedRangeResumesWithoutDuplicatingBytes(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scope-download-' . bin2hex(random_bytes(8)));
        $storage->ensure();
        $id = 'restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $body = str_repeat('x', 1048576) . 'end';
        $plan = [
            ['name' => 'manifest.json', 'id' => 'one', 'size' => strlen($body), 'algorithm' => 'sha256', 'hash' => hash('sha256', $body)],
            ['name' => 'setup-scope.receipt', 'id' => 'two', 'size' => 1, 'algorithm' => 'sha256', 'hash' => hash('sha256', 'y')],
        ];
        $fail = false;
        $drive = new GoogleDriveClient(new GoogleDriveSettings());
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), $drive, static function () use ($plan): array {
            return $plan;
        }, static function (string $fileId, int $offset) use (&$fail, $body): array {
            if ($fail) {
                $fail = false;
                return ['ok' => false];
            }
            return ['ok' => true, 'body' => substr($body, $offset, 1048576)];
        });
        try {
            $first = $download->step($id, []);
            self::assertSame('running', $first['status']);
            self::assertSame(1048576, $first['cursor']['offset']);
            $file = $storage->baseDir() . '/restore-points/.scope-download-' . $id . '/manifest.json';
            file_put_contents($file, 'unexpected', FILE_APPEND);
            $fail = true;
            $paused = $download->step($id, $first['cursor']);
            self::assertSame('paused', $paused['status']);
            // Inspect the actual checkpoint, independent of PHP's cached pre-truncation stat.
            self::assertSame(substr($body, 0, 1048576), file_get_contents($file));
            clearstatcache(true, $file);
            self::assertSame(1048576, filesize($file));
            $resumed = $download->step($id, $paused['cursor']);
            self::assertSame('running', $resumed['status']);
            self::assertSame(1, $resumed['cursor']['index']);
            self::assertSame($body, file_get_contents($file));
        } finally {
            $storage->remove();
        }
    }

    public function testChangedRemotePlanCannotResumeAnExistingCheckpoint(): void
    {
        $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scope-download-' . bin2hex(random_bytes(8)));
        $storage->ensure();
        $id = 'restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $body = str_repeat('x', 1048576) . 'end';
        $plan = [
            ['name' => 'manifest.json', 'id' => 'one', 'size' => strlen($body), 'algorithm' => 'sha256', 'hash' => hash('sha256', $body)],
            ['name' => 'setup-scope.receipt', 'id' => 'two', 'size' => 1, 'algorithm' => 'sha256', 'hash' => hash('sha256', 'y')],
        ];
        $download = new SetupScopeDownload($storage, new BackupStorageManager($storage), new GoogleDriveClient(new GoogleDriveSettings()), static function () use (&$plan): array {
            return $plan;
        }, static function (string $fileId, int $offset) use ($body): array {
            return ['ok' => true, 'body' => substr($body, $offset, 1048576)];
        });
        try {
            $first = $download->step($id, []);
            $plan[0]['id'] = 'different-object';
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('checkpoint is invalid');
            $download->step($id, $first['cursor']);
        } finally {
            $storage->remove();
        }
    }
}
