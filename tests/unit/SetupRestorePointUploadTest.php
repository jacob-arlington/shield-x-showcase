<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupRestorePointUpload;
use ShieldX\Storage\FileStorage;

final class SetupRestorePointUploadTest extends TestCase
{
    /** @var string */
    private $root;
    /** @var FileStorage */
    private $storage;

    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
        $GLOBALS['shieldx_test_google_client_secret'] = 'client-secret';
        $this->root = sys_get_temp_dir() . '/shieldx-setup-upload-' . bin2hex(random_bytes(6));
        $this->storage = new FileStorage($this->root . '/wp-content/uploads/.shield-x');
        $this->storage->ensure();
        file_put_contents($this->root . '/source.php', '<?php echo "test";');
        file_put_contents($this->root . '/empty.txt', '');
    }

    protected function tearDown(): void
    {
        $this->storage->remove();
        @unlink($this->root . '/source.php');
        @unlink($this->root . '/empty.txt');
        @rmdir($this->root . '/wp-content/uploads');
        @rmdir($this->root . '/wp-content');
        @rmdir($this->root);
        unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_transients'], $GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
    }

    public function testInterruptedUploadResumesAndCommitsVerifiedCatalogWithoutExposingSession(): void
    {
        $this->exerciseUpload(false, false, '');
    }

    public function testDestinationChangeBeforeSetupCleanupRetainsLocalFiles(): void
    {
        $this->exerciseUpload(false, true, 'destination_change');
    }

    public function testResumeStopsWhenCloudStorageWasDisabled(): void
    {
        $this->exerciseUpload(true, false, 'disabled_resume');
    }

    public function testResumeRejectsAnUploadWithoutItsOriginalDestination(): void
    {
        $this->exerciseUpload(true, false, 'unbound_resume');
    }

    public static function cleanupInterruptions(): array
    {
        return [['lost_remote'], ['wrong_sha'], ['late_sha'], ['active_restore'], ['new_child'],
            ['shared_zip'], ['changed_zip'], ['legacy_cleanup'], ['keep_both']];
    }

    /** @dataProvider cleanupInterruptions */
    public function testSetupCleanupProtectsLocalCopies(string $scenario): void
    {
        $this->exerciseUpload(true, true, $scenario);
    }

    public function testDatabaseZipRoundTripAndGoogleOnlyCleanup(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, true, '');
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testExperimentalDatabaseUploadRetainsPinUntilVerifiedCompletion(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('ZipArchive is required for the database fixture.'); }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $this->exerciseUpload(true, false, '');
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testExperimentalRemoteOnlyCleanupWaitsForReferenceCoverage(): void
    {
        if (!class_exists('ZipArchive')) { self::markTestSkipped('ZipArchive is required for the database fixture.'); }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $this->exerciseUpload(true, true, 'pin_cleanup');
    }

    public function testSignedSmallV1DatabaseZipCanBeUploadedAndRecovered(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, true, 'v1');
    }

    public function testSignedLegacyRestoreManifestCanBeUploaded(): void
    {
        $this->exerciseUpload(false, false, 'legacy');
    }

    public function testLegacyJsonDatabaseIsNotTreatedAsVerified(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, false, 'legacydb');
    }

    public function testDatabaseManifestPausesWhenMemoryHeadroomIsInsufficient(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, false, 'low_memory');
    }

    public function testDatabasePagePausesWhenMemoryHeadroomIsInsufficient(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, false, 'low_memory_page');
    }

    public function testMissingReferencedFileDoesNotPublishCatalog(): void
    {
        $this->exerciseUpload(false, false, 'missing');
    }

    public function testTamperedSignedManifestDoesNotPublishCatalog(): void
    {
        $this->exerciseUpload(false, false, 'manifest');
    }

    public function testTamperedSnapshotDoesNotPublishCatalog(): void
    {
        $this->exerciseUpload(false, false, 'corrupt');
    }

    public function testIncrementalPointRetainsLocalBackupWhenRemoteBaseWasNotVerified(): void
    {
        $this->exerciseUpload(false, true, 'incremental');
    }

    public function testMissingRemoteBaseIsUploadedBeforeIncrementalPoint(): void
    {
        $this->exerciseUpload(false, false, 'localbase');
    }

    public function testAlreadyRemoteBaseIsVerifiedBeforeIncrementalPoint(): void
    {
        $this->exerciseUpload(false, true, 'remotebase');
    }

    public function testCyclicIncrementalChainFailsBeforeUploadingFiles(): void
    {
        $this->exerciseUpload(false, false, 'cycle');
    }

    public function testMissingRemoteAncestorStopsBeforeUploadingChild(): void
    {
        $this->exerciseUpload(false, false, 'remote_base_deleted');
    }

    public function testCorruptedDatabasePageDoesNotPublishCatalog(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, true, 'db_corrupt');
    }

    public function testDatabaseArchiveMutationDuringVerificationBlocksUpload(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the database fixture.');
        }
        $this->exerciseUpload(true, false, 'db_mutation');
    }

    public function testRemoteDeletionBeforeCleanupRetainsLocalBackup(): void
    {
        $this->exerciseUpload(false, true, 'remote_deleted');
    }

    private function exerciseUpload(bool $withDatabase, bool $googleOnly, string $damage): void
    {
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root, new RestorePointSettings(['include_database' => false]));
        $backup = $restore->startProgressiveCreate('setup_mode_normal', [$this->root . '/source.php', $this->root . '/empty.txt'], 7, false);
        while (($backup['status'] ?? '') === 'running') {
            $backup = $restore->runProgressiveCreateBatch((string) $backup['restore_id'], 10, 2);
        }
        self::assertSame('completed', $backup['status']);
        $id = (string) $backup['restore_id'];
        $databasePath = '';
        $databaseBytes = '';
        if ($withDatabase) {
            $databaseId = 'db-20261121-120000-0123456789abcdef0123456789abcdef';
            $databasePath = $this->storage->baseDir() . '/db-backups/' . $databaseId . '.zip';
            $pagePath = 'parts/table-000000-page-000000000000.json';
            $page = $damage === 'low_memory_page' ? '[{"payload":"' . str_repeat('a', 4194304) . '"}]' : '[{"id":1}]';
            $databaseManifest = [
                'backup_id' => $databaseId,
                'format' => 'shieldx-db-json-v2',
                'tables' => [['name' => 'wp_test', 'rows_exported' => 1, 'pages' => [['path' => $pagePath, 'rows' => 1, 'bytes' => strlen($page), 'sha256' => hash('sha256', $page)]]]],
            ];
            $sign = new \ReflectionMethod(DatabaseBackupManager::class, 'signPayload');
            if (PHP_VERSION_ID < 80100) {
                $sign->setAccessible(true);
            }
            if ($damage === 'v1' || $damage === 'low_memory') {
                $databaseManifest['format'] = 'shieldx-db-json-v1';
                $databaseManifest['row_export_mode'] = 'complete';
                $databaseManifest['tables'] = [['name' => 'wp_test', 'rows_exported' => 1, 'truncated' => false, 'rows' => [['id' => 1, 'payload' => $damage === 'low_memory' ? str_repeat('a', 4194304) : '']]]];
                $unsigned = json_encode($databaseManifest, JSON_UNESCAPED_SLASHES);
                $key = hash('sha256', (string) wp_salt('auth') . '|shieldx-db-backup|' . $this->storage->baseDir(), true);
                $signature = hash_hmac('sha256', $unsigned, $key);
                $manifestJson = substr($unsigned, 0, -1) . ',"signature":{"alg":"hmac-sha256-stream-v1","value":"' . $signature . '"}}';
            } else {
                $databaseManifest['signature'] = ['alg' => 'hmac-sha256-parts-v1', 'value' => $sign->invoke(new DatabaseBackupManager(null, $this->storage), $databaseManifest)];
                $manifestJson = json_encode($databaseManifest);
            }
            $zip = new \ZipArchive();
            self::assertTrue($zip->open($databasePath, \ZipArchive::CREATE) === true);
            self::assertTrue($zip->addFromString($databaseId . '.json', $manifestJson));
            if ($damage !== 'v1' && $damage !== 'low_memory') {
                self::assertTrue($zip->addFromString($pagePath, $page));
            }
            self::assertTrue($zip->close());
            if ($damage === 'db_corrupt') {
                self::assertTrue($zip->open($databasePath) === true);
                self::assertTrue($zip->addFromString($pagePath, str_repeat('x', strlen($page))));
                self::assertTrue($zip->close());
            }
            $databaseBytes = (string) file_get_contents($databasePath);
            $manifest = $restore->completedLocalManifest($id);
            $manifest['include_database'] = true;
            $manifest['database_backup'] = ['ok' => true, 'backup_id' => $databaseId];
            $writeManifest = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $writeManifest->setAccessible(true);
            }
            self::assertTrue($writeManifest->invoke($restore, $id, $manifest));
            if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
                $referencePins = new \ShieldX\Maintenance\ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
                $referencePins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($databaseId, $id): void {
                    $registry->pin($databaseId, $id, 'restore_point');
                });
            }
            if ($damage === 'legacydb') {
                self::assertTrue(rename($databasePath, substr($databasePath, 0, -4) . '.json'));
            }
        }
        $baseId = '';
        if ($damage === 'legacy') {
            $manifest = $restore->completedLocalManifest($id);
            $manifest['format'] = 'shieldx-restore-point-v1';
            unset($manifest['snapshot_mode'], $manifest['base_restore_id']);
            $writeManifest = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $writeManifest->setAccessible(true);
            }
            self::assertTrue($writeManifest->invoke($restore, $id, $manifest));
        } elseif (in_array($damage, ['incremental', 'localbase', 'remotebase', 'remote_base_deleted', 'cycle'], true)) {
            if ($damage !== 'incremental') {
                $base = $restore->startProgressiveCreate('base', [$this->root . '/source.php'], 7, false);
                while (($base['status'] ?? '') === 'running') {
                    $base = $restore->runProgressiveCreateBatch((string) $base['restore_id'], 10, 2);
                }
                self::assertSame('completed', $base['status']);
                $baseId = (string) $base['restore_id'];
            } else {
                $baseId = 'restore-20261120-120000-0123456789abcdef0123456789abcdef';
            }
            $manifest = $restore->completedLocalManifest($id);
            $manifest['snapshot_mode'] = 'incremental';
            $manifest['base_restore_id'] = $baseId;
            $writeManifest = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $writeManifest->setAccessible(true);
            }
            self::assertTrue($writeManifest->invoke($restore, $id, $manifest));
            if ($damage === 'cycle') {
                $baseManifest = $restore->completedLocalManifest($baseId);
                $baseManifest['snapshot_mode'] = 'incremental';
                $baseManifest['base_restore_id'] = $id;
                self::assertTrue($writeManifest->invoke($restore, $baseId, $baseManifest));
            }
        } elseif ($damage === 'missing' || $damage === 'corrupt') {
            $manifest = $restore->completedLocalManifest($id);
            $snapshot = (string) ($manifest['files'][0]['backup_relative_path'] ?? '');
            self::assertNotSame('', $snapshot);
            $snapshotPath = $this->storage->baseDir() . '/restore-points/' . $id . '/files/' . $snapshot;
            if ($damage === 'missing') {
                self::assertTrue(unlink($snapshotPath));
            } else {
                self::assertNotFalse(file_put_contents($snapshotPath, str_repeat('x', (int) filesize($snapshotPath))));
            }
        } elseif ($damage === 'manifest') {
            file_put_contents($this->storage->baseDir() . '/restore-points/' . $id . '/manifest.json', '{"tampered":true}');
        }
        $driveSettings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-secret', 'root_folder_id' => 'root-id']);
        $storageSettings = new BackupStorageSettings(['mode' => $googleOnly ? 'google' : 'both']);
        $sessions = [];
        $files = [];
        $lostOnce = false;
        $phaseAtPut = '';
        $sequence = 0;
        $remoteChecks = [];
        $remoteDeleted = false;
        $activeUploadId = in_array($damage, ['localbase', 'remotebase', 'remote_base_deleted'], true) ? $baseId : $id;
        $stateFile = $this->storage->baseDir() . '/remote-storage/setup-upload-' . hash('sha256', $id) . '.json';
        $stateDir = $this->storage->baseDir() . '/remote-storage/';
        $client = new GoogleDriveClient($driveSettings, static function (string $method, string $url, array $args) use (&$sessions, &$files, &$lostOnce, &$phaseAtPut, &$sequence, &$activeUploadId, &$remoteChecks, &$remoteDeleted, $stateDir, $damage): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"access-secret","expires_in":3600}'];
            }
            if ($method === 'GET' && strpos($url, '/drive/v3/files?fields=files') !== false) {
                return ['code' => 200, 'body' => '{"files":[{"id":"folder-id"}]}'];
            }
            if ($method === 'POST' && strpos($url, '/upload/drive/v3/files?') !== false) {
                $number = ++$sequence;
                $sessions[$number] = ['data' => '', 'file_id' => 'file-' . $number];
                return ['code' => 200, 'headers' => ['location' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=secret-' . $number]];
            }
            if ($method === 'PUT' && preg_match('/upload_id=secret-([0-9]+)/', $url, $matches)) {
                $number = (int) $matches[1];
                $range = (string) ($args['headers']['Content-Range'] ?? '');
                if (strpos($range, 'bytes */') === 0) {
                    if (isset($files[$sessions[$number]['file_id']])) {
                        $data = $files[$sessions[$number]['file_id']];
                        return ['code' => 200, 'body' => json_encode(['id' => $sessions[$number]['file_id'], 'size' => strlen($data), 'md5Checksum' => md5($data)])];
                    }
                    return ['code' => 308];
                }
                $sessions[$number]['data'] .= (string) ($args['body'] ?? '');
                $data = $sessions[$number]['data'];
                $files[$sessions[$number]['file_id']] = $data;
                if (!$lostOnce) {
                    $raw = (string) file_get_contents($stateDir . 'setup-upload-' . hash('sha256', $activeUploadId) . '.json');
                    $key = hash('sha256', (string) wp_salt('auth') . '|shieldx-setup-upload', true);
                    $state = json_decode(\ShieldX\Support\CryptoBox::reveal($raw, $key, 'setup-upload/' . $activeUploadId), true);
                    $phaseAtPut = (string) ($state['phase'] ?? '');
                    $lostOnce = true;
                    return ['code' => 0];
                }
                return ['code' => 200, 'body' => json_encode(['id' => $sessions[$number]['file_id'], 'size' => strlen($data), 'md5Checksum' => md5($data)])];
            }
            if ($method === 'GET' && preg_match('#/drive/v3/files/(file-[0-9]+)\?#', $url, $matches)) {
                $data = $files[$matches[1]] ?? null;
                if (!is_string($data)) {
                    if ($damage === 'remote_base_deleted') {
                        $remoteDeleted = true;
                    }
                    return ['code' => 404, 'body' => '{}'];
                }
                if (strpos($url, 'alt=media') !== false) {
                    return ['code' => 200, 'body' => $data];
                }
                $remoteChecks[$matches[1]] = ($remoteChecks[$matches[1]] ?? 0) + 1;
                if ($damage === 'remote_deleted' && $remoteChecks[$matches[1]] > 1) {
                    $remoteDeleted = true;
                    return ['code' => 404, 'body' => '{}'];
                }
                $metadata = ['id' => $matches[1], 'size' => strlen($data), 'md5Checksum' => md5($data)];
                if (strpos($url, 'sha256Checksum') !== false) {
                    $metadata['sha256Checksum'] = hash('sha256', $data);
                    if ($damage === 'wrong_sha' || ($damage === 'late_sha' && $remoteChecks[$matches[1]] > 1)) {
                        $metadata['sha256Checksum'] = str_repeat('0', 64);
                    }
                }
                return ['code' => 200, 'body' => json_encode($metadata)];
            }
            return ['code' => 404, 'body' => '{}'];
        }, 5, 1);
        $catalog = new BackupStorageManager($this->storage, $storageSettings, $driveSettings, $client);
        $worker = new SetupRestorePointUpload($this->storage, $catalog, $client, $restore, $storageSettings);
        if ($withDatabase && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            \ShieldX\Maintenance\SetupDownloadPin::withLock($this->storage, $id, static function () use ($worker, $id): void {
                $busy = $worker->step($id);
                self::assertSame('paused', $busy['status']);
                self::assertStringContainsString('busy', $busy['message']);
            });
        }
        if ($damage === 'low_memory' || $damage === 'low_memory_page') {
            $previousLimit = ini_get('memory_limit');
            try {
                ini_set('memory_limit', '64M');
                $verify = new \ReflectionMethod(SetupRestorePointUpload::class, 'verifyDatabaseBatch');
                if (PHP_VERSION_ID < 80100) {
                    $verify->setAccessible(true);
                }
                $verifyState = ['database_id' => $databaseId, 'database_table' => 0, 'database_page' => 0, 'database_rows' => 0];
                $checked = $verify->invokeArgs($worker, [&$verifyState]);
                self::assertSame('paused', $checked['status']);
                self::assertFileExists($databasePath);
                self::assertSame(0, $catalog->summary()['remote_counts']['restore_points']);
            } finally {
                ini_set('memory_limit', (string) $previousLimit);
            }
            return;
        }
        $baseSequence = 0;
        if ($damage === 'remotebase' || $damage === 'remote_base_deleted') {
            $resumeBase = false;
            for ($i = 0; $i < 300; ++$i) {
                $baseResult = $worker->step($baseId, $resumeBase);
                $resumeBase = ($baseResult['status'] ?? '') === 'paused';
                if (!$resumeBase && ($baseResult['status'] ?? '') !== 'running') {
                    break;
                }
            }
            self::assertSame('completed', $baseResult['status'], json_encode($baseResult));
            $baseSequence = $sequence;
            if ($damage === 'remote_base_deleted') {
                unset($files[array_key_first($files)]);
            }
            $activeUploadId = $id;
        }
        $paused = false;
        $mutated = false;
        $singleStep = new \ReflectionMethod(SetupRestorePointUpload::class, 'stepOnce');
        if (PHP_VERSION_ID < 80100) {
            $singleStep->setAccessible(true);
        }
        $cleanupTest = in_array($damage, array_column(self::cleanupInterruptions(), 0), true);
        $stepByStep = $cleanupTest || in_array($damage, ['db_mutation', 'destination_change'], true);
        for ($i = 0; $i < 300; ++$i) {
            if ($stepByStep && !$mutated && is_file($stateFile)) {
                $key = hash('sha256', (string) wp_salt('auth') . '|shieldx-setup-upload', true);
                $state = json_decode(\ShieldX\Support\CryptoBox::reveal((string) file_get_contents($stateFile), $key, 'setup-upload/' . $id), true);
                if ($cleanupTest && ($state['phase'] ?? '') === 'cleanup') {
                    $mutated = true;
                    if ($damage === 'lost_remote') {
                        $files = [];
                    } elseif ($damage === 'active_restore') {
                        $vault = $this->storage->baseDir() . '/vault';
                        mkdir($vault . '/jobs', 0700, true);
                        file_put_contents($vault . '/jobs/.active', 'busy');
                        update_option('shieldx_recovery_settings', ['vault_dir' => $vault]);
                        self::assertTrue(RestorePointManager::isolatedRestoreActive());
                    } elseif ($damage === 'new_child' || $damage === 'shared_zip') {
                        $other = $restore->create('manual', [$this->root . '/source.php'], 7, false)['restore_id'];
                        $dependent = $restore->completedLocalManifest($other);
                        if ($damage === 'new_child') {
                            $dependent['snapshot_mode'] = 'incremental';
                            $dependent['base_restore_id'] = $id;
                        } else {
                            $dependent['include_database'] = true;
                            $dependent['database_backup'] = ['ok' => true, 'backup_id' => $databaseId];
                        }
                        self::assertTrue($writeManifest->invoke($restore, $other, $dependent));
                        self::assertTrue($restore->localRestorePointResult($other)['ok']);
                    } elseif ($damage === 'changed_zip') {
                        $zip = new \ZipArchive();
                        self::assertTrue($zip->open($databasePath) === true);
                        $zip->setArchiveComment('new revision');
                        self::assertTrue($zip->close());
                        self::assertNotSame($state['database_original_sha256'], hash_file('sha256', $databasePath));
                    } elseif ($damage === 'legacy_cleanup') {
                        unset($state['destination']);
                        $save = new \ReflectionMethod($worker, 'saveState');
                        if (PHP_VERSION_ID < 80100) {
                            $save->setAccessible(true);
                        }
                        self::assertTrue($save->invoke($worker, $id, $state));
                    } elseif ($damage === 'keep_both') {
                        self::assertTrue($storageSettings->save(['mode' => 'both']));
                    }
                }
                if ($damage === 'destination_change' && ($state['phase'] ?? '') === 'cleanup') {
                    self::assertTrue($driveSettings->save(['root_folder_id' => 'new-folder']));
                    self::assertSame('paused', $singleStep->invoke($worker, $id, true)['status']);
                    self::assertFileExists($this->storage->baseDir() . '/restore-points/' . $id . '/manifest.json');
                    self::assertTrue($driveSettings->save(['root_folder_id' => 'root-id']));
                    $mutated = true;
                    $paused = true;
                }
                if ($damage === 'db_mutation' && ($state['phase'] ?? '') === 'verify_database' && (int) ($state['database_page'] ?? 0) === 1) {
                    clearstatcache(true, $databasePath);
                    $originalTime = filemtime($databasePath);
                    $originalSize = filesize($databasePath);
                    $zip = new \ZipArchive();
                    self::assertTrue($zip->open($databasePath) === true);
                    self::assertTrue($zip->addFromString($pagePath, '[{"id":2}]'));
                    self::assertTrue($zip->close());
                    self::assertTrue(touch($databasePath, $originalTime));
                    clearstatcache(true, $databasePath);
                    self::assertSame($originalSize, filesize($databasePath));
                    $mutated = true;
                }
            }
            $result = $stepByStep ? $singleStep->invoke($worker, $id, $paused) : $worker->step($id, $paused);
            if ($withDatabase && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true
                && in_array(($result['status'] ?? ''), ['running', 'paused'], true)) {
                $pins = new \ShieldX\Maintenance\ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
                self::assertTrue($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($databaseId, $id): bool {
                    return $registry->hasPin($databaseId, \ShieldX\Maintenance\SetupDownloadPin::uploadOperationId($id));
                }));
            }
            self::assertStringNotContainsString('secret-', json_encode($result));
            $raw = is_file($stateFile) ? file_get_contents($stateFile) : '';
            self::assertIsString($raw);
            self::assertStringNotContainsString('secret-', $raw);
            if (($result['status'] ?? '') === 'paused') {
                if (in_array($damage, ['disabled_resume', 'unbound_resume'], true)) {
                    self::assertCount(1, $files);
                    $before = $sessions;
                    if ($damage === 'disabled_resume') {
                        self::assertTrue($storageSettings->save(['mode' => 'local']));
                    } else {
                        $read = new \ReflectionMethod($worker, 'readState');
                        $save = new \ReflectionMethod($worker, 'saveState');
                        if (PHP_VERSION_ID < 80100) {
                            $read->setAccessible(true);
                            $save->setAccessible(true);
                        }
                        $state = $read->invoke($worker, $id);
                        unset($state['destination']);
                        self::assertTrue($save->invoke($worker, $id, $state));
                        self::assertTrue($driveSettings->save(['root_folder_id' => 'new-folder']));
                    }
                    $resumed = $worker->step($id, true);
                    self::assertSame('paused', $resumed['status']);
                    self::assertStringContainsString($damage === 'disabled_resume' ? 'storage settings' : 'no verified', $resumed['message']);
                    self::assertSame($before, $sessions);
                    self::assertFileExists($databasePath);
                    return;
                }
                if ($cleanupTest && ($mutated || ($damage === 'late_sha' && max($remoteChecks ?: [0]) > 1))) {
                    break;
                }
                if ($damage === 'pin_cleanup' && strpos((string) ($result['message'] ?? ''), 'Local cleanup') !== false) { break; }
                if (in_array($damage, ['remote_deleted', 'remote_base_deleted'], true) && $remoteDeleted) {
                    break;
                }
                $paused = true;
                continue;
            }
            $paused = false;
            if (($result['status'] ?? '') !== 'running') {
                break;
            }
        }
        if ($cleanupTest) {
            if (in_array($damage, ['wrong_sha', 'late_sha', 'lost_remote'], true)) {
                self::assertContains($result['status'], ['paused', 'failed']);
            } else {
                self::assertTrue($mutated);
                if (in_array($damage, ['legacy_cleanup', 'keep_both'], true)) {
                    self::assertSame('completed', $result['status']);
                    self::assertNotEmpty($result['warnings']);
                }
            }
            self::assertFileExists($databasePath);
            if ($damage !== 'shared_zip') {
                self::assertFileExists($backup['path'] . '/manifest.json');
            }
            if (isset($other)) {
                self::assertTrue($restore->localRestorePointResult($other)['ok']);
            }
            return;
        }
        if ($damage === 'pin_cleanup') {
            self::assertSame('paused', $result['status']);
            self::assertFileExists($databasePath);
            self::assertDirectoryExists($this->storage->baseDir() . '/restore-points/' . $id);
            return;
        }
        if ($damage === 'remote_deleted') {
            self::assertTrue($remoteDeleted);
            self::assertSame('paused', $result['status']);
            self::assertFalse($result['local_invalid']);
            self::assertSame(1, $catalog->summary()['remote_counts']['restore_points']);
            self::assertDirectoryExists($this->storage->baseDir() . '/restore-points/' . $id);
            return;
        }
        if ($damage === 'remote_base_deleted') {
            self::assertTrue($remoteDeleted);
            self::assertSame('paused', $result['status']);
            self::assertSame($baseSequence, $sequence);
            self::assertDirectoryExists($this->storage->baseDir() . '/restore-points/' . $id);
            return;
        }
        if ($damage === 'legacydb') {
            self::assertSame('failed', $result['status']);
            self::assertTrue($result['local_invalid']);
            self::assertSame(0, $catalog->summary()['remote_counts']['restore_points']);
            self::assertDirectoryExists($this->storage->baseDir() . '/restore-points/' . $id);
            return;
        }
        if ($damage !== '' && !in_array($damage, ['localbase', 'remotebase', 'v1', 'legacy', 'destination_change'], true)) {
            if ($damage === 'db_mutation') {
                self::assertTrue($mutated);
            }
            self::assertSame('failed', $result['status'], json_encode($result));
            self::assertTrue($result['local_invalid']);
            self::assertSame(0, $catalog->summary()['remote_counts']['restore_points']);
            if ($damage === 'cycle' || $damage === 'incremental') {
                self::assertSame(0, $sequence);
            }
            self::assertDirectoryExists($this->storage->baseDir() . '/restore-points/' . $id);
            return;
        }
        self::assertTrue($lostOnce);
        self::assertSame('probe', $phaseAtPut);
        if ($damage === 'destination_change') {
            self::assertTrue($mutated);
        }
        self::assertSame('completed', $result['status'], json_encode($result));
        self::assertSame(in_array($damage, ['localbase', 'remotebase'], true) ? 2 : 1, $catalog->summary()['remote_counts']['restore_points']);
        $raw = file_get_contents($stateFile);
        self::assertIsString($raw);
        self::assertStringNotContainsString('secret-', $raw);
        self::assertSame('completed', $worker->step($id)['status']);
        if ($withDatabase && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            $pins = new \ShieldX\Maintenance\ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
            self::assertFalse($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($databaseId, $id): bool {
                return $registry->hasPin($databaseId, \ShieldX\Maintenance\SetupDownloadPin::uploadOperationId($id));
            }));
            self::assertTrue($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($databaseId, $id): bool {
                return $registry->hasPin($databaseId, $id);
            }));
        }

        // Exercise the existing recovery reader against the committed catalog.
        $pointPath = $this->storage->baseDir() . '/restore-points/' . $id;
        if ($googleOnly) {
            self::assertDirectoryDoesNotExist($pointPath);
            if ($withDatabase) {
                self::assertFileDoesNotExist($databasePath);
            }
        } else {
            $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($pointPath, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($iterator as $item) {
                if ($item->isDir()) {
                    rmdir($item->getPathname());
                } else {
                    unlink($item->getPathname());
                }
            }
            rmdir($pointPath);
        }
        if ($withDatabase && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            self::assertFalse($catalog->ensureRestorePointLocal($id));
            self::assertSame($databaseBytes, file_get_contents($databasePath));
            return;
        }
        self::assertTrue($catalog->ensureRestorePointLocal($id));
        self::assertFileExists($pointPath . '/manifest.json');
        if ($withDatabase) {
            self::assertFileExists($databasePath);
            self::assertSame($databaseBytes, file_get_contents($databasePath));
        }
    }
}
