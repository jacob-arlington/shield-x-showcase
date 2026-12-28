<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\FileTypeSettings;
use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledTransferQueue;
use ShieldX\Storage\FileStorage;

require_once __DIR__ . '/support/ReputationFeedDatabase.php';

final class BackupPolicyTest extends TestCase
{
    private $storage;

    protected function setUp(): void
    {
        $this->storage = new FileStorage(sys_get_temp_dir() . '/shieldx-policy-' . bin2hex(random_bytes(6)));
        $this->storage->ensure();
        $GLOBALS['shieldx_test_options'] = [];
        RequestCache::clear();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_refused_writes'], $GLOBALS['wpdb']);
        $GLOBALS['shieldx_test_options'] = [];
        RequestCache::clear();
        $this->storage->remove();
    }

    public function testDamagedTransferStatePreservesEvidenceAndBlocksRetry(): void
    {
        $hook = \ShieldX\Maintenance\ScheduledBackupRunner::HOOK;
        $key = $hook . '_transfers';
        update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'both']);
        $upload = static function () {
            self::fail('A damaged transfer must never reach the provider.');
        };
        foreach (['bad', ['pending' => null], ['pending' => 'bad']] as $state) {
            update_option($key, $state);
            self::assertTrue(ScheduledTransferQueue::summary($hook)['queue_damaged']);
            self::assertSame('damaged_queue', ScheduledTransferQueue::retry($hook, $upload)['reason']);
            self::assertSame($state, get_option($key));
        }
        $id = 'db-20260101-120000-' . str_repeat('a', 32);
        update_option($key, []);
        ScheduledTransferQueue::captured($hook, $id, ['remote_status' => 'paused', 'transfer_blocked' => 'false']);
        $item = ScheduledTransferQueue::pending($hook)[$id];
        self::assertArrayHasKey('due', $item);
        foreach ([[], 'invalid', new \stdClass()] as $digest) {
            $item['archive_sha256'] = $digest;
            $item['due'] = time() - 1;
            update_option($key, ['pending' => [$id => $item]]);
            self::assertTrue(ScheduledTransferQueue::damaged($item));
            ScheduledTransferQueue::retry($hook, $upload);
            self::assertSame($item, ScheduledTransferQueue::pending($hook)[$id]);
        }
    }

    public function testDamagedUploadEntriesStayUntilAnAdministratorConfirmsTheirRemoval(): void
    {
        $hook = ScheduledRestorePointRunner::HOOK;
        $key = $hook . '_transfers';
        $lost = 'restore-20260101-120000-' . str_repeat('c', 32);
        $valid = 'restore-20260102-120000-' . str_repeat('d', 32);
        update_option($key, ['pending' => 'cut off {' . $lost]);
        self::assertTrue(ScheduledTransferQueue::captured($hook, $valid, ['remote_status' => 'failed', 'destination' => str_repeat('a', 64)]));
        $damaged = get_option($key);
        self::assertSame([$lost], ScheduledTransferQueue::damagedIds($hook));

        $points = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage));
        $inventory = new \ReflectionMethod($points, 'verifiedCleanupInventory');
        $GLOBALS['shieldx_test_actions'] = [];
        $page = (new \ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
        $clear = new \ReflectionMethod($page, 'clearDamagedTransfers');
        if (PHP_VERSION_ID < 80100) {
            $inventory->setAccessible(true);
            $clear->setAccessible(true);
        }
        $post = $_POST;
        try {
            $_POST = [];
            self::assertFalse($clear->invoke($page)['ok']);
            self::assertSame($damaged, get_option($key));
            self::assertStringContainsString('upload queue needs repair', $inventory->invoke($points, $this->storage->baseDir() . '/restore-points')['message']);

            $_POST = ['confirm_clear_transfers' => '1'];
            $GLOBALS['shieldx_test_refused_writes'] = [$key];
            self::assertFalse($clear->invoke($page)['ok']);
            self::assertSame($damaged, get_option($key));
            unset($GLOBALS['shieldx_test_refused_writes']);

            self::assertTrue($clear->invoke($page)['ok']);
            self::assertFalse(ScheduledTransferQueue::unreadable($hook));
            self::assertSame([$valid => $damaged['pending'][$valid]], ScheduledTransferQueue::pending($hook));
            self::assertStringNotContainsString('upload queue needs repair', (string) ($inventory->invoke($points, $this->storage->baseDir() . '/restore-points')['message'] ?? ''));
            self::assertFalse($clear->invoke($page)['ok']);
        } finally {
            $_POST = $post;
        }
        $audited = array_values(array_filter($GLOBALS['shieldx_test_actions'], static function (array $action): bool {
            return ($action['args'][1] ?? '') === 'restore_point.upload_queue_cleared';
        }));
        self::assertCount(1, $audited);
        self::assertSame([$lost], $audited[0]['args'][2]['backup_ids']);
    }

    public function testStaleDriveWorkerRetainsLocalArchiveAfterModeChange(): void
    {
        $GLOBALS['wpdb'] = new ReputationFeedDatabase();
        update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'google']);
        $worker = BackupStorageSettings::fromWordPress();
        self::assertFalse($worker->keepsLocal());
        $GLOBALS['shieldx_test_options'][BackupStorageSettings::OPTION_NAME] = ['mode' => 'both'];
        self::assertTrue($worker->keepsLocal());
        unset($GLOBALS['wpdb']);
        self::assertTrue($worker->keepsLocal());
    }

    public function testStaleWorkerMustConfirmItsLimitBeforePruning(): void
    {
        $GLOBALS['wpdb'] = new ReputationFeedDatabase();
        $name = RestorePointSettings::OPTION_NAME;
        update_option($name, ['retention_mode' => 'count', 'retention_count' => 1]);
        $worker = RestorePointSettings::fromWordPress();
        self::assertTrue($worker->retentionStillCurrent());
        $GLOBALS['shieldx_test_options'][$name]['retention_count'] = 5;
        self::assertFalse($worker->retentionStillCurrent());
        $GLOBALS['shieldx_test_options'][$name] = ['retention_mode' => 'unlimited', 'retention_count' => 1];
        self::assertFalse($worker->retentionStillCurrent());
        unset($GLOBALS['wpdb']);
        self::assertFalse($worker->retentionStillCurrent());
    }

    /** Issue 1391: an update must not start to delete Google Drive copies. */
    public function testDriveRetentionIsOffUntilTheOwnerTurnsItOn(): void
    {
        $saved = ['enabled' => true, 'retention_mode' => 'count', 'retention_count' => 3, 'retention_days' => 30];
        self::assertFalse((new RestorePointSettings($saved))->retentionDrive());
        self::assertFalse((new RestorePointSettings($saved))->all()['retention_drive']);
        self::assertTrue((new RestorePointSettings($saved + ['retention_drive' => '1']))->retentionDrive());
        self::assertFalse(RestorePointSettings::validSwitches(['retention_drive' => 'maybe']));
    }

    public function testRetentionSaveWaitsForTheInventoryLockAndChecksPersistence(): void
    {
        $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage));
        $policy = ['retention_mode' => 'count', 'retention_count' => 1];
        $lock = fopen($manager->restoreDirectory() . '/.dependencies.lock', 'c+b');
        try {
            self::assertTrue(flock($lock, LOCK_EX));
            self::assertFalse($manager->saveRetentionPolicy($policy));
            self::assertFalse(get_option(RestorePointSettings::OPTION_NAME));
        } finally {
            fclose($lock);
        }
        self::assertTrue($manager->saveRetentionPolicy($policy));
        $GLOBALS['shieldx_test_refused_writes'] = [RestorePointSettings::OPTION_NAME];
        self::assertTrue($manager->saveRetentionPolicy($policy));
        self::assertFalse($manager->saveRetentionPolicy(['retention_mode' => 'unlimited']));
        self::assertSame('count', RestorePointSettings::fromWordPress()->retentionMode());
    }

    public function testNoOpDoesNotTrustCachedPolicyFromBeforeAnotherAdminSaved(): void
    {
        $name = RestorePointSettings::OPTION_NAME;
        $old = ['retention_mode' => 'unlimited'];
        update_option($name, ['retention_mode' => 'count', 'retention_count' => 1]);
        wp_cache_set($name, $old, 'options');
        wp_cache_set('alloptions', [$name => $old], 'options');
        self::assertFalse(RequestCache::confirmOptionWrite($name, $old, false));
        self::assertFalse(wp_cache_get($name, 'options'));
        self::assertFalse(wp_cache_get('alloptions', 'options'));
    }

    public function testRefusedFileTypesDoNotEnterEitherCache(): void
    {
        $types = FileTypeSettings::fromWordPress();
        $GLOBALS['shieldx_test_refused_writes'] = [FileTypeSettings::OPTION_NAME];
        $selected = array_merge(FileTypeSettings::defaultTypes(), ['log']);
        self::assertFalse($types->save(['backup' => $selected, 'malware' => $selected]));
        self::assertFalse($types->allowsPath('sample.log', 'backup'));
        self::assertFalse(FileTypeSettings::fromWordPress()->allowsPath('sample.log', 'malware'));
    }

    public function testRecoveryMarkerHiddenByDirectoryPermissionsStillBlocksCleanup(): void
    {
        $vault = $this->storage->baseDir() . '/private/vault';
        $jobs = $vault . '/jobs';
        mkdir($jobs, 0700, true);
        update_option('shieldx_recovery_settings', ['vault_dir' => $vault]);
        file_put_contents($jobs . '/.active', 'active');
        foreach ([$jobs, $vault, dirname($vault)] as $directory) {
            try {
                chmod($directory, 0444);
                clearstatcache();
                if (DIRECTORY_SEPARATOR !== '/' || is_executable($directory)) {
                    self::markTestSkipped('Requires POSIX directory search permissions.');
                }
                self::assertTrue(RestorePointManager::isolatedRestoreActive());
            } finally {
                chmod($directory, 0700);
            }
        }
        unlink($jobs . '/.active');
        self::assertFalse(RestorePointManager::isolatedRestoreActive());
    }

    public function testRecoveryAndScheduledUploadProtectLocalBackupsUntilReleased(): void
    {
        $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), '', new RestorePointSettings(['retention_count' => 1]));
        $write = new \ReflectionMethod($manager, 'writeManifest');
        $prune = new \ReflectionMethod($manager, 'enforceRetention');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
            $prune->setAccessible(true);
        }
        foreach ([1, 2] as $index) {
            $id = 'restore-20261216-120000-' . str_repeat((string) $index, 32);
            $ids[$index] = $id;
            self::assertTrue($write->invoke($manager, $id, [
                'restore_id' => $id, 'created_us' => '179742240000000' . $index, 'snapshot_mode' => 'full',
            ]));
        }
        $vault = $this->storage->baseDir() . '/vault';
        mkdir($vault . '/jobs', 0700, true);
        update_option('shieldx_recovery_settings', ['vault_dir' => $vault]);
        file_put_contents($vault . '/jobs/.active', 'active');
        $prune->invoke($manager);
        self::assertCount(2, $manager->recent(10));
        self::assertFalse($manager->deleteById($ids[1])['ok']);
        unlink($vault . '/jobs/.active');

        $state = ['restore_id' => $ids[1], 'upload' => true];
        self::assertTrue($manager->saveScheduledCheckpoint($state));
        self::assertSame($state, $manager->scheduledCheckpoint());
        $prune->invoke($manager);
        self::assertCount(2, $manager->recent(10));
        self::assertFalse($manager->deleteById($ids[1])['ok']);
        $path = $this->storage->sensitiveFile($manager->restoreDirectory() . '/scheduled-progress.json');
        file_put_contents($path, str_replace($ids[1], $ids[2], file_get_contents($path)));
        self::assertNull($manager->scheduledCheckpoint());
        self::assertFalse($manager->deleteById($ids[1])['ok']);
        self::assertTrue($manager->clearScheduledCheckpoint());
        $prune->invoke($manager);
        self::assertSame([$ids[2]], array_column($manager->recent(10), 'restore_id'));
    }

    public function testNegativeTransferCounterDoesNotStarveNextBackup(): void
    {
        update_option(BackupStorageSettings::OPTION_NAME, ['mode' => BackupStorageSettings::MODE_GOOGLE]);
        $hook = ScheduledRestorePointRunner::HOOK;
        $item = ['destination' => ScheduledTransferQueue::destination(), 'attempts' => -2, 'due' => time() - 1];
        update_option($hook . '_transfers', ['pending' => ['first' => $item, 'second' => $item]]);
        $seen = [];
        $upload = static function ($id) use (&$seen) {
            $seen[] = $id;
            return ['remote_status' => 'failed'];
        };
        ScheduledTransferQueue::retry($hook, $upload);
        ScheduledTransferQueue::retry($hook, $upload);
        self::assertSame(['first', 'second'], $seen);
        self::assertSame(1, ScheduledTransferQueue::pending($hook)['first']['attempts']);
    }

    public function testDeferredParentWaitsForLastSiblingAndSharedDatabaseReference(): void
    {
        $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage));
        $write = new \ReflectionMethod($manager, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        $parent = 'restore-20261216-120000-' . str_repeat('a', 32);
        $first = 'restore-20261216-120001-' . str_repeat('b', 32);
        $second = 'restore-20261216-120002-' . str_repeat('c', 32);
        $db = 'db-20261216-120000-' . str_repeat('a', 32);
        $receipts = [];
        $destination = ScheduledTransferQueue::destination();
        foreach ([$parent, $first, $second] as $id) {
            $base = $id === $parent ? '' : $parent;
            self::assertTrue($write->invoke($manager, $id, [
                'restore_id' => $id, 'snapshot_mode' => $base === '' ? 'full' : 'incremental',
                'base_restore_id' => $base, 'database_backup' => ['ok' => true, 'backup_id' => $db],
            ]));
            $receipts[$id] = [
                'restore_id' => $id, 'base_restore_id' => $base, 'database_backup_id' => $db,
                'destination' => $destination, 'manifest_sha256' => hash_file('sha256',
                    $this->storage->restoreManifest($manager->restoreDirectory() . '/' . $id)),
            ];
        }
        $removed = [];
        $remove = static function (array $entry) use (&$removed): void {
            $removed[] = $entry['database_backup_id'];
        };
        $manager->retireUploadedChain($parent, $destination, $receipts, $remove);
        self::assertSame([$parent => $destination], ScheduledTransferQueue::deferredParents());
        $manager->retireUploadedChain($first, $destination, $receipts, $remove);
        self::assertCount(2, $manager->recent(10));
        self::assertSame([], $removed);
        $manager->retireUploadedChain($second, $destination, $receipts, $remove);
        self::assertSame([], $manager->recent(10));
        self::assertSame([$db], $removed);
        self::assertSame([], ScheduledTransferQueue::deferredParents());
    }

    public function testManualDriveDestinationSurvivesAnAccountChangeDuringCapture(): void
    {
        $root = $this->storage->baseDir() . '-site';
        $target = $root . '/wp-content';
        mkdir($target, 0700, true);
        file_put_contents($target . '/example.php', '<?php // fixture');
        try {
            BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
            $google = GoogleDriveSettings::fromWordPress();
            $google->saveOAuthCredentials('example.apps.example.test', 'fixture-only');
            $google->saveConnected('first', 'first@example.test', 'first');
            $expected = ScheduledTransferQueue::captureDestination();
            $points = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage),
                $root, new RestorePointSettings(['default_paths' => [$target], 'include_database' => false]));
            $state = $points->startProgressiveCreate('manual', [], 1, false);
            $id = $state['restore_id'];
            $google->saveConnected('second', 'second@example.test', 'second');
            self::assertNotSame($expected, ScheduledTransferQueue::captureDestination());
            for ($i = 0; $i < 10 && $state['status'] === 'running'; ++$i) {
                $state = $points->runProgressiveCreateBatch($id);
            }
            self::assertSame('completed', $state['status']);
            self::assertSame($expected, $state['manual_drive_destination']);
            self::assertSame($expected, $points->localRestorePointResult($id)['manual_drive_destination']);
            self::assertSame($expected, $points->recent(1)[0]['manual_drive_destination']);
            $page = (new \ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
            $payload = new \ReflectionMethod($page, 'restorePointGoogleUploadProgressPayload');
            if (PHP_VERSION_ID < 80100) {
                $payload->setAccessible(true);
            }
            $progress = $payload->invoke($page, $state, 'paused', 'Missing parent');
            self::assertSame('Paused', $progress['batches_label']);
            self::assertSame('Missing parent', $progress['scope_label']);
            self::assertLessThan(100, $progress['percent']);
        } finally {
            unlink($target . '/example.php');
            rmdir($target);
            rmdir($root);
        }
    }

    public function testChangedAccountKeepsDependenciesAndWaitsForOriginalDestination(): void
    {
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        $google = GoogleDriveSettings::fromWordPress();
        $google->saveOAuthCredentials('test.apps.example.test', 'fixture-only');
        $google->saveConnected('fixture', 'first@example.test', 'folder');
        $original = ScheduledTransferQueue::destination();
        $site = ScheduledRestorePointRunner::HOOK;
        $database = \ShieldX\Maintenance\ScheduledBackupRunner::HOOK;
        $digest = hash('sha256', 'captured');
        foreach ([$site, $database] as $hook) {
            self::assertTrue(ScheduledTransferQueue::captured($hook, 'item', [
                'remote_status' => 'paused', 'archive_sha256' => $digest, 'waiting_for_parent' => $hook === $site,
            ]));
            $queue = get_option($hook . '_transfers');
            $queue['pending']['item']['due'] = time() - 1;
            update_option($hook . '_transfers', $queue, false);
            wp_clear_scheduled_hook($hook, [ScheduledTransferQueue::ARG]);
        }
        $google->saveConnected('other', 'second@example.test', 'folder');
        $sent = [];
        $upload = static function ($id, $destination, $sha) use (&$sent): array {
            $sent[] = [$id, $destination, $sha];
            return ['remote_status' => 'uploaded'];
        };
        foreach ([$site, $database] as $hook) {
            ScheduledTransferQueue::retry($hook, $upload);
            $pending = ScheduledTransferQueue::pending($hook)['item'];
            self::assertSame($hook === $site, !empty($pending['waiting_for_parent']));
            self::assertSame(0, $pending['attempts']);
            self::assertFalse(wp_next_scheduled($hook, [ScheduledTransferQueue::ARG]));
            self::assertSame('skipped', ScheduledTransferQueue::retry($hook, $upload, 'item')['status']);
        }
        self::assertSame([], $sent);
        self::assertTrue(ScheduledTransferQueue::cancelBlockedDatabaseUpload('item'));
        $google->saveConnected('fixture', 'first@example.test', 'folder');
        ScheduledTransferQueue::schedule($site);
        self::assertNotFalse(wp_next_scheduled($site, [ScheduledTransferQueue::ARG]));
        self::assertSame('completed', ScheduledTransferQueue::retry($site, $upload)['status']);
        self::assertSame([['item', $original, $digest]], $sent);
        self::assertSame([], ScheduledTransferQueue::pending($site));
    }

    public function testStoppedTransfersRequireExplicitSelectionAndKeepTheOriginalDigest(): void
    {
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        $hook = \ShieldX\Maintenance\ScheduledBackupRunner::HOOK;
        $digest = hash('sha256', 'original archive');
        $capture = ['remote_status' => 'failed', 'archive_sha256' => $digest];
        foreach (['repair', 'cancel'] as $id) {
            self::assertTrue(ScheduledTransferQueue::captured($hook, $id, $capture + ['transfer_blocked' => true]));
            self::assertArrayNotHasKey('due', ScheduledTransferQueue::pending($hook)[$id]);
        }
        $upload = static function ($id, $destination, $sha) use ($digest): array {
            return ['remote_status' => $id === 'repair' && $sha === $digest ? 'uploaded' : 'failed'];
        };
        self::assertSame('skipped', ScheduledTransferQueue::retry($hook, $upload)['status']);
        self::assertSame('skipped', ScheduledTransferQueue::retry($hook, $upload, 'missing')['status']);
        self::assertSame('completed', ScheduledTransferQueue::retry($hook, $upload, 'repair')['status']);
        self::assertSame(['cancel'], array_keys(ScheduledTransferQueue::pending($hook)));
        self::assertTrue(ScheduledTransferQueue::cancelBlockedDatabaseUpload('cancel'));
        self::assertSame([], ScheduledTransferQueue::pending($hook));

        $hook = ScheduledRestorePointRunner::HOOK;
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'child', $capture + ['waiting_for_parent' => true]));
        self::assertTrue(ScheduledTransferQueue::cancelBlockedSiteUpload('child'));
        self::assertSame([], ScheduledTransferQueue::pending($hook));
    }

    /** Only a confirmed deletion ends a chain. The check makes one short request per point. */
    public function testOnlyConfirmedMissingDriveFilesEndAnIncrementalChain(): void
    {
        $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
        $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
        $google = GoogleDriveSettings::fromWordPress();
        self::assertTrue($google->saveConnected('fixture', 'a@example.test', 'root-folder'));
        $answers = [];
        $timeouts = [];
        $client = new GoogleDriveClient($google, static function ($method, $url, $args) use (&$answers, &$timeouts): array {
            if (strpos($url, '/token') !== false) {
                return ['code' => 200, 'body' => '{"access_token":"fixture"}'];
            }
            $timeouts[] = $args['timeout'];
            $id = basename((string) parse_url($url, PHP_URL_PATH));
            return $answers[$id] ?? ['code' => 200, 'body' => json_encode(['id' => $id, 'name' => 'x', 'size' => '1'])];
        });
        $manager = new BackupStorageManager($this->storage, null, $google, $client);
        $write = new \ReflectionMethod($manager, 'writeCatalog');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        $entry = ['destination' => ScheduledTransferQueue::destination($google), 'archive_google_file_id' => 'full-file', 'restore_id' => 'full'];
        self::assertTrue($write->invoke($manager, ['database_backups' => [], 'restore_points' => [
            'full' => $entry,
            'child' => ['restore_id' => 'child', 'archive_google_file_id' => 'child-file', 'snapshot_mode' => 'incremental', 'base_restore_id' => 'full'] + $entry,
        ]]));
        $gone = json_encode(['error' => ['code' => 404, 'errors' => [['reason' => 'notFound']]]]);
        foreach ([
            'present' => [200, '{"id":"full-file","name":"x","size":"1"}', true, 2],
            'deleted' => [404, $gone, false, 2],
            'trashed' => [200, '{"id":"full-file","trashed":true}', false, 2],
            'rate limit' => [429, '{}', true, 2],
            'permission' => [403, '{}', true, 2],
            'server error' => [503, '{}', true, 2],
            'no connection' => [0, '', true, 2],
            'proxy page' => [404, '<html>proxy</html>', true, 2],
        ] as $case => [$code, $body, $available, $requests]) {
            $answers = ['full-file' => ['code' => $code, 'body' => $body]];
            $timeouts = [];
            self::assertSame($available, $manager->scheduledBaseAvailable('child'), $case);
            self::assertSame(array_fill(0, $requests, 5), $timeouts, $case);
            self::assertSame($available, $manager->newPointCanUseBase('child'), $case);
        }
        // Without a connection there is no request, and other new points keep their baseline.
        $answers = [];
        self::assertTrue($google->save(['status' => GoogleDriveSettings::STATUS_DISCONNECTED]));
        $timeouts = [];
        self::assertTrue($manager->newPointCanUseBase('never-uploaded'));
        self::assertTrue($manager->scheduledBaseAvailable('child'));
        self::assertSame([], $timeouts);
    }

    public function testQueuedUploadsFindTheirDriveAgainAfterAReplacedFolderAndAReconnect(): void
    {
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        $hook = ScheduledRestorePointRunner::HOOK;
        $google = GoogleDriveSettings::fromWordPress();
        self::assertTrue($google->saveConnected('fixture', 'a@example.test', 'old-root'));
        $original = ScheduledTransferQueue::destination();
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'queued', ['remote_status' => 'failed', 'transfer_blocked' => true]));
        self::assertTrue($google->replaceRootFolder('new-root'));
        $sent = 0;
        $upload = static function () use (&$sent): array {
            ++$sent;
            return ['remote_status' => 'uploaded'];
        };
        foreach ([
            'other account' => ['b@example.test', 'new-root'],
            'other folder' => ['a@example.test', 'third-root'],
            'other account replaced in turn' => ['b@example.test', 'old-root'],
        ] as $case => [$email, $folder]) {
            self::assertTrue(GoogleDriveSettings::fromWordPress()->disconnect());
            self::assertTrue(GoogleDriveSettings::fromWordPress()->saveConnected('fixture', $email, $folder));
            self::assertNotSame($original, ScheduledTransferQueue::destination(), $case);
            self::assertTrue(ScheduledTransferQueue::waitingForDestination(ScheduledTransferQueue::pending($hook)['queued']), $case);
            self::assertNotSame('completed', ScheduledTransferQueue::retry($hook, $upload, 'queued')['status'], $case);
        }
        self::assertSame(0, $sent);
        self::assertTrue(GoogleDriveSettings::fromWordPress()->disconnect());
        self::assertStringNotContainsString('example.test', (string) json_encode(get_option(GoogleDriveSettings::OPTION_NAME)));
        self::assertTrue(GoogleDriveSettings::fromWordPress()->saveConnected('fixture', 'A@example.test', 'new-root'));
        self::assertSame($original, ScheduledTransferQueue::destination());
        self::assertFalse(ScheduledTransferQueue::waitingForDestination(ScheduledTransferQueue::pending($hook)['queued']));
        self::assertSame('completed', ScheduledTransferQueue::retry($hook, $upload, 'queued')['status']);
        self::assertSame(1, $sent);
        self::assertSame([], ScheduledTransferQueue::pending($hook));
    }

    public function testDamagedQueueNoticeNamesEveryBackupAndTheAuditKeepsTheTotal(): void
    {
        foreach (['esc_html', 'esc_url', 'esc_attr', 'wp_nonce_field'] as $name) {
            if (!function_exists($name)) {
                eval('function ' . $name . '($text) { return htmlspecialchars((string) $text, ENT_QUOTES, "UTF-8"); }');
            }
        }
        $page = (new \ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
        $render = new \ReflectionMethod($page, 'renderDamagedTransferQueue');
        $clear = new \ReflectionMethod($page, 'clearDamagedTransfers');
        if (PHP_VERSION_ID < 80100) {
            $render->setAccessible(true);
            $clear->setAccessible(true);
        }
        $ids = [];
        foreach ([\ShieldX\Maintenance\ScheduledBackupRunner::HOOK => 'db', ScheduledRestorePointRunner::HOOK => 'restore'] as $hook => $kind) {
            $text = '<script>';
            for ($i = 0; $i < 60; ++$i) {
                $text .= ' ' . ($ids[] = $kind . '-20260101-120000-' . str_pad(dechex($i), 32, '0', STR_PAD_LEFT));
            }
            update_option($hook . '_transfers', $text);
        }
        ob_start();
        $render->invoke($page);
        $html = (string) ob_get_clean();
        foreach ($ids as $id) {
            self::assertStringContainsString($id, $html);
        }
        self::assertStringContainsString('120', strip_tags($html));
        self::assertStringContainsString('overflow:auto', $html);
        self::assertStringNotContainsString('<script>', $html);

        $GLOBALS['shieldx_test_actions'] = [];
        $post = $_POST;
        $_POST = ['confirm_clear_transfers' => '1'];
        try {
            self::assertTrue($clear->invoke($page)['ok']);
        } finally {
            $_POST = $post;
        }
        $audited = [];
        foreach ($GLOBALS['shieldx_test_actions'] as $action) {
            if (substr((string) ($action['args'][1] ?? ''), -21) === '.upload_queue_cleared') {
                $audited[$action['args'][1]] = [count($action['args'][2]['backup_ids']), $action['args'][2]['backup_count'] ?? null];
            }
        }
        self::assertSame(['backup.upload_queue_cleared' => [50, 60], 'restore_point.upload_queue_cleared' => [50, 60]], $audited);
    }

    /** Issue 1449: a point that only waits for its parent stays a base. A parent that is unknown or stopped ends the chain. */
    public function testWaitingChildIsTheNextScheduledBaseOnlyWhileItsParentCanStillBeUploaded(): void
    {
        $hook = ScheduledRestorePointRunner::HOOK;
        $manager = new BackupStorageManager($this->storage);
        $capture = ['destination' => ScheduledTransferQueue::destination(), 'remote_status' => 'paused'];
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'normal', $capture));
        self::assertTrue($manager->scheduledBaseAvailable('normal'));
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'child', $capture + ['waiting_for_parent' => true]));
        self::assertFalse($manager->scheduledBaseAvailable('child'), 'Its parent is not known.');

        $this->storage->ensure();
        foreach (['child' => 'normal', 'grandchild' => 'child'] as $id => $parent) {
            $directory = $this->storage->baseDir() . '/restore-points/' . $id;
            self::assertTrue(mkdir($directory, 0700, true));
            file_put_contents($directory . '/manifest.json', json_encode(['restore_id' => $id, 'snapshot_mode' => 'incremental', 'base_restore_id' => $parent]));
        }
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'grandchild', $capture + ['waiting_for_parent' => true]));
        self::assertTrue($manager->scheduledBaseAvailable('child'));
        self::assertTrue($manager->scheduledBaseAvailable('grandchild'));

        set_transient('shieldx_unsendable_child', 1, 60);
        self::assertFalse($manager->scheduledBaseAvailable('grandchild'), 'The parent of the child is lost on Drive.');
        delete_transient('shieldx_unsendable_child');
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'normal', $capture + ['transfer_blocked' => true]));
        self::assertFalse($manager->scheduledBaseAvailable('grandchild'), 'The first point is damaged.');
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'normal', ['destination' => str_repeat('a', 64)] + $capture));
        self::assertFalse($manager->scheduledBaseAvailable('grandchild'), 'The first point belongs to another Drive.');
    }

    /** Issue 1415: a queued upload continues after one minute, and a stopped worker never leaves it without a plan. */
    public function testQueuedUploadContinuesInStepsAndPlansTheNextTryFirst(): void
    {
        $hook = ScheduledRestorePointRunner::HOOK;
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        self::assertTrue(ScheduledTransferQueue::captured($hook, 'big', ['remote_status' => 'paused']));
        $queue = get_option($hook . '_transfers');
        $queue['pending']['big']['due'] = time() - 1;
        $queue['pending']['big']['attempts'] = 2;
        update_option($hook . '_transfers', $queue, false);
        $during = [];
        $step = static function () use ($hook, &$during): array {
            $during = ScheduledTransferQueue::pending($hook)['big'] + ['event' => wp_next_scheduled($hook, [ScheduledTransferQueue::ARG])];
            return ['remote_status' => 'paused', 'upload_continues' => true, 'upload_done' => 3, 'upload_total' => 9];
        };
        wp_clear_scheduled_hook($hook, [ScheduledTransferQueue::ARG]);
        $result = ScheduledTransferQueue::retry($hook, $step, '', true);
        self::assertSame(3, $during['attempts']);
        self::assertGreaterThan(time() + 7000, $during['due']);
        self::assertGreaterThan(time() + 7000, $during['event']);
        self::assertSame('running', $result['status']);
        self::assertStringContainsString('3 of 9', $result['message']);
        $item = ScheduledTransferQueue::pending($hook)['big'];
        self::assertSame(0, $item['attempts']);
        self::assertLessThanOrEqual(time() + 60, $item['due']);
        self::assertLessThanOrEqual(time() + 61, wp_next_scheduled($hook, [ScheduledTransferQueue::ARG]));

        // A real problem keeps its growing delay.
        $queue = get_option($hook . '_transfers');
        $queue['pending']['big']['due'] = time() - 1;
        update_option($hook . '_transfers', $queue, false);
        $result = ScheduledTransferQueue::retry($hook, static function (): array {
            return ['remote_status' => 'paused', 'storage_message' => 'Drive is full'];
        }, '', true);
        self::assertSame(['paused', 'Drive is full'], [$result['status'], $result['message']]);
        self::assertGreaterThan(time() + 1700, ScheduledTransferQueue::pending($hook)['big']['due']);
    }

    public function testVerifiedRetryRepairsRejectedHistoryWithoutReuploading(): void
    {
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        foreach ([
            [\ShieldX\Maintenance\ScheduledBackupRunner::HOOK, \ShieldX\Maintenance\ScheduledBackupSettings::class, 'last_backup_id'],
            [ScheduledRestorePointRunner::HOOK, \ShieldX\Maintenance\ScheduledRestorePointSettings::class, 'last_restore_id'],
        ] as [$hook, $class, $field]) {
            update_option($class::LAST_RUN_OPTION, [$field => 'latest', 'last_status' => 'failed', 'last_error' => 'offline']);
            ScheduledTransferQueue::captured($hook, 'latest', ['remote_status' => 'failed', 'transfer_blocked' => true]);
            $GLOBALS['shieldx_test_refused_writes'] = [$class::LAST_RUN_OPTION];
            wp_clear_scheduled_hook($hook, [ScheduledTransferQueue::ARG]);
            $result = ScheduledTransferQueue::retry($hook, static function (): array {
                return ['remote_status' => 'uploaded'];
            }, 'latest');
            self::assertSame('completed', $result['status']);
            self::assertSame([], ScheduledTransferQueue::pending($hook));
            self::assertSame('completed', $class::fromWordPress()->all()['last_status']);
            self::assertNotFalse(wp_next_scheduled($hook, [ScheduledTransferQueue::ARG]));
            unset($GLOBALS['shieldx_test_refused_writes']);
            $uploads = 0;
            ScheduledTransferQueue::retry($hook, static function () use (&$uploads): array {
                ++$uploads;
                return [];
            });
            self::assertSame(0, $uploads);
            self::assertSame('completed', get_option($class::LAST_RUN_OPTION)['last_status']);
            self::assertSame('', get_option($class::LAST_RUN_OPTION)['last_error']);
        }
    }

    public function testVerifiedRetryReconcilesOnlyTheMatchingRunAndPreservesCaptureMetrics(): void
    {
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        foreach ([
            [\ShieldX\Maintenance\ScheduledBackupRunner::HOOK, \ShieldX\Maintenance\ScheduledBackupSettings::class, 'last_backup_id'],
            [ScheduledRestorePointRunner::HOOK, \ShieldX\Maintenance\ScheduledRestorePointSettings::class, 'last_restore_id'],
        ] as [$hook, $class, $field]) {
            $option = $hook . '_transfers';
            foreach (['older', 'latest'] as $id) {
                $last = [$field => 'latest', 'last_status' => 'failed', 'last_error' => 'offline', 'last_run_at' => '2026-12-16 01:02:03'];
                update_option($class::LAST_RUN_OPTION, $last, false);
                $digest = hash('sha256', $id);
                self::assertTrue(ScheduledTransferQueue::captured($hook, $id, ['remote_status' => 'failed', 'archive_sha256' => $digest]));
                $queue = get_option($option);
                $queue['pending'][$id]['due'] = time() - 1;
                update_option($option, $queue, false);
                if ($id === 'latest') {
                    ScheduledTransferQueue::retry($hook, static function (): array {
                        return ['remote_status' => 'failed', 'storage_message' => 'Archive changed'];
                    });
                    self::assertSame('Archive changed', get_option($class::LAST_RUN_OPTION)['last_error']);
                    $queue = get_option($option);
                    $queue['pending'][$id]['due'] = time() - 1;
                    update_option($option, $queue, false);
                }
                $result = ScheduledTransferQueue::retry($hook, static function ($key, $destination, $sha) use ($digest): array {
                    return ['remote_status' => $digest === $sha ? 'uploaded' : 'failed'];
                });
                self::assertSame('completed', $result['status']);
                if ($id === 'latest') {
                    $last['last_status'] = 'completed';
                    $last['last_error'] = '';
                }
                self::assertSame($last, get_option($class::LAST_RUN_OPTION));
            }
        }
    }

    public function testIndependentUploadRetriesReleaseOnlyTheVerifiedPoint(): void
    {
        $hook = ScheduledRestorePointRunner::HOOK;
        $option = $hook . '_transfers';
        $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage));
        $write = new \ReflectionMethod($manager, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
        $ids = [];
        foreach ([1, 2] as $index) {
            $id = 'restore-20261216-120000-' . str_repeat((string) $index, 32);
            $ids[] = $id;
            self::assertTrue($write->invoke($manager, $id, ['restore_id' => $id, 'snapshot_mode' => 'full']));
            self::assertTrue(ScheduledTransferQueue::captured($hook, $id, ['remote_status' => 'failed']));
            self::assertFalse($manager->deleteById($id)['ok']);
        }
        $queue = get_option($option);
        $queue['pending'][$ids[0]]['due'] = time() - 1;
        update_option($option, $queue, false);
        $failed = ScheduledTransferQueue::retry($hook, static function (): array {
            return ['remote_status' => 'failed'];
        });
        self::assertSame('paused', $failed['status']);
        self::assertGreaterThan(time(), ScheduledTransferQueue::pending($hook)[$ids[0]]['due']);
        $queue = get_option($option);
        $queue['pending'][$ids[1]]['due'] = time() - 1;
        update_option($option, $queue, false);
        $done = ScheduledTransferQueue::retry($hook, static function (): array {
            return ['remote_status' => 'uploaded'];
        });
        self::assertSame($ids[1], $done['restore_id']);
        self::assertSame('completed', $done['status']);
        self::assertTrue($manager->deleteById($ids[1])['ok']);
        self::assertFalse($manager->deleteById($ids[0])['ok']);
        self::assertSame(1, ScheduledTransferQueue::summary($hook)['pending_uploads']);
    }

    public function testRetentionAndHistoryUseTheSignedOrderWithinOneSecond(): void
    {
        $policy = new RestorePointSettings(['retention_count' => 2]);
        $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), '', $policy);
        $write = new \ReflectionMethod($manager, 'writeManifest');
        $prune = new \ReflectionMethod($manager, 'enforceRetention');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
            $prune->setAccessible(true);
        }
        $ids = [];
        // Directory names deliberately sort in the opposite order to creation.
        foreach (range(1, 9) as $index) {
            $id = 'restore-20261216-120000-' . str_repeat((string) (10 - $index), 32);
            $ids[$index] = $id;
            self::assertTrue($write->invoke($manager, $id, [
                'restore_id' => $id, 'created_at' => '2026-12-16T12:00:00+00:00',
                'created_us' => '179742240000000' . $index, 'snapshot_mode' => 'full',
            ]));
        }
        self::assertSame($ids[9], $manager->recent(1)[0]['restore_id']);
        self::assertSame($ids[1], $manager->historyPage(2)['items'][0]['restore_id']);
        $prune->invoke($manager);
        self::assertSame([$ids[9], $ids[8]], array_column($manager->recent(10), 'restore_id'));

        // No ordering can be inferred for the older format or an exact timestamp tie.
        foreach (['a' => '', 'b' => '1797422400000008'] as $suffix => $stamp) {
            $id = 'restore-20261216-120000-' . str_repeat($suffix, 32);
            $manifest = ['restore_id' => $id, 'snapshot_mode' => 'full'];
            if ($stamp !== '') {
                $manifest['created_us'] = $stamp;
            }
            self::assertTrue($write->invoke($manager, $id, $manifest));
        }
        $prune->invoke($manager);
        self::assertCount(4, $manager->recent(10));
    }

    public function testDriveSetupRejectsEachRefusedTransition(): void
    {
        $google = GoogleDriveSettings::fromWordPress();
        $GLOBALS['shieldx_test_refused_writes'] = [GoogleDriveSettings::OPTION_NAME];
        self::assertFalse($google->saveOAuthCredentials('fixture', 'fixture'));
        self::assertFalse($google->localOAuthConfigured());
        unset($GLOBALS['shieldx_test_refused_writes']);
        self::assertTrue($google->saveOAuthCredentials('fixture', 'fixture'));
        $GLOBALS['shieldx_test_refused_writes'] = [GoogleDriveSettings::OPTION_NAME];
        self::assertFalse($google->saveDeviceAuthorization(['device_code' => 'fixture']));
        self::assertSame('', $google->deviceCode());
        unset($GLOBALS['shieldx_test_refused_writes']);
        self::assertTrue($google->saveDeviceAuthorization(['device_code' => 'fixture']));
        $GLOBALS['shieldx_test_refused_writes'] = [GoogleDriveSettings::OPTION_NAME];
        self::assertFalse($google->saveConnected('fixture', 'owner@example.test'));
        self::assertFalse($google->connected());
        self::assertSame('pending', GoogleDriveSettings::fromWordPress()->status());
    }

    public function testLateDriveStatusCannotReconnectOrReplaceTheCurrentAccount(): void
    {
        $worker = GoogleDriveSettings::fromWordPress();
        self::assertTrue($worker->saveConnected('first', 'first@example.test'));
        RequestCache::clear();
        $admin = GoogleDriveSettings::fromWordPress();
        self::assertTrue($admin->disconnect());
        self::assertFalse($worker->recordStatus('test_ok'));
        self::assertFalse(GoogleDriveSettings::fromWordPress()->connected());
        self::assertTrue($admin->saveConnected('second', 'second@example.test'));
        self::assertFalse($worker->recordStatus('upload_failed'));
        self::assertSame('second@example.test', GoogleDriveSettings::fromWordPress()->summary()['account_email']);
    }

    public function testDisconnectReportsLocalWritesIndependentlyFromRevocation(): void
    {
        $drive = GoogleDriveSettings::OPTION_NAME;
        $backup = BackupStorageSettings::OPTION_NAME;
        foreach ([[], [$drive], [$backup], [$drive, $backup]] as $refused) {
            unset($GLOBALS['shieldx_test_refused_writes']);
            $google = new GoogleDriveSettings();
            $google->saveConnected('fixture', 'test@example.test');
            $settings = new BackupStorageSettings();
            self::assertTrue($settings->save(['mode' => 'google']));
            $client = new GoogleDriveClient($google, static function (): array {
                return ['code' => 503, 'body' => '{}'];
            });
            $GLOBALS['shieldx_test_refused_writes'] = $refused;
            $result = (new BackupStorageManager($this->storage, $settings, $google, $client))->disconnectGoogle();
            self::assertSame($refused === [], $result['ok']);
            self::assertSame(1, $result['warning_count']);
            self::assertSame(in_array($drive, $refused, true), $google->connected());
            self::assertSame(in_array($backup, $refused, true) ? 'google' : 'local', $settings->mode());
            self::assertSame($google->connected(), GoogleDriveSettings::fromWordPress()->connected());
            self::assertSame($settings->mode(), BackupStorageSettings::fromWordPress()->mode());
        }
    }
}
