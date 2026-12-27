<?php

declare(strict_types=1);

namespace {
    function wp_remote_request($url, $args)
    {
        $GLOBALS['shieldx_drive_requests'][] = $url;
        if (isset($GLOBALS['shieldx_drive_http'])) {
            return $GLOBALS['shieldx_drive_http']((string) ($args['method'] ?? 'GET'), $url, $args);
        }
        $body = strpos($url, '/token') !== false
            ? ['access_token' => 'fixture', 'refresh_token' => 'fixture']
            : ['user' => ['emailAddress' => 'invalid'], 'files' => []];
        return ['response' => ['code' => 200], 'body' => wp_json_encode($body)];
    }

    if (!function_exists('wp_remote_retrieve_headers')) {
        function wp_remote_retrieve_headers($response)
        {
            return $response['headers'] ?? [];
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\BackupStorageManager;
    use ShieldX\Maintenance\GoogleDriveSettings;

    final class GoogleDriveAuthorizationTest extends TestCase
    {
        public function testDeviceFlowRejectsImpossiblePollAndMalformedExchange(): void
        {
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $settings = new GoogleDriveSettings();
            foreach ([0, 60, 90] as $expires) {
                $client = new \ShieldX\Maintenance\GoogleDriveClient($settings, static fn() => ['code' => 200, 'body' => wp_json_encode([
                    'verification_uri' => 'https://example.test/', 'user_code' => 'test', 'device_code' => 'device', 'expires_in' => $expires, 'interval' => 90,
                ])]);
                $manager = new BackupStorageManager(\ShieldX\Storage\FileStorage::fromWordPress(), null, $settings, $client);
                self::assertFalse($manager->startGoogleAuth()['ok']);
                self::assertSame('', $settings->deviceCode());
            }
            foreach ([true, [], ' '] as $token) {
                $client = new \ShieldX\Maintenance\GoogleDriveClient($settings, static fn() => ['code' => 200, 'body' => wp_json_encode(['refresh_token' => $token])]);
                self::assertFalse($client->completeDeviceAuthorization('device')['ok']);
            }
        }

        public function testExchangedCodeIsTerminalAndStaleDisconnectPreservesDestination(): void
        {
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $settings = new GoogleDriveSettings(['status' => 'pending', 'device_code' => 'device', 'device_expires_at' => gmdate('c', time() + 600)]);
            $client = new \ShieldX\Maintenance\GoogleDriveClient($settings, static fn() => ['code' => 400, 'body' => '{"error_description":"Device code already exchanged"}']);
            $storage = \ShieldX\Storage\FileStorage::fromWordPress();
            $manager = new BackupStorageManager($storage, null, $settings, $client);
            self::assertSame('code_already_exchanged', $manager->completeGoogleAuth()['status']);
            self::assertSame('', $settings->deviceCode());

            update_option(GoogleDriveSettings::OPTION_NAME, ['status' => 'connected', 'refresh_token' => 'original']);
            \ShieldX\Core\RequestCache::forget(GoogleDriveSettings::class);
            $old = GoogleDriveSettings::fromWordPress();
            $destination = new \ShieldX\Maintenance\BackupStorageSettings(['mode' => 'google']);
            $manager = new BackupStorageManager($storage, $destination, $old, new \ShieldX\Maintenance\GoogleDriveClient($old, static fn() => ['code' => 200]));
            update_option(GoogleDriveSettings::OPTION_NAME, ['status' => 'connected', 'refresh_token' => 'replacement']);
            update_option($destination::OPTION_NAME, ['mode' => 'google']);
            self::assertFalse($manager->disconnectGoogle()['ok']);
            self::assertSame('google', get_option($destination::OPTION_NAME)['mode']);
            self::assertSame('replacement', get_option(GoogleDriveSettings::OPTION_NAME)['refresh_token']);
            \ShieldX\Core\RequestCache::forget(GoogleDriveSettings::class);
        }

        public function testDenialClearsTheChallenge(): void
        {
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $settings = new GoogleDriveSettings(['status' => 'pending', 'device_code' => 'test', 'device_expires_at' => gmdate('c', time() + 100)]);
            $drive = new \ShieldX\Maintenance\GoogleDriveClient($settings, static fn() => ['code' => 400, 'body' => '{"error":"access_denied"}']);
            $manager = new BackupStorageManager(\ShieldX\Storage\FileStorage::fromWordPress(), null, $settings, $drive);
            self::assertSame('access_denied', $manager->completeGoogleAuth()['status']);
            self::assertSame('', $settings->deviceCode());
            self::assertSame('disconnected', $settings->status());
        }

        public function testRestorePointsUploadAgainAfterTheDriveFolderWasRemoved(): void
        {
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $files = ['root-1' => ['SHIELD-X Backups', 'root', null]];
            $sessions = [];
            $trashed = [];
            $outage = null;
            $blocked = '';
            $GLOBALS['shieldx_drive_http'] = static function (string $method, string $url, array $args) use (&$files, &$sessions, &$trashed, &$outage, &$blocked): array {
                $reply = static function (int $code, array $body = [], array $headers = []): array {
                    return ['response' => ['code' => $code], 'body' => (string) json_encode($body), 'headers' => $headers];
                };
                parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
                $path = (string) parse_url($url, PHP_URL_PATH);
                $meta = static function (string $id) use (&$files, &$trashed): array {
                    $body = (string) $files[$id][2];
                    return ['id' => $id, 'name' => $files[$id][0], 'trashed' => isset($trashed[$id]), 'size' => (string) strlen($body),
                        'md5Checksum' => md5($body), 'sha256Checksum' => hash('sha256', $body)];
                };
                if (strpos($path, '/token') !== false) {
                    if ($blocked === 'revoked') {
                        return $reply(400, ['error' => 'invalid_grant']);
                    }
                    return $reply(200, ['access_token' => 'fixture']);
                }
                if ($outage !== null && $method === 'GET') {
                    return $reply($outage, ['error' => ['code' => $outage, 'errors' => [['reason' => 'rateLimitExceeded']]]]);
                }
                if ($method === 'GET' && substr($path, -6) === '/files') {
                    preg_match("/name = '([^']*)'.* and '([^']*)' in parents/", $query['q'], $match);
                    $found = [];
                    foreach ($files as $id => $file) {
                        if ($file[2] === null && !isset($trashed[$id]) && [$file[0], $file[1]] === [$match[1], $match[2]]) {
                            $found[] = ['id' => $id, 'name' => $file[0]];
                        }
                    }
                    return $reply(200, ['files' => $found]);
                }
                if ($method === 'PUT') {
                    $id = 'file-' . (count($files) + 1);
                    $files[$id] = [$sessions[basename($path)][0], $sessions[basename($path)][1], (string) $args['body']];
                    return $reply(200, $meta($id));
                }
                if ($method === 'POST') {
                    $body = json_decode($args['body'], true);
                    if (strpos($path, '/upload/') !== false) {
                        if ($blocked === 'quota') {
                            return $reply(403, ['error' => ['code' => 403, 'errors' => [['reason' => 'storageQuotaExceeded']]]]);
                        }
                        $sessions['s' . count($sessions)] = [$body['name'], $body['parents'][0]];
                        return $reply(200, [], ['Location' => 'https://www.googleapis.com/upload/drive/v3/s' . (count($sessions) - 1)]);
                    }
                    $id = 'folder-' . (count($files) + 1);
                    $files[$id] = [$body['name'], $body['parents'][0], null];
                    return $reply(200, ['id' => $id, 'name' => $body['name']]);
                }
                return $reply(200, $meta(basename($path)));
            };
            $root = sys_get_temp_dir() . '/shieldx-drive-site-' . bin2hex(random_bytes(6));
            mkdir($root . '/demo', 0777, true);
            // Other tests can run at the same time, so this one needs its own storage folder.
            $base = new \ReflectionProperty(\ShieldX\Storage\FileStorage::class, 'wordpressBaseDir');
            if (PHP_VERSION_ID < 80100) {
                $base->setAccessible(true);
            }
            $previous = $base->getValue();
            $base->setValue(null, $root . '-storage');
            $storage = \ShieldX\Storage\FileStorage::fromWordPress();
            $storage->ensure();
            $settings = GoogleDriveSettings::fromWordPress();
            self::assertTrue($settings->saveConnected('fixture', 'a@example.test', 'root-1'));
            \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
            $create = static function (string $reason = 'manual') use ($storage, $root): array {
                file_put_contents($root . '/demo/a.php', bin2hex(random_bytes(4)));
                $manager = new \ShieldX\Maintenance\RestorePointManager($storage, new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage), $root,
                    new \ShieldX\Maintenance\RestorePointSettings(['default_paths' => [$root . '/demo'], 'retention_count' => 20, 'include_database' => false]));
                $result = $manager->create($reason, [], 1, false);
                $manifest = json_decode((string) file_get_contents($storage->restoreManifest($result['path'])), true);
                self::waitForNextSecond();
                return [$manifest['snapshot_mode'], $result['remote_status'] ?? 'local'];
            };
            try {
                self::assertSame(['full', 'uploaded'], $create());
                self::assertSame(['incremental', 'uploaded'], $create());
                foreach (['manual', 'scheduled_restore_point'] as $reason) {
                    foreach (array_keys($files) as $id) {
                        $trashed[$id] = true;
                    }
                    self::assertSame(['full', 'uploaded'], $create($reason), $reason);
                    self::assertSame(['incremental', 'uploaded'], $create($reason), $reason);
                }
                // The browser creates a point in steps and uploads it in a separate request.
                $browser = static function () use ($storage, $root): array {
                    file_put_contents($root . '/demo/a.php', bin2hex(random_bytes(4)));
                    $manager = new \ShieldX\Maintenance\RestorePointManager($storage, new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage), $root,
                        new \ShieldX\Maintenance\RestorePointSettings(['default_paths' => [$root . '/demo'], 'retention_count' => 20, 'include_database' => false]));
                    $state = $manager->startProgressiveCreate('manual', [], 1, false);
                    while (($state['status'] ?? '') === 'running') {
                        $state = $manager->runProgressiveCreateBatch($state['restore_id'], 2500, 8);
                    }
                    $local = $manager->localRestorePointResult($state['restore_id']);
                    $sent = BackupStorageManager::fromWordPress()->deliverScheduled($state['restore_id'], $local, (string) $local['manual_drive_destination'], true);
                    $manifest = json_decode((string) file_get_contents($storage->restoreManifest($local['path'])), true);
                    self::waitForNextSecond();
                    return [$manifest['snapshot_mode'], $sent['remote_status'], $local['path']];
                };
                $blocked = 'quota';
                self::assertSame(['incremental', 'failed'], array_slice($browser(), 0, 2));
                self::assertSame(['incremental', 'paused'], array_slice($browser(), 0, 2));
                $blocked = '';
                self::assertSame(['incremental', 'uploaded'], array_slice($browser(), 0, 2));
                // A parent that can never be sent is replaced by one new full copy.
                foreach (['missing', 'damaged'] as $archive) {
                    $blocked = 'quota';
                    $path = $storage->restoreManifest($browser()[2]);
                    $databaseId = 'db-20260628-010203-' . md5($archive);
                    $manifest = json_decode((string) file_get_contents($path), true);
                    unset($manifest['manifest_hmac']);
                    $manifest['include_database'] = true;
                    $manifest['database_backup'] = ['ok' => true, 'backup_id' => $databaseId, 'path' => ''];
                    $signer = new \ShieldX\Maintenance\RestorePointManager($storage, new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage), $root);
                    $write = new \ReflectionMethod($signer, 'writeManifest');
                    if (PHP_VERSION_ID < 80100) {
                        $write->setAccessible(true);
                    }
                    self::assertNotFalse($write->invoke($signer, $manifest['restore_id'], $manifest));
                    if ($archive === 'damaged') {
                        if (!is_dir($storage->baseDir() . '/db-backups')) {
                            mkdir($storage->baseDir() . '/db-backups', 0700, true);
                        }
                        file_put_contents($storage->baseDir() . '/db-backups/' . $databaseId . '.zip', 'damaged');
                    }
                    $blocked = '';
                    if ($archive === 'damaged') {
                        // Only the attempted upload can tell that this archive is damaged.
                        self::assertSame(['incremental', 'paused'], array_slice($browser(), 0, 2));
                    }
                    self::assertSame(['full', 'uploaded'], array_slice($browser(), 0, 2), $archive);
                    self::assertSame(['incremental', 'uploaded'], array_slice($browser(), 0, 2), $archive);
                }
                // The newest baseline changed on Drive. The quick check only sees that its file still exists.
                $changed = array_keys(array_filter($files, static function (array $file): bool {
                    return $file[2] !== null;
                }));
                $files[end($changed)][2] .= 'changed';
                self::assertSame(['incremental', 'paused'], array_slice($browser(), 0, 2));
                self::assertSame(['full', 'uploaded'], array_slice($browser(), 0, 2));
                self::assertSame(['incremental', 'uploaded'], array_slice($browser(), 0, 2));
                // A parent in the scheduled queue is sent at once, although its next retry is hours away.
                $hook = \ShieldX\Maintenance\ScheduledRestorePointRunner::HOOK;
                $blocked = 'quota';
                $queued = basename($browser()[2]);
                update_option($hook . '_transfers', ['pending' => [$queued => ['database_backup_id' => '', 'archive_sha256' => '', 'attempts' => 5,
                    'destination' => \ShieldX\Maintenance\ScheduledTransferQueue::destination(), 'due' => time() + 21000]]], false);
                self::assertSame(['incremental', 'paused'], array_slice($browser(), 0, 2));
                $blocked = '';
                self::assertSame(['incremental', 'uploaded'], array_slice($browser(), 0, 2));
                self::assertTrue(BackupStorageManager::fromWordPress()->restorePointStorageState($queued)['google_cataloged']);
                delete_option($hook . '_transfers');
                // A full Drive or a revoked sign-in must not turn every new point into a full copy.
                foreach (['quota', 'revoked'] as $blocked) {
                    if ($blocked === 'revoked') {
                        // The baseline itself also never reaches Drive in this round.
                        foreach (array_keys($files) as $id) {
                            $trashed[$id] = true;
                        }
                        $blocked = 'quota';
                        self::assertSame('full', $create()[0]);
                        $blocked = 'revoked';
                        GoogleDriveSettings::fromWordPress()->clearAccessTokenCache();
                    }
                    for ($i = 0; $i < 3; $i++) {
                        $point = $create();
                        self::assertSame('incremental', $point[0], $blocked . ' ' . $i);
                        self::assertNotSame('uploaded', $point[1]);
                    }
                    $case = $blocked;
                    $blocked = '';
                    self::assertSame(['incremental', 'uploaded'], $create(), $case . ' ended');
                    self::assertSame(['incremental', 'uploaded'], $create('scheduled_restore_point'), $case . ' ended');
                }
                // An answer that does not confirm a deletion keeps the chain, for example during a rate limit.
                foreach (array_keys($files) as $id) {
                    $trashed[$id] = true;
                }
                $outage = 429;
                self::assertSame('incremental', $create()[0]);
                // Without Drive, no request is sent and the chain stays as it is.
                $outage = null;
                \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'local']);
                $GLOBALS['shieldx_drive_requests'] = [];
                self::assertSame(['incremental', 'local'], $create());
                self::assertSame([], $GLOBALS['shieldx_drive_requests']);
            } finally {
                unset($GLOBALS['shieldx_drive_http']);
                delete_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME);
                delete_option(GoogleDriveSettings::OPTION_NAME);
                \ShieldX\Core\RequestCache::clear();
                $storage->remove();
                $base->setValue(null, $previous);
                unlink($root . '/demo/a.php');
                rmdir($root . '/demo');
                rmdir($root);
            }
        }

        /** Issue 1391: Drive copies stay until the owner deletes one or turns the limit on for Drive. */
        public function testDriveCopiesAreDeletedOnlyByTheOwnerOrTheOptionalLimit(): void
        {
            require_once dirname(__DIR__) . '/fixtures/FakeDrive.php';
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $drive = new FakeDrive();
            $GLOBALS['shieldx_drive_http'] = $drive;
            $root = sys_get_temp_dir() . '/shieldx-drive-limit-' . bin2hex(random_bytes(6));
            mkdir($root . '/demo', 0777, true);
            $base = new \ReflectionProperty(\ShieldX\Storage\FileStorage::class, 'wordpressBaseDir');
            if (PHP_VERSION_ID < 80100) {
                $base->setAccessible(true);
            }
            $previous = $base->getValue();
            $base->setValue(null, $root . '-storage');
            $storage = \ShieldX\Storage\FileStorage::fromWordPress();
            $storage->ensure();
            update_option('shieldx_drive_cleanup_pending', []);
            $this->identify();
            self::assertTrue(GoogleDriveSettings::fromWordPress()->saveConnected('fixture', 'a@example.test', 'root-folder'));
            \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
            $manager = static function (array $policy = []) use ($storage, $root): \ShieldX\Maintenance\RestorePointManager {
                $settings = $policy + ['default_paths' => [$root . '/demo'], 'retention_mode' => 'unlimited', 'include_database' => false];
                update_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME, $settings);
                \ShieldX\Core\RequestCache::forget(\ShieldX\Maintenance\RestorePointSettings::class);
                return new \ShieldX\Maintenance\RestorePointManager($storage, new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage), $root,
                    new \ShieldX\Maintenance\RestorePointSettings($settings));
            };
            $catalog = static function (): array {
                return array_keys((array) BackupStorageManager::fromWordPress()->driveSiteBackups());
            };
            $previousSettings = get_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME);
            try {
                $ids = [];
                // A change of the folder list starts a new full copy, so the second point is the only incremental one.
                foreach (['demo', 'demo', 'demo/2', 'demo/3', 'demo/4'] as $folder) {
                    is_dir($root . '/' . $folder) || mkdir($root . '/' . $folder);
                    file_put_contents($root . '/' . $folder . '/a.php', bin2hex(random_bytes(4)));
                    $made = $manager(['default_paths' => [$root . '/' . $folder]])->create('manual', [], 1, false);
                    self::assertSame('uploaded', $made['remote_status']);
                    $manifest = json_decode((string) file_get_contents($storage->restoreManifest($made['path'])), true);
                    self::assertSame(count($ids) === 1 ? $ids[0] : '', $manifest['base_restore_id'], $folder);
                    $ids[] = $made['restore_id'];
                    self::waitForNextSecond();
                }
                // The second point needs the first one. A local copy blocks the deletion of its Drive copy.
                $local = $manager()->deleteDriveCopy($ids[4]);
                self::assertFalse($local['ok']);
                self::assertStringContainsString('Delete the local copy first', $local['message']);
                $ownDriveFile = $drive->put('photo.jpg', 'root-folder', 'mine');
                foreach ([1, 0, 2, 3, 4] as $index) {
                    self::assertTrue($manager()->deleteById($ids[$index])['ok']);
                }
                self::assertCount(5, $catalog());

                // Without the new option, no limit deletes a Drive copy.
                foreach ([['retention_mode' => 'count', 'retention_count' => 1], ['retention_mode' => 'days', 'retention_days' => 1]] as $policy) {
                    $manager($policy)->enforceDriveRetention();
                }
                self::assertCount(5, $catalog());
                self::assertSame([], $drive->deleted);

                $needed = $manager()->deleteDriveCopy($ids[0]);
                self::assertFalse($needed['ok']);
                self::assertStringContainsString('newer restore point', $needed['message']);
                $deleted = $manager()->deleteDriveCopy($ids[3]);
                self::assertTrue($deleted['ok'], (string) ($deleted['message'] ?? ''));
                self::assertCount(4, $catalog());

                // Keep the newest point that can recover the complete site, and the point that it needs.
                $update = new \ReflectionMethod(BackupStorageManager::class, 'updateCatalogLocked');
                if (PHP_VERSION_ID < 80100) {
                    $update->setAccessible(true);
                }
                self::assertTrue($update->invoke(BackupStorageManager::fromWordPress(), static function (array &$catalog) use ($ids): bool {
                    $catalog['restore_points'][$ids[1]]['recovery_ready'] = true;
                    $catalog['restore_points'][$ids[1]] = ['snapshot_scope' => 'full_site', 'whole_folder' => true] + $catalog['restore_points'][$ids[1]];
                    return true;
                }));
                $limit = ['retention_mode' => 'count', 'retention_count' => 1, 'retention_drive' => true];
                $drive->fail = static function (string $method, string $path) {
                    return strpos($path, '/drive/v3/files/') === 0 ? FakeDrive::outage() : null;
                };
                $manager($limit)->enforceDriveRetention();
                self::assertCount(4, $catalog(), 'A Drive outage must not expire a backup.');
                $drive->fail = null;
                $manager($limit)->enforceDriveRetention();
                $left = $catalog();
                sort($left);
                self::assertSame([$ids[0], $ids[1], $ids[4]], $left);
                BackupStorageManager::fromWordPress()->cleanDrive();
                self::assertCount(2, $drive->deleted);
                self::assertCount(4, $drive->names());
                self::assertArrayHasKey($ownDriveFile, $drive->files);
            } finally {
                update_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME, $previousSettings === false ? [] : $previousSettings);
                \ShieldX\Core\RequestCache::forget(\ShieldX\Maintenance\RestorePointSettings::class);
                unset($GLOBALS['shieldx_drive_http']);
                $storage->remove();
                $base->setValue(null, $previous);
                GoogleDriveSettings::fromWordPress()->disconnect('');
                foreach (['/demo/2', '/demo/3', '/demo/4', '/demo'] as $folder) {
                    @unlink($root . $folder . '/a.php');
                    @rmdir($root . $folder);
                }
                rmdir($root);
            }
        }

        /** The address and the database of the test site. */
        private function identify(): void
        {
            defined('DB_HOST') || define('DB_HOST', 'localhost');
            defined('DB_NAME') || define('DB_NAME', 'shop');
            update_option('siteurl', 'https://shop.example.test');
        }

        /** @return array<string,mixed> What a new catalog entry says about the site that made it. */
        private static function own(): array
        {
            return ['scope_checked' => true, 'site_folder' => BackupStorageManager::fromWordPress()->setupUploadSiteFolderName(),
                'site_proof' => BackupStorageManager::siteProof(\ShieldX\Storage\FileStorage::fromWordPress())];
        }

        /** Restore points have their time in whole seconds. The next one needs a later second. */
        private static function waitForNextSecond(): void
        {
            $second = time();
            while (time() <= $second) {
                usleep(10000);
            }
            // The time of a file can be a few milliseconds behind the clock.
            usleep(20000);
        }

        /**
         * A site in Drive mode with its own storage folder and a small Drive in memory.
         *
         * @param callable(FakeDrive,\ShieldX\Storage\FileStorage,string,callable):void $test
         */
        private function withDriveSite(string $mode, callable $test): void
        {
            require_once dirname(__DIR__) . '/fixtures/FakeDrive.php';
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $drive = $GLOBALS['shieldx_drive_http'] = new FakeDrive();
            $root = sys_get_temp_dir() . '/shieldx-drive-only-' . bin2hex(random_bytes(6));
            mkdir($root . '/demo', 0777, true);
            $base = new \ReflectionProperty(\ShieldX\Storage\FileStorage::class, 'wordpressBaseDir');
            if (PHP_VERSION_ID < 80100) {
                $base->setAccessible(true);
            }
            $previous = $base->getValue();
            $base->setValue(null, $root . '-storage');
            $storage = \ShieldX\Storage\FileStorage::fromWordPress();
            $storage->ensure();
            update_option('shieldx_drive_cleanup_pending', []);
            $this->identify();
            self::assertTrue(GoogleDriveSettings::fromWordPress()->saveConnected('fixture', 'a@example.test', 'root-folder'));
            \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => $mode]);
            $manager = static function (array $policy = []) use ($storage, $root): \ShieldX\Maintenance\RestorePointManager {
                $settings = $policy + ['default_paths' => [$root . '/demo'], 'retention_mode' => 'unlimited', 'include_database' => false];
                update_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME, $settings);
                \ShieldX\Core\RequestCache::forget(\ShieldX\Maintenance\RestorePointSettings::class);
                return new \ShieldX\Maintenance\RestorePointManager($storage, new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage), $root,
                    new \ShieldX\Maintenance\RestorePointSettings($settings));
            };
            // The storage mode is read from the database again before a local copy is deleted.
            require_once __DIR__ . '/support/ReputationFeedDatabase.php';
            $GLOBALS['wpdb'] = new ReputationFeedDatabase();
            try {
                $test($drive, $storage, $root, $manager);
            } finally {
                unset($GLOBALS['shieldx_drive_http'], $GLOBALS['wpdb']);
                delete_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME);
                delete_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME);
                delete_option(GoogleDriveSettings::OPTION_NAME);
                \ShieldX\Core\RequestCache::clear();
                $storage->remove();
                $base->setValue(null, $previous);
                array_map('unlink', (array) glob($root . '/demo/*'));
                rmdir($root . '/demo');
                rmdir($root);
            }
        }

        /** @return array<string,mixed>|bool The catalog, or the answer after a change. */
        private function driveCatalog(?callable $change = null)
        {
            $method = new \ReflectionMethod(BackupStorageManager::class, $change === null ? 'readCatalog' : 'updateCatalogLocked');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            return $method->invoke(BackupStorageManager::fromWordPress(), ...($change === null ? [] : [$change]));
        }

        public static function driveLimitCases(): array
        {
            // Name => age in days, files in the index, base, changes of the entry. Old entries are written as 2.7.16 wrote them.
            $new = ['whole_folder' => true, 'own' => true];
            $small = ['snapshot_scope' => 'important_files', 'own' => true];
            $folder = ['whole_folder' => true] + $small;
            $selected = ['snapshot_scope' => 'selected_paths'] + $small;
            $count = ['retention_mode' => 'count', 'retention_count' => 1];
            return [
                'small old points do not use up the number' => [$count, ['full' => [9, 3000, '', $new], 's3' => [3, 5, '', $small], 's2' => [2, 5, '', $small], 's1' => [1, 5, '', $small]],
                    ['full', 's1']],
                'points of 2.7.16 always stay, and they are not counted' => [$count, ['old2' => [9, 3000, 'old1', []], 'old1' => [10, 3000, '', []], 'two' => [3, 3000, '', $new], 'one' => [2, 3000, '', $new],
                    'small2' => [8, 5, '', []], 'small1' => [1, 5, '', []]], ['old1', 'old2', 'small1', 'small2', 'one']],
                'a point of 2.7.16 that was uploaded later also stays' => [$count, ['old' => [9, 3000, '', ['site_proof' => ''] + $new], 'two' => [3, 3000, '', $new], 'one' => [2, 3000, '', $new]], ['old', 'one']],
                'no small point replaces a copy of the whole site folder' => [$count, ['folder2' => [9, 3000, '', $folder], 'folder' => [8, 3000, '', $folder], 's3' => [3, 5, '', $small], 'sel' => [2, 5, '', $selected],
                    's1' => [1, 5, '', ['space_limited' => true] + $small]], ['folder', 's1']],
                'days, and no small point replaces a copy of the whole site folder' => [['retention_mode' => 'days', 'retention_days' => 5], ['folder2' => [50, 3000, '', $folder], 'folder' => [40, 3000, '', $folder],
                    's3' => [30, 5, '', $small], 'sel' => [20, 5, '', $selected], 's1' => [1, 5, '', $small]], ['folder', 's1']],
                'a copy of the site folder does not replace a complete one' => [$count, ['full' => [9, 3000, '', $new], 'folder2' => [2, 3000, '', $folder], 'folder' => [1, 3000, '', $folder]], ['full', 'folder']],
                'a point newer than the last new one stays' => [$count, ['old' => [3, 3000, '', $new], 'full' => [2, 3000, '', $new], 'new' => [1, 3000, '', []]], ['full', 'new']],
                'without a proven complete point every site point stays' => [$count, ['a' => [9, 3000, '', []], 'b' => [8, 3000, '', []], 's2' => [2, 5, '', $small], 's1' => [1, 5, '', $small]],
                    ['a', 'b', 's1']],
                'the parents of a kept point stay' => [$count, ['full' => [9, 3000, '', $new], 'step' => [8, 3000, 'full', $new], 'top' => [7, 3000, 'step', $new], 's2' => [2, 5, '', $small], 's1' => [1, 5, 's2', $small]],
                    ['full', 'step', 'top', 's1', 's2']],
                'a newer full point without a database does not replace the complete one' => [$count, ['ready' => [9, 3000, '', $new], 'old' => [8, 3000, '', ['recovery_ready' => false] + $new], 'new' => [1, 3000, '', ['recovery_ready' => false] + $new]],
                    ['ready', 'new']],
                'truncated, empty and unknown entries' => [$count, ['full' => [9, 3000, '', $new], 'cut2' => [8, 3000, '', ['truncated' => true] + $new], 'cut' => [7, 3000, '', ['truncated' => true] + $new],
                    'cut-old' => [6, 3000, '', ['truncated' => true]], 'none' => [6, 0, '', []], 'no-scope' => [5, 5, '', ['snapshot_scope' => '']],
                    'orphan' => [4, 3000, 'gone', $new], 'loop' => [3, 3000, 'loop', $new], 'other-id' => [2, 3000, '', ['restore_id' => 'x'] + $new], 'elsewhere' => [2, 3000, '', ['destination' => 'x'] + $new]],
                    ['full', 'cut', 'cut-old', 'none', 'no-scope', 'orphan', 'loop', 'other-id', 'elsewhere']],
                'days' => [['retention_mode' => 'days', 'retention_days' => 5], ['full' => [9, 3000, '', $new], 'old' => [10, 3000, '', []], 's8' => [8, 5, '', $small], 's1' => [1, 5, '', $small], 'none' => [20, 0, '', []]],
                    ['full', 'old', 's1', 'none']],
                'days, and only small old points' => [['retention_mode' => 'days', 'retention_days' => 30], ['s40' => [40, 5, '', $small], 's35' => [35, 5, '', $small]], ['s35']],
                'days, and points of 2.7.16' => [['retention_mode' => 'days', 'retention_days' => 5], ['full' => [50, 3000, '', $new], 'new' => [40, 3000, '', []], 'old' => [60, 3000, '', []]],
                    ['full', 'new', 'old']],
                'days, and nothing in Drive can be confirmed' => [['retention_mode' => 'days', 'retention_days' => 5], ['s40' => [40, 5, '', $small], 's35' => [35, 5, '', $small]], ['s40', 's35'], 's35'],
                'the newest complete point is gone from Drive' => [$count, ['full' => [9, 3000, '', $new], 's2' => [2, 5, '', $small], 's1' => [1, 5, '', $small]], ['full', 's1', 's2'], 'full'],
                'its base is gone from Drive' => [$count, ['full' => [9, 3000, '', $new], 'top' => [8, 3000, 'full', $new], 's2' => [2, 5, '', $small], 's1' => [1, 5, '', $small]], ['full', 'top', 's1', 's2'], 'full'],
            ];
        }

        /**
         * Issue 1391: the limit in Drive counts full site points and small points separately, also for entries of 2.7.16.
         *
         * @dataProvider driveLimitCases
         */
        public function testDriveLimitUsesWhatEachPointReallyCovers(array $policy, array $entries, array $left, string $lost = ''): void
        {
            $this->withDriveSite('both', function (FakeDrive $drive, $storage, string $root, callable $manager) use ($policy, $entries, $left, $lost): void {
                $ids = [];
                foreach ($entries as $name => $entry) {
                    $ids[$name] = 'restore-' . gmdate('Ymd-His', time() - $entry[0] * 86400) . '-' . md5((string) $name);
                }
                $ids['gone'] = 'restore-20200101-000000-' . md5('gone');
                self::assertTrue($this->driveCatalog(static function (array &$catalog) use ($entries, $ids, $drive, $lost): bool {
                    foreach ($entries as $name => [$age, $indexed, $base, $changes]) {
                        $file = $drive->put($name . '.zip', 'root-folder', $name);
                        if ($name === $lost) {
                            unset($drive->files[$file]);
                        }
                        $catalog['restore_points'][$ids[$name]] = $changes + (empty($changes['own']) ? [] : self::own()) + ['restore_id' => $ids[$name], 'destination' => \ShieldX\Maintenance\ScheduledTransferQueue::destination(),
                            'recovery_ready' => true, 'created_at' => gmdate('c', time() - $age * 86400), 'created_us' => '', 'reason' => 'manual', 'files_count' => min($indexed, 9),
                            'hashes_count' => min($indexed, 9), 'indexed_files_count' => $indexed, 'snapshot_scope' => 'full_site', 'snapshot_mode' => $base === '' ? 'full' : 'incremental',
                            'base_restore_id' => $base === '' ? '' : $ids[$base], 'database_backup_id' => 'db-' . $name, 'archive_google_file_id' => $file];
                    }
                    return true;
                }));
                $kept = function () use ($ids): array {
                    $names = array_keys(array_intersect($ids, array_keys($this->driveCatalog()['restore_points'])));
                    sort($names);
                    return $names;
                };
                $path = (string) (glob($storage->baseDir() . '/*/*catalog*.json') ?: glob($storage->baseDir() . '/*catalog*.json'))[0];
                $catalog = (string) file_get_contents($path);
                // A damaged catalog proves nothing.
                file_put_contents($path, str_replace('snapshot_scope', 'snapshot_scopf', $catalog));
                $manager(['retention_drive' => true] + $policy)->enforceDriveRetention();
                file_put_contents($path, $catalog);
                self::assertCount(count($entries), $kept());

                $manager($policy)->enforceDriveRetention();
                self::assertCount(count($entries), $kept(), 'The limit is off for Drive.');
                $manager(['retention_drive' => true] + $policy)->enforceDriveRetention();
                sort($left);
                self::assertSame($left, $kept());
            });
        }

        /** Issue 1391: whatever the limit is, Drive keeps the newest usable copy of everything and the copies that it needs. */
        public function testDriveLimitAlwaysLeavesTheNewestUsableCopies(): void
        {
            require_once dirname(__DIR__) . '/fixtures/retention-inventories.php';
            $this->withDriveSite('both', function (FakeDrive $drive, $storage, string $root, callable $manager): void {
                foreach (shieldx_test_retention_inventories(['site', 'folder', 'small', 'space', 'selected', 'old', 'database', 'other'], ['cut'], 300, ['old', 'other']) as $name => [$policy, $points, $left]) {
                    $ids = $entries = [];
                    foreach ($points as $key => [$age]) {
                        $ids[$key] = 'restore-' . gmdate('Ymd-His', time() - (int) ($age * 86400)) . '-' . md5($key);
                    }
                    foreach ($points as $key => [$age, $kind, $database, $base, $state]) {
                        $indexed = in_array($kind, ['site', 'folder', 'other'], true) ? 3000 : 5;
                        $entries[$ids[$key]] = ($kind === 'other' ? ['site_proof' => str_repeat('a', 64) . '-1'] : []) + ($kind === 'old' ? [] : self::own()) + [
                            'whole_folder' => $indexed === 3000, 'space_limited' => $kind === 'space','restore_id' => $ids[$key],
                            'destination' => \ShieldX\Maintenance\ScheduledTransferQueue::destination(), 'recovery_ready' => $database && in_array($kind, ['site', 'old'], true),
                            'created_us' => '', 'hashes_count' => $kind === 'database' ? 0 : $indexed, 'indexed_files_count' => $indexed,
                            'snapshot_scope' => in_array($kind, ['site', 'old', 'other'], true) ? 'full_site' : ($kind === 'selected' ? 'selected_paths' : 'important_files'), 'truncated' => $state === 'cut',
                            'snapshot_mode' => $base === '' ? 'full' : 'incremental', 'base_restore_id' => $base === '' ? '' : $ids[$base],
                            'database_backup_id' => $database ? 'db-' . $key : '', 'database_google_file_id' => $database ? $drive->put($key . '-db.zip', 'root-folder', $key) : '',
                            'archive_google_file_id' => $drive->put($key . '.zip', 'root-folder', $key)];
                    }
                    self::assertTrue($this->driveCatalog(static function (array &$catalog) use ($entries): bool {
                        $catalog['restore_points'] = $entries;
                        return true;
                    }));
                    $manager(['retention_drive' => true] + $policy)->enforceDriveRetention();
                    $kept = array_keys(array_intersect($ids, array_keys($this->driveCatalog()['restore_points'])));
                    sort($kept);
                    self::assertSame([], array_diff(shieldx_test_retention_best($points, ['old', 'other']), $kept), 'The best copy is gone. ' . $name . ' ' . json_encode([$policy, $points]));
                    self::assertSame($left, $kept, $name . ' ' . json_encode([$policy, $points]));
                }
            });
        }

        public static function copiedSites(): array
        {
            // The address, the table prefix and the private folder of the copy.
            return ['another address on another server' => ['https://staging.example.test', 'wp_', true], 'another address, same folder' => ['https://staging.example.test', 'wp_', false],
                'another database before the address is changed' => ['https://shop.example.test', 'stage_', true], 'same address and database name on another server' => ['https://shop.example.test', 'wp_', true],
                'the site was renamed' => ['https://new.example.test', 'wp_', false]];
        }

        /**
         * Issue 1391: a copy of the site has the same catalog and keys. Its limit never deletes the backups of the original, also when
         * several sites use one Drive account.
         *
         * @dataProvider copiedSites
         */
        public function testLimitOfACopiedSiteNeverDeletesBackupsOfTheOriginal(string $address, string $prefix, bool $otherFolder): void
        {
            $this->withDriveSite('google', function (FakeDrive $drive, \ShieldX\Storage\FileStorage $storage, string $root, callable $manager) use ($address, $prefix, $otherFolder): void {
                $GLOBALS['wpdb']->base_prefix = 'wp_';
                $limit = ['retention_mode' => 'count', 'retention_count' => 1, 'retention_drive' => true];
                $make = function (bool $new = true) use ($root, $manager): array {
                    file_put_contents($root . '/demo/a.php', bin2hex(random_bytes(4)));
                    // A point with chosen paths is always a full copy, so the limit can delete it alone.
                    $made = $manager()->create('manual', $new ? [$root . '/demo'] : [], 1, false);
                    self::assertSame('uploaded', $made['remote_status'] ?? '', (string) $made['message']);
                    self::waitForNextSecond();
                    return $this->driveCatalog()['restore_points'][$made['restore_id']];
                };
                $ids = function (): array {
                    return array_keys($this->driveCatalog()['restore_points']);
                };
                $base = $make(false)['restore_id'];
                $original = [$base, $make()['restore_id'], $make()['restore_id']];
                $files = $drive->names();
                $listed = static function () use ($manager): array {
                    return array_column($manager()->recent(20), 'made_here', 'restore_id');
                };
                self::assertSame(array_fill_keys(array_reverse($original), true), $listed());

                // Now this is the copy.
                update_option('siteurl', $address);
                $GLOBALS['wpdb']->base_prefix = $prefix;
                $folder = $storage->baseDir() . '/remote-storage';
                if ($otherFolder) {
                    rename($folder, $folder . '-original');
                    exec('cp -R ' . escapeshellarg($folder . '-original') . ' ' . escapeshellarg($folder), $output, $code);
                    self::assertSame(0, $code);
                }
                self::assertSame(array_fill_keys(array_reverse($original), false), $listed(), 'The dialog must warn.');
                $own = [$make()['restore_id'], $make()['restore_id']];
                $manager($limit)->enforceDriveRetention();
                BackupStorageManager::fromWordPress()->cleanDrive();
                self::assertSame(array_merge($original, [$own[1]]), $ids(), 'Only the older point of the copy can expire.');
                self::assertSame([], array_diff($files, $drive->names()));
                // The original can delete its points at any time, so the copy must not build on them.
                self::assertSame('', $make(false)['base_restore_id']);

                // The owner can still delete one by hand.
                $deleted = $manager()->deleteDriveCopy($original[1]);
                self::assertTrue($deleted['ok'], (string) ($deleted['message'] ?? ''));

                // For the original itself the limit works.
                update_option('siteurl', 'https://shop.example.test');
                $GLOBALS['wpdb']->base_prefix = 'wp_';
                if ($otherFolder) {
                    exec('rm -r ' . escapeshellarg($folder), $output, $code);
                    rename($folder . '-original', $folder);
                    $manager($limit)->enforceDriveRetention();
                    self::assertSame([$original[2]], $ids());
                }
            });
        }

        /** @return array<string,array<int,string>> */
        public static function storageAfterLocalOnly(): array
        {
            return ['local and Drive' => ['both'], 'Drive only' => ['google']];
        }

        /**
         * Issue 1391: after a move, a point made while Drive was off can build on a point of the old server. The next point in Drive
         * must not need that old one, because the old server can still delete it.
         *
         * @dataProvider storageAfterLocalOnly
         */
        public function testPointAfterAMoveDoesNotNeedTheOldServerThroughALocalPoint(string $mode): void
        {
            $this->withDriveSite('both', function (FakeDrive $drive, \ShieldX\Storage\FileStorage $storage, string $root, callable $manager) use ($mode): void {
                $GLOBALS['wpdb']->base_prefix = 'wp_';
                $make = static function (string $file) use ($root, $manager): array {
                    file_put_contents($root . '/demo/' . $file . '.php', $file);
                    $made = $manager()->create('manual', [], 1, false);
                    self::assertTrue($made['ok'], (string) $made['message']);
                    self::waitForNextSecond();
                    return $made + ['base_restore_id' => array_column($manager()->recent(20), 'base_restore_id', 'restore_id')[$made['restore_id']]];
                };
                $use = static function (string $mode): void {
                    \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => $mode]);
                    \ShieldX\Core\RequestCache::clear();
                };
                $old = $make('old');
                // The same site on another server: its folder has another number.
                $folder = $storage->baseDir() . '/remote-storage';
                rename($folder, $folder . '-old');
                exec('cp -R ' . escapeshellarg($folder . '-old') . ' ' . escapeshellarg($folder), $output, $code);
                self::assertSame(0, $code);
                clearstatcache();
                $use('local');
                self::assertSame($old['restore_id'], $make('local')['base_restore_id']);
                $use($mode);
                $new = $make('new');
                self::assertSame(['', 'uploaded'], [$new['base_restore_id'], $new['remote_status'] ?? '']);
                self::assertSame($new['restore_id'], $make('next')['base_restore_id'], 'Later points are incremental again.');
            });
        }

        /** Issue 1415: the scheduled upload works in short steps, survives a stopped worker, and does not hold back new backups for good. */
        public function testScheduledUploadContinuesInStepsAndAfterAStoppedWorker(): void
        {
            $this->withDriveSite('both', function (FakeDrive $drive, $storage, string $root, callable $manager): void {
                for ($i = 0; $i < 8; ++$i) {
                    file_put_contents($root . '/demo/f' . $i . '.php', 'file ' . $i);
                }
                $runner = \ShieldX\Maintenance\ScheduledRestorePointRunner::class;
                $args = [$runner::PROGRESS_CONTINUATION_ARG];
                $lock = 'shieldx_scheduled_restore_point_lock';
                $options = [$runner::PROGRESS_OPTION, $runner::HOOK . '_transfers', $lock];
                $clear = static function () use ($options, $runner, $args): void {
                    array_map('delete_option', $options);
                    wp_clear_scheduled_hook($runner::HOOK, $args);
                };
                $clear();
                $run = static function (bool $continuation, float $seconds = 0.000001) use ($manager, $runner): array {
                    return (new $runner($manager(), new \ShieldX\Maintenance\ScheduledRestorePointSettings(['enabled' => true, 'include_database' => false]), null, 8, $seconds))
                        ->run(!$continuation, $continuation);
                };
                try {
                    self::assertSame('running', $run(false)['status']);
                    // A large backup is sent file by file. Its record does the same for this small one.
                    file_put_contents($storage->baseDir() . '/restore-points/' . get_option($runner::PROGRESS_OPTION)['restore_id'] . '/remote-upload.json', '{}');
                    $steps = 0;
                    do {
                        // WordPress removes the event before it runs.
                        wp_clear_scheduled_hook($runner::HOOK, $args);
                        $sent = count($drive->uploaded);
                        $result = $run(true);
                        if ($steps === 1) {
                            // The server stops the worker in the next step: the lease stays, and so does the planned event.
                            wp_clear_scheduled_hook($runner::HOOK, $args);
                            $lease = [];
                            $drive->fail = static function (string $method, string $path) use ($lock, &$lease, $runner, $args) {
                                if (strpos($path, '/upload/') === 0 && $lease === []) {
                                    $lease = ['lease' => get_option($lock), 'event' => wp_next_scheduled($runner::HOOK, $args), 'locked' => $runner::isLocked()];
                                }
                                return null;
                            };
                            $run(true);
                            $drive->fail = null;
                            self::assertTrue($lease['locked']);
                            self::assertNotFalse($lease['event'], 'The next step is planned before the upload starts.');
                            update_option($lock, $lease['lease']);
                            self::assertFalse($runner::isLocked(), 'The worker is gone, so nothing runs.');
                        }
                        if ($result['status'] === 'running') {
                            self::assertSame('scheduled_restore_point_continuing', $result['reason']);
                            self::assertLessThanOrEqual(2, count($drive->uploaded) - $sent - ($steps === 1 ? 1 : 0));
                            self::assertNotFalse(wp_next_scheduled($runner::HOOK, $args));
                        }
                    } while ($result['status'] === 'running' && ++$steps < 40);
                    self::assertSame('completed', $result['status'], $result['error']);
                    self::assertGreaterThan(4, $steps);
                    self::assertSame(array_values(array_unique($drive->uploaded)), $drive->uploaded, 'No file is sent twice.');
                    self::assertFalse(wp_next_scheduled($runner::HOOK, $args));
                    self::assertFalse(get_option($lock));

                    // A retry of a finished upload checks every copy in Drive. Short steps must reach the end of that check too.
                    $local = $manager()->localRestorePointResult($result['restore_id']);
                    $sent = count($drive->uploaded);
                    $checks = 0;
                    do {
                        $check = BackupStorageManager::fromWordPress()->limitStep(0.000001)
                            ->deliverScheduled($result['restore_id'], $local, \ShieldX\Maintenance\ScheduledTransferQueue::destination());
                    } while (!empty($check['upload_continues']) && ++$checks < 40);
                    self::assertSame('uploaded', $check['remote_status'], (string) ($check['storage_message'] ?? ''));
                    self::assertGreaterThan(1, $checks);
                    self::assertCount($sent, $drive->uploaded);
                    self::waitForNextSecond();

                    // A server that always stops the worker before one file is finished.
                    file_put_contents($root . '/demo/f1.php', 'new');
                    self::assertSame('running', $run(false)['status']);
                    $id = get_option($runner::PROGRESS_OPTION)['restore_id'];
                    // What five killed workers leave: the count, and no newly finished file.
                    $state = ['upload_tries' => 5, 'upload_mark' => BackupStorageManager::fromWordPress()->uploadMark($id)] + get_option($runner::PROGRESS_OPTION);
                    self::assertTrue($manager()->saveScheduledCheckpoint($state));
                    update_option($runner::PROGRESS_OPTION, $state);
                    $sent = count($drive->uploaded);
                    $given = $run(true);
                    self::assertSame('paused', $given['status']);
                    self::assertStringContainsString('stopped the Google Drive upload several times', $given['error']);
                    self::assertCount($sent, $drive->uploaded);
                    self::assertSame([$id], array_keys(\ShieldX\Maintenance\ScheduledTransferQueue::pending($runner::HOOK)));
                    self::assertSame([], $manager()->scheduledCheckpoint(), 'The next backup can start.');
                } finally {
                    $drive->fail = null;
                    $clear();
                }
            });
        }

        /** Issue 1391: a copied site also has the record of an unfinished upload. Its files belong to the original. */
        public function testCopiedSiteKeepsTheDriveFilesOfAnUnfinishedUpload(): void
        {
            foreach (['https://staging.example.test' => 0, 'https://shop.example.test' => 1] as $address => $deleted) {
                $this->withDriveSite('both', function (FakeDrive $drive, $storage, string $root, callable $manager) use ($address, $deleted): void {
                    file_put_contents($root . '/demo/a.php', 'a');
                    $drive->fail = static function (string $method, string $path) {
                        return strpos($path, '/upload/') === 0 ? FakeDrive::outage() : null;
                    };
                    $made = $manager()->create('manual', [], 1, false);
                    self::assertNotSame('uploaded', $made['remote_status']);
                    $drive->fail = null;
                    $record = new \ReflectionMethod(BackupStorageManager::class, 'recordArchive');
                    if (PHP_VERSION_ID < 80100) {
                        $record->setAccessible(true);
                    }
                    $record->invoke(BackupStorageManager::fromWordPress(), $made['restore_id'], $drive->put('site.zip', 'root-folder', 'site'));
                    update_option('siteurl', $address);
                    self::assertTrue($manager()->deleteById($made['restore_id'])['ok']);
                    BackupStorageManager::fromWordPress()->cleanDrive();
                    self::assertCount($deleted, $drive->deleted, $address);
                });
            }
        }

        public static function baselineSizes(): array
        {
            return ['small list' => [2], 'list in parts' => [1100]];
        }

        /**
         * Issue 1373: when only Drive keeps the backups, later points still save only the changes.
         *
         * @dataProvider baselineSizes
         */
        public function testDriveOnlyPointsBuildOnTheUploadedOne(int $files): void
        {
            $this->withDriveSite('google', function (FakeDrive $drive, \ShieldX\Storage\FileStorage $storage, string $root, callable $manager) use ($files): void {
                for ($i = 0; $i < $files; $i++) {
                    file_put_contents($root . '/demo/f' . $i . '.php', 'same ' . $i);
                }
                $points = $storage->baseDir() . '/restore-points';
                $make = function (string $reason = 'manual', array $policy = []) use ($root, $manager, $points): array {
                    file_put_contents($root . '/demo/a.php', bin2hex(random_bytes(4)));
                    $made = $manager($policy)->create($reason, [], 1, false);
                    self::assertSame('uploaded', $made['remote_status'] ?? '', (string) $made['message']);
                    self::assertDirectoryDoesNotExist($points . '/' . $made['restore_id']);
                    self::waitForNextSecond();
                    return $this->driveCatalog()['restore_points'][$made['restore_id']];
                };
                $mode = static function (array $entry): array {
                    return [$entry['snapshot_mode'], $entry['base_restore_id']];
                };
                $first = $make();
                self::assertSame(['full', ''], $mode($first));
                $stub = $points . '/.drive-baseline/' . $first['restore_id'];
                self::assertDirectoryExists($stub);
                self::assertDirectoryDoesNotExist($stub . '/files');
                self::assertCount($files > 1000 ? 2 : 0, (array) glob($stub . '/parts/*'));

                $second = $make('scheduled_restore_point');
                self::assertSame(['incremental', $first['restore_id']], $mode($second));
                self::assertSame([1, $files + 1], [$second['hashes_count'], $second['indexed_files_count']]);
                self::assertSame([$second['restore_id']], array_values(array_diff((array) scandir($points . '/.drive-baseline'), ['.', '..'])));
                $wanted = (string) file_get_contents($root . '/demo/a.php');
                $third = $make();
                self::assertSame(['incremental', $second['restore_id']], $mode($third));

                // The file list is not a backup: it is not listed, and the Drive copies that it needs cannot be deleted.
                self::assertSame(array_fill(0, 3, 'google'), array_column($manager()->recent(9), 'storage_provider'));
                self::assertTrue($manager()->cleanupUnusedCopies()['ok']);
                self::assertSame('', \ShieldX\Maintenance\RestorePointManager::cleanupBlockerMessage());
                self::assertDirectoryExists($points . '/.drive-baseline/' . $third['restore_id']);
                self::assertFalse($manager()->deleteDriveCopy($second['restore_id'])['ok']);

                // A restore gets every file of the chain from Drive.
                unlink($root . '/demo/f1.php');
                $restored = $manager()->restore($second['restore_id'], 1, ['include_database' => false, 'restore_source' => 'google']);
                self::assertTrue($restored['ok'], (string) ($restored['message'] ?? ''));
                self::assertSame('same 1', file_get_contents($root . '/demo/f1.php'));
                self::assertSame($wanted, file_get_contents($root . '/demo/a.php'));
                foreach ([$second, $first] as $local) {
                    self::assertTrue($manager()->deleteById($local['restore_id'])['ok']);
                }

                // A changed list, a changed Drive file, a lost Drive file and a removed catalog entry all lead to a new full point.
                $tamper = [
                    'list' => static function (array $last) use ($points): void {
                        $folder = $points . '/.drive-baseline/' . $last['restore_id'];
                        $file = (string) (glob($folder . '/parts/*')[0] ?? $folder . '/manifest.json');
                        file_put_contents($file, str_replace('.php', '.phq', (string) file_get_contents($file)));
                    },
                    'changed' => static function (array $last) use ($drive): void {
                        foreach (array_keys($drive->files) as $id) {
                            if (is_string($drive->files[$id]['body'])) {
                                $drive->files[$id]['body'] .= 'x';
                            }
                        }
                    },
                    'lost' => static function (array $last) use ($drive): void {
                        foreach (array_keys($drive->files) as $id) {
                            if ($drive->files[$id]['body'] !== null) {
                                unset($drive->files[$id]);
                            }
                        }
                    },
                    'forgotten' => function (array $last): void {
                        $this->driveCatalog(static function (array &$catalog) use ($last): bool {
                            unset($catalog['restore_points'][$last['restore_id']]);
                            return true;
                        });
                    },
                ];
                $last = $third;
                foreach ($tamper as $case => $change) {
                    $change($last);
                    $last = $make($case === 'lost' ? 'scheduled_restore_point' : 'manual');
                    self::assertSame(['full', ''], $mode($last), $case);
                    $next = $make();
                    self::assertSame(['incremental', $last['restore_id']], $mode($next), $case);
                    $last = $next;
                }
                // The Drive limit can only remove whole groups, so a new group must start.
                self::assertSame('full', $make('manual', ['retention_mode' => 'count', 'retention_count' => 2, 'retention_drive' => true])['snapshot_mode']);

                // Without Drive-only storage the list has no use.
                \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
                $manager()->cleanupUnusedCopies();
                self::assertSame(['.', '..'], scandir($points . '/.drive-baseline'));
                \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'google']);
                $make();
                self::assertCount(3, (array) scandir($points . '/.drive-baseline'));
                $storage->remove();
                self::assertDirectoryDoesNotExist($points);
            });
        }

        /** Issue 1373: a point that waits for its upload needs a base that is only in Drive. That must not stop the cleanup or the upload. */
        public function testPointThatWaitsForDriveKeepsItsRemoteBase(): void
        {
            $this->withDriveSite('google', function (FakeDrive $drive, \ShieldX\Storage\FileStorage $storage, string $root, callable $manager): void {
                file_put_contents($root . '/demo/b.php', 'same');
                $first = $manager()->create('manual', [], 1, false);
                self::waitForNextSecond();
                file_put_contents($root . '/demo/a.php', 'new');
                $drive->fail = static function (string $method, string $path) {
                    return strpos($path, '/upload/') === 0 ? FakeDrive::outage() : null;
                };
                $second = $manager()->create('manual', [], 1, false);
                self::assertNotSame('uploaded', $second['remote_status']);
                $local = $manager()->localRestorePointResult($second['restore_id']);
                self::assertTrue($local['ok'], $local['message']);
                self::assertTrue($manager()->cleanupUnusedCopies()['ok']);
                self::assertSame('', \ShieldX\Maintenance\RestorePointManager::cleanupBlockerMessage());
                self::assertStringContainsString('needs this copy', $manager()->deleteDriveCopy($first['restore_id'])['message']);

                // The next point builds on the waiting one, and both arrive together.
                $drive->fail = null;
                self::waitForNextSecond();
                file_put_contents($root . '/demo/a.php', 'newer');
                $third = $manager()->create('manual', [], 1, false);
                self::assertSame('uploaded', $third['remote_status'], (string) $third['message']);
                $entries = $this->driveCatalog()['restore_points'];
                self::assertSame(['', $first['restore_id'], $second['restore_id']], array_column($entries, 'base_restore_id'));
                unlink($root . '/demo/b.php');
                self::assertTrue($manager()->restore($third['restore_id'], 1, ['include_database' => false])['ok']);
                self::assertSame('same', file_get_contents($root . '/demo/b.php'));
                self::assertSame('newer', file_get_contents($root . '/demo/a.php'));
            });
        }

        public function testInvalidAccountStopsBeforeAnyDriveFolderRequest(): void
        {
            $GLOBALS['shieldx_drive_requests'] = [];
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture';
            $settings = GoogleDriveSettings::fromWordPress();
            self::assertTrue($settings->saveDeviceAuthorization(['device_code' => 'fixture']));
            self::assertTrue($settings->save(['device_poll_after' => 0]));
            $result = BackupStorageManager::fromWordPress()->completeGoogleAuth();
            self::assertFalse($result['ok']);
            $requests = implode("\n", $GLOBALS['shieldx_drive_requests']);
            self::assertStringContainsString('/about', $requests);
            self::assertStringNotContainsString('/files', $requests);
        }

        /**
         * Issue 1332: Google was blamed when this site could not send the request.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testSignInNamesTheConnectionProblemOfThisSite(): void
        {
            eval('namespace { function _wp_http_get_object() { return new class { public function block_request($url) { return !empty($GLOBALS["shieldx_blocked"]); } }; } }');
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'fixture-secret';
            $client = new \ShieldX\Maintenance\GoogleDriveClient(new GoogleDriveSettings());
            $GLOBALS['shieldx_drive_http'] = static function () {
                return new \WP_Error('http_request_failed', 'cURL error 28: timed out for https://www.googleapis.com/upload?upload_id=private');
            };
            foreach ([$client->startDeviceAuthorization(), $client->completeDeviceAuthorization('private-device')] as $result) {
                self::assertFalse($result['ok']);
                self::assertStringContainsString('This site could not connect to Google: cURL error 28', $result['message']);
                foreach (['upload_id', 'private', 'fixture-secret', 'WP_ACCESSIBLE_HOSTS'] as $hidden) {
                    self::assertStringNotContainsString($hidden, $result['message']);
                }
            }
            $GLOBALS['shieldx_blocked'] = true;
            $message = $client->startDeviceAuthorization()['message'];
            foreach (['WP_HTTP_BLOCK_EXTERNAL', 'WP_ACCESSIBLE_HOSTS', 'oauth2.googleapis.com', 'www.googleapis.com'] as $part) {
                self::assertStringContainsString($part, $message);
            }

            // An answer from Google keeps its own message.
            $GLOBALS['shieldx_drive_http'] = static function () {
                return ['response' => ['code' => 400], 'body' => '{"error":"invalid_scope"}'];
            };
            self::assertSame('invalid_scope', $client->startDeviceAuthorization()['message']);
            $GLOBALS['shieldx_drive_http'] = static function () {
                return ['response' => ['code' => 500], 'body' => ''];
            };
            self::assertSame('Google did not start device authorization.', $client->startDeviceAuthorization()['message']);
        }
    }
}
