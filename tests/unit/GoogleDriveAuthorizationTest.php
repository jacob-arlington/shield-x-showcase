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
                usleep(1100000);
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
                    usleep(1100000);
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
