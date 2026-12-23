<?php

declare(strict_types=1);

namespace {
    if (!function_exists('wp_strip_all_tags')) {
        function wp_strip_all_tags($text): string
        {
            return strip_tags((string) $text);
        }
    }

    if (!function_exists('apply_filters')) {
        function apply_filters($hook, $value)
        {
            if ($hook === 'shieldx_google_drive_client_id') {
                return $GLOBALS['shieldx_test_google_client_id'] ?? $value;
            }

            if ($hook === 'shieldx_google_drive_client_secret') {
                return $GLOBALS['shieldx_test_google_client_secret'] ?? $value;
            }

            return $value;
        }
    }

}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\BackupStorageManager;
    use ShieldX\Maintenance\BackupStorageSettings;
    use ShieldX\Maintenance\GoogleDriveClient;
    use ShieldX\Maintenance\GoogleDriveSettings;
    use ShieldX\Maintenance\ScheduledTransferQueue;
    use ShieldX\Storage\FileStorage;

    final class BackupStorageManagerTest extends TestCase
    {
        /** @var string */
        private $baseDir;

        protected function setUp(): void
        {
            $this->baseDir = sys_get_temp_dir() . '/shieldx-storage-manager-test-' . bin2hex(random_bytes(6));
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'client-secret';
        }

        protected function tearDown(): void
        {
            (new FileStorage($this->baseDir))->remove();
            unset($GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
        }

        public function testGoogleModeWithoutConnectionRetainsLocalBackup(): void
        {
            unset($GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                new GoogleDriveSettings(),
                new GoogleDriveClient(new GoogleDriveSettings(), $this->fakeGoogleHttp())
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));

            self::assertSame('failed', $result['remote_status']);
            self::assertFileExists($path);
            self::assertNotEmpty($result['storage_message']);
        }

        public function testDisconnectGoogleSwitchesStorageModeBackToLocal(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $settings = new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]);
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'oauth_client_id' => 'client-id.apps.googleusercontent.com',
                'oauth_client_secret' => 'client-secret',
                'refresh_token' => 'refresh-token',
                'account_email' => 'owner@example.test',
                'root_folder_id' => 'root-folder',
            ]);
            $requests = [];
            $baseHttp = $this->fakeGoogleHttp();
            $http = static function (string $method, string $url, array $args = []) use (&$requests, $baseHttp): array {
                $requests[] = [
                    'method' => $method,
                    'url' => $url,
                    'body' => (string) ($args['body'] ?? ''),
                ];

                if ($method === 'POST' && strpos($url, 'oauth2.googleapis.com/revoke') !== false) {
                    return ['code' => 200, 'body' => ''];
                }

                return $baseHttp($method, $url, $args);
            };
            $manager = new BackupStorageManager(
                $storage,
                $settings,
                $googleSettings,
                new GoogleDriveClient($googleSettings, $http)
            );
            $uploaded = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            self::assertSame('uploaded', $uploaded['remote_status']);
            $catalogPath = $storage->baseDir() . '/remote-storage/google-drive-catalog.json';
            $catalogBefore = (string) file_get_contents($catalogPath);

            $result = $manager->disconnectGoogle();
            $revokeRequests = array_values(array_filter($requests, static function (array $request): bool {
                return $request['method'] === 'POST' && strpos((string) $request['url'], 'oauth2.googleapis.com/revoke') !== false;
            }));

            self::assertTrue($result['ok']);
            self::assertSame(BackupStorageSettings::MODE_LOCAL, $manager->summary()['mode']);
            self::assertFalse($manager->summary()['google']['connected']);
            self::assertTrue($manager->summary()['google']['local_oauth_configured']);
            self::assertCount(1, $revokeRequests);
            self::assertStringContainsString('token=refresh-token', (string) $revokeRequests[0]['body']);
            self::assertSame($catalogBefore, (string) file_get_contents($catalogPath));
        }

        public function testGoogleRemoteCatalogIsSignedAndTamperFailsClosed(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );
            $manager->handleDatabaseBackupCreated($this->backupResult($path));

            $catalogPath = $storage->baseDir() . '/remote-storage/google-drive-catalog.json';
            $catalog = json_decode((string) file_get_contents($catalogPath), true);
            self::assertIsArray($catalog);
            self::assertNotEmpty($catalog['catalog_hmac'] ?? '');

            $catalog['database_backups']['db-20260628-010203-abcdef0123456789abcdef0123456789']['rows_exported'] = 999999;
            file_put_contents($catalogPath, json_encode($catalog, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

            $fresh = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            self::assertSame([], $fresh->mergeDatabaseBackups([], 8));
        }

        public function testMissingOrEmptyGoogleRemoteCatalogHmacFailsClosed(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $catalogPath = $storage->baseDir() . '/remote-storage/google-drive-catalog.json';
            $catalog = [
                'version' => 1,
                'provider' => 'google_drive',
                'database_backups' => [
                    'db-20260628-010203-abcdef0123456789abcdef0123456789' => [
                        'backup_id' => 'db-20260628-010203-abcdef0123456789abcdef0123456789',
                        'created_at' => '2026-06-28T01:02:03+00:00',
                        'table_count' => 3,
                        'rows_exported' => 20,
                        'size' => 123,
                        'google_file_id' => 'file-1',
                        'uploaded_at' => '2026-06-28 01:02:04',
                    ],
                ],
                'restore_points' => [],
                'updated_at' => '2026-06-28 01:02:04',
            ];
            file_put_contents($catalogPath, json_encode($catalog, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );
            $recent = $manager->mergeDatabaseBackups([], 8);

            self::assertSame([], $recent);

            $catalog['catalog_hmac'] = '';
            file_put_contents($catalogPath, json_encode($catalog, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

            self::assertSame([], $manager->mergeDatabaseBackups([], 8));
        }

        public function testCorruptGoogleRemoteCatalogBlocksOverwriteOnUpload(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );
            $first = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            self::assertSame('uploaded', $first['remote_status']);

            $catalogPath = $storage->baseDir() . '/remote-storage/google-drive-catalog.json';
            $catalog = json_decode((string) file_get_contents($catalogPath), true);
            self::assertIsArray($catalog);
            $catalog['database_backups']['db-20260628-010203-abcdef0123456789abcdef0123456789']['rows_exported'] = 999999;
            file_put_contents($catalogPath, json_encode($catalog, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

            $second = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            $quarantined = glob($storage->baseDir() . '/remote-storage/corrupt-*-google-drive-catalog.json');

            self::assertSame('failed', $second['remote_status']);
            self::assertIsArray($quarantined);
            if (is_file($catalogPath)) {
                $after = json_decode((string) file_get_contents($catalogPath), true);
                self::assertIsArray($after);
                self::assertSame(999999, $after['database_backups']['db-20260628-010203-abcdef0123456789abcdef0123456789']['rows_exported'] ?? null);
            } else {
                self::assertNotEmpty($quarantined);
            }
        }

        public function testFailedGoogleDatabaseUploadVerificationDeletesUploadedFile(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $requests = [];
            $baseHttp = $this->fakeGoogleHttp(false, false, true);
            $http = static function (string $method, string $url, array $args = []) use (&$requests, $baseHttp): array {
                $requests[] = [
                    'method' => $method,
                    'url' => $url,
                ];

                if ($method === 'DELETE' && preg_match('#/drive/v3/files/[^?]+$#', $url) === 1) {
                    return ['code' => 204, 'body' => ''];
                }

                return $baseHttp($method, $url, $args);
            };
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $http)
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            $deleteRequests = array_values(array_filter($requests, static function (array $request): bool {
                return $request['method'] === 'DELETE' && strpos((string) $request['url'], '/drive/v3/files/file-1') !== false;
            }));

            self::assertSame('failed', $result['remote_status']);
            self::assertSame('file not found', $result['storage_message']);
            self::assertCount(1, $deleteRequests);
            self::assertFileExists($path);
        }

        public function testCannotSaveGoogleModeWithoutConnectedAccount(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $settings = new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_LOCAL]);
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_DISCONNECTED,
                'oauth_client_id' => 'client-id.apps.googleusercontent.com',
                'oauth_client_secret' => 'client-secret',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                $settings,
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->saveMode(BackupStorageSettings::MODE_GOOGLE);

            self::assertFalse($result['ok']);
            self::assertSame(BackupStorageSettings::MODE_LOCAL, $result['mode']);
            self::assertSame(BackupStorageSettings::MODE_LOCAL, $manager->summary()['mode']);
            self::assertStringContainsString('Connect Google Drive', (string) ($result['message'] ?? ''));
        }

        public function testCanSaveGoogleModeWhenConnected(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $settings = new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_LOCAL]);
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'oauth_client_id' => 'client-id.apps.googleusercontent.com',
                'oauth_client_secret' => 'client-secret',
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                $settings,
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->saveMode(BackupStorageSettings::MODE_GOOGLE);

            self::assertTrue($result['ok']);
            self::assertSame(BackupStorageSettings::MODE_GOOGLE, $result['mode']);
            self::assertSame(BackupStorageSettings::MODE_GOOGLE, $manager->summary()['mode']);
        }

        public function testWrongGoogleClientTypeGetsActionableDeviceFlowMessage(): void
        {
            $settings = new GoogleDriveSettings();
            $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args = []): array {
                unset($method, $args);
                if (strpos($url, 'oauth2.googleapis.com/device/code') !== false) {
                    return [
                        'code' => 400,
                        'body' => '{"error":"invalid_client","error_description":"Only clients of type \u0027TVs and Limited Input devices\u0027 can use the OAuth 2.0 flow for TV and Limited-Input Device Applications. Please create and use an appropriate client."}',
                    ];
                }

                return ['code' => 500, 'body' => '{"error":"unexpected"}'];
            });

            $result = $client->startDeviceAuthorization();

            self::assertFalse($result['ok']);
            self::assertStringContainsString('TVs and Limited Input devices', (string) ($result['message'] ?? ''));
            self::assertStringContainsString('Do not use Web application or Desktop app credentials', (string) ($result['message'] ?? ''));
        }

        public function testAlreadyExchangedDeviceCodeGetsRestartMessage(): void
        {
            $settings = new GoogleDriveSettings();
            $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args = []): array {
                unset($method, $args);
                if (strpos($url, 'oauth2.googleapis.com/token') !== false) {
                    return [
                        'code' => 400,
                        'body' => '{"error":"invalid_grant","error_description":"Device code already exchanged."}',
                    ];
                }

                return ['code' => 500, 'body' => '{"error":"unexpected"}'];
            });

            $result = $client->completeDeviceAuthorization('device-code');

            self::assertFalse($result['ok']);
            self::assertStringContainsString('already used', (string) ($result['message'] ?? ''));
            self::assertStringContainsString('fresh code', (string) ($result['message'] ?? ''));
        }

        /** @runInSeparateProcess @preserveGlobalState disabled */
        public function testExperimentalDatabaseUploadPinsThroughFailureAndRetainsLocalCopy(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $google = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'root-folder']);
            $mode = new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]);
            $failed = new BackupStorageManager($storage, $mode, $google, new GoogleDriveClient($google, $this->fakeGoogleHttp(true)));
            self::assertSame('failed', $failed->handleDatabaseBackupCreated($this->backupResult($path))['remote_status']);
            $pins = new \ShieldX\Maintenance\ArchivePinRegistry($storage, (string) wp_salt('auth'));
            $operation = substr(hash('sha256', 'shieldx-db-upload:' . $id), 0, 32);
            self::assertTrue($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($id, $operation): bool { return $registry->hasPin($id, $operation); }));
            $successful = new BackupStorageManager($storage, $mode, $google, new GoogleDriveClient($google, $this->fakeGoogleHttp()));
            $result = $successful->handleDatabaseBackupCreated($this->backupResult($path));
            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileExists($path);
            self::assertStringContainsString('Local cleanup is deferred', $result['storage_message']);
            self::assertFalse($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($id, $operation): bool { return $registry->hasPin($id, $operation); }));
        }

        /** @runInSeparateProcess @preserveGlobalState disabled */
        public function testExperimentalDatabaseRehydrationKeepsItsPinUntilHandoff(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $manager = new BackupStorageManager($storage);
            self::assertFalse($manager->ensureDatabaseBackupLocal($id));
            $manifest = ['backup_id' => $id, 'format' => 'shieldx-db-json-v1'];
            $key = hash('sha256', wp_salt('auth') . '|shieldx-db-backup|' . $storage->baseDir(), true);
            $valid = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), $key);
            $manifest['signature'] = ['alg' => 'hmac-sha256', 'value' => $valid];
            file_put_contents($path, wp_json_encode($manifest));
            self::assertTrue($manager->ensureDatabaseBackupLocal($id));
            $pins = new \ShieldX\Maintenance\ArchivePinRegistry($storage, (string) wp_salt('auth'));
            $operation = \ShieldX\Maintenance\DatabaseDownloadPin::operationId($id);
            self::assertTrue($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($id, $operation): bool { return $registry->hasPin($id, $operation); }));
            \ShieldX\Maintenance\DatabaseDownloadPin::withLock($storage, $id, function () use ($manager, $id): void {
                self::assertFalse($manager->ensureDatabaseBackupLocal($id));
            });
            unlink($path);
            self::assertFalse($manager->ensureDatabaseBackupLocal($id));
            self::assertTrue($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($id, $operation): bool { return $registry->hasPin($id, $operation); }));
            $missing = 'db-20260628-010204-abcdef0123456789abcdef0123456789';
            self::assertFalse($manager->ensureDatabaseBackupLocal($missing));
            self::assertFalse($pins->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $registry) use ($missing): bool {
                return $registry->hasPin($missing, \ShieldX\Maintenance\DatabaseDownloadPin::operationId($missing));
            }));
        }

        public function testBothModeUploadsAndKeepsLocalBackup(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_BOTH]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            $recent = $manager->mergeDatabaseBackups([], 8);

            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileExists($path);
            self::assertSame('google', $recent[0]['storage_provider']);
        }

        public function testGoogleUploadReadsResumableLocationFromHeaderObject(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp(false, true))
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));

            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileDoesNotExist($path);
        }

        public function testGoogleDriveFolderLookupEscapesQueryLiterals(): void
        {
            $queries = [];
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $client = new GoogleDriveClient($googleSettings, static function (string $method, string $url, array $args = []) use (&$queries): array {
                if (strpos($url, 'oauth2.googleapis.com/token') !== false) {
                    return ['code' => 200, 'body' => '{"access_token":"access-token"}'];
                }

                if ($method === 'GET' && strpos($url, '/drive/v3/files?') !== false) {
                    parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
                    $queries[] = (string) ($query['q'] ?? '');

                    return ['code' => 200, 'body' => '{"files":[]}'];
                }

                if ($method === 'POST' && strpos($url, '/drive/v3/files?fields=id,name') !== false) {
                    $folder = json_decode($args['body'], true);
                    return ['code' => 200, 'body' => json_encode(['id' => 'created-folder', 'name' => $folder['name']])];
                }

                return ['code' => 500, 'body' => '{"error":"unexpected"}'];
            });

            $result = $client->ensureFolder("Client's archive", 'root-folder');

            self::assertTrue($result['ok']);
            self::assertNotEmpty($queries);
            self::assertStringContainsString("name = 'Client\\'s archive'", $queries[0]);
            self::assertStringContainsString("mimeType = 'application/vnd.google-apps.folder'", $queries[0]);
            self::assertStringContainsString("'root-folder' in parents", $queries[0]);
            self::assertStringNotContainsString("Client''s archive", $queries[0]);
        }

        public function testGoogleOnlyModeDeletesLocalBackupAfterVerifiedUpload(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));

            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileDoesNotExist($path);
            self::assertFalse($result['local_exists']);
        }

        public function testGoogleOnlyModeKeepsLocalBackupWhenRemoteVerificationFails(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp(false, false, true))
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));

            self::assertSame('failed', $result['remote_status']);
            self::assertFileExists($path);
            self::assertStringContainsString('file not found', (string) ($result['storage_message'] ?? ''));
        }

        public function testUploadFailureKeepsLocalBackup(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp(true))
            );

            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));

            self::assertSame('failed', $result['remote_status']);
            self::assertFileExists($path);
        }

        public function testScheduledTransferRequiresOriginalDestinationAndCompleteSource(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'restore-20260628-010203-abcdef0123456789abcdef0123456789';
            $directory = $this->writeRestorePoint($storage, $id);
            $point = $this->restorePointResult($directory);
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token',
                'account_email' => 'one@example.test', 'root_folder_id' => 'folder-one',
            ]);
            $destination = ScheduledTransferQueue::destination($settings);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'both']), $settings,
                new GoogleDriveClient($settings, $this->fakeGoogleHttp()));
            foreach (['account_email' => 'two@example.test', 'root_folder_id' => 'another-folder'] as $key => $value) {
                $other = new GoogleDriveSettings([$key => $value] + $settings->all());
                $result = $manager->deliverScheduled($id, $point, ScheduledTransferQueue::destination($other));
                self::assertSame('paused', $result['remote_status']);
                self::assertFalse($manager->restorePointStorageState($id)['google_cataloged']);
            }
            $point['database_backup_id'] = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            self::assertSame('failed', $manager->deliverScheduled($id, $point, $destination)['remote_status']);
            self::assertFalse($manager->restorePointStorageState($id)['google_cataloged']);
            $verify = new \ReflectionMethod($manager, 'verifyRestorePointGoogleDatabaseFile');
            if (PHP_VERSION_ID < 80100) {
                $verify->setAccessible(true);
            }
            self::assertFalse($verify->invoke($manager, $point, true)['ok']);
            $point['database_backup_id'] = '';
            self::assertSame('uploaded', $manager->deliverScheduled($id, $point, $destination)['remote_status']);
            $otherManager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'both']), $other,
                new GoogleDriveClient($other, $this->fakeGoogleHttp()));
            $mismatch = $otherManager->deliverScheduled($id, $point, ScheduledTransferQueue::destination($other));
            self::assertTrue($mismatch['transfer_blocked'] ?? false);
            self::assertSame('failed', $mismatch['remote_status']);
            self::assertArrayNotHasKey('retire_local', $mismatch);
        }

        public function testIncrementalTransferWaitsForVerifiedParent(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $parent = 'restore-20260628-010203-' . str_repeat('a', 32);
            $child = 'restore-20260628-010204-' . str_repeat('b', 32);
            $base = $this->restorePointResult($this->writeRestorePoint($storage, $parent));
            $directory = $this->writeRestorePoint($storage, $child, false);
            $point = $this->restorePointResult($directory);
            $manifest = json_decode(file_get_contents($directory . '/manifest.json'), true);
            $manifest['snapshot_mode'] = 'incremental';
            $manifest['base_restore_id'] = $parent;
            ksort($manifest);
            $manifest['manifest_hmac'] = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), wp_salt('secure_auth'));
            file_put_contents($directory . '/manifest.json', json_encode($manifest));
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $http = $this->fakeGoogleHttp();
            $missing = '';
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'both']), $settings,
                new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use ($http, &$missing): array {
                    if ($missing !== '' && strpos($url, '/files/' . $missing . '?') !== false) {
                        return ['code' => 404, 'body' => '{"error":{"message":"file not found"}}'];
                    }
                    return $http($method, $url, $args);
                }));
            self::assertSame('paused', $manager->handleRestorePointCreated($point)['remote_status']);
            self::assertFalse($manager->restorePointStorageState($child)['google_cataloged']);
            self::assertSame('uploaded', $manager->handleRestorePointCreated($base)['remote_status']);
            self::assertSame('uploaded', $manager->handleRestorePointCreated($point)['remote_status']);

            $snapshot = $base['path'] . '/files/wp-content/example.txt';
            unlink($snapshot);
            self::assertFalse($manager->ensureRestorePointLocalFromSource($child, 'local', false)['ok']);
            self::assertFileDoesNotExist($snapshot);
            self::assertTrue($manager->ensureRestorePointLocalFromSource($child, 'google', false)['ok']);
            self::assertSame('restore-data', file_get_contents($snapshot));
            file_put_contents($snapshot, 'damaged-data');
            self::assertTrue($manager->ensureRestorePointLocalFromSource($child, 'auto', false)['ok']);
            self::assertSame('restore-data', file_get_contents($snapshot));

            $entries = array_column($manager->mergeRestorePoints([], 10), null, 'restore_id');
            $missing = $entries[$parent]['archive_google_file_id'];
            self::assertTrue(rename($directory, $directory . '-retired'));
            self::assertTrue(rename($base['path'], $base['path'] . '-retired'));
            self::assertFalse($manager->ensureRestorePointLocalFromSource($child, 'google', false)['ok']);
            self::assertDirectoryDoesNotExist($directory);
            self::assertDirectoryDoesNotExist($base['path']);
            self::assertFalse($manager->recoverySourcesAvailable($child));
            $missing = '';
            self::assertTrue($manager->ensureRestorePointLocalFromSource($child, 'auto', false)['ok']);
            self::assertFileExists($snapshot);
            self::assertFileExists($directory . '/manifest.json');
        }

        public function testRecoveryRequiresCompleteDistinctRestorePartsAndAManifest(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $google = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'test', 'root_folder_id' => 'root']);
            $client = new GoogleDriveClient($google, static function (string $method, string $url): array {
                if (strpos($url, 'oauth2.googleapis.com') !== false) {
                    return ['code' => 200, 'body' => '{"access_token":"test","expires_in":3600}'];
                }
                $id = basename(parse_url($url, PHP_URL_PATH));
                return ['code' => 200, 'body' => json_encode(['id' => $id, 'size' => strlen($id),
                    'md5Checksum' => md5($id), 'sha256Checksum' => hash('sha256', $id)])];
            });
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $google, $client);
            $id = 'restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            $part = static function (string $name, string $file): array {
                return ['relative_path' => $name, 'google_file_id' => $file, 'size' => strlen($file),
                    'md5_checksum' => md5($file), 'sha256' => hash('sha256', $file)];
            };
            $manifest = $part('manifest.json', 'manifest');
            $payload = $part('files/test.php', 'payload');
            $md5Only = $unknownSize = $payload;
            unset($md5Only['sha256'], $unknownSize['size']);
            $entry = ['restore_id' => $id, 'snapshot_scope' => 'full_site', 'recovery_ready' => true,
                'database_backup_id' => 'db-20261212-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                'database_google_file_id' => 'database', 'database_size' => 8, 'database_md5_checksum' => md5('database')];
            $write = new \ReflectionMethod($manager, 'writeCatalog');
            if (PHP_VERSION_ID < 80100) { $write->setAccessible(true); }
            foreach ([[[$manifest, $payload], 2, true], [[$payload], 1, false], [[$manifest], 2, false],
                [[$manifest, $md5Only], 2, false], [[$manifest, $unknownSize], 2, false],
                [[$manifest, ['size' => 0] + $payload], 2, false],
                [[$manifest, $manifest], 2, false], [[$manifest, $payload, $payload], 3, false]] as [$files, $count, $ready]) {
                $entry['files'] = $files;
                $entry['files_count'] = $count;
                self::assertTrue($write->invoke($manager, ['restore_points' => [$id => $entry], 'database_backups' => []]));
                self::assertSame($ready, $manager->recoverySourcesAvailable($id));
            }
        }

        public function testChangedArchiveCannotBeUploadedOrRetiredUsingItsPreviousDigest(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $original = file_get_contents($path);
            $local = $this->backupResult($path) + ['archive_sha256' => hash('sha256', $original)];
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $destination = ScheduledTransferQueue::destination($settings);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings,
                new GoogleDriveClient($settings, $this->fakeGoogleHttp()));
            $changed = $original ^ str_repeat("\x01", strlen($original));
            file_put_contents($path, $changed);
            $blocked = $manager->deliverScheduled($id, $local, $destination);
            self::assertSame('failed', $blocked['remote_status']);
            self::assertArrayNotHasKey('retire_local', $blocked);
            self::assertSame([], $manager->mergeDatabaseBackups([]));
            file_put_contents($path, $original);
            $uploaded = $manager->deliverScheduled($id, $local, $destination);
            self::assertSame('uploaded', $uploaded['remote_status']);
            file_put_contents($path, $changed);
            $uploaded['retire_local']();
            self::assertSame($changed, file_get_contents($path));
        }

        public static function cleanupPolicyChanges(): array
        {
            return [['mode', 'local'], ['root_folder_id', 'other-folder'], ['account_email', 'other@example.org']];
        }

        /** @dataProvider cleanupPolicyChanges */
        public function testDeferredCleanupRechecksStorageModeAfterUpload(string $field, string $value): void
        {
            require_once __DIR__ . '/support/ReputationFeedDatabase.php';
            $previousDb = $GLOBALS['wpdb'] ?? null;
            $options = $GLOBALS['shieldx_test_options'] ?? [];
            try {
                $GLOBALS['wpdb'] = new ReputationFeedDatabase();
                $storage = new FileStorage($this->baseDir);
                $storage->ensure();
                $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
                $path = $this->writeBackupFile($storage, $id);
                $local = $this->backupResult($path) + ['archive_sha256' => hash_file('sha256', $path)];
                $policy = new BackupStorageSettings();
                self::assertTrue($policy->save(['mode' => 'google']));
                $settings = new GoogleDriveSettings([
                    'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
                ]);
                $GLOBALS['shieldx_test_options'][GoogleDriveSettings::OPTION_NAME] = $settings->all();
                \ShieldX\Core\RequestCache::clear();
                $settings = GoogleDriveSettings::fromWordPress();
                $manager = new BackupStorageManager($storage, $policy, $settings, new GoogleDriveClient($settings, $this->fakeGoogleHttp()));
                $result = $manager->deliverScheduled($id, $local, ScheduledTransferQueue::destination($settings));
                self::assertSame('uploaded', $result['remote_status']);
                self::assertArrayHasKey('retire_local', $result);
                $option = $field === 'mode' ? BackupStorageSettings::OPTION_NAME : GoogleDriveSettings::OPTION_NAME;
                $GLOBALS['shieldx_test_options'][$option][$field] = $value;
                $result['retire_local']();
                self::assertFileExists($path);
            } finally {
                $GLOBALS['wpdb'] = $previousDb;
                $GLOBALS['shieldx_test_options'] = $options;
                \ShieldX\Core\RequestCache::clear();
            }
        }

        public function testLegacyTransferRechecksFileBeforeDeferredCleanup(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings,
                new GoogleDriveClient($settings, $this->fakeGoogleHttp()));
            $result = $manager->deliverScheduled($id, $this->backupResult($path), ScheduledTransferQueue::destination($settings));
            self::assertSame('uploaded', $result['remote_status']);
            file_put_contents($path, 'replacement');
            $result['retire_local']();
            self::assertFileExists($path);
            self::assertSame('replacement', file_get_contents($path));
        }

        public function testMissingDriveReceiptStopsButTransientFailuresRetry(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $local = $this->backupResult($path);
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $http = $this->fakeGoogleHttp();
            $code = 200;
            $body = '{}';
            $client = new GoogleDriveClient($settings, static function ($method, $url, $args) use ($http, &$code, &$body) {
                if ($code !== 200 && $method === 'GET' && strpos($url, 'sha256Checksum') !== false) {
                    return ['code' => $code, 'body' => $body];
                }
                return $http($method, $url, $args);
            }, 5, 1);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings, $client);
            $destination = ScheduledTransferQueue::destination($settings);
            self::assertSame('uploaded', $manager->deliverScheduled($id, $local, $destination)['remote_status']);
            $code = 503;
            $transient = $manager->deliverScheduled($id, $local, $destination);
            self::assertSame('paused', $transient['remote_status']);
            self::assertFalse($transient['transfer_blocked'] ?? false);
            $code = 404;
            $unconfirmed = $manager->deliverScheduled($id, $local, $destination);
            self::assertSame('paused', $unconfirmed['remote_status']);
            self::assertFalse($unconfirmed['transfer_blocked'] ?? false);
            $body = json_encode(['error' => ['code' => 404, 'errors' => [['reason' => 'notFound']]]]);
            $missing = $manager->deliverScheduled($id, $local, $destination);
            self::assertTrue($missing['transfer_blocked'] ?? false);
            self::assertTrue($missing['receipt_mismatch'] ?? false);
            self::assertFileExists($path);
            $code = 200;
            self::assertSame('uploaded', $manager->deliverScheduled($id, $local, $destination)['remote_status']);
        }

        public static function invalidDriveDigests(): array
        {
            return [['database', 'wrong'], ['restore', 'wrong'], ['database', 'missing'], ['restore', 'missing']];
        }

        /** @dataProvider invalidDriveDigests */
        public function testDriveOnlyRequiresRecordedDigest(string $kind, string $issue): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $http = $this->fakeGoogleHttp();
            $client = new GoogleDriveClient($settings, static function ($method, $url, $args) use ($http, $issue) {
                $response = $http($method, $url, $args);
                if ($method === 'GET' && strpos($url, 'sha256Checksum') !== false) {
                    $metadata = json_decode($response['body'], true);
                    if ($issue === 'missing') {
                        unset($metadata['sha256Checksum']);
                    } else {
                        unset($metadata['md5Checksum']);
                        $metadata['sha256Checksum'] = str_repeat('0', 64);
                    }
                    $response['body'] = json_encode($metadata);
                }
                return $response;
            });
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings, $client);
            $suffix = '20260628-010203-abcdef0123456789abcdef0123456789';
            if ($kind === 'database') {
                $path = $this->writeBackupFile($storage, 'db-' . $suffix);
                $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            } else {
                $dir = $this->writeRestorePoint($storage, 'restore-' . $suffix);
                $result = $manager->handleRestorePointCreated($this->restorePointResult($dir));
                $path = $dir . '/manifest.json';
            }
            self::assertSame('failed', $result['remote_status']);
            self::assertFileExists($path);
        }

        public function testVerifiedUploadWaitsForDatabaseRestoreReader(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings,
                new GoogleDriveClient($settings, $this->fakeGoogleHttp()));
            $local = $this->backupResult($path) + ['archive_sha256' => hash_file('sha256', $path)];
            $result = $manager->deliverScheduled($id, $local, ScheduledTransferQueue::destination($settings));
            self::assertSame('uploaded', $result['remote_status']);
            $reader = fopen(dirname($path) . '/.cleanup.lock', 'c+b');
            try {
                self::assertTrue(flock($reader, LOCK_SH | LOCK_NB));
                $result['retire_local']();
                self::assertFileExists($path);
            } finally {
                fclose($reader);
            }
            $result['retire_local']();
            self::assertFileDoesNotExist($path);
        }

        public function testVerifiedDatabaseUploadCanBeAcknowledgedWithoutAnotherUpload(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $local = $this->backupResult($path);
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $destination = ScheduledTransferQueue::destination($settings);
            $http = $this->fakeGoogleHttp();
            $uploads = 0;
            $client = new GoogleDriveClient($settings, static function ($method, $url, $args) use ($http, &$uploads) {
                if ($method === 'PUT') {
                    ++$uploads;
                }
                return $http($method, $url, $args);
            });
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings, $client);
            self::assertSame('uploaded', $manager->deliverScheduled($id, $local, $destination)['remote_status']);
            self::assertFileExists($path);
            $second = $manager->deliverScheduled($id, $local, $destination);
            self::assertSame('uploaded', $second['remote_status']);
            self::assertSame(1, $uploads);
            $second['retire_local']();
            self::assertFileDoesNotExist($path);
            self::assertSame('uploaded', $manager->deliverScheduled($id, [], $destination)['remote_status']);
            self::assertSame(1, $uploads);
        }

        public function testDamagedOrMissingSnapshotCannotBeUploadedOrRetired(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'restore-20260628-010203-' . str_repeat('b', 32);
            $directory = $this->writeRestorePoint($storage, $id);
            $point = $this->restorePointResult($directory);
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings,
                new GoogleDriveClient($settings, $this->fakeGoogleHttp()));
            $snapshot = $directory . '/files/wp-content/example.txt';
            file_put_contents($snapshot, 'damaged-data');
            self::assertSame('failed', $manager->handleRestorePointCreated($point)['remote_status']);
            self::assertSame('damaged-data', file_get_contents($snapshot));
            unlink($snapshot);
            self::assertSame('failed', $manager->handleRestorePointCreated($point)['remote_status']);
            self::assertFalse($manager->restorePointStorageState($id)['google_cataloged']);
            self::assertFileExists($directory . '/manifest.json');
        }

        public function testBothModeUploadsAndKeepsLocalRestorePoint(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $directory = $this->writeRestorePoint($storage, 'restore-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_BOTH]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->handleRestorePointCreated($this->restorePointResult($directory));
            $recent = $manager->mergeRestorePoints([], 8);

            self::assertSame('uploaded', $result['remote_status']);
            self::assertSame(BackupStorageSettings::MODE_BOTH, $result['storage_provider']);
            self::assertDirectoryExists($directory);
            self::assertSame('google', $recent[0]['storage_provider']);
        }

        public static function v2UploadModes(): array
        {
            return ['archive' => [false], 'resume parts' => [true]];
        }

        /** @dataProvider v2UploadModes */
        public function testV2RestorePointUploadsAndCanBeDownloaded(bool $parts): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $restoreId = 'restore-20260628-010203-abcdef0123456789abcdef0123456789';
            $directory = $storage->baseDir() . '/restore-points/' . $restoreId;
            mkdir($directory . '/files/wp-content', 0755, true);
            file_put_contents($directory . '/files/wp-content/example.txt', 'v2-restore-data');
            $manifest = [
                'format' => 'shieldx-restore-point-v2',
                'format_version' => 2,
                'restore_id' => $restoreId,
                'created_at' => '2026-06-28T01:02:03+00:00',
                'reason' => 'unit_test_v2',
                'files_count' => 1,
                'files' => [[
                    'backup_path' => 'wp-content/example.txt',
                    'existed' => true,
                    'hash' => hash('sha256', 'v2-restore-data'),
                    'relative_path' => 'wp-content/example.txt',
                    'size' => strlen('v2-restore-data'),
                ]],
                'hashes_count' => 1,
                'indexed_files_count' => 1,
                'bytes_exported' => 15,
                'snapshot_scope' => 'full_site',
                'snapshot_mode' => 'full',
            ];
            ksort($manifest);
            $manifest['manifest_hmac'] = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), wp_salt('secure_auth'));
            file_put_contents($directory . '/manifest.json', json_encode($manifest, JSON_UNESCAPED_SLASHES) . "\n");
            if ($parts) {
                file_put_contents($directory . '/remote-upload.json', '{}');
            }

            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_BOTH]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->handleRestorePointCreated([
                'ok' => true,
                'restore_id' => $restoreId,
                'path' => $directory,
                'files' => 1,
                'bytes_exported' => 15,
                'database_backup_id' => '',
                'truncated' => false,
            ]);

            self::assertSame('uploaded', $result['remote_status']);
            $recent = $manager->mergeRestorePoints([], 8);
            self::assertSame($parts ? 'parts-v2' : 'zip', $recent[0]['archive_format']);
            self::assertSame($parts, $recent[0]['archive_google_file_id'] === '');
            self::assertSame($parts ? 2 : 1, $recent[0]['files_count']);
            self::assertSame($parts, $recent[0]['files'] !== []);

            $downloaded = $manager->ensureRestorePointLocalFromSource($restoreId, 'google', false);
            self::assertTrue($downloaded['ok'], (string) ($downloaded['message'] ?? ''));
            self::assertSame('v2-restore-data', (string) file_get_contents($directory . '/files/wp-content/example.txt'));
        }

        /** @dataProvider v2UploadModes */
        public function testV2DatabaseBackupUploadsAndCanBeRebuilt(bool $parts): void
        {
            if (!class_exists('ZipArchive')) {
                self::markTestSkipped('ZipArchive is required for v2 database remote coverage.');
            }

            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $backupId = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $storage->baseDir() . '/db-backups/' . $backupId . '.zip';
            $page = json_encode([['ID' => 1, 'post_title' => 'part']], JSON_UNESCAPED_SLASHES) . "\n";
            self::assertIsString($page);
            $zip = new \ZipArchive();
            self::assertTrue($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) === true);
            $manifest = [
                'backup_id' => $backupId,
                'format' => 'shieldx-db-json-v2',
                'format_version' => 2,
                'row_export_mode' => 'complete',
                'tables' => [[
                    'name' => 'wp_posts',
                    'create_sql' => 'CREATE TABLE wp_posts (ID bigint, post_title text)',
                    'rows_exported' => 1,
                    'pages' => [[
                        'path' => 'parts/table-000000-page-000000000001.json',
                        'rows' => 1,
                        'bytes' => strlen($page),
                        'sha256' => hash('sha256', $page),
                    ]],
                ]],
                'table_count' => 1,
                'rows_exported' => 1,
                'truncated_tables' => 0,
            ];
            $key = hash('sha256', wp_salt('auth') . '|shieldx-db-backup|' . $storage->baseDir(), true);
            $manifest['signature'] = [
                'alg' => 'hmac-sha256-stream-v1',
                'value' => hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), $key),
            ];
            self::assertTrue($zip->addFromString($backupId . '.json', json_encode($manifest, JSON_UNESCAPED_SLASHES)));
            self::assertTrue($zip->addFromString('parts/table-000000-page-000000000001.json', $page));
            self::assertTrue($zip->close());
            if ($parts) {
                file_put_contents(dirname($path) . '/.remote-upload-' . $backupId . '.json', '{}');
            }

            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $http = $this->fakeGoogleHttp();
            $badChecksum = false;
            $transport = static function ($method, $url, $args) use ($http, &$badChecksum) {
                $response = $http($method, $url, $args);
                if ($badChecksum && $method === 'GET' && strpos($url, '?fields=') !== false) {
                    $metadata = json_decode($response['body'], true);
                    if ($badChecksum === 'missing') {
                        unset($metadata['sha256Checksum']);
                    } else {
                        $metadata['sha256Checksum'] = str_repeat('0', 64);
                    }
                    $response['body'] = json_encode($metadata);
                }
                return $response;
            };
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $transport)
            );

            if ($parts) {
                foreach (['wrong', 'missing'] as $badChecksum) {
                    file_put_contents(dirname($path) . '/.remote-upload-' . $backupId . '.json', '{}');
                    $failed = $manager->handleDatabaseBackupCreated($this->backupResult($path));
                    self::assertSame('failed', $failed['remote_status']);
                    self::assertFileExists($path);
                }
                $badChecksum = false;
                file_put_contents(dirname($path) . '/.remote-upload-' . $backupId . '.json', '{}');
            }
            $result = $manager->handleDatabaseBackupCreated($this->backupResult($path));
            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileDoesNotExist($path);

            $catalogPath = $storage->baseDir() . '/remote-storage/google-drive-catalog.json';
            $catalog = json_decode((string) file_get_contents($catalogPath), true);
            self::assertIsArray($catalog);
            $entry = $catalog['database_backups'][$backupId] ?? [];
            self::assertIsArray($entry);
            self::assertSame($parts ? 'parts-v2' : 'zip', $entry['archive_format'] ?? '');
            self::assertSame($parts, ($entry['google_file_id'] ?? '') === '');
            self::assertSame($parts ? 2 : 0, $entry['files_count'] ?? 0);

            file_put_contents($path, 'damaged local archive');
            self::assertTrue($manager->ensureDatabaseBackupLocal($backupId));
            self::assertFileExists($path);
            $rebuilt = new \ZipArchive();
            self::assertTrue($rebuilt->open($path) === true);
            self::assertNotFalse($rebuilt->getFromName($backupId . '.json'));
            self::assertSame($page, $rebuilt->getFromName('parts/table-000000-page-000000000001.json'));
            self::assertTrue($rebuilt->close());

            // Issue 1329: a restore also removes a copy that it built from Drive parts, but never a damaged one.
            $good = (string) file_get_contents($path);
            file_put_contents($path, 'damaged local archive');
            $manager->retireDownloadedDatabaseBackup($path);
            self::assertFileExists($path);
            file_put_contents($path, $good);
            $manager->retireDownloadedDatabaseBackup($path);
            self::assertFileDoesNotExist($path);
        }

        public function testLegacyDatabaseArchiveIsAuthenticatedBeforeItIsPublished(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $storage->baseDir() . '/db-backups/' . $id . '.zip';
            $google = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $google,
                new GoogleDriveClient($google, $this->fakeGoogleHttp())
            );
            $manifest = ['backup_id' => $id, 'format' => 'shieldx-db-json-v1'];
            $key = hash('sha256', wp_salt('auth') . '|shieldx-db-backup|' . $storage->baseDir(), true);
            $valid = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), $key);
            foreach ([str_repeat('0', 64), $valid] as $signature) {
                $manifest['signature'] = ['alg' => 'hmac-sha256', 'value' => $signature];
                $zip = new \ZipArchive();
                self::assertTrue($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE));
                self::assertTrue($zip->addFromString($id . '.json', (string) wp_json_encode($manifest)));
                self::assertTrue($zip->close());
                self::assertSame('uploaded', $manager->handleDatabaseBackupCreated($this->backupResult($path))['remote_status']);
                self::assertFileDoesNotExist($path);
                self::assertSame($signature === $valid, $manager->ensureDatabaseBackupLocal($id));
            }
            self::assertFileExists($path);
            self::assertSame([], glob(dirname($path) . '/*-shieldx-db-download.tmp'));
        }

        public function testSynchronousUploadKeepsParentOfNewIncrementalPoint(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $parent = 'restore-20260628-010203-' . str_repeat('a', 32);
            $child = 'restore-20260628-010204-' . str_repeat('b', 32);
            $directory = $this->writeRestorePoint($storage, $parent);
            $points = new \ShieldX\Maintenance\RestorePointManager($storage, new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage));
            $write = new \ReflectionMethod($points, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $write->setAccessible(true);
            }
            $http = $this->fakeGoogleHttp();
            $started = false;
            $duringUpload = static function ($method, $url, $args) use ($http, &$started, $write, $points, $parent, $child) {
                if ($method === 'PUT' && !$started) {
                    $started = $write->invoke($points, $child, [
                        'restore_id' => $child, 'snapshot_mode' => 'incremental', 'base_restore_id' => $parent,
                    ]);
                }
                return $http($method, $url, $args);
            };
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'folder',
            ]);
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $settings,
                new GoogleDriveClient($settings, $duringUpload));
            $result = $manager->handleRestorePointCreated($this->restorePointResult($directory));
            self::assertTrue($started);
            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileExists($directory . '/manifest.json');
            self::assertSame(ScheduledTransferQueue::destination($settings), ScheduledTransferQueue::deferredParents()[$parent]);
            self::assertTrue($points->deleteById($child)['ok']);
            delete_option(ScheduledTransferQueue::DEFERRED_PARENTS);
        }

        public function testGoogleOnlyModeDeletesLocalRestorePointAfterVerifiedUpload(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $directory = $this->writeRestorePoint($storage, 'restore-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );

            $result = $manager->handleRestorePointCreated($this->restorePointResult($directory));
            $recent = $manager->mergeRestorePoints([], 8);

            self::assertSame('uploaded', $result['remote_status']);
            self::assertFileDoesNotExist($directory . '/manifest.json');
            self::assertFalse($result['local_exists']);
            self::assertSame('google', $recent[0]['storage_provider']);
            self::assertFalse($recent[0]['local_exists']);
            self::assertSame('zip', $recent[0]['archive_format']);
            self::assertNotEmpty($recent[0]['archive_google_file_id']);
        }

        public function testGoogleOnlyModeKeepsLocalRestorePointWhenRemoteVerificationFails(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $directory = $this->writeRestorePoint($storage, 'restore-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp(false, false, true))
            );

            $result = $manager->handleRestorePointCreated($this->restorePointResult($directory));

            self::assertSame('failed', $result['remote_status']);
            self::assertFileExists($directory . '/manifest.json');
            self::assertStringContainsString('file not found', (string) ($result['storage_message'] ?? ''));
        }

        public function testRestorePointUploadFailureKeepsLocalCopy(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $directory = $this->writeRestorePoint($storage, 'restore-20260628-010203-abcdef0123456789abcdef0123456789');
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp(true))
            );

            $result = $manager->handleRestorePointCreated($this->restorePointResult($directory));

            self::assertSame('failed', $result['remote_status']);
            self::assertDirectoryExists($directory);
            self::assertFileExists($directory . '/manifest.json');
        }

        public function testFailedDatabasePublicationRollsBackBothLocalSources(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'both']),
                new GoogleDriveSettings(), new GoogleDriveClient(new GoogleDriveSettings(), $this->fakeGoogleHttp()));
            $local = $this->writeRestorePoint($storage, 'restore-20260628-010203-' . str_repeat('a', 32));
            $incoming = dirname($local) . '/.restore-download-test';
            mkdir($incoming);
            file_put_contents($incoming . '/manifest.json', 'new');
            $target = $this->baseDir . '/old.zip';
            $alternate = $this->baseDir . '/old.json';
            file_put_contents($target, 'original database');
            file_put_contents($alternate, 'alternate database');
            $original = file_get_contents($local . '/manifest.json');
            $publish = new \ReflectionMethod($manager, 'publishRestoreDownload');
            if (PHP_VERSION_ID < 80100) {
                $publish->setAccessible(true);
            }
            // Moving the original directory also moves this deliberately misplaced staging file.
            $database = $local . '/incoming.zip';
            file_put_contents($database, 'replacement database');
            $result = $publish->invoke($manager, $incoming, $local, $database, $target, $alternate);
            self::assertFalse($result['ok']);
            self::assertSame($original, file_get_contents($local . '/manifest.json'));
            self::assertSame('original database', file_get_contents($target));
            self::assertSame('alternate database', file_get_contents($alternate));
            self::assertSame('new', file_get_contents($incoming . '/manifest.json'));
            self::assertSame([], glob(dirname($local) . '/.restore-previous-*'));
        }

        public function testGoogleRestorePointSourceChecksAndStagesGoogleCopy(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $restoreId = 'restore-20260628-010203-abcdef0123456789abcdef0123456789';
            $directory = $this->writeRestorePoint($storage, $restoreId);
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_GOOGLE]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );
            $manager->handleRestorePointCreated($this->restorePointResult($directory));

            $result = $manager->ensureRestorePointLocalFromSource($restoreId, 'google', false);

            self::assertTrue($result['ok']);
            self::assertSame('google', $result['source']);
            self::assertFileExists($directory . '/manifest.json');
            self::assertSame('restore-data', (string) file_get_contents($directory . '/files/wp-content/example.txt'));
        }

        public function testLegacyGoogleRestoreRequiresAnAuthenticatedManifestBeforePublishing(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $restoreId = 'restore-20260628-010203-abcdef0123456789abcdef0123456789';
            $directory = $this->writeRestorePoint($storage, $restoreId, false);
            $google = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_BOTH]),
                $google,
                new GoogleDriveClient($google, $this->fakeGoogleHttp())
            );
            self::assertSame('failed', $manager->handleRestorePointCreated($this->restorePointResult($directory))['remote_status']);
            // Seed an old unsigned archive directly, bypassing the current upload guard.
            $upload = new \ReflectionMethod($manager, 'uploadRestorePointArchive');
            $upload->setAccessible(true);
            $entry = $upload->invoke($manager, $directory, $restoreId, 'root-folder');
            self::assertTrue($entry['ok']);
            $entry['restore_id'] = $restoreId;
            $entry['archive_format'] = 'zip';
            $write = new \ReflectionMethod($manager, 'writeCatalog');
            $write->setAccessible(true);
            self::assertTrue($write->invoke($manager, ['restore_points' => [$restoreId => $entry], 'database_backups' => []]));
            file_put_contents($directory . '/manifest.json', 'existing local manifest');
            $result = $manager->ensureRestorePointLocalFromSource($restoreId, 'google', false);
            self::assertFalse($result['ok']);
            self::assertStringContainsString('could not be authenticated', $result['message']);
            self::assertSame('existing local manifest', file_get_contents($directory . '/manifest.json'));
            self::assertSame([], glob(dirname($directory) . '/.restore-download-*'));
        }

        public function testGoogleRestorePointSourceDoesNotReplaceLocalCopyWhenRemoteFileIsMissing(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $restoreId = 'restore-20260628-010203-abcdef0123456789abcdef0123456789';
            $directory = $this->writeRestorePoint($storage, $restoreId);
            $googleSettings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token',
                'root_folder_id' => 'root-folder',
            ]);
            $manager = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_BOTH]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp())
            );
            $manager->handleRestorePointCreated($this->restorePointResult($directory));
            file_put_contents($directory . '/manifest.json', 'local-copy');

            $blocked = new BackupStorageManager(
                $storage,
                new BackupStorageSettings(['mode' => BackupStorageSettings::MODE_BOTH]),
                $googleSettings,
                new GoogleDriveClient($googleSettings, $this->fakeGoogleHttp(false, false, true))
            );
            $result = $blocked->ensureRestorePointLocalFromSource($restoreId, 'google', false);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('file not found', (string) ($result['message'] ?? ''));
            self::assertSame('local-copy', file_get_contents($directory . '/manifest.json'));
        }

        public function testRestoreArchiveExtractionLimitsRejectBombShapedMetadata(): void
        {
            $method = new \ReflectionMethod(BackupStorageManager::class, 'restorePointArchiveLimitError');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame(
                'Google Drive restore point archive exceeds the allowed compression ratio.',
                $method->invoke(null, 1, 2147483649, 1)
            );
            self::assertSame(
                'Google Drive restore point archive exceeds the allowed compression ratio.',
                $method->invoke(null, 1, 104857600, 1024)
            );
            self::assertSame(
                'Google Drive restore point archive contains an invalid file count.',
                $method->invoke(null, 100001, 0, 0)
            );
            self::assertSame('', $method->invoke(null, 95000, 2147483649, 1073741824));
            self::assertStringContainsString('total size', $method->invoke(null, 2, 21474836481, 21474836480));
        }

        public function testRestoreArchivePreflightRejectsHighlyCompressedZip(): void
        {
            if (!class_exists('\ZipArchive')) {
                self::markTestSkipped('ZipArchive is required for archive preflight coverage.');
            }

            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $archivePath = $this->baseDir . '/compressed.zip';
            $archive = new \ZipArchive();
            self::assertTrue($archive->open($archivePath, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) === true);
            self::assertTrue($archive->addFromString('files/repeated.txt', str_repeat('A', 1048576)));
            self::assertTrue($archive->close());

            $manager = new BackupStorageManager($storage);
            $method = new \ReflectionMethod(BackupStorageManager::class, 'restorePointArchiveValidationError');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $archive = new \ZipArchive();
            self::assertTrue($archive->open($archivePath) === true);
            try {
                self::assertSame(
                    'Google Drive restore point archive exceeds the allowed compression ratio.',
                    $method->invoke($manager, $archive)
                );
            } finally {
                $archive->close();
            }
        }

        private function writeBackupFile(FileStorage $storage, string $backupId): string
        {
            $path = $storage->baseDir() . '/db-backups/' . $backupId . '.json';
            file_put_contents($path, json_encode([
                'backup_id' => $backupId,
                'created_at' => '2026-06-28T01:02:03+00:00',
            ]) . "\n");

            return $path;
        }

        private function writeRestorePoint(FileStorage $storage, string $restoreId, bool $signed = true): string
        {
            $directory = $storage->baseDir() . '/restore-points/' . $restoreId;
            mkdir($directory . '/files/wp-content', 0755, true);
            $manifest = [
                'format' => 'shieldx-restore-point-v1',
                'restore_id' => $restoreId,
                'created_at' => '2026-06-28T01:02:03+00:00',
                'reason' => 'unit_test',
                'files_count' => 1,
                'files' => [[
                    'backup_path' => 'wp-content/example.txt',
                    'existed' => true,
                    'hash' => hash('sha256', 'restore-data'),
                    'relative_path' => 'wp-content/example.txt',
                    'size' => strlen('restore-data'),
                ]],
                'hashes_count' => 1,
                'indexed_files_count' => 1,
                'bytes_exported' => 12,
                'snapshot_scope' => 'full_site',
                'snapshot_mode' => 'full',
            ];
            if ($signed) {
                ksort($manifest);
                $manifest['manifest_hmac'] = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), wp_salt('secure_auth'));
            }
            file_put_contents($directory . '/manifest.json', json_encode($manifest) . "\n");
            file_put_contents($directory . '/files/wp-content/example.txt', 'restore-data');

            return $directory;
        }

        /**
         * @return array<string,mixed>
         */
        private function backupResult(string $path): array
        {
            return [
                'ok' => true,
                'message' => 'Database backup created.',
                'backup_id' => 'db-20260628-010203-abcdef0123456789abcdef0123456789',
                'path' => $path,
                'created_at' => '2026-06-28T01:02:03+00:00',
                'tables' => 3,
                'rows_exported' => 20,
                'size' => is_file($path) ? (int) filesize($path) : 0,
            ];
        }

        /**
         * @return array<string,mixed>
         */
        private function restorePointResult(string $directory): array
        {
            return [
                'ok' => true,
                'message' => 'Restore point created.',
                'restore_id' => basename($directory),
                'path' => $directory,
                'files' => 1,
                'bytes_exported' => 12,
                'database_backup_id' => '',
                'truncated' => false,
            ];
        }

        private function fakeGoogleHttp(bool $failUpload = false, bool $objectHeaders = false, bool $missingRemoteFile = false): callable
        {
            $folderCounter = 0;
            $fileCounter = 0;
            $uploaded = [];

            return static function (string $method, string $url, array $args = []) use (&$folderCounter, &$fileCounter, &$uploaded, $failUpload, $objectHeaders, $missingRemoteFile): array {
                if (strpos($url, 'oauth2.googleapis.com/token') !== false) {
                    return ['code' => 200, 'body' => '{"access_token":"access-token"}'];
                }

                if ($method === 'GET' && strpos($url, '/drive/v3/files?') !== false) {
                    return ['code' => 200, 'body' => '{"files":[]}'];
                }

                if ($method === 'GET' && preg_match('#/drive/v3/files/([^?]+)\?fields=#', $url, $matches)) {
                    if ($missingRemoteFile) {
                        return ['code' => 404, 'body' => '{"error":{"message":"file not found"}}'];
                    }

                    $fileId = rawurldecode($matches[1]);
                    $body = $uploaded[$fileId] ?? '';
                    $size = strlen($body);
                    $md5 = $body !== '' ? md5($body) : '';

                    return ['code' => 200, 'body' => '{"id":"' . $fileId . '","name":"remote","size":' . $size . ',"md5Checksum":"' . $md5 . '","sha256Checksum":"' . hash('sha256', $body) . '","trashed":false}'];
                }

                if ($method === 'GET' && preg_match('#/drive/v3/files/([^?]+)\?alt=media#', $url, $matches)) {
                    if ($missingRemoteFile) {
                        return ['code' => 404, 'body' => '{"error":{"message":"file not found"}}'];
                    }

                    $fileId = rawurldecode($matches[1]);

                    return ['code' => 200, 'body' => $uploaded[$fileId] ?? ('google-download-' . $fileId)];
                }

                if ($method === 'POST' && strpos($url, '/drive/v3/files?fields=id,name') !== false) {
                    $folderCounter++;

                    $folder = json_decode($args['body'], true);
                    return ['code' => 200, 'body' => json_encode(['id' => 'folder-' . $folderCounter, 'name' => $folder['name']])];
                }

                if ($method === 'POST' && strpos($url, '/upload/drive/v3/files') !== false) {
                    $headers = ['Location' => 'https://www.googleapis.com/upload/drive/v3/session-' . $fileCounter];

                    return [
                        'code' => 200,
                        'body' => '',
                        'headers' => $objectHeaders ? new \ArrayObject($headers) : $headers,
                    ];
                }

                if ($method === 'PUT' && strpos($url, 'https://www.googleapis.com/upload/drive/v3/') === 0) {
                    if ($failUpload) {
                        return ['code' => 403, 'body' => '{"error":{"message":"quota exceeded"}}'];
                    }
                    $fileCounter++;
                    $fileId = 'file-' . $fileCounter;
                    $body = (string) ($args['body'] ?? '');
                    $uploaded[$fileId] = $body;
                    $size = strlen($body);
                    $md5 = md5($body);

                    return ['code' => 200, 'body' => '{"id":"' . $fileId . '","name":"backup.json","size":' . $size . ',"md5Checksum":"' . $md5 . '"}'];
                }

                return ['code' => 500, 'body' => '{"error":"unexpected"}'];
            };
        }

        /** Issues 1317 and 1330: a Drive-only backup without a date was listed as the oldest one, or not at all. */
        public function testDriveOnlyBackupsWithoutAStoredDateUseTheDateInTheirId(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $entries = [];
            for ($day = 1; $day <= 28; $day++) {
                foreach (['01', '02'] as $month) {
                    $id = sprintf('db-2026%s%02d-010203-%032x', $month, $day, $day);
                    // 2.7.12 stored an empty date for some backups.
                    $entries[$id] = ['backup_id' => $id, 'created_at' => $month === '02' ? '' : '2026-01-' . sprintf('%02d', $day) . 'T01:02:03+00:00', 'google_file_id' => 'f' . $id];
                }
            }
            $manager = new BackupStorageManager($storage);
            $this->saveCatalog($manager, $entries);
            $list = $manager->mergeDatabaseBackups([], 50);
            self::assertCount(50, $list);
            self::assertSame(sprintf('db-20260228-010203-%032x', 28), $list[0]['backup_id']);
            self::assertSame('2026-02-28T01:02:03+00:00', $list[0]['created_at']);
            self::assertSame('2026-01-28T01:02:03+00:00', $list[28]['created_at']);
            self::assertSame('', \ShieldX\Maintenance\DatabaseBackupManager::createdAtFromId('db-20261340-010203-' . str_repeat('a', 32)));

            $state = new \ReflectionMethod(\ShieldX\Maintenance\DatabaseBackupManager::class, 'publicProgressiveBackupState');
            if (PHP_VERSION_ID < 80100) {
                $state->setAccessible(true);
            }
            $job = ['status' => 'completed', 'backup_id' => array_key_last($entries), 'created_at' => '2026-02-28T01:02:09+00:00'];
            self::assertSame($job['created_at'], $state->invoke(new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage), $job)['created_at']);
        }

        /** @dataProvider restoredDownloads */
        public function testRestoreRemovesItsDownloadOnlyWhileDriveStillHoldsTheBackup(string $mode, bool $missing, bool $changed, bool $kept): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $id = 'db-20260628-010203-abcdef0123456789abcdef0123456789';
            $path = $this->writeBackupFile($storage, $id);
            $bytes = (string) file_get_contents($path);
            $google = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'root-folder']);
            $http = $this->fakeGoogleHttp();
            $gone = false;
            $drive = new GoogleDriveClient($google, static function ($method, $url, $args) use ($http, &$gone) {
                return $gone && $method === 'GET' && strpos($url, '?fields=') !== false
                    ? ['code' => 404, 'body' => '{"error":{"message":"file not found"}}'] : $http($method, $url, $args);
            });
            $manager = new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google']), $google, $drive);
            self::assertSame('uploaded', $manager->handleDatabaseBackupCreated($this->backupResult($path))['remote_status']);
            file_put_contents($path, $changed ? $bytes . ' ' : $bytes);
            $gone = $missing;

            (new BackupStorageManager($storage, new BackupStorageSettings(['mode' => $mode]), $google, $drive))->retireDownloadedDatabaseBackup($path);
            self::assertSame($kept, is_file($path));
        }

        public static function restoredDownloads(): array
        {
            return [
                'issue 1329: Drive only' => ['google', false, false, false],
                'also kept locally by policy' => ['both', false, false, true],
                'local policy' => ['local', false, false, true],
                'missing on Drive' => ['google', true, false, true],
                'other bytes' => ['google', false, true, true],
            ];
        }

        public function testABackupThatDriveDoesNotListIsNeverRemoved(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $path = $this->writeBackupFile($storage, 'db-20260628-010203-abcdef0123456789abcdef0123456789');
            (new BackupStorageManager($storage, new BackupStorageSettings(['mode' => 'google'])))->retireDownloadedDatabaseBackup($path);
            self::assertFileExists($path);
        }

        private function saveCatalog(BackupStorageManager $manager, array $entries): void
        {
            $update = new \ReflectionMethod($manager, 'updateCatalogLocked');
            if (PHP_VERSION_ID < 80100) {
                $update->setAccessible(true);
            }
            self::assertTrue($update->invoke($manager, static function (array &$catalog) use ($entries): bool {
                $catalog['database_backups'] = $entries;
                return true;
            }));
        }
    }
}
