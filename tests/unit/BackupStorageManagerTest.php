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
                    return ['code' => 200, 'body' => '{"id":"created-folder","name":"folder"}'];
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

        public function testV2RestorePointUploadsIndependentPartsAndCanBeDownloaded(): void
        {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $restoreId = 'restore-20260628-010203-abcdef0123456789abcdef0123456789';
            $directory = $storage->baseDir() . '/restore-points/' . $restoreId;
            mkdir($directory . '/files/wp-content', 0755, true);
            file_put_contents($directory . '/files/wp-content/example.txt', 'v2-restore-data');
            file_put_contents($directory . '/manifest.json', json_encode([
                'format' => 'shieldx-restore-point-v2',
                'format_version' => 2,
                'restore_id' => $restoreId,
                'created_at' => '2026-06-28T01:02:03+00:00',
                'reason' => 'unit_test_v2',
                'files_count' => 1,
                'hashes_count' => 1,
                'indexed_files_count' => 1,
                'bytes_exported' => 15,
                'snapshot_scope' => 'full_site',
                'snapshot_mode' => 'full',
            ], JSON_UNESCAPED_SLASHES) . "\n");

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
            self::assertSame('parts-v2', $recent[0]['archive_format']);
            self::assertSame('', $recent[0]['archive_google_file_id']);
            self::assertSame(2, $recent[0]['files_count']);
            self::assertNotEmpty($recent[0]['files']);

            $downloaded = $manager->ensureRestorePointLocalFromSource($restoreId, 'google', false);
            self::assertTrue($downloaded['ok'], (string) ($downloaded['message'] ?? ''));
            self::assertSame('v2-restore-data', (string) file_get_contents($directory . '/files/wp-content/example.txt'));
        }

        public function testV2DatabaseBackupUploadsIndependentPartsAndCanBeRebuilt(): void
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
            self::assertTrue($zip->addFromString($backupId . '.json', json_encode([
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
            ], JSON_UNESCAPED_SLASHES)));
            self::assertTrue($zip->addFromString('parts/table-000000-page-000000000001.json', $page));
            self::assertTrue($zip->close());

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

            $catalogPath = $storage->baseDir() . '/remote-storage/google-drive-catalog.json';
            $catalog = json_decode((string) file_get_contents($catalogPath), true);
            self::assertIsArray($catalog);
            $entry = $catalog['database_backups'][$backupId] ?? [];
            self::assertIsArray($entry);
            self::assertSame('parts-v2', $entry['archive_format'] ?? '');
            self::assertSame('', $entry['google_file_id'] ?? '');
            self::assertSame(2, $entry['files_count'] ?? 0);

            self::assertTrue($manager->ensureDatabaseBackupLocal($backupId));
            self::assertFileExists($path);
            $rebuilt = new \ZipArchive();
            self::assertTrue($rebuilt->open($path) === true);
            self::assertNotFalse($rebuilt->getFromName($backupId . '.json'));
            self::assertSame($page, $rebuilt->getFromName('parts/table-000000-page-000000000001.json'));
            self::assertTrue($rebuilt->close());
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
                '',
                $method->invoke(null, 100001, 0, 0)
            );
            self::assertSame('', $method->invoke(null, 100001, 2147483649, 1073741824));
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

        private function writeRestorePoint(FileStorage $storage, string $restoreId): string
        {
            $directory = $storage->baseDir() . '/restore-points/' . $restoreId;
            mkdir($directory . '/files/wp-content', 0755, true);
            file_put_contents($directory . '/manifest.json', json_encode([
                'restore_id' => $restoreId,
                'created_at' => '2026-06-28T01:02:03+00:00',
                'reason' => 'unit_test',
                'files_count' => 1,
                'hashes_count' => 1,
                'indexed_files_count' => 1,
                'bytes_exported' => 12,
                'snapshot_scope' => 'full_site',
                'snapshot_mode' => 'full',
            ]) . "\n");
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

                    return ['code' => 200, 'body' => '{"id":"' . $fileId . '","name":"remote","size":' . $size . ',"md5Checksum":"' . $md5 . '","trashed":false}'];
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

                    return ['code' => 200, 'body' => '{"id":"folder-' . $folderCounter . '","name":"folder"}'];
                }

                if ($method === 'POST' && strpos($url, '/upload/drive/v3/files') !== false) {
                    $headers = ['Location' => 'https://upload.example.test/session-' . $fileCounter];

                    return [
                        'code' => 200,
                        'body' => '',
                        'headers' => $objectHeaders ? new \ArrayObject($headers) : $headers,
                    ];
                }

                if ($method === 'PUT' && strpos($url, 'https://upload.example.test/') === 0) {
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
    }
}
