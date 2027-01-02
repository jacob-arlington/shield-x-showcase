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

            $before = file_get_contents($catalogPath);
            self::assertSame('unavailable', $fresh->integrityMetadata('db-20260628-010203-abcdef0123456789abcdef0123456789', false));
            self::assertSame($before, file_get_contents($catalogPath));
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

        /**
         * Issue 1423: up to 2.7.16 a point with only a few files was recorded as full. It is not a copy of the site.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testASmallOldDrivePointIsNotACopyWithoutTheOutsideFolders(): void
        {
            if (!function_exists('wp_get_upload_dir')) {
                eval('function wp_get_upload_dir() { return ["basedir" => $GLOBALS["shieldx_test_uploads"]]; }');
            }
            $GLOBALS['shieldx_test_uploads'] = $this->baseDir . '-uploads';
            mkdir($GLOBALS['shieldx_test_uploads'], 0700, true);
            try {
                $outside = \ShieldX\Maintenance\RestorePointManager::foldersOutsideSite();
                self::assertCount(1, $outside);
                $storage = new FileStorage($this->baseDir);
                $storage->ensure();
                $manager = $this->driveManager($storage);
                $write = new \ReflectionMethod($manager, 'writeCatalog');
                if (PHP_VERSION_ID < 80100) {
                    $write->setAccessible(true);
                }
                $points = [];
                foreach (['5' => 5, 'many' => 3000] as $key => $count) {
                    $id = 'restore-20260628-010203-' . str_repeat($key === 'many' ? 'a' : 'b', 32);
                    $points[$id] = ['restore_id' => $id, 'snapshot_scope' => 'full_site', 'indexed_files_count' => $count, 'files_count' => $count, 'created_at' => gmdate('c')];
                }
                self::assertTrue($write->invoke($manager, ['restore_points' => $points, 'database_backups' => []]));
                foreach ($manager->mergeRestorePoints([], 8) as $point) {
                    $few = $point['indexed_files_count'] === 5;
                    self::assertSame('important_files', $point['snapshot_scope']);
                    self::assertSame($few ? [] : $outside, $point['folders_outside']);
                    self::assertSame($few, strpos(\ShieldX\Maintenance\RestorePointManager::coverageNotice($point), 'does not contain all site files') !== false);
                }
            } finally {
                rmdir($GLOBALS['shieldx_test_uploads']);
            }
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

        public static function driveOutages(): array
        {
            return [
                'sign-in revoked' => ['signin', 'Token has been expired or revoked.'],
                'Drive full' => ['quota', "The user's Drive storage quota has been exceeded."],
                'Google down' => ['down', 'Backend Error'],
            ];
        }

        /**
         * Issues 1449 and 1466: ten scheduled runs during an outage keep one chain, show the real reason,
         * and are uploaded oldest first when Drive returns.
         *
         * @dataProvider driveOutages
         */
        public function testTenRunsDuringADriveOutageKeepOneChainAndUploadInOrder(string $outage, string $reason): void
        {
            BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
            $google = GoogleDriveSettings::fromWordPress();
            self::assertTrue($google->saveConnected('fixture', 'a@example.test', 'root-folder'));
            $storage = new FileStorage($this->baseDir);
            $http = $this->fakeGoogleHttp();
            $active = '';
            $gone = '';
            $answer = static function (int $code, string $reason, string $message): array {
                return ['code' => $code, 'body' => json_encode(['error' => ['code' => $code, 'message' => $message, 'errors' => [['reason' => $reason]]]])];
            };
            $client = static function (string $method, string $url, array $args) use ($http, $answer, &$active, &$gone, $reason): array {
                if ($active === 'signin') {
                    return strpos($url, '/token') !== false ? ['code' => 400, 'body' => json_encode(['error' => 'invalid_grant', 'error_description' => $reason])]
                        : $answer(401, 'authError', $reason);
                }
                if ($active === 'down' || ($active === 'quota' && $method !== 'GET' && strpos($url, '/upload/') !== false)) {
                    return $answer($active === 'down' ? 500 : 403, $active === 'down' ? 'backendError' : 'storageQuotaExceeded', $reason);
                }
                if ($gone !== '' && strpos($url, '/files/' . $gone . '?') !== false) {
                    return $answer(404, 'notFound', 'File not found.');
                }
                return $http($method, $url, $args);
            };
            $hook = \ShieldX\Maintenance\ScheduledRestorePointRunner::HOOK;
            $manager = static function () use ($storage, $client): BackupStorageManager {
                $google = GoogleDriveSettings::fromWordPress();
                return new BackupStorageManager($storage, BackupStorageSettings::fromWordPress(), $google, new GoogleDriveClient($google, $client));
            };
            $destination = ScheduledTransferQueue::destination();
            $points = [];
            $id = static function (int $number): string {
                return sprintf('restore-20260628-01%02d03-%032x', $number, 100 - $number);
            };
            $deliver = static function (string $point) use ($manager, $destination, &$points): array {
                return $manager()->deliverScheduled($point, $points[$point], $destination);
            };
            $points[$id(0)] = $this->partsPoint($storage, $id(0), 1, '', false);
            self::assertSame('uploaded', $deliver($id(0))['remote_status']);
            self::assertTrue($manager()->scheduledBaseAvailable($id(0)));

            $active = $outage;
            for ($run = 1; $run <= 10; ++$run) {
                self::assertTrue($manager()->scheduledBaseAvailable($id($run - 1)), 'Run ' . $run . ' keeps its baseline.');
                self::assertTrue($manager()->newPointCanUseBase($id($run - 1)));
                $points[$id($run)] = $this->partsPoint($storage, $id($run), 1, $id($run - 1), false);
                $result = $deliver($id($run));
                self::assertNotSame('uploaded', $result['remote_status']);
                self::assertStringContainsString($reason, $result['storage_message'], 'Run ' . $run);
                self::assertStringContainsString($reason, GoogleDriveSettings::fromWordPress()->all()['last_error']);
                self::assertTrue(ScheduledTransferQueue::captured($hook, $id($run), $result));
            }
            self::assertCount(10, ScheduledTransferQueue::pending($hook));

            // Drive returns. Only the first point is due. A failed retry of 2.8.4 can have moved it to the end of the queue.
            $active = '';
            $queue = get_option($hook . '_transfers');
            $first = ['due' => time() - 1] + $queue['pending'][$id(1)];
            unset($queue['pending'][$id(1)]);
            $queue['pending'][$id(1)] = $first;
            foreach ($queue['pending'] as $point => $item) {
                $queue['pending'][$point]['due'] = $point === $id(1) ? time() - 1 : time() + 20000;
            }
            update_option($hook . '_transfers', $queue, false);
            $sent = [];
            for ($run = 1; $run <= 10; ++$run) {
                $result = ScheduledTransferQueue::retry($hook, $deliver, '', true);
                self::assertSame('completed', $result['status'], $result['message'] ?? '');
                $sent[] = $result['restore_id'];
            }
            self::assertSame(array_map($id, range(1, 10)), $sent);
            self::assertSame([], ScheduledTransferQueue::pending($hook));
            self::assertSame('', GoogleDriveSettings::fromWordPress()->all()['last_error']);

            // A parent that Drive confirms as deleted is still reported as such, and the next run is a full copy.
            $files = $this->driveCatalog($storage)['restore_points'][$id(10)];
            $gone = (string) ($files['archive_google_file_id'] ?: $files['files'][0]['google_file_id']);
            $points[$id(11)] = $this->partsPoint($storage, $id(11), 1, $id(10), false);
            $result = $deliver($id(11));
            self::assertStringContainsString('incremental parent could not be verified', $result['storage_message']);
            self::assertTrue($result['waiting_for_parent']);
            self::assertTrue(ScheduledTransferQueue::captured($hook, $id(11), $result));
            self::assertFalse($manager()->scheduledBaseAvailable($id(11)));

            delete_transient('shieldx_unsendable_' . $id(11));
            foreach ([$hook . '_transfers', BackupStorageSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME] as $option) {
                delete_option($option);
            }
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

        /** @var FakeDrive */
        private $drive;

        private function driveManager(FileStorage $storage, string $mode = BackupStorageSettings::MODE_BOTH): BackupStorageManager
        {
            require_once dirname(__DIR__) . '/fixtures/FakeDrive.php';
            $this->drive = $this->drive ?? new FakeDrive();
            $google = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token', 'root_folder_id' => 'root-folder']);

            return new BackupStorageManager($storage, new BackupStorageSettings(['mode' => $mode]), $google, new GoogleDriveClient($google, $this->drive));
        }

        /**
         * Writes a signed v2 restore point that is sent file by file, with its own database backup.
         *
         * @return array<string,mixed>
         */
        private function partsPoint(FileStorage $storage, string $restoreId, int $count = 6, string $parent = '', bool $database = true, array $extra = []): array
        {
            $storage->ensure();
            $directory = $storage->baseDir() . '/restore-points/' . $restoreId;
            mkdir($directory . '/files', 0755, true);
            $files = [];
            for ($i = 0; $i < $count; ++$i) {
                $body = $restoreId . ' file ' . $i;
                file_put_contents($directory . '/files/f' . $i . '.txt', $body);
                $files[] = ['backup_path' => 'f' . $i . '.txt', 'existed' => true, 'hash' => hash('sha256', $body), 'relative_path' => 'f' . $i . '.txt', 'size' => strlen($body)];
            }
            $databaseId = $database ? 'db-20260628-010203-' . md5($restoreId) : '';
            $manifest = ['format' => 'shieldx-restore-point-v2', 'format_version' => 2, 'restore_id' => $restoreId, 'created_at' => '2026-06-28T01:02:03+00:00',
                'reason' => 'unit_test', 'files_count' => $count, 'files' => $files, 'hashes_count' => $count, 'indexed_files_count' => $count, 'bytes_exported' => 1,
                'snapshot_scope' => 'full_site', 'snapshot_mode' => $parent === '' ? 'full' : 'incremental', 'base_restore_id' => $parent,
                'include_database' => $database, 'database_backup' => $database ? ['backup_id' => $databaseId, 'ok' => true] : []];
            $manifest = $extra + $manifest;
            ksort($manifest);
            $manifest['manifest_hmac'] = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), wp_salt('secure_auth'));
            file_put_contents($directory . '/manifest.json', json_encode($manifest, JSON_UNESCAPED_SLASHES) . "\n");
            file_put_contents($directory . '/remote-upload.json', '{}');
            if ($database) {
                $page = json_encode([['ID' => 1, 'post_title' => $restoreId]], JSON_UNESCAPED_SLASHES) . "\n";
                $dump = ['backup_id' => $databaseId, 'format' => 'shieldx-db-json-v2', 'format_version' => 2, 'row_export_mode' => 'complete',
                    'tables' => [['name' => 'wp_posts', 'create_sql' => 'CREATE TABLE wp_posts (ID bigint, post_title text)', 'rows_exported' => 1,
                        'pages' => [['path' => 'parts/table-000000-page-000000000001.json', 'rows' => 1, 'bytes' => strlen($page), 'sha256' => hash('sha256', $page)]]]],
                    'table_count' => 1, 'rows_exported' => 1, 'truncated_tables' => 0];
                $dump['signature'] = ['alg' => 'hmac-sha256-stream-v1', 'value' => hash_hmac('sha256', wp_json_encode($dump, JSON_UNESCAPED_SLASHES),
                    hash('sha256', wp_salt('auth') . '|shieldx-db-backup|' . $storage->baseDir(), true))];
                $path = $storage->baseDir() . '/db-backups/' . $databaseId . '.zip';
                $zip = new \ZipArchive();
                $zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE);
                $zip->addFromString($databaseId . '.json', json_encode($dump, JSON_UNESCAPED_SLASHES));
                $zip->addFromString('parts/table-000000-page-000000000001.json', $page);
                $zip->close();
                file_put_contents(dirname($path) . '/.remote-upload-' . $databaseId . '.json', '{}');
            }

            return ['ok' => true, 'restore_id' => $restoreId, 'path' => $directory, 'files' => $count, 'bytes_exported' => 1, 'database_backup_id' => $databaseId, 'truncated' => false];
        }

        private function pointId(string $letter): string
        {
            return 'restore-20260628-010203-' . str_repeat($letter, 32);
        }

        /** @return array<string,mixed> */
        private function driveCatalog(FileStorage $storage): array
        {
            return (array) json_decode((string) file_get_contents($storage->baseDir() . '/remote-storage/google-drive-catalog.json'), true);
        }

        public static function uploadStops(): array
        {
            return ['database folder' => ['folder'], 'database file' => ['database'], 'final check' => ['check'], 'timeout in the final check' => ['timeout'], 'token expired' => ['token']];
        }

        /**
         * Issue 1389: a stop after the last site file must not send that file again or delete it.
         *
         * @dataProvider uploadStops
         */
        public function testStoppedPartUploadContinuesWithoutSendingFinishedFilesAgain(string $stop): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'));
            $manager = $this->driveManager($storage);
            $checks = 0;
            $this->drive->fail = function (string $method, string $path, array $query, array $args) use ($stop, &$checks) {
                $sent = count($this->drive->uploaded);
                if ($stop === 'folder' && $method === 'POST' && $path === '/drive/v3/files' && strpos((string) $args['body'], '"database"') !== false) {
                    return FakeDrive::outage();
                }
                if ($stop === 'database' && $method === 'POST' && $path !== '/drive/v3/files' && $sent === 8) {
                    return FakeDrive::outage();
                }
                if ($stop === 'token' && $sent === 8 && $path !== '/token') {
                    return FakeDrive::expiredToken();
                }
                if (in_array($stop, ['check', 'timeout'], true) && $method === 'GET' && strpos($path, '/drive/v3/files/file-') === 0 && $sent === 9 && ++$checks > 3) {
                    if ($stop === 'timeout') {
                        throw new \RuntimeException('Operation timed out');
                    }
                    return FakeDrive::outage();
                }
                return null;
            };
            $first = $manager->handleRestorePointCreated($point);
            self::assertSame('paused', $first['remote_status'], (string) ($first['storage_message'] ?? ''));
            self::assertGreaterThanOrEqual(7, count($this->drive->uploaded));
            self::assertSame([], $this->drive->deleted);

            $this->drive->fail = null;
            $second = $this->driveManager($storage)->handleRestorePointCreated($point);

            self::assertSame('uploaded', $second['remote_status'], (string) ($second['storage_message'] ?? ''));
            self::assertSame(9, count($this->drive->uploaded), implode(' ', $this->drive->uploaded));
            self::assertSame(9, count($this->drive->names()));
            self::assertSame([], $this->drive->deleted);
            // The upload record is only removed when the catalog has the backup.
            self::assertFileDoesNotExist($point['path'] . '/remote-upload.json');
            self::assertDirectoryDoesNotExist($point['path'] . '/remote-upload-parts');
            self::assertArrayHasKey($point['restore_id'], $this->driveCatalog($storage)['restore_points']);
        }

        /** Issue 1389: a file that reached Drive just before the stop, without a record, is adopted and not sent twice. */
        public function testUploadAdoptsACopyThatAStoppedRequestDidNotRecord(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), 4, '', false);
            $manager = $this->driveManager($storage);
            $real = null;
            $this->drive->fail = function (string $method, string $path) use (&$real) {
                if (!$real && $method === 'PUT' && count($this->drive->uploaded) === 2) {
                    $real = true;
                    $session = (function () {
                        return end($this->sessions);
                    })->call($this->drive);
                    $source = $this->baseDir . '/restore-points/' . $this->pointId('a') . '/files/' . $session['name'];
                    $this->drive->put($session['name'], $session['parent'], (string) file_get_contents(is_file($source) ? $source : dirname($source, 2) . '/' . $session['name']));
                }
                if ($real) {
                    throw new \RuntimeException('Operation timed out');
                }
                return null;
            };
            self::assertSame('paused', $manager->handleRestorePointCreated($point)['remote_status']);
            $this->drive->fail = null;
            self::assertSame('uploaded', $this->driveManager($storage)->handleRestorePointCreated($point)['remote_status']);
            self::assertSame(5, count($this->drive->uploaded), implode(' ', $this->drive->uploaded));
            self::assertSame(array_values(array_unique($this->drive->names())), $this->drive->names());
        }

        /** Issue 1389: the browser sends a large backup in short requests. */
        public function testWeeklyChecksVerifyParentsPairedDatabaseAndRemoteMetadata(): void
        {
            $storage = new FileStorage($this->baseDir);
            $base = $this->partsPoint($storage, $this->pointId('a'));
            $leaf = $this->partsPoint($storage, $this->pointId('b'), 2, $base['restore_id']);
            $db = new \ShieldX\Maintenance\DatabaseBackupManager(null, $storage);
            $manager = new \ShieldX\Maintenance\RestorePointManager($storage, $db);
            $cursor = [];
            for ($i = 0; $i < 50; $i++) {
                $step = $manager->verifyPointIntegrity($leaf['restore_id'], 0.0, $cursor);
                if ($step['status'] !== 'running') {
                    break;
                }
                $cursor = $step['cursor'];
            }
            self::assertGreaterThan(2, $i);
            self::assertSame('verified', $step['status']);
            $drive = $this->driveManager($storage);
            self::assertSame('uploaded', $drive->handleRestorePointCreated($base)['remote_status']);
            self::assertSame('metadata_only', $drive->integrityMetadata($base['restore_id'], true));
            self::assertSame('metadata_only', $drive->integrityMetadata($base['database_backup_id'], false));
            $this->drive->fail = static function () { return FakeDrive::outage(); };
            self::assertSame('unavailable', $drive->integrityMetadata($base['restore_id'], true));
            self::assertSame([], $this->drive->deleted);
            $file = $base['path'] . '/files/f0.txt';
            file_put_contents($file, str_repeat('x', filesize($file)));
            self::assertSame('corrupt', $manager->verifyPointIntegrity($leaf['restore_id'])['status']);
            self::assertFileExists($leaf['path'] . '/manifest.json');
        }

        public function testUploadStepsContinueUntilTheBackupIsComplete(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'));
            $steps = 0;
            do {
                $result = $this->driveManager($storage)->limitStep(0.000001)->handleRestorePointCreated($point);
                $last = $result['upload_done'] ?? 9;
            } while (!empty($result['upload_continues']) && ++$steps < 60);

            self::assertGreaterThan(5, $steps);
            self::assertSame('uploaded', $result['remote_status'], (string) ($result['storage_message'] ?? ''));
            self::assertSame(9, count($this->drive->uploaded));
            self::assertSame([], $this->drive->deleted);
        }

        /** The page shows what is sent while the request that sends it still runs. */
        public function testARunningUploadSavesWhatItHasSent(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'));
            $manager = $this->driveManager($storage);
            $clock = new \ReflectionProperty(BackupStorageManager::class, 'reportedAt');
            if (PHP_VERSION_ID < 80100) {
                $clock->setAccessible(true);
            }
            $seen = [];
            $this->drive->fail = function (string $method) use (&$seen, $clock, $manager) {
                if ($method === 'PUT') {
                    $seen[] = BackupStorageManager::uploadProgress($this->pointId('a'));
                    $clock->setValue($manager, 0.0); // As if a second went by.
                }
                return null;
            };
            self::assertSame('uploaded', $manager->handleRestorePointCreated($point)['remote_status']);
            $done = array_column($seen, 'upload_done');
            self::assertSame(0, $done[0]);
            self::assertGreaterThan(3, count(array_unique($done)));
            self::assertGreaterThan(0, end($seen)['upload_bytes']);
            self::assertGreaterThanOrEqual(end($done), end($seen)['upload_total']);
            self::assertCount(1, array_unique(array_column($seen, 'upload_size')), 'The size of the upload stays the same.');
            $sent = filesize($point['path'] . '/manifest.json') + array_sum(array_map('filesize', glob($point['path'] . '/files/*')));
            self::assertSame($sent, $seen[0]['upload_size']);
        }

        /** Issue 1389: files of an upload that never finished do not stay in Drive when the local point is deleted. */
        public function testDeletingAPointWithAnUnfinishedUploadCleansDrive(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'));
            update_option('shieldx_drive_cleanup_pending', []); // Other tests use the same option.
            $foreign = $this->driveManager($storage) ? $this->drive->put('photo.jpg', 'root-folder', 'mine') : '';
            $this->drive->fail = function (string $method, string $path) {
                return count($this->drive->uploaded) >= 5 && strpos($path, '/token') === false ? FakeDrive::outage() : null;
            };
            $manager = $this->driveManager($storage);
            self::assertSame('paused', $manager->handleRestorePointCreated($point)['remote_status']);
            $this->drive->fail = null;
            $manager->releaseUnfinishedUpload($point['restore_id'], $point['path'], $point['database_backup_id']);
            $manager->cleanDrive();
            self::assertCount(4, $this->drive->deleted);
            self::assertSame(['photo.jpg'], $this->drive->names());
            self::assertArrayHasKey($foreign, $this->drive->files);
        }

        /** A large site has many small files. Drive needs seconds for each file, so they are sent in packs. */
        public function testManySmallFilesAreSentInPacksAndRestoredFromDrive(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), 4500);
            $result = $this->driveManager($storage)->handleRestorePointCreated($point);
            self::assertSame('uploaded', $result['remote_status'], (string) ($result['storage_message'] ?? ''));
            $packs = preg_grep('/^\d{5}-[a-f0-9]{64}\.zip$/', $this->drive->names());
            self::assertCount(3, $packs);
            // Three packs, the manifest and two parts of the database.
            self::assertCount(6, $this->drive->uploaded, implode(' ', $this->drive->uploaded));
            $entry = $this->driveCatalog($storage)['restore_points'][$point['restore_id']];
            self::assertSame('packs-v1', $entry['archive_format']);
            self::assertSame(4, $entry['files_count']);
            self::assertSame([], glob($storage->baseDir() . '/tmp/google-restore-archives/*'));

            $this->removeLocal($storage, $point);
            self::assertSame(4500, $this->driveManager($storage)->mergeRestorePoints([])[0]['files_count']);
            $steps = 0;
            while (!empty(($step = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001))['continues']) && ++$steps < 60) {
                self::assertDirectoryDoesNotExist($point['path']);
            }
            self::assertTrue($step['ok'], (string) ($step['message'] ?? ''));
            self::assertGreaterThan(3, $steps);
            self::assertCount(6, $this->drive->downloaded, implode(' ', $this->drive->downloaded));
            self::assertCount(4500, glob($point['path'] . '/files/*'));
            self::assertSame($point['restore_id'] . ' file 4321', file_get_contents($point['path'] . '/files/f4321.txt'));
            self::assertSame([], glob($storage->baseDir() . '/restore-points/.restore-download-*'));
        }

        /** Every step sends at least one pack, and a stopped request never sends a finished pack again. */
        public function testPackedUploadContinuesAfterEveryStopAndAdoptsAnUnrecordedPack(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), 4500);
            $steps = 0;
            do {
                $result = $this->driveManager($storage)->limitStep(0.000001)->handleRestorePointCreated($point);
                if ($steps === 1) {
                    // The record of the last pack is lost. The copy in Drive must be found again.
                    unlink($point['path'] . '/remote-upload.json');
                }
                if (!empty($result['upload_continues'])) {
                    self::assertGreaterThanOrEqual($result['upload_done'], $result['upload_total']);
                }
            } while (!empty($result['upload_continues']) && ++$steps < 40);
            self::assertSame('uploaded', $result['remote_status'], (string) ($result['storage_message'] ?? ''));
            self::assertGreaterThan(3, $steps);
            self::assertCount(6, $this->drive->uploaded, implode(' ', $this->drive->uploaded));
            self::assertSame([], $this->drive->deleted);
        }

        /** An unfinished upload of single files starts again with packs and leaves nothing in Drive. */
        public function testUnfinishedFileByFileUploadContinuesWithPacks(): void
        {
            $this->restartOldUpload('own');
        }

        /** A copied site has the same upload record. The files in Drive can belong to the original, so they stay. */
        public function testCopiedSiteNeverDeletesTheOldUploadOfTheOriginal(): void
        {
            $this->restartOldUpload('other');
        }

        /** Version 2.7.16 did not save which site made a point, so its single files stay too. */
        public function testUnfinishedUploadOfAnOlderVersionLeavesItsFilesInDrive(): void
        {
            $this->restartOldUpload('unknown');
        }

        private function restartOldUpload(string $madeBy): void
        {
            $madeHere = $madeBy === 'own';
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            @mkdir($storage->baseDir() . '/remote-storage', 0755, true);
            defined('DB_HOST') || define('DB_HOST', 'localhost');
            defined('DB_NAME') || define('DB_NAME', 'shop');
            update_option('siteurl', 'https://shop.example.test');
            $own = BackupStorageManager::siteProof($storage);
            self::assertNotSame('', $own);
            $point = $this->partsPoint($storage, $this->pointId('a'), 300, '', true, $madeBy === 'unknown' ? [] : ['site_proof' => $madeHere ? $own : str_repeat('a', 64) . '-1']);
            $manager = $this->driveManager($storage);
            $old = [];
            $checkpoint = ['files_parts' => [], 'files_count' => 0];
            $append = new \ReflectionMethod($manager, 'appendRestorePointUploadRecord');
            if (PHP_VERSION_ID < 80100) {
                $append->setAccessible(true);
            }
            for ($i = 0; $i < 40; ++$i) {
                $body = $point['restore_id'] . ' file ' . $i;
                $old[] = $id = $this->drive->put('f' . $i . '.txt', 'root-folder', $body);
                self::assertTrue($append->invokeArgs($manager, [$point['path'], $point['path'] . '/remote-upload.json', $point['restore_id'],
                    ['relative_path' => 'files/f' . $i . '.txt', 'google_file_id' => $id, 'size' => strlen($body), 'sha256' => hash('sha256', $body), 'md5_checksum' => md5($body)], &$checkpoint]));
            }
            $result = $manager->handleRestorePointCreated($point);
            self::assertSame('uploaded', $result['remote_status'], (string) ($result['storage_message'] ?? ''));
            self::assertSame('packs-v1', $this->driveCatalog($storage)['restore_points'][$point['restore_id']]['archive_format']);
            $manager->cleanDrive();
            sort($old);
            sort($this->drive->deleted);
            self::assertSame($madeHere ? $old : [], $this->drive->deleted);
            self::assertCount($madeHere ? 4 : 44, $this->drive->names(), implode(' ', $this->drive->names()));
        }

        /** Few files are left of an old upload: finish it as it is. A point that Drive already has stays file by file too. */
        public function testNearlyFinishedAndCatalogedFileUploadsAreNotRestarted(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), 90);
            self::assertSame('uploaded', $this->driveManager($storage)->handleRestorePointCreated($point)['remote_status']);
            self::assertSame('parts-v2', $this->driveCatalog($storage)['restore_points'][$point['restore_id']]['archive_format']);
            self::assertCount(93, $this->drive->uploaded);
            for ($i = 0; $i < 60; ++$i) {
                // More local files than the limit now, but the catalog uses the single copies.
                file_put_contents($point['path'] . '/files/more' . $i . '.txt', 'x' . $i);
            }
            $lost = array_search('f7.txt', array_column($this->drive->files, 'name'), true);
            unset($this->drive->files[array_keys($this->drive->files)[$lost]]);
            file_put_contents($point['path'] . '/remote-upload.json', '{}');
            self::assertSame('uploaded', $this->driveManager($storage)->handleRestorePointCreated($point)['remote_status']);
            self::assertSame('parts-v2', $this->driveCatalog($storage)['restore_points'][$point['restore_id']]['archive_format']);
            self::assertSame(1, count(array_keys($this->drive->names(), 'f7.txt', true)));
            self::assertSame(1, count(array_keys($this->drive->names(), 'f8.txt', true)));
        }

        /** A damaged pack, a changed unpacked file and a planted file must never reach a restore. */
        public function testDamagedPackAndChangedUnpackedFilesAreNeverRestored(): void
        {
            [$storage, $point] = $this->driveOnlyPoint(300);
            $tree = $storage->baseDir() . '/restore-points/.restore-download-' . $point['restore_id'];
            for ($i = 0; $i < 60 && !is_file($tree . '/files/f1.txt'); ++$i) {
                $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001);
            }
            self::assertFileExists($tree . '/files/f1.txt');
            file_put_contents($tree . '/files/f1.txt', str_repeat('X', (int) filesize($tree . '/files/f1.txt')));
            $refused = 0;
            for ($i = 0; $i < 60 && empty(($step = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001))['ok']); ++$i) {
                self::assertDirectoryDoesNotExist($point['path']);
                $refused += empty($step['continues']) ? 1 : 0;
            }
            self::assertTrue($step['ok'], (string) ($step['message'] ?? ''));
            self::assertSame(1, $refused);
            self::assertSame($point['restore_id'] . ' file 1', file_get_contents($point['path'] . '/files/f1.txt'));

            $this->removeLocal($storage, $point);
            foreach ($this->drive->files as $id => $file) {
                if (substr($file['name'], -4) === '.zip' && strpos($file['name'], 'db-') !== 0) {
                    $this->drive->files[$id]['body'][100] = '~';
                }
            }
            self::assertFalse($this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google')['ok']);
            self::assertDirectoryDoesNotExist($point['path']);
        }

        /** A folder that another job left behind is never mixed with files from packs. */
        public function testPackedDownloadStartsWithAnEmptyFolder(): void
        {
            [$storage, $point] = $this->driveOnlyPoint(300);
            $tree = $storage->baseDir() . '/restore-points/.restore-download-' . $point['restore_id'];
            mkdir($tree . '/files', 0755, true);
            file_put_contents($tree . '/files/planted.php', 'planted');
            self::assertTrue($this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google')['ok']);
            self::assertFileDoesNotExist($point['path'] . '/files/planted.php');
        }

        /** The page status asks Drive once and remembers the answer. A restore asks again. */
        public function testPageStatusRemembersThePacksInDrive(): void
        {
            $index = [];
            for ($i = 0; $i < 300; ++$i) {
                $body = $this->pointId('a') . ' file ' . $i;
                $index['f' . $i . '.txt'] = ['existed' => true, 'hash' => hash('sha256', $body), 'relative_path' => 'f' . $i . '.txt', 'size' => strlen($body)];
            }
            ksort($index);
            [$storage, $point] = $this->driveOnlyPoint(300, ['file_type_policy' => ['selected' => ['txt']], 'file_index' => $index]);
            $id = $point['restore_id'];
            self::assertTrue($this->driveCatalog($storage)['restore_points'][$id]['recovery_ready']);
            self::assertTrue($this->driveManager($storage)->recoverySourcesListed($id));
            foreach ($this->drive->files as $key => $file) {
                if (preg_match('/^\d{5}-/', $file['name']) === 1) {
                    unset($this->drive->files[$key]);
                }
            }
            self::assertTrue($this->driveManager($storage)->recoverySourcesListed($id));
            self::assertFalse($this->driveManager($storage)->recoverySourcesAvailable($id));
            delete_option(\ShieldX\Maintenance\RecoveryStatusMemory::OPTION);
            self::assertFalse($this->driveManager($storage)->recoverySourcesListed($id));
        }

        /** A restore that continues the next day keeps its unpacked files. */
        public function testPackedDownloadContinuesTheNextDay(): void
        {
            [$storage, $point] = $this->driveOnlyPoint(300);
            $tree = $storage->baseDir() . '/restore-points/.restore-download-' . $point['restore_id'];
            for ($i = 0; $i < 60 && !is_file($tree . '/files/f1.txt'); ++$i) {
                $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001);
            }
            self::assertFileExists($tree . '/files/f1.txt');
            $logs = glob($storage->baseDir() . '/remote-storage/checks/*download-' . $point['restore_id'] . '.log');
            self::assertCount(1, $logs);
            $manager = $this->driveManager($storage);
            $method = function (string $name) {
                $method = new \ReflectionMethod(BackupStorageManager::class, $name);
                if (PHP_VERSION_ID < 80100) {
                    $method->setAccessible(true);
                }
                return $method;
            };
            $scope = 'download-' . $point['restore_id'] . '|' . $method('driveDestination')->invoke($manager);
            $lines = [];
            foreach (array_filter(explode("\n", (string) file_get_contents($logs[0]))) as $line) {
                $time = (string) ((int) explode(' ', $line)[1] - 20 * 3600);
                $lines[] = explode(' ', $line)[0] . ' ' . $time . ' ' . hash_hmac('sha256', $scope . '|' . explode(' ', $line)[0] . '|' . $time, $method('catalogHmacKey')->invoke($manager));
            }
            file_put_contents($logs[0], implode("\n", $lines));
            self::assertTrue($this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google')['ok']);
            self::assertCount(1, preg_grep('/^\d{5}-/', $this->drive->downloaded), implode(' ', $this->drive->downloaded));
        }

        /** Without a usable log no later request could continue, so one request finishes the download. */
        public function testPackedDownloadWithoutALogFinishesInOneRequest(): void
        {
            [$storage, $point] = $this->driveOnlyPoint(300);
            $log = $storage->baseDir() . '/remote-storage/checks/download-' . $point['restore_id'] . '.log';
            @mkdir($log, 0755, true);
            for ($i = 0; $i < 5 && !empty(($step = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001))['continues']); ++$i) {
                self::assertDirectoryDoesNotExist($point['path']);
            }
            self::assertTrue($step['ok'], (string) ($step['message'] ?? ''));
            // The restore uses this copy without a second download.
            $before = count($this->drive->downloaded);
            self::assertTrue($this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google')['ok']);
            self::assertCount($before, $this->drive->downloaded);
        }

        /** The new folder must not drop the checks of the Drive files, or every file is checked twice. */
        public function testPackedDownloadProgressNeverGoesBack(): void
        {
            [$storage, $point] = $this->driveOnlyPoint(4500);
            $done = 0;
            for ($i = 0; $i < 60 && !empty(($step = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001))['continues']); ++$i) {
                self::assertGreaterThanOrEqual($done, $step['done']);
                $done = $step['done'];
            }
            self::assertTrue($step['ok'], (string) ($step['message'] ?? ''));
            self::assertGreaterThan(5, $done);
        }

        /** A stopped request can leave a pack behind, also where storage names have a random part. */
        public function testLeftoverPacksOfStoppedRequestsAreRemoved(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), 300);
            $directory = $storage->baseDir() . '/tmp/google-restore-archives';
            @mkdir($directory, 0755, true);
            foreach (['restore-old.zip' => 3, str_repeat('b', 32) . '-restore-old.zip' => 3, 'restore-new.zip' => 0, 'other.zip' => 3] as $name => $days) {
                file_put_contents($directory . '/' . $name, 'x');
                touch($directory . '/' . $name, time() - $days * 86400);
            }
            self::assertSame('uploaded', $this->driveManager($storage)->handleRestorePointCreated($point)['remote_status']);
            self::assertSame(['other.zip', 'restore-new.zip'], array_map('basename', glob($directory . '/*')));
        }

        /** The Drive files of a pack are found again for deletion. */
        public function testPackedDriveCopyIsDeletedCompletely(): void
        {
            [$storage, $point] = $this->driveOnlyPoint(300);
            $manager = $this->driveManager($storage);
            self::assertTrue($manager->forgetDrivePoint($point['restore_id'])['ok']);
            $manager->cleanDrive();
            self::assertSame([], $this->drive->names());
        }

        /** @return array{0:FileStorage,1:array<string,mixed>} */
        private function driveOnlyPoint(int $count = 6, array $extra = []): array
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), $count, '', true, $extra);
            $result = $this->driveManager($storage)->handleRestorePointCreated($point);
            self::assertSame('uploaded', $result['remote_status'], (string) ($result['storage_message'] ?? ''));
            $this->removeLocal($storage, $point);

            return [$storage, $point];
        }

        private function removeLocal(FileStorage $storage, array $point): void
        {
            $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($point['path'], \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($items as $item) {
                $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
            }
            rmdir($point['path']);
            foreach (glob($storage->baseDir() . '/db-backups/' . $point['database_backup_id'] . '.*') ?: [] as $path) {
                unlink($path);
            }
            self::assertDirectoryDoesNotExist($point['path']);
        }

        /** Issue 1390: a failed or killed download continues with the missing files. */
        public function testInterruptedDownloadContinuesWithTheMissingFiles(): void
        {
            [$storage, $point] = $this->driveOnlyPoint();
            foreach (['outage', 'timeout'] as $stop) {
                $before = count($this->drive->downloaded);
                $this->drive->fail = function (string $method, string $path, array $query) use ($stop, $before) {
                    if (($query['alt'] ?? '') === 'media' && count($this->drive->downloaded) >= $before + 3) {
                        if ($stop === 'timeout') {
                            throw new \RuntimeException('Operation timed out');
                        }
                        return FakeDrive::outage();
                    }
                    return null;
                };
                self::assertFalse($this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google')['ok']);
                self::assertDirectoryDoesNotExist($point['path']);
            }
            $this->drive->fail = null;
            $result = $this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google');
            self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
            self::assertCount(9, $this->drive->downloaded, implode(' ', $this->drive->downloaded));
            self::assertSame($point['restore_id'] . ' file 5', file_get_contents($point['path'] . '/files/f5.txt'));
            self::assertFileExists($storage->baseDir() . '/db-backups/' . $point['database_backup_id'] . '.zip');
            self::assertSame([], glob($storage->baseDir() . '/restore-points/.restore-download-*'));
            self::assertSame([], glob($storage->baseDir() . '/db-backups/.google-*'));
        }

        /** Issue 1390: short requests finish the download, and the restore then uses that copy without a second download. */
        public function testDownloadStepsFinishAndTheRestoreReusesTheCopy(): void
        {
            [$storage, $point] = $this->driveOnlyPoint();
            self::assertTrue($this->driveManager($storage)->restoreNeedsDrive($point['restore_id'], 'auto'));
            $steps = 0;
            $done = 0;
            while (!empty(($step = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001))['continues']) && ++$steps < 60) {
                self::assertGreaterThanOrEqual($done, $step['done']);
                self::assertLessThanOrEqual($step['total'], $step['done']);
                self::assertDirectoryDoesNotExist($point['path']);
                $done = $step['done'];
            }
            self::assertTrue($step['ok'], (string) ($step['message'] ?? ''));
            self::assertGreaterThan(5, $steps);
            self::assertCount(9, $this->drive->downloaded);
            self::assertTrue($this->driveManager($storage)->ensureRestorePointLocalFromSource($point['restore_id'], 'google')['ok']);
            self::assertCount(9, $this->drive->downloaded);
            self::assertFalse($this->driveManager($storage)->restoreNeedsDrive($point['restore_id'], 'auto'));
        }

        /** Issue 1390: a kept file is checked again before the restore, so a changed copy is never restored. */
        public function testChangedPartialDownloadIsNeverRestored(): void
        {
            [$storage, $point] = $this->driveOnlyPoint();
            for ($i = 0; $i < 13; ++$i) {
                $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001);
            }
            $kept = $storage->baseDir() . '/restore-points/.restore-download-' . $point['restore_id'] . '/files/f0.txt';
            self::assertFileExists($kept);
            file_put_contents($kept, str_repeat('X', (int) filesize($kept)));
            file_put_contents(dirname($kept) . '/extra.php', 'planted');
            for ($i = 0; $i < 60 && empty(($step = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true, 0.000001))['ok']); ++$i) {
                self::assertDirectoryDoesNotExist($point['path']);
            }
            self::assertTrue($step['ok'], (string) ($step['message'] ?? ''));
            self::assertSame($point['restore_id'] . ' file 0', file_get_contents($point['path'] . '/files/f0.txt'));
            self::assertFileDoesNotExist($point['path'] . '/files/extra.php');
        }

        /** Issue 1390: a large file continues at the byte where it stopped. */
        public function testLargeDownloadContinuesInsideTheFile(): void
        {
            $storage = new FileStorage($this->baseDir);
            $point = $this->partsPoint($storage, $this->pointId('a'), 1, '', false);
            $body = str_repeat('0123456789abcdef', 1310720); // 20 MiB
            file_put_contents($point['path'] . '/files/f0.txt', $body);
            $manifest = json_decode((string) file_get_contents($point['path'] . '/manifest.json'), true);
            unset($manifest['manifest_hmac']);
            $manifest['files'][0]['hash'] = hash('sha256', $body);
            $manifest['files'][0]['size'] = strlen($body);
            $manifest['manifest_hmac'] = hash_hmac('sha256', wp_json_encode($manifest, JSON_UNESCAPED_SLASHES), wp_salt('secure_auth'));
            file_put_contents($point['path'] . '/manifest.json', json_encode($manifest, JSON_UNESCAPED_SLASHES) . "\n");
            $manager = $this->driveManager($storage);
            $id = $this->drive->put('f0.txt', 'root-folder', $body);
            $directory = $storage->baseDir() . '/part-work';
            mkdir($directory);
            $fetch = new \ReflectionMethod($manager, 'fetchOnce');
            if (PHP_VERSION_ID < 80100) {
                $fetch->setAccessible(true);
            }
            $this->drive->fail = function (string $method, string $path, array $query) {
                return ($query['alt'] ?? '') === 'media' && count($this->drive->downloaded) === 2 ? FakeDrive::outage() : null;
            };
            $arguments = [$id, $directory . '/out.bin', strlen($body), hash('sha256', $body), $directory, 'out.bin'];
            self::assertFalse($fetch->invokeArgs($manager, $arguments)['ok']);
            self::assertFileDoesNotExist($directory . '/out.bin');
            $this->drive->fail = null;
            $result = $fetch->invokeArgs($manager, $arguments);
            self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
            self::assertSame(['f0.txt@0', 'f0.txt@8388608', 'f0.txt@16777216'], $this->drive->downloaded);
            self::assertSame(hash('sha256', $body), hash_file('sha256', $directory . '/out.bin'));
        }

        /** Issue 1390: two requests cannot write the same copy, and old partial copies are removed only when unused. */
        public function testDownloadLockAndCleanupOfAbandonedDownloads(): void
        {
            [$storage, $point] = $this->driveOnlyPoint();
            $root = $storage->baseDir() . '/restore-points';
            $old = $root . '/.restore-download-' . $point['restore_id'] . '-' . str_repeat('f', 32);
            $recent = $root . '/.restore-download-' . $this->pointId('b');
            foreach ([$old, $recent, $root . '/' . $this->pointId('c')] as $directory) {
                mkdir($directory, 0755, true);
                file_put_contents($directory . '/a.txt', 'partial');
            }
            touch($old, time() - 3 * 86400);
            touch($root . '/' . $this->pointId('c'), time() - 30 * 86400);
            $lock = fopen($root . '/.restore-download.lock', 'c');
            self::assertTrue(flock($lock, LOCK_EX | LOCK_NB));
            $busy = $this->driveManager($storage)->prepareRestorePointStep($point['restore_id'], 'google', true);
            self::assertFalse($busy['ok']);
            self::assertTrue($busy['busy']);
            self::assertSame([], $this->drive->downloaded);
            $this->driveManager($storage)->maintain();
            self::assertDirectoryExists($old);
            fclose($lock);
            $this->driveManager($storage)->maintain();
            self::assertDirectoryDoesNotExist($old);
            self::assertDirectoryExists($recent);
            self::assertDirectoryExists($root . '/' . $this->pointId('c'));
        }

        /** Issue 1391: the owner can delete a copy that exists only in Drive, but nothing else. */
        public function testDriveOnlyPointCanBeForgottenAndOnlyItsFilesAreDeleted(): void
        {
            [$storage, $point] = $this->driveOnlyPoint();
            $child = $this->partsPoint($storage, $this->pointId('b'), 2, $point['restore_id']);
            self::assertSame('uploaded', $this->driveManager($storage)->handleRestorePointCreated($child)['remote_status']);
            $this->removeLocal($storage, $child);
            $this->drive->put('photo.jpg', 'root-folder', 'mine');
            $manager = $this->driveManager($storage);
            $total = count($this->drive->names());

            \ShieldX\Maintenance\BackupIntegrity::remember('point', $child['restore_id']);
            \ShieldX\Maintenance\BackupIntegrity::remember('database', $child['database_backup_id']);
            $refused = $manager->forgetDrivePoint($point['restore_id']);
            self::assertFalse($refused['ok']);
            self::assertStringContainsString('newer restore point', $refused['message']);
            self::assertFalse($manager->forgetDrivePoint($this->pointId('d'))['ok']);

            self::assertTrue($manager->forgetDrivePoint($child['restore_id'])['ok']);
            self::assertSame($child['restore_id'], get_option('shieldx_integrity_point_retired'));
            self::assertSame($child['database_backup_id'], get_option('shieldx_integrity_database_retired'));
            self::assertSame([], $this->drive->deleted);
            self::assertArrayNotHasKey($child['restore_id'], $this->driveCatalog($storage)['restore_points']);
            // An outage keeps the list. The next run continues.
            $this->drive->fail = static function (string $method) {
                return $method === 'DELETE' ? FakeDrive::outage() : null;
            };
            $manager->cleanDrive();
            self::assertCount($total, $this->drive->names());
            $this->drive->fail = null;
            $manager->cleanDrive();
            self::assertCount($total - 5, $this->drive->names());

            self::assertTrue($manager->forgetDrivePoint($point['restore_id'])['ok']);
            $manager->cleanDrive();
            self::assertSame(['photo.jpg'], $this->drive->names());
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
