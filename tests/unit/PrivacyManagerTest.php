<?php

declare(strict_types=1);

namespace {
    if (!function_exists('get_user_by')) {
        function get_user_by($field, $value)
        {
            foreach (($GLOBALS['shieldx_test_users'] ?? []) as $user) {
                if (
                    is_object($user)
                    && isset($user->ID, $user->user_email)
                    && (string) $field === 'email'
                    && (string) $user->user_email === (string) $value
                ) {
                    return $user;
                }
            }

            return false;
        }
    }

    if (!function_exists('get_user_meta')) {
        function get_user_meta($userId, $key = '', $single = false)
        {
            unset($single);

            $meta = wp_cache_get($userId, 'user_meta');
            if ($meta === false) {
                $meta = $GLOBALS['shieldx_test_user_meta'][(int) $userId] ?? [];
                if (!empty($GLOBALS['shieldx_privacy_test_metadata_error'])) {
                    $GLOBALS['shieldx_privacy_test_metadata_error']->last_error = 'Unavailable';
                    $meta = [];
                }
                wp_cache_set($userId, $meta, 'user_meta');
            }
            return $meta[(string) $key] ?? '';
        }
    }

    if (!function_exists('delete_user_meta')) {
        function delete_user_meta($userId, $key): bool
        {
            $userId = (int) $userId;
            $key = (string) $key;
            if (($GLOBALS['shieldx_privacy_test_refused_deletion'] ?? '') === $key) {
                return false;
            }
            $exists = array_key_exists($key, $GLOBALS['shieldx_test_user_meta'][$userId] ?? []);
            unset($GLOBALS['shieldx_test_user_meta'][$userId][$key]);

            return $exists;
        }
    }

    if (!function_exists('metadata_exists')) {
        function metadata_exists($type, $userId, $key): bool
        {
            return $type === 'user' && array_key_exists($key, $GLOBALS['shieldx_test_user_meta'][$userId] ?? []);
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Privacy\PrivacyManager;
    use ShieldX\Security\UserProfiler;

    final class PrivacyManagerTest extends TestCase
    {
        /** @var PrivacyManagerFakeWpdb */
        private $wpdb;

        /** @var PrivacyManager */
        private $manager;

        protected function setUp(): void
        {
            parent::setUp();

            $this->wpdb = new PrivacyManagerFakeWpdb();
            $this->manager = new PrivacyManager($this->wpdb, new UserProfiler($this->wpdb));
            $GLOBALS['shieldx_test_users'] = [
                (object) [
                    'ID' => 7,
                    'user_email' => 'person@example.test',
                ],
            ];
            $GLOBALS['shieldx_test_user_meta'] = [
                7 => [
                    'shieldx_2fa_enabled' => '1',
                    'shieldx_2fa_enabled_at' => '2026-07-20 12:00:00',
                    'shieldx_2fa_secret' => 'never-export-this-secret',
                    'shieldx_2fa_recovery_hashes' => ['never-export-this-hash'],
                    'shieldx_overview_disabled_cards' => ['license_attention'],
                ],
            ];
            $this->wpdb->eventRows = [[
                'id' => 11,
                'visitor_id' => 'sx_' . str_repeat('a', 32),
                'ip' => '',
                'country_code' => 'MY',
                'browser' => 'Firefox',
                'user_agent' => '',
                'method' => 'GET',
                'uri' => '/account',
                'path' => '/account',
                'query_string' => '',
                'referer' => '',
                'is_admin' => 0,
                'user_id' => 7,
                'visited_at' => '2026-07-20 12:30:00',
            ]];
            $this->wpdb->threatRows = [[
                'id' => 12,
                'threat_id' => 'threat-12',
                'type' => 'file',
                'severity' => 'high',
                'status' => 'resolved',
                'source' => 'scanner',
                'description' => 'Test finding',
                'affected_path' => 'wp-content/example.php',
                'resolved_at' => '2026-07-20 13:00:00',
            ]];
        }

        protected function tearDown(): void
        {
            wp_cache_delete(7, 'user_meta');
            unset($GLOBALS['shieldx_test_users'], $GLOBALS['shieldx_test_user_meta'], $GLOBALS['shieldx_privacy_test_metadata_error'], $GLOBALS['shieldx_privacy_test_refused_deletion']);

            parent::tearDown();
        }

        public function testRegistersWordPressPrivacyCallbacks(): void
        {
            $exporters = $this->manager->registerExporters([]);
            $erasers = $this->manager->registerErasers([]);

            self::assertArrayHasKey('shieldx-security-data', $exporters);
            self::assertArrayHasKey('shieldx-security-data', $erasers);
            self::assertIsCallable($exporters['shieldx-security-data']['callback']);
            self::assertIsCallable($erasers['shieldx-security-data']['callback']);

            $pluginSource = file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
            $pluginSource = is_string($pluginSource) ? $pluginSource : '';
            self::assertStringContainsString("'wp_privacy_personal_data_exporters'", $pluginSource);
            self::assertStringContainsString("'wp_privacy_personal_data_erasers'", $pluginSource);
        }

        public function testExportsActivityThreatActionsAndOnlyNonSecretSettings(): void
        {
            $result = $this->manager->exportPersonalData('person@example.test', 1);
            $encoded = wp_json_encode($result['data']);
            $encoded = is_string($encoded) ? $encoded : '';

            self::assertTrue($result['done']);
            self::assertCount(3, $result['data']);
            self::assertStringContainsString('/account', $encoded);
            self::assertStringContainsString('threat-12', $encoded);
            self::assertStringContainsString('Two-factor authentication enabled', $encoded);
            self::assertStringNotContainsString('never-export-this-secret', $encoded);
            self::assertStringNotContainsString('never-export-this-hash', $encoded);
        }

        public function testEraserAnonymizesDatabaseLinksAndDeletesShieldXUserMeta(): void
        {
            $result = $this->manager->erasePersonalData('person@example.test', 1);

            self::assertTrue($result['items_removed']);
            self::assertTrue($result['items_retained']);
            self::assertTrue($result['done']);
            self::assertNotEmpty($result['messages']);
            self::assertCount(2, $this->wpdb->updates);
            self::assertSame(0, $this->wpdb->updates[0]['data']['user_id']);
            self::assertNull($this->wpdb->updates[1]['data']['resolved_by']);
            self::assertArrayNotHasKey('shieldx_2fa_secret', $GLOBALS['shieldx_test_user_meta'][7]);
            self::assertArrayNotHasKey('shieldx_2fa_recovery_hashes', $GLOBALS['shieldx_test_user_meta'][7]);
            self::assertArrayNotHasKey('shieldx_overview_disabled_cards', $GLOBALS['shieldx_test_user_meta'][7]);
        }

        public function testEraserReportsASettingThatStillExistsAfterTheDelete(): void
        {
            $GLOBALS['shieldx_privacy_test_refused_deletion'] = 'shieldx_2fa_secret';
            self::assertInstanceOf(\WP_Error::class, $this->manager->erasePersonalData('person@example.test'));
            self::assertArrayHasKey('shieldx_2fa_secret', $GLOBALS['shieldx_test_user_meta'][7]);
            unset($GLOBALS['shieldx_privacy_test_refused_deletion']);
            self::assertTrue($this->manager->erasePersonalData('person@example.test')['done']);
            self::assertSame([], $GLOBALS['shieldx_test_user_meta'][7]);
        }

        public function testSettingsExportRecoversFromAnEmptyCacheAfterAMetadataFailure(): void
        {
            wp_cache_set(7, [], 'user_meta');
            $GLOBALS['shieldx_privacy_test_metadata_error'] = $this->wpdb;
            self::assertInstanceOf(\WP_Error::class, $this->manager->exportPersonalData('person@example.test'));
            self::assertFalse(wp_cache_get(7, 'user_meta'));

            unset($GLOBALS['shieldx_privacy_test_metadata_error']);
            $export = $this->manager->exportPersonalData('person@example.test');
            self::assertContains('shieldx-user-settings', array_column($export['data'], 'group_id'));
        }

        /** @dataProvider personalDataTables */
        public function testExportReportsReadFailureAndCanRetryTheSamePage(string $table): void
        {
            $this->wpdb->failRead = $table;
            $result = $this->manager->exportPersonalData('person@example.test', 1);
            self::assertInstanceOf(\WP_Error::class, $result);
            self::assertSame('shieldx_privacy_export_failed', $result->get_error_code());
            self::assertSame(['data' => [], 'done' => true], $this->manager->exportPersonalData(' ', 1));

            $this->wpdb->failRead = '';
            $result = $this->manager->exportPersonalData('person@example.test', 1);
            self::assertTrue($result['done']);
            self::assertCount(3, $result['data']);
        }

        /** @dataProvider personalDataTables */
        public function testEraserCanRetryAfterEitherDatabaseWriteFails(string $table): void
        {
            $this->wpdb->failWrite = $table;
            $result = $this->manager->erasePersonalData('person@example.test', 1);
            self::assertInstanceOf(\WP_Error::class, $result);
            self::assertSame('shieldx_privacy_erasure_failed', $result->get_error_code());
            self::assertArrayHasKey('shieldx_2fa_secret', $GLOBALS['shieldx_test_user_meta'][7]);

            $this->wpdb->failWrite = '';
            self::assertTrue($this->manager->erasePersonalData('person@example.test', 1)['done']);
            self::assertSame([], $this->wpdb->eventRows);
            self::assertSame([], $this->wpdb->threatRows);
            self::assertSame([], $GLOBALS['shieldx_test_user_meta'][7]);
            self::assertFalse($this->manager->erasePersonalData('person@example.test', 1)['items_removed']);
        }

        public static function personalDataTables(): array
        {
            return [['shieldx_user_events'], ['shieldx_threats']];
        }

        public function testUnknownEmailCompletesWithoutChangingData(): void
        {
            $export = $this->manager->exportPersonalData('missing@example.test', 1);
            $erase = $this->manager->erasePersonalData('missing@example.test', 1);

            self::assertSame([], $export['data']);
            self::assertTrue($export['done']);
            self::assertFalse($erase['items_removed']);
            self::assertFalse($erase['items_retained']);
            self::assertSame([], $this->wpdb->updates);
        }
    }

    final class PrivacyManagerFakeWpdb
    {
        /** @var string */
        public $prefix = 'wp_';

        public $last_error = '';
        public $failRead = '';
        public $failWrite = '';

        /** @var array<int,array<string,mixed>> */
        public $eventRows = [];

        /** @var array<int,array<string,mixed>> */
        public $threatRows = [];

        /** @var array<int,array{table:string,data:array<string,mixed>,where:array<string,mixed>}> */
        public $updates = [];

        /** @var string */
        private $preparedTable = '';

        /**
         * @param mixed ...$args
         */
        public function prepare(string $query, ...$args): string
        {
            if (strpos($query, 'SHOW TABLES LIKE') === 0) {
                $this->preparedTable = (string) ($args[0] ?? '');
            }

            return $query;
        }

        public function get_var(string $query): string
        {
            unset($query);

            return $this->preparedTable;
        }

        /**
         * @return array<int,array<string,mixed>>
         */
        public function get_results(string $query, $output = null): array
        {
            unset($output);
            $this->last_error = '';
            if ($this->failRead !== '' && strpos($query, $this->failRead) !== false) {
                $this->last_error = 'Unavailable';
                return [];
            }

            return strpos($query, 'shieldx_threats') !== false ? $this->threatRows : $this->eventRows;
        }

        /**
         * @param array<string,mixed> $data
         * @param array<string,mixed> $where
         * @param array<int,string> $format
         * @param array<int,string> $whereFormat
         * @return int|false
         */
        public function update(string $table, array $data, array $where, array $format = [], array $whereFormat = [])
        {
            unset($format, $whereFormat);
            $this->updates[] = [
                'table' => $table,
                'data' => $data,
                'where' => $where,
            ];

            $this->last_error = '';
            if ($this->failWrite !== '' && strpos($table, $this->failWrite) !== false) {
                $this->last_error = 'Unavailable';
                return false;
            }
            $collection = isset($where['user_id']) ? 'eventRows' : 'threatRows';
            $updated = count($this->{$collection});
            $this->{$collection} = [];
            return $updated;
        }
    }
}
