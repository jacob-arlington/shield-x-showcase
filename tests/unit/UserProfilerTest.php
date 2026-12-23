<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\RequestCache;
use ShieldX\Security\UserProfiler;
use ShieldX\Security\WafSettings;

final class UserProfilerTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];
        $GLOBALS['shieldx_test_current_user_id'] = 0;
        RequestCache::clear();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['wpdb'], $GLOBALS['shieldx_test_current_user_id']);
        RequestCache::clear();

        parent::tearDown();
    }

    public function testIpv6ReferrerHasOnePairOfBrackets(): void
    {
        $profiler = new UserProfiler();
        $read = new \ReflectionMethod($profiler, 'redactReferrer');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
        }
        foreach (['', ':8443'] as $port) {
            $url = 'https://[2001:db8::1]' . $port . '/hello';
            self::assertSame($url, $read->invoke($profiler, $url));
        }
    }

    public function testTextOptOutDoesNotCollectOrRetainHistory(): void
    {
        foreach (['off', 'false', 'unknown', '0'] as $value) {
            update_option(UserProfiler::OPTION_NAME, ['enabled' => $value, 'retain_history' => $value]);
            self::assertFalse(UserProfiler::enabled());
            self::assertFalse(UserProfiler::retainsHistory());
        }
    }

    public function testReversedDayKeysAndMultibyteReferrers(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public $start;
            public function get_var($query) { return 'wp_shieldx_user_events'; }
            public function prepare($query, ...$args) { $this->start = end($args); return $query; }
            public function get_results($query, $format) { return []; }
        };
        $profiler = new UserProfiler($db);
        $profiler->dailyVisitCounts(['2025-08-02', '2025-08-01']);
        self::assertSame('2025-08-01 00:00:00', $db->start);
        $read = new \ReflectionMethod($profiler, 'redactReferrer');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
        }
        $url = str_pad('https://example.test/', 499, 'a');
        self::assertSame($url, $read->invoke($profiler, $url . "\xc3\xa9"));
    }

    public function testVisitorCookieIdsAreStrictlyValidated(): void
    {
        self::assertSame('sx_' . str_repeat('a', 32), UserProfiler::normalizeVisitorId('sx_' . str_repeat('a', 32)));
        self::assertSame('', UserProfiler::normalizeVisitorId(''));
        self::assertSame('', UserProfiler::normalizeVisitorId('sx_' . str_repeat('g', 32)));
        self::assertSame('', UserProfiler::normalizeVisitorId('not-a-cookie'));
    }

    public function testVisitorCookieRequiresValidSignature(): void
    {
        $visitorId = 'sx_' . str_repeat('a', 32);
        $signer = new \ReflectionMethod(UserProfiler::class, 'signedVisitorCookie');
        if (PHP_VERSION_ID < 80100) {
            $signer->setAccessible(true);
        }
        $normalizer = new \ReflectionMethod(UserProfiler::class, 'normalizeVisitorCookie');
        if (PHP_VERSION_ID < 80100) {
            $normalizer->setAccessible(true);
        }

        $signed = (string) $signer->invoke(null, $visitorId);

        self::assertStringStartsWith($visitorId . '.', $signed);
        self::assertSame($visitorId, $normalizer->invoke(null, $signed));
        self::assertSame('', $normalizer->invoke(null, $visitorId));
        self::assertSame('', $normalizer->invoke(null, $visitorId . '.' . str_repeat('0', 64)));
    }

    public function testSummaryIsSafeWithoutDatabase(): void
    {
        $summary = (new UserProfiler())->summary();

        self::assertFalse($summary['available']);
        self::assertFalse($summary['enabled']);
        self::assertSame(0, $summary['total_events']);
        self::assertSame([], $summary['profiles']);
        self::assertSame([], $summary['recent_events']);
    }

    public function testProfilerIsOptInWithoutWordPressOption(): void
    {
        self::assertFalse(UserProfiler::enabled());
        self::assertFalse(UserProfiler::settings()['enabled']);
        self::assertArrayNotHasKey('allow_plaintext_fallback', UserProfiler::settings());
    }

    public function testSetupCutoverRunsBeforeDisablingAndReplacesPurge(): void
    {
        $db = new UserProfilerFakeWpdb();
        $GLOBALS['wpdb'] = $db;
        update_option(UserProfiler::OPTION_NAME, ['enabled' => true]);
        $observed = null;
        UserProfiler::saveSettings(false, static function () use (&$observed): void {
            $observed = get_option(UserProfiler::OPTION_NAME);
        });

        self::assertTrue($observed['enabled']);
        self::assertFalse(get_option(UserProfiler::OPTION_NAME)['enabled']);
        self::assertSame([], array_values(array_filter($db->queries, static function (string $sql): bool {
            return stripos($sql, 'DELETE FROM') === 0;
        })));
    }

    public function testSetupCutoverFailureDoesNotDisableProfiler(): void
    {
        update_option(UserProfiler::OPTION_NAME, ['enabled' => true]);
        try {
            UserProfiler::saveSettings(false, static function (): void {
                throw new \RuntimeException('Cutover failed.');
            });
            self::fail('The failed cutover must stop setup.');
        } catch (\RuntimeException $error) {
            self::assertSame('Cutover failed.', $error->getMessage());
        }
        self::assertTrue(get_option(UserProfiler::OPTION_NAME)['enabled']);
    }

    public function testEnablingProfilerDoesNotRunSetupPurge(): void
    {
        $called = false;
        UserProfiler::saveSettings(true, static function () use (&$called): void {
            $called = true;
        });
        self::assertFalse($called);
        self::assertTrue(get_option(UserProfiler::OPTION_NAME)['enabled']);
    }

    public function testInternalEndpointMarkersAreTrackedIfTheyReachProfiler(): void
    {
        $profiler = new UserProfiler(new UserProfilerFakeWpdb());
        $method = new \ReflectionMethod(UserProfiler::class, 'shouldTrack');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        foreach ([
            '/shieldx-recovery',
            '/autoscan',
            '/autobackup',
            '/autorestorepoint',
            '/autopulse',
            '/index.php?shieldx_cap_site=sx-cap-test&shieldx_cap_action=/challenge',
        ] as $uri) {
            self::assertTrue($method->invoke($profiler, ['method' => 'POST', 'uri' => $uri]), $uri);
        }
    }

    public function testBufferedProfilerRowsFlushTogether(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $profiler = new UserProfiler($wpdb);
        $property = new \ReflectionProperty(UserProfiler::class, 'pendingRows');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue($profiler, [
            [
                'visitor_id' => 'sx_' . str_repeat('a', 32),
                'ip' => '203.0.113.10',
                'country_code' => '',
                'browser' => 'Chrome',
                'user_agent' => 'Chrome Test',
                'method' => 'GET',
                'uri' => '/pricing',
                'path' => '/pricing',
                'query_string' => '',
                'referer' => '',
                'is_admin' => 0,
                'user_id' => 0,
                'visited_at' => '2026-07-01 00:00:00',
            ],
        ]);

        // A request that started while profiling was enabled may flush after setup disables it.
        UserProfiler::saveSettings(false, null, null, true);
        $profiler->flush();

        self::assertTrue(UserProfiler::retainsHistory());
        self::assertCount(1, $wpdb->inserted);
        self::assertSame('wp_shieldx_user_events', $wpdb->inserted[0]['table']);
        self::assertSame('/pricing', $wpdb->inserted[0]['data']['path']);
    }

    public function testProfilerEncryptsSensitiveValuesBeforeStorageAndRevealsThemForAuthorizedUse(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $profiler = new UserProfiler($wpdb);
        $property = new \ReflectionProperty(UserProfiler::class, 'pendingRows');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue($profiler, [[
            'visitor_id' => 'sx_' . str_repeat('a', 32),
            'ip' => '203.0.113.10',
            'country_code' => '',
            'browser' => 'Chrome',
            'user_agent' => 'Chrome Test User Agent',
            'method' => 'GET',
            'uri' => '/pricing',
            'path' => '/pricing',
            'query_string' => '',
            'referer' => '',
            'is_admin' => 0,
            'user_id' => 0,
            'visited_at' => '2026-07-01 00:00:00',
        ]]);

        $profiler->flush();

        self::assertCount(1, $wpdb->inserted);
        $stored = $wpdb->inserted[0]['data'];
        self::assertStringStartsWith('sxip:v1:', (string) $stored['ip']);
        self::assertStringStartsWith('enc:v2:', (string) $stored['user_agent']);
        self::assertStringNotContainsString('203.0.113.10', (string) $stored['ip'] . '|' . (string) $stored['user_agent']);
        self::assertStringNotContainsString('Chrome Test User Agent', (string) $stored['ip'] . '|' . (string) $stored['user_agent']);

        $method = new \ReflectionMethod(UserProfiler::class, 'revealSensitiveRow');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $revealed = $method->invoke($profiler, $stored);

        self::assertSame('203.0.113.10', $revealed['ip']);
        self::assertSame('Chrome Test User Agent', $revealed['user_agent']);
    }

    public function testProfilerFlushUsesBulkInsertForMultipleRows(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $profiler = new UserProfiler($wpdb);
        $property = new \ReflectionProperty(UserProfiler::class, 'pendingRows');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $row = [
            'visitor_id' => 'sx_' . str_repeat('a', 32),
            'ip' => '203.0.113.10',
            'country_code' => '',
            'browser' => 'Chrome',
            'user_agent' => 'Chrome Test',
            'method' => 'GET',
            'uri' => '/pricing',
            'path' => '/pricing',
            'query_string' => '',
            'referer' => '',
            'is_admin' => 0,
            'user_id' => 0,
            'visited_at' => '2026-07-01 00:00:00',
        ];
        $second = $row;
        $second['uri'] = '/features';
        $second['path'] = '/features';
        $property->setValue($profiler, [$row, $second]);

        $profiler->flush();

        $insertQueries = array_values(array_filter($wpdb->queries, static function (string $query): bool {
            return strpos($query, 'INSERT INTO %i') === 0 || strpos($query, 'INSERT INTO `wp_shieldx_user_events`') === 0;
        }));
        self::assertSame([], $wpdb->inserted);
        self::assertCount(1, $insertQueries);
        self::assertStringContainsString('VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %d, %d, %s), (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %d, %d, %s)', $insertQueries[0]);
    }

    public function testProfilerRedactsSensitiveQueryParametersBeforeInsert(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $profiler = new UserProfiler($wpdb);
        $GLOBALS['shieldx_test_options'][UserProfiler::OPTION_NAME] = ['enabled' => true];
        $GLOBALS['shieldx_test_current_user_id'] = 0;
        $_COOKIE[UserProfiler::COOKIE_NAME] = 'sx_' . str_repeat('b', 32);
        $_SERVER['HTTP_REFERER'] = 'https://idp.example/callback?code=ABC&state=Q&return=profile';

        try {
            $profiler->recordRequest([
                'method' => 'POST',
                'uri' => '/wp-login.php?action=rp&key=SX-SECRET-1234&login=u&signature=signed',
                'query_string' => 'action=rp&key=SX-SECRET-1234&login=u&signature=signed',
                'ip' => '203.0.113.10',
                'browser' => 'Chrome',
                'user_agent' => 'Chrome Test',
            ]);
            $profiler->flush();
        } finally {
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_current_user_id'], $_COOKIE[UserProfiler::COOKIE_NAME], $_SERVER['HTTP_REFERER']);
        }

        self::assertCount(1, $wpdb->inserted);
        $stored = $wpdb->inserted[0]['data'];
        self::assertSame('action=rp&key=redacted&login=u&signature=redacted', $stored['query_string']);
        self::assertSame('/wp-login.php?action=rp&key=redacted&login=u&signature=redacted', $stored['uri']);
        self::assertSame('https://idp.example/callback?code=redacted&state=redacted&return=profile', $stored['referer']);
        self::assertStringNotContainsString('SX-SECRET-1234', implode('|', [$stored['uri'], $stored['query_string'], $stored['referer']]));
        self::assertStringNotContainsString('ABC', implode('|', [$stored['uri'], $stored['query_string'], $stored['referer']]));
        self::assertStringNotContainsString('state=Q', $stored['referer']);
    }

    public function testProfilerUsesExactWordPressAdminPaths(): void
    {
        $profiler = new UserProfiler(new UserProfilerFakeWpdb());
        $method = new \ReflectionMethod(UserProfiler::class, 'isAdminRequest');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertTrue($method->invoke($profiler, '/wp-admin'));
        self::assertTrue($method->invoke($profiler, '/wp-admin/tools.php'));
        self::assertTrue($method->invoke($profiler, '/wp-login.php'));
        self::assertFalse($method->invoke($profiler, '/wp-administrator'));
        self::assertFalse($method->invoke($profiler, '/wp-login.php-example'));
    }

    public function testProfilerSummaryExposesSamplingAndAuthenticatedTrafficBehavior(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $profiler = new UserProfiler($wpdb);
        $summary = $profiler->summary();

        self::assertSame(20, $summary['sampling']['anonymous_frontend_get_rate']);
        self::assertTrue($summary['sampling']['anonymous_frontend_get_sampled']);
        self::assertTrue($summary['sampling']['authenticated_frontend_recorded']);
        self::assertFalse($summary['sampling']['automated_user_agents_filtered']);
        self::assertFalse($summary['sampling']['anonymous_non_get_sampled']);
        self::assertFalse($summary['sampling']['counts_are_complete']);
        self::assertSame(30, $summary['cookie_ttl_days']);

        $method = new \ReflectionMethod(UserProfiler::class, 'shouldRecordSample');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        self::assertTrue($method->invoke($profiler, 'sx_' . str_repeat('a', 32), '/api/contact', 'POST'));
        $GLOBALS['shieldx_test_current_user_id'] = 55;
        self::assertTrue($method->invoke($profiler, 'sx_' . str_repeat('a', 32), '/member-area', 'GET'));
    }

    public function testProfilerDoesNotWriteOrQueryMissingProfileTable(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $wpdb->tableExists = false;
        $profiler = new UserProfiler($wpdb);
        $GLOBALS['shieldx_test_options'][UserProfiler::OPTION_NAME] = ['enabled' => true];
        $_COOKIE[UserProfiler::COOKIE_NAME] = 'sx_' . str_repeat('d', 32);

        try {
            $profiler->recordRequest([
                'method' => 'POST',
                'uri' => '/account',
                'ip' => '203.0.113.10',
            ]);
            $profiler->flush();
        } finally {
            unset($_COOKIE[UserProfiler::COOKIE_NAME]);
        }

        self::assertSame([], $wpdb->inserted);
        self::assertSame([], $wpdb->queries);
        $summary = $profiler->summary();
        self::assertFalse($summary['available']);
        self::assertFalse($summary['schema_ready']);
        self::assertSame('user_profiler_table_missing', $summary['schema_warning']);
    }

    public function testOptOutRetriesFailedDeleteWhileProfilingStaysOff(): void
    {
        $db = new UserProfilerFakeWpdb();
        $GLOBALS['wpdb'] = $db;
        $db->failDelete = true;
        UserProfiler::saveSettings(true);
        try {
            UserProfiler::saveSettings(false);
            self::fail('Expected the failed purge to be reported.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('could not be deleted', $error->getMessage());
        }
        self::assertFalse(UserProfiler::enabled());
        self::assertSame('daily', wp_get_schedule(UserProfiler::CLEANUP_CRON_HOOK));
        $db->failDelete = false;
        UserProfiler::runScheduledCleanup();
        self::assertCount(2, $db->queries);
        self::assertFalse(wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));
        UserProfiler::runScheduledCleanup();
        self::assertCount(2, $db->queries);
    }

    public function testSummaryDistinguishesFailedReadsFromNoVisits(): void
    {
        $db = new UserProfilerFakeWpdb();
        $profiler = new UserProfiler($db);
        foreach (['GROUP BY', 'COUNT(*)', 'COUNT(DISTINCT ip)'] as $failed) {
            $db->failRead = $failed;
            self::assertSame('user_profiler_query_failed', $profiler->summary()['schema_warning']);
        }
        $db->failRead = '';
        self::assertTrue($profiler->summary()['available']);
    }

    public function testAmbiguousLookupCannotConfirmPurge(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public $pattern;
            public function prepare($query, $pattern) { $this->pattern = $pattern; return $query; }
            public function get_var($query) { return 'wp0shieldx_user_events'; }
            public function query($query) { throw new \RuntimeException('Unexpected deletion'); }
        };
        $purge = new \ReflectionMethod(UserProfiler::class, 'purge');
        $purge->setAccessible(true);
        self::assertFalse($purge->invoke(new UserProfiler($db)));
        self::assertSame('wp\_shieldx\_user\_events', $db->pattern);
    }

    public function testDailyCleanupCannotStayAWeekAway(): void
    {
        wp_schedule_event(time() + 604800, 'daily', UserProfiler::CLEANUP_CRON_HOOK);
        UserProfiler::saveSettings(true);
        self::assertSame('daily', wp_get_schedule(UserProfiler::CLEANUP_CRON_HOOK));
        self::assertLessThanOrEqual(time() + 3600, wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));
    }

    public function testOneOffCleanupBecomesDaily(): void
    {
        wp_schedule_single_event(time() + 120, UserProfiler::CLEANUP_CRON_HOOK);
        UserProfiler::saveSettings(true);
        self::assertSame('daily', wp_get_schedule(UserProfiler::CLEANUP_CRON_HOOK));
    }

    public function testDisablingProfilerPurgesRowsAndClearsCleanupSchedule(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $GLOBALS['wpdb'] = $wpdb;

        UserProfiler::saveSettings(true);
        self::assertNotFalse(wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));

        UserProfiler::saveSettings(false);

        self::assertFalse(UserProfiler::enabled());
        self::assertFalse(wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));
        self::assertNotEmpty($wpdb->queries);
        self::assertStringContainsString('DELETE FROM', $wpdb->queries[0]);
    }

    public function testSetupCanRetainHistoryWhileContinuingNormalRetention(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $GLOBALS['wpdb'] = $wpdb;
        UserProfiler::saveSettings(true);
        UserProfiler::saveSettings(false, null, null, true);

        self::assertFalse(UserProfiler::enabled());
        self::assertTrue(UserProfiler::retainsHistory());
        self::assertSame([], $wpdb->queries);
        self::assertNotFalse(wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));

        UserProfiler::runScheduledCleanup();
        self::assertCount(1, $wpdb->queries);
        self::assertStringContainsString('WHERE visited_at <', $wpdb->queries[0]);

        $wpdb->queries = [];
        UserProfiler::saveSettings(false);
        self::assertFalse(UserProfiler::retainsHistory());
        self::assertFalse(wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));
        self::assertCount(1, $wpdb->queries);
        self::assertStringStartsWith('DELETE FROM ', $wpdb->queries[0]);
        self::assertStringNotContainsString(' WHERE ', $wpdb->queries[0]);
    }

    public function testStaleDisabledCleanupNeverPurgesHistory(): void
    {
        $wpdb = new UserProfilerFakeWpdb();
        $GLOBALS['wpdb'] = $wpdb;
        update_option(UserProfiler::OPTION_NAME, ['enabled' => false]);
        UserProfiler::runScheduledCleanup();
        self::assertSame([], $wpdb->queries);
    }

    public function testRestoreRetainsHistoryWithoutChangingOtherProfilerSettings(): void
    {
        update_option(UserProfiler::OPTION_NAME, ['enabled' => false, 'custom' => 'preserve']);
        UserProfiler::retainHistoryAfterSetupRestore();

        self::assertSame(['enabled' => false, 'custom' => 'preserve', 'retain_history' => true], get_option(UserProfiler::OPTION_NAME));
        self::assertNotFalse(wp_next_scheduled(UserProfiler::CLEANUP_CRON_HOOK));

        update_option(UserProfiler::OPTION_NAME, ['enabled' => true, 'custom' => 'enabled']);
        UserProfiler::retainHistoryAfterSetupRestore();
        self::assertSame(['enabled' => true, 'custom' => 'enabled'], get_option(UserProfiler::OPTION_NAME));
    }

    public function testProfilerTrustsCountryHeadersOnlyFromConfiguredProxy(): void
    {
        $profiler = new UserProfiler(new UserProfilerFakeWpdb());
        $method = new \ReflectionMethod(UserProfiler::class, 'countryCode');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $_SERVER['HTTP_CF_IPCOUNTRY'] = 'US';
        $_SERVER['REMOTE_ADDR'] = '198.41.128.1';

        try {
            self::assertSame('', $method->invoke($profiler));

            $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] = [
                'trusted_proxy_header' => 'cf_connecting_ip',
                'trusted_proxy_cidrs' => ['198.41.0.0/16'],
            ];
            RequestCache::clear();
            self::assertSame('US', $method->invoke($profiler));
        } finally {
            unset($_SERVER['HTTP_CF_IPCOUNTRY'], $_SERVER['REMOTE_ADDR'], $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME]);
            RequestCache::clear();
        }
    }

    public function testProfileQueriesUseIdentifierSafeSql(): void
    {
        $source = file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Security/UserProfiler.php');
        $source = is_string($source) ? $source : '';

        self::assertStringContainsString('private function prepareTableSql', $source);
        self::assertStringContainsString('FROM %i', $source);
        self::assertStringContainsString('SELECT visitor_id, ip, country_code, browser, user_agent, method', $source);
        self::assertStringContainsString('DELETE FROM %i ORDER BY visited_at ASC, id ASC LIMIT %d', $source);
        self::assertStringNotContainsString('LIMIT {$overflow}', $source);
        self::assertStringContainsString('wp_set_option_autoload(self::OPTION_NAME, true);', $source);
    }
}

final class UserProfilerFakeWpdb
{
    /** @var string */
    public $prefix = 'wp_';

    /** @var array<int,array{table:string,data:array<string,mixed>}> */
    public $inserted = [];

    /** @var array<int,string> */
    public $queries = [];

    /** @var bool */
    public $tableExists = true;

    public $failDelete = false;
    public $failRead = '';
    public $last_error = '';

    public function insert(string $table, array $data): bool
    {
        $this->inserted[] = [
            'table' => $table,
            'data' => $data,
        ];

        return true;
    }

    /**
     * @param mixed ...$args
     */
    public function prepare(string $query, ...$args): string
    {
        return $query;
    }

    /**
     * @return int|string|null
     */
    public function get_var(string $query)
    {
        if (strpos($query, 'SHOW TABLES LIKE') === 0) {
            return $this->tableExists ? $this->prefix . 'shieldx_user_events' : '';
        }

        $this->last_error = $this->failRead && strpos($query, $this->failRead) !== false ? 'offline' : '';
        return $this->last_error ? null : 0;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $query, $output = null): array
    {
        $this->last_error = $this->failRead && strpos($query, $this->failRead) !== false ? 'offline' : '';

        return [];
    }

    /**
     * @return int|false
     */
    public function query(string $query)
    {
        $this->queries[] = $query;

        return $this->failDelete ? false : 0;
    }
}
