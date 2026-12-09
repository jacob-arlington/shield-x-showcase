<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\IncidentTimeline;
use ShieldX\Security\WafSettings;
use ShieldX\Storage\FileStorage;

final class IncidentTimelineTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-incident-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_transients'] = [];
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        unset($GLOBALS['shieldx_test_transients']);
    }

    public function testTimelineSummaryCacheSurvivesAnAuditLogAppendWithinItsTtl(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.45', 'username' => 'admin'],
        ]) . PHP_EOL);

        $timeline = new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings());
        $first = $timeline->summary(10);

        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'waf.block',
            'context' => ['ip' => '203.0.113.46', 'reason' => 'probe'],
        ]) . PHP_EOL, FILE_APPEND);
        $second = $timeline->summary(10);

        self::assertSame($first, $second);
        self::assertSame(1, $second['total']);
    }

    public function testTimelineMergesAuditScannerDatabaseAndBlockEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $records = [
            [
                'time' => gmdate('c', strtotime('-10 minutes') ?: time()),
                'severity' => 'warning',
                'event' => 'waf.block',
                'context' => [
                    'ip' => '203.0.113.44',
                    'browser' => 'curl',
                    'method' => 'GET',
                    'uri' => '/wp-config.php',
                    'reason' => 'sensitive_probe',
                    'matched_value' => 'wp-config.php',
                    'rules' => ['SX-WAF-WP-001'],
                ],
            ],
            [
                'time' => gmdate('c', strtotime('-8 minutes') ?: time()),
                'severity' => 'warning',
                'event' => 'login.failure',
                'context' => [
                    'ip' => '203.0.113.45',
                    'username' => 'admin',
                    'failures' => 1,
                ],
            ],
        ];
        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', $records)) . PHP_EOL);

        $wpdb = new IncidentTimelineFakeWpdb();
        $wpdb->threatRows = [
            [
                'threat_id' => 'sx-1111111111111111',
                'rule_id' => 'SX-DB-CODE-001',
                'type' => 'database code injection',
                'severity' => 'critical',
                'status' => 'active',
                'source' => 'scanner',
                'description' => "Executable code found\nEvidence: base64_decode",
                'affected_path' => 'db:options:cron',
                'first_detected' => '2026-06-20 01:00:00',
                'last_detected' => '2026-06-20 02:00:00',
            ],
            [
                'threat_id' => 'sx-2222222222222222',
                'rule_id' => 'SX-FILE-001',
                'type' => 'file modified',
                'severity' => 'medium',
                'status' => 'active',
                'source' => 'scanner',
                'description' => 'Tracked file hash changed.',
                'affected_path' => 'wp-content/debug.log',
                'first_detected' => '2026-06-20 01:30:00',
                'last_detected' => '2026-06-20 01:45:00',
            ],
        ];

        $timeline = (new IncidentTimeline($storage, $wpdb, new WafSettings([
            'ip_blocklist' => ['198.51.100.10'],
        ])))->summary(20);
        $categories = array_column($timeline['events'], 'category');

        self::assertContains('blocking', $categories);
        self::assertContains('login', $categories);
        self::assertContains('database', $categories);
        self::assertContains('scanner', $categories);
        self::assertCount(4, $timeline['events']);
        self::assertSame(4, $timeline['total']);
        self::assertSame(4, $timeline['total_available']);
        self::assertSame(1, $timeline['category_counts']['database']);
        self::assertGreaterThanOrEqual(1, $timeline['severity_counts']['critical']);
        self::assertCount(1, $timeline['state']);
        self::assertSame('198.51.100.10', $timeline['state'][0]['subject']);
        self::assertSame([], array_filter($timeline['events'], static function (array $event): bool {
            return !empty($event['state_event']);
        }));
    }

    public function testTimelineReadsExpectedRotatedAuditLogGenerations(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $date = gmdate('Y-m-d');

        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c', strtotime('-1 minute') ?: time()),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.70', 'username' => 'active'],
        ]) . PHP_EOL);
        file_put_contents($storage->logDirectory() . '/' . $date . '.log.1', json_encode([
            'time' => gmdate('c', strtotime('-2 minutes') ?: time()),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.71', 'username' => 'rotated'],
        ]) . PHP_EOL);
        file_put_contents($storage->logDirectory() . '/' . $date . '.log.backup', json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.72', 'username' => 'unexpected'],
        ]) . PHP_EOL);

        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->summary(10);
        $subjects = array_column($timeline['events'], 'subject');

        self::assertContains('203.0.113.70', $subjects);
        self::assertContains('203.0.113.71', $subjects);
        self::assertNotContains('203.0.113.72', $subjects);
    }

    public function testTimelineSeparatesBlockStateFromFeedCountsAndPage(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $records = [];
        $blocklist = [];

        for ($index = 1; $index <= 6; $index++) {
            $records[] = [
                'time' => gmdate('c', time() - ($index * 60)),
                'severity' => 'warning',
                'event' => 'login.failure',
                'context' => [
                    'ip' => '203.0.113.' . (80 + $index),
                    'username' => 'user-' . $index,
                ],
            ];
        }

        for ($index = 1; $index <= 200; $index++) {
            $blocklist[] = '198.51.100.' . $index;
        }

        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', $records)) . PHP_EOL);
        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings([
            'ip_blocklist' => $blocklist,
        ])))->summary(5);

        self::assertCount(5, $timeline['events']);
        self::assertSame(5, $timeline['total']);
        self::assertSame(6, $timeline['total_available']);
        self::assertSame(6, $timeline['category_counts']['login']);
        self::assertSame(6, $timeline['severity_counts']['medium']);
        self::assertCount(200, $timeline['state']);
        self::assertSame([], array_filter($timeline['events'], static function (array $event): bool {
            return !empty($event['state_event']);
        }));
    }

    public function testTimelineMapsDatabaseBackupAndUnmappedAuditEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $records = [
            [
                'time' => gmdate('c', strtotime('-3 minutes') ?: time()),
                'severity' => 'warning',
                'event' => 'waf.pcre_error',
                'context' => [],
            ],
            [
                'time' => gmdate('c', strtotime('-2 minutes') ?: time()),
                'severity' => 'high',
                'event' => 'database.remediation_completed',
                'context' => [],
            ],
            [
                'time' => gmdate('c', strtotime('-1 minute') ?: time()),
                'severity' => 'info',
                'event' => 'backup.completed',
                'context' => [],
            ],
        ];
        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', $records)) . PHP_EOL);

        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->summary(10);
        $eventsBySource = [];
        foreach ($timeline['events'] as $event) {
            $eventsBySource[(string) $event['source_event']] = $event;
        }

        self::assertSame('system', $eventsBySource['waf.pcre_error']['category']);
        self::assertSame('medium', $eventsBySource['waf.pcre_error']['severity']);
        self::assertSame('Waf Pcre Error', $eventsBySource['waf.pcre_error']['title']);
        self::assertSame('database', $eventsBySource['database.remediation_completed']['category']);
        self::assertSame('backup', $eventsBySource['backup.completed']['category']);
    }

    public function testTimelineSortsInvalidTimestampsAfterValidEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', [
            [
                'time' => 'not a timestamp',
                'severity' => 'warning',
                'event' => 'login.failure',
                'context' => ['ip' => '203.0.113.90', 'username' => 'invalid-time'],
            ],
            [
                'time' => gmdate('c', strtotime('-1 minute') ?: time()),
                'severity' => 'warning',
                'event' => 'login.failure',
                'context' => ['ip' => '203.0.113.91', 'username' => 'valid-time'],
            ],
        ])) . PHP_EOL);

        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->summary(10);

        self::assertSame('203.0.113.91', $timeline['events'][0]['subject']);
        self::assertSame('203.0.113.90', $timeline['events'][1]['subject']);
    }

    public function testTimelineUsesIdTieBreakBeforeAuditLimitCut(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $timeline = new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings());
        $method = new \ReflectionMethod(IncidentTimeline::class, 'auditRecordToEvent');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $time = gmdate('c', strtotime('-5 minutes') ?: time());
        $sortable = [];

        for ($index = 0; $index < 21; $index++) {
            $record = [
                'time' => $time,
                'severity' => 'warning',
                'event' => 'login.failure',
                'context' => [
                    'ip' => '203.0.113.' . (100 + $index),
                    'username' => 'tie-' . $index,
                ],
            ];
            $event = $method->invoke($timeline, $record);
            self::assertIsArray($event);
            $sortable[] = [
                'id' => (string) $event['id'],
                'record' => $record,
            ];
        }

        usort($sortable, static function (array $left, array $right): int {
            return strcmp((string) $left['id'], (string) $right['id']);
        });
        $lines = [];
        foreach ($sortable as $item) {
            $lines[] = (string) json_encode($item['record']);
        }
        file_put_contents($storage->logFile(), implode(PHP_EOL, $lines) . PHP_EOL);

        $expectedIds = array_slice(array_reverse(array_column($sortable, 'id')), 0, 5);
        $summary = $timeline->summary(5);

        self::assertSame($expectedIds, array_column($summary['events'], 'id'));
    }

    public function testTimelineSkipsOversizedAuditLines(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $valid = [
            'time' => gmdate('c', strtotime('-1 minute') ?: time()),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => [
                'ip' => '203.0.113.45',
                'username' => 'admin',
                'failures' => 1,
            ],
        ];

        file_put_contents($storage->logFile(), '{"event":"' . str_repeat('x', 70000) . "\"}\n" . json_encode($valid) . PHP_EOL);

        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->summary(10);

        self::assertSame('login', $timeline['events'][0]['category']);
    }

    public function testTimelineSamplesRecentAuditLogTailForLargeFiles(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $old = [
            'time' => gmdate('c', strtotime('-120 days') ?: time()),
            'severity' => 'info',
            'event' => 'visit.page',
            'context' => [
                'ip' => '203.0.113.40',
                'method' => 'GET',
                'path' => '/old-page',
            ],
        ];
        $recent = [
            'time' => gmdate('c', strtotime('-1 minute') ?: time()),
            'severity' => 'warning',
            'event' => 'waf.match',
            'context' => [
                'ip' => '203.0.113.41',
                'method' => 'GET',
                'uri' => '/wp-json/wp/v2/users',
                'action' => 'log',
                'rules' => ['SX-WAF-WP-ENUM'],
            ],
        ];

        file_put_contents(
            $storage->logFile(),
            json_encode($old) . PHP_EOL
            . str_repeat(json_encode(['event' => 'maintenance.tick', 'time' => gmdate('c')]) . PHP_EOL, 40000)
            . json_encode($recent) . PHP_EOL
        );

        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->summary(10);
        $eventsBySummary = [];
        foreach ($timeline['events'] as $event) {
            $eventsBySummary[(string) ($event['summary'] ?? '')] = $event;
        }

        self::assertArrayHasKey('GET /wp-json/wp/v2/users', $eventsBySummary);
        self::assertArrayNotHasKey('GET /old-page', $eventsBySummary);
    }

    public function testTimelineMapsActivityAuditEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $records = [
            [
                'time' => gmdate('c', strtotime('-3 minutes') ?: time()),
                'severity' => 'info',
                'event' => 'activity.user_login',
                'context' => [
                    'user_id' => 7,
                    'user_login' => 'editor',
                    'role' => 'editor',
                    'ip' => '203.0.113.55',
                ],
            ],
            [
                'time' => gmdate('c', strtotime('-2 minutes') ?: time()),
                'severity' => 'info',
                'event' => 'activity.post_updated',
                'context' => [
                    'post_id' => 42,
                    'post_type' => 'post',
                    'title' => 'Launch notes',
                    'changed_fields' => 'title, content',
                    'user_login' => 'editor',
                    'ip' => '203.0.113.55',
                ],
            ],
            [
                'time' => gmdate('c', strtotime('-1 minute') ?: time()),
                'severity' => 'warning',
                'event' => 'activity.setting_updated',
                'context' => [
                    'target' => 'Permalink structure',
                    'option' => 'permalink_structure',
                    'summary' => 'WordPress setting changed.',
                    'user_login' => 'admin',
                    'ip' => '203.0.113.56',
                ],
            ],
        ];
        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', $records)) . PHP_EOL);

        $timeline = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->summary(10);
        $eventsBySource = [];
        foreach ($timeline['events'] as $event) {
            $eventsBySource[(string) $event['source_event']] = $event;
        }

        self::assertArrayHasKey('activity.user_login', $eventsBySource);
        self::assertArrayHasKey('activity.post_updated', $eventsBySource);
        self::assertArrayHasKey('activity.setting_updated', $eventsBySource);
        self::assertSame('activity', $eventsBySource['activity.user_login']['category']);
        self::assertSame('User login', $eventsBySource['activity.user_login']['title']);
        self::assertSame('activity', $eventsBySource['activity.post_updated']['category']);
        self::assertSame('Post updated', $eventsBySource['activity.post_updated']['title']);
        self::assertSame('Changed: title, content', $eventsBySource['activity.post_updated']['summary']);
        self::assertSame('activity', $eventsBySource['activity.setting_updated']['category']);
        self::assertSame('Setting updated', $eventsBySource['activity.setting_updated']['title']);
        self::assertSame('Permalink structure', $eventsBySource['activity.setting_updated']['subject']);
        self::assertSame(3, $timeline['category_counts']['activity']);
    }

    public function testDailyActivitySummaryMapsDatabaseAndBackupEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new IncidentTimelineFakeWpdb();
        $today = gmdate('Y-m-d');
        $wpdb->summaryRows = [
            [
                'summary_date' => $today,
                'event_type' => 'waf.pcre_error',
                'severity' => 'warning',
                'count' => 1,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 00:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'database.remediation_completed',
                'severity' => 'high',
                'count' => 1,
                'first_seen' => $today . ' 01:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'backup.completed',
                'severity' => 'info',
                'count' => 1,
                'first_seen' => $today . ' 02:00:00',
                'last_seen' => $today . ' 02:00:00',
            ],
        ];

        $summary = (new IncidentTimeline($storage, $wpdb, new WafSettings()))->dailyActivitySummary(365);

        self::assertSame(['system', 'database', 'backup'], array_column($summary, 'category'));
    }

    public function testDailyActivitySummaryReadsPersistedCounters(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new IncidentTimelineFakeWpdb();
        $today = gmdate('Y-m-d');
        $old = gmdate('Y-m-d', time() - (400 * 86400));
        $wpdb->summaryRows = [
            [
                'summary_date' => $old,
                'event_type' => 'visit.page',
                'severity' => 'info',
                'count' => 99,
                'first_seen' => $old . ' 00:00:00',
                'last_seen' => $old . ' 00:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'visit.page',
                'severity' => 'info',
                'count' => 12,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 23:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'waf.match',
                'severity' => 'warning',
                'count' => 3,
                'first_seen' => $today . ' 01:00:00',
                'last_seen' => $today . ' 02:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'maintenance.tick',
                'severity' => 'info',
                'count' => 5,
                'first_seen' => $today . ' 01:00:00',
                'last_seen' => $today . ' 02:00:00',
            ],
        ];

        $summary = (new IncidentTimeline($storage, $wpdb, new WafSettings()))->dailyActivitySummary(365);

        self::assertCount(2, $summary);
        self::assertSame('visit', $summary[0]['category']);
        self::assertSame(12, $summary[0]['count']);
        self::assertSame('waf', $summary[1]['category']);
        self::assertSame(3, $summary[1]['count']);
    }

    public function testDashboardActivitySummaryUsesDurableCountersAndInvalidatesItsOwnCache(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.45'],
        ]) . PHP_EOL);

        $wpdb = new IncidentTimelineFakeWpdb();
        $today = gmdate('Y-m-d');
        $wpdb->summaryRows = [[
            'summary_date' => $today,
            'event_type' => 'visit.page',
            'severity' => 'info',
            'count' => 12,
            'first_seen' => $today . ' 00:00:00',
            'last_seen' => $today . ' 01:00:00',
        ]];

        $timeline = new IncidentTimeline($storage, $wpdb, new WafSettings());
        $first = $timeline->dashboardActivitySummary();
        self::assertSame([], $first['events']);
        self::assertSame(12, $first['daily_summaries'][0]['count']);
        self::assertCount(1, $wpdb->queries);

        $wpdb->summaryRows[0]['count'] = 18;
        $cached = $timeline->dashboardActivitySummary();
        self::assertSame(12, $cached['daily_summaries'][0]['count']);
        self::assertCount(1, $wpdb->queries);

        IncidentTimeline::invalidateDashboardActivityCache($wpdb);
        $refreshed = $timeline->dashboardActivitySummary();
        self::assertSame(18, $refreshed['daily_summaries'][0]['count']);
        self::assertCount(2, $wpdb->queries);
    }

    public function testDashboardActivitySummaryFallsBackToRecentAuditEventsWithoutCounters(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.46'],
        ]) . PHP_EOL);

        $summary = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb(), new WafSettings()))->dashboardActivitySummary();

        self::assertCount(1, $summary['events']);
        self::assertSame([], $summary['daily_summaries']);
    }

    public function testDashboardActivitySummaryCanSkipAuditFallbackForInitialRender(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.46'],
        ]) . PHP_EOL);

        $wpdb = new IncidentTimelineFakeWpdb();
        $wpdb->prefix = 'wp_skip_dashboard_fallback_';
        $summary = (new IncidentTimeline($storage, $wpdb, new WafSettings()))->dashboardActivitySummary(365, false);

        self::assertSame([], $summary['events']);
        self::assertSame([], $summary['daily_summaries']);
    }

    public function testDashboardActivitySummaryDoesNotHideSignalsBehindInternalOnlyCounters(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($storage->logFile(), json_encode([
            'time' => gmdate('c'),
            'severity' => 'warning',
            'event' => 'login.failure',
            'context' => ['ip' => '203.0.113.47'],
        ]) . PHP_EOL);

        $wpdb = new IncidentTimelineFakeWpdb();
        $today = gmdate('Y-m-d');
        $wpdb->summaryRows = [[
            'summary_date' => $today,
            'event_type' => 'rate_limiter.storage_degraded',
            'severity' => 'warning',
            'count' => 5,
            'first_seen' => $today . ' 00:00:00',
            'last_seen' => $today . ' 01:00:00',
        ]];

        $summary = (new IncidentTimeline($storage, $wpdb, new WafSettings()))->dashboardActivitySummary();

        self::assertCount(1, $summary['events']);
        self::assertSame([], $summary['daily_summaries']);
    }

    public function testWafTrendSummarySeparatesTotalsFromActionSeverityAndCategory(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new IncidentTimelineFakeWpdb();
        $today = gmdate('Y-m-d');
        $wpdb->summaryRows = [
            [
                'summary_date' => $today,
                'event_type' => 'waf.match',
                'severity' => 'warning',
                'count' => 8,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'waf.block',
                'severity' => 'warning',
                'count' => 3,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'waf.hit',
                'severity' => 'warning',
                'count' => 8,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'waf.action.blocked',
                'severity' => 'warning',
                'count' => 2,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'waf.severity.critical',
                'severity' => 'warning',
                'count' => 3,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
            [
                'summary_date' => $today,
                'event_type' => 'waf.category.reputation',
                'severity' => 'warning',
                'count' => 5,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
        ];

        $summary = (new IncidentTimeline($storage, $wpdb, new WafSettings()))->wafTrendSummary(365);

        $byDimension = [];
        foreach ($summary as $entry) {
            $byDimension[(string) $entry['dimension']] = $entry;
        }

        self::assertSame('blocked', $byDimension['action']['value']);
        self::assertSame(2, $byDimension['action']['count']);
        self::assertSame('critical', $byDimension['severity']['value']);
        self::assertSame(3, $byDimension['severity']['count']);
        self::assertSame('reputation', $byDimension['category']['value']);
        self::assertSame(5, $byDimension['category']['count']);
        self::assertSame('waf_hits', $byDimension['total']['value']);
        self::assertSame(8, $byDimension['total']['count']);
    }

    public function testDailyActivitySummaryFallsBackWhenIdentifierPlaceholdersAreMissing(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new IncidentTimelineFakeWpdb();
        $wpdb->supportsIdentifierPlaceholders = false;
        $today = gmdate('Y-m-d');
        $wpdb->summaryRows = [
            [
                'summary_date' => $today,
                'event_type' => 'visit.page',
                'severity' => 'info',
                'count' => 2,
                'first_seen' => $today . ' 00:00:00',
                'last_seen' => $today . ' 01:00:00',
            ],
        ];

        $summary = (new IncidentTimeline($storage, $wpdb, new WafSettings()))->dailyActivitySummary(365);

        self::assertCount(1, $summary);
        self::assertSame(['identifier_placeholders'], $wpdb->capabilityChecks);
        self::assertStringContainsString('FROM `wp_shieldx_event_summaries`', $wpdb->queries[0]);
        self::assertStringNotContainsString('%i', $wpdb->queries[0]);
    }
}

final class IncidentTimelineFakeWpdb
{
    /** @var string */
    public $prefix = 'wp_';

    /** @var array<int,array<string,mixed>> */
    public $threatRows = [];

    /** @var array<int,array<string,mixed>> */
    public $summaryRows = [];

    /** @var bool */
    public $supportsIdentifierPlaceholders = true;

    /** @var array<int,string> */
    public $capabilityChecks = [];

    /** @var array<int,string> */
    public $queries = [];

    /**
     * @param mixed ...$args
     */
    public function prepare(string $query, ...$args): string
    {
        if (strpos($query, '%i') !== false && isset($args[0]) && is_string($args[0])) {
            return str_replace('%i', '`' . str_replace('`', '``', $args[0]) . '`', $query);
        }

        return $query;
    }

    public function has_cap(string $capability): bool
    {
        $this->capabilityChecks[] = $capability;

        return $capability === 'identifier_placeholders' && $this->supportsIdentifierPlaceholders;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $query, $format = null): array
    {
        $this->queries[] = $query;

        if (strpos($query, 'shieldx_event_summaries') !== false || strpos($query, '%i') !== false) {
            return $this->summaryRows;
        }

        return $this->threatRows;
    }
}
