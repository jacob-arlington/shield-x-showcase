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

    public function testDailyWindowsKeepTheirUtcLengthAcrossClockChanges(): void
    {
        $db = new IncidentTimelineFakeWpdb();
        $timeline = new IncidentTimeline(new FileStorage($this->baseDir), $db);
        $zone = date_default_timezone_get();
        try {
            foreach (['America/New_York', 'Australia/Sydney'] as $timezone) {
                date_default_timezone_set($timezone);
                $timeline->dailyActivitySummary(183, true);
                [$start, $end] = array_slice($db->parameters, -2);
                self::assertSame(182 * 86400, strtotime($end . ' UTC') - strtotime($start . ' UTC'));
            }
        } finally {
            date_default_timezone_set($zone);
        }
    }

    public function testScannerQueryFailureDoesNotCacheEmptyTimelineAndUsesUtc(): void
    {
        $db = new IncidentTimelineFakeWpdb();
        $timeline = new IncidentTimeline(new FileStorage($this->baseDir), $db);
        $db->last_error = 'temporary';
        self::assertSame(0, $timeline->summary(150)['total']);
        $db->last_error = '';
        $db->threatRows = [['threat_id' => 'sample', 'last_detected' => '2026-11-01 13:00:00']];
        $zone = date_default_timezone_get();
        try {
            date_default_timezone_set('America/New_York');
            $result = $timeline->summary(150);
            self::assertSame(1, $result['total']);
            self::assertSame(strtotime('2026-11-01 13:00:00 UTC'), $result['events'][0]['timestamp']);
            self::assertSame(150, end($db->parameters));
        } finally {
            date_default_timezone_set($zone);
        }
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

    /** Issue 1271: many page views must not push security events out of the timeline. */
    public function testPageViewsDoNotHideSecurityEvents(): void
    {
        foreach ([[1500, 250], [2500, 40], [3, 40]] as [$visits, $limit]) {
            $GLOBALS['shieldx_test_transients'] = [];
            $storage = new FileStorage($this->baseDir . '/' . $visits);
            $storage->ensure();
            $time = time() - 60;
            $lines = '';
            for ($index = 0; $index < 5 + $visits; $index++) {
                $record = $index < 5
                    ? ['severity' => 'warning', 'event' => 'waf.block', 'context' => ['ip' => '198.51.100.7', 'reason' => 'ip_blocklist', 'uri' => '/x' . $index]]
                    : ['severity' => 'info', 'event' => 'visit.page', 'context' => ['ip' => '203.0.113.9', 'browser' => 'Chrome', 'path' => '/p' . $index]];
                $lines .= json_encode(['time' => gmdate('c', $time)] + $record) . "\n";
            }
            file_put_contents($storage->logFile(), $lines);

            $events = (new IncidentTimeline($storage, null, new WafSettings()))->summary($limit)['events'];
            $blocks = array_filter($events, static function (array $event): bool {
                return strpos((string) json_encode($event), '198.51.100.7') !== false;
            });
            self::assertCount(5, $blocks, $visits . ' visits');
            self::assertLessThanOrEqual($limit, count($events));
            // Control: page views are still listed.
            self::assertGreaterThanOrEqual(min($visits, 10), count($events) - count($blocks));
        }
    }

    /** Issue 1271: a busy day of page views must not push the attacks of that day out of the timeline. */
    public function testSecurityEventsBehindThousandsOfPageViewsAreFound(): void
    {
        $GLOBALS['shieldx_test_transients'] = [];
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $visit = (string) json_encode(['time' => gmdate('c', time() - 60), 'severity' => 'info', 'event' => 'visit.page', 'context' => ['ip' => '203.0.113.9', 'browser' => 'Chrome', 'path' => '/' . str_repeat('p', 40)]]) . "\n";
        $attack = static function (int $index): string {
            return json_encode(['time' => gmdate('c', time() - 90 + $index), 'severity' => 'warning', 'event' => 'waf.block', 'context' => ['ip' => '198.51.100.' . $index, 'reason' => 'ip_blocklist']]) . "\n";
        };
        // The attacks lie in different blocks of the file, at uneven offsets.
        $lines = '';
        foreach ([7, 6500, 6501, 13] as $index => $visits) {
            $lines .= $attack($index + 1) . str_repeat($visit, $visits);
        }
        file_put_contents($storage->logFile(), $lines);
        self::assertGreaterThan(2 * 1048576, strlen($lines));

        $events = (new IncidentTimeline($storage, null, new WafSettings()))->summary(40)['events'];
        $found = array_values(array_filter(array_column($events, 'subject'), static function (string $subject): bool {
            return strpos($subject, '198.51.100.') === 0;
        }));
        self::assertSame(['198.51.100.4', '198.51.100.3', '198.51.100.2', '198.51.100.1'], $found);
        self::assertGreaterThan(5, count($events) - 4);

        // Control: reading back stops at the fixed limit.
        $GLOBALS['shieldx_test_transients'] = [];
        file_put_contents($storage->logFile(), $attack(1) . str_repeat($visit, (int) (10 * 1048576 / strlen($visit))));
        clearstatcache();
        $before = memory_get_usage();
        $events = (new IncidentTimeline($storage, null, new WafSettings()))->summary(40)['events'];
        self::assertNotContains('198.51.100.1', array_column($events, 'subject'));
        self::assertLessThan(4 * 1048576, memory_get_usage() - $before);
    }

    public function testTimelinePreservesAppendOrderBeforeAuditLimitCut(): void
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

        // Deliberately write in descending hash order to distinguish recency from hash order.
        usort($sortable, static function (array $left, array $right): int {
            return strcmp((string) $right['id'], (string) $left['id']);
        });
        $lines = [];
        foreach ($sortable as $item) {
            $lines[] = (string) json_encode($item['record']);
        }
        file_put_contents($storage->logFile() . '.1', implode(PHP_EOL, array_slice($lines, 0, 18)) . PHP_EOL);
        file_put_contents($storage->logFile(), implode(PHP_EOL, array_slice($lines, 18)) . PHP_EOL);

        $expectedIds = array_slice(array_reverse(array_column($sortable, 'id')), 0, 5);
        $summary = $timeline->summary(5);

        self::assertSame($expectedIds, array_column($summary['events'], 'id'));
    }

    public function testExactTailBoundaryRetainsCompleteRecord(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $line = json_encode(['event' => 'login.failure', 'time' => gmdate('c')]) . "\n";
        $padding = '';
        for ($i = 0; $i < 32; ++$i) {
            $size = 32768 - ($i === 0 ? strlen($line) : 0);
            $padding .= str_pad('{"event":"maintenance.tick"}', $size - 1) . "\n";
        }
        file_put_contents($storage->logFile(), "{}\n" . $line . $padding);
        $summary = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb()))->summary();
        self::assertSame(['login.failure'], array_column($summary['events'], 'source_event'));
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

    /** Issue 1426: a request that a rule blocked has a match and a block counter, and older days have no counter for the request itself. */
    public function testIssue1426ChartsCountEachFirewallRequestOnce(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $day = static function (int $ago): string {
            return gmdate('Y-m-d', time() - $ago * 86400);
        };
        $row = static function (string $date, string $type, int $count): array {
            return ['summary_date' => $date, 'event_type' => $type, 'severity' => 'warning', 'count' => $count, 'updated_at' => $date . ' 12:00:00'];
        };
        $wpdb = new IncidentTimelineFakeWpdb();
        $wpdb->summaryRows = [
            // Five requests blocked by a rule, three by the blocklist.
            $row($day(0), 'waf.match', 5), $row($day(0), 'waf.block', 8), $row($day(0), 'waf.hit', 8), $row($day(0), 'rate.limit', 4),
            // Days saved by an older version.
            $row($day(1), 'waf.block', 6), $row($day(1), 'waf.match', 6),
            $row($day(2), 'waf.match', 7), $row($day(2), 'waf.block', 2),
            $row($day(3), 'waf.block', 3),
        ];
        $timeline = new IncidentTimeline($storage, $wpdb);
        $daily = $timeline->dailyActivitySummary(30, true);
        $chart = $this->overviewChart(['daily_summaries' => $daily, 'events' => []]);
        self::assertSame([3, 7, 6, 8], array_slice($chart['series']['waf']['values'], -4));

        $totals = [];
        foreach ($timeline->wafTrendSummary(30) as $summary) {
            if (($summary['dimension'] ?? '') === 'total') {
                $totals[$summary['summary_date']] = $summary['count'];
            }
        }
        ksort($totals);
        self::assertSame([$day(3) => 3, $day(2) => 7, $day(1) => 6, $day(0) => 8], $totals);
    }

    /** Issue 1426: the same holds when the chart has only audit events. */
    public function testIssue1426ChartWithoutCountersSkipsTheSecondEventOfARequest(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $lines = '';
        foreach ([
            ['waf.match', ['ip' => '203.0.113.9', 'rules' => ['942100'], 'action' => 'block']],
            ['waf.block', ['ip' => '203.0.113.9', 'rules' => ['942100'], 'reason' => 'rule_match']],
            ['waf.block', ['ip' => '203.0.113.9', 'reason' => 'ip_blocklist']],
            ['rate.limit', ['ip' => '203.0.113.9', 'action' => 'block']],
        ] as [$event, $context]) {
            $lines .= json_encode(['time' => gmdate('c'), 'severity' => 'warning', 'event' => $event, 'context' => $context]) . PHP_EOL;
        }
        file_put_contents($storage->logFile(), $lines);
        $events = (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb()))->summary(40)['events'];
        self::assertCount(4, $events);
        $chart = $this->overviewChart(['daily_summaries' => [], 'events' => $events]);
        self::assertSame(2, array_sum($chart['series']['waf']['values']));
    }

    /** @param array<string,mixed> $timeline */
    private function overviewChart(array $timeline): array
    {
        $method = new \ReflectionMethod(\ShieldX\Admin\AdminPage::class, 'overviewActivityChartData');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke((new \ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor(), $timeline);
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
        self::assertSame(18, $timeline->dashboardActivitySummary(7)['daily_summaries'][0]['count']);
        $wpdb->summaryRows[0]['count'] = 19;
        IncidentTimeline::invalidateDashboardActivityCache($wpdb);
        self::assertSame(19, $timeline->dashboardActivitySummary(7)['daily_summaries'][0]['count']);
    }

    public function testFailedCountersRetryAndFutureDaysStayOutsideBothCharts(): void
    {
        $wpdb = new IncidentTimelineFakeWpdb();
        $timeline = new IncidentTimeline(new FileStorage($this->baseDir), $wpdb, new WafSettings());
        $wpdb->last_error = 'temporary failure';
        self::assertSame([], $timeline->dailyActivitySummary(7));
        self::assertSame([], $timeline->wafTrendSummary(7));
        $wpdb->last_error = '';
        foreach ([time(), time() + 86400] as $time) {
            $wpdb->summaryRows[] = ['summary_date' => gmdate('Y-m-d', $time), 'count' => 4, 'event_type' => 'waf.match'];
        }
        foreach ([$timeline->dailyActivitySummary(7), $timeline->wafTrendSummary(7)] as $rows) {
            self::assertSame([gmdate('Y-m-d')], array_column($rows, 'summary_date'));
        }
    }

    public function testTimelineTruncationPreservesValidMultibyteText(): void
    {
        $wpdb = new IncidentTimelineFakeWpdb();
        $wpdb->threatRows[] = ['description' => "Test ą summary\nsecond line", 'affected_path' => str_repeat('x', 236) . 'é-long.php', 'last_detected' => gmdate('c')];
        $summary = (new IncidentTimeline(new FileStorage($this->baseDir), $wpdb, new WafSettings()))->summary();
        self::assertSame(str_repeat('x', 236) . '...', $summary['events'][0]['subject']);
        self::assertSame('Test ą summary', $summary['events'][0]['summary']);
        self::assertIsString(json_encode($summary));
    }

    public function testAuditFallbackUsesWindowAndCachedHistoryUsesLiveState(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        foreach ([-864000, 0, 86400] as $offset) {
            file_put_contents($storage->logFile(), json_encode(['time' => gmdate('c', time() + $offset), 'event' => 'visit.page']) . PHP_EOL, FILE_APPEND);
        }
        $reader = new IncidentTimeline($storage, null, new WafSettings(['country_blocklist' => ['US']]));
        self::assertCount(1, $reader->summary()['state']);
        self::assertCount(1, $reader->dashboardActivitySummary(1)['events']);
        self::assertSame([], (new IncidentTimeline($storage, null, new WafSettings()))->summary()['state']);
        self::assertSame(1, (new IncidentTimeline($storage, new IncidentTimelineFakeWpdb()))->dashboardActivitySummary(1)['total_available']);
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
        $timeline = new IncidentTimeline($storage, $wpdb, new WafSettings());
        self::assertCount(1, $timeline->dashboardActivitySummary(365, true)['events']);
        $summary = $timeline->dashboardActivitySummary(365, false);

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

    /** Issue 1364: the counters count a request that a rule blocked once. The list still shows both events. */
    public function testIssue1364CountersCountABlockedRequestOnce(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $context = ['ip' => '203.0.113.9', 'uri' => '/a', 'rules' => ['SX-WAF-CRS-001'], 'action' => 'block', 'would_block' => true];
        $lines = '';
        foreach ([['waf.match', $context], ['waf.block', $context + ['reason' => 'rule_match']], ['waf.block', ['ip' => '203.0.113.10', 'rules' => [], 'reason' => 'ip_blocklist']]] as [$event, $data]) {
            $lines .= json_encode(['time' => gmdate('c'), 'severity' => 'warning', 'event' => $event, 'context' => $data]) . PHP_EOL;
        }
        file_put_contents($storage->logFile(), $lines);
        $summary = (new IncidentTimeline($storage, null, new WafSettings()))->summary(10);
        self::assertSame(['blocking' => 2], $summary['category_counts']);
        self::assertCount(3, $summary['events']);
        self::assertArrayNotHasKey('followup', $summary['events'][0]);
    }

    /** @param array<int,array{0:string,1:array<string,mixed>}> $events */
    private function auditLines(array $events): string
    {
        $lines = '';
        foreach ($events as [$event, $context]) {
            $lines .= json_encode(['time' => gmdate('c'), 'severity' => 'warning', 'event' => $event, 'context' => $context]) . PHP_EOL;
        }

        return $lines;
    }

    public function testIssue1395AdminActionsAreNotPushedOutByOtherEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $older = dirname($storage->logFile()) . '/' . gmdate('Y-m-d', time() - 40 * 86400) . '.log';
        $actions = [];
        for ($i = 0; $i < 20; $i++) {
            $actions[] = ['activity.plugin_activated', ['user_login' => 'admin', 'plugin' => 'p' . $i . '/p.php']];
        }
        file_put_contents($older, $this->auditLines($actions));
        $noise = [];
        for ($i = 0; $i < 3000; $i++) {
            $noise[] = $i % 2 ? ['login.failure', ['username' => 'u' . $i]] : ['waf.match', ['uri' => '/?x="event":"activity.fake"', 'ip' => '203.0.113.9']];
        }
        file_put_contents($storage->logFile(), $this->auditLines(array_merge($noise, [['activity.plugin_deactivated', ['user_login' => 'admin', 'plugin' => 'last/last.php']]])));

        $timeline = new IncidentTimeline($storage, null, new WafSettings());
        $logs = $timeline->activityLogs(1, 1, 16);
        self::assertSame([21, true, 1, 2], [$logs['activity']['total'], $logs['activity']['complete'], $logs['activity']['page'], $logs['activity']['pages']]);
        self::assertCount(16, $logs['activity']['events']);
        self::assertStringContainsString('last/last.php', (string) json_encode($logs['activity']['events'][0], JSON_UNESCAPED_SLASHES));
        self::assertStringContainsString('p19/p.php', (string) json_encode($logs['activity']['events'][1], JSON_UNESCAPED_SLASHES));
        self::assertSame(1500, $logs['login']['total']);
        self::assertStringContainsString('u2999', (string) json_encode($logs['login']['events'][0]));

        $logs = $timeline->activityLogs(99, 2, 16);
        self::assertSame(2, $logs['activity']['page']);
        self::assertCount(5, $logs['activity']['events']);
        self::assertStringContainsString('p0/p.php', (string) json_encode($logs['activity']['events'][4], JSON_UNESCAPED_SLASHES));
        self::assertStringContainsString('u2967', (string) json_encode($logs['login']['events'][0]));
    }

    public function testIssue1405ListedCountsCoverOnlyTheListedEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $context = ['ip' => '203.0.113.9', 'uri' => '/a', 'rules' => ['SX-WAF-CRS-001'], 'action' => 'block', 'would_block' => true];
        $events = array_fill(0, 30, ['login.failure', ['username' => 'admin']]);
        for ($i = 0; $i < 5; $i++) {
            array_push($events, ['waf.match', $context], ['waf.block', $context + ['reason' => 'rule_match']]);
        }
        file_put_contents($storage->logFile(), $this->auditLines($events));
        $summary = (new IncidentTimeline($storage, null, new WafSettings()))->summary(20);
        self::assertCount(20, $summary['events']);
        self::assertSame(15, $summary['listed_total'], 'Ten listed events belong to five blocked requests.');
        self::assertSame(15, array_sum($summary['listed_severity_counts']));
        self::assertSame(15, array_sum($summary['listed_category_counts']));
        self::assertSame(10, $summary['listed_category_counts']['login']);
        self::assertSame(35, array_sum($summary['severity_counts']));
    }
}

final class IncidentTimelineFakeWpdb
{
    /** @var string */
    public $prefix = 'wp_';
    public $parameters = [];
    public $last_error = '';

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
        $this->parameters = $args;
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
