<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\WafStats;
use ShieldX\Storage\FileStorage;

final class WafStatsTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-stats-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_transients'] = [];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_transients']);
        (new FileStorage($this->baseDir))->remove();
    }

    public function testRepeatedRuleCountsOncePerMatch(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $record = ['event' => 'waf.match', 'time' => gmdate('c'), 'context' => ['rules' => ['demo', 'demo']]];
        file_put_contents($storage->logFile(), str_repeat(wp_json_encode($record) . "\n", 2));
        self::assertSame(['demo' => 2], (new WafStats($storage))->summary()['rule_hits']);
    }

    public function testInvalidRulesLeaveValidHitsVisible(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $record = ['event' => 'waf.match', 'time' => gmdate('c'), 'context' => ['ip' => '192.0.2.1', 'rules' => [['bad'], 'demo']]];
        file_put_contents($storage->logFile(), wp_json_encode($record) . "\n");
        $result = (new WafStats($storage))->summary();
        self::assertSame(['demo' => 1], $result['rule_hits']);
        self::assertSame(['demo'], $result['last_events'][0]['rules']);
    }

    public function testEquivalentIpv6ClientsShareNewestEvent(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        foreach (['2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001'] as $i => $ip) {
            $record = ['event' => 'waf.match', 'time' => gmdate('c'), 'context' => ['ip' => $ip, 'uri' => '/' . $i]];
            file_put_contents($storage->logFile(), wp_json_encode($record) . "\n", FILE_APPEND);
        }
        $result = (new WafStats($storage))->summary();
        self::assertCount(1, $result['recent_clients']);
        self::assertSame('/1', $result['recent_clients'][0]['uri']);
    }

    public function testWindowUsesExactSecondsAndDiscardsOversizedLines(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $now = time();
        $start = intdiv($now, 60) * 60 - 90;
        $line = static fn($t) => wp_json_encode(['time' => gmdate('c', $t), 'event' => 'waf.match']) . "\n";
        file_put_contents($storage->logFile(), $line($start - 20) . $line($start + 20) . str_repeat('x', 65536) . $line($now));
        $result = (new WafStats($storage))->summary($now - $start);
        self::assertSame(2, $result['total_hits']);
        self::assertSame(1, $result['window_hits']);
    }

    public function testFutureEventsAreReconsideredByCachedReports(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $stats = new WafStats($storage);
        file_put_contents($storage->logFile(), wp_json_encode(['time' => gmdate('c', time() + 2), 'event' => 'waf.match']) . "\n");
        self::assertSame(0, $stats->summary()['window_hits']);
        sleep(2);
        $later = $stats->summary();
        self::assertSame(1, $later['window_hits']);
        self::assertSame(1, $later['total_hits']);
    }

    public function testRelativeDatesAndTextFalseStayOutOfCurrentCounts(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        foreach (['now', gmdate('c')] as $time) {
            file_put_contents($storage->logFile(), wp_json_encode(['time' => $time, 'event' => 'waf.match',
                'context' => ['ip' => '192.0.2.1', 'would_block' => 'false']]) . "\n", FILE_APPEND);
        }
        $summary = (new WafStats($storage))->summary();
        self::assertSame(2, $summary['total_hits']);
        self::assertSame(1, $summary['window_hits']);
        self::assertSame(0, $summary['would_block_hits']);
        self::assertCount(1, $summary['last_events']);
    }

    public function testFutureHitsCountOnlyTowardsLifetimeTotal(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        foreach ([0, 864000] as $offset) {
            file_put_contents($storage->logFile(), wp_json_encode(['time' => gmdate('c', time() + $offset), 'event' => 'waf.match', 'context' => ['ip' => '192.0.2.3', 'uri' => '/' . $offset]]) . "\n", FILE_APPEND);
        }
        $summary = (new WafStats($storage))->summary();
        self::assertSame(2, $summary['total_hits']);
        self::assertSame(1, $summary['window_hits']);
        self::assertSame('/0', $summary['recent_clients'][0]['uri']);
        self::assertSame(['/0'], array_column($summary['last_events'], 'uri'));
        for ($i = 0; $i < 7; $i++) {
            touch($storage->logDirectory() . '/other-' . $i . '.log');
        }
        self::assertSame(2, (new WafStats($storage))->summary()['total_hits']);
    }

    public function testLatestEventsIncludeRetainedRotationsInAppendOrder(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $file = $storage->logFile();
        $time = gmdate('c');
        $stats = new WafStats($storage);
        for ($i = 1; $i <= 75; ++$i) {
            file_put_contents($file, wp_json_encode(['time' => $time, 'event' => 'waf.block', 'context' => ['ip' => '192.0.2.1', 'uri' => '/' . $i]]) . "\n", FILE_APPEND);
        }
        self::assertSame(['/75', '/74', '/73'], array_column($stats->summary()['last_events'], 'uri'));
        rename($file, $file . '.1');
        file_put_contents($file, wp_json_encode(['time' => $time, 'event' => 'waf.block', 'context' => ['ip' => '192.0.2.1', 'uri' => '/76']]) . "\n");
        clearstatcache();
        $summary = $stats->summary();
        self::assertSame(76, $summary['window_hits']);
        self::assertSame(['/76', '/75', '/74'], array_column($summary['last_events'], 'uri'));
        self::assertSame(76, $stats->summary()['window_hits']);
    }

    public function testSummaryIncludesHitRateRuleCountsAndLastEvents(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $records = [
            $this->record('-2 hours', 'SX-WAF-CRS-001', '203.0.113.1', 'Chrome'),
            $this->record('-30 minutes', 'SX-WAF-WP-001', '203.0.113.2', 'WPScan'),
            $this->record('-5 minutes', 'SX-WAF-CRS-001', '203.0.113.3', 'curl'),
        ];

        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', $records)) . PHP_EOL);

        $summary = (new WafStats($storage))->summary(3600, 3);

        self::assertSame(3, $summary['total_hits']);
        self::assertSame(2, $summary['window_hits']);
        self::assertSame(2.0, $summary['hit_rate_per_hour']);
        self::assertSame(2, $summary['rule_hits']['SX-WAF-CRS-001']);
        self::assertSame('203.0.113.3', $summary['last_events'][0]['ip']);
        self::assertSame('curl', $summary['last_events'][0]['browser']);
        self::assertSame('203.0.113.3', $summary['recent_clients'][0]['ip']);
        self::assertSame('curl Test Agent', $summary['recent_clients'][0]['user_agent']);
        self::assertCount(3, $summary['recent_clients']);
    }

    public function testSummarySkipsOversizedLogLines(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $oversized = '{"event":"' . str_repeat('x', 70000) . "\"}\n";
        file_put_contents($storage->logFile(), $oversized . json_encode($this->record('-5 minutes', 'SX-WAF-CRS-001', '203.0.113.3', 'curl')) . PHP_EOL);

        $summary = (new WafStats($storage))->summary(3600, 3);

        self::assertSame(1, $summary['total_hits']);
        self::assertSame('203.0.113.3', $summary['last_events'][0]['ip']);
    }

    public function testSummaryDoesNotExposeEventsWithoutValidClientIp(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $missingIp = $this->record('-4 minutes', 'SX-WAF-WP-CS-004', '203.0.113.4', 'curl');
        unset($missingIp['context']['ip']);

        $unknownIp = $this->record('-3 minutes', 'SX-WAF-WP-CS-004', 'unknown', 'curl');
        $alternateIp = $this->record('-2 minutes', 'SX-WAF-WP-CS-004', '203.0.113.5', 'curl');
        $alternateIp['context']['client_ip'] = $alternateIp['context']['ip'];
        unset($alternateIp['context']['ip']);

        file_put_contents($storage->logFile(), implode(PHP_EOL, array_map('json_encode', [$missingIp, $unknownIp, $alternateIp])) . PHP_EOL);

        $summary = (new WafStats($storage))->summary(3600, 3);

        self::assertSame(3, $summary['total_hits']);
        self::assertCount(0, $summary['last_events']);
        self::assertCount(0, $summary['recent_clients']);
    }

    public function testSameSizeReplacementAndDamagedEventsRebuildSummary(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $file = $storage->logFile();
        $line = json_encode($this->record('-1 minute', 'RULE-A', '203.0.113.3', 'curl')) . PHP_EOL;
        file_put_contents($file, $line);
        $stats = new WafStats($storage);
        self::assertSame(['RULE-A' => 1], $stats->summary()['rule_hits']);
        $mtime = filemtime($file);
        file_put_contents($file, str_replace('RULE-A', 'RULE-B', $line));
        touch($file, $mtime);
        clearstatcache();
        self::assertSame(['RULE-B' => 1], $stats->summary()['rule_hits']);

        $key = new \ReflectionMethod($stats, 'summaryStateCacheKey');
        $key->setAccessible(true);
        $name = $key->invoke($stats, 86400, 3);
        foreach (['recent_events', 'client_events'] as $field) {
            $state = get_transient($name);
            $state[$field][] = 'broken';
            set_transient($name, $state, 3600);
            self::assertSame(1, $stats->summary()['total_hits']);
            self::assertNotContains('broken', get_transient($name)[$field]);
        }
    }

    public function testSummaryProcessesOnlyAppendedLogBytesFromCachedOffset(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $logFile = $storage->logFile();

        file_put_contents($logFile, json_encode($this->record('-5 minutes', 'SX-WAF-CRS-001', '203.0.113.3', 'curl')) . PHP_EOL);
        $first = (new WafStats($storage))->summary(3600, 3);
        $firstState = $this->wafStatsTransientState();
        self::assertSame(1, $first['total_hits']);
        self::assertArrayHasKey($logFile, $firstState['files']);
        self::assertGreaterThan(0, (int) $firstState['files'][$logFile]['offset']);

        file_put_contents($logFile, json_encode($this->record('-1 minute', 'SX-WAF-WP-001', '203.0.113.4', 'WPScan')) . PHP_EOL, FILE_APPEND);
        $second = (new WafStats($storage))->summary(3600, 3);
        $secondState = $this->wafStatsTransientState();

        self::assertSame(2, $second['total_hits']);
        self::assertSame(1, $second['rule_hits']['SX-WAF-CRS-001']);
        self::assertSame(1, $second['rule_hits']['SX-WAF-WP-001']);
        self::assertGreaterThan((int) $firstState['files'][$logFile]['offset'], (int) $secondState['files'][$logFile]['offset']);
        self::assertSame('203.0.113.4', $second['last_events'][0]['ip']);
    }

    public function testSummaryWaitsForTrailingPartialLogLineBeforeAdvancingOffset(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $logFile = $storage->logFile();

        $complete = json_encode($this->record('-5 minutes', 'SX-WAF-CRS-001', '203.0.113.3', 'curl'));
        $partial = json_encode($this->record('-1 minute', 'SX-WAF-WP-001', '203.0.113.4', 'WPScan'));
        file_put_contents($logFile, $complete . PHP_EOL . $partial);

        $first = (new WafStats($storage))->summary(3600, 3);
        $firstState = $this->wafStatsTransientState();

        self::assertSame(1, $first['total_hits']);
        self::assertSame(strlen($complete . PHP_EOL), (int) $firstState['files'][$logFile]['offset']);

        file_put_contents($logFile, PHP_EOL, FILE_APPEND);
        $second = (new WafStats($storage))->summary(3600, 3);

        self::assertSame(2, $second['total_hits']);
        self::assertSame('203.0.113.4', $second['last_events'][0]['ip']);
    }

    public function testSummaryRebuildsStateAfterLogTruncation(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $logFile = $storage->logFile();

        file_put_contents($logFile, implode(PHP_EOL, [
            json_encode($this->record('-5 minutes', 'SX-WAF-CRS-001', '203.0.113.3', 'curl')),
            json_encode($this->record('-4 minutes', 'SX-WAF-WP-001', '203.0.113.4', 'WPScan')),
        ]) . PHP_EOL);
        $first = (new WafStats($storage))->summary(3600, 3);
        self::assertSame(2, $first['total_hits']);

        file_put_contents($logFile, json_encode($this->record('-1 minute', 'SX-WAF-WP-CS-004', '203.0.113.5', 'Firefox')) . PHP_EOL);
        $second = (new WafStats($storage))->summary(3600, 3);

        self::assertSame(1, $second['total_hits']);
        self::assertArrayNotHasKey('SX-WAF-CRS-001', $second['rule_hits']);
        self::assertSame('203.0.113.5', $second['last_events'][0]['ip']);
    }

    /**
     * @return array<string,mixed>
     */
    private function record(string $relativeTime, string $rule, string $ip, string $browser): array
    {
        return [
            'time' => gmdate('c', strtotime($relativeTime) ?: time()),
            'severity' => 'warning',
            'event' => 'waf.match',
            'context' => [
                'rules' => [$rule],
                'score' => 50,
                'ip' => $ip,
                'browser' => $browser,
                'user_agent' => $browser . ' Test Agent',
                'method' => 'GET',
                'uri' => '/?id=1',
            ],
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function wafStatsTransientState(): array
    {
        foreach (($GLOBALS['shieldx_test_transients'] ?? []) as $key => $record) {
            if (strpos((string) $key, 'shieldx_waf_stats_state_') === 0 && is_array($record) && isset($record['value']) && is_array($record['value'])) {
                return $record['value'];
            }
        }

        return [];
    }

    /** Issue 1364: one blocked request writes a match event and a block event, but is one hit. */
    public function testIssue1364BlockedRequestCountsOnce(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $line = static function (string $event, array $context): string {
            return wp_json_encode(['time' => gmdate('c'), 'event' => $event, 'context' => $context]) . "\n";
        };
        $match = ['ip' => '203.0.113.9', 'uri' => '/a', 'rules' => ['SX-WAF-CRS-001'], 'action' => 'block', 'would_block' => true, 'score' => 60];
        $stats = new WafStats($storage);
        $requests = 0;
        foreach (['rule_match', 'temporary_rule_match', 'body_inspection_limit', 'challenge_unavailable'] as $reason) {
            file_put_contents($storage->logFile(), $line('waf.match', $match), FILE_APPEND);
            // A report can be built between the two events.
            $stats->summary();
            file_put_contents($storage->logFile(), $line('waf.block', $match + ['reason' => $reason, 'temporary_id' => 'tmp-' . $reason, 'expires_at' => 99]), FILE_APPEND);
            $summary = $stats->summary();
            ++$requests;
            self::assertSame([$requests, $requests, $requests, $requests], [$summary['total_hits'], $summary['window_hits'], $summary['blocked_hits'], $summary['would_block_hits']], $reason);
            self::assertSame(['SX-WAF-CRS-001' => $requests], $summary['rule_hits'], $reason);
            self::assertCount(min(3, $requests), $summary['last_events'], $reason);
            self::assertSame($reason, $summary['last_events'][0]['reason']);
            self::assertSame('tmp-' . $reason, $summary['last_events'][0]['temporary_id']);
            self::assertSame(99, $summary['last_events'][0]['expires_at']);
            self::assertSame($reason, $summary['recent_clients'][0]['reason']);
        }

        // A block from an address list has no match event before it, so it counts.
        file_put_contents($storage->logFile(), $line('waf.block', ['ip' => '203.0.113.10', 'uri' => '/b', 'rules' => [], 'action' => 'block', 'reason' => 'ip_blocklist']), FILE_APPEND);
        $summary = $stats->summary();
        self::assertSame([$requests + 1, $requests + 1], [$summary['total_hits'], $summary['blocked_hits']]);
        self::assertSame('ip_blocklist', $summary['last_events'][0]['reason']);
    }
}
