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
}
