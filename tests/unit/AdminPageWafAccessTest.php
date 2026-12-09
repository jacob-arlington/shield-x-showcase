<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;
use ShieldX\Admin\AdminPage;

final class AdminPageWafAccessTest extends TestCase
{
    public function testLatestWafHitsDefaultToAllEvents(): void
    {
        $options = $this->wafHitFilterOptions([
            [
                'action' => 'log',
                'score' => 0,
            ],
        ]);
        $byValue = array_column($options, null, 'value');

        self::assertTrue((bool) $byValue['all']['checked']);
        self::assertFalse((bool) $byValue['critical']['checked']);
        self::assertFalse((bool) $byValue['logged']['checked']);
        self::assertSame(1, (int) $byValue['all']['count']);
        self::assertSame(1, (int) $byValue['logged']['count']);
    }

    public function testRecentWafRowsAreGroupedByClientIp(): void
    {
        $rows = $this->wafAccessControlRows([
            'ip_allowlist' => [],
            'ip_blocklist' => [],
            'temporary_blocks' => [],
            'reputation_allowlist' => [],
            'reputation_ip_blocklist' => [],
        ], [
            $this->event('waf.block', 'block', '203.0.113.44', '/wp-json/wp/v2/users/2', 'hit-two'),
            $this->event('waf.match', 'block', '203.0.113.44', '/wp-json/wp/v2/users/1', 'hit-one'),
        ]);

        self::assertCount(1, $rows);
        self::assertSame('203.0.113.44', $rows[0]['value']);
        self::assertSame('blocked', $rows[0]['status_type']);
        self::assertSame(2, $rows[0]['hit_count']);
        self::assertSame('hit-two', $rows[0]['ai_event_key']);
        self::assertStringContainsString('2 WAF hits from this IP', (string) $rows[0]['reason']);
        self::assertStringContainsString('/wp-json/wp/v2/users/2', (string) $rows[0]['reason']);

        $actions = isset($rows[0]['actions']) && is_array($rows[0]['actions']) ? $rows[0]['actions'] : [];
        self::assertContains('allow_ip', array_column($actions, 'action'));
        self::assertContains('block_ip', array_column($actions, 'action'));
        self::assertContains('remove_waf_events', array_column($actions, 'action'));
    }

    public function testRecentWafGroupingKeepsDifferentIpsSeparate(): void
    {
        $rows = $this->wafAccessControlRows([], [
            $this->event('waf.block', 'block', '203.0.113.44', '/wp-json/wp/v2/users/2', 'ip-one'),
            $this->event('waf.block', 'block', '198.51.100.9', '/xmlrpc.php', 'ip-two'),
        ]);

        self::assertCount(2, $rows);
        self::assertSame(['203.0.113.44', '198.51.100.9'], array_column($rows, 'value'));
        self::assertSame([1, 1], array_column($rows, 'hit_count'));
    }

    /**
     * @param array<string,mixed> $settings
     * @param array<int,array<string,mixed>> $events
     * @return array<int,array<string,mixed>>
     */
    private function wafAccessControlRows(array $settings, array $events): array
    {
        $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod(AdminPage::class, 'wafAccessControlRows');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        /** @var array<int,array<string,mixed>> $rows */
        $rows = $method->invoke($page, $settings, $events, [
            'SX-WAF-WP-001' => 'WordPress Enumeration Probe',
        ], []);

        return $rows;
    }

    /**
     * @param array<int,array<string,mixed>> $events
     * @return array<int,array{value:string,label:string,count:int,checked:bool}>
     */
    private function wafHitFilterOptions(array $events): array
    {
        $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod(AdminPage::class, 'wafHitFilterOptions');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        /** @var array<int,array{value:string,label:string,count:int,checked:bool}> $options */
        $options = $method->invoke($page, $events);

        return $options;
    }

    /**
     * @return array<string,mixed>
     */
    private function event(string $event, string $action, string $ip, string $uri, string $fingerprint): array
    {
        return [
            'time' => '2026-07-12T14:48:53+00:00',
            'event' => $event,
            'action' => $action,
            'ip' => $ip,
            'method' => 'GET',
            'uri' => $uri,
            'rules' => ['SX-WAF-WP-001'],
            'reason' => 'rule_match',
            'fingerprint' => $fingerprint,
        ];
    }
}
