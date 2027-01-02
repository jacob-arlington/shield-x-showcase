<?php

declare(strict_types=1);

namespace ShieldX\Security;

/** Answer hostname lookups from the test when it supplies them. */
function gethostbynamel(string $hostname)
{
    if (!isset($GLOBALS['shieldx_test_dns'])) {
        return \gethostbynamel($hostname);
    }
    $GLOBALS['shieldx_test_dns_lookups'] = ($GLOBALS['shieldx_test_dns_lookups'] ?? 0) + 1;

    return $GLOBALS['shieldx_test_dns'][$hostname] ?? false;
}

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\ClientIpResolver;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\ReputationFeed;
use ShieldX\Security\WafSettings;
use ShieldX\Core\RequestCache;

final class WafSettingsTest extends TestCase
{
    public function testOtherSecuritySettingsUseDefaultsForCorruptOptions(): void
    {
        $readers = [
            \ShieldX\Security\RateLimitSettings::class => 'requestRateMode',
            \ShieldX\Security\HardeningSettings::class => 'blockAuthorScans',
            \ShieldX\Security\LoginSecuritySettings::class => 'enabled',
            \ShieldX\Security\LockdownSettings::class => 'enabled',
        ];
        foreach ($readers as $class => $read) {
            $prior = get_option($class::OPTION_NAME, null);
            try {
                update_option($class::OPTION_NAME, 'malformed');
                RequestCache::forgetOption($class::OPTION_NAME);
                self::assertSame((new $class())->$read(), $class::fromWordPress()->$read());
            } finally {
                if ($prior === null) {
                    delete_option($class::OPTION_NAME);
                } else {
                    update_option($class::OPTION_NAME, $prior);
                }
                RequestCache::forgetOption($class::OPTION_NAME);
            }
        }
    }
    public function testDisabledRulesAreAppliedToManagedRules(): void
    {
        $settings = new WafSettings([
            'disabled_rules' => ['SX-WAF-CRS-001'],
            'plugin_whitelist' => [],
        ]);

        $rules = $settings->applyToRules(MinimalWaf::defaultRules());

        self::assertFalse((bool) $rules[0]['enabled']);
        self::assertTrue((bool) $rules[1]['enabled']);
    }

    public function testModeAndRuleActionsAreAppliedToManagedRules(): void
    {
        $settings = new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [
                'SX-WAF-CRS-001' => 'log',
                'SX-WAF-CRS-002' => 'block',
                'SX-WAF-CRS-003' => 'challenge',
            ],
        ]);

        $rules = $settings->applyToRules(MinimalWaf::defaultRules());

        self::assertSame('enforce', $settings->mode());
        self::assertSame('log', $rules[0]['action']);
        self::assertSame('block', $rules[1]['action']);
        self::assertSame('challenge', $rules[2]['action']);
    }

    public function testTemporaryModeAndMinutesAreNormalized(): void
    {
        $settings = new WafSettings([
            'mode' => 'temporary',
            'temporary_rule_block_minutes' => 5,
        ]);

        self::assertSame('temporary', $settings->mode());
        self::assertSame(5, $settings->temporaryRuleBlockMinutes());
    }

    public function testTemporaryModeMinutesAreBounded(): void
    {
        $low = new WafSettings([
            'temporary_rule_block_minutes' => -10,
        ]);
        $high = new WafSettings([
            'temporary_rule_block_minutes' => 999999,
        ]);

        self::assertSame(1, $low->temporaryRuleBlockMinutes());
        self::assertSame(43200, $high->temporaryRuleBlockMinutes());
    }

    public function testAdvancedInspectionSettingsAreNormalized(): void
    {
        $low = new WafSettings([
            'max_body_inspection_bytes' => 1024,
            'anomaly_threshold_enabled' => 'on',
            'anomaly_challenge_threshold' => 50,
            'anomaly_block_threshold' => 10,
        ]);
        $high = new WafSettings([
            'max_body_inspection_bytes' => 999999,
        ]);

        self::assertSame(WafSettings::MIN_MAX_BODY_INSPECTION_BYTES, $low->maxBodyInspectionBytes());
        self::assertTrue($low->anomalyThresholdEnabled());
        self::assertSame(50, $low->anomalyChallengeThreshold());
        self::assertSame(50, $low->anomalyBlockThreshold());
        self::assertSame(WafSettings::MAX_MAX_BODY_INSPECTION_BYTES, $high->maxBodyInspectionBytes());
    }

    public function testBundledRuleActionIsPreservedWithoutSavedOverride(): void
    {
        $settings = new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [],
        ]);
        $rules = $settings->applyToRules(MinimalWaf::defaultRules());
        $actionsById = [];

        foreach ($rules as $rule) {
            $actionsById[(string) $rule['id']] = (string) $rule['action'];
        }

        self::assertSame('log', $actionsById['SX-WAF-WP-005']);
        self::assertSame('default', $actionsById['SX-WAF-CRS-001']);
    }

    public function testIpAllowlistSkipsInspectionBeforeBlocks(): void
    {
        $settings = new WafSettings([
            'ip_allowlist' => ['203.0.113.10'],
            'ip_blocklist' => ['203.0.113.10'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '203.0.113.10',
        ]);

        self::assertSame('allow', $decision['action']);
        self::assertSame('ip_allowlist', $decision['reason']);
    }

    public function testServerIpHonorsExplicitBlocks(): void
    {
        $settings = new WafSettings([
            'ip_blocklist' => ['192.0.2.10'],
            'country_blocklist' => ['RU'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '192.0.2.10',
            'server_ips' => ['192.0.2.10'],
            'trusted_proxy' => true,
            'headers' => [
                'cf-ipcountry' => 'RU',
            ],
        ]);

        self::assertSame('block', $decision['action']);
        self::assertSame('ip_blocklist', $decision['reason']);
        self::assertSame('192.0.2.10', $decision['matched_value']);
    }

    public function testLoopbackRequiresInspectionByDefault(): void
    {
        $settings = new WafSettings();
        self::assertSame('inspect', $settings->assessRequest(['ip' => '127.0.0.1'])['action']);
    }

    public function testProxyHeadersPreventAutomaticServerIpAllowlisting(): void
    {
        $settings = new WafSettings([
            'ip_blocklist' => ['8.8.8.8'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '8.8.8.8',
            'server_ips' => ['8.8.8.8'],
            'headers' => [
                'x-forwarded-for' => '203.0.113.25',
            ],
        ]);

        self::assertSame('block', $decision['action']);
        self::assertSame('ip_blocklist', $decision['reason']);
    }

    public function testLoopbackProxyConfigurationWarningRequiresProxyHeadersAndNoTrustedCidrs(): void
    {
        $settings = new WafSettings();

        self::assertTrue($settings->shouldWarnForLoopbackProxyTraffic([
            [
                'ip' => '127.0.0.1',
                'headers' => [
                    'x-forwarded-for' => '203.0.113.25',
                ],
            ],
            [
                'ip' => '::1',
            ],
        ]));
        self::assertFalse($settings->shouldWarnForLoopbackProxyTraffic([
            [
                'ip' => '127.0.0.1',
            ],
        ]));
        self::assertFalse($settings->shouldWarnForLoopbackProxyTraffic([
            [
                'ip' => '127.0.0.1',
                'headers' => [
                    'x-forwarded-for' => '203.0.113.25',
                ],
            ],
            [
                'ip' => '203.0.113.26',
            ],
        ]));

        $configured = new WafSettings([
            'trusted_proxy_header' => 'x_forwarded_for',
            'trusted_proxy_cidrs' => ['8.8.8.8/32'],
        ]);
        self::assertFalse($configured->shouldWarnForLoopbackProxyTraffic([
            [
                'ip' => '127.0.0.1',
                'headers' => [
                    'x-forwarded-for' => '203.0.113.25',
                ],
            ],
        ]));
    }

    public function testCidrIpBlocklistBlocksRequest(): void
    {
        $settings = new WafSettings([
            'ip_blocklist' => ['203.0.113.0/24'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '203.0.113.55',
        ]);

        self::assertSame('block', $decision['action']);
        self::assertSame('ip_blocklist', $decision['reason']);
        self::assertSame('203.0.113.0/24', $decision['matched_value']);
    }

    public function testCountryBlocklistIgnoresUntrustedProxyCountryHeaders(): void
    {
        $settings = new WafSettings([
            'country_blocklist' => ['RU'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'headers' => [
                'cf-ipcountry' => 'ru',
            ],
        ]);

        self::assertSame('inspect', $decision['action']);
        self::assertSame('', $decision['country']);
    }

    public function testCountryBlocklistUsesTrustedProxyCountryHeaders(): void
    {
        $settings = new WafSettings([
            'country_blocklist' => ['RU'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'trusted_proxy' => true,
            'headers' => [
                'cf-ipcountry' => 'ru',
            ],
        ]);

        self::assertSame('block', $decision['action']);
        self::assertSame('country_blocklist', $decision['reason']);
        self::assertSame('RU', $decision['matched_value']);
    }

    public function testUserAgentAndReferrerBlocklistsUseSubstringMatches(): void
    {
        $settings = new WafSettings([
            'user_agent_blocklist' => ['badbot'],
            'referrer_blocklist' => ['spam.example'],
        ]);

        $uaDecision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'user_agent' => 'Example BadBot 1.0',
        ]);
        $referrerDecision = $settings->assessRequest([
            'ip' => '198.51.100.11',
            'headers' => [
                'referer' => 'https://spam.example/path',
            ],
        ]);

        self::assertSame('block', $uaDecision['action']);
        self::assertSame('user_agent_blocklist', $uaDecision['reason']);
        self::assertSame('block', $referrerDecision['action']);
        self::assertSame('referrer_blocklist', $referrerDecision['reason']);
    }

    public function testHostnameBlocklistUsesServerProvidedHostname(): void
    {
        $settings = new WafSettings([
            'hostname_blocklist' => ['scanner.example'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'remote_host' => 'crawler.scanner.example',
        ]);

        self::assertSame('block', $decision['action']);
        self::assertSame('hostname_blocklist', $decision['reason']);
        self::assertSame('scanner.example', $decision['matched_value']);
    }

    public function testHostnameBlocklistDoesNotUseUnsafeSubstringMatches(): void
    {
        $settings = new WafSettings([
            'hostname_blocklist' => ['evil.com'],
        ]);

        $lookalike = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'remote_host' => 'notevil.com',
        ]);
        $subdomain = $settings->assessRequest([
            'ip' => '198.51.100.11',
            'remote_host' => 'scanner.evil.com',
        ]);

        self::assertSame('inspect', $lookalike['action']);
        self::assertSame('block', $subdomain['action']);
        self::assertSame('evil.com', $subdomain['matched_value']);
    }

    public function testReputationEntriesAreIgnoredUntilEnabled(): void
    {
        $settings = new WafSettings([
            'reputation_enabled' => false,
            'reputation_ip_blocklist' => ['198.51.100.10'],
            'reputation_hostname_blocklist' => ['scanner.example'],
            'reputation_user_agent_blocklist' => ['bad-reputation-agent'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'remote_host' => 'scanner.example',
            'user_agent' => 'bad-reputation-agent',
        ]);

        self::assertSame('inspect', $decision['action']);
    }

    public function testReputationFeedCanBlockIpHostnameAndUserAgent(): void
    {
        $settings = new WafSettings([
            'reputation_enabled' => true,
            'reputation_ip_blocklist' => ['198.51.100.10'],
            'reputation_hostname_blocklist' => ['scanner.example'],
            'reputation_user_agent_blocklist' => ['bad-reputation-agent'],
        ]);

        $ipDecision = $settings->assessRequest([
            'ip' => '198.51.100.10',
        ]);
        $hostnameDecision = $settings->assessRequest([
            'ip' => '198.51.100.11',
            'remote_host' => 'crawler.scanner.example',
        ]);
        $userAgentDecision = $settings->assessRequest([
            'ip' => '198.51.100.12',
            'user_agent' => 'Example bad-reputation-agent',
        ]);

        self::assertSame('reputation_ip_blocklist', $ipDecision['reason']);
        self::assertSame('reputation_hostname_blocklist', $hostnameDecision['reason']);
        self::assertSame('reputation_user_agent_blocklist', $userAgentDecision['reason']);
    }

    public function testReputationAllowlistBypassesFeedMatches(): void
    {
        $settings = new WafSettings([
            'reputation_enabled' => true,
            'reputation_ip_blocklist' => ['198.51.100.0/24'],
            'reputation_hostname_blocklist' => ['scanner.example'],
            'reputation_user_agent_blocklist' => ['badbot'],
            'reputation_allowlist' => ['198.51.100.10', 'trusted.example', 'goodbot'],
        ]);
        // A hostname counts only after its own lookup returned the visitor's address.
        $GLOBALS['shieldx_test_dns'] = ['app.trusted.example' => ['198.51.100.11']];

        $ipDecision = $settings->assessRequest([
            'ip' => '198.51.100.10',
        ]);
        $hostnameDecision = $settings->assessRequest([
            'ip' => '198.51.100.11',
            'remote_host' => 'app.trusted.example',
        ]);
        $userAgentDecision = $settings->assessRequest([
            'ip' => '192.0.2.12',
            'user_agent' => 'goodbot badbot',
        ]);

        self::assertSame('inspect', $ipDecision['action']);
        unset($GLOBALS['shieldx_test_dns'], $GLOBALS['shieldx_test_dns_lookups']);
        self::assertSame('inspect', $hostnameDecision['action']);
        self::assertSame('reputation_user_agent_blocklist', $userAgentDecision['reason']);
    }

    public function testReputationAllowlistDoesNotTrustUserAgentOrReferrerText(): void
    {
        $settings = new WafSettings([
            'reputation_enabled' => true,
            'reputation_user_agent_blocklist' => ['badbot'],
            'reputation_allowlist' => ['goodbot', 'trusted.example'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.12',
            'user_agent' => 'goodbot badbot',
            'referrer' => 'https://trusted.example/path',
        ]);

        self::assertSame('reputation_user_agent_blocklist', $decision['reason']);
    }

    public function testUnreadableOptionFallsBackToDefaultsWithoutBlocking(): void
    {
        $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] = 'corrupt';
        RequestCache::clear();

        try {
            $settings = WafSettings::fromWordPress();

            self::assertTrue($settings->configurationUnavailable());
            self::assertSame('inspect', $settings->assessRequest(['ip' => '203.0.113.10'])['action']);
            self::assertSame('log_only', $settings->mode());
        } finally {
            unset($GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME]);
            RequestCache::clear();
        }
    }

    public function testClientHostnameHeaderDoesNotBypassReputationIpBlock(): void
    {
        $settings = new WafSettings([
            'reputation_enabled' => true,
            'reputation_ip_blocklist' => ['198.51.100.0/24'],
            'reputation_allowlist' => ['trusted.example'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'headers' => [
                'x-shieldx-client-hostname' => 'app.trusted.example',
            ],
        ]);

        self::assertSame('block', $decision['action']);
        self::assertSame('reputation_ip_blocklist', $decision['reason']);
    }

    public function testClientHostnameHeaderDoesNotTriggerHostnameBlock(): void
    {
        $settings = new WafSettings([
            'hostname_blocklist' => ['scanner.example'],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.10',
            'headers' => [
                'x-shieldx-client-hostname' => 'crawler.scanner.example',
            ],
        ]);

        self::assertSame('inspect', $decision['action']);
    }

    public function testReputationFeedPayloadMapsCommonListNames(): void
    {
        $settings = ReputationFeed::settingsFromPayload([
            'ips' => "1.1.1.1\n1.0.0.1",
            'hosts' => ['scanner.example'],
            'user_agent_blocklist' => ['badbot'],
            'allowlist' => ['trusted.example'],
        ]);

        self::assertSame(['1.1.1.1', '1.0.0.1'], $settings['reputation_ip_blocklist']);
        self::assertSame(['scanner.example'], $settings['reputation_hostname_blocklist']);
        self::assertSame(['badbot'], $settings['reputation_user_agent_blocklist']);
        self::assertSame(['trusted.example'], $settings['reputation_allowlist']);
    }

    public function testReputationFeedPayloadRejectsPrivateAndInvalidAddressEntries(): void
    {
        $settings = ReputationFeed::settingsFromPayload([
            'ips' => ['1.1.1.1', '1.1.1.0/24', '127.0.0.1', '10.0.0.0/8', '1.1.1.1/8', 'not-an-ip'],
            'hosts' => ['scanner.example', 'localhost', 'invalid host'],
        ]);

        self::assertSame(['1.1.1.1', '1.1.1.0/24'], $settings['reputation_ip_blocklist']);
        self::assertSame(['scanner.example'], $settings['reputation_hostname_blocklist']);
    }

    public function testReputationFeedPayloadSchemaRejectsUnsupportedShapes(): void
    {
        $schemaError = new \ReflectionMethod(ReputationFeed::class, 'schemaError');
        if (PHP_VERSION_ID < 80100) {
            $schemaError->setAccessible(true);
        }

        self::assertSame('', $schemaError->invoke(null, [
            'version' => '1',
            'ips' => ['198.51.100.10'],
            'hosts' => "scanner.example\nbot.example",
        ]));
        self::assertNotSame('', $schemaError->invoke(null, ['version' => '1']));
        self::assertNotSame('', $schemaError->invoke(null, ['ips' => [['nested']]]));
        self::assertNotSame('', $schemaError->invoke(null, ['unexpected' => ['198.51.100.10']]));
    }

    public function testReputationFeedUrlHasLengthCap(): void
    {
        $settings = new WafSettings([
            'reputation_feed_url' => 'https://example.com/' . str_repeat('a', WafSettings::MAX_REPUTATION_FEED_URL_LENGTH),
        ]);

        self::assertSame('', $settings->all()['reputation_feed_url']);
    }

    public function testReputationFeedUrlRequiresHttps(): void
    {
        $http = new WafSettings([
            'reputation_feed_url' => 'http://updates.example.com/feed.json',
        ]);
        $https = new WafSettings([
            'reputation_feed_url' => 'https://updates.example.com/feed.json',
        ]);
        $sanitizeUrl = new \ReflectionMethod(ReputationFeed::class, 'sanitizeUrl');
        if (PHP_VERSION_ID < 80100) {
            $sanitizeUrl->setAccessible(true);
        }

        self::assertSame('', $http->all()['reputation_feed_url']);
        self::assertSame('https://updates.example.com/feed.json', $https->all()['reputation_feed_url']);
        self::assertSame('', $sanitizeUrl->invoke(null, 'http://updates.example.com/feed.json'));
        self::assertSame('https://updates.example.com/feed.json', $sanitizeUrl->invoke(null, 'https://updates.example.com/feed.json'));
        self::assertFalse(ReputationFeed::isSafeFeedUrl('https://localhost/feed.json'));
        self::assertFalse(ReputationFeed::isSafeFeedUrl('https://10.0.0.5/feed.json'));
        self::assertFalse(ReputationFeed::isSafeFeedUrl('https://metadata.google.internal/feed.json'));
    }

    public function testReputationSchedulerStatusFieldsArePreserved(): void
    {
        $settings = new WafSettings([
            'reputation_last_attempt' => 1234567890,
            'reputation_last_status' => 'completed',
            'reputation_last_error' => '',
        ]);
        $all = $settings->all();

        self::assertSame(1234567890, $all['reputation_last_attempt']);
        self::assertSame('completed', $all['reputation_last_status']);
    }

    public function testReputationFeedRunWithoutUrlRecordsSkippedSchedulerState(): void
    {
        require_once __DIR__ . '/support/ReputationFeedDatabase.php';
        $oldDb = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = new ReputationFeedDatabase();
        $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] = [];

        try {
            $result = ReputationFeed::runNow();
            self::assertFalse($result['ok']);
            self::assertStringContainsString('skipped', $result['message']);
            $stored = $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] ?? [];

            self::assertIsArray($stored);
            self::assertGreaterThan(0, (int) ($stored['reputation_last_attempt'] ?? 0));
            self::assertSame('skipped', $stored['reputation_last_status'] ?? '');
            self::assertSame('', $stored['reputation_last_error'] ?? '');
        } finally {
            $GLOBALS['wpdb'] = $oldDb;
            unset($GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME]);
        }
    }

    public function testFeedRefreshPreservesConcurrentChanges(): void
    {
        require_once __DIR__ . '/support/ReputationFeedDatabase.php';
        $oldDb = $GLOBALS['wpdb'] ?? null;
        try {
            foreach (['beforeSecondRead', 'beforeWrite'] as $stage) {
                update_option(WafSettings::OPTION_NAME, []);
                $GLOBALS['wpdb'] = new ReputationFeedDatabase();
                $GLOBALS['wpdb']->$stage = static function (): void {
                    update_option(WafSettings::OPTION_NAME, ['reputation_feed_url' => 'https://example.org/new.json']);
                };
                $result = ReputationFeed::runNow();
                self::assertFalse($result['ok']);
                self::assertStringContainsString('settings changed', $result['message']);
                self::assertSame(['reputation_feed_url' => 'https://example.org/new.json'], get_option(WafSettings::OPTION_NAME));
            }
            update_option(WafSettings::OPTION_NAME, []);
            $GLOBALS['wpdb'] = new ReputationFeedDatabase();
            $GLOBALS['wpdb']->beforeSecondRead = static function (): void {
                update_option(WafSettings::OPTION_NAME, ['other_setting' => 'new']);
            };
            ReputationFeed::runScheduled();
            $saved = get_option(WafSettings::OPTION_NAME);
            self::assertSame('new', $saved['other_setting']);
            self::assertSame('skipped', $saved['reputation_last_status']);
        } finally {
            $GLOBALS['wpdb'] = $oldDb;
            unset($GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME]);
        }
    }

    public function testTemporaryBlocksExpireAndCanMatch(): void
    {
        $settings = new WafSettings([
            'temporary_blocks' => [
                [
                    'id' => 'abcdef1234567890',
                    'type' => 'ip',
                    'value' => '198.51.100.9',
                    'expires_at' => time() + 60,
                ],
                [
                    'id' => 'deadbeef12345678',
                    'type' => 'ip',
                    'value' => '198.51.100.10',
                    'expires_at' => time() - 60,
                ],
            ],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.9',
        ]);
        $settingsSnapshot = $settings->all();

        self::assertSame('block', $decision['action']);
        self::assertSame('temporary_ip_block', $decision['reason']);
        self::assertSame('abcdef1234567890', $decision['temporary_id']);
        self::assertCount(1, $settingsSnapshot['temporary_blocks']);
    }

    public function testEvaluationBudgetTemporaryBlocksAreDiscarded(): void
    {
        $settings = new WafSettings([
            'temporary_blocks' => [
                [
                    'id' => 'abcdef1234567890',
                    'type' => 'ip',
                    'value' => '198.51.100.9',
                    'expires_at' => time() + 60,
                    'reason' => 'Automatic WAF temporary block after rules: SHIELDX-WAF-EVALUATION-BUDGET.',
                ],
            ],
        ]);

        $decision = $settings->assessRequest([
            'ip' => '198.51.100.9',
        ]);
        $settingsSnapshot = $settings->all();

        self::assertSame('inspect', $decision['action']);
        self::assertSame([], $settingsSnapshot['temporary_blocks']);
    }

    public function testPluginWhitelistMatchesPluginAssetPaths(): void
    {
        $settings = new WafSettings([
            'plugin_whitelist' => ['contact-form-7'],
        ]);

        self::assertTrue($settings->isPluginWhitelistedRequest([
            'uri' => '/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=6.1',
        ]));
    }

    public function testPluginWhitelistRequiresWordPressPluginPathSegment(): void
    {
        $settings = new WafSettings([
            'plugin_whitelist' => ['contact-form-7'],
        ]);

        self::assertFalse($settings->isPluginWhitelistedRequest([
            'uri' => '/wp-content/uploads/cache/wp-content/plugins/contact-form-7/shell.php',
        ]));
    }

    public function testPluginWhitelistMatchesSingleFilePlugins(): void
    {
        $settings = new WafSettings([
            'plugin_whitelist' => ['hello'],
        ]);

        self::assertTrue($settings->isPluginWhitelistedRequest([
            'uri' => '/wp-content/plugins/hello.php',
        ]));
    }

    public function testPluginWhitelistDoesNotBypassTraversalPaths(): void
    {
        $settings = new WafSettings([
            'plugin_whitelist' => ['contact-form-7'],
        ]);

        self::assertFalse($settings->isPluginWhitelistedRequest([
            'uri' => '/wp-content/plugins/contact-form-7/../../wp-config.php',
        ]));
    }

    public function testPluginWhitelistDoesNotBypassSensitiveFilePaths(): void
    {
        $settings = new WafSettings([
            'plugin_whitelist' => ['contact-form-7'],
        ]);

        self::assertFalse($settings->isPluginWhitelistedRequest([
            'uri' => '/wp-content/plugins/contact-form-7/wp-config.php.bak',
        ]));
    }

    public function testPluginSlugFromFileSupportsDirectoryAndSingleFilePlugins(): void
    {
        self::assertSame('akismet', WafSettings::pluginSlugFromFile('akismet/akismet.php'));
        self::assertSame('hello', WafSettings::pluginSlugFromFile('hello.php'));
    }

    public function testEmergencySafeModeUnblocksCurrentIpAndDisablesBlockingOverrides(): void
    {
        $settings = new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [
                'SX-WAF-CRS-001' => 'block',
                'SX-WAF-CRS-002' => 'challenge',
                'SX-WAF-CRS-003' => 'log',
            ],
            'ip_blocklist' => ['203.0.113.0/24', '198.51.100.7'],
            'temporary_blocks' => [
                [
                    'id' => 'abcdef1234567890',
                    'type' => 'ip',
                    'value' => '203.0.113.7',
                    'expires_at' => time() + 600,
                ],
            ],
        ]);

        $result = $settings->emergencySafeModeForIp('203.0.113.7');
        $snapshot = $settings->all();

        self::assertSame('enforce', $result['mode']);
        self::assertSame(1, $result['ip_block_entries_removed']);
        self::assertSame(1, $result['temporary_blocks_removed']);
        self::assertSame(2, $result['rule_block_overrides_removed']);
        self::assertContains('203.0.113.7', $snapshot['ip_allowlist']);
        self::assertNotContains('203.0.113.0/24', $snapshot['ip_blocklist']);
        self::assertSame(['SX-WAF-CRS-003' => 'log'], $snapshot['rule_actions']);
    }

    public function testEmergencySafeModeCanChangeModeWithoutIpAllowlisting(): void
    {
        $settings = new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [
                'SX-WAF-CRS-001' => 'block',
            ],
            'ip_blocklist' => ['203.0.113.7'],
        ]);

        $result = $settings->emergencySafeModeForIp('203.0.113.7', true, false, false, true);
        $snapshot = $settings->all();

        self::assertSame('log_only', $result['mode']);
        self::assertSame(0, $result['ip_block_entries_removed']);
        self::assertFalse($result['ip_allowlisted']);
        self::assertContains('203.0.113.7', $snapshot['ip_blocklist']);
        self::assertSame([], $snapshot['ip_allowlist']);
        self::assertSame([], $snapshot['rule_actions']);
    }

    public function testProxyHeadersAreIgnoredUnlessRemoteAddressIsTrusted(): void
    {
        $settings = new WafSettings([
            'trusted_proxy_header' => 'x_forwarded_for',
            'trusted_proxy_cidrs' => [],
        ]);

        $ip = ClientIpResolver::fromServer([
            'REMOTE_ADDR' => '198.51.100.10',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.99',
        ], $settings);

        self::assertSame('198.51.100.10', $ip);
    }

    public function testForwardedForUsesNearestUntrustedAddress(): void
    {
        $settings = new WafSettings([
            'trusted_proxy_header' => 'x_forwarded_for',
            'trusted_proxy_cidrs' => ['198.41.0.0/16', '10.0.0.0/8'],
        ]);

        $ip = ClientIpResolver::fromServer([
            'REMOTE_ADDR' => '198.41.0.10',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.250, 198.51.100.23, 10.0.0.8, 198.41.0.10',
        ], $settings);

        self::assertSame('198.51.100.23', $ip);
    }

    /** Issue 1242: a proxy that adds a port must not make the next, unverified entry count. */
    public function testForwardedForReadsPortsAndNeverSkipsAnUnreadableHop(): void
    {
        $settings = new WafSettings(['trusted_proxy_header' => 'x_forwarded_for', 'trusted_proxy_cidrs' => ['198.51.100.0/24', '10.0.0.0/8']]);
        foreach ([
            '203.0.113.5' => '203.0.113.5',
            '203.0.113.5:54321' => '203.0.113.5',
            '192.0.2.77, 203.0.113.5:54321' => '203.0.113.5',
            '192.0.2.77, 203.0.113.5:54321, 10.0.0.8:80' => '203.0.113.5',
            '192.0.2.77, [2001:db8::5]:443' => '2001:db8::5',
            '192.0.2.77, 203.0.113.5:99999' => '198.51.100.10',
            '192.0.2.77, unknown' => '198.51.100.10',
            '192.0.2.77, , 10.0.0.8' => '198.51.100.10',
        ] as $header => $expected) {
            self::assertSame($expected, ClientIpResolver::fromServer(['REMOTE_ADDR' => '198.51.100.10', 'HTTP_X_FORWARDED_FOR' => $header], $settings), $header);
        }
        self::assertSame('203.0.113.9', ClientIpResolver::fromServer(['REMOTE_ADDR' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '192.0.2.77'], $settings));
    }

    /** Issue 1245: a dual-stack server reports IPv4 visitors as ::ffff:203.0.113.5. */
    public function testMappedIpv4AddressesMatchIpv4Rules(): void
    {
        $settings = new WafSettings([
            'mode' => 'enforce', 'trusted_proxy_header' => 'x_forwarded_for', 'trusted_proxy_cidrs' => ['198.51.100.0/24'],
            'ip_blocklist' => ['203.0.113.5', '203.0.114.0/24', '2a00:1450::5'], 'ip_allowlist' => ['192.0.2.77'],
        ]);
        foreach (['', '::ffff:'] as $prefix) {
            foreach (['203.0.113.5' => 'ip_blocklist', '203.0.114.9' => 'ip_blocklist', '192.0.2.77' => 'ip_allowlist', '203.0.115.1' => ''] as $address => $reason) {
                $ip = ClientIpResolver::fromServer(['REMOTE_ADDR' => $prefix . $address], $settings);
                self::assertSame((string) $address, $ip);
                self::assertSame($reason, (string) $settings->assessRequest(['ip' => $prefix . $address, 'uri' => '/'])['reason'], $prefix . $address);
            }
            self::assertSame('203.0.113.5', ClientIpResolver::fromServer(['REMOTE_ADDR' => $prefix . '198.51.100.10', 'HTTP_X_FORWARDED_FOR' => $prefix . '203.0.113.5'], $settings));
        }
        self::assertSame('ip_blocklist', $settings->assessRequest(['ip' => '2a00:1450::5', 'uri' => '/'])['reason']);
    }

    /** Issue 1266: a full browser name contains a comma and must stay one entry. */
    public function testBrowserEntriesKeepCommasWhileAddressAndCountryListsStillSplit(): void
    {
        $agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.51 Safari/537.36';
        $settings = new WafSettings([
            'mode' => 'enforce',
            'user_agent_blocklist' => $agent . "\nBadBot/1.0",
            'ip_blocklist' => '203.0.113.5, 203.0.113.6',
            'country_blocklist' => 'NL,BE',
        ]);
        self::assertSame(['BadBot/1.0', $agent], array_values($settings->all()['user_agent_blocklist']));
        self::assertSame(['203.0.113.5', '203.0.113.6'], array_values($settings->all()['ip_blocklist']));
        self::assertEqualsCanonicalizing(['NL', 'BE'], $settings->all()['country_blocklist']);
        foreach ([$agent => 'block', 'BadBot/1.0' => 'block', str_replace('Chrome/99.0.4844.51', 'Chrome/143.0.0.0', $agent) => 'inspect'] as $visitor => $action) {
            self::assertSame($action, $settings->assessRequest(['ip' => '198.51.100.7', 'user_agent' => $visitor, 'uri' => '/'])['action'], $visitor);
        }
        self::assertSame(
            ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML', 'like Gecko) Chrome/99.0.4844.51 Safari/537.36'],
            WafSettings::incompleteUserAgentEntries(array_merge(explode(', ', $agent), [$agent, 'BadBot/1.0', 'curl/8 (test)']))
        );
        self::assertSame([$agent, 'BadBot', 'EvilBot'], ReputationFeed::settingsFromPayload(['user_agents' => $agent . ', BadBot,EvilBot'])['reputation_user_agent_blocklist']);
    }

    /** Issue 1266: a long feed list in one string is split in linear time. */
    public function testLongFeedBrowserListsAreSplitQuickly(): void
    {
        $agent = 'Mozilla/5.0 (KHTML, like Gecko) X';
        foreach (['badbot/1.0,', 'a(b,', '(,'] as $entry) {
            $started = microtime(true);
            $list = ReputationFeed::settingsFromPayload(['user_agents' => $agent . ',' . substr(str_repeat($entry, 250000), 0, 500000)])['reputation_user_agent_blocklist'];
            self::assertLessThan(2.0, microtime(true) - $started, $entry);
            self::assertSame($agent, $list[0]);
            self::assertContains(rtrim($entry, ','), $list);
        }
    }

    /**
     * Issue 1272: WordPress in a folder below the home address.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testPluginAllowlistFindsPluginsWhenWordPressHasItsOwnFolder(): void
    {
        define('WP_PLUGIN_URL', 'https://example.test/wp/wp-content/plugins');
        $settings = new WafSettings(['plugin_whitelist' => ['my-plugin']]);
        self::assertSame('my-plugin', $settings->whitelistedPluginForRequest(['uri' => '/wp/wp-content/plugins/my-plugin/api.php']));
        self::assertSame('', $settings->whitelistedPluginForRequest(['uri' => '/wp/wp-content/plugins/other/api.php']));
        self::assertSame('', $settings->whitelistedPluginForRequest(['uri' => '/x/wp-content/plugins/my-plugin/api.php']));
        self::assertSame('', $settings->whitelistedPluginForRequest(['uri' => '/wp/wp-content/plugins/my-plugin/../../../wp-login.php']));
    }

    /** Issue 1273: anyone can name their own address "googlebot.com"; the name must point back to it. */
    public function testReputationAllowlistNeedsAHostnameThatPointsBackToTheAddress(): void
    {
        $previous = $GLOBALS['shieldx_test_transients'] ?? null;
        $settings = new WafSettings(['mode' => 'enforce', 'reputation_enabled' => true, 'reputation_ip_blocklist' => ['198.51.100.0/24'], 'reputation_allowlist' => ['trusted.example']]);
        $assess = static function (string $ip, string $host) use ($settings): string {
            return (string) $settings->assessRequest(['ip' => $ip, 'remote_host' => $host])['action'];
        };
        try {
            $GLOBALS['shieldx_test_transients'] = [];
            $GLOBALS['shieldx_test_dns'] = ['real.trusted.example' => ['198.51.100.11'], 'fake.trusted.example' => ['192.0.2.1']];
            self::assertSame('inspect', $assess('198.51.100.11', 'real.trusted.example'));
            self::assertSame('block', $assess('198.51.100.12', 'fake.trusted.example'));
            self::assertSame('block', $assess('198.51.100.13', 'missing.trusted.example'), 'A failed lookup counts as unverified.');
            self::assertSame('block', $assess('198.51.100.11', 'real.other.example'));

            $lookups = $GLOBALS['shieldx_test_dns_lookups'];
            foreach (['198.51.100.11' => 'real', '198.51.100.12' => 'fake', '198.51.100.13' => 'missing'] as $ip => $host) {
                $assess((string) $ip, $host . '.trusted.example');
            }
            self::assertSame($lookups, $GLOBALS['shieldx_test_dns_lookups'], 'Results are cached.');
        } finally {
            unset($GLOBALS['shieldx_test_dns'], $GLOBALS['shieldx_test_dns_lookups'], $GLOBALS['shieldx_test_transients']);
            if ($previous !== null) {
                $GLOBALS['shieldx_test_transients'] = $previous;
            }
        }
    }

    public function testForwardedForWithOnlyTrustedHopsFallsBackToDirectPeer(): void
    {
        $settings = new WafSettings([
            'trusted_proxy_header' => 'x_forwarded_for',
            'trusted_proxy_cidrs' => ['198.41.0.0/16'],
        ]);

        $ip = ClientIpResolver::fromServer([
            'REMOTE_ADDR' => '198.41.0.10',
            'HTTP_X_FORWARDED_FOR' => '198.41.0.20, 198.41.0.10',
        ], $settings);

        self::assertSame('198.41.0.10', $ip);
    }

    public function testTrustedProxyCidrsRejectReservedAndCatchAllRanges(): void
    {
        self::assertSame('', ClientIpResolver::sanitizeIpRange('127.0.0.1'));
        self::assertSame('', ClientIpResolver::sanitizeIpRange('169.254.0.0/16'));
        self::assertSame('', ClientIpResolver::sanitizeIpRange('0.0.0.0/0'));
        self::assertSame('', ClientIpResolver::sanitizeIpRange('::/0'));
        self::assertSame('10.0.0.0/8', ClientIpResolver::sanitizeIpRange('10.0.0.0/8'));
        self::assertSame('198.41.0.0/16', ClientIpResolver::sanitizeIpRange('198.41.0.0/16'));
    }

    public function testTrustedProxySettingsAllowLoopbackAndCanonicalizeIpv6(): void
    {
        self::assertSame('127.0.0.1', ClientIpResolver::sanitizeIpRange('127.0.0.1', true));
        self::assertSame('::1/128', ClientIpResolver::sanitizeIpRange('0:0:0:0:0:0:0:1/128', true));

        $settings = new WafSettings([
            'trusted_proxy_cidrs' => [
                '127.0.0.1',
                '0:0:0:0:0:0:0:1/128',
            ],
        ]);

        self::assertSame(['127.0.0.1', '::1/128'], $settings->trustedProxyCidrs());
    }

    /** @return array<string,mixed> */
    private function syncAutomaticBlock(string $ip): array
    {
        $plugin = (new \ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod($plugin, 'syncWafRuleTemporaryBlock');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke($plugin, ['ip' => $ip], ['blocking_rules' => ['SX-WAF-CRS-001']]);
    }

    /** Issue 1324: an automatic block adds itself to the newest settings and changes nothing else. */
    public function testIssue1324AutomaticBlockKeepsSettingsSavedDuringTheRequest(): void
    {
        require_once __DIR__ . '/support/ReputationFeedDatabase.php';
        $oldDb = $GLOBALS['wpdb'] ?? null;
        $admin = ['id' => 'abcdef1234567890', 'type' => 'country', 'value' => 'FR', 'expires_at' => time() + 60];
        try {
            foreach (['beforeSecondRead', 'beforeWrite'] as $stage) {
                update_option(WafSettings::OPTION_NAME, ['mode' => 'temporary']);
                WafSettings::fromWordPress();
                $GLOBALS['wpdb'] = $db = new ReputationFeedDatabase();
                $save = static function () use ($db, $stage, $admin): void {
                    $db->$stage = null;
                    update_option(WafSettings::OPTION_NAME, ['mode' => 'temporary', 'ip_blocklist' => ['203.0.113.9'], 'future_setting' => 'kept', 'temporary_blocks' => [$admin]]);
                };
                $db->$stage = $save;
                if ($stage === 'beforeSecondRead') {
                    // The administrator saved after this request loaded its settings.
                    $save();
                }
                $result = $this->syncAutomaticBlock('198.51.100.7');
                $saved = get_option(WafSettings::OPTION_NAME);
                self::assertSame(['203.0.113.9'], $saved['ip_blocklist'] ?? null, $stage);
                self::assertSame('kept', $saved['future_setting'] ?? null);
                self::assertSame(WafSettings::automaticBlockId('198.51.100.7'), $result['temporary_id']);
                self::assertEqualsCanonicalizing(['FR', '198.51.100.7'], array_column($saved['temporary_blocks'], 'value'));
            }

            // Another block saved at the same moment stays too, and a repeated attack keeps its first expiry.
            $GLOBALS['wpdb'] = new ReputationFeedDatabase();
            $first = $this->syncAutomaticBlock('198.51.100.8');
            self::assertSame($first, $this->syncAutomaticBlock('198.51.100.8'));
            self::assertCount(3, get_option(WafSettings::OPTION_NAME)['temporary_blocks']);

            // The administrator just turned automatic blocks off.
            update_option(WafSettings::OPTION_NAME, ['mode' => 'log_only']);
            self::assertSame([], $this->syncAutomaticBlock('198.51.100.9'));
            self::assertSame(['mode' => 'log_only'], get_option(WafSettings::OPTION_NAME));

            // Constant conflicts or a broken database store nothing and never stop the block page.
            update_option(WafSettings::OPTION_NAME, ['mode' => 'temporary']);
            $GLOBALS['wpdb'] = $db = new ReputationFeedDatabase();
            $changes = 0;
            $db->beforeWrite = static function () use (&$changes): void {
                update_option(WafSettings::OPTION_NAME, ['mode' => 'temporary', 'change' => ++$changes]);
            };
            self::assertSame([], $this->syncAutomaticBlock('198.51.100.9'));
            self::assertSame(['mode' => 'temporary', 'change' => $changes], get_option(WafSettings::OPTION_NAME));
            $GLOBALS['wpdb'] = null;
            self::assertSame([], $this->syncAutomaticBlock('198.51.100.9'));
        } finally {
            $GLOBALS['wpdb'] = $oldDb;
            unset($GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME]);
        }
    }

    /** Issue 1324: new automatic blocks do not make an administrator's save fail. Another edit still does. */
    public function testIssue1324FormSaveRetriesOnlyForAutomaticBlocks(): void
    {
        require_once __DIR__ . '/support/ReputationFeedDatabase.php';
        $oldDb = $GLOBALS['wpdb'] ?? null;
        try {
            foreach (['temporary_blocks' => [['id' => 'x']], 'ip_allowlist' => ['203.0.113.9']] as $key => $change) {
                update_option(WafSettings::OPTION_NAME, ['mode' => 'temporary']);
                $GLOBALS['wpdb'] = $db = new ReputationFeedDatabase();
                $db->beforeWrite = static function () use ($db, $key, $change): void {
                    $db->beforeWrite = null;
                    update_option(WafSettings::OPTION_NAME, ['mode' => 'temporary', $key => $change]);
                };
                $failed = false;
                try {
                    (new WafSettings())->save([], [], ['mode' => 'enforce'], true);
                } catch (\RuntimeException $error) {
                    $failed = true;
                }
                self::assertSame($key === 'ip_allowlist', $failed);
                self::assertSame($failed ? 'temporary' : 'enforce', get_option(WafSettings::OPTION_NAME)['mode']);
            }
        } finally {
            $GLOBALS['wpdb'] = $oldDb;
            unset($GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME]);
        }
    }

    /** Issue 1335: automatic blocks are limited, soonest expiry first. Administrator entries always stay. */
    public function testIssue1335AutomaticBlocksAreLimitedWithoutDroppingAdministratorEntries(): void
    {
        $id = static function (string $ip): string {
            return substr(sha1('waf-rule|' . $ip), 0, 16);
        };
        $now = time();
        $blocks = [];
        for ($i = 0; $i < 1500; $i++) {
            $ip = $i % 2 ? long2ip(ip2long('11.0.0.0') + $i) : '2400:cb00::' . dechex($i + 1);
            $blocks[] = ['id' => $id($ip), 'type' => 'ip', 'value' => $ip, 'expires_at' => $now + 1000 + $i];
        }
        for ($i = 0; $i < 1200; $i++) {
            $blocks[] = ['id' => sprintf('%016x', $i + 1), 'type' => 'ip', 'value' => long2ip(ip2long('12.0.0.0') + $i), 'expires_at' => $now + 600];
        }

        $saved = (new WafSettings(['mode' => 'temporary', 'temporary_blocks' => $blocks]))->all()['temporary_blocks'];
        $automatic = array_filter($saved, static function (array $block) use ($id): bool {
            return $block['id'] === $id($block['value']);
        });
        self::assertCount(1000, $automatic);
        self::assertSame($now + 1500, min(array_column($automatic, 'expires_at')));
        self::assertCount(1200, array_diff(array_column($saved, 'id'), array_column($automatic, 'id')));

        // The newest attacker is stored even when its block is the shortest.
        $update = WafSettings::addAutomaticBlock($saved, '198.51.100.7', $now + 300, 'Test');
        self::assertCount(2200, $update['blocks']);
        self::assertSame('block', (new WafSettings(['temporary_blocks' => $update['blocks']]))->assessRequest(['ip' => '198.51.100.7'])['action']);
        self::assertNotContains($now + 1500, array_column($update['blocks'], 'expires_at'));

        // Control: a list below the limit is unchanged.
        self::assertCount(900, (new WafSettings(['temporary_blocks' => array_slice($blocks, 0, 900)]))->all()['temporary_blocks']);
    }

    /** Issue 1440: an exception for a plugin folder counts only when a file of that plugin runs. */
    public function testIssue1440PluginExceptionNeedsAFileOfThatPlugin(): void
    {
        $settings = new WafSettings(['plugin_whitelist' => ['my-plugin']]);
        $uri = '/wp-content/plugins/my-plugin/api.php';
        self::assertSame('my-plugin', $settings->whitelistedPluginForRequest(['uri' => $uri . '/x', 'script' => $uri]));
        self::assertSame('my-plugin', $settings->whitelistedPluginForRequest(['uri' => $uri]));
        self::assertSame('', $settings->whitelistedPluginForRequest(['uri' => '/wp-content/plugins/my-plugin/none', 'script' => '/index.php']));
        self::assertSame('', $settings->whitelistedPluginForRequest(['uri' => '/wp-content%252Fplugins/my-plugin/x', 'script' => '/index.php']));
    }

    /** Saved lists skip cleaning only when cleaning would change nothing, on every PHP version. */
    public function testFastListCleaningGivesTheSameResultAsCleaningEveryEntry(): void
    {
        $ips = ['', '0', ' 8.8.8.8 ', '08.8.8.8', '8.8.8.8/0', '8.8.8.8/08', '8.8.8.8/32', '8.8.8.8/33', "8.8.8.8\n", '8.8.8', '256.1.1.1', '2001:DB8::1', '2001:db8::/32', '::ffff:8.8.8.8', '::ffff:8.8.8.0/120', 'text'];
        for ($first = 0; $first < 256; $first++) {
            foreach (['0.0', '18.0', '51.100', '168.1', '254.169'] as $middle) {
                array_push($ips, "$first.$middle.9", "$first.$middle.0/" . ($first % 34));
            }
        }
        $texts = ['', '0', '00', ' a', "a\n", "a\tb", 'a<b>c', 'a < b', 'a>b', 'Bad Bot/1.0', 'badbot', '*.Example.com', 'https://example.com', 'example.com.', '-a', 'a-', 'a_b', '12', '1e1', '10', "\xC3\xA9a", "a\xC2\xA0",
            str_repeat('a', 159), str_repeat('a', 160), str_repeat('a', 161), str_repeat('a', 159) . ' b', str_repeat('a', 159) . '.b'];
        for ($byte = 0; $byte < 256; $byte++) {
            array_push($texts, chr($byte), 'x' . chr($byte), chr($byte) . 'x', 'x' . chr($byte) . 'y');
        }

        $class = new \ReflectionClass(WafSettings::class);
        $clean = new \ReflectionMethod(WafSettings::class, 'uniqueCleanList');
        if (PHP_VERSION_ID < 80100) {
            $clean->setAccessible(true);
        }
        foreach ([['sanitizeIpRange', 'CLEAN_IP_RANGE', $ips], ['sanitizeHostnameToken', 'CLEAN_HOSTNAME', $texts], ['sanitizeTextToken', 'CLEAN_TEXT', $texts]] as [$method, $pattern, $values]) {
            $pattern = $class->getConstant($pattern);
            self::assertNotEmpty(preg_grep($pattern, $values));
            $slow = $clean->invoke(null, $values, [WafSettings::class, $method]);
            self::assertSame($slow, $clean->invoke(null, $values, [WafSettings::class, $method], $pattern), $method);
            // One value at a time, so that no duplicate can hide a difference.
            foreach ($values as $value) {
                self::assertSame($clean->invoke(null, [$value], [WafSettings::class, $method]), $clean->invoke(null, [$value], [WafSettings::class, $method], $pattern), $method . ' ' . bin2hex($value));
            }
        }
    }

    public function testRangesAndParentDomainsStillMatchInLongLists(): void
    {
        $filler = [];
        for ($i = 0; $i < 3000; $i++) {
            $filler[] = '11.' . intdiv($i, 250) . '.' . ($i % 250) . '.0/24';
        }
        foreach ([
            ['203.0.113.7', '203.0.113.0/24'], ['203.0.113.7', '203.0.113.99/24'], ['203.0.113.7', '192.0.0.0/3'], ['203.0.113.7', '200.0.0.0/5'],
            ['203.0.113.7', '203.64.0.0/9'], ['203.0.113.7', '203.1.0.0/10'], ['203.0.113.7', '203.0.113.7/32'], ['203.0.113.7', '203.0.113.7'],
            ['2400:cb00:1::5', '2400:cb00::/32'], ['2400:cb00:1::5', '2000::/3'], ['::ffff:203.0.113.7', '203.0.113.0/24'],
        ] as [$ip, $entry]) {
            foreach (['ip_blocklist', 'reputation_ip_blocklist'] as $list) {
                $decision = (new WafSettings(['reputation_enabled' => true, $list => array_merge($filler, [$entry])]))->assessRequest(['ip' => $ip]);
                self::assertSame('block', $decision['action'], $list . ' ' . $entry);
                self::assertSame($entry, $decision['matched_value']);
            }
        }
        $settings = new WafSettings(['reputation_enabled' => true, 'ip_blocklist' => array_merge($filler, ['20.0.0.0/8', '203.0.112.0/24']), 'reputation_hostname_blocklist' => ['example.net', 'bad.example.org', 'example.org', '.0']]);
        self::assertNotSame('block', $settings->assessRequest(['ip' => '203.0.113.7'])['action']);
        self::assertNotSame('block', $settings->assessRequest(['ip' => '2.0.0.7'])['action']);
        foreach (['example.net' => 'example.net', 'a.b.example.net' => 'example.net', 'x.bad.example.org' => 'bad.example.org', 'notexample.net' => '', 'example.net.evil.test' => '', 'net' => '', 'host.0' => ''] as $host => $match) {
            $decision = $settings->assessRequest(['ip' => '203.0.113.7', 'remote_host' => $host]);
            self::assertSame($match, $decision['action'] === 'block' ? $decision['matched_value'] : '', $host);
        }
    }

    /** Only the lists of the feed are limited, and the owner can see it. */
    public function testLongReputationFeedIsLimitedWithANoticeButOwnListsAreNot(): void
    {
        $ips = [];
        for ($i = 0; $i < 10001; $i++) {
            $ips[] = '11.' . intdiv($i, 62500) . '.' . intdiv($i % 62500, 250) . '.' . ($i % 250 + 1);
        }
        self::assertCount(10001, (new WafSettings(['ip_blocklist' => $ips, 'reputation_ip_blocklist' => $ips]))->all()['ip_blocklist']);

        $apply = new \ReflectionMethod(ReputationFeed::class, 'limitLists');
        if (PHP_VERSION_ID < 80100) {
            $apply->setAccessible(true);
        }
        $long = $apply->invoke(null, ReputationFeed::settingsFromPayload(['ips' => $ips, 'hostnames' => ['bad.example.org']]));
        self::assertSame(array_slice($ips, 0, 10000), $long['reputation_ip_blocklist']);
        self::assertSame(['bad.example.org'], $long['reputation_hostname_blocklist']);
        self::assertStringContainsString('10,000', $long['reputation_last_error']);
        self::assertSame($long['reputation_last_error'], (new WafSettings($long))->all()['reputation_last_error']);

        $exact = $apply->invoke(null, ReputationFeed::settingsFromPayload(['ips' => array_slice($ips, 0, 10000)]));
        self::assertCount(10000, $exact['reputation_ip_blocklist']);
        self::assertSame('', $exact['reputation_last_error']);
    }
}
