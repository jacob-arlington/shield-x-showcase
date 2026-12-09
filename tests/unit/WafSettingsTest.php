<?php

declare(strict_types=1);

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
        $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] = [];

        try {
            ReputationFeed::runScheduled();
            $stored = $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] ?? [];

            self::assertIsArray($stored);
            self::assertGreaterThan(0, (int) ($stored['reputation_last_attempt'] ?? 0));
            self::assertSame('skipped', $stored['reputation_last_status'] ?? '');
            self::assertSame('', $stored['reputation_last_error'] ?? '');
        } finally {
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
}
