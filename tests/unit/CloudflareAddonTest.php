<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_CLOUDFLARE_VERSION')) {
        define('SHIELDX_CLOUDFLARE_VERSION', '1.0.0');
    }

    if (!function_exists('home_url')) {
        function home_url($path = ''): string
        {
            return 'https://example.test' . (string) $path;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldXCloudflare\CloudflareApiClient;
    use ShieldXCloudflare\CloudflareOAuth;
    use ShieldXCloudflare\CloudflareOAuthBroker;
    use ShieldXCloudflare\CloudflarePlugin;
    use ShieldXCloudflare\CloudflarePolicy;
    use ShieldXCloudflare\CloudflareRepository;
    use ShieldXCloudflare\CloudflareSettings;
    use ShieldXCloudflare\CloudflareSiteZone;
    use ShieldX\Support\CryptoBox;

    require_once dirname(__DIR__, 2) . '/src/plugin/includes/Support/CryptoBox.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareSettings.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareSiteZone.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareApiClient.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareOAuth.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareOAuthBroker.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflarePolicy.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareRepository.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareVirtualPatchAdapter.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflarePlugin.php';

    final class CloudflareAddonTest extends TestCase
    {
        /** @var string */
        private $baseDir;

        protected function setUp(): void
        {
            $this->baseDir = sys_get_temp_dir() . '/shieldx-cloudflare-test-' . bin2hex(random_bytes(4));
            $GLOBALS['shieldx_test_options'] = [];
        }

        protected function tearDown(): void
        {
            $this->removePath($this->baseDir);
            unset($GLOBALS['shieldx_test_options']);
        }

        public function testTokenIsEncryptedAndNeverPersistedAsPlaintext(): void
        {
            $token = 'cf-api-token-secret-value';
            $result = CloudflareSettings::connect(['connection_type' => 'zone'], $token);

            self::assertTrue($result['ok']);
            $stored = $GLOBALS['shieldx_test_options'][CloudflareSettings::OPTION_NAME] ?? [];
            self::assertIsArray($stored);
            self::assertStringStartsWith('enc:v3:', (string) ($stored['token'] ?? ''));
            self::assertStringNotContainsString($token, (string) ($stored['token'] ?? ''));
            self::assertSame($token, CloudflareSettings::fromWordPress()->token());
            self::assertStringEndsWith('alue', CloudflareSettings::fromWordPress()->tokenMask());
        }

        public function testLegacyTokensMigrateWithoutDisconnectingCloudflare(): void
        {
            $key = (string) wp_salt('secure_auth');
            $legacyAccess = CryptoBox::protect('legacy-access-token', $key);
            $legacyRefresh = CryptoBox::protect('legacy-refresh-token', $key);
            $GLOBALS['shieldx_test_options'][CloudflareSettings::OPTION_NAME] = [
                'connection_type' => 'oauth',
                'token' => $legacyAccess,
                'refresh_token' => $legacyRefresh,
            ];

            $settings = CloudflareSettings::fromWordPress();
            $stored = get_option(CloudflareSettings::OPTION_NAME, []);

            self::assertSame('legacy-access-token', $settings->token());
            self::assertSame('legacy-refresh-token', $settings->refreshToken());
            self::assertStringStartsWith('enc:v3:', (string) ($stored['token'] ?? ''));
            self::assertStringStartsWith('enc:v3:', (string) ($stored['refresh_token'] ?? ''));
        }

        public function testSettingsOnlyAcceptZoneIdentifiersReturnedByCloudflare(): void
        {
            $zoneId = str_repeat('a', 32);
            $settings = new CloudflareSettings([
                'zones' => [
                    ['id' => $zoneId, 'name' => 'example.test'],
                    ['id' => 'invalid', 'name' => 'Ignored'],
                ],
            ]);

            self::assertSame('', $settings->withZone(str_repeat('b', 32))->zoneId());
            self::assertSame($zoneId, $settings->withZone($zoneId)->zoneId());
            self::assertSame('example.test', $settings->withZone($zoneId)->zoneName());
        }

        public function testNewBalancedProfileDefaultsToTheWordPressEdgeBaseline(): void
        {
            $settings = new CloudflareSettings();

            self::assertTrue($settings->controlEnabled('browser_check'));
            self::assertTrue($settings->controlEnabled('always_https'));
            self::assertTrue($settings->controlEnabled('sensitive_files'));
            self::assertTrue($settings->controlEnabled('uploads_executables'));
            self::assertTrue($settings->controlEnabled('managed_rules'));
            self::assertFalse($settings->controlEnabled('xmlrpc_rate_limit'));
            self::assertFalse($settings->controlEnabled('cache_deception_armor'));
        }

        public function testSiteZoneMatcherReturnsOnlyTheMostSpecificZoneForTheWordPressHost(): void
        {
            $zones = [
                ['id' => str_repeat('a', 32), 'name' => 'example.test'],
                ['id' => str_repeat('b', 32), 'name' => 'sub.example.test'],
                ['id' => str_repeat('c', 32), 'name' => 'unrelated.test'],
            ];

            $matched = CloudflareSiteZone::matchingZones('https://shop.sub.example.test/wp/', $zones);

            self::assertCount(1, $matched);
            self::assertSame('sub.example.test', $matched[0]['name']);
            self::assertSame([], CloudflareSiteZone::matchingZones('https://example.test/', [['id' => str_repeat('d', 32), 'name' => 'unrelated.test']]));
        }

        public function testPluginKeepsTheCurrentSiteZoneGuardAvailableToApplyRequests(): void
        {
            self::assertTrue(method_exists(CloudflarePlugin::class, 'currentSiteZones'));
            self::assertTrue(method_exists(CloudflarePlugin::class, 'hasCurrentSiteZone'));
        }

        public function testSelectingTheCurrentSiteZonePersistsOnlyThatZone(): void
        {
            $siteZoneId = str_repeat('a', 32);
            $otherZoneId = str_repeat('b', 32);
            $settings = new CloudflareSettings([
                'zones' => [
                    ['id' => $siteZoneId, 'name' => 'example.test'],
                    ['id' => $otherZoneId, 'name' => 'unrelated.test'],
                ],
            ]);
            $method = new \ReflectionMethod(CloudflarePlugin::class, 'selectCurrentSiteZone');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $selected = $method->invoke(new CloudflarePlugin(), $settings, $siteZoneId);

            self::assertTrue($selected['ok']);
            self::assertSame($siteZoneId, $selected['settings']->zoneId());
            self::assertSame('example.test', $selected['settings']->zoneName());
            self::assertSame($siteZoneId, CloudflareSettings::fromWordPress()->zoneId());

            $rejected = $method->invoke(new CloudflarePlugin(), CloudflareSettings::fromWordPress(), $otherZoneId);

            self::assertFalse($rejected['ok']);
            self::assertSame($siteZoneId, CloudflareSettings::fromWordPress()->zoneId());
        }

        public function testCloudflareZoneSelectorUsesTheDedicatedAutosaveEndpoint(): void
        {
            $pluginSource = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflarePlugin.php');
            $scriptSource = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/assets/cloudflare-guided-apply.js');

            self::assertStringContainsString("wp_ajax_shieldx_cloudflare_save_zone", $pluginSource);
            self::assertStringContainsString('data-zone-save-nonce', $pluginSource);
            self::assertStringContainsString("action', 'shieldx_cloudflare_save_zone", $scriptSource);
            self::assertStringContainsString('zoneSelect.addEventListener(\'change\', saveSelectedZone)', $scriptSource);
        }

        public function testCloudflareAddonRegistersAllAdministratorPostActions(): void
        {
            CloudflarePlugin::instance()->boot();

            foreach ([
                'shieldx_cloudflare_oauth_start',
                'shieldx_cloudflare_oauth_callback',
                'shieldx_cloudflare_apply',
                'shieldx_cloudflare_remove_control',
                'shieldx_cloudflare_rollback',
                'shieldx_cloudflare_disconnect',
            ] as $action) {
                self::assertArrayHasKey('admin_post_' . $action, $GLOBALS['shieldx_test_action_callbacks']);
            }
        }

        public function testUnexpectedApplyFailureHasAnAdministratorErrorNotice(): void
        {
            $plugin = CloudflarePlugin::instance();
            $noticeIsError = new \ReflectionMethod(CloudflarePlugin::class, 'noticeIsError');
            $noticeText = new \ReflectionMethod(CloudflarePlugin::class, 'noticeText');
            if (PHP_VERSION_ID < 80100) {
                $noticeIsError->setAccessible(true);
                $noticeText->setAccessible(true);
            }

            self::assertTrue((bool) $noticeIsError->invoke($plugin, 'apply_failed'));
            self::assertStringContainsString('rolled back', (string) $noticeText->invoke($plugin, 'apply_failed'));
            self::assertStringContainsString('Cloudflare reported: rollback request was rejected.', (string) $noticeText->invoke($plugin, 'rollback_failed', 'rollback request was rejected.'));
        }

        public function testControlCardsShowCurrentStateSeparatelyFromFutureReviewSelection(): void
        {
            $zoneId = str_repeat('c', 32);
            $audit = $this->auditFixture($zoneId);
            $audit['settings']['browser_check']['result']['value'] = 'on';
            $settings = new CloudflareSettings([
                'controls' => [
                    'browser_check' => true,
                    'always_https' => true,
                    'sensitive_files' => true,
                    'managed_rules' => true,
                ],
                'drift_enabled' => true,
            ]);
            $method = new \ReflectionMethod(CloudflarePlugin::class, 'controlCardStatuses');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $statuses = $method->invoke(new CloudflarePlugin(), $audit, ['rule.sensitive-files' => []], $settings);

            self::assertSame('Active - already enabled', $statuses['browser_check']['label']);
            self::assertSame('Selected for future review', $statuses['always_https']['label']);
            self::assertSame('Active - SHIELD-X managed', $statuses['sensitive_files']['label']);
            self::assertSame('Unavailable on this zone', $statuses['managed_rules']['label']);
            self::assertSame('Active - local monitoring', $statuses['drift_enabled']['label']);
        }

        public function testReadRequestsRetryOnceAfterCloudflareRateLimit(): void
        {
            $calls = 0;
            $client = new CloudflareApiClient('token', static function (string $url, array $args) use (&$calls): array {
                $calls++;
                self::assertSame('GET', $args['method']);
                self::assertStringContainsString('/user/tokens/verify', $url);
                self::assertSame('Bearer token', $args['headers']['Authorization']);

                return $calls === 1
                    ? ['response' => ['code' => 429], 'headers' => ['retry-after' => '0'], 'body' => '{"success":false,"errors":[]}']
                    : ['response' => ['code' => 200], 'headers' => [], 'body' => '{"success":true,"result":{"id":"ok"}}'];
            });

            $result = $client->verifyToken();

            self::assertTrue($result['ok']);
            self::assertSame(2, $calls);
        }

        public function testOAuthAuthorizationUsesPkceAndSingleUseAdministratorState(): void
        {
            $oauth = new CloudflareOAuth([
                'client_id' => 'shieldx-test-public-client',
                'scopes' => ['zone.read', 'zone.settings.write'],
            ]);
            $callback = 'https://example.test/wp-admin/admin-post.php?action=shieldx_cloudflare_oauth_callback';

            $authorization = $oauth->authorizationRequest(7, $callback);

            self::assertTrue($authorization['ok']);
            self::assertStringContainsString('https://dash.cloudflare.com/oauth2/auth?', $authorization['url']);
            self::assertStringContainsString('code_challenge_method=S256', $authorization['url']);
            self::assertStringNotContainsString('client_secret', $authorization['url']);
            self::assertStringNotContainsString('code_verifier', $authorization['url']);

            $state = (string) $authorization['state'];
            $wrongUser = $oauth->consumeAuthorizationState($state, 8);
            self::assertFalse($wrongUser['ok']);

            $consumed = $oauth->consumeAuthorizationState($state, 7);
            self::assertTrue($consumed['ok']);
            self::assertSame($callback, $consumed['record']['callback_url']);
            self::assertNotSame('', $consumed['record']['code_verifier']);

            $reused = $oauth->consumeAuthorizationState($state, 7);
            self::assertFalse($reused['ok']);
        }

        public function testEasySetupUsesTheBundledShieldxOAuthClientWithoutPerSiteConfiguration(): void
        {
            $config = (new CloudflareOAuth())->config();

            self::assertTrue($config['configured']);
            self::assertSame('ee5e1e0bbc7b25602eb06b47e451f4e1', $config['client_id']);
            self::assertSame([
                'zone.read',
                'zone-settings.read',
                'zone-settings.write',
                'zone-waf.read',
                'zone-waf.write',
                'account-rulesets.read',
                'account-rulesets.write',
                'cache-settings.read',
                'cache-settings.write',
            ], $config['scopes']);
        }

        public function testOAuthCodeExchangeAndRefreshNeverPersistSecretsInConnectionMetadata(): void
        {
            $requests = [];
            $oauth = new CloudflareOAuth([
                'client_id' => 'shieldx-test-public-client',
                'scopes' => ['zone.read'],
            ], static function (string $url, array $args) use (&$requests): array {
                $requests[] = ['url' => $url, 'args' => $args];

                return [
                    'response' => ['code' => 200],
                    'headers' => [],
                    'body' => '{"access_token":"oauth-access-token","refresh_token":"oauth-refresh-token","expires_in":900,"token_type":"Bearer","scope":"zone.read"}',
                ];
            });
            $callback = 'https://example.test/wp-admin/admin-post.php?action=shieldx_cloudflare_oauth_callback';
            $authorization = $oauth->authorizationRequest(7, $callback);
            $consumed = $oauth->consumeAuthorizationState((string) $authorization['state'], 7);

            $exchange = $oauth->exchangeAuthorizationCode('authorization-code', $consumed['record']);
            self::assertTrue($exchange['ok']);
            self::assertSame('oauth-access-token', $exchange['tokens']['access_token']);
            self::assertSame('https://dash.cloudflare.com/oauth2/token', $requests[0]['url']);
            self::assertSame('POST', $requests[0]['args']['method']);
            self::assertStringContainsString('code_verifier=', (string) $requests[0]['args']['body']);
            self::assertStringNotContainsString('client_secret', (string) $requests[0]['args']['body']);

            $stored = CloudflareSettings::connect([
                'connection_type' => 'oauth',
                'oauth_scope' => (string) $exchange['tokens']['scope'],
                'access_token_expires_at' => (int) $exchange['tokens']['expires_at'],
            ], (string) $exchange['tokens']['access_token'], (string) $exchange['tokens']['refresh_token']);
            self::assertTrue($stored['ok']);
            $metadata = $stored['settings']->all();
            self::assertStringStartsWith('enc:v3:', (string) $metadata['token']);
            self::assertStringStartsWith('enc:v3:', (string) $metadata['refresh_token']);
            self::assertStringNotContainsString('oauth-access-token', (string) $metadata['token']);
            self::assertStringNotContainsString('oauth-refresh-token', (string) $metadata['refresh_token']);

            $refreshed = $oauth->refreshAccessToken((string) $stored['settings']->refreshToken());
            self::assertTrue($refreshed['ok']);
            self::assertSame('oauth-access-token', $refreshed['tokens']['access_token']);
            self::assertStringContainsString('grant_type=refresh_token', (string) $requests[1]['args']['body']);
        }

        public function testOAuthBrokerPreservesPkceAndOnlyRedeemsAStateBoundHandoff(): void
        {
            $requests = [];
            $broker = new CloudflareOAuthBroker([
                'origin' => 'https://connect.example.test',
            ], static function (string $url, array $args) use (&$requests): array {
                $requests[] = ['url' => $url, 'args' => $args];

                return [
                    'response' => ['code' => 200],
                    'headers' => [],
                    'body' => '{"code":"relayed-authorization-code"}',
                ];
            });
            $oauth = new CloudflareOAuth([
                'client_id' => 'shieldx-test-public-client',
                'scopes' => ['zone.read', 'zone-settings.read'],
            ]);
            $localCallback = 'https://customer.example.test/site/wp-admin/admin-post.php?action=shieldx_cloudflare_oauth_callback';
            $authorization = $oauth->authorizationRequest(7, $broker->callbackUrl());

            $start = $broker->startUrl($authorization, $localCallback);

            self::assertTrue($start['ok']);
            self::assertStringStartsWith('https://connect.example.test/cloudflare/start?', $start['url']);
            self::assertStringContainsString('code_challenge=', $start['url']);
            self::assertStringNotContainsString('code_verifier=', $start['url']);
            self::assertStringNotContainsString('client_secret=', $start['url']);

            $redeemed = $broker->redeem(str_repeat('a', 43), (string) $authorization['state']);
            self::assertTrue($redeemed['ok']);
            self::assertSame('relayed-authorization-code', $redeemed['code']);
            self::assertStringContainsString('/cloudflare/redeem?', $requests[0]['url']);
            self::assertStringNotContainsString('code_verifier=', $requests[0]['url']);
            self::assertSame('GET', $requests[0]['args']['method']);
        }

        public function testPolicyCreatesOnlyShieldxOwnedRulesAndHardExcludesProtectedPaths(): void
        {
            $zoneId = str_repeat('b', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => true,
                    'always_https' => true,
                    'sensitive_files' => true,
                    'xmlrpc_rate_limit' => false,
                    'managed_rules' => false,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['phases']['custom']['result']['rules'][] = [
                'id' => 'user-rule',
                'description' => 'Customer firewall rule',
                'expression' => 'true',
                'action' => 'block',
                'enabled' => true,
            ];

            $preview = CloudflarePolicy::preview($audit, $settings);
            $changes = [];
            foreach ($preview['changes'] as $change) {
                $changes[(string) $change['id']] = $change;
            }

            self::assertArrayHasKey('setting.browser_check', $changes);
            self::assertArrayHasKey('setting.always_use_https', $changes);
            self::assertArrayHasKey('rule.sensitive-files', $changes);
            self::assertArrayNotHasKey('rule.user-rule', $changes);
            $expression = (string) $changes['rule.sensitive-files']['rule']['expression'];
            self::assertStringContainsString('/wp-admin', $expression);
            self::assertStringContainsString('/wp-login.php', $expression);
            self::assertStringContainsString('/admin-ajax.php', $expression);
            self::assertStringContainsString('/wp-cron.php', $expression);
            self::assertStringContainsString('/shieldx-recovery', $expression);
            self::assertStringContainsString('ends_with(', $expression);
            self::assertStringNotContainsString(' matches ', $expression);
            self::assertTrue(CloudflarePolicy::isOwnedRule($changes['rule.sensitive-files']['rule']));
        }

        public function testPolicyBlocksExecutableUploadsWithoutDuplicatingAnExistingManagedRuleset(): void
        {
            $zoneId = str_repeat('f', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => false,
                    'always_https' => false,
                    'sensitive_files' => false,
                    'uploads_executables' => true,
                    'xmlrpc_rate_limit' => false,
                    'managed_rules' => true,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['phases']['managed'] = [
                'ok' => true,
                'status' => 200,
                'result' => [
                    'id' => 'managed-ruleset',
                    'rules' => [[
                        'id' => 'customer-managed-rule',
                        'description' => 'Existing Cloudflare Managed Ruleset deployment',
                        'expression' => 'true',
                        'action' => 'execute',
                        'enabled' => true,
                        'action_parameters' => ['id' => CloudflarePolicy::MANAGED_RULESET_ID],
                    ]],
                ],
            ];

            $preview = CloudflarePolicy::preview($audit, $settings);
            $changes = [];
            foreach ($preview['changes'] as $change) {
                $changes[(string) $change['id']] = $change;
            }

            self::assertArrayHasKey('rule.uploads-executables', $changes);
            self::assertArrayNotHasKey('rule.cloudflare-managed-ruleset', $changes);
            self::assertStringContainsString('/wp-content/uploads/', (string) $changes['rule.uploads-executables']['rule']['expression']);
            self::assertStringContainsString('/wp-login.php', (string) $changes['rule.uploads-executables']['rule']['expression']);
            self::assertStringContainsString('ends_with(', (string) $changes['rule.uploads-executables']['rule']['expression']);
            self::assertStringNotContainsString(' matches ', (string) $changes['rule.uploads-executables']['rule']['expression']);
            self::assertContains('Cloudflare Managed Ruleset is already deployed. SHIELD-X will leave that existing deployment unchanged.', $preview['recommendations']);
        }

        public function testPolicyDoesNotProposeManagedRulesetWhenTheAuditDoesNotListItAsAvailable(): void
        {
            $zoneId = str_repeat('e', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => false,
                    'always_https' => false,
                    'sensitive_files' => false,
                    'uploads_executables' => false,
                    'xmlrpc_rate_limit' => false,
                    'managed_rules' => true,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['available_rulesets'] = ['ok' => true, 'status' => 200, 'result' => []];

            $preview = CloudflarePolicy::preview($audit, $settings);
            $changes = [];
            foreach ($preview['changes'] as $change) {
                $changes[(string) $change['id']] = $change;
            }

            self::assertArrayNotHasKey('rule.cloudflare-managed-ruleset', $changes);
            self::assertContains('Cloudflare Managed Ruleset is unavailable for this Cloudflare zone or plan, so SHIELD-X will not propose it.', $preview['recommendations']);
        }

        public function testPolicyOffersAnAvailableManagedRulesetOnlyAsAManualChoice(): void
        {
            $zoneId = str_repeat('d', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => false,
                    'always_https' => false,
                    'sensitive_files' => false,
                    'uploads_executables' => false,
                    'xmlrpc_rate_limit' => false,
                    'managed_rules' => true,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['available_rulesets'] = [
                'ok' => true,
                'status' => 200,
                'result' => [[
                    'id' => CloudflarePolicy::MANAGED_RULESET_ID,
                    'kind' => 'managed',
                ]],
            ];

            $preview = CloudflarePolicy::preview($audit, $settings);
            $changes = [];
            foreach ($preview['changes'] as $change) {
                $changes[(string) $change['id']] = $change;
            }

            self::assertArrayHasKey('rule.cloudflare-managed-ruleset', $changes);
            self::assertFalse($changes['rule.cloudflare-managed-ruleset']['selected_by_default']);
        }

        public function testXmlRpcRateLimitUsesThePlanCompatiblePeriodAndMandatoryCloudflareDataCenterCharacteristic(): void
        {
            $zoneId = str_repeat('7', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => false,
                    'always_https' => false,
                    'sensitive_files' => false,
                    'uploads_executables' => false,
                    'xmlrpc_rate_limit' => true,
                    'managed_rules' => false,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['phases']['rate_limit'] = ['ok' => true, 'status' => 200, 'result' => ['id' => 'rate-limit-ruleset', 'rules' => []]];

            $preview = CloudflarePolicy::preview($audit, $settings);
            $changes = [];
            foreach ($preview['changes'] as $change) {
                $changes[(string) $change['id']] = $change;
            }

            self::assertSame(['cf.colo.id', 'ip.src'], $changes['rule.xmlrpc-rate-limit']['rule']['ratelimit']['characteristics']);
            self::assertSame(10, $changes['rule.xmlrpc-rate-limit']['rule']['ratelimit']['period']);
            self::assertSame(5, $changes['rule.xmlrpc-rate-limit']['rule']['ratelimit']['requests_per_period']);
            self::assertSame(10, $changes['rule.xmlrpc-rate-limit']['rule']['ratelimit']['mitigation_timeout']);
        }

        public function testPolicyDoesNotReapplyAnEquivalentXmlRpcRateLimitWhenCloudflareOrdersRateLimitFieldsDifferently(): void
        {
            $zoneId = str_repeat('9', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => false,
                    'always_https' => false,
                    'sensitive_files' => false,
                    'uploads_executables' => false,
                    'xmlrpc_rate_limit' => true,
                    'managed_rules' => false,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['phases']['rate_limit'] = ['ok' => true, 'status' => 200, 'result' => ['id' => 'rate-limit-ruleset', 'rules' => []]];
            $firstPreview = CloudflarePolicy::preview($audit, $settings);
            $desired = [];
            foreach ($firstPreview['changes'] as $change) {
                if ((string) ($change['id'] ?? '') === 'rule.xmlrpc-rate-limit') {
                    $desired = (array) ($change['rule'] ?? []);
                }
            }
            $existing = $desired;
            $existing['id'] = 'existing-rate-limit-rule';
            $existing['ratelimit'] = [
                'characteristics' => ['cf.colo.id', 'ip.src'],
                'mitigation_timeout' => 10,
                'period' => 10,
                'requests_per_period' => 5,
            ];
            $audit['phases']['rate_limit']['result']['rules'] = [$existing];

            $preview = CloudflarePolicy::preview($audit, $settings);
            self::assertCount(0, $preview['changes']);
        }

        public function testCacheDeceptionArmorIsOptionalAndScopedToStaticAssets(): void
        {
            $zoneId = str_repeat('6', 32);
            $settings = new CloudflareSettings([
                'zone_id' => $zoneId,
                'zone_name' => 'example.test',
                'controls' => [
                    'browser_check' => false,
                    'always_https' => false,
                    'sensitive_files' => false,
                    'uploads_executables' => false,
                    'xmlrpc_rate_limit' => false,
                    'managed_rules' => false,
                    'cache_deception_armor' => true,
                ],
            ]);
            $audit = $this->auditFixture($zoneId);
            $audit['phases']['cache'] = ['ok' => true, 'status' => 200, 'result' => ['id' => 'cache-ruleset', 'rules' => []]];

            $preview = CloudflarePolicy::preview($audit, $settings);
            $changes = [];
            foreach ($preview['changes'] as $change) {
                $changes[(string) $change['id']] = $change;
            }

            $change = $changes['rule.cache-deception-armor'];
            self::assertFalse($change['selected_by_default']);
            self::assertSame('set_cache_settings', $change['rule']['action']);
            self::assertTrue($change['rule']['action_parameters']['cache']);
            self::assertTrue($change['rule']['action_parameters']['cache_key']['cache_deception_armor']);
            self::assertStringContainsString('http.request.uri.query eq ""', $change['rule']['expression']);
            self::assertStringContainsString('/wp-admin', $change['rule']['expression']);
        }

        public function testAuditReadsApoStatusAndCacheRules(): void
        {
            $paths = [];
            $client = new CloudflareApiClient('token', static function (string $url, array $args) use (&$paths): array {
                $paths[] = $url;

                return ['response' => ['code' => 200], 'headers' => [], 'body' => '{"success":true,"result":{"id":"test","value":{"enabled":false},"rules":[]}}'];
            });

            $audit = $client->audit(str_repeat('a', 32));

            self::assertArrayHasKey('automatic_platform_optimization', $audit['settings']);
            self::assertArrayHasKey('cache', $audit['phases']);
            self::assertArrayHasKey('available_rulesets', $audit);
            self::assertContains('https://api.cloudflare.com/client/v4/zones/' . str_repeat('a', 32) . '/settings/automatic_platform_optimization', $paths);
            self::assertContains('https://api.cloudflare.com/client/v4/zones/' . str_repeat('a', 32) . '/rulesets/phases/http_request_cache_settings/entrypoint', $paths);
            self::assertContains('https://api.cloudflare.com/client/v4/zones/' . str_repeat('a', 32) . '/rulesets', $paths);
        }

        public function testFingerprintChangesWhenRemoteConfigurationChanges(): void
        {
            $zoneId = str_repeat('c', 32);
            $before = $this->auditFixture($zoneId);
            $after = $before;
            $after['settings']['browser_check']['result']['value'] = 'on';

            self::assertNotSame(CloudflarePolicy::fingerprint($before), CloudflarePolicy::fingerprint($after));
        }

        public function testRepositoryEncryptsRollbackSnapshots(): void
        {
            $repository = new CloudflareRepository($this->baseDir);
            $created = $repository->createSnapshot([
                'zone_id' => str_repeat('d', 32),
                'summary' => 'One reviewed change',
                'operations' => [['type' => 'setting', 'setting_id' => 'browser_check', 'before' => 'off']],
            ]);

            self::assertTrue($created['ok']);
            $path = $this->baseDir . '/' . $created['id'] . '.json';
            self::assertFileExists($path);
            self::assertStringStartsWith('enc:v3:', trim((string) file_get_contents($path)));
            $snapshot = $repository->snapshot($created['id']);
            self::assertSame('One reviewed change', $snapshot['summary']);
            self::assertSame('off', $snapshot['operations'][0]['before']);
            self::assertFileExists($this->baseDir . '/index.php');
            self::assertFileExists($this->baseDir . '/.htaccess');
        }

        public function testLegacyRollbackSnapshotMigratesAfterAValidRead(): void
        {
            $repository = new CloudflareRepository($this->baseDir);
            self::assertTrue($repository->ensure());
            $id = 'cf-snapshot-' . str_repeat('a', 24);
            $legacy = CryptoBox::protect(
                (string) wp_json_encode(['id' => $id, 'summary' => 'Legacy snapshot']),
                (string) wp_salt('secure_auth')
            );
            $path = $this->baseDir . '/' . $id . '.json';
            file_put_contents($path, $legacy . "\n", LOCK_EX);

            $snapshot = $repository->snapshot($id);

            self::assertSame('Legacy snapshot', $snapshot['summary'] ?? '');
            self::assertStringStartsWith('enc:v3:', trim((string) file_get_contents($path)));
        }

        public function testSnapshotHistoryIncludesTheSanitizedFailureDetail(): void
        {
            $repository = new CloudflareRepository($this->baseDir);
            $created = $repository->createSnapshot([
                'zone_id' => str_repeat('9', 32),
                'summary' => 'One reviewed change',
                'operations' => [],
            ]);
            self::assertTrue($created['ok']);

            $snapshot = $repository->snapshot($created['id']);
            $snapshot['status'] = 'rolled_back';
            $snapshot['failure'] = 'Cloudflare rejected the request: this capability is unavailable for the zone plan.';
            self::assertTrue($repository->saveSnapshot($snapshot));

            $history = $repository->snapshots();
            self::assertSame('Cloudflare rejected the request: this capability is unavailable for the zone plan.', $history[0]['failure']);
        }

        public function testSnapshotHistoryPrioritizesTheRollbackFailureDetail(): void
        {
            $repository = new CloudflareRepository($this->baseDir);
            $created = $repository->createSnapshot([
                'zone_id' => str_repeat('8', 32),
                'summary' => 'One reviewed change',
                'operations' => [],
            ]);
            self::assertTrue($created['ok']);

            $snapshot = $repository->snapshot($created['id']);
            $snapshot['status'] = 'rollback_failed';
            $snapshot['failure'] = 'Cloudflare rejected the original change.';
            $snapshot['operations'] = [[
                'type' => 'setting',
                'rollback' => 'failed',
                'rollback_message' => 'Cloudflare rejected restoring browser_check.',
            ]];
            self::assertTrue($repository->saveSnapshot($snapshot));

            $history = $repository->snapshots();
            self::assertStringStartsWith('Rollback: Cloudflare rejected restoring browser_check.', $history[0]['failure']);
            self::assertStringContainsString('Previous apply failure: Cloudflare rejected the original change.', $history[0]['failure']);
        }

        public function testCreatedRuleRecordsRuleSetForSafeRollback(): void
        {
            $zoneId = str_repeat('e', 32);
            $client = new CloudflareApiClient('token', static function (string $url, array $args): array {
                if ($args['method'] === 'GET') {
                    return ['response' => ['code' => 404], 'headers' => [], 'body' => '{"success":false,"errors":[]}'];
                }

                return ['response' => ['code' => 200], 'headers' => [], 'body' => '{"success":true,"result":{"id":"ruleset-1","rules":[{"id":"rule-1"}]}}'];
            });
            $result = $client->applyChange($zoneId, [
                'type' => 'create_rule',
                'phase' => CloudflarePolicy::CUSTOM_PHASE,
                'rule' => ['description' => 'SHIELD-X Cloudflare | test | v1', 'expression' => 'true', 'action' => 'block'],
            ]);
            $method = new \ReflectionMethod(CloudflarePlugin::class, 'operationFromChange');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $operation = $method->invoke(new CloudflarePlugin(), ['type' => 'create_rule'], $result);

            self::assertSame('created_rule', $operation['type']);
            self::assertSame('ruleset-1', $operation['ruleset_id']);
            self::assertSame('rule-1', $operation['rule_id']);
        }

        public function testRollbackTreatsAnAlreadyAbsentShieldxRuleAsRecovered(): void
        {
            $calls = 0;
            $client = new CloudflareApiClient('token', static function (string $url, array $args) use (&$calls): array {
                $calls++;
                self::assertSame('DELETE', $args['method']);
                self::assertStringContainsString('/rulesets/ruleset-1/rules/rule-1', $url);

                return [
                    'response' => ['code' => 404],
                    'headers' => [],
                    'body' => '{"success":false,"errors":[{"message":"could not find rule with public id rule-1"}]}',
                ];
            });

            $result = $client->rollbackOperation(str_repeat('a', 32), [
                'type' => 'created_rule',
                'ruleset_id' => 'ruleset-1',
                'rule_id' => 'rule-1',
            ]);

            self::assertTrue($result['ok']);
            self::assertTrue($result['already_absent']);
            self::assertSame(1, $calls);
        }

        public function testRuleRemovalUsesOnlyTheVerifiedRulesetAndRuleId(): void
        {
            $zoneId = str_repeat('f', 32);
            $requests = [];
            $client = new CloudflareApiClient('token', static function (string $url, array $args) use (&$requests): array {
                $requests[] = ['url' => $url, 'args' => $args];

                return ['response' => ['code' => 200], 'headers' => [], 'body' => '{"success":true,"result":{}}'];
            });

            $result = $client->applyChange($zoneId, [
                'type' => 'delete_rule',
                'ruleset_id' => 'shieldx-ruleset',
                'rule_id' => 'shieldx-rule',
            ]);

            self::assertTrue($result['ok']);
            self::assertCount(1, $requests);
            self::assertSame('DELETE', $requests[0]['args']['method']);
            self::assertStringEndsWith('/zones/' . $zoneId . '/rulesets/shieldx-ruleset/rules/shieldx-rule', $requests[0]['url']);
        }

        public function testRollbackOfDeletedRuleRestoresOnlyWritableRuleFields(): void
        {
            $zoneId = str_repeat('1', 32);
            $requests = [];
            $client = new CloudflareApiClient('token', static function (string $url, array $args) use (&$requests): array {
                $requests[] = ['url' => $url, 'args' => $args];
                if ($args['method'] === 'GET') {
                    return ['response' => ['code' => 200], 'headers' => [], 'body' => '{"success":true,"result":{"id":"shieldx-ruleset","rules":[]}}'];
                }

                return ['response' => ['code' => 200], 'headers' => [], 'body' => '{"success":true,"result":{"id":"restored-rule"}}'];
            });

            $result = $client->rollbackOperation($zoneId, [
                'type' => 'deleted_rule',
                'phase' => CloudflarePolicy::CUSTOM_PHASE,
                'ruleset_id' => 'shieldx-ruleset',
                'rule_id' => 'shieldx-rule',
                'rule' => [
                    'id' => 'shieldx-rule',
                    'version' => '1',
                    'last_updated' => '2026-07-30T00:00:00Z',
                    'ref' => 'shieldx-ref',
                    'description' => 'SHIELD-X Cloudflare | test | v1',
                    'expression' => 'true',
                    'action' => 'block',
                ],
            ]);

            self::assertTrue($result['ok']);
            self::assertCount(2, $requests);
            self::assertSame('POST', $requests[1]['args']['method']);
            self::assertStringNotContainsString('"id"', (string) $requests[1]['args']['body']);
            self::assertStringNotContainsString('"version"', (string) $requests[1]['args']['body']);
            self::assertStringContainsString('"description":"SHIELD-X Cloudflare | test | v1"', (string) $requests[1]['args']['body']);
        }

        public function testGuidedPreviewReturnsOnlySafeDisplayFields(): void
        {
            $method = new \ReflectionMethod(CloudflarePlugin::class, 'previewForGuidedModal');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $payload = $method->invoke(new CloudflarePlugin(), [
                'changes' => [[
                    'id' => 'rule.sensitive-files',
                    'label' => 'Block common exposed secrets and backup files',
                    'before' => null,
                    'rule' => [
                        'description' => 'SHIELD-X Cloudflare | sensitive-files | v1',
                        'expression' => 'true',
                        'action' => 'block',
                    ],
                    'selected_by_default' => true,
                ]],
                'recommendations' => ['Read-only audit completed.'],
            ]);

            self::assertSame('rule.sensitive-files', $payload['changes'][0]['id']);
            self::assertSame('Not set', $payload['changes'][0]['before']);
            self::assertSame('SHIELD-X Cloudflare | sensitive-files | v1', $payload['changes'][0]['after']);
            self::assertArrayNotHasKey('rule', $payload['changes'][0]);
            self::assertSame(['Read-only audit completed.'], $payload['recommendations']);
        }

        public function testOAuthPermissionModalShowsScopesBeforeAuthenticatedSubmit(): void
        {
            $method = new \ReflectionMethod(CloudflarePlugin::class, 'renderOAuthPermissionModal');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            ob_start();
            $method->invoke(new CloudflarePlugin());
            $html = (string) ob_get_clean();

            self::assertStringContainsString('Cloudflare access requested', $html);
            self::assertStringContainsString('Zone: Zone Read', $html);
            self::assertStringContainsString('Zone: Zone Settings Read/Write', $html);
            self::assertStringContainsString('Zone: WAF Read/Write', $html);
            self::assertStringContainsString('name="action" value="shieldx_cloudflare_oauth_start"', $html);
            self::assertStringContainsString('Continue to Cloudflare', $html);
            self::assertStringContainsString('data-shieldx-cloudflare-connect-modal', $html);
        }

        public function testCloudflareShortcutUsesDedicatedCloudIcon(): void
        {
            $svg = \ShieldX\Admin\Iconoir::svg('cloud');

            self::assertStringContainsString('M6.5 18.5H17.5', $svg);
            self::assertNotSame(\ShieldX\Admin\Iconoir::svg('activity'), $svg);
        }

        /**
         * @return array<string,mixed>
         */
        private function auditFixture(string $zoneId): array
        {
            $setting = static function (string $value): array {
                return ['ok' => true, 'status' => 200, 'result' => ['value' => $value, 'editable' => true]];
            };

            return [
                'zone_id' => $zoneId,
                'checked_at' => gmdate('c'),
                'settings' => [
                    'browser_check' => $setting('off'),
                    'always_use_https' => $setting('off'),
                    'security_level' => $setting('medium'),
                    'ssl' => $setting('full'),
                    'security_header' => $setting('off'),
                    'automatic_platform_optimization' => $setting('off'),
                ],
                'phases' => [
                    'custom' => ['ok' => true, 'status' => 200, 'result' => ['id' => 'custom-ruleset', 'rules' => []]],
                    'rate_limit' => ['ok' => false, 'status' => 404, 'result' => []],
                    'managed' => ['ok' => false, 'status' => 404, 'result' => []],
                    'cache' => ['ok' => false, 'status' => 404, 'result' => []],
                ],
                'bot' => ['ok' => false, 'status' => 403, 'result' => []],
            ];
        }

        private function removePath(string $path): void
        {
            if (!file_exists($path)) {
                return;
            }
            if (is_file($path) || is_link($path)) {
                unlink($path);

                return;
            }
            $items = scandir($path);
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item !== '.' && $item !== '..') {
                        $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                    }
                }
            }
            rmdir($path);
        }
    }
}
