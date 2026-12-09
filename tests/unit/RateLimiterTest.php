<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\AuditLogger;
use ShieldX\Security\RateLimiter;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

final class RateLimiterTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-rate-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_actions'] = [];
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        (new FileStorage($this->baseDir . '-audit'))->remove();
        unset($GLOBALS['shieldx_test_current_user_can']);
    }

    public function testBurstLimitReturnsLogActionInDefaultMode(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 120,
            'burst_limit' => 5,
            'burst_window_seconds' => 10,
        ]);
        $result = [];

        for ($i = 0; $i < 6; $i++) {
            $result = $limiter->assessRequest($this->request());
        }

        self::assertTrue($result['limited']);
        self::assertSame('log', $result['action']);
        self::assertSame('burst', $result['reason']);
        self::assertSame(6, $result['burst_count']);
    }

    public function testEnforceModeReturnsBlockAction(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 10,
            'burst_limit' => 100,
        ]);
        $result = [];

        for ($i = 0; $i < 11; $i++) {
            $result = $limiter->assessRequest($this->request());
        }

        self::assertTrue($result['limited']);
        self::assertSame('block', $result['action']);
        self::assertSame('sustained', $result['reason']);
    }

    public function testMissingStaticAssetsAreInspected(): void
    {
        $limiter = $this->limiter();
        $result = $limiter->assessRequest($this->request('/wp-content/plugins/example/app.css'));

        self::assertFalse($result['skipped']);
        self::assertFalse($result['limited']);
        self::assertSame(1, $result['count']);
    }

    public function testEmergencyRecoveryRouteIsNotSkippedBeforeAuthentication(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 10,
            'burst_limit' => 5,
        ]);
        $result = $limiter->assessRequest($this->request('/shieldx-recovery?token=abc'));

        self::assertFalse($result['skipped']);
        self::assertFalse($result['limited']);
        self::assertSame('allow', $result['action']);
        self::assertSame(1, $result['count']);
    }

    public function testRewriteFreeInternalRunnerMarkersDoNotBypassRateLimiting(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 10,
            'burst_limit' => 100,
        ]);

        foreach ([
            '/index.php?shieldx_recovery=1',
            '/index.php?shieldx_autoscan=abc',
            '/index.php?shieldx_autobackup=abc',
            '/index.php?shieldx_autorestorepoint=abc',
            '/index.php?shieldx_autopulse=abc',
            '/index.php?shieldx_cap_site=sx-cap-test&shieldx_cap_action=/challenge',
        ] as $uri) {
            $result = $limiter->assessRequest($this->request($uri));

            self::assertFalse($result['skipped'], $uri);
            self::assertFalse($result['limited'], $uri);
            self::assertSame('allow', $result['action'], $uri);
            self::assertGreaterThan(0, $result['count'], $uri);
        }
    }

    public function testGenericAdminAjaxAndAdminPostAreRateLimited(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 1,
            'burst_limit' => 100,
        ]);

        $ajax = $this->request('/wp-admin/admin-ajax.php?action=revslider_ajax_action');
        $post = $this->request('/wp-admin/admin-post.php');
        $post['body'] = 'action=third_party_export';

        self::assertFalse($limiter->assessRequest($ajax)['skipped']);
        self::assertFalse($limiter->assessRequest($post)['skipped']);
    }

    public function testShieldXAdminEndpointActionsAreSkippedByRateLimiter(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = ['manage_options' => true];
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 1,
            'burst_limit' => 1,
        ]);

        $request = $this->request('/wp-admin/admin-post.php');
        $request['body'] = 'action=shieldx_save_waf_settings';
        $result = $limiter->assessRequest($request);

        self::assertTrue($result['skipped']);
        self::assertSame('allow', $result['action']);

        $request = $this->request('/wp-admin/admin-post.php');
        $request['body'] = "return_page=shield-x\nfoo=bar\naction=shieldx_save_waf_settings";
        $result = $limiter->assessRequest($request);

        self::assertTrue($result['skipped']);
        self::assertSame('allow', $result['action']);
    }

    public function testUnauthenticatedShieldXAdminEndpointActionsAreNotSkippedByRateLimiter(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = [];
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 1,
            'burst_limit' => 1,
        ]);

        $request = $this->request('/wp-admin/admin-ajax.php?action=shieldx_fake');
        $result = $limiter->assessRequest($request);

        self::assertFalse($result['skipped']);
    }

    public function testWcKeyManagerLicenseQueryDoesNotBypassOtherPaths(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 1,
            'burst_limit' => 100,
        ]);
        $request = $this->request('/wp-admin/admin.php?wckm-api=validate_key');
        $request['method'] = 'POST';

        $first = $limiter->assessRequest($request);
        $result = $first;
        for ($i = 0; $i < 10; $i++) {
            $result = $limiter->assessRequest($request);
        }

        self::assertFalse($first['skipped']);
        self::assertFalse($result['skipped']);
        self::assertTrue($result['limited']);
    }

    public function testWcKeyManagerLicenseEndpointIsNotSkipped(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 10,
            'burst_limit' => 5,
        ]);
        $request = $this->request('/?wckm-api=validate_key');
        $request['method'] = 'POST';
        $result = $limiter->assessRequest($request);

        self::assertFalse($result['skipped']);
        self::assertFalse($result['limited']);
        self::assertSame(1, $result['count']);
    }

    public function testRequestEnvelopePathAndQueryStringAvoidUriReparsingForShieldXActions(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = ['manage_options' => true];
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 1,
            'burst_limit' => 1,
        ]);
        $request = $this->request('/unrelated-route');
        $request['path'] = '/wp-admin/admin-ajax.php';
        $request['query_string'] = 'action=shieldx_save_waf_settings';

        $result = $limiter->assessRequest($request);

        self::assertTrue($result['skipped']);
        self::assertSame('allow', $result['action']);
    }

    public function testRequestEnvelopePathAndQueryStringDoNotBypassForWcKeyManagerEndpoint(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 1,
            'burst_limit' => 1,
        ]);
        $request = $this->request('/unrelated-route');
        $request['method'] = 'POST';
        $request['path'] = '/';
        $request['query_string'] = 'wckm-api=validate_key';

        $result = $limiter->assessRequest($request);

        self::assertFalse($result['skipped']);
    }

    public function testEndpointProfilesUseIndependentIpBuckets(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 1000,
            'burst_limit' => 1000,
            'endpoint_profiles' => [
                'login_post' => [
                    'enabled' => true,
                    'mode' => 'enforce',
                    'limit' => 2,
                    'window_seconds' => 60,
                    'burst_limit' => 100,
                    'burst_window_seconds' => 10,
                ],
                'xmlrpc_post' => [
                    'enabled' => true,
                    'mode' => 'log_only',
                    'limit' => 2,
                    'window_seconds' => 60,
                    'burst_limit' => 100,
                    'burst_window_seconds' => 10,
                ],
            ],
        ]);
        $login = $this->request('/wp-login.php');
        $login['method'] = 'POST';
        $xmlrpc = $this->request('/xmlrpc.php');
        $xmlrpc['method'] = 'POST';

        $limiter->assessRequest($login);
        $limiter->assessRequest($login);
        $blocked = $limiter->assessRequest($login);
        $otherProfile = $limiter->assessRequest($xmlrpc);

        self::assertSame('login_post', $blocked['profile']);
        self::assertTrue($blocked['limited']);
        self::assertSame('block', $blocked['action']);
        self::assertSame('xmlrpc_post', $otherProfile['profile']);
        self::assertSame(1, $otherProfile['count']);
        self::assertFalse($otherProfile['limited']);
    }

    public function testEndpointProfilesDetectAllSupportedRequestShapes(): void
    {
        $requests = [
            'login_post' => ['/wp-login.php', 'POST'],
            'password_reset' => ['/wp-login.php?action=lostpassword', 'POST'],
            'xmlrpc_post' => ['/xmlrpc.php', 'POST'],
            'rest_user_enumeration' => ['/wp-json/wp/v2/users?context=edit', 'GET'],
            'comment_submission' => ['/wp-comments-post.php', 'POST'],
            'search' => ['/?s=security', 'GET'],
        ];

        foreach ($requests as $expected => $request) {
            $envelope = $this->request($request[0]);
            $envelope['method'] = $request[1];
            self::assertSame($expected, RateLimiter::endpointProfileForRequest($envelope));
        }

        $restRoute = $this->request('/index.php?rest_route=/wp/v2/users');
        self::assertSame('rest_user_enumeration', RateLimiter::endpointProfileForRequest($restRoute));
    }

    public function testEndpointProfilesDefaultToDisabledLogOnly(): void
    {
        $settings = new RateLimitSettings();

        foreach (RateLimitSettings::ENDPOINT_PROFILES as $profile) {
            $configuration = $settings->endpointProfile($profile);
            self::assertFalse($configuration['enabled']);
            self::assertSame('log_only', $configuration['mode']);
        }
    }

    public function testSuccessfulLoginPreservesIpLockoutAcrossUsernames(): void
    {
        $limiter = $this->limiter([
            'login_failure_limit' => 2,
            'login_window_seconds' => 300,
            'login_lockout_seconds' => 600,
        ]);

        $first = $limiter->recordLoginFailure('203.0.113.8', 'admin');
        $second = $limiter->recordLoginFailure('203.0.113.8', 'admin');
        $status = $limiter->loginLockoutStatus('203.0.113.8', 'admin');

        self::assertFalse($first['locked']);
        self::assertTrue($second['locked']);
        self::assertTrue($second['new_lockout']);
        self::assertTrue($status['locked']);
        self::assertSame(0, $status['failures']);

        $limiter->clearLoginFailures('203.0.113.8', 'admin');
        $cleared = $limiter->loginLockoutStatus('203.0.113.8', 'admin');

        self::assertTrue($cleared['locked']);
        self::assertTrue($limiter->loginLockoutStatus('203.0.113.8', 'other')['locked']);
        self::assertSame(0, $cleared['failures']);
    }

    public function testDistributedUsernamePressureRequiresStepUpWithoutAccountLockout(): void
    {
        $limiter = $this->limiter(['login_failure_limit' => 2]);
        for ($client = 1; $client <= 7; $client++) {
            $limiter->recordLoginFailure('192.0.2.' . $client, 'owner');
        }
        $status = $limiter->loginLockoutStatus('192.0.2.100', 'owner');
        self::assertFalse($status['locked']);
        self::assertGreaterThanOrEqual(2, $status['pressure_delay']);
        self::assertLessThanOrEqual(8, $status['pressure_delay']);
    }

    public function testLoginLockoutUsesTransientFallbackWhenPrivateStorageIsUnavailable(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($this->baseDir . '/cache/rate-limit-state', 'unavailable');
        $settings = new RateLimitSettings([
            'login_failure_limit' => 2,
            'login_window_seconds' => 300,
            'login_lockout_seconds' => 600,
        ]);
        $logger = new AuditLogger(new FileStorage($this->baseDir . '-audit'));

        $first = (new RateLimiter($storage, $settings, $logger))->recordLoginFailure('203.0.113.8', 'admin');
        $second = (new RateLimiter($storage, $settings, $logger))->recordLoginFailure('203.0.113.8', 'admin');
        $status = (new RateLimiter($storage, $settings, $logger))->loginLockoutStatus('203.0.113.8', 'admin');

        self::assertTrue($first['storage_ready']);
        self::assertTrue($second['storage_ready']);
        self::assertTrue($second['locked']);
        self::assertTrue($status['locked']);
        self::assertSame('rate_limiter.storage_degraded', $GLOBALS['shieldx_test_actions'][0]['args'][1]);
    }

    public function testSensitiveProfilesBlockWhenAllRateLimitStorageBackendsAreUnavailable(): void
    {
        $settings = [
            'endpoint_profiles' => [
                'login_post' => ['enabled' => true, 'mode' => 'enforce'],
                'xmlrpc_post' => ['enabled' => true, 'mode' => 'enforce'],
                'rest_user_enumeration' => ['enabled' => true, 'mode' => 'enforce'],
                'comment_submission' => ['enabled' => true, 'mode' => 'enforce'],
                'password_reset' => ['enabled' => true, 'mode' => 'enforce'],
            ],
        ];
        $requests = [
            'login_post' => array_merge($this->request('/wp-login.php'), ['method' => 'POST']),
            'xmlrpc_post' => array_merge($this->request('/xmlrpc.php'), ['method' => 'POST']),
            'rest_user_enumeration' => $this->request('/wp-json/wp/v2/users'),
            'comment_submission' => array_merge($this->request('/wp-comments-post.php'), ['method' => 'POST']),
            'password_reset' => array_merge($this->request('/wp-login.php?action=lostpassword'), ['method' => 'POST']),
        ];

        foreach ($requests as $profile => $request) {
            $result = $this->unavailableRequestLimiter($settings)->assessRequest($request);

            self::assertSame($profile, $result['profile']);
            self::assertFalse($result['storage_ready']);
            self::assertTrue($result['limited']);
            self::assertSame('block', $result['action']);
            self::assertSame('storage_unavailable', $result['reason']);
            self::assertTrue($result['log_event']);
        }
    }

    public function testGeneralRequestsRemainAvailableWhenAllRateLimitStorageBackendsAreUnavailable(): void
    {
        $result = $this->unavailableRequestLimiter([
            'request_rate_mode' => 'enforce',
        ])->assessRequest($this->request('/shop'));

        self::assertSame('global', $result['profile']);
        self::assertFalse($result['storage_ready']);
        self::assertFalse($result['limited']);
        self::assertSame('allow', $result['action']);
        self::assertSame('', $result['reason']);
    }

    public function testClearIpRemovesRequestAndLoginStateForCurrentClient(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 2,
            'burst_limit' => 100,
            'login_failure_limit' => 2,
        ]);

        $limiter->assessRequest($this->request());
        $limiter->recordLoginFailure('203.0.113.7', 'admin');
        $limiter->recordLoginFailure('203.0.113.7', 'admin');

        $result = $limiter->clearIp('203.0.113.7');
        $request = $limiter->assessRequest($this->request());
        $login = $limiter->loginLockoutStatus('203.0.113.7', 'admin');

        self::assertSame('203.0.113.7', $result['ip']);
        self::assertSame(1, $result['request_state_removed']);
        self::assertSame(2, $result['login_lockouts_removed']);
        self::assertSame(1, $request['count']);
        self::assertFalse($login['locked']);
        self::assertSame(1, $limiter->summary()['login']['tracked_identities']);
    }

    public function testClearIpRemovesEndpointProfileBuckets(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 1000,
            'burst_limit' => 1000,
            'endpoint_profiles' => [
                'login_post' => [
                    'enabled' => true,
                    'mode' => 'enforce',
                    'limit' => 2,
                    'window_seconds' => 60,
                    'burst_limit' => 100,
                    'burst_window_seconds' => 10,
                ],
                'xmlrpc_post' => [
                    'enabled' => true,
                    'mode' => 'log_only',
                    'limit' => 2,
                    'window_seconds' => 60,
                    'burst_limit' => 100,
                    'burst_window_seconds' => 10,
                ],
            ],
        ]);
        $login = $this->request('/wp-login.php');
        $login['method'] = 'POST';
        $xmlrpc = $this->request('/xmlrpc.php');
        $xmlrpc['method'] = 'POST';

        $limiter->assessRequest($this->request());
        $limiter->assessRequest($login);
        $limiter->assessRequest($xmlrpc);
        $result = $limiter->clearIp('203.0.113.7');

        self::assertSame(3, $result['request_state_removed']);
        self::assertSame(1, $limiter->assessRequest($this->request())['count']);
        self::assertSame(1, $limiter->assessRequest($login)['count']);
        self::assertSame(1, $limiter->assessRequest($xmlrpc)['count']);
    }

    public function testLoginLockoutUsesIpBucketAcrossManyUsernames(): void
    {
        $limiter = $this->limiter([
            'login_failure_limit' => 3,
            'login_window_seconds' => 300,
            'login_lockout_seconds' => 600,
        ]);

        $limiter->recordLoginFailure('203.0.113.20', 'first-admin');
        $limiter->recordLoginFailure('203.0.113.20', 'second-admin');
        $third = $limiter->recordLoginFailure('203.0.113.20', 'third-admin');
        $status = $limiter->loginLockoutStatus('203.0.113.20', 'fourth-admin');

        self::assertTrue($third['locked']);
        self::assertTrue($status['locked']);
        self::assertSame(0, $status['failures']);
    }

    public function testLoginUsernameBucketDoesNotHardLockCleanIp(): void
    {
        $limiter = $this->limiter([
            'login_failure_limit' => 3,
            'login_window_seconds' => 300,
            'login_lockout_seconds' => 600,
        ]);

        $limiter->recordLoginFailure('203.0.113.21', 'admin');
        $limiter->recordLoginFailure('203.0.113.22', 'admin');
        $third = $limiter->recordLoginFailure('203.0.113.23', 'admin');
        $status = $limiter->loginLockoutStatus('203.0.113.24', 'admin');

        self::assertFalse($third['locked']);
        self::assertFalse($status['locked']);
        self::assertSame(3, $third['failures']);
        self::assertSame(0, $status['failures']);
    }

    public function testUnknownIpDoesNotUseGlobalIpLoginBucket(): void
    {
        $limiter = $this->limiter([
            'login_failure_limit' => 2,
            'login_window_seconds' => 300,
            'login_lockout_seconds' => 600,
        ]);

        $limiter->recordLoginFailure('not-an-ip', 'first-admin');
        $second = $limiter->recordLoginFailure('not-an-ip', 'second-admin');
        $status = $limiter->loginLockoutStatus('not-an-ip', 'third-admin');

        self::assertFalse($second['locked']);
        self::assertFalse($status['locked']);
    }

    public function testIpv6AddressesShareDefaultSlash64Bucket(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 10,
            'burst_limit' => 100,
        ]);

        $result = [];
        for ($index = 0; $index < 11; $index++) {
            $result = $limiter->assessRequest($this->request('/ipv6-' . (string) $index, '2001:db8::' . dechex($index + 1)));
        }

        self::assertTrue($result['limited']);
        self::assertSame('2001:db8::', RateLimiter::normalizeIp('2001:0db8:0000:0000:0000:0000:0000:0003'));
    }

    public function testBlockedRequestsDoNotExtendStoredRequestWindow(): void
    {
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 10,
            'burst_limit' => 100,
        ]);

        for ($index = 0; $index < 10; $index++) {
            $limiter->assessRequest($this->request('/allowed-' . (string) $index));
        }
        $eleventh = $limiter->assessRequest($this->request('/blocked-11'));
        $twelfth = $limiter->assessRequest($this->request('/blocked-12'));
        $state = $this->requestClientState('203.0.113.7');

        self::assertTrue($eleventh['limited']);
        self::assertTrue($twelfth['limited']);
        self::assertCount(10, $state['events']);
    }

    public function testFallbackStateUsesOneTransientPerScope(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($this->baseDir . '/cache/rate-limit-state', 'unavailable');
        $settings = new RateLimitSettings([
            'request_limit' => 100,
            'burst_limit' => 100,
        ]);

        (new RateLimiter($storage, $settings))->assessRequest($this->request('/one', '203.0.113.31'));
        (new RateLimiter($storage, $settings))->assessRequest($this->request('/two', '203.0.113.32'));

        self::assertArrayHasKey('shieldx_rl_state_requests', $GLOBALS['shieldx_test_transients']);
        self::assertArrayNotHasKey('shieldx_rl_state_requests_' . substr(hash('sha256', hash('sha256', '203.0.113.31')), 0, 24), $GLOBALS['shieldx_test_transients']);
    }

    public function testRequestStateDoesNotEvictNormalClientSetsTooEarly(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 1000,
            'burst_limit' => 1000,
        ]);

        for ($i = 0; $i < 2050; $i++) {
            $limiter->assessRequest($this->request('/?q=' . (string) $i, '10.20.' . (string) intdiv($i, 250) . '.' . (string) (($i % 250) + 1)));
        }

        $summary = $limiter->summary();

        self::assertSame(2050, (int) ($summary['request']['tracked_clients'] ?? 0));
    }

    public function testRequestEventBufferIsBoundedAt64WithoutWeakeningConfiguredThreshold(): void
    {
        $ip = '203.0.113.62';
        $limiter = $this->limiter([
            'request_rate_mode' => 'enforce',
            'request_limit' => 120,
            'request_window_seconds' => 60,
            'burst_limit' => 1000,
            'burst_window_seconds' => 10,
        ]);

        for ($index = 0; $index < 120; $index++) {
            $result = $limiter->assessRequest($this->request('/bounded-events', $ip));
            self::assertFalse($result['limited']);
        }

        $result = $limiter->assessRequest($this->request('/bounded-events', $ip));
        $client = $this->requestClientState($ip);

        self::assertTrue($result['limited']);
        self::assertSame('block', $result['action']);
        self::assertSame('sustained', $result['reason']);
        self::assertSame(121, $result['count']);
        self::assertCount(64, (array) ($client['events'] ?? []));
        self::assertSame(56, (int) ($client['request_overflow_count'] ?? 0));
        self::assertGreaterThanOrEqual(time(), (int) ($client['request_overflow_until'] ?? 0));
    }

    public function testShardCapRetainsTheClientWhoseStateWasJustUpdated(): void
    {
        $limiter = $this->limiter();
        $currentKey = hash('sha256', 'current-client');
        $state = [
            'version' => 1,
            'requests' => [],
            'logins' => [],
        ];

        for ($index = 0; $index < 256; $index++) {
            $key = hash('sha256', 'other-client-' . (string) $index);
            $state['requests'][$key] = [
                'last_seen' => 100,
            ];
        }
        $state['requests'][$currentKey] = [
            'last_seen' => 100,
        ];

        $method = new \ReflectionMethod(RateLimiter::class, 'capState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $method->invokeArgs($limiter, [&$state, 'requests', $currentKey]);

        self::assertCount(256, $state['requests']);
        self::assertArrayHasKey($currentKey, $state['requests']);
    }

    public function testShardCapRetainsLimitedAndActiveClientsOverUniqueIpChurn(): void
    {
        $limiter = $this->limiter();
        $now = time();
        $limitedKey = hash('sha256', 'limited-client');
        $activeKey = hash('sha256', 'active-client');
        $currentKey = hash('sha256', 'churn-client');
        $state = [
            'version' => 1,
            'last_pruned_at' => $now,
            'requests' => [
                $limitedKey => [
                    'events' => [$now - 5],
                    'last_seen' => $now - 5,
                    'last_limited_at' => $now - 5,
                    'last_reason' => 'burst',
                ],
                $activeKey => [
                    'events' => [$now - 5, $now - 5],
                    'last_seen' => $now - 5,
                    'last_limited_at' => 0,
                    'last_reason' => '',
                ],
            ],
            'logins' => [],
        ];

        for ($index = 0; $index < 254; $index++) {
            $key = hash('sha256', 'churn-ip-' . (string) $index);
            $state['requests'][$key] = [
                'events' => [$now],
                'last_seen' => $now,
                'last_limited_at' => 0,
                'last_reason' => '',
            ];
        }
        $state['requests'][$currentKey] = [
            'events' => [$now],
            'last_seen' => $now,
            'last_limited_at' => 0,
            'last_reason' => '',
        ];

        $method = new \ReflectionMethod(RateLimiter::class, 'capState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $method->invokeArgs($limiter, [&$state, 'requests', $currentKey]);

        self::assertCount(256, $state['requests']);
        self::assertArrayHasKey($limitedKey, $state['requests']);
        self::assertArrayHasKey($activeKey, $state['requests']);
        self::assertArrayHasKey($currentKey, $state['requests']);
    }

    /**
     * @param array<string,mixed> $settings
     */
    private function limiter(array $settings = []): RateLimiter
    {
        return new RateLimiter(new FileStorage($this->baseDir), new RateLimitSettings($settings));
    }

    /**
     * @param array<string,mixed> $settings
     */
    private function unavailableRequestLimiter(array $settings): RateLimiter
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($this->baseDir . '/cache/rate-limit-state', 'unavailable');
        $GLOBALS['shieldx_test_options']['shieldx_rl_lock_requests'] = [
            'token' => 'another-worker',
            'until' => time() + 60,
        ];

        return new RateLimiter($storage, new RateLimitSettings($settings));
    }

    /**
     * @return array<string,mixed>
     */
    private function request(string $uri = '/?q=hello', string $ip = '203.0.113.7'): array
    {
        return [
            'uri' => $uri,
            'query_string' => '',
            'user_agent' => 'PHPUnit',
            'browser' => 'Other',
            'ip' => $ip,
            'method' => 'GET',
            'headers' => [],
            'body' => '',
            'content_type' => '',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function requestClientState(string $ip): array
    {
        $key = hash('sha256', $ip);
        $file = $this->baseDir . '/cache/rate-limit-state/requests-' . substr($key, 0, 2) . '.json';
        $contents = is_file($file) ? file_get_contents($file) : false;
        $state = is_string($contents) ? json_decode($contents, true) : [];

        return is_array($state)
            && isset($state['requests'])
            && is_array($state['requests'])
            && isset($state['requests'][$key])
            && is_array($state['requests'][$key])
            ? $state['requests'][$key]
            : [];
    }
}
