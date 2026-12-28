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

    public function testMappedVisitorsKeepIndividualIpv4Buckets(): void
    {
        self::assertSame('192.0.2.1', RateLimiter::normalizeIp('::ffff:192.0.2.1'));
        self::assertSame('192.0.2.2', RateLimiter::normalizeIp('::ffff:c000:202'));
        self::assertSame('unknown', RateLimiter::normalizeIp('::ffff:0.0.0.0'));
        self::assertSame('2001:db8::', RateLimiter::normalizeIp('2001:db8::1234'));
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

    public function testRequestsWithoutAValidIpDoNotShareARateLimitBucket(): void
    {
        $limiter = $this->limiter(['request_rate_mode' => 'enforce', 'burst_limit' => 5]);

        for ($i = 0; $i < 6; $i++) {
            $result = $limiter->assessRequest($this->request('/?q=hello', $i % 2 === 0 ? 'unknown' : 'invalid-address'));
            self::assertSame('allow', $result['action']);
            self::assertTrue($result['skipped']);
            self::assertSame(0, $result['count']);
        }

        self::assertSame(1, $limiter->assessRequest($this->request())['count']);
    }

    public function testMissingAddressesStillRespectEachSensitiveProfile(): void
    {
        $routes = [
            'login_post' => ['/wp-login.php', 'POST'],
            'password_reset' => ['/wp-login.php?action=lostpassword', 'POST'],
            'xmlrpc_post' => ['/xmlrpc.php', 'POST'],
            'rest_user_enumeration' => ['/wp-json/wp/v2/users', 'GET'],
            'comment_submission' => ['/wp-comments-post.php', 'POST'],
        ];
        $profiles = array_fill_keys(array_keys($routes), ['enabled' => true, 'mode' => 'enforce', 'limit' => 2]);
        $profiles['xmlrpc_post']['mode'] = 'log_only';
        $limiter = $this->limiter(['endpoint_profiles' => $profiles]);
        foreach ($routes as $profile => [$uri, $method]) {
            $request = $this->request($uri);
            $request['method'] = $method;
            unset($request['ip']);
            self::assertSame(1, $limiter->assessRequest($request)['count']);
            foreach (['invalid-address', '::', '0.0.0.0', 'unknown'] as $index => $ip) {
                $result = $limiter->assessRequest($request + ['ip' => $ip]);
                self::assertSame($profile, $result['profile']);
                // Rejected requests do not extend the active window.
                self::assertSame($index === 0 ? 2 : 3, $result['count']);
                $action = $profile === 'xmlrpc_post' ? 'log' : 'block';
                self::assertSame($index === 0 ? 'allow' : $action, $result['action']);
            }
            self::assertSame(1, $limiter->assessRequest($request + ['ip' => '203.0.113.9'])['count']);
        }
    }

    public function testUnknownLoginInheritsGlobalLimitsWithoutPoolingOtherEndpoints(): void
    {
        $limiter = $this->limiter(['request_rate_mode' => 'enforce', 'burst_limit' => 5]);
        $login = $this->request('/wp-login.php', '');
        $login['method'] = 'POST';
        for ($i = 0; $i < 5; $i++) {
            self::assertSame('allow', $limiter->assessRequest($login)['action']);
        }
        $login['uri'] .= '?action=lostpassword';
        self::assertSame('block', $limiter->assessRequest($login)['action']);
        $login['uri'] = '/wp-comments-post.php';
        self::assertSame(1, $limiter->assessRequest($login)['count']);
        $disabled = $this->limiter(['request_rate_enabled' => false]);
        self::assertSame(0, $disabled->assessRequest($login)['count']);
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

    public function testEndpointWindowSurvivesGlobalPruningAndOverflow(): void
    {
        $limiter = $this->limiter([
            'request_window_seconds' => 10,
            'burst_window_seconds' => 5,
            'endpoint_profiles' => ['login_post' => [
                'enabled' => true, 'limit' => 65, 'window_seconds' => 300,
                'burst_limit' => 100, 'burst_window_seconds' => 5,
            ]],
        ]);
        $request = $this->request('/wp-login.php');
        $request['method'] = 'POST';
        $limiter->assessRequest($request);
        $key = hash('sha256', $request['ip'] . '|login_post');
        $file = $this->baseDir . '/cache/rate-limit-state/requests-' . substr($key, 0, 2) . '.json';
        $state = json_decode(file_get_contents($file), true);
        $state['last_pruned_at'] = 0;
        $state['requests'][$key]['last_seen'] = time() - 90;
        $state['requests'][$key]['events'] = array_fill(0, 64, time() - 90);
        file_put_contents($file, wp_json_encode($state));

        $last = $limiter->assessRequest($request);
        self::assertSame(65, $last['count']);
        self::assertSame(1, $last['burst_count']);
        self::assertFalse($last['limited']);
        self::assertTrue($limiter->assessRequest($request)['limited']);
    }

    public function testRetryAfterCoversBothFullWindows(): void
    {
        $limiter = $this->limiter([
            'request_limit' => 10, 'request_window_seconds' => 120,
            'burst_limit' => 10, 'burst_window_seconds' => 5,
        ]);
        $start = time();
        for ($i = 0; $i < 10; ++$i) {
            $limiter->assessRequest($this->request());
        }
        $result = $limiter->assessRequest($this->request());
        self::assertTrue($result['limited']);
        self::assertGreaterThanOrEqual($start + 120, time() + $result['retry_after']);
    }

    public function testSharedApcuKeysAreScopedToTheInstallation(): void
    {
        $key = new \ReflectionMethod(RateLimiter::class, 'apcuStateKey');
        if (PHP_VERSION_ID < 80100) {
            $key->setAccessible(true);
        }
        $other = new RateLimiter(new FileStorage($this->baseDir . '-other'), new RateLimitSettings([]));
        foreach (['logins', 'requests'] as $scope) {
            $first = $key->invoke($this->limiter(), $scope, 'same-client');
            self::assertSame($first, $key->invoke($this->limiter(), $scope, 'same-client'));
            self::assertNotSame($first, $key->invoke($other, $scope, 'same-client'));
        }
    }

    public function testClearIpRemovesCombinedLockoutFromFallbackState(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($this->baseDir . '/cache/rate-limit-state', 'unavailable');
        $limiter = $this->limiter(['login_failure_limit' => 2]);
        foreach (['203.0.113.7', '203.0.113.8'] as $ip) {
            $limiter->recordLoginFailure($ip, 'admin');
            $limiter->recordLoginFailure($ip, 'admin');
        }
        self::assertTrue($limiter->loginLockoutStatus('203.0.113.7', 'admin')['locked']);
        $cleared = $limiter->clearIp('203.0.113.7');
        self::assertFalse($limiter->loginLockoutStatus('203.0.113.7', 'admin')['locked']);
        self::assertTrue($limiter->loginLockoutStatus('203.0.113.8', 'admin')['locked']);
        self::assertSame(2, $cleared['login_lockouts_removed']);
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

    /**
     * @param array<string,mixed> $client
     * @return array<string,mixed>
     */
    private function requestEventState(RateLimiter $limiter, array $client, int $now): array
    {
        $method = new \ReflectionMethod(RateLimiter::class, 'requestEventState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke($limiter, $client, $now, true);
    }

    /** Issue 1241: a steady visitor below the limit was counted twice and blocked. */
    public function testSteadyTrafficBelowTheLimitIsCountedAsSentAndTrafficAboveItIsStillLimited(): void
    {
        $limiter = $this->limiter(['request_rate_mode' => 'enforce', 'request_limit' => 120, 'request_window_seconds' => 60]);
        foreach ([66 => false, 90 => false, 110 => false, 130 => true, 300 => true] as $perMinute => $limited) {
            $client = [];
            $sent = [];
            $exceeded = false;
            for ($index = 0; $index < $perMinute * 10; $index++) {
                $now = 1760000000 + intdiv($index * 60, $perMinute);
                $sent[] = $now;
                $state = $this->requestEventState($limiter, $client, $now);
                $client = array_merge($client, $state);
                $count = $state['request_overflow_count'];
                foreach ($state['events'] as $event) {
                    $count += $event >= $now - 60 ? 1 : 0;
                }
                $real = 0;
                foreach (array_slice($sent, -1000) as $time) {
                    $real += $time >= $now - 60 ? 1 : 0;
                }
                self::assertGreaterThanOrEqual($real, $count, 'Requests must never be under-counted.');
                self::assertLessThanOrEqual($real + 2 + intdiv($perMinute, 30), $count);
                $exceeded = $exceeded || $count > 120;
            }
            self::assertSame($limited, $exceeded, $perMinute . ' a minute');
        }
    }

    /** Issue 1241: state saved by an older version still counts, but only until it expires. */
    public function testOverflowSavedByAnOlderVersionIsKeptUntilItExpires(): void
    {
        $limiter = $this->limiter(['request_limit' => 120, 'request_window_seconds' => 60]);
        $now = 1760000000;
        $client = ['events' => [], 'request_overflow_count' => 50, 'request_overflow_until' => $now + 30];

        self::assertSame(50, $this->requestEventState($limiter, $client, $now)['request_overflow_count']);
        self::assertSame(0, $this->requestEventState($limiter, $client, $now + 31)['request_overflow_count']);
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

    /** @return array{0:\ShieldX\Core\Plugin,1:RateLimiter} */
    private function pluginWithLimiter(array $settings = []): array
    {
        $plugin = (new \ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor();
        $limiter = $this->limiter($settings);
        foreach (['rateLimitSettings' => new RateLimitSettings($settings), 'rateLimiter' => $limiter, 'logger' => new AuditLogger(new FileStorage($this->baseDir . '-audit'))] as $name => $value) {
            $property = new \ReflectionProperty($plugin, $name);
            if (PHP_VERSION_ID < 80100) {
                $property->setAccessible(true);
            }
            $property->setValue($plugin, $value);
        }

        return [$plugin, $limiter];
    }

    /** Issue 1305: the step that asks for the code is not a failed sign-in. Wrong passwords and codes are. */
    public function testIssue1305FirstTwoFactorPromptIsNotCountedAsAFailure(): void
    {
        $server = $_SERVER;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $_POST = [];
        $settings = ['login_protection_enabled' => true, 'login_failure_limit' => 5];
        try {
            [$plugin, $limiter] = $this->pluginWithLimiter($settings);
            $signIn = static function (string $code) use ($plugin): void {
                $error = new \WP_Error($code, 'Message');
                $plugin->recordAuthenticationFailure($error, 'jane', 'password');
                $plugin->recordLoginFailure('jane', $error);
            };
            $signIn('incorrect_password');
            for ($i = 0; $i < 20; $i++) {
                $signIn('shieldx_2fa_prompt');
            }
            // The prompt adds nothing and clears nothing.
            self::assertSame(1, $limiter->loginLockoutStatus('203.0.113.9', 'jane')['failures']);
            foreach (['shieldx_2fa_required', 'incorrect_password', 'shieldx_2fa_required'] as $code) {
                $signIn($code);
            }
            self::assertFalse($limiter->loginLockoutStatus('203.0.113.9', 'jane')['locked']);
            $signIn('shieldx_2fa_required');
            self::assertTrue($limiter->loginLockoutStatus('203.0.113.9', 'someone-else')['locked']);
        } finally {
            $_SERVER = $server;
        }
    }

    /** Issue 1334: a sign-in marks both the username and the email address as known for this connection. */
    public function testIssue1334KnownConnectionAppliesToUsernameAndEmail(): void
    {
        $server = $_SERVER;
        $_SERVER['REMOTE_ADDR'] = '192.0.2.10';
        try {
            [$plugin, $limiter] = $this->pluginWithLimiter(['login_protection_enabled' => true]);
            $plugin->clearLoginFailures('admin', (object) ['ID' => 1, 'user_login' => 'admin', 'user_email' => 'a@example.test']);
            for ($i = 1; $i <= 30; $i++) {
                $limiter->recordLoginFailure('198.51.' . $i . '.7', 'admin');
                $limiter->recordLoginFailure('198.51.' . $i . '.7', 'a@example.test');
            }
            foreach (['admin', 'a@example.test'] as $name) {
                self::assertSame(0, $limiter->loginLockoutStatus('192.0.2.10', $name)['pressure_delay'], $name);
                // Control: an unknown connection still waits.
                self::assertGreaterThan(0, $limiter->loginLockoutStatus('192.0.2.11', $name)['pressure_delay'], $name);
            }
        } finally {
            $_SERVER = $server;
        }
    }

    /** Issue 1464: another spelling of the address is the same page and has the same limit. */
    public function testIssue1464EndpointLimitsCountEverySpellingOfTheAddress(): void
    {
        foreach (['/wp-login.php' => 'login_post', '/xmlrpc.php' => 'xmlrpc_post', '/wp-comments-post.php' => 'comment_submission'] as $path => $profile) {
            foreach ([$path . '/x', $path . '/x.php', $path . '/', '/' . $path, '/shop' . $path . '/x', str_replace('.php', '%2Ephp', $path), strtoupper($path) . '/x', $path . '/x?a=1'] as $uri) {
                $request = ['method' => 'POST', 'path' => (string) parse_url($uri, PHP_URL_PATH)] + $this->request($uri);
                self::assertSame($profile, RateLimiter::endpointProfileForRequest($request), $uri);
            }
            self::assertSame($profile, RateLimiter::endpointProfileForRequest(['method' => 'POST', 'script' => $path] + $this->request('/other')));
            self::assertSame('', RateLimiter::endpointProfileForRequest(['method' => 'POST'] + $this->request('/about' . str_replace('/', '-', $path) . '-page/')));
        }
        self::assertSame('password_reset', RateLimiter::endpointProfileForRequest(['method' => 'POST'] + $this->request('/wp-login.php/x?action=lostpassword')));
        self::assertSame('rest_user_enumeration', RateLimiter::endpointProfileForRequest($this->request('//wp-json//wp/v2/users')));
    }

    /** Issue 1464: a page that WordPress answers must not use the exception for another file. */
    public function testIssue1464ExceptionsNeedTheRealFile(): void
    {
        self::assertTrue(RateLimiter::isSkippedRequest($this->request('/robots.txt')));
        self::assertTrue(RateLimiter::isSkippedRequest(['script' => '/index.php'] + $this->request('/robots.txt')));
        self::assertTrue(RateLimiter::isSkippedRequest($this->request('/wp-admin/load-styles.php')));
        self::assertFalse(RateLimiter::isSkippedRequest($this->request('/wp-admin%252Fload-styles.php')));
        self::assertFalse(RateLimiter::isSkippedRequest(['script' => '/index.php'] + $this->request('/wp-admin/load-styles.php')));
    }
}
