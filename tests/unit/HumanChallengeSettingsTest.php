<?php

declare(strict_types=1);

namespace {
    if (!function_exists('home_url')) {
        function home_url($path = ''): string
        {
            return 'https://example.test' . (string) $path;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Security\HumanChallenge;
    use ShieldX\Security\HumanChallengeSettings;
    use ShieldX\Security\MinimalWaf;
    use ShieldX\Security\WafSettings;

    final class HumanChallengeSettingsTest extends TestCase
    {
    public function testMalformedTestStatusDoesNotBlockProvider(): void
    {
        $settings = new \ShieldX\Security\HumanChallengeSettings(['provider' => 'cap', 'last_test_status' => new \stdClass()]);
        self::assertSame('cap', $settings->provider());
        self::assertSame('', $settings->all()['last_test_status']);
    }

    public function testStaleChallengeReaderPreservesNewTimeout(): void
    {
        $first = HumanChallengeSettings::fromWordPress();
        \ShieldX\Core\RequestCache::clear();
        self::assertTrue(HumanChallengeSettings::fromWordPress()->save(['timeout_seconds' => 12]));
        self::assertTrue($first->save(['login_enabled' => true]));
        self::assertSame(12, $first->timeoutSeconds());
    }

    public function testRefusedChallengeWritePreservesCache(): void
    {
        $settings = HumanChallengeSettings::fromWordPress();
        $before = $settings->timeoutSeconds();
        $GLOBALS['shieldx_test_refused_writes'] = [HumanChallengeSettings::OPTION_NAME];
        try {
            self::assertFalse($settings->save(['timeout_seconds' => 17]));
            self::assertSame($before, $settings->timeoutSeconds());
            self::assertSame($before, HumanChallengeSettings::fromWordPress()->timeoutSeconds());
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
    }

    public function testDefaultsDisableAllChallengeSurfacesAndRequireCapConfiguration(): void
    {
        $settings = new HumanChallengeSettings();
        $snapshot = $settings->all();

        self::assertSame('cap', $settings->provider());
        self::assertFalse($settings->enabledForLogin());
        self::assertFalse($settings->enabledForLoginFullscreen());
        self::assertFalse($settings->enabledForPasswordReset());
        self::assertFalse($settings->enabledForWaf());
        self::assertFalse($settings->isConfigured());
        self::assertFalse((bool) $snapshot['configured']);
        self::assertArrayNotHasKey('secret_key', $snapshot);
    }

    public function testUnknownProviderIsDisabled(): void
    {
        $settings = new HumanChallengeSettings([
            'provider' => 'builtin',
            'login_fullscreen_enabled' => true,
        ]);

        self::assertSame('none', $settings->provider());
        self::assertFalse($settings->enabledForLoginFullscreen());
    }

    public function testUnavailableWafChallengeFallsBackToBlockingOnlyInEnforcingModes(): void
    {
        $request = [
            'method' => 'POST',
            'uri' => '/',
            'user_agent' => 'Mozilla',
            'content_type' => 'application/json',
            'body' => '{"note":"HTML glossary attribute: onclick=off."}',
        ];

        foreach ([[], ['waf_enabled' => true]] as $capSettings) {
            $challenge = new HumanChallenge(new HumanChallengeSettings($capSettings));
            foreach (['enforce', 'temporary'] as $mode) {
                $decision = (new MinimalWaf(null, new WafSettings(['mode' => $mode])))->evaluate($request);
                self::assertSame('challenge', $decision['action']);
                $effective = $challenge->applyWafFallback($decision);
                self::assertSame('block', $effective['action']);
                self::assertSame('challenge_unavailable', $effective['reason']);
                self::assertSame(['SX-WAF-CRS-003A'], $effective['blocking_rules']);
                self::assertSame([], $effective['challenge_rules']);
            }

            $logOnly = (new MinimalWaf())->evaluate($request);
            self::assertSame('log_only', $logOnly['mode']);
            self::assertSame('log', $logOnly['action']);
            self::assertSame($logOnly, $challenge->applyWafFallback($logOnly));
        }
    }

    public function testConfiguredWafChallengeKeepsTheChallengeDecision(): void
    {
        if (!HumanChallengeSettings::secretStorageReady()) {
            self::markTestSkipped('OpenSSL or WordPress salts are not available.');
        }

        $defaults = (new HumanChallengeSettings())->generatedStandaloneDefaults();
        $settings = new HumanChallengeSettings(['waf_enabled' => true] + $defaults);
        $challenge = new HumanChallenge($settings);
        $decision = ['action' => 'challenge', 'challenge_rules' => ['SX-WAF-CRS-003A']];

        self::assertTrue($settings->enabledForWaf());
        self::assertSame($decision, $challenge->applyWafFallback($decision));
    }

    public function testCapSecretIsEncryptedAndRedactedFromNormalSnapshot(): void
    {
        if (!HumanChallengeSettings::secretStorageReady()) {
            self::markTestSkipped('OpenSSL or WordPress salts are not available.');
        }

        $settings = new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'https://captcha.example.test',
            'site_key' => 'site-key-123',
            'secret_key' => 'secret-key-456',
            'login_enabled' => true,
            'login_fullscreen_enabled' => true,
            'password_reset_enabled' => true,
            'waf_enabled' => true,
        ]);

        $publicSnapshot = $settings->all();
        $secretSnapshot = $settings->all(true);

        self::assertTrue($settings->isConfigured());
        self::assertTrue($settings->enabledForLogin());
        self::assertTrue($settings->enabledForLoginFullscreen());
        self::assertTrue($settings->enabledForPasswordReset());
        self::assertTrue($settings->enabledForWaf());
        self::assertSame('secret-key-456', $settings->secretKey());
        self::assertTrue((bool) $publicSnapshot['secret_key_configured']);
        self::assertArrayNotHasKey('secret_key', $publicSnapshot);
        self::assertArrayNotHasKey('secret_key_plain', $publicSnapshot);
        self::assertSame('secret-key-456', $secretSnapshot['secret_key_plain']);
    }

    public function testGeneratedStandaloneEndpointUsesIndexQueryRoute(): void
    {
        if (!HumanChallengeSettings::secretStorageReady()) {
            self::markTestSkipped('OpenSSL or WordPress salts are not available.');
        }

        $settings = new HumanChallengeSettings([
            'provider' => 'cap',
            'site_key' => 'sx-cap-test',
        ]);

        $defaults = $settings->generatedStandaloneDefaults();

        self::assertSame('https://example.test/index.php?shieldx_cap_site=sx-cap-test&shieldx_cap_action=/', $defaults['endpoint_url']);
    }

    public function testRetiredStandaloneEndpointIsRejected(): void
    {
        $settings = new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'https://example.test/index.php/shieldx-cap/sx-cap-test/',
            'site_key' => 'sx-cap-test',
        ]);

        self::assertSame('', $settings->endpointUrl());
    }

    public function testRemoteChallengeEndpointMustBeSafeHttpsPublicUrl(): void
    {
        $http = new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'http://captcha.example.test',
            'site_key' => 'site-key-123',
            'secret_key' => 'secret-key-456',
        ]);
        $privateIp = new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'https://192.168.1.10/cap',
            'site_key' => 'site-key-123',
            'secret_key' => 'secret-key-456',
        ]);
        $safe = new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'https://captcha.example.test',
            'site_key' => 'site-key-123',
            'secret_key' => 'secret-key-456',
        ]);

        self::assertSame('', $http->endpointUrl());
        self::assertSame('', $privateIp->endpointUrl());
        self::assertFalse(HumanChallengeSettings::isSafeRemoteEndpointUrl('https://localhost/siteverify'));
        self::assertFalse(HumanChallengeSettings::isSafeRemoteEndpointUrl('https://10.0.0.5/siteverify'));
        self::assertSame('https://captcha.example.test', $safe->endpointUrl());
    }

    public function testLocalChallengeEndpointAcceptsIndexQueryRoute(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings([
            'provider' => 'cap',
            'site_key' => 'sx-cap-test',
            'secret_key' => 'sx-cap-secret-test',
        ]));
        $method = new \ReflectionMethod(HumanChallenge::class, 'localEndpointFromUri');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame([
            'site_key' => 'sx-cap-test',
            'action' => 'challenge',
        ], $method->invoke($challenge, '/index.php?shieldx_cap_site=sx-cap-test&shieldx_cap_action=/challenge'));
    }

    public function testWidgetScriptDoesNotUseRemoteEndpointWidgetPath(): void
    {
        $settings = new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'https://captcha.example.test/',
            'widget_script_url' => 'https://captcha.example.test/widget.js',
        ]);

        self::assertSame('', $settings->widgetScriptUrl());
        self::assertSame('', (string) ($settings->all()['widget_script_url'] ?? ''));
    }

    public function testProtectedChallengeContextsFailClosedEvenWhenFailOpenIsConfigured(): void
    {
        if (!HumanChallengeSettings::secretStorageReady()) {
            self::markTestSkipped('OpenSSL or WordPress salts are not available.');
        }

        $challenge = new HumanChallenge(new HumanChallengeSettings([
            'provider' => 'cap',
            'endpoint_url' => 'https://captcha.example.test/',
            'site_key' => 'site-key-123',
            'secret_key' => 'secret-key-456',
            'fail_behavior' => 'fail_open',
        ]));

        self::assertFalse($challenge->verifyToken('invalid-token', 'login'));
        self::assertFalse($challenge->verifyToken('invalid-token', 'password_reset'));
        self::assertFalse($challenge->verifyToken('invalid-token', 'waf'));
        self::assertFalse($challenge->verifyToken('invalid-token', 'comment'));
        self::assertTrue($challenge->verifyToken('invalid-token', 'generic'));
    }

    /** Issue 1309: the first email of a new account passes. Every reset request still needs the challenge. */
    public function testIssue1309NewAccountsReceiveTheirPasswordEmail(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings([
            'provider' => 'cap', 'site_key' => 'site123', 'secret_key' => 'secret1234567890',
            'endpoint_url' => 'https://cap.example.com/site123/', 'password_reset_enabled' => true,
        ]));
        $challenge->boot();
        do_action('user_register', 42);
        try {
            foreach (['wp-login register' => ['user_login' => 'new'], 'add user' => ['action' => 'createuser', 'user_login' => 'new']] as $form => $post) {
                $_POST = $post;
                self::assertTrue($challenge->enforcePasswordResetChallenge(true, 42), $form);
            }
            // Core sends its action in the address; WooCommerce sends its own field.
            foreach ([['user_login' => 'old'], ['action' => 'lostpassword', 'user_login' => 'old'], ['wc_reset_password' => 'true', 'user_login' => 'old']] as $post) {
                $_POST = $post;
                self::assertInstanceOf(\WP_Error::class, $challenge->enforcePasswordResetChallenge(true, 7));
            }
            $_POST = ['user_login' => 'new'];
            self::assertFalse($challenge->enforcePasswordResetChallenge(false, 42));
        } finally {
            $_POST = [];
        }
    }
    }
}
