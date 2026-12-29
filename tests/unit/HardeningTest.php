<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\RequestCache;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;

final class HardeningTest extends TestCase
{
    public function testDeactivationRemovesOwnedMarkers(): void
    {
        $this->checkDeactivationMarkers(false);
    }

    public function testConstantKeepsMarkers(): void
    {
        $this->checkDeactivationMarkers(true);
    }

    private function checkDeactivationMarkers(bool $keep): void
    {
        $root = sys_get_temp_dir() . '/shieldx-deactivation-' . bin2hex(random_bytes(8));
        mkdir($root . '/wp-content/uploads', 0700, true);
        $marker = "# BEGIN SHIELD-X HARDENING ROOT RULES\n# fixture\n# END SHIELD-X HARDENING ROOT RULES";
        $path = $root . '/.htaccess';
        file_put_contents($path, "# host directive\n" . $marker . "\n");
        try {
            $code = 'define("ABSPATH", $argv[1] . "/"); $_SERVER["SERVER_SOFTWARE"] = "Apache";'
                . 'if ($argv[2] === "keep") { define("SHIELDX_KEEP_HARDENING_ON_DEACTIVATE", true); }'
                . 'require $argv[3]; \ShieldX\Core\Deactivator::deactivate();';
            exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' -- ' . escapeshellarg($root)
                . ' ' . ($keep ? 'keep' : 'remove') . ' ' . escapeshellarg(dirname(__DIR__) . '/bootstrap.php') . ' 2>&1', $output, $status);
            self::assertSame(0, $status, implode("\n", $output));
            self::assertStringContainsString('# host directive', file_get_contents($path));
            self::assertSame($keep, strpos(file_get_contents($path), $marker) !== false);
        } finally {
            $this->removePath($root);
        }
    }

    private function userRoute(string $route)
    {
        $request = new class($route) {
            private $route;
            public function __construct(string $route) { $this->route = $route; }
            public function get_route(): string { return $this->route; }
        };
        return (new Hardening(new HardeningSettings()))->restrictUserRoutes(null, null, $request);
    }

    public function testRestUsersRouteRequiresListUsers(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = false;
        self::assertSame('rest_user_cannot_view', $this->userRoute('/wp/v2/users/42')->get_error_code());
    }

    public function testRestUsersMeStillWorks(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = false;
        $GLOBALS['shieldx_test_is_user_logged_in'] = true;
        try {
            self::assertNull($this->userRoute('/wp/v2/users/me'));
        } finally {
            unset($GLOBALS['shieldx_test_is_user_logged_in']);
        }
    }

    public function testPostAuthorProbeIsBlocked(): void
    {
        $settings = new HardeningSettings(['block_author_scans' => true]);
        foreach ([['posted_author' => true], ['query' => ['author_name' => 'example']]] as $request) {
            self::assertSame('hardening_author_scan', Hardening::requestHardeningDecision($request, $settings)['reason']);
        }
    }

    public function testEnumerationDefaultsFollowAuthorProtection(): void
    {
        self::assertTrue((new HardeningSettings(['block_author_scans' => true]))->blockUserEnumeration());
        self::assertFalse((new HardeningSettings(['block_author_scans' => true, 'block_user_enumeration' => false]))->blockUserEnumeration());
    }

    public function testEnabledUploadsProtectionRequiresProbeEvidence(): void
    {
        $measures = array_column(Hardening::securityMeasures(new HardeningSettings(['data_php_execution_protection' => true])), null, 'id');
        self::assertSame('not_enforced', $measures['uploads_php']['status']);
    }

    public function testUploadsEvidenceDoesNotCertifyOtherServerRules(): void
    {
        update_option(\ShieldX\Security\HardeningEvidence::OPTION, [
            'uploads_php' => ['passed' => true, 'checked_at' => time()],
        ]);
        try {
            $measures = array_column(Hardening::securityMeasures(new HardeningSettings([
                'data_php_execution_protection' => true,
                'direct_core_access_protection' => true,
                'sensitive_file_protection' => true,
                'directory_browsing_protection' => true,
            ])), null, 'id');
            self::assertSame('ready', $measures['uploads_php']['status']);
            foreach (['cache_php', 'wp_includes_php', 'sensitive_files', 'directory_browsing'] as $id) {
                self::assertSame('not_enforced', $measures[$id]['status']);
            }
        } finally {
            delete_option(\ShieldX\Security\HardeningEvidence::OPTION);
        }
    }

    protected function setUp(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces'] = [
            'shieldx_test_hardening_write' => 'valid-hardening-nonce',
            'shieldx_test_hardening_browser_probe' => 'valid-browser-probe-nonce',
        ];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces'], $GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_is_user_logged_in'], $GLOBALS['shieldx_test_session_token'], $GLOBALS['shieldx_test_transients'], $GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_cron_events'], $GLOBALS['shieldx_test_cron_mutations'], $GLOBALS['shieldx_test_set_transient_returns_false'], $GLOBALS['shieldx_test_wp_mkdir_p_callback'], $GLOBALS['errors']);
        unset($_SERVER['SERVER_SOFTWARE']);
        RequestCache::clear();
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRequestNonceCachesOneUnslashedPostSnapshot(): void
    {
        $_POST = ['_wpnonce' => 'first-nonce'];
        $method = new \ReflectionMethod(Hardening::class, 'requestNonce');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame('first-nonce', $method->invoke(null));
        $_POST = ['_wpnonce' => 'second-nonce'];
        self::assertSame('first-nonce', $method->invoke(null));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLocalSandboxProbeFallbackUsesContainerLoopbackOnlyForTheMappedSiteUrl(): void
    {
        if (!defined('WP_ENVIRONMENT_TYPE')) {
            define('WP_ENVIRONMENT_TYPE', 'local');
        }

        $method = new \ReflectionMethod(Hardening::class, 'localSandboxProbeFallbackUrl');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame(
            'http://127.0.0.1/shieldx-config-check-token/',
            $method->invoke(null, 'http://localhost:8080/shieldx-config-check-token/', 'http://localhost:8080/')
        );
        self::assertSame(
            'http://localhost:80/shieldx-config-check-token/',
            $method->invoke(null, 'http://localhost:80/shieldx-config-check-token/', 'http://localhost:80/')
        );
        self::assertSame(
            'https://localhost:8080/shieldx-config-check-token/',
            $method->invoke(null, 'https://localhost:8080/shieldx-config-check-token/', 'https://localhost:8080/')
        );
        self::assertSame(
            'http://example.test:8080/shieldx-config-check-token/',
            $method->invoke(null, 'http://example.test:8080/shieldx-config-check-token/', 'http://example.test:8080/')
        );
        self::assertSame(
            'http://localhost:8080/shieldx-config-check-token/',
            $method->invoke(null, 'http://localhost:8080/shieldx-config-check-token/', 'http://127.0.0.1:8080/')
        );
    }

    public function testDefaultSettingsKeepAdminGateOptIn(): void
    {
        $settings = new HardeningSettings();

        self::assertTrue($settings->hideWordPressSignature());
        self::assertFalse($settings->forceSslEnabled());
        self::assertTrue($settings->disableFileEdit());
        self::assertTrue(HardeningSettings::defaultResponseHeadersEnabled($settings->responseHeaders()));
        self::assertFalse($settings->responseHeaderEnabled(HardeningSettings::RESPONSE_HEADER_HSTS));
        self::assertFalse($settings->responseHeaderEnabled(HardeningSettings::RESPONSE_HEADER_PERMISSIONS_POLICY));
        self::assertFalse($settings->blockXmlRpc());
        self::assertFalse($settings->disablePingbacks());
        self::assertFalse($settings->disableAdminScriptsConcatenation());
        self::assertFalse($settings->blockAuthorScans());
        self::assertFalse($settings->genericLoginErrors());
        self::assertFalse($settings->botProtectionEnabled());
        self::assertFalse($settings->directCoreAccessProtection());
        self::assertFalse($settings->sensitiveFileProtection());
        self::assertFalse($settings->directoryBrowsingProtection());
        self::assertFalse($settings->dataPhpExecutionProtection());
        self::assertFalse($settings->adminGateEnabled());
        self::assertFalse($settings->adminGateStrictCookie());
        self::assertMatchesRegularExpression('/^sx-[a-f0-9]{16}$/', $settings->adminGateKey());
    }

    public function testAdvancedHardeningSettingsCanBeEnabled(): void
    {
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'disable_pingbacks' => true,
            'disable_admin_scripts_concatenation' => true,
            'block_author_scans' => true,
            'generic_login_errors' => true,
            'bot_protection_enabled' => true,
            'direct_core_access_protection' => true,
            'sensitive_file_protection' => true,
            'directory_browsing_protection' => true,
            'data_php_execution_protection' => true,
            'response_headers' => HardeningSettings::responseHeadersFromSelection([
                HardeningSettings::RESPONSE_HEADER_HSTS,
                HardeningSettings::RESPONSE_HEADER_PERMISSIONS_POLICY,
            ]),
            'admin_gate_strict_cookie' => true,
        ]);

        self::assertTrue($settings->blockXmlRpc());
        self::assertTrue($settings->disablePingbacks());
        self::assertTrue($settings->disableAdminScriptsConcatenation());
        self::assertTrue($settings->blockAuthorScans());
        self::assertTrue($settings->genericLoginErrors());
        self::assertTrue($settings->botProtectionEnabled());
        self::assertTrue($settings->directCoreAccessProtection());
        self::assertTrue($settings->sensitiveFileProtection());
        self::assertTrue($settings->directoryBrowsingProtection());
        self::assertTrue($settings->dataPhpExecutionProtection());
        self::assertTrue($settings->responseHeaderEnabled(HardeningSettings::RESPONSE_HEADER_HSTS));
        self::assertTrue($settings->responseHeaderEnabled(HardeningSettings::RESPONSE_HEADER_PERMISSIONS_POLICY));
        self::assertTrue($settings->adminGateStrictCookie());
    }

    public function testFileEditorProtectionCanBeDisabledInSettings(): void
    {
        $settings = new HardeningSettings([
            'disable_file_edit' => false,
        ]);

        self::assertFalse($settings->disableFileEdit());
        self::assertFalse($settings->all()['disable_file_edit']);
    }

    public function testResponseHeaderSelectionCanDisableEveryHeader(): void
    {
        $settings = new HardeningSettings([
            'response_headers' => HardeningSettings::responseHeadersFromSelection([]),
        ]);

        self::assertFalse($settings->hasResponseHeaders());
        self::assertSame(
            HardeningSettings::responseHeadersFromSelection([]),
            $settings->all()['response_headers']
        );
    }

    public function testHardeningSettingsRejectInvalidAdminGateKeyOnSave(): void
    {
        $settings = new HardeningSettings();

        $this->expectException(\InvalidArgumentException::class);
        $settings->save(true, true, 'x', false, true, HardeningSettings::defaultResponseHeaders());
    }

    public function testResponseHeadersUseOnlyTheSelectedModernHeaders(): void
    {
        $settings = new HardeningSettings([
            'response_headers' => HardeningSettings::responseHeadersFromSelection([
                HardeningSettings::RESPONSE_HEADER_MIME_TYPE_PROTECTION,
                HardeningSettings::RESPONSE_HEADER_FRAME_EMBEDDING_PROTECTION,
                HardeningSettings::RESPONSE_HEADER_HSTS,
            ]),
        ]);
        $method = new \ReflectionMethod(Hardening::class, 'responseHeaderValues');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame([
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Content-Security-Policy' => "frame-ancestors 'self'",
            'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
        ], $method->invoke(null, $settings, ['HTTPS' => 'on']));
        self::assertSame([
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Content-Security-Policy' => "frame-ancestors 'self'",
        ], $method->invoke(null, $settings, ['HTTPS' => 'off']));
    }

    public function testResponseHeaderSelectionIgnoresUnknownPostedValues(): void
    {
        $headers = HardeningSettings::responseHeadersFromSelection([
            HardeningSettings::RESPONSE_HEADER_MIME_TYPE_PROTECTION,
            'forged-header',
        ]);

        self::assertTrue($headers[HardeningSettings::RESPONSE_HEADER_MIME_TYPE_PROTECTION]);
        self::assertArrayNotHasKey('forged-header', $headers);
        self::assertFalse($headers[HardeningSettings::RESPONSE_HEADER_HSTS]);
    }

    public function testReadingExistingSettingsDoesNotRewriteOptions(): void
    {
        RequestCache::clear();
        $stored = [
            'admin_gate_key' => 'hardening-key',
            'security_headers_enabled' => false,
            'hsts_enabled' => true,
        ];
        $GLOBALS['shieldx_test_options'][HardeningSettings::OPTION_NAME] = $stored;

        $settings = HardeningSettings::fromWordPress();
        $saved = $GLOBALS['shieldx_test_options'][HardeningSettings::OPTION_NAME];

        self::assertTrue(HardeningSettings::defaultResponseHeadersEnabled($settings->responseHeaders()));
        self::assertTrue($settings->responseHeaderEnabled(HardeningSettings::RESPONSE_HEADER_HSTS));
        self::assertSame($stored, $saved);

        unset($GLOBALS['shieldx_test_options'][HardeningSettings::OPTION_NAME]);
        RequestCache::clear();
        $key = HardeningSettings::fromWordPress()->adminGateKey();
        RequestCache::clear();
        self::assertTrue(HardeningSettings::isValidAdminGateKey($key));
        self::assertSame($key, HardeningSettings::fromWordPress()->adminGateKey());
        self::assertArrayNotHasKey(HardeningSettings::OPTION_NAME, $GLOBALS['shieldx_test_options']);
    }

    public function testDataNoExecDirectoriesSkipSymlinkedTargets(): void
    {
        $contentDir = sys_get_temp_dir() . '/shieldx-hardening-content-' . bin2hex(random_bytes(6));
        $outside = sys_get_temp_dir() . '/shieldx-hardening-outside-' . bin2hex(random_bytes(6));
        mkdir($contentDir . '/cache', 0777, true);
        mkdir($contentDir . '/upgrade', 0777, true);
        mkdir($outside, 0777, true);

        if (!@symlink($outside, $contentDir . '/uploads')) {
            $this->removePath($contentDir);
            $this->removePath($outside);
            self::markTestSkipped('Directory symlinks are not available in this environment.');
        }

        $method = new \ReflectionMethod(Hardening::class, 'dataNoExecDirectories');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $directories = $method->invoke(null, $contentDir);

        self::assertNotContains(str_replace('\\', '/', (string) realpath($outside)), $directories);
        self::assertContains(str_replace('\\', '/', (string) realpath($contentDir . '/cache')), $directories);
        self::assertContains(str_replace('\\', '/', (string) realpath($contentDir . '/upgrade')), $directories);

        $this->removePath($contentDir);
        $this->removePath($outside);
    }

    public function testAdminGatePathDetection(): void
    {
        self::assertTrue(Hardening::isProtectedAdminPath('/wp-admin/'));
        self::assertTrue(Hardening::isProtectedAdminPath('/wp-%61dmin/index.php'));
        self::assertTrue(Hardening::isProtectedAdminPath('/site/wp-admin/'));
        self::assertTrue(Hardening::isProtectedAdminPath('/wp-login.php'));
        self::assertTrue(Hardening::isProtectedAdminPath('/wp-login%2ephp'));
        self::assertTrue(Hardening::isProtectedAdminPath('/site/wp-login.php'));
        self::assertFalse(Hardening::isProtectedAdminPath('/wp-admin-old/'));
        self::assertFalse(Hardening::isProtectedAdminPath('/wp-content/plugins/example/app.css'));
    }

    public function testAdminAjaxAndPostAreAllowedForCompatibility(): void
    {
        self::assertTrue(Hardening::isAlwaysAllowedPath('/wp-admin/admin-ajax.php'));
        self::assertTrue(Hardening::isAlwaysAllowedPath('/wp-admin/admin-post.php'));
        self::assertFalse(Hardening::isAlwaysAllowedPath('/wp-admin/index.php'));
    }

    public function testAccessKeywordCanBePresentWithoutValue(): void
    {
        self::assertTrue(Hardening::hasAccessKey(['secretpath' => ''], 'secretpath'));
        self::assertFalse(Hardening::hasAccessKey(['wrong' => ''], 'secretpath'));
    }

    public function testGenericLoginErrorsOnlyHideEnumerationCodes(): void
    {
        $hardening = new Hardening(new HardeningSettings());
        $GLOBALS['errors'] = new class {
            public function get_error_codes(): array
            {
                return ['shieldx_login_locked'];
            }
        };

        self::assertSame('Locked message', $hardening->genericLoginErrorMessage('Locked message'));

        $GLOBALS['errors'] = new class {
            public function get_error_codes(): array
            {
                return ['incorrect_password'];
            }
        };

        self::assertSame('Login failed. Check your username or email address and password, then try again.', $hardening->genericLoginErrorMessage('Password message'));
    }

    public function testAdminGateEntryUrlRemovesOnlyTheAccessKey(): void
    {
        $method = new \ReflectionMethod(Hardening::class, 'urlWithoutAccessKey');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame('/wp-admin/?page=shield-x&view=summary', $method->invoke(null, '/wp-admin/?private-entry&page=shield-x&view=summary', 'private-entry'));
        self::assertSame('/wp-login.php', $method->invoke(null, '/wp-login.php?private-entry', 'private-entry'));
        self::assertSame('', $method->invoke(null, "/wp-admin/\r\nLocation: https://example.test?private-entry", 'private-entry'));
    }

    public function testCookieValidationUsesConfiguredKeyword(): void
    {
        $settings = new HardeningSettings([
            'admin_gate_key' => 'secretpath',
        ]);

        self::assertTrue(Hardening::hasValidAccessCookie([
            Hardening::cookieName() => Hardening::cookieValue('secretpath'),
        ], $settings));
        self::assertFalse(Hardening::hasValidAccessCookie([
            Hardening::cookieName() => Hardening::cookieValue('otherpath'),
        ], $settings));
    }

    public function testWordPressAuthenticatedSessionBypassesAdminGate(): void
    {
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        unset($GLOBALS['shieldx_test_is_user_logged_in']);

        self::assertTrue(Hardening::hasAuthenticatedWordPressSession());

        $GLOBALS['shieldx_test_current_user_id'] = 0;
        $GLOBALS['shieldx_test_is_user_logged_in'] = false;

        self::assertFalse(Hardening::hasAuthenticatedWordPressSession());

        unset($GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_is_user_logged_in']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAdminGateAllowsAuthenticatedDashboardWithoutGateCookie(): void
    {
        $_SERVER['REQUEST_URI'] = '/wp-admin/';
        $_GET = [];
        $_COOKIE = [];
        $GLOBALS['shieldx_test_current_user_id'] = 7;

        $hardening = new Hardening(new HardeningSettings([
            'admin_gate_enabled' => true,
            'admin_gate_key' => 'private-entry',
        ]));

        ob_start();
        $hardening->enforceAdminGate();
        $output = (string) ob_get_clean();

        self::assertSame('', $output);
    }

    public function testInvalidKeywordFallsBackToGeneratedKeyword(): void
    {
        $settings = new HardeningSettings([
            'admin_gate_key' => 'x',
        ]);

        self::assertMatchesRegularExpression('/^sx-[a-f0-9]{16}$/', $settings->adminGateKey());
    }

    public function testSecretPathIsReservedForAdminGateEnablement(): void
    {
        self::assertTrue(HardeningSettings::isReservedAdminGateKey('secretpath'));
        self::assertFalse(HardeningSettings::isReservedAdminGateKey('private-entry'));
    }

    public function testForceSslRedirectIsOptInAndProxyAware(): void
    {
        $disabled = new HardeningSettings([
            'force_ssl_enabled' => false,
        ]);
        $enabled = new HardeningSettings([
            'force_ssl_enabled' => true,
        ]);

        self::assertFalse(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => 'example.test',
            'REQUEST_URI' => '/wp-admin/',
        ], $disabled));
        self::assertTrue(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => 'example.test',
            'REQUEST_URI' => '/wp-admin/',
        ], $enabled));
        // The configured site in this test is example.test. An attacker must
        // not be able to suppress its HTTPS redirect with a localhost Host.
        self::assertTrue(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => 'localhost:8080',
            'REQUEST_URI' => '/wp-admin/',
        ], $enabled));
        self::assertTrue(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => '127.0.0.1:8080',
            'REQUEST_URI' => '/',
        ], $enabled));
        self::assertTrue(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => 'host.docker.internal:8080',
            'REQUEST_URI' => '/wp-admin/',
        ], $enabled));
        if (!function_exists('home_url')) {
            self::assertFalse(Hardening::shouldForceSslRedirect([
                'HTTP_HOST' => 'example.test@evil.test',
                'REQUEST_URI' => '/wp-admin/',
            ], $enabled));
        }
        self::assertFalse(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => 'example.test',
            'REQUEST_URI' => '/wp-admin/',
            'HTTP_X_FORWARDED_PROTO' => 'https',
            'REMOTE_ADDR' => '10.0.0.5',
        ], $enabled));
        self::assertFalse(Hardening::shouldForceSslRedirect([
            'HTTP_HOST' => 'example.test',
            'REQUEST_URI' => '/shieldx-recovery?token=abc',
        ], $enabled));
    }

    public function testForceSslRecoveryExemptionMatchesOnlyExistingEndpoints(): void
    {
        $enabled = new HardeningSettings([
            'force_ssl_enabled' => true,
        ]);

        foreach ([
            '/shieldx-recovery',
            '/shieldx-recovery/',
            '/index.php?shieldx_recovery=1',
        ] as $uri) {
            self::assertFalse(Hardening::shouldForceSslRedirect([
                'HTTP_HOST' => 'example.test',
                'REQUEST_URI' => $uri,
            ], $enabled), $uri);
        }

        foreach ([
            '/account?next=shieldx_recovery=1',
            '/wp-admin/?shieldx_recovery=1',
            '/index.php?shieldx_recovery=1&x', '/index.php?x=1&shieldx_recovery=1', '/?shieldx_recovery=1', '/blog/index.php?shieldx_recovery=1', '/index.php?shieldx_recovery=1%00',
            '/index.php?shieldx_recovery=0',
            '/index.php?shieldx_recovery=1&next=1',
            '/shieldx-recovery/extra?shieldx_recovery=1',
        ] as $uri) {
            self::assertTrue(Hardening::shouldForceSslRedirect([
                'HTTP_HOST' => 'example.test',
                'REQUEST_URI' => $uri,
            ], $enabled), $uri);
        }
    }

    public function testForcedSslUrlPreservesPathAndQuery(): void
    {
        self::assertSame('https://example.test/wp-admin/?secretpath', Hardening::forcedSslUrl([
            'HTTP_HOST' => 'example.test:80',
            'REQUEST_URI' => '/wp-admin/?secretpath',
        ]));

        self::assertSame('https://example.test/', Hardening::forcedSslUrl([
            'HTTP_HOST' => "example.test\r\nX-Injected: yes",
            'REQUEST_URI' => '//evil.test/%0d%0aLocation:%20https://evil.test/',
        ]));

        $expectedFallbackUrl = function_exists('home_url') ? 'https://example.test/wp-admin/' : '';
        self::assertSame($expectedFallbackUrl, Hardening::forcedSslUrl([
            'HTTP_HOST' => 'example.test@evil.test',
            'REQUEST_URI' => '/wp-admin/',
        ]));
    }

    public function testFileEditConfigCanBeSyncedToWpConfig(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-');
        self::assertIsString($path);
        file_put_contents($path, "<?php\n/* That's all, stop editing! Happy publishing. */\nrequire_once ABSPATH . 'wp-settings.php';\n");

        $result = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($result['ok']);
        self::assertTrue($result['changed']);

        $contents = (string) file_get_contents($path);
        self::assertStringContainsString("define( 'DISALLOW_FILE_EDIT', true );", $contents);
        self::assertTrue(Hardening::wpConfigFileEditStatus($path)['configured']);

        $remove = Hardening::syncFileEditConfig(false, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($remove['ok']);
        self::assertTrue($remove['changed']);
        self::assertFalse(Hardening::wpConfigFileEditStatus($path)['has_define']);

        unlink($path);
    }

    public function testFileEditConfigCanReversiblyTakeOverAnExistingFalseLiteral(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-false-');
        self::assertIsString($path);
        $originalDefine = "define( 'DISALLOW_FILE_EDIT', false );";
        file_put_contents(
            $path,
            "<?php\n// define( 'DISALLOW_FILE_EDIT', true );\n{$originalDefine}\nrequire_once ABSPATH . 'wp-settings.php';\n"
        );

        try {
            $result = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($result['ok']);
            self::assertTrue($result['changed']);

            $contents = (string) file_get_contents($path);
            self::assertStringContainsString('BEGIN SHIELD-X DISALLOW_FILE_EDIT', $contents);
            self::assertStringContainsString("define( 'DISALLOW_FILE_EDIT', true );", $contents);
            self::assertStringNotContainsString("\n{$originalDefine}\n", $contents);
            self::assertTrue(Hardening::wpConfigFileEditStatus($path)['configured']);

            $remove = Hardening::syncFileEditConfig(false, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($remove['ok']);
            self::assertTrue($remove['changed']);

            $restored = (string) file_get_contents($path);
            self::assertStringContainsString("\n{$originalDefine}\n", $restored);
            self::assertStringNotContainsString('SHIELD-X DISALLOW_FILE_EDIT', $restored);
            self::assertFalse(Hardening::wpConfigFileEditStatus($path)['configured']);
            self::assertFalse(Hardening::wpConfigFileEditStatus($path)['managed']);
        } finally {
            @unlink($path);
        }
    }

    public function testFileEditConfigRefusesDynamicOrDuplicateExistingDefinitions(): void
    {
        $dynamicPath = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-dynamic-');
        $duplicatePath = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-duplicate-');
        self::assertIsString($dynamicPath);
        self::assertIsString($duplicatePath);
        file_put_contents(
            $dynamicPath,
            "<?php\ndefine( 'DISALLOW_FILE_EDIT', getenv('DISALLOW_FILE_EDIT') );\nrequire_once ABSPATH . 'wp-settings.php';\n"
        );
        file_put_contents(
            $duplicatePath,
            "<?php\ndefine( 'DISALLOW_FILE_EDIT', false );\ndefine( 'DISALLOW_FILE_EDIT', 0 );\nrequire_once ABSPATH . 'wp-settings.php';\n"
        );

        try {
            foreach ([$dynamicPath, $duplicatePath] as $path) {
                $result = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
                self::assertFalse($result['ok']);
                self::assertStringContainsString('cannot safely replace', (string) $result['message']);
                self::assertStringNotContainsString('SHIELD-X DISALLOW_FILE_EDIT', (string) file_get_contents($path));
            }
        } finally {
            @unlink($dynamicPath);
            @unlink($duplicatePath);
        }
    }

    public function testFileEditStatusIgnoresCommentedDefine(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-comment-');
        self::assertIsString($path);
        file_put_contents($path, "<?php\n// define('DISALLOW_FILE_EDIT', false);\nrequire_once ABSPATH . 'wp-settings.php';\n");

        try {
            $status = Hardening::wpConfigFileEditStatus($path);
            self::assertFalse($status['has_define']);

            $result = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($result['ok']);
            self::assertStringContainsString("define( 'DISALLOW_FILE_EDIT', true );", (string) file_get_contents($path));
        } finally {
            @unlink($path);
        }
    }

    public function testFileEditConfigInsertsBeforeClosingTagAndRefusesAnchorlessConfig(): void
    {
        $closingPath = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-closing-');
        $anchorlessPath = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-anchorless-');
        self::assertIsString($closingPath);
        self::assertIsString($anchorlessPath);
        file_put_contents($closingPath, "<?php\n\$table_prefix = 'wp_';\n?>\nplain text\n");
        file_put_contents($anchorlessPath, "<?php\n\$table_prefix = 'wp_';\n");

        try {
            $result = Hardening::syncFileEditConfig(true, $closingPath, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($result['ok']);
            $contents = (string) file_get_contents($closingPath);
            self::assertLessThan(strpos($contents, '?>'), strpos($contents, "define( 'DISALLOW_FILE_EDIT', true );"));

            $blocked = Hardening::syncFileEditConfig(true, $anchorlessPath, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertFalse($blocked['ok']);
            self::assertStringNotContainsString('DISALLOW_FILE_EDIT', (string) file_get_contents($anchorlessPath));
        } finally {
            @unlink($closingPath);
            @unlink($anchorlessPath);
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testFileEditConfigRequiresExplicitCliConfirmation(): void
    {
        require_once __DIR__ . '/support/CliWriteGuardBootstrap.php';

        if (!defined('WP_CLI')) {
            define('WP_CLI', true);
        }
        putenv('SHIELDX_CLI_CONFIRM');

        $path = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-cli-');
        self::assertIsString($path);
        file_put_contents($path, "<?php\n/* That's all, stop editing! Happy publishing. */\nrequire_once ABSPATH . 'wp-settings.php';\n");

        try {
            $blocked = Hardening::syncFileEditConfig(true, $path);
            self::assertFalse($blocked['ok']);
            self::assertStringContainsString('SHIELDX_CLI_CONFIRM=yes', (string) ($blocked['message'] ?? ''));
            self::assertStringNotContainsString('DISALLOW_FILE_EDIT', (string) file_get_contents($path));

            putenv('SHIELDX_CLI_CONFIRM=yes');
            $GLOBALS['shieldx_test_current_user_can'] = false;
            $forbidden = Hardening::syncFileEditConfig(true, $path);
            self::assertFalse($forbidden['ok']);
            self::assertStringContainsString('administrator context', (string) ($forbidden['message'] ?? ''));
            self::assertStringNotContainsString('DISALLOW_FILE_EDIT', (string) file_get_contents($path));

            $GLOBALS['shieldx_test_current_user_can'] = true;
            $allowed = Hardening::syncFileEditConfig(true, $path);
            self::assertTrue($allowed['ok']);
            self::assertStringContainsString("define( 'DISALLOW_FILE_EDIT', true );", (string) file_get_contents($path));
        } finally {
            putenv('SHIELDX_CLI_CONFIRM');
            @unlink($path);
        }
    }

    public function testHardeningFileWritesRequireCapabilityAndNonceContext(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-security-');
        self::assertIsString($path);
        file_put_contents($path, "<?php\nrequire_once ABSPATH . 'wp-settings.php';\n");

        try {
            $missingContext = Hardening::syncFileEditConfig(true, $path);
            self::assertFalse($missingContext['ok']);
            self::assertSame('Missing security token context.', $missingContext['message']);
            self::assertStringNotContainsString('DISALLOW_FILE_EDIT', (string) file_get_contents($path));

            $GLOBALS['shieldx_test_current_user_can'] = false;
            $forbidden = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertFalse($forbidden['ok']);
            self::assertStringContainsString('Administrator permission', $forbidden['message']);
            self::assertStringNotContainsString('DISALLOW_FILE_EDIT', (string) file_get_contents($path));
        } finally {
            @unlink($path);
        }
    }

    public function testPhpDisabledFunctionsStatusReportsMissingAndCallableRisk(): void
    {
        $status = Hardening::phpDisabledFunctionsStatus(
            'exec, shell_exec, system',
            ['exec', 'passthru', 'proc_open', 'ini_get']
        );

        self::assertSame(3, $status['configured_count']);
        self::assertContains('passthru', $status['missing_recommended']);
        self::assertContains('proc_open', $status['missing_recommended']);
        self::assertNotContains('ini_get', $status['missing_recommended']);
        self::assertContains('passthru', $status['still_callable']);
        self::assertContains('proc_open', $status['still_callable']);
        self::assertNotContains('exec', $status['still_callable']);
        self::assertSame('PHP_INI_SYSTEM', $status['ini_level']);
        self::assertSame(PHP_SAPI, $status['runtime_sapi']);
        self::assertFalse($status['user_ini_supported']);
        self::assertStringContainsString('.user.ini cannot reliably set disable_functions', $status['user_ini_note']);
        self::assertStringContainsString('disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl', $status['php_ini_line']);
    }

    public function testXmlRpcModesPreserveLegacySettingsAndPlanRuleChanges(): void
    {
        $allow = new HardeningSettings(['block_xmlrpc' => false, 'allow_jetpack_xmlrpc' => true]);
        $block = new HardeningSettings(['block_xmlrpc' => true]);
        $trusted = new HardeningSettings(['block_xmlrpc' => true, 'allow_jetpack_xmlrpc' => true]);
        self::assertSame('allow', (new HardeningSettings())->xmlRpcMode());
        self::assertSame('allow', $allow->xmlRpcMode());
        self::assertFalse($allow->all()['allow_jetpack_xmlrpc']);
        self::assertSame('block', $block->xmlRpcMode());
        self::assertSame('trusted', (new HardeningSettings($trusted->all()))->xmlRpcMode());
        $body = new \ReflectionMethod(Hardening::class, 'rootHtaccessBody');
        if (PHP_VERSION_ID < 80100) {
            $body->setAccessible(true);
        }
        self::assertStringNotContainsString('xmlrpc.php', $body->invoke(null, $allow));
        self::assertStringContainsString('Require all denied', $body->invoke(null, $block));
        $rules = $body->invoke(null, $trusted);
        self::assertStringContainsString('Require ip 122.248.245.244/32', $rules);
        self::assertStringContainsString('Order deny,allow', $rules);
        self::assertStringContainsString('Allow from 122.248.245.244/32', $rules);
        self::assertSame(2, substr_count($rules, '192.0.64.0/18'));
        foreach ([$allow, $block, $trusted] as $old) {
            foreach ([$allow, $block, $trusted] as $new) {
                $changes = \ShieldX\Security\HardeningChangePlanner::fileChanges($old->all(), $new->all());
                self::assertSame($old !== $new, $changes['web_rules']);
            }
        }
    }

    public function testTrustedXmlRpcRequiresVerifiedJetpackPostAndSourceNetwork(): void
    {
        $trusted = new HardeningSettings(['block_xmlrpc' => true, 'allow_jetpack_xmlrpc' => true]);
        $post = [
            'uri' => '/xmlrpc.php?for=jetpack',
            'xmlrpc_request' => true,
            'jetpack_target' => true,
            'jetpack_verified' => true,
            'method' => 'POST',
            'remote_addr' => '192.0.64.1',
            'user_agent' => 'Jetpack by WordPress.com',
            'HTTP_CF_CONNECTING_IP' => '192.0.64.1',
            'HTTP_X_FORWARDED_FOR' => '192.0.64.1',
        ];
        foreach (['192.0.64.0', '192.0.127.255', '195.234.111.255', '54.232.116.4', '122.248.245.244', '54.217.201.243'] as $ip) {
            self::assertSame('allow', Hardening::requestHardeningDecision(['remote_addr' => $ip] + $post, $trusted)['action']);
        }
        foreach (['192.0.63.255', '192.0.128.0', '195.234.112.0', '54.232.116.5', '::1', 'unknown', ''] as $ip) {
            self::assertSame('block', Hardening::requestHardeningDecision(['remote_addr' => $ip] + $post, $trusted)['action']);
        }
        foreach (['method' => 'GET', 'jetpack_verified' => false, 'jetpack_target' => false, 'xmlrpc_request' => false] as $key => $bad) {
            self::assertSame('block', Hardening::requestHardeningDecision([$key => $bad] + $post, $trusted)['action']);
        }
        self::assertSame('block', Hardening::requestHardeningDecision(['uri' => '/?for=jetpack&jetpack=comms', 'jetpack_verified' => false] + $post, $trusted)['action']);
        self::assertSame('block', Hardening::requestHardeningDecision($post, new HardeningSettings(['block_xmlrpc' => true]))['action']);
        self::assertSame('allow', Hardening::requestHardeningDecision(['uri' => '/xmlrpc.php'], new HardeningSettings())['action']);
        self::assertSame(['jetpack.test' => 1], Hardening::jetpackMethodsOnly(['jetpack.test' => 1, 'wp.getUsers' => 2, 'pingback.ping' => 3]));
    }

    public function testRequestHardeningDecisionBlocksSelectedSurfaces(): void
    {
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'block_author_scans' => true,
            'bot_protection_enabled' => true,
            'direct_core_access_protection' => true,
            'sensitive_file_protection' => true,
            'data_php_execution_protection' => true,
        ]);

        self::assertSame('hardening_xmlrpc', Hardening::requestHardeningDecision([
            'uri' => '/xmlrpc.php',
        ], $settings)['reason']);
        self::assertSame('hardening_xmlrpc', Hardening::requestHardeningDecision([
            'uri' => '/xmlrpc.php/pingback',
        ], $settings)['reason']);
        self::assertSame('hardening_author_scan', Hardening::requestHardeningDecision([
            'uri' => '/?author=1',
            'query' => ['author' => '1'],
        ], $settings)['reason']);
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        self::assertSame('allow', Hardening::requestHardeningDecision([
            'uri' => '/?author=1',
            'query' => ['author' => '1'],
        ], $settings)['action']);
        $GLOBALS['shieldx_test_current_user_id'] = 0;
        self::assertSame('allow', Hardening::requestHardeningDecision([
            'uri' => '/',
            'user_agent' => 'sqlmap',
        ], $settings)['action']);
        self::assertSame('hardening_bot_user_agent', Hardening::requestHardeningDecision([
            'uri' => '/wp-login.php',
            'user_agent' => 'sqlmap',
        ], $settings)['reason']);
        self::assertSame('hardening_direct_core_access', Hardening::requestHardeningDecision([
            'uri' => '/wp-includes/class-wp.php',
        ], $settings)['reason']);
        self::assertSame('hardening_sensitive_file', Hardening::requestHardeningDecision([
            'uri' => '/wp-config.php',
        ], $settings)['reason']);
        self::assertSame('hardening_sensitive_file', Hardening::requestHardeningDecision([
            'uri' => '/wp-config.php.bak',
        ], $settings)['reason']);
        self::assertSame('allow', Hardening::requestHardeningDecision([
            'uri' => '/wp-content/uploads/product.zip',
        ], $settings)['action']);
        self::assertSame('hardening_data_php_execution', Hardening::requestHardeningDecision([
            'uri' => '/wp-content/uploads/shell.php',
        ], $settings)['reason']);
    }

    public function testManagedWebServerRulesCanBeAppliedAndRemoved(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        mkdir($content . '/cache', 0777, true);

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'direct_core_access_protection' => true,
            'sensitive_file_protection' => true,
            'directory_browsing_protection' => true,
            'data_php_execution_protection' => true,
        ]);

        $result = Hardening::syncWebServerRules($settings, $root, $content, null, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($result['ok']);
        self::assertTrue($result['changed']);
        self::assertFileExists($root . '/.htaccess');
        self::assertFileExists($content . '/uploads/.htaccess');
        self::assertStringContainsString('SHIELD-X HARDENING ROOT RULES', (string) file_get_contents($root . '/.htaccess'));
        $uploadsRules = (string) file_get_contents($content . '/uploads/.htaccess');
        self::assertStringContainsString('SHIELD-X HARDENING NO EXEC', $uploadsRules);
        self::assertStringContainsString('Options -Indexes', (string) file_get_contents($root . '/.htaccess'));
        self::assertStringNotContainsString('Options -Indexes', $uploadsRules);

        $status = Hardening::webServerRuleStatus($settings, $root, $content);
        self::assertSame('active', $status['root_status']);

        $disabled = new HardeningSettings();
        file_put_contents($root . '/.htaccess', "\n# host-owned directive\nOptions +FollowSymLinks\n", FILE_APPEND);
        $_SERVER['SERVER_SOFTWARE'] = 'unidentified';
        $remove = Hardening::syncWebServerRules($disabled, $root, $content, null, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($remove['ok']);
        self::assertTrue($remove['changed']);
        self::assertStringNotContainsString('SHIELD-X HARDENING ROOT RULES', (string) file_get_contents($root . '/.htaccess'));
        self::assertFileDoesNotExist($content . '/uploads/.htaccess');
        self::assertStringContainsString('Options +FollowSymLinks', (string) file_get_contents($root . '/.htaccess'));
        unlink($root . '/.htaccess');

        @rmdir($content . '/cache');
        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    private function networkRewriteRules(): string
    {
        return "# BEGIN WordPress\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n\n"
            . "RewriteRule ^([_0-9a-zA-Z-]+/)?wp-admin$ \$1wp-admin/ [R=301,L]\n\n"
            . "RewriteCond %{REQUEST_FILENAME} -f [OR]\nRewriteCond %{REQUEST_FILENAME} -d\nRewriteRule ^ - [L]\n"
            . "RewriteRule ^([_0-9a-zA-Z-]+/)?(wp-(content|admin|includes).*) \$2 [L]\n"
            . "RewriteRule ^([_0-9a-zA-Z-]+/)?(.*\\.php)$ \$2 [L]\nRewriteRule . index.php [L]\n# END WordPress\n";
    }

    private function applyRootRules(HardeningSettings $settings, string $root): array
    {
        return Hardening::syncWebServerRules($settings, $root, $root . '/wp-content', null, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
    }

    /** Issue 1267: WordPress network rules end processing before appended rules are read. */
    public function testRootRulesGoBeforeNetworkRewriteRulesAndOldAppendedBlocksAreMoved(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-network-rules-' . bin2hex(random_bytes(6));
        mkdir($root . '/wp-content', 0700, true);
        $path = $root . '/.htaccess';
        $settings = new HardeningSettings(['direct_core_access_protection' => true, 'sensitive_file_protection' => true]);
        $begin = '# BEGIN SHIELD-X HARDENING ROOT RULES';
        $original = "# host handler\n\n" . $this->networkRewriteRules() . "\n# host footer\n";
        try {
            file_put_contents($path, $original);
            self::assertTrue($this->applyRootRules($settings, $root)['ok']);
            $applied = (string) file_get_contents($path);
            self::assertLessThan(strpos($applied, '# BEGIN WordPress'), strpos($applied, $begin));
            self::assertStringContainsString($this->networkRewriteRules(), $applied, 'The WordPress block must stay intact.');
            self::assertSame('active', Hardening::webServerRuleStatus($settings, $root, $root . '/wp-content')['root_status']);
            self::assertFalse($this->applyRootRules($settings, $root)['changed']);

            // A block written by an older version sits at the end and never runs.
            $start = (int) strpos($applied, $begin);
            $end = '# END SHIELD-X HARDENING ROOT RULES';
            $block = substr($applied, $start, strpos($applied, $end) + strlen($end) - $start);
            file_put_contents($path, $original . "\n" . $block . "\n");
            self::assertSame('needs_apply', Hardening::webServerRuleStatus($settings, $root, $root . '/wp-content')['root_status']);
            self::assertTrue($this->applyRootRules($settings, $root)['changed']);
            $moved = (string) file_get_contents($path);
            self::assertSame(1, substr_count($moved, $begin));
            self::assertLessThan(strpos($moved, '# BEGIN WordPress'), strpos($moved, $begin));
            self::assertSame('active', Hardening::webServerRuleStatus($settings, $root, $root . '/wp-content')['root_status']);

            self::assertTrue($this->applyRootRules(new HardeningSettings(), $root)['ok']);
            self::assertSame(trim($original), trim((string) file_get_contents($path)));

            // Control: a single-site file keeps its block at the end.
            $single = "# BEGIN WordPress\nRewriteEngine On\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]\n# END WordPress\n";
            file_put_contents($path, $single);
            self::assertTrue($this->applyRootRules($settings, $root)['ok']);
            self::assertGreaterThan(strpos((string) file_get_contents($path), '# END WordPress'), strpos((string) file_get_contents($path), $begin));
            self::assertSame('active', Hardening::webServerRuleStatus($settings, $root, $root . '/wp-content')['root_status']);
        } finally {
            $this->removePath($root);
        }
    }

    /** Issue 1267: find the rule that skips protected files, wherever it is written. */
    public function testRootRulesOffsetFindsOnlyRulesThatSkipProtectedFiles(): void
    {
        $bare = "RewriteEngine On\nRewriteBase /\nRewriteCond %{REQUEST_FILENAME} -f\nRewriteRule ^ - [L]\n";
        self::assertSame(0, Hardening::rootRulesOffset($bare));
        self::assertSame(7, Hardening::rootRulesOffset("# note\n" . $bare) );
        self::assertSame(8, Hardening::rootRulesOffset("Foo Bar\n<IfModule mod_rewrite.c>\n" . $bare . "</IfModule>\n"));
        self::assertSame(8, Hardening::rootRulesOffset("Foo Bar\n# BEGIN Other\n<IfModule mod_rewrite.c>\r\n" . $bare . "</IfModule>\n# END Other\n"));
        self::assertSame(0, Hardening::rootRulesOffset("RewriteRule ^(.*\\.php)$ $1 [NC,END]\n"));
        foreach ([
            '',
            "RewriteRule ^index\\.php$ - [L]\nRewriteRule . /index.php [L]\n",
            "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n",
            "RewriteRule .* - [F,L]\n",
            "RewriteRule ^(.*)$ https://example.test/$1 [R=301,L]\n",
            "# RewriteRule ^ - [L]\n",
            "RewriteRule ^(broken - [L]\n",
        ] as $contents) {
            self::assertNull(Hardening::rootRulesOffset($contents), $contents);
        }
    }

    /**
     * Issue 1267: networks that serve uploads through ms-files.php keep working.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCoreAccessRulesLeaveTheNetworkFileHandlerReachableOnlyOnNetworks(): void
    {
        $rule = 'RewriteRule ^wp-includes/[^/]+\.php$ - [F,L]';
        self::assertSame($rule, Hardening::allowNetworkFileHandler($rule));
        eval('namespace { function is_multisite() { return true; } }');
        $network = Hardening::allowNetworkFileHandler($rule);
        self::assertSame(1, preg_match('/ (\^wp-includes\S+) /', $network, $match));
        self::assertSame(0, preg_match('~' . $match[1] . '~', 'wp-includes/ms-files.php'));
        foreach (['version.php', 'functions.php', 'ms-files.php.php', 'xms-files.php', 'ms-load.php'] as $file) {
            self::assertSame(1, preg_match('~' . $match[1] . '~', 'wp-includes/' . $file), $file);
        }
    }

    /** Issue 1268: a configuration write must never open a restricted file to other accounts. */
    public function testFileWritesNeverWidenRestrictedPermissions(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-modes-' . bin2hex(random_bytes(6));
        mkdir($root . '/wp-content', 0700, true);
        $config = $root . '/wp-config.php';
        $rules = $root . '/.htaccess';
        $settings = new HardeningSettings(['disable_file_edit' => true, 'sensitive_file_protection' => true]);
        $mode = static function (string $path): int {
            clearstatcache();
            return fileperms($path) & 0777;
        };
        try {
            foreach ([0600, 0640, 0440, 0644] as $expected) {
                @unlink($config);
                @unlink($rules);
                file_put_contents($config, "<?php\nrequire_once ABSPATH . 'wp-settings.php';\n");
                file_put_contents($rules, "# host rule\n");
                chmod($config, $expected);
                // The host itself refuses writes to a 0440 rule file.
                $rulesMode = $expected | 0200;
                chmod($rules, $rulesMode);
                foreach (Hardening::planFileWrites($settings, true, true, $root, $root . '/wp-content', $config)['files'] as $file) {
                    self::assertSame($file['kind'] === 'config' ? $expected : $rulesMode, $file['after']['mode'], $file['kind']);
                }
                foreach ([true, false] as $enabled) {
                    $result = Hardening::syncFileEditConfig($enabled, $config, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
                    self::assertTrue($result['ok'] && $result['changed'], decoct($expected));
                    self::assertSame($expected, $mode($config));
                    $this->applyRootRules($enabled ? $settings : new HardeningSettings(), $root);
                    self::assertSame($rulesMode, $mode($rules));
                }
            }
            // Control: a file that SHIELD-X creates stays readable for the web server.
            unlink($rules);
            self::assertTrue($this->applyRootRules($settings, $root)['ok']);
            self::assertSame(0644, $mode($rules));
        } finally {
            $this->removePath($root);
        }
    }

    /** Issue 1269: older wp-config.php files load WordPress with parentheses. */
    public function testFileEditBlockIsInsertedBeforeEveryCommonWordPressLoader(): void
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'shieldx-loader-');
        try {
            foreach ([
                "require_once(ABSPATH . 'wp-settings.php');",
                "require_once( ABSPATH . 'wp-settings.php' );",
                'require_once (ABSPATH."wp-settings.php");',
                "require ABSPATH . 'wp-settings.php';",
                "require_once(dirname(__FILE__) . '/wp-settings.php');",
                "require_once ABSPATH . 'wp-settings.php';",
            ] as $loader) {
                $old = "<?php\n/* That's all, stop editing! Happy blogging. */\n// require_once ABSPATH . 'wp-settings.php';\nif ( !defined('ABSPATH') )\n\tdefine('ABSPATH', dirname(__FILE__) . '/');\n/** Sets up WordPress. */\n" . $loader . "\n";
                file_put_contents($path, $old);
                $result = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
                self::assertTrue($result['ok'], $loader . ' ' . $result['message']);
                $contents = (string) file_get_contents($path);
                self::assertStringContainsString("// require_once ABSPATH . 'wp-settings.php';\nif (", $contents, 'A commented loader must stay a comment.');
                self::assertLessThan(strrpos($contents, $loader), strpos($contents, "define( 'DISALLOW_FILE_EDIT', true );"));
                self::assertTrue(Hardening::wpConfigFileEditStatus($path)['configured']);
                self::assertTrue(Hardening::syncFileEditConfig(false, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce')['ok']);
                self::assertSame($old, (string) file_get_contents($path));
            }

            // Controls: no certain place means no write, and the planner says why.
            foreach (["<?php\ndefine('DB_NAME', 'x');\n", "<?php\nif (true)\n\trequire_once(ABSPATH . 'wp-settings.php');\n"] as $unsafe) {
                file_put_contents($path, $unsafe);
                try {
                    Hardening::planFileWrites(new HardeningSettings(['disable_file_edit' => true]), true, false, '', '', $path);
                    self::fail('An unsafe insertion point must be refused.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('no safe PHP insertion point', $error->getMessage());
                }
                self::assertSame($unsafe, (string) file_get_contents($path));
            }
        } finally {
            unlink($path);
        }
    }

    /**
     * Issue 1267: archives uploaded to an older network are served from "files/" addresses.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testArchiveRuleLeavesNetworkUploadsReachableAndProtectsOtherArchives(): void
    {
        $body = new \ReflectionMethod(Hardening::class, 'rootHtaccessBody');
        if (PHP_VERSION_ID < 80100) {
            $body->setAccessible(true);
        }
        $settings = new HardeningSettings(['sensitive_file_protection' => true]);
        $blocked = static function (string $path, bool $onDisk) use ($body, $settings): bool {
            preg_match_all('/((?:^\s*RewriteCond .*\R)*)^\s*RewriteRule (\S+) - \[F,L\]/m', $body->invoke(null, $settings), $rules, PREG_SET_ORDER);
            self::assertNotSame([], $rules);
            foreach ($rules as $rule) {
                self::assertStringContainsString('!/wp-content/uploads/', $rule[1]);
                if ((strpos($rule[1], '%{REQUEST_FILENAME} -f') === false || $onDisk) && preg_match('~' . $rule[2] . '~', $path) === 1) {
                    return true;
                }
            }
            return false;
        };
        self::assertTrue($blocked('files/2020/d.zip', false), 'A single site has no network uploads.');
        eval('namespace { function is_multisite() { return true; } }');
        foreach (['files/2020/d.zip', 'site2/files/2020/d.tar', 'files/d.gz'] as $path) {
            self::assertFalse($blocked($path, false), $path);
            self::assertTrue($blocked($path, true), $path . ' on disk');
        }
        foreach (['backup.sql', 'd.zip', 'old/d.zip', 'myfiles/d.zip', 'a/b/files/d.zip', 'site2/d.tar'] as $path) {
            self::assertTrue($blocked($path, false), $path);
        }
    }

    /** Issue 1267: "RewriteRule !^api/ - [L]" also lets every protected file through. */
    public function testRootRulesOffsetFindsNegatedPassThroughRules(): void
    {
        foreach (["RewriteCond %{REQUEST_FILENAME} -f\nRewriteRule !^api/ - [L]\n", "RewriteRule \"!^API/\" - [NC,END]\n"] as $rules) {
            self::assertSame(0, Hardening::rootRulesOffset($rules), $rules);
        }
        foreach (["RewriteRule !^wp-includes/ - [S=3]\n", "RewriteRule !^(wp-|backup) - [L]\n", "RewriteRule !^api/ - [F,L]\n", "RewriteRule !^api/ /index.php [L]\n", "RewriteRule !^(broken - [L]\n"] as $rules) {
            self::assertNull(Hardening::rootRulesOffset($rules), $rules);
        }
    }

    /** Issue 1269: a closing tag is no safe place when WordPress was loaded in an unknown way before it. */
    public function testFileEditBlockIsRefusedAfterAnUnknownWordPressLoader(): void
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'shieldx-closing-');
        try {
            foreach (["require_once(\$p . 'wp-settings.php');", "require_once('./wp-settings.php');"] as $loader) {
                $contents = "<?php\n\$p = __DIR__ . '/';\n" . $loader . "\n?>\n";
                file_put_contents($path, $contents);
                $result = Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
                self::assertFalse($result['ok'], $loader);
                self::assertStringContainsString('no safe PHP insertion point', $result['message']);
                self::assertSame($contents, (string) file_get_contents($path));
            }
            // Controls: a known loader, or none outside a comment, still gets the block.
            foreach (["require_once(ABSPATH . 'wp-settings.php');", '// wp-settings.php is loaded elsewhere'] as $line) {
                file_put_contents($path, "<?php\n" . $line . "\n?>\n");
                self::assertTrue(Hardening::syncFileEditConfig(true, $path, 'shieldx_test_hardening_write', 'valid-hardening-nonce')['ok'], $line);
                self::assertTrue(Hardening::wpConfigFileEditStatus($path)['configured']);
            }
        } finally {
            unlink($path);
        }
    }

    public function testUnsupportedBrowserOriginsRemainUnsupportedUntilEvidenceExpires(): void
    {
        $settings = new HardeningSettings(['block_xmlrpc' => true]);
        $root = sys_get_temp_dir() . '/shieldx-origin-' . bin2hex(random_bytes(4));
        mkdir($root);
        try {
            foreach (['nginx/1.24', 'OpenLiteSpeed'] as $origin) {
                $_SERVER['SERVER_SOFTWARE'] = $origin;
                $result = Hardening::prepareBrowserHtaccessPreflight($settings, $root, 'shieldx_test_hardening_browser_probe', 'valid-browser-probe-nonce');
                self::assertSame('not_supported', $result['status']);
                $proof = get_option('shieldx_hardening_htaccess_preflight');
                self::assertSame($origin, $proof['origin_server']);
                unset($_SERVER['SERVER_SOFTWARE']);
                $sync = static function () use ($settings, $root): array {
                    return Hardening::syncWebServerRules($settings, $root, $root, null, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
                };
                $result = $sync();
                self::assertTrue($result['ok']);
                self::assertSame('not_supported', $result['root_status']);
                self::assertSame($proof, get_option('shieldx_hardening_htaccess_preflight'));
                self::assertFileDoesNotExist($root . '/.htaccess');
                $proof['checked_at'] = gmdate('Y-m-d H:i:s', time() - 86401);
                update_option('shieldx_hardening_htaccess_preflight', $proof);
                self::assertSame('retest_required', $sync()['root_status']);
                $proof['status'] = 'passed';
                $proof['origin_server'] = 'Apache';
                $proof['checked_at'] = gmdate('Y-m-d H:i:s');
                $proof['format_version'] = 1;
                update_option('shieldx_hardening_htaccess_preflight', $proof);
                self::assertSame('retest_required', $sync()['root_status']);
            }
        } finally {
            $this->removePath($root);
        }
    }

    public function testCliHtaccessSupportRequiresCurrentPassedPreflight(): void
    {
        $type = new \ReflectionClass(Hardening::class);
        $method = $type->getMethod('htaccessRulesSupported');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $server = $_SERVER;
        $key = 'shieldx_hardening_htaccess_preflight';
        $old = get_option($key, false);
        try {
            unset($_SERVER['SERVER_SOFTWARE']);
            delete_option($key);
            self::assertFalse($method->invoke(null));
            $valid = ['ok' => true, 'status' => 'passed', 'format_version' => $type->getConstant('HTACCESS_PREFLIGHT_FORMAT_VERSION'),
                'checked_at' => gmdate('Y-m-d H:i:s'), 'origin_server' => 'Apache', 'server' => 'Cloudflare'];
            update_option($key, $valid);
            self::assertTrue($method->invoke(null));
            update_option($key, array_merge($valid, ['status' => 'browser_passed', 'origin_server' => 'LiteSpeed']));
            self::assertTrue($method->invoke(null));
            foreach ([['ok' => false], ['status' => 'unknown'], ['format_version' => 0],
                ['origin_server' => 'OpenLiteSpeed'], ['origin_server' => 'nginx'], ['origin_server' => '', 'server' => 'Apache'],
                ['checked_at' => gmdate('Y-m-d H:i:s', time() + 60)], ['checked_at' => gmdate('Y-m-d H:i:s', time() - 86401)]] as $invalid) {
                update_option($key, array_merge($valid, $invalid));
                self::assertFalse($method->invoke(null));
            }
            update_option($key, $valid);
            $_SERVER['SERVER_SOFTWARE'] = 'nginx';
            self::assertFalse($method->invoke(null));
        } finally {
            $_SERVER = $server;
            if ($old === false) {
                delete_option($key);
            } else {
                update_option($key, $old);
            }
        }
    }

    public function testHtaccessRulesAreReportedRuntimeOnlyOnNginx(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.25';
        $root = sys_get_temp_dir() . '/shieldx-hardening-nginx-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);

        try {
            $settings = new HardeningSettings([
                'block_xmlrpc' => true,
                'data_php_execution_protection' => true,
            ]);

            $result = Hardening::syncWebServerRules($settings, $root, $content, null, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($result['ok']);
            self::assertSame('not_supported', $result['root_status']);
            self::assertFileDoesNotExist($root . '/.htaccess');

            $status = Hardening::webServerRuleStatus($settings, $root, $content);
            self::assertSame('not_supported', $status['root_status']);
            self::assertSame('not_supported', $status['data_directories'][0]['status']);
        } finally {
            unset($_SERVER['SERVER_SOFTWARE']);
            @rmdir($content . '/uploads');
            @rmdir($content);
            @rmdir($root);
        }
    }

    public function testWebServerReapplyProbesOnlyRulesThatNeedAWrite(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-scoped-probes-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        $settings = new HardeningSettings(['block_xmlrpc' => true, 'data_php_execution_protection' => true]);
        $probes = 0;
        $request = static function (string $url, string $token) use (&$probes): array {
            $probes++;
            return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        };

        try {
            $sync = static function () use ($settings, $root, $content, $request): array {
                return Hardening::syncWebServerRules($settings, $root, $content, $request, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            };
            self::assertTrue($sync()['ok']);
            self::assertGreaterThan(1, $probes);
            $rootHash = hash_file('sha256', $root . '/.htaccess');
            $probes = 0;
            $unchanged = $sync();
            self::assertTrue($unchanged['ok']);
            self::assertFalse($unchanged['changed']);
            self::assertSame(0, $probes);

            unlink($content . '/uploads/.htaccess');
            $dataOnly = $sync();
            self::assertTrue($dataOnly['ok']);
            self::assertTrue($dataOnly['changed']);
            self::assertSame(1, $probes);
            self::assertSame('not_needed', $dataOnly['root_preflight']['status']);
            self::assertSame($rootHash, hash_file('sha256', $root . '/.htaccess'));
        } finally {
            $this->removePath($root);
        }
    }

    public function testBrowserApprovalForDataRuleCannotApproveANewRootWrite(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-scoped-approval-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        $settings = new HardeningSettings(['block_xmlrpc' => true, 'data_php_execution_protection' => true]);
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'scoped-browser-session';
        $GLOBALS['shieldx_test_transients'] = [];
        try {
            $initial = Hardening::syncWebServerRules($settings, $root, $content, static function (string $url, string $token): array {
                return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
            }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($initial['ok']);
            unlink($content . '/uploads/.htaccess');
            $plan = Hardening::planFileWrites($settings, false, true, $root, $content);

            $prepared = Hardening::prepareBrowserHtaccessPreflight($settings, $root, 'shieldx_test_hardening_browser_probe', 'valid-browser-probe-nonce', $plan);
            $stale = Hardening::prepareBrowserHtaccessPreflight($settings, $root, 'shieldx_test_hardening_browser_probe', 'valid-browser-probe-nonce', $plan);
            self::assertSame(['data'], array_column($prepared['probes'], 'label'));
            $approval = Hardening::consumeBrowserHtaccessPreflight($prepared['job_id'], $settings, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertSame(['data'], $approval['approved_kinds']);

            unlink($root . '/.htaccess');
            $conflict = Hardening::consumeBrowserHtaccessPreflight($stale['job_id'], $settings, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertFalse($conflict['ok']);
            self::assertSame('browser_job_file_conflict', $conflict['status']);
            $result = Hardening::syncWebServerRules($settings, $root, $content, static function (): int { return 500; }, 'shieldx_test_hardening_write', 'valid-hardening-nonce', null, $approval['approved_kinds']);
            self::assertFalse($result['ok']);
            self::assertSame('server_error', $result['root_preflight']['status']);
            self::assertFileDoesNotExist($root . '/.htaccess');
            self::assertFileDoesNotExist($content . '/uploads/.htaccess');
        } finally {
            unset($GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_session_token'], $GLOBALS['shieldx_test_transients']);
            $this->removePath($root);
        }
    }

    public function testRootHtaccessSandboxPreflightCanApproveRootRules(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $root = sys_get_temp_dir() . '/shieldx-hardening-preflight-pass-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'sensitive_file_protection' => true,
        ]);

        $seenUrl = '';
        $result = Hardening::syncWebServerRules($settings, $root, $content, static function (string $url, string $token) use (&$seenUrl, $root): array {
            $seenUrl = $url;
            $sandboxPath = (string) parse_url($url, PHP_URL_PATH);
            $sandboxDir = rtrim($root . '/' . ltrim($sandboxPath, '/'), '/');
            $sandboxRules = (string) file_get_contents($sandboxDir . '/.htaccess');
            self::assertStringContainsString('Cache-Control "no-store, no-cache, must-revalidate, max-age=0"', $sandboxRules);
            self::assertStringContainsString('Pragma "no-cache"', $sandboxRules);
            self::assertStringContainsString('ErrorDocument 403 "shield-x htaccess preflight ' . $token . '"', $sandboxRules);
            self::assertStringContainsString($token, (string) file_get_contents($sandboxDir . '/index.php'));

            return strpos($url, 'shieldx-config-check-') !== false
                ? ['http_code' => 200, 'headers' => ['server' => 'edge-proxy'], 'body' => 'shield-x htaccess preflight ' . $token]
                : ['http_code' => 500, 'body' => ''];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');

        self::assertTrue($result['ok']);
        self::assertSame('passed', $result['root_preflight']['status']);
        $proof = get_option('shieldx_hardening_htaccess_preflight');
        self::assertSame('Apache/2.4', $proof['origin_server']);
        self::assertSame('edge-proxy', $proof['server']);
        self::assertMatchesRegularExpression(
            '~\/shieldx-config-check-[a-f0-9]{24}\/$~',
            $seenUrl
        );
        self::assertSame('', (string) parse_url($seenUrl, PHP_URL_QUERY));
        self::assertStringContainsString('SHIELD-X HARDENING ROOT RULES', (string) file_get_contents($root . '/.htaccess'));
        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

        @unlink($root . '/.htaccess');
        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    public function testRootHtaccessForbiddenProbeRetriesOnceWithDirectMkdir(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-preflight-direct-retry-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        $wpMkdirCalls = 0;
        $requestCalls = 0;
        $GLOBALS['shieldx_test_wp_mkdir_p_callback'] = static function (string $target) use (&$wpMkdirCalls): bool {
            $wpMkdirCalls++;

            return mkdir($target, 0755, true);
        };

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);
        $result = Hardening::syncWebServerRules(
            $settings,
            $root,
            $content,
            static function (string $url, string $token) use (&$requestCalls, $root): array {
                unset($url);
                $requestCalls++;
                if ($requestCalls === 1) {
                    return [
                        'http_code' => 403,
                        'body' => 'Forbidden by the origin server.',
                    ];
                }

                $sandboxes = glob($root . '/shieldx-config-check-*', GLOB_ONLYDIR);
                self::assertIsArray($sandboxes);
                self::assertCount(1, $sandboxes);

                return [
                    'http_code' => 200,
                    'body' => 'shield-x htaccess preflight ' . $token,
                ];
            },
            'shieldx_test_hardening_write',
            'valid-hardening-nonce'
        );

        self::assertTrue($result['ok']);
        self::assertSame('passed', $result['root_preflight']['status']);
        self::assertSame('direct', $result['root_preflight']['directory_method']);
        self::assertTrue($result['root_preflight']['fallback_used']);
        self::assertSame(1, $wpMkdirCalls);
        self::assertSame(2, $requestCalls);
        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

        @unlink($root . '/.htaccess');
        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    public function testRootHtaccessSandboxPreflightIdentifiesCloudflareInterception(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-preflight-cloudflare-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);

        $result = Hardening::syncWebServerRules($settings, $root, $content, static function (): array {
            return [
                'http_code' => 403,
                'body' => '<html><title>Just a moment...</title></html>',
                'headers' => [
                    'server' => 'cloudflare',
                    'cf-ray' => 'test-ray-id',
                    'cf-cache-status' => 'DYNAMIC',
                    'cf-mitigated' => 'challenge',
                    'content-type' => 'text/html',
                ],
            ];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');

        self::assertFalse($result['ok']);
        self::assertSame('cdn_intercepted', $result['root_preflight']['status']);
        self::assertSame('cloudflare', $result['root_preflight']['server']);
        self::assertSame('test-ray-id', $result['root_preflight']['cf_ray']);
        self::assertSame('DYNAMIC', $result['root_preflight']['cf_cache_status']);
        self::assertSame('challenge', $result['root_preflight']['cf_mitigated']);
        self::assertStringContainsString('Cloudflare', $result['root_preflight']['message']);
        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    public function testRootHtaccessSandboxPreflightDoesNotMislabelOriginErrorAsCloudflareBlock(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-preflight-origin-error-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);

        $result = Hardening::syncWebServerRules($settings, $root, $content, static function (): array {
            return [
                'http_code' => 403,
                'body' => 'Forbidden by the origin server.',
                'headers' => [
                    'server' => 'cloudflare',
                    'cf-ray' => 'ordinary-proxied-ray-id',
                    'content-type' => 'text/plain',
                ],
            ];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');

        self::assertFalse($result['ok']);
        self::assertSame('probe_token_missing', $result['root_preflight']['status']);
        self::assertStringNotContainsString('Cloudflare', $result['root_preflight']['message']);
        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    public function testStoredHtaccessPreflightFromOlderFormatRequiresRetest(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight'] = [
            'ok' => false,
            'status' => 'obsolete_result',
            'message' => 'Outdated diagnostic.',
            'url' => 'https://example.test/outdated-diagnostic',
            'http_code' => 404,
            'server' => 'cloudflare',
            'cf_ray' => 'outdated-ray-id',
            'cf_cache_status' => 'DYNAMIC',
            'content_type' => 'text/html',
            'checked_at' => '2026-07-29 00:00:00',
            'expires_at' => '2026-07-29 00:05:00',
            'format_version' => 4,
        ];

        $method = new \ReflectionMethod(Hardening::class, 'lastHtaccessPreflight');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $preflight = $method->invoke(null);

        self::assertSame('retest_required', $preflight['status']);
        self::assertStringContainsString('outdated diagnostic format', $preflight['message']);
        self::assertSame('', $preflight['url']);
        self::assertSame(0, $preflight['http_code']);
        self::assertSame('', $preflight['server']);
        self::assertSame('', $preflight['cf_ray']);
        self::assertSame('', $preflight['cf_cache_status']);
        self::assertSame('', $preflight['content_type']);
        self::assertSame('', $preflight['checked_at']);
        self::assertSame('', $preflight['expires_at']);
        self::assertSame(8, $preflight['format_version']);
    }

    public function testFailedBrowserHtaccessPreflightKeepsManualTestUrlUntilScheduledCleanup(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'browser-session-token';
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-failure-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);

        $prepared = Hardening::prepareBrowserHtaccessPreflight(
            $settings,
            $root,
            'shieldx_test_hardening_browser_probe',
            'valid-browser-probe-nonce'
        );
        $currentUrl = (string) $prepared['probes'][0]['url'];
        $GLOBALS['shieldx_test_set_transient_returns_false'] = true;

        $recorded = Hardening::recordBrowserHtaccessPreflightFailure(
            (string) $prepared['job_id'],
            [
                'label' => 'root',
                'url' => 'https://attacker.example/not-the-prepared-probe',
                'http_code' => 403,
                'server' => 'cloudflare',
                'cf_ray' => 'current-ray-id',
                'cf_cache_status' => 'DYNAMIC',
                'cf_mitigated' => 'challenge',
                'content_type' => 'text/html',
                'cloudflare' => true,
            ],
            'shieldx_test_hardening_browser_probe',
            'valid-browser-probe-nonce'
        );

        self::assertTrue($recorded['ok']);
        self::assertSame('recorded', $recorded['status']);
        self::assertSame('cdn_intercepted', $recorded['preflight']['status']);
        self::assertStringContainsString('Cloudflare returned a challenge or block page', $recorded['preflight']['message']);
        self::assertNotSame('', $currentUrl);
        self::assertSame($currentUrl, $recorded['preflight']['url']);
        self::assertSame(403, $recorded['preflight']['http_code']);
        self::assertSame('cloudflare', $recorded['preflight']['server']);
        self::assertSame('current-ray-id', $recorded['preflight']['cf_ray']);
        self::assertSame('DYNAMIC', $recorded['preflight']['cf_cache_status']);
        self::assertSame('challenge', $recorded['preflight']['cf_mitigated']);
        self::assertSame('text/html', $recorded['preflight']['content_type']);
        self::assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $recorded['preflight']['expires_at']);
        self::assertGreaterThan(time(), (int) strtotime($recorded['preflight']['expires_at'] . ' UTC'));
        self::assertSame(8, $recorded['preflight']['format_version']);
        self::assertSame($recorded['preflight'], $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']);
        $sandboxes = glob($root . '/shieldx-config-check-*') ?: [];
        self::assertCount(1, $sandboxes);
        self::assertMatchesRegularExpression(
            '~\/shieldx-config-check-[a-f0-9]{24}\/$~',
            $currentUrl
        );
        self::assertSame('', (string) parse_url($currentUrl, PHP_URL_QUERY));
        $sandboxFiles = array_values(array_diff(scandir($sandboxes[0]) ?: [], ['.', '..']));
        sort($sandboxFiles);
        self::assertSame(['.htaccess', 'index.php'], $sandboxFiles);
        self::assertStringContainsString(
            (string) $prepared['probes'][0]['token'],
            (string) file_get_contents($sandboxes[0] . '/index.php')
        );

        $scheduled = array_values(array_filter(
            $GLOBALS['shieldx_test_cron_events'],
            static function ($event): bool {
                return is_array($event) && ($event['hook'] ?? '') === 'shieldx_cleanup_htaccess_browser_job';
            }
        ));
        self::assertCount(1, $scheduled);
        self::assertSame([(string) $prepared['job_id']], $scheduled[0]['args']);

        $transientKeys = array_keys($GLOBALS['shieldx_test_transients']);
        self::assertCount(1, $transientKeys);
        $transientKey = (string) $transientKeys[0];
        $GLOBALS['shieldx_test_transients'][$transientKey]['value']['expires'] = time() - 1;

        $oldCheck = gmdate('Y-m-d H:i:s', time() - 86401);
        $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['checked_at'] = $oldCheck;
        $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['format_version'] = 4;
        Hardening::cleanupBrowserHtaccessPreflight((string) $prepared['job_id']);
        self::assertSame(4, $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['format_version']);
        self::assertSame($oldCheck, $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['checked_at']);

        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);
        self::assertArrayNotHasKey($transientKey, $GLOBALS['shieldx_test_transients']);
        self::assertSame('', $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['url']);
        self::assertSame('', $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['expires_at']);

        @rmdir($root);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testBrowserHtaccessPreflightCreatesAndConsumesShortLivedSandbox(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'browser-session-token';
        $GLOBALS['shieldx_test_transients'] = [];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-preflight-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'sensitive_file_protection' => true,
        ]);

        $prepared = Hardening::prepareBrowserHtaccessPreflight(
            $settings,
            $root,
            'shieldx_test_hardening_browser_probe',
            'valid-browser-probe-nonce'
        );

        self::assertTrue($prepared['ok']);
        self::assertMatchesRegularExpression('/^hp-[a-f0-9]{32}$/', $prepared['job_id']);
        self::assertCount(1, $prepared['probes']);
        self::assertMatchesRegularExpression(
            '~\/shieldx-config-check-[a-f0-9]{24}\/$~',
            (string) $prepared['probes'][0]['url']
        );
        self::assertSame('', (string) parse_url((string) $prepared['probes'][0]['url'], PHP_URL_QUERY));
        self::assertNotSame('', (string) $prepared['probes'][0]['token']);
        $sandboxes = glob($root . '/shieldx-config-check-*') ?: [];
        self::assertCount(1, $sandboxes);
        $sandboxFiles = array_values(array_diff(scandir($sandboxes[0]) ?: [], ['.', '..']));
        sort($sandboxFiles);
        self::assertSame(['.htaccess', 'index.php'], $sandboxFiles);
        self::assertStringContainsString(
            (string) $prepared['probes'][0]['token'],
            (string) file_get_contents($sandboxes[0] . '/index.php')
        );

        $consumed = Hardening::consumeBrowserHtaccessPreflight(
            (string) $prepared['job_id'],
            $settings,
            'shieldx_test_hardening_browser_probe',
            'valid-browser-probe-nonce'
        );

        self::assertTrue($consumed['ok']);
        self::assertSame('browser_passed', $consumed['status']);
        $result = Hardening::syncWebServerRules($settings, $root, $root . '/wp-content', null, 'shieldx_test_hardening_write', 'valid-hardening-nonce', null, $consumed['approved_kinds']);
        self::assertTrue($result['ok']);
        $proof = get_option('shieldx_hardening_htaccess_preflight');
        self::assertSame('browser_passed', $proof['status']);
        self::assertSame('Apache/2.4', $proof['origin_server']);
        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

        // Switch to the confirmed WP-CLI entry path after the browser verified the origin.
        define('WP_CLI', true);
        putenv('SHIELDX_CLI_CONFIRM=yes');
        unset($_SERVER['SERVER_SOFTWARE']);
        $proof['checked_at'] = gmdate('Y-m-d H:i:s', time() - 3600);
        update_option('shieldx_hardening_htaccess_preflight', $proof);
        unlink($root . '/.htaccess');
        $probe = static function (string $url, string $token): array {
            return ['http_code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        };
        $run = static function () use ($settings, $root, $probe): array {
            return Hardening::syncWebServerRules($settings, $root, $root . '/wp-content', $probe);
        };
        self::assertTrue($run()['ok']);
        $saved = get_option('shieldx_hardening_htaccess_preflight');
        self::assertSame('Apache/2.4', $saved['origin_server']);
        self::assertSame($proof['checked_at'], $saved['checked_at']);
        self::assertTrue($run()['ok']);
        unset($saved['origin_server']);
        $saved['server'] = 'Apache';
        update_option('shieldx_hardening_htaccess_preflight', $saved);
        $legacy = $run();
        self::assertFalse($legacy['ok']);
        self::assertSame('retest_required', $legacy['root_status']);
        $this->removePath($root);
    }

    public function testBrowserDataNoExecPreflightSandboxAllowsPhpIndex(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'browser-session-token';
        $GLOBALS['shieldx_test_transients'] = [];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-data-preflight-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'data_php_execution_protection' => true,
        ]);
        $prepared = Hardening::prepareBrowserHtaccessPreflight(
            $settings,
            $root,
            'shieldx_test_hardening_browser_probe',
            'valid-browser-probe-nonce'
        );

        try {
            self::assertTrue($prepared['ok']);
            self::assertCount(1, $prepared['probes']);
            self::assertSame('data', $prepared['probes'][0]['label']);

            $sandboxes = glob($root . '/shieldx-config-check-*', GLOB_ONLYDIR);
            self::assertIsArray($sandboxes);
            self::assertCount(1, $sandboxes);

            $sandboxHtaccess = (string) file_get_contents($sandboxes[0] . '/.htaccess');
            self::assertStringNotContainsString('(?i:php|', $sandboxHtaccess);
            self::assertStringNotContainsString('php[0-9]?', $sandboxHtaccess);
            self::assertStringNotContainsString('RemoveHandler .php ', $sandboxHtaccess);
            self::assertStringNotContainsString('RemoveType    .php ', $sandboxHtaccess);
            self::assertStringContainsString(
                (string) $prepared['probes'][0]['token'],
                (string) file_get_contents($sandboxes[0] . '/index.php')
            );
        } finally {
            if (!empty($prepared['job_id'])) {
                Hardening::cancelBrowserHtaccessPreflight(
                    (string) $prepared['job_id'],
                    'shieldx_test_hardening_browser_probe',
                    'valid-browser-probe-nonce'
                );
            }
            $this->removePath($root);
        }
    }

    public function testBrowserForbiddenProbeReturnsOneDirectMkdirRetry(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'browser-session-token';
        $GLOBALS['shieldx_test_transients'] = [];
        $wpMkdirCalls = 0;
        $GLOBALS['shieldx_test_wp_mkdir_p_callback'] = static function (string $target) use (&$wpMkdirCalls): bool {
            $wpMkdirCalls++;

            return mkdir($target, 0755, true);
        };

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-direct-retry-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);
        $prepared = Hardening::prepareBrowserHtaccessPreflight(
            $settings,
            $root,
            'shieldx_test_hardening_browser_probe',
            'valid-browser-probe-nonce'
        );

        try {
            self::assertTrue($prepared['ok']);
            self::assertCount(1, $prepared['probes']);
            self::assertSame('wordpress', $prepared['probes'][0]['directory_method']);
            $originalUrl = (string) $prepared['probes'][0]['url'];

            $retry = Hardening::recordBrowserHtaccessPreflightFailure(
                (string) $prepared['job_id'],
                [
                    'label' => 'root',
                    'http_code' => 403,
                    'cloudflare' => false,
                ],
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );

            self::assertTrue($retry['ok']);
            self::assertSame('retry_ready', $retry['status']);
            self::assertSame('direct', $retry['retry_probe']['directory_method']);
            self::assertNotSame($originalUrl, $retry['retry_probe']['url']);
            self::assertSame(1, $wpMkdirCalls);
            self::assertCount(1, glob($root . '/shieldx-config-check-*', GLOB_ONLYDIR) ?: []);

            $recorded = Hardening::recordBrowserHtaccessPreflightFailure(
                (string) $prepared['job_id'],
                [
                    'label' => 'root',
                    'http_code' => 403,
                    'cloudflare' => false,
                ],
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );

            self::assertTrue($recorded['ok']);
            self::assertSame('recorded', $recorded['status']);
            self::assertSame('browser_probe_failed', $recorded['preflight']['status']);
            self::assertSame($retry['retry_probe']['url'], $recorded['preflight']['url']);
            self::assertSame('direct', $recorded['preflight']['directory_method']);
        } finally {
            if (!empty($prepared['job_id'])) {
                Hardening::cancelBrowserHtaccessPreflight(
                    (string) $prepared['job_id'],
                    'shieldx_test_hardening_browser_probe',
                    'valid-browser-probe-nonce'
                );
            }
            $this->removePath($root);
        }
    }

    public function testBrowserHtaccessPreflightReportsHostRefusalBeforeAnyCloudflareProbe(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_options'] = [
            'shieldx_hardening_htaccess_preflight' => [
                'ok' => false,
                'status' => 'cdn_intercepted',
                'message' => 'Stale Cloudflare diagnostic.',
                'url' => 'https://example.test/stale-sandbox/',
                'http_code' => 404,
                'server' => 'cloudflare',
                'cf_ray' => 'stale-ray',
                'format_version' => 6,
            ],
        ];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-host-refusal-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);
        $previousFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $refusingFilesystem = new class {
            /** @var array<int,string> */
            public $writes = [];

            public function put_contents($path, $contents, $mode = false): bool
            {
                unset($contents, $mode);
                $path = (string) $path;
                $this->writes[] = $path;

                return basename($path) !== '.htaccess';
            }

            public function delete($path, $recursive = false, $type = false): bool
            {
                unset($recursive, $type);

                return !file_exists((string) $path) || unlink((string) $path);
            }
        };
        $GLOBALS['wp_filesystem'] = $refusingFilesystem;

        try {
            $prepared = Hardening::prepareBrowserHtaccessPreflight(
                $settings,
                $root,
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );

            self::assertFalse($prepared['ok']);
            self::assertSame('sandbox_htaccess_write_failed', $prepared['status']);
            self::assertStringContainsString('host', strtolower((string) $prepared['message']));
            self::assertStringContainsString('.htaccess', (string) $prepared['message']);
            self::assertStringNotContainsString('Cloudflare', (string) $prepared['message']);
            self::assertSame([], $prepared['probes']);
            self::assertCount(1, $refusingFilesystem->writes);
            self::assertSame('.htaccess', basename($refusingFilesystem->writes[0]));
            self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

            $stored = $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight'];
            self::assertSame('sandbox_htaccess_write_failed', $stored['status']);
            self::assertSame('', $stored['url']);
            self::assertSame(0, $stored['http_code']);
            self::assertSame('', $stored['server']);
            self::assertSame('', $stored['cf_ray']);
        } finally {
            $GLOBALS['wp_filesystem'] = $previousFilesystem;
            $this->removePath($root);
        }
    }

    public function testBrowserHtaccessPreflightRejectsUnverifiedHtaccessWriteSuccess(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_options'] = [];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-missing-readback-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);
        $previousFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $falseSuccessFilesystem = new class {
            /** @var array<int,string> */
            public $writes = [];

            public function put_contents($path, $contents, $mode = false): bool
            {
                unset($contents, $mode);
                $this->writes[] = (string) $path;

                return true;
            }
        };
        $GLOBALS['wp_filesystem'] = $falseSuccessFilesystem;

        try {
            $prepared = Hardening::prepareBrowserHtaccessPreflight(
                $settings,
                $root,
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );

            self::assertFalse($prepared['ok']);
            self::assertSame('sandbox_htaccess_verify_failed', $prepared['status']);
            self::assertStringContainsString('create and verify', (string) $prepared['message']);
            self::assertSame([], $prepared['probes']);
            self::assertCount(1, $falseSuccessFilesystem->writes);
            self::assertSame('.htaccess', basename($falseSuccessFilesystem->writes[0]));
            self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);
            self::assertSame(
                'sandbox_htaccess_verify_failed',
                $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['status']
            );
        } finally {
            $GLOBALS['wp_filesystem'] = $previousFilesystem;
            $this->removePath($root);
        }
    }

    public function testBrowserHtaccessPreflightPreservesHostCreatedHtaccessAsBackupAndVerifiesIt(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'browser-session-token';
        $GLOBALS['shieldx_test_transients'] = [];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-host-stub-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);
        $GLOBALS['shieldx_test_wp_mkdir_p_callback'] = static function (string $target): bool {
            if (!is_dir($target) && !mkdir($target, 0755, true)) {
                return false;
            }

            file_put_contents($target . '/.htaccess', "# hosting auto-created stub\nDeny from all\n");

            return true;
        };

        try {
            $prepared = Hardening::prepareBrowserHtaccessPreflight(
                $settings,
                $root,
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );

            self::assertTrue($prepared['ok']);
            self::assertCount(1, $prepared['probes']);
            self::assertSame('backup_preserved_verified', $prepared['probes'][0]['filesystem_status']);

            $sandboxPath = (string) parse_url((string) $prepared['probes'][0]['url'], PHP_URL_PATH);
            $sandboxDir = rtrim($root . '/' . ltrim($sandboxPath, '/'), '/');
            $sandboxFiles = array_map('basename', glob($sandboxDir . '/*', GLOB_MARK) ?: []);
            sort($sandboxFiles);
            self::assertSame(['htaccess.bak', 'index.php'], $sandboxFiles);
            self::assertFileExists($sandboxDir . '/.htaccess');
            self::assertSame(
                "# hosting auto-created stub\nDeny from all\n",
                file_get_contents($sandboxDir . '/htaccess.bak')
            );
            $sandboxHtaccess = (string) file_get_contents($sandboxDir . '/.htaccess');
            self::assertStringContainsString('SHIELD-X HARDENING ROOT RULES', $sandboxHtaccess);
            self::assertStringContainsString('<Files "htaccess.bak">', $sandboxHtaccess);
            self::assertStringNotContainsString('hosting auto-created stub', $sandboxHtaccess);

            $cancelled = Hardening::cancelBrowserHtaccessPreflight(
                (string) $prepared['job_id'],
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );
            self::assertTrue($cancelled['ok']);
            self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);
        } finally {
            unset($GLOBALS['shieldx_test_wp_mkdir_p_callback']);
            $this->removePath($root);
        }
    }

    public function testBrowserHtaccessPreflightStopsWhenHostCreatedHtaccessCannotBeBackedUp(): void
    {
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'browser-session-token';
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_options'] = [];

        $root = sys_get_temp_dir() . '/shieldx-hardening-browser-backup-refusal-' . bin2hex(random_bytes(4));
        mkdir($root, 0777, true);
        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
        ]);
        $GLOBALS['shieldx_test_wp_mkdir_p_callback'] = static function (string $target): bool {
            if (!is_dir($target) && !mkdir($target, 0755, true)) {
                return false;
            }

            file_put_contents($target . '/.htaccess', "# hosting auto-created stub\nDeny from all\n");

            return true;
        };
        $previousFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $refusingFilesystem = new class {
            /** @var array<int,array{source:string,destination:string}> */
            public $moves = [];

            public function move($source, $destination, $overwrite = false): bool
            {
                unset($overwrite);
                $this->moves[] = [
                    'source' => (string) $source,
                    'destination' => (string) $destination,
                ];

                return false;
            }

            public function delete($path, $recursive = false, $type = false): bool
            {
                unset($recursive, $type);

                return unlink((string) $path);
            }
        };
        $GLOBALS['wp_filesystem'] = $refusingFilesystem;

        try {
            $prepared = Hardening::prepareBrowserHtaccessPreflight(
                $settings,
                $root,
                'shieldx_test_hardening_browser_probe',
                'valid-browser-probe-nonce'
            );

            self::assertFalse($prepared['ok']);
            self::assertSame('sandbox_htaccess_backup_move_failed', $prepared['status']);
            self::assertStringContainsString('preserve it as htaccess.bak', (string) $prepared['message']);
            self::assertStringContainsString('No HTTP probe was attempted', (string) $prepared['message']);
            self::assertSame([], $prepared['probes']);
            self::assertCount(1, $refusingFilesystem->moves);
            self::assertSame('.htaccess', basename($refusingFilesystem->moves[0]['source']));
            self::assertSame('htaccess.bak', basename($refusingFilesystem->moves[0]['destination']));
            self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);
            self::assertSame(
                'sandbox_htaccess_backup_move_failed',
                $GLOBALS['shieldx_test_options']['shieldx_hardening_htaccess_preflight']['status']
            );
        } finally {
            unset($GLOBALS['shieldx_test_wp_mkdir_p_callback']);
            $GLOBALS['wp_filesystem'] = $previousFilesystem;
            $this->removePath($root);
        }
    }

    public function testRootHtaccessSandboxPreflightRejectsCachedStatusWithoutProbeToken(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-preflight-token-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        file_put_contents($root . '/.htaccess', "# existing rules\n");

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'sensitive_file_protection' => true,
        ]);

        $result = Hardening::syncWebServerRules($settings, $root, $content, static function (): array {
            return ['http_code' => 200, 'body' => 'cached page'];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');

        self::assertFalse($result['ok']);
        self::assertSame('probe_token_missing', $result['root_preflight']['status']);
        self::assertSame("# existing rules\n", (string) file_get_contents($root . '/.htaccess'));

        @unlink($root . '/.htaccess');
        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    public function testRootHtaccessSandboxPreflightBlocksRootRulesOnServerError(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-preflight-fail-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        file_put_contents($root . '/.htaccess', "# existing rules\n");

        $settings = new HardeningSettings([
            'block_xmlrpc' => true,
            'sensitive_file_protection' => true,
        ]);

        $result = Hardening::syncWebServerRules($settings, $root, $content, static function (): int {
            return 500;
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');

        self::assertFalse($result['ok']);
        self::assertSame('server_error', $result['root_preflight']['status']);
        self::assertSame("# existing rules\n", (string) file_get_contents($root . '/.htaccess'));
        self::assertSame([], glob($root . '/shieldx-config-check-*') ?: []);

        @unlink($root . '/.htaccess');
        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    public function testDataNoExecSandboxAllowsPhpProbeWithoutWeakeningAppliedStub(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-data-preflight-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);

        $settings = new HardeningSettings([
            'data_php_execution_protection' => true,
        ]);

        $result = Hardening::syncWebServerRules(
            $settings,
            $root,
            $content,
            static function (string $url, string $token) use ($root): array {
                unset($url);
                $sandboxes = glob($root . '/shieldx-config-check-*', GLOB_ONLYDIR);
                self::assertIsArray($sandboxes);
                self::assertCount(1, $sandboxes);

                $sandboxHtaccess = (string) file_get_contents($sandboxes[0] . '/.htaccess');
                self::assertStringNotContainsString('(?i:php|', $sandboxHtaccess);
                self::assertStringNotContainsString('php[0-9]?', $sandboxHtaccess);
                self::assertStringNotContainsString('RemoveHandler .php ', $sandboxHtaccess);
                self::assertStringNotContainsString('RemoveType    .php ', $sandboxHtaccess);
                self::assertStringContainsString('(?i:phar|phtml|php[0-9]|', $sandboxHtaccess);

                return [
                    'code' => 200,
                    'body' => 'shield-x htaccess preflight ' . $token,
                ];
            },
            'shieldx_test_hardening_write',
            'valid-hardening-nonce'
        );

        self::assertTrue($result['ok']);
        self::assertTrue($result['data_preflight']['ok']);
        $appliedHtaccess = (string) file_get_contents($content . '/uploads/.htaccess');
        self::assertStringContainsString('(?i:php|', $appliedHtaccess);
        self::assertStringContainsString('php[0-9]?', $appliedHtaccess);
        self::assertStringContainsString('RemoveHandler .php ', $appliedHtaccess);
        self::assertStringContainsString('RemoveType    .php ', $appliedHtaccess);

        $this->removePath($root);
    }

    public function testDataNoExecPreflightFailureSkipsUploadsStub(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-hardening-data-preflight-' . bin2hex(random_bytes(4));
        $content = $root . '/wp-content';
        mkdir($content . '/uploads', 0777, true);

        $settings = new HardeningSettings([
            'data_php_execution_protection' => true,
        ]);

        $result = Hardening::syncWebServerRules($settings, $root, $content, static function (): int {
            return 500;
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');

        self::assertFalse($result['ok']);
        self::assertSame('server_error', $result['data_preflight']['status']);
        self::assertFileDoesNotExist($content . '/uploads/.htaccess');

        @rmdir($content . '/uploads');
        @rmdir($content);
        @rmdir($root);
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path) && !is_link($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            @chmod($path, 0644);
            @unlink($path);
            return;
        }

        $items = scandir($path);
        if ($items === false) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $this->removePath($path . '/' . $item);
        }

        @chmod($path, 0755);
        @rmdir($path);
    }

    /** Run a request handler that may end the request. Returns its output, or "allowed". */
    private function runInChild(string $code): string
    {
        $code = 'require ' . var_export(dirname(__DIR__) . '/bootstrap.php', true) . ';'
            . 'if (!class_exists("WP_User")) { class WP_User {} }'
            . 'function wp_validate_user_request_key($id, $key) { return $id === 7 && $key === "goodkey" ? true : new WP_Error("invalid_key"); }'
            . 'function check_password_reset_key($key, $login) { return $key === "goodkey" && $login === "cust" ? new WP_User() : new WP_Error("invalid_key"); }'
            . 'define("COOKIEHASH", "abc"); $_SERVER["REQUEST_METHOD"] = "GET"; $GLOBALS["shieldx_test_is_user_logged_in"] = false; $GLOBALS["shieldx_test_current_user_id"] = 0;'
            . $code . 'echo "allowed";';
        exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' 2>&1', $output);

        return strip_tags(implode("\n", $output));
    }

    /** Issue 1308: author pages and feeds are public. Probes for usernames stay blocked. */
    public function testIssue1308AuthorPagesOpenWhileProbesStayBlocked(): void
    {
        $run = function (array $vars, array $get = [], array $post = []): string {
            return $this->runInChild('$_GET = ' . var_export($get, true) . '; $_POST = ' . var_export($post, true) . ';'
                . '(new \ShieldX\Security\Hardening(new \ShieldX\Security\HardeningSettings(["block_author_scans" => true])))'
                . '->enforceAuthorQuery((object) ["query_vars" => ' . var_export($vars, true) . ']);');
        };
        self::assertSame('allowed', $run(['author_name' => 'jane']));
        self::assertSame('allowed', $run(['author_name' => 'jane', 'feed' => 'feed']));
        self::assertStringContainsString('403', $run(['author' => '1']));
        self::assertStringContainsString('403', $run(['author' => '1', 'author_name' => 'jane']));
        self::assertStringContainsString('403', $run(['author_name' => 'jane'], ['author_name' => 'jane']));
        self::assertStringContainsString('403', $run(['author_name' => 'jane'], [], ['author_name' => 'jane']));
    }

    /** Issue 1398: the login page and its username box look the same for a wrong name and a wrong password. */
    public function testIssue1398LoginErrorsAreTheSameForUnknownNames(): void
    {
        $hardening = new Hardening(new HardeningSettings(['generic_login_errors' => true]));
        $wrong = $hardening->genericLoginErrors(new \WP_Error('incorrect_password', 'The password for jane is wrong'));
        foreach (['invalid_username', 'invalid_email'] as $code) {
            self::assertEquals($wrong, $hardening->genericLoginErrors(new \WP_Error($code, 'Unknown')), $code);
        }
        self::assertSame(['incorrect_password'], $wrong->get_error_codes());
        self::assertStringNotContainsString('jane', $wrong->get_error_message());
        $locked = new \WP_Error('shieldx_login_locked', 'Wait');
        self::assertSame($locked, $hardening->genericLoginErrors($locked));
        $locked->add('invalid_username', 'Unknown');
        self::assertSame(['incorrect_password', 'shieldx_login_locked'], $hardening->genericLoginErrors($locked)->get_error_codes());
    }

    /** Issue 1398: a reset request for an unknown account goes to the same page as a real one. */
    public function testIssue1398UnknownResetAccountGetsTheSameRedirect(): void
    {
        $run = function (array $codes, string $method = 'POST', array $request = []): string {
            return $this->runInChild('function wp_safe_redirect($url) { echo "redirect:" . $url; return true; }'
                . '$_SERVER["REQUEST_METHOD"] = ' . var_export($method, true) . '; $_REQUEST = ' . var_export($request, true) . ';'
                . '$e = new WP_Error(); foreach (' . var_export($codes, true) . ' as $c) { $e->add($c, "x"); }'
                . '(new \ShieldX\Security\Hardening(new \ShieldX\Security\HardeningSettings(["generic_login_errors" => true])))->hideUnknownResetAccount($e);');
        };
        foreach (['shieldx_generic_password_reset', 'invalidcombo', 'invalid_email', 'no_password_reset', 'retrieve_password_email_failure'] as $code) {
            self::assertSame('redirect:wp-login.php?checkemail=confirm', $run([$code]), $code);
        }
        self::assertSame('redirect:/done/', $run(['invalidcombo', 'invalidkey'], 'POST', ['redirect_to' => '/done/']));
        foreach ([[['invalidcombo'], 'GET'], [[]], [['invalidkey']], [['empty_username']], [['shieldx_password_reset_refused']],
            [['invalidcombo', 'captcha_failed']], [['shieldx_password_reset_challenge_failed']]] as $case) {
            self::assertSame('allowed', $run(...$case), json_encode($case));
        }
    }

    /** Issue 1400: WordPress removes other characters from the author value, so these values also show author 1. */
    public function testIssue1400EveryAuthorValueThatWordPressResolvesIsBlocked(): void
    {
        $run = function (array $vars, array $get = []): string {
            return $this->runInChild('$_GET = ' . var_export($get, true) . '; $_POST = [];'
                . '(new \ShieldX\Security\Hardening(new \ShieldX\Security\HardeningSettings(["block_author_scans" => true])))'
                . '->enforceAuthorQuery((object) ["query_vars" => ' . var_export($vars, true) . ']);');
        };
        foreach (['1a', 'x1', ' 1', '1,', '-0,1', '1.0', "1\n", '+1'] as $author) {
            self::assertStringContainsString('403', $run(['author' => $author], ['author' => $author]), $author);
        }
        foreach ([['author' => ['1']], ['author' => 'jane'], ['author' => ''], ['author_name' => 'jane'], []] as $vars) {
            self::assertSame('allowed', $run($vars), json_encode($vars));
        }
    }

    /** Issue 1387: only an address with the pass of a stored, unexpired Magic Login link goes through the gate. */
    public function testIssue1387GateOpensOnlyForAValidMagicLoginLink(): void
    {
        $token = str_repeat('ab', 32);
        $run = function (string $method, array $change = [], array $post = [], array $options = []) use ($token): string {
            return $this->runInChild('function has_action($hook) { return ' . var_export($options['action'] ?? true, true) . '; }'
                . '$GLOBALS["shieldx_test_options"]["shieldx_login_security_settings"] = ["enabled" => true, "magic_login_enabled" => ' . var_export($options['enabled'] ?? true, true) . '];'
                . '$l = \ShieldX\Security\LoginSecurity::fromWordPress(); $p = static function ($n, ...$a) use ($l) { $m = new ReflectionMethod($l, $n); if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); } return $m->invoke($l, ...$a); };'
                . '$t = ' . var_export($token, true) . '; $k = $p("magicTokenTransientKey", $t);'
                . 'set_transient($k, ["user_id" => 7, "token_hash" => $p("hashMagicLoginToken", $t), "code_hash" => "x", "token_key" => $k, "user_key" => "u", "fragment_link" => true, "expires_at" => time() + ' . ($options['ttl'] ?? 600) . '], 900);'
                . '$change = ' . var_export($change, true) . ';'
                . '$_GET = array_filter(array_merge(["action" => "shieldx_magic_login"], ' . var_export($method === 'GET', true) . ' ? ["shieldx_magic_pass" => substr($k, -32), "shieldx_magic_confirm" => "1"] : [], $change), "is_string");'
                . '$_POST = ' . var_export($post, true) . '; $_REQUEST = array_merge($_GET, $_POST); $_COOKIE = [];'
                // Lower case, because the sanitize_key() of the test bootstrap drops capitals. WordPress keeps them.
                . '$_SERVER["REQUEST_METHOD"] = ' . var_export(strtolower($method), true) . '; $_SERVER["REQUEST_URI"] = ' . var_export($options['path'] ?? '/wp-login.php', true) . ' . "?" . http_build_query($_GET);'
                . '(new \ShieldX\Security\Hardening(new \ShieldX\Security\HardeningSettings(["admin_gate_enabled" => true, "admin_gate_key" => "private-entry"])))->enforceAdminGate();'
                . 'echo \ShieldX\Security\Hardening::openedByMagicLink() ? "" : "plain ";');
        };
        self::assertSame('allowed', $run('GET'));
        self::assertSame('allowed', $run('POST', [], ['shieldx_magic_token' => $token]));
        foreach ([
            ['GET', ['shieldx_magic_pass' => str_repeat('a', 32)]], ['GET', ['shieldx_magic_pass' => null]], ['GET', ['shieldx_magic_confirm' => '2']],
            ['GET', ['action' => 'login']], ['GET', ['key' => 'x']], ['GET', ['checkemail' => 'confirm']], ['GET', ['shieldx_magic_token' => $token]],
            ['GET', [], [], ['ttl' => -5]], ['GET', [], [], ['enabled' => false]], ['GET', [], [], ['action' => false]],
            ['GET', [], [], ['path' => '/wp-admin/']], ['GET', [], [], ['path' => '/wp-admin/index.php/wp-login.php']], ['PUT', []],
            ['POST', []], ['POST', [], ['shieldx_magic_token' => str_repeat('b', 64)]], ['POST', [], ['log' => 'admin', 'pwd' => 'x']],
            ['POST', [], ['shieldx_magic_identifier' => 'admin']], ['POST', [], ['shieldx_magic_session' => $token]],
            ['POST', [], ['shieldx_magic_token' => $token, 'shieldx_magic_session' => $token]], ['POST', [], ['shieldx_magic_token' => $token, 'action' => 'login']],
        ] as $case) {
            self::assertStringContainsString('404', $run(...$case), json_encode($case));
        }
    }

    /** Issue 1319: page passwords and real reset links work. Everything else on wp-login.php stays hidden. */
    public function testIssue1319GateAllowsPagePasswordsAndGenuineResetLinksOnly(): void
    {
        $run = function (string $method, array $get, array $post = [], array $cookies = [], string $path = '/wp-login.php'): string {
            return $this->runInChild('$_GET = ' . var_export($get, true) . '; $_POST = ' . var_export($post, true) . '; $_REQUEST = array_merge($_GET, $_POST); $_COOKIE = ' . var_export($cookies, true) . ';'
                . '$_SERVER["REQUEST_METHOD"] = ' . var_export($method, true) . '; $_SERVER["REQUEST_URI"] = ' . var_export($path . ($get ? '?' . http_build_query($get) : ''), true) . ';'
                . '(new \ShieldX\Security\Hardening(new \ShieldX\Security\HardeningSettings(["admin_gate_enabled" => true, "admin_gate_key" => "private-entry"])))->enforceAdminGate();');
        };
        $good = ['wp-resetpass-abc' => 'cust:goodkey'];
        self::assertSame('allowed', $run('POST', ['action' => 'postpass'], ['post_password' => 'open']));
        self::assertSame('allowed', $run('GET', ['action' => 'rp', 'key' => 'goodkey', 'login' => 'cust']));
        self::assertSame('allowed', $run('GET', ['action' => 'rp'], [], $good));
        self::assertSame('allowed', $run('POST', ['action' => 'resetpass'], ['pass1' => 'x', 'rp_key' => 'goodkey'], $good));
        self::assertSame('allowed', $run('GET', ['action' => 'confirmaction', 'request_id' => '7', 'confirm_key' => 'goodkey']));

        foreach ([
            ['GET', []],
            ['GET', ['action' => 'login']],
            ['GET', ['action' => 'lostpassword']],
            ['GET', ['action' => 'register']],
            ['GET', ['action' => 'postpass']],
            ['POST', ['action' => 'postpass']],
            ['POST', ['action' => 'postpass'], ['post_password' => 'x', 'action' => 'login', 'log' => 'admin']],
            ['POST', ['action' => 'postpass', 'checkemail' => 'confirm'], ['post_password' => 'x']],
            ['POST', ['action' => 'postpass', 'key' => 'x'], ['post_password' => 'x']],
            ['GET', ['action' => 'confirmaction']],
            ['GET', ['action' => 'confirmaction', 'request_id' => '7', 'confirm_key' => 'badkey']],
            ['GET', ['action' => 'confirmaction', 'request_id' => '8', 'confirm_key' => 'goodkey']],
            ['GET', ['action' => 'confirmaction', 'request_id' => '7', 'confirm_key' => 'goodkey', 'key' => 'x']],
            ['GET', ['action' => 'rp']],
            ['GET', ['action' => 'rp', 'key' => 'badkey', 'login' => 'cust']],
            ['GET', ['action' => 'rp', 'key' => 'badkey', 'login' => 'cust'], [], $good],
            ['GET', ['action' => 'login', 'key' => 'goodkey', 'login' => 'cust']],
            ['GET', ['action' => 'rp', 'checkemail' => 'confirm'], [], $good],
            ['GET', ['action' => 'rp'], [], ['wp-resetpass-abc' => 'cust:badkey']],
            ['POST', ['action' => 'postpass'], ['post_password' => 'open'], [], '/wp-admin/'],
            ['GET', ['action' => 'rp'], [], $good, '/wp-admin/index.php/wp-login.php'],
        ] as $request) {
            self::assertStringContainsString('404', $run(...$request), json_encode($request));
        }
    }

    /** Issue 1323: keep the site's own policies and never send a competing one. */
    public function testIssue1323SitePoliciesAreKept(): void
    {
        $settings = new HardeningSettings(['response_headers' => array_fill_keys([
            HardeningSettings::RESPONSE_HEADER_FRAME_EMBEDDING_PROTECTION, HardeningSettings::RESPONSE_HEADER_REFERRER_PRIVACY,
            HardeningSettings::RESPONSE_HEADER_PERMISSIONS_POLICY, HardeningSettings::RESPONSE_HEADER_MIME_TYPE_PROTECTION,
        ], true)]);
        $call = static function (string $name, ...$args) {
            $method = new \ReflectionMethod(Hardening::class, $name);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            return $method->invoke(null, ...$args);
        };
        $all = $call('responseHeaderValues', $settings, []);
        $sent = static function (array $current) use ($call, $all): array {
            return $call('withoutSitePolicies', $all, $current);
        };

        self::assertSame($all, $sent([]));
        self::assertSame($all, $sent(['Content-Type: text/html', 'Referrer-Policy:', 'Content-Security-Policy-Report-Only: frame-ancestors *']));
        // A policy without frame-ancestors gets ours in addition.
        self::assertSame($all, $sent(["Content-Security-Policy: default-src 'self'; script-src 'self'"]));
        foreach (["content-security-policy: frame-ancestors 'self' https://partner.example", "Content-Security-Policy: default-src 'self';FRAME-ANCESTORS 'none'", 'X-Frame-Options: deny'] as $line) {
            $headers = $sent([$line]);
            self::assertArrayNotHasKey('Content-Security-Policy', $headers, $line);
            self::assertArrayNotHasKey('X-Frame-Options', $headers, $line);
            self::assertArrayHasKey('X-Content-Type-Options', $headers);
        }
        $headers = $sent(['Referrer-Policy: no-referrer', 'permissions-policy: camera=()']);
        self::assertArrayNotHasKey('Referrer-Policy', $headers);
        self::assertArrayNotHasKey('Permissions-Policy', $headers);
        self::assertSame("frame-ancestors 'self'", $headers['Content-Security-Policy']);
    }

    /** Issue 1440: text after wp-login.php opened the hidden login page. */
    public function testIssue1440GateStaysClosedForTextAfterTheLoginPage(): void
    {
        $run = function (string $uri, string $script = ''): string {
            return $this->runInChild('$_GET = $_POST = $_REQUEST = $_COOKIE = []; $_SERVER["REQUEST_URI"] = ' . var_export($uri, true) . ';'
                . ($script !== '' ? '$_SERVER["SCRIPT_NAME"] = ' . var_export($script, true) . ';' : '')
                . '(new \ShieldX\Security\Hardening(new \ShieldX\Security\HardeningSettings(["admin_gate_enabled" => true, "admin_gate_key" => "private-entry"])))->enforceAdminGate();');
        };
        foreach ([
            '/wp-login.php/x.php', '/wp-login.php/x.phtml', '/wp-login.php/admin-ajax.php', '/wp-login.php/admin-post.php', '/wp-login.php/x', '/wp-login.php/',
            '//wp-login.php/admin-ajax.php', '/wp-login%2Ephp/admin-ajax.php', '/blog/wp-login.php/x.php', '/wp-admin/index.php/admin-ajax.php',
            '/wp-admin/admin-ajax.php/../index.php', '/wp-admin/',
        ] as $uri) {
            self::assertStringContainsString('404', $run($uri), $uri);
        }
        // The file that runs counts, also when the address looks harmless.
        self::assertStringContainsString('404', $run('/secret', '/wp-login.php'));
        self::assertStringContainsString('404', $run('/wp-admin/admin-ajax.php', '/wp-login.php'));

        foreach ([
            ['/wp-admin/admin-ajax.php', '/wp-admin/admin-ajax.php'], ['/shop/wp-admin/admin-ajax.php?action=x', '/shop/wp-admin/admin-ajax.php'],
            ['/two/wp-admin/admin-post.php', '/wp-admin/admin-post.php'], ['/wp-admin/admin-ajax.php', ''], ['//wp-admin/admin-ajax.php', ''],
            ['/index.php/page/', '/index.php'], ['/how-to-fix-wp-login.php-errors/', '/index.php'], ['/news/wp-login.php-tips/', '/index.php'], ['/', '/index.php'],
        ] as [$uri, $script]) {
            self::assertSame('allowed', $run($uri, $script), $uri);
        }
    }

    /** Issue 1440: the blocks for server files read the address in the same way. */
    public function testIssue1440RequestBlocksUseTheFileThatRuns(): void
    {
        $settings = new HardeningSettings(['block_xmlrpc' => true, 'direct_core_access_protection' => true, 'data_php_execution_protection' => true]);
        foreach ([
            '/xmlrpc.php/x.php' => 'hardening_xmlrpc', '//xmlrpc.php' => 'hardening_xmlrpc', '/xmlrpc%2Ephp/x' => 'hardening_xmlrpc',
            '/wp-includes/version.php/x.php' => 'hardening_direct_core_access', '//wp-includes//version.php' => 'hardening_direct_core_access',
            '/wp-content/uploads/a.php/x.php' => 'hardening_data_php_execution', '/wp-content//uploads/a.phtml/x' => 'hardening_data_php_execution',
        ] as $uri => $reason) {
            self::assertSame($reason, Hardening::requestHardeningDecision(['uri' => $uri], $settings)['reason'] ?? '', $uri);
        }
        self::assertSame('hardening_data_php_execution', Hardening::requestHardeningDecision(['uri' => '/x', 'script' => '/wp-content/uploads/a.php'], $settings)['reason'] ?? '');
        foreach (['/index.php/page/', '/about-xmlrpc.php-file/', '/wp-content/uploads/a.jpg'] as $uri) {
            self::assertSame('allow', Hardening::requestHardeningDecision(['uri' => $uri, 'script' => '/index.php'], $settings)['action'], $uri);
        }
    }

    /** A server also runs a PHP file when the address has more text behind its name. The rules must stop that too. */
    public function testRootRulesAlsoStopAPhpFileWithTextBehindItsName(): void
    {
        $network = str_replace('^wp-includes/[^/]+', '^wp-includes/(?!ms-files\.php$)[^/]+', $this->oldRootBlock());
        foreach ([
            $this->rootBody(['direct_core_access_protection' => true]), Hardening::currentRootRules($this->oldRootBlock()), Hardening::currentRootRules($network),
            Hardening::currentRootRules(str_replace("\n", "\r\n", $this->oldRootBlock())),
        ] as $number => $rules) {
            foreach (['version.php', 'version.php/x', 'version.php/', 'version.php/x.css', 'js/tinymce/langs/a.php/x', 'theme-compat/header.php/x'] as $path) {
                self::assertTrue($this->deniedByRules($rules, 'wp-includes/' . $path), $number . ' ' . $path);
            }
            foreach (['index.php/page/', 'wp-includes/js/tinymce/wp-tinymce.php', 'wp-includes/css/buttons.css', 'wp-login.php', 'wp-admin/admin-ajax.php'] as $path) {
                self::assertFalse($this->deniedByRules($rules, $path), $number . ' ' . $path);
            }
            self::assertSame($rules, Hardening::currentRootRules($rules), 'A second change must do nothing.');
        }
        self::assertFalse($this->deniedByRules(Hardening::currentRootRules($network), 'wp-includes/ms-files.php'));
    }

    /** The rewrite rules of version 2.8.4 in a site root. */
    private function oldRootBlock(): string
    {
        return "# BEGIN SHIELD-X HARDENING ROOT RULES\n<IfModule mod_rewrite.c>\n  RewriteEngine On\n  RewriteBase /\n"
            . "  RewriteRule ^wp-admin/includes/ - [F,L]\n  RewriteRule !^wp-includes/ - [S=3]\n  RewriteRule ^wp-includes/[^/]+\\.php$ - [F,L]\n"
            . "  RewriteRule ^wp-includes/js/tinymce/langs/.+\\.php$ - [F,L]\n  RewriteRule ^wp-includes/theme-compat/ - [F,L]\n</IfModule>\n\n"
            . "# a line of the host\n<IfModule mod_rewrite.c>\n  RewriteEngine On\n  RewriteCond %{REQUEST_URI} !/wp-content/uploads/ [NC]\n"
            . "  RewriteRule (^|/)[^/]+\\.(bak|backup|old|orig|save|sql|zip|tar|gz)$ - [F,L]\n</IfModule>\n# END SHIELD-X HARDENING ROOT RULES";
    }

    /** Reads the "deny" rules of a block as Apache does. $path is the file address of this pass, $asked the address of the visitor. */
    private function deniedByRules(string $block, string $path, string $asked = '', string $status = ''): bool
    {
        $values = ['%{REQUEST_URI}' => '/' . $path, '%{ENV:REDIRECT_STATUS}' => $status, '%{THE_REQUEST}' => 'GET ' . ($asked !== '' ? $asked : '/' . $path) . ' HTTP/1.1'];
        $conditions = true;
        $or = null;
        $skip = 0;
        foreach (preg_split('/\R/', $block) as $line) {
            $part = preg_split('/\s+/', trim($line));
            if (!in_array($part[0], ['RewriteCond', 'RewriteRule'], true)) {
                continue;
            }
            $negated = $part[$part[0] === 'RewriteRule' ? 1 : 2][0] === '!';
            $flags = $part[3] ?? '';
            $text = $part[0] === 'RewriteRule' ? $path : $values[$part[1]];
            $pattern = '~' . ltrim($part[$part[0] === 'RewriteRule' ? 1 : 2], '!') . '~' . (strpos($flags, 'NC') !== false ? 'i' : '');
            $match = (preg_match($pattern, $text) === 1) !== $negated;
            if ($part[0] === 'RewriteCond') {
                $match = $match || $or === true;
                $or = strpos($flags, 'OR') !== false ? $match : null;
                $conditions = $or !== null ? $conditions : $conditions && $match;
                continue;
            }
            if ($skip > 0) {
                $skip--;
            } elseif ($match && $conditions) {
                if (strpos($flags, 'F') !== false) {
                    return true;
                }
                $skip = preg_match('/S=(\d+)/', $flags, $count) === 1 ? (int) $count[1] : 0;
            }
            $conditions = true;
            $or = null;
        }

        return false;
    }

    private function rootBody(array $settings): string
    {
        $body = new \ReflectionMethod(Hardening::class, 'rootHtaccessBody');
        if (PHP_VERSION_ID < 80100) {
            $body->setAccessible(true);
        }

        return $body->invoke(null, new HardeningSettings($settings));
    }

    /** Issue 1444: a page cache answers an ordinary address with a .gz file. That must work, and a direct request must not. */
    public function testIssue1444PageCacheFilesOpenAndDirectArchiveRequestsStayClosed(): void
    {
        $body = $this->rootBody(['sensitive_file_protection' => true]);
        foreach ([
            ['wp-content/cache/supercache/example.test/index-https.html.gz', '/'],
            ['wp-content/cache/page_enhanced/example.test/about/_index_slash.html_gzip', '/about/'],
            ['wp-content/cache/minify/a1b2c.js.gz', '/wp-content/cache/minify/a1b2c.js'],
            ['wp-content/cache/supercache/example.test/caf%C3%A9/index.html.gz', '/caf%C3%A9/?a=b.zip'],
        ] as [$file, $asked]) {
            self::assertFalse($this->deniedByRules($body, $file, $asked, '200'), $asked);
        }
        foreach (['backup.sql', 'backup.sql.gz', 'old/site.ZIP', 'wp-content/cache/supercache/example.test/index.html.gz'] as $file) {
            self::assertSame($file !== 'old/site.ZIP', $this->deniedByRules($body, $file), $file);
            // A rule of a folder above, or a host that always sets this value, is no way around it.
            self::assertTrue($this->deniedByRules($body, strtolower($file), '/' . $file, '200'), $file);
            self::assertTrue($this->deniedByRules($body, strtolower($file), '/' . $file . '?x', '200'), $file);
        }
        self::assertTrue($this->deniedByRules($body, 'backup.sql.gz', '/backup.sql%2Egz', '200'));
        self::assertTrue($this->deniedByRules($body, 'backup.sql.gz', '/backup.sql.g%7A', '200'));
        self::assertTrue($this->deniedByRules($body, 'backup.sql.gz', '/backup'), 'The server chose the file itself.');
        self::assertFalse($this->deniedByRules($body, 'wp-content/uploads/2026/report.zip'));
    }

    /** Issue 1444: a site that already has the rules gets their new text after an update, and only then. */
    public function testIssue1444ExistingRootRulesAreRefreshedWithRollback(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-refresh-' . bin2hex(random_bytes(6));
        mkdir($root . '/wp-content', 0700, true);
        $path = $root . '/.htaccess';
        $wordpress = "# BEGIN WordPress\nRewriteRule . /index.php [L]\n# END WordPress\n";
        $old = $wordpress . "\n" . $this->oldRootBlock() . "\n\n# host footer\n";
        $answers = static function (int ...$rounds): callable {
            return static function (array $urls) use (&$rounds): array {
                return array_fill_keys($urls, [count($rounds) > 1 ? array_shift($rounds) : $rounds[0], '', '']);
            };
        };
        $refresh = static function (callable $live) use ($root): bool {
            RequestCache::clear();
            return Hardening::refreshRootRules($live, $root);
        };
        $again = static function (): void {
            unset($GLOBALS['shieldx_test_transients']['shieldx_root_rule_refresh']);
        };
        try {
            // Some versions wrote the rules with the line ends of Windows.
            update_option(HardeningSettings::OPTION_NAME, ['sensitive_file_protection' => true]);
            file_put_contents($path, $wordpress . str_replace("\n", "\r\n", $this->oldRootBlock()));
            self::assertTrue($refresh($answers(200)));
            self::assertFalse($this->deniedByRules((string) file_get_contents($path), 'wp-content/cache/x/index.html.gz', '/', '200'));
            self::assertTrue($this->deniedByRules((string) file_get_contents($path), 'backup.sql.gz'));
            self::assertSame(0, preg_match('/(?<!\r)\n/', substr((string) file_get_contents($path), strlen($wordpress))));
            $again();
            delete_option(HardeningSettings::OPTION_NAME);

            file_put_contents($path, $old);
            chmod($path, 0640);
            self::assertFalse($refresh($answers(200)), 'The setting is off.');
            update_option(HardeningSettings::OPTION_NAME, ['sensitive_file_protection' => true, 'direct_core_access_protection' => true]);

            self::assertFalse($refresh($answers(200, 403)), 'The site stopped working.');
            self::assertSame($old, file_get_contents($path));
            self::assertFalse($refresh($answers(200)), 'One try a day.');
            self::assertSame($old, file_get_contents($path));
            $again();

            // The home page was refused before. That is the fault itself.
            self::assertTrue($refresh($answers(403, 200)));
            $new = (string) file_get_contents($path);
            self::assertSame(0640, fileperms($path) & 0777);
            self::assertStringStartsWith($wordpress, $new);
            self::assertStringEndsWith("\n\n# host footer\n", $new);
            self::assertStringContainsString("# a line of the host\n", $new);
            self::assertFalse($this->deniedByRules($new, 'wp-content/cache/x/index.html.gz', '/', '200'));
            self::assertTrue($this->deniedByRules($new, 'backup.sql.gz'));
            self::assertTrue($this->deniedByRules($new, 'wp-includes/version.php'));
            self::assertNotFalse(wp_next_scheduled(\ShieldX\Security\HardeningEvidence::HOOK));
            $again();
            self::assertFalse($refresh($answers(200)), 'There is nothing left to do.');
            self::assertSame($new, file_get_contents($path));

            // A site without the block never gets one, and a changed rule belongs to the administrator.
            foreach ([$wordpress, str_replace('|sql|zip|', '|zip|', str_replace('^wp-', '^x-', $old))] as $other) {
                $again();
                file_put_contents($path, $other);
                self::assertFalse($refresh($answers(200)));
                self::assertSame($other, file_get_contents($path));
            }

            // An undo of a change that was saved before the update still finds its rules.
            file_put_contents($path, $wordpress);
            $states = [Hardening::captureSetupFileState($root, $root . '/wp-content', ['root'])];
            file_put_contents($path, $old);
            $states[] = Hardening::captureSetupFileState($root, $root . '/wp-content', ['root']);
            $states[0]['root']['state']['mode'] = $states[1]['root']['state']['mode'];
            $again();
            self::assertTrue($refresh($answers(200)));
            self::assertTrue(Hardening::restoreSetupFileState($states[0], $states[1], 'shieldx_test_hardening_write', 'valid-hardening-nonce', $root, $root . '/wp-content', null, static function (): void {})['ok']);
            self::assertStringNotContainsString('SHIELD-X', (string) file_get_contents($path));
        } finally {
            unlink($path);
            $this->removePath($root);
        }
    }

    /** Issue 1467: the rules in the site root must name the folder that WordPress has for itself. */
    public function testIssue1467CoreRulesNameTheWordPressFolder(): void
    {
        $folder = basename(rtrim((string) ABSPATH, '/'));
        update_option('home', 'https://example.test');
        update_option('siteurl', 'https://example.test/' . $folder);
        $body = $this->rootBody(['direct_core_access_protection' => true]);
        foreach (['wp-includes/version.php', 'wp-admin/includes/file.php', 'wp-includes/theme-compat/header.php', 'wp-includes/js/tinymce/langs/a.php'] as $file) {
            self::assertTrue($this->deniedByRules($body, $folder . '/' . $file), $file);
        }
        foreach (['wp-includes/js/jquery/jquery.js', 'wp-admin/index.php', 'wp-login.php'] as $file) {
            self::assertFalse($this->deniedByRules($body, $folder . '/' . $file), $file);
        }
        self::assertSame(0, Hardening::rootRulesOffset("RewriteRule ^" . $folder . "/wp-includes/(.*)$ - [L]\n"));
        $measures = array_column(Hardening::securityMeasures(new HardeningSettings(['direct_core_access_protection' => true])), null, 'id');
        self::assertStringContainsString('^/' . preg_quote($folder) . '/wp-includes/', $measures['wp_includes_php']['detail']);

        update_option('siteurl', 'https://example.test');
        $body = $this->rootBody(['direct_core_access_protection' => true]);
        self::assertTrue($this->deniedByRules($body, 'wp-includes/version.php'));
        self::assertMatchesRegularExpression('/^  RewriteRule !\^wp-includes\/ - \[S=3\]\r?$/m', $body);
    }

    /** Issue 1465: the test file stands where the rule counts. Without a place for it the result is open, not bad. */
    public function testIssue1465ArchiveAndCacheTestsUseAPlaceWhereTheRuleCounts(): void
    {
        $root = sys_get_temp_dir() . '/shieldx-evidence-' . bin2hex(random_bytes(6));
        mkdir($root . '/wp-content/uploads', 0700, true);
        mkdir($root . '/wp-includes/images', 0700, true);
        file_put_contents($root . '/wp-includes/images/blank.gif', 'GIF');
        file_put_contents($root . '/wp-includes/version.php', '<?php');
        $stale = $root . '/wp-content/shieldx-check-' . str_repeat('a', 32);
        mkdir($stale);
        file_put_contents($stale . '/sample.sql', 'x');
        touch($stale, time() - 7200);
        file_put_contents($root . '/child.php', '<?php define("ABSPATH", ' . var_export($root . '/', true) . '); define("WPINC", "wp-includes"); require ' . var_export(dirname(__DIR__) . '/bootstrap.php', true) . ';
            function wp_upload_dir($time = null, $create = true) { return ["basedir" => ABSPATH . "wp-content/uploads", "baseurl" => "http://site.test/wp-content/uploads", "error" => false]; }
            function site_url($path = "") { return "http://site.test" . $path; }
            function content_url($path = "") { return "http://site.test/wp-content" . $path; }
            function includes_url($path = "") { return "http://site.test/wp-includes/" . $path; }
            if (!function_exists("wp_delete_file")) { function wp_delete_file($file) { return @unlink($file); } }
            // A web server with working rules: backups are closed outside uploads.
            function wp_safe_remote_get($url, $args = []) {
                $path = substr($url, strlen("http://site.test"));
                $GLOBALS["asked"][] = $path;
                if ($GLOBALS["mode"] === "unreachable") { return new WP_Error("http", "blocked"); }
                $closed = preg_match("~\.php$|/(debug\.log|\.ht\w+)$~", $path) || (strpos($path, "/uploads/") === false && preg_match("~\.sql$~", $path) && strpos($GLOBALS["mode"], "open") === false) || ($GLOBALS["mode"] === "closedcache" && strpos($path, "/cache/") !== false);
                $file = ABSPATH . ltrim($path, "/");
                return ["response" => ["code" => $closed ? 403 : (is_file($file) ? 200 : 404)], "body" => !$closed && is_file($file) ? file_get_contents($file) : ""];
            }
            $settings = ["sensitive_file_protection" => true, "data_php_execution_protection" => true, "direct_core_access_protection" => true];
            $out = [];
            foreach (["good", "open", "unreachable", "cache", "closedcache", "locked", "lockedopen"] as $mode) {
                $GLOBALS["mode"] = $mode; $GLOBALS["asked"] = [];
                if ($mode === "cache") { mkdir(WP_CONTENT_DIR . "/cache"); }
                if ($mode === "locked") { foreach ([WP_CONTENT_DIR . "/cache", WP_CONTENT_DIR, ABSPATH . "wp-includes", ABSPATH] as $folder) { chmod($folder, 0500); } }
                delete_option(\ShieldX\Security\HardeningEvidence::OPTION);
                update_option(\ShieldX\Security\HardeningSettings::OPTION_NAME, $settings);
                \ShieldX\Core\RequestCache::clear();
                \ShieldX\Security\HardeningEvidence::refresh();
                $measures = \ShieldX\Security\Hardening::securityMeasures(new \ShieldX\Security\HardeningSettings($settings));
                $out[$mode] = ["asked" => $GLOBALS["asked"], "detail" => array_column($measures, "detail", "id")] + array_column($measures, "status", "id");
            }
            $out["left"] = array_merge(glob(ABSPATH . "*/shieldx-check-*"), glob(ABSPATH . "*/*/shieldx-check-*"), glob(ABSPATH . "shieldx-check-*"), glob(ABSPATH . "*/*.{txt,php}", GLOB_BRACE), glob(ABSPATH . "wp-content/cache/*"));
            echo json_encode($out);');
        try {
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($root . '/child.php') . ' 2>&1', $output);
            $result = json_decode((string) end($output), true);
            self::assertIsArray($result, implode("\n", $output));
            foreach (['potential_sensitive', 'sensitive_files', 'wp_config', 'htaccess_htpasswd', 'uploads_php', 'wp_includes_php', 'direct_access'] as $id) {
                self::assertSame('ready', $result['good'][$id], $id);
                self::assertSame('not_checked', $result['unreachable'][$id], $id);
            }
            self::assertSame('not_checked', $result['good']['cache_php'], 'There is no cache folder.');
            self::assertSame('ready', $result['cache']['cache_php']);
            self::assertSame('ready', $result['closedcache']['cache_php'], 'A closed cache folder runs no PHP file.');
            if (is_writable($root)) {
                self::markTestSkipped('This user can write to read-only folders.');
            }
            // Lockdown makes these folders read-only. The rules can still be tested.
            foreach (['potential_sensitive', 'wp_includes_php', 'direct_access'] as $id) {
                self::assertSame('ready', $result['locked'][$id], $id);
            }
            self::assertSame('not_checked', $result['locked']['cache_php']);
            self::assertSame('not_checked', $result['lockedopen']['potential_sensitive'], 'Without a file, a missing answer proves nothing.');
            foreach ([$result['locked']['detail']['cache_php'], $result['lockedopen']['detail']['potential_sensitive']] as $detail) {
                self::assertStringContainsString('read-only', $detail);
            }
            self::assertStringContainsString('did not answer', $result['unreachable']['detail']['wp_includes_php']);
            self::assertSame('not_enforced', $result['open']['potential_sensitive'], 'A rule that does not work is still reported.');
            $tests = preg_grep('~\.sql$~', $result['good']['asked']);
            self::assertCount(1, $tests);
            self::assertMatchesRegularExpression('~^/wp-content/shieldx-check-[a-f0-9]{32}/sample\.sql$~', reset($tests));
            self::assertSame([$root . '/wp-includes/version.php'], $result['left']);
        } finally {
            foreach (['', '/wp-content', '/wp-content/cache', '/wp-includes'] as $folder) {
                @chmod($root . $folder, 0700);
            }
            $this->removePath($root);
        }
    }
}
