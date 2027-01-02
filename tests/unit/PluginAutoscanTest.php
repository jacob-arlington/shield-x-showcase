<?php

declare(strict_types=1);

namespace {
    if (!function_exists('site_url')) {
        function site_url($path = ''): string
        {
            return 'https://example.test/' . ltrim($path, '/');
        }
    }
    if (!function_exists('get_transient')) {
        function get_transient($key)
        {
            $record = $GLOBALS['shieldx_test_transients'][(string) $key] ?? null;
            if (!is_array($record)) {
                return false;
            }

            if ((int) ($record['expires'] ?? 0) > 0 && (int) $record['expires'] < time()) {
                unset($GLOBALS['shieldx_test_transients'][(string) $key]);
                return false;
            }

            return $record['value'] ?? false;
        }
    }

    if (!function_exists('set_transient')) {
        function set_transient($key, $value, $expiration = 0): bool
        {
            $GLOBALS['shieldx_test_transients'][(string) $key] = [
                'value' => $value,
                'expires' => $expiration ? time() + (int) $expiration : 0,
            ];

            return true;
        }
    }

    if (!function_exists('current_user_can')) {
        function current_user_can($capability): bool
        {
            $caps = $GLOBALS['shieldx_test_current_user_can'] ?? [];
            if (is_array($caps)) {
                return !empty($caps[(string) $capability]);
            }

            return !empty($caps);
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\Plugin;
    use ShieldX\Security\HumanChallengeSettings;
    use ShieldX\Security\MinimalWaf;
    use ShieldX\Security\WafSettings;

    final class PluginAutoscanTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_transients'] = [];
            $GLOBALS['shieldx_test_current_user_can'] = [];
            $_SERVER['REMOTE_ADDR'] = '203.0.113.55';
        }

        protected function tearDown(): void
        {
            unset(
                $GLOBALS['shieldx_test_transients'],
                $GLOBALS['shieldx_test_cookie_user'],
                $GLOBALS['shieldx_test_current_user_id'],
                $GLOBALS['shieldx_test_current_user_can'],
                $_SERVER['REMOTE_ADDR'],
                $_SERVER['HTTP_X_SHIELD_X_TOKEN'],
                $_SERVER['HTTP_X_SHIELDX_RECOVERY_TOKEN'],
                $_POST['token'],
                $_POST['action'],
                $_POST['shieldx_recovery_step']
            );
        }

        public function testAutoscanThrottleLimitsTokenGloballyAcrossRunnerTypes(): void
        {
            $class = new \ReflectionClass(Plugin::class);
            $plugin = $class->newInstanceWithoutConstructor();
            $settings = new \ReflectionProperty(Plugin::class, 'wafSettings');
            if (PHP_VERSION_ID < 80100) {
                $settings->setAccessible(true);
            }
            $settings->setValue($plugin, new WafSettings());

            $method = new \ReflectionMethod(Plugin::class, 'autoscanThrottle');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $first = $method->invoke($plugin, 'external-token', 'file');
            $second = $method->invoke($plugin, 'external-token', 'backup');

            self::assertFalse($first['limited']);
            self::assertTrue($second['limited']);
            self::assertGreaterThan(0, $second['retry_after']);
        }

        public function testAutoscanTokenComesFromHeaderOnlyByDefault(): void
        {
            $class = new \ReflectionClass(Plugin::class);
            $plugin = $class->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(Plugin::class, 'externalScanTokenFromRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('', $method->invoke($plugin, '/index.php?shieldx_autoscan=query-token'));

            $_SERVER['HTTP_X_SHIELD_X_TOKEN'] = 'header-token';
            self::assertSame('header-token', $method->invoke($plugin, '/autoscan'));

            unset($_SERVER['HTTP_X_SHIELD_X_TOKEN']);
            self::assertSame('', $method->invoke($plugin, '/autoscan'));
        }

        public function testAutoscanQueryTokenIsAlwaysRejected(): void
        {
            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(Plugin::class, 'externalScanTokenFromRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('', $method->invoke($plugin, '/index.php?shieldx_autoscan=query-token'));
        }

        public function testUnauthenticatedRecoveryAndExternalMarkersDoNotBypassInspection(): void
        {
            $requestMethod = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            $uriMethod = new \ReflectionMethod(Plugin::class, 'isEarlyStaticAssetBypassUri');
            if (PHP_VERSION_ID < 80100) {
                $requestMethod->setAccessible(true);
                $uriMethod->setAccessible(true);
            }

            foreach ([
                '/shieldx-recovery',
                '/shieldx-challenge',
                '/index.php?shieldx_recovery=1',
                '/not-recovery?shieldx_recovery=1',
                '/index.php?shieldx_autoscan=token',
                '/index.php?shieldx_autobackup=token',
                '/index.php?shieldx_autorestorepoint=token',
                '/index.php?shieldx_autopulse=token',
            ] as $uri) {
                self::assertFalse($requestMethod->invoke(null, ['uri' => $uri]), $uri);
                self::assertFalse($uriMethod->invoke(null, $uri), $uri);
            }

            $GLOBALS['shieldx_test_options'][HumanChallengeSettings::OPTION_NAME] = [
                'provider' => 'cap',
                'site_key' => 'sx-cap-test',
            ];

            // The challenge endpoint answers this address before the inspection. What still arrives there is a normal page.
            self::assertFalse($requestMethod->invoke(null, ['uri' => '/index.php?shieldx_cap_site=sx-cap-test&shieldx_cap_action=/challenge']));
            self::assertFalse($requestMethod->invoke(null, ['uri' => '/index.php?shieldx_cap_site=attacker']));
            self::assertFalse($requestMethod->invoke(null, ['uri' => '/wp-login.php?shieldx_cap_site=%3Cb%3E']));
            self::assertFalse($uriMethod->invoke(null, '/index.php?shieldx_cap_site=sx-cap-test&shieldx_cap_action=/challenge'));
        }

        /** Issue 1440: an address may skip the inspection only when the file that runs belongs to that exception. */
        public function testIssue1440InspectionExceptionsNeedTheRealFile(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $GLOBALS['shieldx_test_current_user_can'] = ['update_plugins' => true];
            foreach ([['/wp-admin/update.php', '/wp-admin/update.php'], ['/wp-admin/update.php', '']] as [$uri, $script]) {
                self::assertTrue($method->invoke(null, ['uri' => $uri, 'script' => $script]), $uri);
            }
            foreach ([
                ['/wp-admin%252Fupdate.php', '/index.php'], ['/shieldx-cap/../wp-login.php', '/wp-login.php'], ['/shieldx-cap/../?s=x', '/index.php'], ['/shieldx-cap/../wp-login.php', ''],
            ] as [$uri, $script]) {
                self::assertFalse($method->invoke(null, ['uri' => $uri, 'script' => $script]), $uri);
            }
        }

        /** Issue 1440: WordPress starts every plugin before it asks for a sign-in, so these pages need the right to update. */
        public function testIssue1440OnlyAUserWhoMayUpdateSkipsTheInspectionOnUpdatePages(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $pages = ['/wp-admin/update.php', '/wp-admin/update.php?action=upload-plugin', '/wp-admin/update-core.php', '/wp-admin/plugins.php?action=upgrade-plugin', '/wp-admin/themes.php?action2=update-theme'];
            foreach ([[], ['read' => true], ['edit_posts' => true, 'upload_files' => true]] as $rights) {
                $GLOBALS['shieldx_test_current_user_can'] = $rights;
                foreach ($pages as $uri) {
                    self::assertFalse($method->invoke(null, ['uri' => $uri, 'script' => (string) strtok($uri, '?')]), $uri);
                }
            }
            foreach (['update_plugins', 'update_themes', 'update_core', 'install_plugins', 'install_themes'] as $right) {
                $GLOBALS['shieldx_test_current_user_can'] = [$right => true];
                foreach ($pages as $uri) {
                    self::assertTrue($method->invoke(null, ['uri' => $uri, 'script' => (string) strtok($uri, '?')]), $right . ' ' . $uri);
                }
                self::assertFalse($method->invoke(null, ['uri' => '/', 'script' => '/index.php']));
            }
        }

        /**
         * Issue 1440: WordPress in a folder, and the network admin, have their own addresses for the update pages.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1440UpdatePagesOfAFolderAndOfANetworkHaveTheSameException(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $GLOBALS['shieldx_test_current_user_can'] = ['update_plugins' => true];
            $GLOBALS['shieldx_test_admin_url'] = 'https://example.test/My%20Blog/wp-admin/';
            $answer = static function (string $uri, ?string $script = null) use ($method): bool {
                return $method->invoke(null, ['uri' => $uri, 'script' => $script ?? strtolower(rawurldecode((string) strtok($uri, '?')))]);
            };
            $check = static function (array $folders, bool $expected) use ($answer): void {
                foreach ($folders as $folder) {
                    foreach (['update.php?action=upgrade-plugin', 'update-core.php', 'plugins.php?action=update-selected', 'theme-install.php?action=install-theme'] as $page) {
                        self::assertSame($expected, $answer($folder . $page), $folder . $page);
                    }
                }
            };
            $check(['/My%20Blog/wp-admin/'], true);
            $other = [
                '/wp-admin/', '/My%20Blog/', '/My%20Blog/x/wp-admin/', '/x/My%20Blog/wp-admin/', '/My%20Blog/wp-admin/x/', '/My%20Blog/My%20Blog/wp-admin/',
                '/My%20Blog2/wp-admin/', '/My%20Blog/wp-admin/user/', '/My%20Blog/index.php/My%20Blog/wp-admin/',
            ];
            $check(array_merge($other, ['/My%20Blog/wp-admin/network/']), false);
            // The file that runs still counts, the other pages are still inspected, and the right is still needed.
            self::assertFalse($answer('/My%20Blog/wp-admin/update.php', '/my blog/index.php'));
            self::assertFalse($answer('/My%20Blog/wp-admin/plugins.php'));
            self::assertFalse($answer('/My%20Blog/wp-admin/edit.php?action=upgrade-plugin'));

            eval('namespace { function is_multisite() { return true; } function network_admin_url($path = "") { return "https://example.test/My%20Blog/wp-admin/network/" . $path; } }');
            $check(['/My%20Blog/wp-admin/', '/My%20Blog/wp-admin/network/'], true);
            $check(array_merge($other, ['/wp-admin/network/', '/My%20Blog/wp-admin/network/x/']), false);
            $GLOBALS['shieldx_test_current_user_can'] = ['read' => true];
            $check(['/My%20Blog/wp-admin/', '/My%20Blog/wp-admin/network/'], false);
        }

        /** Issue 1440: the challenge endpoint answers before the inspection. Its address alone opens nothing. */
        public function testIssue1440ChallengeAddressesDoNotSkipTheInspection(): void
        {
            $options = $GLOBALS['shieldx_test_options'] ?? null;
            $GLOBALS['shieldx_test_options'][HumanChallengeSettings::OPTION_NAME] = ['provider' => 'cap', 'site_key' => 'sx-cap-test'];
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            try {
                foreach (['/shieldx-cap/x', '/SHIELDX-CAP/x', '/%73hieldx-cap/x', '/shieldx-cap/x%0a', '/index.php/shieldx-cap/x', '/?shieldx_cap_site=sx-cap-test&shieldx_cap_action=challenge&x=%0a'] as $uri) {
                    self::assertFalse($method->invoke(null, ['uri' => $uri, 'script' => '/index.php']), $uri);
                }
            } finally {
                $GLOBALS['shieldx_test_options'] = $options;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Static source contract test.
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
            self::assertLessThan(strpos($source, "[\$this, 'inspectRequest'], 0)"), strpos($source, '$this->humanChallenge()->boot();'), 'The endpoint must answer first.');
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1440CronTokenOfAVisitorAddressIsNoProof(): void
        {
            define('ALTERNATE_WP_CRON', true);
            $GLOBALS['shieldx_test_transients']['doing_cron'] = ['value' => '123.456', 'expires' => 0];
            $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

            self::assertSame('123.456', get_transient('doing_cron'));
            self::assertFalse(Plugin::isVerifiedCronSpawn(['uri' => '/wp-cron.php?doing_wp_cron=123.456']));
        }

        public function testPhpPathInfoCannotInheritStaticAssetInspectionBypass(): void
        {
            $_SERVER['REQUEST_METHOD'] = 'GET';
            $requestMethod = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            $uriMethod = new \ReflectionMethod(Plugin::class, 'isEarlyStaticAssetBypassUri');
            if (PHP_VERSION_ID < 80100) {
                $requestMethod->setAccessible(true);
                $uriMethod->setAccessible(true);
            }

            $path = '/wp-content/uploads/evil.php/anything.css';

            self::assertFalse($uriMethod->invoke(null, $path));
            self::assertFalse($requestMethod->invoke(null, ['uri' => $path]));
            self::assertTrue($uriMethod->invoke(null, '/tests/fixtures/wp-content/themes/inspection/style.css'));
            self::assertTrue($requestMethod->invoke(null, ['uri' => '/tests/fixtures/wp-content/themes/inspection/style.css']));
            self::assertFalse($uriMethod->invoke(null, '/tests/fixtures/wp-content/themes/inspection/style.css?ver=123&probe=<script>alert(1)</script>'));
            self::assertFalse($requestMethod->invoke(null, ['uri' => '/tests/fixtures/wp-content/themes/inspection/style.css?ver=123&probe=<script>alert(1)</script>']));

            $result = (new MinimalWaf(null, new WafSettings(['mode' => 'enforce'])))->evaluate([
                'uri' => $path,
                'query_string' => '',
                'method' => 'GET',
            ]);

            self::assertTrue($result['matched']);
            self::assertSame('block', $result['action']);
            self::assertContains('SX-WAF-WP-CS-001', $result['rules']);
        }

        public function testOnlyBodylessStaticReadsAreExempt(): void
        {
            $asset = '/tests/fixtures/wp-content/themes/inspection/style.css';
            $server = $_SERVER;
            try {
                unset($_SERVER['HTTP_TRANSFER_ENCODING'], $_SERVER['CONTENT_LENGTH']);
                self::assertTrue(Plugin::isStaticAssetInspectionBypassUri($asset, 'HEAD'));
                self::assertFalse(Plugin::isStaticAssetInspectionBypassUri($asset, 'POST'));
                $_SERVER['CONTENT_LENGTH'] = '8';
                self::assertFalse(Plugin::isStaticAssetInspectionBypassUri($asset, 'GET'));
                $_SERVER['CONTENT_LENGTH'] = '0';
                self::assertTrue(Plugin::isStaticAssetInspectionBypassUri($asset, 'GET'));
                $_SERVER['HTTP_TRANSFER_ENCODING'] = 'chunked';
                self::assertFalse(Plugin::isStaticAssetInspectionBypassUri($asset, 'GET'));
            } finally {
                $_SERVER = $server;
            }
        }

        public function testEmergencyRecoveryOnlyRecognizesExactEndpointForms(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'isEmergencyRecoveryRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertTrue($method->invoke(null, '/shieldx-recovery'));
            self::assertTrue($method->invoke(null, '/shieldx-recovery/'));
            self::assertTrue($method->invoke(null, '/index.php?shieldx_recovery=1'));
            self::assertFalse($method->invoke(null, '/?shieldx_recovery=1'));
            self::assertFalse($method->invoke(null, '/index.php?shieldx_recovery=not-a-flag'));
            self::assertFalse($method->invoke(null, '/index.php?shieldx_recovery=1&extra=1'));
            self::assertFalse($method->invoke(null, '/not-recovery?shieldx_recovery=1'));
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testLocalCronLoopbackRepairRewritesBrowserPortForDocker(): void
        {
            if (!defined('WP_ENVIRONMENT_TYPE')) {
                define('WP_ENVIRONMENT_TYPE', 'local');
            }

            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $request = [
                'url' => 'http://localhost:8080/wp-cron.php?doing_wp_cron=abc',
                'args' => ['headers' => []],
            ];

            $repaired = $plugin->repairLocalCronLoopbackRequest($request, 'abc');

            self::assertSame('http://127.0.0.1/wp-cron.php?doing_wp_cron=abc', $repaired['url']);
            self::assertSame('localhost:8080', $repaired['args']['headers']['Host']);
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testLocalCronLoopbackRepairUsesConfiguredInternalServiceForCanonicalHttpsUrl(): void
        {
            if (!defined('WP_ENVIRONMENT_TYPE')) {
                define('WP_ENVIRONMENT_TYPE', 'local');
            }
            putenv('SHIELDX_LOCAL_CRON_LOOPBACK_URL=http://wordpress');

            try {
                $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
                $request = [
                    'url' => 'https://localhost:8080/wp-cron.php?doing_wp_cron=abc',
                    'args' => ['headers' => []],
                ];

                $repaired = $plugin->repairLocalCronLoopbackRequest($request, 'abc');

                self::assertSame('http://wordpress/wp-cron.php?doing_wp_cron=abc', $repaired['url']);
                self::assertSame('localhost:8080', $repaired['args']['headers']['Host']);
                self::assertSame('https', $repaired['args']['headers']['X-Forwarded-Proto']);
            } finally {
                putenv('SHIELDX_LOCAL_CRON_LOOPBACK_URL');
            }
        }

        public function testEmergencyRecoveryTokenComesFromPostOrHeaderNotQueryString(): void
        {
            $class = new \ReflectionClass(Plugin::class);
            $plugin = $class->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(Plugin::class, 'tokenFromRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('', $method->invoke($plugin, '/index.php?shieldx_recovery=query-token'));

            $_SERVER['HTTP_X_SHIELDX_RECOVERY_TOKEN'] = 'header-token';
            self::assertSame('header-token', $method->invoke($plugin, '/index.php?shieldx_recovery=query-token'));

            $_POST['token'] = 'posted-token';
            self::assertSame('posted-token', $method->invoke($plugin, '/index.php?shieldx_recovery=query-token'));
        }

        public function testEmergencyRecoveryProvidesATokenEntryFormWithoutUrlTransport(): void
        {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Static source contract test.
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');

            self::assertStringContainsString('renderEmergencyRecoveryTokenEntry', $source);
            self::assertStringContainsString('name="shieldx_recovery_step" value="token"', $source);
            self::assertStringContainsString('type="password" name="token"', $source);
            self::assertStringContainsString('emergencyRecoveryUrl()', $source);
            self::assertStringContainsString("home_url('/index.php?shieldx_recovery=1')", $source);
            self::assertStringNotContainsString('shieldx_recovery=1&token=', $source);
        }

        /** Issue 1384: the forms go back over the same connection, also when https is broken. */
        public function testIssue1384RecoveryFormsKeepTheScheme(): void
        {
            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod($plugin, 'emergencyRecoveryUrl');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $home = $GLOBALS['shieldx_test_home_url'] ?? null;
            try {
                foreach (['https://example.test' => '', 'http://example.test:8080' => '', 'https://example.test/blog' => '/blog'] as $url => $path) {
                    $GLOBALS['shieldx_test_home_url'] = $url;
                    self::assertSame($path . '/index.php?shieldx_recovery=1', $method->invoke($plugin));
                }
            } finally {
                $GLOBALS['shieldx_test_home_url'] = $home;
                if ($home === null) {
                    unset($GLOBALS['shieldx_test_home_url']);
                }
            }
        }

        /** Issue 1385: endpoint limits have their own mode, so recovery must change them too. */
        public function testIssue1385RecoveryAlsoSetsEndpointLimitsToLogOnly(): void
        {
            $options = $GLOBALS['shieldx_test_options'] ?? null;
            $name = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
            $profiles = (new \ShieldX\Security\RateLimitSettings([]))->endpointProfiles();
            $first = (string) array_key_first($profiles);
            foreach ($profiles as $key => $profile) {
                $profiles[$key] = ['enabled' => $key === 'login_post' || $key === $first, 'mode' => 'enforce'] + $profile;
            }
            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod($plugin, 'performEmergencyRecovery');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $run = static function (array $selection) use ($method, $plugin): array {
                foreach ($method->invoke($plugin, 1, '203.0.113.55', 'totp', $selection)['actions'] as $action) {
                    if ($action['label'] === 'Request rate blocking') {
                        return $action;
                    }
                }
                self::fail('No rate action.');
            };
            try {
                $before = ['request_rate_mode' => 'enforce', 'login_protection_enabled' => true, 'endpoint_profiles' => $profiles];
                $GLOBALS['shieldx_test_options'] = [$name => $before];
                $run([]);
                self::assertSame($before, $GLOBALS['shieldx_test_options'][$name]);

                $action = $run(['rate_log_only']);
                $saved = new \ShieldX\Security\RateLimitSettings($GLOBALS['shieldx_test_options'][$name]);
                self::assertSame('log_only', $saved->requestRateMode());
                foreach ($saved->endpointProfiles() as $key => $profile) {
                    self::assertFalse($profile['enabled'] && $profile['mode'] !== 'log_only', (string) $key);
                    self::assertSame($key === 'login_post' || $key === $first, $profile['enabled'], (string) $key);
                }
                self::assertTrue($saved->loginProtectionEnabled());
                self::assertSame('Log only', $action['status']);
                self::assertStringContainsString('login post', $action['detail']);
                self::assertStringContainsString('Enforce 429', $action['detail']);
            } finally {
                $GLOBALS['shieldx_test_options'] = $options;
            }
        }

        public function testWordPressUpdateRoutesBypassInspection(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $GLOBALS['shieldx_test_current_user_can'] = ['update_plugins' => true];
            self::assertTrue($method->invoke(null, ['uri' => '/wp-admin/update.php?action=upload-plugin']));
            self::assertTrue($method->invoke(null, ['uri' => 'https://example.test/wp-admin/update.php?action=upload-plugin']));
            self::assertTrue($method->invoke(null, ['uri' => '/wp-admin/update-core.php?action=do-core-upgrade']));
            self::assertTrue($method->invoke(null, ['uri' => '/wp-admin/plugins.php?action=update-selected']));
            self::assertTrue($method->invoke(null, ['uri' => '/wp-admin/themes.php?action2=update-selected-themes']));
            self::assertFalse($method->invoke(null, ['uri' => '/wp-admin/edit.php?action=upload-plugin']));
        }

        public function testGenericAdminAjaxAndAdminPostRequestsDoNotBypassInspection(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertFalse($method->invoke(null, [
                'uri' => '/wp-admin/admin-ajax.php?action=revslider_ajax_action',
                'query_string' => 'action=revslider_ajax_action',
                'body' => 'action=revslider_ajax_action',
            ]));
            self::assertFalse($method->invoke(null, [
                'uri' => '/wp-admin/admin-post.php',
                'query_string' => '',
                'body' => 'action=third_party_export',
            ]));
        }

        public function testShieldXAdminEndpointActionsStillBypassInspection(): void
        {
            $GLOBALS['shieldx_test_current_user_can'] = ['manage_options' => true];
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertTrue($method->invoke(null, [
                'uri' => '/wp-admin/admin-post.php',
                'query_string' => '',
                'body' => 'action=shieldx_save_waf_settings',
            ]));
            self::assertTrue($method->invoke(null, [
                'uri' => '/wp-admin/admin-post.php',
                'query_string' => '',
                'body' => "return_page=shield-x\nfoo=bar\naction=shieldx_save_waf_settings",
            ]));
            self::assertTrue($method->invoke(null, [
                'uri' => '/wp-admin/admin-ajax.php?action=shieldx_internal_ping',
                'query_string' => 'action=shieldx_internal_ping',
                'body' => '',
            ]));
            self::assertFalse($method->invoke(null, ['uri' => '/wp-cron.php?doing_wp_cron=1']));
        }

        public function testVerifiedLocalCronSpawn(): void
        {
            $request = ['uri' => '/wp-cron.php?doing_wp_cron=123.456'];
            $peer = $_SERVER['REMOTE_ADDR'] ?? null;
            $GLOBALS['shieldx_test_transients']['doing_cron'] = '123.456';
            try {
                $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
                self::assertTrue(Plugin::isVerifiedCronSpawn($request));
                $_SERVER['REMOTE_ADDR'] = '192.0.2.42';
                self::assertFalse(Plugin::isVerifiedCronSpawn($request));
            } finally {
                unset($GLOBALS['shieldx_test_transients']['doing_cron'], $_SERVER['REMOTE_ADDR']);
                if ($peer !== null) {
                    $_SERVER['REMOTE_ADDR'] = $peer;
                }
            }
        }

        public function testUnauthenticatedShieldXAdminEndpointActionsDoNotBypassInspection(): void
        {
            $GLOBALS['shieldx_test_current_user_can'] = [];
            $method = new \ReflectionMethod(Plugin::class, 'isInspectionBypassRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertFalse($method->invoke(null, [
                'uri' => '/wp-admin/admin-post.php',
                'query_string' => '',
                'body' => 'action=shieldx_save_waf_settings',
            ]));
            self::assertFalse($method->invoke(null, [
                'uri' => '/wp-admin/admin-ajax.php?action=shieldx_internal_ping',
                'query_string' => 'action=shieldx_internal_ping',
                'body' => '',
            ]));
        }

        public function testAdminActionNeedsSameOriginCookieAndMatchingNonce(): void
        {
            $method = new \ReflectionMethod(Plugin::class, 'verifiedAdminAction');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $request = ['uri' => '/wp-admin/admin-post.php', 'body' => 'action=shieldx_save_waf_settings', 'headers' => ['origin' => 'https://example.test']];
            $old = $_REQUEST;
            $nonces = $GLOBALS['shieldx_test_valid_nonces'] ?? [];
            try {
                $GLOBALS['shieldx_test_current_user_can'] = ['manage_options' => true, 'install_plugins' => true];
                $GLOBALS['shieldx_test_cookie_user'] = $GLOBALS['shieldx_test_current_user_id'] = 7;
                $GLOBALS['shieldx_test_valid_nonces'] = ['shieldx_save_waf_settings' => 'fixture', 'plugin-upload' => 'upload'];
                $_REQUEST = ['action' => 'shieldx_save_waf_settings'];
                self::assertFalse($method->invoke(null, $request));
                $_REQUEST['_wpnonce'] = 'fixture';
                self::assertTrue($method->invoke(null, $request));
                self::assertFalse($method->invoke(null, ['headers' => ['origin' => 'https://other.test']] + $request));
                $_REQUEST = ['action' => 'upload-plugin', '_wpnonce' => 'upload'];
                self::assertTrue($method->invoke(null, ['uri' => '/wp-admin/update.php?action=upload-plugin'] + $request));
            } finally {
                $_REQUEST = $old;
                $GLOBALS['shieldx_test_valid_nonces'] = $nonces;
            }
        }

        public function testAdministratorLockoutExemptionRequiresMatchingCookie(): void
        {
            $GLOBALS['shieldx_test_current_user_can'] = ['manage_options' => true];
            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(Plugin::class, 'isTrustedAdminRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertFalse($method->invoke($plugin, ['uri' => '/wp-admin']));
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_cookie_user'] = get_current_user_id();
            self::assertTrue($method->invoke($plugin, ['uri' => '/wp-admin']));
            self::assertTrue($method->invoke($plugin, [
                'uri' => '/public',
                'path' => '/wp-admin/admin.php',
            ]));
            self::assertTrue($method->invoke($plugin, ['uri' => '/wp-admin/admin.php?page=shield-x']));
            self::assertTrue($method->invoke($plugin, ['uri' => '/wp-admin/update.php?action=upload-plugin']));
            self::assertTrue($method->invoke($plugin, ['uri' => '/wp-admin/async-upload.php']));
            self::assertTrue($method->invoke($plugin, ['uri' => '/?p=1']));
            self::assertTrue($method->invoke($plugin, [
                'uri' => '/?elementor-preview=123&ver=1730000000',
                'query_string' => 'elementor-preview=123&ver=1730000000',
            ]));
            self::assertTrue($method->invoke($plugin, ['uri' => '/wp-login.php']));
            self::assertTrue($method->invoke($plugin, ['uri' => '/xmlrpc.php']));
            self::assertTrue($method->invoke($plugin, [
                'uri' => '/wp-json/wp/v2/users/me?context=edit',
                'headers' => ['referer' => 'https://example.test/wp-admin/admin.php?page=shield-x'],
            ]));
            self::assertTrue($method->invoke($plugin, [
                'uri' => '/index.php?rest_route=%2Fwp%2Fv2%2Fusers%2Fme',
                'query_string' => 'rest_route=%2Fwp%2Fv2%2Fusers%2Fme&context=edit',
                'headers' => ['referer' => 'https://example.test/wp-admin/'],
            ]));
        }

        public function testTrustedAdminBypassDoesNotCoverNonAdminUsers(): void
        {
            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(Plugin::class, 'isTrustedAdminRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $GLOBALS['shieldx_test_current_user_can'] = ['read' => true];
            self::assertFalse($method->invoke($plugin, ['uri' => '/wp-admin/admin.php?page=shield-x']));
            self::assertFalse($method->invoke($plugin, ['uri' => '/?elementor-preview=123&ver=1730000000']));
            self::assertFalse($method->invoke($plugin, ['uri' => '/wp-login.php']));
            self::assertFalse($method->invoke($plugin, ['uri' => '/xmlrpc.php']));
            self::assertFalse($method->invoke($plugin, ['uri' => '/wp-json/wp/v2/posts']));
        }
    }
}
