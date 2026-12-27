<?php

declare(strict_types=1);

namespace {
    if (!function_exists('esc_html')) {
        function esc_html($value): string
        {
            return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('esc_attr__')) {
        function esc_attr__($text, $domain = 'default'): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('wp_nonce_field')) {
        function wp_nonce_field($action = -1): void
        {
            echo '<input type="hidden" name="_wpnonce" value="nonce">';
        }
    }

    if (!function_exists('wp_kses')) {
        function wp_kses($content, $allowed): string
        {
            return (string) $content;
        }
    }

    if (!function_exists('esc_url')) {
        function esc_url($url): string
        {
            return htmlspecialchars((string) $url, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('add_query_arg')) {
        function add_query_arg($args, $url, $target = null): string
        {
            [$args, $url] = is_array($args) ? [$args, $url] : [[$args => $url], $target];
            return $url . (strpos($url, '?') === false ? '?' : '&') . http_build_query($args);
        }
    }

    if (!function_exists('esc_html_x')) {
        function esc_html_x($text, $context, $domain = 'default'): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('add_menu_page')) {
        function add_menu_page(...$args): string
        {
            return 'menu';
        }
    }

    if (!function_exists('add_submenu_page')) {
        function add_submenu_page($parent, $title, $menuTitle, $capability, $slug, $callback = '')
        {
            return $parent === null ? 'admin_page_' . $slug : 'shield-x_page_' . $slug;
        }
    }

    if (!function_exists('get_userdata')) {
        function get_userdata($userId)
        {
            return $GLOBALS['shieldx_test_users'][(int) $userId] ?? false;
        }
    }

    if (!function_exists('wp_check_password')) {
        function wp_check_password($password, $hash, $userId = ''): bool
        {
            return (string) $password === (string) $hash;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ReflectionClass;
    use ReflectionMethod;
    use ShieldX\Admin\AdminPage;

    final class AdminPageSecurityTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_users'] = [
                7 => (object) [
                    'user_pass' => 'correct-password',
                ],
            ];
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_session_token'] = 'admin-session';
            $GLOBALS['shieldx_test_transients'] = [];
        }

        protected function tearDown(): void
        {
            unset(
                $GLOBALS['shieldx_test_users'],
                $GLOBALS['shieldx_test_current_user_id'],
                $GLOBALS['shieldx_test_session_token'],
                $GLOBALS['shieldx_test_transients']
            );
        }

        private function renderPart(string $method, ...$args): string
        {
            $reflection = new ReflectionMethod(AdminPage::class, $method);
            if (PHP_VERSION_ID < 80100) {
                $reflection->setAccessible(true);
            }
            ob_start();
            try {
                $reflection->invoke((new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor(), ...$args);
            } finally {
                $html = (string) ob_get_clean();
            }

            return $html;
        }

        public function testIssue1394ComponentRuleButtonNamesItsReachAndIgnoredFindingsCanBeUndone(): void
        {
            $id = 'sx-' . str_repeat('a', 32);
            self::assertStringContainsString('Ignore rule for all plugins and themes', $this->renderPart('renderIssueIgnoreActions', $id, 'plugin:sample', 'SX-VULN-ADVISORY'));
            $file = $this->renderPart('renderIssueIgnoreActions', $id, 'wp-content/uploads/a.php', 'SX-SCAN-PHP-001');
            self::assertStringNotContainsString('all plugins', $file);
            self::assertStringContainsString('>Ignore rule<', $file);

            $findings = [$id => ['path' => 'plugin:sample', 'title' => '<b>SQL injection</b>']];
            $panel = $this->renderPart('renderScannerRemediationPanel', [], ['paths' => [], 'rules' => [], 'findings' => $findings], []);
            self::assertStringContainsString('plugin:sample - &lt;b&gt;SQL injection', $panel);
            self::assertStringContainsString('value="finding"', $panel);
            self::assertStringContainsString('value="' . $id . '"', $panel);
        }

        public function testIssue1399VulnerabilityTileIsGreenOnlyAfterACompleteScan(): void
        {
            foreach (['completed' => true, 'partial' => false, 'failed' => false, 'not_run' => false, '' => false] as $status => $green) {
                $html = $this->renderPart('renderVulnerabilityMetric', ['total' => 0, 'available' => true], $status);
                self::assertSame($green, strpos($html, 'shieldx-metric--good') !== false, $status);
            }
            $html = $this->renderPart('renderVulnerabilityMetric', ['total' => 3, 'available' => true], 'partial');
            self::assertStringContainsString('<strong>3</strong>', $html);
            self::assertStringContainsString('Last scan incomplete', $html);
            self::assertStringNotContainsString('--good', $this->renderPart('renderVulnerabilityMetric', ['total' => 0, 'available' => false], 'completed'));

            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
            self::assertStringContainsString('$this->renderVulnerabilityMetric($vulnerabilityIssues,', $source);
        }

        public function testIssue1395ActivityCardShowsItsTotalAndPages(): void
        {
            $log = ['events' => [], 'total' => 40, 'complete' => true, 'page' => 2, 'pages' => 3, 'per_page' => 16];
            $html = $this->renderPart('renderActivityLogCard', ['activity' => $log, 'login' => ['page' => 4] + $log], 'activity');
            self::assertStringContainsString('40 records.', $html);
            self::assertStringContainsString('Showing 17 to 32 of 40', $html);
            self::assertStringContainsString('shieldx_activity_page=1&amp;shieldx_login_page=4', $html);
            self::assertStringContainsString('shieldx_activity_page=3&amp;shieldx_login_page=4', $html);
            $html = $this->renderPart('renderActivityLogCard', ['activity' => $log, 'login' => ['complete' => false] + $log], 'login');
            self::assertStringContainsString('Login Events', $html);
            self::assertStringContainsString('Latest 40 records.', $html);
        }

        public function testIssue1405ZeroListedIncidentsAreNotGoodNewsWhenOlderEventsWereCut(): void
        {
            $method = new ReflectionMethod(AdminPage::class, 'listedIncidentTone');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            self::assertSame('info', $method->invoke(null, 0, ['total' => 40, 'total_available' => 90]));
            self::assertSame('good', $method->invoke(null, 0, ['total' => 40, 'total_available' => 40]));
            self::assertSame('good', $method->invoke(null, 0, []));
            self::assertSame('warn', $method->invoke(null, 1, ['total' => 40, 'total_available' => 90]));
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
            self::assertStringContainsString('self::listedIncidentTone($highSeverityCount, $incidentTimeline)', $source);
        }

        public function testIssue1406HiddenPagesHaveATitle(): void
        {
            $plugin = (new ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor();
            $patches = (new ReflectionClass(\ShieldX\Admin\VirtualPatchAdmin::class))->newInstanceWithoutConstructor();
            $expected = ['shield-x-addons' => 'Extensions', 'shield-x-waf-access' => 'WAF Access', 'shield-x-backup-restore' => 'Restore Point Contents'];
            $callbacks = $GLOBALS['shieldx_test_action_callbacks'] ?? [];
            $title = $GLOBALS['title'] ?? null;
            try {
                foreach ([[new \ShieldX\Admin\AdminPageLoader($plugin), 'register', $expected], [new AdminPage($plugin), 'register', $expected], [$patches, 'registerMenu', ['shield-x-virtual-patches' => 'Virtual Patches']]] as [$owner, $method, $pages]) {
                    $GLOBALS['shieldx_test_action_callbacks'] = [];
                    $owner->{$method}();
                    foreach ($pages as $slug => $name) {
                        $GLOBALS['title'] = null;
                        do_action('load-admin_page_' . $slug);
                        self::assertSame($name, $GLOBALS['title'], get_class($owner) . ' ' . $slug);
                    }
                }
            } finally {
                $GLOBALS['shieldx_test_action_callbacks'] = $callbacks;
                $GLOBALS['title'] = $title;
            }
        }

        public function testDefect8PagesWarnWhenShadowCopiesWereNotSaved(): void
        {
            $page = new AdminPage((new \ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor());
            $call = static function (string $method, ...$args) use ($page) {
                $reflection = new \ReflectionMethod(AdminPage::class, $method);
                if (PHP_VERSION_ID < 80100) {
                    $reflection->setAccessible(true);
                }

                return $reflection->invoke($page, ...$args);
            };
            $repository = new class extends \ShieldX\Scanner\ScanRepository {
                public function scanById(string $scanId): ?array
                {
                    return ['results' => ['shadow_copies_skipped' => $scanId === 'low', 'whole_site' => $scanId !== 'update']];
                }
            };
            foreach (['low' => true, 'normal' => false] as $id => $skipped) {
                ob_start();
                $call('renderScanDetail', ['status' => 'completed', 'results' => ['shadow_copies_skipped' => $skipped]]);
                self::assertSame($skipped, strpos((string) ob_get_clean(), 'PHP memory limit is too low') !== false);

                $url = $call('progressiveScanCompletionUrl', ['redirect_page' => 'shield-x-scan', 'result' => ['status' => 'completed', 'shadow_copies_skipped' => $skipped]], $id);
                self::assertSame($skipped, strpos($url, 'shieldx_shadow_skipped=1') !== false);

                $runs = [
                    ['scan_id' => 'database', 'status' => 'completed', 'files_total' => 0],
                    ['scan_id' => 'update', 'status' => 'completed', 'files_total' => 3],
                    ['scan_id' => $id, 'status' => 'completed', 'files_total' => 5],
                    ['scan_id' => $skipped ? 'normal' : 'low', 'status' => 'completed', 'files_total' => 5],
                ];
                self::assertSame($skipped, $call('lastFileScanSkippedShadows', ['scan_runs' => $runs], $repository));
            }
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
            self::assertStringContainsString('renderShadowMemoryWarning($this->lastFileScanSkippedShadows($scanner, $scanRepository))', $source);
            self::assertStringContainsString("renderShadowMemoryWarning(\$this->queryFlag('shieldx_shadow_skipped'))", $source);
        }

        public function testIssue1361NoLocalTrustIsOfferedForShieldXItself(): void
        {
            $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            foreach (['xerotact-shield-x-security' => false, 'example' => true] as $slug => $offered) {
                foreach ([
                    'renderComponentProvenanceAction' => ['type' => 'plugin', 'slug' => $slug, 'status' => 'unverified'],
                    'renderPluginVerifierPanel' => ['last_result' => ['errors' => [$slug => 'R']]],
                ] as $name => $argument) {
                    $method = new ReflectionMethod(AdminPage::class, $name);
                    if (PHP_VERSION_ID < 80100) {
                        $method->setAccessible(true);
                    }
                    ob_start();
                    try {
                        $method->invoke($page, $argument);
                    } finally {
                        $html = (string) ob_get_clean();
                    }
                    self::assertSame($offered, strpos($html, 'shieldx_trust_installed_plugin') !== false, $name . $slug);
                    self::assertSame($offered, strpos($html, 'shieldx_upload_plugin_package') !== false, $name . $slug);
                    self::assertSame(!$offered, strpos($html, 'cannot trust its own files') !== false, $name . $slug);
                }
            }
        }

        public function testDisableTwoFactorPasswordCheckRequiresCurrentPassword(): void
        {
            self::assertFalse($this->passwordMatches(7, ''));
            self::assertFalse($this->passwordMatches(7, 'wrong-password'));
            self::assertFalse($this->passwordMatches(99, 'correct-password'));
            self::assertTrue($this->passwordMatches(7, 'correct-password'));
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testCurrentUserCapabilityDecisionIsCachedForTheRequest(): void
        {
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $method = new ReflectionMethod(AdminPage::class, 'currentUserCanManageShieldX');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertTrue((bool) $method->invoke(null));
            $GLOBALS['shieldx_test_current_user_can'] = false;
            self::assertTrue((bool) $method->invoke(null));
        }

        public function testLockdownNoticeUsesTheBestAvailableRecoveryPath(): void
        {
            $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new ReflectionMethod(AdminPage::class, 'renderSafetyBlockerNotices');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $health = ['health' => ['lockdown_killswitch_path' => '/health/disable.json']];
            foreach ([
                'uploads/.shield-x/lockdown/disable.json' => [],
                '/health/disable.json' => $health,
                '/active/disable.json' => $health + ['lockdown' => ['killswitch_path' => '/active/disable.json']],
            ] as $path => $status) {
                $status['lockdown']['killswitch_active'] = true;
                ob_start();
                try {
                    $method->invoke($page, $status);
                    self::assertStringContainsString('<code>' . $path . '</code>', (string) ob_get_contents());
                } finally {
                    ob_end_clean();
                }
            }
        }

        public function testHardeningRedirectDoesNotExposeFilesystemDetailsInUrl(): void
        {
            $source = file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
            self::assertIsString($source);

            $start = strpos($source, 'public function saveHardeningSettings(): void');
            $end = strpos($source, 'public function saveLockdownSettings(): void', $start);
            self::assertIsInt($start);
            self::assertIsInt($end);
            $methodSource = substr($source, $start, $end - $start);

            self::assertStringContainsString('redirectHardeningSaveError($message', $methodSource);
            self::assertStringContainsString("AdminFlashNotice::store('shieldx_hardening_error', \$message);", $methodSource);
            self::assertStringContainsString("'shieldx_hardening_error' => '1'", $methodSource);
            self::assertStringNotContainsString('rawurlencode($message', $methodSource);
        }

        public function testFileRouteTokenConcealsProtectedPathAndRejectsTampering(): void
        {
            $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $tokenMethod = new ReflectionMethod(AdminPage::class, 'fileRouteToken');
            $pathMethod = new ReflectionMethod(AdminPage::class, 'fileRoutePathFromToken');
            if (PHP_VERSION_ID < 80100) {
                $tokenMethod->setAccessible(true);
                $pathMethod->setAccessible(true);
            }

            $token = (string) $tokenMethod->invoke($page, 'wp-config.php');

            self::assertNotSame('', $token);
            self::assertStringNotContainsString('wp-config.php', $token);
            self::assertSame('wp-config.php', $pathMethod->invoke($page, $token));
            $tampered = ($token[0] === 'a' ? 'b' : 'a') . substr($token, 1);
            self::assertSame('', $pathMethod->invoke($page, $tampered));
        }

        private function passwordMatches(int $userId, string $password): bool
        {
            $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new ReflectionMethod(AdminPage::class, 'currentUserPasswordMatches');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return (bool) $method->invoke($page, $userId, $password);
        }

        /** Runs an admin handler and returns the query of its redirect. */
        private function redirectQuery(string $handler, array $arguments = []): array
        {
            $method = new \ReflectionMethod(AdminPage::class, $handler);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            try {
                $method->invokeArgs((new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor(), $arguments);
            } catch (\RuntimeException $redirect) {
                self::assertStringStartsWith('redirect:', $redirect->getMessage());
                parse_str((string) parse_url(substr($redirect->getMessage(), 9), PHP_URL_QUERY), $query);

                return $query;
            }
            self::fail('The handler did not redirect.');
        }

        /**
         * Issue 1383: WordPress saves and checks passwords with the slashes that it adds to posted values, and only trims them.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1383PasswordsAreComparedAsOnTheLoginPage(): void
        {
            $this->defineAdminFunctions();
            foreach (['Tree<house 77', 'Blue%20River', 'a\'b"c\\d 9', 'two  spaces', "tab\tinside", '<b>x</b>'] as $password) {
                $GLOBALS['shieldx_test_users'] = [1 => (object) ['ID' => 1, 'user_pass' => addslashes($password), 'user_login' => 'admin', 'user_email' => 'admin@example.test', 'allcaps' => ['manage_options' => true], 'roles' => ['administrator']]];
                foreach (['disableTwoFactor' => 'shieldx_2fa_disabled', 'requestTwoFactorReset' => ''] as $handler => $done) {
                    $_POST = ['shieldx_current_password' => addslashes(' ' . $password . ' ')];
                    $query = $this->redirectQuery($handler);
                    self::assertSame($done !== '', isset($query['shieldx_2fa_disabled']), $handler . $password);
                    self::assertStringNotContainsString('did not match', (string) json_encode([$query, $GLOBALS['shieldx_test_transients'] ?? []]), $handler . $password);
                    foreach ([$password . 'x', strtoupper($password), ''] as $wrong) {
                        $GLOBALS['shieldx_test_transients'] = [];
                        $_POST = ['shieldx_current_password' => addslashes($wrong)];
                        $query = $this->redirectQuery($handler);
                        self::assertArrayHasKey('shieldx_2fa_error', $query, $handler . $wrong);
                        self::assertStringContainsString($wrong === '' ? 'Enter the current' : 'did not match', (string) json_encode([$query, $GLOBALS['shieldx_test_transients']]));
                    }
                }
                $_POST = ['restore_id' => 'missing', 'shieldx_current_password' => addslashes($password)];
                $this->redirectQuery('deleteRestorePoint');
                self::assertStringContainsString('valid restore point', (string) json_encode($GLOBALS['shieldx_test_transients']));
            }
            $_POST = ['shieldx_current_password' => ['x']];
            self::assertArrayHasKey('shieldx_2fa_error', $this->redirectQuery('disableTwoFactor'));
        }

        /**
         * Issue 1382: an administrator can reset 2FA of another role, but only for a user that WordPress lets them edit.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1382AdministratorsCanResetTwoFactorOfOtherRoles(): void
        {
            $this->defineAdminFunctions();
            $GLOBALS['shieldx_test_users'] = [8 => (object) ['ID' => 8, 'user_login' => 'editor', 'roles' => ['editor'], 'allcaps' => []]];
            $_POST = ['shieldx_target_user_id' => '8'];
            // The page keeps the answer about SHIELD-X access for the request, so the second run lacks only edit_user.
            foreach (['manage_options' => true, 'read' => false] as $capability => $allowed) {
                $GLOBALS['sx_meta'][8]['shieldx_2fa_enabled'] = '1';
                $GLOBALS['shieldx_test_current_user_can'] = [$capability => true];
                $query = $this->redirectQuery('disableAdminTwoFactor');
                self::assertSame($allowed, isset($query['shieldx_admin_2fa_disabled']), $capability);
                self::assertSame($allowed ? '' : '1', $GLOBALS['sx_meta'][8]['shieldx_2fa_enabled'] ?? '');
            }
        }

        private function defineAdminFunctions(): void
        {
            foreach ([
                'check_admin_referer' => 'return true;', 'is_user_logged_in' => 'return true;', 'esc_html__' => 'return $a[0];', '__' => 'return $a[0];',
                '_n' => 'return $a[2] === 1 ? $a[0] : $a[1];', 'admin_url' => 'return "https://example.test/wp-admin/" . ($a[0] ?? "");',
                'wp_safe_redirect' => 'throw new \RuntimeException("redirect:" . $a[0]);', 'wp_die' => 'throw new \LogicException((string) $a[0]);',
                'add_query_arg' => 'return $a[1] . (strpos($a[1], "?") === false ? "?" : "&") . http_build_query($a[0]);',
                'sanitize_textarea_field' => 'return trim((string) $a[0]);', 'current_time' => 'return gmdate("Y-m-d H:i:s");',
                'get_user_meta' => 'return $GLOBALS["sx_meta"][$a[0]][$a[1]] ?? "";', 'delete_user_meta' => 'unset($GLOBALS["sx_meta"][$a[0]][$a[1]]); return true;',
                'update_user_meta' => '$GLOBALS["sx_meta"][$a[0]][$a[1]] = $a[2]; return true;',
                'esc_attr' => 'return htmlspecialchars((string) $a[0], ENT_QUOTES);', 'esc_html' => 'return htmlspecialchars((string) $a[0], ENT_QUOTES);',
            ] as $name => $body) {
                if (!function_exists($name)) {
                    eval('function ' . $name . '(...$a) { ' . $body . ' }');
                }
            }
            $GLOBALS['shieldx_test_current_user_id'] = 1;
            $_SERVER['REQUEST_METHOD'] = 'POST';
        }

        /** @param mixed ...$arguments */
        private function invokePrivate(string $name, ...$arguments)
        {
            $method = new ReflectionMethod(AdminPage::class, $name);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return $method->invokeArgs((new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor(), $arguments);
        }

        private function settingsRevision(string $form): string
        {
            return (string) $this->invokePrivate('settingsRevision', $form);
        }

        /**
         * Issues 1417 and 1419: a deliberate whitelisting names the address, and an old page changes nothing.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1419FirewallFormRefusesAnOldPageAndIssue1417NamesTheAllowedAddress(): void
        {
            $this->defineAdminFunctions();
            $GLOBALS['shieldx_test_options'] = [];
            $_SERVER['REMOTE_ADDR'] = '192.0.2.200';
            foreach (['shieldx_save_waf_settings', 'shieldx_waf_access_action', 'shieldx_waf_hit_action'] as $action) {
                $GLOBALS['shieldx_test_valid_nonces'][$action] = 'n';
            }
            $settings = static function (): array {
                \ShieldX\Core\RequestCache::clear();

                return \ShieldX\Security\WafSettings::fromWordPress()->all();
            };
            $this->saveWaf(['ip_blocklist' => ['203.0.113.7']]);
            $settings();
            $old = $this->settingsRevision('waf');

            // The server renews its feed and adds a temporary block by itself. The open page stays valid.
            $this->saveWaf([
                'temporary_blocks' => [['id' => 'abcdef0123456789', 'type' => 'ip', 'value' => '203.0.113.9', 'expires_at' => time() + 3600]],
                'reputation_ip_blocklist' => ['203.0.113.8'],
                'reputation_last_refresh' => time(),
                'reputation_last_attempt' => time(),
                'reputation_last_status' => 'ok',
            ]);
            $settings();
            self::assertSame($old, $this->settingsRevision('waf'));
            $form = ['_wpnonce' => 'n', 'waf_mode' => 'log_only', 'ip_blocklist' => '203.0.113.7'];
            $_POST = $_REQUEST = $form + ['shieldx_settings_revision' => $old];
            // This page is accepted. The save then stops, because this test has no database for the conditional write.
            $this->redirectQuery('saveWafSettings');
            self::assertStringNotContainsString('Nothing was saved.', \ShieldX\Support\AdminFlashNotice::consume('shieldx_waf_error'));

            // Another administrator blocks an address after this page was opened.
            $settings();
            $old = $this->settingsRevision('waf');
            $this->saveWaf(['ip_blocklist' => ['203.0.113.7', '198.51.100.77']]);
            $before = $settings();
            foreach ([['shieldx_settings_revision' => $old], [], ['shieldx_settings_revision' => ['x']]] as $revision) {
                $_POST = $_REQUEST = $form + ['quick_ip_allow' => '198.51.100.9'] + $revision;
                $query = $this->redirectQuery('saveWafSettings');
                self::assertSame('1', $query['shieldx_waf_error'] ?? '');
                self::assertArrayNotHasKey('shieldx_saved', $query);
                self::assertStringContainsString('Nothing was saved.', \ShieldX\Support\AdminFlashNotice::consume('shieldx_waf_error'));
                self::assertSame($before, $settings());
            }

            // Buttons that add one address do not send the lists, so they need no revision.
            foreach (['wafAccessAction' => ['waf_access_action' => 'allow_ip|' . rtrim(strtr(base64_encode('198.51.100.20'), '+/', '-_'), '=')],
                'wafHitAction' => ['hit_ip' => '198.51.100.21', 'hit_action' => 'allow']] as $handler => $fields) {
                $_POST = $_REQUEST = ['_wpnonce' => 'n'] + $fields;
                self::assertSame('1', $this->redirectQuery($handler)['shieldx_waf_ip_allowed'] ?? '', $handler);
                self::assertStringContainsString($handler === 'wafHitAction' ? '198.51.100.21' : '198.51.100.20', \ShieldX\Support\AdminFlashNotice::consume('shieldx_waf_ip_allowed'));
            }
            self::assertSame([], array_diff(['198.51.100.20', '198.51.100.21'], $settings()['ip_allowlist']));
            self::assertSame('', $this->invokePrivate('wafIpAllowedMessage', '198.51.100.22'), 'An address that is not on the whitelist must not be reported as allowed.');
        }

        /**
         * Issues 1417, 1418 and 1430: Enter is the normal save, one log asks first, and times are in the zone of the site.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1418LogFormSavesOnEnterAndIssue1430ShowsSiteTime(): void
        {
            $this->defineAdminFunctions();
            foreach (['esc_url' => 'return $a[0];', 'esc_attr__' => 'return $a[0];', 'wp_nonce_field' => '', 'wp_create_nonce' => 'return "n";', 'checked' => '', 'selected' => '',
                'size_format' => 'return $a[0] . " B";', 'wp_date' => '$d = new \DateTime("@" . $a[1]); $d->setTimezone(new \DateTimeZone("America/New_York")); return $d->format($a[0]);',
            ] as $name => $body) {
                if (!function_exists($name)) {
                    eval('function ' . $name . '(...$a) { ' . $body . ' }');
                }
            }
            $GLOBALS['shieldx_test_options'] = [];
            // PHP can have another time zone than WordPress and than the stored text.
            date_default_timezone_set('Asia/Tokyo');
            ob_start();
            $this->invokePrivate('renderLogRotationPanel', [
                'enabled' => true,
                'file_scan' => ['scanned_at' => '2026-01-15 12:00:00', 'total_files' => 1, 'marked_files' => 1],
                'last_result' => ['ran_at' => '2026-07-15 12:00:00', 'status' => 'completed'],
                'target_status' => [['id' => 'history', 'type' => 'database', 'label' => 'History', 'available' => true, 'inventory' => ['count' => 2, 'oldest_at' => '2026-01-01 03:00:00', 'newest_at' => '2026-07-01 03:00:00']]],
                'files' => ['items' => [['file' => 'wp-content/debug.log', 'path' => 'wp-content/debug.log', 'relative_path' => 'wp-content/debug.log', 'name' => 'debug.log', 'size' => 5, 'modified_at' => '2026-07-02 01:30:00']]],
            ]);
            $html = (string) ob_get_clean();

            $form = substr($html, (int) strpos($html, 'data-shieldx-log-rotation-form'));
            self::assertSame(1, preg_match('/<button type="submit"[^>]*>/', $form, $first));
            self::assertStringContainsString('class="shieldx-default-submit" tabindex="-1" aria-hidden="true"', $first[0]);
            self::assertStringNotContainsString('name=', $first[0]);
            self::assertStringContainsString('data-shieldx-revision-form="log_rotation"', $form);
            self::assertSame(1, preg_match('/<button[^>]+name="rotate_file"[^>]*>/', $form, $rotate), $html);
            self::assertStringContainsString('data-shieldx-confirm="Rotate ', $rotate[0]);

            foreach (['2026-01-15 07:00:00', '2026-07-15 08:00:00', '2026-07-01 21:30:00', 'Oldest 2025-12-31 22:00:00, newest 2026-06-30 23:00:00', 'Modified 2026-07-01 21:30:00'] as $local) {
                self::assertStringContainsString($local, $html);
            }
            foreach (['2026-01-15 12:00:00', '2026-07-15 12:00:00', '2026-07-02 01:30:00', '2026-01-01 03:00:00', '2026-07-01 03:00:00'] as $utc) {
                self::assertStringNotContainsString($utc, $html);
            }

            $source = str_replace("\r\n", "\n", (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php'));
            self::assertMatchesRegularExpression('/<form id="shieldx-waf-settings-form"[^\n]*\n\s*<\?php \$this->renderDefaultSubmit\(\); \?>/', $source);
        }

        /**
         * Issue 1425: a form that admin-ajax.php builds leads back to its page, not to admin-ajax.php.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1425FormsBuiltByAjaxReturnToTheirPage(): void
        {
            $this->defineAdminFunctions();
            $_SERVER['REQUEST_URI'] = '/wp-admin/admin-ajax.php';
            $restore = AdminPage::useReturnPage(['s' => 'a b&c', 'page' => 'shield-x-waf', 'shieldx_saved' => '1', 'shieldx_waf_error' => '1']);
            self::assertSame('/wp-admin/admin.php?page=shield-x-waf&s=a+b%26c', $_SERVER['REQUEST_URI']);
            $restore();
            self::assertSame('/wp-admin/admin-ajax.php', $_SERVER['REQUEST_URI']);
            unset($_SERVER['REQUEST_URI']);
            $restore = AdminPage::useReturnPage(['page' => '//evil.example']);
            self::assertSame('/wp-admin/admin.php?page=%2F%2Fevil.example', $_SERVER['REQUEST_URI']);
            $restore();
            self::assertArrayNotHasKey('REQUEST_URI', $_SERVER);

            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
            $start = (int) strpos($source, 'function sendAjaxAdminPageContent(');
            self::assertMatchesRegularExpression('/useReturnPage\(.+?\bfinally\b.+?\$restoreReturnPage\(\);/s', substr($source, $start, 5000));
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/CleanupController.php');
            self::assertMatchesRegularExpression('/useReturnPage\(.+?renderCleanupFiles\(.+?\bfinally\b.+?\$restoreReturnPage\(\);/s', $source);
        }

        /** The loader stands in for the page object, so each action needs a method on it too. */
        public function testIssue1419RevisionCheckIsReachable(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
            self::assertStringContainsString("'wp_ajax_shieldx_check_settings_revision'", $source);
            preg_match_all('/\[\$adminPage, \'(\w+)\'\]/', $source, $callbacks);
            foreach ($callbacks[1] as $callback) {
                self::assertTrue(method_exists(\ShieldX\Admin\AdminPageLoader::class, $callback), $callback);
            }
        }

        /** @param array<string,mixed> $settings */
        private function saveWaf(array $settings): void
        {
            \ShieldX\Security\WafSettings::fromWordPress()->save([], [], $settings + \ShieldX\Security\WafSettings::fromWordPress()->all());
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1347ClearAllRemovesOnlyWhatTheTableShowsAndAsksFirst(): void
        {
            $this->defineAdminFunctions();
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_valid_nonces']['shieldx_clear_waf_access_table'] = 'n';
            $_POST = $_REQUEST = ['_wpnonce' => 'n'];
            $hidden = [
                'country_blocklist' => ['KP', 'RU'],
                'user_agent_blocklist' => ['BadBot'],
                'referrer_blocklist' => ['spam.example'],
                'hostname_blocklist' => ['bad.example'],
                'reputation_hostname_blocklist' => ['feed.example'],
                'reputation_user_agent_blocklist' => ['FeedBot'],
            ];
            $this->saveWaf($hidden + [
                'ip_allowlist' => ['198.51.100.1'],
                'ip_blocklist' => ['203.0.113.7'],
                'reputation_allowlist' => ['198.51.100.2'],
                'reputation_ip_blocklist' => ['203.0.113.8'],
                'temporary_blocks' => [['id' => 'abcdef0123456789', 'type' => 'ip', 'value' => '203.0.113.9', 'expires_at' => time() + 3600]],
            ]);
            $before = \ShieldX\Security\WafSettings::fromWordPress()->all();
            self::assertCount(5, $this->invokePrivate('wafAccessControlRows', $before, [], [], []));

            self::assertSame('1', $this->redirectQuery('clearWafAccessTable')['shieldx_waf_access_cleared']);
            $after = \ShieldX\Security\WafSettings::fromWordPress()->all();
            self::assertSame([], $this->invokePrivate('wafAccessControlRows', $after, [], [], []));
            foreach (array_keys($hidden) as $key) {
                self::assertNotEmpty($before[$key], $key);
                self::assertSame($before[$key], $after[$key], $key);
            }

            foreach (['wp_nonce_field' => '', 'esc_url' => 'return $a[0];', 'esc_attr__' => 'return $a[0];'] as $name => $body) {
                if (!function_exists($name)) {
                    eval('function ' . $name . '(...$a) { ' . $body . ' }');
                }
            }
            $html = function (int $total, int $shown): string {
                ob_start();
                $this->invokePrivate('renderClearWafAccessForm', $total, $shown);

                return (string) ob_get_clean();
            };
            self::assertMatchesRegularExpression('/data-shieldx-confirm="Remove all 5 entries in this table\?[^"]+Country, browser, referrer and hostname blocks are kept\."/', $html(5, 5));
            self::assertStringNotContainsString('<form', $html(5, 2), 'A filtered table does not show everything that would be removed.');
            self::assertSame('', $html(0, 0));
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1366BlockInsideAWhitelistedRangeIsRefusedAndExplained(): void
        {
            $this->defineAdminFunctions();
            $GLOBALS['shieldx_test_options'] = [];
            $_SERVER['REMOTE_ADDR'] = '192.0.2.200';
            foreach (['shieldx_waf_access_action', 'shieldx_waf_hit_action', 'shieldx_activity_quick_block'] as $action) {
                $GLOBALS['shieldx_test_valid_nonces'][$action] = 'n';
            }
            $post = static function (string $handler, string $ip): array {
                return ['_wpnonce' => 'n'] + [
                    'wafAccessAction' => ['waf_access_action' => 'block_ip|' . rtrim(strtr(base64_encode($ip), '+/', '-_'), '=')],
                    'wafHitAction' => ['hit_ip' => $ip, 'hit_action' => 'block'],
                    'activityQuickBlock' => ['block_type' => 'ip', 'block_value' => $ip],
                ][$handler];
            };
            foreach (['wafAccessAction', 'wafHitAction', 'activityQuickBlock'] as $handler) {
                foreach ([['198.51.100.7', '198.51.100.0/24'], ['2606:4700:5::7', '2606:4700::/32'], ['198.51.100.7', '198.51.100.7/32']] as [$ip, $range]) {
                    $this->saveWaf(['ip_allowlist' => [$range], 'ip_blocklist' => []]);
                    $_POST = $_REQUEST = $post($handler, $ip);
                    $query = $this->redirectQuery($handler);
                    self::assertSame('1', $query['shieldx_waf_error'] ?? '', $handler . ' ' . $ip);
                    foreach (['shieldx_waf_access_updated', 'shieldx_saved', 'shieldx_blocked'] as $success) {
                        self::assertArrayNotHasKey($success, $query);
                    }
                    $message = \ShieldX\Support\AdminFlashNotice::consume('shieldx_waf_error');
                    self::assertStringContainsString($ip . ' was not blocked', $message);
                    self::assertStringContainsString($range, $message);
                    $saved = \ShieldX\Security\WafSettings::fromWordPress()->all();
                    self::assertSame([$range], $saved['ip_allowlist']);
                    self::assertSame([], $saved['ip_blocklist']);
                }

                // Control: other ranges and a whitelisted single address inside a blocked range do not stop a block that works.
                foreach ([['198.51.101.7', '198.51.100.0/24'], ['2606:4701::7', '2606:4700::/32']] as [$ip, $range]) {
                    $this->saveWaf(['ip_allowlist' => [$range], 'ip_blocklist' => []]);
                    $_POST = $_REQUEST = $post($handler, $ip);
                    self::assertArrayNotHasKey('shieldx_waf_error', $this->redirectQuery($handler));
                    $settings = \ShieldX\Security\WafSettings::fromWordPress();
                    self::assertSame([$ip], $settings->all()['ip_blocklist']);
                    self::assertSame('block', $settings->assessRequest(['ip' => $ip])['action']);
                }
            }

            // The administrator's own address is never blocked, and the page must say so.
            foreach (['wafAccessAction', 'wafHitAction'] as $handler) {
                $this->saveWaf(['ip_allowlist' => [], 'ip_blocklist' => []]);
                $_POST = $_REQUEST = $post($handler, '192.0.2.200');
                $query = $this->redirectQuery($handler);
                self::assertSame('1', $query['shieldx_waf_error'] ?? '', $handler);
                self::assertArrayNotHasKey('shieldx_waf_access_updated', $query);
                self::assertArrayNotHasKey('shieldx_saved', $query);
                self::assertStringContainsString('192.0.2.200 was not blocked', \ShieldX\Support\AdminFlashNotice::consume('shieldx_waf_error'));
                self::assertSame([], \ShieldX\Security\WafSettings::fromWordPress()->all()['ip_blocklist']);
            }

            $covering = function (string $value, string $list): string {
                return $this->invokePrivate('wafAllowlistEntryCovering', $value, $list);
            };
            self::assertSame('', $covering('198.51.100.0/24', '198.51.100.7'));
            self::assertSame('198.51.0.0/16', $covering('198.51.100.0/24', "10.0.0.1\n198.51.0.0/16"));
            self::assertSame('', $covering('198.51.0.0/16', '198.51.100.0/24'));
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1358SectionPanelsShowTheirRealTotalAndPages(): void
        {
            $this->defineAdminFunctions();
            foreach (['esc_url' => 'return $a[0];', 'esc_attr__' => 'return $a[0];'] as $name => $body) {
                if (!function_exists($name)) {
                    eval('function ' . $name . '(...$a) { ' . $body . ' }');
                }
            }
            $panel = function (array $list): string {
                ob_start();
                $this->invokePrivate('renderActiveIssuePanel', 'database', 'Database Issues', $list,
                    \ShieldX\Scanner\CoreFileVerifier::fromWordPress(), \ShieldX\Scanner\PluginFileVerifier::fromWordPress(),
                    \ShieldX\Scanner\ScannerRemediation::fromWordPress(), 'form', false);

                return (string) ob_get_clean();
            };
            $list = ['issues' => [], 'total' => 0, 'page' => 1, 'pages' => 1, 'available' => true];
            self::assertStringContainsString('No active database scanner issues.', $panel($list));

            $unread = $panel(['available' => false] + $list);
            self::assertStringNotContainsString('No active', $unread);
            self::assertStringNotContainsString('0 unresolved', $unread);
            self::assertStringContainsString('could not be read', $unread);

            $second = $panel(['total' => 700, 'page' => 2, 'pages' => 3] + $list);
            self::assertStringContainsString('700 unresolved', $second);
            self::assertStringContainsString('of 700 findings', $second);
            self::assertStringContainsString('shieldx_database_issue_page=1', $second);
            self::assertStringContainsString('shieldx_database_issue_page=3', $second);
            self::assertStringContainsString('#shieldx-database-issues', $second);
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1286BulkActionHandlesOrReportsEverySelectedFile(): void
        {
            $this->defineAdminFunctions();
            $GLOBALS['shieldx_test_valid_nonces']['shieldx_bulk_scan_action'] = 'n';
            eval('namespace ShieldX\Admin; function microtime($float = false) { return $GLOBALS["shieldx_clock"] += $GLOBALS["shieldx_clock_step"]; }');
            $GLOBALS['wpdb'] = new class {
                public $prefix = 'wp_';
                public $base_prefix = 'wp_';
                public $last_error = '';
                public $rows = [];
                public function prepare($query, ...$args)
                {
                    foreach ($args as $arg) {
                        $query = preg_replace('/%[sd]/', is_int($arg) ? (string) $arg : "'" . $arg . "'", $query, 1);
                    }

                    return $query;
                }
                public function get_row($query, $output = null)
                {
                    return preg_match("/threat_id = '([^']+)'/", $query, $match) ? ($this->rows[$match[1]] ?? null) : null;
                }
                public function get_var($query)
                {
                    return preg_match("/LIKE '([^']+)'/", $query, $match) ? stripslashes($match[1]) : '1';
                }
                public function get_results($query, $output = null)
                {
                    return [];
                }
                public function get_col($query)
                {
                    return [];
                }
                public function esc_like($text)
                {
                    return $text;
                }
                public function query($query)
                {
                    return 1;
                }
                public function update($table, $data, $where)
                {
                    $this->rows[$where['threat_id']]['status'] = $data['status'];

                    return 1;
                }
            };
            $select = static function (int $count, array $extra): void {
                $GLOBALS['shieldx_clock'] = 1000.0;
                $GLOBALS['wpdb']->rows = [];
                for ($i = 1; $i <= $count; $i++) {
                    $id = 'sx-' . substr(md5((string) $i), 0, 20);
                    $GLOBALS['wpdb']->rows[$id] = ['threat_id' => $id, 'source' => 'scanner', 'status' => 'active', 'rule_id' => 'R1', 'type' => 'malware',
                        'severity' => 'high', 'affected_path' => 'wp-content/uploads/' . $i . '.php'];
                }
                $_POST = ['_wpnonce' => 'n', 'bulk_scan_action' => 'ignore_once', 'bulk_threat_ids_end' => '1', 'bulk_threat_ids' => array_keys($GLOBALS['wpdb']->rows)];
                $_POST = array_filter($extra + $_POST, static function ($value): bool { return $value !== null; });
                $_REQUEST = $_POST;
            };
            $active = static function (): int {
                return count(array_filter($GLOBALS['wpdb']->rows, static function (array $row): bool { return $row['status'] === 'active'; }));
            };

            $GLOBALS['shieldx_clock_step'] = 0.0;
            foreach ([40, 60, 120] as $count) {
                $select($count, []);
                $query = $this->redirectQuery('bulkScanAction');
                self::assertSame([(string) $count, '0', '0', '0'], [$query['shieldx_bulk_ok'], $query['shieldx_bulk_failed'], $query['shieldx_bulk_left'], $query['shieldx_bulk_cut']]);
                self::assertSame(0, $active());
            }

            // Out of time: the exact number that was not handled is reported.
            $GLOBALS['shieldx_clock_step'] = 1.0;
            $select(60, []);
            $query = $this->redirectQuery('bulkScanAction');
            self::assertGreaterThan(0, (int) $query['shieldx_bulk_left']);
            self::assertSame(60, (int) $query['shieldx_bulk_ok'] + (int) $query['shieldx_bulk_left']);
            self::assertSame((int) $query['shieldx_bulk_left'], $active());

            // One JSON field works too, unknown items count as failed, and a list that PHP cut short is reported.
            $GLOBALS['shieldx_clock_step'] = 0.0;
            $select(3, []);
            $ids = array_merge(array_keys($GLOBALS['wpdb']->rows), ['sx-ffffffffffffffffffff']);
            $_POST = ['bulk_threat_ids_json' => (string) json_encode($ids), 'bulk_threat_ids' => null, 'bulk_threat_ids_end' => null] + $_POST;
            $query = $this->redirectQuery('bulkScanAction');
            self::assertSame(['3', '1', '1'], [$query['shieldx_bulk_ok'], $query['shieldx_bulk_failed'], $query['shieldx_bulk_cut']]);
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1287PartialTableSelectionIsRefusedBeforeAnyChange(): void
        {
            $this->defineAdminFunctions();
            $GLOBALS['shieldx_test_valid_nonces']['shieldx_restore_restore_point'] = 'n';
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $names = new \ReflectionMethod(AdminPage::class, 'postedRestoreTableNames');
            $render = new \ReflectionMethod(AdminPage::class, 'renderRestorePointDatabaseTables');
            if (PHP_VERSION_ID < 80100) {
                $names->setAccessible(true);
                $render->setAccessible(true);
            }

            // The closing field comes after every checkbox, so PHP drops it first.
            ob_start();
            $render->invoke($page, [['name' => 'wp_options'], ['name' => 'wp_posts']], true, 'form');
            $html = (string) ob_get_clean();
            self::assertGreaterThan(strrpos($html, 'restore_database_tables[]'), strpos($html, 'name="restore_database_tables_end"'));

            $body = '_wpnonce=n&action=shieldx_restore_restore_point&restore_id=restore-20260101-000000-' . str_repeat('a', 32)
                . '&restore_selection_mode=selected&restore_scope=database&restore_source=local';
            $post = static function (int $count) use ($body): void {
                for ($i = 1; $i <= $count; $i++) {
                    $body .= '&restore_database_tables%5B%5D=wp_' . $i . '_options';
                }
                @parse_str($body . '&restore_database_tables_end=1', $_POST);
                $_REQUEST = $_POST;
            };
            $post(600);
            self::assertCount(600, $names->invoke($page));
            self::assertSame('1', $_POST['restore_database_tables_end']);

            $post((int) ini_get('max_input_vars') + 200);
            self::assertArrayNotHasKey('restore_database_tables_end', $_POST);
            $restoreId = '';
            $isolated = false;
            $query = $this->redirectQuery('executeRestoreRestorePoint', [&$restoreId, &$isolated]);
            self::assertArrayHasKey('shieldx_restore_error', $query);
            self::assertStringContainsString('nothing was restored', (string) json_encode([$query, $GLOBALS['shieldx_test_transients'] ?? []]));

            $all = array_map(static function (int $i): string { return 'wp_' . $i . '_options'; }, range(1, 1200));
            $_POST = ['restore_database_tables_json' => (string) json_encode($all), 'restore_database_tables_end' => '1'];
            self::assertSame($all, $names->invoke($page));
            $_POST['restore_database_tables_json'] = (string) json_encode(['wp_options', 'wp_posts; DROP TABLE x']);
            self::assertSame([], $names->invoke($page));
            $_POST['restore_database_tables_json'] = '{broken';
            self::assertSame([], $names->invoke($page));
        }
    }
}
