<?php

declare(strict_types=1);

namespace {
    if (!function_exists('esc_html')) {
        function esc_html($value): string
        {
            return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('add_query_arg')) {
        function add_query_arg($args, $url): string
        {
            return $url . (strpos($url, '?') === false ? '?' : '&') . http_build_query($args);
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

        private function defineAdminFunctions(): void
        {
            foreach ([
                'check_admin_referer' => 'return true;', 'is_user_logged_in' => 'return true;', 'esc_html__' => 'return $a[0];', '__' => 'return $a[0];',
                '_n' => 'return $a[2] === 1 ? $a[0] : $a[1];', 'admin_url' => 'return "https://example.test/wp-admin/" . ($a[0] ?? "");',
                'wp_safe_redirect' => 'throw new \RuntimeException("redirect:" . $a[0]);', 'wp_die' => 'throw new \LogicException((string) $a[0]);',
                'add_query_arg' => 'return $a[1] . (strpos($a[1], "?") === false ? "?" : "&") . http_build_query($a[0]);',
                'sanitize_textarea_field' => 'return trim((string) $a[0]);', 'current_time' => 'return gmdate("Y-m-d H:i:s");',
                'esc_attr' => 'return htmlspecialchars((string) $a[0], ENT_QUOTES);', 'esc_html' => 'return htmlspecialchars((string) $a[0], ENT_QUOTES);',
            ] as $name => $body) {
                if (!function_exists($name)) {
                    eval('function ' . $name . '(...$a) { ' . $body . ' }');
                }
            }
            $GLOBALS['shieldx_test_current_user_id'] = 1;
            $_SERVER['REQUEST_METHOD'] = 'POST';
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
