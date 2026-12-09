<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_SCHEDULER_VERSION')) {
        define('SHIELDX_SCHEDULER_VERSION', '2.0.1');
    }

    if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
        define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
    }

    if (!function_exists('esc_html')) {
        function esc_html($text): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('esc_attr')) {
        function esc_attr($text): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('esc_url')) {
        function esc_url($url): string
        {
            return (string) $url;
        }
    }

    if (!function_exists('esc_html__')) {
        function esc_html__($text, $domain = 'default'): string
        {
            unset($domain);

            return esc_html($text);
        }
    }

    if (!function_exists('esc_attr__')) {
        function esc_attr__($text, $domain = 'default'): string
        {
            unset($domain);

            return esc_attr($text);
        }
    }

    if (!function_exists('admin_url')) {
        function admin_url($path = ''): string
        {
            return 'admin.php' . ((string) $path !== '' ? '?' . ltrim((string) $path, '?') : '');
        }
    }

    if (!function_exists('wp_nonce_field')) {
        function wp_nonce_field($action = -1, $name = '_wpnonce', $referer = true, $display = true): string
        {
            unset($action, $referer);
            $field = '<input type="hidden" name="' . esc_attr((string) $name) . '" value="test-nonce">';
            if ($display) {
                echo $field;
            }

            return $field;
        }
    }

    if (!function_exists('checked')) {
        function checked($checked, $current = true, $display = true): string
        {
            $result = (string) $checked === (string) $current ? ' checked="checked"' : '';
            if ($display) {
                echo $result;
            }

            return $result;
        }
    }

    if (!function_exists('selected')) {
        function selected($selected, $current = true, $display = true): string
        {
            $result = (string) $selected === (string) $current ? ' selected="selected"' : '';
            if ($display) {
                echo $result;
            }

            return $result;
        }
    }

    if (!function_exists('disabled')) {
        function disabled($disabled, $current = true, $display = true): string
        {
            $result = (string) $disabled === (string) $current ? ' disabled="disabled"' : '';
            if ($display) {
                echo $result;
            }

            return $result;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\SchedulerBridge;
    use ShieldX\Storage\FileStorage;
    use ShieldXScheduler\SchedulerPlugin;

    require_once dirname(__DIR__, 2) . '/src/plugin/includes/Core/SchedulerBridge.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php';

    final class SchedulerBridgeTest extends TestCase
    {
        protected function setUp(): void
        {
            parent::setUp();
            $GLOBALS['shieldx_test_action_callbacks'] = [];
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_actions'] = [];
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_transients'] = [];
            $GLOBALS['shieldx_test_cron_events'] = [];
            $GLOBALS['shieldx_test_cron_mutations'] = [];
        }

        public function testBridgeDefaultsInactiveAndNormalizesTasks(): void
        {
            self::assertFalse(SchedulerBridge::active());
            self::assertFalse(SchedulerBridge::controlsTask('core.scan.file'));

            add_filter(SchedulerBridge::TASKS_FILTER, static function (array $tasks): array {
                $tasks[] = ['id' => 'core.scan.file', 'hook' => 'shieldx_scheduled_scan'];
                $tasks[] = ['id' => 'core.scan.file', 'hook' => 'duplicate'];
                $tasks[] = ['id' => 'not valid', 'hook' => 'bad'];

                return $tasks;
            });

            $tasks = SchedulerBridge::tasks();

            self::assertCount(1, $tasks);
            self::assertSame('core.scan.file', $tasks[0]['id']);
            self::assertSame('shieldx_scheduled_scan', $tasks[0]['hook']);
        }

        public function testSchedulerAddonRegistersManifestAndOwnsTasks(): void
        {
            $plugin = new SchedulerPlugin();

            $plugin->boot();

            self::assertTrue(SchedulerBridge::active());
            self::assertTrue(SchedulerBridge::controlsTask('core.backup.database'));

            $addons = apply_filters('shieldx_addons', []);
            self::assertCount(1, $addons);
            self::assertSame('shieldx-scheduler', $addons[0]['id']);
            self::assertSame('SHIELD-X Scheduler', $addons[0]['name']);
            self::assertSame('2.0.1', $addons[0]['version']);
            self::assertSame('shield-x-scheduler', $addons[0]['admin_page']);
            SchedulerBridge::refresh();

            self::assertSame('shieldx_scheduler_refresh', $GLOBALS['shieldx_test_actions'][0]['hook'] ?? '');
        }

        public function testSchedulerPageUsesTheSharedAdminShell(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php');

            self::assertStringContainsString('<div class="wrap shieldx-admin">', $source);
            self::assertStringContainsString('<div class="shieldx-scheduler-shell shieldx-scheduler-page" data-shieldx-admin>', $source);
        }

        public function testSchedulerRowFallsBackToReadableStateInsteadOfUnknown(): void
        {
            $plugin = new SchedulerPlugin();
            $render = new \ReflectionMethod(SchedulerPlugin::class, 'renderTaskRow');
            if (PHP_VERSION_ID < 80100) {
                $render->setAccessible(true);
            }

            ob_start();
            $render->invoke($plugin, [
                'id' => 'core.cleanup.temporary_files',
                'label' => 'Temporary cleanup',
                'description' => 'Removes stale temporary files.',
                'enabled' => true,
                'recurrence' => 'custom',
                'min_custom_minutes' => 240,
                'custom_interval_minutes' => 240,
                'last_run_at' => '',
                'next_run' => '',
                'last_status' => '',
            ]);
            $html = (string) ob_get_clean();

            self::assertStringContainsString('>Never<', $html);
            self::assertStringContainsString('>Not scheduled<', $html);
            self::assertStringContainsString('>Scheduled<', $html);
            self::assertStringNotContainsString('>Unknown<', $html);
        }

        public function testCronDisabledNoticeProvidesCopyPasteSystemCronCommand(): void
        {
            $plugin = new SchedulerPlugin();
            update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_wordpress_root_path', static function (): string {
                return '/home/xerotact/public_html';
            });
            add_filter('shieldx_scheduler_php_cli_path', static function (): string {
                return '/usr/local/bin/php';
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => false,
                    'shell_exec' => false,
                    'system' => false,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '';
            });

            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('WordPress cron is disabled.', $html);
            self::assertStringContainsString('DISABLE_WP_CRON is true', $html);
            self::assertStringContainsString('Enable WordPress cron', $html);
            self::assertStringContainsString('Install system cron automatically', $html);
            self::assertStringContainsString('Ignore for this session', $html);
            self::assertStringContainsString('PHP command functions', $html);
            self::assertStringContainsString('crontab', $html);
            self::assertStringContainsString('name="action" value="shieldx_scheduler_enable_wp_cron"', $html);
            self::assertStringContainsString(
                '*/5 * * * * cd /home/xerotact/public_html && /usr/local/bin/php /home/xerotact/public_html/wp-cron.php >/dev/null 2>&1',
                $html
            );
            self::assertStringContainsString(
                'cd /home/xerotact/public_html && /usr/local/bin/php /home/xerotact/public_html/wp-cron.php',
                $html
            );
        }

        public function testFirstTimeSchedulerPageDisplaysSetupWizard(): void
        {
            add_filter('shieldx_scheduler_wordpress_root_path', static function (): string {
                return '/home/xerotact/public_html';
            });
            add_filter('shieldx_scheduler_php_cli_path', static function (): string {
                return '/usr/local/bin/php';
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => true,
                    'system' => true,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '/usr/bin/crontab';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): string {
                return 'MAILTO=admin@example.com';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): string {
                return 'MAILTO=admin@example.com';
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('First-time Scheduler setup', $html);
            self::assertStringContainsString('Choose how Scheduler should run', $html);
            self::assertStringContainsString('shieldx_scheduler_use_system_cron', $html);
            self::assertStringContainsString('Use system cron automatically', $html);
            self::assertStringContainsString('Keep WordPress cron for now', $html);
            self::assertStringContainsString('Not detected', $html);
            self::assertStringContainsString('/usr/bin/crontab', $html);
            self::assertStringContainsString(
                '*/5 * * * * cd /home/xerotact/public_html && /usr/local/bin/php /home/xerotact/public_html/wp-cron.php >/dev/null 2>&1',
                $html
            );
        }

        public function testSchedulerSetupWizardHidesAfterCompletion(): void
        {
            update_option('shieldx_scheduler_setup_wizard_completed', '1', false);

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = (string) ob_get_clean();

            self::assertStringNotContainsString('data-shieldx-scheduler-setup-wizard', $html);
            self::assertStringNotContainsString('First-time Scheduler setup', $html);
        }

        public function testCronDisabledNoticeEnablesAutomaticInstallerWhenCrontabAvailable(): void
        {
            update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => true,
                    'system' => true,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '/usr/bin/crontab';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): string {
                return 'MAILTO=admin@example.com';
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('shieldx_scheduler_install_system_cron', $html);
            self::assertStringContainsString('Install system cron automatically', $html);
            self::assertStringContainsString('name="action" value="shieldx_scheduler_enable_wp_cron"', $html);
            self::assertStringContainsString('unmarked server cron entries are left unchanged.', $html);
            self::assertStringContainsString('exec, shell_exec, system', $html);
            self::assertStringContainsString('/usr/bin/crontab', $html);
            self::assertStringNotContainsString('disabled aria-disabled="true">Install system cron automatically', $html);
        }

        public function testCronDisabledNoticeBlocksAutomaticInstallerWhenCrontabCannotBeRead(): void
        {
            update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => true,
                    'system' => true,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '/usr/bin/crontab';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): array {
                return [
                    'ok' => false,
                    'message' => 'Could not read current crontab.',
                ];
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('WordPress cron is disabled.', $html);
            self::assertStringContainsString('Could not read current crontab.', $html);
            self::assertStringContainsString('disabled aria-disabled="true">Install system cron automatically', $html);
            self::assertStringContainsString('name="action" value="shieldx_scheduler_enable_wp_cron"', $html);
        }

        public function testCompletedSystemCronSetupOffersSwitchBackToWordPressCron(): void
        {
            update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_wordpress_root_path', static function (): string {
                return '/home/xerotact/public_html';
            });
            add_filter('shieldx_scheduler_php_cli_path', static function (): string {
                return '/usr/local/bin/php';
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => true,
                    'system' => true,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '/usr/bin/crontab';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): string {
                return "MAILTO=admin@example.com\n"
                    . "# BEGIN SHIELD-X Scheduler\n"
                    . "*/5 * * * * cd /home/xerotact/public_html && /usr/local/bin/php /home/xerotact/public_html/wp-cron.php >/dev/null 2>&1\n"
                    . "# END SHIELD-X Scheduler";
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('data-shieldx-scheduler-system-cron-active', $html);
            self::assertStringContainsString('System cron is active.', $html);
            self::assertStringContainsString('Switch back to WordPress cron', $html);
            self::assertStringNotContainsString('name="action" value="shieldx_scheduler_install_system_cron"', $html);
            self::assertStringContainsString('name="action" value="shieldx_scheduler_enable_wp_cron"', $html);
            self::assertStringContainsString('name="_wpnonce"', $html);
            self::assertStringNotContainsString('data-shieldx-scheduler-cron-warning', $html);
        }

        public function testCronDisabledNoticeStillShowsWhenSetupCompleteButSystemCronCannotBeConfirmed(): void
        {
            update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => true,
                    'system' => true,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '/usr/bin/crontab';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): string {
                return 'MAILTO=admin@example.com';
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('data-shieldx-scheduler-cron-warning', $html);
            self::assertStringContainsString('WordPress cron is disabled.', $html);
            self::assertStringContainsString('Install system cron automatically', $html);
        }

        public function testSetupWizardOffersWordPressCronFallbackOnlyWhenSystemCronUnavailable(): void
        {
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => false,
                    'shell_exec' => false,
                    'system' => false,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '';
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('First-time Scheduler setup', $html);
            self::assertStringContainsString('Automatic setup unavailable', $html);
            self::assertStringContainsString('name="action" value="shieldx_scheduler_enable_wp_cron"', $html);
            self::assertStringContainsString('unmarked server cron entries are left unchanged.', $html);
        }

        public function testSetupWizardAllowsWordPressCronWhenSystemCronIsAvailable(): void
        {
            add_filter('shieldx_scheduler_wp_cron_disabled', static function (): bool {
                return true;
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => true,
                    'system' => true,
                ];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '/usr/bin/crontab';
            });
            add_filter('shieldx_scheduler_current_crontab', static function (): string {
                return "MAILTO=admin@example.com\n"
                    . "# BEGIN SHIELD-X Scheduler\n"
                    . '*/5 * * * * /usr/bin/php ' . rtrim((string) ABSPATH, '/\\') . "/wp-cron.php >/dev/null 2>&1\n"
                    . '# END SHIELD-X Scheduler';
            });

            $plugin = new SchedulerPlugin();
            ob_start();
            $plugin->renderPage();
            $html = html_entity_decode((string) ob_get_clean(), ENT_QUOTES, 'UTF-8');

            self::assertStringContainsString('First-time Scheduler setup', $html);
            self::assertStringContainsString('shieldx_scheduler_use_system_cron', $html);
            self::assertStringContainsString('name="action" value="shieldx_scheduler_enable_wp_cron"', $html);
            self::assertStringNotContainsString('WordPress cron fallback unavailable', $html);
        }

        public function testEnableWordPressCronWritesFalseToWpConfig(): void
        {
            $config = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-');
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scheduler-backups-' . bin2hex(random_bytes(6)));
            if ($config === false) {
                self::fail('Could not create temporary wp-config fixture.');
            }

            $original = "<?php\n"
                . "define( 'DB_NAME', 'wordpress' );\n"
                . "define( 'DISABLE_WP_CRON', true );\n"
                . "define('DISABLE_WP_CRON', false);\n"
                . "/* BEGIN SHIELD-X DISABLE_WP_CRON */\n"
                . "define( 'DISABLE_WP_CRON', true );\n"
                . "/* END SHIELD-X DISABLE_WP_CRON */\n"
                . "/* That's all, stop editing! Happy publishing. */\n";
            file_put_contents($config, $original);

            add_filter('shieldx_scheduler_wp_config_candidates', static function (array $candidates) use ($config): array {
                unset($candidates);

                return [$config];
            });

            $plugin = new SchedulerPlugin($storage);
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'setWpCronDisabled');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            try {
                $result = $method->invoke($plugin, false);
                $updated = (string) file_get_contents($config);

                self::assertTrue((bool) ($result['ok'] ?? false));
                self::assertStringContainsString("define( 'DISABLE_WP_CRON', false );", $updated);
                self::assertStringNotContainsString("define( 'DISABLE_WP_CRON', true );", $updated);
                self::assertSame(1, preg_match_all('/define\s*\(\s*[\'"]DISABLE_WP_CRON[\'"]\s*,/i', $updated));
                self::assertSame([], glob($config . '.shieldx-scheduler-*.bak') ?: []);
                $backups = glob($storage->baseDir() . '/addons/shieldx-scheduler/wp-config-backups/wp-config-*.bak') ?: [];
                self::assertCount(1, $backups);
                self::assertMatchesRegularExpression('/wp-config-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}\\.bak$/', (string) $backups[0]);
                self::assertSame($original, (string) file_get_contents((string) $backups[0]));

                foreach ([true, false, true] as $disabled) {
                    $result = $method->invoke($plugin, $disabled);
                    self::assertTrue((bool) ($result['ok'] ?? false));
                }

                $backups = glob($storage->baseDir() . '/addons/shieldx-scheduler/wp-config-backups/wp-config-*.bak') ?: [];
                self::assertCount(3, $backups);
                self::assertSame([], glob($config . '.shieldx-scheduler-*.bak') ?: []);
            } finally {
                foreach (glob($config . '.shieldx-scheduler-*.bak') ?: [] as $backup) {
                    @unlink((string) $backup);
                }
                @unlink($config);
                $storage->remove();
                FileStorage::clearRuntimeCache();
            }
        }

        public function testFailedWpConfigWriteRestoresTheFreshBackup(): void
        {
            $config = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-');
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scheduler-rollback-' . bin2hex(random_bytes(6)));
            if ($config === false) {
                self::fail('Could not create temporary wp-config fixture.');
            }

            $original = "<?php\n"
                . "define( 'DB_NAME', 'wordpress' );\n"
                . "/* BEGIN SHIELD-X DISABLE_WP_CRON */\n"
                . "define( 'DISABLE_WP_CRON', true );\n"
                . "/* END SHIELD-X DISABLE_WP_CRON */\n"
                . "/* That's all, stop editing! Happy publishing. */\n";
            file_put_contents($config, $original);

            add_filter('shieldx_scheduler_wp_config_candidates', static function (array $candidates) use ($config): array {
                unset($candidates);

                return [$config];
            });
            add_filter('shieldx_scheduler_write_wp_config', static function ($value, string $path) use ($config): bool {
                if ($path === $config) {
                    file_put_contents($path, "<?php\n// partial write\n");

                    return false;
                }

                return is_bool($value) ? $value : false;
            }, 10, 2);

            $plugin = new SchedulerPlugin($storage);
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'setWpCronDisabled');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            try {
                $result = $method->invoke($plugin, false);
                $backups = glob($storage->baseDir() . '/addons/shieldx-scheduler/wp-config-backups/wp-config-*.bak') ?: [];

                self::assertFalse((bool) ($result['ok'] ?? true));
                self::assertSame($original, (string) file_get_contents($config));
                self::assertCount(1, $backups);
                self::assertSame($original, (string) file_get_contents((string) $backups[0]));
                self::assertStringContainsString(dirname((string) $backups[0]), (string) ($result['message'] ?? ''));
            } finally {
                unset($GLOBALS['shieldx_test_filter_callbacks']['shieldx_scheduler_write_wp_config']);
                @unlink($config);
                $storage->remove();
                FileStorage::clearRuntimeCache();
            }
        }

        public function testSuccessfulWriteWithMismatchedContentsRestoresTheFreshBackup(): void
        {
            $config = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-');
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scheduler-verify-' . bin2hex(random_bytes(6)));
            if ($config === false) {
                self::fail('Could not create temporary wp-config fixture.');
            }

            $original = "<?php\n"
                . "/* BEGIN SHIELD-X DISABLE_WP_CRON */\n"
                . "define( 'DISABLE_WP_CRON', true );\n"
                . "/* END SHIELD-X DISABLE_WP_CRON */\n"
                . "/* That's all, stop editing! Happy publishing. */\n";
            file_put_contents($config, $original);

            add_filter('shieldx_scheduler_wp_config_candidates', static function (array $candidates) use ($config): array {
                unset($candidates);

                return [$config];
            });
            add_filter('shieldx_scheduler_write_wp_config', static function ($value, string $path) use ($config): bool {
                unset($value);
                if ($path === $config) {
                    file_put_contents($path, "<?php\n// partial write reported as success\n");

                    return true;
                }

                return false;
            }, 10, 2);

            $plugin = new SchedulerPlugin($storage);
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'setWpCronDisabled');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            try {
                $result = $method->invoke($plugin, false);

                self::assertFalse((bool) ($result['ok'] ?? true));
                self::assertSame($original, (string) file_get_contents($config));
                self::assertStringContainsString('previous contents were restored', (string) ($result['message'] ?? ''));
            } finally {
                unset($GLOBALS['shieldx_test_filter_callbacks']['shieldx_scheduler_write_wp_config']);
                @unlink($config);
                $storage->remove();
                FileStorage::clearRuntimeCache();
            }
        }

        public function testBackupRotationFailureKeepsTheFreshWpConfigBackup(): void
        {
            $config = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-');
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scheduler-rotation-' . bin2hex(random_bytes(6)));
            if ($config === false) {
                self::fail('Could not create temporary wp-config fixture.');
            }

            file_put_contents($config, "<?php\n/* That's all, stop editing! Happy publishing. */\n");
            add_filter('shieldx_scheduler_wp_config_candidates', static function (array $candidates) use ($config): array {
                unset($candidates);

                return [$config];
            });

            $plugin = new SchedulerPlugin($storage);
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'setWpCronDisabled');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            try {
                foreach ([true, false, true] as $disabled) {
                    $result = $method->invoke($plugin, $disabled);
                    self::assertTrue((bool) ($result['ok'] ?? false));
                }

                $before = glob($storage->baseDir() . '/addons/shieldx-scheduler/wp-config-backups/wp-config-*.bak') ?: [];
                $contentsBeforeWrite = (string) file_get_contents($config);
                add_filter('shieldx_scheduler_delete_wp_config_backup', static function (): bool {
                    return false;
                });

                $result = $method->invoke($plugin, false);
                $after = glob($storage->baseDir() . '/addons/shieldx-scheduler/wp-config-backups/wp-config-*.bak') ?: [];
                $fresh = array_values(array_diff($after, $before));

                self::assertTrue((bool) ($result['ok'] ?? false));
                self::assertCount(1, $fresh);
                self::assertFileExists((string) $fresh[0]);
                self::assertSame($contentsBeforeWrite, (string) file_get_contents((string) $fresh[0]));
                self::assertStringContainsString('cleanup of older backups failed', (string) ($result['message'] ?? ''));
            } finally {
                unset($GLOBALS['shieldx_test_filter_callbacks']['shieldx_scheduler_delete_wp_config_backup']);
                @unlink($config);
                $storage->remove();
                FileStorage::clearRuntimeCache();
            }
        }

        public function testSavingNonCustomCadenceRetainsTheStoredCustomInterval(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php');

            self::assertStringContainsString('$this->savedCustomIntervalMinutes($taskId, $task)', $source);
            self::assertStringContainsString('$recurrence === \'custom\'', $source);
        }

        public function testSetupWizardListsTheSystemCronEntryOnceAndLocalizesCustomCadence(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php');

            self::assertSame(1, substr_count($source, "<?php echo esc_html__('System cron entry', 'xerotact-shield-x-security'); ?>"));
            self::assertStringContainsString("__('Every %d minutes', 'xerotact-shield-x-security')", $source);
            self::assertStringNotContainsString('private function escTextarea(', $source);
        }

        public function testUninstallRemovesOnlyTheManagedWpCronBlock(): void
        {
            $config = tempnam(sys_get_temp_dir(), 'shieldx-wp-config-');
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scheduler-uninstall-' . bin2hex(random_bytes(6)));
            if ($config === false) {
                self::fail('Could not create temporary wp-config fixture.');
            }

            file_put_contents(
                $config,
                "<?php\n"
                . "/* BEGIN SHIELD-X DISABLE_WP_CRON */\n"
                . "define( 'DISABLE_WP_CRON', true );\n"
                . "/* END SHIELD-X DISABLE_WP_CRON */\n"
                . "/* That's all, stop editing! Happy publishing. */\n"
            );
            add_filter('shieldx_scheduler_wp_config_candidates', static function (array $candidates) use ($config): array {
                unset($candidates);

                return [$config];
            });
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return ['exec' => false, 'shell_exec' => false, 'system' => false];
            });
            add_filter('shieldx_scheduler_crontab_path', static function (): string {
                return '';
            });

            $plugin = new SchedulerPlugin($storage);
            try {
                $plugin->uninstall(['id' => SchedulerPlugin::ID]);
                $updated = (string) file_get_contents($config);

                self::assertStringNotContainsString('BEGIN SHIELD-X DISABLE_WP_CRON', $updated);
                self::assertStringNotContainsString('DISABLE_WP_CRON', $updated);
                self::assertStringContainsString("/* That's all, stop editing!", $updated);
            } finally {
                @unlink($config);
                $storage->remove();
                FileStorage::clearRuntimeCache();
            }
        }

        public function testManagedSystemCrontabBlockReplacesPriorShieldXEntry(): void
        {
            $plugin = new SchedulerPlugin();
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'managedCrontabContents');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $updated = (string) $method->invoke(
                $plugin,
                "MAILTO=admin@example.com\n"
                    . "# BEGIN SHIELD-X Scheduler\n"
                    . "*/10 * * * * cd /old && php wp-cron.php\n"
                    . "# END SHIELD-X Scheduler\n"
                    . "*/5 * * * * cd /new && /usr/local/bin/php /new/wp-cron.php >/dev/null 2>&1\n",
                '*/5 * * * * cd /new && /usr/local/bin/php /new/wp-cron.php >/dev/null 2>&1'
            );

            self::assertStringContainsString("MAILTO=admin@example.com\n# BEGIN SHIELD-X Scheduler\n", $updated);
            self::assertSame(1, substr_count($updated, '# BEGIN SHIELD-X Scheduler'));
            self::assertSame(1, substr_count($updated, '*/5 * * * * cd /new && /usr/local/bin/php /new/wp-cron.php >/dev/null 2>&1'));
            self::assertStringNotContainsString('/old', $updated);
        }

        public function testManagedSystemCrontabRemovesDuplicateSiteCronLines(): void
        {
            $plugin = new SchedulerPlugin();
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'managedCrontabContents');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $cronLine = '*/5 * * * * cd /var/www/html && /usr/local/bin/php /var/www/html/wp-cron.php >/dev/null 2>&1';
            $updated = (string) $method->invoke(
                $plugin,
                "MAILTO=admin@example.com\n"
                    . "*/10 * * * * cd /var/www/html && php /var/www/html/wp-cron.php\n"
                    . $cronLine . "\n",
                $cronLine,
                '/var/www/html/wp-cron.php'
            );

            self::assertStringContainsString('MAILTO=admin@example.com', $updated);
            self::assertSame(1, substr_count($updated, '# BEGIN SHIELD-X Scheduler'));
            self::assertSame(1, substr_count($updated, '/var/www/html/wp-cron.php'));
        }

        public function testManagedSystemCrontabRemovalPreservesUnmarkedEntries(): void
        {
            $plugin = new SchedulerPlugin();
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'withoutManagedSystemCronBlock');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $unmarked = '*/10 * * * * /usr/bin/php /var/www/html/wp-cron.php >/dev/null 2>&1';
            $updated = (string) $method->invoke(
                $plugin,
                "MAILTO=admin@example.com\n"
                    . "# BEGIN SHIELD-X Scheduler\n"
                    . "*/5 * * * * /usr/bin/php /var/www/html/wp-cron.php >/dev/null 2>&1\n"
                    . "# END SHIELD-X Scheduler\n"
                    . $unmarked
            );

            self::assertStringContainsString('MAILTO=admin@example.com', $updated);
            self::assertStringContainsString($unmarked, $updated);
            self::assertStringNotContainsString('# BEGIN SHIELD-X Scheduler', $updated);
            self::assertStringNotContainsString('# END SHIELD-X Scheduler', $updated);
        }

        public function testReconciliationUsesDefinitionsWithoutDisplayProviders(): void
        {
            $plugin = new SchedulerPlugin();
            $plugin->boot();
            $displayCalls = 0;

            add_filter(SchedulerBridge::TASKS_FILTER, static function (array $tasks): array {
                $tasks[] = [
                    'id' => 'core.test.task',
                    'hook' => 'shieldx_test_task',
                    'enabled' => true,
                    'recurrence' => 'hourly',
                    'custom_interval_minutes' => 60,
                ];

                return $tasks;
            });
            add_filter(SchedulerBridge::TASK_DISPLAY_FILTER, static function (array $tasks) use (&$displayCalls): array {
                $displayCalls++;

                return $tasks;
            });
            $GLOBALS['shieldx_test_cron_events'] = [];
            $GLOBALS['shieldx_test_cron_mutations'] = [];

            $plugin->ensureScheduled();

            self::assertSame(0, $displayCalls);
            self::assertNotFalse(wp_next_scheduled('shieldx_test_task'));
            self::assertNotFalse(wp_next_scheduled(SchedulerBridge::SELF_HEAL_ACTION));

            SchedulerBridge::tasksForDisplay();

            self::assertSame(1, $displayCalls);
        }

        public function testRenderPageSelfHealsMissingSchedulesBeforeDisplay(): void
        {
            $plugin = new SchedulerPlugin();
            $plugin->boot();

            add_filter(SchedulerBridge::TASKS_FILTER, static function (array $tasks): array {
                $tasks[] = [
                    'id' => 'core.test.render_heal',
                    'hook' => 'shieldx_test_render_heal',
                    'enabled' => true,
                    'recurrence' => 'hourly',
                    'custom_interval_minutes' => 60,
                ];

                return $tasks;
            });
            $GLOBALS['shieldx_test_cron_events'] = [];
            $GLOBALS['shieldx_test_cron_mutations'] = [];

            ob_start();
            $plugin->renderPage();
            ob_end_clean();

            self::assertNotFalse(wp_next_scheduled('shieldx_test_render_heal'));
            self::assertNotFalse(wp_next_scheduled(SchedulerBridge::SELF_HEAL_ACTION));
        }

        public function testSelfHealIsThrottledAfterOneReconciliation(): void
        {
            $plugin = new SchedulerPlugin();
            $plugin->boot();
            $taskCalls = 0;
            add_filter(SchedulerBridge::TASKS_FILTER, static function (array $tasks) use (&$taskCalls): array {
                $taskCalls++;
                $tasks[] = [
                    'id' => 'core.test.self_heal',
                    'hook' => 'shieldx_test_self_heal',
                    'enabled' => true,
                    'recurrence' => 'hourly',
                    'custom_interval_minutes' => 60,
                ];

                return $tasks;
            });

            $plugin->ensureScheduled();
            $beforeSelfHeal = $taskCalls;

            SchedulerBridge::selfHeal();
            $afterFirstSelfHeal = $taskCalls;
            SchedulerBridge::selfHeal();

            self::assertSame($beforeSelfHeal + 1, $afterFirstSelfHeal);
            self::assertSame($afterFirstSelfHeal, $taskCalls);
        }

        public function testSystemCronConfigurationDoesNotEnableInlineWork(): void
        {
            if (!defined('DISABLE_WP_CRON')) {
                define('DISABLE_WP_CRON', true);
            }
            $plugin = new SchedulerPlugin();
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'shouldRunDueTasksOnLoad');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            self::assertFalse($method->invoke($plugin));
        }

        public function testDueSchedulerTaskRunsOnNextRequestCatchUp(): void
        {
            $plugin = new SchedulerPlugin();
            $plugin->boot();
            $runs = 0;
            add_filter('shieldx_scheduler_inline_catch_up', static function (): bool {
                return true;
            });
            add_filter(SchedulerBridge::TASKS_FILTER, static function (array $tasks) use (&$runs): array {
                $tasks[] = [
                    'id' => 'core.test.due_task',
                    'hook' => 'shieldx_test_due_task',
                    'enabled' => true,
                    'recurrence' => 'hourly',
                    'custom_interval_minutes' => 60,
                    'run_callback' => static function (string $taskId) use (&$runs): void {
                        if ($taskId === 'core.test.due_task') {
                            $runs++;
                        }
                    },
                ];

                return $tasks;
            });

            wp_schedule_event(time() - 60, 'hourly', 'shieldx_test_due_task');

            $plugin->maybeRunDueTasksOnLoad();

            self::assertSame(1, $runs);
            self::assertGreaterThan(time(), wp_next_scheduled('shieldx_test_due_task'));
        }

        public function testProcessFunctionStatusRequiresStrictBooleanFilterValues(): void
        {
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => '1',
                    'shell_exec' => 1,
                    'system' => false,
                ];
            });

            $plugin = new SchedulerPlugin();
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'processFunctionStatus');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $status = $method->invoke($plugin);

            self::assertSame([
                'exec' => false,
                'shell_exec' => false,
                'system' => false,
            ], $status);
        }

        public function testRunShellCommandCapsCapturedOutput(): void
        {
            add_filter('shieldx_scheduler_process_functions_status', static function (): array {
                return [
                    'exec' => true,
                    'shell_exec' => false,
                    'system' => false,
                ];
            });

            $plugin = new SchedulerPlugin();
            $method = new \ReflectionMethod(SchedulerPlugin::class, 'runShellCommand');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $command = escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('echo str_repeat("A", 70000);');
            $result = $method->invoke($plugin, $command);

            self::assertSame(65536, strlen((string) ($result['output'] ?? '')));
            self::assertSame(0, (int) ($result['exit_code'] ?? 1));
        }

        public function testSchedulerDeactivationRestoresCoreFallbacks(): void
        {
            $plugin = new SchedulerPlugin();
            $plugin->boot();
            $GLOBALS['shieldx_test_cron_events'] = [];

            $plugin->deactivate(['id' => SchedulerPlugin::ID]);

            self::assertNotFalse(wp_next_scheduled('shieldx_hourly_maintenance'));
            self::assertNotFalse(wp_next_scheduled('shieldx_temp_cleanup'));
            self::assertFalse(wp_next_scheduled(SchedulerBridge::SELF_HEAL_ACTION));
        }
    }
}
