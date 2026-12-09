<?php

declare(strict_types=1);

namespace {
    if (!function_exists('wp_doing_ajax')) {
        function wp_doing_ajax(): bool
        {
            return defined('DOING_AJAX') && DOING_AJAX;
        }
    }

    if (!function_exists('get_site_transient')) {
        function get_site_transient($name)
        {
            return $GLOBALS['shieldx_test_site_transients'][$name] ?? false;
        }
    }
    if (!function_exists('get_option')) {
        function get_option($name, $default = false)
        {
            return $GLOBALS['shieldx_test_options'][$name] ?? $default;
        }
    }

    if (!function_exists('update_option')) {
        function update_option($name, $value, $autoload = null): bool
        {
            $GLOBALS['shieldx_test_options'][$name] = $value;

            return true;
        }
    }

    if (!function_exists('delete_option')) {
        function delete_option($name): bool
        {
            unset($GLOBALS['shieldx_test_options'][$name]);

            return true;
        }
    }

    if (!function_exists('current_time')) {
        function current_time($type, $gmt = false): string
        {
            return gmdate('Y-m-d H:i:s');
        }
    }

    if (!function_exists('site_url')) {
        function site_url(): string
        {
            return 'https://example.test';
        }
    }

    if (!function_exists('wp_mkdir_p')) {
        function wp_mkdir_p($path): bool
        {
            return is_dir($path) || mkdir($path, 0755, true);
        }
    }

    if (!function_exists('get_current_screen')) {
        function get_current_screen()
        {
            return (object) ['id' => (string) ($GLOBALS['shieldx_test_screen_id'] ?? '')];
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\RequestCache;
    use ShieldX\Core\UpdateCoordinator;
    use ShieldX\Maintenance\RestorePointSettings;
    use ShieldX\Security\Lockdown;
    use ShieldX\Security\LockdownSettings;
    use ShieldX\Storage\FileStorage;

    final class UpdateCoordinatorTest extends TestCase
    {
        /** @var string */
        private $rootDir;

        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $GLOBALS['shieldx_test_valid_nonces'] = [
                'shieldx_test_lockdown_apply' => 'valid-lockdown-nonce',
            ];
            $this->rootDir = sys_get_temp_dir() . '/shieldx-update-test-' . bin2hex(random_bytes(6));
            $this->makeDirectory($this->rootDir . '/wp-content/plugins/demo');
            $this->makeDirectory($this->rootDir . '/wp-content/uploads');
            file_put_contents($this->rootDir . '/wp-config.php', "<?php\n");
            file_put_contents($this->rootDir . '/.htaccess', "# rules\n");
            file_put_contents($this->rootDir . '/index.php', "<?php\n");
            file_put_contents($this->rootDir . '/wp-content/plugins/demo/demo.php', "original plugin\n");
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
            $this->removePath($this->rootDir);
        }

        public function testPreInstallBlocksAnUnverifiedPackageForAnInstalledPlugin(): void
        {
            $coordinator = $this->coordinator(new LockdownSettings());

            $response = $coordinator->beforeInstall('ok', $this->pluginHookExtra());
            $status = UpdateCoordinator::status();

            self::assertInstanceOf(\WP_Error::class, $response);
            self::assertSame('shieldx_update_target_unavailable', $response->get_error_code());
            self::assertFalse($status['active']);
            self::assertSame('', $status['restore_id']);
            self::assertSame([], glob($this->rootDir . '/wp-content/uploads/.shield-x/restore-points/restore-*'));
        }

        public function testPluginPolicyAllowsUnattendedUpdatesAndCanBeEnabledAgain(): void
        {
            $coordinator = $this->coordinator(new LockdownSettings());
            $GLOBALS['shieldx_test_options'][UpdateCoordinator::PLUGIN_BACKUP_OPTION] = '0';
            $GLOBALS['shieldx_test_current_user_can'] = false;
            self::assertInstanceOf(\WP_Error::class, $coordinator->beforeInstall('ok', ['type' => 'theme', 'action' => 'update', 'theme' => 'demo']));
            self::assertSame('ok', $coordinator->beforeInstall('ok', $this->pluginHookExtra()));
            self::assertSame('disabled', UpdateCoordinator::status()['restore_status']);
            $GLOBALS['shieldx_test_options'][UpdateCoordinator::PLUGIN_BACKUP_OPTION] = '1';
            self::assertInstanceOf(\WP_Error::class, $coordinator->beforeInstall('ok', $this->pluginHookExtra()));
        }

        public function testManualBackupChoiceRequiresPermissionAndMatchesPluginAndVersion(): void
        {
            $coordinator = $this->coordinator(new LockdownSettings());
            $hook = $this->pluginHookExtra();
            $offer = (object) ['new_version' => '2.0'];
            $GLOBALS['shieldx_test_site_transients']['update_plugins'] = (object) ['response' => [
                $hook['plugin'] => $offer, 'other/plugin.php' => $offer,
            ]];
            $GLOBALS['shieldx_test_valid_nonces']['shieldx_skip_backup_demo/demo.php:2.0'] = 'fixture-choice';
            $_GET['shieldx_skip_backup'] = 'fixture-choice';
            try {
                $GLOBALS['shieldx_test_current_user_can'] = false;
                self::assertInstanceOf(\WP_Error::class, $coordinator->beforeInstall('ok', $hook));
                $GLOBALS['shieldx_test_current_user_can'] = true;
                self::assertInstanceOf(\WP_Error::class, $coordinator->beforeInstall('ok', array_merge($hook, ['plugin' => 'other/plugin.php'])));
                $offer->new_version = '2.1';
                self::assertInstanceOf(\WP_Error::class, $coordinator->beforeInstall('ok', $hook));
                $offer->new_version = '2.0';
                self::assertSame('ok', $coordinator->beforeInstall('ok', $hook));
                self::assertSame('disabled', UpdateCoordinator::status()['restore_status']);
            } finally {
                unset($_GET['shieldx_skip_backup'], $GLOBALS['shieldx_test_site_transients']['update_plugins']);
            }
        }

        public function testUpdaterLeavesUnrelatedActionsAlone(): void
        {
            $coordinator = new UpdateCoordinator($this->lockdown(new LockdownSettings()));
            self::assertSame('ok', $coordinator->beforeInstall('ok', ['type' => 'plugin', 'action' => 'delete']));
            self::assertSame([], $GLOBALS['shieldx_test_options']);
        }

        public function testBulkInstallerCoordinatesEachComponentWithAutomaticBackupsDisabled(): void
        {
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $lockdown = $this->lockdown(new LockdownSettings([
                'enabled' => true,
                'policy' => ['no_exec_enabled' => true],
            ]));
            self::assertTrue($lockdown->apply(null, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce')['ok']);
            $coordinator = $this->coordinatorFromLockdown($lockdown);
            $extra = ['plugin' => 'demo/demo.php', 'temp_backup' => ['dir' => 'plugins']];
            self::assertSame('ok', $coordinator->beforeInstall('ok', $extra));
            self::assertSame('update:plugin:demo/demo.php', UpdateCoordinator::status()['operation']);
            self::assertSame('disabled', UpdateCoordinator::status()['restore_status']);
            self::assertTrue(UpdateCoordinator::status()['active']);
            $coordinator->afterInstall('ok', $extra, ['destination_name' => 'demo']);

            file_put_contents($this->rootDir . '/wp-content/plugins/extra.php', "another plugin\n");
            $second = ['plugin' => 'extra.php', 'temp_backup' => ['dir' => 'plugins']];
            self::assertSame('ok', $coordinator->beforeInstall('ok', $second));
            self::assertSame('update:plugin:extra.php', UpdateCoordinator::status()['operation']);
            self::assertSame('', UpdateCoordinator::status()['restore_id']);
            self::assertTrue(UpdateCoordinator::status()['active']);

            $coordinator->afterProcessComplete(null, ['type' => 'plugin', 'action' => 'update', 'bulk' => true, 'plugins' => ['demo/demo.php', 'extra.php']]);
            self::assertFalse(UpdateCoordinator::status()['active']);
            self::assertSame('enabled', UpdateCoordinator::status()['resume_status']);
        }

        /** @runInSeparateProcess */
        public function testExperimentalUpdateStopsBeforeBackupOrMutationWhenTargetedCaptureUnavailable(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => true];
            $GLOBALS['shieldx_test_options']['shieldx_update_coordination'] = ['active' => true];
            $before = $GLOBALS['shieldx_test_options'];
            $coordinator = new UpdateCoordinator($this->lockdown(new LockdownSettings()));
            foreach ([$this->pluginHookExtra(), ['type' => 'core', 'action' => 'update'], ['action' => 'update'], []] as $metadata) {
                $response = $coordinator->beforeInstall('ok', $metadata);
                self::assertNotSame('ok', $response);
            }
            self::assertSame($before, $GLOBALS['shieldx_test_options']);
            self::assertSame("original plugin\n", file_get_contents($this->rootDir . '/wp-content/plugins/demo/demo.php'));
        }

        /** @runInSeparateProcess */
        public function testExperimentalUpdateHonorsDisabledAutomaticBackupWithoutCreatingOne(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $coordinator = new UpdateCoordinator($this->lockdown(new LockdownSettings()));
            self::assertSame('ok', $coordinator->beforeInstall('ok', $this->pluginHookExtra()));
            $status = UpdateCoordinator::status();
            self::assertSame('disabled', $status['restore_status']);
            self::assertStringContainsString('No automatic backup was made', $status['restore_message']);
            self::assertStringContainsString('database migrations', $status['restore_message']);
            $GLOBALS['shieldx_test_screen_id'] = 'plugins';
            ob_start();
            $coordinator->showUpdateBackupNotice();
            $notice = (string) ob_get_clean();
            self::assertStringContainsString('will skip the pre-update backup', $notice);
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => true];
            ob_start();
            $coordinator->showUpdateBackupNotice();
            self::assertStringContainsString('exclude database changes made by third-party plugins and themes', (string) ob_get_clean());
            $GLOBALS['shieldx_test_screen_id'] = 'dashboard';
            ob_start();
            $coordinator->showUpdateBackupNotice();
            self::assertSame('', (string) ob_get_clean());
            unset($GLOBALS['shieldx_test_screen_id']);
        }

        public function testAnUnverifiedInstallCannotFallBackToASiteBackup(): void
        {
            $coordinator = $this->coordinator(new LockdownSettings());
            $result = $coordinator->beforeInstall('ok', ['type' => 'plugin', 'action' => 'install']);
            self::assertInstanceOf(\WP_Error::class, $result);
            self::assertSame('shieldx_update_target_unavailable', $result->get_error_code());
            self::assertSame([], glob($this->rootDir . '/wp-content/uploads/.shield-x/restore-points/restore-*'));
        }

        public function testUnknownPluginUpdateTargetCannotFallBackToCriticalFiles(): void
        {
            $coordinator = $this->coordinator(new LockdownSettings());
            $result = $coordinator->beforeInstall('ok', ['type' => 'plugin', 'action' => 'update', 'plugin' => 'missing/missing.php']);
            self::assertInstanceOf(\WP_Error::class, $result);
            self::assertStringContainsString('update target', $result->get_error_message());
            self::assertSame([], glob($this->rootDir . '/wp-content/uploads/.shield-x/restore-points/restore-*'));
        }

        public function testStandalonePluginOmitsNativeDirectoryRollbackOnlyForThatPackage(): void
        {
            $coordinator = new UpdateCoordinator($this->lockdown(new LockdownSettings()));
            $temp = ['slug' => '.', 'dir' => 'plugins', 'src' => $this->rootDir . '/wp-content/plugins'];
            $single = ['hook_extra' => ['plugin' => 'standalone.php', 'temp_backup' => $temp]];
            self::assertSame(['hook_extra' => ['plugin' => 'standalone.php']], $coordinator->rememberPackageOptions($single));
            $directory = ['hook_extra' => ['plugin' => 'demo/demo.php', 'temp_backup' => array_replace($temp, ['slug' => 'demo'])]];
            self::assertSame($directory, $coordinator->rememberPackageOptions($directory));
        }

        public function testPluginUpdateWithDisabledBackupDoesNotCheckOrSnapshotItsTarget(): void
        {
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $coordinator = new UpdateCoordinator($this->lockdown(new LockdownSettings()));

            self::assertSame('ok', $coordinator->beforeInstall('ok', ['type' => 'plugin', 'action' => 'update', 'plugin' => 'missing/missing.php']));
            self::assertSame('disabled', UpdateCoordinator::status()['restore_status']);
            self::assertSame([], glob($this->rootDir . '/wp-content/uploads/.shield-x/restore-points/restore-*'));
        }

        public function testFailedUpdateReappliesLockdownWhenAutomaticBackupsAreDisabled(): void
        {
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $settings = new LockdownSettings([
                'enabled' => true,
                'policy' => [
                    'read_only_enabled' => false,
                    'no_exec_enabled' => true,
                    'directory_index_off' => true,
                    'disable_file_mods' => false,
                    'allowlist' => [],
                ],
            ]);
            $lockdown = $this->lockdown($settings);
            self::assertTrue($lockdown->apply(null, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce')['ok']);
            self::assertFileExists($lockdown->manifestPath());
            self::assertFileExists($this->rootDir . '/wp-content/uploads/.htaccess');

            $coordinator = $this->coordinatorFromLockdown($lockdown);

            $coordinator->beforeInstall('ok', $this->pluginHookExtra());
            self::assertFileDoesNotExist($lockdown->manifestPath());
            self::assertFileDoesNotExist($this->rootDir . '/wp-content/uploads/.htaccess');

            file_put_contents($this->rootDir . '/wp-content/plugins/demo/demo.php', "broken update\n");
            $coordinator->afterInstall('ok', $this->pluginHookExtra(), false);
            $status = UpdateCoordinator::status();

            self::assertSame("broken update\n", file_get_contents($this->rootDir . '/wp-content/plugins/demo/demo.php'));
            self::assertFalse($status['active']);
            self::assertSame('disabled', $status['restore_status']);
            self::assertSame('', $status['rollback_at']);
            self::assertSame('post_install_error', $status['last_event']);
            self::assertSame('enabled', $status['resume_status']);
            self::assertFileExists($lockdown->manifestPath());
            self::assertFileExists($this->rootDir . '/wp-content/uploads/.htaccess');
        }

        public function testFailedHookWithoutAnOwnedSnapshotCannotRestoreAnEarlierUpdate(): void
        {
            file_put_contents($this->rootDir . '/wp-content/plugins/demo/demo.php', "later plugin edit\n");

            $second = $this->coordinator(new LockdownSettings());
            $second->afterInstall('ok', $this->pluginHookExtra(), false);

            self::assertSame("later plugin edit\n", file_get_contents($this->rootDir . '/wp-content/plugins/demo/demo.php'));
        }

        public function testSuccessfulUpdateSuspendsAndResumesLockdownWithoutRollback(): void
        {
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $settings = new LockdownSettings([
                'enabled' => true,
                'policy' => [
                    'read_only_enabled' => false,
                    'no_exec_enabled' => true,
                    'directory_index_off' => true,
                    'disable_file_mods' => false,
                    'allowlist' => [],
                ],
            ]);
            $lockdown = $this->lockdown($settings);
            self::assertTrue($lockdown->apply(null, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce')['ok']);
            self::assertFileExists($lockdown->manifestPath());
            self::assertFileExists($this->rootDir . '/wp-content/uploads/.htaccess');

            $coordinator = $this->coordinatorFromLockdown($lockdown);
            $coordinator->beforeInstall('ok', $this->pluginHookExtra());

            $suspended = UpdateCoordinator::status();
            self::assertTrue($suspended['active']);
            self::assertSame('suspended', $suspended['last_event']);
            self::assertSame('disabled', $suspended['restore_status']);
            self::assertFileDoesNotExist($lockdown->manifestPath());
            self::assertFileDoesNotExist($this->rootDir . '/wp-content/uploads/.htaccess');

            $otherRequest = $this->coordinatorFromLockdown($lockdown);
            $otherRequest->afterProcessComplete(null, $this->pluginHookExtra());
            self::assertTrue(UpdateCoordinator::status()['active']);
            self::assertFileDoesNotExist($lockdown->manifestPath());

            file_put_contents($this->rootDir . '/wp-content/plugins/demo/demo.php', "updated plugin\n");
            $coordinator->afterProcessComplete(null, $this->pluginHookExtra());
            $status = UpdateCoordinator::status();

            self::assertSame("updated plugin\n", file_get_contents($this->rootDir . '/wp-content/plugins/demo/demo.php'));
            self::assertFalse($status['active']);
            self::assertSame('process_complete', $status['last_event']);
            self::assertSame('enabled', $status['resume_status']);
            self::assertSame('disabled', $status['restore_status']);
            self::assertSame('', $status['rollback_at']);
            self::assertFileExists($lockdown->manifestPath());
            self::assertFileExists($this->rootDir . '/wp-content/uploads/.htaccess');
            self::assertStringContainsString('SHIELD-X LOCKDOWN ROOT PROTECT', (string) file_get_contents($this->rootDir . '/.htaccess'));
        }

        public function testSuccessfulShieldXUpdateInvalidatesOnlyTheInstalledPluginDirectory(): void
        {
            if (!function_exists('opcache_invalidate')) {
                self::markTestSkipped('OPcache invalidation is not available in this PHP runtime.');
            }

            $directory = $this->rootDir . '/wp-content/plugins/xerotact-shield-x-security';
            $this->makeDirectory($directory . '/includes');
            file_put_contents($directory . '/shield-x.php', "<?php\n");
            file_put_contents($directory . '/includes/runtime.php', "<?php\n");
            file_put_contents($directory . '/readme.txt', 'not PHP');

            $method = new \ReflectionMethod(UpdateCoordinator::class, 'invalidateUpdatedShieldXPluginCache');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $invalidated = (int) $method->invoke(
                $this->coordinator(new LockdownSettings()),
                [
                    'type' => 'plugin',
                    'action' => 'update',
                    'plugin' => 'xerotact-shield-x-security/shield-x.php',
                ],
                ['destination' => $directory]
            );

            self::assertSame(2, $invalidated);
        }

        public function testSuccessfulShieldXUpdateClearsRequestCacheThroughTheWordPressUpgradeHook(): void
        {
            $directory = $this->rootDir . '/wp-content/plugins/xerotact-shield-x-security';
            $this->makeDirectory($directory);
            file_put_contents($directory . '/shield-x.php', "<?php\n");
            RequestCache::remember('shieldx-update-runtime-test', new \stdClass());
            self::assertInstanceOf(\stdClass::class, RequestCache::get('shieldx-update-runtime-test'));

            $coordinator = $this->coordinator(new LockdownSettings());
            self::assertSame('ok', $coordinator->afterInstall(
                'ok',
                [
                    'type' => 'plugin',
                    'action' => 'update',
                    'plugin' => 'xerotact-shield-x-security/shield-x.php',
                ],
                ['destination' => $directory]
            ));

            self::assertNull(RequestCache::get('shieldx-update-runtime-test'));
        }

        public function testSuccessfulExtensionsCompanionUpdateInvalidatesItsOwnDirectory(): void
        {
            if (!function_exists('opcache_invalidate')) {
                self::markTestSkipped('OPcache invalidation is not available in this PHP runtime.');
            }

            $directory = $this->rootDir . '/wp-content/plugins/xerotact-shield-x-extensions';
            $this->makeDirectory($directory);
            file_put_contents($directory . '/xerotact-shield-x-extensions.php', "<?php\n");

            $method = new \ReflectionMethod(UpdateCoordinator::class, 'invalidateUpdatedShieldXPluginCache');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame(1, (int) $method->invoke(
                $this->coordinator(new LockdownSettings()),
                [
                    'type' => 'plugin',
                    'action' => 'install',
                    'plugin' => 'xerotact-shield-x-extensions/xerotact-shield-x-extensions.php',
                ],
                ['destination' => $directory]
            ));
        }

        public function testNonShieldXPluginUpdateDoesNotInvalidateRuntimeCache(): void
        {
            $directory = $this->rootDir . '/wp-content/plugins/demo';
            $method = new \ReflectionMethod(UpdateCoordinator::class, 'invalidateUpdatedShieldXPluginCache');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame(0, (int) $method->invoke(
                $this->coordinator(new LockdownSettings()),
                [
                    'type' => 'plugin',
                    'action' => 'update',
                    'plugin' => 'demo/demo.php',
                ],
                ['destination' => $directory]
            ));
        }

        private function coordinator(LockdownSettings $settings): UpdateCoordinator
        {
            return $this->coordinatorFromLockdown($this->lockdown($settings));
        }

        private function coordinatorFromLockdown(Lockdown $lockdown): UpdateCoordinator
        {
            return new UpdateCoordinator($lockdown);
        }

        private function lockdown(LockdownSettings $settings): Lockdown
        {
            $storage = new FileStorage($this->rootDir . '/wp-content/uploads/.shield-x');
            $storage->ensure();

            return new Lockdown($storage, $settings, $this->rootDir, $this->rootDir . '/wp-content');
        }

        /**
         * @return array<string,mixed>
         */
        private function pluginHookExtra(): array
        {
            return [
                'type' => 'plugin',
                'action' => 'update',
                'plugin' => 'demo/demo.php',
            ];
        }

        private function makeDirectory(string $path): void
        {
            if (!is_dir($path)) {
                mkdir($path, 0755, true);
            }
        }

        private function removePath(string $path): void
        {
            if (!file_exists($path)) {
                return;
            }

            if (is_file($path) || is_link($path)) {
                @chmod($path, 0644);
                @unlink($path);
                return;
            }

            $items = scandir($path);
            if (!is_array($items)) {
                return;
            }

            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }

                $this->removePath($path . DIRECTORY_SEPARATOR . $item);
            }

            @rmdir($path);
        }
    }

}
