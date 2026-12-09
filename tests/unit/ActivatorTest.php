<?php

declare(strict_types=1);

namespace {
    if (!function_exists('esc_url')) {
        function esc_url($url): string { return htmlspecialchars((string) $url, ENT_QUOTES); }
    }
    if (!defined('SHIELDX_VERSION')) {
        define('SHIELDX_VERSION', '1.0.4');
    }

    if (!defined('SHIELDX_ADDON_API_VERSION')) {
        define('SHIELDX_ADDON_API_VERSION', 1);
    }

    if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
        define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
    }

    if (!defined('SHIELDX_PLUGIN_DIR')) {
        define('SHIELDX_PLUGIN_DIR', sys_get_temp_dir() . '/shieldx-activator-plugin/');
    }

}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\Activator;
    use ShieldX\Core\AddonRegistry;
    use ShieldX\Core\Deactivator;
    use ShieldX\Core\NotificationManager;
    use ShieldX\Core\RequestCache;
    use ShieldX\Core\SchedulerBridge;
    use ShieldX\Licensing\LicenseSettings;
    use ShieldX\Security\UserProfiler;

    final class ActivatorTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_action_callbacks'] = [];
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_actions'] = [];
            $GLOBALS['shieldx_test_options'] = [
                LicenseSettings::OPTION_NAME => [
                    'status' => LicenseSettings::STATUS_ACTIVE,
                    'license_key' => LicenseSettings::protectLicenseKey('SX-TEST-ACTIVATOR-1234'),
                    'license_key_mask' => LicenseSettings::maskLicenseKey('SX-TEST-ACTIVATOR-1234'),
                ],
                $this->deferredOptionName() => '1',
            ];
            $GLOBALS['shieldx_test_deactivated_plugins'] = [];
            $GLOBALS['shieldx_test_cron_events'] = [];
            $GLOBALS['shieldx_test_cron_mutations'] = [];

            $this->resetRegistryRuntime();
            $this->ensureAddonDirectories();
        }

        protected function tearDown(): void
        {
            unset(
                $GLOBALS['shieldx_test_action_callbacks'],
                $GLOBALS['shieldx_test_filter_callbacks'],
                $GLOBALS['shieldx_test_actions'],
                $GLOBALS['shieldx_test_options'],
                $GLOBALS['shieldx_test_deactivated_plugins'],
                $GLOBALS['shieldx_test_cron_events'],
                $GLOBALS['shieldx_test_cron_mutations']
            );

            $this->resetRegistryRuntime();
            $this->removePath(SHIELDX_PLUGIN_DIR . 'addons/shieldx-deactivation-test');
        }

        public function testActivationSchedulesDailyScans(): void
        {
            Activator::activate();
            $settings = \ShieldX\Scanner\ScheduledScanSettings::fromWordPress();
            foreach ($settings->sections() as $type => $section) {
                self::assertSame('daily', wp_get_schedule(\ShieldX\Scanner\ScheduledScanRunner::HOOK, [$type]));
                self::assertTrue($section['enabled']);
                self::assertSame('daily', $section['recurrence']);
            }
        }

        public function testSetupPendingNoticeShownUntilSetupRuns(): void
        {
            Activator::activate();
            self::assertTrue((bool) get_option('shieldx_setup_pending'));
            $GLOBALS['shieldx_test_current_user_can'] = true;
            ob_start();
            Activator::renderSetupNotice();
            self::assertStringContainsString('page=shield-x-setup', ob_get_clean());
            delete_option('shieldx_setup_pending');
            ob_start();
            Activator::renderSetupNotice();
            self::assertSame('', ob_get_clean());
        }

        public function testDeferredActivationTasksRunOnceFromQueuedOption(): void
        {
            $activated = 0;
            $refreshed = 0;

            add_filter('shieldx_addons', static function (array $addons): array {
                $manifest = [
                    'id' => 'shieldx-activator-test',
                    'name' => 'SHIELD-X Activator Test',
                    'version' => '1.0.0',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'activity',
                ];
                $manifest['signature'] = AddonRegistry::signManifest($manifest);
                $addons[] = $manifest;

                return $addons;
            });
            add_action('shieldx_addon_activated', static function (array $manifest) use (&$activated): void {
                if ((string) ($manifest['id'] ?? '') === 'shieldx-activator-test') {
                    $activated++;
                }
            });
            add_action(SchedulerBridge::REFRESH_ACTION, static function () use (&$refreshed): void {
                $refreshed++;
            });

            Activator::runDeferredActivationTasks();

            self::assertSame(1, $activated);
            self::assertSame(1, $refreshed);
            self::assertArrayNotHasKey($this->deferredOptionName(), $GLOBALS['shieldx_test_options']);
            self::assertNotFalse(wp_next_scheduled('shieldx_hourly_maintenance'));
            self::assertNotFalse(wp_next_scheduled('shieldx_temp_cleanup'));

            Activator::runDeferredActivationTasks();

            self::assertSame(1, $activated);
            self::assertSame(1, $refreshed);
        }

        public function testDeactivationDispatchesBundledModuleLifecycleWithoutDisablingModules(): void
        {
            $addonId = 'shieldx-deactivation-test';
            $addonDir = (string) SHIELDX_PLUGIN_DIR . 'addons/' . $addonId;
            if (!is_dir($addonDir)) {
                mkdir($addonDir, 0777, true);
            }
            file_put_contents($addonDir . '/addon.php', <<<'PHP'
<?php
add_filter('shieldx_addons', static function (array $addons): array {
    $manifest = [
        'id' => 'shieldx-deactivation-test',
        'name' => 'SHIELD-X Deactivation Test',
        'version' => '1.0.0',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'activity',
    ];
    $manifest['signature'] = \ShieldX\Core\AddonRegistry::signManifest($manifest);
    $addons[] = $manifest;

    return $addons;
});
PHP);

            $deactivated = 0;
            add_action('shieldx_addon_deactivated', static function (array $manifest) use (&$deactivated, $addonId): void {
                if ((string) ($manifest['id'] ?? '') === $addonId) {
                    $deactivated++;
                }
            });

            self::assertArrayHasKey($addonId, AddonRegistry::fromWordPress()->manifests());

            Deactivator::deactivate();

            self::assertSame(1, $deactivated);
            self::assertNotContains($addonId, AddonRegistry::fromWordPress()->disabledIds());
            self::assertSame([], $GLOBALS['shieldx_test_deactivated_plugins']);

            $GLOBALS['shieldx_test_filter_callbacks']['shieldx_addons'] = [];
            $this->resetRegistryRuntime();

            self::assertFileExists($addonDir . '/addon.php');
            self::assertNotContains($addonId, AddonRegistry::fromWordPress()->disabledIds());
        }

        public function testDeactivationClearsCoreNotificationAndProfilerCron(): void
        {
            Deactivator::deactivate();

            $clearedHooks = array_map(static function (array $mutation): string {
                return (string) ($mutation['hook'] ?? '');
            }, (array) ($GLOBALS['shieldx_test_cron_mutations'] ?? []));

            self::assertContains(NotificationManager::DIGEST_CRON_HOOK, $clearedHooks);
            self::assertContains(UserProfiler::CLEANUP_CRON_HOOK, $clearedHooks);
        }

        private function deferredOptionName(): string
        {
            $reflection = new \ReflectionClass(Activator::class);

            return (string) $reflection->getConstant('DEFERRED_TASKS_OPTION');
        }

        private function ensureAddonDirectories(): void
        {
            foreach ([SHIELDX_PLUGIN_DIR . 'addons'] as $directory) {
                if (!is_dir($directory)) {
                    mkdir($directory, 0777, true);
                }
            }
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
            if (!is_array($items)) {
                return;
            }

            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }

                $this->removePath(rtrim($path, '/\\') . DIRECTORY_SEPARATOR . $item);
            }

            rmdir($path);
        }

        private function resetRegistryRuntime(): void
        {
            RequestCache::forget(AddonRegistry::class);
            RequestCache::forget(LicenseSettings::class);
            foreach (['discovered', 'loaded', 'loadedSources'] as $propertyName) {
                $property = new \ReflectionProperty(AddonRegistry::class, $propertyName);
                if (PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue(null, $propertyName === 'discovered' ? false : []);
            }
        }
    }
}
