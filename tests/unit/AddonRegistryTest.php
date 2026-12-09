<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_VERSION')) {
        define('SHIELDX_VERSION', '1.0.33');
    }

    if (!defined('SHIELDX_ADDON_API_VERSION')) {
        define('SHIELDX_ADDON_API_VERSION', 1);
    }

    if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
        define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
    }

    if (!defined('SHIELDX_PLUGIN_DIR')) {
        define('SHIELDX_PLUGIN_DIR', sys_get_temp_dir() . '/shieldx-module-registry-plugin/');
    }
    if (!defined('SHIELDX_ADDON_DIR')) {
        define('SHIELDX_ADDON_DIR', sys_get_temp_dir() . '/shieldx-module-registry-extensions/addons/');
    }
    if (!defined('SHIELDX_EXTENSIONS_ALLOW_UNSIGNED')) {
        define('SHIELDX_EXTENSIONS_ALLOW_UNSIGNED', true);
    }

    class ShieldXAddonRegistryUnsafeSubmenuCallback
    {
        public function render(): void
        {
        }
    }

    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-notifications/includes/NotificationsPlugin.php';
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\AddonRegistry;
    use ShieldX\Core\NotificationSettings;
    use ShieldX\Core\RequestCache;
    use ShieldX\Licensing\LicenseSettings;
    use ShieldX\Storage\FileStorage;

    final class AddonRegistryTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_actions'] = [];
            $GLOBALS['shieldx_test_options'] = [
                LicenseSettings::OPTION_NAME => [
                    'status' => LicenseSettings::STATUS_ACTIVE,
                    'license_key' => LicenseSettings::protectLicenseKey('SX-TEST-ADDONS-1234'),
                    'license_key_mask' => LicenseSettings::maskLicenseKey('SX-TEST-ADDONS-1234'),
                ],
            ];
            $this->resetRegistryRuntime();
            $this->removePath((string) SHIELDX_PLUGIN_DIR);
            mkdir((string) SHIELDX_PLUGIN_DIR . 'addons', 0777, true);
            $this->removePath((string) SHIELDX_ADDON_DIR);
            mkdir((string) SHIELDX_ADDON_DIR, 0777, true);

        }

        protected function tearDown(): void
        {
            $this->removePath((string) SHIELDX_PLUGIN_DIR);
            $this->removePath((string) SHIELDX_ADDON_DIR);
            $this->resetRegistryRuntime();
            unset($GLOBALS['shieldx_test_filter_callbacks'], $GLOBALS['shieldx_test_actions'], $GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_module_loaded'], $GLOBALS['shieldx_inactive_uninstall_module_loaded'], $GLOBALS['shieldx_inactive_uninstall_calls']);
        }

        public function testValidManifestCanExtendHeaderSubmenuStatusNotificationsAndStorage(): void
        {
            add_filter('shieldx_addons', static function (array $addons): array {
                $addons[] = [
                    'id' => 'shieldx-pulse',
                    'name' => 'SHIELD-X Pulse',
                    'version' => '1.1.1',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'admin_page' => 'shield-x-pulse',
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'activity',
                    'status_provider' => [new \ShieldXNotifications\NotificationsPlugin(), 'statusSummary'],
                    'external_paths' => ['/autopulse'],
                ];

                return $addons;
            });
            add_filter('shieldx_admin_header_actions', static function (array $actions): array {
                $actions[] = [
                    'id' => 'shieldx-pulse',
                    'label' => 'SHIELD-X Pulse',
                    'href' => 'admin.php?page=shield-x-pulse',
                    'icon' => 'activity',
                    'warning' => true,
                    'priority' => 20,
                ];

                return $actions;
            });
            add_filter('shieldx_admin_submenus', static function (array $submenus): array {
                $submenus[] = [
                    'page_title' => 'SHIELD-X Pulse',
                    'menu_title' => 'Pulse',
                    'menu_slug' => 'shield-x-pulse',
                    'callback' => [new \ShieldXPulse\PulsePlugin(), 'renderPage'],
                ];

                return $submenus;
            });
            add_filter('shieldx_notification_events', static function (array $events): array {
                $events['pulse.website_down'] = [
                    'label' => 'Pulse downtime',
                    'group' => 'SHIELD-X Pulse',
                    'description' => 'A monitored URL failed.',
                    'critical' => true,
                    'profiles' => ['normal', 'panic'],
                ];

                return $events;
            });

            $registry = AddonRegistry::fromWordPress();
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-module-test-' . bin2hex(random_bytes(4)));

            self::assertArrayHasKey('shieldx-pulse', $registry->manifests());
            self::assertSame('/autopulse', $registry->externalPaths()[0]);
            self::assertSame('SHIELD-X Pulse', $registry->headerActions('shield-x-pulse')[0]['label']);
            self::assertSame('shield-x-pulse', $registry->submenus()[0]['menu_slug']);
            self::assertArrayHasKey('shieldx-pulse', $registry->statusExtensions());
            self::assertArrayHasKey('pulse.website_down', NotificationSettings::eventCatalog());
            self::assertContains('pulse.website_down', NotificationSettings::profiles()[NotificationSettings::PROFILE_NORMAL]['events']);
            self::assertStringEndsWith('/addons/shieldx-pulse', str_replace('\\', '/', $registry->privateStoragePath('shieldx-pulse', $storage)));

            $storage->remove();
        }

        public function testDerivedModuleCollectionsAreMemoizedPerRegistryInstance(): void
        {
            $headerCalls = 0;
            $submenuCalls = 0;
            $statusProviderCalls = 0;
            $eventCalls = 0;

            add_filter('shieldx_addons', static function (array $addons) use (&$statusProviderCalls): array {
                $addons[] = [
                    'id' => 'shieldx-pulse',
                    'name' => 'SHIELD-X Pulse',
                    'version' => '1.1.1',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'admin_page' => 'shield-x-pulse',
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'activity',
                    'status_provider' => [new \ShieldXNotifications\NotificationsPlugin(), 'statusSummary'],
                    'external_paths' => ['/autopulse'],
                ];

                return $addons;
            });
            add_filter('shieldx_admin_header_actions', static function (array $actions, string $activePage) use (&$headerCalls): array {
                $headerCalls++;
                $actions[] = [
                    'id' => 'shieldx-pulse',
                    'label' => 'Pulse ' . $activePage,
                    'href' => 'admin.php?page=shield-x-pulse',
                    'icon' => 'activity',
                    'priority' => 20,
                ];

                return $actions;
            }, 10, 2);
            add_filter('shieldx_admin_submenus', static function (array $submenus) use (&$submenuCalls): array {
                $submenuCalls++;
                $submenus[] = [
                    'page_title' => 'SHIELD-X Pulse',
                    'menu_title' => 'Pulse',
                    'menu_slug' => 'shield-x-pulse',
                    'callback' => [new \ShieldXPulse\PulsePlugin(), 'renderPage'],
                ];

                return $submenus;
            });
            add_filter('shieldx_notification_events', static function (array $events) use (&$eventCalls): array {
                $eventCalls++;
                $events['pulse.website_down'] = [
                    'label' => 'Pulse downtime',
                    'group' => 'SHIELD-X Pulse',
                    'description' => 'A monitored URL failed.',
                    'critical' => true,
                ];

                return $events;
            });

            $registry = AddonRegistry::fromWordPress();

            self::assertSame('Pulse shield-x', $registry->headerActions('shield-x')[0]['label']);
            self::assertSame('Pulse shield-x', $registry->headerActions('shield-x')[0]['label']);
            self::assertSame('Pulse shield-x-pulse', $registry->headerActions('shield-x-pulse')[0]['label']);
            self::assertSame('shield-x-pulse', $registry->submenus()[0]['menu_slug']);
            self::assertSame('shield-x-pulse', $registry->submenus()[0]['menu_slug']);
            self::assertSame($registry->statusExtensions()['shieldx-pulse'], $registry->statusExtensions()['shieldx-pulse']);
            self::assertArrayHasKey('pulse.website_down', $registry->notificationEvents());
            self::assertArrayHasKey('pulse.website_down', $registry->notificationEvents());
            self::assertSame(['/autopulse'], $registry->externalPaths());
            self::assertSame(['/autopulse'], $registry->externalPaths());
            self::assertSame(2, $headerCalls);
            self::assertSame(1, $submenuCalls);
            self::assertSame(0, $statusProviderCalls);
            self::assertSame(1, $eventCalls);
        }

        public function testRuntimeCachesCanBeRefreshedAfterLateAddonBootstrap(): void
        {
            $registry = AddonRegistry::fromWordPress();

            self::assertSame([], $registry->manifests());
            self::assertSame([], $registry->headerActions('shield-x-setup'));

            add_filter('shieldx_addons', static function (array $addons): array {
                $addons[] = [
                    'id' => 'shieldx-threat-intelligence',
                    'name' => 'SHIELD-X Threat Intelligence',
                    'version' => '1.0.5',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'admin_page' => 'shield-x-threat-intelligence',
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'shield-search',
                ];

                return $addons;
            });
            add_filter('shieldx_admin_header_actions', static function (array $actions): array {
                $actions[] = [
                    'id' => 'shieldx-threat-intelligence',
                    'label' => 'SHIELD-X Threat Intelligence',
                    'href' => 'admin.php?page=shield-x-threat-intelligence',
                    'icon' => 'shield-search',
                    'priority' => 35,
                ];

                return $actions;
            });

            $registry->refreshRuntimeCaches();

            self::assertArrayHasKey('shieldx-threat-intelligence', $registry->manifests());
            self::assertSame('shieldx-threat-intelligence', $registry->headerActions('shield-x-setup')[0]['id']);
        }

        public function testExtensionsBootstrapRefreshesRegistryAfterLoadingAddonHooks(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/docker/extensions-plugin/xerotact-shield-x-extensions.php');

            self::assertStringContainsString('AddonRegistry::fromWordPress()->refreshRuntimeCaches();', $source);
        }

        public function testSubmenusRejectAnonymousAndExternalCallbacks(): void
        {
            add_filter('shieldx_admin_submenus', static function (array $submenus): array {
                $submenus[] = [
                    'page_title' => 'Closure Callback',
                    'menu_title' => 'Closure',
                    'menu_slug' => 'shield-x-closure-callback',
                    'callback' => static function (): void {
                    },
                ];
                $submenus[] = [
                    'page_title' => 'External Callback',
                    'menu_title' => 'External',
                    'menu_slug' => 'shield-x-external-callback',
                    'callback' => [new \ShieldXAddonRegistryUnsafeSubmenuCallback(), 'render'],
                ];
                $submenus[] = [
                    'page_title' => 'ShieldX Tree Callback',
                    'menu_title' => 'ShieldX Tree',
                    'menu_slug' => 'shield-x-tree-callback',
                    'callback' => [new AddonRegistryAllowedSubmenuCallback(), 'render'],
                ];
                $submenus[] = [
                    'page_title' => 'Allowed Callback',
                    'menu_title' => 'Allowed',
                    'menu_slug' => 'shield-x-allowed-callback',
                    'callback' => [new \ShieldXPulse\PulsePlugin(), 'renderPage'],
                ];

                return $submenus;
            });

            $submenus = AddonRegistry::fromWordPress()->submenus();

            self::assertCount(1, $submenus);
            self::assertSame('shield-x-allowed-callback', $submenus[0]['menu_slug']);
        }

        public function testStatusProvidersRejectUntrustedCallables(): void
        {
            $calls = 0;
            add_filter('shieldx_addons', static function (array $addons) use (&$calls): array {
                $addons[] = [
                    'id' => 'shieldx-untrusted-status',
                    'name' => 'Untrusted status provider',
                    'version' => '1.0.0',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'status_provider' => static function () use (&$calls): array {
                        $calls++;

                        return ['unexpected' => true];
                    },
                ];

                return $addons;
            });

            $status = AddonRegistry::fromWordPress()->statusExtensions();

            self::assertSame([], $status);
            self::assertSame(0, $calls);
        }

        public function testStatusProvidersAllowOnlyTheExplicitStatusMethod(): void
        {
            add_filter('shieldx_addons', static function (array $addons): array {
                $addons[] = [
                    'id' => 'shieldx-non-status-method',
                    'name' => 'Non-status method',
                    'version' => '1.0.0',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'status_provider' => [new \ShieldXNotifications\NotificationsPlugin(), 'saveSettings'],
                ];

                return $addons;
            });

            self::assertSame([], AddonRegistry::fromWordPress()->statusExtensions());
        }

        public function testManifestSignatureCoversStatusProvider(): void
        {
            $manifest = [
                'id' => 'shieldx-notifications',
                'name' => 'SHIELD-X Notifications',
                'version' => '1.0.0',
                'min_shieldx_version' => '1.0.1',
                'addon_api_version' => 1,
                'status_provider' => [new \ShieldXNotifications\NotificationsPlugin(), 'statusSummary'],
            ];
            $modified = $manifest;
            $modified['status_provider'] = [new \ShieldXNotifications\NotificationsPlugin(), 'saveSettings'];

            self::assertNotSame(AddonRegistry::signManifest($manifest)['value'], AddonRegistry::signManifest($modified)['value']);
        }

        public function testUnsignedManifestsAreRejectedByDefaultOutsideDevelopment(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/AddonRegistry.php');

            self::assertStringContainsString("return !defined('SHIELDX_EXTENSIONS_ALLOW_UNSIGNED');", $source);
        }

        public function testInvalidManifestIsIsolated(): void
        {
            add_filter('shieldx_addons', static function (array $addons): array {
                $addons[] = [
                    'id' => '../bad',
                    'name' => '',
                    'version' => '',
                    'min_shieldx_version' => '9.0.0',
                    'addon_api_version' => 99,
                ];

                return $addons;
            });

            $registry = AddonRegistry::fromWordPress();

            self::assertSame([], $registry->manifests());
            self::assertSame(1, count($registry->rejected()));
        }

        public function testHeaderActionCanOpenModalWithoutHref(): void
        {
            add_filter('shieldx_addons', static function (array $addons): array {
                $addons[] = [
                    'id' => 'shieldx-notifications',
                    'name' => 'SHIELD-X Notifications',
                    'version' => '1.1.1',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'mail',
                ];

                return $addons;
            });
            add_filter('shieldx_admin_header_actions', static function (array $actions): array {
                $actions[] = [
                    'id' => 'shieldx-notifications',
                    'label' => 'Notification settings',
                    'modal_id' => 'shieldx-notification-settings-modal',
                    'icon' => 'mail',
                    'priority' => 10,
                ];

                return $actions;
            });

            $actions = AddonRegistry::fromWordPress()->headerActions('shield-x');

            self::assertSame('Notification settings', $actions[0]['label']);
            self::assertSame('', $actions[0]['href']);
            self::assertSame('shieldx-notification-settings-modal', $actions[0]['modal_id']);
        }

        public function testPrivateExtensionsAreDiscoveredAndToggledOnlyThroughOptions(): void
        {
            $this->writeModule('source-test', 'Source Test', '1.0.0', <<<'PHP'
$GLOBALS['shieldx_test_module_loaded'] = true;
add_filter('shieldx_addons', static function (array $addons): array {
    $addons[] = [
        'id' => 'source-test',
        'name' => 'Source Test',
        'version' => '1.0.0',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'admin_page' => 'shield-x-source-test',
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'activity',
    ];

    return $addons;
});
PHP);
            $this->writeModule('shieldx-updates', 'Private Updates', '9.9.9', <<<'PHP'
$GLOBALS['shieldx_updates_module_loaded'] = true;
add_filter('shieldx_addons', static function (array $addons): array {
    $addons[] = [
        'id' => 'shieldx-updates',
        'name' => 'Private Updates',
        'version' => '9.9.9',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'admin_page' => 'shield-x-updates',
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'clock-rotate-right',
    ];

    return $addons;
});
PHP);

            $registry = AddonRegistry::fromWordPress();
            $items = $registry->moduleItems();
            $sourceItems = array_values(array_filter($items, static function (array $candidate): bool {
                return (string) ($candidate['id'] ?? '') === 'source-test';
            }));
            self::assertNotEmpty($sourceItems);
            $item = $sourceItems[0];

            self::assertArrayHasKey('source-test', $registry->manifests());
            self::assertArrayHasKey('shieldx-updates', $registry->manifests());
            self::assertSame('source-test', $item['id']);
            self::assertSame('private_extension', $item['source']);
            self::assertSame('Private extension', $item['source_label']);
            self::assertTrue($item['can_disable']);
            self::assertFalse($item['can_uninstall']);
            self::assertTrue($item['enabled']);
            self::assertSame('', $item['path']);
            self::assertTrue($GLOBALS['shieldx_test_module_loaded']);
            self::assertTrue($GLOBALS['shieldx_updates_module_loaded']);

            $disable = $registry->setModuleEnabled('source-test', false);
            self::assertTrue($disable['ok']);
            self::assertContains('source-test', $registry->disabledIds());
            self::assertDirectoryExists((string) SHIELDX_PLUGIN_DIR . 'addons/source-test');

            unset($GLOBALS['shieldx_test_module_loaded']);
            unset($GLOBALS['shieldx_updates_module_loaded']);
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $this->resetRegistryRuntime();

            $disabledRegistry = AddonRegistry::fromWordPress();
            self::assertArrayNotHasKey('source-test', $disabledRegistry->manifests());
            $disabledSourceItems = array_values(array_filter($disabledRegistry->moduleItems(), static function (array $candidate): bool {
                return (string) ($candidate['id'] ?? '') === 'source-test';
            }));
            self::assertNotEmpty($disabledSourceItems);
            self::assertFalse($disabledSourceItems[0]['enabled']);
            self::assertFalse($disabledSourceItems[0]['loaded']);
            self::assertArrayNotHasKey('shieldx_test_module_loaded', $GLOBALS);

            $enable = $disabledRegistry->setModuleEnabled('source-test', true);
            self::assertTrue($enable['ok']);
            self::assertNotContains('source-test', $disabledRegistry->disabledIds());
        }

        public function testIndividuallyUpdatedCompanionAddonRegistersItsHeaderActionAndMenu(): void
        {
            $this->writeCompanionModule('shieldx-cloudflare', 'SHIELD-X Cloudflare', '1.0.2', <<<'PHP'
$GLOBALS['shieldx_test_companion_module_loaded'] = true;
add_filter('shieldx_addons', static function (array $addons): array {
    $addons[] = [
        'id' => 'shieldx-cloudflare',
        'name' => 'SHIELD-X Cloudflare',
        'version' => '1.0.2',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'admin_page' => 'shield-x-cloudflare',
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'cloud',
    ];

    return $addons;
});
add_filter('shieldx_admin_header_actions', static function (array $actions, string $activePage, array $manifests): array {
    if (!isset($manifests['shieldx-cloudflare'])) {
        return $actions;
    }

    $actions[] = [
        'id' => 'shieldx-cloudflare',
        'label' => 'SHIELD-X Cloudflare',
        'href' => 'admin.php?page=shield-x-cloudflare',
        'icon' => 'cloud',
        'active' => $activePage === 'shield-x-cloudflare',
        'priority' => 36,
    ];

    return $actions;
}, 10, 3);
add_filter('shieldx_admin_submenus', static function (array $submenus): array {
    $submenus[] = [
        'page_title' => 'SHIELD-X Cloudflare',
        'menu_title' => 'Cloudflare',
        'menu_slug' => 'shield-x-cloudflare',
        'callback' => [new \ShieldXPulse\PulsePlugin(), 'renderPage'],
    ];

    return $submenus;
});
PHP);

            $registry = AddonRegistry::fromWordPress();
            $manifests = $registry->manifests();

            self::assertTrue($GLOBALS['shieldx_test_companion_module_loaded']);
            self::assertSame('private_extension', $manifests['shieldx-cloudflare']['source']);
            self::assertSame('shieldx-cloudflare', $registry->headerActions('shield-x')[0]['id']);
            self::assertSame('shield-x-cloudflare', $registry->submenus()[0]['menu_slug']);
        }

        public function testModuleDefinitionHeadersAreMemoizedForTheCurrentRequest(): void
        {
            $this->writeModule('header-cache', 'Header Cache', '1.0.0', '');
            $registry = AddonRegistry::fromWordPress();
            $method = new \ReflectionMethod(AddonRegistry::class, 'moduleDefinitions');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $first = $method->invoke($registry);
            self::assertSame('1.0.0', $first['header-cache']['version'] ?? '');

            $file = (string) SHIELDX_PLUGIN_DIR . 'addons/header-cache/addon.php';
            $contents = (string) file_get_contents($file);
            file_put_contents($file, str_replace('Version: 1.0.0', 'Version: 2.0.0', $contents));

            $second = $method->invoke($registry);
            self::assertSame('1.0.0', $second['header-cache']['version'] ?? '');
        }

        public function testRegistrySkipsModuleBeforeRequireWhenCoreRequirementIsTooNew(): void
        {
            $this->writeModule('future-runtime', 'Future Runtime', '1.0.0', <<<'PHP'
throw new RuntimeException('Incompatible module should not be required.');
PHP, '99.0.0');

            $registry = AddonRegistry::fromWordPress();

            self::assertSame([], $registry->manifests());
            self::assertArrayHasKey('future-runtime', $registry->rejected());
            self::assertSame('requires_newer_shieldx', $registry->rejected()['future-runtime']['error']);
        }

        public function testInactiveLicenseStopsPrivateExtensionRuntimeAndSurfaces(): void
        {
            $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
                'status' => LicenseSettings::STATUS_INACTIVE,
            ];
            RequestCache::forget(LicenseSettings::class);

            $this->writeModule('inactive-runtime', 'Inactive Runtime', '1.0.0', <<<'PHP'
$GLOBALS['shieldx_inactive_module_loaded'] = true;
add_filter('shieldx_addons', static function (array $addons): array {
    $addons[] = [
        'id' => 'inactive-runtime',
        'name' => 'Inactive Runtime',
        'version' => '1.0.0',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'admin_page' => 'shield-x-inactive-runtime',
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'activity',
    ];

    return $addons;
});
PHP);
            add_filter('shieldx_addons', static function (array $addons): array {
                $addons[] = [
                    'id' => 'direct-filter-runtime',
                    'name' => 'Direct Filter Runtime',
                    'version' => '1.0.0',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'admin_page' => 'shield-x-direct-filter-runtime',
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'activity',
                    'external_paths' => ['/direct-filter-runtime'],
                ];

                return $addons;
            });
            add_filter('shieldx_admin_submenus', static function (array $submenus): array {
                $submenus[] = [
                    'page_title' => 'Direct Filter Runtime',
                    'menu_title' => 'Direct Filter Runtime',
                    'menu_slug' => 'shield-x-direct-filter-runtime',
                    'callback' => [new \ShieldXPulse\PulsePlugin(), 'renderPage'],
                ];

                return $submenus;
            });
            add_filter('shieldx_admin_header_actions', static function (array $actions): array {
                $actions[] = [
                    'id' => 'direct-filter-runtime',
                    'label' => 'Direct Filter Runtime',
                    'href' => 'admin.php?page=shield-x-direct-filter-runtime',
                    'icon' => 'activity',
                ];

                return $actions;
            });
            add_filter('shieldx_status_extensions', static function (array $extensions): array {
                $extensions['direct-filter-runtime'] = ['status' => 'active'];

                return $extensions;
            });
            add_filter('shieldx_notification_events', static function (array $events): array {
                $events['direct_filter_runtime.alert'] = [
                    'label' => 'Direct filter runtime alert',
                    'group' => 'Direct Filter Runtime',
                    'description' => 'Should not be exposed when the license is inactive.',
                ];

                return $events;
            });

            $registry = AddonRegistry::fromWordPress();

            self::assertFalse($registry->runtimeEnabled());
            self::assertSame([], $registry->manifests());
            self::assertSame([], $registry->moduleItems());
            self::assertSame([], $registry->submenus());
            self::assertSame([], $registry->headerActions('shield-x'));
            self::assertSame([], $registry->statusExtensions());
            self::assertSame([], $registry->notificationEvents());
            self::assertSame([], $registry->externalPaths());
            self::assertArrayNotHasKey('shieldx_inactive_module_loaded', $GLOBALS);

            $result = $registry->setModuleEnabled('inactive-runtime', false);
            self::assertFalse($result['ok']);
            self::assertSame('Activate SHIELD-X to manage private extensions.', $result['message']);
        }

        public function testUninstallLifecycleRunsForBundledExtensionsWhenLicenseIsInactive(): void
        {
            $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
                'status' => LicenseSettings::STATUS_INACTIVE,
            ];
            $GLOBALS['shieldx_inactive_uninstall_calls'] = 0;
            RequestCache::forget(LicenseSettings::class);

            $this->writeModule('inactive-uninstall', 'Inactive Uninstall', '1.0.0', <<<'PHP'
$GLOBALS['shieldx_inactive_uninstall_module_loaded'] = true;
add_filter('shieldx_addons', static function (array $addons): array {
    $addons[] = [
        'id' => 'inactive-uninstall',
        'name' => 'Inactive Uninstall',
        'version' => '1.0.0',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'admin_page' => 'shield-x-inactive-uninstall',
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'activity',
    ];

    return $addons;
});
add_action('shieldx_addon_uninstalled', static function (array $manifest): void {
    if ((string) ($manifest['id'] ?? '') === 'inactive-uninstall') {
        $GLOBALS['shieldx_inactive_uninstall_calls']++;
    }
});
PHP);

            $registry = AddonRegistry::fromWordPress();
            $registry->dispatchLifecycle('shieldx_addon_uninstalled');

            self::assertFalse($registry->runtimeEnabled());
            self::assertSame([], $registry->manifests());
            self::assertTrue((bool) ($GLOBALS['shieldx_inactive_uninstall_module_loaded'] ?? false));
            self::assertSame(1, $GLOBALS['shieldx_inactive_uninstall_calls']);
        }

        public function testRegistryLoadsAfterAnInactiveResultWhenAProtectedLicenseArrivesInTheSameRequest(): void
        {
            $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
                'status' => LicenseSettings::STATUS_INACTIVE,
            ];
            RequestCache::forget(LicenseSettings::class);

            $this->writeModule('license-transition', 'License Transition', '1.0.0', <<<'PHP'
add_filter('shieldx_addons', static function (array $addons): array {
    $manifest = [
        'id' => 'license-transition',
        'name' => 'License Transition',
        'version' => '1.0.0',
        'min_shieldx_version' => '1.0.1',
        'addon_api_version' => 1,
        'admin_page' => 'shield-x-license-transition',
        'capability' => SHIELDX_MANAGE_CAPABILITY,
        'icon' => 'activity',
    ];
    $manifest['signature'] = \ShieldX\Core\AddonRegistry::signManifest($manifest);
    $addons[] = $manifest;

    return $addons;
});
PHP);

            $registry = AddonRegistry::fromWordPress();
            self::assertSame([], $registry->manifests());

            $licenseKey = 'SX-TEST-TRANSITION-1234';
            $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
                'status' => LicenseSettings::STATUS_ACTIVE,
                'license_key' => LicenseSettings::protectLicenseKey($licenseKey),
                'license_key_mask' => LicenseSettings::maskLicenseKey($licenseKey),
            ];
            RequestCache::forget(LicenseSettings::class);

            self::assertArrayHasKey('license-transition', $registry->manifests());
        }

        private function resetRegistryRuntime(): void
        {
            RequestCache::forget(AddonRegistry::class);
            foreach (['discovered', 'loaded', 'loadedSources'] as $propertyName) {
                $property = new \ReflectionProperty(AddonRegistry::class, $propertyName);
                if (PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue(null, $propertyName === 'discovered' ? false : []);
            }
        }

        private function writeModule(string $id, string $name, string $version, string $body, string $requires = '1.0.1'): void
        {
            $dir = (string) SHIELDX_PLUGIN_DIR . 'addons/' . $id;
            mkdir($dir, 0777, true);
            file_put_contents($dir . '/addon.php', "<?php\n/**\n * Add-on Name: {$name}\n * Add-on ID: {$id}\n * Version: {$version}\n * Requires SHIELD-X: {$requires}\n */\n" . $body);
        }

        private function writeCompanionModule(string $id, string $name, string $version, string $body, string $requires = '1.0.1'): void
        {
            $dir = (string) SHIELDX_ADDON_DIR . $id;
            mkdir($dir, 0777, true);
            file_put_contents($dir . '/addon.php', "<?php\n/**\n * Add-on Name: {$name}\n * Add-on ID: {$id}\n * Version: {$version}\n * Requires SHIELD-X: {$requires}\n */\n" . $body);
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
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item !== '.' && $item !== '..') {
                        $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                    }
                }
            }

            rmdir($path);
        }
    }

    final class AddonRegistryAllowedSubmenuCallback
    {
        public function render(): void
        {
        }
    }
}
