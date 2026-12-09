<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_VERSION')) {
        define('SHIELDX_VERSION', '1.0.4');
    }

    if (!defined('SHIELDX_ADDON_API_VERSION')) {
        define('SHIELDX_ADDON_API_VERSION', 1);
    }

    if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
        define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
    }

    if (!defined('SHIELDX_PLUGIN_BASENAME')) {
        define('SHIELDX_PLUGIN_BASENAME', 'xerotact-shield-x-security/shield-x.php');
    }

    if (!defined('SHIELDX_PLUGIN_URL')) {
        define('SHIELDX_PLUGIN_URL', 'https://example.test/wp-content/plugins/xerotact-shield-x-security/');
    }

    if (!defined('SHIELDX_UPDATES_VERSION')) {
        define('SHIELDX_UPDATES_VERSION', '1.1.20');
    }

    if (!defined('SHIELDX_EXTENSIONS_VERSION')) {
        define('SHIELDX_EXTENSIONS_VERSION', '1.0.39');
    }

    if (!defined('SHIELDX_ADDON_DIR')) {
        define('SHIELDX_ADDON_DIR', sys_get_temp_dir() . '/shieldx-updates-addon-dir/');
    }

    if (!function_exists('home_url')) {
        function home_url($path = ''): string
        {
            return 'https://example.test' . (string) $path;
        }
    }

    if (!function_exists('__')) {
        function __($text, $domain = null): string
        {
            unset($domain);

            return (string) $text;
        }
    }

    if (!function_exists('esc_html__')) {
        function esc_html__($text, $domain = null): string
        {
            unset($domain);

            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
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

    if (!class_exists('WP_Error')) {
        class WP_Error
        {
            /** @var string */
            private $code;

            /** @var string */
            private $message;

            public function __construct(string $code = '', string $message = '')
            {
                $this->code = $code;
                $this->message = $message;
            }

            public function get_error_code(): string
            {
                return $this->code;
            }

            public function get_error_message(): string
            {
                return $this->message;
            }
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\AddonRegistry;
    use ShieldX\Core\RequestCache;
    use ShieldX\Core\SchedulerBridge;
    use ShieldX\Licensing\LicenseSettings;
    use ShieldX\Support\RuntimeCacheInvalidator;
    use ShieldXUpdates\UpdatesPlugin;

    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/includes/UpdatesPlugin.php';

    final class UpdatesAddonTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_transients'] = [];
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_action_callbacks'] = [];
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_session_token'] = 'updates-session-one';
            $this->removePath((string) SHIELDX_ADDON_DIR);
            mkdir((string) SHIELDX_ADDON_DIR, 0777, true);
            $this->resetRegistryRuntime();
        }

        protected function tearDown(): void
        {
            $this->removePath((string) SHIELDX_ADDON_DIR);
            $this->resetRegistryRuntime();
            unset(
                $GLOBALS['shieldx_test_options'],
                $GLOBALS['shieldx_test_transients'],
                $GLOBALS['shieldx_test_filter_callbacks'],
                $GLOBALS['shieldx_test_action_callbacks'],
                $GLOBALS['shieldx_test_current_user_can'],
                $GLOBALS['shieldx_test_current_user_id'],
                $GLOBALS['shieldx_test_session_token'],
                $GLOBALS['shieldx_updates_requests']
            );
        }

        public function testRegistersManifestAndXerotactEndpoint(): void
        {
            $plugin = new UpdatesPlugin();
            $addons = $plugin->registerManifest([]);

            self::assertSame('shieldx-updates', $addons[0]['id']);
            self::assertSame('SHIELD-X Updates', $addons[0]['name']);
            self::assertSame('shield-x-updates', $addons[0]['admin_page']);
            self::assertSame('clock-rotate-right', $addons[0]['icon']);
            self::assertSame('https://xerotact.com/update-server/shield-x/version.php', $plugin->feedUrl());
        }

        public function testUpdatesBackButtonUsesThePulseDashiconStructure(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/includes/UpdatesPlugin.php');

            self::assertStringContainsString('<span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>', $source);
            self::assertStringNotContainsString('private function icon(', $source);
        }

        public function testInstalledVersionsIncludesPrivateCompanionPlugin(): void
        {
            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'installedVersions');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            /** @var array<string,string> $versions */
            $versions = $method->invoke($plugin);

            self::assertSame((string) SHIELDX_EXTENSIONS_VERSION, $versions['shieldx-extensions'] ?? null);
        }

        public function testExtensionSigningPublicKeyUsesTheBundledKeyWithoutAnOverride(): void
        {
            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'extensionSigningPublicKey');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $keyPath = dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/keys/package-signing-public.pem';
            $expected = file_get_contents($keyPath);

            self::assertIsString($expected);
            self::assertNotSame('', trim($expected));
            self::assertSame(trim($expected), $method->invoke($plugin));
        }

        public function testPrivateCompanionStaysAvailableToTheUpdaterButIsHiddenFromDisplay(): void
        {
            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'updatesForDisplay');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            /** @var array<int,array<string,mixed>> $updates */
            $updates = $method->invoke($plugin, [
                ['id' => 'shieldx-extensions'],
                ['id' => 'shieldx-pulse'],
            ]);

            self::assertSame(['shieldx-pulse'], array_column($updates, 'id'));
        }

        public function testBootDefersScheduleReconciliationUntilSelfHeal(): void
        {
            $plugin = new UpdatesPlugin();
            $plugin->boot();

            $initCallbacks = $GLOBALS['shieldx_test_action_callbacks']['init'] ?? [];
            $ensureRegistered = false;
            foreach ($initCallbacks as $callback) {
                if (
                    is_array($callback)
                    && isset($callback['callback'])
                    && is_array($callback['callback'])
                    && isset($callback['callback'][1])
                    && $callback['callback'][1] === 'ensureScheduled'
                ) {
                    $ensureRegistered = true;
                    break;
                }
            }

            self::assertFalse($ensureRegistered);

            $selfHealCallbacks = $GLOBALS['shieldx_test_action_callbacks'][SchedulerBridge::SELF_HEAL_ACTION] ?? [];
            self::assertNotEmpty($selfHealCallbacks);
        }

        public function testBootRegistersSignedPrivateMainPluginUpdateHooks(): void
        {
            $plugin = new UpdatesPlugin();
            $plugin->boot();

            self::assertArrayHasKey('pre_set_site_transient_update_plugins', $GLOBALS['shieldx_test_filter_callbacks']);
            self::assertArrayHasKey('plugins_api', $GLOBALS['shieldx_test_filter_callbacks']);
            self::assertArrayHasKey('auto_update_plugin', $GLOBALS['shieldx_test_filter_callbacks']);
            self::assertArrayHasKey('upgrader_pre_download', $GLOBALS['shieldx_test_filter_callbacks']);
        }

        public function testActiveStatusWithoutStoredKeyShowsSpecificPrivateUpdateMessage(): void
        {
            $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
                'status' => LicenseSettings::STATUS_ACTIVE,
                'license_key' => '',
                'license_key_mask' => '****-E2E',
            ];
            $plugin = new UpdatesPlugin();
            $plugin->setHttpPost(static function (): array {
                $GLOBALS['shieldx_updates_requests'][] = true;

                return [];
            });

            $feed = $plugin->fetchFeed(true);

            self::assertFalse($feed['ok']);
            self::assertSame('The stored SHIELD-X license key is missing or unreadable. Re-enter the activation code to enable private updates.', $feed['message']);
            self::assertArrayNotHasKey('shieldx_updates_requests', $GLOBALS);
        }

        public function testAdminSessionCheckFetchesFeedOncePerLoginSession(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $plugin = new UpdatesPlugin();
            $plugin->setHttpPost(static function (string $url, array $args): array {
                $GLOBALS['shieldx_updates_requests'][] = ['url' => $url, 'args' => $args];

                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [],
                    ]),
                ];
            });

            $plugin->checkForCurrentAdminSession(['page' => 'shield-x']);
            $plugin->checkForCurrentAdminSession(['page' => 'shield-x-updates']);

            self::assertCount(1, $GLOBALS['shieldx_updates_requests']);

            $GLOBALS['shieldx_test_session_token'] = 'updates-session-two';
            $plugin->checkForCurrentAdminSession(['page' => 'shield-x']);

            self::assertCount(2, $GLOBALS['shieldx_updates_requests']);
        }

        public function testFailedFeedCacheRefreshesWhenInstalledVersionInventoryChanged(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $GLOBALS['shieldx_test_options'][UpdatesPlugin::STATE_OPTION] = [
                'last_checked_at' => gmdate('c'),
                'last_error' => 'Private update feed returned HTTP 403.',
                'feed' => [
                    'ok' => false,
                    'message' => 'Private update feed returned HTTP 403.',
                    'products' => [],
                    'protected' => false,
                ],
                'version_inventory_hash' => str_repeat('0', 64),
            ];

            $plugin = new UpdatesPlugin();
            $plugin->setHttpPost(static function (): array {
                $GLOBALS['shieldx_updates_requests'][] = true;

                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [],
                    ]),
                ];
            });

            $feed = $plugin->fetchFeed(false);

            self::assertTrue($feed['ok']);
            self::assertSame('', $plugin->state()['last_error']);
            self::assertCount(1, $GLOBALS['shieldx_updates_requests']);
        }

        public function testAdminSessionFeedCheckKeyChangesWhenInstalledVersionsChange(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $addonDir = $this->writeLocalAddon('shieldx-pulse', '1.1.1');
            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'sessionFeedCheckCacheKey');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $before = (string) $method->invoke($plugin);

            file_put_contents($addonDir . '/addon.php', "<?php\n/**\n * Add-on Name: shieldx-pulse\n * Version: 1.1.2\n */\n");
            $this->resetRegistryRuntime();

            $after = (string) $method->invoke($plugin);

            self::assertNotSame('', $before);
            self::assertNotSame('', $after);
            self::assertNotSame($before, $after);
        }

        public function testProductsTableShowsFeedUnavailableInsteadOfGreenWaitingForFailedFeed(): void
        {
            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'renderProductsTable');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            ob_start();
            $method->invoke($plugin, [
                'ok' => false,
                'message' => 'Private update feed returned HTTP 403.',
                'products' => [],
                'protected' => false,
            ], []);
            $html = (string) ob_get_clean();

            self::assertStringContainsString('Private update feed: Private update feed returned HTTP 403.', $html);
            self::assertStringContainsString('Feed unavailable', $html);
            self::assertStringNotContainsString('shieldx-status-pill--good', $html);
        }

        public function testNormalizeFeedPreservesACompleteSignedPrivateMainPluginProduct(): void
        {
            $feed = UpdatesPlugin::normalizeFeed([
                'ok' => true,
                'products' => [
                    'shield-x' => [
                        'id' => 'shield-x',
                        'name' => 'Xerotact SHIELD-X Security',
                        'type' => 'plugin',
                        'version' => '9.9.9',
                        'sha256' => str_repeat('a', 64),
                        'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=main',
                        'icons' => [
                            '1x' => 'https://xerotact.com/update-server/shield-x/shield-x-app-icon-128.png',
                            '2x' => 'https://xerotact.com/update-server/shield-x/shield-x-app-icon-256.png',
                        ],
                        'package_signature' => [
                            'algorithm' => 'sha256-rsa',
                            'payload_sha256' => str_repeat('a', 64),
                            'signature' => base64_encode('unit-test-signature'),
                        ],
                    ],
                    'shieldx-pulse' => [
                        'id' => 'shieldx-pulse',
                        'name' => 'SHIELD-X Pulse',
                        'type' => 'addon',
                        'version' => '2.0.0',
                        'sha256' => str_repeat('b', 64),
                        'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=pulse',
                    ],
                ],
            ]);

            self::assertArrayHasKey('shield-x', $feed['products']);
            self::assertSame('plugin', $feed['products']['shield-x']['type']);
            self::assertSame('https://xerotact.com/update-server/shield-x/shield-x-app-icon-128.png', $feed['products']['shield-x']['icons']['1x']);
            self::assertSame('https://xerotact.com/update-server/shield-x/shield-x-app-icon-256.png', $feed['products']['shield-x']['icons']['2x']);
            self::assertArrayHasKey('shieldx-pulse', $feed['products']);
        }

        public function testInjectsSignedCorePackageIntoTheNativeWordPressUpdater(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $plugin = new UpdatesPlugin();
            $plugin->setHttpPost(static function (): array {
                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [
                            'shield-x' => [
                                'id' => 'shield-x',
                                'type' => 'plugin',
                                'version' => '9.9.9',
                                'sha256' => str_repeat('a', 64),
                                'size' => 123,
                                'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=main',
                                'package_signature' => [
                                    'algorithm' => 'sha256-rsa',
                                    'payload_sha256' => str_repeat('a', 64),
                                    'signature' => base64_encode('unit-test-signature'),
                                ],
                            ],
                        ],
                    ]),
                ];
            });

            $transient = (object) ['response' => []];
            $result = $plugin->injectPluginUpdate($transient);

            self::assertSame($transient, $result);
            self::assertArrayHasKey((string) SHIELDX_PLUGIN_BASENAME, $result->response);
            self::assertSame('9.9.9', $result->response[SHIELDX_PLUGIN_BASENAME]->new_version);
            self::assertNotEmpty($result->response[SHIELDX_PLUGIN_BASENAME]->shieldx_package_signature);
            self::assertSame('https://xerotact.com/update-server/shield-x/shield-x-app-icon-128.png', $result->response[SHIELDX_PLUGIN_BASENAME]->icons['1x']);
            self::assertSame('https://xerotact.com/update-server/shield-x/shield-x-app-icon-256.png', $result->response[SHIELDX_PLUGIN_BASENAME]->icons['2x']);
        }

        public function testAvailableUpdatesIncludesPrivateMainPluginProduct(): void
        {
            $plugin = new UpdatesPlugin();
            $updates = $plugin->availableUpdates([
                'ok' => true,
                'products' => [
                    'shield-x' => [
                        'id' => 'shield-x',
                        'type' => 'plugin',
                        'version' => '9.9.9',
                    ],
                ],
            ]);

            self::assertCount(1, $updates);
            self::assertSame('shield-x', $updates[0]['id']);
            self::assertSame('9.9.9', $updates[0]['version']);
        }

        public function testProductsTableShowsPrivateMainPluginPackageAndWordPressUpdateLink(): void
        {
            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'renderProductsTable');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            ob_start();
            $method->invoke($plugin, [
                'ok' => true,
                'products' => [
                    'shield-x' => [
                        'id' => 'shield-x',
                        'name' => 'Xerotact SHIELD-X Security',
                        'type' => 'plugin',
                        'version' => '9.9.9',
                        'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=main',
                    ],
                ],
            ], [[
                'id' => 'shield-x',
                'version' => '9.9.9',
            ]]);
            $html = (string) ob_get_clean();

            self::assertStringContainsString('Xerotact SHIELD-X Security', $html);
            self::assertStringContainsString('9.9.9', $html);
            self::assertStringContainsString('update-core.php', $html);
        }

        public function testNormalizeFeedPreservesCurrentServerDiagnostics(): void
        {
            $feed = UpdatesPlugin::normalizeFeed([
                'ok' => true,
                'protected' => true,
                'server_build' => '20260722.4',
                'validation_code' => 'license_api_active',
                'products' => [],
            ]);

            self::assertSame('20260722.4', $feed['server_build']);
            self::assertSame('license_api_active', $feed['validation_code']);
            self::assertArrayNotHasKey('main_package_withheld', $feed);
        }

        public function testUpdateDatesUseWordPressSiteTimeFormatting(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/includes/UpdatesPlugin.php');

            self::assertStringContainsString("wp_date('Y-m-d H:i:s T'", $source);
            self::assertStringNotContainsString('return $date !== \'\' ? substr($date, 0, 16) : \'Never\';', $source);
        }

        public function testFeedPackageUrlsAreLockedToXerotactUpdateHost(): void
        {
            $feed = UpdatesPlugin::normalizeFeed([
                'ok' => true,
                'products' => [
                    'valid-host' => [
                        'id' => 'shieldx-recovery',
                        'name' => 'SHIELD-X Recovery',
                        'type' => 'addon',
                        'version' => '2.0.0',
                        'sha256' => str_repeat('a', 64),
                        'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=recovery',
                    ],
                    'evil-host' => [
                        'id' => 'shieldx-pulse',
                        'name' => 'SHIELD-X Pulse',
                        'type' => 'addon',
                        'version' => '1.1.3',
                        'sha256' => str_repeat('b', 64),
                        'download_url' => 'https://evil.test/update-server/shield-x/version.php?download=1',
                    ],
                    'unsafe-scheme' => [
                        'id' => 'shieldx-scheduler',
                        'name' => 'SHIELD-X Scheduler',
                        'type' => 'addon',
                        'version' => '1.1.3',
                        'sha256' => str_repeat('c', 64),
                        'download_url' => 'http://xerotact.com/update-server/shield-x/version.php?download=1',
                    ],
                    'private-ip' => [
                        'id' => 'shieldx-notifications',
                        'name' => 'SHIELD-X Notifications',
                        'type' => 'addon',
                        'version' => '1.1.3',
                        'sha256' => str_repeat('d', 64),
                        'download_url' => 'https://127.0.0.1/update-server/shield-x/version.php?download=1',
                    ],
                ],
            ]);

            self::assertSame('https://xerotact.com/update-server/shield-x/version.php?download=1&token=recovery', $feed['products']['shieldx-recovery']['download_url']);
            self::assertSame('', $feed['products']['shieldx-pulse']['download_url']);
            self::assertSame('', $feed['products']['shieldx-scheduler']['download_url']);
            self::assertSame('', $feed['products']['shieldx-notifications']['download_url']);
        }

        public function testAvailableAddonUpdatesSortSelfUpdateLast(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $this->writeLocalAddon('shieldx-pulse', '1.1.1');
            $this->writeLocalAddon('shieldx-updates', '1.1.1');
            $plugin = new UpdatesPlugin();

            $updates = $plugin->availableUpdates([
                'ok' => true,
                'products' => [
                    'shieldx-updates' => [
                        'id' => 'shieldx-updates',
                        'name' => 'SHIELD-X Updates',
                        'type' => 'addon',
                        'version' => '1.1.3',
                        'sha256' => str_repeat('b', 64),
                        'size' => 10,
                        'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=updates',
                    ],
                    'shieldx-pulse' => [
                        'id' => 'shieldx-pulse',
                        'name' => 'SHIELD-X Pulse',
                        'type' => 'addon',
                        'version' => '1.1.3',
                        'sha256' => str_repeat('c', 64),
                        'size' => 10,
                        'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=pulse',
                    ],
                ],
            ]);

            self::assertSame('shieldx-pulse', $updates[0]['id']);
            self::assertSame('shieldx-updates', $updates[1]['id']);
        }

        public function testIncompatibleAddonUpdateIsHiddenAndDirectUpdateRejected(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $this->writeLocalAddon('shieldx-notifications', '1.1.2');
            $plugin = new UpdatesPlugin();
            $this->allowLiveLicenseForUpdates($plugin);
            $plugin->setHttpPost(static function (): array {
                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [
                            'shieldx-notifications' => [
                                'id' => 'shieldx-notifications',
                                'name' => 'SHIELD-X Notifications',
                                'type' => 'addon',
                                'version' => '1.1.4',
                                'sha256' => str_repeat('d', 64),
                                'size' => 10,
                                'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=notifications',
                                'min_shieldx_version' => '99.0.0',
                            ],
                        ],
                    ]),
                ];
            });

            $feed = $plugin->fetchFeed(true);

            self::assertSame('99.0.0', $feed['products']['shieldx-notifications']['min_shieldx_version']);
            self::assertSame([], $plugin->availableUpdates($feed));

            $result = $plugin->applyProductUpdate('shieldx-notifications', false);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('Update SHIELD-X to 99.0.0 or newer', (string) $result['message']);
        }

        public function testApplyAddonUpdatesUsesRegistryReplacementFlow(): void
        {
            if (!class_exists('\\ZipArchive')) {
                self::markTestSkipped('ZipArchive is required for add-on update tests.');
            }

            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $addonDir = $this->writeLocalAddon('shieldx-pulse', '1.1.1');
            file_put_contents($addonDir . '/old-runtime.php', '<?php // old');
            $zipPath = $this->addonZip('shieldx-pulse', '1.1.3');
            $hash = hash_file('sha256', $zipPath);
            $size = filesize($zipPath);

            $plugin = new UpdatesPlugin();
            $this->allowLiveLicenseForUpdates($plugin);
            $plugin->setHttpPost(static function () use ($hash, $size): array {
                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [
                            'shieldx-pulse' => [
                                'id' => 'shieldx-pulse',
                                'name' => 'SHIELD-X Pulse',
                                'type' => 'addon',
                                'version' => '1.1.3',
                                'sha256' => $hash,
                                'size' => $size,
                                'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=pulse',
                            ],
                        ],
                    ]),
                ];
            });
            $plugin->setDownloader(static function () use ($zipPath): string {
                $copy = tempnam(sys_get_temp_dir(), 'shieldx-update-copy-');
                copy($zipPath, $copy);

                return (string) $copy;
            });

            try {
                $result = $plugin->applyAddonUpdates(true);

                self::assertTrue($result['ok']);
                self::assertSame(1, $result['updated']);
                self::assertFileExists($addonDir . '/new-runtime.php');
                self::assertFileDoesNotExist($addonDir . '/old-runtime.php');
                self::assertStringContainsString('Version: 1.1.3', (string) file_get_contents($addonDir . '/addon.php'));
                self::assertSame([], $plugin->availableUpdates($plugin->state()['feed']));
            } finally {
                if (is_file($zipPath)) {
                    unlink($zipPath);
                }
            }
        }

        public function testExtensionReplacementInvalidatesOpcodeCacheBeforeReportingSuccess(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/includes/UpdatesPlugin.php');

            self::assertStringContainsString('$this->replaceExtensionDirectory($stagingDir, $targetDir, $baseReal, $id);', $source);
            self::assertStringContainsString('RuntimeCacheInvalidator::invalidateDirectory($targetDir);', $source);
            self::assertStringContainsString('RuntimeCacheInvalidator::clearPluginUpdateCache();', $source);
            self::assertLessThan(
                strpos($source, "return ['ok' => true, 'message' => 'Extension package installed.'];"),
                strpos($source, 'RuntimeCacheInvalidator::invalidateDirectory($targetDir);')
            );
        }

        public function testOpcodeCacheInvalidationTargetsOnlyNewExtensionPhpFiles(): void
        {
            if (!function_exists('opcache_invalidate')) {
                self::markTestSkipped('OPcache invalidation is not available in this PHP runtime.');
            }

            $directory = (string) SHIELDX_ADDON_DIR . 'shieldx-opcache-test';
            mkdir($directory . '/nested', 0777, true);
            file_put_contents($directory . '/addon.php', "<?php\n");
            file_put_contents($directory . '/nested/runtime.php', "<?php\n");
            file_put_contents($directory . '/nested/readme.txt', 'not PHP');

            try {
                $invalidated = RuntimeCacheInvalidator::invalidateDirectory($directory);

                self::assertSame(2, $invalidated);
            } finally {
                $this->removePath($directory);
            }
        }

        public function testRecoveryAddonUpdateRefreshesInstalledVaultLayersBeforeReportingSuccess(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/includes/UpdatesPlugin.php');

            self::assertStringContainsString('$recoveryRefresh = $this->refreshRecoveryVaultAfterAddonUpdate($id);', $source);
            self::assertStringContainsString("if (\$id !== 'shieldx-recovery')", $source);
            self::assertStringContainsString('refreshInstalledLayers', $source);
            self::assertStringContainsString("Update failed for ' . \$id . ': ' . (string) (\$recoveryRefresh['message']", $source);
            self::assertStringContainsString('$updated++;', $source);
            self::assertLessThan(
                strpos($source, '$updated++;'),
                strpos($source, '$recoveryRefresh = $this->refreshRecoveryVaultAfterAddonUpdate($id);')
            );
        }

        public function testMismatchedAddonVersionKeepsTheExistingAddon(): void
        {
            if (!class_exists('\\ZipArchive')) {
                self::markTestSkipped('ZipArchive is required for add-on update tests.');
            }

            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $addonDir = $this->writeLocalAddon('shieldx-pulse', '1.1.1');
            file_put_contents($addonDir . '/old-runtime.php', '<?php // old');
            $zipPath = $this->addonZip('shieldx-pulse', '1.1.3');
            $hash = hash_file('sha256', $zipPath);
            $size = filesize($zipPath);

            $plugin = new UpdatesPlugin();
            $this->allowLiveLicenseForUpdates($plugin);
            $plugin->setHttpPost(static function () use ($hash, $size): array {
                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [
                            'shieldx-pulse' => [
                                'id' => 'shieldx-pulse',
                                'name' => 'SHIELD-X Pulse',
                                'type' => 'addon',
                                'version' => '1.1.4',
                                'sha256' => $hash,
                                'size' => $size,
                                'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=pulse',
                            ],
                        ],
                    ]),
                ];
            });
            $plugin->setDownloader(static function () use ($zipPath): string {
                $copy = tempnam(sys_get_temp_dir(), 'shieldx-update-copy-');
                copy($zipPath, $copy);

                return (string) $copy;
            });
            try {
                $result = $plugin->applyAddonUpdates(true);

                self::assertFalse($result['ok']);
                self::assertSame(0, $result['updated']);
                self::assertSame(1, $result['failed']);
                self::assertFileExists($addonDir . '/old-runtime.php');
                self::assertFileDoesNotExist($addonDir . '/new-runtime.php');
                self::assertStringContainsString('Version: 1.1.1', (string) file_get_contents($addonDir . '/addon.php'));
                self::assertSame([], glob(dirname($addonDir) . '/.shieldx-pulse-staging-*') ?: []);
            } finally {
                if (is_file($zipPath)) {
                    unlink($zipPath);
                }
            }
        }

        public function testApplySingleAddonProductInstallsMissingAddon(): void
        {
            if (!class_exists('\\ZipArchive')) {
                self::markTestSkipped('ZipArchive is required for add-on install tests.');
            }

            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $zipPath = $this->addonZip('shieldx-notifications', '1.1.1');
            $hash = hash_file('sha256', $zipPath);
            $size = filesize($zipPath);

            $plugin = new UpdatesPlugin();
            $this->allowLiveLicenseForUpdates($plugin);
            $plugin->setHttpPost(static function () use ($hash, $size): array {
                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode([
                        'ok' => true,
                        'protected' => true,
                        'products' => [
                            'shieldx-notifications' => [
                                'id' => 'shieldx-notifications',
                                'name' => 'SHIELD-X Notifications',
                                'type' => 'addon',
                                'version' => '1.1.1',
                                'sha256' => $hash,
                                'size' => $size,
                                'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=notifications',
                            ],
                        ],
                    ]),
                ];
            });
            $plugin->setDownloader(static function () use ($zipPath): string {
                $copy = tempnam(sys_get_temp_dir(), 'shieldx-update-copy-');
                copy($zipPath, $copy);

                return (string) $copy;
            });

            try {
                $result = $plugin->applyProductUpdate('shieldx-notifications', true);

                self::assertTrue($result['ok']);
                self::assertSame(1, $result['updated']);
                self::assertFileExists((string) SHIELDX_ADDON_DIR . 'shieldx-notifications/addon.php');
                self::assertStringContainsString('Version: 1.1.1', (string) file_get_contents((string) SHIELDX_ADDON_DIR . 'shieldx-notifications/addon.php'));
                $registry = json_decode((string) file_get_contents((string) SHIELDX_ADDON_DIR . '.shieldx-addons.json'), true);
                self::assertSame(['shieldx-notifications'], $registry['addons'] ?? null);
            } finally {
                if (is_file($zipPath)) {
                    unlink($zipPath);
                }
            }
        }

        public function testApplyAddonUpdatesRequiresLiveLicenseValidation(): void
        {
            $this->storeActiveLicense('SHIELDX-TEST-LICENSE-KEY');
            $plugin = new UpdatesPlugin();
            $licenseChecks = 0;
            $plugin->setLicenseValidator(static function () use (&$licenseChecks): array {
                $licenseChecks++;

                return [
                    'ok' => false,
                    'status' => LicenseSettings::STATUS_INVALID,
                    'message' => 'License revoked.',
                ];
            });
            $plugin->setHttpPost(static function (): array {
                $GLOBALS['shieldx_updates_requests'][] = true;

                return [
                    'response' => ['code' => 200],
                    'body' => wp_json_encode(['ok' => true, 'products' => []]),
                ];
            });

            $result = $plugin->applyAddonUpdates(true);

            self::assertFalse($result['ok']);
            self::assertSame('License revoked.', $result['message']);
            self::assertSame(1, $licenseChecks);
            self::assertArrayNotHasKey('shieldx_updates_requests', $GLOBALS);
        }

        public function testDownloadAndVerifyPackageRequiresNonEmptyExactSizeMetadata(): void
        {
            $source = tempnam(sys_get_temp_dir(), 'shieldx-update-source-');
            if ($source === false) {
                self::fail('Could not create update source fixture.');
            }
            file_put_contents($source, 'signed-package');

            $plugin = new UpdatesPlugin();
            $method = new \ReflectionMethod(UpdatesPlugin::class, 'downloadAndVerifyPackage');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $downloaded = '';
            $plugin->setDownloader(static function () use ($source, &$downloaded): string {
                $downloaded = (string) tempnam(sys_get_temp_dir(), 'shieldx-update-copy-');
                copy($source, $downloaded);

                return $downloaded;
            });

            try {
                $baseProduct = [
                    'download_url' => 'https://xerotact.com/update-server/shield-x/version.php?download=1&token=test',
                    'sha256' => hash_file('sha256', $source),
                ];

                $missing = $method->invoke($plugin, $baseProduct);
                self::assertFalse((bool) ($missing['ok'] ?? true));
                self::assertSame('Package size metadata missing.', $missing['message'] ?? '');
                self::assertSame('', $downloaded);

                $mismatch = $method->invoke($plugin, $baseProduct + ['size' => filesize($source) + 1]);
                self::assertFalse((bool) ($mismatch['ok'] ?? true));
                self::assertSame('Package size verification failed.', $mismatch['message'] ?? '');
                self::assertNotSame('', $downloaded);
                self::assertFileDoesNotExist($downloaded);
            } finally {
                if (is_file($source)) {
                    unlink($source);
                }
                if ($downloaded !== '' && is_file($downloaded)) {
                    unlink($downloaded);
                }
            }
        }

        private function storeActiveLicense(string $key): void
        {
            if (!function_exists('openssl_encrypt')) {
                self::markTestSkipped('OpenSSL is required for encrypted license settings.');
            }

            $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
                'status' => LicenseSettings::STATUS_ACTIVE,
                'license_key' => LicenseSettings::protectLicenseKey($key),
                'license_key_mask' => LicenseSettings::maskLicenseKey($key),
                'instance' => 'https://example.test',
            ];
        }

        private function allowLiveLicenseForUpdates(UpdatesPlugin $plugin): void
        {
            $plugin->setLicenseValidator(static function (): array {
                return [
                    'ok' => true,
                    'status' => LicenseSettings::STATUS_ACTIVE,
                    'message' => 'License valid.',
                ];
            });
        }

        private function writeLocalAddon(string $id, string $version): string
        {
            $dir = (string) SHIELDX_ADDON_DIR . $id;
            mkdir($dir, 0777, true);
            file_put_contents($dir . '/addon.php', "<?php\n/**\n * Add-on Name: " . $id . "\n * Version: " . $version . "\n */\n");
            $this->resetRegistryRuntime();

            return $dir;
        }

        private function addonZip(string $id, string $version): string
        {
            [$privateKey, $publicKey] = $this->temporarySigningKeyPair();
            $this->trustAddonSigningPublicKey($publicKey);

            $entries = [
                $id . '/addon.php' => "<?php\n/**\n * Add-on Name: " . $id . "\n * Version: " . $version . "\n */\n",
                $id . '/new-runtime.php' => '<?php // new',
            ];
            $payloadHash = $this->addonZipPayloadHash($entries);
            $signature = '';
            self::assertTrue(openssl_sign($payloadHash, $signature, $privateKey, OPENSSL_ALGO_SHA256));
            $entries[$id . '/shieldx-signature.json'] = (string) json_encode([
                'algorithm' => 'sha256-rsa',
                'payload_sha256' => $payloadHash,
                'signature' => base64_encode($signature),
            ], JSON_UNESCAPED_SLASHES);

            $zipPath = sys_get_temp_dir() . '/shieldx-updates-addon-' . bin2hex(random_bytes(4)) . '.zip';
            $archive = new \ZipArchive();
            self::assertTrue($archive->open($zipPath, \ZipArchive::CREATE));
            foreach ($entries as $name => $contents) {
                $archive->addFromString($name, $contents);
            }
            $archive->close();

            return $zipPath;
        }

        /**
         * @return array{0:string,1:string}
         */
        private function temporarySigningKeyPair(): array
        {
            static $pair = null;

            if (!class_exists('\\ZipArchive') || !function_exists('openssl_pkey_new') || !function_exists('openssl_sign')) {
                self::markTestSkipped('ZipArchive and OpenSSL are required for signed add-on update tests.');
            }

            if (is_array($pair)) {
                return $pair;
            }

            $key = openssl_pkey_new([
                'private_key_bits' => 2048,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ]);
            if ($key === false) {
                self::markTestSkipped('OpenSSL could not create a temporary RSA key.');
            }

            $privateKey = '';
            self::assertTrue(openssl_pkey_export($key, $privateKey));
            $details = openssl_pkey_get_details($key);
            self::assertIsArray($details);
            $publicKey = (string) ($details['key'] ?? '');
            self::assertNotSame('', $publicKey);

            $pair = [$privateKey, $publicKey];

            return $pair;
        }

        private function trustAddonSigningPublicKey(string $publicKey): void
        {
            if (!defined('SHIELDX_ADDON_SIGNING_PUBLIC_KEY')) {
                define('SHIELDX_ADDON_SIGNING_PUBLIC_KEY', $publicKey);
            }
        }

        /**
         * @param array<string,string> $entries
         */
        private function addonZipPayloadHash(array $entries): string
        {
            ksort($entries);
            $manifest = '';

            foreach ($entries as $name => $contents) {
                $manifest .= $name . "\0" . hash('sha256', $contents) . "\n";
            }

            return hash('sha256', $manifest);
        }

        private function resetRegistryRuntime(): void
        {
            RequestCache::clear();
            RequestCache::forget(AddonRegistry::class);
            foreach (['discovered', 'loaded', 'loadedSources'] as $propertyName) {
                $property = new \ReflectionProperty(AddonRegistry::class, $propertyName);
                if (PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue(null, $propertyName === 'discovered' ? false : []);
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
}
