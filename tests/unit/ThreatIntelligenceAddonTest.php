<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Licensing\LicenseSettings;
use ShieldX\Security\VirtualPatchBundleVerifier;
use ShieldX\Security\VirtualPatchCanonicalizer;
use ShieldX\Security\VirtualPatchRepository;
use ShieldX\Security\VirtualPatchUpdateService;
use ShieldX\Support\AdminFlashNotice;
use ShieldXThreatIntelligence\ThreatIntelligencePlugin;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-threat-intelligence/addon.php';

final class ThreatIntelligenceAddonTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];
        $GLOBALS['wp_version'] = '6.5.0';
    }

    public function testManifestRegistersPrivateAddonAndSixHourSchedule(): void
    {
        $plugin = new ThreatIntelligencePlugin();
        $manifests = $plugin->registerManifest([]);
        $schedules = $plugin->cronSchedules([]);

        self::assertSame('shieldx-threat-intelligence', $manifests[0]['id']);
        self::assertSame('SHIELD-X Threat Intelligence', $manifests[0]['name']);
        self::assertNotEmpty($manifests[0]['signature'] ?? []);
        self::assertSame(21600, $schedules['shieldx_six_hours']['interval']);
        self::assertSame('https://xerotact.com/update-server/shield-x/threat-intelligence.php', ThreatIntelligencePlugin::DEFAULT_FEED_URL);
    }

    public function testPageDisplaysUpdateResultNotices(): void
    {
        foreach (['shieldx_ti_error' => 'error', 'shieldx_ti' => 'success'] as $key => $tone) {
            AdminFlashNotice::store($key, 'Update result: <script>alert(1)</script> & details.');
            ob_start();
            try {
                (new ThreatIntelligencePlugin())->renderPage();
                $html = (string) ob_get_contents();
            } finally {
                ob_end_clean();
            }

            self::assertStringContainsString('notice-' . $tone, $html);
            self::assertStringContainsString('Update result:', $html);
            self::assertStringContainsString('&amp; details.', $html);
            self::assertStringNotContainsString('<script>', $html);
        }
    }

    public function testHeaderActionHasDistinctIconAndExplicitAccessibleName(): void
    {
        $plugin = new ThreatIntelligencePlugin();
        $actions = $plugin->registerHeaderAction([], 'shield-x-setup', [ThreatIntelligencePlugin::ID => []]);

        self::assertSame('shield-search', $actions[0]['icon']);
        self::assertSame('SHIELD-X Threat Intelligence, Update required', $actions[0]['screen_reader_text']);
        self::assertNotSame(\ShieldX\Admin\Iconoir::svg('activity'), \ShieldX\Admin\Iconoir::svg('shield-search'));
    }

    public function testStatusRetainsLastVerifiedDefinitionStateDuringFailures(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_virtual_patch_feed_state'] = [
            'version' => '2026.08.12',
            'sequence' => 12,
            'verified_at' => gmdate('c'),
            'last_error' => 'Temporary network failure.',
        ];

        $status = (new ThreatIntelligencePlugin())->statusSummary();

        self::assertSame('healthy', $status['status']);
        self::assertSame('2026.08.12', $status['version']);
        self::assertSame(12, $status['sequence']);
        self::assertSame('Temporary network failure.', $status['last_error']);
    }

    public function testLifecycleManifestClearsOnlyItsScheduledUpdate(): void
    {
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];
        wp_schedule_event(time() + 60, 'shieldx_six_hours', ThreatIntelligencePlugin::CRON_HOOK);
        wp_schedule_event(time() + 60, 'hourly', 'unrelated_hook');

        $plugin = new ThreatIntelligencePlugin();
        $plugin->deactivate(['id' => ThreatIntelligencePlugin::ID]);

        self::assertFalse(wp_next_scheduled(ThreatIntelligencePlugin::CRON_HOOK));
        self::assertNotFalse(wp_next_scheduled('unrelated_hook'));
        self::assertSame(ThreatIntelligencePlugin::CRON_HOOK, $GLOBALS['shieldx_test_cron_mutations'][2]['hook']);
    }

    public function testInventoryChangesInvalidateCompiledVirtualPatchRules(): void
    {
        set_transient('shieldx_virtual_patch_compiled_rules', [['id' => 'stale']], 300);

        (new ThreatIntelligencePlugin())->queueInventorySync();

        self::assertFalse(get_transient('shieldx_virtual_patch_compiled_rules'));
        self::assertNotFalse(wp_next_scheduled(ThreatIntelligencePlugin::CONTINUATION_HOOK));
    }

    public function testDownloadedSignedBundleIsHandedToCoreAndActivatedInMonitorMode(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        $publicKey = (string) ($details['key'] ?? '');
        self::assertNotSame('', $publicKey);

        $definition = [
            'id' => 'SX-VP-ADDON.001',
            'revision' => 1,
            'title' => 'Downloaded test definition',
            'severity' => 'high',
            'component' => ['type' => 'wordpress', 'slug' => 'wordpress', 'affected_versions' => '<=6.5.0', 'fixed_in' => '6.5.1'],
            'matcher' => [
                'methods' => ['POST'],
                'path_prefixes' => ['/wp-json/example/v1/'],
                'fields' => ['body'],
                'patterns' => ['~<script~i'],
            ],
            'references' => ['https://example.test/advisory'],
            'expires_at' => gmdate('c', time() + 7200),
        ];
        $definition['definition_hash'] = VirtualPatchCanonicalizer::definitionHash($definition);
        $bundle = [
            'schema' => VirtualPatchBundleVerifier::SCHEMA,
            'version' => '2026.08.13.1',
            'type' => 'full',
            'sequence' => 1,
            'base_sequence' => 0,
            'issued_at' => gmdate('c', time() - 60),
            'expires_at' => gmdate('c', time() + 7200),
            'key_id' => 'test-key',
            'definitions' => [$definition],
            'revocations' => [],
        ];
        self::assertTrue(openssl_sign(VirtualPatchCanonicalizer::json($bundle), $signature, $key, OPENSSL_ALGO_SHA256));
        $bundle['signature'] = base64_encode($signature);
        $payload = VirtualPatchCanonicalizer::json($bundle);

        $repository = new VirtualPatchRepository();
        $service = new VirtualPatchUpdateService(new VirtualPatchBundleVerifier(['test-key' => $publicKey]), $repository);
        $plugin = new ThreatIntelligencePlugin();
        $plugin->setLicenseSettingsForTests(new LicenseSettings([
            'license_key' => LicenseSettings::protectLicenseKey('test-license-key'),
            'status' => LicenseSettings::STATUS_ACTIVE,
        ]));
        $plugin->setHttpPostForTests(static function (string $url, array $args) use ($payload): array {
            self::assertSame(ThreatIntelligencePlugin::DEFAULT_FEED_URL, $url);
            self::assertSame('test-license-key', $args['body']['key']);

            return ['response' => ['code' => 200], 'body' => $payload];
        });
        $plugin->setBundleProcessorForTests(static function (string $body, string $source) use ($service): array {
            return $service->processSignedBundle($body, $source);
        });

        $result = $plugin->downloadAndApply();

        self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
        self::assertSame('monitor', $repository->all()['SX-VP-ADDON.001']['state']);
        self::assertSame(1, $repository->feedState()['sequence']);
    }

    public function testOnlyAffectedInstalledComponentRepositoryIsDownloaded(): void
    {
        $catalog = [
            'sequence' => 7,
            'repositories' => [
                $this->catalogEntry('plugin:profilegrid-user-profiles-groups-and-communities', 'plugin', 'profilegrid-user-profiles-groups-and-communities', '<=5.9.4'),
                $this->catalogEntry('plugin:not-installed', 'plugin', 'not-installed', '<=9.0.0'),
                $this->catalogEntry('theme:unused-theme', 'theme', 'unused-theme', '<=2.0.0'),
            ],
        ];
        $requests = [];
        $plugin = $this->configuredPlugin();
        $plugin->setInventoryProviderForTests(static function (): array {
            return [
                'plugin' => ['profilegrid-user-profiles-groups-and-communities' => '5.9.3'],
                'theme' => [],
            ];
        });
        $plugin->setCatalogProcessorForTests(static function () use ($catalog): array {
            return ['ok' => true, 'error_code' => '', 'message' => '', 'catalog' => $catalog];
        });
        $plugin->setRepositoryProcessorForTests(static function (string $body, array $entry): array {
            self::assertSame('plugin:profilegrid-user-profiles-groups-and-communities', $entry['repository_id']);

            return ['ok' => true, 'summary' => ['installed' => 1]];
        });
        $plugin->setHttpPostForTests(static function (string $url, array $args) use (&$requests): array {
            unset($url);
            $requests[] = $args['body'];

            return ['response' => ['code' => 200], 'body' => '{"ok":true}'];
        });

        $result = $plugin->downloadAndApply();

        self::assertTrue($result['ok']);
        self::assertCount(2, $requests);
        self::assertSame('catalog', $requests[0]['resource']);
        self::assertSame('repository', $requests[1]['resource']);
        self::assertSame('plugin:profilegrid-user-profiles-groups-and-communities', $requests[1]['repository_id']);
    }

    public function testAbsentOrFixedComponentsDoNotDownloadRepositories(): void
    {
        $catalog = [
            'sequence' => 8,
            'repositories' => [
                $this->catalogEntry('plugin:profilegrid-user-profiles-groups-and-communities', 'plugin', 'profilegrid-user-profiles-groups-and-communities', '<=5.9.4'),
            ],
        ];
        $requests = [];
        $plugin = $this->configuredPlugin();
        $plugin->setInventoryProviderForTests(static function (): array {
            return ['plugin' => ['profilegrid-user-profiles-groups-and-communities' => '6.0.0'], 'theme' => []];
        });
        $plugin->setCatalogProcessorForTests(static function () use ($catalog): array {
            return ['ok' => true, 'error_code' => '', 'message' => '', 'catalog' => $catalog];
        });
        $plugin->setHttpPostForTests(static function (string $url, array $args) use (&$requests): array {
            unset($url);
            $requests[] = $args['body'];

            return ['response' => ['code' => 200], 'body' => '{"ok":true}'];
        });

        $result = $plugin->downloadAndApply();

        self::assertTrue($result['ok']);
        self::assertCount(1, $requests);
        self::assertSame('catalog', $requests[0]['resource']);
    }

    public function testUpdateRemovesStoredRepositoryAfterItsPluginIsUninstalled(): void
    {
        $repositoryId = 'plugin:profilegrid-user-profiles-groups-and-communities';
        $definition = [
            'id' => 'SX-VP-STALE-PROFILEGRID',
            'revision' => 1,
            'title' => 'Stored ProfileGrid patch',
            'severity' => 'high',
            'component' => [
                'type' => 'plugin',
                'slug' => 'profilegrid-user-profiles-groups-and-communities',
                'affected_versions' => '<=5.9.4',
                'fixed_in' => '5.9.5',
            ],
            'matcher' => [
                'methods' => ['POST'],
                'path_prefixes' => ['/wp-json/profilegrid/'],
                'fields' => ['body'],
                'patterns' => ['~delete_notification~i'],
            ],
            'expires_at' => gmdate('c', time() + 7200),
        ];
        $definition['definition_hash'] = VirtualPatchCanonicalizer::definitionHash($definition);
        $repository = new VirtualPatchRepository();
        $repository->applyRepositoryBundle([
            'repository_id' => $repositoryId,
            'component' => ['type' => 'plugin', 'slug' => 'profilegrid-user-profiles-groups-and-communities'],
            'version' => '2026.08.14.1',
            'type' => 'full',
            'sequence' => 1,
            'definitions' => [$definition],
            'revocations' => [],
        ]);
        self::assertArrayHasKey($repositoryId, $repository->repositoryStates());

        $catalog = ['sequence' => 9, 'repositories' => [
            $this->catalogEntry(
                $repositoryId,
                'plugin',
                'profilegrid-user-profiles-groups-and-communities',
                '<=5.9.4'
            ),
        ]];
        $requests = [];
        $plugin = $this->configuredPlugin();
        $plugin->setInventoryProviderForTests(static function (): array {
            return ['plugin' => [], 'theme' => []];
        });
        $plugin->setCatalogProcessorForTests(static function () use ($catalog): array {
            return ['ok' => true, 'error_code' => '', 'message' => '', 'catalog' => $catalog];
        });
        $plugin->setHttpPostForTests(static function (string $url, array $args) use (&$requests): array {
            unset($url);
            $requests[] = $args['body'];

            return ['response' => ['code' => 200], 'body' => '{"ok":true}'];
        });

        $result = $plugin->downloadAndApply();

        self::assertTrue($result['ok']);
        self::assertCount(1, $requests);
        self::assertArrayNotHasKey($repositoryId, (new VirtualPatchRepository())->repositoryStates());
        self::assertArrayNotHasKey('SX-VP-STALE-PROFILEGRID', (new VirtualPatchRepository())->all());
    }

    public function testPublishedCatalogDownloadsOnlyTheInstalledAffectedRepository(): void
    {
        $artifactRoot = dirname(__DIR__, 2) . '/scripts/threat-intelligence/published';
        $catalog = (string) file_get_contents($artifactRoot . '/catalog/current.json');
        self::assertNotSame('', $catalog);
        $requests = [];
        $plugin = $this->configuredPlugin();
        $plugin->setInventoryProviderForTests(static function (): array {
            return [
                'plugin' => [
                    'elementor' => '4.0.5',
                    'hostinger' => '3.0.75',
                    'contact-form-7' => '5.8.3',
                    'classic-editor' => '1.7.0',
                    'profilegrid-user-profiles-groups-and-communities' => '6.0.0.1',
                ],
                'theme' => [],
            ];
        });
        $plugin->setHttpPostForTests(static function (string $url, array $args) use (&$requests, $artifactRoot, $catalog): array {
            unset($url);
            $request = (array) ($args['body'] ?? []);
            $requests[] = $request;
            if ((string) ($request['resource'] ?? '') === 'catalog') {
                return ['response' => ['code' => 200], 'body' => $catalog];
            }
            self::assertSame('plugin:contact-form-7', (string) ($request['repository_id'] ?? ''));
            $body = (string) file_get_contents($artifactRoot . '/repositories/plugin/contact-form-7/current.json');

            return ['response' => ['code' => 200], 'body' => $body];
        });

        $result = $plugin->downloadAndApply();

        self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
        self::assertCount(2, $requests);
        self::assertSame('catalog', $requests[0]['resource']);
        self::assertSame('repository', $requests[1]['resource']);
        self::assertSame('plugin:contact-form-7', $requests[1]['repository_id']);
        $definitions = (new VirtualPatchRepository())->all();
        self::assertArrayHasKey('SX-VP-3CE99B9DB02115F6', $definitions);
        self::assertSame('monitor', $definitions['SX-VP-3CE99B9DB02115F6']['state']);
    }

    private function configuredPlugin(): ThreatIntelligencePlugin
    {
        $plugin = new ThreatIntelligencePlugin();
        $plugin->setLicenseSettingsForTests(new LicenseSettings([
            'license_key' => LicenseSettings::protectLicenseKey('test-license-key'),
            'status' => LicenseSettings::STATUS_ACTIVE,
        ]));

        return $plugin;
    }

    /** @return array<string,mixed> */
    private function catalogEntry(string $repositoryId, string $type, string $slug, string $selector): array
    {
        return [
            'repository_id' => $repositoryId,
            'component' => ['type' => $type, 'slug' => $slug],
            'selectors' => [$selector],
            'sequence' => 1,
            'version' => '2026.08.14.1',
            'expires_at' => gmdate('c', time() + 7200),
            'sha256' => str_repeat('a', 64),
            'bytes' => 11,
            'definition_count' => 1,
        ];
    }
}

namespace ShieldXThreatIntelligence;

function wp_nonce_url(string $url, string $action): string
{
    return $url . '&_wpnonce=test';
}

function esc_html_e(string $text, string $domain): void
{
    echo esc_html($text);
}

function esc_html(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
}

function esc_url(string $url): string
{
    return htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
}

function esc_attr__(string $text, string $domain): string
{
    return esc_html($text);
}
