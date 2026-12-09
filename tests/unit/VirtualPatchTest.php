<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\VirtualPatchBundleVerifier;
use ShieldX\Security\VirtualPatchCatalogVerifier;
use ShieldX\Security\VirtualPatchCanonicalizer;
use ShieldX\Security\VirtualPatchRepository;
use ShieldX\Security\VirtualPatchUpdateService;
use ShieldX\Security\WafSettings;

final class VirtualPatchTest extends TestCase
{
    /** @var resource|\OpenSSLAsymmetricKey */
    private $privateKey;

    /** @var string */
    private $publicKey;

    public function testVirtualPatchManagementIsOnlyLinkedFromThreatIntelligence(): void
    {
        $root = dirname(__DIR__, 2);
        $adminSource = str_replace(["\r\n", "\r"], "\n", (string) file_get_contents($root . '/src/plugin/includes/Admin/VirtualPatchAdmin.php'));
        $threatSource = (string) file_get_contents($root . '/src/plugin/addons/shieldx-threat-intelligence/includes/ThreatIntelligencePlugin.php');

        self::assertStringContainsString("add_submenu_page(\n            null,", $adminSource);
        self::assertStringContainsString("admin.php?page=shield-x-threat-intelligence", $adminSource);
        self::assertStringContainsString("admin.php?page=shield-x-virtual-patches", $threatSource);
        self::assertStringNotContainsString('shieldx_admin_header_actions', $adminSource);
    }

    public function testVirtualPatchStateNoticeRequiresTheRedirectNonce(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/VirtualPatchAdmin.php');
        $nonceCheck = strpos($source, "wp_verify_nonce(\$noticeNonce, 'shieldx_virtual_patch_notice') !== false");
        $statusRead = strpos($source, "\$_GET['shieldx_virtual_patch']");

        self::assertStringContainsString("wp_create_nonce('shieldx_virtual_patch_notice')", $source);
        self::assertIsInt($nonceCheck);
        self::assertIsInt($statusRead);
        self::assertLessThan($statusRead, $nonceCheck);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_filter_callbacks'] = [];
        $GLOBALS['wp_version'] = '6.5.0';

        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        $this->privateKey = $key;
        $this->publicKey = (string) ($details['key'] ?? '');
        self::assertNotSame('', $this->publicKey);
    }

    public function testVerifiedDefinitionInstallsInMonitorAndRequiresExplicitEnforcement(): void
    {
        $bundle = $this->signedBundle(1);
        $verifier = new VirtualPatchBundleVerifier(['test-key' => $this->publicKey]);
        $verified = $verifier->verify($bundle);

        self::assertTrue($verified['ok']);
        $repository = new VirtualPatchRepository();
        self::assertSame(['installed' => 1, 'updated' => 0, 'revoked' => 0, 'superseded' => 0], $repository->applyBundle($verified['bundle']));
        self::assertSame('monitor', $repository->all()['SX-VP-TEST.001']['state']);
        self::assertSame('log', $repository->activeRules()[0]['action']);

        self::assertTrue($repository->setState('SX-VP-TEST.001', 'block', 42));
        self::assertSame('block', $repository->all()['SX-VP-TEST.001']['state']);
        self::assertSame('block', $repository->activeRules()[0]['action']);
        self::assertSame(42, $repository->all()['SX-VP-TEST.001']['approved_by']);
    }

    public function testSignedQueryAndPathMatchersUseTheirOwnRequestFields(): void
    {
        $query = $this->signedBundle(1)['definitions'][0];
        $query['matcher']['fields'] = ['query'];
        $query['matcher']['patterns'] = ['~fixture-query-marker~'];
        $query['definition_hash'] = VirtualPatchCanonicalizer::definitionHash($query);

        $path = $query;
        $path['id'] = 'SX-VP-TEST.002';
        $path['matcher']['fields'] = ['path'];
        $path['matcher']['patterns'] = ['~fixture-path-marker~'];
        $path['definition_hash'] = VirtualPatchCanonicalizer::definitionHash($path);

        $verifier = new VirtualPatchBundleVerifier(['test-key' => $this->publicKey]);
        $verified = $verifier->verify($this->signedBundle(1, [$query, $path]));
        self::assertTrue($verified['ok']);
        $repository = new VirtualPatchRepository();
        $repository->applyBundle($verified['bundle']);

        $request = [
            'method' => 'POST',
            'path' => '/wp-json/example/v1/fixture-path-marker',
            'uri' => '/wp-json/example/v1/fixture-path-marker?tag=fixture-query-marker',
            'query_string' => 'tag=fixture-query-marker',
        ];
        $settings = new WafSettings(['mode' => 'enforce']);
        $monitor = new MinimalWaf($repository->activeRules(), $settings);
        $result = $monitor->evaluate($request);
        self::assertSame('log', $result['action']);
        self::assertSame([$query['id'], $path['id']], $result['rules']);

        self::assertTrue($repository->setState($query['id'], 'block', 42));
        self::assertTrue($repository->setState($path['id'], 'block', 42));
        $repository->activeRules();
        $enforce = new MinimalWaf($repository->activeRules(), $settings);
        self::assertSame('block', $enforce->evaluate($request)['action']);
        self::assertSame([$query['id'], $path['id']], $enforce->evaluate($request)['blocking_rules']);

        $request['path'] = '/wp-json/example/v1/fixture-query-marker';
        $request['uri'] = '/wp-json/example/v1/fixture-query-marker?tag=fixture-path-marker';
        $request['query_string'] = 'tag=fixture-path-marker';
        self::assertFalse($enforce->evaluate($request)['matched']);
    }

    public function testVerifierRejectsReplayAndTampering(): void
    {
        $bundle = $this->signedBundle(2);
        $verifier = new VirtualPatchBundleVerifier(['test-key' => $this->publicKey]);

        self::assertSame('replay', $verifier->verify($bundle, 2)['error_code']);
        $bundle['definitions'][0]['matcher']['patterns'][0] = '~tampered~i';
        self::assertSame('definition_hash', $verifier->verify($bundle, 1)['error_code']);
    }

    public function testIncrementalSequenceMustBeContiguousAndKeyIdsArePinned(): void
    {
        $nextKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($nextKey);
        $nextDetails = openssl_pkey_get_details($nextKey);
        self::assertIsArray($nextDetails);
        $nextPublicKey = (string) ($nextDetails['key'] ?? '');
        self::assertNotSame('', $nextPublicKey);

        $verifier = new VirtualPatchBundleVerifier([
            'test-key' => $this->publicKey,
            'next-key' => $nextPublicKey,
        ]);
        $skipped = $this->signedBundle(4, [], [], 'incremental', 2);

        self::assertSame('sequence_gap', $verifier->verify($skipped, 2)['error_code']);

        $rotated = $this->signedBundle(3, [], [], 'incremental', 2);
        $rotated['key_id'] = 'next-key';
        unset($rotated['signature']);
        self::assertTrue(openssl_sign(VirtualPatchCanonicalizer::json($rotated), $rotatedSignature, $nextKey, OPENSSL_ALGO_SHA256));
        $rotated['signature'] = base64_encode($rotatedSignature);
        self::assertTrue($verifier->verify($rotated, 2)['ok']);

        $unknown = $this->signedBundle(1);
        $unknown['key_id'] = 'unknown-key';
        unset($unknown['signature']);
        self::assertTrue(openssl_sign(VirtualPatchCanonicalizer::json($unknown), $signature, $this->privateKey, OPENSSL_ALGO_SHA256));
        $unknown['signature'] = base64_encode($signature);

        self::assertSame('signature', $verifier->verify($unknown)['error_code']);
    }

    public function testRevocationImmediatelyRemovesAnEnforcedRule(): void
    {
        $repository = new VirtualPatchRepository();
        $repository->applyBundle($this->signedBundle(1));
        self::assertTrue($repository->setState('SX-VP-TEST.001', 'challenge', 7));

        $revocation = $this->signedBundle(2, [], [
            ['id' => 'SX-VP-TEST.001', 'reason' => 'Matcher withdrawn'],
        ], 'incremental', 1);
        $repository->applyBundle($revocation);

        self::assertSame('revoked', $repository->all()['SX-VP-TEST.001']['state']);
        self::assertSame([], $repository->activeRules());
        self::assertFalse($repository->setState('SX-VP-TEST.001', 'block', 7));
    }

    public function testExpiredOrFixedDefinitionsCannotRemainInEnforcement(): void
    {
        $expired = $this->signedBundle(1);
        $expired['definitions'][0]['expires_at'] = gmdate('c', time() - 60);
        $repository = new VirtualPatchRepository();
        $repository->applyBundle($expired);

        self::assertSame('expired-monitor', $repository->all()['SX-VP-TEST.001']['state']);
        self::assertSame([], $repository->activeRules());
        self::assertFalse($repository->setState('SX-VP-TEST.001', 'block', 7));

        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['wp_version'] = '6.5.1';
        $repository = new VirtualPatchRepository();
        $repository->applyBundle($this->signedBundle(1));

        self::assertSame('fixed-monitor', $repository->all()['SX-VP-TEST.001']['state']);
        self::assertSame([], $repository->activeRules());
        self::assertFalse($repository->setState('SX-VP-TEST.001', 'challenge', 7));
    }

    public function testSignedCatalogBindsARepositoryArtifact(): void
    {
        $repositoryBundle = $this->signedRepositoryBundle('plugin:sample-plugin', 'plugin', 'sample-plugin', 1);
        $payload = VirtualPatchCanonicalizer::json($repositoryBundle);
        $entry = [
            'repository_id' => 'plugin:sample-plugin',
            'component' => ['type' => 'plugin', 'slug' => 'sample-plugin'],
            'selectors' => ['<=1.2.0'],
            'sequence' => 1,
            'version' => '2026.08.14.1',
            'expires_at' => (string) $repositoryBundle['expires_at'],
            'sha256' => hash('sha256', $payload),
            'bytes' => strlen($payload),
            'definition_count' => 1,
        ];
        $catalog = $this->signedCatalog(1, [$entry]);
        $repository = new VirtualPatchRepository();
        $service = new VirtualPatchUpdateService(
            new VirtualPatchBundleVerifier(['test-key' => $this->publicKey]),
            $repository,
            new VirtualPatchCatalogVerifier(['test-key' => $this->publicKey])
        );

        $catalogPayload = VirtualPatchCanonicalizer::json($catalog);
        self::assertTrue($service->processSignedCatalog($catalogPayload)['ok']);
        self::assertTrue($service->processSignedCatalog($catalogPayload)['ok']);
        self::assertTrue($service->processSignedRepositoryBundle($payload, $entry)['ok']);
        self::assertSame(1, $repository->feedState('plugin:sample-plugin')['sequence']);

        $entry['sha256'] = str_repeat('a', 64);
        self::assertSame('artifact_binding', $service->processSignedRepositoryBundle($payload, $entry)['error_code']);
    }

    public function testCatalogValidityFailureExplainsExpiryAndFutureIssueTime(): void
    {
        $now = time();
        $verifier = new VirtualPatchCatalogVerifier(['test-key' => $this->publicKey], static function () use ($now): int {
            return $now;
        });
        $catalog = $this->signedCatalog(1, []);
        $catalog['issued_at'] = gmdate('c', $now - 7200);
        $catalog['expires_at'] = gmdate('c', $now - 60);

        $expired = $verifier->verify($catalog);
        self::assertFalse($expired['ok']);
        self::assertSame('freshness', $expired['error_code']);
        self::assertStringContainsString('expired', $expired['message']);
        self::assertStringContainsString('publisher', $expired['message']);

        $catalog['issued_at'] = gmdate('c', $now + 600);
        $catalog['expires_at'] = gmdate('c', $now + 7200);
        $future = $verifier->verify($catalog);
        self::assertFalse($future['ok']);
        self::assertSame('freshness', $future['error_code']);
        self::assertStringContainsString('clock', $future['message']);
    }

    public function testUnchangedCatalogCheckRefreshesVerificationState(): void
    {
        $catalog = $this->signedCatalog(1, []);
        $payload = VirtualPatchCanonicalizer::json($catalog);
        $repository = new VirtualPatchRepository();
        $service = new VirtualPatchUpdateService(
            new VirtualPatchBundleVerifier(['test-key' => $this->publicKey]),
            $repository,
            new VirtualPatchCatalogVerifier(['test-key' => $this->publicKey])
        );

        self::assertTrue($service->processSignedCatalog($payload)['ok']);
        $staleVerifiedAt = gmdate('c', time() - 90000);
        $state = $repository->catalogState();
        $state['verified_at'] = $staleVerifiedAt;
        $state['last_error'] = 'A previous catalog check failed.';
        $state['last_error_code'] = 'temporary_failure';
        $GLOBALS['shieldx_test_options']['shieldx_virtual_patch_catalog_state'] = $state;

        $result = $service->processSignedCatalog($payload);
        $refreshed = $repository->catalogState();

        self::assertTrue($result['ok']);
        self::assertGreaterThan(strtotime($staleVerifiedAt), strtotime((string) $refreshed['verified_at']));
        self::assertSame('', $refreshed['last_error']);
        self::assertArrayNotHasKey('last_error_code', $refreshed);
    }

    public function testFullSnapshotsSupersedeOnlyTheirOwnRepository(): void
    {
        add_filter(
            'shieldx_virtual_patch_component_version',
            static function (string $version, string $type, string $slug): string {
                return $type === 'plugin' && in_array($slug, ['plugin-a', 'plugin-b'], true) ? '1.2.0' : $version;
            },
            10,
            3
        );
        $repository = new VirtualPatchRepository();
        $pluginA = $this->signedRepositoryBundle('plugin:plugin-a', 'plugin', 'plugin-a', 1, 'SX-VP-PLUGIN-A');
        $pluginB = $this->signedRepositoryBundle('plugin:plugin-b', 'plugin', 'plugin-b', 1, 'SX-VP-PLUGIN-B');
        $repository->applyRepositoryBundle($pluginA);
        $repository->applyRepositoryBundle($pluginB);
        self::assertTrue($repository->setState('SX-VP-PLUGIN-B', 'challenge', 17));

        $pluginA['sequence'] = 2;
        $pluginA['definitions'] = [];
        $repository->applyRepositoryBundle($pluginA);

        self::assertSame('superseded', $repository->all()['SX-VP-PLUGIN-A']['state']);
        self::assertSame('challenge', $repository->all()['SX-VP-PLUGIN-B']['state']);
    }

    public function testUninstalledComponentRecordsAreHiddenAndCannotBeEnforced(): void
    {
        $installedVersion = '';
        add_filter(
            'shieldx_virtual_patch_component_version',
            static function (string $version, string $type, string $slug) use (&$installedVersion): string {
                if ($type === 'plugin' && $slug === 'profilegrid-user-profiles-groups-and-communities') {
                    return $installedVersion;
                }

                return $version;
            },
            10,
            3
        );
        $repository = new VirtualPatchRepository();
        $repository->applyRepositoryBundle($this->signedRepositoryBundle(
            'plugin:profilegrid-user-profiles-groups-and-communities',
            'plugin',
            'profilegrid-user-profiles-groups-and-communities',
            1,
            'SX-VP-PROFILEGRID'
        ));

        self::assertArrayHasKey('SX-VP-PROFILEGRID', $repository->all());
        self::assertSame([], $repository->installedRecords());
        self::assertSame([], $repository->installedRepositoryStates());
        self::assertSame([], $repository->activeRules());
        self::assertFalse($repository->setState('SX-VP-PROFILEGRID', 'block', 7));

        $installedVersion = '1.2.0';
        self::assertArrayHasKey('SX-VP-PROFILEGRID', $repository->installedRecords());
        self::assertArrayHasKey(
            'plugin:profilegrid-user-profiles-groups-and-communities',
            $repository->installedRepositoryStates()
        );
        self::assertTrue($repository->setState('SX-VP-PROFILEGRID', 'challenge', 7));
    }

    public function testInventoryReconciliationDeletesRepositoriesForRemovedComponents(): void
    {
        $repository = new VirtualPatchRepository();
        $repositoryId = 'plugin:profilegrid-user-profiles-groups-and-communities';
        $repository->applyRepositoryBundle($this->signedRepositoryBundle(
            $repositoryId,
            'plugin',
            'profilegrid-user-profiles-groups-and-communities',
            1,
            'SX-VP-PROFILEGRID'
        ));

        self::assertArrayHasKey($repositoryId, $repository->repositoryStates());
        self::assertSame(1, $repository->reconcileInstalledComponents(['plugin' => [], 'theme' => []]));
        self::assertArrayNotHasKey($repositoryId, $repository->repositoryStates());
        self::assertArrayNotHasKey('SX-VP-PROFILEGRID', $repository->all());
    }

    public function testCatalogMigrationPreservesAdministratorApproval(): void
    {
        $repository = new VirtualPatchRepository();
        $repository->applyBundle($this->signedBundle(1));
        self::assertTrue($repository->setState('SX-VP-TEST.001', 'block', 44));

        $repository->applyCatalog($this->signedCatalog(1, []));

        self::assertSame('block', $repository->all()['SX-VP-TEST.001']['state']);
        self::assertSame(44, $repository->all()['SX-VP-TEST.001']['approved_by']);
        self::assertArrayHasKey('platform', $repository->repositoryStates());
    }

    /**
     * @param array<int,array<string,mixed>>|null $definitions
     * @param array<int,array<string,mixed>> $revocations
     * @return array<string,mixed>
     */
    private function signedBundle(int $sequence, ?array $definitions = null, array $revocations = [], string $type = 'full', int $baseSequence = 0): array
    {
        $definition = [
            'id' => 'SX-VP-TEST.001',
            'revision' => 1,
            'title' => 'Bounded REST request patch',
            'severity' => 'high',
            'component' => [
                'type' => 'wordpress',
                'slug' => 'wordpress',
                'affected_versions' => '<=6.5.0',
                'fixed_in' => '6.5.1',
            ],
            'matcher' => [
                'methods' => ['POST'],
                'path_prefixes' => ['/wp-json/example/v1/'],
                'fields' => ['body'],
                'patterns' => ['~(?:<script|onerror\\s*=)~i'],
            ],
            'references' => ['https://example.test/advisory/1'],
            'expires_at' => gmdate('c', time() + 7200),
        ];
        $definition['definition_hash'] = VirtualPatchCanonicalizer::definitionHash($definition);
        $bundle = [
            'schema' => VirtualPatchBundleVerifier::SCHEMA,
            'version' => '2026.08.' . $sequence,
            'type' => $type,
            'sequence' => $sequence,
            'base_sequence' => $baseSequence,
            'issued_at' => gmdate('c', time() - 100),
            'expires_at' => gmdate('c', time() + 7200),
            'key_id' => 'test-key',
            'definitions' => $definitions === null ? [$definition] : $definitions,
            'revocations' => $revocations,
        ];
        self::assertTrue(openssl_sign(VirtualPatchCanonicalizer::json($bundle), $signature, $this->privateKey, OPENSSL_ALGO_SHA256));
        $bundle['signature'] = base64_encode($signature);

        return $bundle;
    }

    /** @return array<string,mixed> */
    private function signedRepositoryBundle(
        string $repositoryId,
        string $type,
        string $slug,
        int $sequence,
        string $definitionId = 'SX-VP-SAMPLE.001'
    ): array {
        $definition = [
            'id' => $definitionId,
            'revision' => 1,
            'title' => 'Component request patch',
            'severity' => 'high',
            'component' => ['type' => $type, 'slug' => $slug, 'affected_versions' => '<=1.2.0', 'fixed_in' => '1.2.1'],
            'matcher' => [
                'methods' => ['POST'],
                'path_prefixes' => ['/component/'],
                'fields' => ['body'],
                'patterns' => ['~<script~i'],
            ],
            'references' => ['https://example.test/advisory/component'],
            'expires_at' => gmdate('c', time() + 7200),
        ];
        $definition['definition_hash'] = VirtualPatchCanonicalizer::definitionHash($definition);
        $bundle = [
            'schema' => VirtualPatchBundleVerifier::REPOSITORY_SCHEMA,
            'repository_id' => $repositoryId,
            'component' => ['type' => $type, 'slug' => $slug],
            'version' => '2026.08.14.1',
            'type' => 'full',
            'sequence' => $sequence,
            'base_sequence' => 0,
            'issued_at' => gmdate('c', time() - 60),
            'expires_at' => gmdate('c', time() + 7200),
            'key_id' => 'test-key',
            'definitions' => [$definition],
            'revocations' => [],
        ];
        self::assertTrue(openssl_sign(VirtualPatchCanonicalizer::json($bundle), $signature, $this->privateKey, OPENSSL_ALGO_SHA256));
        $bundle['signature'] = base64_encode($signature);

        return $bundle;
    }

    /** @param array<int,array<string,mixed>> $entries
     * @return array<string,mixed> */
    private function signedCatalog(int $sequence, array $entries): array
    {
        $catalog = [
            'schema' => VirtualPatchCatalogVerifier::SCHEMA,
            'sequence' => $sequence,
            'version' => '2026.08.14.1',
            'issued_at' => gmdate('c', time() - 60),
            'expires_at' => gmdate('c', time() + 7200),
            'key_id' => 'test-key',
            'repositories' => $entries,
        ];
        self::assertTrue(openssl_sign(VirtualPatchCanonicalizer::json($catalog), $signature, $this->privateKey, OPENSSL_ALGO_SHA256));
        $catalog['signature'] = base64_encode($signature);

        return $catalog;
    }
}
