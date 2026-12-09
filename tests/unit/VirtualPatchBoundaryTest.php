<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

final class VirtualPatchBoundaryTest extends TestCase
{
    public function testPublicCoreHasNoThreatFeedOrOutboundTransport(): void
    {
        $root = dirname(__DIR__, 2);
        $files = [
            'src/plugin/includes/Security/VirtualPatchCanonicalizer.php',
            'src/plugin/includes/Security/VirtualPatchBundleVerifier.php',
            'src/plugin/includes/Security/VirtualPatchCatalogVerifier.php',
            'src/plugin/includes/Security/VirtualPatchVersionMatcher.php',
            'src/plugin/includes/Security/VirtualPatchRepository.php',
            'src/plugin/includes/Security/VirtualPatchUpdateService.php',
            'src/plugin/includes/Admin/VirtualPatchAdmin.php',
        ];
        $source = '';
        foreach ($files as $file) {
            $source .= (string) file_get_contents($root . '/' . $file);
        }

        self::assertStringNotContainsString('xerotact.com', $source);
        self::assertStringNotContainsString('wp_remote_', $source);
        self::assertStringNotContainsString('curl_', $source);
        self::assertStringNotContainsString('stream_context_create', $source);
        self::assertStringContainsString('threat-intelligence-public.pem', $source);
    }

    public function testPrivateAddonOwnsAuthenticationSchedulingAndNetworkRequest(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-threat-intelligence/includes/ThreatIntelligencePlugin.php');

        self::assertStringContainsString("'interval' => 21600", $source);
        self::assertStringContainsString('LicenseSettings::fromWordPress()', $source);
        self::assertStringContainsString('wp_remote_post(self::DEFAULT_FEED_URL', $source);
        self::assertStringContainsString('processSignedBundle', $source);
        self::assertStringContainsString('processSignedCatalog', $source);
        self::assertStringContainsString('processSignedRepositoryBundle', $source);
        self::assertStringNotContainsString('Import JSON', $source);
        self::assertStringNotContainsString('type="file"', $source);
    }

    public function testAdminStatusPrefersTheShardedCatalogWithLegacyFallback(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/VirtualPatchAdmin.php');

        self::assertStringContainsString('$this->repository->catalogState()', $source);
        self::assertStringContainsString('$catalog !== [] ? $catalog : $this->repository->feedState()', $source);
    }

    public function testThreatIntelligencePagesUseTheSharedAddonHeader(): void
    {
        $root = dirname(__DIR__, 2);
        $sources = [
            'Back to Threat Intelligence' => (string) file_get_contents($root . '/src/plugin/includes/Admin/VirtualPatchAdmin.php'),
            'Back to Overview' => (string) file_get_contents($root . '/src/plugin/addons/shieldx-threat-intelligence/includes/ThreatIntelligencePlugin.php'),
        ];

        foreach ($sources as $backLabel => $source) {
            self::assertStringContainsString('class="wrap shieldx-admin ', $source);
            self::assertStringContainsString('data-shieldx-admin', $source);
            self::assertStringContainsString('class="shieldx-header"', $source);
            self::assertStringContainsString('class="shieldx-kicker"', $source);
            self::assertStringContainsString('class="shieldx-title-row"', $source);
            self::assertStringContainsString('class="shieldx-header-meta"', $source);
            self::assertStringContainsString('shieldx-header-button--icon', $source);
            self::assertStringContainsString($backLabel, $source);
        }
    }
}
