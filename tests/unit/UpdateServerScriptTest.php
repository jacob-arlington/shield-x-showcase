<?php

declare(strict_types=1);

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;

    require_once dirname(__DIR__, 2) . '/scripts/update-server/version.php';
    require_once dirname(__DIR__, 2) . '/scripts/verify-update-server-artifact.php';

    final class UpdateServerScriptTest extends TestCase
    {
        protected function tearDown(): void
        {
            $_POST = [];
        }

        public function testFeedRequestAcceptsOnlyLicenseAndInstance(): void
        {
            $_POST['key'] = 'SHIELDX-TEST-LICENSE-KEY';
            $_POST['instance'] = 'https://example.test';
            $_POST['plugin_version'] = '1.0.55';
            $_POST['addon_versions'] = '{"shieldx-updates":"1.1.19"}';

            $request = shieldx_update_feed_request();

            $_POST['addon_versions'] = addslashes((string) $_POST['addon_versions']);

            self::assertSame('SHIELDX-TEST-LICENSE-KEY', $request['key']);
            self::assertSame('https://example.test', $request['instance']);
            self::assertSame(['key', 'instance'], array_keys($request));
        }

        public function testGeneratedArtifactContractAcceptsCurrentCoreAndAddonProducts(): void
        {
            $versions = $this->currentProductVersions();
            $directory = $this->createArtifactFixture();
            try {
                $report = shieldx_verify_update_server_artifact($directory);

                self::assertSame(SHIELDX_UPDATE_SERVER_BUILD, $report['server_build']);
                self::assertSame($versions['shieldx-updates'], $report['updates_version']);
                self::assertContains('shield-x', $report['products']);
                self::assertContains('shieldx-updates', $report['products']);
            } finally {
                $this->removeDirectory($directory);
            }
        }

        public function testGeneratedArtifactContractRejectsTheWrongUpdatesPackageName(): void
        {
            $versions = $this->currentProductVersions();
            $directory = $this->createArtifactFixture();
            try {
                rename(
                    $directory . '/shieldx-updates_' . $versions['shieldx-updates'] . '.zip',
                    $directory . '/shield-x-updates_' . $versions['shieldx-updates'] . '.zip'
                );

                $this->expectException(\RuntimeException::class);
                $this->expectExceptionMessage('missing product shieldx-updates');
                shieldx_verify_update_server_artifact($directory);
            } finally {
                $this->removeDirectory($directory);
            }
        }

        public function testGeneratedArtifactContractRejectsLegacyVersionedMainPluginPackage(): void
        {
            $directory = $this->createArtifactFixture();
            try {
                file_put_contents($directory . '/shield-x_9.9.9.zip', 'private-main');

                $this->expectException(\RuntimeException::class);
                $this->expectExceptionMessage('unsupported file: shield-x_9.9.9.zip');
                shieldx_verify_update_server_artifact($directory);
            } finally {
                $this->removeDirectory($directory);
            }
        }

        public function testGeneratedArtifactContractRejectsUnsignedAddonPackage(): void
        {
            $versions = $this->currentProductVersions();
            $directory = $this->createArtifactFixture();
            try {
                $zipPath = $directory . '/shieldx-pulse_' . $versions['shieldx-pulse'] . '.zip';
                $archive = new \ZipArchive();
                self::assertTrue($archive->open($zipPath) === true);
                self::assertTrue($archive->deleteName('shieldx-pulse/shieldx-signature.json'));
                self::assertTrue($archive->close());

                $this->expectException(\RuntimeException::class);
                $this->expectExceptionMessage('missing embedded signature metadata');
                shieldx_verify_update_server_artifact($directory);
            } finally {
                $this->removeDirectory($directory);
            }
        }

        public function testReleasePipelineRequiresAndConsumesAFreshVersionBumpStamp(): void
        {
            $root = dirname(__DIR__, 2);
            $submission = (string) file_get_contents($root . '/scripts/submission-check.ps1');
            $packager = (string) file_get_contents($root . '/scripts/package-update-server.ps1');
            $bump = (string) file_get_contents($root . '/scripts/bump-update-release.ps1');
            $fingerprints = (string) file_get_contents($root . '/scripts/release-content-fingerprints.ps1');

            self::assertStringContainsString(
                "Invoke-PowerShellScript 'scripts/bump-update-release.ps1'",
                $submission
            );
            self::assertStringContainsString(
                'Update-server packaging requires a fresh release bump stamp.',
                $packager
            );
            self::assertStringContainsString(
                'Remove-Item -LiteralPath $releaseBumpStamp -Force',
                $packager
            );
            self::assertStringContainsString('Invoke-ThreatIntelligenceReleaseVerifier', $packager);
            self::assertStringContainsString('verify-threat-intelligence-release.php', $packager);
            self::assertStringContainsString(
                'the signed threat feed does not contain the latest approved patches',
                $packager
            );
            self::assertStringContainsString('$allProducts = @($products)', $bump);
            self::assertStringContainsString('foreach ($product in $allProducts)', $bump);
            self::assertStringContainsString("if (\$ProductId -eq 'shield-x')", $bump);
            self::assertStringContainsString("xerotact-shield-x-security.zip", $bump);
            self::assertStringContainsString("xerotact-shield-x-security/shield-x.php", $bump);
            self::assertStringContainsString('Test-ProductContentChanged', $bump);
            self::assertStringContainsString('Unchanged $productId`: keeping $currentVersion', $bump);
            self::assertStringContainsString('$anyProductChanged -or $serverContentChanged', $bump);
            self::assertStringContainsString('release-fingerprints.json', $bump);
            self::assertStringContainsString(
                '& $releaseFingerprintScript -Root $root -OutputPath $releaseFingerprintBaseline',
                $packager
            );
            self::assertStringContainsString("-ExcludedPrefixes @('src/plugin/addons/', 'src/plugin/.pcpignore')", $fingerprints);
            self::assertStringContainsString("Get-ChildItem -LiteralPath \$addonRoot -Directory", $fingerprints);
            self::assertStringContainsString("scripts\\threat-intelligence\\published", $fingerprints);
        }

        public function testSubmissionCheckAllowsRequiredUpdateServerAppIcons(): void
        {
            $root = dirname(__DIR__, 2);
            $submission = (string) file_get_contents($root . '/scripts/submission-check.ps1');
            $packager = (string) file_get_contents($root . '/scripts/package-update-server.ps1');
            $server = (string) file_get_contents($root . '/scripts/update-server/version.php');
            $liveVerifier = (string) file_get_contents($root . '/scripts/verify-update-server-live.ps1');

            self::assertStringContainsString("'shield-x-app-icon-128.png'", $packager);
            self::assertStringContainsString("'shield-x-app-icon-256.png'", $packager);
            self::assertStringNotContainsString("'shield-x-app-icon-*.png'", $submission);
            self::assertStringContainsString("'?build=' . rawurlencode(SHIELDX_UPDATE_SERVER_BUILD)", $server);
            self::assertStringContainsString('-Method Head -MaximumRedirection 0 -TimeoutSec 30 -UseBasicParsing', $liveVerifier);
        }

        private function createArtifactFixture(): string
        {
            $directory = sys_get_temp_dir() . '/shieldx-update-artifact-' . bin2hex(random_bytes(6));
            if (!mkdir($directory, 0777, true) && !is_dir($directory)) {
                self::fail('Could not create update-server artifact fixture.');
            }

            $root = dirname(__DIR__, 2);
            copy($root . '/scripts/update-server/version.php', $directory . '/version.php');
            copy($root . '/scripts/update-server/threat-intelligence.php', $directory . '/threat-intelligence.php');
            file_put_contents($directory . '/.htaccess', 'deny');
            file_put_contents($directory . '/web.config', '<configuration/>');
            copy($root . '/src/plugin/assets/images/shield-x-app-icon-128.png', $directory . '/shield-x-app-icon-128.png');
            copy($root . '/src/plugin/assets/images/shield-x-app-icon-256.png', $directory . '/shield-x-app-icon-256.png');

            $mainZip = $directory . '/xerotact-shield-x-security.zip';
            $archive = new \ZipArchive();
            self::assertTrue($archive->open($mainZip, \ZipArchive::CREATE) === true);
            self::assertTrue($archive->addFromString(
                'xerotact-shield-x-security/shield-x.php',
                "<?php\n/**\n * Version: " . $this->currentCoreVersion() . "\n */\n"
            ));
            self::assertTrue($archive->close());
            $mainHash = hash_file('sha256', $mainZip);
            self::assertIsString($mainHash);
            file_put_contents($mainZip . '.signature.json', (string) json_encode([
                'algorithm' => 'sha256-rsa',
                'payload_sha256' => $mainHash,
                'signature' => base64_encode('unit-test-signature'),
            ]));

            $versions = $this->currentProductVersions();
            foreach ($versions as $productId => $version) {
                $zipPath = $directory . '/' . $productId . '_' . $version . '.zip';
                $archive = new \ZipArchive();
                self::assertTrue($archive->open($zipPath, \ZipArchive::CREATE) === true);
                self::assertTrue($archive->addFromString($productId . '/addon.php', '<?php // fixture'));
                self::assertTrue($archive->addFromString(
                    $productId . '/shieldx-signature.json',
                    '{"algorithm":"sha256-rsa","payload_sha256":"' . str_repeat('a', 64) . '","signature":"dGVzdA=="}'
                ));
                self::assertTrue($archive->close());
            }

            return $directory;
        }

        private function currentCoreVersion(): string
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/shield-x.php');
            self::assertSame(1, preg_match('/^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$/m', $source, $match));

            return (string) $match[1];
        }

        /**
         * @return array<string,string>
         */
        private function currentProductVersions(): array
        {
            $root = dirname(__DIR__, 2);
            $manifests = [
                'shieldx-ai' => $root . '/src/plugin/addons/shieldx-ai/addon.php',
                'shieldx-cloudflare' => $root . '/src/plugin/addons/shieldx-cloudflare/addon.php',
                'shieldx-notifications' => $root . '/src/plugin/addons/shieldx-notifications/addon.php',
                'shieldx-pulse' => $root . '/src/plugin/addons/shieldx-pulse/addon.php',
                'shieldx-recovery' => $root . '/src/plugin/addons/shieldx-recovery/addon.php',
                'shieldx-scheduler' => $root . '/src/plugin/addons/shieldx-scheduler/addon.php',
                'shieldx-threat-intelligence' => $root . '/src/plugin/addons/shieldx-threat-intelligence/addon.php',
                'shieldx-updates' => $root . '/src/plugin/addons/shieldx-updates/addon.php',
            ];
            $versions = [];
            foreach ($manifests as $productId => $manifest) {
                $source = (string) file_get_contents($manifest);
                self::assertSame(1, preg_match('/^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$/m', $source, $match));
                $versions[$productId] = (string) $match[1];
            }

            return $versions;
        }

        private function removeDirectory(string $directory): void
        {
            if (!is_dir($directory)) {
                return;
            }
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iterator as $item) {
                if ($item->isDir()) {
                    rmdir($item->getPathname());
                } else {
                    unlink($item->getPathname());
                }
            }
            rmdir($directory);
        }
    }
}
