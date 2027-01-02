<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Scanner\ComponentProvenance;
use ShieldX\Storage\FileStorage;

final class PluginFileVerifierTest extends TestCase
{
    /** @var string */
    private $rootDir;

    /** @var string */
    private $storageDir;

    /** @var string */
    private $archivePath;

    protected function setUp(): void
    {
        if (!class_exists('\ZipArchive')) {
            self::markTestSkipped('ZipArchive extension is required for plugin package verifier tests.');
        }

        $base = sys_get_temp_dir() . '/shieldx-plugin-verify-test-' . bin2hex(random_bytes(6));
        $this->rootDir = $base . '/site';
        $this->storageDir = $base . '/storage';
        $this->archivePath = $base . '/example.1.2.3.zip';

        mkdir($this->rootDir . '/wp-content/plugins/example', 0777, true);
        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', "<?php\n// official plugin\n");
        file_put_contents($this->rootDir . '/wp-content/plugins/example/large.log', $this->largePluginText('official'));

        $this->createArchive($this->archivePath, [
            'example/example.php' => "<?php\n// official plugin\n",
            'example/readme.txt' => "Example plugin\n",
            'example/assets/pad.txt' => str_repeat('x', 512),
            'example/large.log' => $this->largePluginText('official'),
        ]);

        $GLOBALS['shieldx_test_plugins'] = [
            'example/example.php' => [
                'Name' => 'Example Plugin',
                'Version' => '1.2.3',
                'PluginURI' => 'https://wordpress.org/plugins/example/',
            ],
        ];
        $GLOBALS['shieldx_test_current_user_can'] = true;
        delete_transient('shieldx_plugin_hashes_retry_' . substr(sha1('example/example.php|1.2.4'), 0, 16));
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_plugins'], $GLOBALS['shieldx_test_current_user_can']);
        $this->removePath(dirname($this->rootDir));
    }

    public function testPackageChecksReuseInventoryOnlyWithinOneScanVerifier(): void
    {
        $reads = 0;
        $provider = static function () use (&$reads): array {
            ++$reads;
            return $GLOBALS['shieldx_test_plugins'];
        };
        $storage = new FileStorage($this->storageDir);
        $dir = $this->rootDir . '/wp-content/plugins';
        $verifier = new PluginFileVerifier($storage, $this->rootDir, $dir, $provider);
        $path = 'wp-content/plugins/example/example.php';
        $verifier->downloadNeededFor($path);
        $verifier->downloadNeededFor('wp-content/plugins/example/other.php');
        $verifier->reviewChecksum($path, hash('sha256', 'test'), true);
        $verifier->isOfficialPluginMatch($path, '', false, true);
        self::assertSame(1, $reads);
        (new PluginFileVerifier($storage, $this->rootDir, $dir, $provider))->downloadNeededFor($path);
        self::assertSame(2, $reads);
    }

    public function testThemeManifestIsVersionBoundAndSigned(): void
    {
        $this->createArchive($this->archivePath, ['example/style.css' => '/* Version: 1.2.3 */', 'example/functions.php' => '<?php return 1;', 'example/pad.txt' => str_repeat('x', 512)]);
        $storage = new FileStorage($this->storageDir);
        $make = function (string $version) use ($storage): \ShieldX\Scanner\ThemeFileVerifier {
            return new \ShieldX\Scanner\ThemeFileVerifier($storage, $this->verifier(), ['example' => $version], static function (): object {
                return (object) ['slug' => 'example', 'versions' => ['1.2.3' => 'https://downloads.wordpress.org/theme/example.1.2.3.zip']];
            });
        };
        $path = 'wp-content/themes/example/functions.php';
        $hash = hash('sha256', '<?php return 1;');
        $themes = $make('1.2.3');
        self::assertSame('theme:example:1.2.3', $themes->downloadNeededFor($path));
        $themes->refreshHashesFor($path);
        self::assertSame('verified', $make('1.2.3')->reviewChecksum($path, $hash));
        self::assertSame('mismatch', $themes->reviewChecksum($path, hash('sha256', 'changed')));
        self::assertSame('unexpected', $themes->reviewChecksum($path . '.php', $hash));
        self::assertSame('unverified', $make('1.2.4')->reviewChecksum($path, $hash));
        file_put_contents($this->storageDir . '/cache/wordpress-themes/example.manifest', 'broken');
        self::assertSame('unverified', $make('1.2.3')->reviewChecksum($path, $hash));
    }

    public function testPrepareBuildsOfficialPluginHashesAndMatchesInstalledFile(): void
    {
        $verifier = $this->verifier();
        $state = $verifier->prepareAllInstalled(true);

        self::assertSame(1, $state['installed_count']);
        self::assertSame(1, $state['prepared_count']);
        self::assertGreaterThanOrEqual(2, $state['hash_count']);
        self::assertTrue($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
        self::assertTrue($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php', '', true));
        self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php', hash('sha256', 'other'), true));
    }

    public function testReviewUsesOneInventoryAndDistinguishesMissingEvidenceFromMismatch(): void
    {
        $path = 'wp-content/plugins/example/example.php';
        $hash = hash_file('sha256', $this->rootDir . '/' . $path);
        self::assertSame('unverified', $this->verifier()->reviewChecksum($path, $hash));
        $this->verifier()->prepareAllInstalled(true);
        $calls = 0;
        $review = new PluginFileVerifier(new FileStorage($this->storageDir), $this->rootDir, $this->rootDir . '/wp-content/plugins',
            static function () use (&$calls): array {
                ++$calls;
                return $GLOBALS['shieldx_test_plugins'];
            });
        self::assertSame('verified', $review->reviewChecksum($path, $hash));
        self::assertSame('mismatch', $review->reviewChecksum($path, hash('sha256', 'different')));
        self::assertSame('unexpected', $review->reviewChecksum('wp-content/plugins/example/extra.php', $hash));
        self::assertSame('unexpected', $review->reviewChecksum('wp-content/plugins/unknown/file.php', $hash));
        self::assertSame('unverified', $review->reviewChecksum('wp-content/plugins/unknown/file.php', $hash, true));
        self::assertSame(1, $calls);
    }

    public function testIssue1299PluginsThatNameTheSamePageKeepSeparateRecords(): void
    {
        $free = 'wp-content/plugins/example/example.php';
        $pro = 'wp-content/plugins/example-pro/example-pro.php';
        mkdir(dirname($this->rootDir . '/' . $pro), 0777, true);
        file_put_contents($this->rootDir . '/' . $pro, "<?php\n// premium plugin\n");
        $GLOBALS['shieldx_test_plugins'] = ['example-pro/example-pro.php' => ['Name' => 'A Premium', 'Version' => '1.2.3', 'PluginURI' => 'https://wordpress.org/plugins/example/']]
            + $GLOBALS['shieldx_test_plugins'];
        $statuses = function (): array {
            return array_column($this->verifier()->provenanceEntries(), 'status', 'slug');
        };
        self::assertSame(['example-pro' => 'unverified', 'example' => 'unverified'], $statuses());

        $this->verifier()->trustInstalledPluginVersion('example-pro');
        self::assertSame(['example-pro' => 'trusted_installed', 'example' => 'unverified'], $statuses());
        self::assertTrue($this->verifier()->isOfficialPluginMatch($pro));
        self::assertFalse($this->verifier()->isOfficialPluginMatch($free));

        $this->verifier()->preparePlugin('example', true);
        self::assertSame(['example-pro' => 'trusted_installed', 'example' => 'wordpress_org'], $statuses());
        self::assertTrue($this->verifier()->isOfficialPluginMatch($pro));
        self::assertTrue($this->verifier()->isOfficialPluginMatch($free));
        file_put_contents($this->rootDir . '/' . $pro, "<?php\n// changed\n");
        self::assertFalse($this->verifier()->isOfficialPluginMatch($pro));
    }

    public function testIssue1299SharedApprovalFromAnEarlierReleaseStaysWithItsOwnPlugin(): void
    {
        $free = 'wp-content/plugins/example/example.php';
        $pro = 'wp-content/plugins/example-pro/example-pro.php';
        mkdir(dirname($this->rootDir . '/' . $pro), 0777, true);
        file_put_contents($this->rootDir . '/' . $pro, "<?php\n// premium plugin\n");
        $plugins = $GLOBALS['shieldx_test_plugins'];
        $premium = ['example-pro/example-pro.php' => ['Name' => 'A Premium', 'Version' => '1.2.3', 'PluginURI' => 'https://wordpress.org/plugins/example/']];
        // While only the premium plugin is known, its approval is stored under the shared key.
        $GLOBALS['shieldx_test_plugins'] = $premium;
        $this->verifier()->trustInstalledPluginVersion('example');
        $GLOBALS['shieldx_test_plugins'] = $premium + $plugins;
        self::assertTrue($this->verifier()->isOfficialPluginMatch($pro));
        self::assertFalse($this->verifier()->isOfficialPluginMatch($free));
        $this->verifier()->trustInstalledPluginVersion('example');
        self::assertTrue($this->verifier()->isOfficialPluginMatch($pro), 'Trusting one plugin must not lose the approval of the other.');
        self::assertTrue($this->verifier()->isOfficialPluginMatch($free));
    }

    public function testIssue1299TrustingAPremiumPluginAgainReplacesItsOlderSharedApproval(): void
    {
        $pro = 'wp-content/plugins/example-pro/example-pro.php';
        mkdir(dirname($this->rootDir . '/' . $pro), 0777, true);
        file_put_contents($this->rootDir . '/' . $pro, "<?php\n// premium plugin\n");
        $plugins = $GLOBALS['shieldx_test_plugins'];
        $premium = ['example-pro/example-pro.php' => ['Name' => 'A Premium', 'Version' => '1.2.3', 'PluginURI' => 'https://wordpress.org/plugins/example/']];
        $GLOBALS['shieldx_test_plugins'] = $premium;
        $this->verifier()->trustInstalledPluginVersion('example');
        $GLOBALS['shieldx_test_plugins'] = $premium + $plugins;
        $old = hash_file('sha256', $this->rootDir . '/' . $pro);
        file_put_contents($this->rootDir . '/' . $pro, "<?php\n// edited by the owner\n");
        self::assertFalse($this->verifier()->isOfficialPluginMatch($pro));
        $this->verifier()->trustInstalledPluginVersion('example-pro');
        self::assertTrue($this->verifier()->isOfficialPluginMatch($pro), 'The latest approval counts.');
        self::assertFalse($this->verifier()->isOfficialPluginMatch($pro, $old));
        $this->verifier()->trustInstalledPluginVersion('example');
        self::assertTrue($this->verifier()->isOfficialPluginMatch($pro));
    }

    public function testPrepareRetainsOnlyHashMetadataInPrivateStorage(): void
    {
        $state = $this->verifier()->prepareAllInstalled(true);

        self::assertFileExists((string) ($state['state_file'] ?? ''));
        self::assertFalse(is_dir($this->storageDir . '/cache/plugin-packages'));
        self::assertFalse(is_dir($this->storageDir . '/cache/plugin-hashes/example'));
    }

    public function testPreparedPluginStateIsMemoizedWithinTheVerifierInstance(): void
    {
        $verifier = $this->verifier();
        $state = $verifier->prepareAllInstalled(true);
        self::assertFileExists((string) ($state['state_file'] ?? ''));

        unlink((string) $state['state_file']);

        self::assertTrue($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
    }

    public function testTamperedPluginHashManifestIsTreatedAsAbsent(): void
    {
        $verifier = $this->verifier();
        $state = $verifier->prepareAllInstalled(true);
        $statePath = (string) ($state['state_file'] ?? '');
        $manifest = json_decode((string) file_get_contents($statePath), true);
        self::assertIsArray($manifest);
        $manifest['plugins']['example']['hashes']['example.php'] = str_repeat('0', 64);
        file_put_contents($statePath, (string) json_encode($manifest, JSON_PRETTY_PRINT) . "\n");

        $fresh = $this->verifier();

        self::assertSame(0, $fresh->state()['prepared_count']);
        self::assertFalse($fresh->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
    }

    public function testChangedPluginFileDoesNotMatchOfficialPackageHash(): void
    {
        $verifier = $this->verifier();
        $verifier->prepareAllInstalled(true);

        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', "<?php\n// modified plugin\n");

        self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
    }

    public function testCompareFileShowsInstalledAndOfficialPluginCopies(): void
    {
        $verifier = $this->verifier();
        $verifier->prepareAllInstalled(true);

        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', "<?php\n// modified plugin\n");

        $compare = $verifier->compareFile('wp-content/plugins/example/example.php');

        self::assertTrue($compare['eligible']);
        self::assertTrue($compare['local_exists']);
        self::assertTrue($compare['clean_exists']);
        self::assertFalse($compare['matches']);
        self::assertSame('Example Plugin', $compare['plugin_name']);
        self::assertSame('1.2.3', $compare['plugin_version']);
        self::assertSame(2, $compare['first_changed_line']);
        self::assertNotSame($compare['local_hash'], $compare['clean_hash']);
        self::assertNotEmpty($compare['local_excerpt']);
        self::assertNotEmpty($compare['clean_excerpt']);
    }

    public function testCompareFileUsesWindowedExcerptForLargeTextFiles(): void
    {
        $verifier = $this->verifier();
        $verifier->prepareAllInstalled(true);

        file_put_contents($this->rootDir . '/wp-content/plugins/example/large.log', $this->largePluginText('modified', 650));

        $compare = $verifier->compareFile('wp-content/plugins/example/large.log');
        $localLines = array_map(static function (array $line): int {
            return (int) $line['line'];
        }, $compare['local_excerpt']);

        self::assertSame(650, $compare['first_changed_line']);
        self::assertSame(720, $compare['local_line_count']);
        self::assertTrue($compare['excerpt_windowed']);
        self::assertContains(1, $localLines);
        self::assertContains(500, $localLines);
        self::assertContains(650, $localLines);
        self::assertLessThan(560, count($compare['local_excerpt']));
    }

    public function testPrepareUploadedPluginPackageRequiresMatchingPluginHeader(): void
    {
        $pluginBody = "<?php\n/*\nPlugin Name: Example Plugin\nVersion: 1.2.3\n*/\n// uploaded clean plugin\n";
        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', $pluginBody);
        $manualArchive = dirname($this->archivePath) . '/manual-example.zip';
        $this->createArchive($manualArchive, [
            'example/example.php' => $pluginBody,
            'example/readme.txt' => "Manual example package\n",
        ]);

        $verifier = $this->verifier();
        $entry = $verifier->prepareUploadedPluginPackage('example', $manualArchive, 'example.zip');

        self::assertSame('manual_upload', $entry['source']);
        self::assertSame('1.2.3', $entry['version']);
        self::assertTrue($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
        self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php', '', true));
        self::assertFalse(is_dir($this->storageDir . '/cache/plugin-packages'));
    }

    public function testPrepareUploadedPluginPackageRejectsWrongVersion(): void
    {
        $manualArchive = dirname($this->archivePath) . '/wrong-version.zip';
        $this->createArchive($manualArchive, [
            'example/example.php' => "<?php\n/*\nPlugin Name: Example Plugin\nVersion: 9.9.9\n*/\n",
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('does not match the installed version 1.2.3');

        $this->verifier()->prepareUploadedPluginPackage('example', $manualArchive, 'wrong-version.zip');
    }

    public function testPrepareUploadedPluginPackageRejectsOversizedArchiveBeforeCopying(): void
    {
        $oversizedArchive = dirname($this->archivePath) . '/oversized.zip';
        $handle = fopen($oversizedArchive, 'c+b');
        self::assertIsResource($handle);
        fseek($handle, 67108864);
        fwrite($handle, 'x');
        fclose($handle);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('64 MB safety limit');

        $this->verifier()->prepareUploadedPluginPackage('example', $oversizedArchive, 'oversized.zip');
    }

    public function testPluginPackageExtractionRefusesDestinationOutsidePrivateStorage(): void
    {
        $outside = dirname($this->rootDir) . '/outside-extraction';
        mkdir($outside, 0777, true);
        $method = new \ReflectionMethod(PluginFileVerifier::class, 'assertTemporaryWorkspaceDestination');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('inside a SHIELD-X temporary workspace');

        $method->invoke($this->verifier(), $outside);
    }

    public function testTrustInstalledPluginVersionPersistsHashesWithoutCopyingPluginFiles(): void
    {
        $trustedBody = "<?php\n// trusted installed plugin\n";
        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', $trustedBody);

        $verifier = $this->verifier();
        $entry = $verifier->trustInstalledPluginVersion('example');

        self::assertSame('installed_trusted', $entry['source']);
        self::assertTrue($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
        self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php', '', true));
        self::assertFalse(is_dir($this->storageDir . '/cache/plugin-packages'));
        self::assertFalse(is_dir($this->storageDir . '/cache/plugin-hashes/example'));

        $freshVerifier = $this->verifier();
        self::assertSame('trusted_installed', (new ComponentProvenance($freshVerifier))->all()[0]['status']);
        self::assertTrue($freshVerifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));

        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', "<?php\n// modified after trust\n");

        self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
    }

    public function testScannerSelfVerificationRequiresOfficialBytesAndDoesNotEnableRepair(): void
    {
        $slug = 'xerotact-shield-x-security';
        $path = 'wp-content/plugins/' . $slug . '/shield-x.php';
        mkdir(dirname($this->rootDir . '/' . $path));
        file_put_contents($this->rootDir . '/' . $path, 'original');
        $GLOBALS['shieldx_test_plugins'][$slug . '/shield-x.php'] = ['Name' => 'SHIELD-X', 'Version' => '1.0'];
        $entry = ['slug' => $slug, 'version' => '1.0', 'hashes' => [$path => hash('sha256', 'original')]];
        $method = new \ReflectionMethod(PluginFileVerifier::class, 'writeState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        foreach (['manual_upload', 'wordpress.org'] as $source) {
            $method->invoke($this->verifier(), ['plugins' => [$slug => $entry + ['source' => $source]]]);
            $verifier = $this->verifier();
            self::assertFalse($verifier->isPluginPath($path));
            self::assertSame($source === 'wordpress.org', $verifier->isOfficialPluginMatch($path));
            self::assertFalse($verifier->isOfficialPluginMatch($path, hash('sha256', 'modified')));
        }
    }

    public function testOldInstalledTrustDoesNotDisplaceNewOfficialHashesOnReloadOrWrite(): void
    {
        $this->verifier()->trustInstalledPluginVersion('example');
        $GLOBALS['shieldx_test_plugins']['example/example.php']['Version'] = '1.2.4';
        $entry = [
            'slug' => 'example', 'version' => '1.2.4', 'source' => 'wordpress.org',
            'hashes' => ['wp-content/plugins/example/example.php' => hash('sha256', 'new')],
        ];
        $method = new \ReflectionMethod(PluginFileVerifier::class, 'writeState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $method->invoke($this->verifier(), ['plugins' => ['example' => $entry]]);
        $fresh = $this->verifier();
        self::assertSame('wordpress_org', (new ComponentProvenance($fresh))->all()[0]['status']);
        $update = new \ReflectionMethod(PluginFileVerifier::class, 'updateState');
        if (PHP_VERSION_ID < 80100) {
            $update->setAccessible(true);
        }
        $update->invoke($fresh, static function (array $state): array { return $state; });
        self::assertSame(1, $this->verifier()->state()['prepared_count']);
        $GLOBALS['shieldx_test_plugins']['example/example.php']['Version'] = '1.2.3';
        self::assertSame('trusted_installed', (new ComponentProvenance($this->verifier()))->all()[0]['status']);
    }

    public function testRefreshKeepsAnExplicitInstalledTrustWithoutRecreatingItsPackageFailure(): void
    {
        $verifier = $this->verifierWithoutOfficialPackage();
        $initial = $verifier->prepareAllInstalled(true);

        self::assertCount(1, (array) ($initial['last_result']['errors'] ?? []));

        $verifier->trustInstalledPluginVersion('example');

        $refresh = $this->verifierWithoutOfficialPackage()->prepareAllInstalled(true);

        self::assertSame(1, (int) ($refresh['last_result']['prepared'] ?? 0));
        self::assertSame([], (array) ($refresh['last_result']['errors'] ?? []));
        self::assertSame('trusted_installed', (new ComponentProvenance($this->verifier()))->all()[0]['status']);
    }

    public function testStateAndFailureDetailsExcludePluginsUninstalledSincePackageRefresh(): void
    {
        $initial = $this->verifierWithoutOfficialPackage()->prepareAllInstalled(true);
        $errors = (array) ($initial['last_result']['errors'] ?? []);

        self::assertCount(1, $errors);

        $GLOBALS['shieldx_test_plugins'] = [];
        $fresh = $this->verifierWithoutOfficialPackage();
        $state = $fresh->state();

        self::assertSame(0, (int) ($state['installed_count'] ?? -1));
        self::assertSame([], (array) ($state['last_result']['errors'] ?? []));
        self::assertSame([], $fresh->packageFailureDetails($errors));
    }

    public function testStaleRefreshCannotOverwriteAnExplicitInstalledTrust(): void
    {
        $staleRefresh = $this->verifierWithoutOfficialPackage();
        $staleRefresh->state();

        $this->verifier()->trustInstalledPluginVersion('example');
        $staleRefresh->prepareAllInstalled(true);

        self::assertSame('trusted_installed', (new ComponentProvenance($this->verifier()))->all()[0]['status']);
    }

    public function testRepeatedInstalledTrustsDoNotRewriteOrResetTheRefreshState(): void
    {
        $slugs = ['alpha', 'beta', 'gamma', 'delta'];
        foreach ($slugs as $index => $slug) {
            mkdir($this->rootDir . '/wp-content/plugins/' . $slug, 0777, true);
            file_put_contents(
                $this->rootDir . '/wp-content/plugins/' . $slug . '/' . $slug . '.php',
                "<?php\n// installed plugin " . $slug . "\n"
            );
            $GLOBALS['shieldx_test_plugins'][$slug . '/' . $slug . '.php'] = [
                'Name' => ucfirst($slug) . ' Plugin',
                'Version' => '2.0.' . (string) ($index + 1),
                'PluginURI' => 'https://example.test/' . $slug,
            ];
        }

        $initial = $this->verifierWithoutOfficialPackage()->prepareAllInstalled(true);
        $statePath = (string) ($initial['state_file'] ?? '');
        $refreshStateHash = hash_file('sha256', $statePath);
        self::assertIsString($refreshStateHash);
        self::assertCount(5, (array) ($initial['last_result']['errors'] ?? []));

        foreach (array_slice($slugs, 0, 3) as $trustedIndex => $slug) {
            $this->verifierWithoutOfficialPackage()->trustInstalledPluginVersion($slug);
            $state = $this->verifierWithoutOfficialPackage()->state();

            self::assertSame($trustedIndex + 1, (int) ($state['prepared_count'] ?? 0));
            self::assertCount(4 - $trustedIndex, (array) ($state['last_result']['errors'] ?? []));
            self::assertFileExists($this->storageDir . '/profiles/plugin-trust/' . $slug . '.json');
            self::assertSame($refreshStateHash, hash_file('sha256', $statePath));
        }

        $provenance = [];
        foreach ((new ComponentProvenance($this->verifierWithoutOfficialPackage()))->all() as $entry) {
            $provenance[(string) ($entry['slug'] ?? '')] = (string) ($entry['status'] ?? '');
        }
        foreach (array_slice($slugs, 0, 3) as $slug) {
            self::assertSame('trusted_installed', $provenance[$slug] ?? '');
        }
        self::assertSame('unverified', $provenance['delta'] ?? '');
    }

    public function testIndependentInstalledTrustSurvivesInvalidRefreshState(): void
    {
        $this->verifierWithoutOfficialPackage()->prepareAllInstalled(true);
        $this->verifierWithoutOfficialPackage()->trustInstalledPluginVersion('example');

        $statePath = $this->storageDir . '/cache/plugin-hashes/plugins.json';
        file_put_contents($statePath, "{invalid refresh state\n");

        $freshVerifier = $this->verifierWithoutOfficialPackage();

        self::assertSame(1, (int) ($freshVerifier->state()['prepared_count'] ?? 0));
        self::assertSame('trusted_installed', (new ComponentProvenance($freshVerifier))->all()[0]['status']);
        self::assertTrue($freshVerifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
    }

    public function testLargeTrustedInstalledManifestPersistsBeyondTheGenericJsonLimit(): void
    {
        $hashes = $this->largeHashManifest();
        $entry = [
            'slug' => 'example',
            'name' => 'Example Plugin',
            'version' => '1.2.3',
            'source' => 'installed_trusted',
            'package_url' => '',
            'prepared_at' => gmdate('c'),
            'hashes' => $hashes,
        ];
        $method = new \ReflectionMethod(PluginFileVerifier::class, 'writeTrustedInstalledEntry');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $method->invoke($this->verifierWithoutOfficialPackage(), $entry);

        $manifestPath = $this->storageDir . '/profiles/plugin-trust/example.json';
        self::assertFileExists($manifestPath);
        self::assertGreaterThan(1048576, (int) filesize($manifestPath));

        $freshVerifier = $this->verifierWithoutOfficialPackage();
        self::assertSame(count($hashes), (int) ($freshVerifier->state()['hash_count'] ?? 0));
        self::assertSame('trusted_installed', (new ComponentProvenance($freshVerifier))->all()[0]['status']);
    }

    public function testLargeOfficialPluginStatePersistsBeyondTheGenericJsonLimit(): void
    {
        $hashes = $this->largeHashManifest();
        $entry = [
            'slug' => 'example',
            'name' => 'Example Plugin',
            'version' => '1.2.3',
            'source' => 'wordpress.org',
            'package_url' => 'https://downloads.wordpress.org/plugin/example.1.2.3.zip',
            'prepared_at' => gmdate('c'),
            'hashes' => $hashes,
        ];
        $method = new \ReflectionMethod(PluginFileVerifier::class, 'writeState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $method->invoke($this->verifier(), ['plugins' => ['example' => $entry]]);

        $statePath = $this->storageDir . '/cache/plugin-hashes/plugins.json';
        self::assertFileExists($statePath);
        self::assertGreaterThan(1048576, (int) filesize($statePath));

        $freshVerifier = $this->verifier();
        self::assertSame(count($hashes), (int) ($freshVerifier->state()['hash_count'] ?? 0));
        self::assertSame('wordpress_org', (new ComponentProvenance($freshVerifier))->all()[0]['status']);
    }

    public function testPrepareDoesNotInventWordPressOrgPackageUrlWhenMetadataHasNoPackage(): void
    {
        $verifier = new PluginFileVerifier(
            new FileStorage($this->storageDir),
            $this->rootDir,
            $this->rootDir . '/wp-content/plugins',
            static function (): array {
                return isset($GLOBALS['shieldx_test_plugins']) && is_array($GLOBALS['shieldx_test_plugins'])
                    ? $GLOBALS['shieldx_test_plugins']
                    : [];
            },
            static function (): object {
                return (object) [
                    'version' => '1.2.3',
                    'versions' => [],
                ];
            }
        );

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('did not provide an official plugin package');

        $verifier->preparePlugin('example', true);
    }

    public function testStalePackageHashDoesNotApplyAfterPluginVersionChanges(): void
    {
        $verifier = $this->verifier();
        $verifier->prepareAllInstalled(true);
        $GLOBALS['shieldx_test_plugins']['example/example.php']['Version'] = '1.2.4';
        // The package of the new version is not available.
        $verifier = $this->verifierWithoutOfficialPackage();

        self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/example.php'));
    }

    public function testIssue1359AnUpdatedPluginGetsItsNewOfficialHashesAndATamperedFileStillDiffers(): void
    {
        $path = 'wp-content/plugins/example/example.php';
        $this->verifier()->prepareAllInstalled(true);
        $this->installUpdate("<?php\n// official plugin 1.2.4\n");
        self::assertTrue($this->verifier()->isOfficialPluginMatch($path));
        file_put_contents($this->rootDir . '/' . $path, "<?php\n// official plugin 1.2.4\n// injected\n");
        self::assertFalse($this->verifier()->isOfficialPluginMatch($path));
        self::assertSame([], $this->verifier()->outdatedHashVersions($path), 'The new official hashes were prepared, so this is a real change.');
        file_put_contents($this->rootDir . '/' . $path, "<?php\n// official plugin 1.2.4\n");
        self::assertTrue($this->verifier()->isOfficialPluginMatch($path));
        self::assertFalse($this->verifier()->isOfficialPluginMatch('wp-content/plugins/example/added.php', hash('sha256', 'x')));
    }

    public function testIssue1359OnlyBackgroundRunsAndPermittedUsersRefreshHashesTheOwnerAlreadyPrepared(): void
    {
        if (!function_exists('wp_doing_cron')) {
            eval('function wp_doing_cron() { return !empty($GLOBALS["shieldx_core_cron"]); }');
        }
        $path = 'wp-content/plugins/example/example.php';
        $GLOBALS['shieldx_core_cron'] = true;
        self::assertFalse($this->verifier()->isOfficialPluginMatch($path), 'Without earlier hashes nothing is downloaded.');
        $GLOBALS['shieldx_core_cron'] = false;
        $this->verifier()->prepareAllInstalled(true);
        $this->installUpdate("<?php\n// official plugin 1.2.4\n");
        $GLOBALS['shieldx_test_current_user_can'] = false;
        try {
            self::assertFalse($this->verifier()->isOfficialPluginMatch($path));
            self::assertSame(['1.2.3', '1.2.4'], $this->verifier()->outdatedHashVersions($path));
            $GLOBALS['shieldx_core_cron'] = true;
            self::assertTrue($this->verifier()->isOfficialPluginMatch($path));
        } finally {
            unset($GLOBALS['shieldx_core_cron']);
        }
    }

    public function testAnUpdatedPluginNamesTheDownloadItNeedsOnlyOnce(): void
    {
        $path = 'wp-content/plugins/example/example.php';
        self::assertSame('', $this->verifier()->downloadNeededFor($path), 'Without earlier hashes nothing is downloaded.');
        $this->verifier()->prepareAllInstalled(true);
        self::assertSame('', $this->verifier()->downloadNeededFor($path));
        $this->installUpdate("<?php\n// official plugin 1.2.4\n");
        self::assertSame('plugin:example/example.php:1.2.4', $this->verifier()->downloadNeededFor($path));
        self::assertSame('', $this->verifier()->downloadNeededFor('wp-includes/user.php'));
        $this->verifier()->refreshHashesFor($path);
        self::assertSame('', $this->verifier()->downloadNeededFor($path));
        self::assertTrue($this->verifier()->isOfficialPluginMatch($path));
    }

    public function testIssue1359AFailedDownloadIsNotRepeatedForEveryFileAndKeepsTheReason(): void
    {
        $path = 'wp-content/plugins/example/example.php';
        $this->verifier()->prepareAllInstalled(true);
        $this->installUpdate("<?php\n// official plugin 1.2.4\n");
        $lookups = 0;
        $make = function () use (&$lookups): PluginFileVerifier {
            return new PluginFileVerifier(new FileStorage($this->storageDir), $this->rootDir, $this->rootDir . '/wp-content/plugins', static function (): array {
                return $GLOBALS['shieldx_test_plugins'];
            }, static function () use (&$lookups): object {
                ++$lookups;
                self::assertNotEmpty(preg_grep('/^shieldx_plugin_hashes_retry_/', array_keys($GLOBALS['shieldx_test_transients'])), 'A request that is stopped here must not be repeated.');
                throw new \RuntimeException('WordPress.org is not available.');
            });
        };
        foreach ([1, 2] as $run) {
            $verifier = $make();
            self::assertFalse($verifier->isOfficialPluginMatch($path));
            self::assertFalse($verifier->isOfficialPluginMatch('wp-content/plugins/example/large.log'));
            self::assertSame(['1.2.3', '1.2.4'], $verifier->outdatedHashVersions($path), 'Run ' . $run);
        }
        self::assertSame(1, $lookups);
    }

    public function testIssue1361OwnFilesRefuseLocalTrustAndUseLaterOfficialHashes(): void
    {
        $slug = 'xerotact-shield-x-security';
        $path = 'wp-content/plugins/' . $slug . '/shield-x.php';
        mkdir(dirname($this->rootDir . '/' . $path));
        file_put_contents($this->rootDir . '/' . $path, 'original');
        $GLOBALS['shieldx_test_plugins'] = [$slug . '/shield-x.php' => ['Name' => 'SHIELD-X', 'Version' => '1.0']];
        foreach ([
            function () use ($slug): void { $this->verifier()->trustInstalledPluginVersion($slug); },
            function () use ($slug): void { $this->verifier()->prepareUploadedPluginPackage($slug, $this->archivePath, 'x.zip'); },
        ] as $action) {
            try {
                $action();
                self::fail('SHIELD-X must not accept local trust for itself.');
            } catch (\InvalidArgumentException $error) {
                self::assertSame(PluginFileVerifier::ownTrustMessage(), $error->getMessage());
            }
        }

        // The entry that an earlier release saved.
        $hashes = [$path => hash('sha256', 'original')];
        $trusted = ['slug' => $slug, 'plugin_file' => $slug . '/shield-x.php', 'version' => '1.0', 'source' => 'installed_trusted', 'hashes' => $hashes];
        foreach (['writeTrustedInstalledEntry' => $trusted, 'writeState' => ['plugins' => [$slug => $trusted]]] as $name => $value) {
            if (!method_exists(PluginFileVerifier::class, $name)) {
                continue;
            }
            $method = new \ReflectionMethod(PluginFileVerifier::class, $name);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $method->getNumberOfRequiredParameters() === 2 ? $method->invoke($this->verifier(), $slug, $value) : $method->invoke($this->verifier(), $value);
        }
        self::assertFalse($this->verifier()->isOfficialPluginMatch($path));
        self::assertSame('unverified', $this->verifier()->provenanceEntries()[0]['status']);

        unlink($this->archivePath);
        $this->createArchive($this->archivePath, [$slug . '/shield-x.php' => 'original', $slug . '/readme.txt' => str_repeat('x', 600)]);
        $this->verifier()->preparePlugin($slug, false);
        self::assertTrue($this->verifier()->isOfficialPluginMatch($path));
        self::assertFalse($this->verifier()->isOfficialPluginMatch($path, hash('sha256', 'modified')));
        self::assertSame('wordpress_org', $this->verifier()->provenanceEntries()[0]['status']);
    }

    private function installUpdate(string $source): void
    {
        $GLOBALS['shieldx_test_plugins']['example/example.php']['Version'] = '1.2.4';
        file_put_contents($this->rootDir . '/wp-content/plugins/example/example.php', $source);
        unlink($this->archivePath);
        $this->createArchive($this->archivePath, ['example/example.php' => $source, 'example/assets/pad.txt' => str_repeat('x', 512)]);
    }

    public function testPluginProvenanceInvalidatesWhenInstalledVersionChanges(): void
    {
        $verifier = $this->verifier();
        $verifier->prepareAllInstalled(true);
        $provenance = new ComponentProvenance($verifier);

        self::assertSame('wordpress_org', $provenance->all()[0]['status']);

        $GLOBALS['shieldx_test_plugins']['example/example.php']['Version'] = '1.2.4';

        self::assertSame('unverified', $provenance->all()[0]['status']);
    }

    public function testPrepareRequiresAdministratorCapability(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = false;

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Administrator permission is required');

        $this->verifier()->prepareAllInstalled(true);
    }

    public function testRequestNonceUsesExplicitRequestArraysInsteadOfRequestCookieMerge(): void
    {
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- This test deliberately snapshots and replaces request superglobals to verify requestNonce().
        $originalServer = $_SERVER;
        $originalPost = $_POST;
        $originalGet = $_GET;
        $originalRequest = $_REQUEST;

        try {
            $method = new \ReflectionMethod(PluginFileVerifier::class, 'requestNonce');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_POST = ['_wpnonce' => 'post-token'];
            $_GET = ['_wpnonce' => 'get-token'];
            $_REQUEST = ['_wpnonce' => 'cookie-token'];

            self::assertSame('post-token', $method->invoke($this->verifier()));

            $_SERVER['REQUEST_METHOD'] = 'GET';

            self::assertSame('get-token', $method->invoke($this->verifier()));

            $_SERVER['REQUEST_METHOD'] = 'G<E>T';

            self::assertSame('post-token', $method->invoke($this->verifier()));
        } finally {
            $_SERVER = $originalServer;
            $_POST = $originalPost;
            $_GET = $originalGet;
            $_REQUEST = $originalRequest;
        }
        // phpcs:enable WordPress.Security.NonceVerification.Missing
    }

    private function verifier(): PluginFileVerifier
    {
        $archivePath = $this->archivePath;

        return new PluginFileVerifier(
            new FileStorage($this->storageDir),
            $this->rootDir,
            $this->rootDir . '/wp-content/plugins',
            static function (): array {
                return isset($GLOBALS['shieldx_test_plugins']) && is_array($GLOBALS['shieldx_test_plugins'])
                    ? $GLOBALS['shieldx_test_plugins']
                    : [];
            },
            static function (array $plugin): object {
                $version = (string) ($plugin['version'] ?? '1.2.3');

                return (object) [
                    'version' => $version,
                    'download_link' => 'https://downloads.wordpress.org/plugin/example.' . $version . '.zip',
                    'versions' => [
                        $version => 'https://downloads.wordpress.org/plugin/example.' . $version . '.zip',
                    ],
                ];
            },
            static function (string $url, string $archive) use ($archivePath): void {
                if (!copy($archivePath, $archive)) {
                    throw new \RuntimeException('Could not copy test plugin archive.');
                }
            }
        );
    }

    private function verifierWithoutOfficialPackage(): PluginFileVerifier
    {
        return new PluginFileVerifier(
            new FileStorage($this->storageDir),
            $this->rootDir,
            $this->rootDir . '/wp-content/plugins',
            static function (): array {
                return isset($GLOBALS['shieldx_test_plugins']) && is_array($GLOBALS['shieldx_test_plugins'])
                    ? $GLOBALS['shieldx_test_plugins']
                    : [];
            },
            static function (): object {
                return (object) [
                    'version' => '1.2.3',
                    'versions' => [],
                ];
            }
        );
    }

    /**
     * @return array<string,string>
     */
    private function largeHashManifest(): array
    {
        $hashes = [];
        for ($index = 0; $index < 9000; $index++) {
            $relative = sprintf(
                'wp-content/plugins/example/assets/generated/%04d-%s.js',
                $index,
                str_repeat('x', 40)
            );
            $hashes[$relative] = hash('sha256', $relative);
        }

        return $hashes;
    }

    private function largePluginText(string $label, int $changedLine = 0): string
    {
        $lines = [];
        for ($line = 1; $line <= 720; $line++) {
            $lines[] = $line === $changedLine
                ? 'line ' . $line . ' ' . $label . ' changed payload'
                : 'line ' . $line . ' official payload';
        }

        return implode("\n", $lines) . "\n";
    }

    /**
     * @param array<string,string> $files
     */
    private function createArchive(string $archivePath, array $files): void
    {
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($archivePath, \ZipArchive::CREATE));
        foreach ($files as $path => $contents) {
            $zip->addFromString($path, $contents);
        }
        $zip->close();
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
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
