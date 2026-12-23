<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\ComponentProvenance;
use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Storage\FileStorage;

final class ComponentProvenanceTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-provenance-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_component_theme_version'] = '1.0.0';
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        unset($GLOBALS['shieldx_component_theme_version']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testMissingVersionsStayVisibleWithoutGrantingTrust(): void
    {
        $this->registerThemeFunctions();
        $GLOBALS['shieldx_component_theme_version'] = '';
        $verifier = new PluginFileVerifier(
            new FileStorage($this->baseDir . '/storage'),
            $this->baseDir . '/wordpress',
            $this->baseDir . '/wordpress/wp-content/plugins',
            static fn() => ['example/main.php' => ['Name' => 'Example', 'Version' => '']]
        );
        $inventory = new ComponentProvenance($verifier);
        self::assertSame(2, $inventory->summary()['unverified']);
        self::assertFalse($inventory->trustInstalledTheme('custom-theme'));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testInstalledThemeTrustIsInvalidatedByVersionChange(): void
    {
        $this->registerThemeFunctions();
        $provenance = $this->provenance();

        self::assertSame('unverified', $provenance->all()[0]['status']);
        self::assertTrue($provenance->trustInstalledTheme('custom-theme'));
        self::assertSame('trusted_installed', $provenance->all()[0]['status']);

        $GLOBALS['shieldx_component_theme_version'] = '1.0.1';

        self::assertSame('unverified', $provenance->all()[0]['status']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1302OnlyWordPressOrgPackagesMakeAThemeOfficial(): void
    {
        eval('namespace ShieldX\\Scanner; function get_site_transient($key) { return $key === "update_themes" ? $GLOBALS["shieldx_theme_updates"] : false; }');
        $this->registerThemeFunctions();
        foreach ([
            'https://downloads.wordpress.org/theme/custom-theme.1.0.0.zip' => 'wordpress_org',
            'https://vendor.example/custom-theme.zip' => 'unverified',
            'https://downloads.wordpress.org.vendor.example/custom-theme.zip' => 'unverified',
            'https://vendor.example/?https://downloads.wordpress.org/x.zip' => 'unverified',
            'http://downloads.wordpress.org/theme/custom-theme.zip' => 'unverified',
            '' => 'unverified',
        ] as $package => $status) {
            foreach (['response', 'no_update'] as $list) {
                $GLOBALS['shieldx_theme_updates'] = (object) [$list => ['custom-theme' => ['package' => $package]]];
                self::assertSame($status, $this->provenance()->all()[0]['status'], $list . ' ' . $package);
                // Some commercial updaters store an object, which WordPress does not expect here.
                $GLOBALS['shieldx_theme_updates'] = (object) [$list => ['custom-theme' => (object) ['package' => $package]]];
                self::assertSame('unverified', $this->provenance()->all()[0]['status'], 'object in ' . $list);
            }
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testMatchingThemePackageCanBeTrusted(): void
    {
        $this->registerThemeFunctions();
        $archive = $this->baseDir . '/custom-theme.zip';
        @mkdir($this->baseDir, 0777, true);
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($archive, \ZipArchive::CREATE));
        $zip->addFromString(
            'custom-theme/style.css',
            "/*\nTheme Name: Custom Theme\nVersion: 1.0.0\n" . str_repeat('Package provenance test. ', 8) . "\n*/\n"
        );
        $zip->close();

        $provenance = $this->provenance();

        self::assertTrue($provenance->trustThemePackage('custom-theme', $archive));
        self::assertSame('trusted_package', $provenance->all()[0]['status']);
    }

    private function provenance(): ComponentProvenance
    {
        $storage = new FileStorage($this->baseDir . '/storage');
        $verifier = new PluginFileVerifier(
            $storage,
            $this->baseDir . '/wordpress',
            $this->baseDir . '/wordpress/wp-content/plugins',
            static function (): array {
                return [];
            }
        );

        return new ComponentProvenance($verifier);
    }

    private function registerThemeFunctions(): void
    {
        eval('
            if (!function_exists("wp_get_themes")) {
                function wp_get_themes(): array
                {
                    return [
                        "custom-theme" => new class {
                            public function get($field): string
                            {
                                if ($field === "Version") {
                                    return (string) ($GLOBALS["shieldx_component_theme_version"] ?? "1.0.0");
                                }

                                return $field === "Name" ? "Custom Theme" : "";
                            }
                        },
                    ];
                }
            }
            if (!function_exists("get_site_transient")) {
                function get_site_transient($key)
                {
                    unset($key);
                    return null;
                }
            }
        ');
    }
}
