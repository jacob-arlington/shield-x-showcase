<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\Uninstaller;

final class UninstallerSettingsTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['shieldx_test_options'] = [];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_options']);

        parent::tearDown();
    }

    public function testPurgePolicyDefaultsToRetainingData(): void
    {
        self::assertFalse(Uninstaller::purgeDataOnUninstall());
    }

    /** @runInSeparateProcess */
    public function testExperimentalUninstallFailsBeforeDeletingAnySettings(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $GLOBALS['shieldx_test_options'] = [
            'shieldx_rate_limit_settings' => ['request_limit' => 121],
            Uninstaller::PURGE_DATA_OPTION => '1',
            'unrelated_option' => 'keep',
        ];
        $before = $GLOBALS['shieldx_test_options'];
        try {
            Uninstaller::uninstall();
            self::fail('An uncoordinated experimental uninstall must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('cannot safely uninstall', $error->getMessage());
        }
        self::assertSame($before, $GLOBALS['shieldx_test_options']);
    }

    public function testPurgePolicyCanBeSavedAndDisabled(): void
    {
        Uninstaller::savePurgeDataOnUninstall(true);

        self::assertTrue(Uninstaller::purgeDataOnUninstall());
        self::assertSame('1', get_option(Uninstaller::PURGE_DATA_OPTION));

        Uninstaller::savePurgeDataOnUninstall(false);

        self::assertFalse(Uninstaller::purgeDataOnUninstall());
        self::assertSame('0', get_option(Uninstaller::PURGE_DATA_OPTION));
    }

    public function testPurgeDefersWhileScopedOperationsAreActiveOrUncertain(): void
    {
        $method = new \ReflectionMethod(Uninstaller::class, 'hasActiveScopedOperation');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        foreach (['shieldx_setup_mode_job', 'shieldx_setup_scope_restore'] as $option) {
            foreach (['queued', 'running', 'paused', 'applying', 'uncertain'] as $status) {
                $GLOBALS['shieldx_test_options'] = [$option => ['status' => $status]];
                self::assertTrue($method->invoke(null), $option . ':' . $status);
            }
            $GLOBALS['shieldx_test_options'] = [$option => ['status' => 'completed']];
            self::assertFalse($method->invoke(null), $option);
        }
        $GLOBALS['shieldx_test_options'] = ['shieldx_setup_scope_cleanup' => ['restore-test' => ['index' => 0]]];
        self::assertTrue($method->invoke(null));
        $GLOBALS['shieldx_test_options'] = ['shieldx_setup_scope_cleanup' => []];
        self::assertFalse($method->invoke(null));
    }

    public function testPurgeIncludesPrivateCloudflareConnectionMetadata(): void
    {
        $constant = (new \ReflectionClass(Uninstaller::class))->getReflectionConstant('PURGE_OPTION_NAMES');

        self::assertNotFalse($constant);
        self::assertContains('shieldx_cloudflare_settings', $constant->getValue());
    }

    public function testCoreUninstallCoversPrivateAiGatewayMetadata(): void
    {
        $constant = (new \ReflectionClass(Uninstaller::class))->getReflectionConstant('PURGE_OPTION_NAMES');
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Uninstaller.php');

        self::assertNotFalse($constant);
        self::assertContains('shieldx_ai_settings', $constant->getValue());
        self::assertStringContainsString('self::removeAiGatewayData($storage);', $source);
        self::assertStringContainsString("delete_transient('shieldx_ai_openrouter_models')", $source);
        self::assertStringContainsString("'/addons/shieldx-ai'", $source);
    }

    public function testCoreUninstallCoversVirtualPatchRepositoryState(): void
    {
        $constant = (new \ReflectionClass(Uninstaller::class))->getReflectionConstant('PURGE_OPTION_NAMES');
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Uninstaller.php');

        self::assertNotFalse($constant);
        $optionNames = $constant->getValue();
        foreach ([
            'shieldx_virtual_patch_repository',
            'shieldx_virtual_patch_feed_state',
            'shieldx_virtual_patch_catalog_state',
            'shieldx_virtual_patch_repository_index',
            'shieldx_virtual_patch_repo_migration',
        ] as $optionName) {
            self::assertContains($optionName, $optionNames);
        }
        self::assertStringContainsString("'shieldx_virtual_patch_repo_'", $source);
    }
}
