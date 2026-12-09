<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\AddonRegistry;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Licensing\LicenseSettings;
use ShieldX\Security\WafSettings;

final class RequestCacheTest extends TestCase
{
    protected function setUp(): void
    {
        RequestCache::clear();
        $GLOBALS['shieldx_test_options'] = [];
    }

    protected function tearDown(): void
    {
        RequestCache::clear();
        unset($GLOBALS['shieldx_test_options']);
    }

    public function testOptionBackedSettingsAreMemoizedAndSaveRefreshesCache(): void
    {
        $GLOBALS['shieldx_test_options'][WafSettings::OPTION_NAME] = [
            'mode' => 'log_only',
        ];

        $first = WafSettings::fromWordPress();
        $second = WafSettings::fromWordPress();

        self::assertSame($first, $second);

        $first->save([], [], [
            'mode' => 'enforce',
        ]);

        $afterSave = WafSettings::fromWordPress();
        self::assertSame($first, $afterSave);
        self::assertSame('enforce', $afterSave->mode());
    }

    public function testOptionUpdatesAndDeletesInvalidateCachedSettings(): void
    {
        $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
            'status' => LicenseSettings::STATUS_INACTIVE,
        ];

        $inactive = LicenseSettings::fromWordPress();
        update_option(LicenseSettings::OPTION_NAME, [
            'status' => LicenseSettings::STATUS_ACTIVE,
            'license_key' => LicenseSettings::protectLicenseKey('local-cache-license'),
        ], false);

        $active = LicenseSettings::fromWordPress();
        self::assertNotSame($inactive, $active);
        self::assertSame(LicenseSettings::STATUS_ACTIVE, $active->summary()['status']);

        delete_option(LicenseSettings::OPTION_NAME);

        $deleted = LicenseSettings::fromWordPress();
        self::assertNotSame($active, $deleted);
        self::assertSame(LicenseSettings::STATUS_INACTIVE, $deleted->summary()['status']);
    }

    public function testAddonRegistryIsMemoizedUntilDisabledOptionChanges(): void
    {
        $GLOBALS['shieldx_test_options'][LicenseSettings::OPTION_NAME] = [
            'status' => LicenseSettings::STATUS_ACTIVE,
        ];

        $first = AddonRegistry::fromWordPress();
        $second = AddonRegistry::fromWordPress();

        self::assertSame($first, $second);

        update_option(AddonRegistry::DISABLED_OPTION, ['local-test'], false);

        $afterOptionChange = AddonRegistry::fromWordPress();
        self::assertNotSame($first, $afterOptionChange);
    }

    public function testPluginLicenseSummaryFollowsOptionChangesInBothDirections(): void
    {
        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(Plugin::class, 'licenseManager');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame(LicenseSettings::STATUS_INACTIVE, $method->invoke($plugin)->summaryForCurrentSession()['status']);

        update_option(LicenseSettings::OPTION_NAME, [
            'status' => LicenseSettings::STATUS_ACTIVE,
            'license_key' => LicenseSettings::protectLicenseKey('local-regression-license'),
        ], false);

        $active = $method->invoke($plugin)->summaryForCurrentSession();
        self::assertSame(LicenseSettings::fromWordPress()->summary(), $active);
        self::assertSame(LicenseSettings::STATUS_ACTIVE, $active['status']);
        self::assertTrue($active['has_stored_key']);

        delete_option(LicenseSettings::OPTION_NAME);

        $inactive = $method->invoke($plugin)->summaryForCurrentSession();
        self::assertSame(LicenseSettings::STATUS_INACTIVE, $inactive['status']);
        self::assertFalse($inactive['has_stored_key']);
    }
}
