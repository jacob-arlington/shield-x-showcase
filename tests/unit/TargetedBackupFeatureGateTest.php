<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Admin\AdminPage;

final class TargetedBackupFeatureGateTest extends TestCase
{
    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testFeatureDefaultsOff(): void
    {
        self::assertFalse($this->enabled());
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOnlyExplicitBooleanTrueEnablesFeature(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        self::assertTrue($this->enabled());
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testStringValuesDoNotEnableFeature(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', 'true');
        self::assertFalse($this->enabled());
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testMissingRecoveryIsReportedAsUnavailable(): void
    {
        if (defined('SHIELDX_RECOVERY_DIR')) {
            self::markTestSkipped('This check requires an unavailable Recovery add-on.');
        }
        $method = new \ReflectionMethod(AdminPage::class, 'targetedRecoveryPrerequisiteAvailable');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        self::assertFalse($method->invoke(null));
    }

    private function enabled(): bool
    {
        $method = new \ReflectionMethod(AdminPage::class, 'targetedBackupsEnabled');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        return (bool) $method->invoke(null);
    }
}
