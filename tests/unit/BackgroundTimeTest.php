<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\BackgroundTime;

final class BackgroundTimeTest extends TestCase
{
    protected function tearDown(): void
    {
        $this->stopAt(0.0);
        unset($GLOBALS['shieldx_test_cron_events']);
    }

    private function stopAt(float $time): void
    {
        $property = new \ReflectionProperty(BackgroundTime::class, 'stopAt');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue(null, $time);
    }

    public function testOneJobAloneKeepsItsFullTime(): void
    {
        $this->stopAt(0.0);
        self::assertSame(24.0, BackgroundTime::slice(24));
        $this->stopAt(0.0);
        self::assertSame(20.0, BackgroundTime::slice(20));
    }

    public function testLaterJobGetsTheRestAndNeverLessThanFiveSeconds(): void
    {
        $this->stopAt(microtime(true) + 17);
        self::assertEqualsWithDelta(17.0, BackgroundTime::slice(24), 0.5);
        $this->stopAt(microtime(true) - 100);
        self::assertSame(5.0, BackgroundTime::slice(24));
        self::assertSame(2.0, BackgroundTime::slice(2));
    }

    /** The check of an update backup uses its whole time, but gives a waiting update the lock between two slices. */
    public function testUpdateBackupCheckRepeatsShortSlicesUntilItsTimeIsOver(): void
    {
        $repeat = new \ReflectionMethod(\ShieldX\Maintenance\NativePackageCapture::class, 'repeat');
        if (PHP_VERSION_ID < 80100) {
            $repeat->setAccessible(true);
        }
        $slices = 0;
        $started = microtime(true);
        $repeat->invoke(null, static function () use (&$slices): bool {
            return ++$slices < 3;
        }, 20.0);
        self::assertSame(3, $slices, 'A finished check stops at once.');
        self::assertGreaterThan(0.35, microtime(true) - $started, 'There must be a pause for an update that waits.');

        $slices = 0;
        $repeat->invoke(null, static function () use (&$slices): bool {
            ++$slices;
            usleep(300000);
            return true;
        }, 4.6);
        self::assertSame(2, $slices, 'No slice starts that could end too late.');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOwnerCanRestoreTheEarlierTimes(): void
    {
        define('SHIELDX_BACKGROUND_SECONDS', 60);
        self::assertSame(20.0, BackgroundTime::slice(20));
        $this->stopAt(microtime(true) + 40);
        self::assertSame(24.0, BackgroundTime::slice(24));
    }
}
