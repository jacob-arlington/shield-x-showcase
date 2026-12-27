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
