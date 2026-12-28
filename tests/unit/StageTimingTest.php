<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\StageTiming;

final class StageTimingTest extends TestCase
{
    protected function tearDown(): void
    {
        StageTiming::finish();
    }

    public function testInnerStageIsNotCountedInTheOuterOne(): void
    {
        StageTiming::begin();
        $started = microtime(true);
        $value = StageTiming::run('outer', static function (): string {
            usleep(20000);
            StageTiming::run('inner', static function (): void {
                usleep(60000);
            });
            StageTiming::run('inner', 'time');

            return 'done';
        });
        $whole = microtime(true) - $started;
        $report = StageTiming::finish();

        self::assertSame('done', $value);
        self::assertSame(['other', 'outer', 'inner'], array_keys($report));
        self::assertSame(1, $report['outer']['calls']);
        self::assertSame(2, $report['inner']['calls']);
        self::assertGreaterThanOrEqual(0.05, $report['inner']['seconds']);
        self::assertEqualsWithDelta($whole, array_sum(array_column($report, 'seconds')), 0.03);
    }

    public function testStageThatFailsGivesItsPlaceBack(): void
    {
        StageTiming::begin();
        try {
            StageTiming::run('broken', static function (): void {
                throw new \RuntimeException('stop');
            });
            self::fail('The error must reach the caller.');
        } catch (\RuntimeException $error) {
            self::assertSame('stop', $error->getMessage());
        }
        self::assertSame('other', StageTiming::enter('next'));
    }

    public function testMemoryGrowthBelongsToItsStage(): void
    {
        StageTiming::begin();
        $held = StageTiming::run('heavy', static function (): string {
            return str_repeat('x', 32 * 1048576);
        });
        $report = StageTiming::finish();

        self::assertSame(32 * 1048576, strlen($held));
        self::assertGreaterThanOrEqual(30, $report['heavy']['memory_mb']);
        self::assertLessThan(10, $report['other']['memory_mb']);
    }

    public function testNothingIsMeasuredWithoutBegin(): void
    {
        self::assertSame(5, StageTiming::run('files', static function (): int {
            return 5;
        }));
        self::assertSame([], StageTiming::finish());
    }
}
