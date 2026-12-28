<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

/**
 * Time and memory of each part of one background run, for the activity log. It only measures and never limits work.
 * One stage runs at a time: a stage inside another one is not counted in the outer one, so the parts add up to the whole.
 */
final class StageTiming
{
    /** @var array<string,array{seconds:float,calls:int,memory:int,peak:int}>|null Null while nothing is measured. */
    private static $stages;

    /** @var string */
    private static $current = '';

    /** @var float */
    private static $since = 0.0;

    /** @var int */
    private static $memory = 0;

    /** @var int */
    private static $peak = 0;

    /** Start measuring. All time outside a named stage counts as "other". */
    public static function begin(): void
    {
        self::$stages = [];
        self::$current = 'other';
        self::$since = microtime(true);
        self::$memory = memory_get_usage(true);
        self::$peak = memory_get_peak_usage(true);
    }

    /**
     * Do this work as a stage of its own. Without begin() the work runs and nothing is measured.
     *
     * @return mixed What the work returns.
     */
    public static function run(string $stage, callable $work)
    {
        $outer = self::enter($stage);
        try {
            return $work();
        } finally {
            self::leave($outer);
        }
    }

    /** Switch to a stage. Returns the stage to give back to leave(). */
    public static function enter(string $stage): string
    {
        $outer = self::$current;
        self::leave($stage);
        if (isset(self::$stages[$stage])) {
            ++self::$stages[$stage]['calls'];
        }

        return $outer;
    }

    public static function leave(string $outer): void
    {
        if (self::$stages === null || $outer === '') {
            return;
        }
        self::count();
        self::$current = $outer;
        self::$stages[$outer] = self::$stages[$outer] ?? ['seconds' => 0.0, 'calls' => 0, 'memory' => 0, 'peak' => 0];
    }

    /**
     * Stop measuring. Memory is what PHP holds, so "memory_mb" can stay higher after the work is freed.
     * "peak_mb" is how far the stage raised the highest use of the whole process.
     *
     * @return array<string,array{seconds:float,calls:int,memory_mb:float,peak_mb:float}>
     */
    public static function finish(): array
    {
        if (self::$stages === null) {
            return [];
        }
        self::count();
        $report = [];
        foreach (self::$stages as $stage => $cost) {
            $report[$stage] = [
                'seconds' => round($cost['seconds'], 2),
                'calls' => $cost['calls'],
                'memory_mb' => round($cost['memory'] / 1048576, 1),
                'peak_mb' => round($cost['peak'] / 1048576, 1),
            ];
        }
        self::$stages = null;
        self::$current = '';

        return $report;
    }

    /** Add the time and memory since the last switch to the current stage. */
    private static function count(): void
    {
        $now = microtime(true);
        $memory = memory_get_usage(true);
        $peak = memory_get_peak_usage(true);
        $cost = self::$stages[self::$current] ?? ['seconds' => 0.0, 'calls' => 0, 'memory' => 0, 'peak' => 0];
        // A corrected system clock must not give negative time.
        $cost['seconds'] += max(0.0, $now - self::$since);
        $cost['memory'] += $memory - self::$memory;
        $cost['peak'] += max(0, $peak - self::$peak);
        self::$stages[self::$current] = $cost;
        self::$since = $now;
        self::$memory = $memory;
        self::$peak = $peak;
    }
}
