<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

/**
 * Time that all long background jobs of one request share. Only work that can continue later uses it:
 * scheduled scans, and the check and the Google Drive copies of update backups. A local backup never waits for it.
 */
final class BackgroundTime
{
    private const REQUEST_SECONDS = 25;
    /** Every job gets this much, also when another job used the shared time. So no job can wait forever. */
    private const LEAST_SECONDS = 5;

    /** @var float */
    private static $stopAt = 0.0;

    /**
     * Seconds that this job may use now. A site can set the shared time with SHIELDX_BACKGROUND_SECONDS (10 to 60).
     * With 60 the jobs use their full time after each other, as before version 2.8.4.
     */
    public static function slice(float $wanted): float
    {
        $now = microtime(true);
        if (self::$stopAt <= 0) {
            $total = defined('SHIELDX_BACKGROUND_SECONDS') ? (int) constant('SHIELDX_BACKGROUND_SECONDS') : self::REQUEST_SECONDS;
            self::$stopAt = $now + max(10, min(60, $total));
        }

        return min($wanted, max((float) self::LEAST_SECONDS, self::$stopAt - $now));
    }

    /** Whether an event of this hook is due, so that it probably runs later in this request. */
    public static function isDue(string $hook): bool
    {
        $events = function_exists('_get_cron_array') ? _get_cron_array() : [];
        foreach (is_array($events) ? $events : [] as $time => $hooks) {
            if ((int) $time <= time() && !empty($hooks[$hook])) {
                return true;
            }
        }

        return false;
    }
}
