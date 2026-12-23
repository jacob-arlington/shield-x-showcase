<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

final class ScheduledReportTime
{
    // Only a worker that sent mail may update this marker. Other workers
    // can finish concurrently and replace the entire last-run record.
    public static function sent(string $runOption, string $now): bool
    {
        if (!function_exists('update_option')) {
            return false;
        }
        global $wpdb;
        $marker = $runOption . '_reported_at';
        if (!self::validTime($now)) {
            return false;
        }
        if (!defined('WPINC') || !isset($wpdb->options)) {
            return self::latest($runOption, '') >= $now
                || RequestCache::confirmOptionWrite($marker, $now, update_option($marker, $now, false));
        }

        // Two senders can finish in reverse order. Retry only if the row changed.
        for ($attempt = 0; $attempt < 4; ++$attempt) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A cached marker cannot establish the current write order.
            $prior = $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $marker));
            if ($wpdb->last_error !== '') {
                return false;
            }
            if (self::validTime($prior) && $prior >= $now) {
                wp_cache_delete($marker, 'options');
                return true;
            }
            if ($prior === null) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Never overwrite a competing first delivery.
                $written = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $wpdb->options, $marker, $now));
            } else {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Conditional update protects newer deliveries.
                $written = $wpdb->query($wpdb->prepare('UPDATE %i SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s', $wpdb->options, $now, $marker, $prior));
            }
            if ($written === false) {
                return false;
            }
            if ($written === 1) {
                wp_cache_delete($marker, 'options');
                if ($prior === null) {
                    wp_cache_delete('notoptions', 'options');
                }
                return true;
            }
        }
        return false;
    }

    private static function validTime($value): bool
    {
        return is_string($value) && $value <= gmdate('Y-m-d H:i:s', time() + 60)
            && preg_match('/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/D', $value)
            && gmdate('Y-m-d H:i:s', (int) strtotime($value . ' UTC')) === $value;
    }

    public static function latest(string $runOption, string $legacy): string
    {
        $stored = function_exists('get_option') ? get_option($runOption . '_reported_at', '') : '';
        $latest = '';
        // A partial write may have saved the delivery only in the latest run.
        $run = function_exists('get_option') ? get_option($runOption, []) : [];
        foreach ([$legacy, $stored, is_array($run) ? ($run['last_report_sent_at'] ?? '') : ''] as $value) {
            if (self::validTime($value) && $value > $latest) {
                $latest = $value;
            }
        }

        return $latest;
    }
}
