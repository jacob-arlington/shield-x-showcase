<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** The database and restore-point cron workers both use a non-autoloaded option lease. */
final class ScheduledBackupLease
{
    public static function claim(string $key, array $state): bool
    {
        global $wpdb;
        if (!isset($wpdb->options) || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'update')) {
            return add_option($key, $state, '', 'no');
        }
        $stored = maybe_serialize($state);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Only one worker may insert the lease.
        $added = $wpdb->query($wpdb->prepare(
            "INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
            $wpdb->options, $key, $stored
        ));
        wp_cache_delete($key, 'options');
        wp_cache_delete('notoptions', 'options');
        if ($added === 1) {
            return true;
        }
        $existing = get_option($key, null);
        if ($added === false || $existing === null || (is_array($existing) && (int) ($existing['expires'] ?? 0) >= time())) {
            return false;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Replace only the damaged or expired lease we observed.
        $updated = $wpdb->update($wpdb->options, ['option_value' => $stored],
            ['option_name' => $key, 'option_value' => maybe_serialize($existing)], ['%s'], ['%s', '%s']);
        wp_cache_delete($key, 'options');
        return $updated === 1;
    }

    public static function release(string $key, string $owner): void
    {
        global $wpdb;
        $existing = get_option($key);
        if (!is_array($existing) || ($existing['owner'] ?? '') !== $owner) {
            return;
        }
        if (!isset($wpdb->options) || !method_exists($wpdb, 'delete')) {
            delete_option($key);
            return;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- An expired worker must never release its replacement.
        $wpdb->delete($wpdb->options, ['option_name' => $key, 'option_value' => maybe_serialize($existing)], ['%s', '%s']);
        wp_cache_delete($key, 'options');
    }
}
