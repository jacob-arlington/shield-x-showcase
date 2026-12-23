<?php

declare(strict_types=1);

namespace ShieldX\Database;

defined('ABSPATH') || exit;

final class SetupLock
{
    public static function name($wpdb): string
    {
        return 'shieldx_setup_' . substr(hash('sha256', (string) ($wpdb->dbname ?? '') . ':' . (string) $wpdb->options), 0, 32);
    }

    /** MySQL returns NULL on error, zero on contention and one on acquisition. */
    public static function acquire($wpdb, string $name, ?string &$diagnostic = null): ?bool
    {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- GET_LOCK must execute on the worker connection on every acquisition.
        $result = $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 0)', $name));
        $diagnostic = '';
        if ($result === null && !empty($wpdb->last_error)) {
            // Database errors may contain host, account or query details. Expose only known categories.
            $error = (string) $wpdb->last_error;
            if (stripos($error, 'lost connection') !== false || stripos($error, 'server has gone away') !== false) {
                $diagnostic = __('The database connection was lost while acquiring the setup lock.', 'xerotact-shield-x-security');
            } elseif (stripos($error, 'too many connections') !== false || stripos($error, 'max_user_connections') !== false) {
                $diagnostic = __('The database connection limit was reached while acquiring the setup lock.', 'xerotact-shield-x-security');
            } else {
                $diagnostic = __('The setup lock query failed. Check the database server logs.', 'xerotact-shield-x-security');
            }
            \ShieldX\Support\ErrorLog::write('[SHIELD-X] ' . $diagnostic);
        }
        return $result === null ? null : (string) $result === '1';
    }

    public static function failureMessage(bool $unavailable, string $diagnostic): string
    {
        if ($diagnostic !== '') {
            return $diagnostic . ' ' . __('Contact the hosting provider, then reload and retry.', 'xerotact-shield-x-security');
        }
        return $unavailable
            ? __('The database server could not provide the lock needed for setup. Contact the hosting provider, then reload and retry.', 'xerotact-shield-x-security')
            : __('Another setup operation is running. Please try again.', 'xerotact-shield-x-security');
    }

    public static function release($wpdb, string $name): void
    {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- RELEASE_LOCK must execute on the connection that holds the lock.
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $name));
    }
}
