<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Keep plugin query filters outside an internal statement used to prove a backup or write. */
final class ScopedDatabaseQuery
{
    /** @return mixed */
    public static function run($connection, $statement, callable $execute)
    {
        if (!is_string($statement) || !($connection instanceof \wpdb) || !class_exists('WP_Hook', false)
            || !method_exists($connection, 'remove_placeholder_escape')) {
            return $execute();
        }

        global $wp_filter;
        $previous = $wp_filter['query'] ?? null;
        $scoped = new \WP_Hook();
        $restore = static function () use (&$wp_filter, $previous): void {
            if ($previous === null) {
                unset($wp_filter['query']);
            } else {
                $wp_filter['query'] = $previous;
            }
        };

        $scoped->add_filter('query', static function (string $sql) use ($connection, $statement, $restore): string {
            // wpdb may check the table charset before it dispatches the supplied SQL.
            // Restore the ordinary hooks as soon as that statement reaches wpdb.
            if ($sql === $statement) {
                $restore();
            }
            return $connection->remove_placeholder_escape($sql);
        }, 0, 1);

        $wp_filter['query'] = $scoped;
        try {
            return $execute();
        } finally {
            if (($wp_filter['query'] ?? null) === $scoped) {
                $restore();
            }
        }
    }
}
