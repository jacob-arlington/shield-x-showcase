<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Network authority for backup controls, site scope for database data. */
final class BackupScope
{
    public static function multisite(): bool
    {
        return function_exists('is_multisite') && is_multisite();
    }

    public static function currentUserAllowed(): bool
    {
        return !self::multisite() || (function_exists('is_super_admin') && is_super_admin());
    }

    /**
     * Plugins, themes, WordPress and the server configuration are shared by every site of a network,
     * so only a network administrator may change them. Empty when the change is allowed.
     * Without a user id this checks the request: its user, or the server itself for cron and WP-CLI.
     */
    public static function sharedFilesError(int $userId = 0): string
    {
        if (!self::multisite()) {
            return '';
        }
        if ($userId <= 0) {
            // A due task belongs to the site, not to the visitor or user whose request started it.
            if (function_exists('wp_doing_cron') && wp_doing_cron()) {
                return '';
            }
            $userId = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
            if ($userId <= 0 && defined('WP_CLI') && WP_CLI) {
                return '';
            }
        }
        if ($userId > 0 && function_exists('is_super_admin') && is_super_admin($userId)) {
            return '';
        }

        return __('Only a network administrator can do this, because all sites of this network share these files and server settings.', 'xerotact-shield-x-security');
    }

    public static function binding(): string
    {
        if (!self::multisite()) {
            return '';
        }
        return '|multisite-site|' . (int) get_current_network_id() . '|' . (int) get_current_blog_id();
    }

    /**
     * Every table of the current site, including the tables plugins added for it.
     *
     * @return list<string>
     */
    public static function siteTables($wpdb): array
    {
        if (!is_object($wpdb) || !method_exists($wpdb, 'tables')) {
            return [];
        }
        if (!self::canListTables($wpdb)) {
            return array_values($wpdb->tables('blog', true, get_current_blog_id()));
        }
        $listed = self::listedTables($wpdb);
        $nested = self::nestedPrefixes($wpdb, $listed);

        return array_values(array_filter($listed, static function (string $table) use ($wpdb, $nested): bool {
            return self::ownsTable($wpdb, $table) && !self::hasPrefix($table, $nested);
        }));
    }

    /**
     * Tables with this site's prefix that a site backup leaves out: shared network tables,
     * tables of deleted sites and tables of another WordPress installation.
     *
     * @return list<string>
     */
    public static function excludedTables($wpdb): array
    {
        if (!self::multisite() || !is_object($wpdb) || !method_exists($wpdb, 'tables') || !self::canListTables($wpdb)) {
            return [];
        }
        $listed = self::listedTables($wpdb);
        $nested = self::nestedPrefixes($wpdb, $listed);

        return array_values(array_filter($listed, static function (string $table) use ($wpdb, $nested): bool {
            if (preg_match('/_sxr[psolf]_[a-f0-9]{10}$/D', $table) === 1) {
                return false;
            }
            $site = self::otherSiteNumber($wpdb, $table);
            if ($site > 0) {
                return function_exists('get_site') && !get_site($site);
            }

            return self::isGlobalTable($wpdb, $table) || self::hasPrefix($table, $nested);
        }));
    }

    /** @return list<string> */
    public static function globalTables($wpdb): array
    {
        return array_values(array_unique(array_merge(
            array_values((array) $wpdb->tables('global', true)),
            array_map(static function (string $name) use ($wpdb): string {
                return $wpdb->base_prefix . $name;
            }, array_values((array) $wpdb->tables('global', false)))
        )));
    }

    public static function isGlobalTable($wpdb, string $table): bool
    {
        return in_array(strtolower($table), array_map('strtolower', self::globalTables($wpdb)), true);
    }

    private static function canListTables($wpdb): bool
    {
        return isset($wpdb->prefix, $wpdb->base_prefix) && (string) $wpdb->prefix !== '' && method_exists($wpdb, 'get_results')
            && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'esc_like');
    }

    /** @return list<string> */
    private static function listedTables($wpdb): array
    {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Enumerates this site's tables for a private backup.
        $rows = $wpdb->get_results($wpdb->prepare('SHOW FULL TABLES LIKE %s', $wpdb->esc_like((string) $wpdb->prefix) . '%'), 'ARRAY_N');
        $tables = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $row = array_values((array) $row);
            if (isset($row[0]) && strtoupper((string) ($row[1] ?? 'BASE TABLE')) === 'BASE TABLE') {
                $tables[] = (string) $row[0];
            }
        }

        return self::configuredNames($wpdb, $tables);
    }

    /**
     * A server that ignores the case of table names can list wpx_posts for the prefix WpX_. Return such names
     * with the configured prefix. A server with case-sensitive names keeps them as they are.
     *
     * @param array<int,string> $tables
     * @return array<int,string>
     */
    public static function configuredNames($wpdb, array $tables): array
    {
        $prefix = (string) $wpdb->prefix;
        $folded = array_filter($tables, static function (string $table) use ($prefix): bool {
            return strncmp($table, $prefix, strlen($prefix)) !== 0 && strncasecmp($table, $prefix, strlen($prefix)) === 0;
        });
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A fixed server setting decides how table names compare.
        if ($folded === [] || !method_exists($wpdb, 'get_var') || !in_array((string) $wpdb->get_var('SELECT @@lower_case_table_names'), ['1', '2'], true)) {
            return $tables;
        }
        foreach ($folded as $index => $table) {
            $tables[$index] = $prefix . substr($table, strlen($prefix));
        }

        return $tables;
    }

    /** Ownership by name alone, so an archived table can return after its plugin was removed. */
    private static function ownsTable($wpdb, string $table): bool
    {
        return strncmp($table, (string) $wpdb->prefix, strlen((string) $wpdb->prefix)) === 0
            && strlen($table) > strlen((string) $wpdb->prefix)
            && preg_match('/_sxr[psolf]_[a-f0-9]{10}$/D', $table) !== 1
            && self::otherSiteNumber($wpdb, $table) === 0
            && !self::isGlobalTable($wpdb, $table);
    }

    /** The main site shares its prefix with every numbered site, for example wp_ and wp_12_. */
    private static function otherSiteNumber($wpdb, string $table): int
    {
        if ((string) $wpdb->prefix !== (string) $wpdb->base_prefix
            || preg_match('/^([0-9]+)_/', substr($table, strlen((string) $wpdb->prefix)), $match) !== 1) {
            return 0;
        }

        return max(1, (int) $match[1]);
    }

    /**
     * Prefixes of a separate WordPress installation in the same database, for example wp_shop_ next to wp_.
     *
     * @param list<string> $tables
     * @return list<string>
     */
    private static function nestedPrefixes($wpdb, array $tables): array
    {
        $known = array_fill_keys($tables, true);
        $nested = [];
        foreach ($tables as $table) {
            $prefix = substr($table, -8) === '_options' ? substr($table, 0, -7) : '';
            if (strlen($prefix) > strlen((string) $wpdb->prefix) && isset($known[$prefix . 'posts'], $known[$prefix . 'postmeta'])) {
                $nested[] = $prefix;
            }
        }

        return $nested;
    }

    /** @param list<string> $prefixes */
    private static function hasPrefix(string $table, array $prefixes): bool
    {
        foreach ($prefixes as $prefix) {
            if (strncmp($table, $prefix, strlen($prefix)) === 0) {
                return true;
            }
        }

        return false;
    }

    /** @param array<int,string> $tables */
    public static function allowsTables($wpdb, array $tables, string $setupRestoreId = ''): bool
    {
        if (!self::multisite()) {
            return true;
        }
        if ($setupRestoreId !== '') {
            return $tables === [(new SetupDatabaseSnapshot($wpdb))->eventStageName($setupRestoreId)];
        }
        if ($tables === [] || !is_object($wpdb) || !method_exists($wpdb, 'tables')) {
            return false;
        }
        if (!self::canListTables($wpdb)) {
            return array_diff($tables, self::siteTables($wpdb)) === [];
        }
        foreach ($tables as $table) {
            if (!is_string($table) || !self::ownsTable($wpdb, $table)) {
                return false;
            }
        }

        return true;
    }
}
