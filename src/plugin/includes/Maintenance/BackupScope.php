<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Network authority for backup controls, site scope for database data. */
final class BackupScope
{
    /** Columns that identify the tables of WordPress itself, including older and network tables. A plugin table with the same ending has other columns. */
    private const CORE_COLUMNS = [
        'options' => ['option_id', 'option_name', 'option_value', 'autoload'],
        'posts' => ['id', 'post_author', 'post_content', 'post_status', 'post_type', 'guid'],
        'postmeta' => ['meta_id', 'post_id', 'meta_key', 'meta_value'],
        'users' => ['id', 'user_login', 'user_pass', 'user_email'],
        'usermeta' => ['umeta_id', 'user_id', 'meta_key', 'meta_value'],
        'comments' => ['comment_id', 'comment_post_id', 'comment_author', 'comment_content'],
        'commentmeta' => ['meta_id', 'comment_id', 'meta_key', 'meta_value'],
        'terms' => ['term_id', 'name', 'slug', 'term_group'],
        'termmeta' => ['meta_id', 'term_id', 'meta_key', 'meta_value'],
        'term_taxonomy' => ['term_taxonomy_id', 'term_id', 'taxonomy', 'description', 'parent', 'count'],
        'term_relationships' => ['object_id', 'term_taxonomy_id', 'term_order'],
        'links' => ['link_id', 'link_url', 'link_name', 'link_target'],
        'blogs' => ['blog_id', 'site_id', 'domain', 'path'],
        'blogmeta' => ['meta_id', 'blog_id', 'meta_key', 'meta_value'],
        'site' => ['id', 'domain', 'path'],
        'sitemeta' => ['meta_id', 'site_id', 'meta_key', 'meta_value'],
        'signups' => ['domain', 'path', 'user_login', 'user_email', 'activation_key'],
        'registration_log' => ['id', 'email', 'ip', 'blog_id', 'date_registered'],
        'blog_versions' => ['blog_id', 'db_version', 'last_updated'],
        'sitecategories' => ['cat_id', 'cat_name', 'category_nicename'],
        'categories' => ['cat_id', 'cat_name', 'category_nicename'],
        'post2cat' => ['rel_id', 'post_id', 'category_id'],
        'link2cat' => ['rel_id', 'link_id', 'category_id'],
        'linkcategories' => ['cat_id', 'cat_name', 'auto_toggle'],
    ];

    private const SHIELDX_TABLES = ['shieldx_event_summaries', 'shieldx_threats', 'shieldx_patches', 'shieldx_files', 'shieldx_scans', 'shieldx_user_events'];

    /** Table names of common plugins start with these words, so a site prefix such as wp_wc_ does not show whose table it is. */
    private const PLUGIN_NAMES = [
        'shieldx_', 'wc_', 'woocommerce_', 'actionscheduler_', 'yoast_', 'rank_math_', 'aioseo_', 'e_', 'gf_', 'wpforms_', 'edd_', 'bp_',
        'tec_', 'mailpoet_', 'icl_', 'learndash_', 'litespeed_', 'redirection_', 'fluentform_', 'ewwwio_', 'nextend2_', 'duplicator_',
    ];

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
        $other = array_fill_keys(self::foreignTables($wpdb, $listed)['other'], true);

        return array_values(array_filter($listed, static function (string $table) use ($wpdb, $other): bool {
            return self::ownsTable($wpdb, $table) && !isset($other[$table]);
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
        if (!is_object($wpdb) || !self::canListTables($wpdb)) {
            return [];
        }
        if (!self::multisite()) {
            return self::foreignTables($wpdb, self::listedTables($wpdb))['other'];
        }
        if (!method_exists($wpdb, 'tables')) {
            return [];
        }
        $listed = self::listedTables($wpdb);
        $other = array_fill_keys(self::foreignTables($wpdb, $listed)['other'], true);

        return array_values(array_filter($listed, static function (string $table) use ($wpdb, $other): bool {
            if (preg_match('/_sxr[psolf]_[a-f0-9]{10}$/D', $table) === 1) {
                return false;
            }
            $site = self::otherSiteNumber($wpdb, $table);
            if ($site > 0) {
                return function_exists('get_site') && !get_site($site);
            }

            return self::isGlobalTable($wpdb, $table) || isset($other[$table]);
        }));
    }

    /**
     * The tables of this site that a site backup contains, although they can also belong to another installation.
     *
     * @return list<string>
     */
    public static function unclearTables($wpdb): array
    {
        if (!is_object($wpdb) || !self::canListTables($wpdb)) {
            return [];
        }
        $unclear = self::foreignTables($wpdb, self::listedTables($wpdb))['unclear'];

        return self::multisite() ? array_values(array_intersect($unclear, self::siteTables($wpdb))) : $unclear;
    }

    /**
     * Sort out the given tables that belong, or can belong, to another WordPress installation in the same database,
     * for example wp_shop_ next to wp_. An unclear table counts as part of this site.
     *
     * @param array<int,string> $tables
     * @param callable(string):array<int,string>|null $columns Reads the columns of a table in a backup, null for tables of the server.
     * @return array{other:list<string>,unclear:list<string>}
     */
    public static function foreignTables($wpdb, array $tables, ?callable $columns = null): array
    {
        if ($tables === [] || !is_object($wpdb) || !self::canListTables($wpdb)) {
            return ['other' => [], 'unclear' => []];
        }
        $prefix = (string) $wpdb->prefix;
        $live = self::liveColumns($wpdb);
        $names = array_combine($tables, self::configuredNames($wpdb, $tables));
        if (self::multisite()) {
            $nested = self::nestedPrefixes($wpdb, array_merge(array_values($names), $columns === null ? [] : self::listedTables($wpdb)));
        } else {
            $nested = self::installationPrefixes($prefix, $names, $columns ?? $live);
            if ($columns !== null) {
                // A backup of selected tables may hold only a part of the other site. Its live tables show the rest.
                $nested = array_merge($nested, self::installationPrefixes($prefix, self::listedTables($wpdb), $live));
            }
        }
        // With CUSTOM_USER_TABLE this site can use the users of the other installation. Those stay part of this site.
        $own = [];
        foreach (['users', 'usermeta'] as $key) {
            $own[] = isset($wpdb->$key) && is_string($wpdb->$key) ? $wpdb->$key : '';
        }
        $sorted = self::sortTables($prefix, $names, $nested, $own, $columns ?? $live);

        return array_map(static function (array $found) use ($names): array {
            return array_map('strval', array_keys(array_intersect($names, $found)));
        }, $sorted);
    }

    /**
     * Whether a table belongs to another WordPress installation in the same database, so that no backup of this site can contain it.
     * A table of a network, and a table that cannot be placed, does not count.
     */
    public static function belongsToOtherInstallation($wpdb, string $table): bool
    {
        if (!is_object($wpdb) || !self::canListTables($wpdb)) {
            return false;
        }
        $prefix = (string) $wpdb->prefix;
        $table = self::configuredNames($wpdb, [$table])[0];
        if (strncmp($table, $prefix, strlen($prefix)) === 0) {
            return (!self::multisite() || self::otherSiteNumber($wpdb, $table) === 0)
                && in_array($table, self::foreignTables($wpdb, self::listedTables($wpdb))['other'], true);
        }
        if (self::multisite() && strncmp($table, (string) $wpdb->base_prefix, strlen((string) $wpdb->base_prefix)) === 0) {
            return false;
        }
        foreach (self::installationPrefixes('', self::listedTables($wpdb, ''), self::liveColumns($wpdb)) as $other) {
            if ($other !== $prefix && strncmp($table, $other, strlen($other)) === 0) {
                return true;
            }
        }

        return false;
    }

    /** @return callable(string):array<int,string> Reads the column names of a table of the server. */
    private static function liveColumns($wpdb): callable
    {
        return static function (string $table) use ($wpdb): array {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- The name comes from the server and is quoted here.
            $rows = $wpdb->get_results('SHOW COLUMNS FROM `' . str_replace('`', '``', $table) . '`', 'ARRAY_N');

            return array_map(static function ($row): string {
                return (string) (array_values((array) $row)[0] ?? '');
            }, is_array($rows) ? $rows : []);
        };
    }

    /**
     * Only a certain table counts as "other". The Recovery engine works without WordPress and has a copy of this rule.
     *
     * @param array<array-key,string> $tables
     * @param array<int,string> $nested Longer prefixes of other installations.
     * @param array<int,string> $own User tables of this site.
     * @param callable(string):array<int,string> $columns
     * @return array{other:list<string>,unclear:list<string>}
     */
    public static function sortTables(string $prefix, array $tables, array $nested, array $own, callable $columns): array
    {
        $isCore = static function (string $table, string $start) use ($columns): bool {
            $name = strncmp($table, $start, strlen($start)) === 0 ? substr($table, strlen($start)) : '';

            return isset(self::CORE_COLUMNS[$name]) && array_diff(self::CORE_COLUMNS[$name], array_map('strtolower', $columns($table))) === [];
        };
        // Whether a plugin uses this name, and the text before it could be the start of the same plugin name.
        $isPlugin = static function (string $name, string $start = ''): bool {
            foreach (self::PLUGIN_NAMES as $plugin) {
                if (strncmp($name, $plugin, strlen($plugin)) === 0 && strncmp($plugin, $start, strlen($start)) === 0) {
                    return true;
                }
            }
            return false;
        };
        $own = array_map('strtolower', $own);
        $other = $rest = [];
        $shorter = false;
        foreach ($tables as $table) {
            $name = substr($table, strlen($prefix));
            // These names always belong to this site, also when another prefix looks like their beginning (wp_p and wp_posts).
            if (isset(self::CORE_COLUMNS[$name]) || in_array($name, self::SHIELDX_TABLES, true) || in_array(strtolower($table), $own, true)) {
                continue;
            }
            // The other way round: wp_posts of the site wp_ also starts with the prefix wp_p of this site.
            for ($length = strlen($prefix) - 1; $length > 0; $length--) {
                if ($isCore($table, substr($prefix, 0, $length))) {
                    $other[] = $table;
                    $shorter = true;
                    continue 2;
                }
            }
            $rest[$table] = $name;
        }
        $unclear = [];
        foreach ($rest as $table => $name) {
            $table = (string) $table;
            $possible = substr($prefix, -1) !== '_' && ($shorter || strncmp($name, '_', 1) === 0);
            foreach ($nested as $start) {
                if (strncmp($table, $start, strlen($start)) !== 0) {
                    continue;
                }
                if ((substr($start, -1) === '_' && (!$isPlugin($name, substr($start, strlen($prefix))) || $isPlugin(substr($table, strlen($start)))))
                    || in_array(substr($table, strlen($start)), self::SHIELDX_TABLES, true) || $isCore($table, $start)) {
                    $other[] = $table;
                    continue 2;
                }
                $possible = true;
            }
            if ($possible) {
                $unclear[] = $table;
            }
        }

        return ['other' => $other, 'unclear' => $unclear];
    }

    /**
     * Longer prefixes under which the tables of a complete WordPress installation were found.
     * The Recovery engine works without WordPress and has a copy of this rule.
     *
     * @param array<array-key,string> $tables
     * @param callable(string):array<int,string> $columns
     * @return list<string>
     */
    public static function installationPrefixes(string $prefix, array $tables, callable $columns): array
    {
        $known = array_fill_keys($tables, true);
        $found = [];
        foreach ($tables as $table) {
            $nested = substr($table, -7) === 'options' ? substr($table, 0, -7) : '';
            if (strlen($nested) <= strlen($prefix) || strncmp($nested, $prefix, strlen($prefix)) !== 0) {
                continue;
            }
            $matches = static function (string $name) use ($known, $nested, $columns): bool {
                return isset($known[$nested . $name])
                    && array_diff(self::CORE_COLUMNS[$name], array_map('strtolower', $columns($nested . $name))) === [];
            };
            if (!isset($known[$nested . 'posts']) || !$matches('options') || !$matches('posts')) {
                continue;
            }
            if ($matches('users') || $matches('usermeta')) {
                $found[] = $nested;
                continue;
            }
            // An installation that keeps its users elsewhere still has every other WordPress table.
            // A former network leaves numbered tables of the same installation, so those do not count.
            $others = array_filter(['comments', 'commentmeta', 'terms', 'term_taxonomy', 'term_relationships'], static function (string $name) use ($known, $nested): bool {
                return !isset($known[$nested . $name]);
            });
            if ($others === [] && $matches('postmeta') && preg_match('/^[0-9]+_$/D', substr($nested, strlen($prefix))) !== 1) {
                $found[] = $nested;
            }
        }

        return $found;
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
    private static function listedTables($wpdb, ?string $prefix = null): array
    {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Enumerates this site's tables for a private backup.
        $rows = $wpdb->get_results($wpdb->prepare('SHOW FULL TABLES LIKE %s', $wpdb->esc_like($prefix ?? (string) $wpdb->prefix) . '%'), 'ARRAY_N');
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
        if ($tables === [] || !is_object($wpdb)) {
            return $tables;
        }
        $prefix = (string) ($wpdb->prefix ?? '');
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
     * @param array<array-key,string> $tables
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
