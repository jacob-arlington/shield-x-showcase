<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;

defined('ABSPATH') || exit;

/**
 * Experimental first-party cache-version writer on the caller's connection.
 * Never starts or ends a transaction. Unsupported hooks and caches fail closed.
 */
final class ExperimentalAtomicCacheVersion
{
    private const OPTION = 'shieldx_audit_database_tables_cache_version';

    public static function increment(): void
    {
        global $wpdb;
        if (!is_object($wpdb) || get_class($wpdb) !== 'wpdb' || !isset($wpdb->options)
            || preg_match('/^[A-Za-z0-9_]{1,64}$/D', (string) $wpdb->options) !== 1
            || (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache())) {
            throw new \RuntimeException('The experimental cache version requires a standard local WordPress database and cache.');
        }
        // Compatibility is checked before guarded mutations by the factory.
        // This hook also runs for ordinary WordPress option updates, which
        // must not fail merely because an unrelated observer is registered.
        $table = $wpdb->options;
        // Hold a table metadata lock through an existing caller transaction,
        // then verify rollback-capable storage before any mutation.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- The live read acquires a metadata lock for the caller transaction.
        $wpdb->get_var($wpdb->prepare('SELECT option_name FROM %i WHERE option_name = %s AND BINARY option_name = BINARY %s LIMIT 1', $table, self::OPTION, self::OPTION));
        if (!empty($wpdb->last_error)) {
            throw new \RuntimeException('The experimental cache version table could not be inspected.');
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Read the current storage engine under the metadata lock before requiring transactional writes.
        $engine = $wpdb->get_var($wpdb->prepare(
            'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND BINARY TABLE_NAME = BINARY %s',
            (string) $wpdb->options
        ));
        if (!empty($wpdb->last_error) || !is_string($engine) || strtoupper($engine) !== 'INNODB') {
            throw new \RuntimeException('The experimental cache version requires a transactional table.');
        }
        $changed = self::incrementExisting($wpdb, $table);
        if ($changed === false) {
            throw new \RuntimeException('The experimental cache version could not advance.');
        }
        if ((int) $changed === 0) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Initialize the missing version atomically while allowing a concurrent writer to win.
            $created = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, '2', 'off')", $table, self::OPTION));
            if ($created === false || ((int) $created === 0 && self::incrementExisting($wpdb, $table) !== 1)) {
                throw new \RuntimeException('The experimental cache version is invalid or could not advance.');
            }
        }
        RequestCache::forgetOption(self::OPTION);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete(self::OPTION, 'options');
            wp_cache_delete('alloptions', 'options');
            wp_cache_delete('notoptions', 'options');
        }
    }

    /** @return int|false */
    private static function incrementExisting($wpdb, string $table)
    {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Increment inside the caller transaction. increment() evicts the option caches after update or insert.
        return $wpdb->query($wpdb->prepare("UPDATE %i SET option_value = CAST(option_value AS UNSIGNED) + 1 WHERE option_name = %s AND BINARY option_name = BINARY %s AND CHAR_LENGTH(option_value) BETWEEN 1 AND 15 AND LEFT(option_value, 1) <> '0' AND option_value NOT REGEXP '[^0-9]'", $table, self::OPTION, self::OPTION));
    }

    public static function requireCompatibleHooks(): void
    {
        $specific = ['pre_option_' . self::OPTION, 'option_' . self::OPTION, 'default_option_' . self::OPTION,
            'sanitize_option_' . self::OPTION, 'pre_update_option_' . self::OPTION, 'update_option_' . self::OPTION,
            'add_option_' . self::OPTION, 'delete_option_' . self::OPTION];
        $empty = array_merge($specific, ['pre_option', 'pre_update_option', 'update_option', 'add_option', 'delete_option']);
        foreach ($empty as $name) {
            if (has_filter($name) !== false) {
                throw new \RuntimeException('Option hooks are incompatible with the experimental cache version.');
            }
        }
        foreach (['updated_option', 'added_option', 'deleted_option'] as $name) {
            $hook = $GLOBALS['wp_filter'][$name] ?? null;
            if ($hook === null) { continue; }
            if (!($hook instanceof \WP_Hook)) {
                throw new \RuntimeException('Option hooks are incompatible with the experimental cache version.');
            }
            foreach ($hook->callbacks as $callbacks) {
                foreach ($callbacks as $entry) {
                    $fn = $entry['function'] ?? null;
                    if (!is_array($fn) || count($fn) !== 2) {
                        throw new \RuntimeException('Option hooks are incompatible with the experimental cache version.');
                    }
                    $class = is_object($fn[0]) ? get_class($fn[0]) : $fn[0];
                    $allowed = ($class === RequestCache::class && in_array($fn[1], ['forgetUpdatedOption', 'forgetAddedOption', 'forgetDeletedOption'], true))
                        || ($class === Plugin::class && $fn[1] === 'invalidateDatabaseTablesCacheForOptionChange')
                        || ($class === Plugin::class && in_array($fn[1], ['recordWordPressSettingAdded', 'recordWordPressSettingUpdated', 'recordWordPressSettingDeleted'], true));
                    if (!$allowed) {
                        throw new \RuntimeException('Option hooks are incompatible with the experimental cache version.');
                    }
                }
            }
        }
        $query = $GLOBALS['wp_filter']['query'] ?? null;
        if ($query === null) { return; }
        if (!($query instanceof \WP_Hook)) {
            throw new \RuntimeException('Database query filters are incompatible with the experimental cache version.');
        }
        foreach ($query->callbacks as $callbacks) {
            foreach ($callbacks as $entry) {
                $fn = $entry['function'] ?? null;
                if (!is_array($fn) || !is_object($fn[0] ?? null) || ($fn[1] ?? null) !== 'remove_placeholder_escape'
                    || !in_array(get_class($fn[0]), ['wpdb', TargetedWriteConnection::class, TargetedCommittedConnection::class], true)) {
                    throw new \RuntimeException('Database query filters are incompatible with the experimental cache version.');
                }
            }
        }
    }
}
