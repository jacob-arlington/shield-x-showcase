<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\TargetedCommittedConnection;
use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\ScopedDatabaseQuery;
use ShieldX\Maintenance\TargetedWriteConnection;

/** Conditional option writes and verification of rate-limit commits. */
final class RateLimitOptionStore
{
    /** @return array{host:string,server_uuid:string,port:int,id:int,isolation:string,account:string,database:string} */
    public static function sessionIdentity(): array
    {
        global $wpdb;
        // A custom database drop-in can route queries across sessions or replicas.
        if (!is_object($wpdb) || get_class($wpdb) !== 'wpdb' || !method_exists($wpdb, 'get_row')) {
            throw new \RuntimeException('The database connection cannot prove committed changes.');
        }
        return self::identityFor($wpdb);
    }

    /** @return array<string,mixed> */
    public static function dedicatedSessionIdentity(TargetedWriteConnection $connection): array
    {
        return self::identityFor($connection);
    }

    /** @param object $connection @return array<string,mixed> */
    private static function identityFor($connection): array
    {
        $query = 'SELECT @@hostname AS host, @@port AS port, @@server_uuid AS server_uuid, CONNECTION_ID() AS id, CURRENT_USER() AS account, DATABASE() AS db';
        $row = self::primaryQuery($connection, $query, static function () use ($connection, $query) {
            return $connection->get_row($query, ARRAY_A);
        });
        if (!is_array($row) || !empty($connection->last_error) || empty($row['host']) || empty($row['port']) || empty($row['id']) || empty($row['account']) || empty($row['db'])
            || !is_string($row['server_uuid'] ?? null) || preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/Di', $row['server_uuid']) !== 1) {
            throw new \RuntimeException('The database session identity is unavailable.');
        }
        $query = "SHOW SESSION VARIABLES WHERE Variable_name IN ('transaction_isolation', 'tx_isolation')";
        $rows = self::primaryQuery($connection, $query, static function () use ($connection, $query) {
            return $connection->get_results($query, ARRAY_A);
        });
        $values = [];
        foreach (is_array($rows) ? $rows : [] as $isolationRow) {
            if (!is_array($isolationRow) || !isset($isolationRow['Value'])) {
                throw new \RuntimeException('The database isolation level is unavailable.');
            }
            $values[] = strtoupper(str_replace(' ', '-', trim((string) $isolationRow['Value'])));
        }
        $values = array_values(array_unique($values));
        if (!empty($connection->last_error) || count($values) !== 1 || !in_array($values[0], ['READ-COMMITTED', 'REPEATABLE-READ', 'SERIALIZABLE'], true)) {
            throw new \RuntimeException('The database isolation level cannot verify committed changes.');
        }
        return [
            'host' => strtolower((string) $row['host']),
            'server_uuid' => strtolower($row['server_uuid']),
            'port' => (int) $row['port'],
            'id' => (int) $row['id'],
            'isolation' => $values[0],
            'account' => (string) $row['account'],
            'database' => (string) $row['db'],
        ];
    }

    /**
     * Read through a fresh connection with explicitly configured committed isolation.
     * The existing WordPress connection and any transaction on it are never changed.
     *
     * @param array<string,mixed> $writerSession
     * @return array{identity:array<string,mixed>,state:array<string,mixed>,writer_closed:bool}
     */
    public static function readCommittedIndependent(array $writerSession): array
    {
        global $wpdb;
        if (!is_object($wpdb) || get_class($wpdb) !== 'wpdb' || !isset($wpdb->options)
            || !defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_NAME') || !defined('DB_HOST')
            || stripos((string) DB_HOST, 'p:') === 0) {
            throw new \RuntimeException('A fresh independent database connection is unavailable.');
        }
        $reader = new TargetedCommittedConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        if (empty($reader->ready)) {
            throw new \RuntimeException('A fresh independent database connection could not be opened.');
        }
        $reader->suppress_errors(true);
        try {
            $reader->options = (string) $wpdb->options;
            if ($reader->query('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED') === false
                || $reader->query('SET autocommit = 1') === false) {
                throw new \RuntimeException('Committed database verification could not be configured.');
            }
            $identity = self::identityFor($reader);
            if (!is_int($writerSession['id'] ?? null) || $writerSession['id'] < 1
                || $identity['isolation'] !== 'READ-COMMITTED' || ($writerSession['host'] ?? '') !== $identity['host']
                || ($writerSession['server_uuid'] ?? '') !== $identity['server_uuid']
                || ($writerSession['port'] ?? 0) !== $identity['port'] || ($writerSession['account'] ?? '') !== $identity['account']
                || ($writerSession['database'] ?? '') !== $identity['database'] || ($writerSession['id'] ?? 0) === $identity['id']) {
                throw new \RuntimeException('The verification connection does not match the writing database.');
            }
            // Prove the old session is gone before reading its final state. If
            // it commits between a state read and a later processlist check,
            // the earlier state must never be treated as a terminal outcome.
            $writerClosed = self::writerSessionClosed($reader, $writerSession, $identity);
            $state = self::readFrom($reader);
            if (self::identityFor($reader) !== $identity) {
                throw new \RuntimeException('The verification connection changed while reading.');
            }
            return ['identity' => $identity, 'state' => $state, 'writer_closed' => $writerClosed];
        } finally {
            $reader->close();
        }
    }

    /**
     * A matching marker proves the entire dedicated transaction committed.
     * A missing marker is deliberately inconclusive: the writer may still commit.
     *
     * @param array<string,mixed> $writerSession
     * @param array{name:string,value:string} $marker
     */
    public static function committedMarkerExists(array $writerSession, array $marker): bool
    {
        return self::readMarkerIndependent($writerSession, $marker, true);
    }

    /** A false result is unknown, never proof of abort. @param array<string,mixed> $primary @param array{name:string,value:string} $marker */
    public static function committedProjectionMarkerExists(array $primary, array $marker): bool
    {
        return self::readMarkerIndependent($primary, $marker, false);
    }

    /** @param array<string,mixed> $writerSession @param array{name:string,value:string} $marker */
    private static function readMarkerIndependent(array $writerSession, array $marker, bool $requireWriterId): bool
    {
        global $wpdb;
        if (!is_object($wpdb) || get_class($wpdb) !== 'wpdb' || !isset($wpdb->options)
            || !defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_NAME') || !defined('DB_HOST')
            || stripos((string) DB_HOST, 'p:') === 0 || !is_string($marker['name'] ?? null)
            || preg_match('/^_shieldx_cache_inv_[a-f0-9]{64}$/D', $marker['name']) !== 1
            || !is_string($marker['value'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $marker['value']) !== 1) {
            throw new \RuntimeException('Independent commit verification is unavailable.');
        }
        GuardedCacheInvalidationSql::requireSafeQueryHooks();
        $table = self::tableName((string) $wpdb->options);
        $reader = new TargetedCommittedConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        if (empty($reader->ready)) {
            throw new \RuntimeException('Independent commit verification is unavailable.');
        }
        $reader->suppress_errors(true);
        try {
            if ($reader->query('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED') === false
                || $reader->query('SET autocommit = 1') === false) {
                throw new \RuntimeException('Independent commit verification could not be configured.');
            }
            $identity = self::identityFor($reader);
            if (($requireWriterId && (!is_int($writerSession['id'] ?? null) || $writerSession['id'] < 1))
                || $identity['isolation'] !== 'READ-COMMITTED' || ($writerSession['host'] ?? '') !== $identity['host']
                || ($writerSession['server_uuid'] ?? '') !== $identity['server_uuid']
                || ($writerSession['port'] ?? 0) !== $identity['port'] || ($writerSession['account'] ?? '') !== $identity['account']
                || ($writerSession['database'] ?? '') !== $identity['database']
                || ($requireWriterId && ($writerSession['id'] ?? 0) === $identity['id'])) {
                throw new \RuntimeException('The verification connection does not match the writing database.');
            }
            $row = $reader->get_row($reader->prepare("SELECT option_name, option_value FROM %i WHERE option_name = %s", $table, $marker['name']), ARRAY_A);
            if (!empty($reader->last_error) || self::identityFor($reader) !== $identity) {
                throw new \RuntimeException('Independent commit verification failed.');
            }
            if ($row === null) {
                return false;
            }
            if (!is_array($row) || ($row['option_name'] ?? null) !== $marker['name']
                || !is_string($row['option_value'] ?? null) || !hash_equals($marker['value'], $row['option_value'])) {
                throw new \RuntimeException('The committed operation marker is invalid.');
            }
            return true;
        } finally {
            if (function_exists('remove_filter')) {
                remove_filter('query', [$reader, 'remove_placeholder_escape'], 0);
            }
            $reader->close();
        }
    }

    /** @param object $connection @param array<string,mixed> $writer @param array<string,mixed> $observer */
    private static function writerSessionClosed($connection, array $writer, array $observer): bool
    {
        if (!isset($writer['id'], $observer['id'], $observer['account']) || !is_int($writer['id']) || !is_int($observer['id'])
            || !is_string($observer['account'])) {
            return false;
        }
        $rows = $connection->get_results($connection->prepare(
            'SELECT ID, USER FROM information_schema.processlist WHERE ID IN (%d, %d)',
            $writer['id'],
            $observer['id']
        ), ARRAY_A);
        if (!is_array($rows) || !empty($connection->last_error)) {
            return false;
        }
        $selfVisible = false;
        $oldVisible = false;
        $separator = strrpos($observer['account'], '@');
        $name = $separator === false ? '' : substr($observer['account'], 0, $separator);
        foreach ($rows as $row) {
            if (!is_array($row) || !isset($row['ID'], $row['USER'])) {
                return false;
            }
            if ((int) $row['ID'] === $observer['id'] && $name !== '' && (string) $row['USER'] === $name) {
                $selfVisible = true;
            }
            if ((int) $row['ID'] === $writer['id']) {
                $oldVisible = true;
            }
        }
        return $selfVisible && !$oldVisible;
    }

    /** @return array{exists:bool,value:?array,raw:?string,autoload:?string} */
    public static function read(string $name = RateLimitSettings::OPTION_NAME): array
    {
        global $wpdb;
        if (!is_object($wpdb) || !isset($wpdb->options) || !method_exists($wpdb, 'get_row')) {
            throw new \RuntimeException('The rate settings database is unavailable.');
        }
        return self::readFrom($wpdb, $name);
    }

    /**
     * @param object $connection
     * @return array{exists:bool,value:($allowRepair is true ? mixed : array|null),raw:?string,autoload:?string}
     */
    private static function readFrom($connection, string $name = RateLimitSettings::OPTION_NAME, bool $allowRepair = false): array
    {
        $table = self::tableName((string) $connection->options);
        $query = $connection->prepare("SELECT option_name, option_value, autoload FROM %i WHERE option_name = %s LIMIT 1", $table, $name);
        $row = self::primaryQuery($connection, $query, static function () use ($connection, $query) {
            return $connection->get_row($query, ARRAY_A);
        });
        if (!empty($connection->last_error)) {
            throw new \RuntimeException('The rate settings could not be read.');
        }
        if ($row === null) {
            return ['exists' => false, 'value' => null, 'raw' => null, 'autoload' => null];
        }
        if (is_array($row) && is_string($row['option_name'] ?? null) && $row['option_name'] !== $name) {
            $conflict = RateLimitOptionConflict::between($name, $row['option_name']);
            throw $conflict;
        }
        if (!is_array($row) || ($row['option_name'] ?? null) !== $name || !isset($row['option_value'], $row['autoload'])) {
            throw new \RuntimeException('The stored rate settings are invalid.');
        }
        $raw = (string) $row['option_value'];
        $value = maybe_unserialize($raw);
        if (!$allowRepair && !is_array($value)) {
            throw new \RuntimeException('The stored rate settings are invalid.');
        }
        return ['exists' => true, 'value' => $value, 'raw' => $raw, 'autoload' => (string) $row['autoload']];
    }

    /**
     * @param array{exists:bool,value:?array,raw:?string,autoload:?string} $expected
     * @param array{exists:bool,value:?array,autoload?:string} $desired
     */
    public static function compareAndSwap(array $expected, array $desired, string $name = RateLimitSettings::OPTION_NAME): bool
    {
        return self::writeConditional($expected, $desired, $name, false);
    }

    /** Save from an admin form, including repair of a malformed exact-name row. */
    public static function saveFromForm(string $name, array $settings, bool $autoload): void
    {
        global $wpdb;
        $expected = self::readFrom($wpdb, $name, true);
        $desired = ['exists' => true, 'value' => $settings, 'autoload' => $autoload ? 'yes' : 'no'];
        if (!self::writeConditional($expected, $desired, $name, true)) {
            // Identify a colliding row even if it appeared after the initial read.
            self::readFrom($wpdb, $name, true);
            $failure = new \RuntimeException(__('The settings changed during this save. Reload and retry.', 'xerotact-shield-x-security'));
            throw $failure;
        }
    }

    private static function writeConditional(array $expected, array $desired, string $name, bool $allowRepair): bool
    {
        global $wpdb;
        // Connection settings support conditional writes only, never settings imports.
        $connectionWrite = !$allowRepair
            && in_array($name, [\ShieldX\Maintenance\GoogleDriveSettings::OPTION_NAME, 'shieldx_cloudflare_settings'], true)
            && ($desired['exists'] ?? false) === true;
        if (!$connectionWrite
            && !in_array($name, \ShieldX\Maintenance\SettingsImportBackup::OPTIONS, true)
            && !in_array($name, \ShieldX\Maintenance\SetupDatabaseSnapshot::optionNames(), true)) {
            throw new \InvalidArgumentException('The option does not support a conditional write.');
        }
        if (!is_object($wpdb) || !isset($wpdb->options) || !method_exists($wpdb, 'query')) {
            throw new \RuntimeException('The settings database is unavailable.');
        }
        if (!isset($expected['exists'], $desired['exists']) || !is_bool($expected['exists']) || !is_bool($desired['exists'])) {
            throw new \InvalidArgumentException('Invalid settings state.');
        }
        $exists = $expected['exists'];
        $newExists = $desired['exists'];
        $old = $exists ? ($expected['value'] ?? null) : false;
        $new = $newExists ? ($desired['value'] ?? null) : null;
        $autoload = $desired['autoload'] ?? $expected['autoload'] ?? ($name === WafSettings::OPTION_NAME ? 'yes' : 'no');
        if (isset($desired['autoload']) && !in_array($autoload, ['yes', 'no', 'on', 'off', 'auto', 'auto-on', 'auto-off'], true)) {
            throw new \InvalidArgumentException('Invalid settings autoload state.');
        }
        if (($exists && ((!$allowRepair && !is_array($old)) || !is_string($expected['raw'] ?? null) || !is_string($expected['autoload'] ?? null))) || ($newExists && !is_array($new))) {
            throw new \InvalidArgumentException('Invalid settings state.');
        }
        if ($exists && !$allowRepair && maybe_unserialize($expected['raw']) !== $old) {
            throw new \InvalidArgumentException('The expected settings do not match the stored bytes.');
        }
        if ((!$exists && !$newExists) || ($exists && $newExists && $old === $new && $autoload === $expected['autoload'])) {
            $current = self::readFrom($wpdb, $name, $allowRepair);
            return $current['exists'] === $exists
                && (!$exists || ($current['raw'] === $expected['raw'] && $current['autoload'] === $expected['autoload']));
        }

        // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- The conditional option writer must dispatch the native WordPress filters and actions for third-party observers.
        if ($newExists) {
            $filtered = sanitize_option($name, $new);
            $filtered = apply_filters("pre_update_option_{$name}", $filtered, $old, $name);
            $filtered = apply_filters('pre_update_option', $filtered, $name, $old);
            if ($filtered !== $new) {
                throw new \RuntimeException('A WordPress filter changed the settings. Please review the save and try again.');
            }
        }
        $table = self::tableName((string) $wpdb->options);
        if (!$exists) {
            do_action('add_option', $name, $new);
            $query = $wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)", $table, $name, maybe_serialize($new), $autoload);
        } elseif (!$newExists) {
            do_action('delete_option', $name);
            $query = $wpdb->prepare("DELETE FROM %i WHERE option_name = %s AND BINARY option_name = BINARY %s AND BINARY option_value = BINARY %s AND BINARY autoload = BINARY %s", $table, $name, $name, $expected['raw'], $expected['autoload']);
        } else {
            do_action('update_option', $name, $old, $new);
            if ($autoload === $expected['autoload']) {
                $query = $wpdb->prepare("UPDATE %i SET option_value = %s WHERE option_name = %s AND BINARY option_name = BINARY %s AND BINARY option_value = BINARY %s AND BINARY autoload = BINARY %s", $table, maybe_serialize($new), $name, $name, $expected['raw'], $expected['autoload']);
            } else {
                $query = $wpdb->prepare("UPDATE %i SET option_value = %s, autoload = %s WHERE option_name = %s AND BINARY option_name = BINARY %s AND BINARY option_value = BINARY %s AND BINARY autoload = BINARY %s", $table, maybe_serialize($new), $autoload, $name, $name, $expected['raw'], $expected['autoload']);
            }
        }
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Each branch above prepares the compare-and-swap statement on this connection.
        $changed = self::primaryQuery($wpdb, $query, static function () use ($wpdb, $query) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Each conditional write prepares the exact statement before opening its query scope.
            return $wpdb->query($query);
        });
        self::invalidate($name);
        if ($changed === false) {
            throw new \RuntimeException('The settings could not be saved.');
        }
        if ((int) $changed !== 1) {
            return false;
        }
        if (!$exists) {
            do_action("add_option_{$name}", $name, $new);
            do_action('added_option', $name, $new);
        } elseif (!$newExists) {
            do_action("delete_option_{$name}", $name);
            do_action('deleted_option', $name);
        } else {
            do_action("update_option_{$name}", $old, $new, $name);
            do_action('updated_option', $name, $old, $new);
        }
        // phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
        return true;
    }

    /** @return mixed */
    private static function primaryQuery($connection, $query, callable $execute)
    {
        // Dedicated connections scope their own queries. Preserve the behavior of other database implementations.
        return get_class($connection) === 'wpdb' ? ScopedDatabaseQuery::run($connection, $query, $execute) : $execute();
    }

    private static function invalidate(string $name = RateLimitSettings::OPTION_NAME): void
    {
        RequestCache::forgetOption($name);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($name, 'options');
            wp_cache_delete('alloptions', 'options');
            wp_cache_delete('notoptions', 'options');
        }
    }

    /** Invalidate only after an independently confirmed dedicated commit. */
    public static function invalidateCommittedWrite(): void
    {
        self::invalidate();
        $version = 'shieldx_audit_database_tables_cache_version';
        RequestCache::forgetOption($version);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($version, 'options');
        }
    }

    private static function tableName(string $table): string
    {
        if (!preg_match('/^[A-Za-z0-9_]+$/D', $table)) {
            throw new \RuntimeException('The options table name is invalid.');
        }
        return $table;
    }
}
