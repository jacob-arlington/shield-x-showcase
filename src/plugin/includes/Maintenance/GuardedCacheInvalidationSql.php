<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

/**
 * Experimental transactional building block; not a WordPress hook adapter.
 * The caller must hold a durable lease, verify database identity and table
 * triggers, and coordinate all cache-version writers before using it.
 */
final class GuardedCacheInvalidationSql
{
    private const VERSION_OPTION = 'shieldx_audit_database_tables_cache_version';

    /** Atomically persist an authenticated operation marker and one version increment. */
    public static function apply(TargetedWriteConnection $connection, string $optionsTable, string $operationId, string $key): string
    {
        return self::applyInternal($connection, $optionsTable, $operationId, $key, null);
    }

    /**
     * Experimental atomic option CAS and cache-version invalidation. The caller
     * must validate the authenticated receipt, scope and all writer/hook policy.
     *
     * @param array{exists:bool,raw:?string,autoload:?string} $expected
     */
    public static function applyRate(TargetedWriteConnection $connection, string $optionsTable, string $operationId, string $key, array $expected, string $desiredRaw, ?array $expectedRevisions = null): string
    {
        return self::applyInternal($connection, $optionsTable, $operationId, $key, self::withRevisionExpectations(self::rateIntent($expected, $desiredRaw), $expectedRevisions, $key));
    }

    /** Delete only an exact existing option state, atomically with the marker. */
    public static function applyRateDelete(TargetedWriteConnection $connection, string $optionsTable, string $operationId, string $key, array $expected, ?array $expectedRevisions = null): string
    {
        return self::applyInternal($connection, $optionsTable, $operationId, $key, self::withRevisionExpectations(self::rateDeleteIntent($expected), $expectedRevisions, $key));
    }

    /** Bind a durable job and its receipt to exactly the bytes the transaction will use. */
    public static function rateIntentDigest(string $optionsTable, array $expected, string $desiredRaw, string $key, ?array $expectedRevisions = null): string
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $optionsTable) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The guarded rate intent is invalid.');
        }
        $rate = self::withRevisionExpectations(self::rateIntent($expected, $desiredRaw), $expectedRevisions, $key);
        $intent = ['options_table' => $optionsTable,
            'expected' => ['exists' => $rate['exists'], 'raw' => $rate['raw'], 'autoload' => $rate['autoload']],
            'desired_raw' => $rate['desired']];
        if (isset($rate['desired_autoload'])) { $intent['desired_autoload'] = $rate['desired_autoload']; }
        if ($expectedRevisions !== null) { $intent['expected_revisions'] = $rate['expected_revisions']; }
        return hash_hmac('sha256', "shieldx-guarded-rate-intent-v1\0" . serialize($intent), $key);
    }

    public static function rateDeleteIntentDigest(string $optionsTable, array $expected, string $key, ?array $expectedRevisions = null): string
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $optionsTable) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The guarded rate intent is invalid.');
        }
        $rate = self::withRevisionExpectations(self::rateDeleteIntent($expected), $expectedRevisions, $key);
        $intent = ['options_table' => $optionsTable,
            'expected' => ['exists' => $rate['exists'], 'raw' => $rate['raw'], 'autoload' => $rate['autoload']],
            'desired_raw' => null];
        if ($expectedRevisions !== null) { $intent['expected_revisions'] = $rate['expected_revisions']; }
        return hash_hmac('sha256', "shieldx-guarded-rate-intent-v1\0" . serialize($intent), $key);
    }

    /** @return array{exists:bool,raw:string,autoload:string,desired:null} */
    private static function rateDeleteIntent(array $expected): array
    {
        $rate = self::rateIntent($expected, serialize([]));
        if (!$rate['exists']) {
            throw new \InvalidArgumentException('An absent rate option cannot be deleted.');
        }
        $rate['desired'] = null;
        return $rate;
    }

    /** @param array<string,mixed> $rate @param array<string,string|null>|null $expected */
    private static function withRevisionExpectations(array $rate, ?array $expected, string $key): array
    {
        if ($expected === null) { return $rate; }
        if (count($expected) > 512 || $key === '') { throw new \InvalidArgumentException('The rate revision expectations are invalid.'); }
        ksort($expected, SORT_STRING);
        foreach ($expected as $fieldKey => $value) {
            if (!is_string($fieldKey) || preg_match('/^[a-f0-9]{64}$/D', $fieldKey) !== 1
                || ($value !== null && (!is_string($value)
                    || preg_match('/^(job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}):[a-f0-9]{64}$/D', $value, $match) !== 1
                    || !hash_equals(self::fieldRevisionValue($fieldKey, $match[1], $key), $value)))) {
                throw new \InvalidArgumentException('The rate revision expectation is invalid.');
            }
        }
        $rate['expected_revisions'] = $expected;
        return $rate;
    }

    public static function fieldRevisionValue(string $fieldKey, string $operationId, string $key): string
    {
        if (preg_match('/^[a-f0-9]{64}$/D', $fieldKey) !== 1
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $operationId) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The rate field revision is invalid.');
        }
        return $operationId . ':' . hash_hmac('sha256', "shieldx-rate-revision-v1\0" . $fieldKey . "\0" . $operationId, $key);
    }

    /** @return array{exists:bool,raw:?string,autoload:?string,desired:string} */
    private static function rateIntent(array $expected, string $desiredRaw): array
    {
        if (!isset($expected['exists']) || !is_bool($expected['exists']) || strlen($desiredRaw) > 2097152
            || !is_array(@unserialize($desiredRaw, ['allowed_classes' => false]))) {
            throw new \InvalidArgumentException('The desired rate option is invalid.');
        }
        if ($expected['exists']) {
            if (!is_string($expected['raw'] ?? null) || strlen($expected['raw']) > 2097152
                || !is_array(@unserialize($expected['raw'], ['allowed_classes' => false]))
                || !is_string($expected['autoload'] ?? null) || strlen($expected['autoload']) > 20) {
                throw new \InvalidArgumentException('The expected rate option is invalid.');
            }
        } elseif (($expected['raw'] ?? null) !== null || ($expected['autoload'] ?? null) !== null) {
            throw new \InvalidArgumentException('The missing rate option state is invalid.');
        }
        $rate = ['exists' => $expected['exists'], 'raw' => $expected['exists'] ? $expected['raw'] : null,
            'autoload' => $expected['exists'] ? $expected['autoload'] : null, 'desired' => $desiredRaw];
        if (!$expected['exists'] && array_key_exists('desired_autoload', $expected)) {
            if (!is_string($expected['desired_autoload']) || $expected['desired_autoload'] === ''
                || strlen($expected['desired_autoload']) > 20) {
                throw new \InvalidArgumentException('The desired rate option autoload state is invalid.');
            }
            $rate['desired_autoload'] = $expected['desired_autoload'];
        }
        return $rate;
    }

    /** @return array{name:string,value:string} */
    public static function rateCommitMarker(string $optionsTable, string $operationId, string $key, array $expected, string $desiredRaw, ?array $expectedRevisions = null): array
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $optionsTable) !== 1
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $operationId) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The cache invalidation operation is invalid.');
        }
        return self::commitMarker($optionsTable, $operationId, $key, self::withRevisionExpectations(self::rateIntent($expected, $desiredRaw), $expectedRevisions, $key));
    }

    /** @return array{name:string,value:string} */
    public static function rateDeleteCommitMarker(string $optionsTable, string $operationId, string $key, array $expected, ?array $expectedRevisions = null): array
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $optionsTable) !== 1
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $operationId) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The cache invalidation operation is invalid.');
        }
        return self::commitMarker($optionsTable, $operationId, $key, self::withRevisionExpectations(self::rateDeleteIntent($expected), $expectedRevisions, $key));
    }

    /** @param array<string,mixed>|null $rate @return array{name:string,value:string} */
    private static function commitMarker(string $optionsTable, string $operationId, string $key, ?array $rate): array
    {
        $input = "shieldx-cache-invalidation-v1\0" . $optionsTable . "\0" . $operationId;
        if ($rate !== null) {
            $input .= "\0rate\0" . hash('sha256', serialize($rate));
        }
        return ['name' => '_shieldx_cache_inv_' . hash('sha256', $operationId),
            'value' => hash_hmac('sha256', $input, $key)];
    }

    /** @param array<string,mixed>|null $rate */
    private static function applyInternal(TargetedWriteConnection $connection, string $optionsTable, string $operationId, string $key, ?array $rate): string
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $optionsTable) !== 1
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $operationId) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The cache invalidation operation is invalid.');
        }
        self::requireSafeQueryHooks();
        $connection->claimPristine();
        $connection->suppress_errors(true);
        $table = '`' . $optionsTable . '`';
        $markerData = self::commitMarker($optionsTable, $operationId, $key, $rate);
        $markerName = $markerData['name'];
        $markerValue = $markerData['value'];
        $inTransaction = false;
        $committing = false;
        try {
            foreach (['SET SESSION innodb_lock_wait_timeout = 1', 'SET SESSION lock_wait_timeout = 1', 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED', 'SET autocommit = 1'] as $query) {
                if ($connection->query($query) === false) {
                    throw new \RuntimeException('The isolated cache invalidation could not be configured.');
                }
            }
            $engine = $connection->get_var($connection->prepare(
                'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND BINARY TABLE_NAME = BINARY %s',
                $optionsTable
            ));
            if ($connection->hasFailedQuery() || !is_string($engine) || strtoupper($engine) !== 'INNODB') {
                throw new \RuntimeException('The cache invalidation table must be transactional.');
            }
            if ($connection->query('START TRANSACTION') === false) {
                throw new \RuntimeException('The isolated cache invalidation could not start.');
            }
            $inTransaction = true;
            $marker = self::lockedRow($connection, $table, $markerName);
            // The table is now held under a metadata lock; recheck after that lock
            // so a concurrent ALTER cannot replace the engine after preflight.
            $engine = $connection->get_var($connection->prepare(
                'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND BINARY TABLE_NAME = BINARY %s',
                $optionsTable
            ));
            if ($connection->hasFailedQuery() || !is_string($engine) || strtoupper($engine) !== 'INNODB') {
                throw new \RuntimeException('The cache invalidation table changed unexpectedly.');
            }
            // A trigger can mutate or suppress other data in this transaction.
            // SHOW TRIGGERS requires the database TRIGGER privilege, so an
            // account unable to establish the full trigger set fails closed.
            $triggers = $connection->get_results($connection->prepare(
                'SHOW TRIGGERS WHERE `Table` = %s', $optionsTable
            ), ARRAY_A);
            if ($connection->hasFailedQuery() || !is_array($triggers) || $triggers !== []) {
                throw new \RuntimeException('The options table triggers cannot be verified as absent.');
            }
            if ($marker !== null) {
                if (!hash_equals($markerValue, $marker['option_value'])) {
                    throw new \RuntimeException('The cache invalidation marker is invalid.');
                }
                $committing = true;
                if ($connection->query('COMMIT') === false) {
                    throw new \RuntimeException('The cache invalidation outcome is uncertain.');
                }
                return 'already_applied';
            }
            if ($rate !== null) {
                foreach (($rate['expected_revisions'] ?? []) as $revisionKey => $expectedRevision) {
                    $revision = self::lockedRow($connection, $table, '_shieldx_rate_rev_' . $revisionKey);
                    if (($revision['option_value'] ?? null) !== $expectedRevision) {
                        throw new \RuntimeException('The rate field changed after the restore point was created.');
                    }
                }
                $current = self::lockedRow($connection, $table, RateLimitSettings::OPTION_NAME);
                if (($current !== null) !== $rate['exists'] || ($current !== null
                    && ($current['option_value'] !== $rate['raw'] || $current['autoload'] !== $rate['autoload']))) {
                    throw new \RuntimeException('The rate settings changed while preparing the guarded write.');
                }
                if ($rate['desired'] === null) {
                    $rateSql = $connection->prepare("DELETE FROM {$table} WHERE option_name = %s AND BINARY option_value = BINARY %s AND BINARY autoload = BINARY %s", RateLimitSettings::OPTION_NAME, $rate['raw'], $rate['autoload']);
                } elseif ($current === null) {
                    $rateSql = $connection->prepare("INSERT INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, %s)", RateLimitSettings::OPTION_NAME, $rate['desired'], $rate['desired_autoload'] ?? 'off');
                } else {
                    $rateSql = $connection->prepare("UPDATE {$table} SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s AND BINARY autoload = BINARY %s", $rate['desired'], RateLimitSettings::OPTION_NAME, $rate['raw'], $rate['autoload']);
                }
                if ($connection->query($rateSql) !== 1) {
                    throw new \RuntimeException('The guarded rate settings could not be written.');
                }
                // Separate transactional provenance survives deletion of the
                // option itself. Every guarded writer advances only the paths
                // it actually changed, including their ancestors.
                foreach (self::changedRateRevisionKeys($rate) as $revisionKey) {
                    $name = '_shieldx_rate_rev_' . $revisionKey;
                    $value = self::fieldRevisionValue($revisionKey, $operationId, $key);
                    $revisionSql = $connection->prepare("INSERT INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, 'off') ON DUPLICATE KEY UPDATE option_value = VALUES(option_value), autoload = 'off'", $name, $value);
                    if ($connection->query($revisionSql) === false || $connection->hasFailedQuery()) {
                        throw new \RuntimeException('The rate field revision could not be persisted.');
                    }
                }
            }
            $version = self::lockedRow($connection, $table, self::VERSION_OPTION);
            if ($version === null) {
                $next = '2';
                $sql = $connection->prepare("INSERT INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", self::VERSION_OPTION, $next);
            } else {
                $value = $version['option_value'];
                if (preg_match('/^[1-9][0-9]{0,14}$/D', $value) !== 1) {
                    throw new \RuntimeException('The cache version is invalid or exhausted.');
                }
                $next = (string) ((int) $value + 1);
                $sql = $connection->prepare("UPDATE {$table} SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s", $next, self::VERSION_OPTION, $value);
            }
            if ($connection->query($sql) !== 1 || $connection->query($connection->prepare(
                "INSERT INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", $markerName, $markerValue
            )) !== 1) {
                throw new \RuntimeException('The cache invalidation could not be persisted.');
            }
            $committing = true;
            if ($connection->query('COMMIT') === false) {
                throw new \RuntimeException('The cache invalidation outcome is uncertain.');
            }
            return 'applied';
        } finally {
            // A failed COMMIT may still be executing; only the caller can resolve it.
            if ($inTransaction && !$committing) {
                $connection->query('ROLLBACK');
            }
        }
    }

    /** @param array<string,mixed> $rate @return array<int,string> */
    private static function changedRateRevisionKeys(array $rate): array
    {
        $before = $rate['exists'] ? @unserialize($rate['raw'], ['allowed_classes' => false]) : [];
        $after = $rate['desired'] !== null ? @unserialize($rate['desired'], ['allowed_classes' => false]) : [];
        if (!is_array($before) || !is_array($after)) { throw new \RuntimeException('The rate revision scope is invalid.'); }
        unset($before[RateLimitSettings::TARGETED_FIELD_REVISIONS], $after[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        $changed = [];
        $visited = 0;
        self::collectRateRevisionKeys($before, $after, [], $changed, $visited);
        $keys = array_keys($changed);
        sort($keys, SORT_STRING);
        return $keys;
    }

    /** @param mixed $before @param mixed $after @param array<int,string> $path @param array<string,bool> $changed */
    private static function collectRateRevisionKeys($before, $after, array $path, array &$changed, int &$visited,
        bool $beforeExists = true, bool $afterExists = true): void
    {
        if (++$visited > 8192 || count($path) > 32 || is_object($before) || is_object($after) || is_resource($before) || is_resource($after)) {
            throw new \RuntimeException('The rate revision scope is too complex.');
        }
        if ($beforeExists === $afterExists && (!$beforeExists || $before === $after)) { return; }
        if ($path !== []) {
            $changed[RateLimitSettings::targetedFieldKey($path)] = true;
            if (count($changed) > 2048) { throw new \RuntimeException('Too many rate fields changed for one guarded transaction.'); }
        }
        if (!is_array($before) && !is_array($after)) { return; }
        $left = is_array($before) ? $before : [];
        $right = is_array($after) ? $after : [];
        foreach (array_unique(array_merge(array_keys($left), array_keys($right))) as $key) {
            if (!is_string($key) || $key === '' || strpos($key, "\0") !== false) {
                throw new \RuntimeException('A rate revision path is invalid.');
            }
            $oldExists = array_key_exists($key, $left);
            $newExists = array_key_exists($key, $right);
            self::collectRateRevisionKeys($oldExists ? $left[$key] : null, $newExists ? $right[$key] : null,
                array_merge($path, [$key]), $changed, $visited, $oldExists, $newExists);
        }
    }

    /** @return array{option_value:string,autoload:string}|null */
    private static function lockedRow(TargetedWriteConnection $connection, string $table, string $name): ?array
    {
        $row = $connection->get_row($connection->prepare("SELECT option_name, option_value, autoload FROM {$table} WHERE option_name = %s FOR UPDATE", $name), ARRAY_A);
        if ($connection->hasFailedQuery()) {
            throw new \RuntimeException('The cache invalidation row could not be locked.');
        }
        if ($row === null) {
            return null;
        }
        if (!is_array($row) || ($row['option_name'] ?? null) !== $name || !is_string($row['option_value'] ?? null) || !is_string($row['autoload'] ?? null)) {
            throw new \RuntimeException('The cache invalidation row is ambiguous.');
        }
        return ['option_value' => $row['option_value'], 'autoload' => $row['autoload']];
    }

    /** Permit only core's placeholder filters, never arbitrary query rewriting. */
    public static function requireSafeQueryHooks(): void
    {
        $hook = $GLOBALS['wp_filter']['query'] ?? null;
        if ($hook === null) {
            return;
        }
        if (!($hook instanceof \WP_Hook)) {
            throw new \RuntimeException('Database query filters are unsupported.');
        }
        foreach ($hook->callbacks as $callbacks) {
            foreach ($callbacks as $entry) {
                $fn = $entry['function'] ?? null;
                if (!is_array($fn) || !is_object($fn[0] ?? null) || ($fn[1] ?? null) !== 'remove_placeholder_escape'
                    || !in_array(get_class($fn[0]), ['wpdb', TargetedWriteConnection::class, TargetedCommittedConnection::class], true)) {
                    throw new \RuntimeException('Database query filters are unsupported.');
                }
            }
        }
    }
}
