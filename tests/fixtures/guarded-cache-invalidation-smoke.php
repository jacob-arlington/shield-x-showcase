<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedWriteConnection;

global $wpdb;
$database = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($database) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $database) !== 1 || $database !== DB_NAME) {
    throw new RuntimeException('This fixture requires an explicitly named disposable shieldx_cas_* database.');
}
$parent = $wpdb;
$parentOptions = $parent->options;
$table = 'wp_shieldx_cache_' . bin2hex(random_bytes(8));
if (preg_match('/^wp_shieldx_cache_[a-f0-9]{16}$/D', $table) !== 1 || !preg_match('/^[A-Za-z0-9_]+$/D', (string) $parentOptions)) {
    throw new RuntimeException('Invalid disposable table name.');
}
$tableSql = '`' . $table . '`';
$originalTableSql = '`' . $parentOptions . '`';
$versionOption = 'shieldx_audit_database_tables_cache_version';
$key = 'fixture-only-cache-invalidation-key';
$count = 0;
$connections = [];
$assert = static function (bool $condition, string $message) use (&$count): void {
    $count++;
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$connect = static function () use (&$connections): TargetedWriteConnection {
    $connection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $connection->suppress_errors(true);
    if (empty($connection->ready)) {
        throw new RuntimeException('Could not prepare an independent fixture connection.');
    }
    $connections[] = $connection;
    return $connection;
};
$value = static function () use ($parent, $tableSql, $versionOption): ?string {
    $result = $parent->get_var($parent->prepare("SELECT option_value FROM {$tableSql} WHERE option_name = %s", $versionOption));
    if (!empty($parent->last_error)) {
        throw new RuntimeException('Could not read the disposable version row.');
    }
    return $result === null ? null : (string) $result;
};
$snapshot = static function () use ($parent, $tableSql): array {
    $rows = $parent->get_results("SELECT option_name, option_value, autoload FROM {$tableSql} ORDER BY option_name", ARRAY_A);
    if (!is_array($rows) || !empty($parent->last_error)) {
        throw new RuntimeException('Could not inspect the disposable options table.');
    }
    return $rows;
};
$job = static function (): string { return 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)); };

try {
    if ($parent->query("CREATE TABLE {$tableSql} LIKE {$originalTableSql}") === false
        || $parent->query("ALTER TABLE {$tableSql} ENGINE=InnoDB") === false) {
        throw new RuntimeException('Could not create the disposable transactional options table.');
    }
    $first = $job();
    $assert(GuardedCacheInvalidationSql::apply($connect(), $table, $first, $key) === 'applied', 'The first invalidation was not applied.');
    $assert($value() === '2', 'The first invalidation must advance the default version once.');
    $assert(GuardedCacheInvalidationSql::apply($connect(), $table, $first, $key) === 'already_applied', 'A repeated operation was not recognized.');
    $assert($value() === '2', 'A repeated operation advanced the version twice.');
    $beforeWrongKey = $snapshot();
    try {
        GuardedCacheInvalidationSql::apply($connect(), $table, $first, 'different-fixture-key');
        throw new RuntimeException('The invalidator accepted a marker from a different key.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'The invalidator accepted a marker from a different key.') {
            throw $error;
        }
    }
    $assert($snapshot() === $beforeWrongKey, 'The invalid marker changed the options table.');
    $assert(GuardedCacheInvalidationSql::apply($connect(), $table, $job(), $key) === 'applied', 'A second operation was not applied.');
    $assert($value() === '3', 'Independent operation IDs must advance the version independently.');

    // This represents a lost response after a successful commit, observed by a fresh session.
    $lostResponse = $job();
    GuardedCacheInvalidationSql::apply($connect(), $table, $lostResponse, $key);
    $assert(GuardedCacheInvalidationSql::apply($connect(), $table, $lostResponse, $key) === 'already_applied', 'Retry after a lost response did not recognize the committed operation.');
    $assert($value() === '4', 'Lost-response retry advanced the version twice.');
    $beforeLock = $snapshot();

    if ($parent->query('START TRANSACTION') === false
        || $parent->query($parent->prepare("UPDATE {$tableSql} SET option_value = %s WHERE option_name = %s", '7', $versionOption)) !== 1) {
        throw new RuntimeException('Could not stage the outer transaction.');
    }
    $locked = $connect();
    $started = microtime(true);
    try {
        GuardedCacheInvalidationSql::apply($locked, $table, $job(), $key);
        throw new RuntimeException('The invalidator unexpectedly passed an outer transaction lock.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'The invalidator unexpectedly passed an outer transaction lock.') {
            throw $error;
        }
    }
    $assert(microtime(true) - $started < 15, 'A locked version row did not fail within a bounded time.');
    $assert($value() === '7', 'The parent transaction lost its own uncommitted value.');
    $assert($parent->query('ROLLBACK') !== false && $value() === '4', 'The invalidation changed or committed the parent transaction.');
    $assert($snapshot() === $beforeLock, 'The failed invalidation left a marker or other partial write.');

    $beforeUnsupported = $snapshot();
    $unknownFilter = static function ($query) { return $query; };
    $filteredConnection = $connect();
    add_filter('query', $unknownFilter, 99);
    try {
        GuardedCacheInvalidationSql::apply($filteredConnection, $table, $job(), $key);
        throw new RuntimeException('The invalidator accepted an unknown query filter.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'query filters are unsupported') === false) {
            throw $error;
        }
    } finally {
        remove_filter('query', $unknownFilter, 99);
    }
    $assert($snapshot() === $beforeUnsupported, 'A rejected query filter still changed the options table.');

    $used = $connect();
    if ($used->query('SELECT 1') === false) {
        throw new RuntimeException('Could not prepare an already-used connection.');
    }
    try {
        GuardedCacheInvalidationSql::apply($used, $table, $job(), $key);
        throw new RuntimeException('The invalidator accepted an already-used connection.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'not pristine') === false) {
            throw $error;
        }
    }
    $assert($snapshot() === $beforeUnsupported, 'A rejected used connection still changed the options table.');

    $alias = strtoupper($versionOption);
    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_name = %s WHERE BINARY option_name = BINARY %s", $alias, $versionOption)) !== 1
        || (string) $parent->get_var($parent->prepare("SELECT option_name FROM {$tableSql} WHERE option_name = %s", $versionOption)) !== $alias) {
        throw new RuntimeException('The fixture requires a case-insensitive option-name collation.');
    }
    $beforeAlias = $snapshot();
    try {
        GuardedCacheInvalidationSql::apply($connect(), $table, $job(), $key);
        throw new RuntimeException('The invalidator accepted a collation-equivalent version name.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'ambiguous') === false) {
            throw $error;
        }
    }
    $assert($snapshot() === $beforeAlias, 'A rejected version-name alias changed the options table.');
    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_name = %s WHERE BINARY option_name = BINARY %s", $versionOption, $alias)) !== 1) {
        throw new RuntimeException('Could not restore the fixture version name.');
    }

    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_value = %s WHERE option_name = %s", 'not-an-integer', $versionOption)) !== 1) {
        throw new RuntimeException('Could not stage a malformed version.');
    }
    $malformed = $snapshot();
    try {
        GuardedCacheInvalidationSql::apply($connect(), $table, $job(), $key);
        throw new RuntimeException('The invalidator accepted a malformed version.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'The invalidator accepted a malformed version.') {
            throw $error;
        }
    }
    $assert($value() === 'not-an-integer', 'An invalid version changed after a rejected invalidation.');
    $assert($snapshot() === $malformed, 'The rejected invalidation left a marker or other partial write.');

    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_value = %s WHERE option_name = %s", '1000000000000000', $versionOption)) !== 1) {
        throw new RuntimeException('Could not stage an exhausted version.');
    }
    $exhausted = $snapshot();
    try {
        GuardedCacheInvalidationSql::apply($connect(), $table, $job(), $key);
        throw new RuntimeException('The invalidator accepted an exhausted version.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'invalid or exhausted') === false) {
            throw $error;
        }
    }
    $assert($snapshot() === $exhausted, 'An exhausted version changed the options table.');

    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_value = %s WHERE option_name = %s", '4', $versionOption)) !== 1
        || $parent->query("ALTER TABLE {$tableSql} ENGINE=MyISAM") === false) {
        throw new RuntimeException('Could not prepare a nontransactional options table.');
    }
    $beforeMyisam = $snapshot();
    try {
        GuardedCacheInvalidationSql::apply($connect(), $table, $job(), $key);
        throw new RuntimeException('The invalidator accepted a nontransactional options table.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'must be transactional') === false) {
            throw $error;
        }
    }
    $assert($snapshot() === $beforeMyisam, 'The rejected nontransactional table was changed.');
    $assert($wpdb === $parent && $parent->options === $parentOptions, 'The primitive changed global WordPress database state.');
    echo "PASS {$count} guarded cache invalidation checks\n";
} finally {
    $parent->query('ROLLBACK');
    foreach ($connections as $connection) {
        $connection->query('ROLLBACK');
        $connection->close();
    }
    $parent->query("DROP TABLE IF EXISTS {$tableSql}");
}
