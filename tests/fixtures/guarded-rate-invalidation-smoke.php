<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Security\RateLimitSettings;

global $wpdb;
$database = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($database) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $database) !== 1 || $database !== DB_NAME) {
    throw new RuntimeException('This fixture requires an explicitly named disposable shieldx_cas_* database.');
}
$parent = $wpdb;
$originalOptions = (string) $parent->options;
$table = 'wp_shieldx_atomic_' . bin2hex(random_bytes(8));
if (preg_match('/^wp_shieldx_atomic_[a-f0-9]{16}$/D', $table) !== 1 || preg_match('/^[A-Za-z0-9_]+$/D', $originalOptions) !== 1) {
    throw new RuntimeException('Invalid disposable options table.');
}
$tableSql = '`' . $table . '`';
$rateOption = 'shieldx_rate_limit_settings';
$versionOption = 'shieldx_audit_database_tables_cache_version';
$key = 'fixture-only-atomic-key';
$connections = [];
$checks = 0;
$assert = static function (bool $condition, string $message) use (&$checks): void {
    $checks++;
    if (!$condition) { throw new RuntimeException($message); }
};
$connect = static function () use (&$connections): TargetedWriteConnection {
    $connection = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $connection->suppress_errors(true);
    if (empty($connection->ready)) { throw new RuntimeException('Could not open fixture connection.'); }
    $connections[] = $connection;
    return $connection;
};
$row = static function (string $name) use ($parent, $tableSql): ?array {
    $result = $parent->get_row($parent->prepare("SELECT option_value, autoload FROM {$tableSql} WHERE option_name = %s", $name), ARRAY_A);
    if (!empty($parent->last_error)) { throw new RuntimeException('Could not read fixture row.'); }
    return is_array($result) ? $result : null;
};
$snapshot = static function () use ($parent, $tableSql): array {
    $rows = $parent->get_results("SELECT option_name, option_value, autoload FROM {$tableSql} ORDER BY option_name", ARRAY_A);
    if (!is_array($rows) || !empty($parent->last_error)) { throw new RuntimeException('Could not inspect fixture rows.'); }
    return $rows;
};
$job = static function (): string { return 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)); };
$expected = static function (?array $row): array {
    return ['exists' => $row !== null, 'raw' => $row['option_value'] ?? null, 'autoload' => $row['autoload'] ?? null];
};

try {
    if ($parent->query("CREATE TABLE {$tableSql} LIKE `{$originalOptions}`") === false
        || $parent->query("ALTER TABLE {$tableSql} ENGINE=InnoDB") === false) {
        throw new RuntimeException('Could not create disposable transactional options table.');
    }
    $absent = $expected(null);
    $revisionKey = RateLimitSettings::targetedFieldKey(['request_limit']);
    $firstRaw = serialize(['request_limit' => 121, RateLimitSettings::TARGETED_FIELD_REVISIONS => [
        $revisionKey => 'target-20261201-120000-' . str_repeat('a', 32),
    ]]);
    $firstJob = $job();
    $assert(GuardedCacheInvalidationSql::applyRate($connect(), $table, $firstJob, $key, $absent, $firstRaw) === 'applied', 'A missing rate option was not inserted.');
    $firstRow = $row($rateOption);
    $assert(is_array($firstRow) && $firstRow['option_value'] === $firstRaw, 'The intended rate value was not stored.');
    $assert(($row($versionOption)['option_value'] ?? null) === '2', 'The rate change did not advance the cache version.');
    $firstSnapshot = $snapshot();
    $marker = GuardedCacheInvalidationSql::rateCommitMarker($table, $firstJob, $key, $absent, $firstRaw);
    $revisionName = '_shieldx_rate_rev_' . $revisionKey;
    $assert(count($firstSnapshot) === 4, 'Expected exactly the settings, cache version, commit marker and field revision.');
    $assert($row($marker['name']) === ['option_value' => $marker['value'], 'autoload' => 'off'], 'Missing authenticated commit marker.');
    $assert($row($revisionName) === ['option_value' => GuardedCacheInvalidationSql::fieldRevisionValue($revisionKey, $firstJob, $key), 'autoload' => 'off'], 'Missing authenticated request-limit revision.');
    $assert(GuardedCacheInvalidationSql::applyRate($connect(), $table, $firstJob, $key, $absent, $firstRaw) === 'already_applied', 'A rate retry was not recognized.');
    $assert($snapshot() === $firstSnapshot, 'A rate retry changed a committed row.');

    try {
        GuardedCacheInvalidationSql::applyRate($connect(), $table, $firstJob, $key, $absent, serialize(['request_limit' => 122]));
        throw new RuntimeException('The same operation ID accepted changed intent.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'marker is invalid') === false) { throw $error; }
    }
    $assert($snapshot() === $firstSnapshot, 'Changed intent modified the transaction state.');

    try {
        GuardedCacheInvalidationSql::applyRate($connect(), $table, $job(), $key, $absent, serialize(['request_limit' => 123]));
        throw new RuntimeException('A stale absent baseline was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'rate settings changed') === false) { throw $error; }
    }
    $assert($snapshot() === $firstSnapshot, 'A stale rate baseline changed transaction state.');

    $current = $expected($firstRow);
    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_value = %s WHERE option_name = %s", 'malformed', $versionOption)) !== 1) {
        throw new RuntimeException('Could not stage a malformed version.');
    }
    $beforeBadVersion = $snapshot();
    try {
        GuardedCacheInvalidationSql::applyRate($connect(), $table, $job(), $key, $current, serialize(['request_limit' => 124]));
        throw new RuntimeException('A malformed cache version was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'version is invalid or exhausted') === false) { throw $error; }
    }
    $assert($snapshot() === $beforeBadVersion, 'A malformed version left a changed rate or operation marker.');
    if ($parent->query($parent->prepare("UPDATE {$tableSql} SET option_value = %s WHERE option_name = %s", '2', $versionOption)) !== 1
        || $parent->query('START TRANSACTION') === false
        || $parent->query("INSERT INTO {$tableSql} (option_name, option_value, autoload) VALUES ('fixture_outer_sentinel', 'uncommitted', 'off')") !== 1) {
        throw new RuntimeException('Could not stage an unrelated parent transaction.');
    }
    $secondRaw = serialize(['request_limit' => 125, RateLimitSettings::TARGETED_FIELD_REVISIONS => [
        $revisionKey => 'target-20261201-120000-' . str_repeat('b', 32),
    ]]);
    $assert(GuardedCacheInvalidationSql::applyRate($connect(), $table, $job(), $key, $current, $secondRaw) === 'applied', 'The rate transaction failed alongside an unrelated outer transaction.');
    $assert($parent->query('ROLLBACK') !== false, 'Could not roll back the parent transaction.');
    $assert($row('fixture_outer_sentinel') === null, 'The dedicated write committed the unrelated parent transaction.');
    $assert(($row($rateOption)['option_value'] ?? null) === $secondRaw, 'The independent rate write did not remain committed.');
    $assert(($row($versionOption)['option_value'] ?? null) === '3', 'The independent cache version did not remain committed.');
    $afterConcurrentChange = $snapshot();
    try {
        GuardedCacheInvalidationSql::applyRate($connect(), $table, $job(), $key, $current, serialize(['request_limit' => 126]));
        throw new RuntimeException('The old existing-row baseline was accepted after another writer committed.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'rate settings changed') === false) { throw $error; }
    }
    $assert($snapshot() === $afterConcurrentChange, 'A stale existing-row baseline changed the committed settings.');
    $assert($wpdb === $parent && $parent->options === $originalOptions, 'The primitive changed global database state.');
    echo "PASS {$checks} guarded rate transaction checks\n";
} finally {
    $parent->query('ROLLBACK');
    foreach ($connections as $connection) { $connection->close(); }
    $parent->query("DROP TABLE IF EXISTS {$tableSql}");
}
