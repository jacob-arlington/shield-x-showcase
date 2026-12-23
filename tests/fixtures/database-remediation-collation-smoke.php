<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Scanner\DatabaseRemediation;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
    throw new RuntimeException('The experimental targeted backup flag must be enabled for this isolated fixture.');
}
defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);

final class ShieldXRemediationRaceWpdb extends wpdb
{
    /** @var callable|null */
    public $afterMissingTarget;
    /** @var callable|null */
    public $beforeOptionCas;
    /** @var string */
    public $lastSelect = '';

    public function get_row($query = null, $output = OBJECT, $y = 0)
    {
        $row = parent::get_row($query, $output, $y);
        $this->lastSelect = is_string($query) ? $query : '';
        if ($row === null && is_callable($this->afterMissingTarget)
            && is_string($query) && strpos($query, 'SELECT option_name, option_value, autoload FROM ') === 0) {
            $callback = $this->afterMissingTarget;
            $this->afterMissingTarget = null;
            $callback();
        }
        return $row;
    }

    public function query($query)
    {
        if (is_callable($this->beforeOptionCas) && is_string($query)
            && strpos($query, ' SET option_value = ') !== false && strpos($query, 'BINARY option_name') !== false) {
            $callback = $this->beforeOptionCas;
            $this->beforeOptionCas = null;
            $callback();
        }
        return parent::query($query);
    }
}

global $wpdb;
$testDatabase = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($testDatabase) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $testDatabase) !== 1 || $testDatabase !== DB_NAME) {
    throw new RuntimeException('This fixture requires its explicitly named disposable shieldx_cas_* database.');
}
$admin = get_user_by('login', 'castest');
if (!$admin instanceof WP_User) {
    throw new RuntimeException('The disposable test administrator is unavailable.');
}
wp_set_current_user((int) $admin->ID);
if (!current_user_can('manage_options')) {
    throw new RuntimeException('The disposable test administrator lacks the required capability.');
}
$nonce = wp_create_nonce('shieldx_restore_db_backup');
$table = 'wp_shieldx_cas_remediation_' . bin2hex(random_bytes(6));
$testStorage = new FileStorage(sys_get_temp_dir() . '/shieldx-remediation-real-' . bin2hex(random_bytes(8)));
$originalOptions = $wpdb->options;
$other = null;
$raceDb = null;
$checks = 0;
$assert = static function (bool $ok, string $message) use (&$checks): void {
    if (!$ok) { throw new RuntimeException($message); }
    $checks++;
};
$reflection = static function (string $name): ReflectionMethod {
    $method = new ReflectionMethod(DatabaseRemediation::class, $name);
    $method->setAccessible(true);
    return $method;
};

try {
    $created = $wpdb->query("CREATE TABLE `{$table}` (option_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, option_name VARCHAR(191) NOT NULL, option_value LONGTEXT NOT NULL, autoload VARCHAR(20) NOT NULL, PRIMARY KEY(option_id), UNIQUE KEY(option_name)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $assert($created !== false, 'The disposable options table could not be created.');
    $wpdb->options = $table;
    $wpdb->suppress_errors(true);
    $other = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $other->suppress_errors(true);
    $assert($other->query('SET SESSION innodb_lock_wait_timeout = 1') !== false, 'The disposable concurrency timeout could not be configured.');

    $canonical = RateLimitSettings::OPTION_NAME;
    $accentAlias = "sh\xc3\xadeldx_rate_limit_settings";
    $marker = RateLimitSettings::TARGETED_FIELD_REVISIONS;
    $before = ['request_limit' => 121, 'login_failure_limit' => 5, $marker => ['field' => 'old']];
    $assert($wpdb->insert($table, ['option_name' => $accentAlias, 'option_value' => serialize($before), 'autoload' => 'no']) !== false, 'The disposable rate option could not be inserted.');
    $target = ['kind' => 'options', 'id' => strtoupper($canonical), 'path' => 'db:options:' . strtoupper($canonical)];
    $service = new DatabaseRemediation($wpdb, ScanRepository::fromWordPress(), $testStorage);
    $read = $reflection('readTarget');
    $row = $read->invoke($service, $target);
    $assert(is_array($row) && $row['option_name'] === $accentAlias, 'MySQL did not select the accent/case-equivalent stored option.');
    $assert($reflection('isRateSettingsRow')->invoke($service, $target, $row), 'The protected rate option was not identified through actual MySQL collation.');

    $assert($wpdb->query('START TRANSACTION') !== false, 'The disposable lock transaction could not start.');
    $locked = $reflection('readTargetForUpdate')->invoke($service, $target);
    $assert(is_array($locked), 'The protected row was not locked.');
    $racingValue = serialize(['request_limit' => 121, 'login_failure_limit' => 9]);
    $racingWrite = $other->update($table, ['option_value' => $racingValue], ['option_name' => $canonical]);
    $assert($racingWrite === false, 'A concurrent write was not blocked while the protected row was locked.');
    $assert($wpdb->query('ROLLBACK') !== false, 'The disposable lock transaction could not be closed.');
    $assert($other->update($table, ['option_value' => $racingValue], ['option_name' => $canonical]) === 1, 'The subsequent isolated write failed.');

    $oldTarget = ['kind' => 'options', 'id' => $accentAlias, 'path' => 'db:options:' . $accentAlias];
    $oldRow = ['option_name' => $accentAlias, 'option_value' => serialize($before), 'autoload' => 'no'];
    $issue = ['affected_path' => $oldTarget['path'], 'threat_id' => 'cas-rate', 'rule_id' => 'SX-DB-SCRIPT-001'];
    $backup = $reflection('backup')->invoke($service, $issue, $oldTarget, $oldRow, 'sanitize_option', (int) $admin->ID);
    $result = $service->restoreBackup((string) ($backup['backup_id'] ?? ''), (int) $admin->ID, 'shieldx_restore_db_backup', $nonce);
    // Targeted mode now blocks all repair restores before looking up an individual row.
    $blocked = 'Database repair restore is unavailable while targeted backup coverage for its records is being prepared.';
    $assert($result['ok'] === false && $result['message'] === $blocked, 'A generic rate-option restore did not fail closed.');
    $current = $read->invoke($service, $target);
    $assert(is_array($current) && $current['option_value'] === $racingValue, 'The concurrent rate/login value was overwritten.');

    $unrelated = ['kind' => 'options', 'id' => 'other_option', 'path' => 'db:options:other_option'];
    $unrelatedValue = serialize(['data' => 'unchanged', $marker => ['owned' => 'different-option']]);
    $assert($wpdb->insert($table, ['option_name' => 'other_option', 'option_value' => $unrelatedValue, 'autoload' => 'no']) !== false, 'The unrelated option could not be inserted.');
    $unrelatedRow = $read->invoke($service, $unrelated);
    $assert(!$reflection('isRateSettingsRow')->invoke($service, $unrelated, $unrelatedRow), 'An unrelated option was incorrectly classified as rate settings.');
    $backup = $reflection('backup')->invoke($service, ['affected_path' => $unrelated['path']], $unrelated, $unrelatedRow, 'sanitize_option', (int) $admin->ID);
    $wpdb->update($table, ['option_value' => 'changed'], ['option_name' => 'other_option']);
    $result = $service->restoreBackup((string) ($backup['backup_id'] ?? ''), (int) $admin->ID, 'shieldx_restore_db_backup', $nonce);
    $assert($result['ok'] === false && $result['message'] === $blocked, 'The unsupported option restore was not blocked.');
    $restored = $read->invoke($service, $unrelated);
    $assert(is_array($restored) && $restored['option_value'] === 'changed', 'The blocked restore changed unrelated data.');

    $raceDb = new ShieldXRemediationRaceWpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $raceDb->suppress_errors(true);
    $raceDb->set_prefix('wp_');
    $raceDb->options = $table;
    $racingService = new DatabaseRemediation($raceDb, ScanRepository::fromWordPress(), $testStorage);
    $rateBackup = $reflection('backup')->invoke($racingService, $issue, $oldTarget, $oldRow, 'sanitize_option', (int) $admin->ID);
    $wpdb->delete($table, ['option_name' => $canonical]);
    $createdAfterRead = serialize(['login_failure_limit' => 17]);
    $raceDb->afterMissingTarget = static function () use ($other, $table, $canonical, $createdAfterRead): void {
        if ($other->insert($table, ['option_name' => $canonical, 'option_value' => $createdAfterRead, 'autoload' => 'no']) !== 1) {
            throw new RuntimeException('The concurrent rate-option creation failed.');
        }
    };
    $raceResult = $racingService->restoreBackup((string) $rateBackup['backup_id'], (int) $admin->ID, 'shieldx_restore_db_backup', $nonce);
    $assert($raceResult['ok'] === false && $raceResult['message'] === $blocked && is_callable($raceDb->afterMissingTarget), 'An unsupported absent-row restore did not fail before reading or writing.');
    $rateAfterRace = $read->invoke($service, ['kind' => 'options', 'id' => $canonical, 'path' => '']);
    $assert($rateAfterRace === null, 'The blocked restore unexpectedly created a row.');

    $wpdb->update($table, ['option_value' => 'Safe'], ['option_name' => 'other_option']);
    $raceDb->beforeOptionCas = static function () use ($other, $table): void {
        if ($other->update($table, ['option_value' => 'SAFE'], ['option_name' => 'other_option']) !== 1) {
            throw new RuntimeException('The concurrent unrelated-option write failed.');
        }
    };
    $raceResult = $racingService->restoreBackup((string) $backup['backup_id'], (int) $admin->ID, 'shieldx_restore_db_backup', $nonce);
    $assert($raceResult['ok'] === false && $raceResult['message'] === $blocked && is_callable($raceDb->beforeOptionCas), 'The unsupported restore did not fail before SQL mutation.');
    $unrelatedAfterRace = $read->invoke($service, $unrelated);
    $assert(is_array($unrelatedAfterRace) && $unrelatedAfterRace['option_value'] === 'Safe', 'The blocked restore changed the option.');
    echo "PASS {$checks} real-MySQL remediation checks\n";
} finally {
    if (is_object($raceDb)) { $raceDb->close(); }
    if (is_object($other)) { $other->close(); }
    $wpdb->query('ROLLBACK');
    $wpdb->options = $originalOptions;
    if (preg_match('/^wp_shieldx_cas_remediation_[a-f0-9]{12}$/D', $table) === 1) {
        $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    }
    $testStorage->remove();
}
