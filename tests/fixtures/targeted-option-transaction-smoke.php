<?php

declare(strict_types=1);

// This disposable fixture exercises the experimental targeted restore guards.
if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
}
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\TargetedOptionBackup;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\SetupDatabaseSnapshot;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\ExperimentalGuardedRateService;
use ShieldX\Storage\FileStorage;

global $wpdb;
$database = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($database) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $database) !== 1 || $database !== DB_NAME) {
    throw new RuntimeException('This fixture requires an explicitly named disposable shieldx_cas_* database.');
}
// A broad restore quarantines its vault. Run each format with a fresh Docker vault.
$format = getenv('SHIELDX_TX_ARCHIVE_FORMAT');
if (!in_array($format, ['legacy', 'parts'], true)) {
    throw new RuntimeException('Select a disposable archive scenario with SHIELDX_TX_ARCHIVE_FORMAT=legacy or parts.');
}
defined('SHIELDX_RECOVERY_DIR') || define('SHIELDX_RECOVERY_DIR', SHIELDX_PLUGIN_DIR . 'addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
$repository = \ShieldXRecovery\RecoveryRepository::fromWordPress();
if (!is_dir($repository->vaultDir()) || scandir($repository->vaultDir()) !== ['.', '..'] || !$repository->ensure()) {
    throw new RuntimeException('Mount a fresh, empty, writable Recovery vault for this archive scenario.');
}
wp_set_current_user(1);
if (!current_user_can('manage_options')) {
    throw new RuntimeException('The disposable site needs an administrator for storage initialization.');
}
$writer = $wpdb;
$observer = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$originalWriterTable = $writer->options;
$table = 'wp_shieldx_tx_' . bin2hex(random_bytes(8));
if (!preg_match('/^wp_shieldx_tx_[a-f0-9]{16}$/D', $table)) {
    throw new RuntimeException('Invalid disposable table name.');
}
$tableSql = '`' . $table . '`';
$originalTableSql = '`' . str_replace('`', '``', (string) $originalWriterTable) . '`';
$temp = sys_get_temp_dir() . '/shieldx-targeted-tx-' . bin2hex(random_bytes(8));
$storage = new FileStorage($temp);
$storage->ensure();
// This fixture swaps $wpdb->options for an empty temporary table. Keep the real
// site identity stable when the option cache is cleared during that simulation.
$fixtureSiteUrl = site_url('/');
$key = wp_salt('auth');
$journal = new TargetedOptionJournal($storage, $key, null, static function () use ($fixtureSiteUrl): string { return $fixtureSiteUrl; });
$checks = 0;
$assert = static function (bool $condition, string $message) use (&$checks): void {
    $checks++;
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$switch = static function ($connection, callable $callback) use (&$wpdb) {
    $old = $wpdb;
    $wpdb = $connection;
    try {
        return $callback();
    } finally {
        $wpdb = $old;
    }
};
$engine = static function (string $requestId) use ($journal): TargetedOptionBackup {
    return new TargetedOptionBackup($journal, null, null, null, $requestId);
};
$awaitPending = static function (TargetedOptionBackup $service, string $id): void {
    try {
        $service->reconcile($id);
    } catch (RuntimeException $error) {
        return;
    }
    throw new RuntimeException('Uncommitted changes were incorrectly marked recoverable.');
};
try {
    if ($writer->query("CREATE TABLE {$tableSql} LIKE {$originalTableSql}") === false) {
        throw new RuntimeException('Could not create the disposable options table.');
    }
    $writer->options = $table;
    $observer->options = $table;
    $writerId = $switch($writer, static function (): array { return RateLimitOptionStore::sessionIdentity(); });
    $observerId = $switch($observer, static function (): array { return RateLimitOptionStore::sessionIdentity(); });
    $assert($writerId['host'] === $observerId['host'] && $writerId['port'] === $observerId['port'] && $writerId['id'] !== $observerId['id'], 'The two database sessions are not independent.');
    $baseline = (new RateLimitSettings())->all();
    $desired = $baseline;
    $desired['request_limit'] = 121;
    $writer->query('START TRANSACTION');
    $rolledBack = $switch($writer, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('a', 32))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $assert($rolledBack['status'] === 'prepared', 'An uncommitted save must remain prepared.');
    $observer->query('SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED');
    $observer->query('START TRANSACTION');
    $dirty = $switch($observer, static function (): array { return RateLimitOptionStore::read(); });
    $assert($dirty['exists'] && $dirty['value']['request_limit'] === 121, 'The per-transaction dirty-read test did not observe the uncommitted write.');
    $switch($observer, static function () use ($engine, $awaitPending, $rolledBack): void {
        $awaitPending($engine(str_repeat('b', 32)), $rolledBack['restore_id']);
    });
    $assert($journal->read($rolledBack['restore_id'])['status'] === 'prepared', 'An uncommitted save was sealed.');
    $observer->query('ROLLBACK');
    $writer->query('ROLLBACK');
    $assert(!$switch($observer, static function (): array { return RateLimitOptionStore::read(); })['exists'], 'A rolled-back option became visible.');
    $switch($observer, static function () use ($engine, $awaitPending, $rolledBack): void {
        $awaitPending($engine(str_repeat('c', 32)), $rolledBack['restore_id']);
    });

    $writer->query('START TRANSACTION');
    $committed = $switch($writer, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('d', 32))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $switch($observer, static function () use ($engine, $awaitPending, $committed): void {
        $awaitPending($engine(str_repeat('e', 32)), $committed['restore_id']);
    });
    $writer->query('COMMIT');
    $verified = $switch($observer, static function () use ($engine, $committed): array {
        return $engine(str_repeat('f', 32))->reconcile($committed['restore_id']);
    });
    $assert($verified['status'] === 'sealed', 'A committed marker did not seal its receipt.');

    $writer->query('START TRANSACTION');
    $restoring = $switch($writer, static function () use ($engine, $committed): array {
        return $engine(str_repeat('1', 32))->restore($committed['restore_id']);
    });
    $assert($restoring['status'] === 'restoring', 'An uncommitted restore must remain pending.');
    $switch($observer, static function () use ($engine, $awaitPending, $committed): void {
        $awaitPending($engine(str_repeat('2', 32)), $committed['restore_id']);
    });
    $writer->query('ROLLBACK');
    $switch($observer, static function () use ($engine, $awaitPending, $committed): void {
        $awaitPending($engine(str_repeat('3', 32)), $committed['restore_id']);
    });
    $assert($journal->read($committed['restore_id'])['status'] === 'restoring', 'A rolled-back restore was marked complete.');

    $stored = $switch($writer, static function (): array { return RateLimitOptionStore::read(); });
    $secondBaseline = (new RateLimitSettings($stored['value']))->all();
    $secondDesired = $secondBaseline;
    $secondDesired['request_limit'] = 122;
    $writer->query('START TRANSACTION');
    $second = $switch($writer, static function () use ($engine, $secondBaseline, $secondDesired): array {
        return $engine(str_repeat('4', 32))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $secondBaseline, $secondDesired);
    });
    $writer->query('COMMIT');
    $switch($observer, static function () use ($engine, $second): array {
        return $engine(str_repeat('5', 32))->reconcile($second['restore_id']);
    });
    $writer->query('START TRANSACTION');
    $switch($writer, static function () use ($engine, $second): array {
        return $engine(str_repeat('6', 32))->restore($second['restore_id']);
    });
    $switch($observer, static function () use ($engine, $awaitPending, $second): void {
        $awaitPending($engine(str_repeat('7', 32)), $second['restore_id']);
    });
    $writer->query('COMMIT');
    $final = $switch($observer, static function () use ($engine, $second): array {
        return $engine(str_repeat('8', 32))->reconcile($second['restore_id']);
    });
    $assert($final['status'] === 'restored', 'A committed restore was not confirmed.');
    $stored = $switch($observer, static function (): array { return RateLimitOptionStore::read(); });
    $assert($stored['value']['request_limit'] === 121, 'The committed restore did not restore the previous field.');

    $switch($writer, static function (): void {
        $state = RateLimitOptionStore::read();
        if (!RateLimitOptionStore::compareAndSwap($state, ['exists' => false, 'value' => null])) {
            throw new RuntimeException('Could not prepare the missing option scenario.');
        }
    });
    $third = $switch($writer, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('9', 32))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $switch($observer, static function () use ($engine, $third): array {
        return $engine(str_repeat('a1', 16))->reconcile($third['restore_id']);
    });
    $switch($writer, static function () use ($engine, $third): array {
        return $engine(str_repeat('b1', 16))->restore($third['restore_id']);
    });
    $cleanup = $switch($observer, static function () use ($engine, $third): array {
        return $engine(str_repeat('c1', 16))->reconcile($third['restore_id']);
    });
    $assert($cleanup['status'] === 'cleanup_pending', 'Missing-option cleanup did not await an independent confirmation.');
    $restoredAbsent = $switch($writer, static function () use ($engine, $third): array {
        return $engine(str_repeat('d1', 16))->reconcile($third['restore_id']);
    });
    $assert($restoredAbsent['status'] === 'restored', 'Missing-option cleanup was not independently confirmed.');
    $assert(!$switch($writer, static function (): array { return RateLimitOptionStore::read(); })['exists'], 'The originally absent option was not removed.');

    $closingWriter = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $closingWriter->options = $table;
    $closingWriter->query('START TRANSACTION');
    $closingSave = $switch($closingWriter, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('e1', 16))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $closingWriter->close();
    $closedResult = $switch($observer, static function () use ($engine, $closingSave): array {
        return $engine(str_repeat('f1', 16))->reconcile($closingSave['restore_id']);
    });
    $assert($closedResult['status'] === 'aborted', 'A closed, rolled-back writer was not safely marked aborted.');

    $retryPoint = $switch($writer, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('e2', 16))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $switch($observer, static function () use ($engine, $retryPoint): array {
        return $engine(str_repeat('f2', 16))->reconcile($retryPoint['restore_id']);
    });
    $closingWriter = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $closingWriter->options = $table;
    $closingWriter->query('START TRANSACTION');
    $switch($closingWriter, static function () use ($engine, $retryPoint): array {
        return $engine(str_repeat('e3', 16))->restore($retryPoint['restore_id']);
    });
    $closingWriter->close();
    $retry = $switch($observer, static function () use ($engine, $retryPoint): array {
        return $engine(str_repeat('f3', 16))->reconcile($retryPoint['restore_id']);
    });
    $assert($retry['status'] === 'sealed', 'A closed, rolled-back restore could not be retried.');
    $switch($writer, static function () use ($engine, $retryPoint): array {
        return $engine(str_repeat('e4', 16))->restore($retryPoint['restore_id']);
    });
    $switch($observer, static function () use ($engine, $retryPoint): array {
        return $engine(str_repeat('f4', 16))->reconcile($retryPoint['restore_id']);
    });
    $retried = $switch($writer, static function () use ($engine, $retryPoint): array {
        return $engine(str_repeat('e5', 16))->reconcile($retryPoint['restore_id']);
    });
    $assert($retried['status'] === 'restored', 'Retry after a closed writer did not restore safely.');

    $cleanupPoint = $switch($writer, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('a6', 16))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $switch($observer, static function () use ($engine, $cleanupPoint): array {
        return $engine(str_repeat('b6', 16))->reconcile($cleanupPoint['restore_id']);
    });
    $switch($writer, static function () use ($engine, $cleanupPoint): array {
        return $engine(str_repeat('c6', 16))->restore($cleanupPoint['restore_id']);
    });
    $observer->query('START TRANSACTION');
    $pendingCleanup = $switch($observer, static function () use ($engine, $cleanupPoint): array {
        return $engine(str_repeat('d6', 16))->reconcile($cleanupPoint['restore_id']);
    });
    $assert($pendingCleanup['status'] === 'cleanup_pending', 'The cleanup transaction did not remain pending.');
    $observer->close();
    $observer = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $observer->options = $table;
    $retryCleanup = $switch($writer, static function () use ($engine, $cleanupPoint): array {
        return $engine(str_repeat('e6', 16))->reconcile($cleanupPoint['restore_id']);
    });
    $assert($retryCleanup['status'] === 'restoring', 'A closed cleanup writer did not return the receipt to retryable state.');
    $switch($writer, static function () use ($engine, $cleanupPoint): array {
        return $engine(str_repeat('f6', 16))->reconcile($cleanupPoint['restore_id']);
    });
    $cleanupRetried = $switch($observer, static function () use ($engine, $cleanupPoint): array {
        return $engine(str_repeat('a7', 16))->reconcile($cleanupPoint['restore_id']);
    });
    $assert($cleanupRetried['status'] === 'restored', 'Cleanup retry was not independently confirmed.');
    $assert(!$switch($writer, static function (): array { return RateLimitOptionStore::read(); })['exists'], 'Cleanup retry did not restore option absence.');

    $setupPoint = $switch($writer, static function () use ($engine, $baseline, $desired): array {
        return $engine(str_repeat('b7', 16))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $baseline, $desired);
    });
    $switch($observer, static function () use ($engine, $setupPoint): array {
        return $engine(str_repeat('c7', 16))->reconcile($setupPoint['restore_id']);
    });
    $snapshot = new SetupDatabaseSnapshot($writer);
    $beforeSetup = $snapshot->captureOptions();
    $unowned = new RateLimitSettings($desired);
    $proposed = $desired;
    $proposed['request_limit']++;
    try {
        $unowned->save($proposed);
        throw new RuntimeException('A direct experimental settings write succeeded without a guarded owner.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'no matching guarded owner') === false) {
            throw $error;
        }
    }
    $assert($snapshot->captureOptions() === $beforeSetup, 'An unowned write changed the protected rows.');
    defined('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION') || define('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', true);
    TargetedMutationFence::initializeFromWordPress();
    $advanceLimit = static function (): void {
        $baseline = (new RateLimitSettings(RateLimitOptionStore::read()['value']))->all();
        $changed = $baseline;
        $changed['request_limit']++;
        ExperimentalGuardedRateService::apply($baseline, $changed, false, false);
    };
    $switch($writer, $advanceLimit);
    $afterSetup = $snapshot->captureOptions();
    try {
        $snapshot->restoreOptions($beforeSetup, $afterSetup);
        throw new RuntimeException('Setup restore overwrote guarded settings without an owner.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'ownership-aware targeted restore') === false) {
            throw $error;
        }
    }
    $assert($snapshot->captureOptions() === $afterSetup, 'Rejected setup restore changed protected option rows.');
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 122, 'The committed guarded change was lost.');
    try {
        $switch($writer, static function () use ($engine, $setupPoint): array {
            return $engine(str_repeat('d7', 16))->restore($setupPoint['restore_id']);
        });
        throw new RuntimeException('An older targeted receipt survived the intervening guarded write.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'markers') === false) {
            throw $error;
        }
        $checks++;
    }

    $seconds = $format === 'parts' ? 0 : 10;
    if ($format === 'parts') {
        $writer->query('SET @shieldx_fixture_n = 0');
        if ($writer->query("INSERT INTO {$tableSql} (option_name, option_value, autoload) SELECT CONCAT('shieldx_fixture_padding_', (@shieldx_fixture_n := @shieldx_fixture_n + 1)), REPEAT('x', 1000), 'no' FROM information_schema.columns a CROSS JOIN information_schema.columns b LIMIT 18000") !== 18000) {
            throw new RuntimeException('Could not create padding for a real part-based backup.');
        }
    }
    $current = $switch($writer, static function (): array { return RateLimitOptionStore::read(); });
    $old = (new RateLimitSettings($current['value']))->all();
    $new = $old;
    $new['request_limit']++;
    $point = $switch($writer, static function () use ($engine, $old, $new, $format): array {
        return $engine(substr(hash('sha256', 'backup-' . $format), 0, 32))->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
    });
    $switch($observer, static function () use ($engine, $point, $format): array {
        return $engine(substr(hash('sha256', 'verify-' . $format), 0, 32))->reconcile($point['restore_id']);
    });
    $manager = new DatabaseBackupManager($writer, $storage);
    $databaseBackup = $switch($writer, static function () use ($manager, $table, $seconds): array {
        return $manager->create([$table], 0, false, $seconds, true);
    });
    if (empty($databaseBackup['backup_id']) || !empty($databaseBackup['truncated_tables']) || ($databaseBackup['status'] ?? '') === 'failed') {
        throw new RuntimeException('Could not create the isolated ' . $format . ' database backup: ' . (string) ($databaseBackup['message'] ?? 'unknown error'));
    }
    $actualFormat = $switch($writer, static function () use ($manager, $databaseBackup): string {
        return $manager->withPinnedArchiveRead((string) $databaseBackup['backup_id'], false, static function (?array $backup): string {
            return (string) ($backup['format'] ?? 'missing');
        });
    });
    $expectedFormat = $format === 'legacy' ? 'shieldx-db-json-v1' : 'shieldx-db-json-v2';
    $assert($actualFormat === $expectedFormat, 'Expected ' . $expectedFormat . ' archive, got ' . $actualFormat . '.');
    $switch($writer, $advanceLimit);
    $restored = $switch($writer, static function () use ($manager, $databaseBackup, $table): array {
        return $manager->restore((string) $databaseBackup['backup_id'], [$table], false, false);
    });
    if (empty($restored['ok'])) {
        throw new RuntimeException('Could not restore the isolated ' . $format . ' database backup: ' . (string) ($restored['message'] ?? 'unknown error'));
    }
    $restoredState = $switch($writer, static function (): array { return RateLimitOptionStore::read(); });
    $assert($restoredState['value']['request_limit'] === $new['request_limit'], $format . ' restore did not preserve the original rate setting.');
    $assert(!isset($restoredState['value'][RateLimitSettings::TARGETED_FIELD_REVISIONS]), $format . ' restore resurrected stale markers.');
    try {
        $switch($writer, static function () use ($engine, $point, $format): array {
            return $engine(substr(hash('sha256', 'restore-' . $format), 0, 32))->restore($point['restore_id']);
        });
        throw new RuntimeException('A stale targeted receipt survived the ' . $format . ' restore.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'markers') === false) {
            throw $error;
        }
        $checks++;
    }
    echo "PASS {$checks} targeted option transaction checks ({$format} archive)\n";
} finally {
    $writer->query('ROLLBACK');
    $writer->options = $originalWriterTable;
    $wpdb = $writer;
    $writer->query("DROP TABLE IF EXISTS {$tableSql}");
}
