<?php

declare(strict_types=1);

define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\ExperimentalGuardedRateChange;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\ExperimentalGuardedRateService;
use ShieldX\Storage\FileStorage;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$base = '/tmp/shieldx-rate-coordinator-' . bin2hex(random_bytes(12));
$storage = new FileStorage($base);
$storage->ensure();
$oldTable = $wpdb->options;
$table = 'wp_shieldx_coord_' . bin2hex(random_bytes(8));
$tableSql = '`' . $table . '`';
$trigger = 'shieldx_coord_' . bin2hex(random_bytes(8));
$key = 'coordinator-fixture-key';
$scope = 'disposable-coordinator-test';
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
try {
    if ($wpdb->query("CREATE TABLE {$tableSql} LIKE `{$oldTable}`") === false) {
        throw new RuntimeException('Fixture table creation failed.');
    }
    $wpdb->options = $table;
    $fence = new TargetedMutationFence($storage, ABSPATH, $scope, $key);
    $fence->initialize();
    $journal = new TargetedOptionJournal($storage, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key, ABSPATH);
    $pins = new ArchivePinRegistry($storage, $key);
    $catalog = new TargetedReceiptCatalog($storage, $key, $journal->siteIdentity());
    // These two callbacks are isolated-fixture stubs, never a production environment guard.
    $coordinator = new ExperimentalGuardedRateChange($journal, $jobs, $fence, $catalog, $pins, $table, $key,
        static function (): bool { return true; }, static function (callable $callback) { return $callback(); });
    $expected = ['exists' => false, 'raw' => null, 'autoload' => null];
    $direct = new RateLimitSettings([]);
    $directSettings = $direct->all();
    $directSettings['request_limit'] = 121;
    try {
        $direct->save($directSettings);
        throw new RuntimeException('An unowned rate write was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'no matching guarded owner') === false) { throw $error; }
    }
    $assert(!RateLimitOptionStore::read()['exists'], 'The unowned rate write changed the database.');
    $noop = $coordinator->prepare('pre_hardening_save', [], $expected, static function (): string { throw new RuntimeException('No-change built a write.'); });
    $assert($noop['status'] === 'unchanged' && $journal->catalog() === [], 'No-change created a backup.');
    $target = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'],
        'before' => ['exists' => false], 'after' => ['exists' => true, 'value' => 121],
        'option_before_exists' => false, 'missing_parents' => [], 'request_id' => str_repeat('a', 32)];
    $desired = '';
    $prepared = $coordinator->prepare('pre_hardening_save', [$target], $expected, static function (string $id) use (&$desired): string {
        return $desired = serialize(['request_limit' => 121, RateLimitSettings::TARGETED_FIELD_REVISIONS => [
            RateLimitSettings::targetedFieldKey(['request_limit']) => $id,
        ]]);
    });
    $assert($prepared['status'] === 'prepared', 'The backup was not prepared.');
    try {
        $coordinator->commit($prepared['restore_id'], $expected, $desired, true);
        throw new RuntimeException('Missing mandatory remote backup was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'remote backup has not been verified') === false) { throw $error; }
    }
    $assert(!RateLimitOptionStore::read()['exists'], 'A missing remote backup still changed the database.');
    // Model the transport's separately verified remote generation; remote API
    // readback itself is exercised by the transport's own tests.
    $export = $journal->exportReceipt($prepared['restore_id']);
    $catalog->publish($prepared['restore_id'], 0, $export['receipt']);
    $catalog->recordVerifiedRemote($prepared['restore_id'], $export['generation'], [
        'file_id' => 'fixture-verified-file', 'bytes' => strlen($export['receipt']), 'sha256' => $export['sha256'],
    ]);
    try {
        $coordinator->commit($prepared['restore_id'], $expected, $desired, true);
        throw new RuntimeException('A remote receipt without its job was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'Remote guarded-write job verification is unavailable') === false) { throw $error; }
    }
    $assert(!RateLimitOptionStore::read()['exists'], 'A remote receipt without its job changed the database.');
    $result = $coordinator->commit($prepared['restore_id'], $expected, $desired, false);
    $assert($result['status'] === 'sealed' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'The guarded write did not complete.');
    $assert(($journal->read($prepared['restore_id'])['status'] ?? '') === 'sealed', 'The receipt was not sealed.');
    $assert($pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($prepared): bool {
        return !$registry->hasPin($prepared['restore_id'], $prepared['job_id']);
    }), 'A completed write retained its pin.');
    $fence->current();
    $assert(true, 'The completed write released its lease.');

    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 121];
    $target['after'] = ['exists' => true, 'value' => 122];
    $target['option_before_exists'] = true;
    $failedDesired = '';
    $failed = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use (&$failedDesired, $current): string {
        $value = $current['value'];
        $value['request_limit'] = 122;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return $failedDesired = serialize($value);
    });
    if ($wpdb->query("CREATE TRIGGER `{$trigger}` BEFORE INSERT ON {$tableSql} FOR EACH ROW SET NEW.option_value = NEW.option_value") === false) {
        throw new RuntimeException('Could not stage a rejected table trigger.');
    }
    try {
        $coordinator->commit($failed['restore_id'], $current, $failedDesired, false);
        throw new RuntimeException('The guarded write accepted a table trigger.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'triggers cannot be verified') === false) { throw $error; }
    }
    try {
        $fence->current();
        throw new RuntimeException('The uncertain write released its lease.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'active') === false) { throw $error; }
    }
    $assert(true, 'The failed write retained its lease.');
    $wpdb->query("DROP TRIGGER `{$trigger}`");
    $recovered = $coordinator->reconcile($failed['restore_id']);
    $assert($recovered['status'] === 'aborted' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'The closed unsuccessful write was not safely aborted.');
    $fence->current();
    $assert(true, 'The verified aborted write released its lease.');

    $current = RateLimitOptionStore::read();
    $target['after'] = ['exists' => true, 'value' => 123];
    $lostDesired = '';
    $lost = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use (&$lostDesired, $current): string {
        $value = $current['value'];
        $value['request_limit'] = 123;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return $lostDesired = serialize($value);
    });
    $projection = $jobs->exportRemoteProjection($lost['job_id']);
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $writer->suppress_errors(true);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($lost['job_id'], $session);
    $job = $jobs->read($lost['job_id']);
    $fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
    $journal->beginWrite($lost['restore_id']);
    GuardedCacheInvalidationSql::applyRate($writer, $table, $job['id'], $key, $current, $lostDesired);
    $writer->close();
    // Simulate request death immediately after commit, before receipt sealing.
    $assert(($journal->read($lost['restore_id'])['status'] ?? '') === 'writing', 'The simulated interruption did not leave a pending receipt.');
    $jobPath = $base . '/restore-points/guarded-option-jobs/' . $lost['job_id'] . '.job';
    if (!unlink($jobPath)) { throw new RuntimeException('Could not simulate local job loss.'); }
    try {
        $jobs->importRemoteProjection($lost['job_id'], $projection . 'x');
        throw new RuntimeException('A tampered remote job was accepted.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'A tampered remote job was accepted.') { throw $error; }
    }
    $jobs->importRemoteProjection($lost['job_id'], $projection);
    $imported = $jobs->read($lost['job_id']);
    $assert(!isset($imported['writer_session']) && isset($imported['primary_identity']), 'Remote projection did not preserve the static proof only.');
    $assert(($imported['remote_projection_only'] ?? false) === true, 'The imported job lost its unknown-outcome marker.');
    try {
        $coordinator->commit($lost['restore_id'], $current, $lostDesired, false);
        throw new RuntimeException('An imported projection was allowed to write again.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'requires positive reconciliation') === false
            && strpos($error->getMessage(), 'mutation is active') === false) { throw $error; }
    }
    $resolved = $coordinator->reconcileRemotePositive($lost['restore_id']);
    $assert($resolved['status'] === 'sealed' && RateLimitOptionStore::read()['value']['request_limit'] === 123, 'A committed interrupted write was not recovered.');
    $assert($pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($lost): bool {
        return !$registry->hasPin($lost['restore_id'], $lost['job_id']);
    }), 'The recovered write retained its pin.');

    $current = RateLimitOptionStore::read();
    $next = $current['value'];
    $next['request_limit'] = 124;
    unset($next[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])]);
    if ($next[RateLimitSettings::TARGETED_FIELD_REVISIONS] === []) { unset($next[RateLimitSettings::TARGETED_FIELD_REVISIONS]); }
    $nextRaw = serialize($next);
    $catalogBefore = $journal->catalog();
    $unbacked = $coordinator->prepareUnbacked($current, $nextRaw);
    $assert($unbacked['status'] === 'prepared' && strpos($unbacked['warning'], 'No automatic backup') !== false, 'The no-backup job did not warn.');
    $unbackedResult = $coordinator->commitUnbacked($unbacked['job_id'], $current, $nextRaw);
    $assert($unbackedResult['status'] === 'committed' && RateLimitOptionStore::read()['value']['request_limit'] === 124, 'The no-backup write failed.');
    $assert($journal->catalog() === $catalogBefore, 'The no-backup write created or changed a backup.');
    $unbackedJob = $jobs->read($unbacked['job_id']);
    $assert($unbackedJob['receipt_id'] === '' && ($unbackedJob['terminal']['outcome'] ?? '') === 'committed', 'The no-backup job did not retain verified outcome.');
    $unchanged = $coordinator->prepareUnbacked(RateLimitOptionStore::read(), $nextRaw);
    $assert($unchanged['status'] === 'unchanged' && $unchanged['job_id'] === '', 'An unchanged no-backup save created a job.');
    $current = RateLimitOptionStore::read();
    $next['request_limit'] = 125;
    $nextRaw = serialize($next);
    $interrupted = $coordinator->prepareUnbacked($current, $nextRaw);
    if ($wpdb->query("CREATE TRIGGER `{$trigger}` BEFORE INSERT ON {$tableSql} FOR EACH ROW SET NEW.option_value = NEW.option_value") === false) {
        throw new RuntimeException('Could not stage a no-backup trigger conflict.');
    }
    try {
        $coordinator->commitUnbacked($interrupted['job_id'], $current, $nextRaw);
        throw new RuntimeException('The no-backup write accepted a trigger.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'triggers cannot be verified') === false) { throw $error; }
    }
    $wpdb->query("DROP TRIGGER `{$trigger}`");
    $resolved = $coordinator->reconcileUnbacked($interrupted['job_id']);
    $assert($resolved['status'] === 'aborted' && RateLimitOptionStore::read()['value']['request_limit'] === 124, 'The interrupted no-backup write did not recover safely.');
    $assert($journal->catalog() === $catalogBefore, 'The interrupted no-backup write created a backup.');
    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 124];
    $target['after'] = ['exists' => true, 'value' => 126];
    $unknownDesired = '';
    $unknown = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use (&$unknownDesired, $current): string {
        $value = $current['value'];
        $value['request_limit'] = 126;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS] = [RateLimitSettings::targetedFieldKey(['request_limit']) => $id];
        return $unknownDesired = serialize($value);
    });
    $unknownProjection = $jobs->exportRemoteProjection($unknown['job_id']);
    $unknownJob = $jobs->read($unknown['job_id']);
    $fence->beginGuardedWrite($unknownJob['fence'], $unknownJob['id'], $unknownJob['token']);
    if (!unlink($base . '/restore-points/guarded-option-jobs/' . $unknown['job_id'] . '.job')) {
        throw new RuntimeException('Could not simulate another local job loss.');
    }
    $jobs->importRemoteProjection($unknown['job_id'], $unknownProjection);
    try {
        $coordinator->reconcileRemotePositive($unknown['restore_id']);
        throw new RuntimeException('A missing remote marker was treated as terminal.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'outcome is unknown') === false) { throw $error; }
    }
    try {
        $fence->current();
        throw new RuntimeException('The unknown remote job released its lease.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'active') === false) { throw $error; }
    }
    $assert(true, 'An absent remote marker kept the lease active.');
    // The fixture knows no writer was ever opened; production must never make this assumption.
    $fence->finishLongMutation($unknownJob['id'], $unknownJob['token'], static function (): bool { return true; });
    $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($unknown): void {
        $registry->release($unknown['restore_id'], $unknown['job_id']);
    });
    $wpdb->query($wpdb->prepare("DELETE FROM {$tableSql} WHERE option_name = %s", RateLimitSettings::OPTION_NAME));
    $before = (new RateLimitSettings([]))->all();
    $after = $before;
    $after['endpoint_profiles']['login_post']['enabled'] = true;
    $scopeResult = ExperimentalGuardedRateService::apply($before, $after, true, false, 'fixture_rate_save', $coordinator);
    $scopeReceipt = $journal->read($scopeResult['restore_id']);
    $assert($scopeResult['status'] === 'sealed' && count($scopeReceipt['targets']) === 1
        && $scopeReceipt['targets'][0]['path'] === ['endpoint_profiles', 'login_post', 'enabled']
        && $scopeReceipt['targets'][0]['option_before_exists'] === false, 'The nested missing-option scope was not targeted.');
    $written = RateLimitOptionStore::read()['value'];
    $assert(($written['endpoint_profiles']['login_post']['enabled'] ?? null) === true
        && !isset($written['request_limit']), 'The nested rate save stored unrelated defaults.');
    $before = (new RateLimitSettings($written))->all();
    $after = $before;
    $after['request_limit'] = 130;
    $catalogBefore = $journal->catalog();
    $unbackedResult = ExperimentalGuardedRateService::apply($before, $after, false, false, 'fixture_unbacked', $coordinator);
    $assert($unbackedResult['status'] === 'committed' && strpos($unbackedResult['warning'], 'No automatic backup') !== false
        && $journal->catalog() === $catalogBefore, 'The rate-only no-backup save did not honor its scope.');
    $current = RateLimitOptionStore::read();
    $assert(($current['value']['endpoint_profiles']['login_post']['enabled'] ?? null) === true
        && ($current['value']['request_limit'] ?? null) === 130, 'The rate-only no-backup save lost an unrelated field.');
    $before = (new RateLimitSettings($current['value']))->all();
    $after = $before;
    $after['request_limit'] = 131;
    try {
        ExperimentalGuardedRateService::apply($before, $after, true, true, 'fixture_remote', $coordinator);
        throw new RuntimeException('An unavailable mandatory remote backup was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'remote guarded backup is not yet available') === false) { throw $error; }
    }
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 130, 'The remote-required save changed settings.');
    $remotePrepared = ExperimentalGuardedRateService::prepareRemote($before, $after, 42, 'fixture_remote', $coordinator);
    $assert($remotePrepared['status'] === 'prepared' && $journal->isRemoteSequenceOwner($remotePrepared['restore_id'], 42)
        && RateLimitOptionStore::read()['value']['request_limit'] === 130, 'Remote preparation changed settings or lost its owner.');
    $current = RateLimitOptionStore::read();
    $loginBefore = (new RateLimitSettings($current['value']))->all();
    $loginAfter = $loginBefore;
    $loginAfter['login_failure_limit'] = 7;
    $loginResult = ExperimentalGuardedRateService::apply($loginBefore, $loginAfter, true, false, 'fixture_login_lockout', $coordinator);
    $loginReceipt = $journal->read($loginResult['restore_id']);
    $assert(($loginResult['status'] ?? '') === 'sealed' && count($loginReceipt['targets'] ?? []) === 1
        && ($loginReceipt['targets'][0]['path'] ?? null) === ['login_failure_limit'], 'The login lockout save was not field-scoped.');
    $assert((RateLimitOptionStore::read()['value']['request_limit'] ?? null) === 130, 'The login lockout save changed an unrelated rate limit.');
    echo "PASS {$count} guarded rate coordinator checks\n";
} finally {
    $wpdb->options = $oldTable;
    $wpdb->query("DROP TRIGGER IF EXISTS `{$trigger}`");
    $wpdb->query("DROP TABLE IF EXISTS {$tableSql}");
    $storage->remove();
}
