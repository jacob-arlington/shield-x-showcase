<?php

declare(strict_types=1);

define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\ExperimentalGuardedRateChange;
use ShieldX\Maintenance\ExperimentalGuardedRateRestore;
use ShieldX\Maintenance\ExperimentalTargetedDrive;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

final class GuardedRestoreFakeDrive
{
    private $name = '';
    private $files = [];
    public function startUploadSession(int $bytes, string $name, string $folder): array
    {
        $this->name = $name;
        return ['ok' => true, 'session_url' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture'];
    }
    public function uploadSessionChunk(string $path, string $session, int $size, int $offset): array
    {
        $id = 'fake-' . count($this->files);
        $this->files[$id] = ['name' => $this->name, 'bytes' => (string) file_get_contents($path)];
        return ['ok' => true, 'status' => 'completed', 'id' => $id, 'size' => strlen($this->files[$id]['bytes'])];
    }
    public function downloadFileRange(string $id, int $offset, int $size): array
    {
        $body = substr($this->files[$id]['bytes'], $offset, 128);
        return ['ok' => true, 'body' => $body, 'next_offset' => $offset + strlen($body)];
    }
    public function listExperimentalTargetedManifests(string $folder, string $id, string $pageToken = ''): array
    {
        $files = [];
        foreach ($this->files as $fileId => $file) {
            if ($id === '' || strpos($file['name'], 't-' . $id . '-') === 0) {
                $files[] = ['id' => $fileId, 'name' => $file['name'], 'size' => strlen($file['bytes'])];
            }
        }
        return ['ok' => true, 'next_page_token' => '', 'files' => $files];
    }
}

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$base = '/tmp/shieldx-rate-restore-' . bin2hex(random_bytes(12));
$storage = new FileStorage($base);
$storage->ensure();
$oldTable = $wpdb->options;
$table = 'wp_shieldx_rest_' . bin2hex(random_bytes(8));
$key = 'guarded-restore-fixture-key';
$scope = 'guarded-restore-fixture';
$trigger = 'shieldx_rest_' . bin2hex(random_bytes(8));
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
try {
    if ($wpdb->query("CREATE TABLE `{$table}` LIKE `{$oldTable}`") === false) { throw new RuntimeException('Fixture table creation failed.'); }
    $wpdb->options = $table;
    $fence = new TargetedMutationFence($storage, ABSPATH, $scope, $key, ABSPATH);
    $fence->initialize();
    $journal = new TargetedOptionJournal($storage, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key, ABSPATH);
    $pins = new ArchivePinRegistry($storage, $key);
    $catalog = new TargetedReceiptCatalog($storage, $key, $journal->siteIdentity());
    $allow = static function (callable $callback) { return $callback(); };
    $drive = new ExperimentalTargetedDrive($storage, $journal, $catalog, $fence, new GuardedRestoreFakeDrive(), $key, 'fixture-folder', $allow, $jobs);
    $change = new ExperimentalGuardedRateChange($journal, $jobs, $fence, $catalog, $pins, $table, $key, static function (): bool { return true; }, $allow);
    $restore = new ExperimentalGuardedRateRestore($journal, $jobs, $fence, $pins, $table, $key, static function (): bool { return true; }, $allow);
    $create = static function (bool $remote = false) use ($change, $drive): array {
        $current = RateLimitOptionStore::read();
        $target = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'], 'before' => ['exists' => false],
            'after' => ['exists' => true, 'value' => 121], 'option_before_exists' => false, 'missing_parents' => [], 'request_id' => str_repeat('a', 32)];
        $desired = '';
        $prepared = $change->prepare('pre_hardening_save', [$target], $current, static function (string $id) use (&$desired): string {
            return $desired = serialize(['request_limit' => 121, RateLimitSettings::TARGETED_FIELD_REVISIONS => [RateLimitSettings::targetedFieldKey(['request_limit']) => $id]]);
        });
        if ($remote) {
            $upload = $drive->startUpload($prepared['restore_id']);
            for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
            if ($upload['status'] !== 'completed') { throw new RuntimeException('The remote backup did not finish.'); }
        }
        if ($change->commit($prepared['restore_id'], $current, $desired, $remote)['status'] !== 'sealed') { throw new RuntimeException('Fixture change did not seal.'); }
        return $prepared;
    };

    $first = $create(true);
    $revisionName = '_shieldx_rate_rev_' . RateLimitSettings::targetedFieldKey(['request_limit']);
    $revision = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$table}` WHERE option_name = %s", $revisionName));
    $assert(is_string($revision) && strpos($revision, $first['job_id'] . ':') === 0, 'Guarded change did not atomically publish field provenance.');
    $current = RateLimitOptionStore::read();
    $updated = $current['value'];
    $updated['unrelated'] = 'preserve later change';
    if (!RateLimitOptionStore::compareAndSwap($current, ['exists' => true, 'value' => $updated])) { throw new RuntimeException('Could not stage unrelated edit.'); }
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($first['restore_id'], $current);
    $assert(is_string($prepared['desired_raw']), 'Unrelated data incorrectly caused option deletion.');
    $assert(!isset($prepared['redo_id']) && !isset($journal->read($first['restore_id'])['restore_redo']),
        'A restore with automatic backup disabled created a redo backup.');
    $result = $restore->commit($first['restore_id'], $current, $prepared['desired_raw']);
    $after = RateLimitOptionStore::read();
    $assert($result['status'] === 'restored' && $after['value'] === ['unrelated' => 'preserve later change'], 'Restore failed to preserve unrelated fields.');
    $assert($pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($first, $prepared): bool {
        return !$locked->hasPin($first['restore_id'], $first['restore_id']) && !$locked->hasPin($first['restore_id'], $prepared['job_id']);
    }), 'A completed restore retained pins.');
    $current = RateLimitOptionStore::read();
    if (!RateLimitOptionStore::compareAndSwap($current, ['exists' => false, 'value' => null])) { throw new RuntimeException('Could not reset fixture option.'); }
    $second = $create();
    $wpdb->query($wpdb->prepare("UPDATE `{$table}` SET autoload = %s WHERE option_name = %s", 'yes', RateLimitSettings::OPTION_NAME));
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($second['restore_id'], $current, true);
    $assert($prepared['desired_raw'] === null, 'An originally missing option was not planned for removal.');
    $result = $restore->commit($second['restore_id'], $current, null, false, true);
    $assert($result['status'] === 'restored' && !RateLimitOptionStore::read()['exists'], 'The originally missing option was not restored to absence.');
    $revision = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$table}` WHERE option_name = %s", $revisionName));
    $assert(is_string($revision) && strpos($revision, $prepared['job_id'] . ':') === 0,
        'Field provenance was lost when the rate option was deleted.');
    $redoId = $prepared['redo_id'];
    $assert($journal->read($redoId)['status'] === 'sealed', 'The scoped redo backup was not sealed after the restore.');
    $redoCurrent = RateLimitOptionStore::read();
    $redo = $restore->prepare($redoId, $redoCurrent);
    $redoResult = $restore->commit($redoId, $redoCurrent, $redo['desired_raw']);
    $redoAfter = RateLimitOptionStore::read();
    $assert($redoResult['status'] === 'restored' && $redoAfter['value']['request_limit'] === 121
        && $redoAfter['autoload'] === $current['autoload'], 'Redo did not restore the deleted option and its autoload state.');
    if (!RateLimitOptionStore::compareAndSwap($redoAfter, ['exists' => false, 'value' => null])) { throw new RuntimeException('Could not reset the redo fixture option.'); }

    $third = $create();
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($third['restore_id'], $current);
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($prepared['job_id'], $session);
    $job = $jobs->read($prepared['job_id']);
    $fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
    $journal->beginRestore($third['restore_id'], str_repeat('b', 32), $session);
    GuardedCacheInvalidationSql::applyRateDelete($writer, $table, $job['id'], $key, $current);
    $writer->close();
    $assert($journal->read($third['restore_id'])['status'] === 'restore_writing', 'The simulated interruption was not retained.');
    $result = $restore->reconcile($third['restore_id']);
    $assert($result['status'] === 'restored' && !RateLimitOptionStore::read()['exists'], 'A committed interrupted restore was not reconciled.');

    $fourth = $create();
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($fourth['restore_id'], $current);
    if ($wpdb->query("CREATE TRIGGER `{$trigger}` BEFORE INSERT ON `{$table}` FOR EACH ROW SET NEW.option_value = NEW.option_value") === false) {
        throw new RuntimeException('Could not create the fixture trigger.');
    }
    try {
        $restore->commit($fourth['restore_id'], $current, $prepared['desired_raw']);
        throw new RuntimeException('A restore accepted an unsafe database trigger.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'triggers cannot be verified') === false) { throw $error; }
    }
    try {
        $fence->current();
        throw new RuntimeException('The uncertain restore released its fence.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'active') === false) { throw $error; }
    }
    $wpdb->query("DROP TRIGGER `{$trigger}`");
    $result = $restore->reconcile($fourth['restore_id']);
    $assert($result['status'] === 'sealed' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'A failed restore was not safely cancelled.');
    $assert(!isset($journal->read($fourth['restore_id'])['restore_job']), 'A failed restore left its job binding.');
    $current = RateLimitOptionStore::read();
    $settings = new RateLimitSettings($current['value']);
    $firstParty = $settings->all();
    $firstParty['request_limit'] = 122;
    try {
        $settings->save($firstParty);
        throw new RuntimeException('An uncoordinated first-party rate write succeeded.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'no matching guarded owner') === false) { throw $error; }
    }
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 121, 'An unowned first-party write changed the protected field.');
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($fourth['restore_id'], $current);
    $interleaved = $current['value'];
    $interleaved['later'] = 'concurrent';
    if (!RateLimitOptionStore::compareAndSwap($current, ['exists' => true, 'value' => $interleaved])) { throw new RuntimeException('Could not stage a concurrent edit.'); }
    try {
        $restore->commit($fourth['restore_id'], $current, $prepared['desired_raw']);
        throw new RuntimeException('A stale restore overwrote a concurrent edit.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed while preparing') === false) { throw $error; }
    }
    $result = $restore->reconcile($fourth['restore_id']);
    $latest = RateLimitOptionStore::read();
    $assert($result['status'] === 'sealed' && $latest['value']['later'] === 'concurrent', 'The concurrent edit was not preserved.');
    $retry = $restore->prepare($fourth['restore_id'], $latest);
    $result = $restore->commit($fourth['restore_id'], $latest, $retry['desired_raw']);
    $latest = RateLimitOptionStore::read();
    $assert($result['status'] === 'restored' && $latest['value']['later'] === 'concurrent', 'The retried restore lost an unrelated edit.');
    if (!RateLimitOptionStore::compareAndSwap($latest, ['exists' => false, 'value' => null])) { throw new RuntimeException('Could not reset fixture option.'); }
    $fifth = $create();
    $current = RateLimitOptionStore::read();
    $unstarted = $restore->prepare($fifth['restore_id'], $current);
    $result = $restore->reconcile($fifth['restore_id']);
    $assert($result['status'] === 'sealed' && !isset($journal->read($fifth['restore_id'])['restore_job'])
        && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'An unstarted restore was not safely cancelled.');
    $retry = $restore->prepare($fifth['restore_id'], RateLimitOptionStore::read());
    $assert($retry['job_id'] !== $unstarted['job_id'], 'The unstarted restore could not be retried.');
    $assert($restore->commit($fifth['restore_id'], RateLimitOptionStore::read(), $retry['desired_raw'])['status'] === 'restored', 'The unstarted restore retry failed.');
    $fieldKey = RateLimitSettings::targetedFieldKey(['request_limit']);
    $expectedRevision = GuardedCacheInvalidationSql::fieldRevisionValue($fieldKey, $retry['job_id'], $key);
    $current = RateLimitOptionStore::read();
    $unrelatedRaw = serialize(['unrelated' => 'later']);
    $unrelatedJob = $change->prepareUnbacked($current, $unrelatedRaw);
    $change->commitUnbacked($unrelatedJob['job_id'], $current, $unrelatedRaw);
    $actualRevision = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM `{$table}` WHERE option_name = %s", $revisionName));
    $assert($actualRevision === $expectedRevision, 'An unrelated field change invalidated the protected field provenance.');
    $otherJob = 'job-20261201-010203-' . str_repeat('d', 32);
    $otherRevision = GuardedCacheInvalidationSql::fieldRevisionValue($fieldKey, $otherJob, $key);
    $wpdb->query($wpdb->prepare("UPDATE `{$table}` SET option_value = %s WHERE option_name = %s", $otherRevision, $revisionName));
    $current = RateLimitOptionStore::read();
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $writer->reserveForGuardedWrite();
    try {
        GuardedCacheInvalidationSql::applyRate($writer, $table, 'job-20261201-010204-' . str_repeat('e', 32), $key,
            $current, serialize(['unrelated' => 'overwrite']), [$fieldKey => $expectedRevision]);
        throw new RuntimeException('A stale external field revision was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'field changed') === false) { throw $error; }
    } finally { $writer->close(); }
    $assert(RateLimitOptionStore::read()['value']['unrelated'] === 'later', 'A stale revision partially changed the option.');
    $latest = RateLimitOptionStore::read();
    if (!RateLimitOptionStore::compareAndSwap($latest, ['exists' => false, 'value' => null])) { throw new RuntimeException('Could not reset before redo conflict cases.'); }
    $sixth = $create();
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($sixth['restore_id'], $current, true);
    $restore->commit($sixth['restore_id'], $current, $prepared['desired_raw'], false, true);
    $current = RateLimitOptionStore::read();
    $laterRaw = serialize(['unrelated' => 'preserve']);
    $unrelatedJob = $change->prepareUnbacked($current, $laterRaw);
    $change->commitUnbacked($unrelatedJob['job_id'], $current, $laterRaw);
    $current = RateLimitOptionStore::read();
    $redo = $restore->prepare($prepared['redo_id'], $current);
    $restore->commit($prepared['redo_id'], $current, $redo['desired_raw']);
    $afterRedo = RateLimitOptionStore::read();
    $assert($afterRedo['value']['request_limit'] === 121 && $afterRedo['value']['unrelated'] === 'preserve',
        'Redo did not preserve an unrelated later change.');
    if (!RateLimitOptionStore::compareAndSwap($afterRedo, ['exists' => false, 'value' => null])) { throw new RuntimeException('Could not reset before redo ABA case.'); }
    $seventh = $create();
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($seventh['restore_id'], $current, true);
    $restore->commit($seventh['restore_id'], $current, $prepared['desired_raw'], false, true);
    $current = RateLimitOptionStore::read();
    $added = serialize(['request_limit' => 999, 'unrelated' => 'preserve']);
    $changeJob = $change->prepareUnbacked($current, $added);
    $change->commitUnbacked($changeJob['job_id'], $current, $added);
    $current = RateLimitOptionStore::read();
    $removed = serialize(['unrelated' => 'preserve']);
    $changeJob = $change->prepareUnbacked($current, $removed);
    $change->commitUnbacked($changeJob['job_id'], $current, $removed);
    $current = RateLimitOptionStore::read();
    $redo = $restore->prepare($prepared['redo_id'], $current);
    try {
        $restore->commit($prepared['redo_id'], $current, $redo['desired_raw']);
        throw new RuntimeException('A same-field ABA change was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'field changed') === false) { throw $error; }
    }
    $restore->reconcile($prepared['redo_id']);
    $afterConflict = RateLimitOptionStore::read();
    $assert($afterConflict['value'] === ['unrelated' => 'preserve'], 'A conflicting redo partially changed the option.');
    if (!RateLimitOptionStore::compareAndSwap($afterConflict, ['exists' => false, 'value' => null])) { throw new RuntimeException('Could not reset before interrupted redo case.'); }
    $eighth = $create();
    $current = RateLimitOptionStore::read();
    $prepared = $restore->prepare($eighth['restore_id'], $current, true);
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($prepared['job_id'], $session);
    $job = $jobs->read($prepared['job_id']);
    $fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
    $journal->beginRestore($eighth['restore_id'], str_repeat('f', 32), $session);
    GuardedCacheInvalidationSql::applyRateDelete($writer, $table, $job['id'], $key, $current);
    $writer->close();
    $assert($journal->read($prepared['redo_id'])['status'] === 'prepared', 'The interrupted redo receipt was unexpectedly sealed.');
    $result = $restore->reconcile($eighth['restore_id']);
    $assert($result['status'] === 'restored' && $journal->read($prepared['redo_id'])['status'] === 'sealed'
        && !RateLimitOptionStore::read()['exists'], 'A committed interrupted restore did not seal its redo backup.');
    $fence->current();
    echo "PASS {$count} guarded rate restore checks\n";
} finally {
    $wpdb->options = $oldTable;
    $wpdb->query("DROP TRIGGER IF EXISTS `{$trigger}`");
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $storage->remove();
}
