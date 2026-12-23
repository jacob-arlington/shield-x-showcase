<?php

declare(strict_types=1);

define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\ExperimentalGuardedRateChange;
use ShieldX\Maintenance\ExperimentalGuardedRateRestore;
use ShieldX\Maintenance\ExperimentalGuardedRemoteRateSequence;
use ShieldX\Maintenance\ExperimentalRemoteRecoveryClaim;
use ShieldX\Maintenance\ExperimentalTargetedDrive;
use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

final class RemoteRecoveryFakeDrive
{
    public $unavailable = false;
    public $hiddenId = '';
    public $paginate = false;
    public $pageCalls = 0;
    private $name = '';
    private $files = [];
    public function startUploadSession(int $bytes, string $name, string $folder): array
    {
        if ($this->unavailable) { return ['ok' => false]; }
        $this->name = $name;
        return ['ok' => true, 'session_url' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture'];
    }
    public function uploadSessionChunk(string $path, string $session, int $size, int $offset): array
    {
        $id = 'file-' . count($this->files);
        $this->files[$id] = ['name' => $this->name, 'body' => (string) file_get_contents($path)];
        return ['ok' => true, 'status' => 'completed', 'id' => $id, 'size' => strlen($this->files[$id]['body'])];
    }
    public function downloadFileRange(string $id, int $offset, int $size): array
    {
        $body = substr($this->files[$id]['body'], $offset, 128);
        return ['ok' => true, 'body' => $body, 'next_offset' => $offset + strlen($body)];
    }
    public function listExperimentalTargetedManifests(string $folder, string $id, string $pageToken = ''): array
    {
        if ($this->unavailable) { return ['ok' => false]; }
        $this->pageCalls++;
        $files = [];
        foreach ($this->files as $fileId => $file) {
            if ($this->hiddenId !== '' && strpos($file['name'], 't-' . $this->hiddenId . '-') === 0) { continue; }
            if ($id === '' || strpos($file['name'], 't-' . $id . '-') === 0) {
                $files[] = ['id' => $fileId, 'name' => $file['name'], 'size' => strlen($file['body'])];
            }
        }
        if (!$this->paginate) { return ['ok' => true, 'next_page_token' => '', 'files' => $files]; }
        $offset = $pageToken === '' ? 0 : (int) $pageToken;
        return ['ok' => true, 'next_page_token' => $offset + 1 < count($files) ? (string) ($offset + 1) : '', 'files' => array_slice($files, $offset, 1)];
    }
    public function duplicateLatest(string $receiptId): string
    {
        $best = null;
        $generation = 0;
        foreach ($this->files as $file) {
            if (preg_match('/^t-' . preg_quote($receiptId, '/') . '-([0-9]+)-/', $file['name'], $match) && (int) $match[1] > $generation) {
                $best = $file; $generation = (int) $match[1];
            }
        }
        if (!is_array($best)) { throw new RuntimeException('Fixture ancestor not found.'); }
        $id = 'duplicate-' . count($this->files);
        $this->files[$id] = $best;
        return $id;
    }
    public function removeFixtureFile(string $id): void { unset($this->files[$id]); }
}

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') { throw new RuntimeException('Disposable database required.'); }
$base = '/tmp/shieldx-remote-recovery-' . bin2hex(random_bytes(12));
$source = new FileStorage($base . '/source');
$copy = new FileStorage($base . '/copy');
$chain = new FileStorage($base . '/chain');
$claimStorage = new FileStorage($base . '/claim');
$ordinary = new FileStorage($base . '/ordinary');
$source->ensure();
$copy->ensure();
$chain->ensure();
$claimStorage->ensure();
$ordinary->ensure();
$oldTable = $wpdb->options;
$table = 'wp_shieldx_rem_' . bin2hex(random_bytes(8));
$key = 'remote-recovery-fixture-key';
$scope = 'remote-recovery-fixture';
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void { $count++; if (!$ok) { throw new RuntimeException($message); } };
$allow = static function (callable $callback) { return $callback(); };
$provider = new RemoteRecoveryFakeDrive();
try {
    if ($wpdb->query("CREATE TABLE `{$table}` LIKE `{$oldTable}`") === false) { throw new RuntimeException('Could not create fixture table.'); }
    $wpdb->options = $table;
    $fence = new TargetedMutationFence($source, ABSPATH, $scope, $key, ABSPATH);
    $fence->initialize();
    $journal = new TargetedOptionJournal($source, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $jobs = new GuardedWriteJob($source, ABSPATH, $scope, $key, ABSPATH);
    $pins = new ArchivePinRegistry($source, $key);
    $catalog = new TargetedReceiptCatalog($source, $key, $journal->siteIdentity());
    $coordinator = new ExperimentalGuardedRateChange($journal, $jobs, $fence, $catalog, $pins, $table, $key, static function (): bool { return true; }, $allow);
    $drive = new ExperimentalTargetedDrive($source, $journal, $catalog, $fence, $provider, $key, 'fixture-folder', $allow, $jobs);
    $expected = RateLimitOptionStore::read();
    $target = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'], 'before' => ['exists' => false],
        'after' => ['exists' => true, 'value' => 121], 'option_before_exists' => false, 'missing_parents' => [], 'request_id' => str_repeat('a', 32)];
    $desired = '';
    $prepared = $coordinator->prepare('pre_hardening_save', [$target], $expected, static function (string $id) use (&$desired): string {
        return $desired = serialize(['request_limit' => 121, RateLimitSettings::TARGETED_FIELD_REVISIONS => [RateLimitSettings::targetedFieldKey(['request_limit']) => $id]]);
    });
    $upload = $drive->startUpload($prepared['restore_id']);
    for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    $assert($upload['status'] === 'completed', 'Remote pre-change proof did not finish.');
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($prepared['job_id'], $session);
    $job = $jobs->read($prepared['job_id']);
    $fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
    $journal->beginWrite($prepared['restore_id']);

    // The new storage starts without the receipt, job or catalog, while the original fence remains active.
    $otherJournal = new TargetedOptionJournal($copy, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $otherJobs = new GuardedWriteJob($copy, ABSPATH, $scope, $key, ABSPATH);
    $otherPins = new ArchivePinRegistry($copy, $key);
    $otherCatalog = new TargetedReceiptCatalog($copy, $key, $otherJournal->siteIdentity());
    $otherDrive = new ExperimentalTargetedDrive($copy, $otherJournal, $otherCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $otherJobs);
    $download = $otherDrive->startRecoveryDownload($prepared['restore_id']);
    $download = $otherDrive->step($download['id']);
    $otherDrive = new ExperimentalTargetedDrive($copy, $otherJournal, $otherCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $otherJobs);
    for ($i = 0; $i < 1000 && $download['status'] !== 'completed'; $i++) { $download = $otherDrive->step($download['id']); }
    $assert($download['status'] === 'completed', 'Remote recovery did not resume.');
    $other = new ExperimentalGuardedRateChange($otherJournal, $otherJobs, $fence, $otherCatalog, $otherPins, $table, $key, static function (): bool { return true; }, $allow);
    $resumedSequence = new ExperimentalGuardedRemoteRateSequence($otherJournal, $otherDrive, $other);
    try {
        $resumedSequence->step($prepared['restore_id']);
        throw new RuntimeException('An absent forward commit marker was treated as proof.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'outcome is unknown') === false) { throw $error; }
    }
    $assert($fence->snapshot()['active_job_id'] === $job['id'] && !RateLimitOptionStore::read()['exists'],
        'Missing forward marker did not retain the active lease and unchanged option.');
    GuardedCacheInvalidationSql::applyRate($writer, $table, $job['id'], $key, $expected, $desired);
    $writer->close();
    $result = $resumedSequence->step($prepared['restore_id']);
    $assert(($result['outcome'] ?? '') === 'sealed' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'Committed remote-only recovery failed.');
    $assert($fence->current()['epoch'] === $job['fence']['epoch'], 'Committed recovery did not release the fence.');

    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 121];
    $target['after'] = ['exists' => true, 'value' => 122];
    $target['option_before_exists'] = true;
    $sequenceDesired = '';
    $sequencePrepared = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use (&$sequenceDesired, $current): string {
        $value = $current['value']; $value['request_limit'] = 122;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return $sequenceDesired = serialize($value);
    }, 42);
    $seenBackup = false;
    $seenSync = false;
    $testedTerminalOutage = false;
    $done = false;
    for ($i = 0; $i < 2000; $i++) {
        // Each tick reconstructs the sequencer, as separate admin requests do.
        $sequence = new ExperimentalGuardedRemoteRateSequence($journal, $drive, $coordinator);
        $step = $sequence->step($sequencePrepared['restore_id']);
        if (($step['phase'] ?? '') === 'backup') {
            $seenBackup = true;
            if (RateLimitOptionStore::read()['value']['request_limit'] !== 121) { throw new RuntimeException('A write occurred before verified backup.'); }
        }
        if (($step['phase'] ?? '') === 'sync_result') {
            $seenSync = true;
            if (!$testedTerminalOutage && ($step['outcome'] ?? '') === 'sealed') {
                $provider->unavailable = true;
                try {
                    $sequence->step($sequencePrepared['restore_id']);
                    throw new RuntimeException('A terminal upload outage was not reported.');
                } catch (RuntimeException $error) {
                    if (strpos($error->getMessage(), 'session could not be started') === false) { throw $error; }
                }
                $pending = $catalog->find($sequencePrepared['restore_id']);
                $sealedReceipt = $journal->read($sequencePrepared['restore_id']);
                if ($pending['generation'] >= $sealedReceipt['generation'] || $sealedReceipt['status'] !== 'sealed'
                    || $jobs->read($sequencePrepared['job_id'])['id'] !== $sequencePrepared['job_id']) {
                    throw new RuntimeException('A terminal upload outage lost the local recovery point.');
                }
                $provider->unavailable = false;
                $testedTerminalOutage = true;
            }
        }
        if (($step['status'] ?? '') === 'completed') { $done = true; break; }
    }
    $synced = $catalog->find($sequencePrepared['restore_id']);
    $sealed = $journal->read($sequencePrepared['restore_id']);
    $assert($done && $seenBackup && $seenSync && $testedTerminalOutage && RateLimitOptionStore::read()['value']['request_limit'] === 122, 'The remote sequence did not complete in order.');
    $assert($synced['generation'] === $sealed['generation'] && $synced['status'] === 'sealed'
        && ($synced['remote']['job_id'] ?? '') === $sequencePrepared['job_id'], 'The terminal generation was not synchronized.');

    // Pair the exact restore intent before SQL. A required remote proof blocks direct early commit.
    $restore = new ExperimentalGuardedRateRestore($journal, $jobs, $fence, $pins, $table, $key, static function (): bool { return true; }, $allow, null, $catalog);
    $beforeRestore = RateLimitOptionStore::read();
    $journal->pinRemoteRestoreSync($sequencePrepared['restore_id']);
    $restorePrepared = $restore->prepare($sequencePrepared['restore_id'], $beforeRestore, true);
    try {
        $restore->commit($sequencePrepared['restore_id'], $beforeRestore, $restorePrepared['desired_raw'], true);
        throw new RuntimeException('A restore began without a verified remote proof.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'have not been verified') === false) { throw $error; }
    }
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 122, 'Restore changed SQL before backup verification.');
    $upload = $drive->startUpload($sequencePrepared['restore_id']);
    for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    $entry = $catalog->find($sequencePrepared['restore_id']);
    $assert($upload['status'] === 'completed' && ($entry['remote']['job_id'] ?? '') === $restorePrepared['job_id'], 'The paired restore proof was not verified.');
    try {
        $restore->commit($sequencePrepared['restore_id'], $beforeRestore, $restorePrepared['desired_raw'], true, true);
        throw new RuntimeException('A restore began without its remote redo receipt.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'remote redo backup has not been verified') === false) { throw $error; }
    }
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 122, 'A restore ran without its remote redo receipt.');
    $redoUpload = $drive->startUpload($restorePrepared['redo_id']);
    for ($i = 0; $i < 1000 && $redoUpload['status'] !== 'completed'; $i++) { $redoUpload = $drive->step($redoUpload['id']); }
    // Commit the restore, then lose receipt/job/catalog while retaining independent fence and pin state.
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($restorePrepared['job_id'], $session);
    $restoreJob = $jobs->read($restorePrepared['job_id']);
    $fence->beginGuardedWrite($restoreJob['fence'], $restoreJob['id'], $restoreJob['token']);
    $journal->beginRestore($sequencePrepared['restore_id'], bin2hex(random_bytes(16)), $session);
    $restoreReceipt = $journal->read($sequencePrepared['restore_id']);
    GuardedCacheInvalidationSql::applyRate($writer, $table, $restoreJob['id'], $key,
        GuardedWriteJob::restoreWriteExpected($restoreReceipt, $beforeRestore), $restorePrepared['desired_raw'],
        GuardedWriteJob::restoreExpectedRevisions($restoreReceipt, $key));
    $writer->close();
    $claimJournal = new TargetedOptionJournal($claimStorage, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $claimJobs = new GuardedWriteJob($claimStorage, ABSPATH, $scope, $key, ABSPATH);
    $claimCatalog = new TargetedReceiptCatalog($claimStorage, $key, $claimJournal->siteIdentity());
    $claimDrive = new ExperimentalTargetedDrive($claimStorage, $claimJournal, $claimCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $claimJobs);
    $claimFactory = static function () use ($claimDrive): ExperimentalTargetedDrive { return $claimDrive; };
    $claim = new ExperimentalRemoteRecoveryClaim($claimStorage, $fence, $claimJournal, $key, $allow, $claimFactory);
    $claim->begin($sequencePrepared['restore_id'], 42);
    for ($i = 0; $i < 3000; $i++) { $claimProgress = $claim->step($sequencePrepared['restore_id'], 42); if (($claimProgress['status'] ?? '') === 'completed') { break; } }
    $assert(($claimProgress['status'] ?? '') === 'completed'
        && ($claimJournal->requireRestoreRedoPair($sequencePrepared['restore_id'], true)['restore_id'] ?? '') === $restorePrepared['redo_id']
        && $fence->snapshot()['active_job_id'] === $restorePrepared['job_id'], 'Claim failed to recover the paired redo or preserve the lease.');
    $syncOperation = substr(hash('sha256', 'shieldx-remote-restore-sync:' . $sequencePrepared['restore_id']), 0, 32);
    $otherPins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($sequencePrepared, $restorePrepared, $syncOperation): void {
        $id = $sequencePrepared['restore_id'];
        $registry->pin($id, $restorePrepared['job_id'], 'restore');
        $registry->pin($id, $id, 'restore');
        $registry->pin($id, $syncOperation, 'remote_upload');
        $registry->pin($restorePrepared['redo_id'], $restorePrepared['job_id'], 'backup');
    });
    $download = $otherDrive->startRecoveryDownload($sequencePrepared['restore_id']);
    for ($i = 0; $i < 1000 && $download['status'] !== 'completed'; $i++) { $download = $otherDrive->step($download['id']); }
    $redoDownload = $otherDrive->startPairedRedoRecoveryDownload($sequencePrepared['restore_id']);
    $sameRedoDownload = $otherDrive->startPairedRedoRecoveryDownload($sequencePrepared['restore_id']);
    $assert($redoDownload['id'] === $sameRedoDownload['id'], 'Redo recovery did not reuse its bounded checkpoint.');
    for ($i = 0; $i < 1000 && $redoDownload['status'] !== 'completed'; $i++) { $redoDownload = $otherDrive->step($redoDownload['id']); }
    $otherRestore = new ExperimentalGuardedRateRestore($otherJournal, $otherJobs, $fence, $otherPins, $table, $key, static function (): bool { return true; }, $allow, null, $otherCatalog);
    $result = $otherRestore->reconcileRemotePositive($sequencePrepared['restore_id']);
    $assert($result['status'] === 'restored' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'Committed remote-only restore recovery failed.');
    $provider->unavailable = true;
    $restoreSequence = new ExperimentalGuardedRemoteRateSequence($otherJournal, $otherDrive, $other, $otherRestore);
    try { $restoreSequence->step($sequencePrepared['restore_id']); throw new RuntimeException('A restore sync outage was not reported.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'session could not be started') === false) { throw $error; } }
    $assert($otherJournal->hasRemoteRestoreSyncPin($sequencePrepared['restore_id']), 'Restore sync outage released its pin.');
    $provider->unavailable = false;
    for ($i = 0; $i < 2000; $i++) {
        $progress = $restoreSequence->step($sequencePrepared['restore_id']);
        if (($progress['status'] ?? '') === 'completed') { break; }
    }
    $restoreEntry = $otherCatalog->find($sequencePrepared['restore_id']);
    $redoEntry = $otherCatalog->find($restorePrepared['redo_id']);
    $redoPinned = $otherPins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($restorePrepared): bool {
        return $registry->hasPin($restorePrepared['redo_id'], $restorePrepared['job_id']);
    });
    $assert(($progress['outcome'] ?? '') === 'restored' && ($restoreEntry['status'] ?? '') === 'restored' && ($redoEntry['status'] ?? '') === 'sealed'
        && !$redoPinned && !$otherJournal->hasRemoteRestoreSyncPin($sequencePrepared['restore_id']), 'Restored terminal remote sync did not complete.');

    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 121];
    $target['after'] = ['exists' => true, 'value' => 124];
    $target['option_before_exists'] = true;
    $automatic = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use ($current): string {
        $value = $current['value']; $value['request_limit'] = 124;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return serialize($value);
    }, 42);
    $automaticSequence = new ExperimentalGuardedRemoteRateSequence($journal, $drive, $coordinator, $restore);
    $provider->paginate = true;
    $uploadPageStart = $provider->pageCalls;
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($automatic['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $assert(($progress['status'] ?? '') === 'completed' && $provider->pageCalls - $uploadPageStart >= 3, 'Paginated upload verification did not complete.');
    $ordinaryJournal = new TargetedOptionJournal($ordinary, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $ordinaryJobs = new GuardedWriteJob($ordinary, ABSPATH, $scope, $key, ABSPATH);
    $ordinaryCatalog = new TargetedReceiptCatalog($ordinary, $key, $ordinaryJournal->siteIdentity());
    $ordinaryDrive = new ExperimentalTargetedDrive($ordinary, $ordinaryJournal, $ordinaryCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $ordinaryJobs);
    $downloadPages = $provider->pageCalls;
    $ordinaryDownload = $ordinaryDrive->startDownload($automatic['restore_id']);
    $ordinaryDownload = $ordinaryDrive->step($ordinaryDownload['id']);
    $ordinaryDrive = new ExperimentalTargetedDrive($ordinary, $ordinaryJournal, $ordinaryCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $ordinaryJobs);
    for ($i = 0; $i < 2000 && $ordinaryDownload['status'] !== 'completed'; $i++) { $ordinaryDownload = $ordinaryDrive->step($ordinaryDownload['id']); }
    $assert($ordinaryDownload['status'] === 'completed' && $provider->pageCalls - $downloadPages >= 4
        && $ordinaryJournal->exportReceipt($automatic['restore_id'])['generation'] === $journal->exportReceipt($automatic['restore_id'])['generation'],
        'Paginated ordinary download did not resume and verify the latest generation.');
    $provider->paginate = false;
    $journal->pinRemoteRestoreSync($automatic['restore_id']);
    $automaticRestore = $restore->prepare($automatic['restore_id'], RateLimitOptionStore::read(), true);
    $provider->unavailable = true;
    try { $automaticSequence->step($automatic['restore_id']); throw new RuntimeException('A pre-restore upload outage was not reported.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'session could not be started') === false) { throw $error; } }
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 124, 'A restore ran during pre-backup outage.');
    $provider->unavailable = false;
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($automatic['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $automaticEntry = $catalog->find($automatic['restore_id']);
    $automaticRedo = $catalog->find($automaticRestore['redo_id']);
    $assert(($progress['outcome'] ?? '') === 'restored' && ($automaticEntry['status'] ?? '') === 'restored'
        && ($automaticRedo['status'] ?? '') === 'sealed'
        && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'The guarded remote restore sequence did not finish.');
    $assert($journal->isRemoteSequenceOwner($automaticRestore['redo_id'], 42), 'The redo did not inherit its authenticated controller.');
    $current = RateLimitOptionStore::read();
    $unrelatedTarget = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['login_failure_limit'],
        'before' => array_key_exists('login_failure_limit', $current['value']) ? ['exists' => true, 'value' => $current['value']['login_failure_limit']] : ['exists' => false],
        'after' => ['exists' => true, 'value' => 17], 'option_before_exists' => true, 'missing_parents' => [], 'request_id' => str_repeat('d', 32)];
    $unrelated = $coordinator->prepare('pre_hardening_save', [$unrelatedTarget], $current, static function (string $id) use ($current): string {
        $value = $current['value']; $value['login_failure_limit'] = 17;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['login_failure_limit'])] = $id;
        return serialize($value);
    });
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($unrelated['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $journal->pinRemoteRestoreSync($automaticRestore['redo_id']);
    $redoRestore = $restore->prepare($automaticRestore['redo_id'], RateLimitOptionStore::read(), true);
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($automaticRestore['redo_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $afterRedo = RateLimitOptionStore::read()['value'];
    $assert(($progress['outcome'] ?? '') === 'restored' && $afterRedo['request_limit'] === 124 && $afterRedo['login_failure_limit'] === 17
        && ($catalog->find($redoRestore['redo_id'])['status'] ?? '') === 'sealed', 'Redo failed or changed an unrelated later field.');
    $undoCurrent = RateLimitOptionStore::read();
    $undoPrepared = $restore->prepare($redoRestore['redo_id'], $undoCurrent);
    $undoRedo = $journal->read($redoRestore['redo_id']);
    $undoUpload = $drive->startUpload($redoRestore['redo_id']);
    for ($i = 0; $i < 1000 && $undoUpload['status'] !== 'completed'; $i++) { $undoUpload = $drive->step($undoUpload['id']); }
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($undoPrepared['job_id'], $session);
    $undoJob = $jobs->read($undoPrepared['job_id']);
    $fence->beginGuardedWrite($undoJob['fence'], $undoJob['id'], $undoJob['token']);
    $journal->beginRestore($redoRestore['redo_id'], bin2hex(random_bytes(16)), $session);
    GuardedCacheInvalidationSql::applyRate($writer, $table, $undoJob['id'], $key,
        GuardedWriteJob::restoreWriteExpected($undoRedo, $undoCurrent), $undoPrepared['desired_raw'],
        GuardedWriteJob::restoreExpectedRevisions($undoRedo, $key));
    $writer->close();
    $claimJournal = new TargetedOptionJournal($claimStorage, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $claimJobs = new GuardedWriteJob($claimStorage, ABSPATH, $scope, $key, ABSPATH);
    $claimCatalog = new TargetedReceiptCatalog($claimStorage, $key, $claimJournal->siteIdentity());
    $claimDrive = new ExperimentalTargetedDrive($claimStorage, $claimJournal, $claimCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $claimJobs);
    $claimFactory = static function () use ($claimDrive): ExperimentalTargetedDrive { return $claimDrive; };
    $claim = new ExperimentalRemoteRecoveryClaim($claimStorage, $fence, $claimJournal, $key, $allow, $claimFactory);
    $claim->begin($redoRestore['redo_id'], 42);
    try { $claim->step($redoRestore['redo_id'], 43); throw new RuntimeException('Another administrator advanced the claim.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'does not belong') === false) { throw $error; } }
    $provider->paginate = true;
    $pageStart = $provider->pageCalls;
    $claimProgress = $claim->step($redoRestore['redo_id'], 42);
    $provider->unavailable = true;
    try { $claim->step($redoRestore['redo_id'], 42); throw new RuntimeException('A claim listing outage was not reported.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'listing is unavailable') === false) { throw $error; } }
    $assert($fence->snapshot()['active_job_id'] === $undoPrepared['job_id'], 'A claim listing outage released its lease.');
    $provider->unavailable = false;
    $claim = new ExperimentalRemoteRecoveryClaim($claimStorage, $fence, $claimJournal, $key, $allow, $claimFactory);
    for ($i = 0; $i < 3000 && ($claimProgress['status'] ?? '') !== 'completed'; $i++) { $claimProgress = $claim->step($redoRestore['redo_id'], 42); }
    $assert(($claimProgress['status'] ?? '') === 'completed' && $claimJournal->isRemoteSequenceOwner($redoRestore['redo_id'], 42)
        && $provider->pageCalls - $pageStart > 6 && $fence->snapshot()['active_job_id'] === $undoPrepared['job_id'], 'Claim recovery did not resume or retained the wrong lease.');
    $provider->paginate = false;
    $chainJournal = new TargetedOptionJournal($chain, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $chainJobs = new GuardedWriteJob($chain, ABSPATH, $scope, $key, ABSPATH);
    $chainPins = new ArchivePinRegistry($chain, $key);
    $chainCatalog = new TargetedReceiptCatalog($chain, $key, $chainJournal->siteIdentity());
    $chainDrive = new ExperimentalTargetedDrive($chain, $chainJournal, $chainCatalog, $fence, $provider, $key, 'fixture-folder', $allow, $chainJobs);
    $first = $chainDrive->startRecoveryDownload($redoRestore['redo_id']);
    $firstAgain = $chainDrive->startRecoveryDownload($redoRestore['redo_id']);
    $assert($first['id'] === $firstAgain['id'], 'Active receipt recovery did not reuse its checkpoint.');
    for ($i = 0; $i < 1000 && $first['status'] !== 'completed'; $i++) { $first = $chainDrive->step($first['id']); }
    $ancestors = 0;
    while ($chainJournal->missingRemoteAncestor($redoRestore['redo_id']) !== []) {
        $missing = $chainJournal->missingRemoteAncestor($redoRestore['redo_id']);
        if ($ancestors === 0) {
            $provider->hiddenId = $missing['ancestor_id'];
            try {
                $missingJob = $chainDrive->startAncestorRecoveryDownload($redoRestore['redo_id']);
                $chainDrive->step($missingJob['id']);
                throw new RuntimeException('A missing ancestor was accepted.');
            }
            catch (RuntimeException $error) { if (strpos($error->getMessage(), 'No authenticated remote receipt') === false) { throw $error; } }
            $provider->hiddenId = '';
            $assert($fence->snapshot()['active_job_id'] === $undoPrepared['job_id'], 'A missing ancestor released the guarded lease.');
        }
        $ancestor = $chainDrive->startAncestorRecoveryDownload($redoRestore['redo_id']);
        $sameAncestor = $chainDrive->startAncestorRecoveryDownload($redoRestore['redo_id']);
        if ($ancestor['id'] !== $sameAncestor['id']) { throw new RuntimeException('Ancestor recovery did not reuse its checkpoint.'); }
        if ($ancestors === 0) {
            $ancestor = $chainDrive->step($ancestor['id']);
            $duplicate = $provider->duplicateLatest($missing['ancestor_id']);
            try {
                for ($i = 0; $i < 1000 && $ancestor['status'] !== 'completed'; $i++) { $ancestor = $chainDrive->step($ancestor['id']); }
                throw new RuntimeException('Ambiguous ancestor drift was accepted.');
            } catch (RuntimeException $error) {
                if (strpos($error->getMessage(), 'Conflicting remote receipt generations') === false) { throw $error; }
            }
            $provider->removeFixtureFile($duplicate);
            $assert($fence->snapshot()['active_job_id'] === $undoPrepared['job_id'], 'Ambiguous ancestor drift released the guarded lease.');
        }
        for ($i = 0; $i < 1000 && $ancestor['status'] !== 'completed'; $i++) { $ancestor = $chainDrive->step($ancestor['id']); }
        if (++$ancestors > 3) { throw new RuntimeException('Ancestor recovery exceeded the fixture chain.'); }
    }
    $assert($ancestors === 2 && $chainJournal->remoteControllerReceiptId($redoRestore['redo_id']) === $automatic['restore_id'], 'The full authenticated ancestor chain was not recovered.');
    $chainJournal->takeOverRemoteController($redoRestore['redo_id'], 42);
    $assert($chainJournal->isRemoteSequenceOwner($redoRestore['redo_id'], 42), 'The recovered chain controller could not be authenticated.');
    $chainPins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($redoRestore, $undoPrepared): void {
        $registry->pin($redoRestore['redo_id'], $undoPrepared['job_id'], 'restore');
        $registry->pin($redoRestore['redo_id'], $redoRestore['redo_id'], 'restore');
    });
    $chainRestore = new ExperimentalGuardedRateRestore($chainJournal, $chainJobs, $fence, $chainPins, $table, $key, static function (): bool { return true; }, $allow, null, $chainCatalog);
    $chainResult = $chainRestore->reconcileRemotePositive($redoRestore['redo_id']);
    $assert($chainResult['status'] === 'restored' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'Recovered descendant restore did not reconcile.');

    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 121];
    $target['after'] = ['exists' => true, 'value' => 126];
    $abortCandidate = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use ($current): string {
        $value = $current['value']; $value['request_limit'] = 126;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return serialize($value);
    }, 42);
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($abortCandidate['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $journal->pinRemoteRestoreSync($abortCandidate['restore_id']);
    $abortedRestore = $restore->prepare($abortCandidate['restore_id'], RateLimitOptionStore::read(), true);
    foreach ([$abortCandidate['restore_id'], $abortedRestore['redo_id']] as $uploadId) {
        $upload = $drive->startUpload($uploadId);
        for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    }
    $abortResult = $restore->reconcile($abortCandidate['restore_id']);
    $assert($abortResult['status'] === 'sealed' && $journal->read($abortedRestore['redo_id'])['status'] === 'aborted'
        && RateLimitOptionStore::read()['value']['request_limit'] === 126, 'Unstarted linked restore did not abort safely.');
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($abortCandidate['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $assert(($progress['outcome'] ?? '') === 'restore_aborted' && ($catalog->find($abortedRestore['redo_id'])['status'] ?? '') === 'aborted'
        && !$journal->hasRemoteRestoreSyncPin($abortCandidate['restore_id']), 'Aborted linked restore did not synchronize safely.');
    // Return the fixture rate value before the missing-marker scenario.
    $restore->prepare($abortCandidate['restore_id'], RateLimitOptionStore::read());
    $unlinked = $journal->read($abortCandidate['restore_id']);
    $unlinkedPlan = \ShieldX\Maintenance\GuardedRateRestorePlan::build($unlinked, RateLimitOptionStore::read());
    $restore->commit($abortCandidate['restore_id'], RateLimitOptionStore::read(), $unlinkedPlan['desired_raw']);

    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 121];
    $target['after'] = ['exists' => true, 'value' => 127];
    $closedCandidate = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use ($current): string {
        $value = $current['value']; $value['request_limit'] = 127;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return serialize($value);
    }, 42);
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($closedCandidate['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $journal->pinRemoteRestoreSync($closedCandidate['restore_id']);
    $closedRestore = $restore->prepare($closedCandidate['restore_id'], RateLimitOptionStore::read(), true);
    foreach ([$closedCandidate['restore_id'], $closedRestore['redo_id']] as $uploadId) {
        $upload = $drive->startUpload($uploadId);
        for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    }
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($closedRestore['job_id'], $session);
    $closedJob = $jobs->read($closedRestore['job_id']);
    $fence->beginGuardedWrite($closedJob['fence'], $closedJob['id'], $closedJob['token']);
    $journal->beginRestore($closedCandidate['restore_id'], bin2hex(random_bytes(16)), $session);
    $writer->close();
    $closedResult = $restore->reconcile($closedCandidate['restore_id']);
    $assert($closedResult['status'] === 'sealed' && $journal->read($closedRestore['redo_id'])['status'] === 'aborted'
        && RateLimitOptionStore::read()['value']['request_limit'] === 127, 'Closed writer with no commit did not abort its linked redo.');
    for ($i = 0; $i < 2000; $i++) { $progress = $automaticSequence->step($closedCandidate['restore_id']); if (($progress['status'] ?? '') === 'completed') { break; } }
    $assert(($progress['outcome'] ?? '') === 'restore_aborted' && ($catalog->find($closedRestore['redo_id'])['status'] ?? '') === 'aborted',
        'Closed-writer abort did not synchronize its redo.');
    $restore->prepare($closedCandidate['restore_id'], RateLimitOptionStore::read());
    $unlinked = $journal->read($closedCandidate['restore_id']);
    $unlinkedPlan = \ShieldX\Maintenance\GuardedRateRestorePlan::build($unlinked, RateLimitOptionStore::read());
    $restore->commit($closedCandidate['restore_id'], RateLimitOptionStore::read(), $unlinkedPlan['desired_raw']);

    $current = RateLimitOptionStore::read();
    $target['before'] = ['exists' => true, 'value' => 121];
    $target['after'] = ['exists' => true, 'value' => 123];
    $target['option_before_exists'] = true;
    $nextDesired = '';
    $next = $coordinator->prepare('pre_hardening_save', [$target], $current, static function (string $id) use (&$nextDesired, $current): string {
        $value = $current['value']; $value['request_limit'] = 123;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return $nextDesired = serialize($value);
    });
    $upload = $drive->startUpload($next['restore_id']);
    for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    $coordinator->commit($next['restore_id'], $current, $nextDesired, true);
    $upload = $drive->startUpload($next['restore_id']);
    for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    $journal->pinRemoteRestoreSync($next['restore_id']);
    $restoreCurrent = RateLimitOptionStore::read();
    $missingRestore = $restore->prepare($next['restore_id'], $restoreCurrent, true);
    $upload = $drive->startUpload($next['restore_id']);
    for ($i = 0; $i < 1000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
    $redoUpload = $drive->startUpload($missingRestore['redo_id']);
    for ($i = 0; $i < 1000 && $redoUpload['status'] !== 'completed'; $i++) { $redoUpload = $drive->step($redoUpload['id']); }
    $writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
    $session = $writer->reserveForGuardedWrite();
    $jobs->attachWriterSession($missingRestore['job_id'], $session);
    $job = $jobs->read($missingRestore['job_id']);
    $fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
    $journal->beginRestore($next['restore_id'], bin2hex(random_bytes(16)), $session);
    $writer->close(); // No SQL commit marker exists; the imported projection cannot prove writer closure.
    $otherPins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($next, $missingRestore): void {
        $registry->pin($next['restore_id'], $missingRestore['job_id'], 'restore');
        $registry->pin($next['restore_id'], $next['restore_id'], 'restore');
        $registry->pin($missingRestore['redo_id'], $missingRestore['job_id'], 'backup');
    });
    $download = $otherDrive->startRecoveryDownload($next['restore_id']);
    for ($i = 0; $i < 1000 && $download['status'] !== 'completed'; $i++) { $download = $otherDrive->step($download['id']); }
    $redoDownload = $otherDrive->startPairedRedoRecoveryDownload($next['restore_id']);
    for ($i = 0; $i < 1000 && $redoDownload['status'] !== 'completed'; $i++) { $redoDownload = $otherDrive->step($redoDownload['id']); }
    try {
        $otherRestore->reconcileRemotePositive($next['restore_id']);
        throw new RuntimeException('An absent commit marker was treated as proof.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'outcome is unknown') === false) { throw $error; }
    }
    $snapshot = $fence->snapshot();
    $assert($snapshot['active_job_id'] === $missingRestore['job_id'] && RateLimitOptionStore::read()['value']['request_limit'] === 123, 'Missing restore marker did not remain fenced.');
    echo "PASS {$count} guarded remote-only recovery checks\n";
} finally {
    $wpdb->options = $oldTable;
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $source->remove();
    $copy->remove();
    $chain->remove();
    $claimStorage->remove();
    $ordinary->remove();
    @rmdir($base);
}
