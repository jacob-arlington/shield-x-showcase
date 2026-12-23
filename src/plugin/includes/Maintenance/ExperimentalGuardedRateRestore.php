<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitOptionStore;

defined('ABSPATH') || exit;

/** Development-only, independently verified restoration of one rate receipt. */
final class ExperimentalGuardedRateRestore
{
    private $journal;
    private $jobs;
    private $fence;
    private $pins;
    private $table;
    private $key;
    private $environment;
    private $quarantine;
    private $connection;
    private $catalog;

    public function __construct(TargetedOptionJournal $journal, GuardedWriteJob $jobs, TargetedMutationFence $fence,
        ArchivePinRegistry $pins, string $table, string $key, callable $environment, ?callable $quarantine = null, ?callable $connection = null,
        ?TargetedReceiptCatalog $catalog = null)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') !== true
            || preg_match('/^[A-Za-z0-9_]{1,64}$/D', $table) !== 1 || $key === '') {
            throw new \RuntimeException('The guarded rate restore is unavailable.');
        }
        $this->journal = $journal;
        $this->jobs = $jobs;
        $this->fence = $fence;
        $this->pins = $pins;
        $this->table = $table;
        $this->key = $key;
        $this->environment = $environment;
        $this->quarantine = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        $this->catalog = $catalog;
        $this->connection = $connection ?: static function (): TargetedWriteConnection {
            if (!defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_NAME') || !defined('DB_HOST')
                || stripos((string) DB_HOST, 'p:') === 0) {
                throw new \RuntimeException('A dedicated restore connection is unavailable.');
            }
            return new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        };
    }

    /** @param array<string,mixed> $current @return array{status:string,job_id:string,desired_raw:?string} */
    public function prepare(string $id, array $current, bool $automaticBackup = false): array
    {
        return ($this->quarantine)(function () use ($id, $current, $automaticBackup): array {
            $this->requireEnvironment();
            $fence = $this->fence->current();
            return $this->fence->withGuard($fence, function () use ($id, $current, $fence, $automaticBackup): array {
                $prepared = $this->journal->withOperationLock($id, function () use ($id, $current, $fence): array {
                    $receipt = $this->journal->read($id);
                    if (($receipt['fence'] ?? null) !== $fence || isset($receipt['restore_job'])) {
                        throw new \RuntimeException('The restore point is invalidated or already has a pending restore.');
                    }
                    $desired = GuardedRateRestorePlan::build($receipt, $current)['desired_raw'];
                    $revisions = GuardedWriteJob::restoreExpectedRevisions($receipt, $this->key);
                    $writeCurrent = GuardedWriteJob::restoreWriteExpected($receipt, $current);
                    $digest = $desired === null
                        ? GuardedCacheInvalidationSql::rateDeleteIntentDigest($this->table, $writeCurrent, $this->key, $revisions)
                        : GuardedCacheInvalidationSql::rateIntentDigest($this->table, $writeCurrent, $desired, $this->key, $revisions);
                    $job = $this->jobs->prepareRateRestore($fence, $id, $digest);
                    $marker = $desired === null
                        ? GuardedCacheInvalidationSql::rateDeleteCommitMarker($this->table, $job['id'], $this->key, $writeCurrent, $revisions)
                        : GuardedCacheInvalidationSql::rateCommitMarker($this->table, $job['id'], $this->key, $writeCurrent, $desired, $revisions);
                    $this->jobs->attachCommitMarker($job['id'], $marker);
                    $probe = ($this->connection)();
                    if (!$probe instanceof TargetedWriteConnection) { throw new \RuntimeException('A database identity probe is unavailable.'); }
                    try {
                        $this->jobs->attachPrimaryIdentity($job['id'], $probe->reserveForGuardedWrite());
                    } finally { $probe->close(); }
                    $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $job): void {
                        $this->journal->requireNotReservedForRemoteTombstone($id);
                        $pins->pin($id, $job['id'], 'restore');
                    });
                    $this->journal->bindRestoreJob($id, $job['id'], $digest);
                    GuardedWriteJob::assertRateRestoreBinding($this->jobs->read($job['id']), $this->journal->read($id), $this->table, $current, $desired, $this->key);
                    return ['status' => 'prepared', 'job_id' => $job['id'], 'desired_raw' => $desired];
                });
                if (!$automaticBackup) { return $prepared; }
                $original = $this->journal->read($id);
                $job = $this->jobs->read($prepared['job_id']);
                $targets = [];
                foreach ($original['targets'] as $target) {
                    $targets[] = ['option' => $target['option'], 'path' => $target['path'],
                        'before' => $target['after'], 'after' => $target['before'],
                        'option_before_exists' => $current['exists'], 'missing_parents' => [],
                        'option_before_autoload' => $current['autoload']];
                }
                $redoId = $this->journal->create('pre_restore_redo', $targets, $fence);
                $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($redoId, $job): void {
                    $this->journal->requireNotReservedForRemoteTombstone($redoId);
                    $pins->pin($redoId, $job['id'], 'backup');
                });
                // The journal takes both receipt-operation locks in sorted order.
                $this->journal->bindRestoreRedo($id, $redoId, $job['id'], $job['intent_digest']);
                $this->journal->requireRestoreRedoPair($id);
                $prepared['redo_id'] = $redoId;
                return $prepared;
            });
        });
    }

    /** @param array<string,mixed> $current @return array{status:string,restore_id:string} */
    public function commit(string $id, array $current, ?string $desired, bool $remoteRequired = false, bool $automaticBackup = false): array
    {
        return ($this->quarantine)(function () use ($id, $current, $desired, $remoteRequired, $automaticBackup): array {
            $this->requireEnvironment();
            $export = $remoteRequired ? $this->journal->exportReceipt($id) : [];
            $initial = $this->journal->read($id);
            $redoId = $initial['restore_redo']['id'] ?? '';
            $redoExport = $remoteRequired && is_string($redoId) && $redoId !== '' ? $this->journal->exportReceipt($redoId) : [];
            $result = $this->journal->withOperationLock($id, function () use ($id, $current, $desired, $remoteRequired, $automaticBackup, $export, $redoExport): array {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['restore_job']['id'] ?? '';
                if (!is_string($jobId) || $jobId === '') { throw new \RuntimeException('The guarded restore job is unavailable.'); }
                $this->requirePin($id, $jobId);
                $job = $this->jobs->read($jobId);
                if (!empty($job['remote_projection_only']) || isset($job['terminal'])) {
                    throw new \RuntimeException('An imported restore job requires positive reconciliation before any new write.');
                }
                GuardedWriteJob::assertRateRestoreBinding($job, $receipt, $this->table, $current, $desired, $this->key);
                $this->requireRemote($id, $receipt, $job, $export, $remoteRequired);
                if ($automaticBackup || isset($receipt['restore_redo'])) {
                    $redo = $this->journal->requireRestoreRedoPair($id);
                    $this->requirePin($redo['restore_id'], $jobId);
                    $this->requireRemoteRedo($redo, $redoExport, $remoteRequired);
                }
                $writer = ($this->connection)();
                if (!$writer instanceof TargetedWriteConnection) { throw new \RuntimeException('A dedicated restore connection is unavailable.'); }
                try {
                    $session = $writer->reserveForGuardedWrite();
                    $this->jobs->attachWriterSession($jobId, $session);
                    $job = $this->jobs->read($jobId);
                    GuardedWriteJob::assertRateRestoreBinding($job, $receipt, $this->table, $current, $desired, $this->key);
                    $this->fence->beginGuardedWrite($job['fence'], $jobId, $job['token']);
                    $this->journal->beginRestore($id, bin2hex(random_bytes(16)), $session);
                    $revisions = GuardedWriteJob::restoreExpectedRevisions($receipt, $this->key);
                    $writeCurrent = GuardedWriteJob::restoreWriteExpected($receipt, $current);
                    if ($desired === null) {
                        GuardedCacheInvalidationSql::applyRateDelete($writer, $this->table, $jobId, $this->key, $writeCurrent, $revisions);
                    } else {
                        GuardedCacheInvalidationSql::applyRate($writer, $this->table, $jobId, $this->key, $writeCurrent, $desired, $revisions);
                    }
                } finally {
                    $writer->close();
                }
                return $this->finish($id, $job, $this->journal->read($id), $remoteRequired);
            });
            return $this->finalizeAbortedRedo($id, $result);
        });
    }

    private function requireRemoteRedo(array $redo, array $export, bool $required): void
    {
        if (!$required) { return; }
        $entry = $this->catalog ? $this->catalog->find($redo['restore_id']) : [];
        if ($entry === [] || !empty($entry['tombstone']) || ($redo['generation'] ?? null) !== ($export['generation'] ?? null)
            || ($entry['generation'] ?? null) !== ($export['generation'] ?? null)
            || ($entry['receipt_sha256'] ?? null) !== ($export['sha256'] ?? null)
            || ($entry['remote']['sha256'] ?? null) !== ($export['sha256'] ?? null)
            || ($entry['remote']['bytes'] ?? null) !== strlen((string) ($export['receipt'] ?? '')) || empty($entry['remote']['file_id'])) {
            throw new \RuntimeException('The required remote redo backup has not been verified.');
        }
    }

    /** @param array<string,mixed> $receipt @param array<string,mixed> $job @param array<string,mixed> $export */
    private function requireRemote(string $id, array $receipt, array $job, array $export, bool $required): void
    {
        if (!$required) { return; }
        $entry = $this->catalog ? $this->catalog->find($id) : [];
        if (($receipt['generation'] ?? null) !== ($export['generation'] ?? null)
            || $entry === [] || !empty($entry['tombstone']) || ($entry['generation'] ?? null) !== $export['generation']
            || ($entry['receipt_sha256'] ?? null) !== $export['sha256']
            || ($entry['remote']['sha256'] ?? null) !== $export['sha256']
            || ($entry['remote']['bytes'] ?? null) !== strlen($export['receipt']) || empty($entry['remote']['file_id'])
            || !GuardedWriteJob::matchesVerifiedRemote($job, $entry)) {
            throw new \RuntimeException('The required remote restore receipt and job have not been verified.');
        }
    }

    /** @return array{status:string,restore_id:string} */
    public function reconcile(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
            $this->requireEnvironment();
            $result = $this->journal->withOperationLock($id, function () use ($id): array {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['restore_job']['id'] ?? '';
                if (!is_string($jobId) || $jobId === '') { throw new \RuntimeException('The guarded restore job is unavailable.'); }
                $this->requirePin($id, $jobId);
                $job = $this->jobs->read($jobId);
                if (!isset($job['writer_session'])) {
                    if (!empty($job['remote_projection_only'])) {
                        throw new \RuntimeException('The imported restore outcome is unknown; positive reconciliation is required.');
                    }
                    if (($receipt['status'] ?? '') !== 'sealed' || ($job['phase'] ?? '') !== 'restore'
                        || ($job['receipt_id'] ?? null) !== $id || ($receipt['fence'] ?? null) !== ($job['fence'] ?? null)
                        || ($receipt['restore_job'] ?? null) !== ['id' => $jobId, 'intent_digest' => ($job['intent_digest'] ?? null)]) {
                        throw new \RuntimeException('The unstarted restore cannot be verified.');
                    }
                    // No SQL can begin before the session identity is durably attached.
                    return $this->fence->withGuard($job['fence'], function () use ($id, $jobId, $job, $receipt): array {
                        if (isset($receipt['restore_redo'])) {
                            $this->jobs->markTerminal($jobId, 'aborted');
                            return ['status' => 'abort_cleanup', 'restore_id' => $id, 'job' => $job];
                        }
                        $this->journal->clearRestoreJob($id, $jobId);
                        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $jobId): void {
                            $pins->release($id, $jobId);
                        });
                        return ['status' => 'sealed', 'restore_id' => $id];
                    });
                }
                GuardedWriteJob::assertRestoreRecoveryBinding($job, $receipt);
                $this->fence->beginGuardedWrite($job['fence'], $jobId, $job['token']);
                return $this->finish($id, $job, $receipt);
            });
            return $this->finalizeAbortedRedo($id, $result);
        });
    }

    /** A remote-only projection cannot establish that SQL has not started. */
    public function hasStartedWriter(string $id): bool
    {
        return ($this->quarantine)(function () use ($id): bool {
            $this->requireEnvironment();
            return $this->journal->withOperationLock($id, function () use ($id): bool {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['restore_job']['id'] ?? '';
                if (!is_string($jobId) || $jobId === '') { throw new \RuntimeException('The guarded restore job is unavailable.'); }
                $job = $this->jobs->read($jobId);
                GuardedWriteJob::assertRestoreProjectionBinding($job, $receipt);
                if (!empty($job['remote_projection_only'])) {
                    throw new \RuntimeException('The remote restore outcome is unknown and requires positive reconciliation.');
                }
                return isset($job['writer_session']);
            });
        });
    }

    /** Recover only a positively proven committed restore after local session loss. */
    public function reconcileRemotePositive(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
            $this->requireEnvironment();
            return $this->journal->withOperationLock($id, function () use ($id): array {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['restore_job']['id'] ?? '';
                if (!is_string($jobId) || $jobId === '') { throw new \RuntimeException('The guarded restore job is unavailable.'); }
                $job = $this->jobs->read($jobId);
                GuardedWriteJob::assertRestoreProjectionBinding($job, $receipt);
                $redo = isset($receipt['restore_redo']) ? $this->journal->requireRestoreRedoPair($id, true) : null;
                $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $jobId, $receipt): void {
                    $this->journal->requireNotReservedForRemoteTombstone($id);
                    $pins->pin($id, $jobId, 'restore');
                    if (($receipt['status'] ?? '') !== 'restored') { $pins->pin($id, $id, 'restore'); }
                });
                if (is_array($redo)) {
                    $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($redo, $jobId): void {
                        $this->journal->requireNotReservedForRemoteTombstone($redo['restore_id']);
                        $pins->pin($redo['restore_id'], $jobId, 'backup');
                    });
                }
                $this->fence->beginGuardedWrite($job['fence'], $jobId, $job['token']);
                $proof = static function () use ($job): bool {
                    return RateLimitOptionStore::committedProjectionMarkerExists($job['primary_identity'], $job['commit_marker']);
                };
                if (!$proof()) { throw new \RuntimeException('The remote restore outcome is unknown; its lease remains active.'); }
                RateLimitOptionStore::invalidateCommittedWrite();
                $this->sealRedoIfNeeded($id, $job);
                if (($receipt['status'] ?? '') === 'sealed') {
                    $this->journal->markRestoreCommittedByProjection($id, $jobId, $job['intent_digest'], $proof);
                } elseif (($receipt['status'] ?? '') !== 'restored') {
                    $this->journal->markRestored($id);
                }
                $this->fence->finishLongMutation($jobId, $job['token'], function () use ($id): bool {
                    return ($this->journal->read($id)['status'] ?? '') === 'restored';
                });
                $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $jobId): void {
                    $pins->release($id, $jobId);
                });
                return ['status' => 'restored', 'restore_id' => $id];
            });
        });
    }

    /** @param array<string,mixed> $job @param array<string,mixed> $receipt @return array{status:string,restore_id:string} */
    private function finish(string $id, array $job, array $receipt, bool $remoteRequired = false): array
    {
        GuardedWriteJob::assertRestoreRecoveryBinding($job, $receipt);
        $committed = RateLimitOptionStore::committedMarkerExists($job['writer_session'], $job['commit_marker']);
        if (!$committed) {
            $proof = RateLimitOptionStore::readCommittedIndependent($job['writer_session']);
            if (empty($proof['writer_closed'])) { throw new \RuntimeException('The guarded restore is still active or its outcome is unknown.'); }
            $committed = RateLimitOptionStore::committedMarkerExists($job['writer_session'], $job['commit_marker']);
        }
        if ($committed) {
            if (($receipt['status'] ?? '') === 'sealed') { throw new \RuntimeException('The restore state conflicts with the committed marker.'); }
            RateLimitOptionStore::invalidateCommittedWrite();
            $this->sealRedoIfNeeded($id, $job);
            if (($receipt['status'] ?? '') !== 'restored') { $this->journal->markRestored($id); }
            $status = 'restored';
        } else {
            if (($receipt['status'] ?? '') === 'restored') { throw new \RuntimeException('The restore state conflicts with the absent marker.'); }
            if (($receipt['status'] ?? '') !== 'sealed') { $this->journal->cancelRestore($id); }
            $this->jobs->markTerminal($job['id'], 'aborted');
            $status = 'sealed';
        }
        $this->fence->finishLongMutation($job['id'], $job['token'], function () use ($id, $status): bool {
            return ($this->journal->read($id)['status'] ?? '') === $status;
        });
        if ($status === 'sealed' && isset($receipt['restore_redo'])) {
            return ['status' => 'abort_cleanup', 'restore_id' => $id, 'job' => $job];
        }
        if ($status === 'sealed') { $this->journal->clearRestoreJob($id, $job['id']); }
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $job): void {
            $pins->release($id, $job['id']);
        });
        if ($status === 'restored' && isset($receipt['restore_redo']) && !$remoteRequired && $this->journal->remoteControllerReceiptId($id) === '') {
            $this->journal->releaseRestoreRedoPin($id);
        }
        return ['status' => $status, 'restore_id' => $id];
    }

    /** Finish a known-aborted linked restore after releasing its original operation lock. */
    private function finalizeAbortedRedo(string $id, array $result): array
    {
        if (($result['status'] ?? '') !== 'abort_cleanup') { return $result; }
        $job = $result['job'] ?? null;
        if (!is_array($job) || !is_string($job['id'] ?? null) || !is_string($job['intent_digest'] ?? null)
            || !is_array($job['fence'] ?? null)) { throw new \RuntimeException('The aborted restore job is unavailable.'); }
        $durableJob = $this->jobs->read($job['id']);
        if (($durableJob['terminal']['outcome'] ?? null) !== 'aborted') { throw new \RuntimeException('The restore abort has not been verified.'); }
        $receipt = $this->journal->read($id);
        $redoId = $receipt['restore_redo']['id'] ?? $receipt['aborted_redo']['id'] ?? '';
        if (!is_string($redoId) || $redoId === '') { throw new \RuntimeException('The aborted redo is unavailable.'); }
        $this->fence->withGuard($job['fence'], function () use ($id, $redoId, $job): void {
            $this->journal->abortRestoreRedoPair($id, $redoId, $job['id'], $job['intent_digest']);
        });
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $job): void {
            if ($pins->hasPin($id, $job['id'])) { $pins->release($id, $job['id']); }
        });
        if ($this->journal->remoteControllerReceiptId($id) === '') { $this->journal->releaseAbortedRedoPin($id); }
        return ['status' => 'sealed', 'restore_id' => $id];
    }

    private function sealRedoIfNeeded(string $id, array $job): void
    {
        $original = $this->journal->read($id);
        if (!isset($original['restore_redo'])) { return; }
        $redo = $this->journal->requireRestoreRedoPair($id, true);
        $this->requirePin($redo['restore_id'], $job['id']);
        if (($redo['status'] ?? '') === 'prepared') {
            $observed = array_map(static function (array $target): array { return $target['after']; }, $redo['targets']);
            $this->journal->seal($redo['restore_id'], $observed);
        } elseif (($redo['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('The redo backup state is invalid.');
        }
    }

    private function requireEnvironment(): void
    {
        if (($this->environment)() !== true) { throw new \RuntimeException('The guarded restore environment cannot be proven safe.'); }
    }

    private function requirePin(string $id, string $jobId): void
    {
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $jobId): void {
            if (!$pins->hasPin($id, $jobId)) { throw new \RuntimeException('The guarded restore pin is unavailable.'); }
        });
    }
}
