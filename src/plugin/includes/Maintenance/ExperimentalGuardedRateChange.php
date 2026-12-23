<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitOptionStore;

defined('ABSPATH') || exit;

/**
 * Experimental coordinator. No production entry point may instantiate this
 * until the environment guard proves all WordPress writers, hooks, caches and
 * caller transactions are coordinated with the fence and atomic version.
 */
final class ExperimentalGuardedRateChange
{
    private $journal;
    private $jobs;
    private $fence;
    private $catalog;
    private $pins;
    private $table;
    private $key;
    private $environment;
    private $quarantine;
    private $connection;

    public function __construct(TargetedOptionJournal $journal, GuardedWriteJob $jobs, TargetedMutationFence $fence,
        ?TargetedReceiptCatalog $catalog, ArchivePinRegistry $pins, string $table, string $key, callable $environment,
        ?callable $quarantine = null, ?callable $connection = null)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') !== true
            || preg_match('/^[A-Za-z0-9_]{1,64}$/D', $table) !== 1 || $key === '') {
            throw new \RuntimeException('The guarded rate coordinator is unavailable.');
        }
        $this->journal = $journal;
        $this->jobs = $jobs;
        $this->fence = $fence;
        $this->catalog = $catalog;
        $this->pins = $pins;
        $this->table = $table;
        $this->key = $key;
        $this->environment = $environment;
        $this->quarantine = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        $this->connection = $connection ?: static function (): TargetedWriteConnection {
            if (!defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_NAME') || !defined('DB_HOST')
                || stripos((string) DB_HOST, 'p:') === 0) {
                throw new \RuntimeException('A dedicated rate-write connection is unavailable.');
            }
            return new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        };
    }

    /**
     * @param array<int,array<string,mixed>> $targets Exact field before/after states.
     * @param array<string,mixed> $expected Exact raw database state.
     * @param callable(string):string $desiredForReceipt Build the intended raw option including receipt revision markers.
     * @return array{status:string,restore_id:string,job_id:string}
     */
    public function prepare(string $reason, array $targets, array $expected, callable $desiredForReceipt, ?int $initiatorUserId = null): array
    {
        if ($targets === []) {
            return ['status' => 'unchanged', 'restore_id' => '', 'job_id' => ''];
        }
        if ($initiatorUserId !== null && $initiatorUserId < 1) {
            throw new \InvalidArgumentException('The guarded rate initiator is invalid.');
        }
        return ($this->quarantine)(function () use ($reason, $targets, $expected, $desiredForReceipt, $initiatorUserId): array {
            $this->requireEnvironment();
            $state = $this->fence->current();
            return $this->fence->withGuard($state, function () use ($reason, $targets, $expected, $desiredForReceipt, $state, $initiatorUserId): array {
                $id = $this->journal->create($reason, $targets, $state);
                $desired = $desiredForReceipt($id);
                if (!is_string($desired)) { throw new \RuntimeException('The intended rate settings are unavailable.'); }
                $digest = GuardedCacheInvalidationSql::rateIntentDigest($this->table, $expected, $desired, $this->key);
                $job = $this->jobs->prepareRate($state, $id, $digest);
                $marker = GuardedCacheInvalidationSql::rateCommitMarker($this->table, $job['id'], $this->key, $expected, $desired);
                $this->jobs->attachCommitMarker($job['id'], $marker);
                $probe = ($this->connection)();
                if (!$probe instanceof TargetedWriteConnection) { throw new \RuntimeException('A database identity probe is unavailable.'); }
                try {
                    $this->jobs->attachPrimaryIdentity($job['id'], $probe->reserveForGuardedWrite());
                } finally {
                    $probe->close();
                }
                $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $job): void {
                    $this->journal->requireNotReservedForRemoteTombstone($id);
                    $pins->pin($id, $job['id'], 'backup');
                });
                $this->journal->bindWriteJob($id, $job['id'], $digest);
                if ($initiatorUserId !== null) { $this->journal->bindRemoteSequenceOwner($id, $initiatorUserId); }
                GuardedWriteJob::assertRateBinding($this->jobs->read($job['id']), $this->journal->read($id), $this->table, $expected, $desired, $this->key);
                return ['status' => 'prepared', 'restore_id' => $id, 'job_id' => $job['id']];
            });
        });
    }

    /** @param array<string,mixed> $expected @return array{status:string,restore_id:string} */
    public function commit(string $id, array $expected, string $desired, bool $remoteRequired): array
    {
        return ($this->quarantine)(function () use ($id, $expected, $desired, $remoteRequired): array {
            $this->requireEnvironment();
            $export = $this->journal->exportReceipt($id);
            return $this->journal->withOperationLock($id, function () use ($id, $expected, $desired, $remoteRequired, $export): array {
                $receipt = $this->journal->read($id);
                if (($receipt['generation'] ?? null) !== $export['generation'] || ($receipt['fence'] ?? null) !== $this->fence->current()) {
                    throw new \RuntimeException('The prepared backup changed or was invalidated.');
                }
                $jobId = $receipt['write_job']['id'] ?? '';
                if (!is_string($jobId)) { throw new \RuntimeException('The guarded-write job is unavailable.'); }
                $this->requirePin($id, $jobId);
                $job = $this->jobs->read($jobId);
                if (!empty($job['remote_projection_only'])) {
                    throw new \RuntimeException('An imported guarded job requires positive reconciliation before any new write.');
                }
                GuardedWriteJob::assertRateBinding($job, $receipt, $this->table, $expected, $desired, $this->key);
                $this->requireRemote($id, $export, $remoteRequired, $job);
                $writer = ($this->connection)();
                if (!$writer instanceof TargetedWriteConnection) { throw new \RuntimeException('A dedicated rate-write connection is unavailable.'); }
                try {
                    $session = $writer->reserveForGuardedWrite();
                    $this->jobs->attachWriterSession($jobId, $session);
                    $job = $this->jobs->read($jobId);
                    GuardedWriteJob::assertRateBinding($job, $receipt, $this->table, $expected, $desired, $this->key);
                    TargetedMutationContext::withOwner($this->fence, $job, $receipt, $this->table, $expected, $desired, $this->key,
                        function () use ($writer, $jobId, $expected, $desired): bool {
                            return in_array(GuardedCacheInvalidationSql::applyRate($writer, $this->table, $jobId, $this->key, $expected, $desired), ['applied', 'already_applied'], true);
                        }, function () use ($id, $expected, $desired): void {
                            $this->journal->beginWrite($id);
                            $value = @unserialize($desired, ['allowed_classes' => false]);
                            if (!is_array($value) || !TargetedMutationContext::writeRate($expected, ['exists' => true, 'value' => $value])) {
                                throw new \RuntimeException('The guarded rate settings could not be saved.');
                            }
                        });
                } finally {
                    $writer->close();
                }
                return $this->finish($id, $job, $receipt);
            });
        });
    }

    /** A remotely imported projection cannot prove whether its original SQL started. */
    public function hasStartedWriter(string $id): bool
    {
        return ($this->quarantine)(function () use ($id): bool {
            $this->requireEnvironment();
            return $this->journal->withOperationLock($id, function () use ($id): bool {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['write_job']['id'] ?? '';
                if (!is_string($jobId) || $jobId === '') { throw new \RuntimeException('The guarded rate job is unavailable.'); }
                $job = $this->jobs->read($jobId);
                GuardedWriteJob::assertRecoveryBinding($job, $receipt, false);
                if (!empty($job['remote_projection_only'])) {
                    throw new \RuntimeException('The remote rate outcome is unknown and requires positive reconciliation.');
                }
                return isset($job['writer_session']);
            });
        });
    }

    /** Reconcile using only the scoped receipt and encrypted durable job. */
    public function reconcile(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
            $this->requireEnvironment();
            return $this->journal->withOperationLock($id, function () use ($id): array {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['write_job']['id'] ?? '';
                if (!is_string($jobId)) { throw new \RuntimeException('The guarded-write job is unavailable.'); }
                $this->requirePin($id, $jobId);
                $job = $this->jobs->read($jobId);
                GuardedWriteJob::assertRecoveryBinding($job, $receipt);
                if (!is_array($job['writer_session'] ?? null)) {
                    throw new \RuntimeException('The guarded-write session is unavailable.');
                }
                $this->fence->beginGuardedWrite($job['fence'], $jobId, $job['token']);
                return $this->finish($id, $job, $receipt);
            });
        });
    }

    /** Recover an imported remote job only when the primary proves a committed marker. */
    public function reconcileRemotePositive(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
            $this->requireEnvironment();
            return $this->journal->withOperationLock($id, function () use ($id): array {
                $receipt = $this->journal->read($id);
                $jobId = $receipt['write_job']['id'] ?? '';
                if (!is_string($jobId)) { throw new \RuntimeException('The guarded-write job is unavailable.'); }
                $job = $this->jobs->read($jobId);
                GuardedWriteJob::assertRecoveryBinding($job, $receipt, false);
                $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $jobId): void {
                    $this->journal->requireNotReservedForRemoteTombstone($id);
                    $pins->pin($id, $jobId, 'backup');
                });
                $this->fence->beginGuardedWrite($job['fence'], $jobId, $job['token']);
                if (!RateLimitOptionStore::committedProjectionMarkerExists($job['primary_identity'], $job['commit_marker'])) {
                    throw new \RuntimeException('The remote guarded-write outcome is unknown; its lease remains active.');
                }
                if (($receipt['status'] ?? '') === 'aborted') {
                    throw new \RuntimeException('The guarded backup outcome conflicts with the committed marker.');
                }
                RateLimitOptionStore::invalidateCommittedWrite();
                if (($receipt['status'] ?? '') !== 'sealed') {
                    $observed = array_map(static function (array $target): array { return $target['after']; }, $receipt['targets']);
                    $this->journal->seal($id, $observed);
                }
                $this->fence->finishLongMutation($jobId, $job['token'], function () use ($id): bool {
                    return ($this->journal->read($id)['status'] ?? '') === 'sealed';
                });
                $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $jobId): void {
                    $pins->release($id, $jobId);
                });
                return ['status' => 'sealed', 'restore_id' => $id];
            });
        });
    }

    /** Prepare a durable intent without creating an automatic backup. @param array<string,mixed> $expected */
    public function prepareUnbacked(array $expected, string $desired): array
    {
        if (($expected['exists'] ?? null) === true && ($expected['raw'] ?? null) === $desired) {
            return ['status' => 'unchanged', 'job_id' => '', 'warning' => ''];
        }
        return ($this->quarantine)(function () use ($expected, $desired): array {
            $this->requireEnvironment();
            $state = $this->fence->current();
            return $this->fence->withGuard($state, function () use ($expected, $desired, $state): array {
                $digest = GuardedCacheInvalidationSql::rateIntentDigest($this->table, $expected, $desired, $this->key);
                $job = $this->jobs->prepareUnbackedRate($state, $digest);
                $marker = GuardedCacheInvalidationSql::rateCommitMarker($this->table, $job['id'], $this->key, $expected, $desired);
                $this->jobs->attachCommitMarker($job['id'], $marker);
                GuardedWriteJob::assertUnbackedBinding($this->jobs->read($job['id']), $this->table, $expected, $desired, $this->key);
                return ['status' => 'prepared', 'job_id' => $job['id'], 'warning' => 'No automatic backup will be made for this change.'];
            });
        });
    }

    /** @param array<string,mixed> $expected */
    public function commitUnbacked(string $id, array $expected, string $desired): array
    {
        return ($this->quarantine)(function () use ($id, $expected, $desired): array {
            $this->requireEnvironment();
            return $this->jobs->withOperationLock($id, function () use ($id, $expected, $desired): array {
                $job = $this->jobs->read($id);
                GuardedWriteJob::assertUnbackedBinding($job, $this->table, $expected, $desired, $this->key);
                if ($job['fence'] !== $this->fence->current()) {
                    throw new \RuntimeException('The guarded-write intent was invalidated.');
                }
                $writer = ($this->connection)();
                if (!$writer instanceof TargetedWriteConnection) { throw new \RuntimeException('A dedicated rate-write connection is unavailable.'); }
                try {
                    $session = $writer->reserveForGuardedWrite();
                    $this->jobs->attachWriterSession($id, $session);
                    $job = $this->jobs->read($id);
                    TargetedMutationContext::withUnbackedOwner($this->fence, $job, $this->table, $expected, $desired, $this->key,
                        function () use ($writer, $id, $expected, $desired): bool {
                            return in_array(GuardedCacheInvalidationSql::applyRate($writer, $this->table, $id, $this->key, $expected, $desired), ['applied', 'already_applied'], true);
                        }, static function () use ($expected, $desired): void {
                            $value = @unserialize($desired, ['allowed_classes' => false]);
                            if (!is_array($value) || !TargetedMutationContext::writeRate($expected, ['exists' => true, 'value' => $value])) {
                                throw new \RuntimeException('The guarded rate settings could not be saved.');
                            }
                        });
                } finally {
                    $writer->close();
                }
                return $this->finishUnbacked($job);
            });
        });
    }

    /** Resolve an interrupted no-backup job without retaining previous settings. */
    public function reconcileUnbacked(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
            $this->requireEnvironment();
            return $this->jobs->withOperationLock($id, function () use ($id): array {
                $job = $this->jobs->read($id);
                if (($job['phase'] ?? '') !== 'unbacked' || ($job['receipt_id'] ?? null) !== ''
                    || !is_array($job['commit_marker'] ?? null)) {
                    throw new \RuntimeException('The unbacked guarded-write job is invalid.');
                }
                $this->fence->beginGuardedWrite($job['fence'], $id, $job['token']);
                return $this->finishUnbacked($job);
            });
        });
    }

    /** @param array<string,mixed> $job */
    private function finishUnbacked(array $job): array
    {
        $committed = false;
        if (is_array($job['writer_session'] ?? null)) {
            $committed = RateLimitOptionStore::committedMarkerExists($job['writer_session'], $job['commit_marker']);
            if (!$committed) {
                $proof = RateLimitOptionStore::readCommittedIndependent($job['writer_session']);
                if (empty($proof['writer_closed'])) {
                    throw new \RuntimeException('The guarded write is still active or its outcome is unknown.');
                }
                $committed = RateLimitOptionStore::committedMarkerExists($job['writer_session'], $job['commit_marker']);
            }
        }
        $outcome = $committed ? 'committed' : 'aborted';
        if (isset($job['terminal']) && ($job['terminal']['outcome'] ?? '') !== $outcome) {
            throw new \RuntimeException('The guarded-write outcome conflicts with its commit proof.');
        }
        if ($committed) { RateLimitOptionStore::invalidateCommittedWrite(); }
        $this->jobs->markTerminal($job['id'], $outcome);
        $this->fence->finishLongMutation($job['id'], $job['token'], function () use ($job, $outcome): bool {
            return ($this->jobs->read($job['id'])['terminal']['outcome'] ?? '') === $outcome;
        });
        return ['status' => $outcome, 'job_id' => $job['id'], 'warning' => 'No automatic backup was made for this change.'];
    }

    /** @param array<string,mixed> $job @param array<string,mixed> $receipt */
    private function finish(string $id, array $job, array $receipt): array
    {
        $marker = $job['commit_marker'];
        $committed = RateLimitOptionStore::committedMarkerExists($job['writer_session'], $marker);
        if (!$committed) {
            $proof = RateLimitOptionStore::readCommittedIndependent($job['writer_session']);
            if (empty($proof['writer_closed'])) {
                throw new \RuntimeException('The guarded write is still active or its outcome is unknown.');
            }
            $committed = RateLimitOptionStore::committedMarkerExists($job['writer_session'], $marker);
        }
        if ($committed) {
            if (($receipt['status'] ?? '') === 'aborted') {
                throw new \RuntimeException('The guarded backup outcome conflicts with the committed marker.');
            }
            RateLimitOptionStore::invalidateCommittedWrite();
            if (($receipt['status'] ?? '') !== 'sealed') {
                $observed = array_map(static function (array $target): array { return $target['after']; }, $receipt['targets']);
                $this->journal->seal($id, $observed);
            }
            $status = 'sealed';
        } else {
            if (($receipt['status'] ?? '') === 'sealed') {
                throw new \RuntimeException('The guarded backup outcome conflicts with the committed marker.');
            }
            if (($receipt['status'] ?? '') !== 'aborted') {
                $this->journal->abort($id);
            }
            $status = 'aborted';
        }
        $this->fence->finishLongMutation($job['id'], $job['token'], function () use ($id, $status): bool {
            return ($this->journal->read($id)['status'] ?? '') === $status;
        });
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $job): void {
            $pins->release($id, $job['id']);
        });
        return ['status' => $status, 'restore_id' => $id];
    }

    /** @param array<string,mixed> $export */
    private function requireRemote(string $id, array $export, bool $required, array $job): void
    {
        if (!$required) { return; }
        $entry = $this->catalog ? $this->catalog->find($id) : [];
        if ($entry === [] || !empty($entry['tombstone']) || ($entry['generation'] ?? null) !== $export['generation']
            || ($entry['receipt_sha256'] ?? null) !== $export['sha256']
            || ($entry['remote']['sha256'] ?? null) !== $export['sha256']
            || ($entry['remote']['bytes'] ?? null) !== strlen($export['receipt'])
            || empty($entry['remote']['file_id'])) {
            throw new \RuntimeException('The required remote backup has not been verified.');
        }
        // A remote caller must still synchronize the terminal generation before
        // reporting the complete workflow to an administrator.
        if (!GuardedWriteJob::matchesVerifiedRemote($job, $entry)) {
            throw new \RuntimeException('Remote guarded-write job verification is unavailable.');
        }
    }

    private function requireEnvironment(): void
    {
        if (($this->environment)() !== true) {
            throw new \RuntimeException('The guarded rate-write environment cannot be proven safe.');
        }
    }

    private function requirePin(string $id, string $jobId): void
    {
        $this->pins->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $jobId): void {
            if (!$pins->hasPin($id, $jobId)) {
                throw new \RuntimeException('The guarded backup pin is unavailable.');
            }
        });
    }
}
