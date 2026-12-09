<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitOptionStore;

defined('ABSPATH') || exit;

/** Resumable remote-before-change and terminal-sync steps for a prepared rate receipt. */
final class ExperimentalGuardedRemoteRateSequence
{
    private $journal;
    private $drive;
    private $change;
    private $restore;

    public function __construct(TargetedOptionJournal $journal, ExperimentalTargetedDrive $drive, ExperimentalGuardedRateChange $change, ?ExperimentalGuardedRateRestore $restore = null)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') !== true
            || !defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') || constant('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') !== true) {
            throw new \RuntimeException('The remote targeted rate sequence is unavailable.');
        }
        $this->journal = $journal;
        $this->drive = $drive;
        $this->change = $change;
        $this->restore = $restore;
    }

    /** Perform at most one bounded transfer/probe or one guarded database operation. @return array<string,mixed> */
    public function step(string $id): array
    {
        $receipt = $this->journal->read($id);
        $status = $receipt['status'] ?? '';
        if (!isset($receipt['write_job']) && !isset($receipt['redo_for'])) {
            throw new \RuntimeException('The remote sequence has no matching guarded rate job.');
        }
        if (isset($receipt['restore_job']) && $status !== 'restored') {
            if ($this->restore === null) { throw new \RuntimeException('The remote restore coordinator is unavailable.'); }
            if (isset($receipt['restore_redo'])) {
                try { $this->journal->requireRestoreRedoPair($id, true); }
                catch (\Throwable $error) {
                    $download = $this->drive->startPairedRedoRecoveryDownload($id);
                    if ($download['status'] !== 'completed') {
                        $progress = $this->drive->step($download['id']);
                        return ['status' => 'running', 'phase' => 'backup', 'restore_id' => $id, 'offset' => $progress['offset']];
                    }
                    $this->journal->requireRestoreRedoPair($id, true);
                }
            }
            try {
                $started = $this->restore->hasStartedWriter($id);
            } catch (\Throwable $error) {
                // A reimported projection cannot prove that its original writer stopped;
                // only an independently observed positive commit marker may resolve it.
                $result = $this->restore->reconcileRemotePositive($id);
                return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
            }
            if (in_array($status, ['restore_writing', 'restoring'], true) || $started) {
                $result = $this->restore->reconcile($id);
                return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
            }
            if ($status !== 'sealed') { throw new \RuntimeException('The remote restore requires review.'); }
            if (isset($receipt['restore_redo'])) {
                $redo = $this->journal->requireRestoreRedoPair($id);
                $redoUpload = $this->drive->startUpload($redo['restore_id']);
                if ($redoUpload['status'] !== 'completed') {
                    $progress = $this->drive->step($redoUpload['id']);
                    return ['status' => 'running', 'phase' => 'backup', 'restore_id' => $id, 'offset' => $progress['offset']];
                }
            }
            $upload = $this->drive->startUpload($id);
            if ($upload['status'] !== 'completed') {
                $progress = $this->drive->step($upload['id']);
                return ['status' => 'running', 'phase' => 'backup', 'restore_id' => $id, 'offset' => $progress['offset']];
            }
            $current = RateLimitOptionStore::read();
            $plan = GuardedRateRestorePlan::build($receipt, $current);
            $result = $this->restore->commit($id, $current, $plan['desired_raw'], true, isset($receipt['restore_redo']));
            return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
        }
        if ($status === 'writing') {
            $result = $this->change->reconcile($id);
            return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
        }
        if ($status === 'prepared' && isset($receipt['write_job'])) {
            try {
                $started = $this->change->hasStartedWriter($id);
            } catch (\Throwable $error) {
                // A remote projection cannot prove the writer stopped; require a positive marker.
                $result = $this->change->reconcileRemotePositive($id);
                return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
            }
            if ($started) {
                $result = $this->change->reconcile($id);
                return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
            }
        }
        if (!in_array($status, ['prepared', 'sealed', 'aborted', 'restored'], true)) {
            throw new \RuntimeException('The remote rate sequence requires review.');
        }
        $upload = $this->drive->startUpload($id);
        $phase = $status === 'prepared' ? 'backup' : 'sync_result';
        if ($upload['status'] !== 'completed') {
            $progress = $this->drive->step($upload['id']);
            return ['status' => 'running', 'phase' => $phase, 'restore_id' => $id, 'offset' => $progress['offset']];
        }
        if ($status !== 'prepared') {
            if ($status === 'sealed' && isset($receipt['aborted_redo']) && $this->journal->hasRemoteRestoreSyncPin($id)) {
                $redo = $this->journal->requireAbortedRedo($id);
                $redoUpload = $this->drive->startUpload($redo['restore_id']);
                if ($redoUpload['status'] !== 'completed') {
                    $progress = $this->drive->step($redoUpload['id']);
                    return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'offset' => $progress['offset']];
                }
                $this->journal->releaseAbortedRedoPin($id);
            }
            if ($status === 'restored' && isset($receipt['restore_redo'])) {
                $redo = $this->journal->requireRestoreRedoPair($id, true);
                if (($redo['status'] ?? '') !== 'sealed') { throw new \RuntimeException('The redo receipt has not been sealed.'); }
                $redoUpload = $this->drive->startUpload($redo['restore_id']);
                if ($redoUpload['status'] !== 'completed') {
                    $progress = $this->drive->step($redoUpload['id']);
                    return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'offset' => $progress['offset']];
                }
                $this->journal->releaseRestoreRedoPin($id);
            }
            $restoreAborted = $status === 'sealed' && $this->journal->hasRemoteRestoreSyncPin($id);
            if ($status === 'restored' || $restoreAborted) { $this->journal->releaseRemoteRestoreSync($id); }
            return ['status' => 'completed', 'phase' => 'done', 'restore_id' => $id, 'outcome' => $restoreAborted ? 'restore_aborted' : $status];
        }
        $current = RateLimitOptionStore::read();
        $desired = GuardedRateForwardPlan::build($receipt, $current);
        $result = $this->change->commit($id, $current, $desired, true);
        return ['status' => 'running', 'phase' => 'sync_result', 'restore_id' => $id, 'outcome' => $result['status']];
    }
}
