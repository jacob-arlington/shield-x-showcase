<?php

declare(strict_types=1);

namespace ShieldX\Core;

use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\SetupDatabaseSnapshot;
use ShieldX\Maintenance\SetupOptionRecorder;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Security\Hardening;

defined('ABSPATH') || exit;

/** Prepares and seals a restore point containing only setup-managed state. */
final class SetupScopedWorkflow
{
    /** Apply only the supported rate component of an explicitly scoped setup job. */
    public function applyTargetedRateFields(ExperimentalSetupRateWriter $writer, string $restoreId, array $updates, bool $remoteRequired = false): array
    {
        return $writer->apply($restoreId, $updates, $remoteRequired);
    }

    /** Apply the rate fields selected by the same profile definition as ordinary setup. */
    public function applyTargetedRateProfile(ExperimentalSetupRateWriter $writer, string $restoreId, string $mode, bool $remoteRequired = false): array
    {
        return $writer->apply($restoreId, SetupModeManager::targetedRateUpdates($mode), $remoteRequired);
    }

    /** Restore only a previously verified setup rate component. */
    public function restoreTargetedRateFields(ExperimentalSetupRateWriter $writer, string $restoreId): array
    {
        return $writer->restore($restoreId);
    }

    public function validate(string $mode, string $eventPolicy = 'legacy'): void
    {
        if (!in_array($eventPolicy, ['retain', 'legacy'], true)) {
            throw new \InvalidArgumentException('The visitor history policy is invalid.');
        }
        if ($mode !== SetupModeManager::MODE_PANIC && $eventPolicy !== 'retain') {
            SetupDatabaseSnapshot::fromWordPress()->validateEventSwapSupport();
        }
    }

    /** @return array<string,mixed> */
    public function mirrorEvents(string $restoreId, string $mode): array
    {
        if ($mode === SetupModeManager::MODE_PANIC || $this->retainsEvents($restoreId, $mode)) {
            return ['status' => 'completed'];
        }
        return SetupDatabaseSnapshot::fromWordPress()->mirrorEventStageBatch($restoreId);
    }

    public function abortEventMirror(string $restoreId, string $mode): void
    {
        if ($mode !== SetupModeManager::MODE_PANIC && $restoreId !== '' && !$this->retainsEvents($restoreId, $mode)) {
            SetupDatabaseSnapshot::fromWordPress()->abortEventMirror($restoreId);
        }
    }

    public function stopEventMirrorForDeactivation(string $restoreId, string $mode): void
    {
        if ($mode !== SetupModeManager::MODE_PANIC && $restoreId !== '' && !$this->retainsEvents($restoreId, $mode)) {
            SetupDatabaseSnapshot::fromWordPress()->stopEventMirrorForDeactivation($restoreId);
        }
    }

    /** @return array<string,mixed> */
    public function prepare(string $mode, bool $applyLockdown, int $userId, string $eventPolicy = 'legacy'): array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            throw new \RuntimeException('Targeted setup restore points are not yet available. No setup changes were applied.');
        }
        if ($applyLockdown && $mode !== SetupModeManager::MODE_PANIC) {
            throw new \InvalidArgumentException('Filesystem Lockdown is only available with the Panic profile.');
        }
        $database = SetupDatabaseSnapshot::fromWordPress();
        $before = [];
        foreach ($database->captureOptions() as $name => $row) {
            $before['option.' . $name] = ['row' => $row];
        }
        foreach (Hardening::captureSetupFileState() as $name => $file) {
            $before['file.' . $name] = $file;
        }
        if ($applyLockdown) {
            $before['lockdown'] = Plugin::instance()->lockdown()->captureSetupState(false);
        }
        if (!in_array($eventPolicy, ['retain', 'legacy'], true)) {
            throw new \InvalidArgumentException('The visitor history policy is invalid.');
        }
        $point = RestorePointManager::fromWordPress()->createSetupRestorePoint($mode, $userId, $before, $eventPolicy);
        $id = (string) ($point['restore_id'] ?? '');
        if ($id === '') {
            throw new \RuntimeException('The targeted setup restore point could not be created.');
        }
        if ($mode !== SetupModeManager::MODE_PANIC && $eventPolicy !== 'retain') {
            $database->prepareEventStage($id);
        }
        return $point;
    }

    /** @return array<string,mixed> */
    public function apply(string $restoreId, string $mode, bool $applyLockdown, int $userId, string $expectedEventPolicy = 'legacy'): array
    {
        if ($applyLockdown && $mode !== SetupModeManager::MODE_PANIC) {
            throw new \InvalidArgumentException('Filesystem Lockdown is only available with the Panic profile.');
        }
        $database = SetupDatabaseSnapshot::fromWordPress();
        $journal = SetupScopeJournal::fromWordPress();
        $retainEvents = $this->retainsEvents($restoreId, $mode);
        if (!in_array($expectedEventPolicy, ['retain', 'legacy'], true)
            || $expectedEventPolicy !== ($retainEvents ? 'retain' : 'legacy')) {
            throw new \RuntimeException('The visitor history policy does not match the restore point.');
        }
        $saved = $journal->read($restoreId);
        if (!is_array($saved) || ($saved['status'] ?? '') !== 'open') {
            throw new \RuntimeException('The targeted setup restore point is unavailable.');
        }
        $targets = Hardening::setupFileTargets();
        $receipt = static function (string $stage, string $path, string $kind, array $before, array $after) use ($targets, $journal, $restoreId): void {
            foreach ($targets as $name => $target) {
                if ($target['path'] !== $path || $target['kind'] !== $kind) {
                    continue;
                }
                $parent = realpath(dirname($path));
                if (!is_string($parent)) {
                    throw new \RuntimeException('A setup file path is unavailable.');
                }
                $hash = hash('sha256', str_replace('\\', '/', $parent) . '/' . basename($path));
                $old = ['kind' => $kind, 'path_hash' => $hash, 'state' => $before];
                $new = ['kind' => $kind, 'path_hash' => $hash, 'state' => $after];
                if ($stage === 'begin') {
                    $journal->begin($restoreId, 'file.' . $name, $old, $new);
                } elseif ($stage === 'complete') {
                    $journal->complete($restoreId, 'file.' . $name, $new);
                } else {
                    throw new \RuntimeException('A setup file change has an invalid receipt.');
                }
                return;
            }
            throw new \RuntimeException('Setup attempted to change an unrecorded file.');
        };
        $recorder = new SetupOptionRecorder($database, $journal, $restoreId);
        $lockdownReceipt = null;
        if ($applyLockdown) {
            $lockdown = Plugin::instance()->lockdown();
            $hadLockdown = !empty($saved['components']['lockdown']['before']['present']);
            $lockdownReceipt = static function (string $stage) use ($lockdown, $journal, $restoreId, $hadLockdown): int {
                if ($stage === 'begin') {
                    $journal->begin($restoreId, 'lockdown', $lockdown->captureSetupState(false), ['action' => 'apply']);
                    return $journal->remainingPayloadBudget($restoreId);
                } elseif ($stage === 'complete') {
                    $journal->completeLockdown($restoreId, $lockdown->captureSetupState(!$hadLockdown));
                    return 0;
                } else {
                    throw new \RuntimeException('The setup lockdown receipt is invalid.');
                }
            };
        }
        $previous = get_current_user_id();
        wp_set_current_user($userId);
        try {
            $recorder->register();
            try {
                $options = [
                    'create_restore_point' => false,
                    'apply_lockdown' => $applyLockdown,
                    'setup_nonce' => wp_create_nonce('shieldx_apply_setup_mode'),
                    'setup_file_receipt' => $receipt,
                    'setup_autoload_receipt' => [$recorder, 'recordAutoload'],
                    'setup_lockdown_receipt' => $lockdownReceipt,
                    'preserve_visitor_events' => $retainEvents,
                ];
                if (!$retainEvents) {
                    $options['setup_visitor_cutover'] = static function () use ($database, $restoreId): void {
                        $database->captureAndPurgeEvents($restoreId);
                    };
                }
                $result = (new SetupModeManager(Plugin::instance()))->apply($mode, $options);
            } finally {
                $recorder->unregister();
            }
            $this->seal($restoreId, $database, $journal, $applyLockdown);
        } finally {
            wp_set_current_user($previous);
        }
        return $result;
    }

    /**
     * Reconcile an interrupted setup after an administrator has reviewed it.
     * This never retries the profile or deletes visitor events.
     *
     * @return array<string,mixed>
     */
    public function reconcile(string $restoreId, string $mode, bool $applyLockdown): array
    {
        if (!in_array($mode, [SetupModeManager::MODE_NORMAL, SetupModeManager::MODE_EXTREME, SetupModeManager::MODE_PANIC], true)
            || ($applyLockdown && $mode !== SetupModeManager::MODE_PANIC)) {
            throw new \InvalidArgumentException('The interrupted setup selection is invalid.');
        }
        $manifest = RestorePointManager::fromWordPress()->preparedSetupRestorePoint($restoreId, $mode);
        $sealed = ($manifest['scope_status'] ?? '') === 'sealed';
        $backupId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        if ($sealed) {
            RestorePointManager::fromWordPress()->finalizeSetupRestorePoint($restoreId, $backupId);
        }
        $database = SetupDatabaseSnapshot::fromWordPress();
        $journal = SetupScopeJournal::fromWordPress();
        $stage = [];
        $retainEvents = ($manifest['event_policy'] ?? 'legacy') === 'retain';
        if (!in_array(($manifest['event_policy'] ?? 'legacy'), ['retain', 'legacy'], true)) {
            throw new \RuntimeException('The visitor history policy is invalid.');
        }
        if ($mode !== SetupModeManager::MODE_PANIC && !$retainEvents) {
            $stage = $database->eventStageStatus($restoreId);
            if (!empty($stage['mirror']) && in_array((string) $stage['status'], ['installing', 'mirroring', 'draining', 'ready', 'invalid', 'aborted', 'abort_clean'], true)) {
                $database->abortEventMirror($restoreId);
                return ['ok' => true, 'aborted' => true];
            }
            if (in_array((string) $stage['status'], ['prepared', 'prepared_swap', 'prepared_empty'], true)) {
                $database->assertEventStageUnchanged($restoreId);
            } elseif (!in_array((string) $stage['status'], ['counting', 'captured', 'captured_empty'], true)) {
                throw new \RuntimeException('The visitor-event backup state needs administrator review.');
            }
        }
        $this->seal($restoreId, $database, $journal, $applyLockdown, true);
        if ($stage !== [] && in_array((string) $stage['status'], ['prepared', 'prepared_swap', 'prepared_empty'], true)) {
            $database->sealUnchangedEventStage($restoreId);
            $stage = $database->eventStageStatus($restoreId);
        }
        return ['ok' => true, 'events' => $stage === [] ? 'unchanged' : (string) $stage['status'], 'sealed' => $sealed, 'backup_id' => $backupId];
    }

    private function seal(string $restoreId, SetupDatabaseSnapshot $database, SetupScopeJournal $journal, bool $applyLockdown, bool $reconcile = false): void
    {
        $data = $journal->read($restoreId);
        if (!is_array($data) || !isset($data['components']) || !is_array($data['components'])) {
            throw new \RuntimeException('The targeted setup restore point is unavailable.');
        }
        $current = [];
        foreach ($database->captureOptions() as $name => $row) {
            $current['option.' . $name] = ['row' => $row];
        }
        $projected = [];
        if ($applyLockdown) {
            $lockdown = Plugin::instance()->lockdown();
            $component = $data['components']['lockdown'] ?? null;
            if (!is_array($component) || !is_array($component['before'] ?? null)) {
                throw new \RuntimeException('The setup lockdown receipt is unavailable.');
            }
            if ($reconcile && ($data['status'] ?? '') === 'open') {
                $status = (string) ($component['status'] ?? '');
                if ($status === 'pending') {
                    $journal->confirmUnchanged($restoreId, 'lockdown', $lockdown->captureSetupState(false));
                } elseif ($status === 'attempted') {
                    $observed = $lockdown->captureSetupState(empty($component['before']['present']));
                    if (empty($component['before']['present']) && !empty($observed['present'])) {
                        $lockdown->restoreSetupState($component['before'], $observed, 'shieldx_apply_setup_mode', wp_create_nonce('shieldx_apply_setup_mode'), true);
                        $journal->completeLockdown($restoreId, $observed);
                    } else {
                        $journal->reconcileAttempt($restoreId, 'lockdown', $lockdown->captureSetupState(false));
                    }
                }
                $data = $journal->read($restoreId);
                $component = is_array($data) ? ($data['components']['lockdown'] ?? null) : null;
            }
            $lockdownState = $lockdown->captureSetupState(empty($component['before']['present']));
            if (!is_array($component) || ($component['status'] ?? '') !== 'completed'
                || !is_array($component['before'] ?? null) || ($component['intent'] ?? null) !== $lockdownState) {
                throw new \RuntimeException('The setup lockdown change is uncertain.');
            }
            $preflight = $lockdown->restoreSetupState($component['before'], $lockdownState, 'shieldx_apply_setup_mode', wp_create_nonce('shieldx_apply_setup_mode'), true);
            $projected = is_array($preflight['projected_states'] ?? null) ? $preflight['projected_states'] : [];
            $current['lockdown'] = $lockdownState;
        }
        foreach (Hardening::captureSetupFileState() as $name => $file) {
            $pathHash = (string) ($file['path_hash'] ?? '');
            if (isset($projected[$pathHash]) && is_array($projected[$pathHash])) {
                $file['state']['exists'] = (bool) ($projected[$pathHash]['exists'] ?? false);
                $file['state']['mode'] = $projected[$pathHash]['mode'] ?? null;
            }
            $current['file.' . $name] = $file;
        }
        if (array_diff_key($current, $data['components']) !== [] || array_diff_key($data['components'], $current) !== []) {
            throw new \RuntimeException('The targeted setup restore point does not match the current scope.');
        }
        foreach ($data['components'] as $name => $component) {
            if (($component['status'] ?? '') === 'unchanged') {
                continue;
            }
            if (($component['status'] ?? '') === 'pending') {
                if (($data['status'] ?? '') !== 'open') {
                    throw new \RuntimeException('The sealed setup receipt is incomplete.');
                }
                $journal->confirmUnchanged($restoreId, (string) $name, $current[$name]);
            } elseif ($reconcile && ($data['status'] ?? '') === 'open' && ($component['status'] ?? '') === 'attempted' && $name !== 'lockdown') {
                $journal->reconcileAttempt($restoreId, (string) $name, $current[$name]);
            } elseif (($component['status'] ?? '') !== 'completed'
                || (isset($component['option_scope'])
                    ? ($component['observed_digest'] ?? '') !== SetupScopeJournal::optionDigest($current[$name]['row'])
                    : ($component['intent'] ?? null) !== $current[$name])) {
                throw new \RuntimeException('A setup change is uncertain and requires administrator review.');
            }
        }
        if (($data['status'] ?? '') === 'open') {
            $journal->seal($restoreId);
        } elseif (($data['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('The setup receipt has an invalid state.');
        }
    }

    /** @return array<string,mixed> */
    public function countEvents(string $restoreId, string $mode): array
    {
        if ($mode === SetupModeManager::MODE_PANIC || $this->retainsEvents($restoreId, $mode)) {
            return ['status' => 'completed'];
        }
        $database = SetupDatabaseSnapshot::fromWordPress();
        $stage = $database->eventStageStatus($restoreId);
        if (in_array((string) ($stage['status'] ?? ''), ['captured', 'captured_empty'], true)) {
            return ['status' => 'completed'];
        }
        return $database->countEventStageBatch($restoreId);
    }

    /** @return array<string,mixed> */
    public function startEventExport(string $restoreId, string $mode): array
    {
        if ($mode === SetupModeManager::MODE_PANIC || $this->retainsEvents($restoreId, $mode)) {
            return ['ok' => true, 'status' => 'completed', 'backup_id' => ''];
        }
        $stage = SetupDatabaseSnapshot::fromWordPress()->eventStageStatus($restoreId);
        if (($stage['status'] ?? '') === 'captured_empty') {
            return ['ok' => true, 'status' => 'completed', 'backup_id' => ''];
        }
        if (($stage['status'] ?? '') !== 'captured') {
            throw new \RuntimeException('The targeted visitor-event backup is not complete.');
        }
        return DatabaseBackupManager::fromWordPress()->startProgressiveSetupEventBackup($restoreId);
    }

    private function retainsEvents(string $restoreId, string $mode): bool
    {
        $manifest = RestorePointManager::fromWordPress()->preparedSetupRestorePoint($restoreId, $mode);
        $policy = (string) ($manifest['event_policy'] ?? 'legacy');
        if (!in_array($policy, ['retain', 'legacy'], true)) {
            throw new \RuntimeException('The visitor history policy is invalid.');
        }
        return $policy === 'retain';
    }
}
