<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Database\SetupLock;

use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\SetupEventMirrorPending;
use ShieldX\Maintenance\SetupScopeRestore;

/** Coordinates setup changes without keeping a backup in one HTTP request. */
final class SetupModeJob
{
    public const HOOK = 'shieldx_setup_mode_job_step';
    public const OPTION = 'shieldx_setup_mode_job';
    public const LOCK = 'shieldx_setup_mode_job_lock';
    private const LOCK_SECONDS = 900;

    /** @var array<string,callable> */
    private $callbacks;

    /** @var string */
    private $databaseLock = '';

    /** @var bool */
    private $databaseLockUnavailable = false;

    /** @var string */
    private $databaseLockDiagnostic = '';

    /** @param array<string,callable> $callbacks */
    public function __construct(array $callbacks = [])
    {
        $this->callbacks = $callbacks;
    }

    public static function fromWordPress(): self
    {
        return new self();
    }

    /** @return array<string,mixed> */
    public function status(): array
    {
        $state = get_option(self::OPTION, []);
        return is_array($state) ? $state : [];
    }

    /** Stop temporary event mirroring before the plugin is deactivated. */
    public function prepareDeactivation(): void
    {
        $token = $this->lock();
        if ($token === '') {
            $current = $this->status();
            if ($this->databaseLockUnavailable && (($current['scope'] ?? '') !== 'setup_changes' || !$this->active($current))) {
                // Do not prevent emergency deactivation when there is no known setup job.
                return;
            }
            throw new \RuntimeException('A setup operation is still running. Wait for it to finish before deactivating SHIELD-X.');
        }
        try {
            $state = $this->status();
            if (($state['scope'] ?? '') !== 'setup_changes' || !$this->active($state)) {
                return;
            }
            $profile = ($state['phase'] ?? '') === 'scope_profile';
            $profileMutation = false;
            if ($profile && !empty($state['restore_id'])) {
                $profileMutation = RemoteSettingsSave::stopSetupProfile((string) $state['restore_id']);
            } elseif (!empty($state['restore_id'])) {
                $this->call('scope_stop_for_deactivation', [(string) $state['restore_id'], (string) ($state['mode'] ?? '')]);
            }
            $mayHaveApplied = $profileMutation || (string) ($state['status'] ?? '') === 'applying' || !empty($state['scope_applied']);
            $state['status'] = $mayHaveApplied ? 'uncertain' : 'failed';
            $state['message'] = $mayHaveApplied
                ? __('Setup was interrupted by deactivation. Review its restore point and current settings before retrying.', 'xerotact-shield-x-security')
                : __('The visitor-event backup was stopped during deactivation. No profile changes were applied.', 'xerotact-shield-x-security');
            if (!$this->save($state)) {
                throw new \RuntimeException('Setup progress could not be saved before deactivation.');
            }
        } finally {
            $this->unlock($token);
        }
    }

    /** @return array<string,mixed> */
    public function start(string $mode, bool $applyLockdown, int $userId): array
    {
        $token = $this->lock();
        if ($token === '') {
            return ['ok' => false, 'message' => $this->lockMessage()];
        }
        try {
            if ($this->scopedRestoreActive()) {
                return ['ok' => false, 'message' => __('A setup restore is running or needs review. Finish it before applying changes.', 'xerotact-shield-x-security')];
            }
            $mode = SetupModeManager::sanitizeMode($mode);
            if ($applyLockdown && $mode !== SetupModeManager::MODE_PANIC) {
                return ['ok' => false, 'message' => __('Filesystem Lockdown is only available with the Panic profile.', 'xerotact-shield-x-security')];
            }
            $existing = $this->status();
            if ($this->active($existing)) {
                if (($existing['mode'] ?? '') === $mode && !empty($existing['apply_lockdown']) === $applyLockdown && (int) ($existing['user_id'] ?? 0) === $userId
                    && (($existing['scope'] ?? '') !== 'setup_changes' || ($existing['event_policy'] ?? '') === 'retain')) {
                    if (($existing['status'] === 'paused' && !empty($existing['schedule_resume'])) || in_array($existing['status'], ['queued', 'running'], true)) {
                        $this->schedule($existing);
                    }
                    return $existing;
                }
                return ['ok' => false, 'message' => __('Another setup change is pending. Finish or review it before selecting a different profile.', 'xerotact-shield-x-security')];
            }
            $state = [
                'ok' => true, 'status' => 'queued', 'phase' => 'queued', 'mode' => $mode,
                'apply_lockdown' => $applyLockdown, 'user_id' => $userId, 'restore_id' => '',
                'percent' => 0, 'message' => __('Restore point queued.', 'xerotact-shield-x-security'), 'event_policy' => 'retain',
            ];
            if ($this->call('scope_enabled', [])) {
                $state['scope'] = 'setup_changes';
            } elseif (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
                return ['ok' => false, 'message' => __('The targeted setup restore point is unavailable. No setup changes were applied.', 'xerotact-shield-x-security')];
            }
            if (!$this->save($state)) {
                return ['ok' => false, 'message' => __('Could not save the setup job.', 'xerotact-shield-x-security')];
            }
            $this->schedule($state);
            return $state;
        } finally {
            $this->unlock($token);
        }
    }

    /** @return array<string,mixed> */
    public function applyWithoutBackup(string $mode, bool $applyLockdown, int $userId, bool $backupDisabled = false): array
    {
        $token = $this->lock();
        if ($token === '') {
            return ['ok' => false, 'message' => $this->lockMessage()];
        }
        try {
            if ($this->scopedRestoreActive()) {
                return ['ok' => false, 'message' => __('A setup restore is running or needs review. Finish it before applying changes.', 'xerotact-shield-x-security')];
            }
            if ($this->active($this->status())) {
                return ['ok' => false, 'message' => __('Another setup change is pending. Finish or review it first.', 'xerotact-shield-x-security')];
            }
            $mode = SetupModeManager::sanitizeMode($mode);
            if ($applyLockdown && $mode !== SetupModeManager::MODE_PANIC) {
                return ['ok' => false, 'message' => __('Filesystem Lockdown is only available with the Panic profile.', 'xerotact-shield-x-security')];
            }
            $state = ['ok' => true, 'status' => 'applying', 'phase' => 'applying', 'mode' => $mode, 'apply_lockdown' => $applyLockdown, 'user_id' => $userId, 'restore_id' => '', 'percent' => 0, 'event_policy' => 'retain'];
            if (!$this->save($state)) {
                return ['ok' => false, 'message' => __('Could not save the setup job.', 'xerotact-shield-x-security')];
            }
            return $this->apply($state, $backupDisabled);
        } finally {
            $this->unlock($token);
        }
    }

    /** @return array<string,mixed> */
    public function step(): array
    {
        $token = $this->lock();
        if ($token === '') {
            $state = $this->status();
            if ($this->databaseLockUnavailable) {
                $state['status'] = 'paused';
                $state['message'] = $this->lockMessage();
                return $state;
            }
            if (in_array((string) ($state['status'] ?? ''), ['queued', 'initializing', 'running', 'applying'], true)) {
                if (!SchedulerBridge::ensureSingleEvent(self::HOOK)) {
                    $state['status'] = 'paused';
                    $state['message'] = __('Setup is busy and WordPress could not schedule another attempt. Retry when the current worker finishes.', 'xerotact-shield-x-security');
                }
            }
            return $state;
        }
        try {
            $state = $this->status();
            $status = (string) ($state['status'] ?? '');
            if ($status === 'applying' || $status === 'initializing') {
                if ($status === 'applying' && ($state['scope'] ?? '') === 'setup_changes' && !empty($state['restore_id'])) {
                    try {
                        $this->call('scope_stop_for_deactivation', [(string) $state['restore_id'], (string) ($state['mode'] ?? '')]);
                    } catch (\Throwable $error) {
                        // Preserve the stage and review state if trigger cleanup is unavailable.
                    }
                }
                $state['status'] = 'uncertain';
                $state['message'] = $status === 'applying'
                    ? __('Setup was interrupted while applying changes. Review the current settings before acknowledging this result.', 'xerotact-shield-x-security')
                    : __('Restore point initialization was interrupted. Review existing restore points before retrying.', 'xerotact-shield-x-security');
                $this->save($state);
                return $state;
            }
            if (!in_array($status, ['queued', 'running'], true)) {
                return $state;
            }
            if (($state['scope'] ?? '') === 'setup_changes') {
                $legacy = $this->stopLegacyPending($state);
                if ($legacy !== null) {
                    return $legacy;
                }
                return $this->stepScoped($state);
            }
            if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
                return $this->fail($state, __('This setup job does not have a targeted restore point. No further setup changes were applied.', 'xerotact-shield-x-security'));
            }
            if (($state['phase'] ?? '') === 'upload') {
                return $this->advanceUpload($state, false);
            }
            if (($state['phase'] ?? '') === 'apply_ready') {
                if (!$this->authorized((int) $state['user_id'])) {
                    return $this->fail($state, __('The administrator who requested this change no longer has permission. No profile changes were applied.', 'xerotact-shield-x-security'));
                }
                $state['status'] = 'applying';
                $state['phase'] = 'applying';
                if (!$this->save($state)) {
                    return $this->fail($state, __('Could not save setup progress. No profile changes were applied.', 'xerotact-shield-x-security'));
                }
                return $this->apply($state, false);
            }
            if ($status === 'queued') {
                $state['status'] = 'initializing';
                $state['phase'] = 'initializing';
                if (!$this->save($state)) {
                    return $this->fail($state, __('Could not save setup progress.', 'xerotact-shield-x-security'));
                }
                $progress = $this->call('start', [(string) $state['mode'], (int) $state['user_id']]);
            } else {
                $progress = $this->call('batch', [(string) ($state['restore_id'] ?? '')]);
                if (($progress['status'] ?? '') === 'failed' && !empty($state['restore_id'])) {
                    $recovered = $this->call('recover', [(string) $state['restore_id']]);
                    if (($recovered['status'] ?? '') === 'completed') {
                        $progress = $recovered;
                    }
                }
            }
            return $this->recordProgress($state, is_array($progress) ? $progress : []);
        } catch (\Throwable $error) {
            $state = $this->status();
            if (($state['scope'] ?? '') === 'setup_changes'
                && in_array((string) ($state['phase'] ?? ''), ['scope_mirror', 'scope_apply_ready'], true)
                && !empty($state['restore_id'])) {
                try {
                    $this->call('scope_abort_mirror', [(string) $state['restore_id'], (string) $state['mode']]);
                } catch (\Throwable $cleanupError) {
                    $state['status'] = 'uncertain';
                    $state['message'] = __('The visitor-event backup could not be stopped safely. Review the setup restore point before retrying.', 'xerotact-shield-x-security');
                    $this->save($state);
                    return $state;
                }
            }
            if (in_array((string) ($state['status'] ?? ''), ['applying', 'initializing'], true) || !empty($state['scope_applied'])) {
                $state['status'] = 'uncertain';
                $state['message'] = __('The setup operation was interrupted. Review the current settings and restore points before retrying.', 'xerotact-shield-x-security');
                $this->save($state);
                return $state;
            }
            return $this->fail($state, $error->getMessage());
        } finally {
            $this->unlock($token);
        }
    }

    /** @return array<string,mixed> */
    public function resume(): array
    {
        $token = $this->lock();
        if ($token === '') {
            return $this->status();
        }
        try {
            $state = $this->status();
            if ((($state['status'] ?? '') === 'paused' && !empty($state['schedule_resume'])) || in_array($state['status'] ?? '', ['queued', 'running'], true)) {
                $this->schedule($state);
                return $state;
            }
            if (($state['status'] ?? '') !== 'paused') {
                return $state;
            }
            $legacy = $this->stopLegacyPending($state);
            if ($legacy !== null) {
                return $legacy;
            }
            if (($state['phase'] ?? '') === 'upload') {
                return $this->advanceUpload($state, true);
            }
            if (($state['scope'] ?? '') === 'setup_changes' && ($state['phase'] ?? '') === 'scope_upload') {
                return $this->advanceUpload($state, true);
            }
            if (($state['scope'] ?? '') === 'setup_changes' && ($state['phase'] ?? '') === 'scope_export') {
                $progress = $this->call('scope_export_resume', [(string) ($state['database_backup_id'] ?? '')]);
                return $this->recordScopedExport($state, is_array($progress) ? $progress : []);
            }
            $progress = $this->call('resume', [(string) ($state['restore_id'] ?? '')]);
            return $this->recordProgress($state, is_array($progress) ? $progress : []);
        } finally {
            $this->unlock($token);
        }
    }

    /** @return array<string,mixed> */
    public function acknowledge(): array
    {
        $token = $this->lock();
        if ($token === '') {
            return $this->status();
        }
        try {
            $state = $this->status();
            if (($state['status'] ?? '') === 'uncertain') {
                if (($state['scope'] ?? '') === 'setup_changes'
                    && (!empty($state['restore_id']) || ($state['phase'] ?? '') !== 'initializing')) {
                    return ['ok' => false, 'status' => 'uncertain', 'message' => __('Review and recover the interrupted setup restore point before acknowledging it.', 'xerotact-shield-x-security')];
                }
                if (!RequestCache::deleteOptionConfirmed(self::OPTION)) {
                    $state['ok'] = false;
                    $state['message'] = __('The setup acknowledgement could not be saved. Retry after checking database writes.', 'xerotact-shield-x-security');
                    return $state;
                }
                return ['ok' => true, 'status' => ''];
            }
            return $state;
        } finally {
            $this->unlock($token);
        }
    }

    /** @return array<string,mixed> */
    public function recoverUncertain(int $userId): array
    {
        $token = $this->lock();
        if ($token === '') {
            return ['ok' => false, 'message' => $this->lockMessage()];
        }
        try {
            $state = $this->status();
            if (($state['status'] ?? '') !== 'uncertain' || ($state['scope'] ?? '') !== 'setup_changes'
                || empty($state['restore_id']) || !$this->authorized($userId)) {
                return ['ok' => false, 'message' => __('The interrupted setup cannot be recovered automatically. Review its restore point and current settings.', 'xerotact-shield-x-security')];
            }
            if (in_array((string) ($state['phase'] ?? ''), ['scope_mirror', 'scope_apply_ready'], true)) {
                $this->call('scope_abort_mirror', [(string) $state['restore_id'], (string) $state['mode']]);
                return $this->fail($state, __('The interrupted visitor-event backup was stopped. No profile changes were applied; you may retry setup.', 'xerotact-shield-x-security'));
            }
            if (($state['phase'] ?? '') === 'scope_profile') {
                ScopedChangeBackup::verify((string) $state['restore_id'], RestorePointManager::SETUP_PROFILE);
                $state['scope_reconciled'] = true;
                return $this->completeScoped($state);
            }
            $reconciled = $this->call('scope_reconcile', [(string) $state['restore_id'], (string) $state['mode'], !empty($state['apply_lockdown'])]);
            if (!is_array($reconciled) || empty($reconciled['ok'])) {
                throw new \RuntimeException('The setup recovery data could not be reconciled.');
            }
            if (!empty($reconciled['aborted'])) {
                return $this->fail($state, __('The interrupted visitor-event backup was stopped. No profile changes were applied; you may retry setup.', 'xerotact-shield-x-security'));
            }
            $state['status'] = 'running';
            $state['phase'] = !empty($reconciled['sealed']) ? 'scope_finalize' : 'scope_count';
            if (!empty($reconciled['sealed'])) {
                $state['database_backup_id'] = (string) ($reconciled['backup_id'] ?? '');
            }
            $state['scope_applied'] = true;
            $state['scope_reconciled'] = true;
            $state['message'] = __('Preparing a recovery point for the interrupted setup.', 'xerotact-shield-x-security');
            if (!$this->save($state)) {
                throw new \RuntimeException('The recovery progress could not be saved.');
            }
            $this->schedule($state);
            return $state;
        } catch (\Throwable $error) {
            $state = $this->status();
            $state['status'] = 'uncertain';
            $state['message'] = __('Recovery could not verify every change. Keep the restore-point data and ask a site administrator to review the current settings. Setup was not repeated.', 'xerotact-shield-x-security');
            $this->save($state);
            return $state;
        } finally {
            $this->unlock($token);
        }
    }

    /** @param array<string,mixed> $state @param array<string,mixed> $progress @return array<string,mixed> */
    private function recordProgress(array $state, array $progress): array
    {
        $restoreId = (string) ($progress['restore_id'] ?? $state['restore_id'] ?? '');
        $progressStatus = (string) ($progress['status'] ?? 'failed');
        if ($restoreId === '' || !in_array($progressStatus, ['running', 'paused', 'completed'], true) || ($progressStatus === 'completed' && (!empty($progress['truncated']) || empty($progress['ok'])))) {
            return $this->fail($state, (string) ($progress['message'] ?? __('Restore point creation failed.', 'xerotact-shield-x-security')));
        }
        $state['restore_id'] = $restoreId;
        $state['status'] = $progressStatus === 'completed' ? 'running' : $progressStatus;
        $state['phase'] = $progressStatus === 'completed' ? 'apply_ready' : 'backup';
        $state['percent'] = max(0, min(100, (int) ($progress['percent'] ?? 0)));
        $state['message'] = (string) (!empty($progress['paused_reason']) ? $progress['paused_reason'] : (!empty($progress['message']) ? $progress['message'] : __('Creating the restore point before applying setup.', 'xerotact-shield-x-security')));
        if ($progressStatus === 'completed') {
            $state['backup_warnings'] = array_values(array_filter(array_map('strval', (array) ($progress['database_warning_details'] ?? []))));
            $warningCount = max(0, (int) ($progress['database_warning_count'] ?? 0));
            if ($warningCount > count($state['backup_warnings'])) {
                $state['backup_warnings'][] = sprintf(
                    /* translators: %d: number of database backup warnings. */
                    __('The database backup reported %d warnings; some details are not shown.', 'xerotact-shield-x-security'),
                    $warningCount
                );
            }
            if (array_key_exists('database_backup_id', $progress) && (string) $progress['database_backup_id'] === '') {
                $state['backup_warnings'][] = __('This restore point does not include a database backup.', 'xerotact-shield-x-security');
            }
            if ($this->call('remote_enabled', [])) {
                $state['phase'] = 'upload';
                $state['percent'] = 90;
                $state['message'] = __('Local restore point completed. Preparing Google Drive upload.', 'xerotact-shield-x-security');
            }
        }
        if (!$this->save($state)) {
            return $this->fail($state, __('Could not save restore point progress.', 'xerotact-shield-x-security'));
        }
        if ($state['status'] === 'running') {
            $this->schedule($state);
        }
        return $state;
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function stepScoped(array $state): array
    {
        $phase = (string) ($state['phase'] ?? 'queued');
        if ($phase === 'scope_profile') {
            return $this->stepPreparedProfile($state);
        }
        if ($phase === 'queued' && ($state['event_policy'] ?? '') === 'retain' && $this->call('profile_supported', [])) {
            return $this->queuePreparedProfile($state);
        }
        if (in_array($phase, ['queued', 'scope_mirror', 'scope_apply_ready'], true) && BackupStorageSettings::fromWordPress()->usesGoogle()) {
            if (!empty($state['restore_id']) && ($state['event_policy'] ?? '') !== 'retain') {
                $this->call('scope_abort_mirror', [(string) $state['restore_id'], (string) $state['mode']]);
            }
            return $this->fail($state, __('Setup cannot verify a Google Drive restore point before applying this profile. No profile changes were applied.', 'xerotact-shield-x-security'));
        }
        if ($phase === 'queued') {
            if (($state['event_policy'] ?? '') !== 'retain') {
                $this->call('scope_validate', [(string) $state['mode']]);
            }
            $state['status'] = 'initializing';
            $state['phase'] = 'initializing';
            if (!$this->save($state)) {
                return $this->fail($state, __('Could not save setup progress.', 'xerotact-shield-x-security'));
            }
            $point = $this->call('scope_prepare', [(string) $state['mode'], !empty($state['apply_lockdown']), (int) $state['user_id'], (string) ($state['event_policy'] ?? 'legacy')]);
            if (!is_array($point) || empty($point['ok']) || empty($point['restore_id'])) {
                return $this->fail($state, __('The targeted setup restore point could not be prepared.', 'xerotact-shield-x-security'));
            }
            $state['restore_id'] = (string) $point['restore_id'];
            $state['status'] = 'running';
            $state['phase'] = ($state['event_policy'] ?? '') === 'retain' ? 'scope_apply_ready' : 'scope_mirror';
            $state['percent'] = 10;
            $state['message'] = __('Setup restore point prepared.', 'xerotact-shield-x-security');
        } elseif ($phase === 'scope_mirror') {
            if (!$this->authorized((int) $state['user_id'])) {
                $this->call('scope_abort_mirror', [(string) $state['restore_id'], (string) $state['mode']]);
                return $this->fail($state, __('The administrator who requested this change no longer has permission. No profile changes were applied.', 'xerotact-shield-x-security'));
            }
            $progress = $this->call('scope_mirror', [(string) $state['restore_id'], (string) $state['mode']]);
            if (!is_array($progress) || !in_array(($progress['status'] ?? ''), ['running', 'completed'], true)) {
                throw new \RuntimeException('The visitor-event snapshot could not be prepared.');
            }
            $state['phase'] = $progress['status'] === 'completed' ? 'scope_apply_ready' : 'scope_mirror';
            $state['message'] = __('Preparing the visitor-event restore point.', 'xerotact-shield-x-security');
        } elseif ($phase === 'scope_apply_ready') {
            if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
                return $this->fail($state, __('The setup profile includes changes that are not yet supported by targeted recovery. No setup changes were applied.', 'xerotact-shield-x-security'));
            }
            if (!$this->authorized((int) $state['user_id'])) {
                $this->call('scope_abort_mirror', [(string) $state['restore_id'], (string) $state['mode']]);
                return $this->fail($state, __('The administrator who requested this change no longer has permission. No profile changes were applied.', 'xerotact-shield-x-security'));
            }
            $state['status'] = 'applying';
            $state['phase'] = 'applying';
            if (!$this->save($state)) {
                return $this->fail($state, __('Could not save setup progress. No profile changes were applied.', 'xerotact-shield-x-security'));
            }
            try {
                $result = $this->call('scope_apply', [(string) $state['restore_id'], (string) $state['mode'], !empty($state['apply_lockdown']), (int) $state['user_id'], (string) ($state['event_policy'] ?? 'legacy')]);
            } catch (SetupEventMirrorPending $pending) {
                $state['status'] = 'running';
                $state['phase'] = 'scope_mirror';
                $state['message'] = __('Saving recent visitor events before applying setup.', 'xerotact-shield-x-security');
                if (!$this->save($state)) {
                    throw new \RuntimeException('Could not save visitor-event backup progress.');
                }
                $this->schedule($state);
                return $state;
            }
            if (!is_array($result)) {
                throw new \RuntimeException('The setup profile did not return a result.');
            }
            $state['result'] = $result;
            $state['scope_applied'] = true;
            $state['status'] = 'running';
            $state['phase'] = ($state['event_policy'] ?? '') === 'retain' ? 'scope_finalize' : 'scope_count';
            $state['percent'] = 60;
            $state['message'] = __('Setup applied. Completing its restore point.', 'xerotact-shield-x-security');
        } elseif ($phase === 'scope_count') {
            $progress = $this->call('scope_count', [(string) $state['restore_id'], (string) $state['mode']]);
            if (!is_array($progress) || !in_array(($progress['status'] ?? ''), ['running', 'completed'], true)) {
                throw new \RuntimeException('The targeted visitor-event count could not be completed.');
            }
            $state['phase'] = $progress['status'] === 'completed' ? 'scope_export_start' : 'scope_count';
            $state['message'] = __('Preparing the visitor-event backup.', 'xerotact-shield-x-security');
        } elseif ($phase === 'scope_export_start') {
            $progress = $this->call('scope_export_start', [(string) $state['restore_id'], (string) $state['mode']]);
            return $this->recordScopedExport($state, is_array($progress) ? $progress : []);
        } elseif ($phase === 'scope_export') {
            $progress = $this->call('scope_export_batch', [(string) ($state['database_backup_id'] ?? '')]);
            return $this->recordScopedExport($state, is_array($progress) ? $progress : []);
        } elseif ($phase === 'scope_finalize') {
            $point = $this->call('scope_finalize', [(string) $state['restore_id'], (string) ($state['database_backup_id'] ?? '')]);
            if (!is_array($point) || empty($point['ok'])) {
                throw new \RuntimeException('The targeted setup restore point could not be finalized.');
            }
            if ($this->call('remote_enabled', [])) {
                $state['phase'] = 'scope_upload';
                $state['percent'] = 90;
                $state['message'] = __('Local setup restore point completed. Preparing Google Drive upload.', 'xerotact-shield-x-security');
            } else {
                return $this->completeScoped($state);
            }
        } elseif ($phase === 'scope_upload') {
            return $this->advanceUpload($state, false);
        } else {
            throw new \RuntimeException('The targeted setup job phase is invalid.');
        }
        if (!$this->save($state)) {
            throw new \RuntimeException('Could not save targeted setup progress.');
        }
        $this->schedule($state);
        return $state;
    }

    private function queuePreparedProfile(array $state): array
    {
        $userId = (int) $state['user_id'];
        if (!$this->authorized($userId)) {
            return $this->fail($state, __('The administrator who requested Setup no longer has permission.', 'xerotact-shield-x-security'));
        }
        $previous = get_current_user_id();
        wp_set_current_user($userId);
        try {
            $plan = (new SetupModeManager())->planProfile((string) $state['mode'], $userId, !empty($state['apply_lockdown']));
            $state['result'] = $plan['result'];
            if ($plan['scopes'] === [] && $plan['files']['files'] === [] && $plan['lockdown'] === null) {
                $state['unchanged'] = true;
                return $this->completeScoped($state);
            }
            $state['restore_id'] = RemoteSettingsSave::queueSetupProfile($plan['files'], $plan['scopes'], $userId, $plan['lockdown']);
        } finally {
            wp_set_current_user($previous);
        }
        $state['status'] = 'running';
        $state['phase'] = 'scope_profile';
        $state['prepared_profile'] = true;
        $state['percent'] = 10;
        $state['message'] = __('Preparing the required targeted backup for this Setup profile.', 'xerotact-shield-x-security');
        if (!$this->save($state)) {
            RemoteSettingsSave::stopSetupProfile($state['restore_id']);
            throw new \RuntimeException('Could not save targeted setup progress.');
        }
        $this->schedule($state);
        return $state;
    }

    private function stepPreparedProfile(array $state): array
    {
        $id = (string) $state['restore_id'];
        $userId = (int) $state['user_id'];
        SchedulerBridge::ensureSingleEvent(self::HOOK);
        RemoteSettingsSave::run($id, true);
        $job = RemoteSettingsSave::status($id, $userId);
        if (($job['status'] ?? '') === 'completed') {
            $state['profile_on_drive'] = !empty($job['drive_required']);
            if (!empty($job['setup_schedule_warning'])) {
                $state['backup_warnings'][] = __('Setup settings were saved, but scheduled tasks could not be refreshed.', 'xerotact-shield-x-security');
            }
            return $this->completeScoped($state);
        }
        if (($job['status'] ?? '') !== 'running') {
            if (!empty($job['mutation_started'])) {
                $state['status'] = 'uncertain';
                $state['message'] = __('Setup was interrupted while applying the verified profile. Review its restore point before retrying.', 'xerotact-shield-x-security');
                if (!empty($job['last_error'])) {
                    /* translators: %s is the reason why the change stopped. */
                    $state['message'] .= ' ' . sprintf(__('Reason: %s', 'xerotact-shield-x-security'), (string) $job['last_error']);
                }
                $this->save($state);
                return $state;
            }
            return $this->fail($state, (string) ($job['last_error'] ?? __('The required Setup backup could not be verified.', 'xerotact-shield-x-security')));
        }
        $state['percent'] = ($job['phase'] ?? '') === 'apply' ? 90 : 40;
        $state['message'] = ($job['phase'] ?? '') === 'apply'
            ? __('Setup backup verified. Checking the affected settings and files before applying the profile.', 'xerotact-shield-x-security')
            : __('Saving and verifying the Setup backup on Google Drive.', 'xerotact-shield-x-security');
        if (!$this->save($state)) {
            throw new \RuntimeException('Could not save targeted setup progress.');
        }
        $this->schedule($state);
        return $state;
    }

    /** @param array<string,mixed> $state @param array<string,mixed> $progress @return array<string,mixed> */
    private function recordScopedExport(array $state, array $progress): array
    {
        $status = (string) ($progress['status'] ?? 'failed');
        $backupId = (string) ($progress['backup_id'] ?? ($state['database_backup_id'] ?? ''));
        if (!in_array($status, ['running', 'paused', 'completed'], true) || empty($progress['ok'])) {
            $state['status'] = 'uncertain';
            $state['message'] = !empty($state['scope_reconciled'])
                ? __('The interrupted setup recovery point needs administrator review.', 'xerotact-shield-x-security')
                : __('Setup was applied, but its visitor-event backup needs administrator review.', 'xerotact-shield-x-security');
            $this->save($state);
            return $state;
        }
        if ($status !== 'completed' && $backupId === '') {
            throw new \RuntimeException('The targeted event export has no backup identifier.');
        }
        $state['database_backup_id'] = $backupId;
        $state['status'] = $status === 'paused' ? 'paused' : 'running';
        $state['phase'] = $status === 'completed' ? 'scope_finalize' : 'scope_export';
        $state['percent'] = $status === 'completed' ? 85 : 60 + (int) floor(max(0, min(100, (int) ($progress['percent'] ?? 0))) * 0.25);
        $state['message'] = (string) ($progress['message'] ?? __('Saving the setup visitor-event backup.', 'xerotact-shield-x-security'));
        if (!$this->save($state)) {
            throw new \RuntimeException('Could not save targeted backup progress.');
        }
        if ($state['status'] === 'running') {
            $this->schedule($state);
        }
        return $state;
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function completeScoped(array $state): array
    {
        $result = isset($state['result']) && is_array($state['result']) ? $state['result'] : [];
        $result['warnings'] = array_merge((array) ($result['warnings'] ?? []), (array) ($state['backup_warnings'] ?? []));
        $state['result'] = $result;
        $state['status'] = 'completed';
        $state['phase'] = 'completed';
        $state['percent'] = 100;
        $state['message'] = !empty($state['scope_reconciled'])
            ? __('The interrupted setup recovery point is ready. Review and restore it before continuing.', 'xerotact-shield-x-security')
            : __('Setup changes applied and the restore point completed.', 'xerotact-shield-x-security');
        if (!empty($state['unchanged'])) {
            $state['message'] = __('The selected Setup profile is already applied.', 'xerotact-shield-x-security');
        }
        try {
            if (!empty($state['restore_id']) && empty($state['prepared_profile'])) {
                SetupScopeRestore::scheduleStageCleanup((string) $state['restore_id']);
            }
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X setup restore-point cleanup could not be scheduled: ' . $error->getMessage());
            $result['warnings'][] = __('Temporary setup backup data could not be scheduled for cleanup.', 'xerotact-shield-x-security');
            $state['result'] = $result;
        }
        if (!$this->save($state)) {
            throw new \RuntimeException('Could not save completed setup progress.');
        }
        if (empty($state['scope_reconciled'])) {
            delete_option(Activator::SETUP_PENDING);
        }
        if (!empty($state['profile_on_drive']) && empty($state['scope_reconciled']) && !BackupStorageSettings::fromWordPress()->keepsLocal()) {
            RestorePointManager::fromWordPress()->retireUploadedChangeRestorePoint((string) $state['restore_id'], RestorePointManager::SETUP_PROFILE);
        }
        if (empty($state['scope_reconciled']) && empty($state['unchanged'])) {
            try {
                $this->call('notify', [$result]);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X setup notification failed: ' . $error->getMessage());
            }
        }
        return $state;
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function advanceUpload(array $state, bool $resume): array
    {
        try {
            $progress = $this->call('upload', [(string) $state['restore_id'], $resume]);
        } catch (\Throwable $error) {
            $progress = ['status' => 'failed', 'message' => __('Google Drive upload failed. The local restore point was retained.', 'xerotact-shield-x-security')];
        }
        $progress = is_array($progress) ? $progress : [];
        if (!empty($progress['local_invalid'])) {
            if (($state['scope'] ?? '') === 'setup_changes') {
                $state['status'] = 'uncertain';
                $state['message'] = __('Setup was applied, but the local restore point needs administrator review.', 'xerotact-shield-x-security');
                $this->save($state);
                return $state;
            }
            return $this->fail($state, (string) ($progress['message'] ?? __('The local restore point is incomplete. No setup changes were applied.', 'xerotact-shield-x-security')));
        }
        $uploadStatus = (string) ($progress['status'] ?? 'failed');
        $state['message'] = (string) ($progress['message'] ?? '');
        if ($uploadStatus === 'running') {
            $state['status'] = 'running';
            $state['percent'] = 90 + (int) floor(max(0, min(99, (int) ($progress['percent'] ?? 0))) * 0.09);
            if ($state['message'] === '') {
                $state['message'] = __('Uploading the restore point to Google Drive.', 'xerotact-shield-x-security');
            }
        } elseif ($uploadStatus === 'paused') {
            $state['status'] = 'paused';
            if ($state['message'] === '') {
                $state['message'] = __('Google Drive upload paused. The local restore point was retained.', 'xerotact-shield-x-security');
            }
        } else {
            if ($uploadStatus !== 'completed' || empty($progress['ok'])) {
                $state['backup_warnings'][] = $state['message'] !== '' ? $state['message'] : __('Google Drive upload failed. The local restore point was retained.', 'xerotact-shield-x-security');
            }
            foreach ((array) ($progress['warnings'] ?? []) as $warning) {
                if (is_string($warning) && $warning !== '') {
                    $state['backup_warnings'][] = $warning;
                }
            }
            if (($state['scope'] ?? '') === 'setup_changes') {
                return $this->completeScoped($state);
            }
            $state['status'] = 'running';
            $state['phase'] = 'apply_ready';
            $state['percent'] = 99;
            $state['message'] = __('Restore point prepared. Applying setup changes next.', 'xerotact-shield-x-security');
        }
        if (!$this->save($state)) {
            return $this->fail($state, __('Could not save restore point upload progress.', 'xerotact-shield-x-security'));
        }
        if ($state['status'] === 'running') {
            $this->schedule($state);
        }
        return $state;
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function apply(array $state, bool $backupDisabled): array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->fail($state, __('The setup profile includes changes that are not yet supported by targeted recovery. No setup changes were applied.', 'xerotact-shield-x-security'));
        }
        if (!$this->authorized((int) $state['user_id'])) {
            return $this->fail($state, __('The requesting administrator no longer has permission.', 'xerotact-shield-x-security'));
        }
        try {
            $result = $this->call('apply', [(string) $state['mode'], !empty($state['apply_lockdown']), (int) $state['user_id'], true]);
            if (!is_array($result)) {
                throw new \RuntimeException('The setup profile did not return a result.');
            }
            $result['warnings'] = array_merge((array) ($result['warnings'] ?? []), (array) ($state['backup_warnings'] ?? []));
            if ($backupDisabled) {
                $result['warnings'][] = __('No restore point was created because restore points are disabled.', 'xerotact-shield-x-security');
            }
            $state['status'] = 'completed';
            $state['phase'] = 'completed';
            $state['percent'] = 100;
            $state['result'] = $result;
            $state['message'] = __('Setup changes applied.', 'xerotact-shield-x-security');
            if (!$this->save($state)) {
                $state['status'] = 'uncertain';
                $state['message'] = __('Changes may have been applied, but their completion could not be saved. Review settings before retrying.', 'xerotact-shield-x-security');
                return $state;
            }
            delete_option(Activator::SETUP_PENDING);
            try {
                $this->call('notify', [$result]);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X setup notification failed: ' . $error->getMessage());
            }
            return $state;
        } catch (\Throwable $error) {
            $state['status'] = 'uncertain';
            $state['message'] = __('Setup was interrupted while applying changes. Review current settings before retrying.', 'xerotact-shield-x-security');
            $this->save($state);
            return $state;
        }
    }

    /** @param array<string,mixed> $state @return array<string,mixed>|null */
    private function stopLegacyPending(array $state): ?array
    {
        if (($state['scope'] ?? '') !== 'setup_changes' || ($state['event_policy'] ?? '') === 'retain'
            || !in_array((string) ($state['phase'] ?? ''), ['queued', 'scope_mirror', 'scope_apply_ready'], true)) {
            return null;
        }
        try {
            if (!empty($state['restore_id'])) {
                $this->call('scope_abort_mirror', [(string) $state['restore_id'], (string) ($state['mode'] ?? '')]);
            }
            return $this->fail($state, __('This setup job was created before visitor history was preserved. Start setup again to use the new behavior.', 'xerotact-shield-x-security'));
        } catch (\Throwable $error) {
            $state['status'] = 'uncertain';
            $state['message'] = __('The earlier visitor-event backup could not be stopped safely. Review the setup restore point before retrying.', 'xerotact-shield-x-security');
            $this->save($state);
            return $state;
        }
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function fail(array $state, string $message): array
    {
        $state['ok'] = false;
        $state['status'] = 'failed';
        $state['message'] = $message;
        $this->save($state);
        return $state;
    }

    private function authorized(int $userId): bool
    {
        return isset($this->callbacks['authorize']) ? (bool) call_user_func($this->callbacks['authorize'], $userId) : ($userId > 0 && function_exists('user_can') && user_can($userId, 'manage_options')
            && \ShieldX\Maintenance\BackupScope::sharedFilesError($userId) === '');
    }

    /** @param array<int,mixed> $args @return mixed */
    private function call(string $name, array $args)
    {
        if (isset($this->callbacks[$name])) {
            return call_user_func_array($this->callbacks[$name], $args);
        }
        if ($name === 'start') {
            throw new \RuntimeException('Start this setup again to prepare a scoped restore point.');
        }
        if ($name === 'scope_enabled') {
            return true;
        }
        if ($name === 'profile_supported') {
            return !(defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true);
        }
        if ($name === 'scope_prepare') {
            return (new SetupScopedWorkflow())->prepare((string) $args[0], (bool) $args[1], (int) $args[2], (string) $args[3]);
        }
        if ($name === 'scope_validate') {
            (new SetupScopedWorkflow())->validate((string) $args[0]);
            return null;
        }
        if ($name === 'scope_mirror') {
            return (new SetupScopedWorkflow())->mirrorEvents((string) $args[0], (string) $args[1]);
        }
        if ($name === 'scope_abort_mirror') {
            (new SetupScopedWorkflow())->abortEventMirror((string) $args[0], (string) $args[1]);
            return null;
        }
        if ($name === 'scope_stop_for_deactivation') {
            (new SetupScopedWorkflow())->stopEventMirrorForDeactivation((string) $args[0], (string) $args[1]);
            return null;
        }
        if ($name === 'scope_apply') {
            return (new SetupScopedWorkflow())->apply((string) $args[0], (string) $args[1], (bool) $args[2], (int) $args[3], (string) $args[4]);
        }
        if ($name === 'scope_reconcile') {
            return (new SetupScopedWorkflow())->reconcile((string) $args[0], (string) $args[1], (bool) $args[2]);
        }
        if ($name === 'scope_count') {
            return (new SetupScopedWorkflow())->countEvents((string) $args[0], (string) $args[1]);
        }
        if ($name === 'scope_export_start') {
            return (new SetupScopedWorkflow())->startEventExport((string) $args[0], (string) $args[1]);
        }
        if ($name === 'scope_export_batch') {
            return DatabaseBackupManager::fromWordPress()->runProgressiveBackupBatch((string) $args[0], 500, 8);
        }
        if ($name === 'scope_export_resume') {
            return DatabaseBackupManager::fromWordPress()->resumeProgressiveBackup((string) $args[0]);
        }
        if ($name === 'scope_finalize') {
            return RestorePointManager::fromWordPress()->finalizeSetupRestorePoint((string) $args[0], (string) $args[1]);
        }
        if ($name === 'batch') {
            return RestorePointManager::fromWordPress()->runProgressiveCreateBatch((string) $args[0], 2500, 8);
        }
        if ($name === 'resume') {
            return RestorePointManager::fromWordPress()->resumeProgressiveCreate((string) $args[0]);
        }
        if ($name === 'recover') {
            return RestorePointManager::fromWordPress()->recoverCompletedProgressiveCreate((string) $args[0]);
        }
        if ($name === 'remote_enabled') {
            return BackupStorageSettings::fromWordPress()->usesGoogle();
        }
        if ($name === 'upload') {
            return BackupStorageManager::fromWordPress()->runSetupRestorePointUploadBatch((string) $args[0], (bool) $args[1]);
        }
        if ($name === 'apply') {
            $previous = get_current_user_id();
            wp_set_current_user((int) $args[2]);
            try {
                $nonce = wp_create_nonce('shieldx_apply_setup_mode');
                return (new SetupModeManager(Plugin::instance()))->apply((string) $args[0], ['create_restore_point' => false, 'apply_lockdown' => (bool) $args[1], 'setup_nonce' => $nonce, 'preserve_visitor_events' => !empty($args[3])]);
            } finally {
                wp_set_current_user($previous);
            }
        }
        if ($name === 'notify') {
            $result = $args[0];
            $previous = get_current_user_id();
            wp_set_current_user((int) ($result['user_id'] ?? 0));
            try {
                return NotificationManager::fromWordPress()->notify('system.setup_mode_applied', ['mode' => (string) ($result['mode'] ?? ''), 'warnings' => count((array) ($result['warnings'] ?? [])), 'lockdown_applied' => !empty($result['lockdown_applied']) ? 'yes' : 'no'], 'info');
            } finally {
                wp_set_current_user($previous);
            }
        }
        return null;
    }

    /** @param array<string,mixed> $state */
    private function active(array $state): bool
    {
        return in_array((string) ($state['status'] ?? ''), ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true);
    }

    private function scopedRestoreActive(): bool
    {
        $state = get_option(SetupScopeRestore::OPTION, []);
        return is_array($state) && in_array((string) ($state['status'] ?? ''), ['running', 'paused', 'uncertain'], true);
    }

    /** @param array<string,mixed> $state */
    private function save(array $state): bool
    {
        update_option(self::OPTION, $state, false);
        return get_option(self::OPTION, []) === $state;
    }

    private function schedule(array &$state): void
    {
        $scheduled = SchedulerBridge::ensureSingleEvent(self::HOOK);
        if ($scheduled && empty($state['schedule_resume'])) {
            return;
        }
        $status = $state['schedule_resume'] ?? $state['status'];
        if (!in_array($status, ['queued', 'running'], true)) {
            return;
        }
        unset($state['schedule_resume']);
        $state['status'] = $status;
        if ($scheduled) {
            $state['message'] = __('Setup is scheduled to continue.', 'xerotact-shield-x-security');
        } elseif (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
            $state['message'] = __('WordPress could not schedule background setup. Keep this page open to continue.', 'xerotact-shield-x-security');
        } else {
            $state['schedule_resume'] = $status;
            $state['status'] = 'paused';
            $state['message'] = __('WordPress could not schedule setup. Select Resume to retry.', 'xerotact-shield-x-security');
        }
        if (!$this->save($state)) {
            throw new \RuntimeException('Setup scheduling progress could not be saved.');
        }
    }

    private function lock(): string
    {
        $this->databaseLockUnavailable = false;
        $this->databaseLockDiagnostic = '';
        try {
            $token = bin2hex(random_bytes(16));
        } catch (\Throwable $error) {
            return '';
        }
        global $wpdb;
        if (function_exists('maybe_serialize')) {
            if (!isset($wpdb->options) || !method_exists($wpdb, 'get_var') || !method_exists($wpdb, 'prepare')) {
                $this->databaseLockUnavailable = true;
                return '';
            }
            // The database lock remains held even if an individual batch takes
            // longer than the recoverable option lease.
            $name = SetupLock::name($wpdb);
            $acquired = SetupLock::acquire($wpdb, $name, $this->databaseLockDiagnostic);
            if ($acquired === null) {
                $this->databaseLockUnavailable = true;
                return '';
            }
            if (!$acquired) {
                return '';
            }
            $this->databaseLock = $name;
        }
        $value = ['owner' => $token, 'expires' => time() + self::LOCK_SECONDS];
        if (add_option(self::LOCK, $value, '', 'no')) {
            return $token;
        }
        $old = get_option(self::LOCK, []);
        if (!is_array($old) || (int) ($old['expires'] ?? PHP_INT_MAX) >= time()) {
            $this->releaseDatabaseLock();
            return '';
        }
        if (!$this->deleteLock($old)) {
            $this->releaseDatabaseLock();
            return '';
        }
        if (add_option(self::LOCK, $value, '', 'no')) {
            return $token;
        }
        $this->releaseDatabaseLock();
        return '';
    }

    private function lockMessage(): string
    {
        return SetupLock::failureMessage($this->databaseLockUnavailable, $this->databaseLockDiagnostic);
    }

    private function unlock(string $token): void
    {
        $current = get_option(self::LOCK, []);
        if (is_array($current) && hash_equals((string) ($current['owner'] ?? ''), $token)) {
            $this->deleteLock($current);
        }
        $this->releaseDatabaseLock();
    }

    private function releaseDatabaseLock(): void
    {
        if ($this->databaseLock === '') {
            return;
        }
        global $wpdb;
        SetupLock::release($wpdb, $this->databaseLock);
        $this->databaseLock = '';
    }

    /** @param array<string,mixed> $expected */
    private function deleteLock(array $expected): bool
    {
        global $wpdb;
        if (isset($wpdb->options) && method_exists($wpdb, 'delete') && function_exists('maybe_serialize')) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- delete_option cannot condition deletion on the observed owner and expiry.
            $deleted = $wpdb->delete($wpdb->options, ['option_name' => self::LOCK, 'option_value' => maybe_serialize($expected)], ['%s', '%s']);
            if (function_exists('wp_cache_delete')) {
                wp_cache_delete(self::LOCK, 'options');
            }
            return (int) $deleted === 1;
        }
        // The isolated unit-test bootstrap has no WordPress database.
        if (!function_exists('maybe_serialize') && get_option(self::LOCK, []) === $expected) {
            return delete_option(self::LOCK);
        }
        return false;
    }
}
