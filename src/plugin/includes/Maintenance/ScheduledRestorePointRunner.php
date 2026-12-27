<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Core\EmailTemplate;
use ShieldX\Core\NotificationManager;
use ShieldX\Core\NotificationMail;
use ShieldX\Core\NotificationSettings;
use ShieldX\Core\SchedulerBridge;
use ShieldX\Security\AuditLogger;

final class ScheduledRestorePointRunner
{
    public const HOOK = 'shieldx_scheduled_restore_point';
    private const LOCK_KEY = 'shieldx_scheduled_restore_point_lock';
    private const LOCK_TTL = 3600;
    public const PROGRESS_OPTION = 'shieldx_scheduled_restore_point_progress';
    public const PROGRESS_CONTINUATION_ARG = 'progress';
    private const PROGRESS_CONTINUATION_DELAY = 60;
    private const HANDOFF_RETRIES = 3;
    /** One upload step. A system cron often has minutes between two ticks and no time limit, so it does more at once. */
    private const UPLOAD_SECONDS = 20;
    private const UPLOAD_SECONDS_CLI = 120;
    /** Stopped steps without any finished file, before the upload moves to the queue and no longer blocks new backups. */
    private const UPLOAD_TRIES = 5;
    private const PAUSE_NOTICE = 'shieldx_restore_point_pause_notice';
    private const SPACE_NOTICE = 'shieldx_restore_point_space_notice';
    private const PROGRESS_BATCH_FILES = 2500;
    private const PROGRESS_MAX_SECONDS = 8;

    /** @var RestorePointManager */
    private $restorePoints;

    /** @var ScheduledRestorePointSettings */
    private $settings;

    /** @var AuditLogger|null */
    private $logger;

    /** @var string */
    private $lockOwnerToken = '';

    /** @var int Time for one schedule tick. */
    private $captureSeconds;

    /** @var float Time for one upload step. */
    private $uploadSeconds;

    /** @var resource|null Free again as soon as this process ends, also when the server stops it. */
    private $workerLock;

    public function __construct(RestorePointManager $restorePoints, ScheduledRestorePointSettings $settings, ?AuditLogger $logger = null, int $captureSeconds = self::PROGRESS_MAX_SECONDS, float $uploadSeconds = 0.0)
    {
        $this->uploadSeconds = $uploadSeconds > 0 ? $uploadSeconds : (float) (PHP_SAPI === 'cli' ? self::UPLOAD_SECONDS_CLI : self::UPLOAD_SECONDS);
        $this->captureSeconds = $captureSeconds;
        $this->restorePoints = $restorePoints;
        $this->settings = $settings;
        $this->logger = $logger;
    }

    /**
     * @param array<string,array<string,mixed>> $schedules
     * @return array<string,array<string,mixed>>
     */
    public static function cronSchedules(array $schedules): array
    {
        if (!isset($schedules['weekly'])) {
            $schedules['weekly'] = [
                'interval' => 7 * 24 * 60 * 60,
                'display' => function_exists('__') ? __('Once Weekly', 'xerotact-shield-x-security') : 'Once Weekly',
            ];
        }

        return $schedules;
    }

    public static function ensureScheduled(ScheduledRestorePointSettings $settings, bool $force = false): void
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event') || !function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        if (!SchedulerBridge::active()) {
            self::clearScheduledEvents();
            return;
        }

        if (!$settings->enabled()) {
            self::clearScheduledEvents();
            return;
        }

        SchedulerBridge::ensureBackupRecurrence(self::HOOK, $settings->recurrence(), self::nextRunTimestamp($settings->recurrence()), $force);
    }

    public static function nextRunTimestamp(string $recurrence, ?int $now = null): int
    {
        $now = $now ?? time();

        return $now + self::intervalForRecurrence($recurrence);
    }

    public static function clearScheduled(bool $discardProgress = false): void
    {
        self::clearScheduledEvents();
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::HOOK, [ScheduledTransferQueue::ARG]);
        }
        // A scheduler handoff or deactivation does not cancel an outstanding upload.
        if (!$discardProgress) {
            return;
        }
        self::deleteProgressState();
        RestorePointManager::fromWordPress()->clearScheduledCheckpoint();
        self::releaseLock();
    }

    /**
     * @return array<string,mixed>
     */
    public static function scheduleState(): array
    {
        $next = function_exists('wp_next_scheduled') ? (int) wp_next_scheduled(self::HOOK, []) : 0;
        $schedule = function_exists('wp_get_schedule') ? (string) wp_get_schedule(self::HOOK, []) : '';

        return ScheduledTransferQueue::summary(self::HOOK) + [
            'next_run' => $next > 0 ? self::formatTimestamp($next) : '',
            'next_run_timestamp' => $next,
            'wp_schedule' => $schedule,
            'locked' => self::isLocked(),
        ];
    }

    public static function isLocked(): bool
    {
        return self::lockState() !== [];
    }

    /** Cancel only a stopped transfer. Keep the backup and its linked database intact. */
    public function cancelBlockedUpload(string $id): array
    {
        if (!$this->acquireLock()) {
            return ['ok' => false, 'message' => __('A scheduled backup is busy. Retry when it finishes.', 'xerotact-shield-x-security')];
        }
        try {
            return $this->restorePoints->cancelBlockedTransfer($id);
        } finally {
            $this->releaseOwnedLock();
        }
    }

    /** Clear upload entries that cannot be read. Backup files are not touched. */
    public function clearDamagedUploads(): array
    {
        if (!$this->acquireLock()) {
            return ['ok' => false, 'message' => __('A scheduled backup is busy. Retry when it finishes.', 'xerotact-shield-x-security')];
        }
        try {
            $ids = ScheduledTransferQueue::damagedIds(self::HOOK);
            if (!ScheduledTransferQueue::clearDamaged(self::HOOK)) {
                return ['ok' => false, 'message' => __('The damaged upload entries could not be cleared. Refresh the page and try again.', 'xerotact-shield-x-security')];
            }
            $this->safeLog('warning', 'restore_point.upload_queue_cleared', [
                'backup_ids' => array_slice($ids, 0, 50),
                'backup_count' => count($ids),
                'user_id' => function_exists('get_current_user_id') ? (int) get_current_user_id() : 0,
            ]);
            return ['ok' => true];
        } finally {
            $this->releaseOwnedLock();
        }
    }

    /**
     * @return array<string,mixed>
     */
    public function run(bool $force = false, bool $continuation = false, bool $retryUpload = false, string $requestedId = ''): array
    {
        $lockAcquired = false;

        try {
            if (!$retryUpload && !$force && !$continuation && !$this->settings->enabled()) {
                return [
                    'status' => 'skipped',
                    'reason' => 'schedule_disabled',
                ];
            }

            if (!$this->acquireLock()) {
                if ($retryUpload) {
                    ScheduledTransferQueue::schedule(self::HOOK);
                    return ['status' => 'skipped', 'reason' => 'lock_active'];
                }
                if ($continuation) {
                    // WordPress already removed this event. Without a new one, nothing continues after the other worker stops.
                    SchedulerBridge::ensureContinuation(self::HOOK, [self::PROGRESS_CONTINUATION_ARG], 2 * self::PROGRESS_CONTINUATION_DELAY);
                    return ['status' => 'skipped', 'reason' => 'lock_active'];
                }
                $this->safeLog('warning', 'restore_point.schedule_skipped', ['reason' => 'lock_active']);

                return [
                    'status' => 'skipped',
                    'reason' => 'lock_active',
                    'error' => 'Another scheduled restore point is already running.',
                ];
            }
            $lockAcquired = true;

            if ($retryUpload) {
                return ScheduledTransferQueue::retry(self::HOOK, function (string $id, string $destination): array {
                    $local = $this->restorePoints->localRestorePointResult($id);
                    return BackupStorageManager::fromWordPress()->limitStep($this->uploadSeconds)->deliverScheduled($id, $local, $destination);
                }, $requestedId, true);
            }
            $checkpoint = $this->restorePoints->scheduledCheckpoint();
            if ($checkpoint === null) {
                throw new \RuntimeException(__('Scheduled backup progress could not be verified. Check local backup storage before resuming.', 'xerotact-shield-x-security'));
            }
            $stored = self::readProgressState();
            if ($checkpoint === [] && !empty($stored['restore_id']) && empty($stored['upload'])
                && !$this->restorePoints->hasUnfinishedCreate((string) $stored['restore_id'])) {
                // A restored database can bring back the progress of a restore point that already finished.
                self::deleteProgressState();
                $stored = [];
            }
            $state = $checkpoint ?: $stored;
            if ($continuation && (empty($state['restore_id']) || (!$this->settings->enabled() && empty($state['forced'])))) {
                return ['status' => 'skipped', 'reason' => 'no_active_scheduled_restore_point'];
            }
            if ($continuation && (int) ($state['handoff_attempts'] ?? 0) >= self::HANDOFF_RETRIES) {
                return ['status' => 'skipped', 'reason' => 'handoff_paused'];
            }
            if (!$continuation) {
                // A new schedule window or Run now can retry the same immutable point.
                unset($state['handoff_attempts']);
            }
            $started = microtime(true);
            if (!$continuation && !empty($state['restore_id']) && empty($state['upload'])) {
                $this->restorePoints->resumeProgressiveCreate((string) $state['restore_id']);
            }
            $progress = $this->runProgressiveRestorePoint($state, $force, !$checkpoint || $stored !== $checkpoint);
            $result = $this->normalizeResult($progress, $started);

            if ((string) ($result['status'] ?? '') === 'running') {
                if (!self::scheduleContinuation()) {
                    $result = SchedulerBridge::pausedContinuation($result);
                    $this->safeRecordRun($result, false);
                    $this->safeLog('warning', 'restore_point.schedule_continuation_failed', ['restore_id' => $result['restore_id']]);
                    return $result;
                }
                $this->safeRecordRun($result, false);
                $this->safeLog('info', 'restore_point.scheduled_continuing', [
                    'restore_id' => (string) ($result['restore_id'] ?? ''),
                    'percent' => (int) ($result['percent'] ?? 0),
                    'files' => (int) ($result['files'] ?? 0),
                ]);

                return $result;
            }

            if ((string) ($result['status'] ?? '') === 'paused') {
                // A storage/provider pause is resumable state, not a failed
                // or completed run. Keep the progress option so an
                // administrator can resume the same immutable parts after
                // capacity or connectivity is restored. Do not schedule a
                // tight retry loop while the external condition is unchanged.
                $notified = $this->notifyPause($result);
                $this->safeRecordRun($result, $notified);
                $this->safeLog('warning', 'restore_point.scheduled_paused', [
                    'restore_id' => (string) ($result['restore_id'] ?? ''),
                    'reason' => (string) ($result['paused_reason'] ?? $result['message'] ?? ''),
                    'notified' => $notified,
                ]);

                return $result;
            }

            $notified = $this->notifyFinished($result);
            $this->safeRecordRun($result, $notified);
            if (!SchedulerBridge::controlsTask('core.backup.restore_point')) {
                $this->safeEnsureScheduled();
            }

            $this->safeLog($result['status'] === 'failed' ? 'warning' : 'info', $result['status'] === 'failed' ? 'restore_point.scheduled_failed' : 'restore_point.scheduled_completed', [
                'restore_id' => (string) ($result['restore_id'] ?? ''),
                'status' => (string) ($result['status'] ?? ''),
                'files' => (int) ($result['files'] ?? 0),
                'bytes_exported' => (int) ($result['bytes_exported'] ?? 0),
                'database_backup_id' => (string) ($result['database_backup_id'] ?? ''),
                'warning_count' => (int) ($result['warning_count'] ?? 0),
                'notified' => $notified,
            ]);

            return $result;
        } catch (\Throwable $error) {
            $result = [
                'status' => 'failed',
                'restore_id' => '',
                'files' => 0,
                'bytes_exported' => 0,
                'database_backup_id' => '',
                'truncated' => false,
                'warning_count' => 0,
                'duration_ms' => 0,
                'error' => $error->getMessage(),
            ];
            $notified = $this->safeSendNotification($result);
            $this->safeRecordRun($result, $notified);
            $this->safeLog('warning', 'restore_point.scheduled_failed', [
                'error' => $error->getMessage(),
                'notified' => $notified,
            ]);

            return $result;
        } finally {
            if ($lockAcquired) {
                $this->safeReleaseOwnedLock();
            }
        }
    }

    /** Every run repeats the space warning until the owner frees space. When it is the only warning, mail it once a week. */
    private function notifyFinished(array $result): bool
    {
        if (empty($result['space_limited'])) {
            if (($result['status'] ?? '') === 'completed' && function_exists('delete_transient')) {
                delete_transient(self::SPACE_NOTICE);
            }
            return $this->safeSendNotification($result);
        }
        $known = function_exists('get_transient') && get_transient(self::SPACE_NOTICE);
        if ($known) {
            $result['warning_count'] = max(0, (int) $result['warning_count'] - 1);
        }
        $sent = $this->safeSendNotification($result);
        if ($sent && !$known && function_exists('set_transient')) {
            set_transient(self::SPACE_NOTICE, 1, 7 * 86400);
        }

        return $sent;
    }

    /** Every schedule retries a paused point. Report each cause once a week, not at every retry. */
    private function notifyPause(array $result): bool
    {
        // Another retry is already planned for a delayed upload handoff.
        if (($result['reason'] ?? '') === 'restore_handoff_retry' || !function_exists('get_transient') || !function_exists('set_transient')) {
            return false;
        }
        $cause = hash('sha256', (string) ($result['restore_id'] ?? '') . '|' . (string) ($result['paused_reason'] ?? ''));
        try {
            if (get_transient(self::PAUSE_NOTICE) === $cause) {
                return false;
            }
            // Without a saved marker, every retry would send the same message again.
            set_transient(self::PAUSE_NOTICE, $cause, 7 * 86400);
            if (get_transient(self::PAUSE_NOTICE) !== $cause) {
                return false;
            }
        } catch (\Throwable $error) {
            return false;
        }
        $sent = $this->safeSendNotification($result);
        if (!$sent && function_exists('delete_transient')) {
            delete_transient(self::PAUSE_NOTICE);
        }

        return $sent;
    }

    /**
     * @param array<string,mixed> $result
     */
    private function safeSendNotification(array $result): bool
    {
        try {
            return $this->sendNotification($result);
        } catch (\Throwable $error) {
            $this->safeLog('warning', 'restore_point.notification_failed', ['error' => $error->getMessage()]);

            return false;
        }
    }

    /**
     * @param array<string,mixed> $result
     */
    private function safeRecordRun(array &$result, bool $notified): void
    {
        try {
            if (!$this->settings->recordRun($result, $notified)) {
                throw new \RuntimeException('WordPress could not confirm the run history write.');
            }
        } catch (\Throwable $error) {
            $result['history_save_failed'] = true;
            $this->safeLog('warning', 'restore_point.record_run_failed', ['error' => $error->getMessage()]);
        }
    }

    private function safeReleaseOwnedLock(): void
    {
        try {
            $this->releaseOwnedLock();
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X scheduled restore point lock release failed: ' . $error->getMessage());
        }
    }

    public static function retryContinuation(): void
    {
        ScheduledTransferQueue::schedule(self::HOOK);
        $state = self::readProgressState();
        if (defined('WPINC')) {
            $checkpoint = RestorePointManager::fromWordPress()->scheduledCheckpoint();
            if ($checkpoint === null) {
                return;
            }
            $state = $checkpoint ?: $state;
        }
        if (empty($state['retry_continuation']) || empty($state['restore_id']) || self::isLocked()) {
            return;
        }
        if (!empty($state['forced']) || (SchedulerBridge::active() && ScheduledRestorePointSettings::fromWordPress()->enabled())) {
            $attempt = min(self::HANDOFF_RETRIES, max(0, (int) ($state['handoff_attempts'] ?? 0)));
            SchedulerBridge::ensureContinuation(self::HOOK, [self::PROGRESS_CONTINUATION_ARG], self::PROGRESS_CONTINUATION_DELAY * (1 << $attempt), true);
        }
    }

    private function safeEnsureScheduled(): void
    {
        try {
            self::ensureScheduled($this->settings);
        } catch (\Throwable $error) {
            $this->safeLog('warning', 'restore_point.reschedule_failed', ['error' => $error->getMessage()]);
        }
    }

    /**
     * @param array<string,mixed> $context
     */
    private function safeLog(string $level, string $event, array $context): void
    {
        try {
            $this->log($level, $event, $context);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scheduled restore point log failed for %s: %s', $event, $error->getMessage()));
        }
    }

    /**
     * @param array<string,mixed> $progress
     * @return array<string,mixed>
     */
    private function normalizeResult(array $progress, float $started): array
    {
        $status = (string) ($progress['status'] ?? '');
        if (!in_array($status, ['running', 'paused', 'completed', 'failed'], true)) {
            $status = !empty($progress['ok']) ? 'completed' : 'failed';
        }
        $truncated = !empty($progress['truncated']);
        $databaseWarningDetails = $this->sanitizeWarningDetails((array) ($progress['database_warning_details'] ?? []));
        $databaseWarningCount = max(0, (int) ($progress['database_warning_count'] ?? count($databaseWarningDetails)));
        $warningDetails = $databaseWarningDetails;
        if ($truncated) {
            array_unshift($warningDetails, 'This legacy restore point is marked incomplete; SHIELD-X did not expand it during migration.');
        }

        $spaceLimited = !empty($progress['space_limited']);
        if ($spaceLimited) {
            array_unshift($warningDetails, RestorePointManager::spaceNotice());
        }

        $files = array_sum(array_column(RestorePointManager::fileNotes($progress), 'count'));
        if ($files > 0) {
            array_unshift($warningDetails, RestorePointManager::fileNotice($progress));
        }

        $pause = $status === 'paused' ? trim((string) ($progress['paused_reason'] ?? '')) : '';
        if ($status === 'paused' && $pause === '') {
            $pause = (string) ($progress['message'] ?? $progress['error'] ?? '');
        }
        return [
            'status' => $status,
            'reason' => (string) ($progress['reason'] ?? ''),
            'restore_id' => (string) ($progress['restore_id'] ?? ''),
            'files' => (int) ($progress['files'] ?? 0),
            'bytes_exported' => (int) ($progress['bytes_exported'] ?? 0),
            'database_backup_id' => (string) ($progress['database_backup_id'] ?? ''),
            'truncated' => $truncated,
            'space_limited' => $spaceLimited,
            'warning_count' => ($truncated ? 1 : 0) + ($spaceLimited ? 1 : 0) + $files + $databaseWarningCount,
            'warning_details' => $this->sanitizeWarningDetails($warningDetails),
            'duration_ms' => (int) round((microtime(true) - $started) * 1000),
            'error' => $status === 'failed' ? (string) ($progress['error'] ?? $progress['message'] ?? 'Restore point failed.') : $pause,
            'message' => (string) ($progress['message'] ?? ''),
            'paused_reason' => $pause,
            'percent' => (int) ($progress['percent'] ?? ($status === 'completed' ? 100 : 0)),
            'scheduled_progressive' => true,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function runProgressiveRestorePoint(array $state, bool $force, bool $needsCheckpoint): array
    {
        $restoreId = (string) ($state['restore_id'] ?? '');
        $forced = $force || !empty($state['forced']);
        $upload = !empty($state['upload']);
        $databaseId = (string) ($state['database_backup_id'] ?? '');
        $destination = $restoreId === '' ? ScheduledTransferQueue::captureDestination()
            : (string) ($state['destination'] ?? ScheduledTransferQueue::UNBOUND);

        if ($restoreId === '') {
            $started = $this->restorePoints->startProgressiveCreate('scheduled_restore_point', [], 0, $this->settings->includeDatabase());
            $restoreId = (string) ($started['restore_id'] ?? '');
            if ($restoreId === '' || (string) ($started['status'] ?? '') === 'failed') {
                self::deleteProgressState();

                return $started;
            }
            $upload = false;
            $needsCheckpoint = true;
        }

        // Pin the source before a batch can finish and remove its capture job.
        if (($needsCheckpoint || ($force && empty($state['forced'])))
            && !$this->writeProgressState($restoreId, $upload, $forced, $destination, !empty($state['retry_continuation']), $databaseId, $state['handoff_attempts'] ?? null)) {
            return $this->checkpointPause($restoreId);
        }

        $bound = $destination !== '' && $destination !== ScheduledTransferQueue::UNBOUND;
        $delivering = $upload && $bound;
        $stopped = false;
        if ($delivering) {
            // A server can stop this worker at any time. Count the try and plan the next one before the upload starts.
            $mark = BackupStorageManager::fromWordPress()->uploadMark($restoreId);
            $tries = ($state['upload_mark'] ?? '') === $mark ? max(0, (int) ($state['upload_tries'] ?? 0)) + 1 : 1;
            $stopped = $tries > self::UPLOAD_TRIES;
            if (!$stopped) {
                if (!$this->writeProgressState($restoreId, true, $forced, $destination, true, $databaseId, $state['handoff_attempts'] ?? null,
                    ['upload_mark' => $mark, 'upload_tries' => $tries])) {
                    return $this->checkpointPause($restoreId);
                }
                SchedulerBridge::ensureContinuation(self::HOOK, [self::PROGRESS_CONTINUATION_ARG], self::PROGRESS_CONTINUATION_DELAY * (1 << ($tries - 1)));
            }
        }

        if ($stopped) {
            $message = __('The server stopped the Google Drive upload several times. SHIELD-X tries again later. The local backup was kept.', 'xerotact-shield-x-security');
            $progress = ['ok' => true, 'status' => 'paused', 'remote_status' => 'paused', 'restore_id' => $restoreId, 'destination' => $destination,
                'database_backup_id' => $databaseId, 'message' => $message, 'paused_reason' => $message];
        } else {
            $progress = $upload ? $this->restorePoints->localRestorePointResult($restoreId)
                : $this->captureWithinBudget($restoreId);
        }
        // A worker may have stopped after publishing the manifest but before saving the upload phase.
        if (!$upload && ($progress['status'] ?? '') === 'failed' && $this->restorePoints->completedLocalManifest($restoreId) !== []) {
            $progress = $this->restorePoints->localRestorePointResult($restoreId);
        }
        $status = (string) ($progress['status'] ?? 'failed');
        $transferAttempted = $stopped;
        if ($delivering && $status === 'failed') {
            // Verification failed before delivery. Hand the pin to the queue before clearing either cursor.
            $progress['remote_status'] = 'failed';
            $progress['transfer_blocked'] = true;
            $progress['destination'] = $destination;
            $progress['database_backup_id'] = $databaseId;
        }
        if ($status === 'completed' && $destination !== '') {
            if (!$upload) {
                // The local point is durable, so its remote transfer can start on the next tick.
                $upload = true;
                $progress['status'] = $status = 'running';
            } else {
                $transferAttempted = true;
                $progress = BackupStorageManager::fromWordPress()->limitStep($this->uploadSeconds)->deliverScheduled($restoreId, $progress, $destination);
                if (!empty($progress['upload_continues'])) {
                    $total = max(1, (int) ($progress['upload_total'] ?? 0));
                    return ['status' => 'running', 'reason' => 'scheduled_restore_point_continuing',
                        'percent' => min(99, (int) floor(100 * (int) ($progress['upload_done'] ?? 0) / $total)),
                        'message' => ScheduledTransferQueue::progressMessage($progress)] + $progress;
                }
                $remote = (string) ($progress['remote_status'] ?? '');
                if ($remote !== 'uploaded') {
                    $progress['status'] = $status = $remote === 'paused' ? 'paused' : 'failed';
                    $progress['remote_status'] = $status;
                    $progress['message'] = (string) ($progress['storage_message'] ?? 'The scheduled Google Drive upload could not be verified.');
                }
            }
        }

        if ($delivering && function_exists('wp_clear_scheduled_hook')) {
            // This upload step ended in this request. The code below plans what comes next.
            wp_clear_scheduled_hook(self::HOOK, [self::PROGRESS_CONTINUATION_ARG]);
        }

        if (!$transferAttempted && in_array($status, ['running', 'paused'], true)) {
            // Preserve a paused job cursor. Removing it here would cause the
            // next cron invocation to start a new restore point and abandon
            // the immutable parts already captured.
            $databaseId = (string) ($progress['database_backup_id'] ?? $databaseId);
            if (!$this->writeProgressState($restoreId, $upload, $forced, $destination, $status === 'running', $databaseId)) {
                return $this->checkpointPause($restoreId);
            }
            $progress['reason'] = $status === 'paused'
                ? 'scheduled_restore_point_paused'
                : 'scheduled_restore_point_continuing';

            return $progress;
        }

        if (($transferAttempted || $status === 'completed' || !empty($progress['transfer_blocked']))
            && !ScheduledTransferQueue::captured(self::HOOK, $restoreId, $progress)) {
            $attempts = isset($state['handoff_attempts']) ? max(0, (int) $state['handoff_attempts']) + 1 : 0;
            $retry = $attempts < self::HANDOFF_RETRIES;
            if ($this->writeProgressState($restoreId, true, $forced, $destination, $retry, $databaseId, $attempts)
                && $retry && SchedulerBridge::ensureContinuation(self::HOOK, [self::PROGRESS_CONTINUATION_ARG],
                    self::PROGRESS_CONTINUATION_DELAY * (1 << $attempts))) {
                return $this->checkpointPause($restoreId, true);
            }
            return $this->checkpointPause($restoreId);
        }

        self::deleteProgressState();
        if (self::readProgressState() !== [] || !$this->restorePoints->clearScheduledCheckpoint()) {
            return $this->checkpointPause($restoreId);
        }
        if (($progress['retire_local'] ?? null) instanceof \Closure) {
            $progress['retire_local']();
        }
        return $progress;
    }

    /** One schedule tick uses its whole time budget. A large site would otherwise need days for its first full copy. */
    private function captureWithinBudget(string $restoreId): array
    {
        $deadline = microtime(true) + $this->captureSeconds;
        $progress = [];
        $unchanged = 0;
        do {
            $previous = $progress;
            $progress = $this->restorePoints->runProgressiveCreateBatch($restoreId, self::PROGRESS_BATCH_FILES, max(2, (int) ceil($deadline - microtime(true))));
            $unchanged = $progress === $previous ? $unchanged + 1 : 0;
            if ($unchanged > 0) {
                // A short step can leave the numbers as they are. More of them mean that another request holds this job.
                usleep(100000);
            }
        } while (($progress['status'] ?? '') === 'running' && $unchanged < 4 && microtime(true) < $deadline);

        return $progress;
    }

    /**
     * The option lease works everywhere, but outlives a worker that the server stopped. The file lock does not.
     *
     * @return resource|false|null False when file locks are not available, null when another worker holds it.
     */
    private static function openWorkerLock()
    {
        $directory = \ShieldX\Storage\FileStorage::fromWordPress()->baseDir() . '/restore-points';
        $path = $directory . '/.scheduled-worker-' . (function_exists('get_current_blog_id') ? (int) get_current_blog_id() : 1) . '.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Private advisory lock.
        $lock = is_link($directory) || is_link($path) || !is_dir($directory) ? false : @fopen($path, 'c+b');
        if (!is_resource($lock)) {
            return false;
        }
        if (flock($lock, LOCK_EX | LOCK_NB, $busy)) {
            return $lock;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Private advisory lock.
        fclose($lock);

        return $busy ? null : false;
    }

    /** File locks are only certain between workers of one server that use the same folder. */
    private static function workerPlace(): string
    {
        $host = function_exists('gethostname') ? (string) gethostname() : '';

        return $host === '' ? '' : hash('sha256', $host . '|' . \ShieldX\Storage\FileStorage::fromWordPress()->baseDir());
    }

    /** @param mixed $lease */
    private static function leaseIsFromHere($lease): bool
    {
        return is_array($lease) && is_string($lease['place'] ?? null) && $lease['place'] !== '' && $lease['place'] === self::workerPlace();
    }

    private function acquireLock(): bool
    {
        $token = bin2hex(random_bytes(16));
        $worker = self::openWorkerLock();
        if ($worker === null) {
            return false;
        }
        if ($this->claimLease($token, $worker !== false)) {
            $this->workerLock = $worker ?: null;
            return true;
        }
        if ($worker !== false) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Private advisory lock.
            fclose($worker);
        }

        return false;
    }

    private function claimLease(string $token, bool $locked): bool
    {
        if (function_exists('add_option') && function_exists('get_option') && function_exists('delete_option')) {
            $state = [
                'owner' => $token,
                'expires' => time() + self::LOCK_TTL,
            ] + ($locked ? ['place' => self::workerPlace()] : []);

            if (ScheduledBackupLease::claim(self::LOCK_KEY, $state)) {
                $this->lockOwnerToken = $token;
                return true;
            }
            $stopped = $locked ? get_option(self::LOCK_KEY) : null;
            if (self::leaseIsFromHere($stopped)) {
                // Its worker held the same file lock, so it no longer runs.
                ScheduledBackupLease::release(self::LOCK_KEY, (string) ($stopped['owner'] ?? ''));
                if (ScheduledBackupLease::claim(self::LOCK_KEY, $state)) {
                    $this->lockOwnerToken = $token;
                    return true;
                }
            }
            return false;
        }

        if (!function_exists('get_transient') || !function_exists('set_transient')) {
            return true;
        }

        if (get_transient(self::LOCK_KEY)) {
            return false;
        }

        set_transient(self::LOCK_KEY, $token, self::LOCK_TTL);
        $this->lockOwnerToken = $token;

        return true;
    }

    /** The database was replaced by an older copy. The local checkpoint still protects a backup that is running now. */
    public static function forgetRestoredRun(): void
    {
        self::deleteProgressState();
        self::releaseLock();
    }

    private static function releaseLock(): void
    {
        if (function_exists('delete_option')) {
            delete_option(self::LOCK_KEY);
        }

        if (function_exists('delete_transient')) {
            delete_transient(self::LOCK_KEY);
        }
    }

    private function releaseOwnedLock(): void
    {
        $token = $this->lockOwnerToken;
        $worker = $this->workerLock;
        $this->lockOwnerToken = '';
        $this->workerLock = null;
        try {
            if ($token === '') {
                return;
            }

            if (function_exists('get_option') && function_exists('delete_option')) {
                ScheduledBackupLease::release(self::LOCK_KEY, $token);
            }

            if (function_exists('get_transient') && function_exists('delete_transient') && get_transient(self::LOCK_KEY) === $token) {
                delete_transient(self::LOCK_KEY);
            }
        } finally {
            if (is_resource($worker)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Private advisory lock.
                fclose($worker);
            }
        }
    }

    /**
     * @return array<string,mixed>
     */
    private static function lockState(): array
    {
        if (function_exists('get_option')) {
            $state = get_option(self::LOCK_KEY, []);
            if (is_array($state) && (int) ($state['expires'] ?? 0) >= time()) {
                $worker = self::leaseIsFromHere($state) ? self::openWorkerLock() : null;
                if (!is_resource($worker)) {
                    return $state;
                }
                // The worker stopped without giving back its lease. The next run takes it over.
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Private advisory lock.
                fclose($worker);
                return [];
            }
        }

        $transient = function_exists('get_transient') ? get_transient(self::LOCK_KEY) : false;

        return $transient ? ['owner' => (string) $transient, 'expires' => time() + self::LOCK_TTL] : [];
    }

    private static function scheduleContinuation(): bool
    {
        return SchedulerBridge::ensureContinuation(self::HOOK, [self::PROGRESS_CONTINUATION_ARG], self::PROGRESS_CONTINUATION_DELAY);
    }

    private static function clearScheduledEvents(): void
    {
        if (!function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        wp_clear_scheduled_hook(self::HOOK, []);
        wp_clear_scheduled_hook(self::HOOK, [self::PROGRESS_CONTINUATION_ARG]);
    }

    /**
     * @return array<string,mixed>
     */
    private static function readProgressState(): array
    {
        if (!function_exists('get_option')) {
            return [];
        }

        $state = get_option(self::PROGRESS_OPTION, []);

        return is_array($state) ? $state : [];
    }

    public static function checkpointNotice(bool $scheduled): string
    {
        return $scheduled
            ? __('Could not queue the restore point for delivery. An automatic retry is scheduled.', 'xerotact-shield-x-security')
            : __('Could not save scheduled backup progress. Check the database and local storage, then select Run now to retry.', 'xerotact-shield-x-security');
    }

    private function checkpointPause(string $restoreId, bool $scheduled = false): array
    {
        $message = self::checkpointNotice($scheduled);
        return [
            'status' => 'paused',
            'restore_id' => $restoreId,
            'reason' => $scheduled ? 'restore_handoff_retry' : 'restore_progress_write_failed',
            'paused_reason' => $message,
            'message' => $message,
        ];
    }

    private function writeProgressState(string $restoreId, bool $upload, bool $forced, string $destination, bool $retry, string $databaseId, ?int $attempts = null, array $extra = []): bool
    {
        $state = [
            'restore_id' => $restoreId,
            'destination' => $destination,
            'database_backup_id' => $databaseId,
            'upload' => $upload,
            'forced' => $forced,
            'retry_continuation' => $retry,
            'updated_at' => self::formatTimestamp(time()),
        ] + $extra;
        if ($attempts !== null) {
            $state['handoff_attempts'] = $attempts;
        }
        $local = $this->restorePoints->saveScheduledCheckpoint($state);
        $updated = update_option(self::PROGRESS_OPTION, $state, false);
        return $local && \ShieldX\Core\RequestCache::confirmOptionWrite(self::PROGRESS_OPTION, $state, $updated);
    }

    private static function deleteProgressState(): void
    {
        if (function_exists('delete_option')) {
            delete_option(self::PROGRESS_OPTION);
        }
    }

    /**
     * @param array<string,mixed> $result
     */
    private function sendNotification(array $result): bool
    {
        if (!NotificationManager::notificationsAddonActive() || !function_exists('wp_mail')) {
            return false;
        }

        $paused = ($result['status'] ?? '') === 'paused';
        $failed = $paused || ($result['status'] ?? '') === 'failed';
        $warningCount = (int) ($result['warning_count'] ?? 0);
        $critical = $failed;
        $stored = NotificationSettings::stored(ScheduledRestorePointSettings::OPTION_NAME);
        if (!$stored) {
            return false;
        }
        $settings = new ScheduledRestorePointSettings($stored);
        $shouldSend = $settings->emailReportsEnabled()
            || ($warningCount > 0 && $settings->alertOnWarning())
            || ($failed && $settings->alertOnFailure());

        if ((!$critical && ($warningCount < 1 || ($result['status'] ?? '') !== 'completed')) || !$shouldSend || !NotificationManager::allowsImmediateMail($critical)) {
            return false;
        }

        $recipients = $settings->deliveryRecipients();
        if (empty($recipients)) {
            return false;
        }

        $subject = $this->mailSubject($result);

        return NotificationMail::send(
            $recipients,
            $subject,
            EmailTemplate::render($subject, $this->mailContent($result), 'SHIELD-X scheduled restore point report'),
            $paused ? 'restore_point.scheduled_paused' : ($failed ? 'restore_point.scheduled_failed' : 'restore_point.scheduled_completed')
        );
    }

    /**
     * @param array<string,mixed> $result
     */
    private function mailSubject(array $result): string
    {
        $siteName = function_exists('get_bloginfo') ? (string) get_bloginfo('name') : 'WordPress';

        if ((string) ($result['status'] ?? '') === 'failed') {
            return sprintf('[SHIELD-X] Scheduled restore point failed on %s', $siteName);
        }

        if ((string) ($result['status'] ?? '') === 'paused') {
            /* translators: %s: site name. */
            return sprintf(__('[SHIELD-X] Scheduled restore point paused on %s', 'xerotact-shield-x-security'), $siteName);
        }

        if ((int) ($result['warning_count'] ?? 0) > 0) {
            return sprintf('[SHIELD-X] Scheduled restore point completed with warnings on %s', $siteName);
        }

        return sprintf('[SHIELD-X] Scheduled restore point completed on %s', $siteName);
    }

    /**
     * @param array<string,mixed> $result
     */
    private function mailContent(array $result): string
    {
        $status = (string) ($result['status'] ?? 'unknown');
        $failed = $status === 'failed';
        $warningCount = (int) ($result['warning_count'] ?? 0);
        $restoreId = (string) ($result['restore_id'] ?? '');
        $databaseBackupId = (string) ($result['database_backup_id'] ?? '');

        $title = $failed ? 'Restore point failed' : ($warningCount > 0 ? 'Restore point completed with warnings' : 'Restore point completed');
        $message = $failed
            ? 'The scheduled restore point could not complete. Review the error before relying on this restore window.'
            : ($warningCount > 0 ? 'The restore point finished, but SHIELD-X recorded warnings that should be reviewed.' : 'The scheduled restore point completed successfully.');

        if ($status === 'paused') {
            $failed = true;
            $title = __('Restore point paused', 'xerotact-shield-x-security');
            $message = __('The scheduled restore point is not finished. SHIELD-X tries again at each scheduled run. Correct the cause below so new restore points can be completed.', 'xerotact-shield-x-security');
        }

        $html = EmailTemplate::notice($title, $message, $failed ? 'critical' : ($warningCount > 0 ? 'warning' : 'success'));
        $details = [
            'Status' => $status,
            'Restore point ID' => $restoreId !== '' ? $restoreId : 'n/a',
            'Files captured' => (string) ($result['files'] ?? 0),
            'Bytes exported' => (string) ($result['bytes_exported'] ?? 0),
            'Database backup' => $databaseBackupId !== '' ? $databaseBackupId : 'n/a',
            'Warnings' => (string) $warningCount,
        ];

        if (!empty($result['error'])) {
            $details['Error'] = (string) $result['error'];
        }

        $warningDetails = $this->sanitizeWarningDetails((array) ($result['warning_details'] ?? []));
        if ($warningCount > 0 && !empty($warningDetails)) {
            $details['Warning details'] = implode('; ', $warningDetails);
        }

        $html .= EmailTemplate::details($details);

        $detailUrl = function_exists('admin_url') ? admin_url('admin.php?page=shield-x-backup#shieldx-restore-points') : '';
        if ($detailUrl !== '') {
            $html .= EmailTemplate::button('View restore points', $detailUrl);
        }

        return $html;
    }

    /**
     * @param array<string,mixed> $context
     */
    private function log(string $level, string $event, array $context): void
    {
        if (!$this->logger) {
            return;
        }

        if ($level === 'warning') {
            $this->logger->warning($event, $context);
            return;
        }

        $this->logger->info($event, $context);
    }

    private static function formatTimestamp(int $timestamp): string
    {
        if ($timestamp <= 0) {
            return '';
        }

        return function_exists('wp_date') ? wp_date('Y-m-d H:i:s', $timestamp) : gmdate('Y-m-d H:i:s', $timestamp);
    }

    /**
     * @param array<int,mixed> $warnings
     * @return array<int,string>
     */
    private function sanitizeWarningDetails(array $warnings): array
    {
        $clean = [];
        foreach ($warnings as $warning) {
            $warning = trim(preg_replace('/[\r\n\t]+/', ' ', (string) $warning) ?: '');
            if ($warning === '') {
                continue;
            }

            $clean[] = substr($warning, 0, 240);
            if (count($clean) >= 20) {
                break;
            }
        }

        return array_values(array_unique($clean));
    }

    private static function intervalForRecurrence(string $recurrence): int
    {
        $hour = defined('HOUR_IN_SECONDS') ? (int) HOUR_IN_SECONDS : 3600;
        $day = defined('DAY_IN_SECONDS') ? (int) DAY_IN_SECONDS : 86400;

        switch ($recurrence) {
            case 'hourly':
                return $hour;
            case 'twicedaily':
                return 12 * $hour;
            case 'weekly':
                return 7 * $day;
            case 'daily':
            default:
                return $day;
        }
    }
}
