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

final class ScheduledBackupRunner
{
    public const HOOK = 'shieldx_scheduled_backup';
    public const CONTINUATION_ARG = 'progress';
    private const LOCK_KEY = 'shieldx_scheduled_backup_lock';
    private const LOCK_TTL = 1800;
    public const PROGRESS_OPTION = 'shieldx_scheduled_backup_progress';
    private const CONTINUATION_DELAY = 60;
    private const HANDOFF_RETRIES = 3;

    /** @var DatabaseBackupManager */
    private $backupManager;

    /** @var ScheduledBackupSettings */
    private $settings;

    /** @var AuditLogger|null */
    private $logger;

    /** @var string */
    private $lockOwnerToken = '';

    public function __construct(DatabaseBackupManager $backupManager, ScheduledBackupSettings $settings, ?AuditLogger $logger = null)
    {
        $this->backupManager = $backupManager;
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

    public static function ensureScheduled(ScheduledBackupSettings $settings, bool $force = false): void
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event') || !function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        if (!SchedulerBridge::active()) {
            wp_clear_scheduled_hook(self::HOOK, []);
            return;
        }

        if (!$settings->enabled()) {
            wp_clear_scheduled_hook(self::HOOK, []);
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
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::HOOK, []);
            wp_clear_scheduled_hook(self::HOOK, [self::CONTINUATION_ARG]);
            wp_clear_scheduled_hook(self::HOOK, [ScheduledTransferQueue::ARG]);
        }
        if (!$discardProgress) {
            return;
        }
        DatabaseBackupManager::fromWordPress()->clearScheduledCheckpoint();
        if (function_exists('delete_option')) {
            delete_option(self::PROGRESS_OPTION);
        }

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

    public static function retryContinuation(): void
    {
        ScheduledTransferQueue::schedule(self::HOOK);
        $progress = get_option(self::PROGRESS_OPTION, []);
        if (defined('WPINC')) {
            $checkpoint = DatabaseBackupManager::fromWordPress()->scheduledCheckpoint();
            if ($checkpoint === null) {
                return;
            }
            $progress = $checkpoint ?: $progress;
        }
        if (empty($progress['retry_continuation']) || empty($progress['backup_id']) || self::isLocked()) {
            return;
        }
        if (!empty($progress['forced']) || (SchedulerBridge::active() && ScheduledBackupSettings::fromWordPress()->enabled())) {
            $attempt = min(self::HANDOFF_RETRIES, max(0, (int) ($progress['handoff_attempts'] ?? 0)));
            SchedulerBridge::ensureContinuation(self::HOOK, [self::CONTINUATION_ARG], self::CONTINUATION_DELAY * (1 << $attempt), true);
        }
    }

    public static function isLocked(): bool
    {
        return self::lockState() !== [];
    }

    public function cancelBlockedUpload(string $id): array
    {
        if (!$this->acquireLock()) {
            return ['ok' => false, 'message' => __('A database backup is busy. Retry when it finishes.', 'xerotact-shield-x-security')];
        }
        try {
            $active = $this->backupManager->scheduledCheckpoint();
            $progress = get_option(self::PROGRESS_OPTION, []);
            if ($active === null || ($active['backup_id'] ?? '') === $id || ($progress['backup_id'] ?? '') === $id
                || !ScheduledTransferQueue::cancelBlockedDatabaseUpload($id)) {
                return ['ok' => false, 'message' => __('The database transfer could not be canceled. Refresh the list and try again.', 'xerotact-shield-x-security')];
            }
            return ['ok' => true];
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
            $this->safeLog('warning', 'backup.upload_queue_cleared', [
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
                $this->safeLog('warning', 'backup.schedule_skipped', ['reason' => 'lock_active']);

                return [
                    'status' => 'skipped',
                    'reason' => 'lock_active',
                    'error' => 'Another scheduled backup is already running.',
                ];
            }
            $lockAcquired = true;

            if ($retryUpload) {
                return ScheduledTransferQueue::retry(self::HOOK, [$this->backupManager, 'retryScheduledUpload'], $requestedId);
            }
            $checkpoint = $this->backupManager->scheduledCheckpoint();
            if ($checkpoint === null) {
                throw new \RuntimeException(__('Scheduled database progress could not be verified. Check local backup storage.', 'xerotact-shield-x-security'));
            }
            $stored = get_option(self::PROGRESS_OPTION, []);
            if ($checkpoint === [] && is_array($stored) && !empty($stored['backup_id']) && empty($stored['upload'])
                && !$this->backupManager->hasUnfinishedBackup((string) $stored['backup_id'])) {
                // A restored database can bring back the progress of a backup that already finished.
                delete_option(self::PROGRESS_OPTION);
                $stored = [];
            }
            $progress = $checkpoint ?: (is_array($stored) ? $stored : []);
            $id = (string) ($progress['backup_id'] ?? '');
            if ($continuation && ($id === '' || (!$this->settings->enabled() && empty($progress['forced'])))) {
                return ['status' => 'skipped', 'reason' => 'no_active_scheduled_backup'];
            }
            if ($continuation && isset($progress['handoff_attempts']) && empty($progress['retry_continuation'])) {
                return ['status' => 'skipped', 'reason' => 'handoff_paused'];
            }
            $destination = $id === '' ? ScheduledTransferQueue::captureDestination()
                : (string) ($progress['destination'] ?? ScheduledTransferQueue::UNBOUND);
            if ($id === '') {
                $started = $this->backupManager->startProgressiveBackup([], 0, false, true);
                $id = (string) ($started['backup_id'] ?? '');
                if ($id === '' || ($started['status'] ?? '') !== 'running') {
                    $result = $this->normalizeResult($started);
                }
            }
            if (!isset($result)) {
                $cursor = ['backup_id' => $id, 'forced' => $force || !empty($progress['forced']), 'destination' => $destination];
                if (!$checkpoint || $stored !== $checkpoint || ($force && empty($progress['forced']))) {
                    if (!$this->saveProgress($cursor + $progress)) {
                        return $this->checkpointPause($id);
                    }
                }
                $args = [self::CONTINUATION_ARG];
                $queued = SchedulerBridge::ensureContinuation(self::HOOK, $args, self::CONTINUATION_DELAY, true);
                if (!$continuation && !empty($progress['backup_id']) && empty($progress['upload'])) {
                    // Retry a storage pause once per normal schedule or explicit Run now.
                    $this->backupManager->resumeProgressiveBackup($id);
                }
                $created = !empty($progress['upload'])
                    ? $this->backupManager->retryScheduledUpload($id, $destination, (string) ($progress['archive_sha256'] ?? ''))
                    : $this->backupManager->runProgressiveBackupBatch($id, 1000, 8, true);
                if ($destination !== '' && ($created['status'] ?? '') === 'completed' && !isset($created['remote_status'])) {
                    // A stopped worker must resume delivery of this archive, never a fresh dump.
                    $created['archive_sha256'] = (string) hash_file('sha256', $created['path']);
                    if (!$this->saveProgress($cursor + ['upload' => true, 'retry_continuation' => true, 'archive_sha256' => $created['archive_sha256']])) {
                        return $this->checkpointPause($id);
                    }
                    $created = BackupStorageManager::fromWordPress()->deliverScheduled($id, $created, $destination);
                }
                $result = $this->normalizeResult($created);
                if (!empty($created['busy']) || $result['status'] === 'running') {
                    if (!$this->saveProgress($cursor + ['retry_continuation' => true])) {
                        return $this->checkpointPause($id);
                    }
                    if (!empty($created['busy'])) {
                        $result['status'] = 'paused';
                        $result['paused_reason'] = $result['message'];
                    }
                    if (!$queued) {
                        $result = SchedulerBridge::pausedContinuation($result);
                        $this->safeLog('warning', 'backup.schedule_continuation_failed', ['backup_id' => $id]);
                    }
                    $this->safeRecordRun($result, false);
                    return $result;
                }
                wp_clear_scheduled_hook(self::HOOK, $args);
                if ((($created['status'] ?? '') === 'completed' || !empty($created['transfer_blocked']))
                    && !ScheduledTransferQueue::captured(self::HOOK, $id, $created)) {
                    $attempts = $continuation && !empty($progress['upload'])
                        ? max(0, (int) ($progress['handoff_attempts'] ?? 0)) + 1 : 0;
                    $retry = empty($created['transfer_blocked']) && $attempts < self::HANDOFF_RETRIES;
                    if ($this->saveProgress($cursor + [
                        'upload' => true,
                        'archive_sha256' => (string) ($created['archive_sha256'] ?? ''),
                        'handoff_attempts' => $attempts,
                        'retry_continuation' => $retry,
                    ]) && $retry) {
                        $scheduled = SchedulerBridge::ensureContinuation(self::HOOK, $args, self::CONTINUATION_DELAY * (1 << $attempts));
                        return $this->checkpointPause($id, $scheduled);
                    }
                    return $this->checkpointPause($id);
                }
                if ($result['status'] === 'paused' && empty($created['remote_status'])) {
                    if (!$this->saveProgress($cursor)) {
                        return $this->checkpointPause($id);
                    }
                } else {
                    delete_option(self::PROGRESS_OPTION);
                    if (get_option(self::PROGRESS_OPTION, []) !== [] || !$this->backupManager->clearScheduledCheckpoint()) {
                        return $this->checkpointPause($id);
                    }
                    if (($created['retire_local'] ?? null) instanceof \Closure) {
                        $created['retire_local']();
                        $result['local_exists'] = is_file((string) ($created['path'] ?? ''));
                    }
                }
            }
            $reportRequested = false;
            $notified = $this->safeSendNotification($result, $reportRequested);
            $this->safeRecordRun($result, $notified);
            if (!SchedulerBridge::controlsTask('core.backup.database')) {
                $this->safeEnsureScheduled();
            }

            $isFailure = $result['status'] === 'failed';
            $isPaused = $result['status'] === 'paused';
            $this->safeLog(($isFailure || $isPaused) ? 'warning' : 'info', ($isFailure || $isPaused) ? 'backup.scheduled_failed' : 'backup.scheduled_completed', [
                'backup_id' => (string) ($result['backup_id'] ?? ''),
                'status' => (string) ($result['status'] ?? ''),
                'tables' => (int) ($result['tables'] ?? 0),
                'rows_exported' => (int) ($result['rows_exported'] ?? 0),
                'warning_count' => (int) ($result['warning_count'] ?? 0),
                'report_requested' => $reportRequested,
                'notified' => $notified,
            ]);

            return $result;
        } catch (\Throwable $error) {
            $result = [
                'status' => 'failed',
                'backup_id' => '',
                'tables' => 0,
                'rows_exported' => 0,
                'size' => 0,
                'duration_ms' => 0,
                'warning_count' => 0,
                'error' => $error->getMessage(),
            ];
            $reportRequested = false;
            $notified = $this->safeSendNotification($result, $reportRequested);
            $this->safeRecordRun($result, $notified);
            $this->safeLog('warning', 'backup.scheduled_failed', [
                'error' => $error->getMessage(),
                'report_requested' => $reportRequested,
                'notified' => $notified,
            ]);

            return $result;
        } finally {
            if ($lockAcquired) {
                $this->safeReleaseOwnedLock();
            }
        }
    }

    /**
     * @param array<string,mixed> $result
     */
    private function safeSendNotification(array $result, bool &$reportRequested): bool
    {
        try {
            return $this->sendNotification($result, $reportRequested);
        } catch (\Throwable $error) {
            $this->safeLog('warning', 'backup.notification_failed', ['error' => $error->getMessage()]);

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
            $this->safeLog('warning', 'backup.record_run_failed', ['error' => $error->getMessage()]);
        }
    }

    private function safeReleaseOwnedLock(): void
    {
        try {
            $this->releaseOwnedLock();
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X scheduled backup lock release failed: ' . $error->getMessage());
        }
    }

    private function safeEnsureScheduled(): void
    {
        try {
            self::ensureScheduled($this->settings);
        } catch (\Throwable $error) {
            $this->safeLog('warning', 'backup.reschedule_failed', ['error' => $error->getMessage()]);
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
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scheduled backup log failed for %s: %s', $event, $error->getMessage()));
        }
    }

    /**
     * @param array<string,mixed> $created
     * @return array<string,mixed>
     */
    private function normalizeResult(array $created): array
    {
        $ok = !empty($created['ok']);
        $createdStatus = (string) ($created['status'] ?? '');
        $status = in_array($createdStatus, ['running', 'paused'], true) ? $createdStatus : ($ok ? 'completed' : 'failed');
        $warningCount = max(0, (int) ($created['warning_count'] ?? $created['truncated_tables'] ?? 0));
        $remote = (string) ($created['remote_status'] ?? '');
        if (in_array($remote, ['failed', 'paused'], true)) {
            $status = $remote;
            $created['message'] = (string) ($created['storage_message'] ?? __('Google Drive upload could not be verified.', 'xerotact-shield-x-security'));
            $created['warning_details'][] = $created['message'];
        }

        return [
            'status' => $status,
            'backup_id' => (string) ($created['backup_id'] ?? ''),
            'tables' => (int) ($created['tables'] ?? 0),
            'rows_exported' => (int) ($created['rows_exported'] ?? 0),
            'size' => (int) ($created['size'] ?? 0),
            'duration_ms' => (int) ($created['duration_ms'] ?? 0),
            'warning_count' => $warningCount,
            'truncated_tables' => max(0, (int) ($created['truncated_tables'] ?? 0)),
            'remote_status' => $remote,
            'local_exists' => !empty($created['local_exists']),
            'warning_details' => $this->sanitizeWarningDetails((array) ($created['warning_details'] ?? [])),
            'error' => in_array($status, ['running', 'completed'], true) ? '' : (string) ($created['message'] ?? 'Database backup failed.'),
            'paused_reason' => $status === 'paused' ? (string) ($created['paused_reason'] ?? $created['message'] ?? '') : '',
            'message' => (string) ($created['message'] ?? ''),
        ];
    }

    private function saveProgress(array $state): bool
    {
        $local = $this->backupManager->saveScheduledCheckpoint($state);
        $updated = update_option(self::PROGRESS_OPTION, $state, false);
        return $local && \ShieldX\Core\RequestCache::confirmOptionWrite(self::PROGRESS_OPTION, $state, $updated);
    }

    private function checkpointPause(string $id, bool $scheduled = false): array
    {
        $message = $scheduled
            ? __('Could not queue the database backup for delivery. An automatic retry is scheduled.', 'xerotact-shield-x-security')
            : __('Could not save scheduled database progress. Check storage and use Run now to retry.', 'xerotact-shield-x-security');
        $result = $this->normalizeResult(['status' => 'paused', 'backup_id' => $id, 'message' => $message]);
        $this->safeRecordRun($result, false);
        return $result;
    }

    private function acquireLock(): bool
    {
        $token = bin2hex(random_bytes(16));
        if (function_exists('add_option') && function_exists('get_option') && function_exists('delete_option')) {
            $state = [
                'owner' => $token,
                'expires' => time() + self::LOCK_TTL,
            ];

            if (ScheduledBackupLease::claim(self::LOCK_KEY, $state)) {
                $this->lockOwnerToken = $token;
                return true;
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
        delete_option(self::PROGRESS_OPTION);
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
        $this->lockOwnerToken = '';
        if ($token === '') {
            return;
        }

        if (function_exists('get_option') && function_exists('delete_option')) {
            ScheduledBackupLease::release(self::LOCK_KEY, $token);
        }

        if (function_exists('get_transient') && function_exists('delete_transient') && get_transient(self::LOCK_KEY) === $token) {
            delete_transient(self::LOCK_KEY);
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
                return $state;
            }
        }

        $transient = function_exists('get_transient') ? get_transient(self::LOCK_KEY) : false;

        return $transient ? ['owner' => (string) $transient, 'expires' => time() + self::LOCK_TTL] : [];
    }

    /**
     * @param array<string,mixed> $result
     */
    private function sendNotification(array $result, bool &$reportRequested = false): bool
    {
        if (!NotificationManager::notificationsAddonActive() || !function_exists('wp_mail')) {
            return false;
        }

        $failed = in_array((string) ($result['status'] ?? ''), ['failed', 'paused'], true);
        $stored = NotificationSettings::stored(ScheduledBackupSettings::OPTION_NAME);
        if (!$stored) {
            return false;
        }
        $settings = new ScheduledBackupSettings($stored);
        $reportRequested = $this->reportRequested($result, $settings);
        if (!$reportRequested || !NotificationManager::allowsImmediateMail($failed)) {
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
            EmailTemplate::render($subject, $this->mailContent($result), 'SHIELD-X scheduled database backup report'),
            $failed ? 'backup.scheduled_failed' : 'backup.scheduled_completed'
        );
    }

    /**
     * @param array<string,mixed> $result
     */
    private function reportRequested(array $result, ScheduledBackupSettings $settings): bool
    {
        $failed = in_array((string) ($result['status'] ?? ''), ['failed', 'paused'], true);
        $warningCount = (int) ($result['warning_count'] ?? 0);

        return $settings->emailReportsEnabled()
            || ($warningCount > 0 && $settings->alertOnWarning())
            || ($failed && $settings->alertOnFailure());
    }

    /**
     * @param array<string,mixed> $result
     */
    private function mailSubject(array $result): string
    {
        $siteName = function_exists('get_bloginfo') ? (string) get_bloginfo('name') : 'WordPress';

        if ((string) ($result['status'] ?? '') === 'failed') {
            return sprintf('[SHIELD-X] Scheduled database backup failed on %s', $siteName);
        }

        if ((string) ($result['status'] ?? '') === 'paused') {
            return sprintf('[SHIELD-X] Scheduled database backup paused on %s', $siteName);
        }

        if ((int) ($result['warning_count'] ?? 0) > 0) {
            return sprintf('[SHIELD-X] Scheduled database backup completed with warnings on %s', $siteName);
        }

        return sprintf('[SHIELD-X] Scheduled database backup completed on %s', $siteName);
    }

    /**
     * @param array<string,mixed> $result
     */
    private function mailContent(array $result): string
    {
        $status = (string) ($result['status'] ?? 'unknown');
        $failed = in_array($status, ['failed', 'paused'], true);
        $warningCount = (int) ($result['warning_count'] ?? 0);
        $backupId = (string) ($result['backup_id'] ?? '');

        $paused = $status === 'paused';
        $title = $paused ? 'Database backup paused' : ($failed ? 'Database backup failed' : ($warningCount > 0 ? 'Database backup completed with warnings' : 'Database backup completed'));
        $message = $failed
            ? ($paused ? 'The scheduled database backup paused and can resume after the reported storage or provider condition is corrected.' : 'The scheduled database backup could not complete. Review the error before relying on this backup window.')
            : ($warningCount > 0 ? 'The database backup finished, but SHIELD-X recorded warnings that should be reviewed.' : 'The scheduled database backup completed successfully.');

        $html = EmailTemplate::notice($title, $message, $paused ? 'warning' : ($failed ? 'critical' : ($warningCount > 0 ? 'warning' : 'success')));
        $details = [
            'Status' => $status,
            'Backup ID' => $backupId !== '' ? $backupId : 'n/a',
            'Tables' => (string) ($result['tables'] ?? 0),
            'Rows exported' => (string) ($result['rows_exported'] ?? 0),
            'Size' => (string) ($result['size'] ?? 0) . ' bytes',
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

        $detailUrl = function_exists('admin_url') ? admin_url('admin.php?page=shield-x-backup') : '';
        if ($detailUrl !== '') {
            $html .= EmailTemplate::button('View backups', $detailUrl);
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
