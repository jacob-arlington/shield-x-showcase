<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Core\RequestCache;
use ShieldX\Core\SchedulerBridge;
use ShieldX\Core\SetupModeJob;
use ShieldX\Scanner\DatabaseRemediation;
use ShieldX\Security\Hardening;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

use ShieldX\Database\SetupLock;

/**
 * Resumable restore of the changes made by one setup profile.
 */
final class SetupScopeRestore
{
    public const RETRY_OPTION = 'shieldx_setup_scope_lock_retry';
    private const RETRY_DELAYS = [10, 30, 90, 270];
    private const CLEANUP_RETRY_DELAYS = [60, 300, 900, 3600];

    public const OPTION = 'shieldx_setup_scope_restore';
    public const HOOK = 'shieldx_setup_scope_restore_worker';
    public const CLEANUP_OPTION = 'shieldx_setup_scope_cleanup';
    public const CLEANUP_HOOK = 'shieldx_setup_scope_cleanup_worker';

    /** Distinct from the restore point's long-lived archive reference. */
    public static function setupArchivePinOwner(string $restoreId): string
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId) !== 1) {
            throw new \InvalidArgumentException('The setup restore identifier is invalid.');
        }
        return substr(hash('sha256', 'shieldx-setup-restore:' . $restoreId), 0, 32);
    }

    public static function scheduleStageCleanup(string $restoreId): void
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            return;
        }
        $queue = get_option(self::CLEANUP_OPTION, []);
        $queue = is_array($queue) ? $queue : [];
        if (!isset($queue[$restoreId])) {
            $queue[$restoreId] = ['index' => 0, 'plan_hash' => ''];
            self::saveCleanupQueue($queue);
        }
        self::scheduleCleanup($queue);
    }

    private static function saveCleanupQueue(array $queue): void
    {
        $updated = update_option(self::CLEANUP_OPTION, $queue, false);
        if (!RequestCache::confirmOptionWrite(self::CLEANUP_OPTION, $queue, $updated)) {
            throw new \RuntimeException('The setup cleanup queue could not be saved.');
        }
    }

    public static function cleanupPending(string $restoreId): bool
    {
        $queue = get_option(self::CLEANUP_OPTION, []);
        return is_array($queue) && isset($queue[$restoreId]);
    }

    /** @return array{cleanup_pending:bool,cleanup_retry_after:int,cleanup_message:string} */
    public static function cleanupStatus(string $restoreId): array
    {
        $queue = get_option(self::CLEANUP_OPTION, []);
        $pending = is_array($queue) && isset($queue[$restoreId]);
        $retryAt = (int) ($queue[$restoreId]['retry_at'] ?? 0);
        $message = '';
        if ($retryAt > 0) {
            $reason = ($queue[$restoreId]['error'] ?? '') === 'remote_backup'
                ? __('The Google Drive copy could not be verified. Check the connection and the saved files.', 'xerotact-shield-x-security')
                : __('The local backup data could not be verified or released. Check the restore point and local storage.', 'xerotact-shield-x-security');
            /* translators: 1: restore point ID, 2: next cleanup attempt in UTC. */
            $message = $reason . ' ' . sprintf(__('Temporary data for %1$s was retained. Cleanup will retry after %2$s UTC.', 'xerotact-shield-x-security'), $restoreId, gmdate('Y-m-d H:i:s', $retryAt));
        }
        if ($pending && function_exists('wp_next_scheduled') && !wp_next_scheduled(self::CLEANUP_HOOK)) {
            $message = __('Temporary data was retained. Background cleanup is not scheduled. Reopen this page to retry and check WordPress cron.', 'xerotact-shield-x-security');
        }
        return ['cleanup_pending' => $pending, 'cleanup_retry_after' => max(0, $retryAt - time()), 'cleanup_message' => $message];
    }

    public static function forgetStageCleanup(string $restoreId): void
    {
        $queue = get_option(self::CLEANUP_OPTION, []);
        if (is_array($queue) && isset($queue[$restoreId])) {
            unset($queue[$restoreId]);
            self::saveCleanupQueue($queue);
        }
    }

    /** Check remote objects incrementally and confirm the complete set just before release. */
    public function cleanupStageBatch(): void
    {
        try {
            $this->lock();
        } catch (\RuntimeException $failure) {
            \ShieldX\Support\ErrorLog::write($failure->getMessage());
            self::scheduleCleanup((array) get_option(self::CLEANUP_OPTION, []));
            return;
        }
        try {
            $queue = get_option(self::CLEANUP_OPTION, []);
            if (!is_array($queue) || $queue === []) {
                return;
            }
            $setup = SetupModeJob::fromWordPress()->status();
            $restore = $this->storedState();
            if (in_array((string) ($setup['status'] ?? ''), ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true)
                || in_array((string) ($restore['status'] ?? ''), ['running', 'paused', 'uncertain'], true)) {
                self::scheduleCleanup($queue);
                return;
            }
            foreach ($queue as $id => $state) {
                if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', (string) $id) !== 1) {
                    unset($queue[$id]);
                    continue;
                }
                $state = is_array($state) ? $state : [];
                if ((int) ($state['retry_at'] ?? 0) > time()) {
                    continue;
                }
                // Requeue unfinished work at the end so each eligible point gets a turn.
                unset($queue[$id]);
                $failureStage = 'local_stage';
                try {
                    $next = $this->advanceStageCleanup($id, $state, $failureStage);
                    if ($next !== null) {
                        $queue[$id] = $next;
                    }
                } catch (\Throwable $error) {
                    $attempt = min(count(self::CLEANUP_RETRY_DELAYS), max(0, (int) ($state['attempt'] ?? 0)) + 1);
                    $state['attempt'] = $attempt;
                    $state['error'] = $failureStage;
                    $state['retry_at'] = time() + self::CLEANUP_RETRY_DELAYS[$attempt - 1];
                    $queue[$id] = $state;
                }
                break;
            }
            self::saveCleanupQueue($queue);
            self::scheduleCleanup($queue);
        } catch (\Throwable $error) {
            // Retry from durable state if a checkpoint or queue removal could not be saved.
            self::scheduleCleanup((array) get_option(self::CLEANUP_OPTION, []));
        } finally {
            $this->unlock();
        }
    }

    /** Return the next cursor, or null once the stage is safe to release and cleanup has finished. */
    private function advanceStageCleanup(string $id, array $state, string &$failureStage): ?array
    {
        $manager = RestorePointManager::fromWordPress();
        $localManifest = $this->localManifestWithArchivePin($manager, $id);
        if ($localManifest !== []) {
            $events = (array) ($localManifest['scope_events'] ?? []);
            if (($events['status'] ?? '') === 'captured') {
                $backupId = (string) ($localManifest['database_backup']['backup_id'] ?? '');
                $count = (int) ($events['event_count'] ?? -1);
                $db = DatabaseBackupManager::fromWordPress();
                $result = $db->verifySetupEventBackupBatch($backupId, $id, $count);
                if (($result['status'] ?? '') === 'running') {
                    unset($state['attempt'], $state['retry_at'], $state['error']);
                    return $state;
                }
                if (($result['status'] ?? '') !== 'completed') {
                    throw new \RuntimeException('The local setup event archive could not be verified.');
                }
                $db->releaseVerifiedSetupEventStage($backupId, $id, $count);
                SetupDatabaseSnapshot::fromWordPress()->cleanupCompletedEventRehydration($id, $backupId);
                $this->releaseSetupArchivePin($backupId, $id);
            } elseif (($events['status'] ?? '') === 'captured_empty') {
                SetupDatabaseSnapshot::fromWordPress()->deleteEventStage($id);
            }
            return null;
        }
        $failureStage = 'remote_backup';
        $plan = BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan($id);
        $next = $this->verifyCleanupPlan($plan, $state, new GoogleDriveClient(GoogleDriveSettings::fromWordPress(), null, 5, 1));
        if ($next !== null) {
            return $next;
        }
        $failureStage = 'local_stage';
        SetupDatabaseSnapshot::fromWordPress()->deleteEventStage($id, true);
        return null;
    }

    private function verifyCleanupPlan(array $plan, array $state, GoogleDriveClient $drive): ?array
    {
        $encoded = wp_json_encode($plan);
        $hash = is_string($encoded) ? hash('sha256', $encoded) : '';
        $prior = (string) ($state['plan_hash'] ?? '');
        $index = $prior === '' ? 0 : (int) ($state['index'] ?? 0);
        if ($hash === '' || $index < 0 || $index > count($plan)) {
            throw new \RuntimeException('The remote cleanup catalog changed and requires review.');
        }
        if ($prior !== '' && !hash_equals($prior, $hash)) {
            if (!SetupScopeDownload::matchesLegacyPlan($plan, $prior)) {
                throw new \RuntimeException('The remote cleanup catalog changed and requires review.');
            }
            $index = 0;
        }
        if ($index < count($plan)) {
            $this->verifyCleanupObject($plan[$index], $drive);
            return ['index' => $index + 1, 'plan_hash' => $hash];
        }
        // A checkpoint may be hours old after backoff. Never release a stage on cached checks alone.
        foreach ($plan as $item) {
            $this->verifyCleanupObject($item, $drive);
        }
        return null;
    }

    private function verifyCleanupObject(array $item, GoogleDriveClient $drive): void
    {
        $remote = $drive->fileAvailable((string) $item['id']);
        if (empty($remote['ok']) || ($remote['id'] ?? '') !== $item['id']
            || ($remote['size'] ?? -1) !== $item['size']
            || !hash_equals($item['md5'], strtolower((string) ($remote['md5Checksum'] ?? '')))
            || ($item['algorithm'] === 'sha256' && !hash_equals($item['hash'], strtolower((string) ($remote['sha256Checksum'] ?? ''))))) {
            throw new \RuntimeException('The remote setup backup is unavailable or has changed.');
        }
    }

    private static function scheduleCleanup(array $queue): void
    {
        if ($queue === [] || !function_exists('wp_schedule_single_event')) {
            return;
        }
        $next = PHP_INT_MAX;
        foreach ($queue as $state) {
            $next = min($next, (int) ($state['retry_at'] ?? 0));
        }
        $next = max(time() + 30, $next);
        $scheduled = wp_next_scheduled(self::CLEANUP_HOOK);
        if ($scheduled && $scheduled <= $next) {
            return;
        }
        // WordPress may reject an earlier duplicate or refuse the write. Keep the previous worker
        // until the earlier event is confirmed, then remove only that previous timestamp.
        wp_schedule_single_event($next, self::CLEANUP_HOOK);
        if ($scheduled && wp_next_scheduled(self::CLEANUP_HOOK) === $next && function_exists('wp_unschedule_event')) {
            wp_unschedule_event($scheduled, self::CLEANUP_HOOK);
        }
    }

    /** @return array<string,mixed> */
    public function status(): array
    {
        $state = $this->storedState();
        $retry = $this->retryFor($state);
        if ($retry) {
            $state['message'] = $retry['message'];
            $state['lock_failure'] = $retry['reason'];
            if (empty($retry['next'])) {
                $state['status'] = empty($retry['reviewed']) ? 'uncertain' : 'paused';
            }
        }
        return $state;
    }

    /** @return array<string,mixed> */
    private function retryFor(array $state): array
    {
        if (($state['status'] ?? '') !== 'running') {
            return [];
        }
        $retry = get_option(self::RETRY_OPTION, []);
        return is_array($retry) && isset($retry['checkpoint']) && $retry['checkpoint'] === hash('sha256', maybe_serialize($state)) ? $retry : [];
    }

    private function storedState(): array
    {
        $state = get_option(self::OPTION, []);
        return is_array($state) ? $state : [];
    }

    /** @return array<string,mixed> */
    public function start(string $restoreId, string $source, int $userId): array
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1
            || !in_array($source, ['auto', 'local', 'google'], true)
            || !$this->authorized($userId)) {
            throw new \RuntimeException('The setup restore request is invalid or not authorized.');
        }
        $this->lock();
        try {
            $existing = $this->storedState();
            if (in_array((string) ($existing['status'] ?? ''), ['running', 'paused', 'uncertain'], true)) {
                throw new \RuntimeException('A setup restore is already running or requires review.');
            }
            self::requireIdleSetup();
            $state = [
                'restore_id' => $restoreId, 'source' => $source, 'user_id' => $userId,
                'status' => 'running', 'phase' => 'prepare', 'message' => 'Preparing the setup restore.',
            ];
            if (($existing['status'] ?? null) === '' && ($existing['restore_id'] ?? '') === $restoreId
                && ($existing['phase'] ?? '') === 'files_applying' && !empty($existing['package_update_recoverable'])) {
                $state['resume_package_update'] = true;
            }
            if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
                $state['targeted_quarantine_job'] = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
            }
            if (!RequestCache::deleteOptionConfirmed(self::RETRY_OPTION)) {
                throw new \RuntimeException('The previous restore retry could not be cleared.');
            }
            $this->save($state);
            $this->schedule($state);
            return $state;
        } finally {
            $this->unlock();
        }
    }

    private static function requireIdleSetup(): void
    {
        $setup = SetupModeJob::fromWordPress()->status();
        if (in_array((string) ($setup['status'] ?? ''), ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true)) {
            throw new \RuntimeException('Finish or review the pending setup job before restoring.');
        }
    }

    /**
     * Prepare the browser test of the previous root rules after the server could not reach its own address.
     *
     * @return array<string,mixed>
     */
    public function prepareBrowserCheck(string $nonceAction, string $nonce): array
    {
        $this->lock();
        try {
            return Hardening::prepareBrowserRestorePreflight($this->rulesForBrowserCheck($this->storedState()), '', $nonceAction, $nonce);
        } finally {
            $this->unlock();
        }
    }

    /**
     * Continue the restore after the browser passed the test. Every other check runs again.
     *
     * @return array<string,mixed>
     */
    public function confirmBrowserCheck(string $jobId, string $nonceAction, string $nonce): array
    {
        $this->lock();
        try {
            $state = $this->storedState();
            $rules = $this->rulesForBrowserCheck($state);
            self::requireIdleSetup();
            $checked = Hardening::consumeBrowserRestorePreflight($jobId, $rules, $nonceAction, $nonce);
            if (empty($checked['ok'])) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The caller escapes messages when displaying them.
                throw new \RuntimeException((string) $checked['message']);
            }
            unset($state['browser_check']);
            $state['browser_checked_rules'] = hash('sha256', $rules);
            $state['status'] = 'running';
            $state['message'] = __('This browser verified the previous rules. The restore continues.', 'xerotact-shield-x-security');
            $this->save($state);
            $this->schedule($state);
            return $state;
        } finally {
            $this->unlock();
        }
    }

    /** The exact previous root rules from the authenticated backup receipt. */
    private function rulesForBrowserCheck(array $state): string
    {
        if (($state['status'] ?? '') !== 'failed' || empty($state['browser_check']) || ($state['phase'] ?? '') !== 'preflight') {
            throw new \RuntimeException('No restore is waiting for a browser check. Start the restore again.');
        }
        $journal = SetupScopeJournal::fromWordPress()->read((string) $state['restore_id']);
        $rules = ($journal['status'] ?? '') === 'sealed' ? ($journal['components']['file.root']['before']['state']['fragment'] ?? '') : '';
        if (!is_string($rules) || $rules === '') {
            throw new \RuntimeException('The previous web-server rules are not available. Start the restore again.');
        }
        return $rules;
    }

    /** @return array<string,mixed> */
    public function acknowledge(): array
    {
        // Review the retry notice without changing a checkpoint owned by another worker.
        $retry = $this->retryFor($this->storedState());
        if ($retry && empty($retry['next'])) {
            $retry['reviewed'] = true;
            if (!self::saveRetry($retry)) {
                $state = $this->status();
                $state['message'] = __('The review could not be saved. Check database writes and retry.', 'xerotact-shield-x-security');
                return $state;
            }
            return $this->status();
        }
        $this->lock();
        try {
            $state = $this->storedState();
            if (($state['status'] ?? '') === 'uncertain') {
                if (($state['phase'] ?? '') === 'files_applying' && !empty($state['package_update_recoverable'])) {
                    // The reviewed package may already contain some of its prior files.
                    $state['status'] = '';
                    $state['message'] = '';
                    $this->save($state);
                } else {
                    if (!RequestCache::deleteOptionConfirmed(self::OPTION)) {
                        $state['message'] = __('The restore acknowledgement could not be saved. Check database writes and retry.', 'xerotact-shield-x-security');
                        return $state;
                    }
                }
                return ['status' => ''];
            }
            return $state;
        } finally {
            $this->unlock();
        }
    }

    /** @return array<string,mixed> */
    public function resume(): array
    {
        $this->lock();
        try {
            $state = $this->storedState();
            $retry = $this->retryFor($state);
            if ($retry && empty($retry['next']) && empty($retry['reviewed'])) {
                return $this->status();
            }
            if ($retry && !RequestCache::deleteOptionConfirmed(self::RETRY_OPTION)) {
                $state = $this->status();
                $state['message'] = __('The restore retry could not be cleared. Check database writes and retry.', 'xerotact-shield-x-security');
                return $state;
            }
            if (($state['status'] ?? '') === 'paused') {
                $state['status'] = 'running';
                $state['message'] = 'Resuming the setup restore.';
                $this->save($state);
            }
            if (($state['status'] ?? '') === 'running') {
                $this->schedule($state);
            }
            return $state;
        } finally {
            $this->unlock();
        }
    }

    /** @return array<string,mixed> */
    public function step(): array
    {
        $state = $this->storedState();
        $retry = $this->retryFor($state);
        if ($retry && (empty($retry['next']) || $retry['next'] > time())) {
            if (!empty($retry['next']) && !SchedulerBridge::ensureSingleEvent(self::HOOK, $retry['next'] - time())) {
                return $this->pauseRetry($state, $retry);
            }
            return $this->status();
        }
        try {
            $this->lock($reason);
        } catch (\RuntimeException $failure) {
            $message = $failure->getMessage();
            if (($state['status'] ?? '') === 'running') {
                $attempt = (int) ($retry['attempt'] ?? 0);
                $delay = self::RETRY_DELAYS[$attempt] ?? 0;
                if (!$delay) {
                    $message .= ' ' . __('Automatic retries have stopped. Review the restore, then resume when the database lock is available.', 'xerotact-shield-x-security');
                }
                $retry = [
                    'checkpoint' => hash('sha256', maybe_serialize($state)), 'attempt' => $attempt + 1,
                    'reason' => $reason, 'message' => $message, 'next' => $delay ? time() + $delay : 0,
                ];
                if (!self::saveRetry($retry)) {
                    // No setup lock: never overwrite the other worker's checkpoint on this path.
                    $state['status'] = 'paused';
                    $message = __('Automatic retries stopped because the restore retry could not be saved. Check database writes and resume.', 'xerotact-shield-x-security');
                } elseif ($delay && !SchedulerBridge::ensureSingleEvent(self::HOOK, $delay)) {
                    return $this->pauseRetry($state, $retry);
                } elseif (!$delay) {
                    $state['status'] = 'uncertain';
                }
            }
            \ShieldX\Support\ErrorLog::write($message);
            $state['lock_failure'] = $reason;
            $state['message'] = $message;
            return $state;
        }
        try {
            $state = $this->storedState();
            if (($state['status'] ?? '') !== 'running') {
                return $state;
            }
            $retry = $this->retryFor($state);
            if ($retry && (empty($retry['next']) || $retry['next'] > time())) {
                return $this->status();
            }
            if ($retry && !RequestCache::deleteOptionConfirmed(self::RETRY_OPTION)) {
                $state['status'] = 'paused';
                $state['message'] = __('The previous restore retry could not be cleared. Check database writes and resume.', 'xerotact-shield-x-security');
                $this->save($state);
                return $state;
            }
            $phase = (string) ($state['phase'] ?? '');
            if ($phase === 'files_applying' && !empty($state['quarantine_recoverable'])) {
                $phase = $state['phase'] = 'files';
            }
            if ($phase === 'files_applying' && !empty($state['reviewed_file_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_reviewed_file_restore'] = true;
            }
            if ($phase === 'files_applying' && !empty($state['core_repair_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_core_repair_restore'] = true;
            }
            if ($phase === 'files_applying' && !empty($state['shadow_restore_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_shadow_restore'] = true;
            }
            if ($phase === 'files_applying' && !empty($state['lockdown_change_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_lockdown_change'] = true;
            }
            if ($phase === 'profile_lockdown_applying') {
                $phase = $state['phase'] = 'profile_lockdown';
                $state['resume_lockdown_change'] = true;
            }
            if ($phase === 'files_applying' && !empty($state['scanner_trust_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_scanner_trust'] = true;
            }
            if ($phase === 'files_applying' && !empty($state['translation_update_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_translation_update'] = true;
            }
            if ($phase === 'files_applying' && !empty($state['package_update_recoverable'])) {
                $phase = $state['phase'] = 'files';
                $state['resume_package_update'] = true;
            }
            if (in_array($phase, ['lockdown_applying', 'options_applying', 'files_applying', 'schedules_applying'], true)) {
                return $this->uncertain($state, 'The setup restore was interrupted during a change. Review the site before retrying.');
            }
            if (!$this->authorized((int) ($state['user_id'] ?? 0))) {
                return $this->fail($state, 'The administrator who requested this restore no longer has permission.');
            }
            $previousUser = function_exists('get_current_user_id') ? get_current_user_id() : 0;
            if (function_exists('wp_set_current_user')) {
                wp_set_current_user((int) $state['user_id']);
            }
            try {
                if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true
                    && in_array($phase, ['prepare', 'download', 'rehydrate', 'event_preflight', 'preflight', 'lockdown', 'profile_lockdown', 'options', 'files', 'events', 'schedules'], true)) {
                    $job = (string) ($state['targeted_quarantine_job'] ?? '');
                    if ($job === '') {
                        throw new \RuntimeException('The setup restore quarantine identity is missing.');
                    }
                    return TargetedMutationFence::withRecoveryBroadMutation(function () use ($state): array {
                        return TargetedMutationFence::fromWordPress()->withMutation(function () use ($state): array {
                            return $this->advance($state);
                        });
                    }, $job);
                }
                return $this->advance($state);
            } finally {
                if (function_exists('wp_set_current_user')) {
                    wp_set_current_user($previousUser);
                }
            }
        } catch (\Throwable $error) {
            $state = $this->storedState();
            if ((($state['phase'] ?? '') === 'package_stream' && !empty($state['package_cursor'])
                && ($state['package_cursor']['phase'] ?? '') !== 'preflight')
                || (($state['phase'] ?? '') === 'files_applying' && !empty($state['package_publication']))) {
                $state['status'] = 'paused';
                $state['message'] = $error->getMessage();
                $this->save($state);
                return $state;
            }
            if (($state['phase'] ?? '') === 'file_stream') {
                if (in_array($state['stream_cursor']['phase'] ?? '', ['publish', 'reconcile', 'finalize', 'remove'], true)) {
                    $state['status'] = 'paused';
                    $state['message'] = $error->getMessage();
                    $this->save($state);
                    return $state;
                }
            }
            if (in_array((string) ($state['phase'] ?? ''), ['lockdown_applying', 'profile_lockdown_applying', 'options_applying', 'files_applying', 'events', 'schedules_applying'], true)) {
                return $this->uncertain($state, 'The setup restore stopped after changes may have been made. Review the site before retrying.');
            }
            if ($error->getCode() === Hardening::RESTORE_CHECK_BLOCKED && ($state['phase'] ?? '') === 'preflight') {
                // Nothing was written yet. The failed state blocks no other work while it waits for the browser.
                $state['browser_check'] = true;
                return $this->fail($state, __('This server could not reach its own address to test the previous .htaccess rules. No files or settings were changed. Open this restore point in WordPress and select "Test in this browser" to continue.', 'xerotact-shield-x-security'));
            }
            return $this->fail($state, $error->getMessage());
        } finally {
            $this->unlock();
        }
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function advance(array $state): array
    {
        $id = (string) $state['restore_id'];
        $phase = (string) $state['phase'];
        $manager = RestorePointManager::fromWordPress();
        $runtimeScoped = false;
        if ($phase === 'prepare') {
            $source = (string) $state['source'];
            if ($source === 'google' || ($source === 'auto' && $manager->completedLocalManifest($id) === [])) {
                $state['phase'] = 'download';
                $state['download_cursor'] = [];
                $this->save($state);
                $this->schedule($state);
                return $state;
            }
            try {
                $manifest = $this->verifiedManifestWithArchivePin($manager, $id, (string) ($state['download_cursor']['download_pinned_database_id'] ?? ''));
                if ($source === 'auto') {
                    SetupScopeDownload::verifyLocalStream($manager->restoreDirectory() . '/' . $id, $manifest);
                }
                $events = (array) ($manifest['scope_events'] ?? []);
                if (($events['status'] ?? '') === 'captured') {
                    $db = DatabaseBackupManager::fromWordPress();
                    $inspection = $db->inspectSetupEventBackup((string) ($manifest['database_backup']['backup_id'] ?? ''), $id, (int) ($events['event_count'] ?? -1),
                        defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true ? self::setupArchivePinOwner($id) : '');
                    if (empty($inspection['ok']) || (string) ($inspection['stage'] ?? '') !== (string) ($events['stage'] ?? '')) {
                        throw new \RuntimeException('The visitor event backup failed verification.');
                    }
                    $state['phase'] = 'rehydrate';
                } else {
                    $state['phase'] = 'preflight';
                }
            } catch (\Throwable $localError) {
                return $this->remoteFallback($state, $localError);
            }
        } elseif ($phase === 'download') {
            $download = SetupScopeDownload::fromWordPress()->step($id, (array) ($state['download_cursor'] ?? []));
            $state['download_cursor'] = (array) ($download['cursor'] ?? []);
            if (($download['status'] ?? '') === 'paused') {
                $state['status'] = 'paused';
                $state['message'] = (string) ($download['message'] ?? 'Google Drive download paused.');
            } elseif (($download['status'] ?? '') === 'completed') {
                $state['phase'] = 'prepare';
                $state['source'] = 'local';
            }
        } elseif ($phase === 'rehydrate') {
            $manifest = $this->verifiedManifestWithArchivePin($manager, $id, (string) ($state['download_cursor']['download_pinned_database_id'] ?? ''));
            $events = (array) ($manifest['scope_events'] ?? []);
            $result = DatabaseBackupManager::fromWordPress()->rehydrateSetupEventBackupBatch(
                (string) ($manifest['database_backup']['backup_id'] ?? ''), $id, (int) ($events['event_count'] ?? -1)
            );
            if (($result['status'] ?? '') === 'failed') {
                return $this->remoteFallback($state, new \RuntimeException('The visitor event backup could not be prepared or verified.'));
            }
            if (($result['status'] ?? '') === 'completed') {
                $state['phase'] = 'event_preflight';
                $state['event_preflight_page'] = 0;
            }
        } elseif ($phase === 'event_preflight') {
            $manifest = $this->verifiedManifestWithArchivePin($manager, $id, (string) ($state['download_cursor']['download_pinned_database_id'] ?? ''));
            $events = (array) ($manifest['scope_events'] ?? []);
            if (($events['status'] ?? '') !== 'captured') {
                throw new \RuntimeException('The visitor event preflight scope is invalid.');
            }
            $result = SetupDatabaseSnapshot::fromWordPress()->preflightEventStageBatch(
                $id,
                (string) ($manifest['database_backup']['backup_id'] ?? ''),
                (int) ($events['event_count'] ?? -1),
                (int) ($state['event_preflight_page'] ?? 0),
                self::remapEventIds($events)
            );
            $state['event_preflight_page'] = (int) $result['page'];
            if ($result['status'] === 'completed') {
                $state['phase'] = 'preflight';
            } else {
                $state['message'] = 'Checking saved visitor events for conflicts.';
            }
        } else {
            $manifest = $this->verifiedManifestWithArchivePin($manager, $id, (string) ($state['download_cursor']['download_pinned_database_id'] ?? ''));
            $mode = (string) ($manifest['setup_mode'] ?? '');
            if (!empty($manifest['scope_requires_settings_commit']) && !RemoteSettingsSave::hasAppliedChange($id, $mode)) {
                throw new \RuntimeException('This Google Drive backup is waiting for a confirmed settings change.');
            }
            if ($mode === RestorePointManager::DATABASE_REPAIR) {
                return $this->advanceDatabaseRestore($state, $id, $manifest, $manager);
            }
            $runtimeScoped = RestorePointManager::isRuntimeScopedMode($mode);
            $activation = $mode === RestorePointManager::LOCKDOWN_ACTIVATION;
            $optionName = $runtimeScoped ? ScopedChangeBackup::optionName($mode) : '';
            $rateRevision = $mode === RestorePointManager::RATE_OPTIONS ? $id : '';
            [$beforeOptions, $afterOptions, $beforeFiles, $afterFiles, $lockdown, $scopedOption, $setupOptionScopes, $scopedRate, $importScopes] = $this->components(
                $id,
                $runtimeScoped ? (array) ($manifest['scope_file_targets'] ?? []) : null,
                $runtimeScoped ? (array) ($manifest['scope_option_fields'] ?? []) : [],
                $optionName,
                $activation,
                $mode === RestorePointManager::HARDENING_FILES ? (array) ($manifest['scope_rate_option_fields'] ?? []) : [],
                (array) ($manifest[RestorePointManager::optionSetScopeKey($mode)] ?? []),
                RestorePointManager::optionSetNames($mode)
            );
            $profileLockdown = null;
            if ($mode === RestorePointManager::SETUP_PROFILE && isset($beforeFiles['lockdown_change'])) {
                $profileLockdown = ['before' => $beforeFiles['lockdown_change'], 'after' => $afterFiles['lockdown_change']];
                unset($beforeFiles['lockdown_change'], $afterFiles['lockdown_change']);
            }
            if ($mode === RestorePointManager::PACKAGE_UPDATE && isset($beforeFiles['package_update']['stream'])) {
                $reference = $beforeFiles['package_update']['stream'];
                if (($afterFiles['package_update']['stream'] ?? null) !== $reference || !in_array($phase, ['preflight', 'package_stream'], true)) {
                    throw new \RuntimeException('The streamed package restore does not match its signed scope.');
                }
                return $this->advancePackageStream($state, $id, $reference, $manifest['scope_package_update']['archive'] ?? []);
            }
            if ($mode === RestorePointManager::SCANNER_TRUST && isset($beforeFiles['scanner_trust']['session'])) {
                $before = $beforeFiles['scanner_trust'];
                if (!in_array($phase, ['preflight', 'session_restore'], true) || $id !== $before['point']
                    || $before['archive'] !== ($manifest['scope_file_archive'] ?? null)) {
                    throw new \RuntimeException('The shadow session does not match the selected restore point.');
                }
                $cursor = (int) ($state['session_cursor'] ?? 0);
                $preflight = $phase === 'preflight';
                if ($preflight && $cursor === 0) {
                    ShadowSessionArchive::verify($id, $before['archive']);
                }
                $total = count($before['items']);
                $after = $afterFiles['scanner_trust'];
                if (!empty($manifest['scope_requires_settings_commit'])) {
                    $after['items'] = array_replace($after['items'], array_fill_keys(RemoteSettingsSave::skippedShadowSessionItems($id), null));
                }
                $next = ScannerTrustBackup::restoreSessionStep($before, $after, $cursor, $preflight);
                $state['session_cursor'] = $next;
                $state['message'] = sprintf($preflight ? 'Checked %d of %d shadow session files.' : 'Restored %d of %d shadow session files.', $next, $total);
                if ($next === $total) {
                    $state['session_cursor'] = 0;
                    $state['phase'] = $preflight ? 'session_restore' : 'completed';
                    if (!$preflight) {
                        $state['status'] = 'completed';
                        $state['message'] = 'The session’s trusted file copies and scanner database changes were restored.';
                    }
                }
                $this->save($state);
                if ($state['status'] === 'running') {
                    $this->schedule($state);
                }
                return $state;
            }
            if (isset($manifest['scope_file_archive'])) {
                if (!ScopedFileStream::supports($mode) || !in_array($phase, ['preflight', 'file_stream'], true)) {
                    throw new \RuntimeException('The streamed file restore has an invalid scope or phase.');
                }
                $component = [
                    RestorePointManager::SCANNER_QUARANTINE => 'scanner_quarantine',
                    RestorePointManager::REVIEWED_FILE_EDIT => 'reviewed_edit',
                    RestorePointManager::CORE_FILE_REPAIR => 'core_repair',
                    RestorePointManager::SHADOW_RESTORE => 'shadow_restore',
                    RestorePointManager::SCANNER_TRUST => 'scanner_trust',
                ][$mode];
                return $this->advanceFileStream($state, $id, $mode, $beforeFiles[$component] ?? [],
                    $afterFiles[$component] ?? [], $manifest['scope_file_archive']);
            }
            $db = $runtimeScoped ? null : SetupDatabaseSnapshot::fromWordPress();
            if ($phase === 'preflight') {
                if ($setupOptionScopes !== []) {
                    $db->restoreScopedOptions($setupOptionScopes, true);
                }
                if ($db !== null && $db->captureOptions(array_keys($afterOptions)) !== $afterOptions) {
                    throw new \RuntimeException('SHIELD-X settings changed after setup. Review them before restoring.');
                }
                if ($scopedOption !== null) {
                    ScopedOptionChange::restore($optionName, $scopedOption, true, $rateRevision);
                }
                if ($scopedRate !== null) {
                    ScopedOptionChange::restore(\ShieldX\Security\RateLimitSettings::OPTION_NAME, $scopedRate, true, $id);
                }
                if ($importScopes !== []) {
                    SettingsImportBackup::restore($importScopes, $id, true);
                }
                $nonce = wp_create_nonce('shieldx_restore_restore_point');
                $projectedModes = [];
                if (is_array($lockdown)) {
                    $service = \ShieldX\Security\Lockdown::fromWordPress();
                    if ($activation && ($service->captureSetupState(false)['hmac'] ?? '') !== ($lockdown['after']['hmac'] ?? '')) {
                        throw new \RuntimeException('The current Lockdown differs from the protected activation.');
                    }
                    $lockdownPlan = $service->restoreSetupState($lockdown['before'], $lockdown['after'], 'shieldx_restore_restore_point', $nonce, true);
                    $projectedModes = (array) ($lockdownPlan['projected_states'] ?? []);
                }
                if ($profileLockdown !== null) {
                    LockdownChangeBackup::restore($profileLockdown['before'], $profileLockdown['after'], true);
                    $projectedModes = SetupProfileBackup::projectedModes($profileLockdown['before']);
                }
                if ($mode === RestorePointManager::WORDPRESS_REWRITE) {
                    if ($beforeFiles !== []) {
                        WordPressRewriteRepair::restore($beforeFiles['wordpress_rewrite'], $afterFiles['wordpress_rewrite'], true);
                    }
                } elseif ($mode === RestorePointManager::CONFIG_CLEANUP) {
                    if ($beforeFiles !== []) {
                        ConfigCleanupBackup::restore($beforeFiles['config_cleanup'], $afterFiles['config_cleanup'], true);
                    }
                } elseif ($mode === RestorePointManager::SCANNER_QUARANTINE) {
                    if ($beforeFiles !== []) {
                        QuarantineBackup::restore($beforeFiles['scanner_quarantine'], $afterFiles['scanner_quarantine'], true, $id);
                    }
                } elseif ($mode === RestorePointManager::REVIEWED_FILE_EDIT) {
                    if ($beforeFiles !== []) {
                        ReviewedFileBackup::restore($beforeFiles['reviewed_edit'], $afterFiles['reviewed_edit'], true);
                    }
                } elseif ($mode === RestorePointManager::CORE_FILE_REPAIR) {
                    if ($beforeFiles !== []) {
                        CoreFileRepairBackup::restore($beforeFiles['core_repair'], $afterFiles['core_repair'], true);
                    }
                } elseif ($mode === RestorePointManager::SHADOW_RESTORE) {
                    if ($beforeFiles !== []) {
                        ShadowRestoreBackup::restore($beforeFiles['shadow_restore'], $afterFiles['shadow_restore'], true);
                    }
                } elseif (RestorePointManager::isLockdownChangeMode($mode)) {
                    if ($beforeFiles !== []) {
                        LockdownChangeBackup::restore($beforeFiles['lockdown_change'], $afterFiles['lockdown_change'], true);
                    }
                } elseif ($mode === RestorePointManager::SCANNER_TRUST) {
                    if ($beforeFiles !== []) {
                        ScannerTrustBackup::restore($beforeFiles['scanner_trust'], $afterFiles['scanner_trust'], true);
                    }
                } elseif ($mode === RestorePointManager::TRANSLATION_UPDATE) {
                    if ($beforeFiles !== []) {
                        TranslationUpdateBackup::restore($beforeFiles['translation_update'], $afterFiles['translation_update'], true);
                    }
                } elseif ($mode === RestorePointManager::PACKAGE_UPDATE) {
                    if ($beforeFiles !== []) {
                        PackageUpdateBackup::restore($beforeFiles['package_update'], $afterFiles['package_update'], true, !empty($state['resume_package_update']));
                    }
                } elseif ($beforeFiles !== [] || $afterFiles !== []) {
                    Hardening::restoreSetupFileState($beforeFiles, $afterFiles, 'shieldx_restore_restore_point', $nonce, '', '', null, null, true, $projectedModes, (string) ($state['browser_checked_rules'] ?? ''));
                }
                $hasOptions = $scopedOption !== null || $scopedRate !== null || $importScopes !== [];
                $state['phase'] = $profileLockdown !== null ? 'profile_lockdown'
                    : (is_array($lockdown) ? 'lockdown' : ($runtimeScoped && !$hasOptions ? 'files' : 'options'));
            } elseif ($phase === 'profile_lockdown' && $profileLockdown !== null) {
                $state['phase'] = 'profile_lockdown_applying';
                $this->save($state);
                LockdownChangeBackup::restore($profileLockdown['before'], $profileLockdown['after'], false, !empty($state['resume_lockdown_change']));
                $state['phase'] = $importScopes === [] ? 'files' : 'options';
            } elseif ($phase === 'lockdown' && is_array($lockdown)) {
                $state['phase'] = 'lockdown_applying';
                $this->save($state);
                $receipt = function (string $stage) use (&$state): void {
                    $state['lockdown_phase'] = $stage;
                    $this->save($state);
                };
                $service = \ShieldX\Security\Lockdown::fromWordPress();
                if ($activation && ($service->captureSetupState(false)['hmac'] ?? '') !== ($lockdown['after']['hmac'] ?? '')) {
                    throw new \RuntimeException('The current Lockdown differs from the protected activation.');
                }
                $service->restoreSetupState($lockdown['before'], $lockdown['after'], 'shieldx_restore_restore_point', wp_create_nonce('shieldx_restore_restore_point'), false, $receipt);
                $state['phase'] = $runtimeScoped && $scopedOption === null ? 'files' : 'options';
            } elseif ($phase === 'options' && ($db !== null || $scopedOption !== null || $scopedRate !== null || $importScopes !== [])) {
                $state['phase'] = 'options_applying';
                $this->save($state);
                if ($scopedOption !== null || $scopedRate !== null) {
                    $rateName = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
                    $restoreOptions = static function () use ($scopedOption, $scopedRate, $optionName, $rateName, $rateRevision, $id): void {
                        if ($scopedOption !== null) {
                            ScopedOptionChange::restore($optionName, $scopedOption, false, $rateRevision);
                        }
                        if ($scopedRate !== null) {
                            ScopedOptionChange::restore($rateName, $scopedRate, false, $id);
                        }
                    };
                    if ($scopedOption !== null && $scopedRate !== null) {
                        SetupDatabaseSnapshot::fromWordPress()->withLockedOptions([$optionName, $rateName], $restoreOptions);
                    } else {
                        $restoreOptions();
                    }
                    $state['refresh_hardening_cookie'] = $mode === RestorePointManager::HARDENING_FILES && $scopedOption !== null && array_intersect(ScopedOptionChange::paths($scopedOption), [
                        'admin_gate_enabled', 'admin_gate_key', 'admin_gate_strict_cookie',
                    ]) !== [];
                } elseif ($importScopes !== []) {
                    SettingsImportBackup::restore($importScopes, $id);
                    $hardening = $importScopes[\ShieldX\Security\HardeningSettings::OPTION_NAME] ?? null;
                    $state['refresh_hardening_cookie'] = $hardening !== null && array_intersect(ScopedOptionChange::paths($hardening), [
                        'admin_gate_enabled', 'admin_gate_key', 'admin_gate_strict_cookie',
                    ]) !== [];
                } elseif ($setupOptionScopes !== []) {
                    $db->restoreScopedOptions($setupOptionScopes);
                } else {
                    $db->restoreOptions($beforeOptions, $afterOptions);
                }
                $state['phase'] = 'files';
            } elseif ($phase === 'files') {
                $state['phase'] = 'files_applying';
                $state['quarantine_recoverable'] = $mode === RestorePointManager::SCANNER_QUARANTINE;
                $state['reviewed_file_recoverable'] = $mode === RestorePointManager::REVIEWED_FILE_EDIT;
                $state['core_repair_recoverable'] = $mode === RestorePointManager::CORE_FILE_REPAIR;
                $state['shadow_restore_recoverable'] = $mode === RestorePointManager::SHADOW_RESTORE;
                $state['lockdown_change_recoverable'] = RestorePointManager::isLockdownChangeMode($mode);
                $state['scanner_trust_recoverable'] = $mode === RestorePointManager::SCANNER_TRUST;
                $state['translation_update_recoverable'] = $mode === RestorePointManager::TRANSLATION_UPDATE;
                $state['package_update_recoverable'] = $mode === RestorePointManager::PACKAGE_UPDATE;
                $this->save($state);
                $receipt = function (string $stage, string $path, string $kind, array $before, array $after) use (&$state): void {
                    $state['file_phase'] = $stage;
                    $state['file_key'] = hash('sha256', str_replace('\\', '/', $path));
                    $this->save($state);
                };
                if ($mode === RestorePointManager::WORDPRESS_REWRITE) {
                    if ($beforeFiles !== []) {
                        WordPressRewriteRepair::restore($beforeFiles['wordpress_rewrite'], $afterFiles['wordpress_rewrite'], false);
                    }
                } elseif ($mode === RestorePointManager::CONFIG_CLEANUP) {
                    if ($beforeFiles !== []) {
                        ConfigCleanupBackup::restore($beforeFiles['config_cleanup'], $afterFiles['config_cleanup'], false);
                    }
                } elseif ($mode === RestorePointManager::SCANNER_QUARANTINE) {
                    if ($beforeFiles !== []) {
                        QuarantineBackup::restore($beforeFiles['scanner_quarantine'], $afterFiles['scanner_quarantine'], false, $id);
                    }
                } elseif ($mode === RestorePointManager::REVIEWED_FILE_EDIT) {
                    if ($beforeFiles !== []) {
                        ReviewedFileBackup::restore($beforeFiles['reviewed_edit'], $afterFiles['reviewed_edit'], false, !empty($state['resume_reviewed_file_restore']));
                    }
                } elseif ($mode === RestorePointManager::CORE_FILE_REPAIR) {
                    if ($beforeFiles !== []) {
                        CoreFileRepairBackup::restore($beforeFiles['core_repair'], $afterFiles['core_repair'], false, !empty($state['resume_core_repair_restore']));
                    }
                } elseif ($mode === RestorePointManager::SHADOW_RESTORE) {
                    if ($beforeFiles !== []) {
                        ShadowRestoreBackup::restore($beforeFiles['shadow_restore'], $afterFiles['shadow_restore'], false, !empty($state['resume_shadow_restore']));
                    }
                } elseif ($state['lockdown_change_recoverable']) {
                    if ($beforeFiles !== []) {
                        LockdownChangeBackup::restore($beforeFiles['lockdown_change'], $afterFiles['lockdown_change'], false, !empty($state['resume_lockdown_change']));
                    }
                } elseif ($state['scanner_trust_recoverable']) {
                    if ($beforeFiles !== []) {
                        ScannerTrustBackup::restore($beforeFiles['scanner_trust'], $afterFiles['scanner_trust'], false, !empty($state['resume_scanner_trust']));
                    }
                } elseif ($state['translation_update_recoverable']) {
                    if ($beforeFiles !== []) {
                        TranslationUpdateBackup::restore($beforeFiles['translation_update'], $afterFiles['translation_update'], false, !empty($state['resume_translation_update']));
                    }
                } elseif ($state['package_update_recoverable']) {
                    if ($beforeFiles !== []) {
                        PackageUpdateBackup::restore($beforeFiles['package_update'], $afterFiles['package_update'], false,
                            !empty($state['resume_package_update']), $state['package_publication'] ?? [], function (array $publication) use (&$state): void {
                                $state['package_publication'] = $publication;
                                $this->save($state);
                                if ($publication !== []) {
                                    SchedulerBridge::ensureSingleEvent(self::HOOK);
                                }
                            });
                    }
                } elseif ($beforeFiles !== [] || $afterFiles !== []) {
                    Hardening::restoreSetupFileState($beforeFiles, $afterFiles, 'shieldx_restore_restore_point', wp_create_nonce('shieldx_restore_restore_point'), '', '', null, $receipt, false, [], (string) ($state['browser_checked_rules'] ?? ''));
                }
                if ($runtimeScoped) {
                    $state['status'] = 'completed';
                    $state['phase'] = 'completed';
                    if ($activation) {
                        $state['message'] = 'Lockdown activation restored.';
                    } elseif ($mode === RestorePointManager::LOCKDOWN_POLICY) {
                        $state['message'] = 'Lockdown policy restored.';
                    } elseif ($mode === RestorePointManager::WAF_IMPORT) {
                        $state['message'] = 'Imported WAF settings restored.';
                    } elseif ($mode === RestorePointManager::SETTINGS_IMPORT) {
                        SchedulerBridge::refresh();
                        $state['message'] = 'The settings and managed files affected by the import were restored.';
                    } elseif ($mode === RestorePointManager::SETUP_PROFILE) {
                        SetupProfileBackup::refreshRuntime();
                        $state['message'] = 'The previous Setup settings and managed files were restored.';
                    } elseif ($mode === RestorePointManager::RATE_OPTIONS) {
                        $state['message'] = 'The affected rate settings were restored.';
                    } elseif ($mode === RestorePointManager::WORDPRESS_REWRITE) {
                        $state['message'] = 'WordPress rewrite rules restored.';
                    } elseif ($mode === RestorePointManager::CONFIG_CLEANUP) {
                        $state['message'] = 'Selected WordPress configuration lines restored.';
                    } elseif ($mode === RestorePointManager::SCANNER_QUARANTINE) {
                        $state['message'] = 'The quarantined file and its scanner finding were restored.';
                    } elseif ($mode === RestorePointManager::REVIEWED_FILE_EDIT) {
                        $state['message'] = 'The original reviewed file was restored.';
                    } elseif ($mode === RestorePointManager::CORE_FILE_REPAIR) {
                        $state['message'] = 'The affected core file and scanner records were restored.';
                    } elseif ($mode === RestorePointManager::SHADOW_RESTORE) {
                        $state['message'] = 'The previous file and affected shadow index fields were restored.';
                    } elseif ($state['lockdown_change_recoverable']) {
                        $state['message'] = 'The previous Lockdown rules, permission modes and affected settings were restored.';
                    } elseif ($state['scanner_trust_recoverable']) {
                        $state['message'] = !empty($manifest['scope_scanner_trust']['missing_acknowledgement'])
                            ? 'The previous missing-file review status was restored.'
                            : 'The previous trusted copy and affected scanner records were restored.';
                    } elseif ($state['translation_update_recoverable']) {
                        $state['message'] = 'The affected language-pack files were restored.';
                    } elseif ($state['package_update_recoverable']) {
                        $state['message'] = 'The affected plugin or theme files were restored.';
                    } else {
                        $state['message'] = $scopedOption === null && $scopedRate === null ? 'Managed hardening files restored.' : 'Hardening changes restored.';
                    }
                } else {
                    $state['phase'] = 'events';
                }
            } elseif ($phase === 'events' && $db !== null) {
                $events = (array) ($manifest['scope_events'] ?? []);
                if (($events['status'] ?? '') === 'captured') {
                    $result = $db->restoreEventStageBatch($id, 250, self::remapEventIds($events));
                    if (($result['status'] ?? '') !== 'completed') {
                        $state['message'] = 'Restoring visitor events.';
                        $this->save($state);
                        $this->schedule($state);
                        return $state;
                    }
                }
                $state['phase'] = 'schedules';
            } elseif ($phase === 'schedules' && !$runtimeScoped) {
                $state['phase'] = 'schedules_applying';
                $this->save($state);
                if (($manifest['event_policy'] ?? '') === 'retain') {
                    \ShieldX\Security\UserProfiler::retainHistoryAfterSetupRestore();
                }
                SchedulerBridge::refresh();
                $state['status'] = 'completed';
                $state['phase'] = 'completed';
                $state['message'] = 'Setup changes restored.';
            } else {
                throw new \RuntimeException('The setup restore state is invalid.');
            }
        }
        if (($state['status'] ?? '') === 'completed' && !$runtimeScoped) {
            // Queue first: a crash before the completed checkpoint leaves an
            // uncertain restore, which the cleanup worker will not touch.
            try {
                self::scheduleStageCleanup($id);
            } catch (\Throwable $error) {
                $state['message'] .= ' ' . __('Temporary setup data was retained because the cleanup queue could not be saved.', 'xerotact-shield-x-security');
            }
        }
        $this->save($state);
        if (($state['status'] ?? '') === 'running') {
            $this->schedule($state);
        }
        return $state;
    }

    private function advanceDatabaseRestore(array $state, string $restoreId, array $manifest, RestorePointManager $manager): array
    {
        $journal = SetupScopeJournal::fromWordPress()->read($restoreId);
        $name = DatabaseRemediation::REMOTE_COMPONENT;
        $components = $journal['components'] ?? [];
        if (($journal['status'] ?? '') !== 'sealed' || array_keys($components) !== [$name] || ($components[$name]['status'] ?? '') !== 'completed') {
            throw new \RuntimeException('The targeted database backup is incomplete.');
        }
        DatabaseRemediation::validateRemoteReceipt($manifest, $components[$name]);
        $repair = DatabaseRemediation::fromWordPress();
        if ($state['phase'] === 'preflight') {
            $repair->restorePreparedRemote($components[$name]['before'], true);
            $state['phase'] = 'database_rows';
            $state['message'] = 'The affected database fields were verified. Restoration is pending.';
            $this->save($state);
            $this->schedule($state);
            return $state;
        }
        if ($state['phase'] !== 'database_rows') {
            throw new \RuntimeException('The database restore phase is invalid.');
        }
        $state['phase'] = 'options_applying';
        $this->save($state);
        $repair->restorePreparedRemote($components[$name]['before'], false);
        $state['phase'] = 'completed';
        $state['status'] = 'completed';
        $state['message'] = 'The affected database fields and scanner records were restored.';
        $this->save($state);
        if (!empty($state['download_cursor']) && !BackupStorageSettings::fromWordPress()->keepsLocal()) {
            try {
                $manager->retireUploadedChangeRestorePoint($restoreId, RestorePointManager::DATABASE_REPAIR);
            } catch (\Throwable $error) {
                // A cache cleanup failure does not change the committed restore result.
            }
        }
        return $state;
    }

    private function advancePackageStream(array $state, string $id, array $reference, array $archive): array
    {
        $state['phase'] = 'package_stream';
        if (!$this->schedule($state)) {
            return $state;
        }
        $service = NativePackageRestore::fromWordPress();
        $end = microtime(true) + 1.25;
        if ($archive !== [] && empty($state['package_archive_cursor']['done'])) {
            $directory = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $id;
            $reader = NativePackageArchive::fromWordPress();
            $state['message'] = 'Checking and recovering the encrypted package backup files.';
            for ($i = 0; $i < 12 && microtime(true) < $end && empty($state['package_archive_cursor']['done']); $i++) {
                $state['package_archive_cursor'] = $reader->unpackStep($directory, $reference, $archive, $state['package_archive_cursor'] ?? []);
                $this->save($state);
            }
            return $state;
        }
        for ($i = 0; $i < 256 && microtime(true) < $end; $i++) {
            $state['package_cursor'] = $service->step($id, $reference, $state['package_cursor'] ?? []);
            $phase = $state['package_cursor']['phase'];
            if ($phase === 'completed') {
                $state['status'] = 'completed';
                $state['phase'] = 'completed';
                $state['message'] = 'The affected update files were restored and verified.';
                $this->save($state);
                return $state;
            }
            $state['message'] = $phase === 'preflight' ? 'Checking the package files for restore conflicts.' : 'Restoring the package files in batches.';
            $this->save($state);
        }
        return $state;
    }

    private function advanceFileStream(array $state, string $id, string $mode, array $before, array $after, array $archive): array
    {
        if ($state['phase'] !== 'file_stream') {
            $state['phase'] = 'file_stream';
            $this->save($state);
        }
        if (!$this->schedule($state)) {
            return $state;
        }
        $service = [
            RestorePointManager::SCANNER_QUARANTINE => QuarantineBackup::class,
            RestorePointManager::REVIEWED_FILE_EDIT => ReviewedFileBackup::class,
            RestorePointManager::CORE_FILE_REPAIR => CoreFileRepairBackup::class,
            RestorePointManager::SHADOW_RESTORE => ShadowRestoreBackup::class,
            RestorePointManager::SCANNER_TRUST => ScannerTrustBackup::class,
        ][$mode];
        $end = microtime(true) + 1.25;
        for ($i = 0; $i < 8 && microtime(true) < $end; $i++) {
            $cursor = $state['stream_cursor'] ?? [];
            $state['stream_cursor'] = $service::restoreStreamStep($id, $before, $after, $archive, $cursor);
            $phase = $state['stream_cursor']['phase'];
            if ($phase === 'completed') {
                $state['status'] = 'completed';
                $state['phase'] = 'completed';
                $state['message'] = 'The affected file and any recorded scanner changes were restored and verified.';
                $this->save($state);
                return $state;
            }
            $state['message'] = $phase === 'unpack' ? 'Decrypting the file backup in batches.' : 'Verifying the file restore in batches.';
            $this->save($state);
        }
        return $state;
    }

    /** @param array<string,mixed> $events */
    private static function remapEventIds(array $events): bool
    {
        $strategy = (string) ($events['restore_strategy'] ?? 'preserve_ids');
        if (!in_array($strategy, ['preserve_ids', 'remap_ids'], true)) {
            throw new \RuntimeException('The visitor event restore strategy is invalid.');
        }
        return $strategy === 'remap_ids';
    }

    /** Read the manifest and publish its DB archive pin under the cleanup lock. */
    private function verifiedManifestWithArchivePin(RestorePointManager $manager, string $restoreId, string $downloadDatabaseId = ''): array
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return $manager->verifiedSetupRestorePoint($restoreId, 'local');
        }
        $handoff = function () use ($manager, $restoreId, $downloadDatabaseId): array {
            return ArchivePinRegistry::fromWordPress()->withExclusiveLock(function (ArchivePinRegistry $pins) use ($manager, $restoreId, $downloadDatabaseId): array {
                $manifest = $manager->verifiedSetupRestorePoint($restoreId, 'local');
                if ($downloadDatabaseId !== '') {
                    $this->handoffSetupDownloadPin($pins, $manifest, $restoreId, $downloadDatabaseId);
                } else {
                    $this->pinSetupManifestArchive($pins, $manifest, $restoreId);
                }
                return $manifest;
            });
        };
        return $downloadDatabaseId !== ''
            ? SetupDownloadPin::withLock(FileStorage::fromWordPress(), $restoreId, $handoff)
            : $handoff();
    }

    private function handoffSetupDownloadPin(ArchivePinRegistry $pins, array $manifest, string $restoreId, string $downloadDatabaseId): void
    {
        $manifestId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        if (($manifest['scope_events']['status'] ?? '') !== 'captured' || $manifestId !== $downloadDatabaseId) {
            throw new \RuntimeException('The downloaded setup archive does not match the verified restore manifest.');
        }
        $priorSetupPin = $pins->hasPin($manifestId, self::setupArchivePinOwner($restoreId));
        $downloadPin = SetupDownloadPin::operationId($restoreId);
        $hasDownloadPin = $pins->hasPin($manifestId, $downloadPin);
        if (!$priorSetupPin && !$hasDownloadPin) {
            throw new \RuntimeException('The setup download archive protection is unavailable.');
        }
        $this->pinSetupManifestArchive($pins, $manifest, $restoreId);
        if ($hasDownloadPin) { $pins->release($manifestId, $downloadPin); }
    }

    private function localManifestWithArchivePin(RestorePointManager $manager, string $restoreId): array
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return $manager->completedLocalManifest($restoreId, true);
        }
        return ArchivePinRegistry::fromWordPress()->withExclusiveLock(function (ArchivePinRegistry $pins) use ($manager, $restoreId): array {
            $manifest = $manager->completedLocalManifest($restoreId, true);
            $this->pinSetupManifestArchive($pins, $manifest, $restoreId);
            return $manifest;
        });
    }

    private function pinSetupManifestArchive(ArchivePinRegistry $pins, array $manifest, string $restoreId): void
    {
        if (($manifest['scope_events']['status'] ?? '') === 'captured') {
            $backupId = (string) ($manifest['database_backup']['backup_id'] ?? '');
            $pins->pin($backupId, self::setupArchivePinOwner($restoreId), 'setup');
        }
    }

    private function releaseSetupArchivePin(string $backupId, string $restoreId): void
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return;
        }
        ArchivePinRegistry::fromWordPress()->withExclusiveLock(function (ArchivePinRegistry $pins) use ($backupId, $restoreId): void {
            $owner = self::setupArchivePinOwner($restoreId);
            if ($pins->hasPin($backupId, $owner)) {
                $pins->release($backupId, $owner);
            }
        });
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function remoteFallback(array $state, \Throwable $localError): array
    {
        if (($state['source'] ?? '') !== 'auto') {
            throw $localError;
        }
        try {
            BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan((string) ($state['restore_id'] ?? ''));
        } catch (\Throwable $unavailable) {
            throw $localError;
        }
        $state['phase'] = 'download';
        $state['download_cursor'] = [];
        $state['message'] = 'The local setup backup could not be verified. Checking its Google Drive copy.';
        $this->save($state);
        $this->schedule($state);
        return $state;
    }

    /** @return array{0:array<string,mixed>,1:array<string,mixed>,2:array<string,mixed>,3:array<string,mixed>,4:?array,5:?array,6:array<string,array>,7:?array,8:array<string,array>} */
    private function components(string $id, ?array $fileTargets = null, array $optionFields = [], string $optionName = '', bool $activation = false, array $rateFields = [], array $importFields = [], array $allowedOptions = SettingsImportBackup::OPTIONS): array
    {
        $journal = SetupScopeJournal::fromWordPress()->read($id);
        if (!is_array($journal) || ($journal['status'] ?? '') !== 'sealed' || !is_array($journal['components'] ?? null)) {
            throw new \RuntimeException('The setup restore receipt is incomplete.');
        }
        $components = $journal['components'];
        $scopedOption = null;
        $scopedRate = null;
        $importScopes = [];
        if ($fileTargets !== null) {
            $optionKey = 'option.' . $optionName;
            $targets = $optionFields === [] ? $fileTargets : array_merge($fileTargets, [$optionKey]);
            if ($rateFields !== []) {
                $targets[] = ScopedChangeBackup::RATE_COMPONENT;
            }
            foreach (array_keys($importFields) as $name) {
                $targets[] = 'option.' . $name;
            }
            if ($activation) {
                $targets[] = 'lockdown';
            }
            if ($targets === [] || array_keys($components) !== $targets) {
                throw new \RuntimeException('The backup does not match its authenticated scope.');
            }
            if ($optionFields !== []) {
                $component = $components[$optionKey];
                if ($component !== ['status' => 'unchanged']) {
                    $scopedOption = $component['before'] ?? null;
                    if (($component['status'] ?? '') !== 'completed' || ($component['intent'] ?? null) !== ['written' => true]
                        || !is_array($scopedOption) || ScopedOptionChange::paths($scopedOption) !== $optionFields) {
                        throw new \RuntimeException('The setting receipt is incomplete.');
                    }
                }
            }
            if ($rateFields !== [] && $components[ScopedChangeBackup::RATE_COMPONENT] !== ['status' => 'unchanged']) {
                $component = $components[ScopedChangeBackup::RATE_COMPONENT];
                $scopedRate = $component['before'] ?? null;
                if (($component['status'] ?? '') !== 'completed' || ($component['intent'] ?? null) !== ['written' => true]
                    || !is_array($scopedRate) || ScopedOptionChange::paths($scopedRate) !== $rateFields) {
                    throw new \RuntimeException('The mixed rate setting receipt is incomplete.');
                }
            }
            foreach ($importFields as $name => $paths) {
                $component = $components['option.' . $name];
                if ($component === ['status' => 'unchanged']) {
                    continue;
                }
                $scope = $component['before'] ?? null;
                if (!in_array($name, $allowedOptions, true) || ($component['status'] ?? '') !== 'completed'
                    || ($component['intent'] ?? null) !== ['written' => true]
                    || !is_array($scope) || ScopedOptionChange::paths($scope) !== $paths) {
                    throw new \RuntimeException('The settings import receipt is incomplete.');
                }
                $importScopes[$name] = $scope;
            }
        }
        $beforeOptions = [];
        $afterOptions = [];
        $setupOptionScopes = [];
        foreach (($fileTargets === null ? SetupDatabaseSnapshot::optionNames() : []) as $name) {
            $component = $components['option.' . $name] ?? null;
            if ($component === ['status' => 'unchanged']) {
                continue;
            }
            if (($component['status'] ?? '') === 'completed' && is_array($component['option_scope'] ?? null)) {
                $setupOptionScopes[$name] = $component['option_scope'];
                continue;
            }
            if (!is_array($component) || ($component['status'] ?? '') !== 'completed'
                || !array_key_exists('row', (array) ($component['before'] ?? []))
                || !array_key_exists('row', (array) ($component['intent'] ?? []))) {
                throw new \RuntimeException('The setup settings receipt is incomplete.');
            }
            if ($component['before']['row'] === $component['intent']['row']) {
                continue;
            }
            $beforeOptions[$name] = $component['before']['row'];
            $afterOptions[$name] = $component['intent']['row'];
        }
        if ($setupOptionScopes !== [] && $beforeOptions !== []) {
            throw new \RuntimeException('The setup restore point contains mixed option receipt formats.');
        }
        $beforeFiles = [];
        $afterFiles = [];
        $hasFileScope = false;
        foreach ($components as $componentName => $component) {
            if (!is_string($componentName) || strpos($componentName, 'file.') !== 0) {
                continue;
            }
            $hasFileScope = true;
            if ($component === ['status' => 'unchanged']) {
                continue;
            }
            $name = substr($componentName, 5);
            if (!is_array($component) || ($component['status'] ?? '') !== 'completed'
                || !is_array($component['before'] ?? null) || !is_array($component['intent'] ?? null)) {
                throw new \RuntimeException('The setup file receipt is incomplete.');
            }
            $beforeFiles[$name] = $component['before'];
            $afterFiles[$name] = $component['intent'];
        }
        if (!$hasFileScope && $scopedOption === null && $scopedRate === null && $importScopes === [] && !$activation) {
            throw new \RuntimeException('The setup file receipt is missing.');
        }
        $lockdown = null;
        if (isset($components['lockdown']) && $components['lockdown'] !== ['status' => 'unchanged']) {
            $component = $components['lockdown'];
            if (!is_array($component) || ($component['status'] ?? '') !== 'completed'
                || !is_array($component['before'] ?? null) || !is_array($component['intent'] ?? null)) {
                throw new \RuntimeException('The setup Lockdown receipt is incomplete.');
            }
            if (!$activation || !empty($component['intent']['present'])) {
                $lockdown = ['before' => $component['before'], 'after' => $component['intent']];
            }
        }
        return [$beforeOptions, $afterOptions, $beforeFiles, $afterFiles, $lockdown, $scopedOption, $setupOptionScopes, $scopedRate, $importScopes];
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function fail(array $state, string $message): array
    {
        if (($state['phase'] ?? '') === 'file_stream') {
            ScopedFileStream::clearRestoreStage((string) $state['restore_id']);
        }
        $state['status'] = 'failed';
        $state['message'] = $message;
        $this->save($state);
        return $state;
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function uncertain(array $state, string $message): array
    {
        $state['status'] = 'uncertain';
        $state['message'] = $message;
        $this->save($state);
        return $state;
    }

    /** @param array<string,mixed> $state */
    private function save(array $state): void
    {
        update_option(self::OPTION, $state, false);
        if (get_option(self::OPTION, []) !== $state) {
            throw new \RuntimeException('The setup restore state could not be saved.');
        }
    }

    private function authorized(int $userId): bool
    {
        return $userId > 0 && function_exists('user_can') && user_can($userId, 'manage_options')
            && BackupScope::sharedFilesError($userId) === '';
    }

    private static function saveRetry(array $retry): bool
    {
        return RequestCache::confirmOptionWrite(self::RETRY_OPTION, $retry, update_option(self::RETRY_OPTION, $retry, false));
    }

    private function pauseRetry(array $state, array $retry): array
    {
        $retry['next'] = 0;
        $retry['reviewed'] = true;
        $retry['message'] = __('WordPress could not schedule the restore retry. Select Resume to retry.', 'xerotact-shield-x-security');
        $state['status'] = 'paused';
        $state['message'] = self::saveRetry($retry) ? $retry['message']
            : __('The restore retry could not be saved. Check database writes and resume.', 'xerotact-shield-x-security');
        return $state;
    }

    /** Called only while holding the setup lock. The admin page can also advance work directly. */
    private function schedule(array &$state): bool
    {
        if (SchedulerBridge::ensureSingleEvent(self::HOOK)) {
            return true;
        }
        if (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
            $state['message'] = __('WordPress could not schedule background restoration. Keep this page open to continue.', 'xerotact-shield-x-security');
            return true;
        }
        $state['status'] = 'paused';
        $state['message'] = __('WordPress could not schedule the restore. Select Resume to retry.', 'xerotact-shield-x-security');
        $this->save($state);
        return false;
    }

    private function lock(?string &$reason = null): void
    {
        global $wpdb;
        $reason = 'unavailable';
        if (!isset($wpdb->options, $wpdb->dbname) || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'get_var')) {
            throw self::lockFailure(null);
        }
        $name = SetupLock::name($wpdb);
        $acquired = SetupLock::acquire($wpdb, $name, $diagnostic);
        if ($acquired !== true) {
            $reason = $acquired === false ? 'contention' : 'unavailable';
            $failure = self::lockFailure($acquired, $diagnostic);
            throw $failure;
        }
        // A worker may have committed a newer non-autoloaded checkpoint before we acquired ownership.
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete(self::OPTION, 'options');
            wp_cache_delete(self::RETRY_OPTION, 'options');
            wp_cache_delete(self::CLEANUP_OPTION, 'options');
            wp_cache_delete('notoptions', 'options');
        }
    }

    private static function lockFailure(?bool $acquired, string $diagnostic = ''): \RuntimeException
    {
        return new \RuntimeException(SetupLock::failureMessage($acquired === null, $diagnostic));
    }

    private function unlock(): void
    {
        global $wpdb;
        if (isset($wpdb->options, $wpdb->dbname) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'get_var')) {
            $name = SetupLock::name($wpdb);
            SetupLock::release($wpdb, $name);
        }
    }
}
