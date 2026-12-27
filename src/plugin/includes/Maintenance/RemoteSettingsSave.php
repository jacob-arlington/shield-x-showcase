<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Core\SettingsPortability;
use ShieldX\Scanner\DatabaseRemediation;
use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Core file handles release the private operation locks.

/** Upload a targeted backup before applying an administrator's queued change. */
final class RemoteSettingsSave
{
    public const HOOK = 'shieldx_remote_rate_save_step';
    public const QUARANTINE_BATCH = 'quarantine_batch';
    public const TRUST_BATCH = 'shadow_trust_batch';
    private const TRUST_TARGETS_PER_PART = 96;
    private const MODE = RestorePointManager::RATE_OPTIONS;
    private const TYPE = 'remote-rate-save';
    private const COMPONENT = 'option.' . RateLimitSettings::OPTION_NAME;
    private const MAX_PAUSES = 3;

    public static function queueRate(array $current, array $desired, int $userId): string
    {
        $plan = ScopedOptionChange::planRate($current, $desired);
        if ($plan === null) {
            return '';
        }
        if (!self::authorized($userId) || BackupStorageManager::requiredNativeUpdateStorage() === null) {
            throw new \RuntimeException('The required Google Drive settings backup is unavailable.');
        }
        $point = ScopedChangeBackup::prepare([], $userId, $plan['scope'], [], self::MODE);
        $id = $point['id'];
        try {
            // The encrypted copy is ready for upload. Restore still requires
            // this point's revision on every affected field in the database.
            SetupScopeJournal::fromWordPress()->complete($id, self::COMPONENT, ['written' => true]);
            ScopedChangeBackup::seal($id);
            self::recordJob($id, $userId, self::MODE);
        } finally {
            fclose($point['lock']);
        }
        return $id;
    }

    public static function queueHardening(array $filePlan, ?array $optionScope, ?array $rateScope, array $browserApprovals, int $userId): string
    {
        if (!self::authorized($userId) || BackupStorageManager::requiredNativeUpdateStorage() === null) {
            throw new \RuntimeException('The required Google Drive Hardening backup is unavailable.');
        }
        $mode = RestorePointManager::HARDENING_FILES;
        $point = ScopedChangeBackup::prepare($filePlan['files'], $userId, $optionScope, [], $mode, null, $rateScope);
        return self::queuePoint($point, $userId, $mode, self::hardeningContext($filePlan, $browserApprovals));
    }

    public static function queueImport(array $filePlan, array $scopes, array $modules, int $userId): string
    {
        if (!self::authorized($userId) || BackupStorageManager::requiredNativeUpdateStorage() === null) {
            throw new \RuntimeException('The required Google Drive settings import backup is unavailable.');
        }
        $mode = RestorePointManager::SETTINGS_IMPORT;
        $point = ScopedChangeBackup::prepare($filePlan['files'], $userId, null, [], $mode, null, null, $scopes);
        return self::queuePoint($point, $userId, $mode, self::hardeningContext($filePlan, []) + ['modules' => $modules]);
    }

    public static function queueSetupProfile(array $filePlan, array $scopes, int $userId, ?array $lockdown): string
    {
        if (!self::authorized($userId) || !RestorePointSettings::fromWordPress()->enabled()) {
            throw new \RuntimeException('The setup profile backup is not authorized.');
        }
        $drive = BackupStorageManager::requiredNativeUpdateStorage() !== null;
        $mode = RestorePointManager::SETUP_PROFILE;
        $context = self::hardeningContext($filePlan, []) + ['drive_required' => $drive, 'phase' => $drive ? 'upload' : 'apply'];
        $point = ScopedChangeBackup::prepare($filePlan['files'], $userId, null, [], $mode, null, null, $scopes, $lockdown);
        if ($drive) {
            return self::queuePoint($point, $userId, $mode, $context);
        }
        try {
            self::recordJob($point['id'], $userId, $mode, $context);
            return $point['id'];
        } finally {
            fclose($point['lock']);
        }
    }

    public static function queueLockdownPolicy(array $scope, int $userId): string
    {
        if (!self::authorized($userId) || BackupStorageManager::requiredNativeUpdateStorage() === null) {
            throw new \RuntimeException('The required Google Drive Lockdown policy backup is unavailable.');
        }
        $mode = RestorePointManager::LOCKDOWN_POLICY;
        $point = ScopedChangeBackup::prepare([], $userId, $scope, [], $mode);
        return self::queuePoint($point, $userId, $mode);
    }

    private static function reviewContext(string $mode, array $before): array
    {
        if (empty($before['relative']) || !in_array($mode, [RestorePointManager::SCANNER_TRUST, RestorePointManager::SHADOW_RESTORE], true)) {
            return [];
        }
        $action = $mode === RestorePointManager::SHADOW_RESTORE ? 'restore' : (isset($before['rows']) ? 'approval' : 'deletion');
        return ['review_path' => $before['relative'], 'review_action' => $action];
    }

    public static function queueFileChange(string $mode, array $before, array $after, int $userId, string $reservedId = '', bool $remote = true): string
    {
        $component = self::fileChangeComponent($mode);
        if ($component === '' || !self::authorized($userId) || ($remote && BackupStorageManager::requiredNativeUpdateStorage() === null)) {
            throw new \RuntimeException('The required file backup is unavailable.');
        }
        $point = ScopedChangeBackup::prepareSingleTarget($mode, $component, $before, $after, $userId, $reservedId);
        return self::queuePoint($point, $userId, $mode, self::reviewContext($mode, $before), $remote);
    }

    public static function queueFileStream(
        string $mode,
        array $before,
        array $after,
        int $userId,
        bool $remote,
        string $reservedId = '',
        array $source = []
    ): string
    {
        if (!ScopedFileStream::supports($mode) || !self::authorized($userId)
            || ($remote && BackupStorageManager::requiredNativeUpdateStorage() === null)) {
            throw new \RuntimeException('The required streamed file backup is unavailable.');
        }
        $id = $reservedId !== '' ? $reservedId : 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $replacement = $after['bytes'] ?? null;
        unset($after['bytes']);
        self::recordJob($id, $userId, $mode, self::reviewContext($mode, $before) + [
            'phase' => 'capture_stream', 'file_stream' => true, 'drive_required' => $remote,
            'before' => $before, 'intent' => $after, 'has_replacement' => $replacement !== null,
            'has_source' => $source !== [], 'live_source' => $source['live'] ?? null,
        ], static function () use ($id, $replacement, $source): void {
            if (isset($source['path'])) {
                ScopedFileStream::pinSource($id, $source['path']);
            } elseif (isset($source['contents'])) {
                ScopedFileStream::storeSubmittedSource($id, $source['contents']);
            } elseif ($replacement !== null) {
                ScopedFileStream::storeReplacement($id, $replacement);
            }
        });
        return $id;
    }

    public static function queueDatabaseRepair(array $receipt, int $userId): string
    {
        if (!self::authorized($userId) || BackupStorageManager::requiredNativeUpdateStorage() === null) {
            throw new \RuntimeException('The required Google Drive database repair backup is unavailable.');
        }
        $mode = RestorePointManager::DATABASE_REPAIR;
        $point = ScopedChangeBackup::prepareSingleTarget($mode, DatabaseRemediation::REMOTE_COMPONENT, $receipt, ['applied' => true], $userId);
        return self::queuePoint($point, $userId, $mode);
    }

    /** Bind the submitted files to exact hashes, then back up one file per worker sequence. */
    public static function queueQuarantineBatch(array $issues, int $userId): string
    {
        $remote = BackupStorageSettings::fromWordPress()->usesGoogle();
        if (!self::authorized($userId) || !RestorePointSettings::fromWordPress()->enabled()
            || ($remote && BackupStorageManager::requiredNativeUpdateStorage() === null)) {
            throw new \RuntimeException('The required quarantine backups are unavailable.');
        }
        $targets = [];
        $failed = 0;
        $repository = \ShieldX\Scanner\ScanRepository::fromWordPress();
        foreach (array_slice($issues, 0, 50) as $issue) {
            $path = (string) ($issue['affected_path'] ?? '');
            $threat = (string) ($issue['threat_id'] ?? '');
            try {
                $hash = $repository->quarantineContentHash($issue);
                $review = ($issue['status'] ?? '') === 'active' && $hash !== '' && preg_match('/^sx-[a-f0-9]{16,40}$/iD', $threat) === 1
                    ? QuarantineBackup::reviewFile($path, $hash) : null;
            } catch (\RuntimeException $error) {
                $review = null;
            }
            if ($review === null) {
                $failed++;
                continue;
            }
            $targets[] = ['path' => $path, 'finding' => $threat] + $review;
        }
        if ($targets === []) {
            throw new \RuntimeException('The selection has no active findings on supported files.');
        }
        $id = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        self::recordJob($id, $userId, self::QUARANTINE_BATCH, ['targets' => $targets, 'item' => 0, 'done_count' => 0, 'failed_count' => $failed,
            'drive_required' => $remote]);
        return $id;
    }

    public static function queueTrustBatch(array $targets, int $failed, int $userId, string $scanId = '', array $issues = []): string
    {
        $remote = BackupStorageSettings::fromWordPress()->usesGoogle();
        if (($targets === [] && $issues === []) || !self::authorized($userId) || !RestorePointSettings::fromWordPress()->enabled()
            || ($remote && BackupStorageManager::requiredNativeUpdateStorage() === null)) {
            throw new \RuntimeException('The required shadow review backups are unavailable or no eligible files were selected.');
        }
        if ($scanId === '') {
            return self::startTrustBatch($targets, $failed, $userId, $remote, '', $issues);
        }
        return self::queueReview($targets, $failed, $userId, $remote, $scanId, $issues, false);
    }

    /** Keep failed synchronous reviews private and available for the same targeted refresh. */
    public static function saveReviewReport(string $scanId, int $userId, array $result): string
    {
        if (!self::authorized($userId) || empty($result['review_results'])) {
            return '';
        }
        $id = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $done = $result['confirmed_count'] + $result['missing_acknowledged_count'];
        $total = $done + $result['failed_count'];
        $state = ['mode' => self::TRUST_BATCH, 'status' => 'completed', 'user_id' => $userId,
            'scan_id' => $scanId, 'target_count' => $total, 'item' => $total, 'done_count' => $done,
            'failed_count' => $result['failed_count'], 'review_results' => $result['review_results']];
        return self::jobs()->start(self::TYPE, $id, $state) === [] ? '' : $id;
    }

    public static function retryableReviewReason(string $reason): bool
    {
        return in_array($reason, ['missing', 'unavailable', 'unreadable', 'unstable', 'invalid_hash', 'write_failed'], true);
    }

    /** Select paths from the owner's completed review, never from a posted file list. */
    public static function queueReviewRefresh(string $scanId, int $userId, string $reviewId = '', bool $retry = false, ?array $selectedHashes = null): string
    {
        if (!self::authorized($userId)) {
            throw new \RuntimeException('You cannot refresh this shadow review.');
        }
        $review = [];
        if ($retry && $reviewId === '') {
            throw new \RuntimeException('Select a completed review to retry its failed files.');
        }
        if ($reviewId !== '') {
            $review = self::status($reviewId, $userId);
            if (($review['mode'] ?? '') !== self::TRUST_BATCH || $review['status'] !== 'completed' || ($review['scan_id'] ?? '') !== $scanId) {
                throw new \RuntimeException('Reload the completed shadow review before refreshing files.');
            }
        }
        $targets = [];
        foreach (FileShadowCopyManager::fromWordPress()->allChangedForScan($scanId) as $item) {
            $path = $item['path'];
            if ($selectedHashes !== null && ($selectedHashes[$path] ?? '') !== $item['current_hash']) {
                continue;
            }
            if ($review !== []) {
                $reason = $review['review_results'][$path] ?? '';
                if ($retry ? !self::retryableReviewReason($reason)
                    : !in_array($reason, ['outdated', 'changed_during_backup'], true)) {
                    continue;
                }
            }
            $targets[] = ['path' => $path, 'sha256' => $item['current_hash']];
        }
        if ($targets === []) {
            throw new \RuntimeException('No affected files are still pending in this session.');
        }
        return self::queueReview($targets, 0, $userId, false, $scanId, [], true, $retry);
    }

    private static function queueReview(array $targets, int $failed, int $userId, bool $remote, string $scanId, array $issues, bool $refresh, bool $retry = false): string
    {
        if (!preg_match('/^[a-f0-9]{32}$/D', $scanId)) {
            throw new \RuntimeException('Invalid shadow review session.');
        }
        $key = 'shieldx_review_' . $scanId;
        $lock = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), $key);
        try {
            $existing = get_transient($key);
            $job = is_string($existing) ? self::jobs()->read(self::TYPE, $existing) : null;
            if (($job['mode'] ?? '') === self::TRUST_BATCH && ($job['scan_id'] ?? '') === $scanId && $job['status'] === 'running') {
                if ($job['user_id'] !== $userId || !empty($job['refresh_review']) !== $refresh || !empty($job['retry_review']) !== $retry
                    || ($job['selection'] ?? '') !== hash('sha256', serialize($targets))) {
                    throw new \RuntimeException('A review is already running for this session. Wait for it to finish before approving a different selection.');
                }
                return $existing;
            }
            $id = self::startTrustBatch($targets, $failed, $userId, $remote, $scanId, $issues, $refresh, $retry);
            set_transient($key, $id, DAY_IN_SECONDS);
            return $id;
        } finally {
            fclose($lock);
        }
    }

    private static function startTrustBatch(array $targets, int $failed, int $userId, bool $remote, string $scanId, array $issues, bool $refresh = false, bool $retry = false): string
    {
        $id = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $state = ['session_restore' => !$refresh, 'refresh_review' => $refresh, 'retry_review' => $retry, 'review_results' => $issues,
            'scan_id' => $scanId, 'selection' => hash('sha256', serialize($targets)), 'target_count' => count($targets),
            'item' => 0, 'done_count' => 0, 'failed_count' => $failed, 'drive_required' => $remote];
        self::recordJob($id, $userId, self::TRUST_BATCH, $state, static function () use ($id, $targets): void {
            $jobs = self::jobs();
            $parts = [];
            foreach (array_chunk($targets, self::TRUST_TARGETS_PER_PART) as $number => $chunk) {
                $data = wp_json_encode($chunk, JSON_UNESCAPED_SLASHES);
                $part = 'review-' . $number;
                if (!is_string($data) || !$jobs->appendPart(self::TYPE, $id, $part, $data)) {
                    throw new \RuntimeException('Could not save a batch of shadow review targets.');
                }
                $parts[] = hash('sha256', $data);
            }
            if (!$jobs->checkpoint(self::TYPE, $id, ['target_parts' => $parts])) {
                throw new \RuntimeException('Could not verify the queued shadow review targets.');
            }
        });
        return $id;
    }

    private static function hardeningContext(array $filePlan, array $browserApprovals): array
    {
        return [
            'file_kinds' => array_values(array_unique(array_column($filePlan['files'], 'kind'))),
            'file_scope_digest' => hash('sha256', serialize($filePlan['files'])),
            'browser_approvals' => array_values(array_intersect(['root', 'data'], $browserApprovals)),
        ];
    }

    private static function queuePoint(array $point, int $userId, string $mode, array $extra = [], bool $remote = true): string
    {
        $id = $point['id'];
        try {
            self::recordPreparedChange($id, $userId, $mode, $extra, $remote);
        } finally {
            fclose($point['lock']);
        }
        return $id;
    }

    private static function recordPreparedChange(string $id, int $userId, string $mode, array $extra, bool $remote): void
    {
        if ($remote) {
            self::recordJob($id, $userId, $mode, $extra, static function () use ($id, $mode): void {
                RestorePointManager::fromWordPress()->stageChangeRemoteCopy($id, $mode);
            });
        } else {
            self::recordJob($id, $userId, $mode, $extra + ['phase' => 'apply', 'local_file_change' => true]);
        }
    }

    private static function recordJob(string $id, int $userId, string $mode, array $extra = [], ?callable $prepare = null): void
    {
        $sharedError = self::sharedFilesError($mode, $extra, $userId);
        if ($sharedError !== '') {
            throw new \RuntimeException(esc_html($sharedError));
        }
        $jobs = self::jobs();
        if ($jobs->start(self::TYPE, $id, $extra + ['phase' => 'upload', 'user_id' => $userId, 'mode' => $mode]) === []) {
            throw new \RuntimeException('The backup job could not be recorded.');
        }
        try {
            if ($prepare !== null) {
                $prepare();
            }
            if ($mode !== RestorePointManager::SETUP_PROFILE) {
                self::schedule($id);
            }
        } catch (\Throwable $error) {
            $jobs->fail(self::TYPE, $id, $error->getMessage());
            throw $error;
        }
    }

    public static function status(string $id, int $userId): array
    {
        if (!self::validId($id) || !self::authorized($userId)) {
            return [];
        }
        $jobs = self::jobs();
        $state = $jobs->read(self::TYPE, $id);
        if (($state['user_id'] ?? 0) !== $userId) {
            return [];
        }
        if (($state['mode'] ?? '') === self::TRUST_BATCH && !empty($state['session_restore']) && $state['status'] === 'failed') {
            $point = self::trustSessionPoint($id);
            $child = $jobs->read(self::TYPE, $point);
            if (($child['mode'] ?? '') === RestorePointManager::SCANNER_TRUST && ($child['user_id'] ?? 0) === $userId) {
                $state['session_point'] = $point;
                if (($child['status'] ?? '') === 'failed' && !empty($child['last_error'])
                    && $state['last_error'] === 'The session approval stopped. Review its grouped restore point before retrying.') {
                    $state['last_error'] = $child['last_error'];
                }
            }
        }
        return $state;
    }

    /** A projected Drive copy can undo only a change actually made by its job. */
    public static function hasAppliedChange(string $id, string $mode): bool
    {
        if (!self::validId($id)) {
            return false;
        }
        $state = self::jobs()->read(self::TYPE, $id);
        return ($state['mode'] ?? '') === $mode
            && ($state['status'] ?? '') === 'completed' && !empty($state['mutation_started']);
    }

    /** The Drive backup was uploaded before the approval step knew which items to skip. */
    public static function skippedShadowSessionItems(string $id): array
    {
        $state = self::jobs()->read(self::TYPE, $id);
        return ($state['mode'] ?? '') === RestorePointManager::SCANNER_TRUST && ($state['status'] ?? '') === 'completed'
            ? ($state['session_skipped'] ?? []) : [];
    }

    /** Local verification must not adopt another write while a queued backup awaits application. */
    public static function awaitsMutation(string $id, string $mode): bool
    {
        if (!RestorePointManager::isStagedChangeMode($mode) || !self::validId($id)) {
            return false;
        }
        $state = self::jobs()->read(self::TYPE, $id);
        return ($state['mode'] ?? '') === $mode
            && (($state['status'] ?? '') === 'running' || empty($state['mutation_started']));
    }

    public static function abortedBeforeMutation(string $id, string $mode): bool
    {
        if (!RestorePointManager::isStagedChangeMode($mode) || !self::validId($id)) {
            return false;
        }
        $state = self::jobs()->read(self::TYPE, $id);
        return ($state['mode'] ?? '') === $mode && ($state['status'] ?? '') === 'failed' && empty($state['mutation_started']);
    }

    public static function run(string $id, bool $setupWorker = false): void
    {
        if (!self::validId($id)) {
            return;
        }
        $jobs = self::jobs();
        $state = $jobs->read(self::TYPE, $id);
        if (($state['status'] ?? '') !== 'running' || (($state['mode'] ?? '') === RestorePointManager::SETUP_PROFILE && !$setupWorker)) {
            return;
        }
        try {
            $lock = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), self::TYPE . ':' . $id);
        } catch (\RuntimeException $error) {
            return;
        }
        try {
            $state = $jobs->read(self::TYPE, $id);
            if (($state['status'] ?? '') !== 'running') {
                return;
            }
            $mode = (string) ($state['mode'] ?? self::MODE);
            // The Setup controller schedules and locks its own profile jobs.
            if ($mode !== RestorePointManager::SETUP_PROFILE) {
                self::schedule($id);
            }
            if ($mode === self::TRUST_BATCH && !empty($state['refresh_review'])) {
                if (!self::authorized((int) $state['user_id'])) {
                    throw new \RuntimeException('Authorization to refresh the shadow review was revoked.');
                }
                self::advanceReviewRefresh($id, $jobs, $state);
                return;
            }
            if (!self::authorized((int) $state['user_id']) || !RestorePointSettings::fromWordPress()->enabled()) {
                throw new \RuntimeException('The queued change was cancelled because its authorization or backup policy changed.');
            }
            $sharedError = self::sharedFilesError($mode, $state, (int) $state['user_id']);
            if ($sharedError !== '') {
                throw new \RuntimeException(esc_html($sharedError));
            }
            $remote = BackupStorageManager::requiredNativeUpdateStorage();
            if (!empty($state['file_stream'])) {
                if (BackupStorageSettings::fromWordPress()->usesGoogle() !== $state['drive_required']
                    || ($state['drive_required'] && $remote === null)) {
                    throw new \RuntimeException('Backup storage changed while protecting the selected file.');
                }
                if (self::advanceFileStream($id, $jobs, $state)) {
                    return;
                }
            }
            if ($mode === RestorePointManager::SETUP_PROFILE) {
                if (($remote !== null) !== $state['drive_required']) {
                    throw new \RuntimeException('The backup storage changed while preparing this Setup profile.');
                }
                if ($remote === null) {
                    self::applyLocalTargetChange($id, $jobs, $state);
                    return;
                }
            }
            if (in_array($mode, [self::QUARANTINE_BATCH, self::TRUST_BATCH], true)) {
                if (($remote !== null) !== $state['drive_required']) {
                    throw new \RuntimeException('The backup storage changed while the file batch was pending.');
                }
                if (!empty($state['session_restore'])) {
                    self::advanceTrustSession($id, $jobs, $state);
                    if (!empty($state['shadow_lock_retries'])) {
                        $jobs->checkpoint(self::TYPE, $id, ['shadow_lock_retries' => 0]);
                    }
                    return;
                }
                $deadline = microtime(true) + 3;
                do {
                    $advanced = self::advanceFileBatch($id, $jobs, $state);
                    if ($mode !== self::TRUST_BATCH || $remote !== null) {
                        break;
                    }
                    $state = $jobs->read(self::TYPE, $id);
                } while (($state['status'] ?? '') === 'running' && $advanced && microtime(true) < $deadline);
                return;
            }
            if (!empty($state['local_file_change'])) {
                if ($remote !== null) {
                    throw new \RuntimeException('The backup storage changed while the file action was pending.');
                }
                self::applyLocalTargetChange($id, $jobs, $state);
                return;
            }
            if ($remote === null) {
                throw new \RuntimeException('The selected Google Drive backup storage changed.');
            }
            if ($state['phase'] === 'apply') {
                if (RestorePointManager::isStagedChangeMode($mode)) {
                    self::applyChange($id, $remote, $jobs, $state, $mode);
                } else {
                    self::apply($id, $remote, $jobs);
                }
            } else {
                $result = SetupRestorePointUpload::fromWordPress($mode)->stepNativeUpdate($id);
                $status = $result['status'];
                $pauses = $status === 'paused' ? (int) $state['retry_count'] + 1 : 0;
                if ($status === 'failed' || $pauses >= self::MAX_PAUSES) {
                    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The job error is escaped when shown to the administrator.
                    throw new \RuntimeException($result['message']);
                }
                $phase = $status !== 'completed' ? 'upload' : (empty($state['file_stream']) ? 'apply' : 'verify_stream');
                if (!$jobs->checkpoint(self::TYPE, $id, ['phase' => $phase, 'retry_count' => $pauses])) {
                    throw new \RuntimeException('The backup progress could not be recorded.');
                }
            }
        } catch (ShadowIndexBusy $error) {
            $attempt = (int) ($state['shadow_lock_retries'] ?? 0);
            if ((($state['mode'] ?? '') === RestorePointManager::SCANNER_TRUST || !empty($state['session_restore']) || !empty($state['refresh_review'])) && $attempt < 5
                && $jobs->checkpoint(self::TYPE, $id, ['shadow_lock_retries' => $attempt + 1])) {
                return;
            }
            $jobs->fail(self::TYPE, $id, $error->getMessage());
        } catch (\Throwable $error) {
            $jobs->fail(self::TYPE, $id, $error->getMessage());
        } finally {
            fclose($lock);
            $finished = $jobs->read(self::TYPE, $id);
            if (($finished['status'] ?? '') !== 'running') {
                ShadowReviewHistory::finished($finished ?? []);
                if (!empty($state['file_stream'])) {
                    ScopedFileStream::clearCapture($id, false);
                }
                wp_clear_scheduled_hook(self::HOOK, [$id]);
            }
        }
    }

    /** Return false only for the common Drive upload and apply phases. */
    private static function advanceFileStream(string $id, ResumableJobStore $jobs, array $state): bool
    {
        $before = $state['before'];
        $mode = $state['mode'];
        $target = [
            RestorePointManager::SCANNER_QUARANTINE => [QuarantineBackup::class, 'receiptTarget'],
            RestorePointManager::SCANNER_TRUST => [ScannerTrustBackup::class, 'streamTarget'],
        ][$mode] ?? null;
        $target = $target === null ? ScopedLocalFile::checkedTarget($before['relative'], $before['parent']) : $target($before);
        $phase = $state['phase'];
        if ($phase === 'capture_stream') {
            $cursor = ScopedFileStream::capture($id, $target, $before['identity'], $state['stream_cursor'] ?? []);
            if (!empty($cursor['done'])) {
                $hash = ScopedFileStream::plaintextHash($cursor);
                if (($before['file']['sha256'] ?? '') !== '' && !hash_equals($before['file']['sha256'], $hash)) {
                    throw new \RuntimeException('The file changed after the scanner review.');
                }
                if ($before['file'] !== null) {
                    $before['file']['sha256'] = $hash;
                }
                if ($mode === RestorePointManager::SCANNER_TRUST && $before['file'] !== null) {
                    $before['shadow']['state']['sha256'] = $hash;
                }
                $before['archive'] = ScopedFileStream::descriptor($cursor);
            }
            $next = ['stream_cursor' => empty($cursor['done']) ? $cursor : [], 'before' => $before,
                'phase' => empty($cursor['done']) ? $phase : (empty($state['has_source']) ? 'prepare_stream' : 'stage_source')];
        } elseif ($phase === 'stage_source') {
            $file = $state['intent']['file'] ?? $state['intent']['shadow']['state'];
            $cursor = ScopedFileStream::stageSource($id, $file, $state['stream_cursor'] ?? [], $state['live_source']);
            $verified = $cursor['verification'] ?? [];
            $next = empty($verified['done']) ? ['stream_cursor' => $cursor]
                : ['stream_cursor' => [], 'verified_source' => $verified['identity'], 'phase' => 'prepare_stream'];
        } elseif ($phase === 'prepare_stream') {
            self::prepareFileStream($id, $before, $state);
            $next = ['phase' => $state['drive_required'] ? 'upload' : 'verify_stream'];
        } elseif ($phase === 'verify_stream') {
            $archive = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $id . '/' . ScopedFileStream::FILE;
            $cursor = ScopedFileStream::read($id, $archive, $before['archive'], $before['file'], $state['stream_cursor'] ?? [], $target, $before['identity']);
            $next = ['stream_cursor' => empty($cursor['done']) ? $cursor : [],
                'phase' => empty($cursor['done']) ? $phase : 'apply', 'verified_archive' => empty($cursor['done']) ? [] : $cursor['identity']];
        } elseif ($phase === 'apply' && !$state['drive_required']) {
            self::applyLocalTargetChange($id, $jobs, $state);
            return true;
        } else {
            return false;
        }
        if (!$jobs->checkpoint(self::TYPE, $id, $next)) {
            throw new \RuntimeException('Could not save the bounded file backup progress.');
        }
        if ($phase === 'prepare_stream') {
            ScopedFileStream::clearCapture($id, true);
        }
        return true;
    }

    private static function prepareFileStream(string $id, array $before, array $state): void
    {
        $manager = RestorePointManager::fromWordPress();
        $directory = $manager->restoreDirectory() . '/' . $id;
        $mode = $state['mode'];
        $name = self::fileChangeComponent($mode);
        $intent = $state['intent'];
        $journal = SetupScopeJournal::fromWordPress();
        if (is_file($directory . '/manifest.json')) {
            $lock = ScopedChangeBackup::acquireRestorePointUseLock($manager, $id);
        } else {
            $point = ScopedChangeBackup::prepareSingleTarget($mode, $name, $before, $intent, (int) $state['user_id'], $id);
            $lock = $point['lock'];
        }
        try {
            $manifest = $manager->preparedSetupRestorePoint($id, $mode);
            $receipt = $journal->read($id)['components'][$name] ?? [];
            if (($manifest['scope_file_targets'] ?? null) !== [$name] || ($manifest['scope_file_archive'] ?? null) !== $before['archive']) {
                throw new \RuntimeException('The prepared file backup differs from the approved scope.');
            }
            if (($receipt['status'] ?? '') === 'pending') {
                $journal->begin($id, $name, $before, $intent);
            } elseif (($receipt['status'] ?? '') !== 'attempted' || ($receipt['before'] ?? null) !== $before
                || ($receipt['intent'] ?? null) !== $intent) {
                throw new \RuntimeException('The prepared file backup is missing its approved change.');
            }
            $archive = $directory . '/' . ScopedFileStream::FILE;
            $capture = ScopedFileStream::capturePath($id);
            if (is_link($capture) || is_link($archive) || (!is_file($archive) && !@link($capture, $archive))
                || filesize($archive) !== $before['archive']['size']) {
                throw new \RuntimeException('Could not attach the encrypted file backup to its private restore point.');
            }
            if (!empty($state['drive_required'])) {
                try {
                    $manager->nativeUpdateRemoteManifest($id, $mode);
                } catch (\RuntimeException $missing) {
                    $manager->discardUpdateRemoteStage($id);
                    $manager->stageChangeRemoteCopy($id, $mode);
                }
            }
        } finally {
            fclose($lock);
        }
    }

    /** Called while the Setup controller holds its job lock. */
    public static function stopSetupProfile(string $id): bool
    {
        $jobs = self::jobs();
        $state = $jobs->read(self::TYPE, $id);
        if (($state['mode'] ?? '') !== RestorePointManager::SETUP_PROFILE) {
            return false;
        }
        if (($state['status'] ?? '') === 'running') {
            $jobs->fail(self::TYPE, $id, 'Setup was interrupted by deactivation.');
        }
        return !empty($state['mutation_started']);
    }

    public static function setupLockdownStarted(string $id): bool
    {
        $state = self::jobs()->read(self::TYPE, $id);
        return ($state['mode'] ?? '') === RestorePointManager::SETUP_PROFILE && !empty($state['profile_lockdown_started']);
    }

    private static function trustSessionPoint(string $id): string
    {
        return substr($id, 0, -32) . substr(hash('sha256', $id . '/session'), 0, 32);
    }

    private static function advanceReviewRefresh(string $id, ResumableJobStore $jobs, array $state): void
    {
        $cursor = (int) $state['item'];
        if ($cursor < $state['target_count']) {
            $chunk = self::readTrustBatchPart($jobs, $id, $state, intdiv($cursor, self::TRUST_TARGETS_PER_PART));
            $results = FileShadowCopyManager::fromWordPress()->refreshReview($state['scan_id'],
                array_slice($chunk, $cursor % self::TRUST_TARGETS_PER_PART), PluginFileVerifier::fromWordPress());
            $cursor += count($results);
            $errors = array_diff($results, ['pending', 'signed', 'wordpress_package', 'unchanged']);
            $failed = $state['failed_count'] + count($errors);
            if (!$jobs->checkpoint(self::TYPE, $id, ['item' => $cursor, 'review_results' => $state['review_results'] + $results,
                'done_count' => $cursor - $failed, 'failed_count' => $failed, 'shadow_lock_retries' => 0])) {
                throw new \RuntimeException('Could not record the refreshed shadow review.');
            }
        }
        if ($cursor >= $state['target_count']) {
            $jobs->complete(self::TYPE, $id);
        }
    }

    private static function advanceTrustSession(string $id, ResumableJobStore $jobs, array $state): void
    {
        $total = (int) $state['target_count'];
        if (!empty($state['session_finished'])) {
            $jobs->complete(self::TYPE, $id);
            return;
        }
        $cursor = $state['capture_cursor'] ?? 0;
        if (!is_int($cursor) || $cursor < 0 || $cursor > $total) {
            throw new \RuntimeException('The queued shadow review position is invalid.');
        }
        $point = self::trustSessionPoint($id);
        $child = $jobs->read(self::TYPE, $point);
        $captureSkipped = (int) ($state['capture_skipped'] ?? 0);
        $results = $state['review_results'] ?? [];
        if ($child === null) {
            $mode = RestorePointManager::SCANNER_TRUST;
            $manager = RestorePointManager::fromWordPress();
            if (is_file($manager->restoreDirectory() . '/' . $point . '/manifest.json')) {
                $manifest = $manager->preparedSetupRestorePoint($point, $mode);
                $entry = SetupScopeJournal::fromWordPress()->read($point)['components'][ScannerTrustBackup::COMPONENT] ?? [];
                if (($entry['before']['session'] ?? '') !== $id || ($entry['status'] ?? '') !== 'attempted'
                    || ($manifest['created_by'] ?? 0) !== $state['user_id']) {
                    throw new \RuntimeException('The interrupted session backup requires verification.');
                }
                ShadowSessionArchive::attach($point, $entry['before']['archive']);
                self::recordPreparedChange($point, $state['user_id'], $mode, [], $state['drive_required']);
                return;
            }
            $archive = new ShadowSessionArchive($point, $state['capture_archive'] ?? []);
            [$items, $next, $captureSkipped, $results, $deletions] = ScannerTrustBackup::withSessionIndex(static function () use ($id, $jobs, $state, $total, $cursor, $archive, $captureSkipped, $results): array {
                $items = $state['capture_items'] ?? [];
                $deletions = $state['deletion_positions'] ?? [];
                $deadline = microtime(true) + 3;
                $part = null;
                $chunk = [];
                for ($i = $cursor; $i < $total; ++$i) {
                    $number = intdiv($i, self::TRUST_TARGETS_PER_PART);
                    if ($part !== $number) {
                        $chunk = self::readTrustBatchPart($jobs, $id, $state, $number);
                        $part = $number;
                    }
                    $target = $chunk[$i % self::TRUST_TARGETS_PER_PART];
                    try {
                        $plan = $target['missing']
                            ? ScannerTrustBackup::acknowledgeMissing($target['path'], $state['user_id'], '', true)
                            : ScannerTrustBackup::apply($target['path'], $state['user_id'], $target['is_core'], $target['sha256'], '', $target['identity'], $archive);
                        if (!isset($plan['before'])) {
                            $results[$target['path']] = 'unchanged';
                        } elseif ($target['missing']) {
                            $deletions[count($items)] = $target['path'];
                            $results[$target['path']] = 'acknowledged';
                        }
                    } catch (ShadowReviewFileChanged $error) {
                        ++$captureSkipped;
                        $reason = FileShadowCopyManager::fromWordPress()->currentFileState($target['path']);
                        $results[$target['path']] = $reason === 'available' ? 'outdated' : $reason;
                        $plan = [];
                    }
                    if (isset($plan['before'])) {
                        $items[] = ['relative' => $target['path'], 'frame' => $archive->append(serialize($plan))];
                    }
                    if (microtime(true) >= $deadline) {
                        ++$i;
                        break;
                    }
                }
                return [$items, $i, $captureSkipped, $results, $deletions];
            });
            $descriptor = $archive->checkpoint();
            if (!$jobs->checkpoint(self::TYPE, $id, [
                'capture_cursor' => $next, 'capture_archive' => $descriptor,
                'capture_items' => $items, 'capture_skipped' => $captureSkipped,
                'review_results' => $results, 'deletion_positions' => $deletions,
            ])) {
                throw new \RuntimeException('Could not checkpoint the session backup.');
            }
            if ($next < $total) {
                return;
            }
            $before = ['session' => $id, 'scan_id' => $state['scan_id'] ?? '', 'point' => $point, 'items' => $items,
                'archive' => $descriptor];
            $after = ['items' => array_fill(0, count($items), true)];
            if ($before['items'] !== []) {
                $prepared = ScopedChangeBackup::prepareSingleTarget($mode, ScannerTrustBackup::COMPONENT, $before, $after, $state['user_id'], $point);
                try {
                    ShadowSessionArchive::attach($point, $before['archive']);
                    self::recordPreparedChange($point, $state['user_id'], $mode, [], $state['drive_required']);
                } finally {
                    fclose($prepared['lock']);
                }
                return;
            }
            wp_delete_file(ScopedFileStream::capturePath($point));
        } else {
            if (empty($state['session_point']) && !$jobs->checkpoint(self::TYPE, $id, ['capture_cursor' => $total, 'capture_items' => [], 'session_point' => $point])) {
                throw new \RuntimeException('Could not link the session to its restore point.');
            }
            if (($child['mode'] ?? '') !== RestorePointManager::SCANNER_TRUST || $child['user_id'] !== $state['user_id']) {
                throw new \RuntimeException('The queued restore point does not belong to this review.');
            }
            if ($child['status'] === 'running') {
                self::run($point);
                $child = $jobs->read(self::TYPE, $point);
            }
            if (($child['status'] ?? '') === 'running') {
                $cursor = (int) ($child['session_cursor'] ?? 0);
                $appliedDeletions = 0;
                foreach ($state['deletion_positions'] ?? [] as $position => $path) {
                    if ($position < $cursor && !isset($child['session_issues'][$path])) {
                        ++$appliedDeletions;
                    }
                }
                $jobs->checkpoint(self::TYPE, $id, ['item' => $cursor, 'done_count' => $cursor - count($child['session_skipped'] ?? []),
                    'review_results' => array_replace($results, $child['session_issues'] ?? []), 'applied_deletions' => $appliedDeletions]);
                return;
            }
            if (($child['status'] ?? '') !== 'completed') {
                throw new \RuntimeException('The session approval stopped. Review its grouped restore point before retrying.');
            }
        }
        $skipped = $captureSkipped + count($child['session_skipped'] ?? []);
        if (!$jobs->checkpoint(self::TYPE, $id, [
            'review_results' => array_replace($results, $child['session_issues'] ?? []),
            'deletion_positions' => [],
            'item' => $total, 'done_count' => $total - $skipped, 'failed_count' => (int) $state['failed_count'] + $skipped,
            'session_point' => $child === null ? '' : $point, 'session_finished' => true,
        ])) {
            throw new \RuntimeException('Could not record the completed session.');
        }
        $jobs->complete(self::TYPE, $id);
    }

    private static function advanceFileBatch(string $id, ResumableJobStore $jobs, array $state): bool
    {
        $item = (int) $state['item'];
        $trust = ($state['mode'] ?? '') === self::TRUST_BATCH;
        $total = $trust ? (int) $state['target_count'] : count($state['targets']);
        if ($item >= $total) {
            $jobs->complete(self::TYPE, $id);
            return false;
        }
        $target = $trust ? self::readTrustBatchTarget($jobs, $id, $state, $item) : $state['targets'][$item];
        $mode = $trust ? RestorePointManager::SCANNER_TRUST : RestorePointManager::SCANNER_QUARANTINE;
        $childId = substr($id, 0, -32) . substr(hash('sha256', $id . '/' . $item), 0, 32);
        $child = $jobs->read(self::TYPE, $childId);
        if ($child !== null && (($child['mode'] ?? '') !== $mode || ($child['user_id'] ?? 0) !== $state['user_id'])) {
            throw new \RuntimeException('The file job does not belong to the current batch.');
        }
        if ($child === null) {
            try {
                if (self::prepareBatchItem($childId, $target, (int) $state['user_id'], $mode, $state['drive_required'])) {
                    return true;
                }
                $child = ['status' => 'completed'];
            } catch (\RuntimeException $error) {
                $child = ['status' => 'failed'];
            }
        } elseif (($child['status'] ?? '') === 'running') {
            self::run($childId);
            $child = $jobs->read(self::TYPE, $childId);
            if (($child['status'] ?? '') === 'running') {
                return false;
            }
        }
        $count = ($child['status'] ?? '') === 'completed' ? 'done_count' : 'failed_count';
        if (!$jobs->checkpoint(self::TYPE, $id, ['item' => $item + 1, $count => (int) $state[$count] + 1])) {
            throw new \RuntimeException('Could not save file batch progress.');
        }
        return true;
    }

    private static function readTrustBatchTarget(ResumableJobStore $jobs, string $id, array $state, int $item): array
    {
        $items = self::readTrustBatchPart($jobs, $id, $state, intdiv($item, self::TRUST_TARGETS_PER_PART));
        return $items[$item % self::TRUST_TARGETS_PER_PART];
    }

    private static function readTrustBatchPart(ResumableJobStore $jobs, string $id, array $state, int $part): array
    {
        $stored = $jobs->readPart(self::TYPE, $id, 'review-' . $part);
        $expected = $state['target_parts'][$part] ?? '';
        if ($stored === null || !hash_equals($expected, hash('sha256', $stored))) {
            throw new \RuntimeException('The queued shadow review targets failed verification.');
        }
        $items = \ShieldX\Support\Json::decodeArrayRaw($stored);
        if (!is_array($items) || count($items) !== min(self::TRUST_TARGETS_PER_PART, $state['target_count'] - $part * self::TRUST_TARGETS_PER_PART)) {
            throw new \RuntimeException('The queued shadow review target is missing.');
        }
        return $items;
    }

    /** Return true when an upload job is needed, false for an unchanged item. */
    private static function prepareBatchItem(string $id, array $target, int $userId, string $mode, bool $remote): bool
    {
        $manager = RestorePointManager::fromWordPress();
        $trust = $mode === RestorePointManager::SCANNER_TRUST;
        $component = $trust ? ScannerTrustBackup::COMPONENT : QuarantineBackup::COMPONENT;
        if (!is_file($manager->restoreDirectory() . '/' . $id . '/manifest.json')) {
            if (!$trust) {
                QuarantineBackup::save($target['path'], $target['finding'], $userId, $target['sha256'], $target['identity'], $id);
                return true;
            }
            $result = $target['missing'] ? ScannerTrustBackup::acknowledgeMissing($target['path'], $userId, $id)
                : ScannerTrustBackup::apply($target['path'], $userId, $target['is_core'], $target['sha256'], $id, $target['identity']);
            return !empty($result['backup_job_id']);
        }
        // Resume a prepared child if the parent request stopped before it could queue the upload.
        $lock = ScopedChangeBackup::acquireRestorePointUseLock($manager, $id);
        try {
            $manifest = $manager->preparedSetupRestorePoint($id, $mode);
            $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][$component] ?? [];
            $before = $receipt['before'] ?? [];
            $sameTarget = $trust ? ($before['relative'] ?? '') === $target['path']
                && ($target['missing'] ? array_key_exists('rows', $before) && $before['rows'] === null
                    : ($before['live_guard']['identity'] ?? null) === $target['identity']
                        && ($target['sha256'] === '' || ($before['live_guard']['state']['sha256'] ?? '') === $target['sha256']))
                : ($before['path'] ?? '') === $target['path'] && ($before['finding'] ?? '') === $target['finding']
                    && ($before['identity'] ?? []) === $target['identity'] && ($before['file']['sha256'] ?? '') === $target['sha256'];
            if (($manifest['scope_status'] ?? '') !== 'prepared' || ($manifest['created_by'] ?? 0) !== $userId || ($receipt['status'] ?? '') !== 'attempted' || !$sameTarget) {
                throw new \RuntimeException('The prepared backup does not match the selected file batch item.');
            }
            self::recordPreparedChange($id, $userId, $mode, [], $remote);
            return true;
        } finally {
            fclose($lock);
        }
    }

    private static function applyChange(string $id, BackupStorageManager $remote, ResumableJobStore $jobs, array $state, string $mode): void
    {
        $manager = RestorePointManager::fromWordPress();
        $lock = ScopedChangeBackup::acquireRestorePointUseLock($manager, $id);
        try {
            $journal = SetupScopeJournal::fromWordPress()->read($id);
            $components = $journal['components'] ?? [];
            $directory = $manager->restoreDirectory() . '/' . $id;
            $local = $manager->completedSetupManifest($id);
            $files = $remote->verifiedNativeUpdateObjects($id);
            if (($local['setup_mode'] ?? '') === $mode && !empty($state['mutation_started'])) {
                self::verifyDriveCopy($files, $local, $directory);
            } else {
                $manifest = $manager->nativeUpdateRemoteManifest($id, $mode);
                self::verifyDriveCopy($files, $manifest, $directory . '/.pre-write-remote');
                if (!self::advancePreparedChange($id, $jobs, $state, $manifest, $components)) {
                    return;
                }
                $components = SetupScopeJournal::fromWordPress()->read($id)['components'] ?? [];
                if ($components === [] || array_unique(array_column($components, 'status')) !== ['completed']) {
                    throw new \RuntimeException('The interrupted change needs review before it can be resumed.');
                }
                $manager->finishUpdateRemoteCopy($id, $mode);
            }
            if ($mode === RestorePointManager::SETUP_PROFILE) {
                self::refreshSetupRuntime($jobs, $id, (int) $state['user_id']);
            }
            $jobs->complete(self::TYPE, $id);
        } finally {
            fclose($lock);
        }
        if (($jobs->read(self::TYPE, $id)['status'] ?? '') === 'completed') {
            $manager->discardUpdateRemoteStage($id);
            if ($mode !== RestorePointManager::SETUP_PROFILE && !BackupStorageSettings::fromWordPress()->keepsLocal()) {
                $manager->retireUploadedChangeRestorePoint($id, $mode);
            }
            if ($mode === RestorePointManager::SETTINGS_IMPORT) {
                SettingsPortability::finishRuntimeImport($state['modules']);
            }
        }
    }

    private static function applyLocalTargetChange(string $id, ResumableJobStore $jobs, array $state): void
    {
        $manager = RestorePointManager::fromWordPress();
        $mode = $state['mode'];
        $lock = ScopedChangeBackup::acquireRestorePointUseLock($manager, $id);
        try {
            $manifest = $manager->preparedSetupRestorePoint($id, $mode);
            $journal = SetupScopeJournal::fromWordPress();
            $components = $journal->read($id)['components'] ?? [];
            if (!self::advancePreparedChange($id, $jobs, $state, $manifest, $components)) {
                return;
            }
            $components = $journal->read($id)['components'] ?? [];
            if ($components === [] || array_unique(array_column($components, 'status')) !== ['completed']) {
                throw new \RuntimeException('The interrupted change needs review before it can be resumed.');
            }
            ScopedChangeBackup::seal($id);
            if ($mode === RestorePointManager::SETUP_PROFILE) {
                self::refreshSetupRuntime($jobs, $id, (int) $state['user_id']);
            }
            $jobs->complete(self::TYPE, $id);
        } finally {
            fclose($lock);
        }
    }

    private static function advancePreparedChange(string $id, ResumableJobStore $jobs, array $state, array $manifest, array $components): bool
    {
        $session = $components[ScannerTrustBackup::COMPONENT] ?? [];
        if (!isset($session['before']['session'])) {
            if (empty($state['mutation_started'])) {
                self::writeChange($id, $jobs, $state, $manifest, $components);
            }
            return true;
        }
        if (($manifest['scope_file_targets'] ?? []) !== [ScannerTrustBackup::COMPONENT] || $session['before']['point'] !== $id
            || ($manifest['scope_file_archive'] ?? null) !== $session['before']['archive']) {
            throw new \RuntimeException('The session approval does not match its archived scope.');
        }
        if (($session['status'] ?? '') === 'completed') {
            return true;
        }
        if (($session['status'] ?? '') !== 'attempted') {
            throw new \RuntimeException('The session approval is missing its receipt.');
        }
        $cursor = (int) ($state['session_cursor'] ?? 0);
        if ($cursor === 0) {
            ShadowSessionArchive::verify($id, $session['before']['archive']);
        }
        [$next, $skipped] = ScannerTrustBackup::applySessionStep($session['before'], $cursor, static function () use ($id, $jobs): void {
            self::recordMutation($jobs, $id);
        });
        $issues = $state['session_issues'] ?? [];
        foreach ($skipped as $index) {
            $path = $session['before']['items'][$index]['relative'];
            $reason = FileShadowCopyManager::fromWordPress()->currentFileState($path);
            $issues[$path] = $reason === 'available' ? 'changed_during_backup' : $reason;
        }
        $skipped = array_merge($state['session_skipped'] ?? [], $skipped);
        if (!$jobs->checkpoint(self::TYPE, $id, [
            'session_issues' => $issues,
            'session_cursor' => $next, 'session_skipped' => $skipped, 'shadow_lock_retries' => 0,
        ])) {
            throw new \RuntimeException('Could not save the shadow approval cursor.');
        }
        if ($next < count($session['before']['items'])) {
            return false;
        }
        $after = ['items' => array_replace($session['intent']['items'], array_fill_keys($skipped, null))];
        SetupScopeJournal::fromWordPress()->reconcileAttempt($id, ScannerTrustBackup::COMPONENT, $after);
        return true;
    }

    private static function refreshSetupRuntime(ResumableJobStore $jobs, string $id, int $userId): void
    {
        $previous = get_current_user_id();
        wp_set_current_user($userId);
        try {
            SetupProfileBackup::refreshRuntime();
        } catch (\Throwable $error) {
            $jobs->checkpoint(self::TYPE, $id, ['setup_schedule_warning' => true]);
        } finally {
            wp_set_current_user($previous);
        }
    }

    private static function writeChange(string $id, ResumableJobStore $jobs, array $state, array $manifest, array $components): void
    {
        $mode = (string) ($state['mode'] ?? '');
        $component = $mode === RestorePointManager::DATABASE_REPAIR ? DatabaseRemediation::REMOTE_COMPONENT : self::fileChangeComponent($mode);
        if ($component !== '') {
            self::writeTargetChange($id, $jobs, $state, $manifest, $components[$component] ?? [], $component);
            return;
        }
        if ($mode === RestorePointManager::LOCKDOWN_POLICY) {
            $name = LockdownSettings::OPTION_NAME;
            $scope = self::preparedScope($components, 'option.' . $name, $manifest['scope_option_fields'] ?? []);
            if ($scope === null || $manifest['scope_file_targets'] !== []) {
                throw new \RuntimeException('The prepared Lockdown policy backup has an invalid scope.');
            }
            $plan = ScopedOptionChange::planPrepared($name, $scope);
            self::recordMutation($jobs, $id);
            ScopedChangeBackup::applyOption($plan, ['id' => $id]);
            return;
        }
        $optionName = HardeningSettings::OPTION_NAME;
        $imports = [];
        foreach ((array) ($manifest[RestorePointManager::optionSetScopeKey($mode)] ?? []) as $name => $fields) {
            if (!in_array($name, RestorePointManager::optionSetNames($mode), true) || $fields === []) {
                throw new \RuntimeException('The imported settings backup has an invalid scope.');
            }
            $imports[$name] = self::preparedScope($components, 'option.' . $name, $fields);
        }
        $hardening = $imports[$optionName] ?? self::preparedScope($components, 'option.' . $optionName, $manifest['scope_option_fields'] ?? []);
        $rate = self::preparedScope($components, self::COMPONENT, $manifest['scope_rate_option_fields'] ?? []);
        $plan = $hardening === null ? null : ScopedOptionChange::planPrepared($optionName, $hardening);
        $settings = $plan === null ? HardeningSettings::fromWordPress() : new HardeningSettings($plan['values']);
        $kinds = $state['file_kinds'];
        $fileTargets = $manifest['scope_file_targets'];
        $hasLockdown = $mode === RestorePointManager::SETUP_PROFILE && in_array(LockdownChangeBackup::COMPONENT, $fileTargets, true);
        $filePlan = Hardening::planFileWrites($settings, in_array('config', $kinds, true), array_intersect(['root', 'data'], $kinds) !== [], '', '', '', true, $hasLockdown);
        if (!hash_equals($state['file_scope_digest'], hash('sha256', serialize($filePlan['files'])))) {
            throw new \RuntimeException('The selected Hardening files changed while their backup was pending.');
        }
        if ($hasLockdown) {
            $fileTargets = array_values(array_diff($fileTargets, [LockdownChangeBackup::COMPONENT]));
        }
        $backup = ScopedChangeBackup::resumeHardening($id, $filePlan['files'], $components, $fileTargets);
        if ($mode === RestorePointManager::SETUP_PROFILE) {
            foreach ($imports as $name => $scope) {
                ScopedOptionChange::planPrepared($name, $scope);
            }
        }
        $previous = get_current_user_id();
        wp_set_current_user((int) $state['user_id']);
        try {
            if ($hasLockdown) {
                $item = $components[LockdownChangeBackup::COMPONENT] ?? [];
                if (($item['status'] ?? '') !== 'attempted' || !is_array($item['before'] ?? null) || !is_array($item['intent'] ?? null)) {
                    throw new \RuntimeException('The prepared profile has no authenticated Lockdown scope.');
                }
                SetupProfileBackup::withLockdownActivation($id, $item, $filePlan['projections'] ?? [], static function (callable $activate) use (
                    $id, $jobs, $imports, $filePlan, $settings, $backup
                ): void {
                    self::recordMutation($jobs, $id);
                    $action = 'shieldx_apply_setup_mode';
                    SettingsImportBackup::apply($imports, $filePlan, $settings, $backup, $action, wp_create_nonce($action),
                        static function () use ($id, $jobs, $activate): void {
                            if (!$jobs->checkpoint(self::TYPE, $id, ['profile_lockdown_started' => true])) {
                                throw new \RuntimeException('Could not record Lockdown progress.');
                            }
                            $activate();
                        });
                });
            } elseif (RestorePointManager::optionSetScopeKey($mode) !== '') {
                self::recordMutation($jobs, $id);
                $action = $mode === RestorePointManager::SETUP_PROFILE ? 'shieldx_apply_setup_mode' : 'shieldx_import_settings';
                SettingsImportBackup::apply($imports, $filePlan, $settings, $backup, $action, wp_create_nonce($action));
            } else {
                self::recordMutation($jobs, $id);
                $action = 'shieldx_save_hardening_settings';
                $result = ScopedChangeBackup::applyHardening($filePlan, $settings, $plan, $backup, $action, wp_create_nonce($action), $state['browser_approvals'], $rate);
                if (empty($result['ok'])) {
                    throw new \RuntimeException('The verified Hardening changes could not be applied.');
                }
            }
        } finally {
            wp_set_current_user($previous);
        }
    }

    private static function fileChangeComponent(string $mode): string
    {
        return [
            RestorePointManager::CONFIG_CLEANUP => ConfigCleanupBackup::COMPONENT,
            RestorePointManager::WORDPRESS_REWRITE => WordPressRewriteRepair::COMPONENT,
            RestorePointManager::REVIEWED_FILE_EDIT => ReviewedFileBackup::COMPONENT,
            RestorePointManager::SCANNER_QUARANTINE => QuarantineBackup::COMPONENT,
            RestorePointManager::CORE_FILE_REPAIR => CoreFileRepairBackup::COMPONENT,
            RestorePointManager::SHADOW_RESTORE => ShadowRestoreBackup::COMPONENT,
            RestorePointManager::SCANNER_TRUST => ScannerTrustBackup::COMPONENT,
        ][$mode] ?? (RestorePointManager::isLockdownChangeMode($mode) ? LockdownChangeBackup::COMPONENT : '');
    }

    private static function writeTargetChange(string $id, ResumableJobStore $jobs, array $state, array $manifest, array $component, string $name): void
    {
        $before = $component['before'] ?? null;
        $after = $component['intent'] ?? null;
        if (($component['status'] ?? '') !== 'attempted' || !is_array($before) || !is_array($after)) {
            throw new \RuntimeException('The prepared change is missing its authenticated receipt.');
        }
        if ($name === DatabaseRemediation::REMOTE_COMPONENT) {
            DatabaseRemediation::validateRemoteReceipt($manifest, $component);
        } elseif (($manifest['scope_file_targets'] ?? []) !== [$name]) {
            throw new \RuntimeException('The prepared file change has an invalid backup scope.');
        }
        if (isset($before['archive']) && !isset($before['session'])) {
            $archive = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $id . '/' . ScopedFileStream::FILE;
            if ($before !== ($state['before'] ?? null) || $before['archive'] !== ($manifest['scope_file_archive'] ?? null)
                || ScopedFileStream::archiveIdentity($archive, $before['archive']) !== ($state['verified_archive'] ?? null)) {
                throw new \RuntimeException('The encrypted file backup must be verified before the change.');
            }
        }
        $checkpoint = static function () use ($jobs, $id): void {
            self::recordMutation($jobs, $id);
        };
        $previous = get_current_user_id();
        wp_set_current_user((int) $state['user_id']);
        try {
            $source = empty($state['has_source']) ? [] : ['source_job' => $id, 'source_identity' => $state['verified_source'] ?? []];
            if ($name === DatabaseRemediation::REMOTE_COMPONENT) {
                DatabaseRemediation::fromWordPress()->applyPreparedRemote($before, $checkpoint);
            } elseif ($name === QuarantineBackup::COMPONENT) {
                QuarantineBackup::applyPrepared($before, $after, $checkpoint);
                ScannerRemediation::fromWordPress()->recordProtectedQuarantine($id, $before, (int) $state['user_id']);
            } elseif ($name === CoreFileRepairBackup::COMPONENT) {
                $replacement = empty($state['has_replacement']) ? [] : ['bytes' => ScopedFileStream::readReplacement($id)];
                CoreFileRepairBackup::applyPrepared($before, $after + $replacement + $source, $checkpoint);
            } elseif ($name === ShadowRestoreBackup::COMPONENT) {
                ShadowRestoreBackup::applyPrepared($before, $after + $source, $checkpoint);
            } elseif ($name === ScannerTrustBackup::COMPONENT) {
                ScannerTrustBackup::applyPrepared($before, $after + $source, $checkpoint);
            } elseif ($name === LockdownChangeBackup::COMPONENT) {
                LockdownChangeBackup::applyPrepared($before, $after, $checkpoint);
            } elseif ($name === ConfigCleanupBackup::COMPONENT) {
                ConfigCleanupBackup::applyPrepared($before, $after, $checkpoint);
            } elseif ($name === ReviewedFileBackup::COMPONENT) {
                $replacement = empty($state['has_replacement']) ? [] : ['bytes' => ScopedFileStream::readReplacement($id)];
                ReviewedFileBackup::applyPrepared($before, $after + $replacement + $source, $checkpoint);
            } else {
                WordPressRewriteRepair::applyPrepared($before, $after, $checkpoint);
            }
            SetupScopeJournal::fromWordPress()->complete($id, $name, $after);
        } finally {
            wp_set_current_user($previous);
        }
    }

    private static function recordMutation(ResumableJobStore $jobs, string $id): void
    {
        if (!$jobs->checkpoint(self::TYPE, $id, ['mutation_started' => true])) {
            throw new \RuntimeException('Could not record the apply checkpoint.');
        }
    }

    private static function preparedScope(array $components, string $name, array $fields): ?array
    {
        if ($fields === []) {
            return null;
        }
        $component = $components[$name] ?? [];
        $scope = $component['before'] ?? null;
        if (($component['status'] ?? '') !== 'attempted' || ($component['intent'] ?? null) !== ['written' => true]
            || !is_array($scope) || ScopedOptionChange::paths($scope) !== $fields) {
            throw new \RuntimeException('The prepared settings disagree with the Drive backup scope.');
        }
        return $scope;
    }

    private static function verifyDriveCopy(array $files, array $manifest, string $directory): void
    {
        $archive = $manifest['scope_file_archive'] ?? null;
        if (count($files) !== ($archive === null ? 2 : 3) || ($files[0]['hash'] ?? '') !== hash_file('sha256', $directory . '/manifest.json')
            || ($files[1]['hash'] ?? '') !== ($manifest['scope_receipt']['sha256'] ?? null)
            || ($files[1]['hash'] ?? '') !== hash_file('sha256', $directory . '/setup-scope.receipt')
            || ($archive !== null && (($files[2]['name'] ?? '') !== ScopedFileStream::FILE
                || ($files[2]['hash'] ?? '') !== $archive['sha256'] || ($files[2]['size'] ?? null) !== $archive['size']))) {
            throw new \RuntimeException('The verified Google Drive backup does not match the prepared change.');
        }
    }

    private static function apply(string $id, BackupStorageManager $remote, ResumableJobStore $jobs): void
    {
        $manager = RestorePointManager::fromWordPress();
        $lock = ScopedChangeBackup::acquireRestorePointUseLock($manager, $id);
        try {
            $manifest = $manager->nativeUpdateRemoteManifest($id, self::MODE);
            $files = $remote->verifiedNativeUpdateObjects($id);
            self::verifyDriveCopy($files, $manifest, $manager->restoreDirectory() . '/' . $id);
            $component = SetupScopeJournal::fromWordPress()->read($id)['components'][self::COMPONENT] ?? [];
            $scope = $component['before'] ?? [];
            if (($component['status'] ?? '') !== 'completed' || ($component['intent'] ?? null) !== ['written' => true]
                || ScopedOptionChange::paths($scope) !== $manifest['scope_option_fields']) {
                throw new \RuntimeException('The verified Google Drive backup does not match this rate settings change.');
            }
            ScopedOptionChange::applyPreparedRate($scope, $id);
            $jobs->complete(self::TYPE, $id);
        } finally {
            fclose($lock);
        }
        if (($jobs->read(self::TYPE, $id)['status'] ?? '') === 'completed' && !BackupStorageSettings::fromWordPress()->keepsLocal()) {
            // The remote copy is already durable. Keep the local copy if the
            // normal deletion safeguards cannot confirm it is unused.
            $manager->retireUploadedChangeRestorePoint($id, self::MODE);
        }
    }

    private static function jobs(): ResumableJobStore
    {
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        PrivateStoragePath::assertOutsideServedRoot($storage->baseDir());
        return new ResumableJobStore($storage);
    }

    private static function validId(string $id): bool
    {
        return preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) === 1;
    }

    private static function authorized(int $userId): bool
    {
        $capability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
        return $userId > 0 && user_can($userId, $capability);
    }

    /** A queued job can be older than this check, so it runs again before every step. */
    private static function sharedFilesError(string $mode, array $context, int $userId): string
    {
        // These change only the options or tables of one site. Database repairs check their own table.
        $siteOnly = $mode === self::MODE || $mode === RestorePointManager::DATABASE_REPAIR
            || ($mode === RestorePointManager::HARDENING_FILES && ($context['file_kinds'] ?? null) === [])
            || ($mode === RestorePointManager::SETTINGS_IMPORT && ($context['file_kinds'] ?? null) === [] && !empty($context['modules'])
                && array_intersect((array) $context['modules'], SettingsPortability::SHARED_MODULES) === [])
            || ($mode === self::TRUST_BATCH && !empty($context['refresh_review']));

        return $siteOnly ? '' : BackupScope::sharedFilesError($userId);
    }

    private static function schedule(string $id): void
    {
        if (!wp_next_scheduled(self::HOOK, [$id]) && !wp_schedule_single_event(time() + 2, self::HOOK, [$id])) {
            throw new \RuntimeException('The required Google Drive backup job could not be scheduled.');
        }
    }
}
