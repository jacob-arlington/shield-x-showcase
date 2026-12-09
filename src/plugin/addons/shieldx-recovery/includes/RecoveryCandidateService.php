<?php

declare(strict_types=1);

namespace ShieldXRecovery;

defined('ABSPATH') || exit;

final class RecoveryCandidateService
{
    /** @var RecoveryRepository */
    private $repository;

    /** @var callable|null */
    private $restorePointProvider;

    /** @var object|null */
    private $isolatedRestoreCoordinator;

    private const RESTORE_LOCK_SECONDS = 900;

    public function __construct(RecoveryRepository $repository, ?callable $restorePointProvider = null, ?object $isolatedRestoreCoordinator = null)
    {
        $this->repository = $repository;
        $this->restorePointProvider = $restorePointProvider;
        $this->isolatedRestoreCoordinator = $isolatedRestoreCoordinator;
    }

    public static function fromWordPress(): self
    {
        return new self(RecoveryRepository::fromWordPress());
    }

    /**
     * @param array<string,mixed> $pulseState
     * @return array<string,mixed>
     */
    public function syncPulseState(array $pulseState): array
    {
        $this->repository->ensure();
        $state = $this->repository->readState();
        $state['last_pulse_at'] = (string) ($pulseState['last_run_at'] ?? gmdate('c'));
        $state['pulse_profile'] = $this->safePulseProfile($pulseState);

        $critical = $this->criticalAnomalies($pulseState);
        if ($critical === []) {
            $latest = $this->latestRestorePointBefore('');
            $status = 'no_recovery_needed';
            if ($latest !== []) {
                $state['known_good'] = [
                    'restore_id' => (string) ($latest['restore_id'] ?? ''),
                    'created_at' => (string) ($latest['created_at'] ?? ''),
                    'marked_at' => gmdate('c'),
                ];
                $state['last_status'] = 'healthy';
                $this->supersedePreparedCandidates($state, 'healthy_pulse');
                $status = 'known_good_marked';
            }

            $this->repository->writeState($state);

            return ['ok' => true, 'status' => $status, 'candidate' => []];
        }

        $candidateResult = $this->candidateForAnomalies($state, $critical);
        $candidate = isset($candidateResult['candidate']) && is_array($candidateResult['candidate']) ? $candidateResult['candidate'] : [];
        $created = !empty($candidateResult['created']);
        $this->repository->writeState($state);

        return [
            'ok' => $candidate !== [],
            'status' => $candidate !== [] ? ($created ? 'candidate_prepared' : 'candidate_already_prepared') : 'no_known_good_restore_point',
            'candidate' => $candidate,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function prepareFromPulse(): array
    {
        if (!class_exists('\\ShieldXPulse\\PulseRepository')) {
            return ['ok' => false, 'message' => 'SHIELD-X Pulse is not active.'];
        }

        $pulseState = \ShieldXPulse\PulseRepository::fromWordPress()->readState();
        $result = $this->syncPulseState(is_array($pulseState) ? $pulseState : []);
        $status = (string) ($result['status'] ?? '');

        if ($status === 'candidate_prepared') {
            return ['ok' => true, 'message' => 'Recovery candidate prepared.', 'result' => $result];
        }
        if ($status === 'candidate_already_prepared') {
            return ['ok' => true, 'message' => 'Recovery candidate is already prepared.', 'result' => $result];
        }
        if ($status === 'known_good_marked') {
            return ['ok' => true, 'message' => 'No recovery candidate needed; latest restore point was marked known good.', 'result' => $result];
        }
        if ($status === 'no_recovery_needed') {
            return ['ok' => true, 'message' => 'No recovery candidate needed; no candidate-worthy Pulse signal is open.', 'result' => $result];
        }
        if ($status === 'no_known_good_restore_point') {
            return [
                'ok' => false,
                'message' => 'Recovery found a Pulse failure, but no known-good restore point is available.',
                'result' => $result,
            ];
        }

        return ['ok' => false, 'message' => 'Recovery could not prepare a candidate.', 'result' => $result];
    }

    /**
     * @return array<string,mixed>
     */
    public function restoreCandidate(string $candidateId, string $token): array
    {
        if (!$this->repository->tokenMatches($token)) {
            return ['ok' => false, 'message' => 'Recovery confirmation token did not match.'];
        }

        return $this->startApprovedRestore($candidateId, 0);
    }

    /**
     * @return array<string,mixed>
     */
    public function restoreCandidateApproved(string $candidateId): array
    {
        return $this->startApprovedRestore(
            $candidateId,
            function_exists('get_current_user_id') ? (int) get_current_user_id() : 0
        );
    }

    /**
     * Start an approved restore without writing the entire restore point in a
     * single request. The durable job state makes interrupted browser requests
     * safe to resume through the Recovery continuation endpoint.
     *
     * @return array<string,mixed>
     */
    public function startApprovedRestore(string $candidateId, int $userId = 0): array
    {
        $lockToken = $this->acquireRestoreLock($candidateId);
        if ($lockToken === '') {
            return ['ok' => false, 'message' => 'A Recovery restore is already in progress.'];
        }

        try {
            $state = $this->repository->readState();
            $candidates = isset($state['candidates']) && is_array($state['candidates']) ? $state['candidates'] : [];
            $candidate = isset($candidates[$candidateId]) && is_array($candidates[$candidateId]) ? $candidates[$candidateId] : [];
            $jobs = isset($state['restore_jobs']) && is_array($state['restore_jobs']) ? $state['restore_jobs'] : [];
            $existingJob = isset($jobs[$candidateId]) && is_array($jobs[$candidateId]) ? $jobs[$candidateId] : [];

            if (
                (string) ($candidate['status'] ?? '') === 'restoring'
                && (string) ($existingJob['isolated_job_id'] ?? '') !== ''
            ) {
                return [
                    'ok' => false,
                    'status' => (string) ($existingJob['status'] ?? 'running'),
                    'message' => 'Recovery restore is already controlled by the isolated gateway or CLI.',
                    'candidate' => $candidate,
                    'job_id' => (string) $existingJob['isolated_job_id'],
                ];
            }

            if ($candidate === [] || (string) ($candidate['status'] ?? '') !== 'prepared') {
                return ['ok' => false, 'message' => 'Recovery candidate is not ready.'];
            }

            $restoreId = (string) ($candidate['restore_id'] ?? '');
            if ($restoreId === '') {
                return ['ok' => false, 'message' => 'Recovery candidate does not include a restore point.'];
            }

            $coordinator = $this->isolatedCoordinator();
            if (!is_object($coordinator) || !method_exists($coordinator, 'start')) {
                return ['ok' => false, 'message' => 'The isolated Recovery controller is unavailable.'];
            }

            $started = $coordinator->start($restoreId, max(0, $userId), 'auto');
            if (!is_array($started) || empty($started['ok']) || (string) ($started['job_id'] ?? '') === '') {
                return is_array($started)
                    ? $started
                    : ['ok' => false, 'message' => 'The isolated Recovery job could not be started.'];
            }
            $job = [
                'status' => (string) ($started['status'] ?? 'running'),
                'phase' => (string) ($started['phase'] ?? 'preflight_files'),
                'restore_id' => $restoreId,
                'user_id' => max(0, $userId),
                'isolated_job_id' => (string) $started['job_id'],
                'started_at' => gmdate('c'),
                'updated_at' => gmdate('c'),
                'last_error' => '',
            ];
            $candidate['status'] = 'restoring';
            $candidate['restore_started_at'] = gmdate('c');
            $state['candidates'][$candidateId] = $candidate;
            $state['restore_jobs'] = $jobs;
            $state['restore_jobs'][$candidateId] = $job;
            $state['last_status'] = 'restoring';
            $trackingSaved = $this->repository->writeState($state);
            $started['candidate'] = $candidate;
            $started['progress'] = $this->isolatedProgress($started);
            $started['message'] = $trackingSaved
                ? 'Recovery restore started in the isolated controller.'
                : 'Recovery restore started, but candidate tracking could not be updated.';

            return $started;
        } finally {
            $this->releaseRestoreLock($candidateId, $lockToken);
        }
    }

    /**
     * Re-open the protected controller for the existing active restore. The
     * caller has already performed administrator re-authentication.
     *
     * @return array<string,mixed>
     */
    public function openActiveRestore(string $candidateId, int $userId = 0): array
    {
        $lockToken = $this->acquireRestoreLock($candidateId);
        if ($lockToken === '') {
            return ['ok' => false, 'message' => 'The active Recovery restore is busy. Try again in a moment.'];
        }

        try {
            $state = $this->repository->readState();
            $candidate = isset($state['candidates'][$candidateId]) && is_array($state['candidates'][$candidateId])
                ? $state['candidates'][$candidateId]
                : [];
            $job = isset($state['restore_jobs'][$candidateId]) && is_array($state['restore_jobs'][$candidateId])
                ? $state['restore_jobs'][$candidateId]
                : [];
            $jobId = (string) ($job['isolated_job_id'] ?? '');
            if ($candidate === [] || (string) ($candidate['status'] ?? '') !== 'restoring' || $jobId === '') {
                return ['ok' => false, 'message' => 'There is no active Recovery restore for this candidate.'];
            }

            $coordinator = $this->isolatedCoordinator();
            if (!is_object($coordinator) || !method_exists($coordinator, 'openBrowserController')) {
                return ['ok' => false, 'message' => 'The isolated Recovery controller is unavailable.'];
            }

            $opened = $coordinator->openBrowserController($jobId);
            if (!is_array($opened) || empty($opened['ok']) || (string) ($opened['browser_token'] ?? '') === '') {
                return is_array($opened)
                    ? $opened
                    : ['ok' => false, 'message' => 'The active Recovery restore could not be opened.'];
            }

            $job['status'] = (string) ($opened['status'] ?? $job['status'] ?? 'running');
            $job['phase'] = (string) ($opened['phase'] ?? $job['phase'] ?? '');
            $job['last_error'] = (string) ($opened['last_error'] ?? '');
            $job['browser_access_reissued_at'] = gmdate('c');
            $job['browser_access_reissued_by'] = max(0, $userId);
            $job['updated_at'] = gmdate('c');
            $state['restore_jobs'][$candidateId] = $job;
            $this->repository->writeState($state);

            $opened['candidate'] = $candidate;
            $opened['progress'] = $this->isolatedProgress($opened);
            $opened['message'] = 'The active Recovery restore controller is ready.';

            return $opened;
        } finally {
            $this->releaseRestoreLock($candidateId, $lockToken);
        }
    }

    /**
     * Continue exactly one bounded approved-restore step.
     *
     * @return array<string,mixed>
     */
    public function continueApprovedRestore(string $candidateId): array
    {
        $lockToken = $this->acquireRestoreLock($candidateId);
        if ($lockToken === '') {
            return ['ok' => false, 'message' => 'A Recovery restore batch is already in progress.'];
        }

        try {
            $state = $this->repository->readState();
            $candidate = isset($state['candidates'][$candidateId]) && is_array($state['candidates'][$candidateId]) ? $state['candidates'][$candidateId] : [];
            $job = isset($state['restore_jobs'][$candidateId]) && is_array($state['restore_jobs'][$candidateId]) ? $state['restore_jobs'][$candidateId] : [];
            $jobId = (string) ($job['isolated_job_id'] ?? '');
            if ($candidate === [] || (string) ($candidate['status'] ?? '') !== 'restoring' || $jobId === '') {
                return ['ok' => false, 'message' => 'Recovery restore is not in progress.'];
            }

            $coordinator = $this->isolatedCoordinator();
            if (!is_object($coordinator) || !method_exists($coordinator, 'status')) {
                return ['ok' => false, 'message' => 'The isolated Recovery controller is unavailable.'];
            }

            $engine = $coordinator->status($jobId);
            if (!is_array($engine) || (string) ($engine['job_id'] ?? '') !== $jobId) {
                return ['ok' => false, 'message' => 'The isolated Recovery job status is unavailable.'];
            }

            $engineStatus = (string) ($engine['status'] ?? 'failed');
            $job['status'] = $engineStatus;
            $job['phase'] = (string) ($engine['phase'] ?? '');
            $job['last_error'] = (string) ($engine['last_error'] ?? '');
            $job['updated_at'] = gmdate('c');
            if ($engineStatus === 'completed') {
                $candidate['status'] = 'restored';
                $candidate['restored_at'] = gmdate('c');
                $state['last_status'] = 'restored';
            } elseif ($engineStatus === 'rolled_back') {
                $candidate['status'] = 'rolled_back';
                $candidate['rolled_back_at'] = gmdate('c');
                $state['last_status'] = 'rolled_back';
            } else {
                $state['last_status'] = $engineStatus === 'failed' ? 'restore_failed' : 'restoring';
            }
            $state['candidates'][$candidateId] = $candidate;
            $state['restore_jobs'][$candidateId] = $job;
            $this->repository->writeState($state);
            $engine['candidate'] = $candidate;
            $engine['progress'] = $this->isolatedProgress($engine);
            $engine['message'] = $engineStatus === 'completed'
                ? 'Recovery restore completed.'
                : ($engineStatus === 'rolled_back'
                    ? 'Recovery restore was rolled back.'
                    : 'Recovery restore is controlled by the isolated gateway or CLI.');

            return $engine;
        } finally {
            $this->releaseRestoreLock($candidateId, $lockToken);
        }
    }

    /**
     * Refresh WordPress-side candidate summaries from the authoritative
     * out-of-root jobs. This never advances or mutates a restore job.
     *
     * @return array<string,array<string,mixed>>
     */
    public function syncIsolatedRestores(): array
    {
        $state = $this->repository->readState();
        $candidates = isset($state['candidates']) && is_array($state['candidates'])
            ? $state['candidates']
            : [];
        $results = [];

        foreach ($candidates as $candidateId => $candidate) {
            if (
                !is_string($candidateId)
                || !is_array($candidate)
                || (string) ($candidate['status'] ?? '') !== 'restoring'
            ) {
                continue;
            }

            $result = $this->continueApprovedRestore($candidateId);
            if (is_array($result)) {
                $results[$candidateId] = $result;
            }
        }

        return $results;
    }

    /**
     * @param array<string,mixed> $engine
     * @return array<string,mixed>
     */
    private function isolatedProgress(array $engine): array
    {
        return [
            'status' => (string) ($engine['status'] ?? 'running'),
            'phase' => (string) ($engine['phase'] ?? ''),
            'files_total' => max(0, (int) ($engine['files_total'] ?? 0)),
            'files_processed' => max(0, (int) ($engine['files_processed'] ?? 0)),
            'files_published' => max(0, (int) ($engine['files_published'] ?? 0)),
            'database_tables_processed' => max(0, (int) ($engine['database_tables_processed'] ?? 0)),
            'database_tables_total' => max(0, (int) ($engine['database_tables_total'] ?? 0)),
            'rescue_available' => !empty($engine['rescue_available']),
            'batches' => max(0, (int) ($engine['batches'] ?? 0)),
            'last_error' => (string) ($engine['last_error'] ?? ''),
        ];
    }

    /**
     * @return object|null
     */
    private function isolatedCoordinator()
    {
        if (is_object($this->isolatedRestoreCoordinator)) {
            return $this->isolatedRestoreCoordinator;
        }

        if (!class_exists(IsolatedRestoreCoordinator::class)) {
            return null;
        }

        return IsolatedRestoreCoordinator::fromWordPress();
    }

    private function acquireRestoreLock(string $candidateId): string
    {
        $candidateId = trim($candidateId);
        if ($candidateId === '' || !function_exists('add_option')) {
            return '';
        }

        $key = 'shieldx_recovery_restore_lock_' . substr(hash('sha256', $candidateId), 0, 32);
        try {
            $token = bin2hex(random_bytes(16));
        } catch (\Exception $exception) {
            unset($exception);
            $token = hash('sha256', uniqid('shieldx-recovery-restore-', true));
        }
        $record = [
            'token' => $token,
            'expires_at' => time() + self::RESTORE_LOCK_SECONDS,
        ];
        if (add_option($key, $record, '', 'no')) {
            return $token;
        }

        if (!function_exists('get_option')) {
            return '';
        }
        $existing = get_option($key, []);
        if (!is_array($existing) || (int) ($existing['expires_at'] ?? 0) >= time()) {
            return '';
        }

        return $this->claimExpiredRestoreLock($key, $existing, $record) ? $token : '';
    }

    /**
     * Atomically replace only the expired lock record this request inspected.
     * A plain delete_option() here can remove a newly acquired lock between a
     * competing request's read and delete, allowing both requests to restore.
     *
     * @param array<string,mixed> $existing
     * @param array<string,mixed> $replacement
     */
    private function claimExpiredRestoreLock(string $key, array $existing, array $replacement): bool
    {
        if (!$this->deleteRestoreLockRecord($key, $existing)) {
            return false;
        }

        return add_option($key, $replacement, '', 'no');
    }

    /**
     * Delete a lock only if the database record still matches the value that
     * was inspected by this request. This prevents an expired owner from
     * deleting a lock claimed by a competing request between read and release.
     *
     * @param array<string,mixed> $record
     */
    private function deleteRestoreLockRecord(string $key, array $record): bool
    {
        global $wpdb;

        if (!is_object($wpdb) || !isset($wpdb->options) || !method_exists($wpdb, 'delete')) {
            return false;
        }

        $storedRecord = function_exists('maybe_serialize') ? maybe_serialize($record) : serialize($record);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- The option_value condition is the compare-and-delete needed to preserve a competing restore lock's ownership.
        $deleted = $wpdb->delete($wpdb->options, [
            'option_name' => $key,
            'option_value' => $storedRecord,
        ], ['%s', '%s']);
        if ($deleted !== 1) {
            return false;
        }

        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($key, 'options');
            wp_cache_delete($key, 'notoptions');
        }

        return true;
    }

    private function releaseRestoreLock(string $candidateId, string $token): void
    {
        if ($candidateId === '' || $token === '' || !function_exists('get_option')) {
            return;
        }

        $key = 'shieldx_recovery_restore_lock_' . substr(hash('sha256', $candidateId), 0, 32);
        $record = get_option($key, []);
        if (is_array($record) && hash_equals((string) ($record['token'] ?? ''), $token)) {
            $this->deleteRestoreLockRecord($key, $record);
        }
    }

    /**
     * @param array<string,mixed> $state
     * @param array<int,array<string,mixed>> $critical
     * @return array{candidate:array<string,mixed>,created:bool}
     */
    private function candidateForAnomalies(array &$state, array $critical): array
    {
        $firstFailure = $this->firstFailureTime($critical);
        $knownGood = isset($state['known_good']) && is_array($state['known_good']) ? $state['known_good'] : [];
        $restoreId = (string) ($knownGood['restore_id'] ?? '');
        if ($restoreId === '') {
            $latest = $this->latestRestorePointBefore($firstFailure);
            $restoreId = (string) ($latest['restore_id'] ?? '');
            $knownGood = [
                'restore_id' => $restoreId,
                'created_at' => (string) ($latest['created_at'] ?? ''),
                'marked_at' => '',
            ];
        }

        if ($restoreId === '') {
            $state['last_status'] = 'recovery_needed_no_restore_point';
            return ['candidate' => [], 'created' => false];
        }

        $signature = $this->anomalySignature($critical);
        $existing = $this->openCandidate($state, $restoreId, $signature);
        if ($existing !== []) {
            return ['candidate' => $existing, 'created' => false];
        }

        $id = 'rc-' . gmdate('Ymd-His') . '-' . substr(hash('sha256', $restoreId . '|' . microtime(true)), 0, 8);
        $candidate = [
            'candidate_id' => $id,
            'status' => 'prepared',
            'restore_id' => $restoreId,
            'known_good' => $knownGood,
            'created_at' => gmdate('c'),
            'first_failure_at' => $firstFailure,
            'scope' => 'manual_approval_required',
            'pulse_anomalies' => $critical,
            'pulse_signature' => $signature,
        ];
        if (!isset($state['candidates']) || !is_array($state['candidates'])) {
            $state['candidates'] = [];
        }
        $state['candidates'][$id] = $candidate;
        $state['last_status'] = 'candidate_prepared';

        return ['candidate' => $candidate, 'created' => true];
    }

    /**
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function openCandidate(array &$state, string $restoreId, string $signature): array
    {
        $candidates = isset($state['candidates']) && is_array($state['candidates']) ? $state['candidates'] : [];
        foreach ($candidates as $id => $candidate) {
            if (!is_array($candidate) || !in_array((string) ($candidate['status'] ?? ''), ['prepared', 'pending'], true)) {
                continue;
            }

            $candidateSignature = (string) ($candidate['pulse_signature'] ?? '');
            if ($candidateSignature === '') {
                $candidateSignature = $this->anomalySignature((array) ($candidate['pulse_anomalies'] ?? []));
            }

            if ((string) ($candidate['restore_id'] ?? '') === $restoreId && $candidateSignature === $signature) {
                return $candidate;
            }

            $candidate['status'] = 'superseded';
            $candidate['superseded_at'] = gmdate('c');
            $candidate['superseded_reason'] = 'new_recovery_candidate_context';
            $state['candidates'][(string) $id] = $candidate;
        }

        return [];
    }

    /**
     * @param array<string,mixed> $state
     */
    private function supersedePreparedCandidates(array &$state, string $reason): void
    {
        if (!isset($state['candidates']) || !is_array($state['candidates'])) {
            return;
        }

        foreach ($state['candidates'] as $id => $candidate) {
            if (!is_array($candidate) || !in_array((string) ($candidate['status'] ?? ''), ['prepared', 'pending'], true)) {
                continue;
            }

            $candidate['status'] = 'superseded';
            $candidate['superseded_at'] = gmdate('c');
            $candidate['superseded_reason'] = $reason;
            $state['candidates'][(string) $id] = $candidate;
        }
    }

    /**
     * @param array<int,array<string,mixed>> $anomalies
     */
    private function anomalySignature(array $anomalies): string
    {
        $parts = [];
        foreach ($anomalies as $anomaly) {
            if (!is_array($anomaly)) {
                continue;
            }

            $parts[] = implode('|', [
                (string) ($anomaly['key'] ?? ''),
                (string) ($anomaly['type'] ?? ''),
                (string) ($anomaly['source'] ?? ''),
                (string) ($anomaly['path'] ?? ''),
                (string) ($anomaly['opened_at'] ?? ''),
            ]);
        }
        sort($parts);

        return hash('sha256', implode("\n", $parts));
    }

    /**
     * @return array<string,mixed>
     */
    private function latestRestorePointBefore(string $before): array
    {
        $provider = $this->restorePointProvider;
        if ($provider !== null) {
            $points = call_user_func($provider);
        } elseif (class_exists('\\ShieldX\\Maintenance\\RestorePointManager')) {
            $points = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->recent(20);
        } else {
            $points = [];
        }

        $best = [];
        foreach ((array) $points as $point) {
            if (!is_array($point) || (string) ($point['snapshot_scope'] ?? '') === 'setup_changes') {
                continue;
            }
            $restoreId = (string) ($point['restore_id'] ?? '');
            $created = (string) ($point['created_at'] ?? '');
            if ($restoreId === '') {
                continue;
            }
            if ($before !== '' && $created !== '' && strcmp($created, $before) > 0) {
                continue;
            }
            if ($best === [] || strcmp($created, (string) ($best['created_at'] ?? '')) > 0) {
                $best = $point;
            }
        }

        return $best;
    }

    /**
     * @param array<string,mixed> $pulseState
     * @return array<int,array<string,mixed>>
     */
    private function criticalAnomalies(array $pulseState): array
    {
        $critical = [];
        $anomalies = isset($pulseState['anomalies']) && is_array($pulseState['anomalies']) ? $pulseState['anomalies'] : [];
        foreach ($anomalies as $key => $anomaly) {
            if (!is_array($anomaly)) {
                continue;
            }
            if ((string) ($anomaly['status'] ?? '') !== 'open') {
                continue;
            }
            $severity = (string) ($anomaly['severity'] ?? '');
            $type = (string) ($anomaly['type'] ?? '');
            if ($severity !== 'critical' && !in_array($type, ['availability', 'website_down', 'content_changed', 'redirect_changed'], true)) {
                continue;
            }

            $record = [
                'key' => (string) $key,
                'type' => $type,
                'source' => (string) ($anomaly['source'] ?? 'pulse'),
                'path' => (string) ($anomaly['path'] ?? ''),
                'message' => (string) ($anomaly['message'] ?? $type),
                'opened_at' => (string) ($anomaly['opened_at'] ?? ''),
                'updated_at' => (string) ($anomaly['updated_at'] ?? ''),
            ];
            if (isset($anomaly['sample']) && is_array($anomaly['sample'])) {
                $record['sample'] = $this->safeSample($anomaly['sample']);
            }
            $critical[] = $record;
        }

        return $critical;
    }

    /**
     * Keep only bounded, non-sensitive transport diagnostics in a Recovery
     * candidate. Response bodies and headers must remain in Pulse storage.
     *
     * @param array<string,mixed> $sample
     * @return array<string,mixed>
     */
    private function safeSample(array $sample): array
    {
        $error = trim((string) ($sample['error'] ?? ''));
        $error = preg_replace('/\s+/', ' ', $error) ?: '';
        if (strlen($error) > 240) {
            $error = substr($error, 0, 237) . '...';
        }

        return [
            'status_code' => max(0, (int) ($sample['status_code'] ?? 0)),
            'response_ms' => max(0, (int) ($sample['response_ms'] ?? 0)),
            'size_bytes' => max(0, (int) ($sample['size_bytes'] ?? 0)),
            'body_truncated' => !empty($sample['body_truncated']),
            'error' => $error,
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $critical
     */
    private function firstFailureTime(array $critical): string
    {
        $first = '';
        foreach ($critical as $anomaly) {
            $time = (string) ($anomaly['opened_at'] ?? '');
            if ($time !== '' && ($first === '' || strcmp($time, $first) < 0)) {
                $first = $time;
            }
        }

        return $first !== '' ? $first : gmdate('c');
    }

    /**
     * @param array<string,mixed> $pulseState
     * @return array<string,mixed>
     */
    private function safePulseProfile(array $pulseState): array
    {
        return [
            'last_run_at' => (string) ($pulseState['last_run_at'] ?? ''),
            'last_status' => (string) ($pulseState['last_status'] ?? ''),
            'website' => isset($pulseState['website']) && is_array($pulseState['website']) ? $this->compactWebsiteProfile($pulseState['website']) : [],
            'open_critical_count' => count($this->criticalAnomalies($pulseState)),
        ];
    }

    /**
     * @param array<string,mixed> $website
     * @return array<string,mixed>
     */
    private function compactWebsiteProfile(array $website): array
    {
        $urls = [];
        foreach ((array) ($website['urls'] ?? []) as $key => $record) {
            if (!is_array($record)) {
                continue;
            }
            $sample = isset($record['last_sample']) && is_array($record['last_sample']) ? $record['last_sample'] : [];
            $urls[(string) $key] = [
                'path' => (string) ($record['path'] ?? ''),
                'label' => (string) ($record['label'] ?? ''),
                'status_code' => (int) ($sample['status_code'] ?? 0),
                'fingerprint' => (string) ($sample['fingerprint'] ?? ''),
            ];
        }

        return ['urls' => $urls];
    }

}
