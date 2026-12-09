<?php

declare(strict_types=1);

namespace ShieldXRecoveryRuntime;

/**
 * Standalone restore runtime. This file is copied into the private Recovery
 * vault and intentionally has no WordPress dependency.
 */
final class IsolatedRestoreEngine
{
    private const FORMAT = 'shieldx-isolated-restore-v1';
    // Zero means that the signed job/backup document has no SHIELD-X logical
    // size ceiling. Per-request file and database batches below still bound
    // memory and latency, and the complete hash-verified state is required
    // before anything is published.
    private const MAX_JOB_BYTES = 0;
    private const FILE_BATCH = 1000;
    private const FILE_BATCH_MAX_BYTES = 134217728;
    private const FILE_BATCH_TARGET_SECONDS = 10.0;
    private const FILE_BATCH_HARD_SECONDS = 15.0;
    private const FILE_BATCH_CHECKPOINT_RESERVE_SECONDS = 3.0;
    private const FILE_BATCH_MEMORY_RATIO = 0.80;
    private const DATABASE_ROW_BATCH_MIN = 250;
    private const DATABASE_ROW_BATCH_MAX = 1000;
    private const DATABASE_ROW_BATCH_BYTES = 2097152;
    private const DATABASE_BATCH_TARGET_SECONDS = 8.0;
    private const DATABASE_BATCH_RESERVE_SECONDS = 0.50;
    private const DATABASE_STAGE_SCHEMA_VERSION = 2;
    private const BROWSER_SESSION_SECONDS = 3600;
    private const BROWSER_ATTEMPT_WINDOW = 300;
    private const BROWSER_ATTEMPT_LIMIT = 10;
    private const MAINTENANCE_LEASE_SECONDS = 86400;

    /** @var string */
    private $vaultDir;

    /** @var string */
    private $secret;

    /** @var array<string,mixed> */
    private $config;

    /** @var float */
    private $fileBatchStartedAt = 0.0;

    /** @var int */
    private $fileBatchBytes = 0;

    /** @var int */
    private $fileBatchFiles = 0;

    /** @var float */
    private $fileBatchProcessingSeconds = self::FILE_BATCH_TARGET_SECONDS;

    /** @var int */
    private $fileBatchMemoryCeiling = 0;

    public function __construct(string $vaultDir, string $secret, array $config = [])
    {
        $this->vaultDir = rtrim(str_replace('\\', '/', $vaultDir), '/');
        $this->secret = trim($secret);
        $this->config = $config;

        if ($this->vaultDir === '' || preg_match('/^[a-f0-9]{64}$/i', $this->secret) !== 1) {
            throw new \RuntimeException('The isolated restore vault is not ready.');
        }
    }

    public static function fromVault(string $vaultDir): self
    {
        $vaultDir = rtrim(str_replace('\\', '/', $vaultDir), '/');
        $secret = self::readTextFile($vaultDir . '/secret.key', 256);
        $config = self::verifiedConfig($vaultDir . '/config.json', $secret);
        if (empty($config['ok'])) {
            throw new \RuntimeException('Recovery config is missing or failed signature verification.');
        }

        return new self($vaultDir, $secret, (array) ($config['payload'] ?? []));
    }

    /**
     * @param array<string,mixed> $plan
     * @return array<string,mixed>
     */
    public function start(array $plan): array
    {
        $this->ensureDirectory($this->jobsDirectory(), 0700);
        $startLock = fopen($this->jobsDirectory() . '/.start.lock', 'c+');
        if (!is_resource($startLock) || !flock($startLock, LOCK_EX)) {
            if (is_resource($startLock)) {
                fclose($startLock);
            }

            return $this->result(false, 'The isolated restore start lock is unavailable.');
        }

        try {
            return $this->startLocked($plan);
        } finally {
            flock($startLock, LOCK_UN);
            fclose($startLock);
        }
    }

    /**
     * @param array<string,mixed> $plan
     * @return array<string,mixed>
     */
    private function startLocked(array $plan): array
    {
        $active = $this->activeJobId();
        if ($active !== '') {
            $activeJob = $this->readJob($active);
            if ($activeJob !== [] && !in_array((string) ($activeJob['status'] ?? ''), ['completed', 'rolled_back'], true)) {
                return $this->result(false, 'Another isolated restore is already active.', $activeJob);
            }
            $this->clearActiveJob($active);
        }

        $siteRoot = $this->normalizeAbsoluteDirectory((string) ($plan['site_root'] ?? ''));
        if ($siteRoot === '' || !is_dir($siteRoot)) {
            return $this->result(false, 'The WordPress root is unavailable.');
        }

        $files = isset($plan['files']) && is_array($plan['files']) ? array_values($plan['files']) : [];
        if ($files === []) {
            return $this->result(false, 'The restore plan does not contain files.');
        }

        $database = isset($plan['database']) && is_array($plan['database']) ? $plan['database'] : [];
        if (!empty($database['included'])) {
            $connection = isset($database['connection']) && is_array($database['connection']) ? $database['connection'] : [];
            if ($connection === []) {
                return $this->result(false, 'The restore plan does not contain database connection details.');
            }
            $sealed = $this->seal($connection);
            if ($sealed === '') {
                return $this->result(false, 'Database credentials could not be protected for isolated recovery.');
            }
            unset($database['connection']);
            $database['connection_envelope'] = $sealed;
            $database['stage_schema_version'] = self::DATABASE_STAGE_SCHEMA_VERSION;
        }

        try {
            $jobId = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
            $browserToken = bin2hex(random_bytes(32));
        } catch (\Throwable $error) {
            return $this->result(false, 'Secure restore credentials could not be generated.');
        }

        $jobDirectory = $this->jobDirectory($jobId);
        $this->ensureDirectory($jobDirectory, 0700);
        foreach (['rescue/files', 'stage/files', 'trash'] as $relative) {
            $this->ensureDirectory($jobDirectory . '/' . $relative, 0700);
        }

        $files = $this->orderedFiles($files);
        $job = [
            'format' => self::FORMAT,
            'job_id' => $jobId,
            'restore_id' => (string) ($plan['restore_id'] ?? ''),
            'status' => 'running',
            'phase' => 'preflight_files',
            'failed_phase' => '',
            'created_at' => gmdate('c'),
            'updated_at' => gmdate('c'),
            'started_by' => max(0, (int) ($plan['started_by'] ?? 0)),
            'site_root' => $siteRoot,
            'site_url' => rtrim((string) ($plan['site_url'] ?? ($this->config['site_url'] ?? '')), '/'),
            'home_url' => (string) ($plan['home_url'] ?? ($plan['site_url'] ?? ($this->config['site_url'] ?? ''))),
            'dashboard_url' => (string) ($plan['dashboard_url'] ?? ''),
            'files' => $files,
            'database' => $database,
            'manifest_chain' => isset($plan['manifest_chain']) && is_array($plan['manifest_chain'])
                ? array_values($plan['manifest_chain'])
                : [],
            'file_type_policy' => isset($plan['file_type_policy']) && is_array($plan['file_type_policy'])
                ? $plan['file_type_policy']
                : [],
            'cursor' => 0,
            'batches' => 0,
            'retry_count' => 0,
            'last_error' => '',
            'rescue' => [],
            'published_paths' => [],
            'database_swapped' => false,
            'browser_token_hash' => hash_hmac('sha256', $browserToken, $this->secret),
            'browser_token_expires_at' => time() + 900,
            'browser_token_consumed' => false,
            'session_hash' => '',
            'session_expires_at' => 0,
            'csrf_hash' => '',
            'health_token_hash' => '',
            'health_verified_at' => '',
            'maintenance_created' => false,
            'targeted_quarantine_required' => !empty($plan['targeted_quarantine_required']) || $this->targetedQuarantineInitialized(),
            'targeted_quarantine_warning' => substr((string) ($plan['targeted_quarantine_warning'] ?? ''), 0, 500),
        ];

        if (!$this->writeJob($job)) {
            $this->removePath($jobDirectory);
            return $this->result(false, 'The isolated restore job could not be persisted.');
        }
        if (!empty($job['targeted_quarantine_required'])) {
            $this->protectTargetedReceipts($job);
            if (!$this->writeJob($job)) {
                return $this->result(false, 'The isolated restore protection state could not be persisted. No live files were changed.');
            }
        }
        if (!$this->writeActiveJob($jobId)) {
            $this->removePath($jobDirectory);
            return $this->result(false, 'The isolated restore lock could not be persisted.');
        }

        $result = $this->publicState($job);
        $result['browser_token'] = $browserToken;

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    public function status(string $jobId): array
    {
        $job = $this->readJob($jobId);

        return $job === []
            ? $this->result(false, 'The isolated restore job was not found.')
            : $this->publicState($job);
    }

    /**
     * Execute one bounded, idempotent restore phase.
     *
     * @return array<string,mixed>
     */
    public function step(string $jobId, int $batchSize = self::FILE_BATCH): array
    {
        return $this->withJobLock($jobId, function (array $job) use ($batchSize): array {
            $status = (string) ($job['status'] ?? '');
            if (!in_array($status, ['running', 'rolling_back'], true)) {
                return $this->publicState($job);
            }

            $this->beginFileBatch();

            try {
                if ($status === 'rolling_back') {
                    $this->runRollbackStep($job, $batchSize);
                } else {
                    $this->ensureMaintenance($job);
                    $this->runRestoreStep($job, $batchSize);
                }
            } catch (\Throwable $error) {
                $job['status'] = 'failed';
                $job['failed_phase'] = (string) ($job['phase'] ?? '');
                $job['last_error'] = $this->safeError($error->getMessage());
                $job['updated_at'] = gmdate('c');
                if (!$this->hasPublishedLiveChanges($job)) {
                    $this->removeHealthProbe($job);
                    $this->removeMaintenance($job);
                }
            }

            $this->recordFileBatchMetrics($job);

            $job['batches'] = max(0, (int) ($job['batches'] ?? 0)) + 1;
            $job['updated_at'] = gmdate('c');
            if (!$this->writeJob($job)) {
                throw new \RuntimeException('Restore progress could not be checkpointed.');
            }
            if ((string) ($job['status'] ?? '') === 'rolled_back') {
                $jobDirectory = $this->jobDirectory((string) $job['job_id']);
                $this->removePath($jobDirectory . '/stage');
                $this->removePath($jobDirectory . '/trash');
                $this->removePath($jobDirectory . '/rescue');
            }

            return $this->publicState($job);
        });
    }

    /**
     * @return array<string,mixed>
     */
    public function resume(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if ((string) ($job['status'] ?? '') !== 'failed') {
                return $this->result(false, 'Only a failed restore can be resumed.', $job);
            }

            $phase = (string) ($job['failed_phase'] ?? '');
            if ($phase === '') {
                return $this->result(false, 'The failed restore does not contain a resumable checkpoint.', $job);
            }

            if ($phase === 'stage_database') {
                try {
                    $this->resetLegacyDatabaseStage($job);
                } catch (\Throwable $error) {
                    $job['last_error'] = $this->safeError($error->getMessage());
                    $job['updated_at'] = gmdate('c');
                    $this->writeJobOrFail($job);

                    return $this->result(false, 'The temporary database stage could not be refreshed safely.', $job);
                }
            }

            $job['status'] = 'running';
            $job['phase'] = $phase;
            $job['last_error'] = '';
            $job['retry_count'] = max(0, (int) ($job['retry_count'] ?? 0)) + 1;
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return $this->publicState($job);
        });
    }

    /**
     * @return array<string,mixed>
     */
    public function rollback(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if (!in_array((string) ($job['status'] ?? ''), ['failed', 'running', 'awaiting_finalize'], true)) {
                return $this->result(false, 'This restore cannot be rolled back from its current state.', $job);
            }

            if (!$this->hasPublishedLiveChanges($job)) {
                $this->removeHealthProbe($job);
                $this->removeMaintenance($job);
                $job['status'] = 'rolled_back';
                $job['phase'] = 'rolled_back';
                $job['rolled_back_at'] = gmdate('c');
                $job['updated_at'] = gmdate('c');
                $this->writeJobOrFail($job);
                $this->clearActiveJob((string) $job['job_id']);

                return $this->publicState($job);
            }

            $job['status'] = 'rolling_back';
            $job['phase'] = !empty($job['database_swapped']) ? 'rollback_database' : 'rollback_files';
            $job['cursor'] = 0;
            $job['last_error'] = '';
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return $this->publicState($job);
        });
    }

    /**
     * Repair files that a legacy rollback incorrectly removed even though
     * preflight had marked them as unchanged no-ops.
     *
     * @return array<string,mixed>
     */
    public function repairMissingUnchanged(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if ((string) ($job['status'] ?? '') !== 'rolled_back') {
                return $this->result(false, 'Missing unchanged files can be repaired only after rollback.', $job);
            }

            if ($this->targetedQuarantineInitialized() || !empty($job['targeted_quarantine_required'])) {
                $job['targeted_quarantine_required'] = true;
                $this->protectTargetedReceipts($job);
                $this->writeJobOrFail($job);
            }

            $repaired = 0;
            foreach ((array) ($job['files'] ?? []) as $file) {
                $file = is_array($file) ? $file : [];
                if (empty($file['skip_unchanged']) || empty($file['existed'])) {
                    continue;
                }
                $relative = $this->safeRelativePath((string) ($file['relative_path'] ?? ''));
                $target = $this->safeTarget((string) ($job['site_root'] ?? ''), $relative);
                if ($relative === '' || $target === '' || is_file($target)) {
                    continue;
                }
                if (is_link($target)) {
                    throw new \RuntimeException('A missing unchanged restore target is a symbolic link.');
                }
                $source = $this->safeSource((string) ($file['source_path'] ?? ''));
                $hash = strtolower((string) ($file['hash'] ?? ''));
                if (
                    $source === ''
                    || !is_file($source)
                    || !is_readable($source)
                    || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1
                    || !hash_equals($hash, (string) hash_file('sha256', $source))
                ) {
                    throw new \RuntimeException('A missing unchanged file could not be verified from the restore snapshot.');
                }
                $this->publishFile(
                    $source,
                    $target,
                    max(0, (int) ($file['mode'] ?? 0)),
                    (string) ($job['site_root'] ?? '')
                );
                if (!hash_equals($hash, (string) hash_file('sha256', $target))) {
                    throw new \RuntimeException('A repaired unchanged file failed integrity verification.');
                }
                $repaired++;
            }

            $job['repaired_missing_unchanged'] = max(0, (int) ($job['repaired_missing_unchanged'] ?? 0)) + $repaired;
            $job['last_notice'] = $repaired > 0
                ? sprintf('Repaired %d unchanged file%s removed by the interrupted rollback.', $repaired, $repaired === 1 ? '' : 's')
                : 'No missing unchanged files remain.';
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return $this->publicState($job);
        });
    }

    /**
     * @return array<string,mixed>
     */
    public function finalize(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if ((string) ($job['status'] ?? '') !== 'awaiting_finalize' || (string) ($job['health_verified_at'] ?? '') === '') {
                return $this->result(false, 'The restored site must pass health verification before finalization.', $job);
            }

            $job['status'] = 'completed';
            $job['phase'] = 'complete';
            $job['completed_at'] = gmdate('c');
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);
            $this->clearActiveJob((string) $job['job_id']);

            // Commit completion before deleting rollback material. If cleanup is
            // interrupted, the restore remains complete and stale rescue data
            // can be removed safely on a later maintenance pass.
            $this->cleanupDatabaseArtifacts($job, true);
            $this->removeHealthProbe($job);
            $this->removeMaintenance($job);
            $this->removePath($this->jobDirectory((string) $job['job_id']) . '/stage');
            $this->removePath($this->jobDirectory((string) $job['job_id']) . '/trash');
            $this->removePath($this->jobDirectory((string) $job['job_id']) . '/rescue');

            return $this->publicState($job);
        });
    }

    /**
     * Exchange the one-time POST credential for a short-lived cookie session.
     *
     * @return array<string,mixed>
     */
    public function exchangeBrowserToken(string $jobId, string $token): array
    {
        return $this->withJobLock($jobId, function (array $job) use ($token): array {
            if ($this->browserExchangeBlocked((string) ($job['job_id'] ?? ''))) {
                return $this->result(false, 'The browser recovery credential is invalid or expired.', $job);
            }

            $expected = (string) ($job['browser_token_hash'] ?? '');
            $provided = hash_hmac('sha256', trim($token), $this->secret);
            if (
                $expected === ''
                || !empty($job['browser_token_consumed'])
                || (int) ($job['browser_token_expires_at'] ?? 0) < time()
                || !hash_equals($expected, $provided)
            ) {
                $this->recordBrowserExchangeFailure((string) ($job['job_id'] ?? ''));
                return $this->result(false, 'The browser recovery credential is invalid or expired.', $job);
            }

            $this->clearBrowserExchangeFailures((string) ($job['job_id'] ?? ''));
            $session = bin2hex(random_bytes(32));
            $csrf = bin2hex(random_bytes(24));
            $job['browser_token_consumed'] = true;
            $job['session_hash'] = hash_hmac('sha256', $session, $this->secret);
            $job['session_expires_at'] = time() + self::BROWSER_SESSION_SECONDS;
            $job['csrf_hash'] = hash_hmac('sha256', $csrf, $this->secret);
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return [
                'ok' => true,
                'session' => $session,
                'csrf' => $csrf,
                'state' => $this->publicState($job),
            ];
        });
    }

    /**
     * Issue a new one-time browser credential after WordPress has separately
     * re-authenticated an administrator. Replacing the credential also revokes
     * any existing browser controller session for this job.
     *
     * @return array<string,mixed>
     */
    public function reissueBrowserToken(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if (!in_array((string) ($job['status'] ?? ''), ['running', 'failed', 'awaiting_finalize', 'rolling_back'], true)) {
                return $this->result(false, 'This isolated restore is no longer active.', $job);
            }

            try {
                $browserToken = bin2hex(random_bytes(32));
            } catch (\Throwable $error) {
                return $this->result(false, 'A replacement browser credential could not be generated.', $job);
            }

            $job['browser_token_hash'] = hash_hmac('sha256', $browserToken, $this->secret);
            $job['browser_token_expires_at'] = time() + 900;
            $job['browser_token_consumed'] = false;
            $job['session_hash'] = '';
            $job['session_expires_at'] = 0;
            $job['csrf_hash'] = '';
            $job['updated_at'] = gmdate('c');
            $this->clearBrowserExchangeFailures((string) ($job['job_id'] ?? ''));
            $this->writeJobOrFail($job);

            $result = $this->publicState($job);
            // A browser-credential rotation may be needed specifically after a
            // failed restore, so the rotation itself succeeded even when the
            // underlying job still reports its failed state.
            $result['ok'] = true;
            $result['browser_token'] = $browserToken;

            return $result;
        });
    }

    public function browserSessionValid(string $jobId, string $session, string $csrf = '', bool $requireCsrf = true): bool
    {
        $job = $this->readJob($jobId);
        if ($job === [] || (int) ($job['session_expires_at'] ?? 0) < time()) {
            return false;
        }

        $sessionValid = hash_equals(
            (string) ($job['session_hash'] ?? ''),
            hash_hmac('sha256', trim($session), $this->secret)
        );
        if (!$sessionValid || !$requireCsrf) {
            return $sessionValid;
        }
        if ($csrf === '') {
            return false;
        }

        return hash_equals(
            (string) ($job['csrf_hash'] ?? ''),
            hash_hmac('sha256', trim($csrf), $this->secret)
        );
    }

    /**
     * Rotate the page CSRF value for a valid HttpOnly browser session. This
     * allows a POST refresh without making the one-time opening token reusable.
     *
     * @return array<string,mixed>
     */
    public function refreshBrowserSession(string $jobId, string $session): array
    {
        return $this->withJobLock($jobId, function (array $job) use ($session): array {
            $valid = (int) ($job['session_expires_at'] ?? 0) >= time()
                && (string) ($job['session_hash'] ?? '') !== ''
                && hash_equals(
                    (string) $job['session_hash'],
                    hash_hmac('sha256', trim($session), $this->secret)
                );
            if (!$valid) {
                return $this->result(false, 'The isolated restore browser session is invalid or expired.', $job);
            }

            $csrf = bin2hex(random_bytes(24));
            $job['csrf_hash'] = hash_hmac('sha256', $csrf, $this->secret);
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return [
                'ok' => true,
                'csrf' => $csrf,
                'state' => $this->publicState($job),
            ];
        });
    }

    /**
     * @return array<string,mixed>
     */
    public function confirmHealth(string $jobId, string $healthToken): array
    {
        return $this->withJobLock($jobId, function (array $job) use ($healthToken): array {
            if ((string) ($job['phase'] ?? '') !== 'health') {
                return $this->result(false, 'This restore is not waiting for a health check.', $job);
            }
            $expected = (string) ($job['health_token_hash'] ?? '');
            $provided = hash_hmac('sha256', trim($healthToken), $this->secret);
            if ($expected === '' || !hash_equals($expected, $provided)) {
                return $this->result(false, 'The restored-site health response was invalid.', $job);
            }

            $job['health_verified_at'] = gmdate('c');
            $job['status'] = 'awaiting_finalize';
            $job['phase'] = 'awaiting_finalize';
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return $this->publicState($job);
        });
    }

    /**
     * Run the same cache-bypassed health proof from the standalone CLI.
     *
     * @return array<string,mixed>
     */
    public function runHealthCheck(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if ((string) ($job['phase'] ?? '') !== 'health') {
                return $this->result(false, 'This restore is not waiting for a health check.', $job);
            }
            $token = (string) ($job['health_token'] ?? '');
            $url = $this->healthProbeUrl($job);
            if ($token === '' || $url === '') {
                return $this->result(false, 'The restored-site health endpoint is unavailable.', $job);
            }

            $context = stream_context_create([
                'http' => [
                    'method' => 'POST',
                    'timeout' => 20,
                    'ignore_errors' => true,
                    'follow_location' => 1,
                    'max_redirects' => 3,
                    'header' => implode("\r\n", [
                        'X-ShieldX-Restore-Health: ' . $token,
                        'Cache-Control: no-store, no-cache, must-revalidate, max-age=0',
                        'Pragma: no-cache',
                        'Content-Type: application/x-www-form-urlencoded',
                    ]),
                    'content' => 'shieldx_restore_health=1',
                ],
            ]);
            $body = false;
            $headers = [];
            $stream = @fopen($url, 'rb', false, $context);
            if (is_resource($stream)) {
                $body = stream_get_contents($stream);
                $metadata = stream_get_meta_data($stream);
                fclose($stream);
                $wrapperData = isset($metadata['wrapper_data']) ? $metadata['wrapper_data'] : [];
                $headers = is_array($wrapperData) ? $wrapperData : [];
            }
            $returned = '';
            foreach ($headers as $header) {
                if (stripos((string) $header, 'X-ShieldX-Restore-Health:') === 0) {
                    $returned = trim(substr((string) $header, strlen('X-ShieldX-Restore-Health:')));
                    break;
                }
            }
            if (!is_string($body) || $returned === '' || !hash_equals($token, $returned)) {
                $job['status'] = 'failed';
                $job['failed_phase'] = 'health';
                $job['last_error'] = 'Restored WordPress did not return the expected health response.';
                $job['updated_at'] = gmdate('c');
                $this->writeJobOrFail($job);

                return $this->publicState($job);
            }

            $job['health_verified_at'] = gmdate('c');
            $job['status'] = 'awaiting_finalize';
            $job['phase'] = 'awaiting_finalize';
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return $this->publicState($job);
        });
    }

    /**
     * Record a failed browser-side health request after the gateway has
     * already authenticated the browser session and CSRF value.
     *
     * @return array<string,mixed>
     */
    public function failHealthCheck(string $jobId): array
    {
        return $this->withJobLock($jobId, function (array $job): array {
            if ((string) ($job['phase'] ?? '') !== 'health') {
                return $this->result(false, 'This restore is not waiting for a health check.', $job);
            }

            $job['status'] = 'failed';
            $job['failed_phase'] = 'health';
            $job['last_error'] = 'Restored WordPress did not return the expected health response.';
            $job['updated_at'] = gmdate('c');
            $this->writeJobOrFail($job);

            return $this->publicState($job);
        });
    }

    public function healthToken(string $jobId, string $session): string
    {
        if (!$this->browserSessionValid($jobId, $session, '', false)) {
            return '';
        }

        $job = $this->readJob($jobId);

        return (string) ($job['health_token'] ?? '');
    }

    /**
     * @param array<string,mixed> $job
     */
    private function runRestoreStep(array &$job, int $batchSize): void
    {
        $phase = (string) ($job['phase'] ?? 'preflight_files');
        $batchSize = max(1, min(self::FILE_BATCH, $batchSize));

        if ($phase === 'preflight_files') {
            $this->preflightFiles($job, $batchSize);
            return;
        }
        if ($phase === 'rescue_files') {
            $this->rescueFiles($job, $batchSize);
            return;
        }
        if ($phase === 'rescue_database') {
            $this->rescueDatabase($job);
            return;
        }
        if ($phase === 'stage_files') {
            $this->stageFiles($job, $batchSize);
            return;
        }
        if ($phase === 'stage_database') {
            $this->stageDatabase($job);
            return;
        }
        if ($phase === 'publish_files') {
            $this->publishFiles($job, $batchSize);
            return;
        }
        if ($phase === 'swap_database') {
            $this->swapDatabase($job);
            return;
        }
        if ($phase === 'publish_sensitive_files') {
            $this->publishSensitiveFiles($job, $batchSize);
            return;
        }
        if ($phase === 'health') {
            return;
        }

        throw new \RuntimeException('The isolated restore entered an unknown phase.');
    }

    private function beginFileBatch(): void
    {
        $this->fileBatchStartedAt = microtime(true);
        $this->fileBatchBytes = 0;
        $this->fileBatchFiles = 0;
        $this->fileBatchProcessingSeconds = self::FILE_BATCH_TARGET_SECONDS;

        $runtimeLimit = (int) ini_get('max_execution_time');
        if ($runtimeLimit > 0) {
            $hardLimit = min(self::FILE_BATCH_HARD_SECONDS, (float) $runtimeLimit);
            $this->fileBatchProcessingSeconds = max(
                1.0,
                min(self::FILE_BATCH_TARGET_SECONDS, $hardLimit - self::FILE_BATCH_CHECKPOINT_RESERVE_SECONDS)
            );
        }

        $memoryLimit = $this->phpIniBytes((string) ini_get('memory_limit'));
        $this->fileBatchMemoryCeiling = $memoryLimit > 0
            ? (int) floor($memoryLimit * self::FILE_BATCH_MEMORY_RATIO)
            : 0;
    }

    private function recordFileBatchEntry(int $bytes): void
    {
        $this->fileBatchFiles++;
        $this->fileBatchBytes += max(0, $bytes);
    }

    private function fileBatchLimitReached(int $nextBytes = 0): bool
    {
        if ($this->fileBatchFiles < 1) {
            return false;
        }

        if (($this->fileBatchBytes + max(0, $nextBytes)) > self::FILE_BATCH_MAX_BYTES) {
            return true;
        }

        if ((microtime(true) - $this->fileBatchStartedAt) >= $this->fileBatchProcessingSeconds) {
            return true;
        }

        return $this->fileBatchMemoryCeiling > 0
            && memory_get_usage(true) >= $this->fileBatchMemoryCeiling;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function recordFileBatchMetrics(array &$job): void
    {
        if ($this->fileBatchFiles < 1) {
            return;
        }

        $job['last_file_batch_files'] = $this->fileBatchFiles;
        $job['last_file_batch_bytes'] = $this->fileBatchBytes;
        $job['last_file_batch_duration_ms'] = max(
            0,
            (int) round((microtime(true) - $this->fileBatchStartedAt) * 1000)
        );
    }

    private function phpIniBytes(string $value): int
    {
        $value = strtolower(trim($value));
        if ($value === '' || $value === '-1') {
            return 0;
        }

        $unit = substr($value, -1);
        $number = (float) $value;
        if ($unit === 'g') {
            $number *= 1024;
            $unit = 'm';
        }
        if ($unit === 'm') {
            $number *= 1024;
            $unit = 'k';
        }
        if ($unit === 'k') {
            $number *= 1024;
        }

        if ($number <= 0 || $number > PHP_INT_MAX) {
            return 0;
        }

        return (int) floor($number);
    }

    /**
     * @param array<string,mixed> $job
     */
    private function preflightFiles(array &$job, int $batchSize): void
    {
        $files = (array) ($job['files'] ?? []);
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $limit = min(count($files), $cursor + $batchSize);
        $nextCursor = $cursor;
        $requiredBytes = max(0, (int) ($job['required_bytes'] ?? 0));

        for ($index = $cursor; $index < $limit; $index++) {
            $file = is_array($files[$index] ?? null) ? $files[$index] : [];
            $relative = $this->safeRelativePath((string) ($file['relative_path'] ?? ''));
            if ($relative === '' || $this->isRuntimePath($relative)) {
                throw new \RuntimeException('The restore plan contains a protected or invalid path.');
            }

            $target = $this->safeTarget((string) $job['site_root'], $relative);
            if ($target === '') {
                throw new \RuntimeException('The restore plan contains a path outside the WordPress root.');
            }

            $nextBytes = is_file($target) ? max(0, (int) filesize($target)) : 0;
            $source = '';
            $hash = '';
            if (!empty($file['existed'])) {
                $source = $this->safeSource((string) ($file['source_path'] ?? ''));
                $hash = strtolower((string) ($file['hash'] ?? ''));
                if ($source === '' || !is_file($source) || !is_readable($source) || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1) {
                    throw new \RuntimeException('A restore snapshot is unavailable.');
                }
                $nextBytes += max(0, (int) filesize($source));
            }

            if ($this->fileBatchLimitReached($nextBytes)) {
                break;
            }

            if (!empty($file['existed'])) {
                if (!hash_equals($hash, (string) hash_file('sha256', $source))) {
                    throw new \RuntimeException('A restore snapshot failed integrity verification.');
                }
                $currentHash = is_file($target) && is_readable($target)
                    ? (string) hash_file('sha256', $target)
                    : '';
                $savedMode = max(0, (int) ($file['mode'] ?? 0)) & 0777;
                $currentMode = is_file($target) ? ((int) @fileperms($target) & 0777) : 0;
                if (
                    $currentHash !== ''
                    && hash_equals($hash, $currentHash)
                    && ($savedMode === 0 || $savedMode === $currentMode)
                ) {
                    $file['skip_unchanged'] = true;
                    $files[$index] = $file;
                    $this->recordFileBatchEntry($nextBytes);
                    $nextCursor = $index + 1;
                    continue;
                }
                $requiredBytes += max(0, (int) ($file['size'] ?? 0));
            } elseif (!file_exists($target) && !is_link($target)) {
                $file['skip_unchanged'] = true;
                $files[$index] = $file;
                $this->recordFileBatchEntry($nextBytes);
                $nextCursor = $index + 1;
                continue;
            }

            if (is_dir($target) || !$this->targetParentWritable($target)) {
                throw new \RuntimeException('A restore target directory is not writable: ' . $relative);
            }
            if (is_file($target)) {
                $requiredBytes += max(0, (int) filesize($target));
            }
            $this->recordFileBatchEntry($nextBytes);
            $nextCursor = $index + 1;
        }

        $job['required_bytes'] = $requiredBytes;
        $job['files'] = $files;
        $job['cursor'] = $nextCursor;
        if ($nextCursor < count($files) || $this->fileBatchLimitReached()) {
            return;
        }

        $healthProbePath = $this->healthProbePath($job);
        if (
            is_dir($healthProbePath)
            || !$this->targetParentWritable($healthProbePath)
        ) {
            throw new \RuntimeException('The isolated maintenance and health-check files cannot be written safely.');
        }

        $this->preflightDatabase($job);
        $free = @disk_free_space($this->jobDirectory((string) $job['job_id']));
        if (is_float($free) || is_int($free)) {
            $databaseBytes = max(0, (int) (($job['database']['backup_size'] ?? 0) * 3));
            if ($free < ($requiredBytes + $databaseBytes + 10485760)) {
                throw new \RuntimeException('The recovery vault does not have enough free space for a safe restore.');
            }
        }

        $job['phase'] = 'rescue_files';
        $job['cursor'] = 0;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function preflightDatabase(array &$job): void
    {
        $database = isset($job['database']) && is_array($job['database']) ? $job['database'] : [];
        if (empty($database['included'])) {
            return;
        }

        $path = $this->safeSource((string) ($database['backup_path'] ?? ''));
        $hash = strtolower((string) ($database['backup_sha256'] ?? ''));
        if ($path === '' || !is_file($path) || !is_readable($path) || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1) {
            throw new \RuntimeException('The complete database backup is unavailable.');
        }
        if (!hash_equals($hash, (string) hash_file('sha256', $path))) {
            throw new \RuntimeException('The database backup failed integrity verification.');
        }

        if ((string) ($database['row_export_mode'] ?? '') !== 'complete') {
            throw new \RuntimeException('The database backup is capped and cannot be used for isolated full restore.');
        }
        $tableCount = max(0, (int) ($database['table_count'] ?? 0));
        if ($tableCount < 1) {
            throw new \RuntimeException('The database backup does not contain tables.');
        }

        $connection = $this->databaseConnection($job);
        $connection->close();
        $job['database']['tables_total'] = $tableCount;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function rescueFiles(array &$job, int $batchSize): void
    {
        $files = (array) ($job['files'] ?? []);
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $limit = min(count($files), $cursor + $batchSize);
        $nextCursor = $cursor;
        $jobDir = $this->jobDirectory((string) $job['job_id']);
        $rescue = isset($job['rescue']) && is_array($job['rescue']) ? $job['rescue'] : [];

        for ($index = $cursor; $index < $limit; $index++) {
            $file = (array) ($files[$index] ?? []);
            if (!empty($file['skip_unchanged'])) {
                $this->recordFileBatchEntry(0);
                $nextCursor = $index + 1;
                continue;
            }
            $relative = (string) ($file['relative_path'] ?? '');
            $target = $this->safeTarget((string) $job['site_root'], $relative);
            if ($target === '') {
                throw new \RuntimeException('A rescue target is invalid.');
            }

            $nextBytes = is_file($target) ? max(0, (int) filesize($target)) : 0;
            if ($this->fileBatchLimitReached($nextBytes)) {
                break;
            }

            $entry = ['existed' => false, 'hash' => '', 'mode' => 0];
            if (is_file($target)) {
                $rescuePath = $jobDir . '/rescue/files/' . $relative;
                $this->copyFile($target, $rescuePath);
                $entry = [
                    'existed' => true,
                    'hash' => (string) hash_file('sha256', $rescuePath),
                    'mode' => (int) (@fileperms($target) & 0777),
                ];
            } elseif (is_link($target)) {
                throw new \RuntimeException('A live restore target is a symbolic link.');
            }
            $rescue[$relative] = $entry;
            $this->recordFileBatchEntry($nextBytes);
            $nextCursor = $index + 1;
        }

        $job['rescue'] = $rescue;
        $job['cursor'] = $nextCursor;
        if ($nextCursor >= count($files)) {
            // Copy every verified restore source into the private vault before
            // the longer database-rescue phase. The restore point can live in
            // mutable WordPress storage, so the isolated job must stop relying
            // on those paths as early as possible.
            $job['phase'] = 'stage_files';
            $job['cursor'] = 0;
        }
    }

    /**
     * Copy and verify one live database table before any replacement file or
     * table is published.
     *
     * @param array<string,mixed> $job
     */
    private function rescueDatabase(array &$job): void
    {
        $payload = $this->databasePayload($job);
        $connection = $this->databaseConnection($job);
        $tableMap = isset($job['database']['table_map']) && is_array($job['database']['table_map'])
            ? $job['database']['table_map']
            : [];
        if ($tableMap === []) {
            $tableMap = $this->databaseTableMap($job, $payload, $connection);
        }
        $liveTables = array_keys($tableMap);
        $index = max(0, (int) ($job['database']['rescue_index'] ?? 0));
        if ($index >= count($liveTables)) {
            $connection->close();
            $job['database']['table_map'] = $tableMap;
            $job['phase'] = 'stage_database';
            $job['cursor'] = 0;
            return;
        }

        $live = (string) $liveTables[$index];
        $mapping = (array) $tableMap[$live];
        if (!empty($mapping['live_existed'])) {
            $rescue = (string) ($mapping['old'] ?? '');
            if (!$this->validTableName($rescue) || !$this->tableExists($connection, $live)) {
                $connection->close();
                throw new \RuntimeException('A live database table is unavailable for rescue.');
            }

            $liveRows = $this->tableRowCount($connection, $live);
            if ($this->tableExists($connection, $rescue)) {
                $rescueRows = $this->tableRowCount($connection, $rescue);
                if ($rescueRows !== $liveRows) {
                    $connection->query('DROP TABLE IF EXISTS ' . $this->quoteIdentifier($rescue));
                }
            }
            if (!$this->tableExists($connection, $rescue)) {
                if (
                    !$connection->query(
                        'CREATE TABLE ' . $this->quoteIdentifier($rescue)
                        . ' LIKE ' . $this->quoteIdentifier($live)
                    )
                    || !$connection->query(
                        'INSERT INTO ' . $this->quoteIdentifier($rescue)
                        . ' SELECT * FROM ' . $this->quoteIdentifier($live)
                    )
                ) {
                    $message = $connection->error;
                    $connection->close();
                    throw new \RuntimeException('A live database table could not be rescued: ' . $message);
                }
            }
            $rescueRows = $this->tableRowCount($connection, $rescue);
            if ($rescueRows !== $liveRows) {
                $connection->close();
                throw new \RuntimeException('A rescued database table failed row-count verification.');
            }
            $mapping['rescue_rows'] = $rescueRows;
            $tableMap[$live] = $mapping;
        }
        $connection->close();

        $job['database']['table_map'] = $tableMap;
        $job['database']['rescue_index'] = $index + 1;
        if (($index + 1) >= count($liveTables)) {
            $job['phase'] = 'stage_database';
            $job['cursor'] = 0;
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function stageFiles(array &$job, int $batchSize): void
    {
        $files = (array) ($job['files'] ?? []);
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $limit = min(count($files), $cursor + $batchSize);
        $nextCursor = $cursor;
        $stageRoot = $this->jobDirectory((string) $job['job_id']) . '/stage/files';

        for ($index = $cursor; $index < $limit; $index++) {
            $file = (array) ($files[$index] ?? []);
            if (!empty($file['skip_unchanged']) || empty($file['existed'])) {
                $this->recordFileBatchEntry(0);
                $nextCursor = $index + 1;
                continue;
            }
            $relative = (string) ($file['relative_path'] ?? '');
            $source = (string) ($file['source_path'] ?? '');
            $stage = $stageRoot . '/' . $relative;
            if ($source === '' || !is_file($source) || !is_readable($source)) {
                throw new \RuntimeException('A restore source file is unavailable: ' . $relative);
            }
            $nextBytes = max(0, (int) filesize($source));
            if ($this->fileBatchLimitReached($nextBytes)) {
                break;
            }
            $this->copyFile($source, $stage);
            if (!hash_equals((string) $file['hash'], (string) hash_file('sha256', $stage))) {
                throw new \RuntimeException('A staged restore file failed integrity verification.');
            }
            $this->recordFileBatchEntry($nextBytes);
            $nextCursor = $index + 1;
        }

        $job['cursor'] = $nextCursor;
        if ($nextCursor >= count($files)) {
            $job['phase'] = !empty($job['database']['included']) ? 'rescue_database' : 'publish_files';
            $job['cursor'] = 0;
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function stageDatabase(array &$job): void
    {
        $payload = $this->databasePayload($job);
        $tables = (array) ($payload['tables'] ?? []);
        $database = isset($job['database']) && is_array($job['database']) ? $job['database'] : [];
        $tableIndex = max(0, (int) ($database['table_index'] ?? 0));
        $rowOffset = max(0, (int) ($database['row_offset'] ?? 0));
        $pageIndex = max(0, (int) ($database['page_index'] ?? 0));
        $tableRowsWritten = max(0, (int) ($database['table_rows_written'] ?? 0));
        $partBased = (string) ($payload['format'] ?? '') === 'shieldx-db-json-v2';
        $tableMap = isset($database['table_map']) && is_array($database['table_map']) ? $database['table_map'] : [];

        if ($tableIndex >= count($tables)) {
            $job['phase'] = 'publish_files';
            $job['cursor'] = 0;
            return;
        }

        $started = microtime(true);
        $processingSeconds = $this->databaseBatchProcessingSeconds();
        $connection = $this->databaseConnection($job);
        $connection->query('SET FOREIGN_KEY_CHECKS=0');

        try {
            if (!isset($database['stage_started_at']) || !is_numeric($database['stage_started_at'])) {
                $database['stage_started_at'] = $started;
            }
            $database['rows_total'] = $this->databasePayloadRowTotal($tables);

            while ($tableIndex < count($tables)
                && (microtime(true) - $started) < max(1.0, $processingSeconds - self::DATABASE_BATCH_RESERVE_SECONDS)) {
                $table = is_array($tables[$tableIndex] ?? null) ? $tables[$tableIndex] : [];
                $live = (string) ($table['name'] ?? '');
                if (!$this->validTableName($live)) {
                    throw new \RuntimeException('The database backup contains an invalid table name.');
                }

                if (!isset($tableMap[$live]) || empty($tableMap[$live]['backup_present'])) {
                    throw new \RuntimeException('The rescued database table map is incomplete.');
                }
                $mapping = (array) $tableMap[$live];
                $stage = (string) ($mapping['stage'] ?? '');
                if (!$this->validTableName($stage)) {
                    throw new \RuntimeException('The staged database table name is invalid.');
                }
                $pages = isset($table['pages']) && is_array($table['pages']) ? array_values($table['pages']) : [];
                $rows = $partBased
                    ? ($pageIndex < count($pages) && is_array($pages[$pageIndex])
                        ? $this->databasePageRows($job, $pages[$pageIndex])
                        : [])
                    : (isset($table['rows']) && is_array($table['rows']) ? array_values($table['rows']) : []);

                if ($rowOffset === 0 && (!$partBased || $pageIndex === 0)) {
                    $connection->query('DROP TABLE IF EXISTS ' . $this->quoteIdentifier($stage));
                    $createSql = $this->stageCreateSql((string) ($table['create_sql'] ?? ''), $stage, $tableMap);
                    if ($createSql === '' || !$connection->query($createSql)) {
                        throw new \RuntimeException('A staged database table could not be created: ' . $connection->error);
                    }
                } else {
                    $actualOffset = $this->stagedTableRowCount($connection, $stage);
                    $minimumOffset = $partBased ? $tableRowsWritten : 0;
                    $maximumOffset = $partBased ? $minimumOffset + count($rows) : count($rows);
                    if ($actualOffset < $minimumOffset || $actualOffset > $maximumOffset) {
                        throw new \RuntimeException('A staged database checkpoint is inconsistent.');
                    }

                    // MySQL may contain a completed insert batch when PHP stopped
                    // before its signed checkpoint was replaced. Its durable row
                    // count is the source of truth and avoids duplicate rows.
                    $rowOffset = $partBased ? max(0, $actualOffset - $minimumOffset) : $actualOffset;
                }

                $pageSize = $this->databaseAdaptiveBatchSize($database);
                $slice = array_slice($rows, $rowOffset, $pageSize);
                $pageStarted = microtime(true);
                $written = $this->insertDatabaseRows($connection, $stage, $slice);
                $pageElapsed = max(0.0, microtime(true) - $pageStarted);
                if ($written !== count($slice)) {
                    throw new \RuntimeException('A staged database row could not be written.');
                }
                $rowOffset += $written;
                $tableRowsWritten += $written;

                if ($rowOffset >= count($rows)) {
                    if ($partBased && ($pageIndex + 1) < count($pages)) {
                        $pageIndex++;
                        $rowOffset = 0;
                    } else {
                        $expectedTableRows = max(0, (int) ($table['rows_exported'] ?? 0));
                        if ($this->stagedTableRowCount($connection, $stage) !== $expectedTableRows) {
                            throw new \RuntimeException('A staged database table failed row-count verification.');
                        }
                        $tableIndex++;
                        $rowOffset = 0;
                        $pageIndex = 0;
                        $tableRowsWritten = 0;
                    }
                }

                $database['table_map'] = $tableMap;
                $database['table_index'] = $tableIndex;
                $database['row_offset'] = $rowOffset;
                $database['page_index'] = $pageIndex;
                $database['table_rows_written'] = $tableRowsWritten;
                $database['last_batch_rows'] = $written;
                $database['last_batch_elapsed_ms'] = (int) round($pageElapsed * 1000);
                $database['last_batch_bytes'] = $this->databaseRowsBytes($slice);
                $database['adaptive_batch_size'] = $this->nextDatabaseAdaptiveBatchSize(
                    $pageSize,
                    $written,
                    (int) $database['last_batch_bytes'],
                    $pageElapsed
                );
                $database['rows_processed'] = $this->databaseRowsProcessed($tables, $tableIndex, $partBased ? $tableRowsWritten : $rowOffset);
                $database['elapsed_ms'] = max(0, (int) round((microtime(true) - (float) $database['stage_started_at']) * 1000));
                $database['rows_per_second'] = $database['elapsed_ms'] > 0
                    ? round((int) $database['rows_processed'] / ((int) $database['elapsed_ms'] / 1000), 2)
                    : 0.0;
                $database['estimated_remaining_seconds'] = $this->databaseEstimatedRemainingSeconds($database);
                $job['database'] = $database;
                $job['updated_at'] = gmdate('c');

                // Checkpoint every completed insert page. This is deliberate:
                // an interrupted browser request resumes from a durable page
                // boundary, while the staged table count remains a second guard.
                $this->writeJobOrFail($job);
            }
        } finally {
            $connection->query('SET FOREIGN_KEY_CHECKS=1');
            $connection->close();
        }

        $job['database'] = $database;
        if ($tableIndex >= count($tables)) {
            $job['phase'] = 'publish_files';
            $job['cursor'] = 0;
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function publishFiles(array &$job, int $batchSize): void
    {
        $files = (array) ($job['files'] ?? []);
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $sensitiveStart = $this->sensitiveFileOffset($files);
        $limit = min($sensitiveStart, $cursor + $batchSize);
        $nextCursor = $this->publishFileSlice($job, $cursor, $limit);

        $job['cursor'] = $nextCursor;
        $job['publish_processed'] = max((int) ($job['publish_processed'] ?? 0), $nextCursor);
        if ($nextCursor >= $sensitiveStart) {
            $job['phase'] = !empty($job['database']['included']) ? 'swap_database' : 'publish_sensitive_files';
            $job['cursor'] = $sensitiveStart;
        }
    }

    /**
     * Publish plugins, themes, SHIELD-X, Recovery bridge, and root control
     * files only after the database swap has committed.
     *
     * @param array<string,mixed> $job
     */
    private function publishSensitiveFiles(array &$job, int $batchSize): void
    {
        $files = (array) ($job['files'] ?? []);
        $cursor = max($this->sensitiveFileOffset($files), max(0, (int) ($job['cursor'] ?? 0)));
        $limit = min(count($files), $cursor + $batchSize);
        $nextCursor = $this->publishFileSlice($job, $cursor, $limit);

        $job['cursor'] = $nextCursor;
        $job['publish_processed'] = max((int) ($job['publish_processed'] ?? 0), $nextCursor);
        if ($nextCursor >= count($files)) {
            $job['phase'] = 'health';
            $job['cursor'] = 0;
            $this->installHealthProbe($job);
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function publishFileSlice(array &$job, int $start, int $end): int
    {
        $files = (array) ($job['files'] ?? []);
        $stageRoot = $this->jobDirectory((string) $job['job_id']) . '/stage/files';
        $published = isset($job['published_paths']) && is_array($job['published_paths']) ? $job['published_paths'] : [];
        $nextCursor = $start;

        for ($index = $start; $index < $end; $index++) {
            $file = (array) ($files[$index] ?? []);
            $relative = (string) ($file['relative_path'] ?? '');
            if (!empty($file['skip_unchanged'])) {
                $this->recordFileBatchEntry(0);
                $nextCursor = $index + 1;
                continue;
            }
            if (empty($file['existed'])) {
                // Restore jobs are overlays. Never remove a live file merely
                // because no snapshot exists for a policy-filtered path.
                $this->recordFileBatchEntry(0);
                $nextCursor = $index + 1;
                continue;
            }
            $target = $this->safeTarget((string) $job['site_root'], $relative);
            if ($target === '') {
                throw new \RuntimeException('A restore target is invalid.');
            }

            $stage = $stageRoot . '/' . $relative;
            $nextBytes = is_file($stage) ? max(0, (int) filesize($stage)) : 0;
            if ($this->fileBatchLimitReached($nextBytes)) {
                break;
            }
            $this->publishFile($stage, $target, max(0, (int) ($file['mode'] ?? 0)), (string) $job['site_root']);
            if (!hash_equals((string) $file['hash'], (string) hash_file('sha256', $target))) {
                throw new \RuntimeException('A published restore file failed integrity verification.');
            }
            $published[] = $relative;
            $this->recordFileBatchEntry($nextBytes);
            $nextCursor = $index + 1;
        }

        $job['published_paths'] = array_values(array_unique($published));
        return $nextCursor;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function swapDatabase(array &$job): void
    {
        $connection = $this->databaseConnection($job);
        $tableMap = isset($job['database']['table_map']) && is_array($job['database']['table_map'])
            ? $job['database']['table_map']
            : [];
        if ($tableMap === []) {
            $connection->close();
            throw new \RuntimeException('The staged database table map is missing.');
        }

        if ($this->databaseSwapAlreadyApplied($connection, $tableMap)) {
            $job['database_swapped'] = true;
            $job['phase'] = 'publish_sensitive_files';
            $job['cursor'] = $this->sensitiveFileOffset((array) ($job['files'] ?? []));
            $connection->close();
            return;
        }

        $renames = [];
        foreach ($tableMap as $live => $mapping) {
            $mapping = (array) $mapping;
            $stage = (string) ($mapping['stage'] ?? '');
            $old = (string) ($mapping['old'] ?? '');
            $replaced = (string) ($mapping['replaced'] ?? '');
            $backupPresent = !empty($mapping['backup_present']);
            if (
                !$this->validTableName((string) $live)
                || !$this->validTableName($old)
                || !$this->validTableName($replaced)
                || ($backupPresent && !$this->validTableName($stage))
                || (!empty($mapping['live_existed']) && !$this->tableExists($connection, $old))
                || $this->tableExists($connection, $replaced)
            ) {
                $connection->close();
                throw new \RuntimeException('The staged database swap plan is invalid.');
            }
            if (!empty($mapping['live_existed'])) {
                $renames[] = $this->quoteIdentifier((string) $live) . ' TO ' . $this->quoteIdentifier($replaced);
            }
            if ($backupPresent) {
                $renames[] = $this->quoteIdentifier($stage) . ' TO ' . $this->quoteIdentifier((string) $live);
            }
        }

        if ($renames === [] || !$connection->query('RENAME TABLE ' . implode(', ', $renames))) {
            $message = $connection->error;
            $connection->close();
            throw new \RuntimeException('The staged database could not be atomically published: ' . $message);
        }
        $connection->close();
        $job['database_swapped'] = true;
        $job['phase'] = 'publish_sensitive_files';
        $job['cursor'] = $this->sensitiveFileOffset((array) ($job['files'] ?? []));
    }

    /**
     * @param array<string,mixed> $job
     */
    private function runRollbackStep(array &$job, int $batchSize): void
    {
        $phase = (string) ($job['phase'] ?? 'rollback_files');
        if ($phase === 'rollback_database') {
            $this->rollbackDatabase($job);
            $job['phase'] = 'rollback_files';
            $job['cursor'] = 0;
            return;
        }
        if ($phase !== 'rollback_files') {
            throw new \RuntimeException('The isolated rollback entered an unknown phase.');
        }

        $published = array_reverse((array) ($job['published_paths'] ?? []));
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $limit = min(count($published), $cursor + max(1, min(self::FILE_BATCH, $batchSize)));
        $nextCursor = $cursor;
        $rescue = isset($job['rescue']) && is_array($job['rescue']) ? $job['rescue'] : [];
        $rescueRoot = $this->jobDirectory((string) $job['job_id']) . '/rescue/files';
        $unchanged = [];
        foreach ((array) ($job['files'] ?? []) as $file) {
            $file = is_array($file) ? $file : [];
            if (!empty($file['skip_unchanged'])) {
                $unchanged[(string) ($file['relative_path'] ?? '')] = true;
            }
        }

        for ($index = $cursor; $index < $limit; $index++) {
            $relative = (string) ($published[$index] ?? '');
            if (isset($unchanged[$relative])) {
                $this->recordFileBatchEntry(0);
                $nextCursor = $index + 1;
                continue;
            }
            $target = $this->safeTarget((string) $job['site_root'], $relative);
            $entry = isset($rescue[$relative]) && is_array($rescue[$relative]) ? $rescue[$relative] : [];
            if ($target === '') {
                throw new \RuntimeException('A rollback target is invalid.');
            }
            $source = $rescueRoot . '/' . $relative;
            $nextBytes = !empty($entry['existed']) && is_file($source)
                ? max(0, (int) filesize($source))
                : 0;
            if ($this->fileBatchLimitReached($nextBytes)) {
                break;
            }
            if (!empty($entry['existed'])) {
                $this->publishFile($source, $target, max(0, (int) ($entry['mode'] ?? 0)), (string) $job['site_root']);
                if (!hash_equals((string) ($entry['hash'] ?? ''), (string) hash_file('sha256', $target))) {
                    throw new \RuntimeException('A rolled-back file failed integrity verification.');
                }
            } elseif (is_file($target)) {
                @unlink($target);
            }
            $this->recordFileBatchEntry($nextBytes);
            $nextCursor = $index + 1;
        }

        $job['cursor'] = $nextCursor;
        if ($nextCursor >= count($published)) {
            $this->cleanupDatabaseArtifacts($job, false);
            $this->removeHealthProbe($job);
            $this->removeMaintenance($job);
            $job['status'] = 'rolled_back';
            $job['phase'] = 'rolled_back';
            $job['rolled_back_at'] = gmdate('c');
            $this->clearActiveJob((string) $job['job_id']);
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function rollbackDatabase(array &$job): void
    {
        if (empty($job['database_swapped'])) {
            return;
        }

        $connection = $this->databaseConnection($job);
        $tableMap = (array) ($job['database']['table_map'] ?? []);
        $renames = [];
        $failedTables = [];
        $alreadyRolledBack = 0;
        $pendingRollback = 0;
        foreach ($tableMap as $live => $mapping) {
            $mapping = (array) $mapping;
            $replaced = (string) ($mapping['replaced'] ?? '');
            $failed = (string) ($mapping['failed'] ?? '');
            $backupPresent = !empty($mapping['backup_present']);
            $liveExisted = !empty($mapping['live_existed']);
            $liveExists = $this->tableExists($connection, (string) $live);
            $old = (string) ($mapping['old'] ?? '');
            $oldExists = $this->tableExists($connection, $old);
            $replacedExists = $this->tableExists($connection, $replaced);
            $failedExists = $this->tableExists($connection, $failed);

            if ($backupPresent && $liveExisted) {
                if ($liveExists && !$replacedExists && $failedExists) {
                    $alreadyRolledBack++;
                    $failedTables[] = $failed;
                    continue;
                }
                if ($liveExists && !$replacedExists && !$failedExists && $oldExists) {
                    $pendingRollback++;
                    $renames[] = $this->quoteIdentifier((string) $live) . ' TO ' . $this->quoteIdentifier($failed);
                    $renames[] = $this->quoteIdentifier($old) . ' TO ' . $this->quoteIdentifier((string) $live);
                    $failedTables[] = $failed;
                    continue;
                }
                if ($liveExists && $replacedExists && !$failedExists) {
                    $pendingRollback++;
                    $renames[] = $this->quoteIdentifier((string) $live) . ' TO ' . $this->quoteIdentifier($failed);
                    $renames[] = $this->quoteIdentifier($replaced) . ' TO ' . $this->quoteIdentifier((string) $live);
                    $failedTables[] = $failed;
                    continue;
                }
            } elseif ($backupPresent) {
                if (!$liveExists && $failedExists) {
                    $alreadyRolledBack++;
                    $failedTables[] = $failed;
                    continue;
                }
                if ($liveExists && !$failedExists && !$replacedExists) {
                    $pendingRollback++;
                    $renames[] = $this->quoteIdentifier((string) $live) . ' TO ' . $this->quoteIdentifier($failed);
                    $failedTables[] = $failed;
                    continue;
                }
            } elseif ($liveExisted) {
                if ($liveExists && !$replacedExists) {
                    $alreadyRolledBack++;
                    continue;
                }
                if (!$liveExists && $replacedExists) {
                    $pendingRollback++;
                    $renames[] = $this->quoteIdentifier($replaced) . ' TO ' . $this->quoteIdentifier((string) $live);
                    continue;
                }
                if (!$liveExists && !$replacedExists && $oldExists) {
                    $pendingRollback++;
                    $renames[] = $this->quoteIdentifier($old) . ' TO ' . $this->quoteIdentifier((string) $live);
                    continue;
                }
            }

            $connection->close();
            throw new \RuntimeException('The rescued database tables are in an inconsistent rollback state.');
        }

        if ($alreadyRolledBack > 0 && $pendingRollback > 0) {
            $connection->close();
            throw new \RuntimeException('The rescued database tables are in an inconsistent rollback state.');
        }
        if ($renames !== [] && !$connection->query('RENAME TABLE ' . implode(', ', $renames))) {
            $message = $connection->error;
            $connection->close();
            throw new \RuntimeException('The rescued database could not be atomically restored: ' . $message);
        }
        $job['database']['failed_tables'] = $failedTables;
        $job['database_swapped'] = false;
        $connection->close();
    }

    /**
     * @param array<string,mixed> $job
     */
    private function installHealthProbe(array &$job): void
    {
        if ((string) ($job['health_token_hash'] ?? '') !== '') {
            return;
        }

        $token = bin2hex(random_bytes(24));
        $job['health_token'] = $token;
        $job['health_token_hash'] = hash_hmac('sha256', $token, $this->secret);
        $this->writeHealthAwareMaintenance($job, $token);
        $path = $this->healthProbePath($job);
        $siteRoot = (string) $job['site_root'];
        $source = "<?php\n"
            . "\$shieldxRestoreHealth = isset(\$_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH']) ? (string) \$_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH'] : '';\n"
            . "if (\$shieldxRestoreHealth === '' || !hash_equals('" . addslashes($token) . "', \$shieldxRestoreHealth)) {\n"
            . "    http_response_code(404);\n"
            . "    exit;\n"
            . "}\n"
            . "defined('WP_USE_THEMES') || define('WP_USE_THEMES', false);\n"
            . "\$shieldxRestoreBufferLevel = ob_get_level();\n"
            . "ob_start();\n"
            . "require __DIR__ . '/wp-load.php';\n"
            . "while (ob_get_level() > \$shieldxRestoreBufferLevel) {\n"
            . "    ob_end_clean();\n"
            . "}\n"
            . "if (function_exists('nocache_headers')) {\n"
            . "    nocache_headers();\n"
            . "}\n"
            . "header('X-ShieldX-Restore-Health: ' . \$shieldxRestoreHealth);\n"
            . "echo 'SHIELD-X restore health OK';\n";
        if (!$this->writeAtomic($path, $source, 0644, $siteRoot)) {
            throw new \RuntimeException('The isolated health-check file cannot be written safely.');
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function ensureMaintenance(array &$job): void
    {
        $path = (string) $job['site_root'] . '/.maintenance';
        if (is_file($path)) {
            if (!empty($job['maintenance_created']) && !$this->writeAtomic($path, $this->maintenanceSource($job), 0644, (string) $job['site_root'])) {
                throw new \RuntimeException('The isolated maintenance file cannot be renewed safely.');
            }

            return;
        }
        if (
            is_dir($path)
            || !$this->targetParentWritable($path)
            || !$this->writeAtomic($path, $this->maintenanceSource($job), 0644, (string) $job['site_root'])
        ) {
            throw new \RuntimeException('The isolated maintenance file cannot be written safely.');
        }
        $job['maintenance_created'] = true;
    }

    /**
     * Keep public traffic in maintenance mode while allowing WordPress
     * administration, login, and the authenticated health request to boot.
     *
     * @param array<string,mixed> $job
     */
    private function writeHealthAwareMaintenance(array $job, string $token): void
    {
        if (empty($job['maintenance_created']) || $token === '') {
            return;
        }

        $source = $this->maintenanceSource($job, $token);
        if (!$this->writeAtomic((string) $job['site_root'] . '/.maintenance', $source, 0644, (string) $job['site_root'])) {
            throw new \RuntimeException('The isolated maintenance file cannot be updated safely.');
        }
    }

    private function maintenanceTimestamp(): int
    {
        return time() + self::MAINTENANCE_LEASE_SECONDS;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function maintenanceSource(array $job, string $healthToken = ''): string
    {
        $jobId = preg_replace('/[^a-zA-Z0-9_-]/', '', (string) ($job['job_id'] ?? ''));
        $marker = '// SHIELD-X isolated restore: ' . (is_string($jobId) ? $jobId : '') . "\n";
        $requestGate = "\$shieldxRestoreRequestUri = isset(\$_SERVER['REQUEST_URI']) ? (string) \$_SERVER['REQUEST_URI'] : '/';\n"
            . "\$shieldxRestoreRequestPath = parse_url(\$shieldxRestoreRequestUri, PHP_URL_PATH);\n"
            . "\$shieldxRestoreRequestPath = is_string(\$shieldxRestoreRequestPath) ? \$shieldxRestoreRequestPath : '/';\n"
            . "\$shieldxRestoreAdminRequest = preg_match('#/(?:wp-admin(?:/|$)|wp-login\\.php$)#', \$shieldxRestoreRequestPath) === 1;\n";
        if ($healthToken === '') {
            return "<?php\n"
                . $marker
                . $requestGate
                . "if (!\$shieldxRestoreAdminRequest) {\n"
                . "    \$upgrading = " . $this->maintenanceTimestamp() . ";\n"
                . "}\n";
        }

        return "<?php\n"
            . $marker
            . $requestGate
            . "\$shieldxRestoreHealth = isset(\$_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH']) ? (string) \$_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH'] : '';\n"
            . "if (!\$shieldxRestoreAdminRequest && !hash_equals('" . addslashes($healthToken) . "', \$shieldxRestoreHealth)) {\n"
            . "    \$upgrading = " . $this->maintenanceTimestamp() . ";\n"
            . "}\n";
    }

    /**
     * @param array<string,mixed> $job
     */
    private function hasPublishedLiveChanges(array $job): bool
    {
        return !empty($job['database_swapped']) || !empty($job['published_paths']);
    }

    /**
     * @param array<string,mixed> $job
     */
    private function missingUnchangedFileCount(array $job): int
    {
        if ((string) ($job['status'] ?? '') !== 'rolled_back') {
            return 0;
        }

        $missing = 0;
        foreach ((array) ($job['files'] ?? []) as $file) {
            $file = is_array($file) ? $file : [];
            if (empty($file['skip_unchanged']) || empty($file['existed'])) {
                continue;
            }
            $relative = $this->safeRelativePath((string) ($file['relative_path'] ?? ''));
            $target = $this->safeTarget((string) ($job['site_root'] ?? ''), $relative);
            if ($relative !== '' && $target !== '' && !is_file($target) && !is_link($target)) {
                $missing++;
            }
        }

        return $missing;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function removeMaintenance(array $job): void
    {
        $path = (string) ($job['site_root'] ?? '') . '/.maintenance';
        if (!is_file($path)) {
            return;
        }

        $contents = @file_get_contents($path);
        $jobId = preg_replace('/[^a-zA-Z0-9_-]/', '', (string) ($job['job_id'] ?? ''));
        $marker = '// SHIELD-X isolated restore: ' . (is_string($jobId) ? $jobId : '');
        $ownedByMarker = is_string($contents) && $marker !== '// SHIELD-X isolated restore: '
            && strpos($contents, $marker) !== false;
        if (!empty($job['maintenance_created']) || $ownedByMarker) {
            @unlink($path);
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function removeHealthProbe(array $job): void
    {
        $path = $this->healthProbePath($job);
        if (is_file($path)) {
            @unlink($path);
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function cleanupDatabaseArtifacts(array $job, bool $successfulRestore): void
    {
        if (empty($job['database']['included'])) {
            return;
        }
        try {
            $connection = $this->databaseConnection($job);
        } catch (\Throwable $error) {
            return;
        }
        $tables = [];
        foreach ((array) ($job['database']['table_map'] ?? []) as $mapping) {
            $mapping = (array) $mapping;
            $tables[] = (string) ($mapping['stage'] ?? '');
            $tables[] = (string) ($mapping['old'] ?? '');
            $tables[] = (string) ($mapping['replaced'] ?? '');
            $tables[] = (string) ($mapping['failed'] ?? '');
        }
        if (!$successfulRestore) {
            $tables = array_merge($tables, (array) ($job['database']['failed_tables'] ?? []));
        }
        foreach (array_unique($tables) as $table) {
            if ($this->validTableName((string) $table)) {
                $connection->query('DROP TABLE IF EXISTS ' . $this->quoteIdentifier((string) $table));
            }
        }
        $connection->close();
    }

    /**
     * Restarts database staging when an active job was created by a Recovery
     * runtime that did not isolate foreign-key names and references. Only
     * temporary stage tables are removed; live and rescued tables are never
     * changed here.
     *
     * @param array<string,mixed> $job
     */
    private function resetLegacyDatabaseStage(array &$job): void
    {
        $database = isset($job['database']) && is_array($job['database']) ? $job['database'] : [];
        if (
            empty($database['included'])
            || (int) ($database['stage_schema_version'] ?? 0) >= self::DATABASE_STAGE_SCHEMA_VERSION
        ) {
            return;
        }
        if (!empty($job['database_swapped'])) {
            throw new \RuntimeException('A published database cannot restart temporary staging.');
        }

        $tableMap = isset($database['table_map']) && is_array($database['table_map'])
            ? $database['table_map']
            : [];
        if ($tableMap === []) {
            throw new \RuntimeException('The temporary database stage map is unavailable.');
        }

        $connection = $this->databaseConnection($job);
        try {
            if (!$connection->query('SET FOREIGN_KEY_CHECKS=0')) {
                throw new \RuntimeException('Temporary database relationships could not be suspended.');
            }
            foreach ($tableMap as $mapping) {
                $stage = (string) (((array) $mapping)['stage'] ?? '');
                if (!$this->validTableName($stage)) {
                    throw new \RuntimeException('The temporary database stage contains an invalid table name.');
                }
                if (!$connection->query('DROP TABLE IF EXISTS ' . $this->quoteIdentifier($stage))) {
                    throw new \RuntimeException('A legacy temporary database table could not be removed.');
                }
            }
        } finally {
            $connection->query('SET FOREIGN_KEY_CHECKS=1');
            $connection->close();
        }

        $job['database']['table_index'] = 0;
        $job['database']['row_offset'] = 0;
        $job['database']['page_index'] = 0;
        $job['database']['table_rows_written'] = 0;
        $job['database']['stage_schema_version'] = self::DATABASE_STAGE_SCHEMA_VERSION;
        $job['cursor'] = 0;
        $job['last_notice'] = 'Temporary database staging was refreshed for the current Recovery runtime.';
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function databasePayload(array $job): array
    {
        $path = (string) ($job['database']['backup_path'] ?? '');
        $backupId = (string) ($job['database']['backup_id'] ?? '');
        if (substr(strtolower($path), -4) === '.zip') {
            if (!class_exists('ZipArchive')) {
                throw new \RuntimeException('ZipArchive is required for isolated database restore.');
            }
            $zip = new \ZipArchive();
            if ($zip->open($path) !== true) {
                throw new \RuntimeException('The database backup archive could not be opened.');
            }
            $raw = $backupId !== '' ? $zip->getFromName($backupId . '.json') : false;
            if (!is_string($raw)) {
                for ($index = 0; $index < $zip->numFiles; $index++) {
                    $name = (string) $zip->getNameIndex($index);
                    if (substr(strtolower($name), -5) === '.json') {
                        $raw = $zip->getFromIndex($index);
                        break;
                    }
                }
            }
            $zip->close();
        } else {
            $raw = self::readTextFile($path, 0);
        }

        if (!is_string($raw) || $raw === '') {
            throw new \RuntimeException('The database backup payload is unavailable.');
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return [];
        }

        if ((string) ($decoded['format'] ?? '') === 'shieldx-db-json-v2') {
            // v2 keeps rows in authenticated archive parts. The staging loop
            // opens one page at a time through databasePageRows(); keeping the
            // manifest here avoids materialising the complete export.
            $decoded['tables'] = array_values(array_filter(
                (array) ($decoded['tables'] ?? []),
                function ($table): bool {
                    $name = is_array($table) ? (string) ($table['name'] ?? '') : '';

                    return !$this->isRecoveryArtifactTableName($name);
                }
            ));

            return $decoded;
        }

        $decoded['tables'] = array_values(array_filter(
            (array) ($decoded['tables'] ?? []),
            function ($table): bool {
                $name = is_array($table) ? (string) ($table['name'] ?? '') : '';

                return !$this->isRecoveryArtifactTableName($name);
            }
        ));

        return $decoded;
    }

    /**
     * Read and verify one v2 database page. Archive entries are constrained to
     * the exporter-owned parts/ namespace and the manifest's byte/hash fields
     * are checked before any row reaches the staging table.
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $page
     * @return array<int,array<string,mixed>>
     */
    private function databasePageRows(array $job, array $page): array
    {
        $path = (string) ($job['database']['backup_path'] ?? '');
        $name = (string) ($page['path'] ?? '');
        if ($path === '' || preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', $name) !== 1) {
            throw new \RuntimeException('The database backup page path is invalid.');
        }
        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            throw new \RuntimeException('The database backup archive could not be opened.');
        }
        $raw = $zip->getFromName($name);
        $zip->close();
        if (!is_string($raw) || $raw === '') {
            throw new \RuntimeException('A database backup page is unavailable.');
        }
        $expectedBytes = max(0, (int) ($page['bytes'] ?? 0));
        $expectedHash = strtolower((string) ($page['sha256'] ?? ''));
        if ($expectedBytes !== strlen($raw) || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || !hash_equals($expectedHash, hash('sha256', $raw))) {
            throw new \RuntimeException('A database backup page failed integrity verification.');
        }
        $rows = json_decode($raw, true);
        if (!is_array($rows) || (int) ($page['rows'] ?? -1) !== count($rows)) {
            throw new \RuntimeException('A database backup page row count does not match its manifest.');
        }
        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new \RuntimeException('The database backup contains an invalid row.');
            }
        }

        return array_values($rows);
    }

    /**
     * @param array<string,mixed> $job
     */
    private function databaseConnection(array $job): \mysqli
    {
        if (!class_exists('mysqli')) {
            throw new \RuntimeException('MySQLi is required for isolated database restore.');
        }
        $envelope = (string) ($job['database']['connection_envelope'] ?? '');
        $connection = $this->open($envelope);
        if (!is_array($connection)) {
            throw new \RuntimeException('Database recovery credentials could not be opened.');
        }

        [$host, $port, $socket] = $this->parseDatabaseHost((string) ($connection['host'] ?? 'localhost'));
        $mysqli = @new \mysqli(
            $host,
            (string) ($connection['user'] ?? ''),
            (string) ($connection['password'] ?? ''),
            (string) ($connection['name'] ?? ''),
            $port,
            $socket
        );
        if ($mysqli->connect_errno) {
            throw new \RuntimeException('The isolated restore could not connect to the database.');
        }
        $charset = preg_replace('/[^A-Za-z0-9_]/', '', (string) ($connection['charset'] ?? 'utf8mb4')) ?: 'utf8mb4';
        @$mysqli->set_charset($charset);
        $modeResult = @$mysqli->query('SELECT @@SESSION.sql_mode AS sql_mode');
        if (!($modeResult instanceof \mysqli_result)) {
            $mysqli->close();
            throw new \RuntimeException('The isolated restore could not inspect the database compatibility mode.');
        }
        $modeRow = $modeResult->fetch_assoc();
        $modeResult->free();
        $currentMode = is_array($modeRow) ? (string) ($modeRow['sql_mode'] ?? '') : '';
        $restoreMode = $this->restoreSqlMode($currentMode);
        if ($restoreMode !== $currentMode) {
            $escapedMode = $mysqli->real_escape_string($restoreMode);
            if (!@$mysqli->query("SET SESSION sql_mode = '" . $escapedMode . "'")) {
                $mysqli->close();
                throw new \RuntimeException('The isolated restore could not apply a database compatibility mode.');
            }
        }

        return $mysqli;
    }

    private function restoreSqlMode(string $mode): string
    {
        $incompatible = [
            'NO_ZERO_IN_DATE',
            'NO_ZERO_DATE',
            'ONLY_FULL_GROUP_BY',
            'STRICT_TRANS_TABLES',
            'STRICT_ALL_TABLES',
            'TRADITIONAL',
        ];
        $allowed = [];
        foreach (explode(',', strtoupper($mode)) as $entry) {
            $entry = trim($entry);
            if (
                $entry !== ''
                && preg_match('/^[A-Z0-9_]+$/', $entry) === 1
                && !in_array($entry, $incompatible, true)
            ) {
                $allowed[$entry] = $entry;
            }
        }

        return implode(',', array_values($allowed));
    }

    /**
     * @return array{0:string,1:int,2:?string}
     */
    private function parseDatabaseHost(string $value): array
    {
        $host = $value !== '' ? $value : 'localhost';
        $port = 3306;
        $socket = null;
        if (preg_match('/^([^:]+):([0-9]+)$/', $host, $matches) === 1) {
            return [$matches[1], (int) $matches[2], null];
        }
        if (preg_match('/^([^:]+):(.+)$/', $host, $matches) === 1 && strpos($matches[2], '/') !== false) {
            return [$matches[1], 0, $matches[2]];
        }

        return [$host, $port, $socket];
    }

    /**
     * @param array<string,mixed> $value
     */
    private function seal(array $value): string
    {
        if (!function_exists('openssl_encrypt')) {
            return '';
        }
        $plain = json_encode($value, JSON_UNESCAPED_SLASHES);
        if (!is_string($plain)) {
            return '';
        }
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', hash('sha256', $this->secret, true), OPENSSL_RAW_DATA, $iv, $tag);
        if (!is_string($cipher) || $tag === '') {
            return '';
        }

        return base64_encode($iv . $tag . $cipher);
    }

    /**
     * @return array<string,mixed>|null
     */
    private function open(string $envelope): ?array
    {
        if (!function_exists('openssl_decrypt')) {
            return null;
        }
        $raw = base64_decode($envelope, true);
        if (!is_string($raw) || strlen($raw) < 29) {
            return null;
        }
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $cipher = substr($raw, 28);
        $plain = openssl_decrypt($cipher, 'aes-256-gcm', hash('sha256', $this->secret, true), OPENSSL_RAW_DATA, $iv, $tag);
        $decoded = is_string($plain) ? json_decode($plain, true) : null;

        return is_array($decoded) ? $decoded : null;
    }

    /**
     * @param array<int,array<string,mixed>> $files
     * @return array<int,array<string,mixed>>
     */
    private function orderedFiles(array $files): array
    {
        $ordered = [];
        foreach ($files as $file) {
            if (!is_array($file)) {
                continue;
            }
            $relative = $this->safeRelativePath((string) ($file['relative_path'] ?? ''));
            if ($relative === '' || $this->isRuntimePath($relative)) {
                continue;
            }
            $file['relative_path'] = $relative;
            $file['priority'] = $this->restorePriority($relative);
            $ordered[] = $file;
        }
        usort($ordered, static function (array $left, array $right): int {
            $priority = ((int) ($left['priority'] ?? 0)) <=> ((int) ($right['priority'] ?? 0));

            return $priority !== 0 ? $priority : strcmp((string) ($left['relative_path'] ?? ''), (string) ($right['relative_path'] ?? ''));
        });

        return $ordered;
    }

    private function restorePriority(string $relative): int
    {
        if (in_array($relative, ['.htaccess', '.user.ini', 'php.ini'], true)) {
            return 50;
        }
        if ($relative === 'wp-config.php') {
            return 40;
        }
        if (
            strpos($relative, 'wp-content/plugins/xerotact-shield-x-security/') === 0
            || strpos($relative, 'wp-content/mu-plugins/shieldx-recovery') === 0
        ) {
            return 30;
        }
        if (strpos($relative, 'wp-content/plugins/') === 0 || strpos($relative, 'wp-content/themes/') === 0) {
            return 20;
        }

        return 10;
    }

    /**
     * @param array<int,array<string,mixed>> $files
     */
    private function sensitiveFileOffset(array $files): int
    {
        foreach ($files as $index => $file) {
            if (is_array($file) && (int) ($file['priority'] ?? 0) >= 20) {
                return (int) $index;
            }
        }

        return count($files);
    }

    private function isRuntimePath(string $relative): bool
    {
        return $relative === 'wp-content/shieldx-recovery-gateway.php'
            || $relative === 'wp-content/mu-plugins/shieldx-restore-health.php';
    }

    private function safeRelativePath(string $path): string
    {
        $path = trim(str_replace('\\', '/', $path), '/');
        if (
            $path === ''
            || strpos($path, "\0") !== false
            || preg_match('~(^|/)\.\.?(/|$)~', $path) === 1
            || preg_match('~^[A-Za-z]:~', $path) === 1
        ) {
            return '';
        }

        return $path;
    }

    private function safeTarget(string $root, string $relative): string
    {
        $relative = $this->safeRelativePath($relative);
        $root = rtrim(str_replace('\\', '/', $root), '/');
        if ($relative === '' || $root === '') {
            return '';
        }

        $target = $root . '/' . $relative;
        $parent = dirname($target);
        $existing = $parent;
        while (!is_dir($existing) && dirname($existing) !== $existing) {
            $existing = dirname($existing);
        }
        $rootReal = realpath($root);
        $existingReal = realpath($existing);
        if (!is_string($rootReal) || !is_string($existingReal)) {
            return '';
        }
        $rootReal = rtrim(str_replace('\\', '/', $rootReal), '/');
        $existingReal = rtrim(str_replace('\\', '/', $existingReal), '/');
        if ($existingReal !== $rootReal && strpos($existingReal . '/', $rootReal . '/') !== 0) {
            return '';
        }
        if ($this->pathContainsSymlink($root, $existingReal)) {
            return '';
        }

        return $target;
    }

    private function targetParentWritable(string $target): bool
    {
        $parent = dirname($target);
        while (!file_exists($parent) && !is_link($parent) && dirname($parent) !== $parent) {
            $parent = dirname($parent);
        }

        return is_dir($parent) && !is_link($parent) && is_writable($parent);
    }

    private function safeSource(string $path): string
    {
        $path = str_replace('\\', '/', trim($path));
        if ($path === '' || strpos($path, "\0") !== false || is_link($path)) {
            return '';
        }
        $real = realpath($path);

        return is_string($real) && is_file($real) ? str_replace('\\', '/', $real) : '';
    }

    private function pathContainsSymlink(string $root, string $path): bool
    {
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $path = rtrim(str_replace('\\', '/', $path), '/');
        if ($root === '' || $path === '' || ($path !== $root && strpos($path . '/', $root . '/') !== 0)) {
            return true;
        }
        $relative = trim(substr($path, strlen($root)), '/');
        $cursor = $root;
        foreach ($relative === '' ? [] : explode('/', $relative) as $part) {
            $cursor .= '/' . $part;
            if (is_link($cursor)) {
                return true;
            }
        }

        return false;
    }

    private function copyFile(string $source, string $target): void
    {
        if (!is_file($source) || !is_readable($source)) {
            throw new \RuntimeException('A restore source file is unavailable.');
        }
        $this->ensureDirectory(dirname($target), 0700);
        $temporary = tempnam(dirname($target), '.shieldx-copy-');
        if (!is_string($temporary) || !copy($source, $temporary) || !rename($temporary, $target)) {
            if (is_string($temporary) && is_file($temporary)) {
                @unlink($temporary);
            }
            throw new \RuntimeException('A recovery file could not be copied atomically.');
        }
        @chmod($target, 0600);
    }

    private function publishFile(string $source, string $target, int $mode, string $siteRoot): void
    {
        if (is_link($target)) {
            throw new \RuntimeException('A restore target is a symbolic link.');
        }
        if ($mode <= 0) {
            $mode = is_file($target) ? ((int) @fileperms($target) & 0777) : 0644;
        }
        $this->ensureDirectory(dirname($target), 0755, $siteRoot);
        $temporary = tempnam(dirname($target), 'shieldx-restore-');
        if (!is_string($temporary) || !copy($source, $temporary)) {
            if (is_string($temporary) && is_file($temporary)) {
                @unlink($temporary);
            }
            throw new \RuntimeException('A restored file could not be staged beside its target.');
        }
        if ($mode > 0) {
            $this->chmodWithinSiteRoot($temporary, $mode & 0777, $siteRoot);
        }
        if (!rename($temporary, $target)) {
            @unlink($temporary);
            throw new \RuntimeException('A restored file could not be published atomically.');
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function moveToTrash(array $job, string $relative, string $target): void
    {
        $trash = $this->jobDirectory((string) $job['job_id']) . '/trash/' . $relative;
        $this->ensureDirectory(dirname($trash), 0700);
        if (@rename($target, $trash)) {
            return;
        }
        $this->copyFile($target, $trash);
        if (!@unlink($target)) {
            throw new \RuntimeException('A deleted restore target could not be moved into rescue storage.');
        }
    }

    /**
     * @param array<string,array<string,mixed>> $tableMap
     */
    private function stageCreateSql(string $createSql, string $stage, array $tableMap = []): string
    {
        $createSql = trim($createSql);
        $tablePattern = '/^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(`[^`]+`|[A-Za-z0-9_]+)/i';
        if ($createSql === '' || preg_match($tablePattern, $createSql, $tableMatch) !== 1) {
            return '';
        }
        $live = trim((string) ($tableMatch[1] ?? ''), '`');
        if ($live === '') {
            return '';
        }

        $stagedSql = (string) preg_replace(
            $tablePattern,
            'CREATE TABLE ' . $this->quoteIdentifier($stage),
            $createSql,
            1
        );

        // InnoDB foreign-key constraint names must be unique across the whole
        // database, not only within a table. The live table still exists while
        // its replacement is staged, so copying SHOW CREATE TABLE verbatim
        // would collide with every explicitly named foreign key. Give each
        // staged constraint a deterministic, schema-safe name before CREATE.
        $constraintIndex = 0;
        $rewritten = preg_replace_callback(
            '/\bCONSTRAINT\s+(`(?:``|[^`])+`|[A-Za-z0-9_$]+)\s+FOREIGN\s+KEY\b/i',
            function (array $matches) use ($stage, &$constraintIndex): string {
                $constraintIndex++;
                $constraintName = 'sxrfk_' . substr(
                    hash('sha256', $stage . '|' . (string) ($matches[1] ?? '') . '|' . $constraintIndex),
                    0,
                    32
                );

                return 'CONSTRAINT ' . $this->quoteIdentifier($constraintName) . ' FOREIGN KEY';
            },
            $stagedSql
        );

        if (!is_string($rewritten)) {
            return '';
        }

        // Point foreign keys at the staged table set. If they remained bound
        // to live tables, MySQL would follow those tables when the atomic
        // RENAME occurs and the restored schema could reference the rescued
        // pre-restore tables instead of the newly restored tables.
        $stageTargets = [$live => $stage];
        foreach ($tableMap as $tableName => $mapping) {
            $mapping = (array) $mapping;
            $mappedStage = (string) ($mapping['stage'] ?? '');
            if (!empty($mapping['backup_present']) && $mappedStage !== '') {
                $stageTargets[(string) $tableName] = $mappedStage;
            }
        }
        $rewritten = preg_replace_callback(
            '/\bREFERENCES\s+(`(?:``|[^`])+`|[A-Za-z0-9_$]+)(?=\s*\()/i',
            function (array $matches) use ($stageTargets): string {
                $reference = trim((string) ($matches[1] ?? ''), '`');
                if (!isset($stageTargets[$reference])) {
                    return (string) ($matches[0] ?? '');
                }

                return 'REFERENCES ' . $this->quoteIdentifier((string) $stageTargets[$reference]);
            },
            $rewritten
        );

        return is_string($rewritten) ? $rewritten : '';
    }

    private function databaseBatchProcessingSeconds(): float
    {
        $runtimeLimit = (int) ini_get('max_execution_time');
        if ($runtimeLimit < 1) {
            return self::DATABASE_BATCH_TARGET_SECONDS;
        }

        return max(1.0, min(self::DATABASE_BATCH_TARGET_SECONDS, (float) $runtimeLimit - 1.0));
    }

    /**
     * @param array<string,mixed> $database
     */
    private function databaseAdaptiveBatchSize(array $database): int
    {
        $stored = max(0, (int) ($database['adaptive_batch_size'] ?? 0));

        return $stored < self::DATABASE_ROW_BATCH_MIN
            ? self::DATABASE_ROW_BATCH_MIN
            : min(self::DATABASE_ROW_BATCH_MAX, $stored);
    }

    private function nextDatabaseAdaptiveBatchSize(int $current, int $rows, int $bytes, float $elapsedSeconds): int
    {
        $current = max(self::DATABASE_ROW_BATCH_MIN, min(self::DATABASE_ROW_BATCH_MAX, $current));
        if ($rows < 1) {
            return $current;
        }

        $memoryLimit = $this->phpIniBytes((string) ini_get('memory_limit'));
        $lowMemory = $memoryLimit > 0 && memory_get_usage(true) >= (int) floor($memoryLimit * self::FILE_BATCH_MEMORY_RATIO);
        if ($bytes >= self::DATABASE_ROW_BATCH_BYTES || $elapsedSeconds >= 1.5 || $lowMemory) {
            return max(self::DATABASE_ROW_BATCH_MIN, (int) floor($current / 2));
        }

        if ($rows >= $current && $bytes <= 1048576 && $elapsedSeconds <= 0.40) {
            return min(self::DATABASE_ROW_BATCH_MAX, $current + self::DATABASE_ROW_BATCH_MIN);
        }

        return $current;
    }

    /**
     * @param array<int,mixed> $tables
     */
    private function databasePayloadRowTotal(array $tables): int
    {
        $total = 0;
        foreach ($tables as $table) {
            if (is_array($table) && isset($table['rows']) && is_array($table['rows'])) {
                $total += count($table['rows']);
            }
        }

        return max(0, $total);
    }

    /**
     * @param array<int,mixed> $tables
     */
    private function databaseRowsProcessed(array $tables, int $tableIndex, int $rowOffset): int
    {
        $processed = 0;
        for ($index = 0; $index < $tableIndex; $index++) {
            $table = is_array($tables[$index] ?? null) ? $tables[$index] : [];
            $processed += isset($table['rows']) && is_array($table['rows'])
                ? count($table['rows'])
                : max(0, (int) ($table['rows_exported'] ?? 0));
        }

        return max(0, $processed + $rowOffset);
    }

    /**
     * @param array<string,mixed> $database
     */
    private function databaseEstimatedRemainingSeconds(array $database): int
    {
        $remaining = max(0, (int) ($database['rows_total'] ?? 0) - (int) ($database['rows_processed'] ?? 0));
        $rate = max(0.0, (float) ($database['rows_per_second'] ?? 0.0));

        return $remaining > 0 && $rate > 0.0 ? max(1, (int) ceil($remaining / $rate)) : 0;
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     */
    private function databaseRowsBytes(array $rows): int
    {
        $json = json_encode($rows, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return is_string($json) ? strlen($json) : 0;
    }

    private function stagedTableRowCount(\mysqli $connection, string $table): int
    {
        $countResult = $connection->query('SELECT COUNT(*) AS shieldx_count FROM ' . $this->quoteIdentifier($table));
        $countRow = $countResult instanceof \mysqli_result ? $countResult->fetch_assoc() : null;

        return is_array($countRow) ? (int) ($countRow['shieldx_count'] ?? -1) : -1;
    }

    /**
     * @param array<int,mixed> $rows
     */
    private function insertDatabaseRows(\mysqli $connection, string $table, array $rows): int
    {
        $inserted = 0;
        $pendingColumns = [];
        $pendingRows = [];
        $pendingBytes = 0;
        $flush = function () use ($connection, $table, &$pendingColumns, &$pendingRows, &$pendingBytes, &$inserted): void {
            if ($pendingRows === []) {
                return;
            }
            $sql = $this->insertRowsSql($connection, $table, $pendingColumns, $pendingRows);
            if ($sql === '' || !$connection->query($sql)) {
                throw new \RuntimeException('A staged database row could not be written: ' . $connection->error);
            }
            $inserted += count($pendingRows);
            $pendingColumns = [];
            $pendingRows = [];
            $pendingBytes = 0;
        };

        foreach ($rows as $row) {
            if (!is_array($row) || $row === []) {
                throw new \RuntimeException('The database backup contains an invalid row.');
            }
            $columns = array_values(array_map('strval', array_keys($row)));
            foreach ($columns as $column) {
                if (!$this->validTableName($column)) {
                    throw new \RuntimeException('The database backup contains an invalid row column.');
                }
            }
            $bytes = max(1, $this->databaseRowsBytes([$row]));
            if ($pendingRows !== [] && ($columns !== $pendingColumns || ($pendingBytes + $bytes) > self::DATABASE_ROW_BATCH_BYTES)) {
                $flush();
            }
            $pendingColumns = $columns;
            $pendingRows[] = $row;
            $pendingBytes += $bytes;
        }
        $flush();

        return $inserted;
    }

    /**
     * @param array<int,string> $columns
     * @param array<int,array<string,mixed>> $rows
     */
    private function insertRowsSql(\mysqli $connection, string $table, array $columns, array $rows): string
    {
        if (!$this->validTableName($table) || $columns === [] || $rows === []) {
            return '';
        }

        $quotedColumns = [];
        foreach ($columns as $column) {
            if (!$this->validTableName($column)) {
                return '';
            }
            $quotedColumns[] = $this->quoteIdentifier($column);
        }

        $valueGroups = [];
        foreach ($rows as $row) {
            $values = [];
            foreach ($columns as $column) {
                if (!array_key_exists($column, $row)) {
                    return '';
                }
                $value = $row[$column];
                $values[] = $value === null ? 'NULL' : "'" . $connection->real_escape_string((string) $value) . "'";
            }
            $valueGroups[] = '(' . implode(', ', $values) . ')';
        }

        return 'INSERT INTO ' . $this->quoteIdentifier($table)
            . ' (' . implode(', ', $quotedColumns) . ') VALUES ' . implode(', ', $valueGroups);
    }

    /**
     * @param array<string,mixed> $row
     */
    private function insertSql(\mysqli $connection, string $table, array $row): string
    {
        return $this->insertRowsSql($connection, $table, array_values(array_map('strval', array_keys($row))), [$row]);
    }

    /**
     * @param array<string,array<string,mixed>> $tableMap
     */
    private function databaseSwapAlreadyApplied(\mysqli $connection, array $tableMap): bool
    {
        foreach ($tableMap as $live => $mapping) {
            $mapping = (array) $mapping;
            $backupPresent = !empty($mapping['backup_present']);
            $liveExisted = !empty($mapping['live_existed']);
            if ($backupPresent && $this->tableExists($connection, (string) ($mapping['stage'] ?? ''))) {
                return false;
            }
            if ($backupPresent !== $this->tableExists($connection, (string) $live)) {
                return false;
            }
            if ($liveExisted && !$this->tableExists($connection, (string) ($mapping['replaced'] ?? ''))) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string,mixed> $job
     * @param array<string,mixed> $payload
     * @return array<string,array<string,mixed>>
     */
    private function databaseTableMap(array $job, array $payload, \mysqli $connection): array
    {
        $backupTables = [];
        foreach ((array) ($payload['tables'] ?? []) as $table) {
            $name = is_array($table) ? (string) ($table['name'] ?? '') : '';
            if ($this->isRecoveryArtifactTableName($name)) {
                continue;
            }
            if (!$this->validTableName($name) || isset($backupTables[$name])) {
                throw new \RuntimeException('The database backup contains an invalid or duplicate table name.');
            }
            $backupTables[$name] = true;
        }

        $liveTables = [];
        $exactTableSet = !empty($job['database']['exact_table_set']);
        foreach ($this->databaseTableNames($connection) as $name) {
            if ($this->isRecoveryArtifactTableName($name)) {
                continue;
            }
            if (!$exactTableSet && !isset($backupTables[$name])) {
                continue;
            }
            $liveTables[$name] = true;
        }
        $allTables = array_values(array_unique(array_merge(array_keys($backupTables), array_keys($liveTables))));
        sort($allTables);

        $map = [];
        foreach ($allTables as $live) {
            $suffix = substr(hash('sha256', (string) $job['job_id'] . '|' . $live), 0, 10);
            $map[$live] = [
                'stage' => $this->boundedTableName($live, '_sxrs_' . $suffix),
                'old' => $this->boundedTableName($live, '_sxro_' . $suffix),
                'replaced' => $this->boundedTableName($live, '_sxrp_' . $suffix),
                'failed' => $this->boundedTableName($live, '_sxrf_' . $suffix),
                'live_existed' => isset($liveTables[$live]),
                'backup_present' => isset($backupTables[$live]),
                'rescue_rows' => 0,
            ];
        }

        return $map;
    }

    private function isRecoveryArtifactTableName(string $name): bool
    {
        return preg_match('/_sxr[psolf]_[a-f0-9]{10}$/', $name) === 1;
    }

    /**
     * @return array<int,string>
     */
    private function databaseTableNames(\mysqli $connection): array
    {
        $result = $connection->query("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'");
        if (!$result instanceof \mysqli_result) {
            throw new \RuntimeException('The live database table list is unavailable.');
        }

        $tables = [];
        while ($row = $result->fetch_row()) {
            $name = (string) ($row[0] ?? '');
            if (!$this->validTableName($name)) {
                throw new \RuntimeException('The live database contains an unsupported table name.');
            }
            $tables[] = $name;
        }

        return $tables;
    }

    private function tableRowCount(\mysqli $connection, string $table): int
    {
        if (!$this->validTableName($table)) {
            return -1;
        }
        $result = $connection->query(
            'SELECT COUNT(*) AS shieldx_count FROM ' . $this->quoteIdentifier($table)
        );
        $row = $result instanceof \mysqli_result ? $result->fetch_assoc() : null;

        return is_array($row) ? (int) ($row['shieldx_count'] ?? -1) : -1;
    }

    private function tableExists(\mysqli $connection, string $table): bool
    {
        if (!$this->validTableName($table)) {
            return false;
        }
        $escaped = $connection->real_escape_string($table);
        $result = $connection->query(
            "SELECT 1 FROM information_schema.tables"
            . " WHERE table_schema = DATABASE() AND table_name = '" . $escaped . "'"
            . " AND table_type = 'BASE TABLE' LIMIT 1"
        );

        return $result instanceof \mysqli_result && $result->num_rows > 0;
    }

    private function validTableName(string $name): bool
    {
        return preg_match('/^[A-Za-z0-9_$-]{1,64}$/', $name) === 1;
    }

    private function boundedTableName(string $live, string $suffix): string
    {
        $length = max(1, 64 - strlen($suffix));

        return substr($live, 0, $length) . $suffix;
    }

    private function quoteIdentifier(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    /**
     * @param callable(array<string,mixed>):array<string,mixed> $callback
     * @return array<string,mixed>
     */
    private function withJobLock(string $jobId, callable $callback): array
    {
        $jobId = $this->safeJobId($jobId);
        if ($jobId === '') {
            return $this->result(false, 'The isolated restore job ID is invalid.');
        }
        $jobDirectory = $this->jobDirectory($jobId);
        $this->ensureDirectory($jobDirectory, 0700);
        $lock = @fopen($jobDirectory . '/job.lock', 'c+');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            return $this->result(false, 'Another restore batch is already running.');
        }

        try {
            $job = $this->readJob($jobId);
            if ($job === []) {
                return $this->result(false, 'The isolated restore job was not found.');
            }

            if (($this->targetedQuarantineInitialized() || !empty($job['targeted_quarantine_required']))
                && !in_array((string) ($job['status'] ?? ''), ['completed', 'rolled_back'], true)) {
                $job['targeted_quarantine_required'] = true;
                $this->protectTargetedReceipts($job);
                if (!$this->writeJob($job)) {
                    return $this->result(false, 'The recovery protection state could not be persisted.', $job);
                }
            }

            return $callback($job);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeJobOrFail(array $job): void
    {
        if (!$this->writeJob($job)) {
            throw new \RuntimeException('Restore progress could not be checkpointed.');
        }
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeJob(array $job): bool
    {
        $jobId = $this->safeJobId((string) ($job['job_id'] ?? ''));
        if ($jobId === '') {
            return false;
        }
        unset($job['hmac']);
        $job['updated_at'] = gmdate('c');
        $job['hmac'] = $this->jobHmac($job);
        $json = json_encode($job, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json) || (self::MAX_JOB_BYTES > 0 && strlen($json) > self::MAX_JOB_BYTES)) {
            return false;
        }

        $path = $this->jobDirectory($jobId) . '/job.json';
        if (!empty($job['targeted_quarantine_required'])) {
            if ($this->writeDurablePrivateFile($path, $json . "\n")) {
                return true;
            }
            // Emergency recovery must remain available even on hosts without fsync.
            $this->addTargetedWarning($job, 'Recovery backup protection could not be synchronized. Targeted restore points require manual review.');
            unset($job['hmac']);
            $job['hmac'] = $this->jobHmac($job);
            $json = json_encode($job, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
        return is_string($json) && $this->writeAtomic($path, $json . "\n", 0600);
    }

    /** @param array<string,mixed> $job */
    private function protectTargetedReceipts(array &$job): void
    {
        try {
            if (!class_exists(TargetedQuarantine::class, false)) {
                $source = __DIR__ . '/targeted-quarantine.php';
                if (!is_file($source)) {
                    $source = __DIR__ . '/targeted-quarantine.php.tpl';
                }
                if (!is_file($source) || is_link($source)) {
                    throw new \RuntimeException('Recovery quarantine helper is unavailable.');
                }
                require_once $source;
            }
            $documentRoot = (string) ($this->config['document_root'] ?? '');
            $siteRoot = (string) ($job['site_root'] ?? '');
            $guard = new TargetedQuarantine($this->vaultDir, $this->secret, $documentRoot, $siteRoot);
            if ($documentRoot !== '' && isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])
                && $_SERVER['DOCUMENT_ROOT'] !== '') {
                new TargetedQuarantine($this->vaultDir, $this->secret, $_SERVER['DOCUMENT_ROOT'], $siteRoot);
            }
            $marker = $this->jobDirectory((string) $job['job_id']) . '/targeted-quarantine-required';
            if (!$this->writeDurablePrivateFile($marker, "targeted-recovery-review-required\n")) {
                $this->addTargetedWarning($job, 'Recovery backup protection could not be synchronized. Targeted restore points require manual review.');
            }
            $guard->latch((string) $job['job_id']);
        } catch (\Throwable $error) {
            $this->addTargetedWarning($job, 'Recovery backup protection is unavailable. Targeted restore points require manual review before use.');
        }
    }

    private function addTargetedWarning(array &$job, string $warning): void
    {
        $current = (string) ($job['targeted_quarantine_warning'] ?? '');
        if (strpos($current, $warning) === false) {
            $job['targeted_quarantine_warning'] = substr(trim($current . ' ' . $warning), 0, 1000);
        }
    }

    private function targetedQuarantineInitialized(): bool
    {
        $marker = $this->vaultDir . '/.targeted-quarantine-initialized';
        return file_exists($marker) || is_link($marker);
    }

    private function writeDurablePrivateFile(string $path, string $contents): bool
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync') || is_link($path)) {
            return false;
        }
        $directory = dirname($path);
        $temporary = @tempnam($directory, '.shieldx-job-');
        if (!is_string($temporary) || !($handle = @fopen($temporary, 'wb'))) {
            return false;
        }
        $ok = false;
        try {
            $ok = @chmod($temporary, 0600) && fwrite($handle, $contents) === strlen($contents)
                && fflush($handle) && fsync($handle);
        } finally {
            fclose($handle);
        }
        if (!$ok || is_link($path) || !@rename($temporary, $path)) {
            @unlink($temporary);
            return false;
        }
        foreach ([$directory, dirname($directory), $this->vaultDir] as $parentPath) {
            $parent = @fopen($parentPath, 'r');
            if (!$parent) {
                return false;
            }
            try {
                if (!fsync($parent)) {
                    return false;
                }
            } finally {
                fclose($parent);
            }
        }
        return true;
    }

    /**
     * @return array<string,mixed>
     */
    private function readJob(string $jobId): array
    {
        $jobId = $this->safeJobId($jobId);
        if ($jobId === '') {
            return [];
        }
        $raw = self::readTextFile($this->jobDirectory($jobId) . '/job.json', 0);
        $job = $raw !== '' ? json_decode($raw, true) : null;
        if (!is_array($job) || (string) ($job['format'] ?? '') !== self::FORMAT) {
            return [];
        }
        $hmac = (string) ($job['hmac'] ?? '');
        if ($hmac === '' || !hash_equals($hmac, $this->jobHmac($job))) {
            return [];
        }

        return $job;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function jobHmac(array $job): string
    {
        unset($job['hmac']);
        $json = json_encode($this->canonicalize($job), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return hash_hmac('sha256', is_string($json) ? $json : '', $this->secret);
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function canonicalize($value)
    {
        if (!is_array($value)) {
            return $value;
        }
        $keys = array_keys($value);
        if ($keys !== [] && $keys !== range(0, count($value) - 1)) {
            ksort($value);
        }
        foreach ($value as $key => $item) {
            $value[$key] = $this->canonicalize($item);
        }

        return $value;
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function publicState(array $job): array
    {
        $filesTotal = count((array) ($job['files'] ?? []));
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $phase = (string) ($job['phase'] ?? '');
        $status = (string) ($job['status'] ?? '');
        $terminal = in_array($status, ['completed', 'rolled_back'], true);
        $canRollback = in_array($status, ['failed', 'running', 'awaiting_finalize'], true);
        $filesProcessed = min($filesTotal, $cursor);
        if ($status === 'awaiting_finalize' || $status === 'completed' || $phase === 'health') {
            $filesProcessed = $filesTotal;
        }
        $rescueAvailable = !$terminal && (!empty($job['rescue']) || !empty($job['database']['table_map']));
        $missingUnchanged = $this->missingUnchangedFileCount($job);
        $databaseState = empty($job['database']['included'])
            ? 'not_included'
            : (!empty($job['database_swapped'])
                ? 'swapped'
                : ($phase === 'rescue_database'
                    ? 'rescuing'
                    : ($phase === 'stage_database' ? 'staging' : 'pending')));
        $operatorAction = '';
        if ($status === 'failed') {
            $operatorAction = 'resume_or_rollback';
        } elseif ($status === 'awaiting_finalize') {
            $operatorAction = 'finalize';
        } elseif ($phase === 'health') {
            $operatorAction = 'validate_health';
        }

        $siteUrl = rtrim((string) ($job['site_url'] ?? ''), '/');
        $homeUrl = (string) ($job['home_url'] ?? '');
        if ($homeUrl === '') {
            $homeUrl = $siteUrl . '/';
        }
        $dashboardUrl = (string) ($job['dashboard_url'] ?? '');
        if ($dashboardUrl === '') {
            $dashboardUrl = $siteUrl . '/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points';
        }

        return [
            'ok' => !in_array($status, ['failed'], true),
            'job_id' => (string) ($job['job_id'] ?? ''),
            'restore_id' => (string) ($job['restore_id'] ?? ''),
            'status' => $status,
            'phase' => $phase,
            'files_processed' => $filesProcessed,
            'files_total' => $filesTotal,
            'files_published' => count((array) ($job['published_paths'] ?? [])),
            'files_publish_processed' => max(0, (int) ($job['publish_processed'] ?? 0)),
            'database_tables_processed' => max(0, (int) ($job['database']['table_index'] ?? 0)),
            'database_tables_total' => max(0, (int) ($job['database']['tables_total'] ?? 0)),
            'database_rows_processed' => max(0, (int) ($job['database']['rows_processed'] ?? 0)),
            'database_rows_total' => max(0, (int) ($job['database']['rows_total'] ?? 0)),
            'database_rows_per_second' => max(0.0, (float) ($job['database']['rows_per_second'] ?? 0.0)),
            'database_adaptive_batch_size' => max(0, (int) ($job['database']['adaptive_batch_size'] ?? 0)),
            'database_last_batch_rows' => max(0, (int) ($job['database']['last_batch_rows'] ?? 0)),
            'database_last_batch_bytes' => max(0, (int) ($job['database']['last_batch_bytes'] ?? 0)),
            'database_last_batch_elapsed_ms' => max(0, (int) ($job['database']['last_batch_elapsed_ms'] ?? 0)),
            'database_elapsed_ms' => max(0, (int) ($job['database']['elapsed_ms'] ?? 0)),
            'database_estimated_remaining_seconds' => max(0, (int) ($job['database']['estimated_remaining_seconds'] ?? 0)),
            'database_rescue_tables_processed' => max(0, (int) ($job['database']['rescue_index'] ?? 0)),
            'database_state' => $databaseState,
            'database_swapped' => !empty($job['database_swapped']),
            'rescue_available' => $rescueAvailable,
            'maintenance_active' => !empty($job['maintenance_created'])
                && is_file((string) ($job['site_root'] ?? '') . '/.maintenance'),
            'batches' => max(0, (int) ($job['batches'] ?? 0)),
            'retry_count' => max(0, (int) ($job['retry_count'] ?? 0)),
            'last_error' => $this->publicError((string) ($job['last_error'] ?? '')),
            'last_notice' => (string) ($job['last_notice'] ?? ''),
            'targeted_quarantine_warning' => (string) ($job['targeted_quarantine_warning'] ?? ''),
            'missing_unchanged_files' => $missingUnchanged,
            'can_repair_missing_unchanged' => $status === 'rolled_back' && $missingUnchanged > 0,
            'can_resume' => $status === 'failed',
            // An active restore can always be stopped. Before publication this
            // safely clears the Recovery-owned maintenance file and job lock;
            // after publication rollback restores the captured rescue state.
            'can_rollback' => $canRollback,
            'can_finalize' => $status === 'awaiting_finalize' && (string) ($job['health_verified_at'] ?? '') !== '',
            'health_required' => $phase === 'health',
            'health_url' => $this->healthProbeUrl($job),
            'site_url' => $siteUrl,
            'home_url' => $homeUrl,
            'dashboard_url' => $dashboardUrl,
            'operator_action' => $operatorAction,
            'updated_at' => (string) ($job['updated_at'] ?? ''),
        ];
    }

    private function browserExchangeBlocked(string $jobId): bool
    {
        $record = $this->browserExchangeRecord($jobId);

        return (int) ($record['window_started_at'] ?? 0) >= (time() - self::BROWSER_ATTEMPT_WINDOW)
            && (int) ($record['attempts'] ?? 0) >= self::BROWSER_ATTEMPT_LIMIT;
    }

    private function recordBrowserExchangeFailure(string $jobId): void
    {
        $record = $this->browserExchangeRecord($jobId);
        $started = (int) ($record['window_started_at'] ?? 0);
        if ($started < (time() - self::BROWSER_ATTEMPT_WINDOW)) {
            $started = time();
            $record['attempts'] = 0;
        }

        $record['window_started_at'] = $started > 0 ? $started : time();
        $record['attempts'] = max(0, (int) ($record['attempts'] ?? 0)) + 1;
        $encoded = json_encode($record, JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded) || !$this->writeAtomic($this->browserAttemptPath($jobId), $encoded . "\n", 0600)) {
            throw new \RuntimeException('The browser recovery rate limit could not be persisted.');
        }
    }

    /**
     * @return array<string,int>
     */
    private function browserExchangeRecord(string $jobId): array
    {
        $raw = self::readTextFile($this->browserAttemptPath($jobId), 1024);
        $record = $raw !== '' ? json_decode($raw, true) : [];

        return is_array($record) ? $record : [];
    }

    private function clearBrowserExchangeFailures(string $jobId): void
    {
        $path = $this->browserAttemptPath($jobId);
        if (is_file($path)) {
            @unlink($path);
        }
    }

    private function browserAttemptPath(string $jobId): string
    {
        return $this->jobDirectory($jobId) . '/browser-attempts.json';
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function result(bool $ok, string $message, array $job = []): array
    {
        $result = $job !== [] ? $this->publicState($job) : [
            'ok' => $ok,
            'job_id' => '',
            'status' => $ok ? 'idle' : 'failed',
            'phase' => '',
        ];
        $result['ok'] = $ok;
        $result['message'] = $message;

        return $result;
    }

    private function safeError(string $message): string
    {
        $message = trim((string) preg_replace('/\s+/', ' ', $message));

        return substr($message !== '' ? $message : 'The isolated restore step failed.', 0, 300);
    }

    private function publicError(string $message): string
    {
        $message = trim((string) preg_replace('/\s+/', ' ', $message));
        if (preg_match('/mysqli|mysql|sqlstate|constraint|duplicate entry|unknown (?:table|column)|\b(?:sql|database|query|syntax error)\b/i', $message) === 1) {
            return 'The isolated restore database step failed. Review the private Recovery log for details.';
        }

        return substr($message, 0, 300);
    }

    private function healthProbePath(array $job): string
    {
        return rtrim((string) $job['site_root'], '/\\') . '/' . $this->healthProbeBasename($job);
    }

    /**
     * @param array<string,mixed> $job
     */
    private function healthProbeUrl(array $job): string
    {
        return rtrim((string) ($job['site_url'] ?? ''), '/') . '/' . $this->healthProbeBasename($job);
    }

    /**
     * @param array<string,mixed> $job
     */
    private function healthProbeBasename(array $job): string
    {
        $jobId = $this->safeJobId((string) ($job['job_id'] ?? ''));

        return 'shieldx-restore-health-' . ($jobId !== '' ? $jobId : 'invalid') . '.php';
    }

    private function jobsDirectory(): string
    {
        return $this->vaultDir . '/jobs';
    }

    private function jobDirectory(string $jobId): string
    {
        return $this->jobsDirectory() . '/' . $this->safeJobId($jobId);
    }

    private function safeJobId(string $jobId): string
    {
        $jobId = trim(strtolower($jobId));

        return preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $jobId) === 1 ? $jobId : '';
    }

    private function activeJobId(): string
    {
        $value = trim(self::readTextFile($this->jobsDirectory() . '/.active', 256));

        return $this->safeJobId($value);
    }

    private function writeActiveJob(string $jobId): bool
    {
        return $this->writeAtomic($this->jobsDirectory() . '/.active', $jobId . "\n", 0600);
    }

    private function clearActiveJob(string $jobId): void
    {
        $path = $this->jobsDirectory() . '/.active';
        if ($this->activeJobId() === $this->safeJobId($jobId)) {
            @unlink($path);
        }
    }

    private function ensureDirectory(string $path, int $mode, string $siteRoot = ''): void
    {
        $existed = is_dir($path);
        if (!$existed && !mkdir($path, $mode, true) && !is_dir($path)) {
            throw new \RuntimeException('A private recovery directory could not be created.');
        }
        if ($siteRoot === '') {
            @chmod($path, $mode);
            return;
        }
        // Never rewrite permissions on an existing WordPress directory. The
        // restore owns file contents, not the host's directory policy.
        if (!$existed) {
            $this->chmodWithinSiteRoot($path, $mode, $siteRoot);
        }
    }

    private function writeAtomic(string $path, string $contents, int $mode, string $siteRoot = ''): bool
    {
        $this->ensureDirectory(dirname($path), 0700, $siteRoot);
        $temporary = tempnam(dirname($path), '.shieldx-write-');
        if (!is_string($temporary)) {
            return false;
        }
        if (file_put_contents($temporary, $contents, LOCK_EX) === false) {
            @unlink($temporary);
            return false;
        }
        if ($siteRoot === '') {
            @chmod($temporary, $mode);
        } else {
            $this->chmodWithinSiteRoot($temporary, $mode, $siteRoot);
        }
        if (!rename($temporary, $path)) {
            @unlink($temporary);
            return false;
        }
        if ($siteRoot === '') {
            @chmod($path, $mode);
        } else {
            $this->chmodWithinSiteRoot($path, $mode, $siteRoot);
        }

        return true;
    }

    private function chmodWithinSiteRoot(string $path, int $mode, string $siteRoot): bool
    {
        $root = realpath($siteRoot);
        $target = realpath($path);
        if (!is_string($root) || !is_string($target) || $mode <= 0) {
            return false;
        }

        $root = rtrim(str_replace('\\', '/', $root), '/');
        $target = rtrim(str_replace('\\', '/', $target), '/');
        if ($root === '' || $target === '' || $target === $root || strpos($target . '/', $root . '/') !== 0) {
            return false;
        }

        return @chmod($target, $mode);
    }

    private function normalizeAbsoluteDirectory(string $path): string
    {
        $real = realpath($path);

        return is_string($real) && is_dir($real) ? rtrim(str_replace('\\', '/', $real), '/') : '';
    }

    private function removePath(string $path): void
    {
        if (is_file($path) || is_link($path)) {
            @unlink($path);
            return;
        }
        if (!is_dir($path)) {
            return;
        }
        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item !== '.' && $item !== '..') {
                $this->removePath($path . '/' . $item);
            }
        }
        @rmdir($path);
    }

    /**
     * @return array<string,mixed>
     */
    private static function verifiedConfig(string $path, string $secret): array
    {
        $raw = self::readTextFile($path, 1048576);
        $document = $raw !== '' ? json_decode($raw, true) : null;
        if (!is_array($document) || !isset($document['payload']) || !is_array($document['payload'])) {
            return ['ok' => false, 'payload' => []];
        }
        $json = json_encode($document['payload'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $expected = hash_hmac('sha256', is_string($json) ? $json : '', $secret);
        $signature = (string) ($document['signature'] ?? '');

        return [
            'ok' => $signature !== '' && hash_equals($expected, $signature),
            'payload' => $document['payload'],
        ];
    }

    private static function readTextFile(string $path, int $maxBytes): string
    {
        if (!is_file($path) || !is_readable($path)) {
            return '';
        }
        $size = filesize($path);
        if (!is_int($size) || $size < 0 || ($maxBytes > 0 && $size > $maxBytes)) {
            return '';
        }
        $value = file_get_contents($path);

        return is_string($value) ? $value : '';
    }
}
