<?php

declare(strict_types=1);

namespace ShieldXRecovery;

use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\DatabaseDownloadPin;
use ShieldX\Storage\FileStorage;
use ShieldXRecoveryRuntime\IsolatedRestoreEngine;

defined('ABSPATH') || exit;

/**
 * Prepares WordPress-owned backup data, then hands destructive work to the
 * standalone Recovery runtime.
 */
final class IsolatedRestoreCoordinator
{
    /** @var RecoveryRepository */
    private $repository;

    /** @var RecoveryInstaller */
    private $installer;

    /** @var RestorePointManager */
    private $restorePoints;

    /** @var BackupStorageManager */
    private $backupStorage;

    public function __construct(
        RecoveryRepository $repository,
        RecoveryInstaller $installer,
        RestorePointManager $restorePoints,
        BackupStorageManager $backupStorage
    ) {
        $this->repository = $repository;
        $this->installer = $installer;
        $this->restorePoints = $restorePoints;
        $this->backupStorage = $backupStorage;
    }

    public static function fromWordPress(): self
    {
        return new self(
            RecoveryRepository::fromWordPress(),
            RecoveryInstaller::fromWordPress(),
            RestorePointManager::fromWordPress(),
            BackupStorageManager::fromWordPress()
        );
    }

    /**
     * @return array<string,mixed>
     */
    public function start(string $restoreId, int $userId, string $restoreSource = 'auto'): array
    {
        $runtime = $this->installer->ensureIsolatedRestoreRuntime();
        if (empty($runtime['ok'])) {
            return [
                'ok' => false,
                'message' => 'The isolated Recovery vault or controller is unavailable. No live files were changed.',
            ];
        }

        $archiveWarning = '';
        $archiveOwner = '';
        $prepare = function () use ($restoreId, $restoreSource, &$archiveWarning, &$archiveOwner): array {
            $local = $this->backupStorage->ensureRestorePointLocalFromSource($restoreId, $restoreSource, true);
            if (empty($local['ok'])) {
                return ['ok' => false, 'message' => (string) ($local['message'] ?? 'The restore point could not be prepared locally.')];
            }
            if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
                try {
                    $archiveOwner = $this->pinIsolatedDatabaseArchive($restoreId);
                } catch (\Throwable $error) {
                    $archiveWarning = 'Recovery could not protect its source database archive from cleanup. Review backups before deleting anything.';
                }
            }
            return $this->restorePoints->isolatedRestorePlan($restoreId, $archiveOwner);
        };
        $preparationWarning = '';
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            try {
                $prepared = TargetedMutationFence::withEmergencyPreparation($prepare);
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => 'The isolated restore could not prepare its source.',
                    'targeted_quarantine_warning' => 'Recovery preparation may not have completed its protection checks. Review targeted restore points before use.'];
            }
            $plan = $prepared['result'];
            $preparationWarning = (string) ($prepared['warning'] ?? '');
        } else {
            $plan = $prepare();
        }
        $preparationWarning = trim($preparationWarning . ' ' . $archiveWarning);
        if (empty($plan['ok'])) {
            if ($preparationWarning !== '') { $plan['targeted_quarantine_warning'] = $preparationWarning; }
            return $plan;
        }
        if (empty($plan['database']['included'])) {
            return [
                'ok' => false,
                'message' => 'A complete database backup is required for an isolated full restore.',
                'targeted_quarantine_warning' => $preparationWarning,
            ];
        }
        if ((string) ($plan['site_url'] ?? '') === '') {
            return [
                'ok' => false,
                'message' => 'The restored-site health URL is unavailable.',
                'targeted_quarantine_warning' => $preparationWarning,
            ];
        }
        if (!defined('DB_NAME') || !defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_HOST')) {
            return [
                'ok' => false,
                'message' => 'WordPress database connection settings are unavailable.',
                'targeted_quarantine_warning' => $preparationWarning,
            ];
        }

        $plan['started_by'] = max(0, $userId);
        $plan['home_url'] = function_exists('home_url')
            ? (string) home_url('/')
            : (string) $plan['site_url'];
        $plan['dashboard_url'] = function_exists('admin_url')
            ? (string) admin_url('admin.php?page=shield-x-backup#shieldx-restore-points')
            : rtrim((string) $plan['site_url'], '/') . '/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points';
        $plan['database']['connection'] = [
            'name' => (string) DB_NAME,
            'user' => (string) DB_USER,
            'password' => (string) DB_PASSWORD,
            'host' => (string) DB_HOST,
            'charset' => defined('DB_CHARSET') && (string) DB_CHARSET !== '' ? (string) DB_CHARSET : 'utf8mb4',
        ];
        $plan['database']['exact_table_set'] = true;
        $plan['targeted_quarantine_required'] = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')
            && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        $plan['targeted_quarantine_warning'] = $preparationWarning;
        $gatewayUrl = function_exists('content_url')
            ? (string) content_url('shieldx-recovery-gateway.php')
            : '';
        if ($gatewayUrl === '') {
            return [
                'ok' => false,
                'message' => 'The standalone Recovery gateway URL is unavailable.',
                'targeted_quarantine_warning' => $preparationWarning,
            ];
        }
        if (!$this->sameOrigin((string) $plan['site_url'], $gatewayUrl)) {
            return [
                'ok' => false,
                'message' => 'The standalone Recovery gateway must use the same origin as the restored WordPress site.',
                'targeted_quarantine_warning' => $preparationWarning,
            ];
        }

        try {
            $result = $this->engine()->start($plan);
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'message' => 'The isolated restore job could not be created. No live files were changed.',
                'targeted_quarantine_warning' => $preparationWarning,
            ];
        }
        if (empty($result['ok'])) {
            $activeJobId = (string) ($result['job_id'] ?? '');
            if (
                $activeJobId !== ''
                && (string) ($result['message'] ?? '') === 'Another isolated restore is already active.'
            ) {
                $controller = $this->openBrowserController($activeJobId);
                if ($preparationWarning !== '') { $controller['targeted_quarantine_warning'] = $preparationWarning; }
                return $controller;
            }

            if ($preparationWarning !== '') { $result['targeted_quarantine_warning'] = $preparationWarning; }
            return $result;
        }

        $result['gateway_url'] = $gatewayUrl;
        if ($preparationWarning !== '') {
            $result['targeted_quarantine_warning'] = trim((string) ($result['targeted_quarantine_warning'] ?? '') . ' ' . $preparationWarning);
        }

        return $result;
    }

    /** Retain the standalone gateway's database archive even after WordPress exits. */
    private function pinIsolatedDatabaseArchive(string $restoreId): string
    {
        $backupId = $this->restorePoints->isolatedDatabaseReference($restoreId);
        if ($backupId === '') { throw new \RuntimeException('The isolated database reference is unavailable.'); }
        $storage = FileStorage::fromWordPress();
        $owner = substr(hash('sha256', 'shieldx-isolated-recovery:' . $restoreId), 0, 32);
        DatabaseDownloadPin::withLock($storage, $backupId, function () use ($storage, $backupId, $restoreId, $owner): void {
            (new ArchivePinRegistry($storage, function_exists('wp_salt') ? (string) wp_salt('auth') : ''))->withExclusiveLock(
                function (ArchivePinRegistry $pins) use ($backupId, $restoreId, $owner): void {
                    if ($this->restorePoints->isolatedDatabaseReference($restoreId) !== $backupId) {
                        throw new \RuntimeException('The isolated database reference changed.');
                    }
                    $pins->pin($backupId, $owner, 'isolated_recovery');
                    $download = DatabaseDownloadPin::operationId($backupId);
                    if ($pins->hasPin($backupId, $download)) { $pins->release($backupId, $download); }
                }
            );
        });
        return $owner;
    }

    /**
     * Drive a restore to explicit completion for WP-CLI. A failure remains
     * resumable and is never rolled back automatically.
     *
     * @return array<string,mixed>
     */
    public function runToCompletion(string $jobId, int $batchSize = 1000): array
    {
        $engine = $this->engine();
        // Each engine step is independently bounded and checkpointed. Keep
        // driving the resumable job until it reaches a terminal state instead
        // of imposing a hidden total-iteration ceiling on large restores.
        while (true) {
            $state = $engine->status($jobId);
            $status = (string) ($state['status'] ?? '');
            $phase = (string) ($state['phase'] ?? '');
            if (empty($state['ok']) || $status === 'failed') {
                return $state;
            }
            if ($status === 'completed' || $status === 'rolled_back') {
                return $state;
            }
            if ($phase === 'health') {
                $state = $engine->runHealthCheck($jobId);
            } elseif ($status === 'awaiting_finalize') {
                $state = $engine->finalize($jobId);
            } else {
                $state = $engine->step($jobId, $batchSize);
            }
            if (empty($state['ok']) || (string) ($state['status'] ?? '') === 'failed') {
                return $state;
            }
        }

    }

    /**
     * @return array<string,mixed>
     */
    public function status(string $jobId): array
    {
        return $this->engine()->status($jobId);
    }

    /**
     * @return array<string,mixed>
     */
    public function openBrowserController(string $jobId): array
    {
        $gatewayUrl = function_exists('content_url')
            ? (string) content_url('shieldx-recovery-gateway.php')
            : '';
        $existing = $this->engine()->status($jobId);
        if ($gatewayUrl === '' || !$this->sameOrigin((string) ($existing['health_url'] ?? ''), $gatewayUrl)) {
            return [
                'ok' => false,
                'message' => 'The standalone Recovery gateway must use the same origin as the restored WordPress site.',
            ];
        }

        $result = $this->engine()->reissueBrowserToken($jobId);
        if (empty($result['ok'])) {
            return $result;
        }

        $result['gateway_url'] = $gatewayUrl;

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    public function resume(string $jobId): array
    {
        return $this->engine()->resume($jobId);
    }

    /**
     * @return array<string,mixed>
     */
    public function rollback(string $jobId): array
    {
        return $this->engine()->rollback($jobId);
    }

    /**
     * @return array<string,mixed>
     */
    public function finalize(string $jobId): array
    {
        return $this->engine()->finalize($jobId);
    }

    private function sameOrigin(string $siteUrl, string $gatewayUrl): bool
    {
        $site = function_exists('wp_parse_url') ? wp_parse_url($siteUrl) : parse_url($siteUrl);
        $gateway = function_exists('wp_parse_url') ? wp_parse_url($gatewayUrl) : parse_url($gatewayUrl);
        if (!is_array($site) || !is_array($gateway)) {
            return false;
        }

        $siteScheme = strtolower((string) ($site['scheme'] ?? ''));
        $gatewayScheme = strtolower((string) ($gateway['scheme'] ?? ''));
        $siteHost = strtolower(rtrim((string) ($site['host'] ?? ''), '.'));
        $gatewayHost = strtolower(rtrim((string) ($gateway['host'] ?? ''), '.'));
        if ($siteScheme === '' || $siteHost === '' || $gatewayScheme === '' || $gatewayHost === '') {
            return false;
        }

        $sitePort = isset($site['port']) ? (int) $site['port'] : ($siteScheme === 'https' ? 443 : 80);
        $gatewayPort = isset($gateway['port'])
            ? (int) $gateway['port']
            : ($gatewayScheme === 'https' ? 443 : 80);

        return $siteScheme === $gatewayScheme
            && $siteHost === $gatewayHost
            && $sitePort === $gatewayPort;
    }

    private function engine(): IsolatedRestoreEngine
    {
        if (!class_exists(IsolatedRestoreEngine::class, false)) {
            $source = defined('SHIELDX_RECOVERY_DIR')
                ? SHIELDX_RECOVERY_DIR . 'templates/bin/isolated-restore-engine.php.tpl'
                : dirname(__DIR__) . '/templates/bin/isolated-restore-engine.php.tpl';
            if (!is_readable($source)) {
                throw new \RuntimeException('The isolated Recovery engine is unavailable.');
            }
            require_once $source;
        }

        return IsolatedRestoreEngine::fromVault($this->repository->vaultDir());
    }
}
