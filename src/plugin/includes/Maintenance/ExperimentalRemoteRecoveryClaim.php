<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Remote recovery claims are private receipts published atomically under a local file lock.

/** An administrator-bound checkpoint for rehydrating an active remote rate job. */
final class ExperimentalRemoteRecoveryClaim
{
    private const MAX_CLAIM_BYTES = 65536;
    private $storage;
    private $fence;
    private $journal;
    private $key;
    private $guard;
    private $driveFactory;

    public function __construct(FileStorage $storage, TargetedMutationFence $fence, TargetedOptionJournal $journal,
        string $key, ?callable $guard = null, ?callable $driveFactory = null)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true
            || !defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') || SHIELDX_EXPERIMENTAL_TARGETED_DRIVE !== true
            || $key === '' || !CryptoBox::isAvailable() || !function_exists('fsync')) {
            throw new \RuntimeException('Remote recovery claims are unavailable.');
        }
        $this->storage = $storage;
        $this->fence = $fence;
        $this->journal = $journal;
        $this->key = $key;
        $this->guard = $guard ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        $this->driveFactory = $driveFactory ?: [ExperimentalTargetedDriveFactory::class, 'recovery'];
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), TargetedMutationFence::fromWordPress(),
            TargetedOptionJournal::fromWordPress(), (string) wp_salt('auth'));
    }

    /** The caller must have verified an administrator capability, nonce and explicit confirmation. */
    public function begin(string $receiptId, int $userId, bool $takeOver = false): void
    {
        if ($userId < 1 || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $receiptId) !== 1) {
            throw new \InvalidArgumentException('The remote recovery claim is invalid.');
        }
        $snapshot = $this->activeFence();
        $this->locked($snapshot['active_job_id'], function (string $dir, string $name) use ($snapshot, $receiptId, $userId, $takeOver): void {
            ($this->guard)(function () use ($dir, $name, $snapshot, $receiptId, $userId, $takeOver): void {
                $this->assertActive($snapshot);
                $path = $dir . '/' . $name;
                if (file_exists($path) || is_link($path)) {
                    $state = $this->read($path, $snapshot['active_job_id']);
                    if ($state['fence'] !== $this->fenceIdentity($snapshot)
                        || (($state['user_id'] !== $userId || $state['receipt_id'] !== $receiptId) && !$takeOver)
                        || ($state['receipt_id'] !== $receiptId && ($state['phase'] !== 'active' || $state['transfer_id'] !== ''))) {
                        throw new \RuntimeException('A different administrator or receipt owns the recovery claim.');
                    }
                    if ($state['user_id'] !== $userId || $state['receipt_id'] !== $receiptId) {
                        if (count($state['events']) >= 100) { throw new \RuntimeException('The recovery claim audit is full.'); }
                        $state['events'][] = ['from_user' => $state['user_id'], 'to_user' => $userId,
                            'from_receipt' => $state['receipt_id'], 'to_receipt' => $receiptId, 'at' => gmdate('c')];
                        $state['user_id'] = $userId;
                        $state['receipt_id'] = $receiptId;
                        $this->write($dir, $name, $snapshot['active_job_id'], $state);
                    }
                    return;
                }
                $this->write($dir, $name, $snapshot['active_job_id'], [
                    'format' => 'shieldx-remote-recovery-claim-v1', 'job_id' => $snapshot['active_job_id'],
                    'site' => $this->journal->siteIdentity(),
                    'fence' => $this->fenceIdentity($snapshot), 'receipt_id' => $receiptId, 'user_id' => $userId,
                    'original_user_id' => $userId, 'original_receipt_id' => $receiptId, 'events' => [],
                    'phase' => 'active', 'transfer_id' => '',
                ]);
            });
        });
    }

    public function isOwner(string $receiptId, int $userId): bool
    {
        try {
            $snapshot = $this->activeFence();
            return $this->locked($snapshot['active_job_id'], function (string $dir, string $name) use ($snapshot, $receiptId, $userId): bool {
                $state = $this->read($dir . '/' . $name, $snapshot['active_job_id']);
                $this->assertActive($snapshot);
                return $userId > 0 && $state['user_id'] === $userId && $state['receipt_id'] === $receiptId
                    && $state['fence'] === $this->fenceIdentity($snapshot);
            });
        } catch (\Throwable $error) {
            return false;
        }
    }

    /** Advance at most one remote transfer step; never release or resolve the active lease. */
    public function step(string $receiptId, int $userId): array
    {
        $snapshot = $this->activeFence();
        return $this->locked($snapshot['active_job_id'], function (string $dir, string $name) use ($snapshot, $receiptId, $userId): array {
                $state = $this->read($dir . '/' . $name, $snapshot['active_job_id']);
                if ($userId < 1 || $state['user_id'] !== $userId || $state['receipt_id'] !== $receiptId
                    || $state['fence'] !== $this->fenceIdentity($snapshot)) {
                    throw new \RuntimeException('The remote recovery claim does not belong to this administrator.');
                }
                $this->assertActive($snapshot);
                if ($state['phase'] === 'done') { return ['status' => 'completed', 'receipt_id' => $receiptId]; }
                $drive = ($this->driveFactory)();
                if (!$drive instanceof ExperimentalTargetedDrive) { throw new \RuntimeException('The remote recovery transport is unavailable.'); }
                // Finish an already-started transfer before inspecting the imported
                // receipts. A crash may have imported data before releasing its pin.
                if ($state['transfer_id'] !== '') {
                    $transfer = $drive->step($state['transfer_id']);
                    if (($transfer['status'] ?? '') === 'completed') {
                        $state['transfer_id'] = '';
                        if ($state['phase'] === 'active') { $state['phase'] = 'redo'; }
                    }
                    $this->write($dir, $name, $snapshot['active_job_id'], $state);
                    return ['status' => 'running', 'phase' => $state['phase']];
                }
                if ($state['phase'] === 'active') {
                    $start = static function () use ($drive, $receiptId): array { return $drive->startRecoveryDownload($receiptId); };
                } elseif ($state['phase'] === 'redo') {
                    $receipt = $this->journal->read($receiptId);
                    if (!isset($receipt['restore_redo'])) {
                        $state['phase'] = 'ancestors';
                        $this->write($dir, $name, $snapshot['active_job_id'], $state);
                        return ['status' => 'running', 'phase' => 'ancestors'];
                    }
                    try {
                        $this->journal->requireRestoreRedoPair($receiptId, true);
                        $state['phase'] = 'ancestors';
                        $this->write($dir, $name, $snapshot['active_job_id'], $state);
                        return ['status' => 'running', 'phase' => 'ancestors'];
                    } catch (\Throwable $error) {
                        $start = static function () use ($drive, $receiptId): array { return $drive->startPairedRedoRecoveryDownload($receiptId); };
                    }
                } elseif ($state['phase'] === 'ancestors') {
                    if ($this->journal->missingRemoteAncestor($receiptId) === []) {
                        ($this->guard)(function () use ($snapshot, $receiptId, $userId): void {
                            $this->assertActive($snapshot);
                            $this->journal->takeOverRemoteController($receiptId, $userId);
                        });
                        $state['phase'] = 'done';
                        $this->write($dir, $name, $snapshot['active_job_id'], $state);
                        return ['status' => 'completed', 'receipt_id' => $receiptId];
                    }
                    $start = static function () use ($drive, $receiptId): array { return $drive->startAncestorRecoveryDownload($receiptId); };
                } else {
                    throw new \RuntimeException('The remote recovery claim state is invalid.');
                }
                $transfer = $start();
                if (($transfer['status'] ?? '') === 'completed') {
                    if ($state['phase'] === 'active') { $state['phase'] = 'redo'; }
                } elseif (is_string($transfer['id'] ?? null) && $transfer['id'] !== '') {
                    $state['transfer_id'] = $transfer['id'];
                } else {
                    throw new \RuntimeException('The remote recovery transfer could not be started.');
                }
                $this->write($dir, $name, $snapshot['active_job_id'], $state);
                return ['status' => 'running', 'phase' => $state['phase']];
        });
    }

    private function activeFence(): array
    {
        $state = $this->fence->snapshot();
        if (($state['active_kind'] ?? '') !== 'guarded' || !empty($state['emergency_active'])
            || !is_string($state['active_job_id'] ?? null) || $state['active_job_id'] === '') {
            throw new \RuntimeException('No recoverable guarded job is active.');
        }
        return $state;
    }

    private function assertActive(array $expected): void
    {
        if ($this->activeFence() !== $expected) { throw new \RuntimeException('The active recovery job changed.'); }
    }

    private function fenceIdentity(array $state): array
    {
        return ['lineage' => $state['lineage'], 'epoch' => $state['epoch']];
    }

    private function locked(string $jobId, callable $operation)
    {
        $base = $this->storage->baseDir();
        PrivateStoragePath::assertOutsideServedRoot($base);
        $parent = $base . '/restore-points';
        $dir = $parent . '/remote-recovery-claims';
        if (is_link($parent) || is_link($dir) || !is_dir($parent)) { throw new \RuntimeException('Private recovery claim storage is unavailable.'); }
        if (!is_dir($dir)) {
            if (!@mkdir($dir, 0700) && !is_dir($dir)) { throw new \RuntimeException('Private recovery claim storage is unavailable.'); }
            $this->syncDirectory($parent);
        }
        $name = 'claim-' . hash_hmac('sha256', $jobId, $this->key) . '.enc';
        $lockPath = $dir . '/.lock-' . hash_hmac('sha256', $jobId, $this->key);
        if (is_link($dir) || is_link($lockPath)) { throw new \RuntimeException('The recovery claim lock is unavailable.'); }
        $lock = @fopen($lockPath, 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The recovery claim is busy.');
        }
        try {
            clearstatcache(true, $lockPath);
            $opened = fstat($lock);
            $named = @lstat($lockPath);
            if (!is_array($opened) || !is_array($named) || is_link($lockPath)
                || $opened['dev'] !== $named['dev'] || $opened['ino'] !== $named['ino']) {
                throw new \RuntimeException('The recovery claim lock changed.');
            }
            return $operation($dir, $name);
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    private function read(string $path, string $jobId): array
    {
        $size = !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > self::MAX_CLAIM_BYTES) { throw new \RuntimeException('The recovery claim is unavailable.'); }
        $encrypted = file_get_contents($path, false, null, 0, self::MAX_CLAIM_BYTES + 1);
        $plain = is_string($encrypted) && strlen($encrypted) === $size
            ? CryptoBox::reveal($encrypted, $this->key, 'remote-recovery-claim/' . $jobId) : '';
        $state = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($state) || ($state['format'] ?? '') !== 'shieldx-remote-recovery-claim-v1' || ($state['job_id'] ?? null) !== $jobId
            || ($state['site'] ?? null) !== $this->journal->siteIdentity()
            || !is_array($state['fence'] ?? null) || !is_string($state['receipt_id'] ?? null) || !is_int($state['user_id'] ?? null)
            || !is_int($state['original_user_id'] ?? null) || $state['original_user_id'] < 1
            || !is_string($state['original_receipt_id'] ?? null) || !is_array($state['events'] ?? null) || count($state['events']) > 100
            || !in_array(($state['phase'] ?? ''), ['active', 'redo', 'ancestors', 'done'], true) || !is_string($state['transfer_id'] ?? null)) {
            throw new \RuntimeException('The recovery claim failed authentication.');
        }
        $user = $state['original_user_id'];
        $receipt = $state['original_receipt_id'];
        foreach ($state['events'] as $event) {
            if (!is_array($event) || ($event['from_user'] ?? null) !== $user || ($event['from_receipt'] ?? null) !== $receipt
                || !is_int($event['to_user'] ?? null) || $event['to_user'] < 1 || !is_string($event['to_receipt'] ?? null)
                || !is_string($event['at'] ?? null)) { throw new \RuntimeException('The recovery claim audit is invalid.'); }
            $user = $event['to_user'];
            $receipt = $event['to_receipt'];
        }
        if ($user !== $state['user_id'] || $receipt !== $state['receipt_id']) { throw new \RuntimeException('The recovery claim audit is invalid.'); }
        return $state;
    }

    private function write(string $dir, string $name, string $jobId, array $state): void
    {
        $encrypted = CryptoBox::protect(serialize($state), $this->key, 'remote-recovery-claim/' . $jobId);
        if ($encrypted === '' || strlen($encrypted) > self::MAX_CLAIM_BYTES) { throw new \RuntimeException('The recovery claim could not be encrypted.'); }
        $temp = $dir . '/.tmp-' . bin2hex(random_bytes(16));
        $handle = @fopen($temp, 'x+b');
        if (!is_resource($handle)) { throw new \RuntimeException('The recovery claim could not be written.'); }
        try {
            if (!@chmod($temp, 0600) || fwrite($handle, $encrypted) !== strlen($encrypted) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('The recovery claim could not be synchronized.');
            }
        } catch (\Throwable $error) { fclose($handle); @unlink($temp); throw $error; }
        fclose($handle);
        if (!@rename($temp, $dir . '/' . $name)) { @unlink($temp); throw new \RuntimeException('The recovery claim could not be committed.'); }
        $this->syncDirectory($dir);
    }

    private function syncDirectory(string $dir): void
    {
        $handle = @fopen($dir, 'r');
        if (!is_resource($handle)) { throw new \RuntimeException('The recovery claim directory cannot be synchronized.'); }
        try { if (!fsync($handle)) { throw new \RuntimeException('The recovery claim directory cannot be synchronized.'); } }
        finally { fclose($handle); }
    }
}
