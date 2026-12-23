<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Backup readers and cleanup coordinate through local flock handles and atomically publish private pins with owner-only permissions.

/** Durable archive pins protected by one storage-root process lock. */
final class ArchivePinRegistry
{
    private const FORMAT = 'shieldx-archive-pins-v1';
    private const MAX_BYTES = 8388608;
    private const PURPOSES = ['backup', 'restore', 'restore_point', 'remote_upload', 'remote_restore', 'setup', 'isolated_recovery'];

    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $key;
    /** @var resource|null */
    private $lock;
    /** @var string */
    private $directory = '';
    /** @var array<string,array<string,array{purpose:string,created_at:string}>> */
    private $pins = [];

    public function __construct(FileStorage $storage, string $key)
    {
        if ($key === '' || !CryptoBox::isAvailable()) {
            throw new \RuntimeException('Secure archive pin storage is unavailable.');
        }
        $this->storage = $storage;
        $this->key = $key;
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), function_exists('wp_salt') ? (string) wp_salt('auth') : '');
    }

    /**
     * The callback must finish using archives before this method releases the lock.
     * Long-running work must persist a pin before releasing the lock.
     *
     * @param callable(self):mixed $callback
     * @return mixed
     */
    public function withExclusiveLock(callable $callback)
    {
        if (is_resource($this->lock)) {
            throw new \RuntimeException('The archive pin lock is already held.');
        }
        $this->directory = $this->prepareDirectory();
        $lockPath = $this->directory . '/registry.lock';
        if (is_link($lockPath)) {
            throw new \RuntimeException('The archive pin lock is invalid.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Coordinates concurrent access to private recovery metadata.
        $handle = @fopen($lockPath, 'c+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The archive pin lock is unavailable.');
        }
        try {
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                throw new \RuntimeException('The archive pin registry is busy.');
            }
            $this->lock = $handle;
            $this->assertLock();
            $this->pins = $this->read();
            return $callback($this);
        } finally {
            $this->pins = [];
            $this->lock = null;
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /** Verify this exact locked registry belongs to the caller's private storage and site key. */
    public function assertLockedFor(FileStorage $storage, string $key): void
    {
        $this->assertLock();
        $expected = realpath($this->storage->baseDir());
        $actual = realpath($storage->baseDir());
        if (!is_string($expected) || !is_string($actual) || $expected !== $actual || $key === '' || !hash_equals($this->key, $key)) {
            throw new \RuntimeException('The held archive registry does not match this storage.');
        }
    }

    /** Persist a pin before publishing an archive reference or using the archive. */
    public function pin(string $archiveId, string $operationId, string $purpose): void
    {
        $this->assertLock();
        $this->validateArchive($archiveId);
        $this->validateOperation($operationId);
        if (!in_array($purpose, self::PURPOSES, true)) {
            throw new \InvalidArgumentException('The archive pin purpose is invalid.');
        }
        $existing = $this->pins[$archiveId][$operationId] ?? null;
        if (is_array($existing)) {
            if ($existing['purpose'] !== $purpose) {
                throw new \RuntimeException('The archive pin already belongs to a different purpose.');
            }
            return;
        }
        $pins = $this->pins;
        $pins[$archiveId][$operationId] = ['purpose' => $purpose, 'created_at' => gmdate('c')];
        $this->write($pins);
        $this->pins = $pins;
    }

    /** Release only after the owning operation has reached a verified terminal state. */
    public function release(string $archiveId, string $operationId): void
    {
        $this->assertLock();
        $this->validateArchive($archiveId);
        $this->validateOperation($operationId);
        if (!isset($this->pins[$archiveId][$operationId])) {
            throw new \RuntimeException('The archive pin was not found.');
        }
        $pins = $this->pins;
        unset($pins[$archiveId][$operationId]);
        if ($pins[$archiveId] === []) {
            unset($pins[$archiveId]);
        }
        $this->write($pins);
        $this->pins = $pins;
    }

    /** @return array<int,string> */
    public function pinnedArchiveIds(): array
    {
        $this->assertLock();
        $ids = array_keys($this->pins);
        sort($ids, SORT_STRING);
        return $ids;
    }

    /** Permit colocated authenticated catalogs to share this exact lock. */
    public function requireExclusiveLock(): void
    {
        $this->assertLock();
    }

    public function hasPin(string $archiveId, string $operationId): bool
    {
        $this->assertLock();
        $this->validateArchive($archiveId);
        $this->validateOperation($operationId);
        return isset($this->pins[$archiveId][$operationId]);
    }

    public function hasOtherPins(string $archiveId, string $operationId): bool
    {
        return $this->hasPinsOutside($archiveId, $operationId);
    }

    /** Automatic fallback can hold both pins until the verified manifest takes ownership. */
    public function setupDownloadBlocked(string $archiveId, string $restoreId): bool
    {
        $owner = SetupScopeRestore::setupArchivePinOwner($restoreId);
        $download = SetupDownloadPin::operationId($restoreId);
        if (!$this->hasPin($archiveId, $download) || $this->pins[$archiveId][$download]['purpose'] !== 'remote_restore') {
            return true;
        }
        $setup = ($this->pins[$archiveId][$owner]['purpose'] ?? '') === 'setup' ? $owner : '';
        return $this->hasPinsOutside($archiveId, $download, $setup);
    }

    private function hasPinsOutside(string $archiveId, string $operationId, string $setup = ''): bool
    {
        $this->assertLock();
        $this->validateArchive($archiveId);
        $this->validateOperation($operationId);
        foreach (array_keys($this->pins[$archiveId] ?? []) as $owner) {
            if ($owner !== $operationId && $owner !== $setup) {
                return true;
            }
        }
        return false;
    }

    private function prepareDirectory(): string
    {
        $base = $this->storage->baseDir();
        PrivateStoragePath::assertOutsideServedRoot($base);
        if ($base === '' || is_link($base) || !is_dir($base) || !is_writable($base)) {
            throw new \RuntimeException('Private archive storage is unavailable.');
        }
        $directory = rtrim($base, '/\\') . '/archive-pins';
        $initialized = rtrim($base, '/\\') . '/.archive-pins-initialized';
        if (is_link($directory) || is_link($initialized)) {
            throw new \RuntimeException('The archive pin directory is invalid.');
        }
        if (file_exists($initialized) && !is_dir($directory)) {
            throw new \RuntimeException('The archive pin directory is missing.');
        }
        if (!is_dir($directory)) {
            if (!@mkdir($directory, 0700) && !is_dir($directory)) {
                throw new \RuntimeException('The archive pin directory could not be created.');
            }
            $this->syncDirectory($base);
        }
        if (is_link($directory) || !is_readable($directory) || !is_writable($directory)) {
            throw new \RuntimeException('The archive pin directory is unavailable.');
        }
        return $directory;
    }

    private function assertLock(): void
    {
        if (!is_resource($this->lock) || $this->directory === '') {
            throw new \RuntimeException('The archive pin lock is required.');
        }
        $path = $this->directory . '/registry.lock';
        clearstatcache(true, $path);
        $pathStat = !is_link($path) ? @stat($path) : false;
        $handleStat = fstat($this->lock);
        if (!is_array($pathStat) || !is_array($handleStat)
            || (int) $pathStat['dev'] !== (int) $handleStat['dev'] || (int) $pathStat['ino'] !== (int) $handleStat['ino']) {
            throw new \RuntimeException('The archive pin lock changed unexpectedly.');
        }
    }

    /** @return array<string,array<string,array{purpose:string,created_at:string}>> */
    private function read(): array
    {
        $path = $this->directory . '/registry.enc';
        $initialized = rtrim($this->storage->baseDir(), '/\\') . '/.archive-pins-initialized';
        if (is_link($path) || is_link($initialized)) {
            throw new \RuntimeException('The archive pin registry is invalid.');
        }
        if (!is_file($path)) {
            if (file_exists($initialized)) {
                if (!$this->setupStoppedBeforeRegistry($initialized)) {
                    throw new \RuntimeException('The archive pin registry is missing.');
                }
                try {
                    $this->write([]);
                } catch (\Throwable $error) {
                    // The removed temporary file changed the folder. Keep this unfinished setup recognizable for the next try.
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_touch -- Date the private marker after the failed attempt.
                    @touch($initialized);
                    throw $error;
                }
                return [];
            }
            // Create the marker first: interruption during initialization must fail closed.
            $marker = @fopen($initialized, 'x+b');
            if (!$marker) {
                throw new \RuntimeException('The archive pin registry initialization could not be recorded.');
            }
            try {
                if (!@chmod($initialized, 0600) || fwrite($marker, self::FORMAT) !== strlen(self::FORMAT)
                    || !fflush($marker) || !BackupSync::available() || !BackupSync::sync($marker)) {
                    throw new \RuntimeException('The archive pin registry initialization could not be synchronized.');
                }
            } finally {
                fclose($marker);
            }
            $this->syncDirectory($this->storage->baseDir());
            $this->write([]);
            return [];
        }
        if (!is_file($initialized) || !is_readable($initialized) || @file_get_contents($initialized) !== self::FORMAT) {
            throw new \RuntimeException('The archive pin registry initialization is invalid.');
        }
        $size = @filesize($path);
        if (!is_int($size) || $size < 1 || $size > self::MAX_BYTES || !is_readable($path)) {
            throw new \RuntimeException('The archive pin registry cannot be read safely.');
        }
        $ciphertext = @file_get_contents($path);
        $plain = is_string($ciphertext) ? CryptoBox::reveal($ciphertext, $this->key, 'archive-pins/registry') : '';
        $data = $plain !== '' ? Json::decodeArrayRaw($plain, self::MAX_BYTES) : null;
        if (!is_array($data) || ($data['format'] ?? '') !== self::FORMAT || !isset($data['pins']) || !is_array($data['pins'])) {
            throw new \RuntimeException('The archive pin registry failed authentication.');
        }
        $this->validatePins($data['pins']);
        return $data['pins'];
    }

    /**
     * Earlier releases stopped here on PHP 7.4 and 8.0, after the marker and before any registry was written.
     * Writing or deleting a registry changes the folder, so a folder no newer than the marker never had one.
     */
    private function setupStoppedBeforeRegistry(string $initialized): bool
    {
        clearstatcache();
        $folder = @filemtime($this->directory);
        $marker = @filemtime($initialized);
        $entries = @scandir($this->directory);

        return is_int($folder) && is_int($marker) && $folder <= $marker
            && is_array($entries) && array_diff($entries, ['.', '..', 'registry.lock']) === []
            && @file_get_contents($initialized) === self::FORMAT;
    }

    /** @param array<string,array<string,array{purpose:string,created_at:string}>> $pins */
    private function write(array $pins): void
    {
        $this->assertLock();
        $this->validatePins($pins);
        $json = wp_json_encode(['format' => self::FORMAT, 'pins' => $pins]);
        $encrypted = is_string($json) ? CryptoBox::protect($json, $this->key, 'archive-pins/registry') : '';
        if ($encrypted === '' || strlen($encrypted) > self::MAX_BYTES) {
            throw new \RuntimeException('The archive pin registry could not be encrypted.');
        }
        $temp = $this->directory . '/.registry-' . bin2hex(random_bytes(16)) . '.tmp';
        $handle = @fopen($temp, 'xb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The archive pin registry could not be written.');
        }
        try {
            @chmod($temp, 0600);
            $written = fwrite($handle, $encrypted);
            if ($written !== strlen($encrypted) || !fflush($handle) || !BackupSync::available() || !BackupSync::sync($handle)) {
                throw new \RuntimeException('The archive pin registry could not be written completely.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($temp);
            throw $error;
        }
        fclose($handle);
        $this->assertLock();
        $target = $this->directory . '/registry.enc';
        if (is_link($target) || !@rename($temp, $target)) {
            @unlink($temp);
            throw new \RuntimeException('The archive pin registry could not be committed.');
        }
        $this->syncDirectory($this->directory);
    }

    private function syncDirectory(string $directory): void
    {
        $handle = @fopen($directory, 'r');
        if (!$handle) {
            throw new \RuntimeException('The archive pin directory cannot be synchronized.');
        }
        try {
            if (!BackupSync::available() || !@BackupSync::sync($handle)) {
                throw new \RuntimeException('The archive pin directory cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }

    /** @param array<string,mixed> $pins */
    private function validatePins(array $pins): void
    {
        foreach ($pins as $archiveId => $operations) {
            if (!is_string($archiveId) || !is_array($operations) || $operations === []) {
                throw new \RuntimeException('The archive pin registry is invalid.');
            }
            $this->validateArchive($archiveId);
            foreach ($operations as $operationId => $record) {
                if (!is_string($operationId) || !is_array($record) || count($record) !== 2
                    || !is_string($record['purpose'] ?? null) || !in_array($record['purpose'], self::PURPOSES, true)
                    || !is_string($record['created_at'] ?? null) || strtotime($record['created_at']) === false) {
                    throw new \RuntimeException('The archive pin registry is invalid.');
                }
                $this->validateOperation($operationId);
            }
        }
    }

    private function validateArchive(string $id): void
    {
        if (preg_match('/^(?:db|target)-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}$/D', $id, $m) !== 1
            || !checkdate((int) $m[2], (int) $m[3], (int) $m[1]) || (int) $m[4] > 23 || (int) $m[5] > 59 || (int) $m[6] > 59) {
            throw new \InvalidArgumentException('The database archive identifier is invalid.');
        }
    }

    private function validateOperation(string $id): void
    {
        if (preg_match('/^[a-f0-9]{32}$/D', $id) === 1) {
            return;
        }
        if (preg_match('/^(?:db|restore|target|job)-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}$/D', $id, $m) !== 1
            || !checkdate((int) $m[2], (int) $m[3], (int) $m[1]) || (int) $m[4] > 23 || (int) $m[5] > 59 || (int) $m[6] > 59) {
            throw new \InvalidArgumentException('The archive pin operation identifier is invalid.');
        }
    }
}
