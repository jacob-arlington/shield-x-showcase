<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Authenticated receipt inventory uses a local mutex and atomically persists its private catalog with explicit modes.

/** Separate, site-bound catalog for immutable encrypted option receipts. */
final class TargetedReceiptCatalog
{
    private const FORMAT = 'shieldx-targeted-catalog-v1';
    private const MAX_METADATA = 8388608;
    private const MAX_RECEIPT = 2097152;
    private const ACTIVE = ['prepared', 'writing', 'restore_writing', 'restoring', 'cleanup_writing', 'cleanup_pending'];
    private const TERMINAL = ['sealed', 'restored', 'aborted'];
    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $key;
    /** @var string */
    private $site;
    /** @var callable|null */
    private $verifyCopy;

    /** The verifier must independently confirm a second copy of the same generation and digest. */
    public function __construct(FileStorage $storage, string $key, string $site, ?callable $verifyCopy = null)
    {
        if ($key === '' || !CryptoBox::isAvailable() || preg_match('/^[a-f0-9]{64}$/D', $site) !== 1) {
            throw new \InvalidArgumentException('The targeted catalog identity is invalid.');
        }
        $this->storage = $storage;
        $this->key = $key;
        $this->site = $site;
        $this->verifyCopy = $verifyCopy;
    }

    /**
     * Publish the next immutable generation. A retry with identical bytes is idempotent.
     * @return array<string,mixed>
     */
    public function publish(string $id, int $expectedGeneration, string $receipt): array
    {
        $date = $this->validateId($id);
        if ($expectedGeneration < 0 || strlen($receipt) > self::MAX_RECEIPT) {
            throw new \InvalidArgumentException('The targeted receipt is invalid.');
        }
        $data = $this->decodeReceipt($id, $receipt);
        return $this->locked(function (string $directory, array $index) use ($id, $date, $expectedGeneration, $receipt, $data): array {
            $bucket = $this->readBucket($directory, $index, $date);
            $existing = $bucket[$id] ?? null;
            $generation = $data['generation'];
            $hash = hash('sha256', $receipt);
            if (is_array($existing) && (int) $existing['generation'] === $generation
                && empty($existing['tombstone']) && hash_equals((string) $existing['receipt_sha256'], $hash)
                && $existing['status'] === $data['status']) {
                return $existing;
            }
            if ((is_array($existing) && (!empty($existing['tombstone']) || (int) $existing['generation'] !== $expectedGeneration))
                || (!is_array($existing) && $expectedGeneration !== 0) || $generation <= $expectedGeneration) {
                throw new \RuntimeException('The targeted receipt generation is stale.');
            }
            $envelope = $this->encodeEnvelope($id, $generation, $receipt);
            $relative = 'receipt-' . $id . '-' . $generation . '.enc';
            $path = $directory . '/' . $relative;
            if (is_file($path) || is_link($path)) {
                $prior = $this->readEncrypted($path, $this->envelopeContext($id, $generation), self::MAX_RECEIPT * 3);
                if (($prior['receipt'] ?? '') !== base64_encode($receipt) || ($prior['id'] ?? '') !== $id || ($prior['generation'] ?? null) !== $generation) {
                    throw new \RuntimeException('The targeted receipt generation conflicts with a prior attempt.');
                }
            } else {
                $this->atomicWrite($path, $envelope);
            }
            $record = [
                'id' => $id, 'generation' => $generation, 'status' => $data['status'],
                'created_at' => $data['created_at'], 'reason' => $data['reason'],
                'receipt_sha256' => $hash, 'receipt_bytes' => strlen($receipt),
                'envelope' => $relative, 'tombstone' => false,
            ];
            $bucket[$id] = $record;
            $this->commitBucket($directory, $index, $date, $bucket);
            return $record;
        });
    }

    /** Mark a terminal receipt deleted only after an independent copy is verified; no bytes are deleted here. */
    public function tombstone(string $id, int $expectedGeneration): array
    {
        $date = $this->validateId($id);
        return $this->locked(function (string $directory, array $index) use ($id, $date, $expectedGeneration): array {
            $bucket = $this->readBucket($directory, $index, $date);
            $entry = $bucket[$id] ?? null;
            if (!is_array($entry) || !empty($entry['tombstone']) || (int) $entry['generation'] !== $expectedGeneration) {
                throw new \RuntimeException('The targeted receipt generation is stale.');
            }
            if (!in_array($entry['status'], self::TERMINAL, true)) {
                throw new \RuntimeException('A pending targeted receipt cannot be deleted.');
            }
            if ($this->verifyCopy === null || ($this->verifyCopy)($id, $expectedGeneration, $entry['receipt_sha256']) !== true) {
                throw new \RuntimeException('Another verified copy is required before catalog removal.');
            }
            $entry['generation']++;
            $entry['tombstone'] = true;
            $bucket[$id] = $entry;
            $this->commitBucket($directory, $index, $date, $bucket);
            return $entry;
        });
    }

    /** Record a remote tombstone after the caller has authenticated its full readback. */
    public function recordVerifiedRemoteTombstone(string $id, int $expectedGeneration, string $receiptHash, string $fileId): array
    {
        $date = $this->validateId($id);
        if ($expectedGeneration < 1 || $expectedGeneration === PHP_INT_MAX
            || preg_match('/^[a-f0-9]{64}$/D', $receiptHash) !== 1
            || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $fileId) !== 1) {
            throw new \InvalidArgumentException('The remote tombstone descriptor is invalid.');
        }
        return $this->locked(function (string $directory, array $index) use ($id, $date, $expectedGeneration, $receiptHash, $fileId): array {
            $bucket = $this->readBucket($directory, $index, $date);
            $entry = $bucket[$id] ?? null;
            if (is_array($entry) && !empty($entry['tombstone']) && $entry['generation'] === $expectedGeneration + 1
                && hash_equals($entry['receipt_sha256'], $receiptHash) && ($entry['remote_tombstone'] ?? null) === $fileId) {
                return $entry;
            }
            if (!is_array($entry) || !empty($entry['tombstone']) || $entry['generation'] !== $expectedGeneration
                || !in_array($entry['status'], self::TERMINAL, true) || !isset($entry['remote'])
                || !hash_equals($entry['receipt_sha256'], $receiptHash)) {
                throw new \RuntimeException('The targeted receipt is not eligible for remote tombstoning.');
            }
            $entry['generation']++;
            $entry['tombstone'] = true;
            $entry['remote_tombstone'] = $fileId;
            $bucket[$id] = $entry;
            $this->commitBucket($directory, $index, $date, $bucket);
            return $entry;
        });
    }

    /** @return array<string,mixed> */
    public function find(string $id): array
    {
        $date = $this->validateId($id);
        return $this->locked(function (string $directory, array $index) use ($id, $date): array {
            $bucket = $this->readBucket($directory, $index, $date);
            return isset($bucket[$id]) && is_array($bucket[$id]) ? $bucket[$id] : [];
        });
    }

    /**
     * Record an already downloaded-and-hashed remote object for the current generation.
     * The caller must independently verify the provider response before calling this method.
     * @param array<string,mixed> $copy
     * @return array<string,mixed>
     */
    public function recordVerifiedRemote(string $id, int $generation, array $copy): array
    {
        $date = $this->validateId($id);
        if (!is_string($copy['file_id'] ?? null) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $copy['file_id']) !== 1
            || !is_int($copy['bytes'] ?? null) || $copy['bytes'] < 1 || $copy['bytes'] > self::MAX_RECEIPT
            || !is_string($copy['sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $copy['sha256']) !== 1
            || (isset($copy['job_id']) && (!is_string($copy['job_id']) || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $copy['job_id']) !== 1
                || !is_string($copy['job_sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $copy['job_sha256']) !== 1))
            || (!isset($copy['job_id']) && isset($copy['job_sha256']))) {
            throw new \InvalidArgumentException('The verified remote receipt descriptor is invalid.');
        }
        return $this->locked(function (string $directory, array $index) use ($id, $date, $generation, $copy): array {
            $bucket = $this->readBucket($directory, $index, $date);
            $entry = $bucket[$id] ?? null;
            if (!is_array($entry) || !empty($entry['tombstone']) || $entry['generation'] !== $generation
                || $entry['receipt_bytes'] !== $copy['bytes'] || !hash_equals($entry['receipt_sha256'], $copy['sha256'])) {
                throw new \RuntimeException('The verified remote receipt does not match the current generation.');
            }
            if (isset($entry['remote']) && $entry['remote'] !== $copy) {
                throw new \RuntimeException('A different remote copy is already recorded for this generation.');
            }
            if (!isset($entry['remote'])) {
                $entry['remote'] = $copy;
                $bucket[$id] = $entry;
                $this->commitBucket($directory, $index, $date, $bucket);
            }
            return $entry;
        });
    }

    /** @return array<int,array<string,mixed>> */
    public function page(?string $before = null, int $limit = 50): array
    {
        if ($before !== null) {
            $this->validateId($before);
        }
        $limit = max(1, min(100, $limit));
        return $this->locked(function (string $directory, array $index) use ($before, $limit): array {
            $dates = array_keys($index['buckets']);
            rsort($dates, SORT_STRING);
            $result = [];
            foreach ($dates as $date) {
                if ($before !== null && strcmp((string) $date, substr($before, 7, 8)) > 0) {
                    continue;
                }
                $bucket = $this->readBucket($directory, $index, (string) $date);
                krsort($bucket, SORT_STRING);
                foreach ($bucket as $id => $entry) {
                    if (($before !== null && strcmp((string) $id, $before) >= 0) || !empty($entry['tombstone'])) {
                        continue;
                    }
                    $result[] = $entry;
                    if (count($result) >= $limit) {
                        return $result;
                    }
                }
            }
            return $result;
        });
    }

    /** Return an authenticated original receipt; a tombstone never deletes its encrypted bytes. */
    public function receipt(string $id, int $generation): string
    {
        $date = $this->validateId($id);
        return $this->locked(function (string $directory, array $index) use ($id, $date, $generation): string {
            $bucket = $this->readBucket($directory, $index, $date);
            $entry = $bucket[$id] ?? null;
            if (!is_array($entry) || !empty($entry['tombstone']) || (int) $entry['generation'] !== $generation) {
                throw new \RuntimeException('The targeted receipt generation is unavailable.');
            }
            $data = $this->readEncrypted($directory . '/' . $entry['envelope'], $this->envelopeContext($id, $generation), self::MAX_RECEIPT * 3);
            $receipt = isset($data['receipt']) && is_string($data['receipt']) ? base64_decode($data['receipt'], true) : false;
            if (!is_string($receipt) || ($data['id'] ?? '') !== $id || ($data['generation'] ?? null) !== $generation
                || strlen($receipt) !== (int) $entry['receipt_bytes'] || !hash_equals($entry['receipt_sha256'], hash('sha256', $receipt))) {
                throw new \RuntimeException('The targeted receipt failed integrity verification.');
            }
            $this->decodeReceipt($id, $receipt);
            return $receipt;
        });
    }

    /** @return array<string,mixed> */
    private function decodeReceipt(string $id, string $receipt): array
    {
        $plain = CryptoBox::reveal($receipt, $this->key, 'targeted-options/' . $id);
        $data = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($data) || ($data['format'] ?? '') !== 'shieldx-targeted-options-v1' || ($data['restore_id'] ?? '') !== $id
            || ($data['site'] ?? '') !== $this->site || !is_int($data['generation'] ?? null) || $data['generation'] < 1
            || !in_array(($data['status'] ?? ''), array_merge(self::ACTIVE, self::TERMINAL), true)
            || !is_string($data['created_at'] ?? null) || !is_string($data['reason'] ?? null) || !is_array($data['targets'] ?? null) || !$data['targets']) {
            throw new \RuntimeException('The targeted receipt failed authentication.');
        }
        return $data;
    }

    private function encodeEnvelope(string $id, int $generation, string $receipt): string
    {
        $json = wp_json_encode(['format' => self::FORMAT, 'id' => $id, 'generation' => $generation, 'receipt' => base64_encode($receipt)]);
        $encrypted = is_string($json) ? CryptoBox::protect($json, $this->key, $this->envelopeContext($id, $generation)) : '';
        if ($encrypted === '') {
            throw new \RuntimeException('The targeted receipt could not be encrypted.');
        }
        return $encrypted;
    }

    /** @param callable(string,array<string,mixed>):mixed $callback @return mixed */
    private function locked(callable $callback)
    {
        PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        $parent = rtrim($this->storage->baseDir(), '/\\') . '/remote-storage';
        if (is_link($parent) || !is_dir($parent) || !is_writable($parent)) {
            throw new \RuntimeException('Private targeted catalog storage is unavailable.');
        }
        $directory = $parent . '/targeted-catalog-' . $this->site;
        $sentinel = $parent . '/.targeted-catalog-' . $this->site . '-initialized';
        if (is_link($directory) || is_link($sentinel) || (file_exists($sentinel) && !is_dir($directory))) {
            throw new \RuntimeException('The targeted catalog directory is invalid.');
        }
        if (!is_dir($directory) && !@mkdir($directory, 0700) && !is_dir($directory)) {
            throw new \RuntimeException('The targeted catalog directory is unavailable.');
        }
        $this->syncDirectory($parent);
        $lockPath = $directory . '/catalog.lock';
        if (is_link($lockPath)) {
            throw new \RuntimeException('The targeted catalog lock is invalid.');
        }
        $lock = @fopen($lockPath, 'c+b');
        if (!is_resource($lock)) {
            throw new \RuntimeException('The targeted catalog lock is unavailable.');
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new \RuntimeException('The targeted catalog is busy.');
            }
            clearstatcache(true, $lockPath);
            $pathStat = !is_link($lockPath) ? @stat($lockPath) : false;
            $handleStat = fstat($lock);
            if (!is_array($pathStat) || !is_array($handleStat) || $pathStat['dev'] !== $handleStat['dev'] || $pathStat['ino'] !== $handleStat['ino']) {
                throw new \RuntimeException('The targeted catalog lock changed.');
            }
            $indexPath = $directory . '/index.enc';
            if (!is_file($indexPath)) {
                if (file_exists($sentinel) || is_link($indexPath)) {
                    throw new \RuntimeException('The targeted catalog index is missing.');
                }
                $this->atomicWrite($sentinel, self::FORMAT);
                $this->writeEncrypted($indexPath, $this->indexContext(), ['format' => self::FORMAT, 'site' => $this->site, 'buckets' => []]);
            }
            if (!is_file($sentinel) || @file_get_contents($sentinel) !== self::FORMAT) {
                throw new \RuntimeException('The targeted catalog initialization is invalid.');
            }
            $index = $this->readEncrypted($indexPath, $this->indexContext(), self::MAX_METADATA);
            if (($index['format'] ?? '') !== self::FORMAT || ($index['site'] ?? '') !== $this->site || !is_array($index['buckets'] ?? null)) {
                throw new \RuntimeException('The targeted catalog index is invalid.');
            }
            return $callback($directory, $index);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @param array<string,mixed> $index @return array<string,array<string,mixed>> */
    private function readBucket(string $directory, array $index, string $date): array
    {
        $descriptor = $index['buckets'][$date] ?? null;
        if ($descriptor === null) {
            return [];
        }
        if (!is_array($descriptor) || !is_string($descriptor['hash'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $descriptor['hash']) !== 1) {
            throw new \RuntimeException('The targeted catalog bucket is invalid.');
        }
        $path = $directory . '/bucket-' . $date . '-' . $descriptor['hash'] . '.enc';
        $size = !is_link($path) && is_file($path) ? @filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > self::MAX_METADATA || !is_readable($path)) {
            throw new \RuntimeException('The targeted catalog bucket is unavailable.');
        }
        $bytes = @file_get_contents($path);
        if (!is_string($bytes) || strlen($bytes) !== $size || !hash_equals($descriptor['hash'], hash('sha256', $bytes))) {
            throw new \RuntimeException('The targeted catalog bucket failed integrity verification.');
        }
        $plain = CryptoBox::reveal($bytes, $this->key, $this->bucketContext($date));
        $data = $plain !== '' ? Json::decodeArrayRaw($plain, self::MAX_METADATA) : null;
        if (!is_array($data) || ($data['format'] ?? '') !== self::FORMAT || ($data['site'] ?? '') !== $this->site || ($data['date'] ?? '') !== $date || !is_array($data['entries'] ?? null)) {
            throw new \RuntimeException('The targeted catalog bucket failed authentication.');
        }
        foreach ($data['entries'] as $id => $entry) {
            if (!is_string($id) || $this->validateId($id) !== $date || !is_array($entry) || ($entry['id'] ?? '') !== $id
                || !is_int($entry['generation'] ?? null) || $entry['generation'] < 1 || !is_bool($entry['tombstone'] ?? null)
                || !in_array(($entry['status'] ?? ''), array_merge(self::ACTIVE, self::TERMINAL), true)
                || !is_string($entry['receipt_sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $entry['receipt_sha256']) !== 1
                || !is_int($entry['receipt_bytes'] ?? null) || $entry['receipt_bytes'] < 1 || $entry['receipt_bytes'] > self::MAX_RECEIPT
                || !is_string($entry['created_at'] ?? null) || !is_string($entry['reason'] ?? null)
                || !is_string($entry['envelope'] ?? null)
                || $entry['envelope'] !== 'receipt-' . $id . '-' . ($entry['tombstone'] ? $entry['generation'] - 1 : $entry['generation']) . '.enc') {
                throw new \RuntimeException('The targeted catalog record is invalid.');
            }
            if (isset($entry['remote'])) {
                $remote = $entry['remote'];
                if (!is_array($remote) || !is_string($remote['file_id'] ?? null) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $remote['file_id']) !== 1
                    || !is_int($remote['bytes'] ?? null) || $remote['bytes'] !== $entry['receipt_bytes']
                    || !is_string($remote['sha256'] ?? null) || !hash_equals($entry['receipt_sha256'], $remote['sha256'])
                    || (isset($remote['job_id']) && (!is_string($remote['job_id']) || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $remote['job_id']) !== 1
                        || !is_string($remote['job_sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $remote['job_sha256']) !== 1))
                    || (!isset($remote['job_id']) && isset($remote['job_sha256']))) {
                    throw new \RuntimeException('The targeted catalog remote record is invalid.');
                }
            }
            if (isset($entry['remote_tombstone']) && (empty($entry['tombstone'])
                || !is_string($entry['remote_tombstone']) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $entry['remote_tombstone']) !== 1)) {
                throw new \RuntimeException('The targeted catalog tombstone is invalid.');
            }
        }
        return $data['entries'];
    }

    /** @param array<string,mixed> $index @param array<string,array<string,mixed>> $bucket */
    private function commitBucket(string $directory, array $index, string $date, array $bucket): void
    {
        $json = wp_json_encode(['format' => self::FORMAT, 'site' => $this->site, 'date' => $date, 'entries' => $bucket]);
        $encrypted = is_string($json) ? CryptoBox::protect($json, $this->key, $this->bucketContext($date)) : '';
        if ($encrypted === '' || strlen($encrypted) > self::MAX_METADATA) {
            throw new \RuntimeException('The targeted catalog bucket could not be saved.');
        }
        $hash = hash('sha256', $encrypted);
        $path = $directory . '/bucket-' . $date . '-' . $hash . '.enc';
        $this->atomicWrite($path, $encrypted);
        $index['buckets'][$date] = ['hash' => $hash];
        $this->writeEncrypted($directory . '/index.enc', $this->indexContext(), $index);
    }

    /** @param array<string,mixed> $data */
    private function writeEncrypted(string $path, string $context, array $data): void
    {
        $json = wp_json_encode($data);
        $encrypted = is_string($json) ? CryptoBox::protect($json, $this->key, $context) : '';
        if ($encrypted === '' || strlen($encrypted) > self::MAX_METADATA) {
            throw new \RuntimeException('The targeted catalog could not be encrypted.');
        }
        $this->atomicWrite($path, $encrypted);
    }

    /** @return array<string,mixed> */
    private function readEncrypted(string $path, string $context, int $max): array
    {
        $size = !is_link($path) && is_file($path) ? @filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > $max || !is_readable($path)) {
            throw new \RuntimeException('The targeted catalog data is unavailable.');
        }
        $encrypted = @file_get_contents($path);
        $plain = is_string($encrypted) ? CryptoBox::reveal($encrypted, $this->key, $context) : '';
        $data = $plain !== '' ? Json::decodeArrayRaw($plain, self::MAX_METADATA) : null;
        if (!is_array($data)) {
            throw new \RuntimeException('The targeted catalog data failed authentication.');
        }
        return $data;
    }

    private function atomicWrite(string $path, string $contents): void
    {
        if (!BackupSync::available() || is_link($path)) {
            throw new \RuntimeException('The targeted catalog path is invalid.');
        }
        $temp = dirname($path) . '/.catalog-' . bin2hex(random_bytes(16)) . '.tmp';
        $handle = @fopen($temp, 'xb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The targeted catalog could not be written.');
        }
        try {
            if (!@chmod($temp, 0600) || fwrite($handle, $contents) !== strlen($contents) || !fflush($handle) || !BackupSync::sync($handle)) {
                throw new \RuntimeException('The targeted catalog write was incomplete.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($temp);
            throw $error;
        }
        fclose($handle);
        if (is_link($path) || !@rename($temp, $path)) {
            @unlink($temp);
            throw new \RuntimeException('The targeted catalog could not be committed.');
        }
        $this->syncDirectory(dirname($path));
    }

    private function syncDirectory(string $directory): void
    {
        if (!BackupSync::available() || is_link($directory)) {
            throw new \RuntimeException('Durable targeted catalog storage is unavailable.');
        }
        $handle = @fopen($directory, 'r');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The targeted catalog directory cannot be synchronized.');
        }
        try {
            if (!BackupSync::sync($handle)) {
                throw new \RuntimeException('The targeted catalog directory cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }

    private function validateId(string $id): string
    {
        if (preg_match('/^target-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}$/D', $id, $m) !== 1
            || !checkdate((int) $m[2], (int) $m[3], (int) $m[1]) || (int) $m[4] > 23 || (int) $m[5] > 59 || (int) $m[6] > 59) {
            throw new \InvalidArgumentException('The targeted receipt identifier is invalid.');
        }
        return $m[1] . $m[2] . $m[3];
    }

    private function indexContext(): string { return 'target-catalog/' . $this->site . '/index'; }
    private function bucketContext(string $date): string { return 'target-catalog/' . $this->site . '/' . $date; }
    private function envelopeContext(string $id, int $generation): string { return 'target-catalog/' . substr($this->site, 0, 16) . '/' . $id . '/' . $generation; }
}
