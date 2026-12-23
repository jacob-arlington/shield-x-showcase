<?php

declare(strict_types=1);

namespace ShieldX\Storage;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Resumable job state is deliberately stored as private, atomic files under the SHIELD-X storage root.

use ShieldX\Support\Json;

/**
 * Versioned, filesystem-backed job protocol for long-running authenticated
 * work. WordPress options contain no queues or payloads; only this compact
 * state file and immutable part files are written under private storage.
 */
final class ResumableJobStore
{
    public const FORMAT_VERSION = 2;

    private const DEFAULT_LEASE_SECONDS = 300;
    private const INLINE_PART_MANIFEST_ENTRIES = 64;

    /** @var FileStorage */
    private $storage;

    /** @var array<string,string> */
    private $owners = [];

    public function __construct(FileStorage $storage)
    {
        $this->storage = $storage;
    }

    /**
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    public function start(string $type, string $jobId, array $state = [], int $leaseSeconds = self::DEFAULT_LEASE_SECONDS): array
    {
        $directory = $this->jobDirectory($type, $jobId);
        if ($directory === '') {
            return [];
        }

        $this->ensureDirectory($directory);
        $lock = $this->lockJob($directory);
        if (!$lock) {
            return [];
        }
        try {
            return $this->startLocked($type, $jobId, $state, $leaseSeconds, $directory);
        } finally {
            fclose($lock);
        }
    }

    private function startLocked(string $type, string $jobId, array $state, int $leaseSeconds, string $directory): array
    {
        $path = $this->statePath($type, $jobId);
        if ($path === '' || file_exists($path) || is_link($path)) {
            // Preserve an unreadable checkpoint. Its parts belong to the original cursor.
            return $this->read($type, $jobId) ?? [];
        }

        $this->ensureDirectory($directory . '/parts');
        $now = time();
        $base = [
            'job_id' => $jobId,
            'format_version' => self::FORMAT_VERSION,
            'phase' => 'queued',
            'cursor' => null,
            'items_completed' => 0,
            'items_total' => null,
            'bytes_completed' => 0,
            'bytes_total' => null,
            'part_manifest' => [],
            'part_manifest_parts' => [],
            'checksum' => '',
            'status' => 'running',
            'paused_reason' => '',
            'last_error' => '',
            'lease_id' => '',
            'lease_expires_at' => 0,
            'retry_count' => 0,
            'created_at' => gmdate('c', $now),
            'updated_at' => gmdate('c', $now),
        ];
        $state = $this->normaliseState(array_merge($base, $state), $jobId);
        $leaseSeconds = max(1, $leaseSeconds);
        $state['lease_expires_at'] = $now + $leaseSeconds;
        $state['checksum'] = $this->stateChecksum($state);

        if (!$this->writeState($type, $jobId, $state)) {
            return [];
        }

        return $state;
    }

    /**
     * Update only compact protocol fields. Large queues and manifests must be
     * appended with appendPart() and referenced from part_manifest.
     *
     * @param array<string,mixed> $changes
     */
    public function checkpoint(string $type, string $jobId, array $changes): bool
    {
        $lock = $this->lockJob($this->jobDirectory($type, $jobId));
        if (!$lock) {
            return false;
        }
        try {
            unset($changes['lease_id']);
            return $this->checkpointLocked($type, $jobId, $changes);
        } finally {
            fclose($lock);
        }
    }

    /** @return resource|false */
    private function lockJob(string $directory)
    {
        $path = $directory . '/state.lock';
        if ($directory === '' || !is_dir($directory) || is_link($path)) {
            return false;
        }
        $lock = @fopen($path, 'c+b');
        if ($lock && !flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            return false;
        }
        clearstatcache();
        return $lock;
    }

    private function mayWrite(string $directory, array $state): bool
    {
        $owner = (string) ($state['lease_id'] ?? '');
        return $owner === '' || ($this->owners[$directory] ?? '') === $owner
            || (!isset($this->owners[$directory]) && (int) ($state['lease_expires_at'] ?? 0) <= time());
    }

    private function checkpointLocked(string $type, string $jobId, array $changes): bool
    {
        $state = $this->read($type, $jobId);
        if (!is_array($state)) {
            return false;
        }
        if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'cancelled'], true)) {
            return false;
        }

        if (!isset($changes['lease_id']) && !$this->mayWrite($this->jobDirectory($type, $jobId), $state)) {
            return false;
        }
        $next = $this->normaliseState(array_merge($state, $changes), $jobId);
        $next['updated_at'] = gmdate('c');
        $next['checksum'] = $this->stateChecksum($next);

        return $this->writeState($type, $jobId, $next);
    }

    /**
     * Append an immutable part. Retrying the same part id is idempotent when
     * its bytes and checksum match the already committed part.
     *
     * @param array<string,mixed> $metadata
     */
    public function appendPart(string $type, string $jobId, string $partId, string $contents, array $metadata = []): bool
    {
        $directory = $this->jobDirectory($type, $jobId);
        $lock = $this->lockJob($directory);
        if (!$lock) {
            return false;
        }
        try {
            return $this->appendLocked($type, $jobId, $partId, $contents, $metadata);
        } finally {
            fclose($lock);
        }
    }

    private function appendLocked(string $type, string $jobId, string $partId, string $contents, array $metadata): bool
    {
        $state = $this->read($type, $jobId);
        $partId = $this->safePartId($partId);
        if (!is_array($state) || $partId === '' || !$this->mayWrite($this->jobDirectory($type, $jobId), $state)) {
            return false;
        }

        $directory = $this->jobDirectory($type, $jobId);
        if ($directory === '') {
            return false;
        }
        $sha256 = hash('sha256', $contents);
        $bytes = strlen($contents);
        if (isset($metadata['sha256']) && preg_match('/^[a-f0-9]{64}$/i', (string) $metadata['sha256']) === 1 && !hash_equals(strtolower((string) $metadata['sha256']), $sha256)) {
            return false;
        }

        $entry = $this->partEntry($directory, $state, $partId);
        if ($entry === null || ($entry !== [] && !$this->matchesPart($entry, $contents))) {
            return false;
        }
        $terminal = in_array($state['status'] ?? '', ['completed', 'failed', 'cancelled'], true);
        $partPath = $this->storage->sensitiveFile($directory . '/parts/' . $partId . '.part', !$terminal);
        if ($partPath === '' || ($terminal && ($entry === [] || !is_file($partPath)))) {
            return false;
        }

        if (is_file($partPath)) {
            $existingBytes = (int) filesize($partPath);
            $existingHash = hash_file('sha256', $partPath);
            if ($existingBytes !== $bytes || !is_string($existingHash) || !hash_equals($sha256, $existingHash)) {
                return false;
            }
        } else {
            $temporary = FileStorage::temporaryFile($directory . '/parts', 'part-');
            if (!is_string($temporary) || $temporary === '' || file_put_contents($temporary, $contents, LOCK_EX) !== $bytes) {
                if (is_string($temporary) && $temporary !== '' && is_file($temporary)) {
                    unlink($temporary);
                }

                return false;
            }
            chmod($temporary, 0600);
            if (!rename($temporary, $partPath)) {
                unlink($temporary);
                return false;
            }
        }

        if ($entry !== []) {
            return true;
        }
        $manifest = isset($state['part_manifest']) && is_array($state['part_manifest']) ? $state['part_manifest'] : [];
        $manifestParts = isset($state['part_manifest_parts']) && is_array($state['part_manifest_parts']) ? $state['part_manifest_parts'] : [];

        $manifest[] = [
            'part_id' => $partId,
            'path' => 'parts/' . basename($partPath),
            'bytes' => $bytes,
            'items' => max(0, (int) ($metadata['items'] ?? 0)),
            'sha256' => $sha256,
            'checksum' => (string) ($metadata['checksum'] ?? $sha256),
            'completed_at' => gmdate('c'),
        ];
        if (count($manifest) >= self::INLINE_PART_MANIFEST_ENTRIES) {
            $descriptor = $this->writePartManifestShard($directory, count($manifestParts), $manifest);
            if ($descriptor === null) {
                return false;
            }
            $manifestParts[] = $descriptor;
            $manifest = [];
        }
        $changes = [
            'part_manifest' => $manifest,
            'part_manifest_parts' => $manifestParts,
            'bytes_completed' => (int) ($state['bytes_completed'] ?? 0) + $bytes,
            'items_completed' => (int) ($state['items_completed'] ?? 0) + max(0, (int) ($metadata['items'] ?? 0)),
        ];

        return $this->checkpointLocked($type, $jobId, $changes);
    }

    /**
     * @return array<string,mixed>|null
     */
    public function read(string $type, string $jobId): ?array
    {
        $path = $this->statePath($type, $jobId);
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }

        $raw = file_get_contents($path);
        $state = is_string($raw) ? Json::decodeArrayRaw($raw, 0) : null;
        if (!is_array($state) || !$this->stateIsValid($state, $jobId)) {
            return null;
        }

        return $state;
    }

    public function readPart(string $type, string $jobId, string $partId): ?string
    {
        $partId = $this->safePartId($partId);
        $directory = $this->jobDirectory($type, $jobId);
        if ($partId === '' || $directory === '') {
            return null;
        }

        $state = $this->read($type, $jobId);
        $entry = $state !== null ? $this->partEntry($directory, $state, $partId) : null;
        if (!$entry) {
            return null;
        }
        $path = $this->storage->sensitiveFile($directory . '/parts/' . $partId . '.part');
        $contents = is_file($path) && is_readable($path) ? file_get_contents($path) : false;

        return is_string($contents) && $this->matchesPart($entry, $contents) ? $contents : null;
    }

    public function lease(string $type, string $jobId, string $leaseId = '', int $leaseSeconds = self::DEFAULT_LEASE_SECONDS): bool
    {
        $directory = $this->jobDirectory($type, $jobId);
        $lock = $this->lockJob($directory);
        if (!$lock) {
            return false;
        }
        try {
            return $this->leaseLocked($type, $jobId, $leaseId, $leaseSeconds);
        } finally {
            fclose($lock);
        }
    }

    private function leaseLocked(string $type, string $jobId, string $leaseId, int $leaseSeconds): bool
    {
        $state = $this->read($type, $jobId);
        if (!is_array($state) || in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'cancelled'], true)) {
            return false;
        }

        $leaseId = trim($leaseId);
        if ($leaseId === '') {
            try {
                $leaseId = bin2hex(random_bytes(16));
            } catch (\Throwable $error) {
                return false;
            }
        }
        $existing = (string) ($state['lease_id'] ?? '');
        $expires = (int) ($state['lease_expires_at'] ?? 0);
        if ($existing !== '' && $existing !== $leaseId && $expires > time()) {
            return false;
        }

        $saved = $this->checkpointLocked($type, $jobId, [
            'lease_id' => $leaseId,
            'lease_expires_at' => time() + max(1, $leaseSeconds),
        ]);
        if ($saved) {
            $this->owners[$this->jobDirectory($type, $jobId)] = $leaseId;
        }
        return $saved;
    }

    public function pause(string $type, string $jobId, string $reason): bool
    {
        return $this->checkpoint($type, $jobId, [
            'status' => 'paused',
            'paused_reason' => $this->safeMessage($reason),
            'lease_expires_at' => 0,
        ]);
    }

    public function resume(string $type, string $jobId): bool
    {
        $state = $this->read($type, $jobId);
        if (!is_array($state) || !in_array((string) ($state['status'] ?? ''), ['paused', 'running'], true)) {
            return false;
        }

        return $this->checkpoint($type, $jobId, [
            'status' => 'running',
            'paused_reason' => '',
            'last_error' => '',
        ]);
    }

    public function complete(string $type, string $jobId): bool
    {
        return $this->checkpoint($type, $jobId, [
            'status' => 'completed',
            'phase' => 'complete',
            'lease_expires_at' => 0,
            'paused_reason' => '',
        ]);
    }

    public function fail(string $type, string $jobId, string $error): bool
    {
        return $this->checkpoint($type, $jobId, [
            'status' => 'failed',
            'last_error' => $this->safeMessage($error),
            'lease_expires_at' => 0,
        ]);
    }

    public function cancel(string $type, string $jobId, string $reason = 'Cancelled by an administrator.'): bool
    {
        return $this->checkpoint($type, $jobId, [
            'status' => 'cancelled',
            'paused_reason' => $this->safeMessage($reason),
            'lease_expires_at' => 0,
        ]);
    }

    private function statePath(string $type, string $jobId, bool $forWrite = false): string
    {
        $directory = $this->jobDirectory($type, $jobId);

        return $directory !== '' ? $this->storage->sensitiveFile($directory . '/state.json', $forWrite) : '';
    }

    private function jobDirectory(string $type, string $jobId): string
    {
        $type = strtolower(trim($type));
        $jobId = trim($jobId);
        if (!preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $type) || $jobId === '' || strlen($jobId) > 191) {
            return '';
        }

        return rtrim($this->storage->baseDir(), '/\\') . '/jobs-v2/' . $type . '/' . hash('sha256', $jobId);
    }

    /**
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function normaliseState(array $state, string $jobId): array
    {
        $state['job_id'] = $jobId;
        $state['format_version'] = self::FORMAT_VERSION;
        $state['phase'] = $this->safeMessage((string) ($state['phase'] ?? 'queued'));
        $state['status'] = in_array((string) ($state['status'] ?? 'running'), ['queued', 'running', 'paused', 'completed', 'failed', 'cancelled'], true)
            ? (string) $state['status']
            : 'running';
        $state['items_completed'] = max(0, (int) ($state['items_completed'] ?? 0));
        $state['bytes_completed'] = max(0, (int) ($state['bytes_completed'] ?? 0));
        $state['items_total'] = array_key_exists('items_total', $state) && $state['items_total'] !== null
            ? max(0, (int) $state['items_total'])
            : null;
        $state['bytes_total'] = array_key_exists('bytes_total', $state) && $state['bytes_total'] !== null
            ? max(0, (int) $state['bytes_total'])
            : null;
        $state['part_manifest'] = isset($state['part_manifest']) && is_array($state['part_manifest']) ? array_values($state['part_manifest']) : [];
        $state['part_manifest_parts'] = isset($state['part_manifest_parts']) && is_array($state['part_manifest_parts']) ? array_values($state['part_manifest_parts']) : [];
        $state['paused_reason'] = $this->safeMessage((string) ($state['paused_reason'] ?? ''));
        $state['last_error'] = $this->safeMessage((string) ($state['last_error'] ?? ''));
        $state['lease_id'] = $this->safeMessage((string) ($state['lease_id'] ?? ''));
        $state['lease_expires_at'] = max(0, (int) ($state['lease_expires_at'] ?? 0));
        $state['retry_count'] = max(0, (int) ($state['retry_count'] ?? 0));

        return $state;
    }

    /**
     * @param array<string,mixed> $state
     */
    private function stateChecksum(array $state): string
    {
        unset($state['checksum']);
        ksort($state);
        $json = wp_json_encode($state, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->salt()) : '';
    }

    /**
     * @param array<string,mixed> $state
     */
    private function stateIsValid(array $state, string $jobId): bool
    {
        $checksum = (string) ($state['checksum'] ?? '');

        return (int) ($state['format_version'] ?? 0) === self::FORMAT_VERSION
            && (string) ($state['job_id'] ?? '') === $jobId
            && preg_match('/^[a-f0-9]{64}$/', $checksum) === 1
            && hash_equals($checksum, $this->stateChecksum($state));
    }

    /**
     * @param array<string,mixed> $state
     */
    private function writeState(string $type, string $jobId, array $state): bool
    {
        $path = $this->statePath($type, $jobId, true);
        if ($path === '') {
            return false;
        }
        $this->ensureDirectory(dirname($path));
        $json = wp_json_encode($state, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        if (!is_string($json)) {
            return false;
        }
        $temporary = FileStorage::temporaryFile(dirname($path), 'state-');
        if (!is_string($temporary) || $temporary === '' || file_put_contents($temporary, $json . "\n", LOCK_EX) !== strlen($json) + 1) {
            if (is_string($temporary) && $temporary !== '' && is_file($temporary)) {
                unlink($temporary);
            }

            return false;
        }
        chmod($temporary, 0600);
        if (!rename($temporary, $path)) {
            unlink($temporary);

            return false;
        }
        chmod($path, 0600);

        return true;
    }

    private function matchesPart(array $entry, string $contents): bool
    {
        return ($entry['bytes'] ?? null) === strlen($contents)
            && is_string($entry['sha256'] ?? null)
            && hash_equals($entry['sha256'], hash('sha256', $contents));
    }

    /** An empty array means absent. A null result means the manifest could not be verified. */
    private function partEntry(string $directory, array $state, string $partId): ?array
    {
        foreach ($state['part_manifest'] ?? [] as $entry) {
            if (($entry['part_id'] ?? '') === $partId) {
                return $entry;
            }
        }
        foreach ($state['part_manifest_parts'] ?? [] as $shard) {
            // The signed descriptor lets sequential exports skip unrelated shards.
            // Older jobs have no bounds and still require a verified shard read.
            if (isset($shard['first_id'], $shard['last_id'])
                && (strcmp($partId, $shard['first_id']) < 0 || strcmp($partId, $shard['last_id']) > 0)) {
                continue;
            }
            $path = (string) ($shard['path'] ?? '');
            if (!preg_match('~^parts/(?:[a-f0-9]{32}-)?manifest-[0-9]{8}\.jsonl$~D', $path)) {
                return null;
            }
            $absolute = $directory . '/' . $path;
            $raw = !is_link($absolute) && is_file($absolute) && is_readable($absolute) ? file_get_contents($absolute) : false;
            if (!is_string($raw) || !$this->matchesPart($shard, $raw)) {
                return null;
            }
            // Valid part identifiers never need JSON escaping. Skip unrelated shards before decoding.
            if (strpos($raw, '"' . $partId . '"') === false) {
                continue;
            }
            foreach (preg_split('/\r?\n/', trim($raw)) ?: [] as $line) {
                $entry = Json::decodeArrayRaw((string) $line, 0);
                if (is_array($entry) && (string) ($entry['part_id'] ?? '') === $partId) {
                    return $entry;
                }
            }
        }

        return [];
    }

    /**
     * @param array<int,array<string,mixed>> $entries
     * @return array<string,mixed>|null
     */
    private function writePartManifestShard(string $directory, int $number, array $entries): ?array
    {
        $lines = [];
        foreach ($entries as $entry) {
            $json = wp_json_encode($entry, JSON_UNESCAPED_SLASHES);
            if (!is_string($json)) {
                return null;
            }
            $lines[] = $json;
        }
        $contents = implode("\n", $lines) . "\n";
        $name = 'manifest-' . sprintf('%08d', max(0, $number)) . '.jsonl';
        $path = $this->storage->sensitiveFile($directory . '/parts/' . $name, true);
        if ($path === '') {
            return null;
        }
        $temporary = FileStorage::temporaryFile($directory . '/parts', 'manifest-');
        if (!is_string($temporary) || $temporary === '' || file_put_contents($temporary, $contents, LOCK_EX) !== strlen($contents)) {
            if (is_string($temporary) && $temporary !== '' && is_file($temporary)) {
                unlink($temporary);
            }

            return null;
        }
        chmod($temporary, 0600);
        if (!rename($temporary, $path)) {
            unlink($temporary);

            return null;
        }
        chmod($path, 0600);

        $ids = array_column($entries, 'part_id');
        sort($ids, SORT_STRING);
        return [
            'first_id' => $ids[0],
            'last_id' => $ids[count($ids) - 1],
            'part_id' => 'manifest-' . sprintf('%08d', max(0, $number)),
            'path' => 'parts/' . basename($path),
            'bytes' => strlen($contents),
            'items' => count($entries),
            'sha256' => hash('sha256', $contents),
        ];
    }

    private function safePartId(string $partId): string
    {
        $partId = trim($partId);

        return preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/', $partId) === 1 ? $partId : '';
    }

    private function safeMessage(string $message): string
    {
        $message = trim((string) (preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message) ?: ''));

        return substr($message, 0, 1000);
    }

    private function salt(): string
    {
        return function_exists('wp_salt') ? (string) wp_salt('auth') : 'shieldx-resumable-job-salt';
    }

    private function ensureDirectory(string $directory): void
    {
        if (is_dir($directory)) {
            return;
        }
        if (function_exists('wp_mkdir_p')) {
            wp_mkdir_p($directory);
            return;
        }
        mkdir($directory, 0755, true);
    }
}
