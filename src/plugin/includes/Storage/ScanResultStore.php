<?php

declare(strict_types=1);

namespace ShieldX\Storage;

use ShieldX\Support\Json;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Private plugin-owned scan records use authenticated, atomic filesystem writes.

/** Independently authenticated records; checkpoints contain only their counts. */
final class ScanResultStore
{
    private const RECORD_BYTES = 2097152;

    /** @var string */
    private $directory;
    private $storage;

    /** @var string */
    private $scanId;

    /** @var array<string,bool> Collections without protected names, listed once for each request. */
    private $plainNames = [];

    public function __construct(FileStorage $storage, string $scanId)
    {
        if (preg_match('/^[a-f0-9]{32}$/', $scanId) !== 1) {
            throw new \InvalidArgumentException('Invalid scan result id.');
        }
        $storage->ensure();
        $this->storage = $storage;
        $this->scanId = $scanId;
        $this->directory = $storage->baseDir() . '/scan-results/' . $scanId;
    }

    /** @param array<string,mixed> $record */
    public function put(string $collection, string $identity, array $record): void
    {
        $path = $this->path($collection, $identity, true);
        if ($path === '') {
            throw new \RuntimeException('The scan result path is unavailable.');
        }
        $existing = is_file($path);
        $json = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || strlen($json) > self::RECORD_BYTES) {
            throw new \RuntimeException('Scan result record exceeds the safe memory budget.');
        }
        $bytes = $this->checksum($collection, basename($path), $json) . "\n" . $json;
        if ($existing) {
            $old = $this->read($collection, $path);
            if ($old === $record) {
                return;
            }
        }
        if (!is_dir(dirname($path)) && !wp_mkdir_p(dirname($path))) {
            throw new \RuntimeException('Scan result directory could not be created.');
        }
        chmod(dirname($path), 0700);
        $temporary = FileStorage::temporaryFile(dirname($path), '.record-');
        if (!is_string($temporary)) {
            throw new \RuntimeException('Scan result temporary file could not be created.');
        }
        try {
            if (file_put_contents($temporary, $bytes, LOCK_EX) !== strlen($bytes) || !chmod($temporary, 0600) || !rename($temporary, $path)) {
                throw new \RuntimeException('Scan result could not be committed completely.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    /**
     * Delete only this scan's private records. Never follow a link outside storage.
     *
     * @param array{files:int,bytes:int}|null $freed Totals of the deleted files, also after a partial purge.
     */
    public function purge(float $deadline, callable $removeEmptyDirectory, ?array &$freed = null): bool
    {
        // A partial purge can remove records even when it returns false.
        if (is_link(dirname($this->directory)) || is_link($this->directory)) {
            return false;
        }
        if (!is_dir($this->directory)) {
            return !file_exists($this->directory);
        }
        try {
            foreach (new \FilesystemIterator($this->directory) as $collection) {
                if ($collection->isLink() || !$collection->isDir()
                    || !preg_match('/^[a-z][a-z0-9_-]{0,63}$/D', $collection->getFilename())) {
                    return false;
                }
                foreach (new \FilesystemIterator($collection->getPathname()) as $entry) {
                    $name = FileStorage::logicalFilename($entry->getFilename());
                    // An interrupted write leaves its staging file behind. A retired scan never needs it.
                    if (microtime(true) >= $deadline || $entry->isLink() || !$entry->isFile()
                        || !preg_match('/^(?:[a-f0-9]{64}\.json|\.record-\.tmp)$/D', $name)) {
                        return false;
                    }
                    $bytes = (int) $entry->getSize();
                    if (function_exists('wp_delete_file')) {
                        wp_delete_file($entry->getPathname());
                    } else {
                        unlink($entry->getPathname());
                    }
                    if (is_file($entry->getPathname())) {
                        return false;
                    }
                    $freed = ['files' => (int) ($freed['files'] ?? 0) + 1, 'bytes' => (int) ($freed['bytes'] ?? 0) + $bytes];
                    if ($name !== $entry->getFilename() && $name !== '.record-.tmp') {
                        delete_option('shieldx_private_name_' . hash('sha256', $collection->getPathname() . '/' . $name));
                    }
                }
                if (!$removeEmptyDirectory($collection->getPathname())) {
                    return false;
                }
            }
            return $removeEmptyDirectory($this->directory);
        } catch (\RuntimeException $error) {
            return false;
        }
    }

    public function contains(string $collection, string $identity): bool
    {
        $path = $this->path($collection, $identity);
        if (!is_file($path)) {
            return false;
        }
        $this->read($collection, $path);

        return true;
    }

    /** @return \Generator<int,array<string,mixed>> */
    public function records(string $collection, int $offset = 0, int $limit = PHP_INT_MAX): \Generator
    {
        $directory = dirname($this->path($collection, ''));
        if (!is_dir($directory)) {
            return;
        }
        $seen = 0;
        $returned = 0;
        foreach (new \DirectoryIterator($directory) as $entry) {
            if (preg_match('/^[a-f0-9]{64}\.json$/', FileStorage::logicalFilename($entry->getFilename())) !== 1) {
                continue;
            }
            if ($seen++ < max(0, $offset)) {
                continue;
            }
            if ($returned++ >= max(0, $limit)) {
                return;
            }
            yield $this->read($collection, $entry->getPathname());
        }
    }

    public function count(string $collection): int
    {
        $directory = dirname($this->path($collection, ''));
        $count = 0;
        if (is_dir($directory)) {
            foreach (new \DirectoryIterator($directory) as $entry) {
                if (preg_match('/^[a-f0-9]{64}\.json$/', FileStorage::logicalFilename($entry->getFilename())) === 1) {
                    $count++;
                }
            }
        }

        return $count;
    }

    private function path(string $collection, string $identity, bool $forWrite = false): string
    {
        if (preg_match('/^[a-z][a-z0-9_-]{0,63}$/', $collection) !== 1) {
            throw new \InvalidArgumentException('Invalid scan result collection.');
        }

        $path = $this->directory . '/' . $collection . '/' . hash('sha256', $identity) . '.json';
        if (!isset($this->plainNames[$collection])) {
            $this->plainNames[$collection] = $this->storage->hasOnlyPlainNames(dirname($path));
        }
        if ($this->plainNames[$collection]) {
            return is_link($path) ? '' : $path;
        }

        return $this->storage->sensitiveFile($path, $forWrite);
    }

    /** @return array<string,mixed> */
    private function read(string $collection, string $path): array
    {
        $raw = file_get_contents($path, false, null, 0, self::RECORD_BYTES + 66);
        if (!is_string($raw) || strlen($raw) > self::RECORD_BYTES + 65 || substr($raw, 64, 1) !== "\n") {
            throw new \RuntimeException('Scan result record is oversized or incomplete.');
        }
        $json = substr($raw, 65);
        if (!hash_equals($this->checksum($collection, basename($path), $json), substr($raw, 0, 64))) {
            throw new \RuntimeException('Scan result integrity validation failed.');
        }
        $record = Json::decodeArrayRaw($json, self::RECORD_BYTES);
        if (!is_array($record)) {
            throw new \RuntimeException('Scan result record is corrupt.');
        }

        return $record;
    }

    private function checksum(string $collection, string $filename, string $json): string
    {
        return hash_hmac('sha256', $this->scanId . '|' . $collection . '|' . $filename . '|' . $json, wp_salt('auth'));
    }
}
