<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- SHIELD-X owns this private backup storage tree, copies files for recovery, and streams bounded shadow-compare excerpts from private files.

use ShieldX\Core\AddonPackageVerifier;
use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Scanner\ScanFile;
use ShieldX\Scanner\ScanRuleEngine;
use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\WordPressPaths;
use ShieldX\Support\PrivateStoragePath;

final class FileShadowCopyManager
{
    private const EXCERPT_HEAD_LINES = 500;
    private const EXCERPT_CONTEXT_LINES = 20;
    private const EXCERPT_LINE_BYTES = 4096;
    private const INDEX_CHUNK_BYTES = 1048576;
    /** A smaller index is read whole. That costs little and keeps it in one file. */
    private const LARGE_INDEX_BYTES = 1048576;

    /** @var FileStorage */
    private $storage;

    /** @var string */
    private $rootDir;

    /** @var array<string,string>|null Each entry stays packed as JSON. Decoded, the index of a large site needs about eight times the memory. */
    private $indexCache;

    /** @var int */
    private $indexBatchDepth;

    /** @var bool */
    private $indexDirty;
    /** @var resource|null */
    private $indexMutationLock;

    /** @var array{hash:string,items:array<string,string>}|null The last committed index and its content hash. */
    private $committedIndex;

    /** @var array<string,array<string,mixed>>|null Files that wait for a review, read without the lock. */
    private $pendingCache;

    /** @var ShadowIndexFile|null Single entries of a large index. */
    private $indexFile;

    /** @var bool Whether single entries can be read from the open index file. */
    private $indexFileOpen = false;

    /** @var array<string,string|null>|null Changes of this scan batch. Null when the batch has the complete index in memory. */
    private $batchChanges;

    /** @var array<int,string> Names that the current change can touch. */
    private $batchNames = [];

    /** @var array{0:string,1:array<string,mixed>|null}|null The last single entry. A scan asks for the same file several times. */
    private $lastItem;

    /** @var array<string,string> Previous copies held until the matching index is published. */
    private $shadowRollback = [];

    public function __construct(FileStorage $storage, string $rootDir = '')
    {
        $this->storage = $storage;
        $this->rootDir = rtrim(str_replace('\\', '/', $rootDir), '/');
        $this->indexCache = null;
        $this->indexBatchDepth = 0;
        $this->indexDirty = false;
        $this->indexMutationLock = null;
    }

    public static function fromWordPress(): self
    {
        return new self(
            FileStorage::fromWordPress(),
            WordPressPaths::root()
        );
    }

    public function hasTrustedCopy(string $relativePath): bool
    {
        $path = $this->normalizeRelativePath($relativePath);
        if ($path === '' || $this->isIgnoredRuntimePath($path)) {
            return false;
        }

        $item = $this->item($path);

        return is_array($item) && !empty($item['shadow_available']) && is_file($this->shadowPath($path));
    }

    /** False also when the index trusts other content for this file: such a change needs a review first. */
    public function needsTrustedCopy(string $relativePath, string $hash): bool
    {
        $path = $this->normalizeRelativePath($relativePath);
        if ($path === '' || $this->isIgnoredRuntimePath($path)) {
            return false;
        }
        $trusted = (string) ($this->item($path)['trusted_hash'] ?? '');

        return ($trusted === '' || $trusted === $this->sanitizeHash($hash)) && !$this->hasTrustedCopy($path);
    }

    /**
     * @param array<string,mixed> $metadata
     * @return array<string,mixed>
     */
    public function ensureTrusted(string $relativePath, string $sourcePath, string $hash, array $metadata = [], int $userId = 0): array
    {
        if ($this->requiresIndexLock()) {
            return $this->withIndexMutation(function () use ($relativePath, $sourcePath, $hash, $metadata, $userId): array {
                return $this->ensureTrusted($relativePath, $sourcePath, $hash, $metadata, $userId);
            });
        }
        $path = $this->normalizeRelativePath($relativePath);
        $source = $this->safeSourcePath($path, $sourcePath);
        $hash = $this->sanitizeHash($hash);
        if ($path === '' || $source === '' || $hash === '' || $this->isIgnoredRuntimePath($path)) {
            return $this->result(false, 'The selected file could not be shadowed.', $path);
        }

        $item = $this->item($path);
        if (is_array($item) && (string) ($item['trusted_hash'] ?? '') === $hash && !empty($item['shadow_available']) && is_file($this->shadowPath($path))) {
            return $this->result(true, 'Shadow copy already matches the trusted file.', $path, ['item' => $item]);
        }

        return $this->captureTrusted($path, $source, $hash, $metadata, $userId, 'scanner_baseline');
    }

    /**
     * @param array<string,mixed> $metadata
     * @return array<string,mixed>
     */
    public function markChanged(string $relativePath, string $sourcePath, string $previousHash, string $currentHash, array $metadata = []): array
    {
        if ($this->requiresIndexLock()) {
            return $this->withIndexMutation(function () use ($relativePath, $sourcePath, $previousHash, $currentHash, $metadata): array {
                return $this->markChanged($relativePath, $sourcePath, $previousHash, $currentHash, $metadata);
            });
        }
        $path = $this->normalizeRelativePath($relativePath);
        $source = $this->safeSourcePath($path, $sourcePath);
        $previousHash = $this->sanitizeHash($previousHash);
        $currentHash = $this->sanitizeHash($currentHash);
        if ($path === '' || $source === '' || $previousHash === '' || $currentHash === '' || $this->isIgnoredRuntimePath($path)) {
            return $this->result(false, 'The selected file change could not be tracked.', $path);
        }

        $index = $this->withoutOlderName($this->indexFor($path), $path);
        $item = self::unpack($index[$path] ?? '') ?? $this->emptyItem($path);
        $shadowAvailable = !empty($item['shadow_available']) && is_file($this->shadowPath($path));
        if ((string) ($item['trusted_hash'] ?? '') === '') {
            $item['trusted_hash'] = $previousHash;
        }
        $now = gmdate('c');
        $scanId = $this->sanitizeScanId((string) ($metadata['scan_id'] ?? ''));
        $scanStartedAt = (string) ($metadata['scan_started_at'] ?? $now);

        $item['path'] = $path;
        $item['status'] = 'pending';
        unset($item['signed_addon_hash'], $item['wordpress_package_hash']);
        $item['previous_hash'] = $previousHash;
        $item['current_hash'] = $currentHash;
        $item['current_size'] = $this->fileSize($source);
        $item['current_modified_at'] = (string) ($metadata['modified_at'] ?? $this->fileModifiedAt($source));
        $item['changed_at'] = (string) ($item['changed_at'] ?? $now);
        $item['last_seen_at'] = $now;
        if ($scanId !== '') {
            $item['last_scan_id'] = $scanId;
            $item['last_scan_at'] = $scanStartedAt !== '' ? $scanStartedAt : $now;
        }
        $item['detections'] = max(1, (int) ($item['detections'] ?? 0) + 1);
        $item['shadow_available'] = $shadowAvailable;
        $item['shadow_path'] = $this->shadowPath($path);

        $index[$path] = self::pack($item);
        $this->writeIndex($index);

        return $this->result(true, $shadowAvailable ? 'Previous trusted copy is available.' : 'File change tracked, but no earlier shadow copy exists yet.', $path, ['item' => $item]);
    }

    /** Only report absence when every existing parent can be inspected. */
    public function currentFileState(string $relativePath): string
    {
        $path = $this->normalizeRelativePath($relativePath);
        $candidate = $this->sourceFromRelative($path, false);
        if ($candidate === '' || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $path)) {
            return 'unavailable';
        }

        clearstatcache(true);
        $current = $this->rootPath();
        foreach (explode('/', $path) as $part) {
            if (!is_dir($current) || !is_readable($current) || (PHP_OS_FAMILY !== 'Windows' && !is_executable($current))) {
                return 'unavailable';
            }
            $current .= '/' . $part;
            if (is_link($current)) {
                return 'unavailable';
            }
            if (!file_exists($current)) {
                return 'missing';
            }
        }

        return is_file($candidate) ? (is_readable($candidate) ? 'available' : 'unreadable') : 'unavailable';
    }

    /**
     * Preserve the old hashes and recovery copy without trusting an absent file.
     *
     * @return array<string,mixed>
     */
    public function acknowledgeMissing(string $relativePath, int $userId = 0): array
    {
        if ($this->requiresIndexLock()) {
            return $this->withIndexMutation(function () use ($relativePath, $userId): array { return $this->acknowledgeMissing($relativePath, $userId); });
        }
        $path = $this->normalizeRelativePath($relativePath);
        $index = $this->index();
        $item = self::unpack($index[$path] ?? '');
        if (!is_array($item) || ($item['status'] ?? '') !== 'pending' || $this->currentFileState($path) !== 'missing') {
            return $this->result(false, 'The file is no longer missing or its absence could not be verified. Refresh and review it again.', $path);
        }
        if (!is_writable($this->indexPath())) {
            return $this->result(false, 'The shadow review index is not writable. Check private shadow storage permissions.', $path);
        }

        $item['status'] = 'missing_acknowledged';
        $item['reviewed_at'] = gmdate('c');
        $item['reviewed_by'] = $userId;
        $index[$path] = self::pack($item);
        $this->writeIndex($index);

        return $this->result(true, 'Missing file acknowledged. Previous hashes and shadow copy were retained.', $path, ['item' => $item]);
    }

    /**
     * @return array<string,mixed>
     */
    public function confirmCurrent(string $relativePath, int $userId = 0, string $reviewedHash = ''): array
    {
        if ($this->requiresIndexLock()) {
            return $this->withIndexMutation(function () use ($relativePath, $userId, $reviewedHash): array {
                return $this->confirmCurrent($relativePath, $userId, $reviewedHash);
            });
        }
        $path = $this->normalizeRelativePath($relativePath);
        $source = $this->sourceFromRelative($path);
        if ($path === '' || $source === '') {
            return $this->result(false, 'The selected file could not be found.', $path);
        }

        $hash = $this->fileHash($source);
        if ($hash === '') {
            return $this->result(false, 'Could not hash the selected file.', $path);
        }
        if ($reviewedHash !== '' && !hash_equals($reviewedHash, $hash)) {
            return $this->result(false, 'The selected file changed after review.', $path);
        }

        return $this->captureTrusted($path, $source, $hash, [
            'modified_at' => $this->fileModifiedAt($source),
        ], $userId, 'admin_confirmed');
    }

    /**
     * Hold the shared index lock through the protected action. The writer replaces
     * one entry in the raw index, preserving the other entries as stored.
     */
    public function withRestoreEntry(string $path, callable $operation, bool $createShadowDirectory = false): array
    {
        if ($path === '' || $this->normalizeRelativePath($path) !== $path || $this->isIgnoredRuntimePath($path)
            || $this->sourceFromRelative($path, false) === '') {
            throw new \RuntimeException('The selected shadow restore path is unavailable.');
        }
        $work = function () use ($path, $operation, $createShadowDirectory): array {
            PrivateStoragePath::assertOutsideServedRoot($this->shadowDirectory());
            if ($this->batchChanges !== null) {
                $this->index();
            }
            if ($this->indexCache === null) {
                // These entries are not normalized, so a later step must not reuse them.
                $this->committedIndex = null;
            }
            $items = $this->indexCache ?? $this->packedIndex(true, false);
            $this->indexCache = $items;
            $item = self::unpack($items[$path] ?? '');
            if (isset($items[$path]) && (!is_array($item) || ($item['path'] ?? '') !== $path)) {
                throw new \RuntimeException('The selected shadow index entry is invalid.');
            }
            $store = function (?array $updated) use ($items, $path): void {
                if ($updated === null) {
                    unset($items[$path]);
                } else {
                    $items[$path] = self::pack($updated);
                }
                $this->writeIndex($items);
            };
            $shadow = $this->shadowPath($path);
            if ($createShadowDirectory) {
                $this->ensureDirectory(dirname($shadow));
            }
            return $operation($item, $shadow, $store);
        };
        return $this->indexBatchDepth > 0 ? $work() : $this->withIndexMutation($work);
    }

    /**
     * @return array<string,mixed>
     */
    public function compareFile(string $relativePath): array
    {
        $path = $this->normalizeRelativePath($relativePath);
        if ($path === '' || $this->isIgnoredRuntimePath($path)) {
            return [
                'path' => '',
                'error' => 'The selected file path is not valid.',
            ];
        }

        $currentPath = $this->sourceFromRelative($path, false);
        $shadowPath = $this->shadowPath($path);
        $currentExists = $currentPath !== '' && is_file($currentPath);
        $shadowExists = is_file($shadowPath);
        $currentHash = $currentExists ? $this->fileHash($currentPath) : '';
        $shadowHash = $shadowExists ? $this->fileHash($shadowPath) : '';
        $matches = $currentExists && $shadowExists && $currentHash !== '' && hash_equals($shadowHash, $currentHash);
        $firstChangedLine = null;
        $currentExcerpt = [];
        $shadowExcerpt = [];
        $currentLineCount = 0;
        $shadowLineCount = 0;
        $textComparable = $this->isTextCandidate($path) && $currentExists && $shadowExists;
        $excerptWindowed = false;

        if ($textComparable) {
            $textCompare = $this->compareTextFiles($currentPath, $shadowPath);
            $firstChangedLine = $textCompare['first_changed_line'];
            $currentLineCount = (int) $textCompare['current_line_count'];
            $shadowLineCount = (int) $textCompare['shadow_line_count'];
            $currentExcerpt = $textCompare['current_excerpt'];
            $shadowExcerpt = $textCompare['shadow_excerpt'];
            $excerptWindowed = !empty($textCompare['excerpt_windowed']);
        }

        return [
            'path' => $path,
            'current_path' => $currentPath,
            'shadow_path' => $shadowPath,
            'current_exists' => $currentExists,
            'shadow_exists' => $shadowExists,
            'current_hash' => $currentHash,
            'shadow_hash' => $shadowHash,
            'current_size' => $currentExists ? $this->fileSize($currentPath) : 0,
            'shadow_size' => $shadowExists ? $this->fileSize($shadowPath) : 0,
            'matches' => $matches,
            'text_comparable' => $textComparable,
            'first_changed_line' => $firstChangedLine,
            'current_excerpt' => $currentExcerpt,
            'shadow_excerpt' => $shadowExcerpt,
            'excerpt_windowed' => $excerptWindowed,
            'current_line_count' => $currentLineCount,
            'shadow_line_count' => $shadowLineCount,
        ];
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function pending(int $limit = 20): array
    {
        return $this->items($limit, 'pending');
    }

    /**
     * Return only the safe state needed to verify a currently pending change.
     * Internal storage paths are deliberately not exposed to extension hooks.
     *
     * @return array<string,mixed>|null
     */
    public function pendingItem(string $relativePath): ?array
    {
        $path = $this->normalizeRelativePath($relativePath);
        $item = $path !== '' ? $this->item($path) : null;
        if (!is_array($item) || (string) ($item['status'] ?? '') !== 'pending' || empty($item['shadow_available'])) {
            return null;
        }

        return [
            'path' => $path,
            'status' => 'pending',
            'trusted_hash' => (string) ($item['trusted_hash'] ?? ''),
            'current_hash' => (string) ($item['current_hash'] ?? ''),
            'shadow_available' => true,
            'last_scan_id' => (string) ($item['last_scan_id'] ?? ''),
        ];
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function recent(int $limit = 20): array
    {
        return $this->items($limit, '');
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function changedForScan(string $scanId, int $limit = 50): array
    {
        return array_slice($this->changedForScanItems($scanId), 0, max(1, min(200, $limit)));
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function allChangedForScan(string $scanId): array
    {
        return $this->changedForScanItems($scanId);
    }

    public function allPending(): array
    {
        return $this->newestFirst(array_values($this->pendingIndex()));
    }

    public static function reviewSnapshot(array $items): string
    {
        $hashes = [];
        foreach ($items as $item) {
            $hashes[$item['path']] = [$item['current_hash'], $item['review_state'] ?? 'available', $item['last_scan_id'] ?? ''];
        }
        ksort($hashes);
        return hash('sha256', serialize($hashes));
    }

    public function reviewEntry(string $path): ?array
    {
        $item = $this->item($path);
        return ($item['status'] ?? '') === 'pending' ? $item : null;
    }

    /** Inspect metadata only. Approval always checks the reviewed digest separately. */
    public function reviewState(array $item): string
    {
        $path = $item['path'];
        $state = $this->currentFileState($path);
        if ($state !== 'available') {
            return $state;
        }
        $file = $this->rootPath() . '/' . $path;
        $stat = @stat($file);
        if (!is_array($stat)) {
            return 'unavailable';
        }
        $modified = (string) ($item['current_modified_at'] ?? '');
        if ((isset($item['current_size']) && (int) $item['current_size'] !== $stat['size'])
            || ($modified !== '' && $modified !== gmdate('Y-m-d H:i:s', $stat['mtime']))) {
            return 'outdated';
        }
        return 'available';
    }

    /** Refresh only queued pending observations. Never update trust, recovery bytes or scanner baselines. */
    public function refreshReview(string $scanId, array $targets, ?PluginFileVerifier $plugins = null): array
    {
        $this->beginIndexBatch();
        try {
            $items = $this->index();
            $results = [];
            $dirty = false;
            $verifier = AddonPackageVerifier::fromWordPress();
            $deadline = microtime(true) + 3;
            foreach ($targets as $target) {
                if (count($results) >= 25 || ($results !== [] && microtime(true) >= $deadline)) {
                    break;
                }
                $path = $target['path'];
                $item = self::unpack($items[$path] ?? '') ?? [];
                if ($scanId === '' || ($item['status'] ?? '') !== 'pending' || ($item['last_scan_id'] ?? '') !== $scanId
                    || ($item['current_hash'] ?? '') !== $target['sha256']) {
                    $results[$path] = 'superseded';
                    continue;
                }
                $state = $this->currentFileState($path);
                if ($state !== 'available') {
                    $results[$path] = $state;
                    continue;
                }
                try {
                    $file = ScopedLocalFile::target($path, $this->rootPath());
                    $identity = ScopedLocalFile::currentIdentity($file);
                    if ($identity === null) {
                        $results[$path] = 'missing';
                        continue;
                    }
                    $hash = ScopedLocalFile::hashOnIdentity($file, $identity);
                } catch (\RuntimeException $error) {
                    $results[$path] = 'unstable';
                    continue;
                }
                unset($item['signed_addon_hash'], $item['wordpress_package_hash']);
                $item['current_hash'] = $hash;
                $item['current_size'] = $identity['size'];
                $item['current_modified_at'] = gmdate('Y-m-d H:i:s', $identity['mtime']);
                $item['last_seen_at'] = gmdate('c');
                if ($hash === $item['trusted_hash']) {
                    $item['status'] = 'unchanged';
                    $results[$path] = 'unchanged';
                } else {
                    $results[$path] = 'pending';
                    if (preg_match('~^(wp-content/plugins/xerotact-shield-x-extensions/addons/shieldx-[a-z0-9_-]+)/~D', $path, $match)
                        && $verifier->matchesScannedHash($this->rootPath() . '/' . $match[1], $file, $hash)) {
                        $item['signed_addon_hash'] = $hash;
                        $results[$path] = 'signed';
                    } elseif ($plugins !== null && $plugins->reviewChecksum($path, $hash) === 'verified') {
                        $item['wordpress_package_hash'] = $hash;
                        $results[$path] = 'wordpress_package';
                    }
                }
                $items[$path] = self::pack($item);
                $dirty = true;
            }
            if ($dirty) {
                $this->writeIndex($items);
            }
            return $results;
        } finally {
            $this->commitIndexBatch();
        }
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function changedForScanItems(string $scanId): array
    {
        $scanId = $this->sanitizeScanId($scanId);
        if ($scanId === '') {
            return [];
        }

        $items = array_values(array_filter($this->pendingIndex(), static function (array $item) use ($scanId): bool {
            $trustedHash = (string) ($item['trusted_hash'] ?? '');
            $currentHash = (string) ($item['current_hash'] ?? '');

            return (string) ($item['last_scan_id'] ?? '') === $scanId
                && $trustedHash !== ''
                && $currentHash !== ''
                && $trustedHash !== $currentHash;
        }));

        usort($items, static function (array $left, array $right): int {
            $leftTime = strtotime((string) ($left['last_seen_at'] ?? $left['changed_at'] ?? '')) ?: 0;
            $rightTime = strtotime((string) ($right['last_seen_at'] ?? $right['changed_at'] ?? '')) ?: 0;

            return $rightTime <=> $leftTime;
        });

        return $items;
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(int $limit = 12): array
    {
        $items = $this->items(-1, '');
        $pending = array_values(array_filter($items, static function (array $item): bool {
            return (string) ($item['status'] ?? '') === 'pending';
        }));
        $available = array_values(array_filter($items, static function (array $item): bool {
            return !empty($item['shadow_available']);
        }));

        return [
            'directory' => $this->shadowDirectory(),
            'index_path' => $this->indexPath(),
            'total' => count($items),
            'pending' => count($pending),
            'available' => count($available),
            'recent' => array_slice($items, 0, max(1, min(50, $limit))),
            'pending_items' => array_slice($pending, 0, max(1, min(50, $limit))),
        ];
    }

    public function beginIndexBatch(): void
    {
        if ($this->requiresIndexLock()) { $this->acquireIndexMutationLock(); }
        $this->indexBatchDepth++;
    }

    /**
     * An index batch for a scan. It only knows single files, so with a large index it does not read or write all of it.
     */
    public function beginScanBatch(): void
    {
        $this->beginIndexBatch();
        $this->batchChanges = $this->openIndexFile() ? [] : null;
    }

    /** Whether a scan can work without the complete index in memory. */
    public function readsSingleEntries(): bool
    {
        return $this->openIndexFile();
    }

    /** At the end of a scan: one complete index again, also for an older version of the plugin. */
    public function mergeScanChanges(): void
    {
        if (ShadowIndexFile::changes($this->changesPath()) === null) {
            return;
        }
        try {
            $this->acquireIndexMutationLock();
        } catch (ShadowIndexBusy $error) {
            // Every reader also reads the separate changes. A later scan can merge them.
            return;
        }
        try {
            if ($this->openIndexFile() && $this->indexFile !== null) {
                $this->indexFile->mergeChanges();
            }
        } finally {
            $this->releaseIndexMutationLock();
        }
    }

    public function commitIndexBatch(): void
    {
        if ($this->indexBatchDepth <= 0) {
            return;
        }

        $this->indexBatchDepth--;
        if ($this->indexBatchDepth === 0) {
            try {
                if ($this->indexDirty && $this->batchChanges !== null && $this->indexFile !== null) {
                    $this->indexFile->save($this->batchChanges);
                    $this->finishShadowWrites(true);
                    $this->indexDirty = false;
                } elseif ($this->indexDirty) {
                    $items = is_array($this->indexCache) ? $this->indexCache : [];
                    $this->persistIndex($items);
                    $this->indexDirty = false;
                }
            } finally { $this->releaseIndexMutationLock(); }
        }
    }

    private function requiresIndexLock(): bool
    {
        return !is_resource($this->indexMutationLock);
    }

    private function withIndexMutation(callable $operation): array
    {
        $this->acquireIndexMutationLock();
        try { return $operation(); }
        finally { $this->releaseIndexMutationLock(); }
    }

    private function acquireIndexMutationLock(): void
    {
        if (is_resource($this->indexMutationLock)) { throw new \RuntimeException('The shadow index lock is already held.'); }
        $this->storage->ensure();
        $directory = $this->shadowDirectory();
        $this->ensureDirectory($directory);
        $experimental = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        if ($experimental) {
            PrivateStoragePath::assertOutsideServedRoot($directory);
        }
        $path = $directory . '/.index.lock';
        if (is_link($path) || !($handle = @fopen($path, 'c+b'))) { throw new \RuntimeException('The shadow index lock is unavailable.'); }
        if (!flock($handle, LOCK_EX | LOCK_NB, $wouldBlock)) {
            fclose($handle);
            if ($wouldBlock) {
                throw new ShadowIndexBusy('The shadow index is busy.');
            }
            throw new \RuntimeException('The shadow index could not be locked.');
        }
        $opened = fstat($handle);
        clearstatcache(true, $path);
        $linked = @lstat($path);
        if (is_link($path) || !is_array($opened) || !is_array($linked)
            || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']) {
            flock($handle, LOCK_UN); fclose($handle);
            throw new \RuntimeException('The shadow index lock changed.');
        }
        $this->indexMutationLock = $handle;
        $this->indexFileOpen = false;
        $this->lastItem = null;
        $this->indexCache = null;
        $this->pendingCache = null;
        if ($experimental) {
            try {
                $this->initializeCoordinatedIndex();
            } catch (\Throwable $error) {
                $this->releaseIndexMutationLock();
                throw $error;
            }
        }
    }

    private function initializeCoordinatedIndex(): void
    {
        $directory = $this->shadowDirectory();
        $marker = $directory . '/.index-initialized';
        $index = $this->indexPath();
        if (is_link($marker) || is_link($index)) { throw new \RuntimeException('The shadow index initialization is invalid.'); }
        $hasMarker = is_file($marker);
        $hasIndex = is_file($index);
        if ($hasMarker !== $hasIndex) { throw new \RuntimeException('The shadow index is partially initialized and requires review.'); }
        if ($hasMarker) {
            if (@file_get_contents($marker) !== "shieldx-shadow-index-v2\n") {
                throw new \RuntimeException('The shadow index initialization marker is invalid.');
            }
            return;
        }
        $entries = @scandir($directory);
        if (!is_array($entries) || array_diff($entries, ['.', '..', '.index.lock']) !== []) {
            throw new \RuntimeException('Existing shadow data requires explicit review before coordinated writes.');
        }
        $handle = @fopen($marker, 'x+b');
        if (!is_resource($handle)) { throw new \RuntimeException('The shadow index marker could not be created.'); }
        try {
            $data = "shieldx-shadow-index-v2\n";
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Write and sync the private index marker while holding its local handle.
            if (!@chmod($marker, 0600) || fwrite($handle, $data) !== strlen($data) || !fflush($handle) || !function_exists('fsync') || !fsync($handle)) {
                throw new \RuntimeException('The shadow index marker could not be synchronized.');
            }
        } finally { fclose($handle); }
        $dir = @fopen($directory, 'r');
        if (!is_resource($dir)) { throw new \RuntimeException('The shadow index directory is unavailable.'); }
        try { if (!fsync($dir)) { throw new \RuntimeException('The shadow index directory could not be synchronized.'); } }
        finally { fclose($dir); }
        $this->persistIndex([]);
    }

    /** Drop the decoded index. It is read again when it is needed. An open index batch keeps its copy. */
    public function releaseMemory(): void
    {
        if (!is_resource($this->indexMutationLock) && $this->indexBatchDepth === 0 && !$this->indexDirty) {
            $this->indexCache = null;
            $this->committedIndex = null;
            $this->pendingCache = null;
            $this->lastItem = null;
            $this->indexFileOpen = false;
            $this->indexFile = null;
        }
    }

    private function releaseIndexMutationLock(): void
    {
        if (is_resource($this->indexMutationLock)) {
            $this->finishShadowWrites(false);
            $this->indexDirty = false;
            flock($this->indexMutationLock, LOCK_UN);
            fclose($this->indexMutationLock);
            $this->indexMutationLock = null;
            $this->indexCache = null;
            $this->batchChanges = null;
            $this->lastItem = null;
            $this->indexFileOpen = false;
            if ($this->indexFile !== null && DIRECTORY_SEPARATOR !== '/') {
                $this->indexFile->closeHandle();
            }
        }
    }

    public function __destruct()
    {
        $this->releaseIndexMutationLock();
    }

    private function captureTrusted(string $path, string $source, string $hash, array $metadata, int $userId, string $reason): array
    {
        if ($path === '' || $this->isIgnoredRuntimePath($path)) {
            return $this->result(false, 'The selected file could not be shadowed.', $path);
        }

        $this->storage->ensure();
        $shadow = $this->shadowPath($path, true);
        $this->ensureDirectory(dirname($shadow));

        if (!$this->publishShadow($source, $shadow, $hash)) {
            return $this->result(false, 'Could not write the shadow copy.', $path);
        }

        $index = $this->withoutOlderName($this->indexFor($path), $path, false);
        $previous = self::unpack($index[$path] ?? '');
        $item = $this->trustedItem($path, $previous, $hash, $this->fileSize($source),
            (string) ($metadata['modified_at'] ?? $this->fileModifiedAt($source)), $userId, $reason);
        $index[$path] = self::pack($item);
        $this->writeIndex($index);

        return $this->result(true, 'Trusted shadow copy updated.', $path, ['item' => $item]);
    }

    /**
     * Older scans outside the admin area could save this file relative to the WordPress folder. Continue that entry.
     *
     * @param array<string,string> $index
     * @return array<string,string>
     */
    private function withoutOlderName(array $index, string $path, bool $keepCopy = true): array
    {
        $older = $this->rootPath() === WordPressPaths::root() ? ScanFile::olderName($path) : '';
        $item = $older !== '' && $older !== $path ? self::unpack($index[$older] ?? '') : null;
        if (!is_array($item) || ScanFile::currentPath($older, (string) ($item['current_hash'] ?? '')) !== $path) {
            return $index;
        }
        if (!isset($index[$path])) {
            $trusted = $this->sanitizeHash((string) ($item['trusted_hash'] ?? ''));
            $copy = $this->shadowPath($older);
            if ($keepCopy && $trusted !== '' && is_file($copy)) {
                $target = $this->shadowPath($path, true);
                $this->ensureDirectory(dirname($target));
                $item['shadow_available'] = $this->publishShadow($copy, $target, $trusted);
            } else {
                $item['shadow_available'] = false;
            }
            $item['path'] = $path;
            $item['shadow_path'] = $this->shadowPath($path);
            $index[$path] = self::pack($item);
        }
        unset($index[$older]);

        return $index;
    }

    private function publishShadow(string $source, string $shadow, string $hash): bool
    {
        if (is_link($shadow) || (file_exists($shadow) && !is_file($shadow))) {
            return false;
        }
        $stage = FileStorage::temporaryFile(dirname($shadow), 'shadow');
        if ($stage === null) {
            return false;
        }
        try {
            if (!@copy($source, $stage) || @hash_file('sha256', $stage) !== $hash || !@chmod($stage, 0600)) {
                return false;
            }
            $first = !array_key_exists($shadow, $this->shadowRollback);
            $previous = '';
            if ($first && is_file($shadow)) {
                $previous = $stage . '.previous';
                if (!function_exists('link') || !@link($shadow, $previous)) {
                    // Some shared hosts do not support hard links. Keep a private fallback copy.
                    if (!@copy($shadow, $previous) || !@chmod($previous, 0600) || @hash_file('sha256', $previous) !== @hash_file('sha256', $shadow)) {
                        $this->removeStagingFile($previous);
                        return false;
                    }
                }
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publish only the verified private sibling, without truncating the old copy.
            if (!@rename($stage, $shadow)) {
                $this->removeStagingFile($previous);
                return false;
            }
            if ($first) {
                $this->shadowRollback[$shadow] = $previous;
            }
            return true;
        } finally {
            $this->removeStagingFile($stage);
        }
    }

    private function removeStagingFile(string $path): void
    {
        if ($path !== '' && is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Clean up only private shadow files reserved by this write.
            @unlink($path);
        }
    }

    private function finishShadowWrites(bool $committed): void
    {
        foreach ($this->shadowRollback as $shadow => $previous) {
            if ($committed) {
                $this->removeStagingFile($previous);
            } elseif ($previous === '') {
                $this->removeStagingFile($shadow);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Restore the prior private bytes if index publication failed.
                if (!@rename($previous, $shadow)) {
                    \ShieldX\Support\ErrorLog::write('SHIELD-X could not restore a prior shadow copy after an index write failure.');
                }
            }
        }
        $this->shadowRollback = [];
    }

    public function trustedItem(string $path, ?array $previous, string $hash, int $size, string $modifiedAt, int $userId, string $reason = 'admin_confirmed'): array
    {
        $item = $previous ?? $this->emptyItem($path);
        $now = gmdate('c');
        $item['path'] = $path;
        $item['status'] = 'trusted';
        $item['trusted_hash'] = $hash;
        $item['trusted_size'] = $size;
        $item['trusted_modified_at'] = $modifiedAt;
        $item['trusted_at'] = $now;
        $item['trusted_by'] = $userId;
        $item['trusted_reason'] = $reason;
        $item['shadow_available'] = true;
        $item['shadow_path'] = $this->shadowPath($path);
        $item['current_hash'] = $hash;
        $item['current_size'] = $size;
        $item['current_modified_at'] = $modifiedAt;
        $item['last_seen_at'] = $now;
        $item['confirmed_at'] = $reason === 'admin_confirmed' ? $now : (string) ($item['confirmed_at'] ?? '');
        $item['confirmed_by'] = $reason === 'admin_confirmed' ? $userId : (int) ($item['confirmed_by'] ?? 0);
        unset($item['previous_hash'], $item['changed_at'], $item['last_scan_id'], $item['last_scan_at'], $item['signed_addon_hash'], $item['wordpress_package_hash']);

        return $item;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function items(int $limit, string $status): array
    {
        $items = $this->newestFirst(array_values($this->indexedWith($status)));

        return $limit === -1 ? $items : array_slice($items, 0, max(1, min(200, $limit)));
    }

    /**
     * @param array<int,array<string,mixed>> $items
     * @return array<int,array<string,mixed>>
     */
    private function newestFirst(array $items): array
    {
        usort($items, static function (array $left, array $right): int {
            $leftTime = strtotime((string) ($left['last_seen_at'] ?? $left['trusted_at'] ?? '')) ?: 0;
            $rightTime = strtotime((string) ($right['last_seen_at'] ?? $right['trusted_at'] ?? '')) ?: 0;

            return $rightTime <=> $leftTime;
        });

        return $items;
    }

    /**
     * Files that wait for a review. Admin pages ask for them, and a large site has tens of thousands of other
     * entries, so only the waiting ones are checked on the disk.
     *
     * @return array<string,array<string,mixed>>
     */
    private function pendingIndex(): array
    {
        $pending = static function ($item): bool {
            return is_array($item) && (string) ($item['status'] ?? '') === 'pending';
        };
        if (is_array($this->indexCache) || is_resource($this->indexMutationLock)) {
            return $this->indexedWith('pending');
        }
        if ($this->pendingCache !== null) {
            return $this->pendingCache;
        }
        $items = [];
        $experimental = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        list($stored, $changes) = $this->withChanges(function (string &$hash) use ($experimental): array {
            return $this->readIndexItems($experimental, $hash, '"pending"');
        });
        foreach ($changes as $path => $packed) {
            $stored[$path] = self::unpack((string) $packed);
        }
        foreach (array_filter($stored, $pending) as $path => $item) {
            $item = $this->checkedItem((string) $path, $item);
            if ($item !== null) {
                $items[$item['path']] = $item;
            }
        }

        return $this->pendingCache = $items;
    }

    /**
     * Decoded entries with this status. An empty status means all of them.
     *
     * @return array<string,array<string,mixed>>
     */
    private function indexedWith(string $status): array
    {
        $found = [];
        // The complete decoded list of a large site does not fit in 128 MB.
        if ($status === '' && function_exists('wp_raise_memory_limit')) {
            wp_raise_memory_limit('admin');
        }
        foreach ($this->index() as $path => $packed) {
            if ($status !== '' && strpos($packed, '"' . $status . '"') === false) {
                continue;
            }
            $item = self::unpack($packed);
            if (is_array($item) && ($status === '' || (string) ($item['status'] ?? '') === $status)) {
                $found[$path] = $item;
            }
        }

        return $found;
    }

    /** @param array<string,mixed> $item */
    private static function pack(array $item): string
    {
        $json = wp_json_encode($item);
        if (!is_string($json)) {
            throw new \RuntimeException('A coordinated shadow index write is unavailable.');
        }

        // Older PHP versions reserve up to 4 KB for each encoded text. A copy has the real length.
        return substr($json . ' ', 0, -1);
    }

    /** @return array<string,mixed>|null */
    private static function unpack(string $packed): ?array
    {
        return $packed === '' ? null : \ShieldX\Support\Json::decodeArrayRaw($packed, 0);
    }

    /**
     * @return array<string,string>
     */
    private function index(): array
    {
        if (is_array($this->indexCache)) {
            return $this->indexCache;
        }
        if ($this->batchChanges !== null) {
            // Something in this batch needs every entry. Go on with the complete index.
            $changes = $this->batchChanges;
            $this->batchChanges = null;
            $this->indexCache = array_filter(array_replace($this->index(), $changes), 'is_string');

            return $this->indexCache;
        }
        $experimental = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        $locked = is_resource($this->indexMutationLock);
        // Another worker can change the index at any time, so only identical bytes may use the decoded copy.
        if (!$experimental && $this->committedIndex !== null) {
            $path = $this->indexPath();
            if (!is_link($path) && is_file($path) && ShadowIndexFile::changes($this->changesPath()) === null
                && @hash_file('sha256', $path) === $this->committedIndex['hash']) {
                return $this->indexCache = $this->committedIndex['items'];
            }
            // Free the old copy before another one is decoded.
            $this->committedIndex = null;
        }
        $hash = '';
        $normalized = $this->packedIndex($experimental || $locked, true, $hash);

        // Scans can ask about thousands of files; keep this decoded index hot for the request.
        $this->indexCache = $normalized;
        if ($locked && !$experimental && $hash !== '') {
            $this->committedIndex = ['hash' => $hash, 'items' => $normalized];
        }

        return $this->indexCache;
    }

    /**
     * One stored entry with its current path and copy. Null when this path is not reviewed.
     *
     * @param array<string,mixed> $item
     * @return array<string,mixed>|null
     */
    private function checkedItem(string $path, array $item): ?array
    {
        $experimental = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        $relative = $this->normalizeRelativePath((string) ($item['path'] ?? $path));
        if ($relative === '' || $this->isIgnoredRuntimePath($relative)) {
            if (!$experimental && $relative !== '' && ScannerRemediation::isProtectedShadowPath($relative)) {
                $this->removeLegacyShadow($relative);
            }
            return null;
        }
        if (!$experimental) {
            $this->migrateLegacyShadow($relative, isset($item['shadow_path']) && is_scalar($item['shadow_path']) ? (string) $item['shadow_path'] : '');
        }
        $item['path'] = $relative;
        $item['shadow_path'] = $this->shadowPath($relative);
        $item['shadow_available'] = !empty($item['shadow_available']) && is_file($item['shadow_path']);

        return $item;
    }

    /**
     * Entries that contain a text, without decoding the others: a complete list of a large site needs over 100 MB.
     * Null when the file does not have the plain form that persistIndex() writes. Then decode all of it.
     *
     * @return array<string,mixed>|null
     */
    private static function entriesWith(string $text, string $contents): ?array
    {
        if (preg_match('/\A\{"format":"shieldx-shadow-index-v1","updated_at":"[^"\\\\]*","items":\{/', $contents, $match) !== 1) {
            return null;
        }
        $offset = strlen($match[0]);
        $string = '"(?:[^"\\\\]++|\\\\.)*+"';
        $entry = '/\G' . $string . ':\{(?:[^{}\[\]"]++|' . $string . ')*+\}([,}])/s';
        $found = [];
        do {
            if (preg_match($entry, $contents, $match, 0, $offset) !== 1) {
                return null;
            }
            $offset += strlen($match[0]);
            if (strpos($match[0], $text) !== false) {
                $decoded = \ShieldX\Support\Json::decodeArrayRaw('{' . substr($match[0], 0, -1) . '}', 0);
                if ($decoded === null) {
                    return null;
                }
                $found += $decoded;
            }
        } while ($match[1] === ',');

        return rtrim(substr($contents, $offset)) === '}' ? $found : null;
    }

    /**
     * The index with packed entries. The file is read in pieces, so it is never in memory twice.
     *
     * @param bool $check Bring every entry to its current path and copy. Otherwise entries stay as stored.
     * @return array<string,string>
     */
    private function packedIndex(bool $strict, bool $check, string &$hash = ''): array
    {
        $packed = [];
        $add = function (string $path, $item, string $stored = '') use (&$packed, $check): void {
            if ($check) {
                $item = is_array($item) ? $this->checkedItem($path, $item) : null;
                if ($item !== null) {
                    $packed[$item['path']] = self::pack($item);
                }
            } else {
                // An entry that is not a list is kept, so that the caller can refuse it.
                $packed[$path] = $stored !== '' ? $stored : (string) wp_json_encode($item);
            }
        };
        list(, $changes, $hash) = $this->withChanges(function (string &$hash) use (&$packed, $add, $strict): array {
            $packed = [];
            if (!$this->eachStoredEntry($add, $hash)) {
                // Another form of the file: decode all of it.
                $packed = [];
                $hash = '';
                $items = $this->readIndexItems($strict, $hash);
                foreach (array_keys($items) as $path) {
                    $item = $items[$path];
                    unset($items[$path]);
                    $add((string) $path, $item);
                }
            }

            return [];
        });
        foreach ($changes as $path => $stored) {
            unset($packed[$path]);
            if ($stored !== null) {
                $add((string) $path, self::unpack($stored), $stored);
            }
        }
        if ($changes !== []) {
            // The hash of the index file alone does not stand for these entries.
            $hash = '';
        }

        return $packed;
    }

    /**
     * Read the index together with the changes that a scan saved next to it.
     *
     * @param callable $read Gets a variable for the hash of the index file.
     * @return array{0:array<string,mixed>,1:array<string,string|null>,2:string}
     */
    private function withChanges(callable $read): array
    {
        $locked = is_resource($this->indexMutationLock);
        for ($try = 0; ; ++$try) {
            $changes = ShadowIndexFile::changes($this->changesPath());
            $hash = '';
            $items = $read($hash);
            if ($changes === null) {
                return [$items, [], $hash];
            }
            if ($hash === '') {
                $hash = (string) @hash_file('sha256', $this->indexPath());
            }
            if ($changes['index'] === $hash) {
                return [$items, $changes['items'], $hash];
            }
            // Without the lock another worker can merge the changes between the two reads. Otherwise they are out of date.
            if ($locked || $try >= 2) {
                return [$items, [], $hash];
            }
        }
    }

    /** Pass every entry of the plain form that persistIndex() writes to a callback. False when the file has another form. */
    private function eachStoredEntry(callable $add, string &$hash): bool
    {
        $path = $this->indexPath();
        clearstatcache(true, $path);
        $handle = !is_link($path) && is_file($path) ? @fopen($path, 'rb') : false;
        if (!is_resource($handle)) {
            return false;
        }
        try {
            $found = ShadowIndexFile::each($handle, static function (string $path, string $stored) use ($add): bool {
                $item = \ShieldX\Support\Json::decodeArrayRaw($stored, 0);
                if ($item === null) {
                    return false;
                }
                $add($path, $item, $stored);

                return true;
            });
            $hash = (string) $found;

            return $found !== null;
        } finally {
            fclose($handle);
        }
    }

    /** @param string $needed Only entries that contain this text are needed. Others can be left out. */
    private function readIndexItems(bool $strict, string &$hash = '', string $needed = ''): array
    {
        $path = $this->indexPath();
        clearstatcache(true, $path);
        if (is_link($path) || (file_exists($path) && (!is_file($path) || !is_readable($path)))
            || (!is_file($path) && is_file($this->shadowDirectory() . '/.index-initialized'))) {
            if ($strict) {
                throw new \RuntimeException('The shadow index is unavailable.');
            }
            return [];
        }
        if (!is_file($path)) {
            return [];
        }
        $contents = file_get_contents($path);
        $entries = !$strict && $needed !== '' && is_string($contents) ? self::entriesWith($needed, $contents) : null;
        if ($entries !== null) {
            return $entries;
        }
        // The complete list of a large site does not fit in 128 MB. Admin pages already have this limit, their form and AJAX requests do not.
        if (function_exists('wp_raise_memory_limit')) {
            wp_raise_memory_limit('admin');
        }
        $decoded = is_string($contents) ? \ShieldX\Support\Json::decodeArrayRaw($contents, 0) : null;
        if (($decoded['format'] ?? '') !== 'shieldx-shadow-index-v1' || !is_array($decoded['items'] ?? null)) {
            if ($strict) {
                throw new \RuntimeException('The shadow index is corrupt or has an invalid format.');
            }
            return [];
        }
        if (is_resource($this->indexMutationLock)) {
            $hash = hash('sha256', $contents);
        }
        return $decoded['items'];
    }

    /**
     * @param array<string,string> $items
     */
    private function writeIndex(array $items): void
    {
        $this->lastItem = null;
        if ($this->batchChanges !== null) {
            // indexFor() gave these entries. A name that is gone now was replaced by the current name of the file.
            foreach ($this->batchNames as $name) {
                $this->batchChanges[$name] = $items[$name] ?? null;
            }
            $this->indexDirty = true;
            return;
        }
        if ($this->indexBatchDepth > 0) {
            $this->indexCache = $items;
            $this->indexDirty = true;
            return;
        }

        $this->persistIndex($items);
    }

    /**
     * @param array<string,string> $items
     */
    private function persistIndex(array $items): void
    {
        $this->storage->ensure();
        $this->ensureDirectory($this->shadowDirectory());
        ksort($items);

        if (!is_resource($this->indexMutationLock)) {
            throw new \RuntimeException('A coordinated shadow index write is unavailable.');
        }
        if ($this->indexFile !== null) {
            $this->indexFile->close();
            $this->indexFileOpen = false;
        }
        $directory = $this->shadowDirectory();
        $temporary = $directory . '/.index-' . bin2hex(random_bytes(16)) . '.tmp';
        $handle = @fopen($temporary, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The shadow index temporary file is unavailable.');
        }
        $digest = hash_init('sha256');
        $write = static function (string $data) use ($handle, $digest): bool {
            hash_update($digest, $data);

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Publish the private shadow index atomically and remove its temporary file on failure.
            return fwrite($handle, $data) === strlen($data);
        };
        try {
            $written = @chmod($temporary, 0600);
            $data = '{"format":"shieldx-shadow-index-v1","updated_at":' . wp_json_encode(gmdate('c')) . ',"items":' . ($items === [] ? '[' : '{');
            $separator = '';
            foreach ($items as $path => $packed) {
                $key = wp_json_encode((string) $path);
                if (!is_string($key)) {
                    throw new \RuntimeException('A coordinated shadow index write is unavailable.');
                }
                $data .= $separator . $key . ':' . $packed;
                $separator = ',';
                if (strlen($data) >= self::INDEX_CHUNK_BYTES) {
                    $written = $write($data) && $written;
                    $data = '';
                }
            }
            $written = $write($data . ($items === [] ? ']' : '}') . "}\n") && $written;
            if (!$written || !fflush($handle)
                || (function_exists('fsync') && !fsync($handle))) {
                throw new \RuntimeException('The shadow index could not be synchronized.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Publish the private shadow index atomically and remove its temporary file on failure.
            @unlink($temporary);
            throw $error;
        }
        fclose($handle);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publish the private shadow index atomically and remove its temporary file on failure.
        if (!@rename($temporary, $this->indexPath())) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Publish the private shadow index atomically and remove its temporary file on failure.
            @unlink($temporary);
            throw new \RuntimeException('The shadow index could not be committed.');
        }
        $this->finishShadowWrites(true);
        // The new index contains these changes. Without this line they would be ignored, because its hash is different.
        $this->removeStagingFile($this->changesPath());
        if ($this->committedIndex !== null) {
            $this->committedIndex = ['hash' => hash_final($digest), 'items' => $items];
        }
        if (function_exists('fsync') && DIRECTORY_SEPARATOR === '/') {
            $dir = @fopen($directory, 'r');
            if (!is_resource($dir)) {
                throw new \RuntimeException('The shadow index directory is unavailable.');
            }
            try {
                if (!fsync($dir)) {
                    throw new \RuntimeException('The shadow index directory could not be synchronized.');
                }
            } finally {
                fclose($dir);
            }
        }
        $this->indexCache = $items;
    }

    /**
     * @return array<string,mixed>|null
     */
    private function item(string $relativePath): ?array
    {
        if ($this->batchChanges !== null && array_key_exists($relativePath, $this->batchChanges)) {
            return self::unpack((string) $this->batchChanges[$relativePath]);
        }
        if ($this->indexCache !== null || !$this->openIndexFile() || $this->indexFile === null) {
            return self::unpack($this->index()[$relativePath] ?? '');
        }
        if ($this->lastItem === null || $this->lastItem[0] !== $relativePath) {
            $item = self::unpack((string) $this->indexFile->get($relativePath));
            $checked = $item === null ? null : $this->checkedItem($relativePath, $item);
            $this->lastItem = [$relativePath, $checked];
            if ($this->batchChanges !== null && $checked !== null && ($item['shadow_path'] ?? '') !== $checked['shadow_path']) {
                // The copy has moved to its current name. Save that, or the copy is lost after the next change of the name.
                $this->batchChanges[$relativePath] = self::pack($checked);
                $this->indexDirty = true;
            }
        }

        return $this->lastItem[1];
    }

    /** Open a large index for single entries. The result stays valid until the lock changes. */
    private function openIndexFile(): bool
    {
        if ($this->indexFileOpen) {
            return true;
        }
        $locked = is_resource($this->indexMutationLock);
        // Without the lock Windows could not replace the file while it is open here.
        if ((!$locked && DIRECTORY_SEPARATOR !== '/')
            || (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true)) {
            return false;
        }
        $path = $this->indexPath();
        clearstatcache(true, $path);
        if (!is_file($path) || filesize($path) < self::LARGE_INDEX_BYTES) {
            return false;
        }
        $this->indexFile = $this->indexFile ?? new ShadowIndexFile();

        return $this->indexFileOpen = $this->indexFile->open($path, $this->changesPath(), $locked, function (string $name): bool {
            return $this->normalizeRelativePath($name) === $name && !$this->isIgnoredRuntimePath($name);
        });
    }

    /**
     * The entries that a change of this file can touch: all of them, or only its own names in a batch with single entries.
     *
     * @return array<string,string>
     */
    private function indexFor(string $path): array
    {
        if ($this->batchChanges === null) {
            return $this->index();
        }
        $older = $this->rootPath() === WordPressPaths::root() ? ScanFile::olderName($path) : '';
        $this->batchNames = $older === '' ? [$path] : [$path, $older];
        $index = [];
        foreach ($this->batchNames as $name) {
            $item = $this->item($name);
            if ($item !== null) {
                $index[$name] = self::pack($item);
            }
        }

        return $index;
    }

    /**
     * @return array<string,mixed>
     */
    private function emptyItem(string $path): array
    {
        return [
            'path' => $path,
            'status' => 'trusted',
            'trusted_hash' => '',
            'trusted_size' => 0,
            'trusted_modified_at' => '',
            'trusted_at' => '',
            'trusted_by' => 0,
            'trusted_reason' => '',
            'current_hash' => '',
            'current_size' => 0,
            'current_modified_at' => '',
            'last_seen_at' => '',
            'shadow_available' => false,
            'shadow_path' => $this->shadowPath($path),
            'detections' => 0,
        ];
    }

    private function sourceFromRelative(string $relativePath, bool $mustExist = true): string
    {
        $relativePath = $this->normalizeRelativePath($relativePath);
        if ($relativePath === '') {
            return '';
        }

        $root = $this->rootPath();
        $candidate = $root . '/' . $relativePath;
        if (!$this->isInsideRoot($candidate) || $this->hasSymlinkComponent($candidate)) {
            return '';
        }

        return (!$mustExist || is_file($candidate)) ? $candidate : '';
    }

    private function safeSourcePath(string $relativePath, string $sourcePath): string
    {
        $relativePath = $this->normalizeRelativePath($relativePath);
        if ($relativePath === '' || $sourcePath === '' || !is_file($sourcePath)) {
            return '';
        }

        $sourceReal = realpath($sourcePath);
        if (!is_string($sourceReal) || !$this->isInsideRoot($sourceReal)) {
            return '';
        }

        $expected = $this->sourceFromRelative($relativePath);

        return $expected !== '' && realpath($expected) === $sourceReal ? $sourceReal : '';
    }

    private function shadowPath(string $relativePath, bool $forWrite = false): string
    {
        $hash = $this->shadowPathDigest($relativePath);

        return $this->storage->sensitiveFile($this->shadowDirectory() . '/files/' . substr($hash, 0, 2) . '/' . $hash . '.shadow', $forWrite);
    }

    private function legacyShadowPath(string $relativePath): string
    {
        $hash = hash('sha256', $this->normalizeRelativePath($relativePath));

        return $this->shadowDirectory() . '/files/' . substr($hash, 0, 2) . '/' . $hash . '.shadow';
    }

    private function shadowPathDigest(string $relativePath): string
    {
        $key = '';
        if (function_exists('wp_salt')) {
            try {
                $key = trim((string) wp_salt('secure_auth'));
            } catch (\Throwable $error) {
                $key = '';
            }
        }

        return hash_hmac('sha256', $this->normalizeRelativePath($relativePath), $key !== '' ? $key : 'shieldx-shadow-path-fallback-v2');
    }

    private function migrateLegacyShadow(string $relativePath, string $indexedShadowPath = ''): void
    {
        $newPath = $this->shadowPath($relativePath);
        $candidates = [];
        $indexedPath = $this->safeIndexedShadowPath($indexedShadowPath);
        if ($indexedPath !== '' && $indexedPath !== $newPath) {
            $candidates[] = $indexedPath;
        }
        $legacyPath = $this->legacyShadowPath($relativePath);
        if ($legacyPath !== $newPath && !in_array($legacyPath, $candidates, true)) {
            $candidates[] = $legacyPath;
        }

        foreach ($candidates as $candidate) {
            if (is_file($newPath) || is_link($newPath)) {
                return;
            }
            if (!is_file($candidate) || is_link($candidate)) {
                continue;
            }

            $this->ensureDirectory(dirname($newPath));
            if (!copy($candidate, $newPath)) {
                continue;
            }
            @chmod($newPath, 0600);

            $newHash = $this->fileHash($newPath);
            $candidateHash = $this->fileHash($candidate);
            if ($newHash !== '' && $candidateHash !== '' && hash_equals($candidateHash, $newHash)) {
                $this->deleteShadowPath($candidate);
                return;
            }

            $this->deleteShadowPath($newPath);
        }
    }

    private function safeIndexedShadowPath(string $path): string
    {
        $path = str_replace('\\', '/', trim($path));
        $base = rtrim(str_replace('\\', '/', $this->shadowDirectory()), '/');
        $prefix = $base . '/files/';
        if ($path === '' || $base === '' || stripos($path, $prefix) !== 0) {
            return '';
        }

        $relative = substr($path, strlen($prefix));
        if (preg_match('/^[a-f0-9]{2}\/(?:[a-f0-9]{32}-)?[a-f0-9]{64}\.shadow$/i', $relative) !== 1) {
            return '';
        }

        return $base . '/files/' . $relative;
    }

    private function removeLegacyShadow(string $relativePath): void
    {
        $legacyPath = $this->legacyShadowPath($relativePath);
        if (is_file($legacyPath) && !is_link($legacyPath)) {
            $this->deleteShadowPath($legacyPath);
        }
    }

    private function deleteShadowPath(string $path): void
    {
        if (function_exists('wp_delete_file')) {
            wp_delete_file($path);
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- PHPUnit runs without the WordPress file API.
        @unlink($path);
    }

    public function shadowDirectory(): string
    {
        return $this->storage->baseDir() . '/shadow';
    }

    private function indexPath(): string
    {
        return $this->storage->sensitiveFile($this->shadowDirectory() . '/index.json', true);
    }

    /** Changes that a scan saved since the last complete write of the index. */
    private function changesPath(): string
    {
        return $this->storage->sensitiveFile($this->shadowDirectory() . '/index-changes.jsonl', true);
    }

    private function rootPath(): string
    {
        $root = $this->rootDir !== '' ? $this->rootDir : WordPressPaths::root();
        $root = $root !== '' ? $root : getcwd();
        $root = is_string($root) ? $root : sys_get_temp_dir();

        return rtrim(str_replace('\\', '/', $root), '/');
    }

    private function normalizeRelativePath(string $path): string
    {
        $path = ScanRuleEngine::normalizePath($path);
        if ($path === '' || strpos($path, "\0") !== false || strpos($path, '../') !== false || strpos($path, '..\\') !== false || strpos($path, 'db:') === 0) {
            return '';
        }

        if (preg_match('/^[A-Za-z]:\//', $path) === 1 || strpos($path, '/') === 0) {
            $root = $this->rootPath();
            if ($root !== '' && strpos($path, $root . '/') === 0) {
                $path = substr($path, strlen($root) + 1);
            } else {
                return '';
            }
        }

        return ltrim($path, '/');
    }

    private function isIgnoredRuntimePath(string $relativePath): bool
    {
        $path = strtolower($this->normalizeRelativePath($relativePath));
        if ($path === '') {
            return true;
        }

        if (ScannerRemediation::isProtectedShadowPath($path)) {
            return true;
        }

        if ($this->isManagedStoragePath($path)) {
            return true;
        }

        $basename = basename($path);
        if ($basename === 'debug.log' || $basename === 'error_log') {
            return true;
        }

        return preg_match('/\.log(?:\.\d+)?(?:\.gz)?$/', $path) === 1;
    }

    private function isManagedStoragePath(string $relativePath): bool
    {
        $root = $this->rootPath();
        $storage = rtrim(str_replace('\\', '/', $this->storage->baseDir()), '/');
        if ($root === '' || $storage === '' || $storage === $root || strpos($storage, $root . '/') !== 0) {
            return false;
        }

        $storageRelative = strtolower(ltrim(substr($storage, strlen($root) + 1), '/'));
        $relativePath = strtolower(ltrim($relativePath, '/'));

        return $storageRelative !== ''
            && ($relativePath === $storageRelative || strpos($relativePath . '/', $storageRelative . '/') === 0);
    }

    private function isInsideRoot(string $path): bool
    {
        $real = realpath($path);
        $root = realpath($this->rootPath());
        if (!is_string($real) || !is_string($root)) {
            $real = str_replace('\\', '/', $path);
            $root = $this->rootPath();
        } else {
            $real = str_replace('\\', '/', $real);
            $root = str_replace('\\', '/', $root);
        }

        $root = rtrim($root, '/');

        return $real === $root || strpos($real, $root . '/') === 0;
    }

    private function hasSymlinkComponent(string $path): bool
    {
        $root = rtrim($this->rootPath(), '/');
        $path = str_replace('\\', '/', $path);
        if ($root === '' || ($path !== $root && strpos($path, $root . '/') !== 0)) {
            return true;
        }

        $relative = ltrim(substr($path, strlen($root)), '/');
        $current = $root;
        foreach (explode('/', $relative) as $component) {
            if ($component === '' || $component === '.') {
                continue;
            }
            $current .= '/' . $component;
            if (is_link($current)) {
                return true;
            }
        }

        return false;
    }

    private function fileHash(string $path): string
    {
        $hash = is_file($path) ? hash_file('sha256', $path) : false;

        return is_string($hash) ? $hash : '';
    }

    private function fileSize(string $path): int
    {
        return is_file($path) ? (int) filesize($path) : 0;
    }

    private function fileModifiedAt(string $path): string
    {
        $modified = is_file($path) ? (int) filemtime($path) : 0;

        return $modified > 0 ? gmdate('Y-m-d H:i:s', $modified) : gmdate('Y-m-d H:i:s');
    }

    private function isTextCandidate(string $path): bool
    {
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));

        return in_array($extension, ['php', 'phtml', 'phar', 'inc', 'js', 'html', 'htm', 'txt', 'log', 'sql', 'xml', 'json', 'md', 'css'], true);
    }

    /**
     * @return array{first_changed_line:?int,current_excerpt:array<int,array{line:int,text:string}>,shadow_excerpt:array<int,array{line:int,text:string}>,current_line_count:int,shadow_line_count:int,excerpt_windowed:bool}
     */
    private function compareTextFiles(string $currentPath, string $shadowPath): array
    {
        $currentHandle = fopen($currentPath, 'rb');
        $shadowHandle = fopen($shadowPath, 'rb');
        if (!is_resource($currentHandle) || !is_resource($shadowHandle)) {
            if (is_resource($currentHandle)) {
                fclose($currentHandle);
            }
            if (is_resource($shadowHandle)) {
                fclose($shadowHandle);
            }

            return [
                'first_changed_line' => null,
                'current_excerpt' => [],
                'shadow_excerpt' => [],
                'current_line_count' => 0,
                'shadow_line_count' => 0,
                'excerpt_windowed' => false,
            ];
        }

        $lineNumber = 0;
        $firstChangedLine = null;
        $contextRemaining = 0;
        $currentLineCount = 0;
        $shadowLineCount = 0;
        $currentHead = [];
        $shadowHead = [];
        $previousCurrent = [];
        $previousShadow = [];
        $currentContext = [];
        $shadowContext = [];

        try {
            while (!feof($currentHandle) || !feof($shadowHandle)) {
                $lineNumber++;
                $currentRaw = !feof($currentHandle) ? fgets($currentHandle) : false;
                $shadowRaw = !feof($shadowHandle) ? fgets($shadowHandle) : false;
                $hasCurrent = is_string($currentRaw);
                $hasShadow = is_string($shadowRaw);
                $currentText = $hasCurrent ? rtrim($currentRaw, "\r\n") : '';
                $shadowText = $hasShadow ? rtrim($shadowRaw, "\r\n") : '';

                if (!$hasCurrent && !$hasShadow) {
                    break;
                }

                if ($hasCurrent) {
                    $currentLineCount++;
                }
                if ($hasShadow) {
                    $shadowLineCount++;
                }

                if ($lineNumber <= self::EXCERPT_HEAD_LINES) {
                    if ($hasCurrent) {
                        $currentHead[] = $this->excerptLine($lineNumber, $currentText);
                    }
                    if ($hasShadow) {
                        $shadowHead[] = $this->excerptLine($lineNumber, $shadowText);
                    }
                }

                if ($firstChangedLine === null) {
                    if (!$hasCurrent || !$hasShadow || $currentText !== $shadowText) {
                        $firstChangedLine = $lineNumber;
                        $currentContext = $previousCurrent;
                        $shadowContext = $previousShadow;
                        if ($hasCurrent) {
                            $currentContext[] = $this->excerptLine($lineNumber, $currentText);
                        }
                        if ($hasShadow) {
                            $shadowContext[] = $this->excerptLine($lineNumber, $shadowText);
                        }
                        $contextRemaining = self::EXCERPT_CONTEXT_LINES;
                    } else {
                        $this->pushExcerptBuffer($previousCurrent, $this->excerptLine($lineNumber, $currentText));
                        $this->pushExcerptBuffer($previousShadow, $this->excerptLine($lineNumber, $shadowText));
                    }
                } elseif ($contextRemaining > 0) {
                    if ($hasCurrent) {
                        $currentContext[] = $this->excerptLine($lineNumber, $currentText);
                    }
                    if ($hasShadow) {
                        $shadowContext[] = $this->excerptLine($lineNumber, $shadowText);
                    }
                    $contextRemaining--;
                }
            }
        } finally {
            if (is_resource($currentHandle)) {
                fclose($currentHandle);
            }
            if (is_resource($shadowHandle)) {
                fclose($shadowHandle);
            }
        }

        return [
            'first_changed_line' => $firstChangedLine,
            'current_excerpt' => $this->mergeExcerptLines($currentHead, $currentContext),
            'shadow_excerpt' => $this->mergeExcerptLines($shadowHead, $shadowContext),
            'current_line_count' => $currentLineCount,
            'shadow_line_count' => $shadowLineCount,
            'excerpt_windowed' => $currentLineCount > self::EXCERPT_HEAD_LINES || $shadowLineCount > self::EXCERPT_HEAD_LINES,
        ];
    }

    /**
     * @param array<int,array{line:int,text:string}> $buffer
     * @param array{line:int,text:string} $line
     */
    private function pushExcerptBuffer(array &$buffer, array $line): void
    {
        $buffer[] = $line;
        if (count($buffer) > self::EXCERPT_CONTEXT_LINES) {
            array_shift($buffer);
        }
    }

    /**
     * @return array{line:int,text:string}
     */
    private function excerptLine(int $line, string $text): array
    {
        if (strlen($text) > self::EXCERPT_LINE_BYTES) {
            $marker = ' ... [line truncated]';
            $end = self::EXCERPT_LINE_BYTES - strlen($marker);
            if (preg_match('//u', $text) === 1) {
                // Do not cut a valid multibyte character in half.
                while ($end > 0 && (ord($text[$end]) & 0xC0) === 0x80) {
                    --$end;
                }
            }
            $text = substr($text, 0, $end) . $marker;
        }

        return [
            'line' => $line,
            'text' => $text,
        ];
    }

    /**
     * @param array<int,array{line:int,text:string}> $head
     * @param array<int,array{line:int,text:string}> $context
     * @return array<int,array{line:int,text:string}>
     */
    private function mergeExcerptLines(array $head, array $context): array
    {
        $merged = [];
        foreach (array_merge($head, $context) as $line) {
            $lineNumber = (int) ($line['line'] ?? 0);
            if ($lineNumber > 0) {
                $merged[$lineNumber] = $line;
            }
        }
        ksort($merged);

        return array_values($merged);
    }

    private function sanitizeHash(string $hash): string
    {
        $hash = strtolower(trim($hash));

        return preg_match('/^[a-f0-9]{64}$/', $hash) === 1 ? $hash : '';
    }

    private function sanitizeScanId(string $scanId): string
    {
        $scanId = strtolower(trim($scanId));

        return preg_match('/^[a-f0-9]{16,40}$/', $scanId) === 1 ? $scanId : '';
    }

    private function ensureDirectory(string $path): void
    {
        if (is_dir($path)) {
            return;
        }

        if (function_exists('wp_mkdir_p')) {
            wp_mkdir_p($path);
            return;
        }

        mkdir($path, 0755, true);
    }

    /**
     * @param array<string,mixed> $extra
     * @return array<string,mixed>
     */
    private function result(bool $ok, string $message, string $path = '', array $extra = []): array
    {
        return array_merge([
            'ok' => $ok,
            'message' => $message,
            'path' => $path,
        ], $extra);
    }
}
