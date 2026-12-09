<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- The private remediation journal holds local advisory locks and creates owner-only directories and receipt files.

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Security\RateLimitOptionStore;

/** Durable per-row before/intended fields; commit proof must come from the owning DB transaction. */
final class ExperimentalScannerRowJournal
{
    private const FORMAT = 'shieldx-scanner-row-v1';
    private $storage;
    private $key;
    private $site;

    public function __construct(FileStorage $storage, string $key, string $siteIdentity)
    {
        if ($key === '' || $siteIdentity === '' || !CryptoBox::isAvailable() || !function_exists('fsync')) {
            throw new \RuntimeException('Durable scanner row receipts are unavailable.');
        }
        $this->storage = $storage;
        $this->key = $key;
        $this->site = hash_hmac('sha256', self::FORMAT . "\0" . $siteIdentity, $key);
    }

    /** @param array<string,string> $identity @param array<string,string|null> $current @param array<string,string|null> $intended @param array<string,int> $beforeVersions */
    public function prepare(string $table, array $identity, array $current, array $intended, array $beforeVersions, string $jobId, array $captureFence): string
    {
        $this->validateFence($captureFence);
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $table) !== 1 || $identity === [] || count($identity) > 8
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1) {
            throw new \InvalidArgumentException('The scanner row target is invalid.');
        }
        foreach ($identity as $column => $value) {
            if (!is_string($column) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $column) !== 1
                || !is_string($value) || !array_key_exists($column, $current) || $current[$column] !== $value) {
                throw new \InvalidArgumentException('The scanner row identity is invalid.');
            }
        }
        if (array_key_exists('__exists', $current) || array_key_exists('__exists', $intended)) {
            throw new \InvalidArgumentException('The scanner existence revision name is reserved.');
        }
        $changes = TargetedRowDiff::capture($current, $intended);
        if ($changes === []) { return ''; }
        if (array_intersect_key($identity, $changes) !== [] || array_diff_key($changes, $beforeVersions) !== []
            || array_diff_key($beforeVersions, $changes) !== []) {
            throw new \InvalidArgumentException('The scanner row revision scope is invalid.');
        }
        foreach ($beforeVersions as $version) {
            if (!is_int($version) || $version < 0 || $version === PHP_INT_MAX) {
                throw new \InvalidArgumentException('The scanner row revision is invalid.');
            }
        }
        $root = $this->root();
        $id = bin2hex(random_bytes(16));
        $dir = $root . '/' . $id;
        if (!@mkdir($dir, 0700) || is_link($dir)) { throw new \RuntimeException('The scanner row receipt could not be created.'); }
        $this->syncDirectory($root);
        $this->write($dir, $id, ['format' => self::FORMAT, 'site' => $this->site, 'id' => $id, 'job_id' => $jobId,
            'table' => $table, 'key' => $identity, 'changes' => $changes, 'before_versions' => $beforeVersions,
            'capture_fence' => $captureFence, 'status' => 'prepared']);
        return $id;
    }

    /** Capture an explicitly created or deleted row, including its prior absence. */
    public function prepareExistenceChange(string $table, array $identity, ?array $before, ?array $after, array $beforeVersions, string $jobId, array $captureFence): string
    {
        $this->validateFence($captureFence);
        if (($before === null) === ($after === null) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $table) !== 1
            || $identity === [] || count($identity) > 8 || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1) {
            throw new \InvalidArgumentException('The scanner row existence target is invalid.');
        }
        $row = $before ?? $after;
        if (!is_array($row) || count($row) > 64) { throw new \InvalidArgumentException('The scanner row is invalid.'); }
        if (array_key_exists('__exists', $row)) { throw new \InvalidArgumentException('The scanner existence revision name is reserved.'); }
        foreach ($row as $column => $value) {
            if (!is_string($column) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $column) !== 1
                || ($value !== null && (!is_string($value) || strlen($value) > 1048576))) {
                throw new \InvalidArgumentException('The scanner row column is invalid.');
            }
        }
        foreach ($identity as $column => $value) {
            if (!is_string($column) || !is_string($value) || !array_key_exists($column, $row) || $row[$column] !== $value) {
                throw new \InvalidArgumentException('The scanner row identity is invalid.');
            }
        }
        $required = array_fill_keys(array_keys(array_diff_key($row, $identity)), true);
        $required['__exists'] = true;
        if (array_diff_key($required, $beforeVersions) !== [] || array_diff_key($beforeVersions, $required) !== []) {
            throw new \InvalidArgumentException('The scanner existence revision scope is invalid.');
        }
        foreach ($beforeVersions as $version) {
            if (!is_int($version) || $version < 0 || $version === PHP_INT_MAX) {
                throw new \InvalidArgumentException('The scanner existence revision is invalid.');
            }
        }
        ksort($row);
        $root = $this->root();
        $id = bin2hex(random_bytes(16));
        $dir = $root . '/' . $id;
        if (!@mkdir($dir, 0700) || is_link($dir)) { throw new \RuntimeException('The scanner row receipt could not be created.'); }
        $this->syncDirectory($root);
        $this->write($dir, $id, ['format' => self::FORMAT, 'site' => $this->site, 'id' => $id, 'job_id' => $jobId,
            'table' => $table, 'key' => $identity, 'changes' => [], 'before_versions' => $beforeVersions,
            'capture_fence' => $captureFence, 'status' => 'prepared',
            'existence' => ['before' => $before === null ? null : $row, 'after' => $after === null ? null : $row]]);
        return $id;
    }

    /** @return array<string,mixed> */
    public function read(string $id): array
    {
        if (preg_match('/^[a-f0-9]{32}$/D', $id) !== 1) { throw new \InvalidArgumentException('The scanner row receipt ID is invalid.'); }
        $dir = $this->root() . '/' . $id;
        $path = $dir . '/receipt.enc';
        $size = !is_link($dir) && !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 4194304) { throw new \RuntimeException('The scanner row receipt is unavailable.'); }
        $cipher = file_get_contents($path);
        $plain = is_string($cipher) ? CryptoBox::reveal($cipher, $this->key, self::FORMAT . '/' . $id) : '';
        $record = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : null;
        if (!is_array($record) || ($record['format'] ?? '') !== self::FORMAT || ($record['id'] ?? '') !== $id
            || !is_string($record['site'] ?? null) || !hash_equals($this->site, $record['site'])
            || !is_array($record['key'] ?? null) || !is_array($record['changes'] ?? null) || !is_array($record['before_versions'] ?? null)
            || !is_array($record['capture_fence'] ?? null)
            || ($record['status'] ?? '') !== 'prepared') {
            throw new \RuntimeException('The scanner row receipt failed authentication.');
        }
        $this->validateFence($record['capture_fence']);
        return $record;
    }

    /** Calculate changed columns only, provided independent per-column versions still match. */
    public function previewRestoreColumns(string $id, array $current, array $currentVersions): array
    {
        $record = $this->read($id);
        foreach ($record['key'] as $column => $value) {
            if (!array_key_exists($column, $current) || $current[$column] !== $value) {
                throw new \RuntimeException('The scanner row identity changed.');
            }
        }
        foreach ($record['before_versions'] as $column => $version) {
            if (!is_int($currentVersions[$column] ?? null) || $currentVersions[$column] !== $version + 1) {
                throw new \RuntimeException('A selected scanner field changed after the receipt.');
            }
        }
        return TargetedRowDiff::restoreColumns($current, $record['changes']);
    }

    /** Existence restoration requires the entire created row to remain unchanged. */
    public function previewExistenceRestore(string $id, ?array $current, array $currentVersions): array
    {
        $record = $this->read($id);
        $existence = $record['existence'] ?? null;
        if (!is_array($existence) || !array_key_exists('before', $existence) || !array_key_exists('after', $existence)) {
            throw new \RuntimeException('The scanner row existence receipt is invalid.');
        }
        foreach ($record['before_versions'] as $column => $version) {
            if (!is_int($currentVersions[$column] ?? null) || $currentVersions[$column] !== $version + 1) {
                throw new \RuntimeException('The scanner row changed after the receipt.');
            }
        }
        if ($current !== null) { ksort($current); }
        if ($current !== $existence['after']) { throw new \RuntimeException('The scanner row changed after the receipt.'); }
        return $existence['before'] === null ? ['operation' => 'delete'] : ['operation' => 'insert', 'row' => $existence['before']];
    }

    /** Persist the exact dedicated writer identity and transaction marker before SQL mutation. */
    public function bindWriter(string $id, array $session, array $fence, string $ownerToken, TargetedMutationFence $fenceGuard, ?callable $quarantine = null): array
    {
        $record = $this->read($id);
        $jobId = (string) ($record['job_id'] ?? '');
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $session, $fence, $ownerToken, $fenceGuard, $jobId): array {
            $bind = function () use ($id, $session, $fence, $ownerToken, $jobId): array {
                if ($this->hasParent($jobId)) { $this->assertParentChild($jobId, $ownerToken, $id, $fence); }
                return $this->writeWriterBinding($id, $session, $fence, $ownerToken);
            };
            $state = $fenceGuard->snapshot();
            if (($state['active_kind'] ?? '') === 'guarded' && ($state['active_job_id'] ?? '') === $jobId) {
                return $fenceGuard->withGuardedOwner($fence, $jobId, $ownerToken, $bind);
            }
            return $fenceGuard->withGuard($fence, $bind);
        });
    }

    private function writeWriterBinding(string $id, array $session, array $fence, string $ownerToken): array
    {
        $record = $this->read($id);
        $this->validateFence($fence);
        if ($record['capture_fence'] !== $fence) {
            throw new \RuntimeException('A broader mutation invalidated the scanner receipt.');
        }
        if (preg_match('/^[a-f0-9]{64}$/D', $ownerToken) !== 1 || !is_int($session['id'] ?? null) || $session['id'] < 1
            || !is_string($session['server_uuid'] ?? null) || preg_match('/^[a-f0-9-]{36}$/D', $session['server_uuid']) !== 1
            || !is_string($session['host'] ?? null) || !is_int($session['port'] ?? null) || !is_string($session['account'] ?? null)
            || !is_string($session['database'] ?? null) || !is_string($fence['lineage'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $fence['lineage']) !== 1 || !is_int($fence['epoch'] ?? null) || $fence['epoch'] < 1) {
            throw new \InvalidArgumentException('The scanner writer identity is invalid.');
        }
        $binding = ['format' => self::FORMAT . '-writer', 'id' => $id, 'job_id' => $record['job_id'],
            'receipt_hash' => hash('sha256', serialize($record)), 'session' => $session, 'fence' => $fence,
            'owner_hash' => hash_hmac('sha256', $ownerToken, $this->key)];
        $binding['marker'] = ['name' => '_shieldx_cache_inv_' . hash('sha256', 'scanner-row:' . $id),
            'value' => hash_hmac('sha256', serialize($binding), $this->key)];
        $this->writeNamed($this->root() . '/' . $id, 'writer.enc', $id . '/writer', $binding);
        return $binding;
    }

    /** Authenticate an immutable writer binding and its exact receipt. */
    public function readWriter(string $id, string $ownerToken): array
    {
        $record = $this->read($id);
        $path = $this->root() . '/' . $id . '/writer.enc';
        $size = !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 65536) { throw new \RuntimeException('The scanner writer binding is unavailable.'); }
        $cipher = file_get_contents($path);
        $plain = is_string($cipher) ? CryptoBox::reveal($cipher, $this->key, self::FORMAT . '/' . $id . '/writer') : '';
        $binding = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : null;
        if (!is_array($binding) || ($binding['format'] ?? '') !== self::FORMAT . '-writer' || ($binding['id'] ?? '') !== $id
            || ($binding['job_id'] ?? '') !== $record['job_id'] || ($binding['receipt_hash'] ?? '') !== hash('sha256', serialize($record))
            || !is_string($binding['owner_hash'] ?? null) || !hash_equals($binding['owner_hash'], hash_hmac('sha256', $ownerToken, $this->key))
            || !is_array($binding['marker'] ?? null)) {
            throw new \RuntimeException('The scanner writer binding failed authentication.');
        }
        $marker = $binding['marker'];
        unset($binding['marker']);
        if (($marker['name'] ?? '') !== '_shieldx_cache_inv_' . hash('sha256', 'scanner-row:' . $id)
            || !is_string($marker['value'] ?? null) || !hash_equals($marker['value'], hash_hmac('sha256', serialize($binding), $this->key))) {
            throw new \RuntimeException('The scanner transaction marker is invalid.');
        }
        $binding['marker'] = $marker;
        return $binding;
    }

    /** Seal only after an independent connection proves commit and writer-session closure. */
    public function sealCommittedWriter(string $id, string $ownerToken): void
    {
        $binding = $this->readWriter($id, $ownerToken);
        $proof = RateLimitOptionStore::readCommittedIndependent($binding['session']);
        if (empty($proof['writer_closed']) || !RateLimitOptionStore::committedMarkerExists($binding['session'], $binding['marker'])) {
            throw new \RuntimeException('The scanner transaction outcome is not independently verified.');
        }
        $dir = $this->root() . '/' . $id;
        $path = $dir . '/committed.enc';
        $record = ['id' => $id, 'binding_hash' => hash('sha256', serialize($binding)), 'status' => 'committed'];
        if (is_file($path) && !is_link($path)) {
            $cipher = file_get_contents($path);
            $plain = is_string($cipher) ? CryptoBox::reveal($cipher, $this->key, self::FORMAT . '/' . $id . '/committed') : '';
            if ($plain !== serialize($record)) { throw new \RuntimeException('The scanner commit seal is invalid.'); }
            return;
        }
        $this->writeNamed($dir, 'committed.enc', $id . '/committed', $record);
    }

    public function hasCommittedWriter(string $id, string $ownerToken): bool
    {
        $binding = $this->readWriter($id, $ownerToken);
        $path = $this->root() . '/' . $id . '/committed.enc';
        $size = !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 65536) { return false; }
        $cipher = file_get_contents($path);
        $plain = is_string($cipher) ? CryptoBox::reveal($cipher, $this->key, self::FORMAT . '/' . $id . '/committed') : '';
        return $plain === serialize(['id' => $id, 'binding_hash' => hash('sha256', serialize($binding)), 'status' => 'committed']);
    }

    /** Persist an immutable, bounded list before any child can own a writer. */
    public function prepareParent(string $jobId, string $ownerToken, array $fence, array $children, TargetedMutationFence $fenceGuard, ?callable $quarantine = null): void
    {
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        $guard(function () use ($jobId, $ownerToken, $fence, $children, $fenceGuard): void {
            $fenceGuard->withGuard($fence, function () use ($jobId, $ownerToken, $fence, $children): void {
                $this->writeParent($jobId, $ownerToken, $fence, $children);
            });
        });
    }

    private function writeParent(string $jobId, string $ownerToken, array $fence, array $children): void
    {
        $this->validateFence($fence);
        $path = $this->parentPath($jobId);
        if (preg_match('/^[a-f0-9]{64}$/D', $ownerToken) !== 1 || count($children) < 1 || count($children) > 64
            || array_values($children) !== $children) {
            throw new \InvalidArgumentException('The scanner parent scope is invalid.');
        }
        $hashes = [];
        foreach ($children as $id) {
            if (!is_string($id) || preg_match('/^[a-f0-9]{32}$/D', $id) !== 1 || isset($hashes[$id])) {
                throw new \InvalidArgumentException('The scanner child identity is invalid.');
            }
            $child = $this->read($id);
            if (($child['job_id'] ?? null) !== $jobId || ($child['capture_fence'] ?? null) !== $fence) {
                throw new \RuntimeException('The scanner child does not belong to this parent.');
            }
            $hashes[$id] = hash('sha256', serialize($child));
        }
        $record = ['format' => self::FORMAT . '-parent', 'site' => $this->site, 'job_id' => $jobId,
            'fence' => $fence, 'owner_hash' => hash_hmac('sha256', 'scanner-parent/' . $ownerToken, $this->key), 'children' => $hashes];
        if (file_exists($path) || is_link($path)) {
            if ($this->readParent($jobId, $ownerToken) !== $record) { throw new \RuntimeException('A different scanner parent already exists.'); }
            return;
        }
        foreach ($children as $id) {
            $writer = $this->root() . '/' . $id . '/writer.enc';
            if (file_exists($writer) || is_link($writer)) { throw new \RuntimeException('A scanner child already has a writer.'); }
        }
        if (!@mkdir($path, 0700) || is_link($path)) { throw new \RuntimeException('The scanner parent could not be created.'); }
        $this->syncDirectory(dirname($path));
        $this->writeNamed($path, 'parent.enc', 'parent/' . $jobId, $record);
    }

    public function hasParent(string $jobId): bool
    {
        $path = $this->parentPath($jobId);
        return file_exists($path) || is_link($path);
    }

    public function assertParentChild(string $jobId, string $ownerToken, string $id, array $fence): void
    {
        $parent = $this->readParent($jobId, $ownerToken);
        $child = $this->read($id);
        if ($parent['fence'] !== $fence || ($child['job_id'] ?? null) !== $jobId
            || ($child['capture_fence'] ?? null) !== $fence || !is_string($parent['children'][$id] ?? null)
            || !hash_equals($parent['children'][$id], hash('sha256', serialize($child)))) {
            throw new \RuntimeException('The scanner child is not authorized by its parent.');
        }
    }

    /** The caller must hold the parent lease while using this proof. */
    public function parentCommitted(string $jobId, string $ownerToken): bool
    {
        $parent = $this->readParent($jobId, $ownerToken);
        foreach ($parent['children'] as $id => $hash) {
            $child = $this->read($id);
            if (($child['job_id'] ?? null) !== $jobId || ($child['capture_fence'] ?? null) !== $parent['fence']
                || !hash_equals($hash, hash('sha256', serialize($child))) || !$this->hasCommittedWriter($id, $ownerToken)) {
                return false;
            }
        }
        return true;
    }

    private function parentPath(string $jobId): string
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1) {
            throw new \InvalidArgumentException('The scanner parent identity is invalid.');
        }
        return $this->root() . '/parent-' . hash_hmac('sha256', $jobId, $this->key);
    }

    private function readParent(string $jobId, string $ownerToken): array
    {
        $dir = $this->parentPath($jobId);
        $path = $dir . '/parent.enc';
        $size = !is_link($dir) && !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 32768) { throw new \RuntimeException('The scanner parent is unavailable.'); }
        $cipher = file_get_contents($path);
        $plain = is_string($cipher) ? CryptoBox::reveal($cipher, $this->key, self::FORMAT . '/parent/' . $jobId) : '';
        $record = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : null;
        if (!is_array($record) || ($record['format'] ?? null) !== self::FORMAT . '-parent' || ($record['site'] ?? null) !== $this->site
            || ($record['job_id'] ?? null) !== $jobId || !is_string($record['owner_hash'] ?? null)
            || !hash_equals($record['owner_hash'], hash_hmac('sha256', 'scanner-parent/' . $ownerToken, $this->key))
            || !is_array($record['fence'] ?? null) || !is_array($record['children'] ?? null)
            || count($record['children']) < 1 || count($record['children']) > 64) {
            throw new \RuntimeException('The scanner parent failed authentication.');
        }
        $this->validateFence($record['fence']);
        foreach ($record['children'] as $id => $hash) {
            if (!is_string($id) || preg_match('/^[a-f0-9]{32}$/D', $id) !== 1
                || !is_string($hash) || preg_match('/^[a-f0-9]{64}$/D', $hash) !== 1) {
                throw new \RuntimeException('The scanner parent failed authentication.');
            }
        }
        return $record;
    }

    private function root(): string
    {
        $base = $this->storage->baseDir();
        PrivateStoragePath::assertOutsideServedRoot($base);
        $parent = $base . '/restore-points';
        $root = $parent . '/targeted-scanner-rows';
        if (!is_dir($parent) || is_link($parent) || is_link($root)) { throw new \RuntimeException('Private scanner receipt storage is unavailable.'); }
        if (!is_dir($root) && !@mkdir($root, 0700)) { throw new \RuntimeException('Private scanner receipt storage could not be created.'); }
        $this->syncDirectory($parent);
        return $root;
    }

    private function validateFence(array $fence): void
    {
        if (count($fence) !== 2 || !is_string($fence['lineage'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $fence['lineage']) !== 1
            || !is_int($fence['epoch'] ?? null) || $fence['epoch'] < 1) {
            throw new \InvalidArgumentException('The scanner capture fence is invalid.');
        }
    }

    private function write(string $dir, string $id, array $record): void
    {
        $this->writeNamed($dir, 'receipt.enc', $id, $record);
    }

    private function writeNamed(string $dir, string $name, string $context, array $record): void
    {
        $plain = serialize($record);
        if (strlen($plain) > 2097152) { throw new \RuntimeException('The scanner row receipt requires a bounded large-row job.'); }
        $cipher = CryptoBox::protect($plain, $this->key, self::FORMAT . '/' . $context);
        $path = $dir . '/' . $name;
        $file = @fopen($path, 'x+b');
        if ($cipher === '' || !is_resource($file)) { throw new \RuntimeException('The scanner row receipt could not be encrypted.'); }
        try {
            if (!@chmod($path, 0600) || fwrite($file, $cipher) !== strlen($cipher) || !fflush($file) || !fsync($file)) {
                throw new \RuntimeException('The scanner row receipt could not be synchronized.');
            }
        } finally { fclose($file); }
        $this->syncDirectory($dir);
    }

    private function syncDirectory(string $dir): void
    {
        $handle = @fopen($dir, 'r');
        if (!is_resource($handle)) { throw new \RuntimeException('The scanner receipt directory is unavailable.'); }
        try { if (!fsync($handle)) { throw new \RuntimeException('The scanner receipt directory could not be synchronized.'); } }
        finally { fclose($handle); }
    }
}
