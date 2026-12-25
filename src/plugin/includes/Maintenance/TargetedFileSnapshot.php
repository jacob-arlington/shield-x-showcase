<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Encrypted file snapshots require bounded local streams, host file identity checks, exact permission handling, and atomic publication.

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\PrivateStoragePath;

/** Resumable, encrypted preimage capture for one explicitly named file. */
final class TargetedFileSnapshot
{
    private const FORMAT = 'shieldx-targeted-file-v1';
    private const CHUNK_BYTES = 262144;
    private const MAX_RECEIPT_BYTES = 65536;
    private const MAX_ATOMIC_WRITE_BYTES = 2097152;

    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $root;
    /** @var string */
    private $key;
    /** @var string */
    private $siteIdentity;
    /** @var string */
    private $documentRoot;
    /** @var TargetedFileCatalog|null */
    private $catalog;

    /** The optional document root is for trusted callers that know the served root. */
    public function __construct(FileStorage $storage, string $root, string $key, ?string $documentRoot = null, ?TargetedFileCatalog $catalog = null, ?string $siteIdentity = null)
    {
        $resolved = realpath($root);
        if (!is_string($resolved) || !is_dir($resolved) || is_link($root) || $key === '' || !CryptoBox::isAvailable()) {
            throw new \RuntimeException('Secure targeted file backup is unavailable.');
        }
        $this->storage = $storage;
        $this->root = rtrim(str_replace('\\', '/', $resolved), '/');
        $this->key = $key;
        $this->siteIdentity = self::siteIdentity($this->root, $key, $siteIdentity);
        $this->catalog = $catalog;
        $documentRoot = $documentRoot ?? PrivateStoragePath::documentRoot();
        $resolvedDocumentRoot = $documentRoot !== '' ? realpath($documentRoot) : false;
        $this->documentRoot = is_string($resolvedDocumentRoot) && is_dir($resolvedDocumentRoot)
            ? rtrim(str_replace('\\', '/', $resolvedDocumentRoot), '/') : '';
    }

    /** @return array{id:string,status:string,offset:int,size:int} */
    public function start(string $relative): array
    {
        $path = $this->targetPath($relative);
        $before = $this->identity($path);
        $directory = $this->storageRoot(true);
        $id = 'file-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $dir = $directory . '/' . $id;
        if (!@mkdir($dir, 0700) || is_link($dir)) {
            throw new \RuntimeException('The targeted file backup directory could not be created.');
        }
        $this->syncDirectory($directory);
        $receipt = [
            'format' => self::FORMAT,
            'id' => $id,
            'relative' => $relative,
            'status' => $before['exists'] ? 'capturing' : 'ready',
            'before' => $before,
            'offset' => 0,
            'chunks' => 0,
            'digest' => PortableDigest::create('sha256'),
            'capture_sha256' => '',
        ];
        $this->withLock($id, function (string $locked) use ($receipt, $id): void {
            $this->writeReceipt($locked, $id, $receipt);
        });
        if ($this->catalog !== null) { $this->catalog->register($id); }
        return $this->publicState($receipt);
    }

    /** Start only a reviewed edit with an actual content change. */
    public function startReviewedEdit(string $relative, int $userId, string $expectedBefore, string $desiredHash, int $bytes): array
    {
        if ($userId < 1 || $bytes < 0 || $bytes > 536870912 || preg_match('/^[a-f0-9]{64}$/D', $expectedBefore) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $desiredHash) !== 1) {
            throw new \InvalidArgumentException('The reviewed file job is invalid.');
        }
        if (hash_equals($expectedBefore, $desiredHash)) {
            return ['status' => 'unchanged'];
        }
        $snapshot = $this->start($relative);
        $this->claimReviewedCapture($snapshot['id'], $userId, $expectedBefore, $desiredHash, $bytes);
        return $snapshot;
    }

    /** Capture and verify one block, then permit upload for the bound user. */
    public function stepReviewedCapture(string $id, int $userId): array
    {
        $status = $this->reviewedStatus($id, $userId);
        if ($status['snapshot_status'] !== 'ready') {
            $capture = $this->step($id);
            return ['status' => 'capturing', 'offset' => $capture['offset']];
        }
        if ($status['status'] !== 'capturing') {
            return ['status' => $status['status'], 'offset' => $status['offset']];
        }
        return $this->beginReviewedContent($id, $userId, $status['expected_before'], $status['desired_hash'], $status['bytes']);
    }

    /** Capture or verify one block, or a time-bounded package pass. @return array{id:string,status:string,offset:int,size:int} */
    public function step(string $id, bool $packageBatch = false): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $packageBatch): array {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] === 'ready') {
                return $this->publicState($state);
            }
            $path = $this->targetPath($state['relative']);
            $identity = $this->identity($path);
            if ($identity !== $state['before']) {
                throw new \RuntimeException('The file changed while its targeted backup was being captured.');
            }
            $remaining = $state['before']['size'] - $state['offset'];
            if ($remaining < 0) {
                throw new \RuntimeException('The targeted file backup cursor is invalid.');
            }
            $batchDigest = null;
            $fromChunks = isset($state['package_copy_bytes']);
            if ($state['status'] === 'capturing' && ($fromChunks || ($packageBatch && $state['offset'] === 0 && $remaining >= self::CHUNK_BYTES))) {
                if (($state['package_copy_bytes'] ?? 0) < $state['before']['size']) {
                    $this->copyPackageBatch($dir, $state, $path);
                    $this->writeReceipt($dir, $id, $state);
                    return $this->publicState($state);
                }
            }
            if (($fromChunks || ($packageBatch && $state['status'] === 'verifying')) && $state['offset'] === 0 && $remaining > 0) {
                $batchDigest = $this->packagePass($dir, $state, $fromChunks);
            }
            if ($batchDigest !== null) {
                $state['offset'] = $remaining;
            } elseif ($fromChunks && $remaining > 0) {
                $data = $this->readChunkAt($dir, $id, intdiv($state['offset'], self::CHUNK_BYTES));
                if (strlen($data) !== min(self::CHUNK_BYTES, $remaining)) {
                    throw new \RuntimeException('The targeted backup chunk is incomplete.');
                }
                $state['digest'] = PortableDigest::update($state['digest'], $data);
                $state['offset'] += strlen($data);
            } elseif ($remaining > 0) {
                $handle = @fopen($path, 'rb');
                if (!$handle) {
                    throw new \RuntimeException('The target file could not be read.');
                }
                try {
                    $opened = fstat($handle);
                    if (!$this->matchesStat($opened, $state['before']) || fseek($handle, $state['offset']) !== 0) {
                        throw new \RuntimeException('The target file changed while opening it.');
                    }
                    $length = min(self::CHUNK_BYTES, $remaining);
                    $data = fread($handle, $length);
                    if (!is_string($data) || strlen($data) !== $length || !$this->matchesStat(fstat($handle), $state['before'])) {
                        throw new \RuntimeException('The target file could not be read completely.');
                    }
                } finally {
                    fclose($handle);
                }
                if ($this->identity($this->targetPath($state['relative'])) !== $state['before']) {
                    throw new \RuntimeException('The target file changed during backup.');
                }
                if ($state['status'] === 'capturing') {
                    $this->writeChunk($dir, $id, $state['chunks'], $data);
                    $state['chunks']++;
                }
                if ($packageBatch && $state['offset'] === 0 && strlen($data) === $remaining) {
                    $batchDigest = hash('sha256', $data);
                } else {
                    $state['digest'] = PortableDigest::update($state['digest'], $data);
                }
                $state['offset'] += strlen($data);
            }
            if ($state['offset'] === $state['before']['size']) {
                $digest = $batchDigest ?? PortableDigest::finish($state['digest']);
                if ($state['status'] === 'capturing') {
                    unset($state['package_copy_bytes']);
                    $state['capture_sha256'] = $digest;
                    $state['status'] = 'verifying';
                    $state['offset'] = 0;
                    $state['digest'] = PortableDigest::create('sha256');
                } elseif (!hash_equals($state['capture_sha256'], $digest)) {
                    throw new \RuntimeException('The target file changed during backup verification.');
                } else {
                    $state['status'] = 'ready';
                }
            }
            $this->writeReceipt($dir, $id, $state);
            return $this->publicState($state);
        });
    }

    /** Read a verified encrypted preimage block for a future restore workflow. */
    public function readChunk(string $id, int $index): string
    {
        return $this->withLock($id, function (string $dir) use ($id, $index): string {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] !== 'ready' || $index < 0 || $index >= $state['chunks']) {
                throw new \RuntimeException('The targeted file backup block is unavailable.');
            }
            return $this->readChunkAt($dir, $id, $index);
        });
    }

    /** Hash the authenticated chunks under one receipt lock, or yield to checkpointed verification. */
    public function packageArchiveDigest(string $id): ?string
    {
        return $this->withLock($id, function (string $dir) use ($id): ?string {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] !== 'ready' || ($state['backup_verification']['status'] ?? '') !== 'verified') {
                throw new \RuntimeException('The verified package backup is unavailable.');
            }
            return $this->packagePass($dir, $state, true);
        });
    }

    /** Claim a capture before polling, binding all later requests to the same administrator. */
    public function claimReviewedCapture(string $id, int $userId, string $expectedBefore, string $desiredHash, int $bytes): void
    {
        if ($userId < 1 || $bytes < 0 || $bytes > 536870912 || preg_match('/^[a-f0-9]{64}$/D', $expectedBefore) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $desiredHash) !== 1) {
            throw new \InvalidArgumentException('The reviewed file job is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $userId, $expectedBefore, $desiredHash, $bytes): void {
            $state = $this->readReceipt($dir, $id);
            if (empty($state['before']['exists']) || isset($state['reviewed_claim']) || isset($state['operation'])) {
                throw new \RuntimeException('The reviewed file capture cannot be claimed.');
            }
            $state['reviewed_claim'] = ['user_id' => $userId, 'expected_before' => $expectedBefore,
                'desired_hash' => $desiredHash, 'bytes' => $bytes];
            $this->writeReceipt($dir, $id, $state);
        });
    }

    /** Bind an administrator-reviewed edit to this snapshot before uploading content. */
    public function beginReviewedContent(string $id, int $userId, string $expectedBefore, string $desiredHash, int $bytes): array
    {
        if ($userId < 1 || $bytes < 0 || $bytes > 536870912 || preg_match('/^[a-f0-9]{64}$/D', $expectedBefore) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $desiredHash) !== 1) {
            throw new \InvalidArgumentException('The reviewed file job is invalid.');
        }
        return $this->withLock($id, function (string $dir) use ($id, $userId, $expectedBefore, $desiredHash, $bytes): array {
            $state = $this->readReceipt($dir, $id);
            $claim = ['user_id' => $userId, 'expected_before' => $expectedBefore, 'desired_hash' => $desiredHash, 'bytes' => $bytes];
            if ($state['status'] !== 'ready' || empty($state['before']['exists']) || isset($state['reviewed_content'])
                || ($state['reviewed_claim'] ?? null) !== $claim
                || !hash_equals($state['capture_sha256'], $expectedBefore)) {
                throw new \RuntimeException('The reviewed file changed or its backup is not ready.');
            }
            $state['reviewed_content'] = ['user_id' => $userId, 'expected_before' => $expectedBefore,
                'desired_hash' => $desiredHash, 'bytes' => $bytes, 'offset' => 0, 'chunks' => 0,
                'digest' => PortableDigest::create('sha256'), 'status' => 'uploading'];
            if ($bytes === 0) {
                if (!hash_equals(hash('sha256', ''), $desiredHash)) {
                    throw new \RuntimeException('The reviewed content hash is invalid.');
                }
                $state['reviewed_content']['status'] = 'ready';
            }
            $this->writeReceipt($dir, $id, $state);
            return ['status' => $state['reviewed_content']['status'], 'offset' => 0];
        });
    }

    /** Recover a reviewed upload cursor after a lost response. */
    public function reviewedStatus(string $id, int $userId): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $userId): array {
            $state = $this->readReceipt($dir, $id);
            $claim = $state['reviewed_claim'] ?? null;
            if (!is_array($claim) || $userId < 1 || ($claim['user_id'] ?? null) !== $userId) {
                throw new \RuntimeException('The reviewed file job is unavailable.');
            }
            $reviewed = $state['reviewed_content'] ?? null;
            return ['snapshot_status' => $state['status'], 'snapshot_offset' => $state['offset'],
                'status' => is_array($reviewed) ? $reviewed['status'] : 'capturing',
                'offset' => is_array($reviewed) ? $reviewed['offset'] : 0, 'bytes' => $claim['bytes'],
                'desired_hash' => $claim['desired_hash'], 'expected_before' => $claim['expected_before'],
                'operation_status' => (string) ($state['operation']['status'] ?? ''),
                'operation_phase' => (string) ($state['operation']['progress']['phase'] ?? ''),
                'restore_status' => (string) ($state['resumable_restore_owner']['status'] ?? '')];
        });
    }

    /** Bind an AI job to the exact reviewed finding and candidate. */
    public function bindReviewedAi(string $id, int $userId, array $binding): void
    {
        $this->withLock($id, function (string $dir) use ($id, $userId, $binding): void {
            $state = $this->readReceipt($dir, $id);
            $claim = $state['reviewed_claim'] ?? null;
            if (!is_array($claim) || ($claim['user_id'] ?? null) !== $userId || isset($state['reviewed_ai'])
                || !is_string($binding['threat_id'] ?? null) || $binding['threat_id'] === '' || strlen($binding['threat_id']) > 128
                || ($binding['path'] ?? null) !== $state['relative'] || ($binding['file_hash'] ?? null) !== $claim['expected_before']
                || ($binding['candidate_hash'] ?? null) !== $claim['desired_hash'] || count($binding) !== 4) {
                throw new \RuntimeException('The AI review binding is invalid.');
            }
            $state['reviewed_ai'] = $binding;
            $this->writeReceipt($dir, $id, $state);
        });
    }

    public function reviewedAiBinding(string $id, int $userId): ?array
    {
        return $this->withLock($id, function (string $dir) use ($id, $userId): ?array {
            $state = $this->readReceipt($dir, $id);
            if ($userId < 1 || ($state['reviewed_claim']['user_id'] ?? null) !== $userId) {
                throw new \RuntimeException('The reviewed file job is unavailable.');
            }
            return is_array($state['reviewed_ai'] ?? null) ? $state['reviewed_ai'] : null;
        });
    }

    /** Store one authenticated and encrypted reviewed-content block. */
    public function appendReviewedContent(string $id, int $userId, int $offset, string $data): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $userId, $offset, $data): array {
            $state = $this->readReceipt($dir, $id);
            $reviewed = $state['reviewed_content'] ?? null;
            if (!is_array($reviewed) || ($reviewed['user_id'] ?? null) !== $userId || $userId < 1
                || ($reviewed['status'] ?? '') !== 'uploading' || $offset !== ($reviewed['offset'] ?? null)
                || !is_int($reviewed['bytes'] ?? null) || !is_int($reviewed['chunks'] ?? null)
                || strlen($data) !== min(self::CHUNK_BYTES, $reviewed['bytes'] - $offset) || $data === '') {
                throw new \RuntimeException('The reviewed file block or owner is invalid.');
            }
            $index = $reviewed['chunks'];
            $sealed = CryptoBox::protect($data, $this->key, $this->context($id, 'reviewed-' . $index));
            if ($sealed === '') { throw new \RuntimeException('The reviewed file block could not be encrypted.'); }
            $this->atomicWrite($dir, 'reviewed-' . $index . '.enc', $sealed);
            $reviewed['digest'] = PortableDigest::update($reviewed['digest'], $data);
            $reviewed['offset'] += strlen($data);
            $reviewed['chunks']++;
            if ($reviewed['offset'] === $reviewed['bytes']) {
                if (!hash_equals($reviewed['desired_hash'], PortableDigest::finish($reviewed['digest']))) {
                    throw new \RuntimeException('The reviewed file content failed its authenticated hash.');
                }
                $reviewed['status'] = 'ready';
            }
            $state['reviewed_content'] = $reviewed;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => $reviewed['status'], 'offset' => $reviewed['offset']];
        });
    }

    /** Read one reviewed-content block only for the administrator who created the job. */
    public function readReviewedContent(string $id, int $userId, int $index): string
    {
        return $this->withLock($id, function (string $dir) use ($id, $userId, $index): string {
            $state = $this->readReceipt($dir, $id);
            $reviewed = $state['reviewed_content'] ?? null;
            if (!is_array($reviewed) || ($reviewed['user_id'] ?? null) !== $userId || $userId < 1
                || ($reviewed['status'] ?? '') !== 'ready' || $index < 0 || $index >= ($reviewed['chunks'] ?? 0)) {
                throw new \RuntimeException('The reviewed file block is unavailable.');
            }
            $file = $dir . '/reviewed-' . $index . '.enc';
            $size = !is_link($file) && is_file($file) ? filesize($file) : false;
            if (!is_int($size) || $size < 1 || $size > self::CHUNK_BYTES * 2) {
                throw new \RuntimeException('The reviewed file block is unavailable.');
            }
            $sealed = file_get_contents($file);
            $plain = is_string($sealed) ? CryptoBox::reveal($sealed, $this->key, $this->context($id, 'reviewed-' . $index)) : '';
            $expected = min(self::CHUNK_BYTES, $reviewed['bytes'] - $index * self::CHUNK_BYTES);
            if ($plain === '' || strlen($plain) !== $expected) {
                throw new \RuntimeException('The reviewed file block failed authentication.');
            }
            return $plain;
        });
    }

    /** Advance one authenticated reviewed replacement step, including its required backup. */
    public function stepReviewedChange(string $id, int $userId, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $state = $this->withLock($id, function (string $dir) use ($id, $userId): array {
            $state = $this->readReceipt($dir, $id);
            $claim = $state['reviewed_claim'] ?? null;
            $content = $state['reviewed_content'] ?? null;
            if (!is_array($claim) || !is_array($content) || $userId < 1 || ($claim['user_id'] ?? null) !== $userId
                || ($content['user_id'] ?? null) !== $userId || ($content['status'] ?? '') !== 'ready'
                || ($claim['desired_hash'] ?? null) !== ($content['desired_hash'] ?? null)
                || ($claim['bytes'] ?? null) !== ($content['bytes'] ?? null)) {
                throw new \RuntimeException('The reviewed file job is unavailable or incomplete.');
            }
            return $state;
        });
        $owner = $state['operation'] ?? null;
        if (!is_array($owner)) {
            $before = $state['before'];
            $intent = ['exists' => true, 'sha256' => $state['reviewed_claim']['desired_hash'],
                'mode' => $before['mode'], 'uid' => $before['uid'], 'gid' => $before['gid']];
            return $this->beginResumableOwnedChange($id, $intent, $state['reviewed_claim']['bytes'], $fence, $quarantine, $metadataPolicy);
        }
        $expectedIntent = ['exists' => true, 'sha256' => $state['reviewed_claim']['desired_hash'],
            'mode' => $state['before']['mode'], 'uid' => $state['before']['uid'], 'gid' => $state['before']['gid']];
        if (($state['intent'] ?? null) !== $expectedIntent
            || ($owner['progress']['desired_bytes'] ?? null) !== $state['reviewed_claim']['bytes']) {
            throw new \RuntimeException('The reviewed file operation does not match its authenticated intent.');
        }
        if (($owner['status'] ?? '') === 'committed') {
            return ['status' => 'committed', 'snapshot_id' => $id];
        }
        if (($owner['status'] ?? '') !== 'prepared') {
            return $this->reconcileOwnedChange($id, $fence, $quarantine, $metadataPolicy);
        }
        $progress = $owner['progress'] ?? null;
        if (!is_array($progress)) {
            throw new \RuntimeException('The reviewed file operation requires review.');
        }
        if (($progress['phase'] ?? '') === 'ready') {
            return $this->finishResumableOwnedChange($id, $fence, $quarantine, $metadataPolicy);
        }
        $chunk = null;
        if (($progress['phase'] ?? '') === 'stage' && ($progress['desired_bytes'] ?? 0) > 0) {
            $chunk = $this->readReviewedContent($id, $userId, intdiv($progress['offset'], self::CHUNK_BYTES));
        }
        return $this->stepResumableOwnedChange($id, $fence, $chunk, $quarantine, $metadataPolicy);
    }

    /** Advance a reviewed restore after capturing a separate current-file redo snapshot. */
    public function stepReviewedRestore(string $id, int $userId, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $state = $this->withLock($id, function (string $dir) use ($id, $userId): array {
            $state = $this->readReceipt($dir, $id);
            if ($userId < 1 || ($state['reviewed_claim']['user_id'] ?? null) !== $userId
                || ($state['operation']['status'] ?? '') !== 'committed') {
                throw new \RuntimeException('The reviewed file restore is unavailable.');
            }
            return $state;
        });
        if (!isset($state['reviewed_redo_id'])) {
            $redo = $this->start($state['relative']);
            $this->withLock($id, function (string $dir) use ($id, $userId, $redo): void {
                $current = $this->readReceipt($dir, $id);
                if (($current['reviewed_claim']['user_id'] ?? null) !== $userId || isset($current['reviewed_redo_id'])) {
                    throw new \RuntimeException('The reviewed restore changed while its backup was started.');
                }
                $current['reviewed_redo_id'] = $redo['id'];
                $this->writeReceipt($dir, $id, $current);
            });
            return ['status' => 'capturing_restore_backup', 'offset' => $redo['offset']];
        }
        $redoId = $state['reviewed_redo_id'];
        if ($this->catalog !== null) { $this->catalog->requireRegistered($redoId); }
        $redo = $this->inspect($redoId);
        if ($redo['status'] !== 'ready') {
            $capture = $this->step($redoId);
            return ['status' => 'capturing_restore_backup', 'offset' => $capture['offset']];
        }
        if ($redo['intent'] === null) {
            $before = $state['before'];
            $intent = empty($before['exists']) ? ['exists' => false] : ['exists' => true,
                'sha256' => $state['capture_sha256'], 'mode' => $before['mode'], 'uid' => $before['uid'], 'gid' => $before['gid']];
            $this->bindIntent($redoId, $intent);
            return ['status' => 'preparing_restore', 'offset' => 0];
        }
        $owner = $state['resumable_restore_owner'] ?? null;
        if (!is_array($owner)) {
            return $this->beginResumableOwnedRestore($id, $redoId, $fence, $quarantine, $metadataPolicy);
        }
        if (($owner['redo_id'] ?? null) !== $redoId) {
            throw new \RuntimeException('The reviewed restore backup binding changed.');
        }
        if (($owner['status'] ?? '') === 'committed') {
            return ['status' => 'restored', 'snapshot_id' => $id, 'redo_id' => $redoId];
        }
        if (($owner['status'] ?? '') !== 'prepared') {
            return $this->reconcileResumableOwnedRestore($id, $fence, $quarantine, $metadataPolicy);
        }
        if (($state['restore']['status'] ?? '') === 'verified') {
            return $this->finishResumableOwnedRestore($id, $fence, $quarantine, $metadataPolicy);
        }
        return $this->stepResumableOwnedRestore($id, $fence, $quarantine);
    }

    /** Start bounded readback of every encrypted backup chunk. */
    public function beginBackupVerification(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] !== 'ready' || isset($state['backup_verification'])) {
                throw new \RuntimeException('The targeted file backup cannot be verified.');
            }
            $state['backup_verification'] = ['status' => 'verifying', 'chunk' => 0, 'offset' => 0,
                'digest' => PortableDigest::create('sha256')];
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'verifying', 'offset' => 0];
        });
    }

    /** Authenticate and hash encrypted chunks, preserving progress between requests. */
    public function stepBackupVerification(string $id, bool $packageBatch = false): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $packageBatch): array {
            $state = $this->readReceipt($dir, $id);
            $verification = $state['backup_verification'] ?? null;
            if ($state['status'] !== 'ready' || !is_array($verification)
                || !in_array($verification['status'] ?? '', ['verifying', 'verified'], true)
                || !is_int($verification['chunk'] ?? null) || !is_int($verification['offset'] ?? null)
                || !is_array($verification['digest'] ?? null)) {
                throw new \RuntimeException('The targeted backup verification state is invalid.');
            }
            if ($verification['status'] === 'verified') {
                return ['status' => 'verified', 'offset' => $verification['offset']];
            }
            $before = $state['before'];
            if (empty($before['exists'])) {
                if ($state['chunks'] !== 0 || $state['capture_sha256'] !== '') {
                    throw new \RuntimeException('The missing-file backup is invalid.');
                }
                $verification['status'] = 'verified';
            } else {
                if ($verification['chunk'] < 0 || $verification['chunk'] > $state['chunks'] || $verification['offset'] < 0
                    || $verification['offset'] > $before['size']) {
                    throw new \RuntimeException('The targeted backup verification cursor is invalid.');
                }
                $batchDigest = null;
                if ($packageBatch && $verification['chunk'] === 0 && $verification['offset'] === 0 && $before['size'] > 0) {
                    $batchDigest = $this->packagePass($dir, $state, true);
                }
                if ($batchDigest !== null) {
                    $verification['chunk'] = $state['chunks'];
                    $verification['offset'] = $before['size'];
                } elseif ($verification['chunk'] < $state['chunks']) {
                    $data = $this->readChunkAt($dir, $id, $verification['chunk']);
                    $expected = min(self::CHUNK_BYTES, $before['size'] - $verification['offset']);
                    if ($expected <= 0 || strlen($data) !== $expected) {
                        throw new \RuntimeException('The targeted backup chunk is incomplete.');
                    }
                    $verification['digest'] = PortableDigest::update($verification['digest'], $data);
                    $verification['offset'] += strlen($data);
                    $verification['chunk']++;
                }
                if ($verification['chunk'] === $state['chunks']) {
                    if ($verification['offset'] !== $before['size']
                        || !hash_equals($state['capture_sha256'], $batchDigest ?? PortableDigest::finish($verification['digest']))) {
                        throw new \RuntimeException('The targeted backup failed readback verification.');
                    }
                    $verification['status'] = 'verified';
                }
            }
            $state['backup_verification'] = $verification;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => $verification['status'], 'offset' => $verification['offset']];
        });
    }

    /** Bind a bounded live-file check to the pinned update manifest. */
    public function beginUpdateTargetVerification(string $id, string $manifestId): array
    {
        if (preg_match('/^update-[a-f0-9]{32}$/D', $manifestId) !== 1) {
            throw new \InvalidArgumentException('The update manifest identifier is invalid.');
        }
        return $this->withLock($id, function (string $dir) use ($id, $manifestId): array {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] !== 'ready' || ($state['backup_verification']['status'] ?? '') !== 'verified'
                || !in_array($manifestId, $state['manifest_pins'] ?? [], true)) {
                throw new \RuntimeException('The update file backup is not ready for target verification.');
            }
            if ($this->identity($this->targetPath($state['relative'])) !== $state['before']) {
                throw new \RuntimeException('The update target changed after its backup.');
            }
            $previous = $state['update_target_verification'] ?? null;
            if (is_array($previous) && ($previous['status'] ?? '') === 'verifying'
                && ($previous['manifest'] ?? '') !== $manifestId) {
                throw new \RuntimeException('Another update target verification is active.');
            }
            if (is_array($previous) && ($previous['manifest'] ?? '') === $manifestId
                && ($previous['status'] ?? '') === 'verifying') {
                return ['status' => 'verifying', 'offset' => (int) $previous['offset']];
            }
            $state['update_target_verification'] = ['manifest' => $manifestId, 'status' => 'verifying',
                'offset' => 0, 'digest' => PortableDigest::create('sha256')];
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'verifying', 'offset' => 0];
        });
    }

    /** Recheck one target block per request, never changing the target file. */
    public function stepUpdateTargetVerification(string $id, string $manifestId): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $manifestId): array {
            $state = $this->readReceipt($dir, $id);
            $check = $state['update_target_verification'] ?? null;
            if ($state['status'] !== 'ready' || !is_array($check) || ($check['manifest'] ?? null) !== $manifestId
                || !in_array(($check['status'] ?? ''), ['verifying', 'verified'], true)
                || !is_int($check['offset'] ?? null) || $check['offset'] < 0 || !is_array($check['digest'] ?? null)
                || !in_array($manifestId, $state['manifest_pins'] ?? [], true)) {
                throw new \RuntimeException('The update target verification state is invalid.');
            }
            $path = $this->targetPath($state['relative']);
            $before = $state['before'];
            if ($this->identity($path) !== $before) { throw new \RuntimeException('The update target changed after its backup.'); }
            if ($check['status'] === 'verified') { return ['status' => 'verified', 'offset' => $check['offset']]; }
            if (empty($before['exists'])) {
                if ($check['offset'] !== 0 || $state['capture_sha256'] !== '') {
                    throw new \RuntimeException('The missing update target verification is invalid.');
                }
            } else {
                if ($check['offset'] > $before['size']) { throw new \RuntimeException('The update target verification cursor is invalid.'); }
                $remaining = $before['size'] - $check['offset'];
                if ($remaining > 0) {
                    $handle = @fopen($path, 'rb');
                    if (!is_resource($handle)) { throw new \RuntimeException('The update target could not be read.'); }
                    try {
                        if (!$this->matchesStat(fstat($handle), $before) || fseek($handle, $check['offset']) !== 0) {
                            throw new \RuntimeException('The update target changed while opening it.');
                        }
                        $length = min(self::CHUNK_BYTES, $remaining);
                        $data = fread($handle, $length);
                        if (!is_string($data) || strlen($data) !== $length || !$this->matchesStat(fstat($handle), $before)) {
                            throw new \RuntimeException('The update target changed during verification.');
                        }
                    } finally { fclose($handle); }
                    if ($this->identity($this->targetPath($state['relative'])) !== $before) {
                        throw new \RuntimeException('The update target changed during verification.');
                    }
                    $check['digest'] = PortableDigest::update($check['digest'], $data);
                    $check['offset'] += strlen($data);
                }
                if ($check['offset'] < $before['size']) {
                    $state['update_target_verification'] = $check;
                    $this->writeReceipt($dir, $id, $state);
                    return ['status' => 'verifying', 'offset' => $check['offset']];
                }
                if (!hash_equals($state['capture_sha256'], PortableDigest::finish($check['digest']))) {
                    throw new \RuntimeException('The update target contents changed after its backup.');
                }
            }
            $check['status'] = 'verified';
            $state['update_target_verification'] = $check;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'verified', 'offset' => $check['offset']];
        });
    }

    /**
     * Bind the expected post-change content and metadata before the caller mutates the file.
     * The caller must coordinate this receipt and its write under a shared operation lease.
     * @param array<string,mixed> $intent
     */
    public function bindIntent(string $id, array $intent): void
    {
        $this->withLock($id, function (string $dir) use ($id, $intent): void {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] !== 'ready' || isset($state['intent']) || isset($state['restore'])
                || $this->identity($this->targetPath($state['relative'])) !== $state['before']) {
                throw new \RuntimeException('The targeted file backup is not ready to bind this change.');
            }
            if (($intent['exists'] ?? null) === false) {
                if (count($intent) !== 1) {
                    throw new \InvalidArgumentException('The intended file state is invalid.');
                }
            } elseif (($intent['exists'] ?? null) !== true || count($intent) !== 5
                || !is_string($intent['sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $intent['sha256']) !== 1
                || !is_int($intent['mode'] ?? null) || !is_int($intent['uid'] ?? null) || !is_int($intent['gid'] ?? null)) {
                throw new \InvalidArgumentException('The intended file state is invalid.');
            }
            $state['intent'] = $intent;
            $this->writeReceipt($dir, $id, $state);
        });
    }

    /** Persist an owned, single-file replacement intent before acquiring the fence lease. */
    public function prepareOwnedChange(string $id, array $intent, array $expectedFence, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        if (!is_string($expectedFence['lineage'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $expectedFence['lineage']) !== 1
            || !is_int($expectedFence['epoch'] ?? null) || $expectedFence['epoch'] < 1) {
            throw new \InvalidArgumentException('The file mutation fence is invalid.');
        }
        return $this->withLock($id, function (string $dir) use ($id, $intent, $expectedFence, $metadataPolicy): array {
            $state = $this->readReceipt($dir, $id);
            $before = $state['before'];
            if ($state['status'] !== 'ready' || isset($state['intent']) || isset($state['operation'])
                || empty($before['exists']) || $before['size'] > self::MAX_ATOMIC_WRITE_BYTES
                || ($intent['exists'] ?? null) !== true || count($intent) !== 5
                || !is_string($intent['sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $intent['sha256']) !== 1
                || ($intent['mode'] ?? null) !== $before['mode'] || ($intent['uid'] ?? null) !== $before['uid']
                || ($intent['gid'] ?? null) !== $before['gid']) {
                throw new \RuntimeException('This file change or its metadata is not supported by the guarded writer.');
            }
            $path = $this->targetPath($state['relative']);
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $stat = @lstat($path);
            if (!is_callable($metadataPolicy) || !is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1
                || $metadataPolicy($path, $stat) !== true) {
                throw new \RuntimeException('The file metadata or filesystem behavior cannot be verified.');
            }
            if ($this->identity($path) !== $before || !hash_equals($state['capture_sha256'], (string) hash_file('sha256', $path))
                || $this->identity($path) !== $before) {
                throw new \RuntimeException('The file changed after its targeted backup.');
            }
            $operation = ['id' => 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)),
                'token' => bin2hex(random_bytes(32)), 'fence' => $expectedFence, 'status' => 'prepared'];
            $state['intent'] = $intent;
            $state['operation'] = $operation;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'prepared', 'job_id' => $operation['id']];
        });
    }

    /** Begin a bounded streamed replacement, retaining the lease across every request. */
    public function beginResumableOwnedChange(string $id, array $intent, int $desiredBytes, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        if ($desiredBytes < 0 || !is_callable($metadataPolicy)) {
            throw new \RuntimeException('A supported metadata verifier and valid file size are required.');
        }
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $intent, $desiredBytes, $fence, $metadataPolicy): array {
            $expected = $fence->current();
            $owner = $fence->withGuard($expected, function () use ($id, $intent, $desiredBytes, $expected, $metadataPolicy): array {
                return $this->withLock($id, function (string $dir) use ($id, $intent, $desiredBytes, $expected, $metadataPolicy): array {
                    $state = $this->readReceipt($dir, $id);
                    $before = $state['before'];
                    $creating = empty($before['exists']) && ($intent['exists'] ?? null) === true;
                    $deleting = !empty($before['exists']) && ($intent['exists'] ?? null) === false;
                    $validExistingIntent = ($intent['exists'] ?? null) === true && count($intent) === 5
                        && is_string($intent['sha256'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $intent['sha256']) === 1
                        && is_int($intent['mode'] ?? null) && is_int($intent['uid'] ?? null) && is_int($intent['gid'] ?? null);
                    if ($state['status'] !== 'ready' || isset($state['intent']) || isset($state['operation'])
                        || (!$validExistingIntent && !($deleting && count($intent) === 1 && $desiredBytes === 0))
                        || (!$creating && !$deleting && (empty($before['exists']) || ($intent['mode'] ?? null) !== $before['mode']
                            || ($intent['uid'] ?? null) !== $before['uid'] || ($intent['gid'] ?? null) !== $before['gid']))) {
                        throw new \RuntimeException('This file change or its metadata is unsupported.');
                    }
                    $path = $this->targetPath($state['relative']);
                    $this->assertPrivateSameDevice($dir, $state['relative']);
                    $stat = @lstat($path);
                    if ($this->identity($path) !== $before || (!empty($before['exists'])
                        && (!is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1 || $metadataPolicy($path, $stat) !== true))) {
                        throw new \RuntimeException('The file or its metadata changed before the guarded write.');
                    }
                    $owner = ['id' => 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)),
                        'token' => bin2hex(random_bytes(32)), 'fence' => $expected, 'status' => 'prepared',
                        'progress' => ['phase' => 'backup_init', 'offset' => 0, 'desired_bytes' => $desiredBytes,
                            'digest' => PortableDigest::create('sha256')]];
                    $state['intent'] = $intent;
                    $state['operation'] = $owner;
                    $this->writeReceipt($dir, $id, $state);
                    return $owner;
                });
            });
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            return ['status' => 'running', 'phase' => 'backup_init', 'offset' => 0, 'job_id' => $owner['id']];
        });
    }

    /** Advance at most one 256 KiB verification or staged-content block. */
    public function stepResumableOwnedChange(string $id, TargetedMutationFence $fence, ?string $chunk = null,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        if ($chunk !== null && strlen($chunk) > self::CHUNK_BYTES) {
            throw new \InvalidArgumentException('A file change block is too large.');
        }
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $chunk, $metadataPolicy): array {
            $owner = $this->fileOwner($id);
            if ($owner['status'] !== 'prepared' || !is_array($owner['progress'] ?? null)) {
                throw new \RuntimeException('The streamed file change requires reconciliation.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            return $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $chunk, $metadataPolicy): array {
                $phase = $owner['progress']['phase'] ?? '';
                if ($phase === 'backup_init') {
                    $this->restartBackupVerification($id);
                    return $this->updateStreamChangePhase($id, $owner, 'backup');
                }
                if ($phase === 'backup') {
                    $progress = $this->stepBackupVerification($id);
                    if ($progress['status'] === 'verified') {
                        return $this->updateStreamChangePhase($id, $owner, 'verify_target');
                    }
                    return ['status' => 'running', 'phase' => 'backup', 'offset' => $progress['offset']];
                }
                return $this->advanceStreamChange($id, $owner, $chunk, $metadataPolicy);
            });
        });
    }

    /** Apply a bounded replacement while holding the matching durable file lease. */
    public function applyOwnedChange(string $id, string $contents, TargetedMutationFence $fence, ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        if (strlen($contents) > self::MAX_ATOMIC_WRITE_BYTES) {
            throw new \RuntimeException('This file is too large for the guarded synchronous write.');
        }
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $contents, $fence, $metadataPolicy): array {
            $owner = $this->fileOwner($id);
            if ($owner['status'] !== 'prepared') {
                throw new \RuntimeException('The file change requires reconciliation before retrying.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $contents, $owner, $metadataPolicy): void {
                $this->publishOwnedChange($id, $contents, $owner, $metadataPolicy);
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner): bool {
                $current = $this->fileOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === 'committed';
            });
            return ['status' => 'committed', 'snapshot_id' => $id];
        });
    }

    /** Publish a fully staged streamed replacement while retaining its durable owner. */
    public function finishResumableOwnedChange(string $id, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $metadataPolicy): array {
            $owner = $this->fileOwner($id);
            if (($owner['progress']['phase'] ?? '') !== 'ready' || $owner['status'] !== 'prepared') {
                throw new \RuntimeException('The streamed file replacement is not ready.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $metadataPolicy): void {
                $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): void {
                    $state = $this->readReceipt($dir, $id);
                    $stage = $dir . '/change-stage';
                    $path = $this->targetPath($state['relative']);
                    if (($state['operation'] ?? null) !== $owner || ($state['backup_verification']['status'] ?? '') !== 'verified'
                        || !is_callable($metadataPolicy) || (!empty($state['intent']['exists'])
                            && $this->identity($stage) !== ($owner['progress']['stage_verified_identity'] ?? null))) {
                        throw new \RuntimeException('The streamed file backup or stage changed.');
                    }
                    $this->assertPrivateSameDevice($dir, $state['relative']);
                    $this->requireVerifiedIdentity($path, $state['before'], $metadataPolicy);
                    if (!empty($state['intent']['exists'])) {
                        $this->requireVerifiedIdentity($stage, $owner['progress']['stage_verified_identity'], $metadataPolicy);
                    }
                    $state['operation']['status'] = 'publishing';
                    $this->writeReceipt($dir, $id, $state);
                    $this->requireVerifiedIdentity($path, $state['before'], $metadataPolicy);
                    if (!empty($state['intent']['exists'])) {
                        $this->requireVerifiedIdentity($stage, $owner['progress']['stage_verified_identity'], $metadataPolicy);
                    }
                    if (empty($state['intent']['exists'])) {
                        $published = @unlink($path);
                    } elseif (empty($state['before']['exists'])) {
                        $published = @link($stage, $path);
                        if ($published && !@unlink($stage)) {
                            throw new \RuntimeException('The created file requires reconciliation.');
                        }
                    } else {
                        $published = @rename($stage, $path);
                    }
                    if (!$published) {
                        throw new \RuntimeException('The file replacement could not be published atomically.');
                    }
                    $this->syncDirectory(dirname($path));
                    $this->syncDirectory($dir);
                    if (empty($state['intent']['exists'])) {
                        $this->requireVerifiedIdentity($path, ['exists' => false], $metadataPolicy);
                    } else {
                        $this->requireStreamPublishedIdentity($path, $owner['progress']['stage_verified_identity'], $metadataPolicy);
                    }
                    $state['operation']['status'] = 'committed';
                    $this->writeReceipt($dir, $id, $state);
                });
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner): bool {
                $current = $this->fileOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === 'committed';
            });
            return ['status' => 'committed', 'snapshot_id' => $id];
        });
    }

    /** Resolve a process interruption from authenticated identity and content, never from age. */
    public function reconcileOwnedChange(string $id, TargetedMutationFence $fence, ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $metadataPolicy): array {
            $owner = $this->fileOwner($id);
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $status = $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $metadataPolicy): string {
                return isset($owner['progress'])
                    ? $this->reconcileStreamChange($id, $owner, $metadataPolicy)
                    : $this->reconcileFilePublication($id, $owner, $metadataPolicy);
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner, $status): bool {
                $current = $this->fileOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === $status;
            });
            return ['status' => $status, 'snapshot_id' => $id];
        });
    }

    /** Bind a verified redo preimage and a durable owner before publishing a restore. */
    public function prepareOwnedRestore(string $id, string $redoId, array $expectedFence): array
    {
        if ($id === $redoId) {
            throw new \InvalidArgumentException('A restore requires a distinct pre-restore snapshot.');
        }
        $redo = $this->inspect($redoId);
        return $this->withLock($id, function (string $dir) use ($id, $redoId, $redo, $expectedFence): array {
            $state = $this->readReceipt($dir, $id);
            $restore = $state['restore'] ?? null;
            $originalOwner = $state['operation'] ?? null;
            if (!is_array($restore) || ($restore['status'] ?? '') !== 'verified' || isset($restore['owner'])
                || !is_array($originalOwner) || ($originalOwner['status'] ?? '') !== 'committed'
                || ($originalOwner['fence'] ?? null) !== $expectedFence || ($redo['status'] ?? '') !== 'ready'
                || ($redo['relative'] ?? null) !== $state['relative'] || ($redo['before'] ?? null) !== $restore['target_identity']
                || ($redo['sha256'] ?? null) !== (!empty($state['intent']['exists']) ? ($state['intent']['sha256'] ?? null) : '')
                || !is_array($redo['intent'] ?? null)) {
                throw new \RuntimeException('The targeted pre-restore snapshot or operation binding is invalid.');
            }
            $before = $state['before'];
            $expectedIntent = empty($before['exists']) ? ['exists' => false] : [
                'exists' => true, 'sha256' => $state['capture_sha256'], 'mode' => $before['mode'],
                'uid' => $before['uid'], 'gid' => $before['gid'],
            ];
            if ($redo['intent'] !== $expectedIntent || ($restore['target_identity']['size'] ?? 0) > self::MAX_ATOMIC_WRITE_BYTES
                || ($before['size'] ?? 0) > self::MAX_ATOMIC_WRITE_BYTES) {
                throw new \RuntimeException('The pre-restore snapshot is not bound to the intended restore.');
            }
            $this->verifyRedoChunks($redoId, $redo);
            $owner = ['id' => 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)),
                'token' => bin2hex(random_bytes(32)), 'fence' => $expectedFence, 'status' => 'prepared', 'redo_id' => $redoId];
            $state['restore']['owner'] = $owner;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'prepared', 'job_id' => $owner['id'], 'redo_id' => $redoId];
        });
    }

    /** Publish the verified preimage under the matching durable restore lease. */
    public function publishOwnedRestore(string $id, TargetedMutationFence $fence, ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $metadataPolicy): array {
            $owner = $this->restoreOwner($id);
            if ($owner['status'] !== 'prepared') {
                throw new \RuntimeException('The restore requires reconciliation before retrying.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $metadataPolicy): void {
                $this->publishRestoreFile($id, $owner, $metadataPolicy);
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner): bool {
                $current = $this->restoreOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === 'committed';
            });
            return ['status' => 'restored', 'snapshot_id' => $id, 'redo_id' => $owner['redo_id']];
        });
    }

    public function reconcileOwnedRestore(string $id, TargetedMutationFence $fence, ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $metadataPolicy): array {
            $owner = $this->restoreOwner($id);
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $status = $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $metadataPolicy): string {
                return $this->reconcileRestorePublication($id, $owner, $metadataPolicy);
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner, $status): bool {
                $current = $this->restoreOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === $status;
            });
            return ['status' => $status, 'snapshot_id' => $id, 'redo_id' => $owner['redo_id']];
        });
    }

    /** Hold one durable lease across bounded restore staging and verification requests. */
    public function beginResumableOwnedRestore(string $id, string $redoId, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        if ($id === $redoId || !is_callable($metadataPolicy)) {
            throw new \RuntimeException('A separate verified pre-restore backup and metadata verifier are required.');
        }
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $redoId, $fence, $metadataPolicy): array {
            $expected = $fence->current();
            $redo = $this->inspect($redoId);
            $owner = $fence->withGuard($expected, function () use ($id, $redoId, $redo, $expected, $metadataPolicy): array {
                return $this->withLock($id, function (string $dir) use ($id, $redoId, $redo, $expected, $metadataPolicy): array {
                    $state = $this->readReceipt($dir, $id);
                    $before = $state['before'];
                    $operation = $state['operation'] ?? null;
                    $intent = $state['intent'] ?? null;
                    $redoIntent = empty($before['exists']) ? ['exists' => false] : [
                        'exists' => true, 'sha256' => $state['capture_sha256'], 'mode' => $before['mode'],
                        'uid' => $before['uid'], 'gid' => $before['gid'],
                    ];
                    if ($state['status'] !== 'ready' || isset($state['restore']) || isset($state['resumable_restore_owner'])
                        || !is_array($operation) || ($operation['status'] ?? '') !== 'committed' || ($operation['fence'] ?? null) !== $expected
                        || !is_array($intent) || ($redo['status'] ?? '') !== 'ready'
                        || ($redo['relative'] ?? null) !== $state['relative'] || ($redo['intent'] ?? null) !== $redoIntent
                        || ($redo['sha256'] ?? null) !== (!empty($intent['exists']) ? ($intent['sha256'] ?? null) : '')) {
                        throw new \RuntimeException('The resumable restore and pre-restore backup cannot be verified.');
                    }
                    $path = $this->targetPath($state['relative']);
                    $this->assertPrivateSameDevice($dir, $state['relative']);
                    $identity = $this->identity($path);
                    if ($identity !== ($redo['before'] ?? null)) {
                        throw new \RuntimeException('The target changed after the pre-restore backup.');
                    }
                    if (!empty($identity['exists'])) {
                        $stat = @lstat($path);
                        if (!is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1 || $metadataPolicy($path, $stat) !== true) {
                            throw new \RuntimeException('The target metadata cannot be verified.');
                        }
                    }
                    $owner = ['id' => 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)),
                        'token' => bin2hex(random_bytes(32)), 'fence' => $expected, 'status' => 'prepared', 'redo_id' => $redoId];
                    $state['resumable_restore_owner'] = $owner;
                    $this->writeReceipt($dir, $id, $state);
                    return $owner;
                });
            });
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            return ['status' => 'running', 'job_id' => $owner['id'], 'redo_id' => $redoId];
        });
    }

    /** Perform one bounded restore stage under its durable owner lease. */
    public function stepResumableOwnedRestore(string $id, TargetedMutationFence $fence, ?callable $quarantine = null): array
    {
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence): array {
            $owner = $this->resumableRestoreOwner($id);
            if ($owner['status'] !== 'prepared') {
                throw new \RuntimeException('The resumable restore requires reconciliation.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            return $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner): array {
                if (empty($owner['redo_verification_started'])) {
                    $this->restartBackupVerification($owner['redo_id']);
                    $this->withLock($id, function (string $dir) use ($id, $owner): void {
                        $state = $this->readReceipt($dir, $id);
                        if (($state['resumable_restore_owner'] ?? null) !== $owner) {
                            throw new \RuntimeException('The resumable restore owner changed.');
                        }
                        $state['resumable_restore_owner']['redo_verification_started'] = true;
                        $this->writeReceipt($dir, $id, $state);
                    });
                    return ['status' => 'backup_verifying', 'offset' => 0];
                }
                $redo = $this->inspect($owner['redo_id']);
                if (($redo['backup_verification_status'] ?? '') !== 'verified') {
                    $progress = $this->stepBackupVerification($owner['redo_id']);
                    return ['status' => 'backup_verifying', 'offset' => $progress['offset']];
                }
                $state = $this->inspect($id);
                return ($state['restore_status'] ?? '') === '' ? $this->prepareRestore($id) : $this->stepRestore($id);
            });
        });
    }

    /** Publish only after all bounded target and stage checks completed under the lease. */
    public function finishResumableOwnedRestore(string $id, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $metadataPolicy): array {
            $owner = $this->resumableRestoreOwner($id);
            if ($owner['status'] !== 'prepared') {
                throw new \RuntimeException('The resumable restore requires reconciliation.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $metadataPolicy): void {
                $this->publishResumableRestore($id, $owner, $metadataPolicy);
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner): bool {
                $current = $this->resumableRestoreOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === 'committed';
            });
            return ['status' => 'restored', 'snapshot_id' => $id, 'redo_id' => $owner['redo_id']];
        });
    }

    public function reconcileResumableOwnedRestore(string $id, TargetedMutationFence $fence,
        ?callable $quarantine = null, ?callable $metadataPolicy = null): array
    {
        $this->requirePublicationAuthorization($id, $metadataPolicy);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $fence, $metadataPolicy): array {
            $owner = $this->resumableRestoreOwner($id);
            if (!in_array($owner['status'], ['publishing', 'committed', 'aborted'], true) || !is_callable($metadataPolicy)) {
                throw new \RuntimeException('The resumable restore is not ready for reconciliation.');
            }
            $fence->beginGuardedWrite($owner['fence'], $owner['id'], $owner['token']);
            $status = $fence->withGuardedOwner($owner['fence'], $owner['id'], $owner['token'], function () use ($id, $owner, $metadataPolicy): string {
                return $this->reconcileResumablePublication($id, $owner, $metadataPolicy);
            });
            $fence->finishLongMutation($owner['id'], $owner['token'], function () use ($id, $owner, $status): bool {
                $current = $this->resumableRestoreOwner($id);
                return $current['id'] === $owner['id'] && $current['status'] === $status;
            });
            return ['status' => $status, 'snapshot_id' => $id, 'redo_id' => $owner['redo_id']];
        });
    }

    /** Reconstruct only in private storage; the protected file is not changed. @return array{status:string,offset:int} */
    public function prepareRestore(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            $intent = $state['intent'] ?? null;
            if ($state['status'] !== 'ready' || isset($state['restore']) || !is_array($intent)) {
                throw new \RuntimeException('The targeted file backup is not available for a new restore.');
            }
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $identity = $this->identity($this->targetPath($state['relative']));
            if (($intent['exists'] ?? null) !== $identity['exists'] || (!empty($identity['exists'])
                && (($identity['mode'] ?? null) !== ($intent['mode'] ?? null)
                    || ($identity['uid'] ?? null) !== ($intent['uid'] ?? null)
                    || ($identity['gid'] ?? null) !== ($intent['gid'] ?? null)))) {
                throw new \RuntimeException('The target file changed after this backup.');
            }
            $state['restore'] = [
                'status' => 'building',
                'offset' => 0,
                'chunk' => 0,
                'digest' => PortableDigest::create('sha256'),
                'target_identity' => $identity,
                'target_sha256' => !empty($intent['exists']) ? $intent['sha256'] : '',
            ];
            if (!empty($state['before']['exists'])) {
                $file = $dir . '/restore-stage';
                if (file_exists($file) || is_link($file)) {
                    throw new \RuntimeException('The private restore stage already exists.');
                }
                $handle = @fopen($file, 'x+b');
                if (!$handle) {
                    throw new \RuntimeException('The private restore stage could not be created.');
                }
                if (!@chmod($file, 0600) || !BackupSync::available() || !BackupSync::sync($handle)) {
                    fclose($handle);
                    @unlink($file);
                    throw new \RuntimeException('The private restore stage could not be protected and synchronized.');
                }
                fclose($handle);
                $stageStat = @lstat($file);
                if (!is_array($stageStat) || (int) $stageStat['uid'] !== $state['before']['uid'] || (int) $stageStat['gid'] !== $state['before']['gid']) {
                    @unlink($file);
                    throw new \RuntimeException('The original file ownership cannot be preserved safely.');
                }
                $state['restore']['stage_identity'] = [
                    'dev' => (int) $stageStat['dev'], 'ino' => (int) $stageStat['ino'],
                    'uid' => (int) $stageStat['uid'], 'gid' => (int) $stageStat['gid'],
                ];
            }
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'building', 'offset' => 0];
        });
    }

    /** @return array{status:string,offset:int} */
    public function stepRestore(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            $restore = $state['restore'] ?? null;
            if (!is_array($restore) || !in_array(($restore['status'] ?? ''), ['building', 'verify_stage', 'checking', 'verified'], true)
                || !is_int($restore['offset'] ?? null) || $restore['offset'] < 0 || !is_int($restore['chunk'] ?? null)
                || !is_array($restore['digest'] ?? null) || !is_array($restore['target_identity'] ?? null)
                || !is_string($restore['target_sha256'] ?? null)) {
                throw new \RuntimeException('The private restore stage is invalid.');
            }
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $target = $this->targetPath($state['relative']);
            if ($this->identity($target) !== $restore['target_identity']) {
                throw new \RuntimeException('The target file changed after restore preparation.');
            }
            if ($restore['status'] === 'verified') {
                return ['status' => 'verified', 'offset' => $restore['offset']];
            }
            if ($restore['status'] === 'building') {
                if (!empty($state['before']['exists'])) {
                    $stage = $dir . '/restore-stage';
                    if (is_link($stage) || !is_file($stage) || !is_writable($stage)) {
                        throw new \RuntimeException('The private restore stage is unavailable.');
                    }
                    if ($restore['chunk'] < $state['chunks']) {
                        $data = $this->readChunkAt($dir, $id, $restore['chunk']);
                        $expectedLength = min(self::CHUNK_BYTES, $state['before']['size'] - $restore['offset']);
                        if ($expectedLength <= 0 || strlen($data) !== $expectedLength) {
                            throw new \RuntimeException('The targeted file backup block length is invalid.');
                        }
                        $handle = @fopen($stage, 'r+b');
                        if (!$handle) {
                            throw new \RuntimeException('The private restore stage could not be opened.');
                        }
                        try {
                            $stageStat = fstat($handle);
                            if (!$this->matchesStage($stageStat, $restore['stage_identity'] ?? null) || is_link($stage)
                                || (int) $stageStat['size'] < $restore['offset'] || !ftruncate($handle, $restore['offset'])
                                || fseek($handle, $restore['offset']) !== 0 || fwrite($handle, $data) !== strlen($data)
                                || !fflush($handle) || !BackupSync::available() || !BackupSync::sync($handle)) {
                                throw new \RuntimeException('The private restore stage could not be written.');
                            }
                        } finally {
                            fclose($handle);
                        }
                        $restore['digest'] = PortableDigest::update($restore['digest'], $data);
                        $restore['offset'] += strlen($data);
                        $restore['chunk']++;
                    }
                    if ($restore['chunk'] === $state['chunks']) {
                        if ($restore['offset'] !== $state['before']['size'] || !hash_equals($state['capture_sha256'], PortableDigest::finish($restore['digest']))) {
                            throw new \RuntimeException('The restored file preimage failed integrity verification.');
                        }
                        $restore['status'] = 'verify_stage';
                        $restore['offset'] = 0;
                        $restore['digest'] = PortableDigest::create('sha256');
                    }
                } else {
                    $restore['status'] = 'checking';
                }
            } elseif ($restore['status'] === 'verify_stage') {
                $stage = $dir . '/restore-stage';
                if (is_link($stage) || !is_file($stage)) {
                    throw new \RuntimeException('The private restore stage is unavailable.');
                }
                $handle = @fopen($stage, 'rb');
                if (!$handle) {
                    throw new \RuntimeException('The private restore stage cannot be verified.');
                }
                try {
                    $stageStat = fstat($handle);
                    if (!$this->matchesStage($stageStat, $restore['stage_identity'] ?? null)
                        || (int) $stageStat['size'] !== $state['before']['size'] || fseek($handle, $restore['offset']) !== 0) {
                        throw new \RuntimeException('The private restore stage changed during verification.');
                    }
                    $remaining = $state['before']['size'] - $restore['offset'];
                    if ($remaining < 0) {
                        throw new \RuntimeException('The private restore verification cursor is invalid.');
                    }
                    if ($remaining > 0) {
                        $length = min(self::CHUNK_BYTES, $remaining);
                        $data = fread($handle, $length);
                        if (!is_string($data) || strlen($data) !== $length || !$this->matchesStage(fstat($handle), $restore['stage_identity'])) {
                            throw new \RuntimeException('The private restore stage could not be verified.');
                        }
                        $restore['digest'] = PortableDigest::update($restore['digest'], $data);
                        $restore['offset'] += strlen($data);
                    }
                } finally {
                    fclose($handle);
                }
                if ($restore['offset'] === $state['before']['size']) {
                    if (!hash_equals($state['capture_sha256'], PortableDigest::finish($restore['digest']))) {
                        throw new \RuntimeException('The private restored file preimage failed integrity verification.');
                    }
                    $mode = $state['before']['mode'] & 07777;
                    if (!@chmod($stage, $mode)) {
                        throw new \RuntimeException('The original file permissions cannot be preserved safely.');
                    }
                    $stageHandle = @fopen($stage, 'rb');
                    if (!is_resource($stageHandle)) {
                        throw new \RuntimeException('The private restore stage cannot be synchronized.');
                    }
                    try {
                        if (!BackupSync::available() || !BackupSync::sync($stageHandle)) {
                            throw new \RuntimeException('The private restore stage cannot be synchronized.');
                        }
                    } finally {
                        fclose($stageHandle);
                    }
                    clearstatcache(true, $stage);
                    $stageStat = @lstat($stage);
                    if (!$this->matchesStage($stageStat, $restore['stage_identity']) || ((int) $stageStat['mode'] & 07777) !== $mode) {
                        throw new \RuntimeException('The original file permissions cannot be verified.');
                    }
                    $restore['status'] = 'checking';
                    $restore['stage_verified_identity'] = $this->identity($stage);
                    $restore['offset'] = 0;
                    $restore['digest'] = PortableDigest::create('sha256');
                }
            } else {
                $before = $restore['target_identity'];
                if (!empty($before['exists'])) {
                    $remaining = $before['size'] - $restore['offset'];
                    if ($remaining < 0) {
                        throw new \RuntimeException('The changed file verification cursor is invalid.');
                    }
                    if ($remaining > 0) {
                        $handle = @fopen($target, 'rb');
                        if (!$handle) {
                            throw new \RuntimeException('The changed file cannot be verified.');
                        }
                        try {
                            if (!$this->matchesStat(fstat($handle), $before) || fseek($handle, $restore['offset']) !== 0) {
                                throw new \RuntimeException('The changed file was modified during verification.');
                            }
                            $length = min(self::CHUNK_BYTES, $remaining);
                            $data = fread($handle, $length);
                            if (!is_string($data) || strlen($data) !== $length || !$this->matchesStat(fstat($handle), $before)) {
                                throw new \RuntimeException('The changed file could not be verified.');
                            }
                        } finally {
                            fclose($handle);
                        }
                        $restore['digest'] = PortableDigest::update($restore['digest'], $data);
                        $restore['offset'] += strlen($data);
                    }
                    if ($restore['offset'] === $before['size']) {
                        if (!hash_equals($restore['target_sha256'], PortableDigest::finish($restore['digest']))) {
                            throw new \RuntimeException('The target file no longer matches the expected changed content.');
                        }
                        $restore['status'] = 'verified';
                    }
                } else {
                    $restore['status'] = 'verified';
                }
            }
            $state['restore'] = $restore;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => $restore['status'], 'offset' => $restore['offset']];
        });
    }

    /** @return array<string,mixed> */
    public function inspect(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            return [
                'id' => $id,
                'status' => $state['status'],
                'relative' => $state['relative'],
                'before' => $state['before'],
                'chunks' => $state['chunks'],
                'sha256' => $state['capture_sha256'],
                'intent' => $state['intent'] ?? null,
                'restore_status' => is_array($state['restore'] ?? null) ? (string) ($state['restore']['status'] ?? '') : '',
                'restore_owner_status' => is_array($state['resumable_restore_owner'] ?? null) ? (string) ($state['resumable_restore_owner']['status'] ?? '') : '',
                'operation_status' => is_array($state['operation'] ?? null) ? (string) ($state['operation']['status'] ?? '') : '',
                'backup_verification_status' => is_array($state['backup_verification'] ?? null) ? (string) ($state['backup_verification']['status'] ?? '') : '',
                'manifest_pins' => $state['manifest_pins'] ?? [],
            ];
        });
    }

    /** Persist a manifest reference before its entry is published. */
    public function pinUpdateManifest(string $id, string $manifestId): void
    {
        if (preg_match('/^update-[a-f0-9]{32}$/D', $manifestId) !== 1) {
            throw new \InvalidArgumentException('The update manifest identifier is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $manifestId): void {
            $state = $this->readReceipt($dir, $id);
            $pins = $state['manifest_pins'] ?? [];
            if (!is_array($pins) || count($pins) > 256) {
                throw new \RuntimeException('The targeted file references are invalid.');
            }
            foreach ($pins as $pin) {
                if (!is_string($pin) || preg_match('/^update-[a-f0-9]{32}$/D', $pin) !== 1) {
                    throw new \RuntimeException('The targeted file references are invalid.');
                }
            }
            if (in_array($manifestId, $pins, true)) { return; }
            if (count($pins) >= 256) { throw new \RuntimeException('The targeted file reference limit was reached.'); }
            $pins[] = $manifestId;
            $state['manifest_pins'] = $pins;
            $this->writeReceipt($dir, $id, $state);
        });
    }

    /**
     * Retire one reference only while the trusted coordinator holds its manifest
     * lock and authenticates the exact retiring entry. This does not delete data.
     */
    public function retireUpdateManifestPin(string $id, string $manifestId, callable $authorize): void
    {
        if (preg_match('/^update-[a-f0-9]{32}$/D', $manifestId) !== 1) {
            throw new \InvalidArgumentException('The update manifest identifier is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $manifestId, $authorize): void {
            $state = $this->readReceipt($dir, $id);
            $pins = $state['manifest_pins'] ?? [];
            if (!is_array($pins) || count($pins) > 256 || $authorize($manifestId, $id) !== true) {
                throw new \RuntimeException('The update manifest retirement is not authorized.');
            }
            foreach ([$state['operation'] ?? null, $state['restore']['owner'] ?? null, $state['resumable_restore_owner'] ?? null] as $owner) {
                if (is_array($owner) && !in_array($owner['status'] ?? '', ['committed', 'aborted'], true)) {
                    throw new \RuntimeException('The targeted file snapshot still has an active operation.');
                }
            }
            if ($state['status'] !== 'ready' || (isset($state['reviewed_claim'])
                && !in_array($state['operation']['status'] ?? '', ['committed', 'aborted'], true))) {
                throw new \RuntimeException('The targeted file snapshot is still in use.');
            }
            $remaining = [];
            foreach ($pins as $pin) {
                if (!is_string($pin) || preg_match('/^update-[a-f0-9]{32}$/D', $pin) !== 1) {
                    throw new \RuntimeException('The targeted file references are invalid.');
                }
                if ($pin !== $manifestId) { $remaining[] = $pin; }
            }
            if ($remaining !== $pins) {
                $state['manifest_pins'] = $remaining;
                $this->writeReceipt($dir, $id, $state);
            }
        });
    }

    /**
     * Delete the encrypted copy of one update that no restore point uses any more. The receipt goes last, so an
     * interrupted removal can continue. The caller holds the package lock and has checked the restore points.
     *
     * @return array{files:int,bytes:int}
     */
    public function releaseUpdateSnapshot(string $id, string $manifestId): array
    {
        $freed = ['files' => 0, 'bytes' => 0];
        if (preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The targeted file backup identifier is invalid.');
        }
        $path = $this->storageRoot(false) . '/' . $id;
        if (!file_exists($path) && !is_link($path)) {
            return $freed;
        }
        $this->withLock($id, function (string $dir) use ($id, $manifestId, &$freed): void {
            $names = array_values(array_diff((array) scandir($dir), ['.', '..', '.lock', 'receipt.enc']));
            if (!file_exists($dir . '/receipt.enc') && $names === []) {
                return;
            }
            $state = $this->readReceipt($dir, $id);
            foreach ([$state['operation'] ?? null, $state['restore']['owner'] ?? null, $state['resumable_restore_owner'] ?? null] as $owner) {
                if (is_array($owner) && !in_array($owner['status'] ?? '', ['committed', 'aborted'], true)) {
                    throw new \RuntimeException('The targeted file snapshot still has an active operation.');
                }
            }
            if (isset($state['reviewed_claim']) || array_diff((array) ($state['manifest_pins'] ?? []), [$manifestId]) !== []) {
                throw new \RuntimeException('The targeted file snapshot is still in use.');
            }
            foreach (array_merge($names, ['receipt.enc']) as $name) {
                $file = $dir . '/' . $name;
                $size = !is_link($file) && is_file($file) ? (int) filesize($file) : 0;
                if (is_dir($file) && !is_link($file) || !@unlink($file)) {
                    throw new \RuntimeException('An old update copy could not be removed.');
                }
                ++$freed['files'];
                $freed['bytes'] += $size;
            }
        });
        @unlink($path . '/.lock');
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Removes one empty, validated folder of the private snapshot storage.
        if (!@rmdir($path)) {
            throw new \RuntimeException('An old update copy could not be removed.');
        }

        return $freed;
    }

    /** Bytes that one encrypted copy uses on the disk. */
    public function storedBytes(string $id): int
    {
        if (preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            return 0;
        }
        $bytes = 0;
        foreach ((array) @scandir($this->storageRoot(false) . '/' . $id) as $name) {
            $file = $this->storageRoot(false) . '/' . $id . '/' . $name;
            $bytes += is_file($file) ? (int) filesize($file) : 0;
        }

        return $bytes;
    }

    /** Injected metadata checks are confined to isolated, non-WordPress fixtures. */
    private function requirePublicationAuthorization(string $id, ?callable $metadataPolicy): void
    {
        if (!defined('WPINC') && defined('SHIELDX_FILE_FIXTURE') && SHIELDX_FILE_FIXTURE === true && is_callable($metadataPolicy)) {
            return;
        }
        if (!defined('WPINC') || !defined('ABSPATH')) {
            throw new \RuntimeException('WordPress filesystem authorization and host metadata verification are required.');
        }
        if (!function_exists('get_filesystem_method')) {
            $api = rtrim((string) ABSPATH, '/\\') . '/wp-admin/includes/file.php';
            if (is_readable($api)) {
                require_once $api;
            }
        }
        $snapshot = $this->inspect($id);
        $path = $this->targetPath($snapshot['relative']);
        if (!function_exists('get_filesystem_method') || get_filesystem_method([], dirname($path), false) !== 'direct'
            || (function_exists('wp_is_file_mod_allowed') && !wp_is_file_mod_allowed('shieldx_targeted_file_change'))) {
            throw new \RuntimeException('WordPress does not authorize direct filesystem changes for this target.');
        }
        throw new \RuntimeException('Host ACL, security-label and extended-attribute verification is unavailable.');
    }

    private function updateStreamChangePhase(string $id, array $owner, string $phase): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $owner, $phase): array {
            $state = $this->readReceipt($dir, $id);
            if (($state['operation'] ?? null) !== $owner) {
                throw new \RuntimeException('The streamed file operation changed.');
            }
            $state['operation']['progress']['phase'] = $phase;
            $state['operation']['progress']['offset'] = 0;
            $state['operation']['progress']['digest'] = PortableDigest::create('sha256');
            $this->writeReceipt($dir, $id, $state);
            return ['status' => 'running', 'phase' => $phase, 'offset' => 0];
        });
    }

    private function advanceStreamChange(string $id, array $owner, ?string $chunk, ?callable $metadataPolicy): array
    {
        return $this->withLock($id, function (string $dir) use ($id, $owner, $chunk, $metadataPolicy): array {
            $state = $this->readReceipt($dir, $id);
            if (($state['operation'] ?? null) !== $owner || !is_callable($metadataPolicy)) {
                throw new \RuntimeException('The streamed file operation changed.');
            }
            $progress = $owner['progress'];
            $phase = $progress['phase'];
            $path = $this->targetPath($state['relative']);
            $stage = $dir . '/change-stage';
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $this->requireVerifiedIdentity($path, $state['before'], $metadataPolicy);
            if ($phase === 'verify_target' && empty($state['before']['exists'])) {
                $progress['phase'] = 'stage_init';
                $progress['offset'] = 0;
                $progress['digest'] = PortableDigest::create('sha256');
                $state['operation']['progress'] = $progress;
                $this->writeReceipt($dir, $id, $state);
                return ['status' => 'running', 'phase' => 'stage_init', 'offset' => 0];
            }
            if ($phase === 'verify_target' || $phase === 'verify_stage') {
                $identity = $phase === 'verify_target' ? $state['before'] : ($progress['stage_verified_identity'] ?? null);
                $source = $phase === 'verify_target' ? $path : $stage;
                if (!is_array($identity) || $this->identity($source) !== $identity) {
                    throw new \RuntimeException('The file changed during streamed verification.');
                }
                $remaining = $identity['size'] - $progress['offset'];
                if ($remaining < 0) {
                    throw new \RuntimeException('The streamed file cursor is invalid.');
                }
                if ($remaining > 0) {
                    $handle = @fopen($source, 'rb');
                    if (!$handle) { throw new \RuntimeException('The file cannot be read for verification.'); }
                    try {
                        $length = min(self::CHUNK_BYTES, $remaining);
                        if (!$this->matchesStat(fstat($handle), $identity) || fseek($handle, $progress['offset']) !== 0
                            || !is_string($data = fread($handle, $length)) || strlen($data) !== $length
                            || !$this->matchesStat(fstat($handle), $identity)) {
                            throw new \RuntimeException('The file changed during streamed verification.');
                        }
                    } finally { fclose($handle); }
                    $progress['digest'] = PortableDigest::update($progress['digest'], $data);
                    $progress['offset'] += $length;
                }
                if ($progress['offset'] === $identity['size']) {
                    $expected = $phase === 'verify_target' ? $state['capture_sha256'] : $state['intent']['sha256'];
                    if (!hash_equals($expected, PortableDigest::finish($progress['digest']))) {
                        throw new \RuntimeException('The streamed file content does not match the authenticated intent.');
                    }
                    $progress['phase'] = $phase === 'verify_target' && !empty($state['intent']['exists']) ? 'stage_init' : 'ready';
                    $progress['offset'] = 0;
                    $progress['digest'] = PortableDigest::create('sha256');
                }
            } elseif ($phase === 'stage_init') {
                $handle = @fopen($stage, 'x+b');
                if (!$handle) { throw new \RuntimeException('The private file stage is unavailable or requires review.'); }
                try {
                    if (!@chmod($stage, $state['intent']['mode'] & 07777) || !fflush($handle) || !BackupSync::available() || !BackupSync::sync($handle)) {
                        throw new \RuntimeException('The private file stage could not be synchronized.');
                    }
                } finally { fclose($handle); }
                $this->syncDirectory($dir);
                $stat = @lstat($stage);
                if (!is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1 || (int) $stat['mode'] !== $state['intent']['mode']
                    || (int) $stat['uid'] !== $state['intent']['uid'] || (int) $stat['gid'] !== $state['intent']['gid']
                    || $metadataPolicy($stage, $stat) !== true) {
                    throw new \RuntimeException('The private file stage metadata cannot be preserved.');
                }
                $progress['stage_identity'] = ['dev' => (int) $stat['dev'], 'ino' => (int) $stat['ino'],
                    'uid' => (int) $stat['uid'], 'gid' => (int) $stat['gid']];
                $progress['phase'] = 'stage';
            } elseif ($phase === 'stage') {
                $remaining = $progress['desired_bytes'] - $progress['offset'];
                $length = min(self::CHUNK_BYTES, $remaining);
                if ($remaining < 0 || ($length > 0 && (!is_string($chunk) || strlen($chunk) !== $length))
                    || ($length === 0 && $chunk !== null && $chunk !== '')) {
                    throw new \RuntimeException('The next staged file block is invalid.');
                }
                $handle = @fopen($stage, 'r+b');
                if (!$handle) { throw new \RuntimeException('The private file stage is unavailable.'); }
                try {
                    if (!$this->matchesStage(fstat($handle), $progress['stage_identity'] ?? null)
                        || !ftruncate($handle, $progress['offset']) || fseek($handle, $progress['offset']) !== 0
                        || ($length > 0 && fwrite($handle, $chunk) !== $length) || !fflush($handle) || !BackupSync::available() || !BackupSync::sync($handle)) {
                        throw new \RuntimeException('The private file stage could not be written safely.');
                    }
                } finally { fclose($handle); }
                if ($length > 0) { $progress['digest'] = PortableDigest::update($progress['digest'], $chunk); }
                $progress['offset'] += $length;
                if ($progress['offset'] === $progress['desired_bytes']) {
                    if (!hash_equals($state['intent']['sha256'], PortableDigest::finish($progress['digest']))) {
                        throw new \RuntimeException('The streamed content does not match the intended file.');
                    }
                    $progress['stage_verified_identity'] = $this->identity($stage);
                    $progress['phase'] = 'verify_stage';
                    $progress['offset'] = 0;
                    $progress['digest'] = PortableDigest::create('sha256');
                }
            } elseif ($phase !== 'ready') {
                throw new \RuntimeException('The streamed file phase is invalid.');
            }
            $state['operation']['progress'] = $progress;
            $this->writeReceipt($dir, $id, $state);
            return ['status' => $progress['phase'] === 'ready' ? 'ready' : 'running',
                'phase' => $progress['phase'], 'offset' => $progress['offset']];
        });
    }

    private function requireStreamPublishedIdentity(string $path, array $expected, callable $metadataPolicy): void
    {
        $actual = $this->identity($path);
        $stat = @lstat($path);
        if (!is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1 || $metadataPolicy($path, $stat) !== true) {
            throw new \RuntimeException('The published file metadata cannot be verified.');
        }
        foreach (['dev', 'ino', 'size', 'mode', 'uid', 'gid'] as $field) {
            if (($actual[$field] ?? null) !== ($expected[$field] ?? null)) {
                throw new \RuntimeException('The published file identity cannot be verified.');
            }
        }
    }

    private function reconcileStreamChange(string $id, array $owner, ?callable $metadataPolicy): string
    {
        return $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): string {
            $state = $this->readReceipt($dir, $id);
            if (($state['operation'] ?? null) !== $owner || !is_callable($metadataPolicy)) {
                throw new \RuntimeException('The streamed file operation changed.');
            }
            $path = $this->targetPath($state['relative']);
            $stage = $dir . '/change-stage';
            $published = $owner['status'] === 'committed';
            if ($owner['status'] === 'publishing') {
                if (empty($state['intent']['exists'])) {
                    $published = !file_exists($path) && !is_link($path);
                } else {
                    $expected = $owner['progress']['stage_verified_identity'] ?? null;
                    $actual = @lstat($path);
                    $published = is_array($expected) && is_array($actual) && (int) $actual['dev'] === $expected['dev']
                        && (int) $actual['ino'] === $expected['ino'];
                    if ($published && file_exists($stage)) {
                        $stageStat = @lstat($stage);
                        if (is_link($stage) || !$this->matchesStage($stageStat, $expected) || !@unlink($stage)) {
                            throw new \RuntimeException('The created file stage requires review.');
                        }
                        $this->syncDirectory($dir);
                    }
                }
            }
            if ($published) {
                if (empty($state['intent']['exists'])) {
                    $this->requireVerifiedIdentity($path, ['exists' => false], $metadataPolicy);
                } else {
                    $this->requireStreamPublishedIdentity($path, $owner['progress']['stage_verified_identity'], $metadataPolicy);
                }
                $status = 'committed';
            } else {
                $this->requireVerifiedIdentity($path, $state['before'], $metadataPolicy);
                clearstatcache(true, $stage);
                if (file_exists($stage) || is_link($stage)) {
                    $stat = @lstat($stage);
                    if (is_link($stage) || !$this->matchesStage($stat, $owner['progress']['stage_identity'] ?? null)
                        || !@unlink($stage)) {
                        throw new \RuntimeException('The interrupted private stage requires review.');
                    }
                    $this->syncDirectory($dir);
                }
                $status = 'aborted';
            }
            $state['operation']['status'] = $status;
            $this->writeReceipt($dir, $id, $state);
            return $status;
        });
    }

    private function fileOwner(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            $owner = $state['operation'] ?? null;
            if (!is_array($owner) || !is_string($owner['id'] ?? null)
                || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $owner['id']) !== 1
                || !is_string($owner['token'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $owner['token']) !== 1
                || !is_array($owner['fence'] ?? null) || !in_array($owner['status'] ?? '', ['prepared', 'publishing', 'committed', 'aborted'], true)) {
                throw new \RuntimeException('The guarded file operation is unavailable.');
            }
            return $owner;
        });
    }

    private function restartBackupVerification(string $id): void
    {
        $this->withLock($id, function (string $dir) use ($id): void {
            $state = $this->readReceipt($dir, $id);
            if ($state['status'] !== 'ready') {
                throw new \RuntimeException('The pre-restore backup is not ready for readback.');
            }
            $state['backup_verification'] = ['status' => 'verifying', 'chunk' => 0, 'offset' => 0,
                'digest' => PortableDigest::create('sha256')];
            $this->writeReceipt($dir, $id, $state);
        });
    }

    private function restoreOwner(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            $owner = $state['restore']['owner'] ?? null;
            if (!is_array($owner) || !is_string($owner['id'] ?? null)
                || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $owner['id']) !== 1
                || !is_string($owner['token'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $owner['token']) !== 1
                || !is_array($owner['fence'] ?? null) || !is_string($owner['redo_id'] ?? null)
                || !in_array($owner['status'] ?? '', ['prepared', 'publishing', 'committed', 'aborted'], true)) {
                throw new \RuntimeException('The guarded file restore operation is unavailable.');
            }
            return $owner;
        });
    }

    private function resumableRestoreOwner(string $id): array
    {
        return $this->withLock($id, function (string $dir) use ($id): array {
            $state = $this->readReceipt($dir, $id);
            $owner = $state['resumable_restore_owner'] ?? null;
            if (!is_array($owner) || !is_string($owner['id'] ?? null)
                || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $owner['id']) !== 1
                || !is_string($owner['token'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $owner['token']) !== 1
                || !is_array($owner['fence'] ?? null) || !is_string($owner['redo_id'] ?? null)
                || !in_array($owner['status'] ?? '', ['prepared', 'publishing', 'committed', 'aborted'], true)) {
                throw new \RuntimeException('The resumable restore owner is unavailable.');
            }
            return $owner;
        });
    }

    private function publishResumableRestore(string $id, array $owner, ?callable $metadataPolicy): void
    {
        $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): void {
            $state = $this->readReceipt($dir, $id);
            $restore = $state['restore'] ?? null;
            if (($state['resumable_restore_owner'] ?? null) !== $owner || !is_array($restore)
                || ($restore['status'] ?? '') !== 'verified' || !is_callable($metadataPolicy)) {
                throw new \RuntimeException('The resumable restore has not been verified.');
            }
            $redo = $this->inspect($owner['redo_id']);
            $before = $state['before'];
            $redoIntent = empty($before['exists']) ? ['exists' => false] : [
                'exists' => true, 'sha256' => $state['capture_sha256'], 'mode' => $before['mode'],
                'uid' => $before['uid'], 'gid' => $before['gid'],
            ];
            if (($redo['status'] ?? '') !== 'ready' || ($redo['backup_verification_status'] ?? '') !== 'verified'
                || ($redo['relative'] ?? null) !== $state['relative'] || ($redo['before'] ?? null) !== $restore['target_identity']
                || ($redo['sha256'] ?? null) !== (!empty($state['intent']['exists']) ? ($state['intent']['sha256'] ?? null) : '')
                || ($redo['intent'] ?? null) !== $redoIntent) {
                throw new \RuntimeException('The verified pre-restore backup is unavailable.');
            }
            $path = $this->targetPath($state['relative']);
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $this->requireVerifiedIdentity($path, $restore['target_identity'], $metadataPolicy);
            $stage = $dir . '/restore-stage';
            if (!empty($state['before']['exists'])) {
                $stageIdentity = $restore['stage_verified_identity'] ?? null;
                if (!is_array($stageIdentity) || $this->identity($stage) !== $stageIdentity) {
                    throw new \RuntimeException('The verified file stage changed.');
                }
                $stat = @lstat($stage);
                if (!is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1 || $metadataPolicy($stage, $stat) !== true) {
                    throw new \RuntimeException('The file stage metadata cannot be verified.');
                }
            }
            $state['resumable_restore_owner']['status'] = 'publishing';
            $this->writeReceipt($dir, $id, $state);
            $this->requireVerifiedIdentity($path, $restore['target_identity'], $metadataPolicy);
            if (!empty($state['before']['exists'])) {
                if ($this->identity($stage) !== $restore['stage_verified_identity']) {
                    throw new \RuntimeException('The resumable file restore stage changed.');
                }
                if (empty($restore['target_identity']['exists'])) {
                    $published = @link($stage, $path);
                    if ($published && !@unlink($stage)) {
                        throw new \RuntimeException('The restored file requires reconciliation.');
                    }
                } else {
                    $published = @rename($stage, $path);
                }
                if (!$published) {
                    throw new \RuntimeException('The resumable file restore could not be published atomically.');
                }
            } elseif (!@unlink($path)) {
                throw new \RuntimeException('The newly created file could not be removed.');
            }
            $this->syncDirectory(dirname($path));
            $this->syncDirectory($dir);
            $this->requireResumablePublishedIdentity($path, $state, $metadataPolicy);
            $state['restore']['status'] = 'published';
            $state['resumable_restore_owner']['status'] = 'committed';
            $this->writeReceipt($dir, $id, $state);
        });
    }

    private function requireVerifiedIdentity(string $path, array $identity, callable $metadataPolicy): void
    {
        if ($this->identity($path) !== $identity) {
            throw new \RuntimeException('The verified target file changed.');
        }
        if (!empty($identity['exists'])) {
            $stat = @lstat($path);
            if (!is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1 || $metadataPolicy($path, $stat) !== true) {
                throw new \RuntimeException('The target metadata cannot be verified.');
            }
        }
    }

    private function reconcileResumablePublication(string $id, array $owner, callable $metadataPolicy): string
    {
        return $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): string {
            $state = $this->readReceipt($dir, $id);
            $restore = $state['restore'] ?? null;
            if (($state['resumable_restore_owner'] ?? null) !== $owner || !is_array($restore)) {
                throw new \RuntimeException('The resumable restore operation changed.');
            }
            $path = $this->targetPath($state['relative']);
            $stage = $dir . '/restore-stage';
            $published = $owner['status'] === 'committed';
            if ($owner['status'] === 'publishing') {
                if (empty($state['before']['exists'])) {
                    $published = !file_exists($path) && !is_link($path);
                } else {
                    $expected = $restore['stage_verified_identity'] ?? null;
                    $actual = @lstat($path);
                    $published = is_array($expected) && is_array($actual) && (int) $actual['dev'] === $expected['dev']
                        && (int) $actual['ino'] === $expected['ino'];
                    if ($published && file_exists($stage)) {
                        $stageStat = @lstat($stage);
                        if (is_link($stage) || !$this->matchesStage($stageStat, $expected) || !@unlink($stage)) {
                            throw new \RuntimeException('The restored file stage requires review.');
                        }
                        $this->syncDirectory($dir);
                    }
                }
            }
            if ($published) {
                $this->requireResumablePublishedIdentity($path, $state, $metadataPolicy);
                $state['restore']['status'] = 'published';
                $status = 'committed';
            } else {
                $this->requireVerifiedIdentity($path, $restore['target_identity'], $metadataPolicy);
                $state['restore']['status'] = 'aborted';
                $status = 'aborted';
            }
            $state['resumable_restore_owner']['status'] = $status;
            $this->writeReceipt($dir, $id, $state);
            return $status;
        });
    }

    private function requireResumablePublishedIdentity(string $path, array $state, callable $metadataPolicy): void
    {
        clearstatcache(true, $path);
        if (empty($state['before']['exists'])) {
            if (file_exists($path) || is_link($path)) {
                throw new \RuntimeException('The file removal outcome cannot be verified.');
            }
            return;
        }
        $expected = $state['restore']['stage_verified_identity'] ?? null;
        $actual = $this->identity($path);
        $stat = @lstat($path);
        if (!is_array($expected) || empty($actual['exists']) || !is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1
            || $metadataPolicy($path, $stat) !== true) {
            throw new \RuntimeException('The resumed file restore outcome cannot be verified.');
        }
        foreach (['dev', 'ino', 'size', 'mode', 'uid', 'gid'] as $field) {
            if (($actual[$field] ?? null) !== ($expected[$field] ?? null)) {
                throw new \RuntimeException('The resumed file restore outcome cannot be verified.');
            }
        }
    }

    private function publishRestoreFile(string $id, array $owner, ?callable $metadataPolicy): void
    {
        $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): void {
            $state = $this->readReceipt($dir, $id);
            $restore = $state['restore'] ?? null;
            if (!is_array($restore) || ($restore['owner'] ?? null) !== $owner || ($restore['status'] ?? '') !== 'verified') {
                throw new \RuntimeException('The guarded restore has not been verified.');
            }
            $path = $this->targetPath($state['relative']);
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $redo = $this->inspect($owner['redo_id']);
            $before = $state['before'];
            $redoIntent = empty($before['exists']) ? ['exists' => false] : [
                'exists' => true, 'sha256' => $state['capture_sha256'], 'mode' => $before['mode'],
                'uid' => $before['uid'], 'gid' => $before['gid'],
            ];
            if (($redo['status'] ?? '') !== 'ready' || ($redo['relative'] ?? null) !== $state['relative']
                || ($redo['before'] ?? null) !== $restore['target_identity']
                || ($redo['sha256'] ?? null) !== (!empty($state['intent']['exists']) ? ($state['intent']['sha256'] ?? null) : '')
                || ($redo['intent'] ?? null) !== $redoIntent) {
                throw new \RuntimeException('The pre-restore snapshot changed or is unavailable.');
            }
            $this->verifyRedoChunks($owner['redo_id'], $redo);
            $this->requireSafePublicationTarget($path, $restore['target_identity'], $restore['target_sha256'], $metadataPolicy);
            if (!empty($state['before']['exists'])) {
                $stage = $dir . '/restore-stage';
                $stat = @lstat($stage);
                if (is_link($stage) || !is_array($stat) || !$this->matchesStage($stat, $restore['stage_identity'] ?? null)
                    || !is_callable($metadataPolicy) || $metadataPolicy($stage, $stat) !== true
                    || (int) $stat['mode'] !== $state['before']['mode']
                    || !hash_equals($state['capture_sha256'], (string) hash_file('sha256', $stage))) {
                    throw new \RuntimeException('The staged file preimage cannot be safely verified.');
                }
            }
            $state['restore']['owner']['status'] = 'publishing';
            $this->writeReceipt($dir, $id, $state);
            $this->requireSafePublicationTarget($path, $restore['target_identity'], $restore['target_sha256'], $metadataPolicy);
            if (!empty($state['before']['exists'])) {
                if (!@rename($dir . '/restore-stage', $path)) {
                    throw new \RuntimeException('The file restore could not be published atomically.');
                }
            } elseif (!@unlink($path)) {
                throw new \RuntimeException('The newly created file could not be removed.');
            }
            $this->syncDirectory(dirname($path));
            $this->syncDirectory($dir);
            $this->requirePublishedRestore($path, $state, $metadataPolicy);
            $state['restore']['status'] = 'published';
            $state['restore']['owner']['status'] = 'committed';
            $this->writeReceipt($dir, $id, $state);
        });
    }

    private function reconcileRestorePublication(string $id, array $owner, ?callable $metadataPolicy): string
    {
        return $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): string {
            $state = $this->readReceipt($dir, $id);
            $restore = $state['restore'] ?? null;
            if (!is_array($restore) || ($restore['owner'] ?? null) !== $owner) {
                throw new \RuntimeException('The guarded restore operation changed.');
            }
            $path = $this->targetPath($state['relative']);
            $stage = $dir . '/restore-stage';
            $published = $owner['status'] === 'committed'
                || ($owner['status'] === 'publishing' && (!empty($state['before']['exists']) ? !file_exists($stage) && !is_link($stage) : !file_exists($path) && !is_link($path)));
            if ($published) {
                $this->requirePublishedRestore($path, $state, $metadataPolicy);
                $status = 'committed';
                $state['restore']['status'] = 'published';
            } else {
                $this->requireSafePublicationTarget($path, $restore['target_identity'], $restore['target_sha256'], $metadataPolicy);
                $status = 'aborted';
                $state['restore']['status'] = 'aborted';
            }
            $state['restore']['owner']['status'] = $status;
            $this->writeReceipt($dir, $id, $state);
            return $status;
        });
    }

    private function requirePublishedRestore(string $path, array $state, ?callable $metadataPolicy): void
    {
        clearstatcache(true, $path);
        if (empty($state['before']['exists'])) {
            if (file_exists($path) || is_link($path)) {
                throw new \RuntimeException('The file removal outcome cannot be verified.');
            }
            return;
        }
        $stat = @lstat($path);
        if (!is_callable($metadataPolicy) || !is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1
            || $metadataPolicy($path, $stat) !== true || !$this->matchesStage($stat, $state['restore']['stage_identity'] ?? null)
            || (int) $stat['mode'] !== $state['before']['mode'] || (int) $stat['uid'] !== $state['before']['uid']
            || (int) $stat['gid'] !== $state['before']['gid']
            || !hash_equals($state['capture_sha256'], (string) hash_file('sha256', $path))) {
            throw new \RuntimeException('The file restore outcome cannot be verified.');
        }
    }

    private function verifyRedoChunks(string $id, array $redo): void
    {
        $before = $redo['before'] ?? null;
        if (is_array($before) && ($before['exists'] ?? null) === false) {
            if (($redo['chunks'] ?? null) !== 0 || ($redo['sha256'] ?? null) !== '') {
                throw new \RuntimeException('The missing pre-restore backup is invalid.');
            }
            return;
        }
        if (!is_array($before) || empty($before['exists']) || !is_int($before['size'] ?? null)
            || $before['size'] < 0 || $before['size'] > self::MAX_ATOMIC_WRITE_BYTES
            || !is_int($redo['chunks'] ?? null) || $redo['chunks'] < 0 || $redo['chunks'] > 8
            || !is_string($redo['sha256'] ?? null)) {
            throw new \RuntimeException('The pre-restore backup scope is unsupported.');
        }
        $digest = hash_init('sha256');
        $length = 0;
        for ($index = 0; $index < $redo['chunks']; $index++) {
            $data = $this->readChunk($id, $index);
            $length += strlen($data);
            hash_update($digest, $data);
        }
        if ($length !== $before['size'] || !hash_equals($redo['sha256'], hash_final($digest))) {
            throw new \RuntimeException('The pre-restore backup failed verification.');
        }
    }

    private function publishOwnedChange(string $id, string $contents, array $owner, ?callable $metadataPolicy): void
    {
        $this->withLock($id, function (string $dir) use ($id, $contents, $owner, $metadataPolicy): void {
            $state = $this->readReceipt($dir, $id);
            if (($state['operation'] ?? null) !== $owner || $owner['status'] !== 'prepared'
                || !is_array($state['intent'] ?? null) || !hash_equals($state['intent']['sha256'], hash('sha256', $contents))) {
                throw new \RuntimeException('The guarded file intent does not match.');
            }
            $path = $this->targetPath($state['relative']);
            $this->assertPrivateSameDevice($dir, $state['relative']);
            $this->requireSafePublicationTarget($path, $state['before'], $state['capture_sha256'], $metadataPolicy);
            $stage = $dir . '/change-stage';
            if (file_exists($stage) || is_link($stage) || !($handle = @fopen($stage, 'x+b'))) {
                throw new \RuntimeException('The guarded file stage is unavailable.');
            }
            try {
                if (!@chmod($stage, $state['before']['mode'] & 07777)
                    || fwrite($handle, $contents) !== strlen($contents) || !fflush($handle) || !BackupSync::available() || !BackupSync::sync($handle)) {
                    throw new \RuntimeException('The guarded file stage could not be synchronized.');
                }
                $stageStat = fstat($handle);
                if (!is_array($stageStat) || (int) $stageStat['uid'] !== $state['intent']['uid']
                    || (int) $stageStat['gid'] !== $state['intent']['gid'] || (int) $stageStat['mode'] !== $state['intent']['mode']
                    || (int) ($stageStat['nlink'] ?? 0) !== 1 || !is_callable($metadataPolicy) || $metadataPolicy($stage, $stageStat) !== true) {
                    throw new \RuntimeException('The guarded file stage cannot preserve ownership and permissions.');
                }
            } finally {
                fclose($handle);
            }
            $this->syncDirectory($dir);
            $state['operation']['status'] = 'publishing';
            $state['operation']['stage'] = ['dev' => (int) $stageStat['dev'], 'ino' => (int) $stageStat['ino'],
                'uid' => (int) $stageStat['uid'], 'gid' => (int) $stageStat['gid']];
            $this->writeReceipt($dir, $id, $state);
            $this->requireSafePublicationTarget($path, $state['before'], $state['capture_sha256'], $metadataPolicy);
            clearstatcache(true, $stage);
            if (is_link($stage) || !$this->matchesStage(@lstat($stage), $state['operation']['stage'])
                || !hash_equals($state['intent']['sha256'], (string) hash_file('sha256', $stage)) || !@rename($stage, $path)) {
                throw new \RuntimeException('The guarded file could not be published atomically.');
            }
            $this->syncDirectory(dirname($path));
            $this->syncDirectory($dir);
            $this->requirePublishedFile($path, $state, $metadataPolicy);
            $state['operation']['status'] = 'committed';
            $this->writeReceipt($dir, $id, $state);
        });
    }

    private function reconcileFilePublication(string $id, array $owner, ?callable $metadataPolicy): string
    {
        return $this->withLock($id, function (string $dir) use ($id, $owner, $metadataPolicy): string {
            $state = $this->readReceipt($dir, $id);
            if (($state['operation'] ?? null) !== $owner) {
                throw new \RuntimeException('The guarded file operation changed.');
            }
            $path = $this->targetPath($state['relative']);
            $stage = $dir . '/change-stage';
            if ($owner['status'] === 'committed' || ($owner['status'] === 'publishing' && !file_exists($stage) && !is_link($stage))) {
                $this->requirePublishedFile($path, $state, $metadataPolicy);
                $status = 'committed';
            } elseif (in_array($owner['status'], ['prepared', 'publishing', 'aborted'], true)) {
                $this->requireSafePublicationTarget($path, $state['before'], $state['capture_sha256'], $metadataPolicy);
                if (file_exists($stage) || is_link($stage)) {
                    if (is_link($stage) || !is_file($stage) || !@unlink($stage)) {
                        throw new \RuntimeException('The interrupted file stage cannot be cleared safely.');
                    }
                    $this->syncDirectory($dir);
                }
                $status = 'aborted';
            } else {
                throw new \RuntimeException('The guarded file outcome is uncertain.');
            }
            $state['operation']['status'] = $status;
            $this->writeReceipt($dir, $id, $state);
            return $status;
        });
    }

    private function requireSafePublicationTarget(string $path, array $identity, string $hash, ?callable $metadataPolicy): void
    {
        if (($identity['exists'] ?? null) === false) {
            if ($hash !== '' || $this->identity($path) !== $identity || !is_callable($metadataPolicy)) {
                throw new \RuntimeException('The missing guarded file or its metadata changed.');
            }
            return;
        }
        $stat = @lstat($path);
        if (!is_callable($metadataPolicy) || !is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1
            || $metadataPolicy($path, $stat) !== true || $this->identity($path) !== $identity
            || !hash_equals($hash, (string) hash_file('sha256', $path)) || $this->identity($path) !== $identity) {
            throw new \RuntimeException('The guarded file or its metadata changed.');
        }
    }

    private function requirePublishedFile(string $path, array $state, ?callable $metadataPolicy): void
    {
        $stat = @lstat($path);
        if (!is_callable($metadataPolicy) || !is_array($stat) || (int) ($stat['nlink'] ?? 0) !== 1
            || $metadataPolicy($path, $stat) !== true || !$this->matchesStage($stat, $state['operation']['stage'] ?? null)
            || (int) $stat['mode'] !== $state['intent']['mode'] || (int) $stat['uid'] !== $state['intent']['uid']
            || (int) $stat['gid'] !== $state['intent']['gid']
            || !hash_equals($state['intent']['sha256'], (string) hash_file('sha256', $path))) {
            throw new \RuntimeException('The guarded file outcome cannot be verified.');
        }
    }

    private function targetPath(string $relative): string
    {
        if ($relative === '' || strlen($relative) > 4096 || strpos($relative, "\0") !== false || strpos($relative, '\\') !== false || $relative[0] === '/') {
            throw new \InvalidArgumentException('The targeted file path is invalid.');
        }
        $path = $this->root;
        $parts = explode('/', $relative);
        foreach ($parts as $index => $part) {
            if ($part === '' || $part === '.' || $part === '..' || strpos($part, ':') !== false) {
                throw new \InvalidArgumentException('The targeted file path is invalid.');
            }
            $path .= '/' . $part;
            clearstatcache(true, $path);
            if (is_link($path) || ($index < count($parts) - 1 && (!is_dir($path) || !is_readable($path) || !is_executable($path)))) {
                throw new \RuntimeException('The targeted file path is unsafe or its parent is missing.');
            }
        }
        return $path;
    }

    /** @return array<string,mixed> */
    private function identity(string $path): array
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if ($stat === false) {
            $parent = dirname($path);
            if (!is_dir($parent) || !is_readable($parent) || !is_executable($parent)) {
                throw new \RuntimeException('The target file parent cannot be inspected.');
            }
            return ['exists' => false];
        }
        if (is_link($path) || !is_file($path) || !is_readable($path)) {
            throw new \RuntimeException('The targeted file is not a readable regular file.');
        }
        return ['exists' => true, 'size' => (int) $stat['size'], 'mtime' => (int) $stat['mtime'], 'ctime' => (int) $stat['ctime'], 'dev' => (int) $stat['dev'], 'ino' => (int) $stat['ino'], 'mode' => (int) $stat['mode'], 'uid' => (int) $stat['uid'], 'gid' => (int) $stat['gid']];
    }

    /** @param mixed $stat @param array<string,mixed> $identity */
    private function matchesStat($stat, array $identity): bool
    {
        if (!is_array($stat) || empty($identity['exists'])) {
            return false;
        }
        foreach (['size', 'mtime', 'ctime', 'dev', 'ino', 'mode', 'uid', 'gid'] as $field) {
            if ((int) ($stat[$field] ?? -1) !== $identity[$field]) {
                return false;
            }
        }
        return true;
    }

    /** @param mixed $stat @param mixed $identity */
    private function matchesStage($stat, $identity): bool
    {
        if (!is_array($stat) || !is_array($identity) || (((int) ($stat['mode'] ?? 0)) & 0170000) !== 0100000) {
            return false;
        }
        foreach (['dev', 'ino', 'uid', 'gid'] as $field) {
            if (!isset($identity[$field], $stat[$field]) || (int) $stat[$field] !== $identity[$field]) {
                return false;
            }
        }
        return true;
    }

    private function storageRoot(bool $create): string
    {
        $base = $this->storage->baseDir();
        $root = $base . '/restore-points/targeted-files';
        if (is_link($base) || is_link($base . '/restore-points') || is_link($root) || !is_dir($base . '/restore-points')) {
            throw new \RuntimeException('Private restore storage is unavailable.');
        }
        $this->assertOutsideWebRoots($base . '/restore-points');
        if (!is_dir($root) && $create && !@mkdir($root, 0700) && !is_dir($root)) {
            throw new \RuntimeException('Private targeted file storage is unavailable.');
        }
        if (!is_dir($root) || is_link($root)) {
            throw new \RuntimeException('Private targeted file storage is unavailable.');
        }
        if ($create) {
            $this->syncDirectory($base . '/restore-points');
        }
        return $root;
    }

    /** @param callable(string):mixed $callback @return mixed */
    private function withLock(string $id, callable $callback)
    {
        if (preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The targeted file backup identifier is invalid.');
        }
        $dir = $this->storageRoot(false) . '/' . $id;
        if (!is_dir($dir) || is_link($dir) || is_link($dir . '/.lock')) {
            throw new \RuntimeException('The targeted file backup is unavailable.');
        }
        $lock = fopen($dir . '/.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The targeted file backup is busy.');
        }
        try { return $callback($dir); } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** @param array<string,mixed> $state */
    private function writeReceipt(string $dir, string $id, array $state): void
    {
        $ciphertext = CryptoBox::protect(serialize($state), $this->key, $this->context($id, 'receipt'));
        if ($ciphertext === '' || strlen($ciphertext) > self::MAX_RECEIPT_BYTES) {
            throw new \RuntimeException('The targeted file backup receipt could not be encrypted.');
        }
        $this->atomicWrite($dir, 'receipt.enc', $ciphertext);
    }

    /** @return array<string,mixed> */
    private function readReceipt(string $dir, string $id): array
    {
        $file = $dir . '/receipt.enc';
        $size = !is_link($file) && is_file($file) ? filesize($file) : false;
        if (!is_int($size) || $size < 1 || $size > self::MAX_RECEIPT_BYTES) {
            throw new \RuntimeException('The targeted file backup receipt is unavailable.');
        }
        $ciphertext = file_get_contents($file);
        $plain = is_string($ciphertext) ? CryptoBox::reveal($ciphertext, $this->key, $this->context($id, 'receipt')) : '';
        $state = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($state) || ($state['format'] ?? '') !== self::FORMAT || ($state['id'] ?? '') !== $id
            || !in_array(($state['status'] ?? ''), ['capturing', 'verifying', 'ready'], true)
            || !is_string($state['relative'] ?? null) || !is_array($state['before'] ?? null)
            || !is_int($state['offset'] ?? null) || $state['offset'] < 0 || !is_int($state['chunks'] ?? null)
            || $state['chunks'] < 0 || !is_array($state['digest'] ?? null) || !is_string($state['capture_sha256'] ?? null)) {
            throw new \RuntimeException('The targeted file backup receipt failed authentication or validation.');
        }
        return $state;
    }

    private function writeChunk(string $dir, string $id, int $index, string $data): void
    {
        $ciphertext = CryptoBox::protect($data, $this->key, $this->context($id, 'chunk-' . $index));
        if ($ciphertext === '') {
            throw new \RuntimeException('The targeted file backup block could not be encrypted.');
        }
        $this->atomicWrite($dir, 'chunk-' . $index . '.enc', $ciphertext);
    }

    /** Checkpoint encrypted writes between batches. Publishing a chunk before its receipt is safe to retry. */
    private function copyPackageBatch(string $dir, array &$state, string $path): void
    {
        $before = $state['before'];
        $offset = $state['package_copy_bytes'] ?? 0;
        $handle = @fopen($path, 'rb');
        if (!$handle) {
            throw new \RuntimeException('The target file could not be read.');
        }
        try {
            if (!$this->matchesStat(fstat($handle), $before) || fseek($handle, $offset) !== 0) {
                throw new \RuntimeException('The target file changed while opening it.');
            }
            $deadline = microtime(true) + 1.25;
            do {
                $length = min(self::CHUNK_BYTES, $before['size'] - $offset);
                $bytes = fread($handle, $length);
                if (!is_string($bytes) || strlen($bytes) !== $length) {
                    throw new \RuntimeException('The target file could not be read completely.');
                }
                $this->writeChunk($dir, $state['id'], $state['chunks'], $bytes);
                $state['chunks']++;
                $offset += $length;
            } while ($offset < $before['size'] && microtime(true) < $deadline);
            if (!$this->matchesStat(fstat($handle), $before) || $this->identity($this->targetPath($state['relative'])) !== $before) {
                throw new \RuntimeException('The target file changed during backup.');
            }
            $state['package_copy_bytes'] = $offset;
        } finally {
            fclose($handle);
        }
    }

    /** Try a complete pass with native SHA-256. An expired pass leaves the persisted cursor untouched. */
    private function packagePass(string $dir, array $state, bool $archive): ?string
    {
        $before = $state['before'];
        $handle = $archive ? null : @fopen($this->targetPath($state['relative']), 'rb');
        $deadline = microtime(true) + 1.25;
        try {
            if (!$archive && (!$handle || !$this->matchesStat(fstat($handle), $before))) {
                throw new \RuntimeException('The target file changed while opening it.');
            }
            $digest = hash_init('sha256');
            $remaining = $before['size'];
            for ($index = 0; $remaining > 0; $index++) {
                if (microtime(true) >= $deadline) {
                    return null;
                }
                $length = min(self::CHUNK_BYTES, $remaining);
                $bytes = $archive ? $this->readChunkAt($dir, $state['id'], $index) : fread($handle, $length);
                if (!is_string($bytes) || strlen($bytes) !== $length) {
                    throw new \RuntimeException('A package backup block was incomplete.');
                }
                hash_update($digest, $bytes);
                $remaining -= $length;
            }
            if (($archive && $index !== $state['chunks']) || (!$archive && (!$this->matchesStat(fstat($handle), $before)
                || $this->identity($this->targetPath($state['relative'])) !== $before))) {
                throw new \RuntimeException('The package backup source changed during verification.');
            }
            return hash_final($digest);
        } finally {
            if (is_resource($handle)) {
                fclose($handle);
            }
        }
    }

    private function readChunkAt(string $dir, string $id, int $index): string
    {
        $file = $dir . '/chunk-' . $index . '.enc';
        $size = !is_link($file) && is_file($file) ? filesize($file) : false;
        if (!is_int($size) || $size < 1 || $size > self::CHUNK_BYTES * 2) {
            throw new \RuntimeException('The targeted file backup block is invalid.');
        }
        $ciphertext = file_get_contents($file);
        return $this->authenticateChunk($id, $index, is_string($ciphertext) ? $ciphertext : '');
    }

    /** Authenticate the exact encrypted bytes being transferred to or from a package archive. */
    public function authenticateChunk(string $id, int $index, string $ciphertext): string
    {
        if ($index < 0 || preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1 || strlen($ciphertext) > self::CHUNK_BYTES * 2) {
            throw new \RuntimeException('The targeted file backup block is invalid.');
        }
        $plain = CryptoBox::reveal($ciphertext, $this->key, $this->context($id, 'chunk-' . $index));
        if ($plain === '' || strlen($plain) > self::CHUNK_BYTES) {
            throw new \RuntimeException('The targeted file backup block failed authentication.');
        }
        return $plain;
    }

    private function assertPrivateSameDevice(string $directory, string $relative): void
    {
        $private = realpath($directory);
        $target = $this->targetPath($relative);
        $parent = realpath(dirname($target));
        if (!is_string($private) || !is_string($parent) || is_link($directory)) {
            throw new \RuntimeException('The private restore location cannot be verified.');
        }
        $private = rtrim(str_replace('\\', '/', $private), '/');
        $this->assertOutsideWebRoots($private);
        $privateStat = @stat($private);
        $parentStat = @stat($parent);
        if (!is_array($privateStat) || !is_array($parentStat) || ((int) $privateStat['mode'] & 0077) !== 0
            || (int) $privateStat['dev'] !== (int) $parentStat['dev']
            || $this->linuxMountId($private) !== $this->linuxMountId(str_replace('\\', '/', $parent))) {
            throw new \RuntimeException('The private restore location cannot support a safe same-mount replacement.');
        }
    }

    /** PHP may emulate cross-mount rename with copy/unlink even when st_dev matches. */
    private function linuxMountId(string $path): int
    {
        if (PHP_OS_FAMILY !== 'Linux' || !is_readable('/proc/self/mountinfo')) {
            throw new \RuntimeException('The filesystem mount identity cannot be verified.');
        }
        $lines = @file('/proc/self/mountinfo', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) { throw new \RuntimeException('The filesystem mount identity cannot be read.'); }
        $bestLength = -1;
        $bestId = 0;
        $path = rtrim($path, '/');
        foreach ($lines as $line) {
            $parts = explode(' ', $line);
            if (count($parts) < 10 || preg_match('/^[1-9][0-9]*$/D', $parts[0]) !== 1) {
                throw new \RuntimeException('The filesystem mount table is invalid.');
            }
            $mount = preg_replace_callback('/\\\\([0-7]{3})/', static function (array $match): string {
                return chr(octdec($match[1]));
            }, $parts[4]);
            if (!is_string($mount) || $mount === '' || $mount[0] !== '/') {
                throw new \RuntimeException('The filesystem mount table is invalid.');
            }
            $mount = rtrim($mount, '/');
            if ($mount !== '' && $path !== $mount && strpos($path . '/', $mount . '/') !== 0) { continue; }
            $length = strlen($mount);
            $id = (int) $parts[0];
            if ($length === $bestLength && $bestId !== $id) {
                throw new \RuntimeException('The filesystem mount identity is ambiguous.');
            }
            if ($length > $bestLength) { $bestLength = $length; $bestId = $id; }
        }
        if ($bestId < 1) { throw new \RuntimeException('The filesystem mount identity cannot be verified.'); }
        return $bestId;
    }

    private function assertOutsideWebRoots(string $directory): void
    {
        $private = realpath($directory);
        if (!is_string($private) || is_link($directory)) {
            throw new \RuntimeException('The private backup location cannot be verified.');
        }
        $private = rtrim(str_replace('\\', '/', $private), '/');
        if ($this->documentRoot === '') {
            throw new \RuntimeException('The web document root cannot be verified for private backup storage.');
        }
        PrivateStoragePath::assertOutsideServedRoot($private, $this->documentRoot);
        $wordpressRoot = $this->root;
        if (DIRECTORY_SEPARATOR === '\\') {
            $private = strtolower($private);
            $wordpressRoot = strtolower($wordpressRoot);
        }
        if ($private === $wordpressRoot || strpos($private . '/', $wordpressRoot . '/') === 0) {
            throw new \RuntimeException('Targeted backups must be outside the served web roots.');
        }
    }

    private function atomicWrite(string $dir, string $name, string $data): void
    {
        if (!BackupSync::available()) {
            throw new \RuntimeException('Durable targeted file backup storage is unavailable.');
        }
        $temp = $dir . '/.tmp-' . bin2hex(random_bytes(16));
        $handle = @fopen($temp, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The targeted file backup could not be written.');
        }
        try {
            if (!@chmod($temp, 0600) || fwrite($handle, $data) !== strlen($data) || !fflush($handle) || !BackupSync::sync($handle)) {
                throw new \RuntimeException('The targeted file backup could not be durably written.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($temp);
            throw $error;
        }
        fclose($handle);
        if (!rename($temp, $dir . '/' . $name)) {
            @unlink($temp);
            throw new \RuntimeException('The targeted file backup could not be committed.');
        }
        $this->syncDirectory($dir);
    }

    private function syncDirectory(string $directory): void
    {
        if (!BackupSync::available() || is_link($directory)) {
            throw new \RuntimeException('Durable targeted file backup storage is unavailable.');
        }
        $handle = @fopen($directory, 'r');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The targeted file backup directory cannot be synchronized.');
        }
        try {
            if (!BackupSync::sync($handle)) {
                throw new \RuntimeException('The targeted file backup directory cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }

    private function context(string $id, string $part): string
    {
        return 'targeted-files/' . hash_hmac('sha256', $this->siteIdentity . '|' . strtolower($id) . '|' . $part, $this->key);
    }

    private static function siteIdentity(string $root, string $key, ?string $supplied): string
    {
        if (defined('WPINC')) {
            if (!function_exists('site_url') || !function_exists('wp_salt')) {
                throw new \RuntimeException('The targeted file site identity is unavailable.');
            }
            $url = trim(TargetedOptionJournal::wordpressSiteUrl());
            $salt = (string) wp_salt('auth');
            if ($url === '' || $salt === '') { throw new \RuntimeException('The targeted file site identity is unavailable.'); }
            $site = hash_hmac('sha256', 'targeted-options-site|' . $url, $salt);
            if ($supplied !== null && !hash_equals($site, $supplied)) {
                throw new \RuntimeException('The targeted file site identity does not match this site.');
            }
            return $site;
        }
        if ($supplied !== null) {
            if (preg_match('/^[a-f0-9]{64}$/D', $supplied) !== 1) {
                throw new \InvalidArgumentException('The targeted file site identity is invalid.');
            }
            return $supplied;
        }
        return hash_hmac('sha256', 'targeted-files-fixture|' . $root, $key);
    }

    /** @param array<string,mixed> $state @return array{id:string,status:string,offset:int,size:int} */
    private function publicState(array $state): array
    {
        return ['id' => $state['id'], 'status' => $state['status'], 'offset' => $state['offset'], 'size' => (int) ($state['before']['size'] ?? 0)];
    }
}
