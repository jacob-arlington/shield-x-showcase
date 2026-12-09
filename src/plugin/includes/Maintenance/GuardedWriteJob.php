<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Encrypted write intents use exclusive file creation, local advisory locks, and atomic private checkpoint replacement.

/** Durable private intent for an experimental guarded option write. */
final class GuardedWriteJob
{
    private const FORMAT = 'shieldx-guarded-write-job-v1';
    private const MAX_BYTES = 65536;
    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $siteRoot;
    /** @var string */
    private $documentRoot;
    /** @var string */
    private $scope;
    /** @var string */
    private $key;

    public function __construct(FileStorage $storage, string $siteRoot, string $siteScope, string $key, ?string $documentRoot = null)
    {
        $resolved = realpath($siteRoot);
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Pass the host path to realpath without transforming its path separators.
        $documentRoot = $documentRoot ?? (isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : '');
        $resolvedDocumentRoot = $documentRoot !== '' ? realpath($documentRoot) : false;
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync') || !CryptoBox::isAvailable()
            || !is_string($resolved) || !is_dir($resolved) || is_link($siteRoot)
            || !is_string($resolvedDocumentRoot) || !is_dir($resolvedDocumentRoot)
            || $siteScope === '' || strlen($siteScope) > 1024 || $key === '') {
            throw new \RuntimeException('Durable guarded-write storage is unavailable.');
        }
        $this->storage = $storage;
        $this->siteRoot = rtrim(str_replace('\\', '/', $resolved), '/');
        $this->documentRoot = rtrim(str_replace('\\', '/', $resolvedDocumentRoot), '/');
        if ($this->siteRoot === '') {
            throw new \RuntimeException('Durable guarded-write storage is unavailable.');
        }
        $this->scope = hash_hmac('sha256', self::FORMAT . "\0" . $this->siteRoot . "\0" . $siteScope, $key);
        $this->key = $key;
    }

    /**
     * The encrypted token is made durable before activating the matching fence.
     *
     * @param array{lineage:string,epoch:int} $fence
     * @return array{id:string,token:string}
     */
    public function prepare(array $fence, string $receiptId): array
    {
        return $this->prepareRecord($fence, $receiptId, null, null, null);
    }

    /** @param array{lineage:string,epoch:int} $fence @return array{id:string,token:string} */
    public function prepareRate(array $fence, string $receiptId, string $intentDigest, ?array $writerSession = null): array
    {
        if (preg_match('/^[a-f0-9]{64}$/D', $intentDigest) !== 1 || ($writerSession !== null && !self::validSession($writerSession))) {
            throw new \InvalidArgumentException('The guarded-write intent is invalid.');
        }
        return $this->prepareRecord($fence, $receiptId, $intentDigest, $writerSession, null);
    }

    /** @param array{lineage:string,epoch:int} $fence @return array{id:string,token:string} */
    public function prepareRateRestore(array $fence, string $receiptId, string $intentDigest): array
    {
        if (preg_match('/^[a-f0-9]{64}$/D', $intentDigest) !== 1) {
            throw new \InvalidArgumentException('The guarded-restore intent is invalid.');
        }
        return $this->prepareRecord($fence, $receiptId, $intentDigest, null, 'restore');
    }

    /** A no-backup job stores only an intent digest and commit proof, not prior settings. */
    public function prepareUnbackedRate(array $fence, string $intentDigest): array
    {
        if (preg_match('/^[a-f0-9]{64}$/D', $intentDigest) !== 1) {
            throw new \InvalidArgumentException('The unbacked guarded-write intent is invalid.');
        }
        return $this->prepareRecord($fence, '', $intentDigest, null, 'unbacked');
    }

    /** @param array{lineage:string,epoch:int} $fence @return array{id:string,token:string} */
    private function prepareRecord(array $fence, string $receiptId, ?string $intentDigest, ?array $writerSession, ?string $phase): array
    {
        if (!is_string($fence['lineage'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $fence['lineage']) !== 1
            || !is_int($fence['epoch'] ?? null) || $fence['epoch'] < 1
            || (($phase !== 'unbacked' || $receiptId !== '')
                && preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $receiptId) !== 1)) {
            throw new \InvalidArgumentException('The guarded-write job is invalid.');
        }
        $id = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $token = bin2hex(random_bytes(32));
        $record = ['format' => self::FORMAT, 'scope' => $this->scope, 'id' => $id, 'token' => $token,
            'fence' => $fence, 'receipt_id' => $receiptId, 'status' => 'prepared'];
        if ($intentDigest !== null) {
            $record['intent_digest'] = $intentDigest;
            if ($phase !== null) { $record['phase'] = $phase; }
            if ($writerSession !== null) {
                $record['writer_session'] = $writerSession;
            }
        }
        $root = $this->root(true);
        $path = $root . '/' . $id . '.job';
        $encrypted = CryptoBox::protect(serialize($record), $this->key, $this->context($id));
        if ($encrypted === '' || strlen($encrypted) > self::MAX_BYTES) {
            throw new \RuntimeException('The guarded-write job could not be encrypted.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Creates one unique encrypted private intent.
        $handle = @fopen($path, 'x+b');
        if (!$handle) {
            throw new \RuntimeException('The guarded-write job could not be created.');
        }
        try {
            if (!@chmod($path, 0600) || fwrite($handle, $encrypted) !== strlen($encrypted) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('The guarded-write job could not be synchronized.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($path);
            throw $error;
        }
        fclose($handle);
        $this->syncDirectory($root);
        if ($this->read($id) !== $record) {
            throw new \RuntimeException('The guarded-write job could not be verified.');
        }
        return ['id' => $id, 'token' => $token];
    }

    /** @return array<string,mixed> */
    public function read(string $id): array
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The guarded-write job identifier is invalid.');
        }
        $root = $this->root(false);
        $path = $root . '/' . $id . '.job';
        $size = !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > self::MAX_BYTES) {
            throw new \RuntimeException('The guarded-write job is unavailable.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads a bounded encrypted private job.
        $encrypted = file_get_contents($path);
        $plain = is_string($encrypted) ? CryptoBox::reveal($encrypted, $this->key, $this->context($id)) : '';
        $record = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($record) || ($record['format'] ?? '') !== self::FORMAT || ($record['scope'] ?? '') !== $this->scope
            || ($record['id'] ?? '') !== $id || ($record['status'] ?? '') !== 'prepared'
            || !is_string($record['token'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $record['token']) !== 1
            || !is_string($record['receipt_id'] ?? null)
            || (($record['phase'] ?? null) === 'unbacked' ? $record['receipt_id'] !== '' : preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $record['receipt_id']) !== 1)
            || !is_array($record['fence'] ?? null) || !is_string($record['fence']['lineage'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $record['fence']['lineage']) !== 1
            || !is_int($record['fence']['epoch'] ?? null) || $record['fence']['epoch'] < 1) {
            throw new \RuntimeException('The guarded-write job failed authentication.');
        }
        if (array_key_exists('intent_digest', $record) && (!is_string($record['intent_digest'])
            || preg_match('/^[a-f0-9]{64}$/D', $record['intent_digest']) !== 1
            || (array_key_exists('writer_session', $record) && (!is_array($record['writer_session']) || !self::validSession($record['writer_session']))))) {
            throw new \RuntimeException('The guarded-write job failed authentication.');
        }
        if (isset($record['commit_marker']) && (!is_array($record['commit_marker'])
            || ($record['commit_marker']['name'] ?? null) !== '_shieldx_cache_inv_' . hash('sha256', $id)
            || !is_string($record['commit_marker']['value'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $record['commit_marker']['value']) !== 1)) {
            throw new \RuntimeException('The guarded-write commit proof is invalid.');
        }
        if (isset($record['phase']) && !in_array($record['phase'], ['restore', 'unbacked'], true)) {
            throw new \RuntimeException('The guarded-write phase is invalid.');
        }
        if (isset($record['terminal']) && (!is_array($record['terminal'])
            || !in_array(($record['terminal']['outcome'] ?? null), ['committed', 'aborted'], true))) {
            throw new \RuntimeException('The guarded-write terminal state is invalid.');
        }
        if (isset($record['primary_identity']) && (!is_array($record['primary_identity']) || !self::validPrimaryIdentity($record['primary_identity']))) {
            throw new \RuntimeException('The guarded-write database identity is invalid.');
        }
        if (isset($record['remote_verified']) && (!is_array($record['remote_verified']) || !self::validRemoteVerification($record['remote_verified']))) {
            throw new \RuntimeException('The guarded-write remote verification is invalid.');
        }
        if (isset($record['remote_projection_only']) && $record['remote_projection_only'] !== true) {
            throw new \RuntimeException('The guarded-write recovery origin is invalid.');
        }
        return $record;
    }

    /** Persist the actual session after remote preparation and before any SQL. */
    public function attachWriterSession(string $id, array $session): void
    {
        if (!self::validSession($session)) {
            throw new \InvalidArgumentException('The guarded-write session is invalid.');
        }
        $this->attachRateValue($id, 'writer_session', $session);
    }

    /** Persist the primary identity independently of any short-lived writer session. */
    public function attachPrimaryIdentity(string $id, array $session): void
    {
        if (!self::validSession($session)) {
            throw new \InvalidArgumentException('The guarded-write database identity is invalid.');
        }
        $primary = ['host' => $session['host'], 'server_uuid' => $session['server_uuid'], 'port' => $session['port'],
            'account' => $session['account'], 'database' => $session['database']];
        $this->attachRateValue($id, 'primary_identity', $primary);
    }

    /** @param array<string,mixed> $primary @param array<string,mixed> $session */
    public static function primaryMatches(array $primary, array $session): bool
    {
        return self::validPrimaryIdentity($primary) && self::validSession($session)
            && $primary === ['host' => $session['host'], 'server_uuid' => $session['server_uuid'], 'port' => $session['port'],
                'account' => $session['account'], 'database' => $session['database']];
    }

    /** @param array{name:string,value:string} $marker */
    public function attachCommitMarker(string $id, array $marker): void
    {
        if (($marker['name'] ?? null) !== '_shieldx_cache_inv_' . hash('sha256', $id)
            || !is_string($marker['value'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $marker['value']) !== 1) {
            throw new \InvalidArgumentException('The guarded-write commit proof is invalid.');
        }
        $this->attachRateValue($id, 'commit_marker', $marker);
    }

    public function markTerminal(string $id, string $outcome): void
    {
        if (!in_array($outcome, ['committed', 'aborted'], true)) {
            throw new \InvalidArgumentException('The guarded-write outcome is invalid.');
        }
        $this->attachRateValue($id, 'terminal', ['outcome' => $outcome]);
    }

    /** Persist a remote manifest descriptor only after independently verified readback. */
    public function attachVerifiedRemote(string $id, int $receiptGeneration, string $receiptSha256, string $projectionSha256, string $fileId): void
    {
        $proof = ['generation' => $receiptGeneration, 'receipt_sha256' => $receiptSha256,
            'projection_sha256' => $projectionSha256, 'file_id' => $fileId];
        if (!self::validRemoteVerification($proof)) {
            throw new \InvalidArgumentException('The guarded-write remote verification is invalid.');
        }
        $this->attachRateValue($id, 'remote_verified', $proof);
    }

    /** @param array<string,mixed> $job @param array<string,mixed> $entry */
    public static function matchesVerifiedRemote(array $job, array $entry): bool
    {
        $proof = $job['remote_verified'] ?? null;
        return is_array($proof) && self::validRemoteVerification($proof) && empty($entry['tombstone'])
            && ($entry['generation'] ?? null) === $proof['generation']
            && ($entry['receipt_sha256'] ?? null) === $proof['receipt_sha256']
            && ($entry['remote']['sha256'] ?? null) === $proof['receipt_sha256']
            && ($entry['remote']['file_id'] ?? null) === $proof['file_id']
            && ($entry['remote']['job_id'] ?? null) === ($job['id'] ?? null)
            && ($entry['remote']['job_sha256'] ?? null) === $proof['projection_sha256'];
    }

    private static function validRemoteVerification(array $proof): bool
    {
        return count($proof) === 4 && is_int($proof['generation'] ?? null) && $proof['generation'] > 0
            && is_string($proof['receipt_sha256'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $proof['receipt_sha256']) === 1
            && is_string($proof['projection_sha256'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $proof['projection_sha256']) === 1
            && is_string($proof['file_id'] ?? null) && preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $proof['file_id']) === 1;
    }

    /** Serialize resumptions of a job across requests. @return mixed */
    public function withOperationLock(string $id, callable $callback)
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The guarded-write job identifier is invalid.');
        }
        $path = $this->root(false) . '/' . $id . '.operation.lock';
        if (is_link($path)) { throw new \RuntimeException('The guarded-write operation lock is unsafe.'); }
        $lock = @fopen($path, 'c+b');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The guarded-write operation is busy.');
        }
        try {
            clearstatcache(true, $path);
            $opened = fstat($lock);
            $linked = @lstat($path);
            if (is_link($path) || !is_array($opened) || !is_array($linked)
                || (int) $opened['dev'] !== (int) $linked['dev'] || (int) $opened['ino'] !== (int) $linked['ino']) {
                throw new \RuntimeException('The guarded-write operation lock changed unexpectedly.');
            }
            return $callback();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Export only static recovery proof; never export a transient writer session. */
    public function exportRemoteProjection(string $id): string
    {
        $projection = $this->remoteProjection($this->read($id));
        $encrypted = CryptoBox::protect(serialize($projection), $this->key, $this->projectionContext($id));
        if ($encrypted === '' || strlen($encrypted) > self::MAX_BYTES) {
            throw new \RuntimeException('The guarded recovery projection could not be encrypted.');
        }
        return $encrypted;
    }

    /** Import only an authenticated projection; an existing local job must agree. */
    public function importRemoteProjection(string $id, string $encrypted): void
    {
        $projection = $this->inspectRemoteProjection($id, $encrypted);
        $root = $this->root(true);
        $this->withOperationLock($id, function () use ($id, $projection, $root): void {
            $path = $root . '/' . $id . '.job';
            if (is_link($path)) { throw new \RuntimeException('The guarded-write job path is unsafe.'); }
            if (file_exists($path)) {
                if ($this->remoteProjection($this->read($id)) !== $projection) {
                    throw new \RuntimeException('The remote guarded job conflicts with a local job.');
                }
                return;
            }
            $localRecord = $projection;
            $localRecord['remote_projection_only'] = true;
            $local = CryptoBox::protect(serialize($localRecord), $this->key, $this->context($id));
            if ($local === '' || strlen($local) > self::MAX_BYTES) {
                throw new \RuntimeException('The guarded recovery job could not be encrypted.');
            }
            $handle = @fopen($path, 'x+b');
            if (!$handle) { throw new \RuntimeException('The guarded recovery job could not be created.'); }
            try {
                if (!@chmod($path, 0600) || fwrite($handle, $local) !== strlen($local) || !fflush($handle) || !fsync($handle)) {
                    throw new \RuntimeException('The guarded recovery job could not be synchronized.');
                }
            } catch (\Throwable $error) {
                fclose($handle);
                @unlink($path);
                throw $error;
            }
            fclose($handle);
            $this->syncDirectory($root);
            if ($this->read($id) !== $localRecord) {
                throw new \RuntimeException('The imported guarded recovery job could not be verified.');
            }
        });
    }

    /** Authenticate a remote projection without touching local storage. @return array<string,mixed> */
    public function inspectRemoteProjection(string $id, string $encrypted): array
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1 || $encrypted === '' || strlen($encrypted) > self::MAX_BYTES) {
            throw new \InvalidArgumentException('The guarded recovery projection is invalid.');
        }
        $plain = CryptoBox::reveal($encrypted, $this->key, $this->projectionContext($id));
        $projection = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($projection) || ($projection['id'] ?? null) !== $id
            || $this->remoteProjection($projection) !== $projection) {
            throw new \RuntimeException('The guarded recovery projection failed authentication.');
        }
        return $projection;
    }

    /** @param array<string,mixed> $record @return array<string,mixed> */
    private function remoteProjection(array $record): array
    {
        $id = $record['id'] ?? null;
        if (($record['format'] ?? null) !== self::FORMAT || ($record['scope'] ?? null) !== $this->scope
            || !is_string($id) || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1
            || !is_string($record['token'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $record['token']) !== 1
            || !is_string($record['receipt_id'] ?? null) || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $record['receipt_id']) !== 1
            || ($record['status'] ?? null) !== 'prepared' || !is_string($record['intent_digest'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $record['intent_digest']) !== 1
            || !is_array($record['fence'] ?? null) || !is_string($record['fence']['lineage'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $record['fence']['lineage']) !== 1
            || !is_int($record['fence']['epoch'] ?? null) || $record['fence']['epoch'] < 1
            || !is_array($record['commit_marker'] ?? null)
            || ($record['commit_marker']['name'] ?? null) !== '_shieldx_cache_inv_' . hash('sha256', $id)
            || !is_string($record['commit_marker']['value'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $record['commit_marker']['value']) !== 1
            || !is_array($record['primary_identity'] ?? null) || !self::validPrimaryIdentity($record['primary_identity'])
            || (isset($record['phase']) && $record['phase'] !== 'restore')) {
            throw new \RuntimeException('The guarded recovery projection is invalid.');
        }
        $projection = ['format' => self::FORMAT, 'scope' => $this->scope, 'id' => $id, 'token' => $record['token'],
            'fence' => $record['fence'], 'receipt_id' => $record['receipt_id'], 'status' => 'prepared',
            'intent_digest' => $record['intent_digest'], 'commit_marker' => $record['commit_marker'],
            'primary_identity' => $record['primary_identity']];
        if (($record['phase'] ?? null) === 'restore') { $projection['phase'] = 'restore'; }
        return $projection;
    }

    /** @param array<string,mixed> $value */
    private function attachRateValue(string $id, string $field, array $value): void
    {
        $root = $this->root(false);
        $lockPath = $root . '/' . $id . '.lock';
        if (is_link($lockPath) || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \RuntimeException('The guarded-write job lock is unsafe.');
        }
        $lock = @fopen($lockPath, 'c+b');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The guarded-write job is busy.');
        }
        try {
            clearstatcache(true, $lockPath);
            $opened = fstat($lock);
            $linked = @lstat($lockPath);
            if (is_link($lockPath) || !is_array($opened) || !is_array($linked)
                || (int) $opened['dev'] !== (int) $linked['dev'] || (int) $opened['ino'] !== (int) $linked['ino']) {
                throw new \RuntimeException('The guarded-write job lock changed unexpectedly.');
            }
            $record = $this->read($id);
            if (!isset($record['intent_digest'])) {
                throw new \RuntimeException('The guarded-write job has no rate intent.');
            }
            if ($field === 'writer_session' && isset($record['primary_identity'])
                && !self::primaryMatches($record['primary_identity'], $value)) {
                throw new \RuntimeException('The guarded-write session belongs to another database instance.');
            }
            if ($field === 'primary_identity' && isset($record['writer_session'])
                && !self::primaryMatches($value, $record['writer_session'])) {
                throw new \RuntimeException('The guarded-write primary does not match its session.');
            }
            if (array_key_exists($field, $record)) {
                if ($record[$field] !== $value) {
                    throw new \RuntimeException('The guarded-write job already has a different ' . $field . '.');
                }
                return;
            }
            $record[$field] = $value;
            $encrypted = CryptoBox::protect(serialize($record), $this->key, $this->context($id));
            if ($encrypted === '' || strlen($encrypted) > self::MAX_BYTES) {
                throw new \RuntimeException('The guarded-write session could not be encrypted.');
            }
            $temp = $root . '/.job-' . bin2hex(random_bytes(16)) . '.tmp';
            $handle = @fopen($temp, 'x+b');
            if (!$handle) { throw new \RuntimeException('The guarded-write session could not be saved.'); }
            try {
                if (!@chmod($temp, 0600) || fwrite($handle, $encrypted) !== strlen($encrypted) || !fflush($handle) || !fsync($handle)) {
                    throw new \RuntimeException('The guarded-write session could not be synchronized.');
                }
            } catch (\Throwable $error) {
                fclose($handle);
                @unlink($temp);
                throw $error;
            }
            fclose($handle);
            $destination = $root . '/' . $id . '.job';
            if (is_link($destination) || !@rename($temp, $destination)) {
                @unlink($temp);
                throw new \RuntimeException('The guarded-write session could not be committed.');
            }
            $this->syncDirectory($root);
            if ($this->read($id) !== $record) {
                throw new \RuntimeException('The guarded-write session could not be verified.');
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function validSession(array $session): bool
    {
        return is_string($session['host'] ?? null) && $session['host'] !== ''
            && is_string($session['server_uuid'] ?? null)
            && preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/D', $session['server_uuid']) === 1
            && is_int($session['port'] ?? null) && $session['port'] > 0
            && is_int($session['id'] ?? null) && $session['id'] > 0
            && is_string($session['account'] ?? null) && $session['account'] !== ''
            && is_string($session['database'] ?? null) && $session['database'] !== ''
            && in_array($session['isolation'] ?? null, ['READ-COMMITTED', 'REPEATABLE-READ', 'SERIALIZABLE'], true);
    }

    private static function validPrimaryIdentity(array $primary): bool
    {
        return count($primary) === 5 && is_string($primary['host'] ?? null) && $primary['host'] !== ''
            && is_string($primary['server_uuid'] ?? null)
            && preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/D', $primary['server_uuid']) === 1
            && is_int($primary['port'] ?? null) && $primary['port'] > 0
            && is_string($primary['account'] ?? null) && $primary['account'] !== ''
            && is_string($primary['database'] ?? null) && $primary['database'] !== '';
    }

    /** Validate authenticated job/receipt linkage without retaining unrelated option bytes. */
    public static function assertRecoveryBinding(array $job, array $receipt, bool $requireWriterSession = true): void
    {
        if (!in_array(($receipt['status'] ?? ''), ['prepared', 'writing', 'sealed', 'aborted'], true)
            || ($receipt['restore_id'] ?? '') !== ($job['receipt_id'] ?? null)
            || ($receipt['fence'] ?? null) !== ($job['fence'] ?? null)
            || !is_string($job['id'] ?? null) || !is_string($job['intent_digest'] ?? null)
            || ($receipt['write_job'] ?? null) !== ['id' => $job['id'], 'intent_digest' => $job['intent_digest']]
            || ($requireWriterSession && (!is_array($job['writer_session'] ?? null) || !self::validSession($job['writer_session'])))
            || (!$requireWriterSession && (!is_array($job['primary_identity'] ?? null) || !self::validPrimaryIdentity($job['primary_identity'])))
            || !is_array($job['commit_marker'] ?? null)
            || ($job['commit_marker']['name'] ?? null) !== '_shieldx_cache_inv_' . hash('sha256', $job['id'])
            || !is_string($job['commit_marker']['value'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $job['commit_marker']['value']) !== 1
            || !is_array($receipt['targets'] ?? null) || $receipt['targets'] === []) {
            throw new \RuntimeException('The guarded recovery receipt and job do not match.');
        }
        foreach ($receipt['targets'] as $target) {
            if (!is_array($target) || ($target['option'] ?? null) !== RateLimitSettings::OPTION_NAME
                || !is_array($target['after'] ?? null)) {
                throw new \RuntimeException('The guarded recovery scope is invalid.');
            }
        }
    }

    /** Validate a sealed receipt's exact, field-scoped restore intent before SQL. */
    public static function assertRateRestoreBinding(array $job, array $receipt, string $table, array $current, ?string $desiredRaw, string $key): void
    {
        $planned = GuardedRateRestorePlan::build($receipt, $current);
        $current = self::restoreWriteExpected($receipt, $current);
        $revisions = self::restoreExpectedRevisions($receipt, $key);
        $digest = $desiredRaw === null
            ? GuardedCacheInvalidationSql::rateDeleteIntentDigest($table, $current, $key, $revisions)
            : GuardedCacheInvalidationSql::rateIntentDigest($table, $current, $desiredRaw, $key, $revisions);
        $marker = $desiredRaw === null
            ? GuardedCacheInvalidationSql::rateDeleteCommitMarker($table, (string) ($job['id'] ?? ''), $key, $current, $revisions)
            : GuardedCacheInvalidationSql::rateCommitMarker($table, (string) ($job['id'] ?? ''), $key, $current, $desiredRaw, $revisions);
        if (($job['phase'] ?? '') !== 'restore' || ($receipt['restore_id'] ?? '') !== ($job['receipt_id'] ?? null)
            || ($receipt['fence'] ?? null) !== ($job['fence'] ?? null)
            || ($receipt['restore_job'] ?? null) !== ['id' => ($job['id'] ?? null), 'intent_digest' => $digest]
            || !is_string($job['intent_digest'] ?? null) || !hash_equals($digest, $job['intent_digest'])
            || ($job['commit_marker'] ?? null) !== $marker || $planned['desired_raw'] !== $desiredRaw) {
            throw new \RuntimeException('The guarded restore job and backup receipt do not match.');
        }
    }

    /** Preserve the original option autoload state when redoing an option deletion. */
    public static function restoreWriteExpected(array $receipt, array $current): array
    {
        if (!isset($receipt['redo_for']) || ($current['exists'] ?? null) !== false) { return $current; }
        $autoload = null;
        foreach ($receipt['targets'] ?? [] as $target) {
            if (($target['option_before_exists'] ?? null) !== true) { continue; }
            $value = $target['option_before_autoload'] ?? null;
            if (!is_string($value) || $value === '' || strlen($value) > 20 || ($autoload !== null && $autoload !== $value)) {
                throw new \RuntimeException('The redo option autoload state is invalid.');
            }
            $autoload = $value;
        }
        if ($autoload !== null) { $current['desired_autoload'] = $autoload; }
        return $current;
    }

    /** @return array<string,string>|null */
    public static function restoreExpectedRevisions(array $receipt, string $key): ?array
    {
        if (!isset($receipt['redo_for'])) { return null; }
        $origin = $receipt['redo_for'];
        if (!is_array($origin) || !is_string($origin['job_id'] ?? null) || !is_array($receipt['targets'] ?? null)) {
            throw new \RuntimeException('The redo field provenance is invalid.');
        }
        $revisions = [];
        foreach ($receipt['targets'] as $target) {
            if (!is_array($target['path'] ?? null)) { throw new \RuntimeException('The redo field path is invalid.'); }
            $field = RateLimitSettings::targetedFieldKey($target['path']);
            $revisions[$field] = GuardedCacheInvalidationSql::fieldRevisionValue($field, $origin['job_id'], $key);
        }
        return $revisions;
    }

    public static function assertUnbackedBinding(array $job, string $table, array $expected, string $desiredRaw, string $key): void
    {
        $digest = GuardedCacheInvalidationSql::rateIntentDigest($table, $expected, $desiredRaw, $key);
        $marker = GuardedCacheInvalidationSql::rateCommitMarker($table, (string) ($job['id'] ?? ''), $key, $expected, $desiredRaw);
        if (($job['phase'] ?? '') !== 'unbacked' || ($job['receipt_id'] ?? null) !== ''
            || !is_string($job['intent_digest'] ?? null) || !hash_equals($digest, $job['intent_digest'])
            || ($job['commit_marker'] ?? null) !== $marker || isset($job['terminal'])) {
            throw new \RuntimeException('The unbacked guarded-write intent does not match.');
        }
    }

    /** Recovery validates the authenticated restore job without retaining whole option bytes. */
    public static function assertRestoreRecoveryBinding(array $job, array $receipt): void
    {
        if (($job['phase'] ?? '') !== 'restore'
            || !in_array(($receipt['status'] ?? ''), ['sealed', 'restore_writing', 'restoring', 'restored'], true)
            || ($receipt['restore_id'] ?? '') !== ($job['receipt_id'] ?? null)
            || ($receipt['fence'] ?? null) !== ($job['fence'] ?? null)
            || !is_string($job['id'] ?? null) || !is_string($job['intent_digest'] ?? null)
            || ($receipt['restore_job'] ?? null) !== ['id' => $job['id'], 'intent_digest' => $job['intent_digest']]
            || !is_array($job['writer_session'] ?? null) || !self::validSession($job['writer_session'])
            || !is_array($job['commit_marker'] ?? null)
            || ($job['commit_marker']['name'] ?? null) !== '_shieldx_cache_inv_' . hash('sha256', $job['id'])
            || !is_string($job['commit_marker']['value'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $job['commit_marker']['value']) !== 1
            || !is_array($receipt['targets'] ?? null) || $receipt['targets'] === []) {
            throw new \RuntimeException('The guarded restore recovery receipt and job do not match.');
        }
        foreach ($receipt['targets'] as $target) {
            if (!is_array($target) || ($target['option'] ?? null) !== RateLimitSettings::OPTION_NAME
                || !is_array($target['before'] ?? null)) {
                throw new \RuntimeException('The guarded restore recovery scope is invalid.');
            }
        }
    }

    /** Authenticate the immutable restore projection without a lost writer session. */
    public static function assertRestoreProjectionBinding(array $job, array $receipt): void
    {
        if (($job['phase'] ?? '') !== 'restore' || ($job['status'] ?? '') !== 'prepared'
            || !in_array(($receipt['status'] ?? ''), ['sealed', 'restore_writing', 'restoring', 'restored'], true)
            || ($receipt['restore_id'] ?? '') !== ($job['receipt_id'] ?? null)
            || ($receipt['fence'] ?? null) !== ($job['fence'] ?? null)
            || !is_string($job['id'] ?? null) || !is_string($job['intent_digest'] ?? null)
            || ($receipt['restore_job'] ?? null) !== ['id' => $job['id'], 'intent_digest' => $job['intent_digest']]
            || !is_string($job['token'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $job['token']) !== 1
            || !is_array($job['primary_identity'] ?? null) || !self::validPrimaryIdentity($job['primary_identity'])
            || !is_array($job['commit_marker'] ?? null)
            || ($job['commit_marker']['name'] ?? null) !== '_shieldx_cache_inv_' . hash('sha256', $job['id'])
            || !is_string($job['commit_marker']['value'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $job['commit_marker']['value']) !== 1
            || !is_array($receipt['targets'] ?? null) || $receipt['targets'] === []) {
            throw new \RuntimeException('The guarded restore projection and receipt do not match.');
        }
        foreach ($receipt['targets'] as $target) {
            if (!is_array($target) || ($target['option'] ?? null) !== RateLimitSettings::OPTION_NAME
                || !is_array($target['before'] ?? null)) {
                throw new \RuntimeException('The guarded restore projection scope is invalid.');
            }
        }
    }

    /**
     * Verify that a prepared receipt covers every byte of the intended rate
     * change, including revision markers, before acquiring a write lease.
     * This does not establish remote durability or authorize the mutation.
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $receipt
     * @param array<string,mixed> $expected
     */
    public static function assertRateBinding(array $job, array $receipt, string $table, array $expected, string $desiredRaw, string $key, bool $allowWriting = false): void
    {
        $digest = GuardedCacheInvalidationSql::rateIntentDigest($table, $expected, $desiredRaw, $key);
        if (!in_array(($receipt['status'] ?? ''), $allowWriting ? ['prepared', 'writing', 'sealed', 'aborted'] : ['prepared'], true)
            || ($receipt['restore_id'] ?? '') !== ($job['receipt_id'] ?? null)
            || ($receipt['fence'] ?? null) !== ($job['fence'] ?? null)
            || !is_string($job['intent_digest'] ?? null) || !hash_equals($digest, $job['intent_digest'])
            || ($receipt['write_job'] ?? null) !== ['id' => ($job['id'] ?? null), 'intent_digest' => $digest]
            || !is_array($receipt['targets'] ?? null) || $receipt['targets'] === []) {
            throw new \RuntimeException('The guarded job and backup receipt do not match.');
        }
        $marker = GuardedCacheInvalidationSql::rateCommitMarker($table, $job['id'], $key, $expected, $desiredRaw);
        if (($job['commit_marker'] ?? null) !== $marker) {
            throw new \RuntimeException('The guarded job commit proof does not match its intent.');
        }
        $before = !empty($expected['exists']) ? @unserialize($expected['raw'], ['allowed_classes' => false]) : [];
        $desired = @unserialize($desiredRaw, ['allowed_classes' => false]);
        if (!is_array($before) || !is_array($desired)) {
            throw new \RuntimeException('The guarded rate settings are invalid.');
        }
        $updated = $before;
        $markers = $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
        if (!is_array($markers)) {
            throw new \RuntimeException('The guarded rate revision metadata is invalid.');
        }
        $requestId = null;
        foreach ($receipt['targets'] as $target) {
            $path = $target['path'] ?? null;
            if (!is_array($target) || ($target['option'] ?? null) !== RateLimitSettings::OPTION_NAME
                || !is_array($path) || $path === [] || ($path[0] ?? null) === RateLimitSettings::TARGETED_FIELD_REVISIONS
                || ($target['option_before_exists'] ?? null) !== $expected['exists']
                || !is_string($target['request_id'] ?? null) || preg_match('/^[a-f0-9]{32}$/D', $target['request_id']) !== 1
                || ($requestId !== null && $target['request_id'] !== $requestId)
                || !is_array($target['before'] ?? null) || !is_array($target['after'] ?? null)
                || $target['before'] === $target['after']
                || (isset($target['writer_session']) && $target['writer_session'] !== ($job['writer_session'] ?? null))
                || ($target['missing_parents'] ?? null) !== self::missingParents($before, $path)
                || self::fieldState($before, $path) !== $target['before']) {
                throw new \RuntimeException('The guarded backup does not match the original rate settings.');
            }
            $requestId = $target['request_id'];
            self::setFieldState($updated, $path, $target['after']);
            $markers[RateLimitSettings::targetedFieldKey($path)] = $job['receipt_id'];
        }
        $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        if ($updated !== $desired || serialize($updated) !== $desiredRaw) {
            throw new \RuntimeException('The guarded backup does not cover the intended rate changes.');
        }
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array<int,array<int,string>> */
    private static function missingParents(array $data, array $path): array
    {
        $missing = [];
        for ($i = 1; $i < count($path); $i++) {
            $parent = array_slice($path, 0, $i);
            $state = self::fieldState($data, $parent);
            if (!$state['exists']) {
                $missing[] = $parent;
            } elseif (!is_array($state['value'])) {
                throw new \RuntimeException('A guarded rate field parent is invalid.');
            }
        }
        return $missing;
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array<string,mixed> */
    private static function fieldState(array $data, array $path): array
    {
        $value = $data;
        foreach ($path as $part) {
            if (!is_string($part) || !is_array($value) || !array_key_exists($part, $value)) {
                return ['exists' => false];
            }
            $value = $value[$part];
        }
        return ['exists' => true, 'value' => $value];
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @param array<string,mixed> $state */
    private static function setFieldState(array &$data, array $path, array $state): void
    {
        $key = array_shift($path);
        if (!is_string($key) || $key === '' || !isset($state['exists']) || !is_bool($state['exists'])) {
            throw new \RuntimeException('A guarded rate field is invalid.');
        }
        if ($path === []) {
            if ($state['exists'] && array_key_exists('value', $state)) {
                $data[$key] = $state['value'];
            } elseif (!$state['exists'] && count($state) === 1) {
                unset($data[$key]);
            } else {
                throw new \RuntimeException('A guarded rate field is invalid.');
            }
            return;
        }
        if (!array_key_exists($key, $data)) {
            if (!$state['exists']) { return; }
            $data[$key] = [];
        }
        if (!is_array($data[$key])) {
            throw new \RuntimeException('A guarded rate field parent is invalid.');
        }
        self::setFieldState($data[$key], $path, $state);
    }

    private function root(bool $create): string
    {
        $base = $this->storage->baseDir();
        $parent = $base . '/restore-points';
        $root = $parent . '/guarded-option-jobs';
        $realParent = realpath($parent);
        if (!is_string($realParent) || is_link($base) || is_link($parent) || is_link($root) || !$this->storage->isManagedStorageRoot()) {
            throw new \RuntimeException('Private guarded-write storage is unavailable.');
        }
        $realParent = rtrim(str_replace('\\', '/', $realParent), '/');
        if ($realParent === $this->siteRoot || strpos($realParent . '/', $this->siteRoot . '/') === 0) {
            throw new \RuntimeException('Guarded-write storage must be outside the restorable site root.');
        }
        PrivateStoragePath::assertOutsideServedRoot($realParent, $this->documentRoot);
        if (!is_dir($root)) {
            if (!$create || (!@mkdir($root, 0700) && !is_dir($root))) {
                throw new \RuntimeException('Guarded-write storage is missing.');
            }
            $this->syncDirectory($realParent);
        }
        $real = realpath($root);
        $stat = is_string($real) && !is_link($root) ? @stat($real) : false;
        if (!is_string($real) || !is_array($stat) || ((int) $stat['mode'] & 0077) !== 0
            || rtrim(str_replace('\\', '/', dirname($real)), '/') !== $realParent) {
            throw new \RuntimeException('Guarded-write storage is unsafe.');
        }
        return str_replace('\\', '/', $real);
    }

    private function syncDirectory(string $directory): void
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Synchronizes a private recovery directory.
        $handle = @fopen($directory, 'r');
        if (!$handle) {
            throw new \RuntimeException('The guarded-write directory cannot be synchronized.');
        }
        try {
            if (!fsync($handle)) {
                throw new \RuntimeException('The guarded-write directory cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }

    private function context(string $id): string
    {
        return 'guarded-job/' . substr($this->scope, 0, 32) . '/' . $id;
    }

    private function projectionContext(string $id): string
    {
        return 'guarded-projection/' . substr($this->scope, 0, 32) . '/' . $id;
    }
}
