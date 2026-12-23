<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- The encrypted option journal coordinates concurrent writers and atomically publishes owner-only recovery records.

/** Private, authenticated before/intent receipts for explicitly selected option fields. */
final class TargetedOptionJournal
{
    private const FORMAT = 'shieldx-targeted-options-v1';
    private const MAX_BYTES = 2097152;
    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $key;
    /** @var callable */
    private $isMultisite;
    /** @var callable */
    private $siteSource;
    /** @var TargetedOptionIndex|null */
    private $index;

    public function __construct(FileStorage $storage, string $key, ?callable $isMultisite = null, ?callable $siteSource = null, ?TargetedOptionIndex $index = null)
    {
        if ($key === '' || !CryptoBox::isAvailable()) {
            throw new \RuntimeException('Secure targeted backup storage is unavailable.');
        }
        $this->storage = $storage;
        $this->key = $key;
        $this->index = $index;
        $this->isMultisite = $isMultisite ?: static function (): bool {
            return function_exists('is_multisite') && is_multisite();
        };
        $this->siteSource = $siteSource ?: static function (): string {
            return function_exists('site_url') ? self::wordpressSiteUrl() : 'standalone';
        };
    }

    public static function fromWordPress(): self
    {
        global $wpdb;
        $key = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        $journal = new self(FileStorage::fromWordPress(), $key);
        $journal->index = new TargetedOptionIndex($wpdb, $key, $journal->siteIdentity());
        return $journal;
    }

    /**
     * Each target describes one option field and its exact before and intended states.
     * This only records the receipt; callers must coordinate and verify the actual write.
     *
     * @param array<int,array<string,mixed>> $targets
     */
    public function create(string $reason, array $targets, ?array $fence = null): string
    {
        if ($targets === []) {
            return '';
        }
        if (preg_match('/^[a-z0-9_:-]{1,96}$/', $reason) !== 1 || count($targets) > 512) {
            throw new \InvalidArgumentException('The targeted backup scope is invalid.');
        }
        $this->validateTargets($targets);
        if ($fence !== null && !$this->validFence($fence)) {
            throw new \InvalidArgumentException('The targeted backup fence is invalid.');
        }
        $root = $this->root(true);
        $id = 'target-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $directory = $root . '/' . $id;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Creates a private local recovery directory with a random identifier.
        if (!@mkdir($directory, 0700) || is_link($directory)) {
            throw new \RuntimeException('The targeted backup directory could not be created.');
        }
        $this->syncDirectory($root);
        $data = [
            'format' => self::FORMAT,
            'restore_id' => $id,
            'site' => $this->siteIdentity(),
            'generation' => 0,
            'reason' => $reason,
            'created_at' => gmdate('c'),
            'status' => 'prepared',
            'targets' => array_values($targets),
        ];
        if ($fence !== null) {
            $data['fence'] = $fence;
        }
        $this->withLock($id, function (string $dir) use ($id, $data): void {
            $this->write($dir, $id, $data);
        });
        if ($this->index !== null) { $this->index->register($id); }
        return $id;
    }

    /** Bind the prepared receipt to one authenticated write job before the lease begins. */
    public function bindWriteJob(string $id, string $jobId, string $intentDigest): void
    {
        $binding = ['id' => $jobId, 'intent_digest' => $intentDigest];
        if (!$this->validWriteJob($binding)) {
            throw new \InvalidArgumentException('The targeted backup write job binding is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $binding): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== 'prepared' || !isset($data['fence'])) {
                throw new \RuntimeException('The targeted backup is not ready to bind a write job.');
            }
            if (isset($data['write_job'])) {
                if ($data['write_job'] !== $binding) {
                    throw new \RuntimeException('The targeted backup is bound to another write job.');
                }
                return;
            }
            $data['write_job'] = $binding;
            $this->write($dir, $id, $data);
        });
    }

    /** Bind one guarded restore intent before its database writer is activated. */
    public function bindRestoreJob(string $id, string $jobId, string $intentDigest): void
    {
        $binding = ['id' => $jobId, 'intent_digest' => $intentDigest];
        if (!$this->validWriteJob($binding)) {
            throw new \InvalidArgumentException('The targeted restore job binding is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $binding): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== 'sealed' || !isset($data['fence'])) {
                throw new \RuntimeException('The targeted backup is not ready to bind a restore job.');
            }
            if (isset($data['restore_job'])) {
                if ($data['restore_job'] !== $binding) {
                    throw new \RuntimeException('The targeted backup is bound to another restore job.');
                }
                return;
            }
            $data['restore_job'] = $binding;
            $this->write($dir, $id, $data);
        });
    }

    /** Bind a distinct inverse receipt before restore SQL; both sides must agree before use. */
    public function bindRestoreRedo(string $id, string $redoId, string $jobId, string $intentDigest): void
    {
        if ($id === $redoId || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1
            || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $redoId) !== 1
            || !$this->validWriteJob(['id' => $jobId, 'intent_digest' => $intentDigest])) {
            throw new \InvalidArgumentException('The restore redo binding is invalid.');
        }
        $ids = [$id, $redoId];
        sort($ids, SORT_STRING);
        $this->withOperationLock($ids[0], function () use ($ids, $id, $redoId, $jobId, $intentDigest): void {
            $this->withOperationLock($ids[1], function () use ($id, $redoId, $jobId, $intentDigest): void {
                $original = $this->read($id);
                $redo = $this->read($redoId);
                $forward = ['id' => $redoId, 'job_id' => $jobId, 'intent_digest' => $intentDigest];
                $reverse = ['restore_id' => $id, 'job_id' => $jobId, 'intent_digest' => $intentDigest];
                if (($original['status'] ?? '') !== 'sealed' || ($redo['status'] ?? '') !== 'prepared'
                    || ($original['restore_job'] ?? null) !== ['id' => $jobId, 'intent_digest' => $intentDigest]
                    || ($original['fence'] ?? null) !== ($redo['fence'] ?? null) || !isset($original['fence'])
                    || (isset($original['restore_redo']) && $original['restore_redo'] !== $forward)
                    || (isset($redo['redo_for']) && $redo['redo_for'] !== $reverse)
                    || !$this->areInverseTargets($original['targets'], $redo['targets'])) {
                    throw new \RuntimeException('The redo receipt does not match the restore intent.');
                }
                $this->withLock($id, function (string $dir) use ($id, $forward): void {
                    $data = $this->readAt($dir, $id);
                    if (!isset($data['restore_redo'])) { $data['restore_redo'] = $forward; $this->write($dir, $id, $data); }
                });
                $this->withLock($redoId, function (string $dir) use ($redoId, $reverse): void {
                    $data = $this->readAt($dir, $redoId);
                    if (!isset($data['redo_for'])) { $data['redo_for'] = $reverse; $this->write($dir, $redoId, $data); }
                });
            });
        });
    }

    /** @param array<int,array<string,mixed>> $original @param array<int,array<string,mixed>> $redo */
    private function areInverseTargets(array $original, array $redo): bool
    {
        if (count($original) !== count($redo)) { return false; }
        $remaining = [];
        foreach ($redo as $target) {
            $key = serialize([$target['option'] ?? null, $target['path'] ?? null]);
            if (isset($remaining[$key])) { return false; }
            $remaining[$key] = $target;
        }
        foreach ($original as $target) {
            $key = serialize([$target['option'] ?? null, $target['path'] ?? null]);
            if (!isset($remaining[$key]) || ($remaining[$key]['before'] ?? null) !== ($target['after'] ?? null)
                || ($remaining[$key]['after'] ?? null) !== ($target['before'] ?? null)) { return false; }
            unset($remaining[$key]);
        }
        return $remaining === [];
    }

    /** Validate both authenticated links. Callers must retain operation ownership until their mutation is fenced. @return array<string,mixed> */
    public function requireRestoreRedoPair(string $id, bool $allowTerminal = false): array
    {
        $original = $this->read($id);
        $link = $original['restore_redo'] ?? null;
        if (!$this->validRedoBinding($link, 'id')) { throw new \RuntimeException('The restore redo binding is unavailable.'); }
        $redo = $this->read($link['id']);
        $expectedReverse = ['restore_id' => $id, 'job_id' => $link['job_id'], 'intent_digest' => $link['intent_digest']];
        if (!in_array(($original['status'] ?? ''), $allowTerminal ? ['sealed', 'restore_writing', 'restoring', 'restored'] : ['sealed'], true)
            || !in_array(($redo['status'] ?? ''), $allowTerminal ? ['prepared', 'sealed'] : ['prepared'], true)
            || ($original['restore_job'] ?? null) !== ['id' => $link['job_id'], 'intent_digest' => $link['intent_digest']]
            || ($redo['redo_for'] ?? null) !== $expectedReverse || ($original['fence'] ?? null) !== ($redo['fence'] ?? null)
            || !$this->areInverseTargets($original['targets'], $redo['targets'])) {
            throw new \RuntimeException('The restore redo pair could not be authenticated.');
        }
        return $redo;
    }

    /** Authenticate a downloaded redo against its original before installing it. @param array<string,mixed> $redo */
    public function verifyRestoreRedoCandidate(string $id, array $redo): void
    {
        $original = $this->read($id);
        $link = $original['restore_redo'] ?? null;
        if (!$this->validRedoBinding($link, 'id') || ($redo['restore_id'] ?? null) !== $link['id']
            || ($redo['redo_for'] ?? null) !== ['restore_id' => $id, 'job_id' => $link['job_id'], 'intent_digest' => $link['intent_digest']]
            || ($original['restore_job'] ?? null) !== ['id' => $link['job_id'], 'intent_digest' => $link['intent_digest']]
            || ($original['fence'] ?? null) !== ($redo['fence'] ?? null)
            || !in_array(($redo['status'] ?? ''), ['prepared', 'sealed'], true)
            || !$this->areInverseTargets($original['targets'], $redo['targets'] ?? [])) {
            throw new \RuntimeException('The downloaded redo does not match its authenticated restore.');
        }
    }

    /** @return array<string,mixed> */
    public function requireAbortedRedo(string $id): array
    {
        $original = $this->read($id);
        $link = $original['aborted_redo'] ?? null;
        if (!$this->validRedoBinding($link, 'id')) { throw new \RuntimeException('The aborted redo binding is unavailable.'); }
        $redo = $this->read($link['id']);
        if (($original['status'] ?? '') !== 'sealed' || ($redo['status'] ?? '') !== 'aborted'
            || ($redo['redo_for'] ?? null) !== ['restore_id' => $id, 'job_id' => $link['job_id'], 'intent_digest' => $link['intent_digest']]
            || ($original['fence'] ?? null) !== ($redo['fence'] ?? null)
            || !$this->areInverseTargets($original['targets'], $redo['targets'])) {
            throw new \RuntimeException('The aborted redo pair could not be authenticated.');
        }
        return $redo;
    }

    /** Release only after the aborted redo and original receipt have both been verified remotely. */
    public function releaseAbortedRedoPin(string $id): void
    {
        $original = $this->read($id);
        $redo = $this->requireAbortedRedo($id);
        $jobId = $original['aborted_redo']['job_id'];
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $redo, $jobId): void {
            if ($pins->hasPin($redo['restore_id'], $jobId)) { $pins->release($redo['restore_id'], $jobId); }
            if ($pins->hasPin($id, $jobId)) { $pins->release($id, $jobId); }
        });
    }

    /** Release a successful redo pin after local completion or verified terminal remote sync. */
    public function releaseRestoreRedoPin(string $id): void
    {
        $original = $this->read($id);
        $redo = $this->requireRestoreRedoPair($id, true);
        if (($original['status'] ?? '') !== 'restored' || ($redo['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('The completed redo backup is unavailable.');
        }
        $jobId = $original['restore_redo']['job_id'];
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($redo, $jobId): void {
            if ($pins->hasPin($redo['restore_id'], $jobId)) { $pins->release($redo['restore_id'], $jobId); }
        });
    }

    /** After the writer is independently known closed and the fence is released, abandon a linked redo. */
    public function abortRestoreRedoPair(string $id, string $redoId, string $jobId, string $intentDigest): void
    {
        if ($id === $redoId || !$this->validWriteJob(['id' => $jobId, 'intent_digest' => $intentDigest])) {
            throw new \InvalidArgumentException('The restore redo abort binding is invalid.');
        }
        $ids = [$id, $redoId];
        sort($ids, SORT_STRING);
        $this->withOperationLock($ids[0], function () use ($ids, $id, $redoId, $jobId, $intentDigest): void {
            $this->withOperationLock($ids[1], function () use ($id, $redoId, $jobId, $intentDigest): void {
                $original = $this->read($id);
                $redo = $this->read($redoId);
                $forward = ['id' => $redoId, 'job_id' => $jobId, 'intent_digest' => $intentDigest];
                $reverse = ['restore_id' => $id, 'job_id' => $jobId, 'intent_digest' => $intentDigest];
                if (($original['status'] ?? '') !== 'sealed' || !in_array(($redo['status'] ?? ''), ['prepared', 'aborted'], true)
                    || ($redo['redo_for'] ?? null) !== $reverse || ($original['fence'] ?? null) !== ($redo['fence'] ?? null)
                    || !$this->areInverseTargets($original['targets'], $redo['targets'])) {
                    throw new \RuntimeException('The restore redo abort could not be authenticated.');
                }
                if (!isset($original['restore_job']) && !isset($original['restore_redo']) && $redo['status'] === 'aborted'
                    && ($original['aborted_redo'] ?? null) === $forward) { return; }
                if (($original['restore_job'] ?? null) !== ['id' => $jobId, 'intent_digest' => $intentDigest]
                    || ($original['restore_redo'] ?? null) !== $forward) {
                    throw new \RuntimeException('The restore redo abort conflicts with its job.');
                }
                $this->withLock($redoId, function (string $dir) use ($redoId): void {
                    $data = $this->readAt($dir, $redoId);
                    if ($data['status'] === 'prepared') { $data['status'] = 'aborted'; $this->write($dir, $redoId, $data); }
                });
                $this->withLock($id, function (string $dir) use ($id): void {
                    $data = $this->readAt($dir, $id);
                    $data['aborted_redo'] = $data['restore_redo'];
                    unset($data['restore_job'], $data['restore_redo']);
                    $this->write($dir, $id, $data);
                });
            });
        });
    }

    /** Record the initiating administrator before exposing any resumable remote job. */
    public function bindRemoteSequenceOwner(string $id, int $userId): void
    {
        if ($userId < 1) { throw new \InvalidArgumentException('The remote sequence owner is invalid.'); }
        $this->withLock($id, function (string $dir) use ($id, $userId): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== 'prepared' || !isset($data['write_job'], $data['fence'])) {
                throw new \RuntimeException('The remote sequence is not ready to assign an owner.');
            }
            if (isset($data['remote_owner'])) {
                if ($data['remote_owner'] !== $userId) { throw new \RuntimeException('The remote sequence belongs to another administrator.'); }
                return;
            }
            $data['remote_owner'] = $userId;
            $this->write($dir, $id, $data);
        });
        $this->remoteControllerLock($id, function (string $dir) use ($id, $userId): void {
            $path = $dir . '/remote-controller';
            if (file_exists($path) || is_link($path)) {
                $state = $this->readRemoteController($dir, $id);
                if ($state['owner'] !== $userId) { throw new \RuntimeException('The remote controller identity changed.'); }
                return;
            }
            $receipt = $this->read($id);
            $this->writeRemoteController($dir, $id, ['format' => 'shieldx-remote-controller-v1', 'id' => $id,
                'site' => $this->siteIdentity(), 'owner' => $userId, 'controller' => $userId,
                'fence' => $receipt['fence'], 'write_job' => $receipt['write_job'], 'events' => []]);
        });
    }

    public function isRemoteSequenceOwner(string $id, int $userId): bool
    {
        if ($userId < 1) { return false; }
        $id = $this->remoteControllerReceiptId($id);
        if ($id === '') { return false; }
        return $this->remoteControllerLock($id, function (string $dir) use ($id, $userId): bool {
            return $this->readRemoteController($dir, $id)['controller'] === $userId;
        });
    }

    private function remoteOwnerForDisplay(string $id): bool
    {
        try { return function_exists('get_current_user_id') && $this->isRemoteSequenceOwner($id, (int) get_current_user_id()); }
        catch (\Throwable $error) { return false; }
    }

    /** Serialize authorization and the entire bounded poll against explicit administrator takeover. */
    public function withRemoteController(string $id, int $userId, callable $operation)
    {
        $id = $this->remoteControllerReceiptId($id);
        if ($id === '') { throw new \RuntimeException('The remote controller is unavailable.'); }
        return $this->remoteControllerLock($id, function (string $dir) use ($id, $userId, $operation) {
            $state = $this->readRemoteController($dir, $id);
            if ($userId < 1 || $state['controller'] !== $userId) { throw new \RuntimeException('The remote job belongs to another administrator.'); }
            return $operation();
        });
    }

    /** Explicit takeover changes only the separately authenticated controller record, never the receipt or fence. */
    public function takeOverRemoteController(string $id, int $userId): void
    {
        if ($userId < 1) { throw new \InvalidArgumentException('The remote job administrator is invalid.'); }
        $id = $this->remoteControllerReceiptId($id);
        if ($id === '') { throw new \RuntimeException('The remote controller is unavailable.'); }
        $this->remoteControllerLock($id, function (string $dir) use ($id, $userId): void {
            $path = $dir . '/remote-controller';
            if (!file_exists($path) && !is_link($path)) {
                // A verified remote-only receipt can outlive its local controller record.
                // An explicit administrator takeover re-establishes access without guessing a lease token.
                $receipt = $this->read($id);
                $owner = $receipt['remote_owner'] ?? null;
                if (!is_int($owner) || $owner < 1 || !isset($receipt['fence'], $receipt['write_job'])) {
                    throw new \RuntimeException('The remote receipt cannot be delegated.');
                }
                $state = ['format' => 'shieldx-remote-controller-v1', 'id' => $id, 'site' => $this->siteIdentity(),
                    'owner' => $owner, 'controller' => $owner, 'fence' => $receipt['fence'],
                    'write_job' => $receipt['write_job'], 'events' => []];
            } else {
                $state = $this->readRemoteController($dir, $id);
            }
            if ($state['controller'] === $userId && is_file($path)) { return; }
            if (count($state['events']) >= 100) { throw new \RuntimeException('The remote job takeover audit is full.'); }
            $state['events'][] = ['from' => $state['controller'], 'to' => $userId, 'at' => gmdate('c')];
            $state['controller'] = $userId;
            $this->writeRemoteController($dir, $id, $state);
        });
    }

    /** Follow authenticated inverse-receipt links to the original remote controller. */
    public function remoteControllerReceiptId(string $id): string
    {
        $seen = [];
        for ($depth = 0; $depth < 32; $depth++) {
            if (isset($seen[$id])) { throw new \RuntimeException('The remote controller chain is cyclic.'); }
            $seen[$id] = true;
            $receipt = $this->read($id);
            if (isset($receipt['remote_owner'])) { return $id; }
            $link = $receipt['redo_for'] ?? null;
            if (!$this->validRedoBinding($link, 'restore_id')) { return ''; }
            $parent = $this->read($link['restore_id']);
            if (($parent['status'] ?? '') !== 'restored'
                || ($parent['restore_redo'] ?? null) !== ['id' => $id, 'job_id' => $link['job_id'], 'intent_digest' => $link['intent_digest']]
                || ($parent['fence'] ?? null) !== ($receipt['fence'] ?? null)
                || !$this->areInverseTargets($parent['targets'], $receipt['targets'])) {
                throw new \RuntimeException('The remote controller chain is invalid.');
            }
            $id = $link['restore_id'];
        }
        throw new \RuntimeException('The remote controller chain is too long.');
    }

    /** Find the first absent controller ancestor without trusting unauthenticated placeholders. @return array<string,string> */
    public function missingRemoteAncestor(string $activeId): array
    {
        $id = $activeId;
        $seen = [];
        for ($depth = 0; $depth < 32; $depth++) {
            if (isset($seen[$id])) { throw new \RuntimeException('The remote ancestor chain is cyclic.'); }
            $seen[$id] = true;
            $child = $this->read($id);
            if (isset($child['remote_owner'])) { return []; }
            $link = $child['redo_for'] ?? null;
            if (!$this->validRedoBinding($link, 'restore_id') || isset($seen[$link['restore_id']])) {
                throw new \RuntimeException('The remote ancestor chain is invalid.');
            }
            $parentId = $link['restore_id'];
            $root = $this->root(false);
            $path = $root !== '' ? $root . '/' . $parentId : '';
            if ($path === '' || (!file_exists($path) && !is_link($path))) {
                return ['child_id' => $id, 'ancestor_id' => $parentId];
            }
            $parent = $this->read($parentId);
            $this->verifyRedoAncestryLink($parent, $child);
            $id = $parentId;
        }
        throw new \RuntimeException('The remote ancestor chain exceeds its depth limit.');
    }

    /** @param array<string,mixed> $parent @param array<string,mixed> $child */
    public function verifyRedoAncestryLink(array $parent, array $child): void
    {
        $parentId = $parent['restore_id'] ?? '';
        $childId = $child['restore_id'] ?? '';
        $link = $child['redo_for'] ?? null;
        if (!is_string($parentId) || !is_string($childId) || !$this->validRedoBinding($link, 'restore_id')
            || $link['restore_id'] !== $parentId || ($parent['status'] ?? '') !== 'restored'
            || ($parent['restore_redo'] ?? null) !== ['id' => $childId, 'job_id' => $link['job_id'], 'intent_digest' => $link['intent_digest']]
            || ($parent['fence'] ?? null) !== ($child['fence'] ?? null)
            || !$this->areInverseTargets($parent['targets'] ?? [], $child['targets'] ?? [])) {
            throw new \RuntimeException('The remote ancestor does not match its authenticated redo.');
        }
    }

    /** Bind the selected destination before the first remote upload; retries reuse it. */
    public function bindRemoteSequenceFolder(string $id, string $folderId): void
    {
        if (preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $folderId) !== 1) {
            throw new \InvalidArgumentException('The remote sequence folder is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $folderId): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== 'prepared' || !isset($data['remote_owner'], $data['write_job'])) {
                throw new \RuntimeException('The remote sequence is not ready for a destination.');
            }
            if (isset($data['remote_folder'])) {
                if ($data['remote_folder'] !== $folderId) { throw new \RuntimeException('The remote sequence destination changed.'); }
                return;
            }
            $data['remote_folder'] = $folderId;
            $this->write($dir, $id, $data);
        });
    }

    /** Clear an aborted restore binding only after its fence lease was released. */
    public function clearRestoreJob(string $id, string $jobId): void
    {
        $this->withLock($id, function (string $dir) use ($id, $jobId): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== 'sealed' || ($data['restore_job']['id'] ?? null) !== $jobId) {
                throw new \RuntimeException('The targeted restore binding cannot be cleared.');
            }
            if (isset($data['restore_redo'])) { throw new \RuntimeException('The restore redo binding must be reconciled before cleanup.'); }
            unset($data['restore_job']);
            $this->write($dir, $id, $data);
        });
    }

    /** Reserve one receipt across interrupted remote tombstone transfers. */
    public function reserveRemoteTombstone(string $id, string $jobId, int $generation, string $receiptHash, array $fence): void
    {
        if (!BackupSync::available()) {
            throw new \RuntimeException('Durable remote deletion storage is unavailable.');
        }
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1 || $generation < 1
            || preg_match('/^[a-f0-9]{64}$/D', $receiptHash) !== 1 || !$this->validFence($fence)) {
            throw new \InvalidArgumentException('The remote tombstone lease is invalid.');
        }
        $this->withOperationLock($id, function () use ($id, $jobId, $generation, $receiptHash, $fence): void {
            $this->withLock($id, function (string $dir) use ($id, $jobId, $generation, $receiptHash, $fence): void {
                $data = $this->readAt($dir, $id);
                $bytes = !is_link($dir . '/options.receipt') ? @file_get_contents($dir . '/options.receipt') : false;
                if (!is_string($bytes) || $data['generation'] !== $generation || ($data['fence'] ?? null) !== $fence
                    || !in_array($data['status'], ['sealed', 'restored', 'aborted'], true)
                    || !hash_equals($receiptHash, hash('sha256', $bytes))) {
                    throw new \RuntimeException('The receipt changed before remote deletion was reserved.');
                }
                $lease = ['id' => $id, 'job_id' => $jobId, 'generation' => $generation, 'sha256' => $receiptHash, 'fence' => $fence];
                $path = $dir . '/remote-tombstone.lease';
                if (file_exists($path) || is_link($path)) {
                    if ($this->readRemoteTombstoneLease($dir, $id) !== $lease) {
                        throw new \RuntimeException('Another remote deletion owns this receipt.');
                    }
                    return;
                }
                $encrypted = CryptoBox::protect(serialize($lease), $this->key, 'targeted-tombstone/' . $id);
                if ($encrypted === '') {
                    throw new \RuntimeException('The remote deletion lease could not be encrypted.');
                }
                $handle = @fopen($path, 'x+b');
                if (!$handle) {
                    throw new \RuntimeException('The remote deletion lease could not be created.');
                }
                try {
                    if (!@chmod($path, 0600) || fwrite($handle, $encrypted) !== strlen($encrypted) || !fflush($handle) || !BackupSync::sync($handle)) {
                        throw new \RuntimeException('The remote deletion lease could not be persisted.');
                    }
                } finally {
                    fclose($handle);
                }
                $this->syncDirectory($dir);
            });
        });
    }

    /** Confirm that a resumable transfer still owns the durable receipt lease. */
    public function requireRemoteTombstone(string $id, string $jobId, int $generation, string $receiptHash, array $fence): void
    {
        $this->withLock($id, function (string $dir) use ($id, $jobId, $generation, $receiptHash, $fence): void {
            if ($this->readRemoteTombstoneLease($dir, $id) !== ['id' => $id, 'job_id' => $jobId, 'generation' => $generation, 'sha256' => $receiptHash, 'fence' => $fence]) {
                throw new \RuntimeException('The remote deletion lease does not match this transfer.');
            }
        });
    }

    /** A reserved receipt cannot be republished as an available remote backup. */
    public function requireNotReservedForRemoteTombstone(string $id): void
    {
        $this->withLock($id, static function (string $dir): void {
            if (file_exists($dir . '/remote-tombstone.lease') || is_link($dir . '/remote-tombstone.lease')) {
                throw new \RuntimeException('The receipt is reserved for remote deletion.');
            }
        });
    }

    /** @return array<string,mixed> */
    private function readRemoteTombstoneLease(string $dir, string $id): array
    {
        $path = $dir . '/remote-tombstone.lease';
        $size = !is_link($path) && is_file($path) ? @filesize($path) : false;
        $bytes = is_int($size) && $size > 0 && $size <= 8192 ? @file_get_contents($path) : false;
        $plain = is_string($bytes) ? CryptoBox::reveal($bytes, $this->key, 'targeted-tombstone/' . $id) : '';
        $lease = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($lease) || ($lease['id'] ?? '') !== $id) {
            throw new \RuntimeException('The remote deletion lease is missing or corrupt.');
        }
        return $lease;
    }

    /**
     * Mark a receipt restorable only when all observed field states match the intent.
     *
     * @param array<int,array{exists:bool,value?:mixed}> $observed
     */
    public function seal(string $id, array $observed): void
    {
        $this->withLock($id, function (string $dir) use ($id, $observed): void {
            $data = $this->readAt($dir, $id);
            if (!in_array($data['status'], ['prepared', 'writing'], true) || count($observed) !== count($data['targets'])) {
                throw new \RuntimeException('The targeted backup is not ready to seal.');
            }
            foreach ($data['targets'] as $index => $target) {
                if (!isset($observed[$index]) || !$this->validState($observed[$index]) || $observed[$index] !== $target['after']) {
                    throw new \RuntimeException('The changed option state is uncertain and requires review.');
                }
            }
            $data['status'] = 'sealed';
            $this->write($dir, $id, $data);
        });
    }

    /** Record the outcome only after the caller has verified the atomic restore. */
    public function markRestored(string $id): void
    {
        $this->withLock($id, function (string $dir) use ($id): void {
            $data = $this->readAt($dir, $id);
            if (!in_array($data['status'], ['restoring', 'restore_writing', 'cleanup_pending', 'cleanup_writing'], true)) {
                throw new \RuntimeException('The targeted backup is not being restored.');
            }
            $data['status'] = 'restored';
            $this->write($dir, $id, $data);
        });
        $this->releaseRestorePin($id);
    }

    /** Complete a remote-only restore recovery only after an independently verified positive SQL marker. */
    public function markRestoreCommittedByProjection(string $id, string $jobId, string $intentDigest, callable $proof): void
    {
        $binding = ['id' => $jobId, 'intent_digest' => $intentDigest];
        if (!$this->validWriteJob($binding)) { throw new \InvalidArgumentException('The restore recovery binding is invalid.'); }
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id): void {
            if (!$pins->hasPin($id, $id)) { throw new \RuntimeException('The guarded restore pin is unavailable.'); }
        });
        $this->withLock($id, function (string $dir) use ($id, $binding, $proof): void {
            $data = $this->readAt($dir, $id);
            if (($data['status'] ?? '') !== 'sealed' || ($data['restore_job'] ?? null) !== $binding || $proof() !== true) {
                throw new \RuntimeException('The restore recovery commit could not be positively verified.');
            }
            $data['status'] = 'restored';
            $this->write($dir, $id, $data);
        });
        $this->releaseRestorePin($id);
    }

    /** @param array<string,mixed> $session */
    public function beginRestore(string $id, string $requestId, array $session): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $requestId, $session): void {
            $this->requireNotReservedForRemoteTombstone($id);
            $pins->pin($id, $id, 'restore');
            $this->beginPhase($id, 'sealed', 'restore_writing', $requestId, $session);
        });
    }

    public function confirmRestore(string $id): void
    {
        $this->transition($id, 'restore_writing', 'restoring');
    }

    public function cancelRestore(string $id): void
    {
        $this->withLock($id, function (string $dir) use ($id): void {
            $data = $this->readAt($dir, $id);
            if (!in_array($data['status'], ['restore_writing', 'restoring'], true)) {
                throw new \RuntimeException('The targeted backup state has changed.');
            }
            $data['status'] = 'sealed';
            $this->write($dir, $id, $data);
        });
        $this->releaseRestorePin($id);
    }

    /** @param array<string,mixed> $session */
    public function beginCleanup(string $id, string $requestId, array $session): void
    {
        $this->beginPhase($id, 'restoring', 'cleanup_writing', $requestId, $session);
    }

    public function confirmCleanup(string $id): void
    {
        $this->transition($id, 'cleanup_writing', 'cleanup_pending');
    }

    public function beginWrite(string $id): void
    {
        $this->transition($id, 'prepared', 'writing');
    }

    public function confirmWrite(string $id): void
    {
        $this->transition($id, 'writing', 'prepared');
    }

    public function cancelCleanup(string $id): void
    {
        $this->withLock($id, function (string $dir) use ($id): void {
            $data = $this->readAt($dir, $id);
            if (!in_array($data['status'], ['cleanup_pending', 'cleanup_writing'], true) || !is_string($data['previous_phase_request_id'] ?? null)
                || !is_array($data['previous_phase_writer_session'] ?? null)) {
                throw new \RuntimeException('The targeted backup cleanup state is invalid.');
            }
            $data['status'] = 'restoring';
            $data['phase_request_id'] = $data['previous_phase_request_id'];
            $data['phase_writer_session'] = $data['previous_phase_writer_session'];
            unset($data['previous_phase_request_id'], $data['previous_phase_writer_session']);
            $this->write($dir, $id, $data);
        });
    }

    /** Record a write known not to have been applied. */
    public function abort(string $id): void
    {
        $this->withLock($id, function (string $dir) use ($id): void {
            $data = $this->readAt($dir, $id);
            if (!in_array($data['status'], ['prepared', 'writing'], true)) {
                throw new \RuntimeException('The targeted backup state has changed.');
            }
            $data['status'] = 'aborted';
            $this->write($dir, $id, $data);
        });
    }

    /**
     * Serialize mutation, reconciliation, and restore for this receipt.
     *
     * @param callable():mixed $callback
     * @return mixed
     */
    public function withOperationLock(string $id, callable $callback)
    {
        $dir = $this->directory($id);
        $path = $dir . '/.operation.lock';
        if (is_link($path)) {
            throw new \RuntimeException('The targeted backup operation lock is unsafe.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Coordinates access to a private targeted backup.
        $lock = fopen($path, 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            throw new \RuntimeException('The targeted backup operation is busy.');
        }
        try {
            return $callback();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @return array<string,mixed> */
    public function read(string $id): array
    {
        return $this->readAt($this->directory($id), $id);
    }

    /** Inspect a bounded authenticated receipt without installing it. @return array<string,mixed> */
    public function inspectReceipt(string $id, string $receipt): array
    {
        if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1
            || $receipt === '' || strlen($receipt) > self::MAX_BYTES) {
            throw new \InvalidArgumentException('The targeted backup receipt is invalid.');
        }
        return $this->decodeReceipt($id, $receipt);
    }

    /** Pin the scheme to this blog's installation URL even when cron runs without TLS. */
    public static function wordpressSiteUrl(): string
    {
        $configured = function_exists('get_option') ? get_option('siteurl') : '';
        if (is_string($configured) && preg_match('#^(https?)://#i', $configured, $match)) {
            return (string) site_url('/', strtolower($match[1]));
        }
        return (string) site_url('/');
    }

    /** An opaque site identifier; neither the URL nor the site key is exposed. */
    public function siteIdentity(): string
    {
        $source = ($this->siteSource)();
        if (!is_string($source) || trim($source) === '') {
            throw new \RuntimeException('The targeted backup site identity is unavailable.');
        }
        return hash_hmac('sha256', 'targeted-options-site|' . trim($source), $this->key);
    }

    /** @return array{site:string,generation:int,sha256:string,receipt:string,fence:?array} */
    public function exportReceipt(string $id): array
    {
        $result = [];
        $this->withOperationLock($id, function () use ($id, &$result): void {
            $this->withLock($id, function (string $dir) use ($id, &$result): void {
                $data = $this->readAt($dir, $id);
                $path = $dir . '/options.receipt';
                $bytes = !is_link($path) ? file_get_contents($path) : false;
                if (!is_string($bytes) || strlen($bytes) > self::MAX_BYTES) {
                    throw new \RuntimeException('The targeted backup receipt cannot be exported.');
                }
                $result = ['site' => $data['site'], 'generation' => $data['generation'], 'sha256' => hash('sha256', $bytes), 'receipt' => $bytes, 'fence' => $data['fence'] ?? null];
            });
        });
        return $result;
    }

    /**
     * Install an authenticated remote receipt only when no different local copy exists.
     * The caller must obtain the generation and hash from an authenticated catalog,
     * hold the site mutation fence for this entire call, and reject a receipt whose
     * bound fence lineage or epoch does not match. This method is not wired to a
     * remote restore workflow until those checks are implemented.
     */
    public function importReceipt(string $id, int $generation, string $expectedHash, string $receipt): void
    {
        if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1 || $generation < 1
            || preg_match('/^[a-f0-9]{64}$/D', $expectedHash) !== 1 || $receipt === '' || strlen($receipt) > self::MAX_BYTES
            || !hash_equals($expectedHash, hash('sha256', $receipt))) {
            throw new \InvalidArgumentException('The remote targeted receipt descriptor is invalid.');
        }
        $data = $this->decodeReceipt($id, $receipt);
        if ($data['generation'] !== $generation) {
            throw new \RuntimeException('The remote targeted receipt generation does not match.');
        }
        $root = $this->root(true);
        $directory = $root . '/' . $id;
        if (is_link($directory) || (!is_dir($directory) && !@mkdir($directory, 0700) && !is_dir($directory)) || is_link($directory)) {
            throw new \RuntimeException('The targeted backup directory could not be prepared.');
        }
        $this->syncDirectory($root);
        $operationId = bin2hex(random_bytes(16));
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $operationId): void {
            $this->requireNotReservedForRemoteTombstone($id);
            $pins->pin($id, $operationId, 'remote_restore');
        });
        try {
        $this->withOperationLock($id, function () use ($id, $receipt): void {
            $this->withLock($id, function (string $dir) use ($id, $receipt): void {
                if (file_exists($dir . '/remote-tombstone.lease') || is_link($dir . '/remote-tombstone.lease')) {
                    throw new \RuntimeException('The receipt is reserved for remote deletion.');
                }
                $path = $dir . '/options.receipt';
                if (is_link($path)) {
                    throw new \RuntimeException('The targeted backup receipt path is unsafe.');
                }
                if (is_file($path)) {
                    $this->readAt($dir, $id);
                    $existing = file_get_contents($path);
                    if (!is_string($existing) || !hash_equals(hash('sha256', $existing), hash('sha256', $receipt))) {
                        throw new \RuntimeException('A different local targeted receipt already exists.');
                    }
                    $this->syncDirectory($dir);
                    return;
                }
                $this->persistReceipt($dir, $receipt);
            });
        });
        if ($this->index !== null) { $this->index->register($id); }
        } finally {
            $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $operationId): void {
                $pins->release($id, $operationId);
            });
        }
    }

    private function releaseRestorePin(string $id): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id): void {
            if (!$pins->hasPin($id, $id)) {
                throw new \RuntimeException('The targeted restore pin is unavailable.');
            }
            $pins->release($id, $id);
        });
    }

    /** Pin before a remote-backed restore; release only after its terminal generation is verified remotely. */
    public function pinRemoteRestoreSync(string $id): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $operation = substr(hash('sha256', 'shieldx-remote-restore-sync:' . $id), 0, 32);
        $registry->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $operation): void {
            $this->requireNotReservedForRemoteTombstone($id);
            $pins->pin($id, $operation, 'remote_upload');
        });
    }

    /** Called after remote readback and catalog verification, never on a failed transfer. */
    public function releaseRemoteRestoreSync(string $id): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $operation = substr(hash('sha256', 'shieldx-remote-restore-sync:' . $id), 0, 32);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $operation): void {
            if ($pins->hasPin($id, $operation)) { $pins->release($id, $operation); }
        });
    }

    public function hasRemoteRestoreSyncPin(string $id): bool
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $operation = substr(hash('sha256', 'shieldx-remote-restore-sync:' . $id), 0, 32);
        return $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id, $operation): bool {
            return $pins->hasPin($id, $operation);
        });
    }

    /**
     * Returns only public catalog metadata, never stored option values.
     *
     * @return array<int,array<string,mixed>>
     */
    public function catalog(?string $before = null, int $limit = 50): array
    {
        if ($before !== null && preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $before) !== 1) {
            throw new \InvalidArgumentException('The targeted backup catalog cursor is invalid.');
        }
        $limit = max(1, min(100, $limit));
        $root = $this->root(false);
        if ($root === '' && $this->index === null) {
            return [];
        }
        $result = [];
        if ($this->index !== null) {
            $items = $this->index->page($before, $limit);
        } else {
            // Standalone fixtures use a private temporary directory without WordPress.
            $items = [];
            foreach (new \DirectoryIterator($root) as $entry) {
                $id = $entry->getFilename();
                if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $id) !== 1 || ($before !== null && strcmp($id, $before) >= 0)) {
                    continue;
                }
                $items[] = $id;
                rsort($items, SORT_STRING);
                if (count($items) > $limit) { array_pop($items); }
            }
        }
        foreach ($items as $id) {
            try {
                $data = $this->read($id);
                $result[] = [
                    'restore_id' => $id,
                    'reason' => $data['reason'],
                    'created_at' => $data['created_at'],
                    'status' => $data['status'] === 'sealed' && isset($data['restore_job']) ? 'restore_prepared' : $data['status'],
                    'local_rate' => self::isLocalRateReceipt($data),
                    'remote_sequence' => (isset($data['remote_owner']) || isset($data['redo_for'])) && $this->remoteControllerReceiptId($id) !== '',
                    'remote_owned' => (isset($data['remote_owner']) || isset($data['redo_for'])) && $this->remoteOwnerForDisplay($id),
                    'targets' => array_map(static function (array $target): array {
                        return ['option' => $target['option'], 'path' => $target['path']];
                    }, $data['targets']),
                ];
            } catch (\Throwable $error) {
                $result[] = ['restore_id' => $id, 'status' => 'unavailable'];
            }
        }
        return $result;
    }

    /** @param array<string,mixed> $receipt */
    public static function isLocalRateReceipt(array $receipt): bool
    {
        return !isset($receipt['fence']) && !isset($receipt['write_job']) && !isset($receipt['redo_for'])
            && !isset($receipt['remote_owner']) && !empty($receipt['targets'][0]['writer_session']);
    }

    /** @param array<int,array<string,mixed>> $targets */
    private function validateTargets(array $targets): void
    {
        $paths = [];
        foreach ($targets as $target) {
            if (!is_array($target) || !is_string($target['option'] ?? null)
                || preg_match('/^shieldx_[a-z0-9_]{1,100}$/', $target['option']) !== 1
                || !isset($target['path']) || !is_array($target['path']) || $target['path'] === [] || count($target['path']) > 16
                || !isset($target['before'], $target['after']) || !$this->validState($target['before']) || !$this->validState($target['after'])
                || $target['before'] === $target['after']) {
                throw new \InvalidArgumentException('A targeted option field is invalid.');
            }
            foreach ($target['path'] as $part) {
                if (!is_string($part) || preg_match('/^[a-zA-Z0-9_-]{1,128}$/', $part) !== 1) {
                    throw new \InvalidArgumentException('A targeted option field path is invalid.');
                }
            }
            foreach ($paths as $previous) {
                if ($previous['option'] !== $target['option']) {
                    continue;
                }
                $common = min(count($previous['path']), count($target['path']));
                if (array_slice($previous['path'], 0, $common) === array_slice($target['path'], 0, $common)) {
                    throw new \InvalidArgumentException('Targeted option fields overlap.');
                }
            }
            $paths[] = ['option' => $target['option'], 'path' => array_values($target['path'])];
        }
    }

    /** @param mixed $state */
    private function validState($state): bool
    {
        if (!is_array($state) || !isset($state['exists']) || !is_bool($state['exists'])) {
            return false;
        }
        if (!$state['exists']) {
            return count($state) === 1;
        }
        return count($state) === 2 && array_key_exists('value', $state) && $this->validValue($state['value'], 0);
    }

    /** @param mixed $value */
    private function validValue($value, int $depth): bool
    {
        if ($depth > 16 || is_object($value) || is_resource($value)) {
            return false;
        }
        if (is_array($value)) {
            foreach ($value as $item) {
                if (!$this->validValue($item, $depth + 1)) {
                    return false;
                }
            }
        }
        return true;
    }

    private function root(bool $create): string
    {
        PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        if (($this->isMultisite)()) {
            throw new \RuntimeException('Targeted option backups are not available on multisite installations.');
        }
        $base = $this->storage->baseDir();
        $root = $base . '/restore-points/targeted-options';
        if (is_link($base) || is_link($base . '/restore-points') || is_link($root) || !is_dir($base . '/restore-points')) {
            throw new \RuntimeException('Private restore point storage is unavailable.');
        }
        if (!is_dir($root) && $create) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Creates a private directory inside existing protected storage.
            if (!@mkdir($root, 0700) && !is_dir($root)) {
                throw new \RuntimeException('Targeted backup storage could not be created.');
            }
        }
        if ($create) {
            $this->syncDirectory($base . '/restore-points');
        }
        return is_dir($root) && !is_link($root) ? $root : '';
    }

    private function directory(string $id): string
    {
        if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $id) !== 1) {
            throw new \InvalidArgumentException('The targeted backup identifier is invalid.');
        }
        $root = $this->root(false);
        $dir = $root . '/' . $id;
        if ($root === '' || is_link($dir) || !is_dir($dir)) {
            throw new \RuntimeException('The targeted backup is unavailable.');
        }
        return $dir;
    }

    /** @return array<string,mixed> */
    private function readAt(string $dir, string $id): array
    {
        $path = $dir . '/options.receipt';
        $size = is_file($path) && !is_link($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > self::MAX_BYTES) {
            throw new \RuntimeException('The targeted backup receipt is unavailable.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads one bounded private encrypted receipt.
        $stored = file_get_contents($path);
        if (!is_string($stored)) {
            throw new \RuntimeException('The targeted backup receipt is unavailable.');
        }
        return $this->decodeReceipt($id, $stored);
    }

    /** @return array<string,mixed> */
    private function decodeReceipt(string $id, string $stored): array
    {
        $plain = is_string($stored) ? CryptoBox::reveal($stored, $this->key, 'targeted-options/' . $id) : '';
        $data = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($data) || ($data['format'] ?? '') !== self::FORMAT || ($data['restore_id'] ?? '') !== $id
            || !is_string($data['site'] ?? null) || !hash_equals($this->siteIdentity(), $data['site'])
            || !is_int($data['generation'] ?? null) || $data['generation'] < 1
            || (array_key_exists('fence', $data) && !$this->validFence($data['fence']))
            || (array_key_exists('write_job', $data) && (!isset($data['fence']) || !$this->validWriteJob($data['write_job'])))
            || (array_key_exists('restore_job', $data) && (!isset($data['fence']) || !$this->validWriteJob($data['restore_job'])))
            || (array_key_exists('restore_redo', $data) && (!isset($data['restore_job']) || !$this->validRedoBinding($data['restore_redo'], 'id')))
            || (array_key_exists('aborted_redo', $data) && !$this->validRedoBinding($data['aborted_redo'], 'id'))
            || (array_key_exists('redo_for', $data) && (!isset($data['fence']) || !$this->validRedoBinding($data['redo_for'], 'restore_id')))
            || (array_key_exists('remote_owner', $data) && (!is_int($data['remote_owner']) || $data['remote_owner'] < 1 || !isset($data['write_job'])))
            || (array_key_exists('remote_folder', $data) && (!is_string($data['remote_folder'])
                || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $data['remote_folder']) !== 1 || !isset($data['remote_owner'])))
            || !in_array(($data['status'] ?? ''), ['prepared', 'writing', 'sealed', 'restore_writing', 'restoring', 'cleanup_writing', 'cleanup_pending', 'restored', 'aborted'], true)
            || !is_string($data['reason'] ?? null) || !is_string($data['created_at'] ?? null)
            || !isset($data['targets']) || !is_array($data['targets']) || $data['targets'] === []) {
            throw new \RuntimeException('The targeted backup failed authentication or validation.');
        }
        $this->validateTargets($data['targets']);
        return $data;
    }

    /** @param mixed $fence */
    private function validFence($fence): bool
    {
        return is_array($fence) && count($fence) === 2 && is_string($fence['lineage'] ?? null)
            && preg_match('/^[a-f0-9]{64}$/D', $fence['lineage']) === 1
            && is_int($fence['epoch'] ?? null) && $fence['epoch'] > 0;
    }

    /** @param mixed $binding */
    private function validWriteJob($binding): bool
    {
        return is_array($binding) && count($binding) === 2
            && is_string($binding['id'] ?? null) && preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $binding['id']) === 1
            && is_string($binding['intent_digest'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $binding['intent_digest']) === 1;
    }

    /** @param mixed $binding */
    private function validRedoBinding($binding, string $receiptField): bool
    {
        return is_array($binding) && count($binding) === 3 && is_string($binding[$receiptField] ?? null)
            && preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $binding[$receiptField]) === 1
            && $this->validWriteJob(['id' => $binding['job_id'] ?? null, 'intent_digest' => $binding['intent_digest'] ?? null]);
    }

    /** @param array<string,mixed> $data */
    private function write(string $dir, string $id, array $data): void
    {
        if (file_exists($dir . '/remote-tombstone.lease') || is_link($dir . '/remote-tombstone.lease')) {
            throw new \RuntimeException('The receipt is reserved for remote deletion.');
        }
        if (!is_int($data['generation'] ?? null) || $data['generation'] < 0 || $data['generation'] === PHP_INT_MAX
            || !is_string($data['site'] ?? null) || !hash_equals($this->siteIdentity(), $data['site'])) {
            throw new \RuntimeException('The targeted backup identity or generation is invalid.');
        }
        $data['generation']++;
        $stored = CryptoBox::protect(serialize($data), $this->key, 'targeted-options/' . $id);
        if ($stored === '' || strlen($stored) > self::MAX_BYTES) {
            throw new \RuntimeException('The targeted backup could not be encrypted.');
        }
        $this->persistReceipt($dir, $stored);
    }

    private function persistReceipt(string $dir, string $stored): void
    {
        if (!BackupSync::available()) {
            throw new \RuntimeException('Durable targeted backup storage is unavailable.');
        }
        $temp = $dir . '/.receipt-' . bin2hex(random_bytes(16)) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Writes only encrypted private recovery metadata.
        $handle = @fopen($temp, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The targeted backup could not be written.');
        }
        try {
            if (!@chmod($temp, 0600) || fwrite($handle, $stored) !== strlen($stored) || !fflush($handle) || !BackupSync::sync($handle)) {
                throw new \RuntimeException('The targeted backup could not be durably written.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($temp);
            throw $error;
        }
        fclose($handle);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publishes a private encrypted receipt atomically.
        if (!rename($temp, $dir . '/options.receipt')) {
            @unlink($temp);
            throw new \RuntimeException('The targeted backup could not be committed.');
        }
        $this->syncDirectory($dir);
    }

    /** A separate nonblocking lock spans each remote poll and every controller change. */
    private function remoteControllerLock(string $id, callable $operation)
    {
        $dir = $this->directory($id);
        $path = $dir . '/.remote-controller.lock';
        if (is_link($path)) { throw new \RuntimeException('The remote controller lock is unsafe.'); }
        $lock = @fopen($path, 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The remote backup job is busy; retry after its current step finishes.');
        }
        try { return $operation($dir); }
        finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** @return array<string,mixed> */
    private function readRemoteController(string $dir, string $id): array
    {
        $path = $dir . '/remote-controller';
        if (is_link($path) || !is_file($path) || filesize($path) > 65536) { throw new \RuntimeException('The remote controller record is unavailable.'); }
        $stored = @file_get_contents($path);
        $plain = is_string($stored) ? CryptoBox::reveal($stored, $this->key, 'targeted-controller/' . $id) : '';
        $state = is_string($plain) && $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        $receipt = $this->read($id);
        if (!is_array($state) || ($state['format'] ?? null) !== 'shieldx-remote-controller-v1' || ($state['id'] ?? null) !== $id
            || ($state['site'] ?? null) !== $this->siteIdentity() || !is_int($state['owner'] ?? null) || $state['owner'] < 1
            || !is_int($state['controller'] ?? null) || $state['controller'] < 1 || ($receipt['remote_owner'] ?? null) !== $state['owner']
            || ($state['fence'] ?? null) !== ($receipt['fence'] ?? null) || ($state['write_job'] ?? null) !== ($receipt['write_job'] ?? null)
            || !is_array($state['events'] ?? null) || count($state['events']) > 100) {
            throw new \RuntimeException('The remote controller record failed authentication.');
        }
        $controller = $state['owner'];
        foreach ($state['events'] as $event) {
            if (!is_array($event) || ($event['from'] ?? null) !== $controller || !is_int($event['to'] ?? null)
                || $event['to'] < 1 || !is_string($event['at'] ?? null)) { throw new \RuntimeException('The remote controller audit is invalid.'); }
            $controller = $event['to'];
        }
        if ($controller !== $state['controller']) { throw new \RuntimeException('The remote controller audit is invalid.'); }
        return $state;
    }

    /** @param array<string,mixed> $state */
    private function writeRemoteController(string $dir, string $id, array $state): void
    {
        $stored = CryptoBox::protect(serialize($state), $this->key, 'targeted-controller/' . $id);
        if ($stored === '' || strlen($stored) > 65536 || !BackupSync::available()) { throw new \RuntimeException('The remote controller record cannot be secured.'); }
        $path = $dir . '/remote-controller';
        $temp = $dir . '/.controller-' . bin2hex(random_bytes(16)) . '.tmp';
        if (is_link($path)) { throw new \RuntimeException('The remote controller path is unsafe.'); }
        $handle = @fopen($temp, 'x+b');
        if (!is_resource($handle)) { throw new \RuntimeException('The remote controller record cannot be written.'); }
        try {
            if (!chmod($temp, 0600) || fwrite($handle, $stored) !== strlen($stored) || !fflush($handle) || !BackupSync::sync($handle)) {
                throw new \RuntimeException('The remote controller record cannot be written durably.');
            }
        } catch (\Throwable $error) { fclose($handle); @unlink($temp); throw $error; }
        fclose($handle);
        if (!rename($temp, $path)) { @unlink($temp); throw new \RuntimeException('The remote controller record cannot be committed.'); }
        $this->syncDirectory($dir);
    }

    private function syncDirectory(string $directory): void
    {
        if (!BackupSync::available() || is_link($directory)) {
            throw new \RuntimeException('Durable targeted backup storage is unavailable.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Syncs private directory metadata after publication.
        $handle = @fopen($directory, 'r');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The targeted backup directory cannot be synchronized.');
        }
        try {
            if (!BackupSync::sync($handle)) {
                throw new \RuntimeException('The targeted backup directory cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }

    private function transition(string $id, string $expected, string $next): void
    {
        $this->withLock($id, function (string $dir) use ($id, $expected, $next): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== $expected) {
                throw new \RuntimeException('The targeted backup state has changed.');
            }
            $data['status'] = $next;
            $this->write($dir, $id, $data);
        });
    }

    /** @param array<string,mixed> $session */
    private function beginPhase(string $id, string $expected, string $next, string $requestId, array $session): void
    {
        if (preg_match('/^[a-f0-9]{32}$/', $requestId) !== 1) {
            throw new \InvalidArgumentException('The targeted backup request identity is invalid.');
        }
        $this->withLock($id, function (string $dir) use ($id, $expected, $next, $requestId, $session): void {
            $data = $this->readAt($dir, $id);
            if ($data['status'] !== $expected) {
                throw new \RuntimeException('The targeted backup state has changed.');
            }
            if ($next === 'cleanup_writing') {
                $data['previous_phase_request_id'] = $data['phase_request_id'] ?? '';
                $data['previous_phase_writer_session'] = $data['phase_writer_session'] ?? [];
            }
            $data['status'] = $next;
            $data['phase_request_id'] = $requestId;
            $data['phase_writer_session'] = $session;
            $this->write($dir, $id, $data);
        });
    }

    /** @param callable(string):void $callback */
    private function withLock(string $id, callable $callback): void
    {
        $dir = $this->directory($id);
        $lockPath = $dir . '/.receipt.lock';
        if (is_link($lockPath)) {
            throw new \RuntimeException('The targeted backup lock is unsafe.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Serializes changes to a private receipt.
        $lock = fopen($lockPath, 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            throw new \RuntimeException('The targeted backup is busy.');
        }
        try {
            $callback($dir);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
