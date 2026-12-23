<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Remote backup jobs use local advisory locks and atomically persist private receipts and spooled data between requests.

/** Development-only remote receipt transport. No production entry point invokes this class. */
final class ExperimentalTargetedDrive
{
    private const MAX_BYTES = 4194304;
    private const FORMAT = 'shieldx-targeted-drive-v1';
    private $storage;
    private $journal;
    private $catalog;
    private $fence;
    private $drive;
    private $key;
    private $folder;
    private $quarantine;
    private $jobs;

    /** $drive implements the bounded GoogleDriveClient methods. */
    public function __construct(FileStorage $storage, TargetedOptionJournal $journal, TargetedReceiptCatalog $catalog, TargetedMutationFence $fence, $drive, string $key, string $folder, ?callable $quarantine = null, ?GuardedWriteJob $jobs = null)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') || constant('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') !== true
            || $key === '' || !CryptoBox::isAvailable() || !function_exists('fsync')
            || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $folder) !== 1 || !is_object($drive)) {
            throw new \RuntimeException('Experimental targeted Drive storage is unavailable.');
        }
        $this->storage = $storage;
        $this->journal = $journal;
        $this->catalog = $catalog;
        $this->fence = $fence;
        $this->drive = $drive;
        $this->key = $key;
        $this->folder = $folder;
        $this->quarantine = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        $this->jobs = $jobs;
    }

    /** @return array{id:string,status:string} */
    public function startUpload(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
        $current = $this->fence->current();
        return $this->fence->withGuard($current, function () use ($id, $current): array {
            $this->journal->requireNotReservedForRemoteTombstone($id);
            $export = $this->journal->exportReceipt($id);
            if (($export['fence'] ?? null) !== $current) {
                throw new \RuntimeException('The receipt does not belong to the current mutation fence.');
            }
            $receipt = $this->journal->read($id);
            if (($receipt['generation'] ?? null) !== $export['generation']) {
                throw new \RuntimeException('The receipt changed before remote backup.');
            }
            $binding = $this->receiptProofBinding($receipt);
            $jobId = $binding['id'] ?? '';
            $projection = '';
            if ($jobId !== '') {
                if (!is_string($jobId) || $this->jobs === null) { throw new \RuntimeException('The guarded recovery job is unavailable.'); }
                $job = $this->jobs->read($jobId);
                if (($job['receipt_id'] ?? null) !== $id || ($job['fence'] ?? null) !== $current
                    || $binding !== ['id' => $jobId, 'intent_digest' => ($job['intent_digest'] ?? null)]
                    || (($job['phase'] ?? '') === 'restore') !== isset($receipt['restore_job'])) {
                    throw new \RuntimeException('The guarded recovery job does not match the receipt.');
                }
                $projection = $this->jobs->exportRemoteProjection($jobId);
            }
            $manifestData = [
                'format' => self::FORMAT, 'site' => $export['site'], 'id' => $id,
                'generation' => $export['generation'], 'fence' => $current,
                'receipt_sha256' => $export['sha256'], 'receipt' => $export['receipt'],
            ];
            if ($projection !== '') {
                $manifestData['job_id'] = $jobId;
                $manifestData['job_projection'] = $projection;
                $manifestData['job_sha256'] = hash('sha256', $projection);
            }
            $manifest = CryptoBox::protect(serialize($manifestData), $this->key, $this->context($id));
            if ($manifest === '' || strlen($manifest) > self::MAX_BYTES) {
                throw new \RuntimeException('The remote receipt manifest could not be encrypted.');
            }
            $name = $this->manifestName($id, $export['generation'], hash('sha256', $manifest));
            return $this->startUniqueUpload(['type' => 'upload', 'receipt_id' => $id, 'generation' => $export['generation'],
                'fence' => $current, 'receipt_sha256' => $export['sha256'], 'proof_job_id' => $jobId,
                'proof_sha256' => $projection !== '' ? hash('sha256', $projection) : '', 'name' => $name,
                'bytes' => strlen($manifest), 'manifest_sha256' => hash('sha256', $manifest), 'phase' => 'session', 'offset' => 0], $manifest);
        });
        });
    }

    /** Propagate an explicitly confirmed deletion marker; receipt bytes remain retained. */
    public function startTombstone(string $id, bool $confirmed): array
    {
        if (!$confirmed) {
            throw new \InvalidArgumentException('Confirm deletion before propagating a remote tombstone.');
        }
        return ($this->quarantine)(function () use ($id): array {
        $current = $this->fence->current();
        return $this->fence->withGuard($current, function () use ($id, $current): array {
            $export = $this->journal->exportReceipt($id);
            $entry = $this->catalog->find($id);
            if ($export['fence'] !== $current || $export['generation'] === PHP_INT_MAX || $entry === []
                || !empty($entry['tombstone']) || ($entry['generation'] ?? null) !== $export['generation']
                || !in_array($entry['status'] ?? '', ['sealed', 'restored', 'aborted'], true)
                || ($entry['remote']['sha256'] ?? null) !== $export['sha256']
                || ($entry['remote']['bytes'] ?? null) !== strlen($export['receipt'])) {
                throw new \RuntimeException('A terminal receipt with a verified remote copy is required.');
            }
            $generation = $export['generation'] + 1;
            $manifest = CryptoBox::protect(serialize([
                'format' => self::FORMAT, 'site' => $export['site'], 'id' => $id,
                'generation' => $generation, 'fence' => $current, 'tombstone' => true,
                'receipt_generation' => $export['generation'], 'receipt_sha256' => $export['sha256'],
            ]), $this->key, $this->context($id));
            if ($manifest === '' || strlen($manifest) > self::MAX_BYTES) {
                throw new \RuntimeException('The remote tombstone could not be encrypted.');
            }
            $name = $this->manifestName($id, $generation, hash('sha256', $manifest));
            $job = $this->startUniqueUpload(['type' => 'upload', 'tombstone' => true, 'receipt_id' => $id,
                'generation' => $generation, 'receipt_generation' => $export['generation'], 'prior_file_id' => $entry['remote']['file_id'],
                'fence' => $current, 'receipt_sha256' => $export['sha256'], 'name' => $name,
                'bytes' => strlen($manifest), 'manifest_sha256' => hash('sha256', $manifest), 'phase' => 'precheck', 'offset' => 0,
                'list_token' => '', 'list_seen' => [], 'list_latest' => []], $manifest);
            // Hold the pin lock while reserving, so an already pinned consumer wins.
            $registry = new ArchivePinRegistry($this->storage, $this->key);
            $registry->withExclusiveLock(function (ArchivePinRegistry $pins) use ($id, $job, $export, $current): void {
                if ($pins->hasOtherPins($id, $job['id'])) {
                    throw new \RuntimeException('Another operation still requires this targeted receipt.');
                }
                $this->journal->reserveRemoteTombstone($id, $job['id'], $export['generation'], $export['sha256'], $current);
            });
            return $job;
        });
        });
    }

    /** Start a bounded download of the newest authenticated manifest. @return array{id:string,status:string} */
    public function startDownload(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
        $current = $this->fence->current();
        return $this->fence->withGuard($current, function () use ($id, $current): array {
            return $this->startJob(['type' => 'download', 'receipt_id' => $id, 'generation' => 0, 'fence' => $current,
                'bytes' => 1, 'phase' => 'list', 'offset' => 0, 'list_token' => '', 'list_seen' => [], 'list_latest' => []], '');
        });
        });
    }

    /** Stage ciphertext during an active guarded lease; import requires its authenticated owner token. */
    public function startRecoveryDownload(string $id): array
    {
        return ($this->quarantine)(function () use ($id): array {
            if ($this->jobs === null) { throw new \RuntimeException('Guarded recovery jobs are unavailable.'); }
            $snapshot = $this->fence->snapshot();
            if (($snapshot['active_kind'] ?? '') !== 'guarded' || !empty($snapshot['emergency_active'])
                || !is_string($snapshot['active_job_id'] ?? null) || $snapshot['active_job_id'] === '') {
                throw new \RuntimeException('No recoverable guarded lease is active.');
            }
            return $this->startUniqueOwnerRecovery(['type' => 'download', 'owner_recovery' => true, 'owner_job_id' => $snapshot['active_job_id'],
                'receipt_id' => $id, 'generation' => 0,
                'fence' => ['lineage' => $snapshot['lineage'], 'epoch' => $snapshot['epoch']],
                'bytes' => 1, 'phase' => 'list', 'offset' => 0, 'list_token' => '', 'list_seen' => [], 'list_latest' => []]);
        });
    }

    /** Recover the separately uploaded redo receipt under the same authenticated active restore lease. */
    public function startPairedRedoRecoveryDownload(string $originalId): array
    {
        return ($this->quarantine)(function () use ($originalId): array {
            if ($this->jobs === null) { throw new \RuntimeException('Guarded recovery jobs are unavailable.'); }
            $receipt = $this->journal->read($originalId);
            $link = $receipt['restore_redo'] ?? null;
            $jobId = $link['job_id'] ?? '';
            $redoId = $link['id'] ?? '';
            if (!is_string($jobId) || !is_string($redoId) || $jobId === '' || $redoId === '') {
                throw new \RuntimeException('The paired redo recovery is unavailable.');
            }
            $job = $this->jobs->read($jobId);
            GuardedWriteJob::assertRestoreProjectionBinding($job, $receipt);
            return $this->fence->withGuardedOwner($job['fence'], $jobId, $job['token'], function () use ($redoId, $originalId, $jobId, $job): array {
                return $this->startUniqueOwnerRecovery(['type' => 'download', 'owner_recovery' => true, 'owner_redo' => true,
                    'owner_job_id' => $jobId, 'original_id' => $originalId, 'receipt_id' => $redoId,
                    'generation' => 0, 'fence' => $job['fence'], 'bytes' => 1, 'phase' => 'list', 'offset' => 0,
                    'list_token' => '', 'list_seen' => [], 'list_latest' => []]);
            });
        });
    }

    /** Recover one missing authenticated ancestor while the active redo's lease remains held. */
    public function startAncestorRecoveryDownload(string $activeId): array
    {
        return ($this->quarantine)(function () use ($activeId): array {
            if ($this->jobs === null) { throw new \RuntimeException('Guarded recovery jobs are unavailable.'); }
            $active = $this->journal->read($activeId);
            $jobId = $active['restore_job']['id'] ?? '';
            if (!is_string($jobId) || $jobId === '') { throw new \RuntimeException('The active redo recovery job is unavailable.'); }
            $job = $this->jobs->read($jobId);
            GuardedWriteJob::assertRestoreProjectionBinding($job, $active);
            return $this->fence->withGuardedOwner($job['fence'], $jobId, $job['token'], function () use ($activeId, $jobId, $job): array {
                $missing = $this->journal->missingRemoteAncestor($activeId);
                if ($missing === []) { return ['id' => '', 'status' => 'completed']; }
                return $this->startUniqueOwnerRecovery(['type' => 'download', 'owner_recovery' => true, 'owner_ancestor' => true,
                    'owner_job_id' => $jobId, 'original_id' => $activeId, 'child_id' => $missing['child_id'],
                    'receipt_id' => $missing['ancestor_id'], 'generation' => 0, 'fence' => $job['fence'],
                    'bytes' => 1, 'phase' => 'list', 'offset' => 0, 'list_token' => '', 'list_seen' => [], 'list_latest' => []]);
            });
        });
    }

    /** Discover one page of authenticated names; callers must not present entries as restorable before download verification. */
    public function discover(string $pageToken = ''): array
    {
        $result = $this->drive->listExperimentalTargetedManifests($this->folder, '', $pageToken);
        if (empty($result['ok']) || !is_array($result['files'] ?? null) || count($result['files']) > 100
            || ($pageToken !== '' && ($result['next_page_token'] ?? '') === $pageToken)
            || !is_string($result['next_page_token'] ?? null) || strlen($result['next_page_token']) > 2048
            || preg_match('/[\x00-\x1f\x7f]/', $result['next_page_token'])) {
            throw new \RuntimeException('The remote receipt discovery page is unavailable.');
        }
        $items = [];
        foreach ($result['files'] as $file) {
            if (!is_array($file) || !is_string($file['name'] ?? null) || !is_string($file['id'] ?? null)
                || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $file['id']) !== 1 || !is_int($file['size'] ?? null)
                || $file['size'] < 1 || $file['size'] > self::MAX_BYTES) {
                throw new \RuntimeException('The remote receipt discovery page contains invalid metadata.');
            }
            if (preg_match('/^t-(target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32})-([1-9][0-9]{0,18})-([a-f0-9]{32})-[a-f0-9]{32}$/D', $file['name'], $match) !== 1) {
                continue;
            }
            $generation = (int) $match[2];
            if ((string) $generation !== $match[2] || !hash_equals($this->manifestName($match[1], $generation, $match[3]), $file['name'])) {
                continue;
            }
            $items[] = ['restore_id' => $match[1], 'generation' => $generation, 'file_id' => $file['id'], 'verification_required' => true];
        }
        return ['items' => $items, 'next_page_token' => $result['next_page_token']];
    }

    /** Perform one network transfer or status probe; restart safely after interruption. @return array{id:string,status:string,offset:int} */
    public function step(string $jobId): array
    {
        return ($this->quarantine)(function () use ($jobId): array {
        return $this->withJob($jobId, function (string $dir, array $state) use ($jobId): array {
            if (!empty($state['owner_recovery'])) {
                if ($state['phase'] === 'done') {
                    $this->releaseJobPin($state['receipt_id'], $jobId);
                    return ['id' => $jobId, 'status' => 'completed', 'offset' => $state['bytes']];
                }
                $this->requireJobPin($state['receipt_id'], $jobId);
                if (in_array($state['phase'], ['list', 'recheck'], true)) {
                    $this->advanceOwnerListing($state);
                } elseif ($state['phase'] === 'download') {
                    $this->readRange($dir, $state);
                    if ($state['offset'] === $state['bytes']) {
                        $state['phase'] = 'recheck';
                        $state['list_token'] = '';
                        $state['list_seen'] = [];
                        $state['list_latest'] = [];
                    }
                } elseif (!empty($state['owner_ancestor'])) { $this->ownerAncestorRecoveryStep($dir, $state); }
                elseif (!empty($state['owner_redo'])) { $this->ownerRedoRecoveryStep($dir, $state); }
                else { $this->ownerRecoveryStep($dir, $state); }
                $this->saveState($dir, $jobId, $state);
                if ($state['phase'] === 'done') { $this->releaseJobPin($state['receipt_id'], $jobId); }
                return ['id' => $jobId, 'status' => $state['phase'] === 'done' ? 'completed' : 'running', 'offset' => $state['offset']];
            }
            return $this->fence->withGuard($state['fence'], function () use ($dir, $state, $jobId): array {
                if (!empty($state['tombstone'])) {
                    $this->journal->requireRemoteTombstone($state['receipt_id'], $jobId, $state['receipt_generation'], $state['receipt_sha256'], $state['fence']);
                    $this->requireNoOtherPins($state['receipt_id'], $jobId);
                }
                if ($state['phase'] === 'done') {
                    if ($state['type'] === 'upload') {
                        if (!empty($state['tombstone'])) {
                            $entry = $this->catalog->find($state['receipt_id']);
                            if (empty($entry['tombstone']) || ($entry['generation'] ?? null) !== $state['generation']
                                || ($entry['remote_tombstone'] ?? null) !== ($state['file_id'] ?? null)) {
                                throw new \RuntimeException('The verified remote tombstone is unavailable.');
                            }
                        } else {
                            $this->assertUploadedGeneration($state);
                        }
                    }
                    $this->releaseJobPin($state['receipt_id'], $jobId);
                    return ['id' => $jobId, 'status' => 'completed', 'offset' => $state['bytes']];
                }
                $this->requireJobPin($state['receipt_id'], $jobId);
                if ($state['type'] === 'upload') {
                    if (empty($state['tombstone'])) {
                        $this->journal->requireNotReservedForRemoteTombstone($state['receipt_id']);
                    }
                    $export = $this->journal->exportReceipt($state['receipt_id']);
                    if ($export['generation'] !== ($state['receipt_generation'] ?? $state['generation']) || $export['fence'] !== $state['fence']
                        || !hash_equals($state['receipt_sha256'], $export['sha256'])) {
                        throw new \RuntimeException('The local receipt changed during upload.');
                    }
                    $this->uploadStep($dir, $jobId, $state);
                } elseif (in_array($state['phase'], ['list', 'recheck'], true)) {
                    $this->advanceOwnerListing($state);
                } elseif ($state['phase'] === 'download') {
                    $this->readRange($dir, $state);
                    if ($state['offset'] === $state['bytes']) {
                        $state['phase'] = 'recheck';
                        $state['list_token'] = '';
                        $state['list_seen'] = [];
                        $state['list_latest'] = [];
                    }
                } else {
                    $this->downloadStep($dir, $jobId, $state);
                }
                $this->saveState($dir, $jobId, $state);
                if ($state['phase'] === 'done') {
                    $this->releaseJobPin($state['receipt_id'], $jobId);
                }
                return ['id' => $jobId, 'status' => $state['phase'] === 'done' ? 'completed' : 'running', 'offset' => $state['offset']];
            });
        });
        });
    }

    /** Read one provider page per step, then independently recheck the selected generation before import. */
    private function advanceOwnerListing(array &$state): void
    {
        if (!is_string($state['list_token'] ?? null) || !is_array($state['list_seen'] ?? null) || !is_array($state['list_latest'] ?? null)
            || count($state['list_seen']) > 512) { throw new \RuntimeException('The remote listing checkpoint is invalid.'); }
        $result = $this->drive->listExperimentalTargetedManifests($this->folder, $state['receipt_id'], $state['list_token']);
        if (empty($result['ok']) || !is_array($result['files'] ?? null) || count($result['files']) > 100
            || !is_string($result['next_page_token'] ?? null) || strlen($result['next_page_token']) > 2048
            || preg_match('/[\x00-\x1f\x7f]/', $result['next_page_token'])) {
            throw new \RuntimeException('The remote manifest listing is unavailable.');
        }
        $latest = $state['list_latest'];
        foreach ($result['files'] as $file) {
            if (!is_array($file) || !is_string($file['name'] ?? null) || !is_string($file['id'] ?? null)
                || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $file['id']) !== 1 || !is_int($file['size'] ?? null)
                || $file['size'] < 1 || $file['size'] > self::MAX_BYTES) { throw new \RuntimeException('The remote listing contains invalid metadata.'); }
            $prefix = 't-' . $state['receipt_id'] . '-';
            if (strpos($file['name'], $prefix) !== 0 || preg_match('/^([1-9][0-9]{0,18})-([a-f0-9]{32})-([a-f0-9]{32})$/D', substr($file['name'], strlen($prefix)), $match) !== 1) { continue; }
            $generation = (int) $match[1];
            if ((string) $generation !== $match[1] || !hash_equals($this->manifestName($state['receipt_id'], $generation, $match[2]), $file['name'])) { continue; }
            if ($latest !== [] && $generation === $latest['generation'] && ($latest['name'] !== $file['name'] || $latest['id'] !== $file['id'])) {
                throw new \RuntimeException('Conflicting remote receipt generations exist.');
            }
            if ($latest === [] || $generation > $latest['generation']) {
                $latest = ['id' => $file['id'], 'name' => $file['name'], 'size' => $file['size'], 'generation' => $generation];
            }
        }
        $state['list_latest'] = $latest;
        $next = $result['next_page_token'];
        if ($next !== '') {
            $tokenHash = hash('sha256', $next);
            if (isset($state['list_seen'][$tokenHash]) || count($state['list_seen']) >= 512) { throw new \RuntimeException('The remote listing is cyclic or too large.'); }
            $state['list_seen'][$tokenHash] = true;
            $state['list_token'] = $next;
            return;
        }
        if ($latest === []) { throw new \RuntimeException('No authenticated remote receipt was found.'); }
        if ($state['phase'] === 'precheck') {
            if ($latest['generation'] !== $state['receipt_generation'] || $latest['id'] !== $state['prior_file_id']) {
                throw new \RuntimeException('The prior remote copy is missing or changed.');
            }
            $state['phase'] = 'session';
        } elseif ($state['phase'] === 'list') {
            $local = $this->catalog->find($state['receipt_id']);
            if ($local !== [] && (!empty($local['tombstone']) || $local['generation'] > $latest['generation'])) {
                throw new \RuntimeException('The remote receipt is older than local catalog state.');
            }
            $state['generation'] = $latest['generation'];
            $state['file_id'] = $latest['id'];
            $state['name'] = $latest['name'];
            $state['bytes'] = $latest['size'];
            $state['offset'] = 0;
            $state['phase'] = 'download';
        } else {
            if ($latest['generation'] !== $state['generation'] || $latest['id'] !== $state['file_id'] || $latest['name'] !== $state['name']) {
                throw new \RuntimeException('A newer remote receipt exists.');
            }
            $state['phase'] = ($state['type'] ?? '') === 'upload' ? 'publish' : 'import';
        }
        $state['list_token'] = '';
        $state['list_seen'] = [];
        $state['list_latest'] = [];
    }

    /** Read-only staging first; no journal, job or catalog import before owner authentication. */
    private function ownerRecoveryStep(string $dir, array &$state): void
    {
        if ($state['type'] !== 'download' || $state['phase'] !== 'import' || $this->jobs === null) {
            throw new \RuntimeException('The guarded recovery download is invalid.');
        }
        $ciphertext = file_get_contents($dir . '/stage');
        if (!is_string($ciphertext) || !hash_equals($this->manifestName($state['receipt_id'], $state['generation'], hash('sha256', $ciphertext)), $state['name'])) {
            throw new \RuntimeException('The remote recovery manifest failed its authenticated descriptor.');
        }
        $plain = CryptoBox::reveal($ciphertext, $this->key, $this->context($state['receipt_id']));
        $manifest = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($manifest) || ($manifest['format'] ?? '') !== self::FORMAT || ($manifest['site'] ?? '') !== $this->journal->siteIdentity()
            || ($manifest['id'] ?? '') !== $state['receipt_id'] || ($manifest['generation'] ?? null) !== $state['generation']
            || ($manifest['fence'] ?? null) !== $state['fence'] || ($manifest['job_id'] ?? null) !== $state['owner_job_id']
            || !is_string($manifest['receipt'] ?? null) || !is_string($manifest['receipt_sha256'] ?? null)
            || !hash_equals($manifest['receipt_sha256'], hash('sha256', $manifest['receipt']))
            || !is_string($manifest['job_projection'] ?? null) || !is_string($manifest['job_sha256'] ?? null)
            || !hash_equals($manifest['job_sha256'], hash('sha256', $manifest['job_projection']))) {
            throw new \RuntimeException('The remote guarded recovery manifest failed authentication.');
        }
        $receipt = $this->journal->inspectReceipt($state['receipt_id'], $manifest['receipt']);
        $proof = $this->jobs->inspectRemoteProjection($state['owner_job_id'], $manifest['job_projection']);
        if (($proof['receipt_id'] ?? null) !== $state['receipt_id'] || ($proof['fence'] ?? null) !== $state['fence']
            || ($receipt['generation'] ?? null) !== $state['generation'] || ($receipt['fence'] ?? null) !== $state['fence']
            || $this->receiptProofBinding($receipt) !== ['id' => $state['owner_job_id'], 'intent_digest' => ($proof['intent_digest'] ?? null)]
            || (($proof['phase'] ?? '') === 'restore') !== isset($receipt['restore_job'])
            || !is_string($proof['token'] ?? null)) {
            throw new \RuntimeException('The remote recovery proof does not match the active receipt.');
        }
        $this->fence->withGuardedOwner($state['fence'], $state['owner_job_id'], $proof['token'], function () use ($state, $manifest): void {
            $local = $this->catalog->find($state['receipt_id']);
            if ($local !== [] && (!empty($local['tombstone']) || $local['generation'] > $state['generation']
                || ($local['generation'] === $state['generation'] && !hash_equals($local['receipt_sha256'], $manifest['receipt_sha256'])))) {
                throw new \RuntimeException('The remote receipt conflicts with local catalog state.');
            }
            $this->jobs->importRemoteProjection($state['owner_job_id'], $manifest['job_projection']);
            $this->journal->importReceipt($state['receipt_id'], $state['generation'], $manifest['receipt_sha256'], $manifest['receipt']);
            $this->catalog->publish($state['receipt_id'], $local['generation'] ?? 0, $manifest['receipt']);
            $this->catalog->recordVerifiedRemote($state['receipt_id'], $state['generation'], [
                'file_id' => $state['file_id'], 'bytes' => strlen($manifest['receipt']), 'sha256' => $manifest['receipt_sha256'],
                'job_id' => $state['owner_job_id'], 'job_sha256' => $manifest['job_sha256'],
            ]);
        });
        $state['phase'] = 'done';
    }

    private function ownerRedoRecoveryStep(string $dir, array &$state): void
    {
        if ($state['type'] !== 'download' || $state['phase'] !== 'import' || $this->jobs === null
            || !is_string($state['original_id'] ?? null) || !is_string($state['owner_job_id'] ?? null)) {
            throw new \RuntimeException('The paired redo recovery download is invalid.');
        }
        $ciphertext = file_get_contents($dir . '/stage');
        if (!is_string($ciphertext) || !hash_equals($this->manifestName($state['receipt_id'], $state['generation'], hash('sha256', $ciphertext)), $state['name'])) {
            throw new \RuntimeException('The remote redo descriptor failed authentication.');
        }
        $plain = CryptoBox::reveal($ciphertext, $this->key, $this->context($state['receipt_id']));
        $manifest = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($manifest) || ($manifest['format'] ?? '') !== self::FORMAT || ($manifest['site'] ?? '') !== $this->journal->siteIdentity()
            || ($manifest['id'] ?? '') !== $state['receipt_id'] || ($manifest['generation'] ?? null) !== $state['generation']
            || ($manifest['fence'] ?? null) !== $state['fence'] || !is_string($manifest['receipt'] ?? null)
            || !is_string($manifest['receipt_sha256'] ?? null) || !hash_equals($manifest['receipt_sha256'], hash('sha256', $manifest['receipt']))
            || isset($manifest['job_id']) || isset($manifest['job_projection']) || isset($manifest['job_sha256'])) {
            throw new \RuntimeException('The remote redo manifest failed authentication.');
        }
        $redo = $this->journal->inspectReceipt($state['receipt_id'], $manifest['receipt']);
        $original = $this->journal->read($state['original_id']);
        $job = $this->jobs->read($state['owner_job_id']);
        GuardedWriteJob::assertRestoreProjectionBinding($job, $original);
        $this->fence->withGuardedOwner($state['fence'], $state['owner_job_id'], $job['token'], function () use ($state, $manifest, $redo): void {
            $this->journal->verifyRestoreRedoCandidate($state['original_id'], $redo);
            $local = $this->catalog->find($state['receipt_id']);
            if ($local !== [] && (!empty($local['tombstone']) || $local['generation'] > $state['generation']
                || ($local['generation'] === $state['generation'] && !hash_equals($local['receipt_sha256'], $manifest['receipt_sha256'])))) {
                throw new \RuntimeException('The remote redo conflicts with local catalog state.');
            }
            $this->journal->importReceipt($state['receipt_id'], $state['generation'], $manifest['receipt_sha256'], $manifest['receipt']);
            $this->catalog->publish($state['receipt_id'], $local['generation'] ?? 0, $manifest['receipt']);
            $this->catalog->recordVerifiedRemote($state['receipt_id'], $state['generation'], [
                'file_id' => $state['file_id'], 'bytes' => strlen($manifest['receipt']), 'sha256' => $manifest['receipt_sha256'],
            ]);
        });
        $state['phase'] = 'done';
    }

    private function ownerAncestorRecoveryStep(string $dir, array &$state): void
    {
        if ($state['type'] !== 'download' || $state['phase'] !== 'import' || $this->jobs === null
            || !is_string($state['original_id'] ?? null) || !is_string($state['child_id'] ?? null)
            || !is_string($state['owner_job_id'] ?? null)) {
            throw new \RuntimeException('The ancestor recovery checkpoint is invalid.');
        }
        $ciphertext = file_get_contents($dir . '/stage');
        if (!is_string($ciphertext) || !hash_equals($this->manifestName($state['receipt_id'], $state['generation'], hash('sha256', $ciphertext)), $state['name'])) {
            throw new \RuntimeException('The remote ancestor descriptor failed authentication.');
        }
        $plain = CryptoBox::reveal($ciphertext, $this->key, $this->context($state['receipt_id']));
        $manifest = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($manifest) || ($manifest['format'] ?? '') !== self::FORMAT || ($manifest['site'] ?? '') !== $this->journal->siteIdentity()
            || ($manifest['id'] ?? '') !== $state['receipt_id'] || ($manifest['generation'] ?? null) !== $state['generation']
            || ($manifest['fence'] ?? null) !== $state['fence'] || !is_string($manifest['receipt'] ?? null)
            || !is_string($manifest['receipt_sha256'] ?? null) || !hash_equals($manifest['receipt_sha256'], hash('sha256', $manifest['receipt']))) {
            throw new \RuntimeException('The remote ancestor manifest failed authentication.');
        }
        $parent = $this->journal->inspectReceipt($state['receipt_id'], $manifest['receipt']);
        $binding = $this->receiptProofBinding($parent);
        $proofId = $binding['id'] ?? '';
        if (!is_string($proofId) || $proofId === '' || ($manifest['job_id'] ?? null) !== $proofId
            || !is_string($manifest['job_projection'] ?? null) || !is_string($manifest['job_sha256'] ?? null)
            || !hash_equals($manifest['job_sha256'], hash('sha256', $manifest['job_projection']))) {
            throw new \RuntimeException('The remote ancestor job proof is unavailable.');
        }
        $parentProof = $this->jobs->inspectRemoteProjection($proofId, $manifest['job_projection']);
        if (($parentProof['receipt_id'] ?? null) !== $state['receipt_id'] || ($parentProof['fence'] ?? null) !== $state['fence']
            || $binding !== ['id' => $proofId, 'intent_digest' => ($parentProof['intent_digest'] ?? null)]
            || (($parentProof['phase'] ?? '') === 'restore') !== isset($parent['restore_job'])) {
            throw new \RuntimeException('The remote ancestor job proof conflicts with its receipt.');
        }
        $active = $this->journal->read($state['original_id']);
        $job = $this->jobs->read($state['owner_job_id']);
        GuardedWriteJob::assertRestoreProjectionBinding($job, $active);
        $this->fence->withGuardedOwner($state['fence'], $state['owner_job_id'], $job['token'], function () use ($state, $manifest, $parent, $proofId): void {
            $missing = $this->journal->missingRemoteAncestor($state['original_id']);
            if (($missing['child_id'] ?? null) !== $state['child_id'] || ($missing['ancestor_id'] ?? null) !== $state['receipt_id']) {
                throw new \RuntimeException('The remote ancestor chain changed during recovery.');
            }
            $this->journal->verifyRedoAncestryLink($parent, $this->journal->read($state['child_id']));
            $local = $this->catalog->find($state['receipt_id']);
            if ($local !== [] && (!empty($local['tombstone']) || $local['generation'] > $state['generation']
                || ($local['generation'] === $state['generation'] && !hash_equals($local['receipt_sha256'], $manifest['receipt_sha256'])))) {
                throw new \RuntimeException('The remote ancestor conflicts with local catalog state.');
            }
            $this->jobs->importRemoteProjection($proofId, $manifest['job_projection']);
            $this->journal->importReceipt($state['receipt_id'], $state['generation'], $manifest['receipt_sha256'], $manifest['receipt']);
            $this->catalog->publish($state['receipt_id'], $local['generation'] ?? 0, $manifest['receipt']);
            $this->catalog->recordVerifiedRemote($state['receipt_id'], $state['generation'], [
                'file_id' => $state['file_id'], 'bytes' => strlen($manifest['receipt']), 'sha256' => $manifest['receipt_sha256'],
                'job_id' => $proofId, 'job_sha256' => $manifest['job_sha256'],
            ]);
        });
        $state['phase'] = 'done';
    }

    /** Verify the durable completion record still names the current local receipt. */
    private function assertUploadedGeneration(array $state): void
    {
        $this->journal->requireNotReservedForRemoteTombstone($state['receipt_id']);
        $export = $this->journal->exportReceipt($state['receipt_id']);
        $entry = $this->catalog->find($state['receipt_id']);
        if ($export['generation'] !== $state['generation'] || $export['fence'] !== $state['fence']
            || !hash_equals($state['receipt_sha256'], $export['sha256'])
            || $entry === [] || !empty($entry['tombstone']) || ($entry['generation'] ?? null) !== $state['generation']
            || ($entry['remote']['file_id'] ?? null) !== ($state['file_id'] ?? null)
            || ($entry['remote']['bytes'] ?? null) !== strlen($export['receipt'])
            || ($entry['remote']['sha256'] ?? null) !== $export['sha256']
            || (($state['proof_job_id'] ?? '') !== '' && (($entry['remote']['job_id'] ?? null) !== $state['proof_job_id']
                || ($entry['remote']['job_sha256'] ?? null) !== ($state['proof_sha256'] ?? null)))) {
            throw new \RuntimeException('The verified remote copy no longer matches the current receipt.');
        }
    }

    /** @param array<string,mixed> $state */
    private function uploadStep(string $dir, string $jobId, array &$state): void
    {
        $payload = $dir . '/payload';
        if (!is_file($payload) || is_link($payload) || filesize($payload) !== $state['bytes']
            || !hash_equals($state['manifest_sha256'], (string) hash_file('sha256', $payload))) {
            throw new \RuntimeException('The local encrypted upload payload changed.');
        }
        if ($state['phase'] === 'precheck') {
            $this->advanceOwnerListing($state);
            return;
        }
        if ($state['phase'] === 'session') {
            $result = $this->drive->startUploadSession($state['bytes'], $state['name'], $this->folder);
            if (empty($result['ok']) || !is_string($result['session_url'] ?? null)) {
                throw new \RuntimeException('The remote upload session could not be started.');
            }
            $state['session'] = $result['session_url'];
            $state['phase'] = 'send';
            return;
        }
        if ($state['phase'] === 'send') {
            // Persist probe-before-send so an ambiguous network response can never duplicate a chunk.
            $state['phase'] = 'probe';
            $this->saveState($dir, $jobId, $state);
            $result = $this->drive->uploadSessionChunk($payload, $state['session'], $state['bytes'], $state['offset']);
        } elseif ($state['phase'] === 'probe') {
            $result = $this->drive->probeUploadSession($state['session'], $state['bytes']);
        } elseif ($state['phase'] === 'verify') {
            $this->readRange($dir, $state);
            if ($state['offset'] === $state['bytes']) {
                if (!hash_equals($state['manifest_sha256'], (string) hash_file('sha256', $dir . '/stage'))) {
                    throw new \RuntimeException('The uploaded receipt failed remote verification.');
                }
                $state['phase'] = 'recheck';
                $state['list_token'] = '';
                $state['list_seen'] = [];
                $state['list_latest'] = [];
            }
            return;
        } elseif ($state['phase'] === 'recheck') {
            $this->advanceOwnerListing($state);
            return;
        } elseif ($state['phase'] === 'publish') {
            // Record a copy only after the uploaded object has been read back and hashed.
            // Re-read the receipt so a concurrent change cannot publish stale local bytes.
            $export = $this->journal->exportReceipt($state['receipt_id']);
            if ($export['generation'] !== ($state['receipt_generation'] ?? $state['generation']) || $export['fence'] !== $state['fence']
                || !hash_equals($state['receipt_sha256'], $export['sha256'])) {
                throw new \RuntimeException('The local receipt changed during upload verification.');
            }
            if (!empty($state['tombstone'])) {
                $this->catalog->recordVerifiedRemoteTombstone($state['receipt_id'], $state['receipt_generation'], $export['sha256'], $state['file_id']);
            } else {
                $copy = ['file_id' => $state['file_id'], 'bytes' => strlen($export['receipt']), 'sha256' => $export['sha256']];
                $receipt = $this->journal->read($state['receipt_id']);
                if (($state['proof_job_id'] ?? '') !== '') {
                    $this->verifyJobProjection($state, (string) file_get_contents($dir . '/stage'), $receipt);
                    $copy['job_id'] = $state['proof_job_id'];
                    $copy['job_sha256'] = $state['proof_sha256'];
                }
                $local = $this->catalog->find($state['receipt_id']);
                $this->catalog->publish($state['receipt_id'], $local['generation'] ?? 0, $export['receipt']);
                $this->catalog->recordVerifiedRemote($state['receipt_id'], $state['generation'], $copy);
                if (($state['proof_job_id'] ?? '') !== '' && (($receipt['status'] ?? '') === 'prepared'
                    || (($receipt['status'] ?? '') === 'sealed' && isset($receipt['restore_job'])))) {
                    $this->jobs->attachVerifiedRemote($state['proof_job_id'], $state['generation'], $export['sha256'], $state['proof_sha256'], $state['file_id']);
                }
            }
            $state['phase'] = 'done';
            return;
        } else {
            throw new \RuntimeException('The remote upload checkpoint is invalid.');
        }
        if (empty($result['ok'])) {
            throw new \RuntimeException('The remote upload was interrupted and can be retried.');
        }
        if (($result['status'] ?? '') === 'completed') {
            if (!is_string($result['id'] ?? null) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $result['id']) !== 1
                || ($result['size'] ?? null) !== $state['bytes']) {
                throw new \RuntimeException('The completed remote upload descriptor is invalid.');
            }
            $state['file_id'] = $result['id'];
            $state['phase'] = 'verify';
            $state['offset'] = 0;
            unset($state['session']);
        } elseif (($result['status'] ?? '') === 'running' && is_int($result['offset'] ?? null)
            && $result['offset'] >= $state['offset'] && $result['offset'] < $state['bytes']) {
            $state['offset'] = $result['offset'];
            $state['phase'] = 'send';
        } else {
            throw new \RuntimeException('The remote upload progress is invalid.');
        }
    }

    /** @param array<string,mixed> $state */
    private function downloadStep(string $dir, string $jobId, array &$state): void
    {
        if ($state['phase'] !== 'import') {
            throw new \RuntimeException('The remote download checkpoint is invalid.');
        }
        $ciphertext = file_get_contents($dir . '/stage');
        if (!is_string($ciphertext) || !hash_equals($this->manifestName($state['receipt_id'], $state['generation'], hash('sha256', $ciphertext)), $state['name'])) {
            throw new \RuntimeException('The remote manifest failed its authenticated descriptor.');
        }
        $plain = CryptoBox::reveal($ciphertext, $this->key, $this->context($state['receipt_id']));
        $manifest = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (is_array($manifest) && ($manifest['format'] ?? '') === self::FORMAT && ($manifest['site'] ?? '') === $this->journal->siteIdentity()
            && ($manifest['id'] ?? '') === $state['receipt_id'] && ($manifest['generation'] ?? null) === $state['generation']
            && ($manifest['fence'] ?? null) === $state['fence'] && ($manifest['tombstone'] ?? null) === true
            && ($manifest['receipt_generation'] ?? null) === $state['generation'] - 1
            && is_string($manifest['receipt_sha256'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $manifest['receipt_sha256']) === 1) {
            throw new \RuntimeException('The remote receipt was intentionally deleted.');
        }
        if (!is_array($manifest) || ($manifest['format'] ?? '') !== self::FORMAT || ($manifest['site'] ?? '') !== $this->journal->siteIdentity()
            || ($manifest['id'] ?? '') !== $state['receipt_id'] || ($manifest['generation'] ?? null) !== $state['generation']
            || ($manifest['fence'] ?? null) !== $state['fence'] || !is_string($manifest['receipt'] ?? null)
            || !is_string($manifest['receipt_sha256'] ?? null) || !hash_equals($manifest['receipt_sha256'], hash('sha256', $manifest['receipt']))) {
            throw new \RuntimeException('The remote receipt manifest failed authentication.');
        }
        $local = $this->catalog->find($state['receipt_id']);
        if ($local !== [] && (!empty($local['tombstone']) || $local['generation'] > $state['generation']
            || ($local['generation'] === $state['generation'] && !hash_equals($local['receipt_sha256'], $manifest['receipt_sha256'])))) {
            throw new \RuntimeException('The remote receipt conflicts with local catalog state.');
        }
        $receipt = $this->journal->inspectReceipt($state['receipt_id'], $manifest['receipt']);
        $jobId = $this->receiptProofBinding($receipt)['id'] ?? '';
        if ($jobId !== '') {
            if (!is_string($jobId) || !is_string($manifest['job_sha256'] ?? null)) {
                throw new \RuntimeException('The remote guarded recovery job is missing.');
            }
            $state['proof_job_id'] = $jobId;
            $state['proof_sha256'] = $manifest['job_sha256'];
            $this->verifyJobProjection($state, $ciphertext, $receipt);
        } elseif (isset($manifest['job_id']) || isset($manifest['job_projection']) || isset($manifest['job_sha256'])) {
            throw new \RuntimeException('The remote recovery job has no matching receipt binding.');
        }
        $this->journal->importReceipt($state['receipt_id'], $state['generation'], $manifest['receipt_sha256'], $manifest['receipt']);
        $this->catalog->publish($state['receipt_id'], $local['generation'] ?? 0, $manifest['receipt']);
        $copy = [
            'file_id' => $state['file_id'], 'bytes' => strlen($manifest['receipt']), 'sha256' => $manifest['receipt_sha256'],
        ];
        if ($jobId !== '') { $copy['job_id'] = $jobId; $copy['job_sha256'] = $manifest['job_sha256']; }
        $this->catalog->recordVerifiedRemote($state['receipt_id'], $state['generation'], $copy);
        $state['phase'] = 'done';
    }

    /** Authenticate and rehydrate the paired immutable job proof before accepting a copy. */
    private function verifyJobProjection(array $state, string $ciphertext, array $receipt): void
    {
        if ($this->jobs === null || !is_string($state['proof_job_id'] ?? null) || !is_string($state['proof_sha256'] ?? null)) {
            throw new \RuntimeException('The remote guarded recovery job is unavailable.');
        }
        $plain = CryptoBox::reveal($ciphertext, $this->key, $this->context($state['receipt_id']));
        $manifest = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($manifest) || ($manifest['job_id'] ?? null) !== $state['proof_job_id']
            || !is_string($manifest['job_projection'] ?? null) || ($manifest['job_sha256'] ?? null) !== $state['proof_sha256']
            || !hash_equals($state['proof_sha256'], hash('sha256', $manifest['job_projection']))) {
            throw new \RuntimeException('The remote guarded recovery job failed authentication.');
        }
        $this->jobs->importRemoteProjection($state['proof_job_id'], $manifest['job_projection']);
        $job = $this->jobs->read($state['proof_job_id']);
        if (($job['receipt_id'] ?? null) !== $state['receipt_id'] || ($job['fence'] ?? null) !== $state['fence']
            || $this->receiptProofBinding($receipt) !== ['id' => $state['proof_job_id'], 'intent_digest' => ($job['intent_digest'] ?? null)]
            || (($job['phase'] ?? '') === 'restore') !== isset($receipt['restore_job'])) {
            throw new \RuntimeException('The remote guarded recovery job conflicts with its receipt.');
        }
    }

    /** @param array<string,mixed> $receipt @return array<string,mixed> */
    private function receiptProofBinding(array $receipt): array
    {
        return isset($receipt['restore_job']) ? (array) $receipt['restore_job'] : (array) ($receipt['write_job'] ?? []);
    }

    /** @param array<string,mixed> $state */
    private function readRange(string $dir, array &$state): void
    {
        $result = $this->drive->downloadFileRange($state['file_id'], $state['offset'], $state['bytes']);
        if (empty($result['ok']) || !is_string($result['body'] ?? null) || !is_int($result['next_offset'] ?? null)
            || $result['next_offset'] <= $state['offset'] || $result['next_offset'] > $state['bytes']
            || strlen($result['body']) !== $result['next_offset'] - $state['offset']) {
            throw new \RuntimeException('The remote receipt download was interrupted.');
        }
        $stage = $dir . '/stage';
        $prior = $state['offset'] === 0 ? '' : (!is_link($stage) && is_file($stage) ? file_get_contents($stage) : false);
        if (!is_string($prior) || strlen($prior) < $state['offset']) {
            throw new \RuntimeException('The remote download checkpoint is unavailable.');
        }
        $this->atomicWrite($stage, substr($prior, 0, $state['offset']) . $result['body']);
        $state['offset'] = $result['next_offset'];
    }

    /** @return array<string,mixed> */
    private function latest(string $id): array
    {
        $result = $this->drive->listExperimentalTargetedManifests($this->folder, $id);
        if (empty($result['ok']) || !is_array($result['files'] ?? null) || ($result['next_page_token'] ?? '') !== '') {
            throw new \RuntimeException('A complete bounded remote manifest listing is required.');
        }
        $latest = [];
        foreach ($result['files'] as $file) {
            if (!is_array($file) || !is_string($file['name'] ?? null) || !is_string($file['id'] ?? null)
                || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $file['id']) !== 1 || !is_int($file['size'] ?? null)
                || $file['size'] < 1 || $file['size'] > self::MAX_BYTES) {
                throw new \RuntimeException('A remote manifest listing entry is invalid.');
            }
            $prefix = 't-' . $id . '-';
            if (strpos($file['name'], $prefix) !== 0 || preg_match('/^([1-9][0-9]{0,18})-([a-f0-9]{32})-([a-f0-9]{32})$/D', substr($file['name'], strlen($prefix)), $m) !== 1) {
                continue;
            }
            $generation = (int) $m[1];
            if ((string) $generation !== $m[1] || !hash_equals($this->manifestName($id, $generation, $m[2]), $file['name'])) {
                continue;
            }
            if ($latest !== [] && $generation === $latest['generation']
                && ($latest['name'] !== $file['name'] || $latest['id'] !== $file['id'])) {
                throw new \RuntimeException('Conflicting remote receipt generations exist.');
            }
            if ($latest === [] || $generation > $latest['generation']) {
                $latest = ['id' => $file['id'], 'name' => $file['name'], 'size' => $file['size'], 'generation' => $generation];
            }
        }
        if ($latest === []) {
            throw new \RuntimeException('No authenticated remote receipt was found.');
        }
        return $latest;
    }

    private function manifestName(string $id, int $generation, string $sha256): string
    {
        if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1 || $generation < 1
            || preg_match('/^[a-f0-9]{32}(?:[a-f0-9]{32})?$/D', $sha256) !== 1) {
            throw new \InvalidArgumentException('The remote manifest identity is invalid.');
        }
        $base = 't-' . $id . '-' . $generation . '-' . substr($sha256, 0, 32);
        return $base . '-' . substr(hash_hmac('sha256', self::FORMAT . '|' . $this->journal->siteIdentity() . '|' . $base, $this->key), 0, 32);
    }

    private function context(string $id): string { return 'targeted-drive/' . substr($this->journal->siteIdentity(), 0, 32) . '/' . $id; }

    /** One immutable upload job per receipt generation, so retries reuse the same ciphertext and session. */
    private function startUniqueUpload(array $state, string $payload): array
    {
        $root = $this->jobRoot();
        $stem = 'upload-' . $state['receipt_id'] . '-' . $state['generation'];
        $path = $root . '/' . $stem;
        $lockPath = $path . '.lock';
        if (is_link($lockPath) || is_link($path)) { throw new \RuntimeException('The remote upload identity is unsafe.'); }
        $lock = @fopen($lockPath, 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) { if (is_resource($lock)) { fclose($lock); } throw new \RuntimeException('The remote upload identity is busy.'); }
        try {
            $opened = fstat($lock);
            $linked = !is_link($lockPath) ? @lstat($lockPath) : false;
            if (!is_array($opened) || !is_array($linked) || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']) {
                throw new \RuntimeException('The remote upload lock changed.');
            }
            $context = 'targeted-upload/' . $state['receipt_id'] . '/' . $state['generation'];
            if (is_file($path)) {
                $size = filesize($path);
                $encrypted = is_int($size) && $size > 0 && $size <= 4096 ? file_get_contents($path) : false;
                $plain = is_string($encrypted) ? CryptoBox::reveal($encrypted, $this->key, $context) : '';
                $marker = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
                if (!is_array($marker) || ($marker['site'] ?? '') !== $this->journal->siteIdentity()
                    || ($marker['folder'] ?? '') !== $this->folder || ($marker['receipt_sha256'] ?? '') !== $state['receipt_sha256']
                    || !is_string($marker['job_id'] ?? null)) {
                    throw new \RuntimeException('The remote upload identity failed authentication.');
                }
                return $this->withJob($marker['job_id'], function (string $dir, array $existing) use ($marker, $state): array {
                    if ($existing['type'] !== 'upload' || !empty($existing['tombstone']) !== !empty($state['tombstone']) || $existing['receipt_id'] !== $state['receipt_id']
                        || $existing['generation'] !== $state['generation'] || $existing['fence'] !== $state['fence']
                        || $existing['receipt_sha256'] !== $state['receipt_sha256']
                        || ($existing['proof_job_id'] ?? '') !== ($state['proof_job_id'] ?? '')) {
                        throw new \RuntimeException('The remote upload job conflicts with its identity.');
                    }
                    if ($existing['phase'] === 'done' && empty($existing['tombstone'])) {
                        $this->assertUploadedGeneration($existing);
                    }
                    if ($existing['phase'] === 'done') {
                        $this->releaseJobPin($existing['receipt_id'], $marker['job_id']);
                    } else {
                        $this->requireJobPin($existing['receipt_id'], $marker['job_id']);
                    }
                    return ['id' => $marker['job_id'], 'status' => $existing['phase'] === 'done' ? 'completed' : 'running'];
                });
            }
            $job = $this->startJob($state, $payload);
            $marker = CryptoBox::protect(serialize(['site' => $this->journal->siteIdentity(), 'folder' => $this->folder,
                'job_id' => $job['id'], 'receipt_sha256' => $state['receipt_sha256']]), $this->key, $context);
            if ($marker === '') { throw new \RuntimeException('The remote upload identity could not be encrypted.'); }
            $this->atomicWrite($path, $marker);
            return $job;
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** Reuse one authenticated checkpoint for the same original, redo generation and active owner. */
    private function startUniqueOwnerRecovery(array $state): array
    {
        $root = $this->jobRoot();
        $name = 'owner-recovery-' . hash('sha256', ($state['original_id'] ?? '') . '|' . ($state['child_id'] ?? '') . '|' . $state['receipt_id'] . '|' . $state['owner_job_id']);
        $path = $root . '/' . $name;
        $lockPath = $path . '.lock';
        if (is_link($path) || is_link($lockPath)) { throw new \RuntimeException('The redo recovery identity is unsafe.'); }
        $lock = @fopen($lockPath, 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The redo recovery job is busy.');
        }
        try {
            $context = 'targeted-redo-recovery/' . $name;
            if (is_file($path)) {
                $size = filesize($path);
                $stored = is_int($size) && $size > 0 && $size <= 4096 ? file_get_contents($path) : false;
                $plain = is_string($stored) ? CryptoBox::reveal($stored, $this->key, $context) : '';
                $marker = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
                if (!is_array($marker) || ($marker['site'] ?? '') !== $this->journal->siteIdentity()
                    || ($marker['folder'] ?? '') !== $this->folder || !is_string($marker['job_id'] ?? null)) {
                    throw new \RuntimeException('The redo recovery identity failed authentication.');
                }
                $existingJob = $this->withJob($marker['job_id'], function (string $dir, array $existing) use ($state, $marker): array {
                    foreach (['original_id', 'child_id', 'receipt_id', 'owner_job_id', 'fence'] as $field) {
                        if (($existing[$field] ?? null) !== ($state[$field] ?? null)) { throw new \RuntimeException('The redo recovery checkpoint conflicts with its source.'); }
                    }
                    if (empty($existing['owner_recovery']) || !empty($existing['owner_redo']) !== !empty($state['owner_redo'])
                        || !empty($existing['owner_ancestor']) !== !empty($state['owner_ancestor'])) { throw new \RuntimeException('The recovery checkpoint is invalid.'); }
                    if ($existing['phase'] !== 'done') { $this->requireJobPin($existing['receipt_id'], $marker['job_id']); }
                    return ['id' => $marker['job_id'], 'status' => $existing['phase'] === 'done' ? 'completed' : 'running', 'generation' => $existing['generation']];
                });
                if ($existingJob['status'] !== 'completed') { return $existingJob; }
                try {
                    $receipt = $this->journal->exportReceipt($state['receipt_id']);
                    $entry = $this->catalog->find($state['receipt_id']);
                    if (($receipt['generation'] ?? null) === $existingJob['generation'] && ($entry['generation'] ?? null) === $existingJob['generation']
                        && ($entry['receipt_sha256'] ?? null) === ($receipt['sha256'] ?? null)) { return $existingJob; }
                } catch (\Throwable $error) { /* A lost local copy requires a new authenticated download. */ }
            }
            $job = $this->startJob($state, '');
            $marker = CryptoBox::protect(serialize(['site' => $this->journal->siteIdentity(), 'folder' => $this->folder, 'job_id' => $job['id']]), $this->key, $context);
            if ($marker === '') { throw new \RuntimeException('The redo recovery identity could not be secured.'); }
            $this->atomicWrite($path, $marker);
            return $job;
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** @param array<string,mixed> $state @return array{id:string,status:string} */
    private function startJob(array $state, string $payload): array
    {
        $root = $this->jobRoot();
        $id = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $dir = $root . '/' . $id;
        if (!@mkdir($dir, 0700) || is_link($dir)) {
            throw new \RuntimeException('The remote receipt job could not be created.');
        }
        $this->syncDirectory($root);
        if ($payload !== '') { $this->atomicWrite($dir . '/payload', $payload); }
        $this->saveState($dir, $id, $state);
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($state, $id): void {
            $pins->pin($state['receipt_id'], $id, $state['type'] === 'download' ? 'remote_restore' : 'remote_upload');
        });
        return ['id' => $id, 'status' => 'running'];
    }

    private function requireJobPin(string $receiptId, string $jobId): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($receiptId, $jobId): void {
            if (!$pins->hasPin($receiptId, $jobId)) {
                throw new \RuntimeException('The active remote receipt job has no durable pin.');
            }
        });
    }

    private function requireNoOtherPins(string $receiptId, string $jobId): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($receiptId, $jobId): void {
            if ($pins->hasOtherPins($receiptId, $jobId)) {
                throw new \RuntimeException('Another operation still requires this targeted receipt.');
            }
        });
    }

    private function releaseJobPin(string $receiptId, string $jobId): void
    {
        $registry = new ArchivePinRegistry($this->storage, $this->key);
        $registry->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($receiptId, $jobId): void {
            if ($pins->hasPin($receiptId, $jobId)) {
                $pins->release($receiptId, $jobId);
            }
        });
    }

    /** @param callable(string,array<string,mixed>):mixed $callback @return mixed */
    private function withJob(string $id, callable $callback)
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) { throw new \InvalidArgumentException('The remote receipt job ID is invalid.'); }
        $dir = $this->jobRoot() . '/' . $id;
        if (!is_dir($dir) || is_link($dir) || is_link($dir . '/job.lock')) { throw new \RuntimeException('The remote receipt job is unavailable.'); }
        $mode = @fileperms($dir);
        if (!is_int($mode) || ($mode & 0077) !== 0) { throw new \RuntimeException('The remote receipt job directory is not private.'); }
        $lock = @fopen($dir . '/job.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) { if (is_resource($lock)) { fclose($lock); } throw new \RuntimeException('The remote receipt job is busy.'); }
        try {
            $opened = fstat($lock);
            $linked = !is_link($dir . '/job.lock') ? @lstat($dir . '/job.lock') : false;
            if (!is_array($opened) || !is_array($linked) || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']) {
                throw new \RuntimeException('The remote receipt job lock changed.');
            }
            $path = $dir . '/state';
            $size = !is_link($path) && is_file($path) ? filesize($path) : false;
            $encrypted = is_int($size) && $size > 0 && $size <= 65536 ? file_get_contents($path) : false;
            $plain = is_string($encrypted) ? CryptoBox::reveal($encrypted, $this->key, 'targeted-drive-job/' . $id) : '';
            $state = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
            if (!is_array($state) || ($state['format'] ?? '') !== self::FORMAT || ($state['job_id'] ?? '') !== $id
                || ($state['site'] ?? '') !== $this->journal->siteIdentity() || ($state['folder'] ?? '') !== $this->folder
                || !in_array(($state['type'] ?? ''), ['upload', 'download'], true) || !is_array($state['fence'] ?? null)
                || !is_int($state['bytes'] ?? null) || $state['bytes'] < 1 || $state['bytes'] > self::MAX_BYTES
                || !is_int($state['offset'] ?? null) || $state['offset'] < 0 || $state['offset'] > $state['bytes']) {
                throw new \RuntimeException('The remote receipt job failed authentication.');
            }
            return $callback($dir, $state);
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** @param array<string,mixed> $state */
    private function saveState(string $dir, string $id, array $state): void
    {
        $state['format'] = self::FORMAT;
        $state['job_id'] = $id;
        $state['site'] = $this->journal->siteIdentity();
        $state['folder'] = $this->folder;
        $encrypted = CryptoBox::protect(serialize($state), $this->key, 'targeted-drive-job/' . $id);
        if ($encrypted === '' || strlen($encrypted) > 65536) { throw new \RuntimeException('The remote receipt job could not be encrypted.'); }
        $this->atomicWrite($dir . '/state', $encrypted);
    }

    private function jobRoot(): string
    {
        PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        $parent = $this->storage->baseDir() . '/remote-storage';
        $root = $parent . '/experimental-targeted-jobs';
        if (is_link($parent) || !is_dir($parent) || is_link($root) || (!is_dir($root) && !@mkdir($root, 0700) && !is_dir($root))) {
            throw new \RuntimeException('Private remote receipt job storage is unavailable.');
        }
        $mode = @fileperms($root);
        if (!is_int($mode) || ($mode & 0077) !== 0) { throw new \RuntimeException('The remote receipt job storage is not private.'); }
        $this->syncDirectory($parent);
        return $root;
    }

    private function atomicWrite(string $path, string $bytes): void
    {
        if (is_link($path)) { throw new \RuntimeException('The private remote job path is unsafe.'); }
        $tmp = dirname($path) . '/.tmp-' . bin2hex(random_bytes(16));
        $handle = @fopen($tmp, 'x+b');
        if (!$handle) { throw new \RuntimeException('The remote receipt job could not be written.'); }
        try {
            if (!@chmod($tmp, 0600) || fwrite($handle, $bytes) !== strlen($bytes) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('The remote receipt job could not be persisted.');
            }
        } catch (\Throwable $error) { fclose($handle); @unlink($tmp); throw $error; }
        fclose($handle);
        if (is_link($path) || !@rename($tmp, $path)) { @unlink($tmp); throw new \RuntimeException('The remote receipt job could not be committed.'); }
        $this->syncDirectory(dirname($path));
    }

    private function syncDirectory(string $path): void
    {
        $handle = !is_link($path) ? @fopen($path, 'r') : false;
        if (!$handle) { throw new \RuntimeException('The remote receipt job directory cannot be synchronized.'); }
        try { if (!fsync($handle)) { throw new \RuntimeException('The remote receipt job directory cannot be synchronized.'); } } finally { fclose($handle); }
    }
}
