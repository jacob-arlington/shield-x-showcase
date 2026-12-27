<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;
use ShieldX\Support\PortableDigest;

/** Resumable, private upload of one completed setup restore point. */
final class SetupRestorePointUpload
{
    private const HASH_BYTES = 65536;
    private const RECORDS_PER_PART = 100;
    /** @var FileStorage */
    private $storage;
    /** @var BackupStorageManager */
    private $catalog;
    /** @var GoogleDriveClient */
    private $drive;
    /** @var RestorePointManager */
    private $restorePoints;
    /** @var BackupStorageSettings */
    private $settings;
    private $nativeMode = '';
    private $sealedNative = false;

    public function __construct(FileStorage $storage, BackupStorageManager $catalog, GoogleDriveClient $drive, RestorePointManager $restorePoints, BackupStorageSettings $settings)
    {
        $this->storage = $storage;
        $this->catalog = $catalog;
        $this->drive = $drive;
        $this->restorePoints = $restorePoints;
        $this->settings = $settings;
    }

    public static function fromWordPress(string $nativeMode = ''): self
    {
        $storage = FileStorage::fromWordPress();
        $googleSettings = GoogleDriveSettings::fromWordPress();
        // Folder lookup and OAuth calls also have bounded requests and no
        // in-request retries; a later worker invocation handles recovery.
        $drive = new GoogleDriveClient($googleSettings, null, 5, 1);
        $job = new self($storage, BackupStorageManager::fromWordPress(), $drive, RestorePointManager::fromWordPress(), BackupStorageSettings::fromWordPress());
        $job->nativeMode = $nativeMode;
        return $job;
    }

    /** Advance one bounded upload transition while preserving the pre-change local receipt. */
    public function stepNativeUpdate(string $id): array
    {
        if (!$this->settings->usesGoogle()
            || (!in_array($this->nativeMode, [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE, RestorePointManager::RATE_OPTIONS], true)
                && !RestorePointManager::isStagedChangeMode($this->nativeMode))) {
            return $this->result('paused', 'Google Drive storage is unavailable for this update.');
        }
        // The backup of a finished update must stay free for another update request while Drive answers slowly.
        $afterUpdate = in_array($this->nativeMode, [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE], true);
        $worker = $afterUpdate ? $this->acquireWorkerLock() : null;
        try {
            $lock = ScopedChangeBackup::acquireRestorePointUseLock($this->restorePoints, $id, $afterUpdate);
            try {
                return $this->stepOnce($id, true);
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local upload lock after advancing its private checkpoint.
                fclose($lock);
            }
        } finally {
            if ($worker !== null) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local upload lock after advancing its private checkpoint.
                fclose($worker);
            }
        }
    }

    /** Only one request sends update backups at a time. @return resource */
    private function acquireWorkerLock()
    {
        $this->storage->ensure();
        $state = $this->statePath('update-worker');
        $path = $state === '' ? '' : dirname($state) . '/update-upload.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Open a private lock file for the upload worker.
        $lock = $path !== '' && !is_link($path) ? @fopen($path, 'c') : false;
        if (!is_resource($lock)) {
            throw new \RuntimeException('The private upload lock is unavailable.');
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the lock file that another request holds.
            fclose($lock);
            throw new \RuntimeException('Another update backup upload is running.');
        }
        return $lock;
    }

    /** Forget the progress of an upload whose files changed. The next upload starts from the beginning. */
    public function forgetNativeUpdate(string $id): void
    {
        $path = $this->nativeMode !== '' ? $this->statePath($id) : '';
        if ($path !== '' && is_file($path) && !is_link($path)) {
            wp_delete_file($path);
        }
    }

    public function nativeUpdateStatus(string $id): array
    {
        return $this->nativeMode !== '' ? ($this->readState($id) ?? []) : [];
    }

    /** @return array<string,mixed> */
    public function step(string $restoreId, bool $resume = false): array
    {
        if ($this->targetedPinsEnabled()) {
            try {
                return SetupDownloadPin::withLock($this->storage, $restoreId, function () use ($restoreId, $resume): array {
                    return $this->stepLocked($restoreId, $resume);
                });
            } catch (\Throwable $error) {
                return $this->result('paused', 'The restore point upload is busy or cannot be protected. The local backup was retained.');
            }
        }
        return $this->stepLocked($restoreId, $resume);
    }

    /** @return array<string,mixed> */
    private function stepLocked(string $restoreId, bool $resume): array
    {
        $this->storage->ensure();
        $started = microtime(true);
        $result = $this->result('running', 'Uploading the restore point to Google Drive.');
        $root = $this->readState($restoreId);
        $chain = is_array($root) && isset($root['delegation_chain']) && is_array($root['delegation_chain']) ? array_values($root['delegation_chain']) : [$restoreId];
        if (!$chain || $chain[0] !== $restoreId || count(array_unique($chain)) !== count($chain)) {
            return $this->result('failed', 'The restore point base chain is invalid.', true);
        }
        for ($transitions = 0; $transitions < 25 && microtime(true) - $started < 6.0; ++$transitions) {
            $currentId = (string) end($chain);
            // A delegated base may have no checkpoint yet. Bind it to the original job too.
            if ($currentId !== $restoreId && ($root['destination'] ?? '') !== $this->catalog->driveDestination()) {
                return $this->result('paused', 'The original Google Drive destination is unavailable for the restore point base chain.');
            }
            if ($this->targetedPinsEnabled() && $currentId !== $restoreId) {
                try {
                    $result = SetupDownloadPin::withLock($this->storage, $currentId, function () use ($currentId, $resume): array {
                        return $this->stepOnce($currentId, $resume);
                    });
                } catch (\Throwable $error) {
                    return $this->result('paused', 'The restore point base upload is busy or cannot be protected. The local backup was retained.');
                }
            } else {
                $result = $this->stepOnce($currentId, $resume);
            }
            $resume = false;
            $status = (string) ($result['status'] ?? '');
            if ($status === 'needs_ancestor') {
                $ancestor = (string) ($result['restore_id'] ?? '');
                if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $ancestor) !== 1 || in_array($ancestor, $chain, true)) {
                    return $this->result('failed', 'The restore point base chain is cyclic or invalid.', true);
                }
                $chain[] = $ancestor;
                $result = $this->result('running', 'Uploading the restore point base chain.');
            } elseif ($status === 'completed' && count($chain) > 1) {
                array_pop($chain);
                $parentId = (string) end($chain);
                $parent = $this->readState($parentId);
                if (!is_array($parent)) {
                    return $this->result('failed', 'The restore point base-chain checkpoint is unavailable.');
                }
                $parent['remote_verify']['upload_attempted'] = true;
                if (!$this->saveState($parentId, $parent)) {
                    return $this->result('paused', 'Could not save restore point base-chain progress.');
                }
                $result = $this->result('running', 'Verifying the restore point base chain.');
            }
            $root = $this->readState($restoreId);
            if (is_array($root)) {
                $root['delegation_chain'] = $chain;
                if (!$this->saveState($restoreId, $root)) {
                    return $this->result('paused', 'Could not save restore point base-chain progress.');
                }
            }
            if (!in_array((string) ($result['status'] ?? ''), ['running'], true)) {
                break;
            }
        }
        return $result;
    }

    /** @return array<string,mixed> */
    private function stepOnce(string $restoreId, bool $resume): array
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1 || !CryptoBox::isAvailable() || !function_exists('wp_salt') || (string) wp_salt('auth') === '') {
            return $this->result('failed', 'The Google Drive upload cannot be initialized securely.');
        }
        if (PHP_INT_SIZE < 8) {
            return $this->result('failed', 'Resumable Google Drive upload requires 64-bit PHP. The local restore point was retained.');
        }
        try {
            $this->storage->ensure();
            $statePath = $this->statePath($restoreId);
            if ($statePath === '') {
                return $this->result('failed', 'The private Google Drive upload checkpoint directory is unsafe.');
            }
            $state = $this->readState($restoreId);
            $sealed = in_array($this->nativeMode, [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE], true) ? $this->restorePoints->completedSetupManifest($restoreId) : [];
            $reference = $sealed['scope_package_update']['stream'] ?? null;
            $archive = $sealed['scope_package_update']['archive'] ?? null;
            $this->sealedNative = $sealed !== [] || $this->nativeMode === RestorePointManager::RATE_OPTIONS;
            if ($reference !== null && $archive === null && ($state === null || ($state['phase'] ?? '') === 'pack')) {
                if ($state === null && is_file($statePath)) {
                    return $this->result('failed', 'The private package archive checkpoint failed authentication.', true);
                }
                return $this->packPackageArchive($restoreId, $reference, $state ?? []);
            }
            if ($state === null || ($this->sealedNative && ($state['phase'] ?? '') === 'pack' && $archive !== null)) {
                if ($state === null && is_file($statePath)) {
                    return $this->result('failed', 'The private upload checkpoint failed integrity verification. Local backup was retained.');
                }
                $nativeFiles = [];
                $databaseId = '';
                if ($this->nativeMode === '') {
                    // Only the current generation must be local. The verify_base phase
                    // checks ancestors on Drive and verifyDatabaseBatch checks the ZIP.
                    $manifest = $this->restorePoints->completedLocalManifest($restoreId);
                    if (!$this->restorePoints->verifyDownloadedManifest($manifest, $restoreId)
                        || !$this->restorePoints->snapshotFilesValid($manifest, $this->restorePoints->restoreDirectory() . '/' . $restoreId)) {
                        return $this->result('failed', 'A complete local restore point is required before Google Drive upload.', true);
                    }
                    $databaseId = (string) ($manifest['database_backup']['backup_id'] ?? '');
                } else {
                    $manifest = $this->restorePoints->nativeUpdateRemoteManifest($restoreId, $this->nativeMode);
                    $path = $this->currentPath($restoreId, $this->newCurrent('restore', 'manifest.json'));
                    if ($path === '' || !is_int($size = filesize($path)) || !is_string($sha = hash_file('sha256', $path))) {
                        return $this->result('failed', 'The staged update manifest failed integrity verification.', true);
                    }
                    $nativeFiles = [
                        ['relative_path' => 'manifest.json', 'size' => $size, 'sha256' => $sha],
                        ['relative_path' => 'setup-scope.receipt'] + $manifest['scope_receipt'],
                    ];
                    if ($archive !== null) {
                        $nativeFiles[] = ['relative_path' => NativePackageArchive::FILE] + $manifest['scope_package_update']['archive'];
                    } elseif (ScopedFileStream::supports($this->nativeMode) && isset($manifest['scope_file_archive'])) {
                        $nativeFiles[] = ['relative_path' => ScopedFileStream::FILE] + $manifest['scope_file_archive'];
                    }
                }
                if (!$this->settings->usesGoogle()) {
                    return $this->result('completed', 'Google Drive storage is no longer selected.');
                }
                $snapshotMode = (string) ($manifest['snapshot_mode'] ?? '');
                if ($snapshotMode === '' && empty($manifest['base_restore_id'])) {
                    $snapshotMode = 'full';
                }
                $state = [
                    'restore_id' => $restoreId, 'phase' => 'folder', 'status' => 'running',
                    'destination' => $this->catalog->driveDestination(),
                    'database_id' => $databaseId,
                    'snapshot_mode' => $snapshotMode,
                    'cursor' => [], 'required_queue' => $nativeFiles, 'enumeration_done' => $nativeFiles !== [], 'root_folder' => '',
                    'current' => [], 'records' => [], 'parts' => [], 'file_count' => 0,
                    'manifest_uploaded' => false, 'database' => [], 'verify_index' => 0,
                    'cleanup' => [],
                ];
                $this->pinDatabaseUpload((string) $state['database_id'], $restoreId, true);
                if (($state['snapshot_mode'] ?? '') === 'incremental') {
                    $baseId = (string) ($manifest['base_restore_id'] ?? '');
                    if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $baseId) !== 1) {
                        return $this->result('failed', 'The incremental restore point has an invalid base identifier.', true);
                    }
                    $state['phase'] = 'verify_base';
                    $state['remote_verify'] = $this->newRemoteVerification($baseId, [$restoreId]);
                } elseif (($state['snapshot_mode'] ?? '') !== 'full' && $this->nativeMode === '') {
                    return $this->result('failed', 'The restore point snapshot type is invalid.', true);
                }
                if (!$this->saveState($restoreId, $state)) {
                    return $this->result('failed', 'Could not save the private Google Drive upload checkpoint.');
                }
            }
            $this->pinDatabaseUpload((string) ($state['database_id'] ?? ''), $restoreId, false, ($state['status'] ?? '') === 'completed');
            if (($state['status'] ?? '') === 'completed') {
                $this->releaseDatabaseUpload((string) ($state['database_id'] ?? ''), $restoreId);
                return $this->result('completed', 'Google Drive restore point upload completed.') + ['warnings' => $state['warnings'] ?? []];
            }
            if (($state['status'] ?? '') === 'failed') {
                return $this->result('failed', (string) ($state['message'] ?? 'Google Drive upload failed.'), !empty($state['local_invalid']));
            }
            if (($state['status'] ?? '') === 'paused') {
                if (!$resume) {
                    return $this->result('paused', (string) ($state['message'] ?? 'Google Drive upload paused.'));
                }
                $state['status'] = 'running';
                $state['message'] = '';
            }
            $phase = (string) ($state['phase'] ?? '');
            if (!in_array($phase, ['verify_committed', 'cleanup'], true)) {
                if (empty($state['destination'])) {
                    return $this->pause($restoreId, $state, __('This upload has no verified Google Drive destination. Start a new upload. The local backup was retained.', 'xerotact-shield-x-security'));
                }
                if (!$this->settings->usesGoogle() || (in_array($phase, ['folder', 'file_folder', 'start_session', 'probe', 'upload'], true)
                    && !$this->settings->allowsGoogleTransfer($state['destination']))) {
                    return $this->pause($restoreId, $state, __('Check the storage settings and reconnect the original Google Drive destination to resume this upload.', 'xerotact-shield-x-security'));
                }
            }
            if (isset($state['destination']) && $state['destination'] !== $this->catalog->driveDestination()) {
                return $this->pause($restoreId, $state, __('Reconnect the original Google Drive destination to resume this upload.', 'xerotact-shield-x-security'));
            }
            if ($phase === 'verify_base' || $phase === 'verify_committed') {
                $verification = $this->verifyRemoteStep($state);
                if (($verification['status'] ?? '') === 'missing' && $phase === 'verify_base') {
                    $baseId = (string) ($verification['restore_id'] ?? '');
                    if (!empty($state['remote_verify']['upload_attempted'])) {
                        return $this->fail($restoreId, $state, 'The base restore point has no valid Google Drive catalog after upload.');
                    }
                    return ['ok' => true, 'status' => 'needs_ancestor', 'restore_id' => $baseId];
                } elseif (($verification['status'] ?? '') === 'failed') {
                    return $this->fail($restoreId, $state, (string) ($verification['message'] ?? 'The remote restore point chain is invalid.'), !empty($verification['local_invalid']));
                } elseif (($verification['status'] ?? '') === 'paused' || ($verification['status'] ?? '') === 'missing') {
                    return $this->pause($restoreId, $state, 'Google Drive restore point verification paused. The local restore point was retained.');
                } elseif (($verification['status'] ?? '') === 'completed') {
                    if ($phase === 'verify_base') {
                        $state['remote_base_verified'] = true;
                        $state['phase'] = 'folder';
                    } elseif (empty($state['destination']) || $this->settings->keepsLocal($state['destination'])) {
                        $state['status'] = 'completed';
                        $state['phase'] = 'completed';
                    } else {
                        if ($this->targetedPinsEnabled()) {
                            return $this->pause($restoreId, $state, 'The remote backup was verified. Local cleanup is paused until all backup references can be verified.');
                        }
                        $state['phase'] = 'cleanup';
                    }
                }
            } elseif ($phase === 'folder') {
                $folder = $this->drive->ensureBackupFolderPath([$this->catalog->setupUploadSiteFolderName(), 'restore-points', $restoreId]);
                if (empty($folder['ok']) || empty($folder['id'])) {
                    return $this->pause($restoreId, $state, 'Google Drive could not prepare the restore point folder. Check the connection and resume.');
                }
                $state['root_folder'] = (string) $folder['id'];
                $state['phase'] = 'enumerate';
            } elseif ($phase === 'enumerate') {
                if (empty($state['required_queue']) && empty($state['enumeration_done'])) {
                    $next = $this->restorePoints->nextSetupUploadRequiredFile($restoreId, (array) $state['cursor']);
                    if (empty($next['ok'])) {
                        return $this->fail($restoreId, $state, 'The signed restore point is incomplete or failed integrity verification.', true);
                    }
                    $state['cursor'] = (array) ($next['cursor'] ?? []);
                    $state['required_queue'] = array_values((array) ($next['entries'] ?? []));
                    $state['enumeration_done'] = !empty($next['done']);
                }
                if (!empty($state['required_queue'])) {
                    $next = array_shift($state['required_queue']);
                    if (!is_array($next) || empty($next['relative_path'])) {
                        return $this->fail($restoreId, $state, 'The signed restore point contains an invalid file entry.', true);
                    }
                    $state['current'] = $this->newCurrent('restore', (string) $next['relative_path']);
                    $state['current']['expected_sha256'] = (string) ($next['sha256'] ?? '');
                    $state['current']['expected_size'] = isset($next['size']) ? (int) $next['size'] : -1;
                    $state['phase'] = 'prepare_file';
                } elseif (!empty($state['enumeration_done'])) {
                    if (empty($state['manifest_uploaded'])) {
                        return $this->fail($restoreId, $state, 'The local restore point manifest was not uploaded.', true);
                    }
                    $databaseId = (string) ($state['database_id'] ?? '');
                    if ($databaseId !== '') {
                        if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $databaseId) !== 1) {
                            return $this->fail($restoreId, $state, 'The database backup identifier is invalid.', true);
                        }
                        $databaseRoot = $this->storage->baseDir() . '/db-backups/' . $databaseId;
                        if (!is_file($databaseRoot . '.zip') && is_file($databaseRoot . '.json') && !is_link($databaseRoot . '.json')) {
                            return $this->pause($restoreId, $state, 'This legacy JSON database backup cannot yet be uploaded safely. The local restore point was retained.');
                        }
                        $state['current'] = $this->newCurrent('database', $databaseId . '.zip');
                        $state['phase'] = 'prepare_file';
                    } else {
                        $state['database_done'] = true;
                        $state['phase'] = 'flush';
                    }
                }
            } elseif ($phase === 'verify_database') {
                $path = $this->currentPath($restoreId, (array) $state['current']);
                if (!$this->sameFile($path, (array) $state['current'])) {
                    return $this->fail($restoreId, $state, 'The local database backup changed during verification.', true);
                }
                $verified = $this->verifyDatabaseBatch($state);
                if (($verified['status'] ?? '') === 'failed') {
                    return $this->fail($restoreId, $state, (string) $verified['message'], true);
                }
                if (($verified['status'] ?? '') === 'paused') {
                    return $this->pause($restoreId, $state, (string) $verified['message']);
                }
                if (($verified['status'] ?? '') === 'completed') {
                    $state['database_verified'] = true;
                    $state['phase'] = 'prepare_file';
                }
            } elseif ($phase === 'prepare_file') {
                $current = $state['current'];
                $path = $this->currentPath($restoreId, $current);
                $size = $path !== '' ? @filesize($path) : false;
                $mtime = $path !== '' ? @filemtime($path) : false;
                if (!is_int($size) || !is_int($mtime) || !is_readable($path)) {
                    return $this->fail($restoreId, $state, 'A local restore point file is unavailable.', true);
                }
                $current['size'] = $size;
                $current['mtime'] = $mtime;
                if (($current['expected_size'] ?? -1) >= 0 && $size !== (int) $current['expected_size']) {
                    return $this->fail($restoreId, $state, 'A restore point file does not match its signed manifest.', true);
                }
                $current['digest_offset'] = 0;
                $current['sha_context'] = PortableDigest::create('sha256');
                $current['md5_context'] = PortableDigest::create('md5');
                $state['current'] = $current;
                $state['phase'] = 'digest';
            } elseif ($phase === 'digest') {
                $current = $state['current'];
                $path = $this->currentPath($restoreId, $current);
                if (!$this->sameFile($path, $current)) {
                    return $this->fail($restoreId, $state, 'A local restore point file changed during upload.', true);
                }
                $sha = $current['sha_context'] ?? null;
                $md5 = $current['md5_context'] ?? null;
                if (!is_array($sha) || !is_array($md5)) {
                    return $this->fail($restoreId, $state, 'The local upload checksum checkpoint is invalid.');
                }
                $offset = (int) $current['digest_offset'];
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Bounded, seekable reads resume hashing of private backup files.
                $handle = fopen($path, 'rb');
                if (!is_resource($handle) || fseek($handle, $offset) !== 0) {
                    if (is_resource($handle)) {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the failed private backup stream.
                        fclose($handle);
                    }
                    return $this->fail($restoreId, $state, 'Could not read a restore point file for verification.', true);
                }
                $started = microtime(true);
                $processed = 0;
                try {
                    while ($offset < (int) $current['size'] && $processed < 5242880 && microtime(true) - $started < 2.0) {
                        $length = min(self::HASH_BYTES, (int) $current['size'] - $offset);
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read only the bounded segment needed for the resumable checksum.
                        $data = fread($handle, $length);
                        if (!is_string($data) || strlen($data) !== $length) {
                            throw new \RuntimeException('Could not read a complete restore point file segment.');
                        }
                        $sha = PortableDigest::update($sha, $data);
                        $md5 = PortableDigest::update($md5, $data);
                        $offset += $length;
                        $processed += $length;
                    }
                } finally {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the private backup stream after each batch.
                    fclose($handle);
                }
                $current['digest_offset'] = $offset;
                if ($current['digest_offset'] >= (int) $current['size']) {
                    $current['sha256'] = PortableDigest::finish($sha);
                    $current['md5'] = PortableDigest::finish($md5);
                    if (!empty($current['expected_sha256']) && !hash_equals(strtolower((string) $current['expected_sha256']), $current['sha256'])) {
                        return $this->fail($restoreId, $state, 'A restore point file does not match its signed checksum.', true);
                    }
                    unset($current['sha_context'], $current['md5_context']);
                    if ($current['type'] === 'database' && empty($state['database_verified'])) {
                        $state['database_original_sha256'] = $current['sha256'];
                        $state['database_table'] = 0;
                        $state['database_page'] = 0;
                        $state['database_rows'] = 0;
                        $state['phase'] = 'verify_database';
                    } else {
                        if ($current['type'] === 'database' && !hash_equals((string) ($state['database_original_sha256'] ?? ''), $current['sha256'])) {
                            return $this->fail($restoreId, $state, 'The local database backup changed during verification.', true);
                        }
                        $current['folder_id'] = (string) $state['root_folder'];
                        $current['folder_index'] = 0;
                        $parent = $current['type'] === 'database' ? 'database' : dirname((string) $current['relative']);
                        $current['folders'] = $parent === '.' || $parent === '' ? [] : explode('/', $parent);
                        $state['phase'] = 'file_folder';
                    }
                } else {
                    $current['sha_context'] = $sha;
                    $current['md5_context'] = $md5;
                }
                $state['current'] = $current;
            } elseif ($phase === 'file_folder') {
                $current = $state['current'];
                $index = (int) $current['folder_index'];
                $folders = (array) $current['folders'];
                if ($index < count($folders)) {
                    $folder = $this->drive->ensureFolder((string) $folders[$index], (string) $current['folder_id']);
                    if (empty($folder['ok']) || empty($folder['id'])) {
                        return $this->pause($restoreId, $state, 'Google Drive could not prepare a backup folder. Check the connection and resume.');
                    }
                    $current['folder_id'] = (string) $folder['id'];
                    $current['folder_index'] = $index + 1;
                    $state['current'] = $current;
                } else {
                    $state['phase'] = 'start_session';
                }
            } elseif ($phase === 'start_session') {
                $current = $state['current'];
                $session = $this->drive->startUploadSession((int) $current['size'], basename((string) $current['relative']), (string) $current['folder_id']);
                if (empty($session['ok']) || empty($session['session_url'])) {
                    return $this->pause($restoreId, $state, 'Google Drive could not start an upload session. Check the connection and resume.');
                }
                $current['session'] = (string) $session['session_url'];
                $current['offset'] = 0;
                $state['current'] = $current;
                $state['phase'] = 'upload';
            } elseif ($phase === 'upload' || $phase === 'probe') {
                $current = $state['current'];
                $path = $this->currentPath($restoreId, $current);
                if (!$this->sameFile($path, $current)) {
                    return $this->fail($restoreId, $state, 'A local restore point file changed during upload.', true);
                }
                if ($phase === 'upload') {
                    // A crash after Google commits bytes but before our next
                    // checkpoint must restart with a status probe, not a PUT.
                    $state['phase'] = 'probe';
                    if (!$this->saveState($restoreId, $state)) {
                        return $this->result('paused', 'Could not save Google Drive upload progress.');
                    }
                }
                // Always probe on entry after a previous chunk. A process may
                // have died after Google accepted bytes but before checkpointing.
                $response = $phase === 'probe'
                    ? $this->drive->probeUploadSession((string) $current['session'], (int) $current['size'])
                    : $this->drive->uploadSessionChunk($path, (string) $current['session'], (int) $current['size'], (int) $current['offset']);
                if (empty($response['ok'])) {
                    if (($response['status'] ?? '') === 'expired') {
                        $restarts = (int) ($current['session_restarts'] ?? 0);
                        if ($this->nativeMode !== '' && $restarts < 3) {
                            // Drive was away for longer than its session lives. Send this file again.
                            $state['current'] = ['session' => '', 'offset' => 0, 'session_restarts' => $restarts + 1] + $current;
                            $state['phase'] = 'start_session';
                            return $this->pause($restoreId, $state, 'The Google Drive session expired. The upload of this file starts again.');
                        }
                        return $this->fail($restoreId, $state, 'The Google Drive session expired. The local restore point was retained for review.');
                    }
                    $state['phase'] = 'probe';
                    return $this->pause($restoreId, $state, 'Google Drive upload was interrupted. Check the connection and resume.');
                }
                if (($response['status'] ?? '') === 'completed') {
                    $current['remote_id'] = (string) ($response['id'] ?? '');
                    $state['phase'] = 'verify_file';
                } else {
                    $current['offset'] = (int) ($response['offset'] ?? 0);
                    $state['phase'] = $phase === 'probe' ? 'upload' : 'probe';
                }
                $state['current'] = $current;
            } elseif ($phase === 'verify_file') {
                $current = $state['current'];
                $available = $this->drive->fileAvailable((string) ($current['remote_id'] ?? ''));
                if (empty($available['ok'])) {
                    return $this->pause($restoreId, $state, 'The uploaded Google Drive file could not be verified. Check the connection and resume.');
                }
                if ((int) ($available['size'] ?? -1) !== (int) $current['size'] || empty($available['md5Checksum'])
                    || !hash_equals((string) $current['md5'], strtolower((string) $available['md5Checksum']))
                    || empty($current['sha256']) || !hash_equals($current['sha256'], strtolower((string) ($available['sha256Checksum'] ?? '')))
                    || ($this->nativeMode !== '' && ($available['name'] ?? '') !== $current['relative'])) {
                    return $this->fail($restoreId, $state, 'The Google Drive file did not match the local backup.');
                }
                if ($current['type'] === 'database') {
                    $state['database'] = ['id' => (string) $current['remote_id'], 'name' => basename((string) $current['relative']),
                        'size' => (int) $current['size'], 'md5Checksum' => $current['md5'], 'sha256Checksum' => $current['sha256']];
                    $state['database_done'] = true;
                    $state['phase'] = 'flush';
                } else {
                    $state['records'][] = ['relative_path' => (string) $current['relative'], 'google_file_id' => (string) $current['remote_id'], 'size' => (int) $current['size'], 'sha256' => (string) $current['sha256'], 'md5_checksum' => (string) $current['md5']];
                    $state['file_count'] = (int) $state['file_count'] + 1;
                    $state['manifest_uploaded'] = !empty($state['manifest_uploaded']) || $current['relative'] === 'manifest.json';
                    if ($current['relative'] === 'manifest.json') {
                        $state['manifest_sha256'] = $current['sha256'];
                    }
                    $state['phase'] = count($state['records']) >= self::RECORDS_PER_PART ? 'flush' : 'enumerate';
                }
                $state['current'] = [];
            } elseif ($phase === 'flush' && $this->nativeMode !== '') {
                $manifest = $this->restorePoints->nativeUpdateRemoteManifest($restoreId, $this->nativeMode);
                $this->catalog->commitNativeUpdateUpload($manifest, (string) $state['root_folder'], (array) $state['records']);
                $state['status'] = 'completed';
                $state['phase'] = 'completed';
            } elseif ($phase === 'flush') {
                if (!empty($state['records'])) {
                    $part = $this->catalog->writeSetupUploadCatalogPart($restoreId, count($state['parts']), (array) $state['records']);
                    if (empty($part)) {
                        return $this->pause($restoreId, $state, 'Could not save the verified Google Drive catalog part.');
                    }
                    $state['parts'][] = $part;
                    $state['records'] = [];
                }
                $state['phase'] = !empty($state['enumeration_done']) && empty($state['required_queue']) && !empty($state['database_done']) ? 'verify_parts' : 'enumerate';
            } elseif ($phase === 'verify_parts') {
                $index = (int) $state['verify_index'];
                if ($index < count($state['parts'])) {
                    if (!$this->catalog->verifySetupUploadCatalogPart((array) $state['parts'][$index])) {
                        return $this->fail($restoreId, $state, 'A Google Drive catalog part failed integrity verification.');
                    }
                    $state['verify_index'] = $index + 1;
                } else {
                    $state['phase'] = 'commit';
                }
            } elseif ($phase === 'commit') {
                if (($state['snapshot_mode'] ?? '') !== 'full' && empty($state['remote_base_verified'])) {
                    return $this->fail($restoreId, $state, 'The incremental restore point needs an earlier base that has not been verified on Google Drive. The local restore point was retained.');
                }
                $result = $this->catalog->commitSetupRestorePointUpload($restoreId, (string) $state['root_folder'], (array) $state['parts'], (int) $state['file_count'], (array) $state['database']);
                if (empty($result['ok'])) {
                    return $this->pause($restoreId, $state, 'Could not commit the Google Drive restore point catalog. The local restore point was retained.');
                }
                // Recheck every remote object and its base chain after catalog
                // commit, before reporting success or removing local files.
                $state['remote_verify'] = $this->newRemoteVerification($restoreId, []);
                $state['phase'] = 'verify_committed';
            } elseif ($phase === 'cleanup') {
                if ($this->targetedPinsEnabled()) {
                    return $this->pause($restoreId, $state, 'Local cleanup is paused until all backup references can be verified.');
                }
                // A saved verification cursor cannot authorize deletion in a later request.
                $check = $this->verifyBeforeCleanup($restoreId);
                if ($check === 'unavailable') {
                    return $this->pause($restoreId, $state, __('Drive could not confirm every backup file. Local cleanup was paused.', 'xerotact-shield-x-security'));
                }
                if (RestorePointManager::isolatedRestoreActive()) {
                    return $this->pause($restoreId, $state, __('Finish or roll back the active Recovery job before cleanup.', 'xerotact-shield-x-security'));
                }
                if ($check !== 'verified' || empty($state['destination']) || $this->settings->keepsLocal($state['destination'])
                    || !$this->restorePoints->retireSetupUpload($restoreId, (string) ($state['manifest_sha256'] ?? ''),
                        (string) ($state['database_id'] ?? ''), (string) ($state['database_original_sha256'] ?? ''))) {
                    $state['warnings'][] = __('The Drive upload completed. Local cleanup was deferred because it could not be confirmed safe.', 'xerotact-shield-x-security');
                }
                $state['status'] = 'completed';
                $state['phase'] = 'completed';
            } else {
                return $this->fail($restoreId, $state, 'The private Google Drive upload checkpoint is invalid.');
            }
            if (!$this->saveState($restoreId, $state)) {
                return $this->result('paused', 'Could not save Google Drive upload progress. The local restore point was retained.');
            }
            if (($state['status'] ?? '') === 'completed') { $this->releaseDatabaseUpload((string) ($state['database_id'] ?? ''), $restoreId); }
            return $this->result((string) $state['status'], ($state['status'] ?? '') === 'completed' ? 'Google Drive restore point upload completed.' : 'Uploading the restore point to Google Drive.')
                + ['warnings' => $state['warnings'] ?? []];
        } catch (\Throwable $error) {
            return $this->result('paused', 'Google Drive upload could not continue. The local restore point was retained.');
        }
    }

    private function packPackageArchive(string $id, array $reference, array $state): array
    {
        $state += ['restore_id' => $id, 'phase' => 'pack', 'status' => 'running', 'cursor' => []];
        $directory = $this->restorePoints->restoreDirectory() . '/' . $id;
        $archive = NativePackageArchive::fromWordPress();
        $end = microtime(true) + 1.25;
        try {
            for ($index = 0; $index < 12 && microtime(true) < $end && empty($state['cursor']['done']); $index++) {
                $state['cursor'] = $archive->packStep($directory, $reference, $state['cursor']);
            }
            if (!empty($state['cursor']['done'])) {
                $this->restorePoints->finishNativePackageArchive($id, $reference, NativePackageArchive::descriptor($state['cursor']));
            }
        } catch (\Throwable $error) {
            return $this->fail($id, $state, $error->getMessage());
        }
        if (!$this->saveState($id, $state)) {
            return $this->result('paused', 'Could not save private package archive progress.');
        }
        return $this->result('running', 'Preparing the encrypted package file archive for Google Drive.');
    }

    private function targetedPinsEnabled(): bool
    {
        return defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') === true;
    }

    private function pinDatabaseUpload(string $databaseId, string $restoreId, bool $create, bool $completed = false): void
    {
        if (!$this->targetedPinsEnabled() || $databaseId === '') { return; }
        $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
        $operation = SetupDownloadPin::uploadOperationId($restoreId);
        $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operation, $create, $completed): void {
            if ($create) { $registry->pin($databaseId, $operation, 'remote_upload'); }
            elseif (!$completed && !$registry->hasPin($databaseId, $operation)) { throw new \RuntimeException('The database upload pin is unavailable.'); }
        });
    }

    private function releaseDatabaseUpload(string $databaseId, string $restoreId): void
    {
        if (!$this->targetedPinsEnabled() || $databaseId === '') { return; }
        $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
        $operation = SetupDownloadPin::uploadOperationId($restoreId);
        $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operation): void {
            if ($registry->hasPin($databaseId, $operation)) { $registry->release($databaseId, $operation); }
        });
    }

    /** @return array<string,mixed> */
    private function newCurrent(string $type, string $relative): array
    {
        return ['type' => $type, 'relative' => $relative];
    }

    /** @param array<int,string> $visited @return array<string,mixed> */
    private function newRemoteVerification(string $id, array $visited): array
    {
        $visited[] = $id;
        return ['id' => $id, 'cursor' => [], 'queue' => [], 'done' => false, 'base' => '', 'visited' => $visited];
    }

    /** Verify one remotely stored file per transition, walking the base chain.
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function verifyRemoteStep(array &$state): array
    {
        $verify = isset($state['remote_verify']) && is_array($state['remote_verify']) ? $state['remote_verify'] : [];
        $id = (string) ($verify['id'] ?? '');
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $id) !== 1) {
            return ['status' => 'failed', 'message' => 'The remote restore point chain has an invalid identifier.'];
        }
        if (!empty($verify['queue'])) {
            $object = $verify['queue'][0];
            if (!is_array($object) || empty($object['id']) || !isset($object['size']) || (int) $object['size'] < 0 || preg_match('/^[a-f0-9]{32}$/i', (string) ($object['md5Checksum'] ?? '')) !== 1) {
                return ['status' => 'failed', 'message' => 'The remote restore point catalog lacks a verifiable checksum.'];
            }
            $available = $this->drive->fileAvailable((string) $object['id']);
            $sha = strtolower((string) ($object['sha256Checksum'] ?? ''));
            if (empty($available['ok']) || (int) ($available['size'] ?? -1) !== (int) $object['size']
                || !hash_equals(strtolower((string) $object['md5Checksum']), strtolower((string) ($available['md5Checksum'] ?? '')))
                || ($sha !== '' && (!preg_match('/^[a-f0-9]{64}$/D', $sha) || !hash_equals($sha, strtolower((string) ($available['sha256Checksum'] ?? '')))))) {
                return ['status' => 'paused', 'message' => 'A remote restore point file is unavailable or failed verification.'];
            }
            array_shift($verify['queue']);
            $state['remote_verify'] = $verify;
            return ['status' => 'running'];
        }
        if (!empty($verify['done'])) {
            $base = (string) ($verify['base'] ?? '');
            if ($base === '') {
                return ['status' => 'completed'];
            }
            $visited = isset($verify['visited']) && is_array($verify['visited']) ? array_values($verify['visited']) : [];
            if (in_array($base, $visited, true)) {
                return ['status' => 'failed', 'message' => 'The remote restore point base chain is cyclic.'];
            }
            $state['remote_verify'] = $this->newRemoteVerification($base, $visited);
            return ['status' => 'running'];
        }
        $page = $this->catalog->nextSetupUploadAncestorObject($id, (array) ($verify['cursor'] ?? []));
        if (empty($page['ok'])) {
            return ['status' => 'failed', 'message' => 'The Google Drive backup catalog failed integrity verification.'];
        }
        if (empty($page['found'])) {
            return ['status' => 'missing', 'restore_id' => $id];
        }
        $verify['queue'] = array_values((array) ($page['objects'] ?? []));
        $verify['cursor'] = (array) ($page['cursor'] ?? []);
        $verify['done'] = !empty($page['done']);
        $verify['base'] = (string) ($page['base_restore_id'] ?? '');
        $state['remote_verify'] = $verify;
        return ['status' => 'running'];
    }

    /** @param array<string,mixed> $current */
    private function currentPath(string $restoreId, array $current): string
    {
        $relative = (string) ($current['relative'] ?? '');
        if ($relative === '' || strpos($relative, "\0") !== false || strpos($relative, '\\') !== false || strpos('/' . $relative . '/', '/../') !== false || $relative[0] === '/') {
            return '';
        }
        $base = $current['type'] === 'database' ? $this->storage->baseDir() . '/db-backups' : $this->storage->baseDir() . '/restore-points/' . $restoreId;
        if ($this->nativeMode !== '') {
            $scopedArchive = ScopedFileStream::supports($this->nativeMode) && $relative === ScopedFileStream::FILE;
            if ((!in_array($relative, ['manifest.json', 'setup-scope.receipt'], true)
                    && !$scopedArchive && (!$this->sealedNative || $relative !== NativePackageArchive::FILE)) || is_link($base)) {
                return '';
            }
            if (!$this->sealedNative) {
                $base .= '/.pre-write-remote';
            }
            if (is_link($base)) {
                return '';
            }
        }
        $root = realpath($base);
        $local = $base . '/' . $relative;
        if ($this->nativeMode === '' && (in_array($relative, ['manifest.json', 'setup-scope.receipt'], true) || $current['type'] === 'database')) {
            $local = $this->storage->sensitiveFile($local);
        }
        $path = $local !== '' ? realpath($local) : false;
        if (!is_string($root) || !is_string($path) || is_link($local) || strpos(str_replace('\\', '/', $path), rtrim(str_replace('\\', '/', $root), '/') . '/') !== 0 || !is_file($path)) {
            return '';
        }
        return $path;
    }

    /** @param array<string,mixed> $current */
    private function sameFile(string $path, array $current): bool
    {
        clearstatcache(true, $path);
        return $path !== '' && is_file($path) && (int) filesize($path) === (int) $current['size'] && (int) filemtime($path) === (int) $current['mtime'];
    }

    /** Verify one signed database page per transition before uploading the ZIP.
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function verifyDatabaseBatch(array &$state): array
    {
        if (!class_exists('ZipArchive')) {
            return ['status' => 'paused', 'message' => 'The PHP ZIP extension is needed to verify the database backup.'];
        }
        $id = (string) ($state['database_id'] ?? '');
        $path = $this->storage->sensitiveFile($this->storage->baseDir() . '/db-backups/' . $id . '.zip');
        if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $id) !== 1 || is_link($path) || !is_file($path) || !is_readable($path)) {
            return ['status' => 'failed', 'message' => 'The local database backup is missing or unsafe.'];
        }
        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            return ['status' => 'failed', 'message' => 'The local database backup archive is corrupt.'];
        }
        try {
            $manifestStat = $zip->statName($id . '.json');
            if (!is_array($manifestStat) || (int) ($manifestStat['size'] ?? 0) < 1) {
                return ['status' => 'failed', 'message' => 'The database backup manifest is missing.'];
            }
            $manifestBytes = (int) $manifestStat['size'];
            if ($manifestBytes > 33554432 || !$this->hasMemoryForManifest($manifestBytes)) {
                return ['status' => 'paused', 'message' => 'The database backup manifest is too large to verify in one request. The local backup was retained.'];
            }
            $raw = $zip->getFromName($id . '.json');
            $manifest = is_string($raw) ? Json::decodeArrayRaw($raw, 0) : null;
            if (!is_array($manifest) || (string) ($manifest['backup_id'] ?? '') !== $id || !in_array((string) ($manifest['format'] ?? ''), ['shieldx-db-json-v1', 'shieldx-db-json-v2'], true)) {
                return ['status' => 'failed', 'message' => 'The database backup manifest is invalid.'];
            }
            if (!(new DatabaseBackupManager(null, $this->storage))->verifySetupUploadDatabaseManifest($manifest, $raw)) {
                return ['status' => 'failed', 'message' => 'The database backup signature failed verification.'];
            }
            $tables = isset($manifest['tables']) && is_array($manifest['tables']) ? array_values($manifest['tables']) : [];
            $tableIndex = max(0, (int) ($state['database_table'] ?? 0));
            if ($tables === []) {
                return ['status' => 'failed', 'message' => 'The database backup has no signed tables.'];
            }
            if ((string) $manifest['format'] === 'shieldx-db-json-v1') {
                if ((string) ($manifest['row_export_mode'] ?? '') !== 'complete' || !empty($manifest['truncated_tables'])) {
                    return ['status' => 'failed', 'message' => 'The signed database backup is incomplete.'];
                }
                foreach ($tables as $table) {
                    if (!is_array($table) || !empty($table['truncated']) || !isset($table['rows']) || !is_array($table['rows']) || !isset($table['rows_exported']) || (int) $table['rows_exported'] !== count($table['rows'])) {
                        return ['status' => 'failed', 'message' => 'A signed database backup table is incomplete.'];
                    }
                }
                return ['status' => 'completed'];
            }
            if ($tableIndex >= count($tables)) {
                return ['status' => 'completed'];
            }
            $table = $tables[$tableIndex];
            if (!is_array($table) || !empty($table['truncated']) || !isset($table['rows_exported']) || !is_numeric($table['rows_exported']) || (int) $table['rows_exported'] < 0) {
                return ['status' => 'failed', 'message' => 'The signed database backup table is incomplete.'];
            }
            $pages = isset($table['pages']) && is_array($table['pages']) ? array_values($table['pages']) : [];
            $pageIndex = max(0, (int) ($state['database_page'] ?? 0));
            $rows = max(0, (int) ($state['database_rows'] ?? 0));
            if ($pageIndex >= count($pages)) {
                if ($rows !== (int) $table['rows_exported']) {
                    return ['status' => 'failed', 'message' => 'The database backup row counts do not match its signed manifest.'];
                }
                $state['database_table'] = $tableIndex + 1;
                $state['database_page'] = 0;
                $state['database_rows'] = 0;
                return ['status' => 'running'];
            }
            $page = $pages[$pageIndex];
            $pagePath = is_array($page) ? (string) ($page['path'] ?? '') : '';
            $expectedSize = is_array($page) ? (int) ($page['bytes'] ?? 0) : 0;
            $expectedHash = is_array($page) ? strtolower((string) ($page['sha256'] ?? '')) : '';
            if (preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', $pagePath) !== 1 || $expectedSize < 1 || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || !isset($page['rows']) || !is_numeric($page['rows']) || (int) $page['rows'] < 0) {
                return ['status' => 'failed', 'message' => 'A signed database backup page descriptor is invalid.'];
            }
            if ($expectedSize > 8388608 || !$this->hasMemoryForManifest($expectedSize)) {
                return ['status' => 'paused', 'message' => 'A database backup page needs more memory to verify safely. The local backup was retained.'];
            }
            $stat = $zip->statName($pagePath);
            $rawPage = is_array($stat) && (int) ($stat['size'] ?? -1) === $expectedSize ? $zip->getFromName($pagePath) : false;
            $decoded = is_string($rawPage) ? Json::decodeArrayRaw($rawPage, 0) : null;
            if (!is_string($rawPage) || strlen($rawPage) !== $expectedSize || !hash_equals($expectedHash, hash('sha256', $rawPage)) || !is_array($decoded) || count($decoded) !== (int) $page['rows']) {
                return ['status' => 'failed', 'message' => 'A database backup page failed integrity verification.'];
            }
            $state['database_rows'] = $rows + count($decoded);
            $state['database_page'] = $pageIndex + 1;
            return ['status' => 'running'];
        } finally {
            $zip->close();
        }
    }

    private function hasMemoryForManifest(int $bytes): bool
    {
        $configured = trim((string) ini_get('memory_limit'));
        if ($configured === '' || $configured === '-1') {
            return true;
        }
        if (function_exists('wp_convert_hr_to_bytes')) {
            $limit = (int) wp_convert_hr_to_bytes($configured);
        } else {
            $unit = strtolower(substr($configured, -1));
            $multiplier = $unit === 'g' ? 1073741824 : ($unit === 'm' ? 1048576 : ($unit === 'k' ? 1024 : 1));
            $limit = (int) $configured * $multiplier;
        }
        return $limit > 0 && $limit - memory_get_usage(true) >= ($bytes * 12) + 16777216;
    }

    /**
     * Check the complete signed chain again in the same request as retirement.
     * Large uploads already passed resumable verification. Keep their local copies
     * if this extra check cannot finish inside the worker's time budget.
     */
    private function verifyBeforeCleanup(string $id): string
    {
        $deadline = microtime(true) + 6.0;
        $probe = ['remote_verify' => $this->newRemoteVerification($id, [])];
        do {
            $result = $this->verifyRemoteStep($probe);
            if ($result['status'] === 'completed') {
                return 'verified';
            }
            if ($result['status'] !== 'running') {
                return 'unavailable';
            }
        } while (microtime(true) < $deadline);

        return 'deferred';
    }

    private function statePath(string $id, bool $forWrite = false): string
    {
        $base = realpath($this->storage->baseDir());
        $directory = $this->storage->baseDir() . '/remote-storage';
        $resolved = realpath($directory);
        if (!is_string($base) || !is_string($resolved) || is_link($directory) || strpos(str_replace('\\', '/', $resolved), rtrim(str_replace('\\', '/', $base), '/') . '/') !== 0) {
            return '';
        }
        $scope = $this->nativeMode === '' ? $id : $this->nativeMode . '/' . $id;
        return $this->storage->sensitiveFile($resolved . '/setup-upload-' . hash('sha256', $scope) . '.json', $forWrite);
    }

    /** @return array<string,mixed>|null */
    private function readState(string $id): ?array
    {
        $path = $this->statePath($id);
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        $raw = file_get_contents($path);
        $scope = $this->nativeMode === '' ? $id : $this->nativeMode . '/' . $id;
        $plain = is_string($raw) ? CryptoBox::reveal($raw, $this->stateKey(), 'setup-upload/' . $scope) : '';
        $state = $plain !== '' ? Json::decodeArrayRaw($plain, 0) : null;
        return is_array($state) && (string) ($state['restore_id'] ?? '') === $id ? $state : null;
    }

    /** @param array<string,mixed> $state */
    private function saveState(string $id, array $state): bool
    {
        $json = wp_json_encode($state, JSON_UNESCAPED_SLASHES);
        $scope = $this->nativeMode === '' ? $id : $this->nativeMode . '/' . $id;
        $protected = is_string($json) ? CryptoBox::protect($json, $this->stateKey(), 'setup-upload/' . $scope) : '';
        if ($protected === '') {
            return false;
        }
        $path = $this->statePath($id, true);
        $tmp = FileStorage::temporaryFile(dirname($path), 'setup-upload-');
        if (!is_string($tmp) || file_put_contents($tmp, $protected, LOCK_EX) === false) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict the private upload checkpoint before publishing it.
        chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Same-directory rename atomically publishes the complete private checkpoint.
        if (!rename($tmp, $path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove the failed private checkpoint temp file.
            unlink($tmp);
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep the published private checkpoint restricted.
        chmod($path, 0600);
        return true;
    }

    private function stateKey(): string
    {
        return hash('sha256', (string) wp_salt('auth') . '|shieldx-setup-upload', true);
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function pause(string $id, array $state, string $message): array
    {
        $state['status'] = 'paused';
        $state['message'] = $message;
        $this->saveState($id, $state);
        return $this->result('paused', $message);
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function fail(string $id, array $state, string $message, bool $localInvalid = false): array
    {
        $state['status'] = 'failed';
        $state['message'] = $message;
        $state['local_invalid'] = $localInvalid;
        $this->saveState($id, $state);
        return $this->result('failed', $message, $localInvalid);
    }

    /** @return array<string,mixed> */
    private function result(string $status, string $message, bool $localInvalid = false): array
    {
        return ['ok' => in_array($status, ['running', 'completed'], true), 'status' => $status, 'message' => $message, 'local_invalid' => $localInvalid];
    }
}
