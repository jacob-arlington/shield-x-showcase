<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_tempnam,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.rename_rename -- SHIELD-X manages private backup artifacts and its private remote-storage catalog with atomic same-directory writes and streamed archive extraction.

use ShieldX\Storage\FileStorage;

final class BackupStorageManager
{
    private const CATALOG_FILE = 'google-drive-catalog.json';
    private const CATALOG_INDEX_FILE = 'google-drive-catalog-index.json';
    private const CATALOG_SHARD_DIRECTORY = 'google-drive-catalog';
    // This is an inline-storage target, not a work or record limit. Once the
    // signed catalog grows beyond it, entries are written as independent
    // immutable records and the index remains compact.
    private const CATALOG_INLINE_TARGET_BYTES = 1048576;
    private const CATALOG_INLINE_FILE_ENTRIES = 1000;
    private const REMOTE_UPLOAD_PART_ITEMS = 256;
    private const MAX_RESTORE_ARCHIVE_COMPRESSION_RATIO = 100;

    /** @var FileStorage */
    private $storage;

    /** @var BackupStorageSettings */
    private $settings;

    /** @var GoogleDriveSettings */
    private $googleSettings;

    /** @var GoogleDriveClient */
    private $google;

    /** @var bool */
    private $catalogReadFailed = false;

    public function __construct(FileStorage $storage, ?BackupStorageSettings $settings = null, ?GoogleDriveSettings $googleSettings = null, ?GoogleDriveClient $google = null)
    {
        $this->storage = $storage;
        $this->settings = $settings ?: BackupStorageSettings::fromWordPress();
        $this->googleSettings = $googleSettings ?: GoogleDriveSettings::fromWordPress();
        $this->google = $google ?: new GoogleDriveClient($this->googleSettings);
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress());
    }

    /** @return array<string,mixed> */
    public function runSetupRestorePointUploadBatch(string $restoreId, bool $resume = false): array
    {
        return SetupRestorePointUpload::fromWordPress()->step($restoreId, $resume);
    }

    /**
     * Store and verify a conditional undo before a native updater can write.
     * Remote objects contain the signed manifest and encrypted backup artifacts.
     */
    public static function requiredNativeUpdateStorage(): ?self
    {
        $settings = BackupStorageSettings::fromWordPress();
        if (!$settings->usesGoogle()) {
            return null;
        }
        $googleSettings = GoogleDriveSettings::fromWordPress();
        $storage = new self(FileStorage::fromWordPress(), $settings, $googleSettings, new GoogleDriveClient($googleSettings, null, 5, 1));
        if (!$storage->googleReady() || !$storage->catalogReadableForWrite()) {
            throw new \RuntimeException('The required Google Drive backup is unavailable.');
        }
        return $storage;
    }

    public function uploadNativeUpdateCopy(string $directory, array $manifest): void
    {
        $id = $manifest['restore_id'];
        $folder = $this->google->ensureBackupFolderPath([$this->siteFolderName(), 'restore-points', $id]);
        if (empty($folder['ok']) || empty($folder['id'])) {
            throw new \RuntimeException('The Google Drive update backup folder is unavailable.');
        }
        $files = [];
        $uploaded = [];
        try {
            foreach (['manifest.json', 'setup-scope.receipt'] as $name) {
                $path = $directory . '/' . $name;
                $size = !is_link($path) && is_file($path) ? filesize($path) : false;
                $sha = is_int($size) && $size > 0 ? hash_file('sha256', $path) : false;
                $md5 = is_string($sha) ? md5_file($path) : false;
                if (!is_string($sha) || !is_string($md5)) {
                    throw new \RuntimeException('The private update backup files could not be verified.');
                }
                $upload = $this->google->uploadFileResumable($path, $name, (string) $folder['id']);
                $objectId = (string) ($upload['id'] ?? '');
                if (empty($upload['ok']) || $objectId === '') {
                    throw new \RuntimeException('The required Google Drive update backup could not be uploaded.');
                }
                $uploaded[] = $objectId;
                $remote = $this->google->fileAvailable($objectId);
                if (empty($remote['ok']) || ($remote['size'] ?? null) !== $size || ($remote['name'] ?? '') !== $name
                    || !hash_equals($sha, strtolower((string) ($remote['sha256Checksum'] ?? '')))
                    || !hash_equals($md5, strtolower((string) ($remote['md5Checksum'] ?? '')))) {
                    throw new \RuntimeException('Google Drive could not verify the required update backup.');
                }
                $files[] = ['relative_path' => $name, 'google_file_id' => $objectId, 'size' => $size, 'sha256' => $sha, 'md5_checksum' => $md5];
            }
            $this->commitNativeUpdateUpload($manifest, (string) $folder['id'], $files);
        } catch (\Throwable $error) {
            $this->deleteUploadedGoogleFiles($uploaded);
            $this->googleSettings->recordStatus('upload_failed', $error->getMessage());
            throw $error;
        }
    }

    public function commitNativeUpdateUpload(array $manifest, string $folder, array $files): void
    {
        $id = $manifest['restore_id'] ?? '';
        [$archiveName, $archive] = self::scopedStream($manifest, (string) ($manifest['setup_mode'] ?? ''));
        $names = ['manifest.json', 'setup-scope.receipt'];
        if ($archiveName !== '') {
            $names[] = $archiveName;
        }
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)
            || (!in_array($manifest['setup_mode'] ?? '', [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE, RestorePointManager::RATE_OPTIONS], true)
                && !RestorePointManager::isStagedChangeMode((string) ($manifest['setup_mode'] ?? '')))
            || ($manifest['scope_status'] ?? '') !== 'sealed' || !empty($manifest['include_database']) || $folder === ''
            || array_column($files, 'relative_path') !== $names
            || ($files[1]['sha256'] ?? '') !== ($manifest['scope_receipt']['sha256'] ?? null)
            || ($files[1]['size'] ?? null) !== ($manifest['scope_receipt']['size'] ?? null)
            || ($archiveName !== '' && (($files[2]['sha256'] ?? '') !== ($archive['sha256'] ?? null)
                || ($files[2]['size'] ?? null) !== ($archive['size'] ?? null)))) {
            throw new \RuntimeException('The verified update backup does not match its signed scope.');
        }
        $details = array_intersect_key($manifest, array_flip(['scope_file_targets', 'scope_option_fields', 'scope_rate_option_fields', 'scope_import_option_fields', 'scope_setup_option_fields',
            'scope_reviewed_file', 'scope_database_repair', 'scope_quarantine', 'scope_core_repair', 'scope_shadow_restore',
            'scope_scanner_trust', 'scope_lockdown_change', 'scope_requires_settings_commit',
            'scope_translation', 'scope_package_update', 'scope_file_archive']));
        $details['scope_mode'] = $manifest['setup_mode'];
        $entry = [
            'restore_id' => $id, 'created_at' => $manifest['created_at'], 'reason' => $manifest['reason'],
            'snapshot_scope' => 'setup_changes', 'snapshot_mode' => 'targeted', 'archive_format' => 'parts-v2',
            'files_count' => count($files), 'files' => $files, 'bytes_exported' => $manifest['bytes_exported'],
            'scope_summary' => $details, 'google_folder_id' => $folder, 'uploaded_at' => self::now(),
        ];
        if (!$this->updateCatalogLocked(static function (array &$catalog) use ($id, $entry): bool {
            if (isset($catalog['restore_points'][$id])) {
                return ($catalog['restore_points'][$id]['files'] ?? null) === $entry['files']
                    && ($catalog['restore_points'][$id]['google_folder_id'] ?? '') === $entry['google_folder_id'];
            }
            $catalog['restore_points'][$id] = $entry;
            return true;
        })) {
            throw new \RuntimeException('The verified update backup could not be saved in the Google Drive catalog.');
        }
        $this->googleSettings->recordStatus('upload_ok', '');
    }

    /** A queued backup may have been pruned after its worker verified the upload. */
    public function verifiedNativeUpdateObjects(string $id): array
    {
        $files = $this->scopedSetupDownloadPlan($id);
        if (count($files) !== 2 && (count($files) !== 3 || !in_array(($files[2]['name'] ?? ''), [NativePackageArchive::FILE, ScopedFileStream::FILE], true))) {
            throw new \RuntimeException('The required Google Drive update backup has an invalid file scope.');
        }
        foreach ($files as $file) {
            $remote = $this->google->fileAvailable($file['id']);
            if (empty($remote['ok']) || ($remote['size'] ?? null) !== $file['size'] || ($remote['name'] ?? '') !== $file['name']
                || !hash_equals($file['hash'], strtolower((string) ($remote['sha256Checksum'] ?? '')))
                || !hash_equals($file['md5'], strtolower((string) ($remote['md5Checksum'] ?? '')))) {
                throw new \RuntimeException('The required Google Drive update backup is missing or changed.');
            }
        }
        return $files;
    }

    public function setupUploadSiteFolderName(): string
    {
        return $this->siteFolderName();
    }

    /**
     * Commit a bounded group of already-verified remote file records.
     * @param array<int,array<string,mixed>> $records
     * @return array<string,mixed>
     */
    public function writeSetupUploadCatalogPart(string $restoreId, int $index, array $records): array
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) || $index < 0 || $index > 99999999 || !$records || count($records) > 100) {
            return [];
        }
        $files = [];
        foreach ($records as $record) {
            $relative = $this->cleanRelativePath((string) ($record['relative_path'] ?? ''));
            $id = trim((string) ($record['google_file_id'] ?? ''));
            $size = $record['size'] ?? -1;
            $sha256 = strtolower((string) ($record['sha256'] ?? ''));
            $md5 = strtolower((string) ($record['md5_checksum'] ?? ''));
            if ($relative === '' || $relative !== (string) ($record['relative_path'] ?? '') || $id === '' || !is_numeric($size) || (int) $size < 0 || preg_match('/^[a-f0-9]{64}$/', $sha256) !== 1 || preg_match('/^[a-f0-9]{32}$/', $md5) !== 1) {
                return [];
            }
            $files[] = ['relative_path' => $relative, 'google_file_id' => $id, 'size' => (int) $size, 'sha256' => $sha256, 'md5_checksum' => $md5];
        }
        $privateRoot = realpath($this->storage->baseDir());
        $remoteRoot = $this->storage->baseDir() . '/remote-storage';
        $shardRoot = $this->catalogShardRoot();
        $collection = $shardRoot . '/restore_points';
        $root = $collection . '/' . $restoreId;
        foreach ([$remoteRoot, $shardRoot, $collection, $root] as $directory) {
            if (is_link($directory)) {
                return [];
            }
        }
        $this->ensureDirectory($root);
        $resolved = realpath($root);
        if (!is_string($privateRoot) || !is_string($resolved) || !$this->pathInside($resolved, $privateRoot) || is_link($root)) {
            return [];
        }
        $path = $this->storage->sensitiveFile($root . '/files-' . sprintf('%08d', $index) . '.jsonl');
        if ($path === '' || is_link($path)) {
            return [];
        }
        $lines = [];
        foreach ($files as $file) {
            $line = wp_json_encode($file, JSON_UNESCAPED_SLASHES);
            if (!is_string($line)) {
                return [];
            }
            $lines[] = $line;
        }
        $contents = implode("\n", $lines) . "\n";
        if (file_exists($path)) {
            $existing = is_readable($path) ? file_get_contents($path) : false;
            if (!is_string($existing) || !hash_equals(hash('sha256', $existing), hash('sha256', $contents))) {
                return [];
            }
        }
        return $this->writeCatalogFilePart($root, 'restore_points', $restoreId, $index, $files) ?? [];
    }

    /** @param array<string,mixed> $descriptor */
    public function verifySetupUploadCatalogPart(array $descriptor): bool
    {
        if ((int) ($descriptor['items'] ?? 0) < 1 || (int) $descriptor['items'] > 100 || (int) ($descriptor['bytes'] ?? 0) < 1 || (int) $descriptor['bytes'] > 2097152) {
            return false;
        }
        $this->catalogReadFailed = false;
        $count = 0;
        foreach ($this->catalogFileEntries(['files_parts' => [$descriptor]]) as $entry) {
            $count++;
        }
        return !$this->catalogReadFailed && $count === (int) $descriptor['items'];
    }

    /**
     * Return a bounded page of signed catalog objects for remote verification.
     * @param array<string,mixed> $cursor
     * @return array<string,mixed>
     */
    public function nextSetupUploadAncestorObject(string $restoreId, array $cursor = []): array
    {
        $failure = ['ok' => false, 'found' => false, 'message' => 'The Google Drive backup catalog failed integrity verification.'];
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            return $failure;
        }
        $entry = $this->setupUploadCatalogRecord($restoreId);
        if ($entry === null) {
            return $failure;
        }
        if ($entry === []) {
            return ['ok' => true, 'found' => false, 'done' => true, 'objects' => []];
        }
        $mode = (string) ($entry['snapshot_mode'] ?? '');
        $base = (string) ($entry['base_restore_id'] ?? '');
        if ($mode === '' && $base === '') {
            $mode = 'full';
        }
        if (!in_array($mode, ['full', 'incremental'], true) || ($mode === 'incremental' && (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $base) !== 1 || $base === $restoreId)) || ($mode === 'full' && $base !== '')) {
            return $failure;
        }
        $stage = (string) ($cursor['stage'] ?? 'restore');
        $position = max(0, (int) ($cursor['position'] ?? 0));
        $partIndex = max(0, (int) ($cursor['part'] ?? 0));
        $manifestSeen = !empty($cursor['manifest_seen']);
        $databaseSeen = !empty($cursor['database_seen']);
        $objects = [];
        if ($stage === 'restore') {
            $archiveId = (string) ($entry['archive_google_file_id'] ?? '');
            if ($archiveId !== '') {
                $objects[] = ['id' => $archiveId, 'size' => (int) ($entry['archive_size'] ?? -1), 'md5Checksum' => (string) ($entry['archive_md5_checksum'] ?? '')];
                $manifestSeen = true;
                $stage = 'database';
            } else {
                $stage = 'restore_inline';
            }
        } elseif ($stage === 'restore_inline' || $stage === 'database_inline') {
            $prefix = $stage === 'database_inline' ? 'database_' : '';
            $key = $prefix . 'files';
            $files = isset($entry[$key]) && is_array($entry[$key]) ? array_values($entry[$key]) : [];
            foreach (array_slice($files, $position, 100) as $file) {
                if (!is_array($file) || empty($file['google_file_id']) || (int) ($file['size'] ?? -1) < 0) {
                    return $failure;
                }
                $objects[] = ['id' => (string) $file['google_file_id'], 'size' => (int) $file['size'], 'md5Checksum' => (string) ($file['md5_checksum'] ?? '')];
                $manifestSeen = $manifestSeen || ($prefix === '' && (string) ($file['relative_path'] ?? '') === 'manifest.json');
                $databaseSeen = $databaseSeen || $prefix !== '';
                $position++;
            }
            if ($position >= count($files)) {
                $stage = $prefix === '' ? 'restore_parts' : 'database_parts';
                $position = 0;
                $partIndex = 0;
            }
        } elseif ($stage === 'restore_parts' || $stage === 'database_parts') {
            $prefix = $stage === 'database_parts' ? 'database_' : '';
            $key = $prefix . 'files_parts';
            $parts = isset($entry[$key]) && is_array($entry[$key]) ? array_values($entry[$key]) : [];
            if ($partIndex >= count($parts)) {
                $stage = $prefix === '' ? 'database' : 'done';
                $partIndex = 0;
                $position = 0;
            } else {
                $part = $parts[$partIndex];
                if (!is_array($part) || (int) ($part['bytes'] ?? 0) < 1 || (int) $part['bytes'] > 8388608 || (int) ($part['items'] ?? 0) < 1 || (int) $part['items'] > 1000) {
                    return $failure;
                }
                $this->catalogReadFailed = false;
                $rows = iterator_to_array($this->catalogFileEntries(['files_parts' => [$part]]), false);
                if ($this->catalogReadFailed || count($rows) !== (int) $part['items'] || $position > count($rows)) {
                    return $failure;
                }
                foreach (array_slice($rows, $position, 100) as $file) {
                    if (empty($file['google_file_id']) || (int) ($file['size'] ?? -1) < 0) {
                        return $failure;
                    }
                    $objects[] = ['id' => (string) $file['google_file_id'], 'size' => (int) $file['size'], 'md5Checksum' => (string) ($file['md5_checksum'] ?? '')];
                    $manifestSeen = $manifestSeen || ($prefix === '' && (string) ($file['relative_path'] ?? '') === 'manifest.json');
                    $databaseSeen = $databaseSeen || $prefix !== '';
                    $position++;
                }
                if ($position >= count($rows)) {
                    $partIndex++;
                    $position = 0;
                }
            }
        } elseif ($stage === 'database') {
            if (!$manifestSeen) {
                return $failure;
            }
            $databaseId = (string) ($entry['database_backup_id'] ?? '');
            $remoteId = (string) ($entry['database_google_file_id'] ?? '');
            if ($databaseId === '') {
                $stage = 'done';
            } elseif ($remoteId !== '') {
                $objects[] = ['id' => $remoteId, 'size' => (int) ($entry['database_size'] ?? -1), 'md5Checksum' => (string) ($entry['database_md5_checksum'] ?? '')];
                $databaseSeen = true;
                $stage = 'done';
            } else {
                $stage = 'database_inline';
            }
        } elseif ($stage !== 'done') {
            return $failure;
        }
        if ($stage === 'done' && (!$manifestSeen || (!empty($entry['database_backup_id']) && !$databaseSeen))) {
            return $failure;
        }
        foreach ($objects as $object) {
            if ($object['id'] === '' || $object['size'] < 0 || ($object['md5Checksum'] !== '' && preg_match('/^[a-f0-9]{32}$/i', $object['md5Checksum']) !== 1)) {
                return $failure;
            }
        }
        return ['ok' => true, 'found' => true, 'done' => $stage === 'done', 'base_restore_id' => $mode === 'incremental' ? $base : '', 'objects' => $objects,
            'cursor' => ['stage' => $stage, 'position' => $position, 'part' => $partIndex, 'manifest_seen' => $manifestSeen, 'database_seen' => $databaseSeen]];
    }

    /** @return array<string,mixed>|null Null means invalid; [] means absent. */
    private function setupUploadCatalogRecord(string $restoreId): ?array
    {
        $indexPath = $this->catalogIndexPath();
        if (is_file($indexPath)) {
            $size = @filesize($indexPath);
            $raw = is_int($size) && $size <= 8388608 && is_readable($indexPath) ? file_get_contents($indexPath) : false;
            $index = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
            if (!is_array($index) || (int) ($index['version'] ?? 0) !== 2 || empty($index['catalog_hmac']) || !hash_equals((string) $index['catalog_hmac'], $this->catalogHmac($index))) {
                return null;
            }
            $metadata = $index['restore_points'][$restoreId] ?? null;
            if ($metadata === null) {
                return [];
            }
            $path = $this->catalogShardPath('restore_points', $restoreId);
            $size = is_file($path) ? @filesize($path) : false;
            $raw = is_int($size) && $size <= 8388608 && is_readable($path) ? file_get_contents($path) : false;
            $record = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
            if (!is_array($metadata) || !is_array($record) || strlen((string) $raw) !== (int) ($metadata['bytes'] ?? -1) || !hash_equals((string) ($metadata['sha256'] ?? ''), hash('sha256', (string) $raw)) || (string) ($record['restore_id'] ?? '') !== $restoreId) {
                return null;
            }
            return $record;
        }
        $path = $this->catalogPath();
        if (is_file($path) && ((int) @filesize($path) > 8388608 || !is_readable($path))) {
            return null;
        }
        $this->catalogReadFailed = false;
        $catalog = $this->readCatalog();
        if ($this->catalogReadFailed) {
            return null;
        }
        return isset($catalog['restore_points'][$restoreId]) && is_array($catalog['restore_points'][$restoreId]) ? $catalog['restore_points'][$restoreId] : [];
    }

    /**
     * Publish the catalog only after the resumable worker verified every remote object.
     * @param array<int,array<string,mixed>> $parts
     * @param array<string,mixed> $database
     * @return array<string,mixed>
     */
    public function commitSetupRestorePointUpload(string $restoreId, string $rootFolderId, array $parts, int $fileCount, array $database): array
    {
        $failure = ['ok' => false, 'message' => 'Google Drive catalog could not be committed. The local restore point was retained.'];
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) || trim($rootFolderId) === '' || $fileCount < 1 || !$parts || !$this->catalogReadableForWrite()) {
            return $failure;
        }
        $manifest = (new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage)))->completedLocalManifest($restoreId);
        if (!$manifest || !in_array((string) ($manifest['format'] ?? 'shieldx-restore-point-v1'), ['shieldx-restore-point-v1', 'shieldx-restore-point-v2'], true)) {
            return $failure;
        }
        $total = 0;
        foreach (array_values($parts) as $index => $part) {
            $expectedPath = 'restore_points/' . $restoreId . '/files-' . sprintf('%08d', $index) . '.jsonl';
            if (!is_array($part) || (string) ($part['path'] ?? '') !== $expectedPath || (int) ($part['items'] ?? 0) < 1 || (int) $part['items'] > 100 || (int) ($part['bytes'] ?? 0) < 1 || preg_match('/^[a-f0-9]{64}$/', (string) ($part['sha256'] ?? '')) !== 1) {
                return $failure;
            }
            $total += (int) $part['items'];
        }
        if ($total !== $fileCount) {
            return $failure;
        }
        $databaseId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        $setupEvents = (string) ($manifest['scope_events']['status'] ?? '');
        $requiresDatabaseArchive = !empty($manifest['include_database'])
            && !(($manifest['snapshot_scope'] ?? '') === 'setup_changes' && in_array($setupEvents, ['captured_empty', 'unchanged'], true));
        if ($requiresDatabaseArchive) {
            if ($this->targetedUploadPinsEnabled()) {
                try {
                    $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
                    $protected = $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $restoreId): bool {
                        return $registry->hasPin($databaseId, SetupDownloadPin::uploadOperationId($restoreId));
                    });
                    if (!$protected) { return $failure; }
                } catch (\Throwable $error) { return $failure; }
            }
            $path = $this->localDatabaseBackupPath($databaseId);
            if ($path === '' || (string) ($database['id'] ?? '') === '' || (string) ($database['name'] ?? '') !== basename($path) || (int) ($database['size'] ?? -1) !== (int) filesize($path) || preg_match('/^[a-f0-9]{32}$/', strtolower((string) ($database['md5Checksum'] ?? ''))) !== 1) {
                return $failure;
            }
        } elseif ($databaseId !== '' || $database !== []) {
            return $failure;
        }
        $entry = [
            'restore_id' => $restoreId,
            'created_at' => (string) ($manifest['created_at'] ?? ''),
            'reason' => (string) ($manifest['reason'] ?? ''),
            'files_count' => $fileCount,
            'hashes_count' => (int) ($manifest['hashes_count'] ?? 0),
            'indexed_files_count' => (int) ($manifest['indexed_files_count'] ?? 0),
            'bytes_exported' => (int) ($manifest['bytes_exported'] ?? 0),
            'snapshot_scope' => (string) ($manifest['snapshot_scope'] ?? ''),
            'snapshot_mode' => (string) ($manifest['snapshot_mode'] ?? 'full'),
            'base_restore_id' => (string) ($manifest['base_restore_id'] ?? ''),
            'database_backup_id' => $databaseId,
            'database_warning_count' => max(0, (int) ($manifest['database_backup']['warning_count'] ?? 0)),
            'database_warning_details' => $this->sanitizeWarningDetails((array) ($manifest['database_backup']['warning_details'] ?? [])),
            'database_google_file_id' => (string) ($database['id'] ?? ''),
            'database_file_name' => (string) ($database['name'] ?? ''),
            'database_archive_format' => $databaseId !== '' ? $this->databaseBackupArchiveFormat($path) : '',
            'database_size' => (int) ($database['size'] ?? 0),
            'database_md5_checksum' => strtolower((string) ($database['md5Checksum'] ?? '')),
            'truncated' => false,
            'google_folder_id' => $rootFolderId,
            'archive_format' => 'parts-v2',
            'files' => [],
            'files_parts' => array_values($parts),
            'scope_summary' => array_intersect_key($manifest, array_flip(['scope_events', 'scope_setup_option_fields', 'scope_file_targets'])),
            'uploaded_at' => self::now(),
        ];
        $saved = $this->updateCatalogLocked(static function (array &$catalog) use ($restoreId, $entry): bool {
            $existing = $catalog['restore_points'][$restoreId] ?? null;
            if (is_array($existing)) {
                // Re-entry after a committed catalog must never replace its file IDs.
                foreach (['google_folder_id', 'database_backup_id', 'database_google_file_id', 'files_parts'] as $key) {
                    if (($existing[$key] ?? null) !== $entry[$key]) {
                        return false;
                    }
                }
                return true;
            }
            $catalog['restore_points'][$restoreId] = $entry;
            return true;
        });
        if (!$saved) {
            return $failure;
        }
        $this->googleSettings->recordStatus('upload_ok', '');
        return ['ok' => true, 'message' => 'Google Drive restore point uploaded.'];
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(): array
    {
        $catalog = $this->readCatalog();

        return [
            'mode' => $this->settings->mode(),
            'uses_google' => $this->settings->usesGoogle(),
            'keeps_local' => $this->settings->keepsLocal(),
            'google' => $this->googleSettings->summary(),
            'remote_counts' => [
                'database_backups' => count((array) ($catalog['database_backups'] ?? [])),
                'restore_points' => count((array) ($catalog['restore_points'] ?? [])),
            ],
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function saveMode(string $mode, bool $exactName = false): array
    {
        $mode = BackupStorageSettings::sanitizeMode($mode);
        if (in_array($mode, [BackupStorageSettings::MODE_GOOGLE, BackupStorageSettings::MODE_BOTH], true) && !$this->googleReady()) {
            $this->settings->save(['mode' => BackupStorageSettings::MODE_LOCAL], $exactName);

            return [
                'ok' => false,
                'mode' => BackupStorageSettings::MODE_LOCAL,
                'message' => 'Connect Google Drive before selecting Google storage. Local storage remains active.',
            ];
        }

        $this->settings->save(['mode' => $mode], $exactName);

        return [
            'ok' => true,
            'mode' => $mode,
            'message' => 'Backup storage mode saved.',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function startGoogleAuth(): array
    {
        if (!GoogleDriveSettings::secretStorageReady()) {
            $message = 'OpenSSL and WordPress salts are required before Google Drive can store tokens locally.';
            $this->googleSettings->recordStatus('secret_storage_unavailable', $message);

            return [
                'ok' => false,
                'message' => $message,
            ];
        }

        $result = $this->google->startDeviceAuthorization();
        if (empty($result['ok'])) {
            $this->googleSettings->recordStatus('auth_start_failed', (string) ($result['message'] ?? 'Google authorization failed.'));

            return $result;
        }

        $this->googleSettings->saveDeviceAuthorization($result);

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    public function completeGoogleAuth(): array
    {
        $deviceCode = $this->googleSettings->deviceCode();
        if ($deviceCode === '') {
            return [
                'ok' => false,
                'message' => 'No pending Google authorization was found.',
            ];
        }

        $result = $this->google->completeDeviceAuthorization($deviceCode);
        if (empty($result['ok'])) {
            $this->googleSettings->recordStatus((string) ($result['status'] ?? 'auth_pending'), (string) ($result['message'] ?? 'Google authorization is not complete.'));

            return $result;
        }

        $refreshToken = (string) ($result['refresh_token'] ?? '');
        if ($refreshToken === '') {
            $message = 'Google did not return a refresh token. Disconnect and authenticate again.';
            $this->googleSettings->recordStatus('missing_refresh_token', $message);

            return [
                'ok' => false,
                'message' => $message,
            ];
        }

        $pending = new GoogleDriveSettings(array_merge($this->googleSettings->all(), [
            'refresh_token' => $refreshToken,
            'status' => GoogleDriveSettings::STATUS_CONNECTED,
        ]));
        $client = new GoogleDriveClient($pending);
        $about = $client->about();
        $root = $client->ensureRootFolder();

        if (empty($about['ok']) || empty($root['ok'])) {
            $message = (string) ($about['message'] ?? $root['message'] ?? 'Google Drive setup could not be verified.');
            $this->googleSettings->recordStatus('connection_verify_failed', $message);

            return [
                'ok' => false,
                'message' => $message,
            ];
        }

        $this->googleSettings->saveConnected($refreshToken, (string) ($about['email'] ?? ''), (string) ($root['id'] ?? ''));

        return [
            'ok' => true,
            'message' => 'Google Drive connected.',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function disconnectGoogle(): array
    {
        $revoke = $this->google->revokeRefreshToken();
        $this->googleSettings->disconnect();
        $this->settings->save(['mode' => BackupStorageSettings::MODE_LOCAL]);

        $result = [
            'ok' => true,
            'message' => 'Google Drive disconnected.',
        ];

        if (empty($revoke['ok'])) {
            $result['warning_count'] = 1;
            $result['warning'] = (string) ($revoke['message'] ?? 'Google Drive token revocation failed.');
        }

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    public function testGoogleConnection(): array
    {
        $result = $this->google->about();
        if (empty($result['ok'])) {
            $this->googleSettings->recordStatus('test_failed', (string) ($result['message'] ?? 'Google Drive connection test failed.'));

            return $result;
        }

        $this->googleSettings->recordStatus('test_ok', '');

        return [
            'ok' => true,
            'message' => 'Google Drive connection works.',
        ];
    }

    /**
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    public function handleDatabaseBackupCreated(array $result): array
    {
        if ($this->targetedUploadPinsEnabled() && !empty($result['ok']) && $this->settings->usesGoogle()) {
            $id = (string) ($result['backup_id'] ?? '');
            return $this->withDatabaseUploadPin($id, substr(hash('sha256', 'shieldx-db-upload:' . $id), 0, 32), function () use ($result): array { return $this->uploadCreatedDatabaseBackup($result); }, $result);
        }
        return $this->uploadCreatedDatabaseBackup($result);
    }

    public function advancePreparedDatabaseRestoreUpload(array $backup, array $state): array
    {
        $id = $backup['backup_id'];
        $path = $this->databaseBackupTargetPath($id, ['archive_format' => 'zip']);
        if ($path !== ($backup['_path'] ?? '') || empty($backup['restore_intent']['drive_required'])) {
            throw new \RuntimeException('The encrypted database restore backup is unavailable.');
        }
        $folder = '';
        if ($state['phase'] === 'session') {
            $resolved = $this->google->ensureBackupFolderPath([$this->siteFolderName(), 'database-backups']);
            $folder = !empty($resolved['ok']) ? (string) ($resolved['id'] ?? '') : '';
        }
        $next = DatabaseRestoreBackupUpload::step($this->google, $folder, $path, $state);
        if (($next['phase'] ?? '') !== 'verified') {
            return $next;
        }
        $entry = [
            'backup_id' => $id,
            'created_at' => (string) $backup['created_at'],
            'archive_format' => 'zip',
            'file_name' => basename($path),
            'size' => (int) $state['identity']['size'],
            'md5_checksum' => $state['md5'],
            'sha256_checksum' => $state['sha256'],
            'google_file_id' => $state['remote_id'],
            'google_size' => (int) $state['identity']['size'],
            'google_md5_checksum' => $state['md5'],
            'pre_change_restore' => true,
            'table_count' => count($backup['tables']),
            'table_scope' => array_slice(array_column($backup['tables'], 'name'), 0, 30),
            'rows_exported' => (int) $backup['rows_exported'],
            'uploaded_at' => self::now(),
        ];
        if (!$this->updateCatalogLocked(static function (array &$catalog) use ($id, $entry): bool {
            $catalog['database_backups'][$id] = $entry;
            return true;
        })) {
            throw new \RuntimeException('The verified database restore backup could not be added to the private Drive catalog.');
        }
        return array_replace($next, ['phase' => 'apply_ready']);
    }

    public function assertPreparedDatabaseRestoreUpload(string $id, array $state): void
    {
        $entry = $this->readCatalog()['database_backups'][$id] ?? [];
        $available = $this->google->fileAvailable($state['remote_id'] ?? '');
        if ($this->catalogReadFailed || empty($entry['pre_change_restore']) || empty($available['ok'])
            || ($entry['google_file_id'] ?? '') !== ($state['remote_id'] ?? null)
            || ($available['name'] ?? '') !== $id . '.zip' || ($available['size'] ?? -1) !== ($entry['size'] ?? null)
            || ($entry['sha256_checksum'] ?? '') !== ($state['sha256'] ?? null)
            || !hash_equals($state['sha256'], strtolower($available['sha256Checksum']))
            || !hash_equals($state['md5'], strtolower($available['md5Checksum']))) {
            throw new \RuntimeException('The required Google Drive database backup failed verification. The restore did not start.');
        }
    }

    public function retirePreparedDatabaseRestoreBackup(string $path): void
    {
        if (!$this->settings->keepsLocal() && !is_link($path)) {
            $this->deleteLocalFileIfSafe($path, $this->databaseBackupDirectory());
        }
    }

    /** @param array<string,mixed> $result @return array<string,mixed> */
    private function uploadCreatedDatabaseBackup(array $result): array
    {
        if (empty($result['ok']) || !$this->settings->usesGoogle()) {
            return $this->withStorageState($result, 'local', 'local');
        }

        $backupId = (string) ($result['backup_id'] ?? '');
        $path = (string) ($result['path'] ?? '');
        if ($backupId === '' || $path === '' || !is_file($path)) {
            return $this->withStorageState($result, 'local', 'failed', 'Local database backup was not found for Google upload.');
        }

        if (!$this->googleReady()) {
            $message = $this->googleUnavailableMessage();
            $this->googleSettings->recordStatus('upload_skipped', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        if (!$this->catalogReadableForWrite()) {
            $message = 'The Google Drive backup catalog failed integrity verification. Local backup was retained and the remote catalog must be reviewed before uploading more backups.';
            $this->googleSettings->recordStatus('catalog_invalid', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        $siteFolder = $this->siteFolderName();
        $folder = $this->google->ensureBackupFolderPath([$siteFolder, 'database-backups']);
        if (empty($folder['ok'])) {
            $message = (string) ($folder['message'] ?? 'Google Drive folder could not be prepared.');
            $this->googleSettings->recordStatus('upload_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        $uploadName = basename($path);
        $databaseManifest = $this->readDatabaseBackupArchiveManifest($path, $backupId);
        $isPartBasedDatabase = (string) ($databaseManifest['format'] ?? '') === 'shieldx-db-json-v2';
        $upload = $isPartBasedDatabase
            ? $this->uploadDatabaseBackupParts($path, $backupId, (string) ($folder['id'] ?? ''))
            : $this->google->uploadFileResumable($path, $uploadName, (string) ($folder['id'] ?? ''), $this->databaseBackupMimeType($path));
        if (empty($upload['ok'])) {
            $message = (string) ($upload['message'] ?? 'Google Drive upload failed.');
            $this->googleSettings->recordStatus('upload_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        $entry = [
            'backup_id' => $backupId,
            'created_at' => (string) ($result['created_at'] ?? $this->createdAtFromBackupFile($path)),
            'table_count' => (int) ($result['tables'] ?? $result['table_count'] ?? 0),
            'rows_exported' => (int) ($result['rows_exported'] ?? 0),
            'warning_count' => max(0, (int) ($result['warning_count'] ?? 0)),
            'warning_details' => $this->sanitizeWarningDetails((array) ($result['warning_details'] ?? [])),
            'size' => (int) ($result['size'] ?? (is_file($path) ? filesize($path) : 0)),
            'md5_checksum' => is_file($path) ? (string) md5_file($path) : '',
            'file_name' => $uploadName,
            'archive_format' => $isPartBasedDatabase ? 'parts-v2' : $this->databaseBackupArchiveFormat($path),
            'parts_format_version' => $isPartBasedDatabase ? 2 : 0,
            'google_file_id' => $isPartBasedDatabase ? '' : (string) ($upload['id'] ?? ''),
            'google_size' => $isPartBasedDatabase ? 0 : (int) ($upload['size'] ?? 0),
            'google_md5_checksum' => $isPartBasedDatabase ? '' : (string) ($upload['md5Checksum'] ?? ''),
            'files' => $isPartBasedDatabase && isset($upload['files']) && is_array($upload['files']) ? $upload['files'] : [],
            'files_parts' => $isPartBasedDatabase && isset($upload['files_parts']) && is_array($upload['files_parts']) ? $upload['files_parts'] : [],
            'files_count' => $isPartBasedDatabase ? max(0, (int) ($upload['files_count'] ?? 0)) : 0,
            'uploaded_at' => self::now(),
        ];
        $verified = $this->verifyDatabaseBackupGoogleFile($entry);
        if (empty($verified['ok'])) {
            $message = (string) ($verified['message'] ?? 'Google Drive upload could not be verified. Local backup was retained.');
            $this->deleteUploadedGoogleFiles(array_merge(
                [(string) ($entry['google_file_id'] ?? '')],
                $isPartBasedDatabase && isset($upload['uploaded_ids']) && is_array($upload['uploaded_ids']) ? $upload['uploaded_ids'] : []
            ));
            $this->googleSettings->recordStatus('upload_verify_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        if (!$this->updateCatalogLocked(function (array &$catalog) use ($backupId, $entry): bool {
            $catalog['database_backups'][$backupId] = $entry;

            return true;
        })) {
            $message = 'Google Drive upload completed, but SHIELD-X could not save the private remote catalog. Local backup was retained.';
            $this->deleteUploadedGoogleFiles(array_merge(
                [(string) ($entry['google_file_id'] ?? '')],
                $isPartBasedDatabase && isset($upload['uploaded_ids']) && is_array($upload['uploaded_ids']) ? $upload['uploaded_ids'] : []
            ));
            $this->googleSettings->recordStatus('catalog_write_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }
        $this->googleSettings->recordStatus('upload_ok', '');

        if (!$this->settings->keepsLocal() && !$this->targetedUploadPinsEnabled()) {
            $this->deleteLocalFileIfSafe($path, $this->databaseBackupDirectory());
        }

        return $this->withStorageState($result, $this->settings->mode(), 'uploaded', !$this->settings->keepsLocal() && $this->targetedUploadPinsEnabled()
            ? 'The remote backup was verified. Local cleanup is deferred until all backup references can be verified.' : '');
    }

    /**
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    public function handleRestorePointCreated(array $result): array
    {
        $databaseId = (string) ($result['database_backup_id'] ?? '');
        if ($this->targetedUploadPinsEnabled() && !empty($result['ok']) && $this->settings->usesGoogle() && $databaseId !== '') {
            $restoreId = (string) ($result['restore_id'] ?? '');
            return $this->withDatabaseUploadPin($databaseId, substr(hash('sha256', 'shieldx-restore-upload:' . $restoreId), 0, 32), function () use ($result): array { return $this->uploadCreatedRestorePoint($result); }, $result);
        }
        return $this->uploadCreatedRestorePoint($result);
    }

    /** @param array<string,mixed> $result @return array<string,mixed> */
    private function uploadCreatedRestorePoint(array $result): array
    {
        if (empty($result['ok']) || !$this->settings->usesGoogle()) {
            return $this->withStorageState($result, 'local', 'local');
        }

        $restoreId = (string) ($result['restore_id'] ?? '');
        $directory = (string) ($result['path'] ?? '');
        if ($restoreId === '' || $directory === '' || !is_dir($directory)) {
            return $this->withStorageState($result, 'local', 'failed', 'Local restore point was not found for Google upload.');
        }

        if (!$this->googleReady()) {
            $message = $this->googleUnavailableMessage();
            $this->googleSettings->recordStatus('upload_skipped', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        if (!$this->catalogReadableForWrite()) {
            $message = 'The Google Drive backup catalog failed integrity verification. Local restore point was retained and the remote catalog must be reviewed before uploading more restore points.';
            $this->googleSettings->recordStatus('catalog_invalid', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        $siteFolder = $this->siteFolderName();
        $folder = $this->google->ensureBackupFolderPath([$siteFolder, 'restore-points', $restoreId]);
        if (empty($folder['ok'])) {
            $message = (string) ($folder['message'] ?? 'Google Drive folder could not be prepared.');
            $this->googleSettings->recordStatus('upload_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        $manifest = $this->readJson($this->storage->restoreManifest($directory));
        $isPartBasedRestorePoint = (string) ($manifest['format'] ?? '') === 'shieldx-restore-point-v2';
        $upload = $isPartBasedRestorePoint
            ? $this->uploadRestorePointParts($directory, $restoreId, (string) ($folder['id'] ?? ''))
            : $this->uploadRestorePointArchive($directory, $restoreId, (string) ($folder['id'] ?? ''));
        if (empty($upload['ok'])) {
            $message = (string) ($upload['message'] ?? 'Google Drive restore point upload failed.');
            $this->googleSettings->recordStatus('upload_failed', $message);

            $status = !empty($upload['resumable']) ? 'paused' : 'failed';

            return $this->withStorageState($result, $this->settings->mode(), $status, $message);
        }

        $databaseFile = '';
        $databaseUpload = [];
        $databaseSize = 0;
        $databaseMd5 = '';
        $databasePartBased = false;
        $databaseBackupId = (string) ($result['database_backup_id'] ?? '');
        if ($databaseBackupId !== '') {
            $databaseFile = $this->localDatabaseBackupPath($databaseBackupId);
            if ($databaseFile !== '') {
                $databaseSize = (int) filesize($databaseFile);
                $databaseMd5 = (string) md5_file($databaseFile);
                $databaseManifest = $this->readDatabaseBackupArchiveManifest($databaseFile, $databaseBackupId);
                $databasePartBased = (string) ($databaseManifest['format'] ?? '') === 'shieldx-db-json-v2';
                $databaseFolder = $this->google->ensureFolder('database', (string) ($folder['id'] ?? ''));
                if (empty($databaseFolder['ok'])) {
                    $message = (string) ($databaseFolder['message'] ?? 'Google Drive database folder could not be prepared.');
                    $this->googleSettings->recordStatus('upload_failed', $message);

                    return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
                }
                $databaseUpload = $databasePartBased
                    ? $this->uploadDatabaseBackupParts($databaseFile, $databaseBackupId, (string) ($databaseFolder['id'] ?? ''))
                    : $this->google->uploadFileResumable($databaseFile, basename($databaseFile), (string) ($databaseFolder['id'] ?? ''), $this->databaseBackupMimeType($databaseFile));
                if (empty($databaseUpload['ok'])) {
                    $message = (string) ($databaseUpload['message'] ?? 'Google Drive database backup upload failed.');
                    $this->googleSettings->recordStatus('upload_failed', $message);

                    $status = !empty($databaseUpload['resumable']) ? 'paused' : 'failed';

                    return $this->withStorageState($result, $this->settings->mode(), $status, $message);
                }
            }
        }

        $uploadedIds = isset($upload['uploaded_ids']) && is_array($upload['uploaded_ids'])
            ? array_values(array_filter(array_map('strval', $upload['uploaded_ids'])))
            : [];
        $databaseUploadedIds = isset($databaseUpload['uploaded_ids']) && is_array($databaseUpload['uploaded_ids'])
            ? array_values(array_filter(array_map('strval', $databaseUpload['uploaded_ids'])))
            : [];
        $entry = [
            'restore_id' => $restoreId,
            'created_at' => (string) ($manifest['created_at'] ?? ''),
            'reason' => (string) ($manifest['reason'] ?? ''),
            'files_count' => max(0, (int) ($upload['files_count'] ?? ($manifest['files_count'] ?? $result['files'] ?? 0))),
            'hashes_count' => (int) ($manifest['hashes_count'] ?? 0),
            'indexed_files_count' => (int) ($manifest['indexed_files_count'] ?? 0),
            'bytes_exported' => (int) ($manifest['bytes_exported'] ?? $result['bytes_exported'] ?? 0),
            'snapshot_scope' => (string) ($manifest['snapshot_scope'] ?? ''),
            'snapshot_mode' => (string) ($manifest['snapshot_mode'] ?? 'full'),
            'base_restore_id' => (string) ($manifest['base_restore_id'] ?? ''),
            'database_backup_id' => $databaseBackupId,
            'database_warning_count' => max(0, (int) ($result['database_warning_count'] ?? 0)),
            'database_warning_details' => $this->sanitizeWarningDetails((array) ($result['database_warning_details'] ?? [])),
            'database_google_file_id' => $databasePartBased ? '' : (string) ($databaseUpload['id'] ?? ''),
            'database_file_name' => $databaseFile !== '' ? basename($databaseFile) : '',
            'database_archive_format' => $databaseFile !== '' ? ($databasePartBased ? 'parts-v2' : $this->databaseBackupArchiveFormat($databaseFile)) : '',
            'database_parts_format_version' => $databasePartBased ? 2 : 0,
            'database_files' => $databasePartBased && isset($databaseUpload['files']) && is_array($databaseUpload['files']) ? $databaseUpload['files'] : [],
            'database_files_parts' => $databasePartBased && isset($databaseUpload['files_parts']) && is_array($databaseUpload['files_parts']) ? $databaseUpload['files_parts'] : [],
            'database_files_count' => $databasePartBased ? max(0, (int) ($databaseUpload['files_count'] ?? 0)) : 0,
            'database_size' => $databaseSize,
            'database_md5_checksum' => $databaseMd5,
            'database_google_size' => $databasePartBased ? 0 : (int) ($databaseUpload['size'] ?? 0),
            'database_google_md5_checksum' => $databasePartBased ? '' : (string) ($databaseUpload['md5Checksum'] ?? ''),
            'truncated' => !empty($manifest['truncated']),
            'google_folder_id' => (string) ($folder['id'] ?? ''),
            'archive_google_file_id' => (string) ($upload['archive_google_file_id'] ?? ''),
            'archive_name' => (string) ($upload['archive_name'] ?? ''),
            'archive_size' => (int) ($upload['archive_size'] ?? 0),
            'archive_md5_checksum' => (string) ($upload['archive_md5_checksum'] ?? ''),
            'archive_google_size' => (int) ($upload['archive_google_size'] ?? 0),
            'archive_google_md5_checksum' => (string) ($upload['archive_google_md5_checksum'] ?? ''),
            'archive_format' => $isPartBasedRestorePoint ? 'parts-v2' : 'zip',
            'files' => isset($upload['files']) && is_array($upload['files']) ? $upload['files'] : [],
            'files_parts' => isset($upload['files_parts']) && is_array($upload['files_parts']) ? $upload['files_parts'] : [],
            'uploaded_at' => self::now(),
        ];
        $verified = $this->verifyRestorePointGoogleFiles($entry, $databaseBackupId !== '');
        if (empty($verified['ok'])) {
            $message = (string) ($verified['message'] ?? 'Google Drive restore point upload could not be verified. Local restore point was retained.');
            $this->deleteUploadedGoogleFiles(array_merge($uploadedIds, $databaseUploadedIds, [
                (string) ($entry['archive_google_file_id'] ?? ''),
                (string) ($entry['database_google_file_id'] ?? ''),
            ]));
            $this->googleSettings->recordStatus('upload_verify_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }

        if (!$this->updateCatalogLocked(function (array &$catalog) use ($restoreId, $entry): bool {
            $catalog['restore_points'][$restoreId] = $entry;

            return true;
        })) {
            $message = 'Google Drive upload completed, but SHIELD-X could not save the private remote catalog. Local restore point was retained.';
            $this->deleteUploadedGoogleFiles(array_merge($uploadedIds, $databaseUploadedIds, [
                (string) ($entry['archive_google_file_id'] ?? ''),
                (string) ($entry['database_google_file_id'] ?? ''),
            ]));
            $this->googleSettings->recordStatus('catalog_write_failed', $message);

            return $this->withStorageState($result, $this->settings->mode(), 'failed', $message);
        }
        $this->googleSettings->recordStatus('upload_ok', '');

        if (!$this->settings->keepsLocal() && !$this->targetedUploadPinsEnabled()) {
            $this->deleteLocalDirectoryIfSafe($directory, $this->restorePointDirectory());
            if ($databaseFile !== '') {
                $this->deleteLocalFileIfSafe($databaseFile, $this->databaseBackupDirectory());
            }
        }

        return $this->withStorageState($result, $this->settings->mode(), 'uploaded', !$this->settings->keepsLocal() && $this->targetedUploadPinsEnabled()
            ? 'The remote backup was verified. Local cleanup is deferred until all backup references can be verified.' : '');
    }

    public function ensureDatabaseBackupLocal(string $backupId): bool
    {
        $backupId = strtolower(trim($backupId));
        if (!$this->targetedUploadPinsEnabled()) { return $this->downloadDatabaseBackupLocal($backupId); }
        try {
            return (bool) DatabaseDownloadPin::withLock($this->storage, $backupId, function () use ($backupId): bool {
                if ($this->localDatabaseBackupPath($backupId) === '') {
                    TargetedMutationFence::requireRecoveryPreparation();
                }
                $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
                $operation = DatabaseDownloadPin::operationId($backupId);
                $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backupId, $operation): void {
                    $registry->pin($backupId, $operation, 'remote_restore');
                });
                return $this->downloadDatabaseBackupLocal($backupId);
            });
        } catch (\Throwable $error) {
            return false;
        }
    }

    private function downloadDatabaseBackupLocal(string $backupId): bool
    {
        $backupId = strtolower(trim($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return false;
        }

        $existing = $this->localDatabaseBackupPath($backupId);
        if ($existing !== '') {
            return true;
        }

        if (!$this->googleReady()) {
            return false;
        }

        $catalog = $this->readCatalog();
        $entry = isset($catalog['database_backups'][$backupId]) && is_array($catalog['database_backups'][$backupId]) ? $catalog['database_backups'][$backupId] : [];
        $isPartBased = (string) ($entry['archive_format'] ?? '') === 'parts-v2'
            || !empty($entry['files_parts'])
            || (!empty($entry['files']) && is_array($entry['files']) && (int) ($entry['files_count'] ?? 0) > 0);
        if ($isPartBased) {
            $target = $this->databaseBackupTargetPath($backupId, $entry);
            if ($target === '') {
                return false;
            }

            $this->ensureDirectory(dirname($target));
            $download = $this->downloadDatabaseBackupParts($backupId, $entry, $target);

            return !empty($download['ok']) && is_file($target);
        }
        $fileId = (string) ($entry['google_file_id'] ?? '');
        if ($fileId === '') {
            return false;
        }

        $target = $this->databaseBackupTargetPath($backupId, $entry);
        $this->ensureDirectory(dirname($target));
        $result = $this->google->downloadFile($fileId, $target);

        return !empty($result['ok']) && is_file($target);
    }

    public function ensureRestorePointLocal(string $restoreId): bool
    {
        $result = $this->ensureRestorePointLocalFromSource($restoreId, 'auto');

        return !empty($result['ok']);
    }

    /**
     * @return array<string,mixed>
     */
    public function ensureRestorePointLocalFromSource(string $restoreId, string $source = 'auto', bool $includeDatabase = true): array
    {
        $source = $this->sanitizeRestoreSource($source);
        if (!$this->targetedUploadPinsEnabled() || $source === 'local'
            || ($source === 'auto' && preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', strtolower(trim($restoreId))) === 1
                && is_file($this->storage->restoreManifest($this->restorePointDirectory() . '/' . strtolower(trim($restoreId)))))) {
            return $this->downloadRestorePointLocalFromSource($restoreId, $source, $includeDatabase);
        }
        try {
            TargetedMutationFence::requireRecoveryPreparation();
            $restoreId = strtolower(trim($restoreId));
            return SetupDownloadPin::withLock($this->storage, $restoreId, function () use ($restoreId, $source, $includeDatabase): array {
                if (!$includeDatabase) { return $this->downloadRestorePointLocalFromSource($restoreId, $source, false); }
                $entry = $this->restorePointCatalogEntry($restoreId);
                $databaseId = (string) ($entry['database_backup_id'] ?? '');
                if ($databaseId === '') { return $this->downloadRestorePointLocalFromSource($restoreId, $source, $includeDatabase); }
                return DatabaseDownloadPin::withLock($this->storage, $databaseId, function () use ($restoreId, $source, $includeDatabase, $databaseId): array {
                    $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
                    $operation = DatabaseDownloadPin::operationId($databaseId);
                    $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operation): void {
                        $registry->pin($databaseId, $operation, 'remote_restore');
                    });
                    return $this->downloadRestorePointLocalFromSource($restoreId, $source, $includeDatabase);
                });
            });
        } catch (\Throwable $error) {
            return ['ok' => false, 'message' => 'The restore download could not be protected. Existing backups were retained.'];
        }
    }

    /** @return array<string,mixed> */
    private function downloadRestorePointLocalFromSource(string $restoreId, string $source, bool $includeDatabase): array
    {
        $restoreId = strtolower(trim($restoreId));
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId)) {
            return [
                'ok' => false,
                'message' => 'Restore point identifier is invalid.',
            ];
        }

        $directory = $this->restorePointDirectory() . '/' . $restoreId;
        $source = $this->sanitizeRestoreSource($source);
        if ($source === 'local') {
            return is_file($this->storage->restoreManifest($directory))
                ? ['ok' => true, 'source' => 'local']
                : ['ok' => false, 'message' => 'Local restore point files are not available.'];
        }

        if ($source === 'auto' && is_file($this->storage->restoreManifest($directory))) {
            return [
                'ok' => true,
                'source' => 'local',
            ];
        }

        if (!$this->googleReady()) {
            return [
                'ok' => false,
                'message' => 'Google Drive is not connected. Local restore point files were not changed.',
            ];
        }

        $entry = $this->restorePointCatalogEntry($restoreId);
        if ($this->targetedUploadPinsEnabled()) {
            if (file_exists($directory) || is_link($directory)) {
                return ['ok' => false, 'message' => 'A local restore point already exists and requires review before replacement.'];
            }
            $existingDatabase = (string) ($entry['database_backup_id'] ?? '');
            if ($includeDatabase && $existingDatabase !== '' && $this->localDatabaseBackupPath($existingDatabase) !== '') {
                return ['ok' => false, 'message' => 'A local database backup already exists and requires review before replacement.'];
            }
        }
        $archiveFileId = (string) ($entry['archive_google_file_id'] ?? '');
        $files = isset($entry['files']) && is_array($entry['files']) ? $entry['files'] : [];
        $fileParts = isset($entry['files_parts']) && is_array($entry['files_parts']) ? $entry['files_parts'] : [];
        if ($archiveFileId === '' && empty($files) && empty($fileParts)) {
            return [
                'ok' => false,
                'message' => 'No Google Drive catalog entry was found for this restore point.',
            ];
        }

        $available = $this->verifyRestorePointGoogleFiles($entry, $includeDatabase);
        if (empty($available['ok'])) {
            return $available;
        }

        $temporaryToken = $this->temporaryToken();
        if ($temporaryToken === '') {
            return [
                'ok' => false,
                'message' => 'Could not create a private restore temp directory name.',
            ];
        }
        $temporary = $this->restorePointDirectory() . '/.restore-download-' . $restoreId . '-' . $temporaryToken;
        $this->ensureDirectory($temporary);
        if ($archiveFileId !== '') {
            $archiveToken = $this->temporaryToken();
            if ($archiveToken === '') {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                return [
                    'ok' => false,
                    'message' => 'Could not create a private restore archive temp name.',
                ];
            }
            $archivePath = $this->storage->newSensitiveFile($this->restorePointDirectory() . '/.restore-download-' . $restoreId . '-' . $archiveToken . '.zip');
            $download = $this->google->downloadFile($archiveFileId, $archivePath);
            if (empty($download['ok'])) {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                return [
                    'ok' => false,
                    'message' => (string) ($download['message'] ?? 'Google Drive restore point archive download failed.'),
                ];
            }

            $extracted = $this->extractRestorePointArchive($archivePath, $temporary);
            $this->deleteFile($archivePath);
            if (empty($extracted['ok'])) {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                return $extracted;
            }
        } else {
            foreach ($this->catalogFileEntries($entry) as $file) {
                if (!is_array($file)) {
                    continue;
                }

                $relative = $this->cleanRelativePath((string) ($file['relative_path'] ?? ''));
                $fileId = (string) ($file['google_file_id'] ?? '');
                if ($relative === '' || $fileId === '') {
                    continue;
                }

                $target = $this->importedRestorePointPath($temporary, $relative);
                $result = $this->google->downloadFile($fileId, $target);
                if (empty($result['ok']) || !is_file($target) || !is_readable($target)) {
                    $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                    return [
                        'ok' => false,
                        'message' => (string) ($result['message'] ?? 'Google Drive restore point download failed.'),
                    ];
                }

                // Verify the downloaded bytes before the temporary tree can
                // replace the local restore point. Provider metadata (size
                // and MD5) is useful for the preflight, but the catalog's
                // SHA-256 is the immutable content contract for v2 parts.
                $expectedSize = max(0, (int) ($file['size'] ?? -1));
                $expectedHash = strtolower((string) ($file['sha256'] ?? ''));
                $actualSize = @filesize($target);
                $actualHash = hash_file('sha256', $target);
                if (!is_int($actualSize)
                    || $actualSize !== $expectedSize
                    || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1
                    || !is_string($actualHash)
                    || !hash_equals($expectedHash, strtolower($actualHash))) {
                    $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                    return [
                        'ok' => false,
                        'message' => 'Google Drive restore point part integrity verification failed.',
                    ];
                }
            }
            if ($this->catalogReadFailed) {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                return [
                    'ok' => false,
                    'message' => 'The Google Drive restore point catalog parts failed integrity verification.',
                ];
            }
        }

        if (!is_file($this->storage->restoreManifest($temporary))) {
            $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

            return [
                'ok' => false,
                'message' => 'Google Drive restore point download did not include a manifest.',
            ];
        }

        $databaseTemporary = '';
        $databaseBackupId = (string) ($entry['database_backup_id'] ?? '');
        $databaseFileId = (string) ($entry['database_google_file_id'] ?? '');
        $databaseHasParts = (string) ($entry['database_archive_format'] ?? '') === 'parts-v2'
            || !empty($entry['database_files_parts'])
            || (!empty($entry['database_files']) && is_array($entry['database_files']) && (int) ($entry['database_files_count'] ?? 0) > 0);
        if ($includeDatabase && $databaseBackupId !== '' && ($databaseFileId !== '' || $databaseHasParts)) {
            $this->ensureDirectory($this->databaseBackupDirectory());
            $databaseToken = $this->temporaryToken();
            if ($databaseToken === '') {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());

                return [
                    'ok' => false,
                    'message' => 'Could not create a private database restore temp name.',
                ];
            }
            $databaseExtension = $this->databaseBackupExtensionFromEntry($entry, 'database_');
            $databaseTemporary = $this->storage->newSensitiveFile($this->databaseBackupDirectory() . '/.google-restore-' . $databaseBackupId . '-' . $databaseToken . '.' . $databaseExtension);
            if ($databaseHasParts) {
                $databaseEntry = [
                    'files' => isset($entry['database_files']) && is_array($entry['database_files']) ? $entry['database_files'] : [],
                    'files_parts' => isset($entry['database_files_parts']) && is_array($entry['database_files_parts']) ? $entry['database_files_parts'] : [],
                    'files_count' => max(0, (int) ($entry['database_files_count'] ?? 0)),
                ];
                $download = $this->downloadDatabaseBackupParts($databaseBackupId, $databaseEntry, $databaseTemporary);
            } else {
                $download = $this->google->downloadFile($databaseFileId, $databaseTemporary);
            }
            if (empty($download['ok'])) {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());
                $this->deleteFile($databaseTemporary);

                return [
                    'ok' => false,
                    'message' => (string) ($download['message'] ?? 'Google Drive database backup download failed.'),
                ];
            }
        }

        if ($databaseTemporary !== '' && $this->targetedUploadPinsEnabled()) {
            $target = $this->databaseBackupTargetPath($databaseBackupId, $entry, 'database_');
            $alternate = $this->alternateDatabaseBackupPath($databaseBackupId, $target);
            if (file_exists($target) || is_link($target) || ($alternate !== '' && (file_exists($alternate) || is_link($alternate)))) {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());
                $this->deleteFile($databaseTemporary);
                return ['ok' => false, 'message' => 'A local database backup already exists and requires review before replacement.'];
            }
        }
        if (is_dir($directory)) {
            if ($this->targetedUploadPinsEnabled()) {
                $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());
                $this->deleteFile($databaseTemporary);
                return ['ok' => false, 'message' => 'A local restore point already exists and requires review before replacement.'];
            }
            $this->deleteLocalDirectoryIfSafe($directory, $this->restorePointDirectory());
        }
        $this->ensureDirectory(dirname($directory));
        if (!rename($temporary, $directory)) {
            $this->deleteLocalDirectoryIfSafe($temporary, $this->restorePointDirectory());
            $this->deleteFile($databaseTemporary);

            return [
                'ok' => false,
                'message' => 'Could not stage the Google Drive restore point locally.',
            ];
        }

        if ($databaseTemporary !== '') {
            $databaseTarget = $this->databaseBackupTargetPath($databaseBackupId, $entry, 'database_');
            $databaseAlternate = $this->alternateDatabaseBackupPath($databaseBackupId, $databaseTarget);
            if ($this->targetedUploadPinsEnabled() && (file_exists($databaseTarget) || is_link($databaseTarget)
                || ($databaseAlternate !== '' && (file_exists($databaseAlternate) || is_link($databaseAlternate))))) {
                $this->deleteFile($databaseTemporary);
                return ['ok' => false, 'message' => 'A local database backup already exists and requires review before replacement.'];
            }
            if ($this->targetedUploadPinsEnabled()) {
                $published = @link($databaseTemporary, $databaseTarget);
                if ($published) { $this->deleteFile($databaseTemporary); }
            } else {
                $this->deleteLocalFileIfSafe($databaseTarget, $this->databaseBackupDirectory());
                if ($databaseAlternate !== '') {
                    $this->deleteLocalFileIfSafe($databaseAlternate, $this->databaseBackupDirectory());
                }
                $published = rename($databaseTemporary, $databaseTarget);
            }
            if (!$published) {
                $this->deleteFile($databaseTemporary);

                return [
                    'ok' => false,
                    'message' => 'Could not stage the Google Drive database backup locally.',
                ];
            }
            chmod($databaseTarget, 0600);
        }

        return [
            'ok' => true,
            'source' => 'google',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function restorePointStorageState(string $restoreId): array
    {
        $restoreId = strtolower(trim($restoreId));
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId)) {
            return [
                'local_exists' => false,
                'google_cataloged' => false,
                'google_connected' => $this->googleReady(),
            ];
        }

        $entry = $this->restorePointCatalogEntry($restoreId);

        return [
            'local_exists' => is_file($this->storage->restoreManifest($this->restorePointDirectory() . '/' . $restoreId)),
            'google_cataloged' => ((string) ($entry['archive_google_file_id'] ?? '') !== '')
                || (!empty($entry['files']) && is_array($entry['files']))
                || (!empty($entry['files_parts']) && is_array($entry['files_parts']))
                || (int) ($entry['files_count'] ?? 0) > 0,
            'google_connected' => $this->googleReady(),
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $items
     * @return array<int,array<string,mixed>>
     */
    public function mergeDatabaseBackups(array $items, int $limit = 8): array
    {
        $byId = [];
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }

            $id = (string) ($item['backup_id'] ?? '');
            if ($id === '') {
                continue;
            }

            $item['storage_provider'] = 'local';
            $item['remote_status'] = isset($item['remote_status']) ? (string) $item['remote_status'] : 'local';
            $item['local_exists'] = true;
            $byId[$id] = $item;
        }

        $catalog = $this->readCatalog();
        foreach ((array) ($catalog['database_backups'] ?? []) as $id => $entry) {
            if (!is_array($entry)) {
                continue;
            }

            $id = (string) ($entry['backup_id'] ?? $id);
            if ($id === '') {
                continue;
            }

            if (isset($byId[$id])) {
                $byId[$id]['storage_provider'] = 'both';
                $byId[$id]['remote_status'] = 'uploaded';
                continue;
            }

            $byId[$id] = [
                'backup_id' => $id,
                'created_at' => (string) ($entry['created_at'] ?? ''),
                'table_count' => (int) ($entry['table_count'] ?? 0),
                'rows_exported' => (int) ($entry['rows_exported'] ?? 0),
                'warning_count' => max(0, (int) ($entry['warning_count'] ?? 0)),
                'warning_details' => $this->sanitizeWarningDetails((array) ($entry['warning_details'] ?? [])),
                'size' => (int) ($entry['size'] ?? 0),
                'pre_change_restore' => !empty($entry['pre_change_restore']),
                'table_scope' => (array) ($entry['table_scope'] ?? []),
                'metadata_complete' => true,
                'storage_provider' => 'google',
                'remote_status' => 'uploaded',
                'local_exists' => false,
            ];
        }

        return $this->sortAndLimit(array_values($byId), $limit);
    }

    public function catalogedRestorePointIds(bool $pluginsOnly = false): array
    {
        $ids = [];
        foreach ((array) ($this->readCatalog()['restore_points'] ?? []) as $key => $entry) {
            if (is_array($entry) && (!$pluginsOnly || strpos((string) ($entry['scope_package_update']['package'] ?? ''), 'plugin/') === 0)) {
                $ids[] = (string) ($entry['restore_id'] ?? $key);
            }
        }
        return array_filter($ids);
    }

    /**
     * @param array<int,array<string,mixed>> $items
     * @return array<int,array<string,mixed>>
     */
    public function mergeRestorePoints(array $items, int $limit = 8, ?array $selected = null): array
    {
        $byId = [];
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }

            $id = (string) ($item['restore_id'] ?? '');
            if ($id === '') {
                continue;
            }

            $item['storage_provider'] = 'local';
            $item['remote_status'] = isset($item['remote_status']) ? (string) $item['remote_status'] : 'local';
            $item['local_exists'] = true;
            $byId[$id] = $item;
        }

        $catalog = $this->readCatalog();
        foreach ((array) ($catalog['restore_points'] ?? []) as $id => $entry) {
            if (!is_array($entry)) {
                continue;
            }

            $id = (string) ($entry['restore_id'] ?? $id);
            if ($id === '' || ($selected !== null && !isset($selected[$id]))) {
                continue;
            }

            if (isset($byId[$id])) {
                $byId[$id]['storage_provider'] = 'both';
                $byId[$id]['remote_status'] = 'uploaded';
                continue;
            }

            $entry['storage_provider'] = 'google';
            $entry['remote_status'] = 'uploaded';
            $entry['local_exists'] = false;
            $byId[$id] = $entry;
        }

        return $this->sortAndLimit(array_values($byId), $limit);
    }

    /**
     * @return array<string,mixed>
     */
    private function restorePointCatalogEntry(string $restoreId): array
    {
        $catalog = $this->readCatalog();
        $entry = isset($catalog['restore_points'][$restoreId]) && is_array($catalog['restore_points'][$restoreId]) ? $catalog['restore_points'][$restoreId] : [];

        return $entry;
    }

    /**
     * Return the authenticated provider objects needed for one scoped point.
     * @return array<int,array<string,mixed>>
     */
    public function scopedSetupDownloadPlan(string $restoreId): array
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1 || !$this->googleReady()) {
            throw new \RuntimeException('Google Drive is not connected or the restore point is invalid.');
        }
        $entry = $this->restorePointCatalogEntry($restoreId);
        $scope = (array) ($entry['scope_summary'] ?? []);
        [$archiveName, $archive] = self::scopedStream($scope, (string) ($scope['scope_mode'] ?? ''));
        $expected = ['manifest.json', 'setup-scope.receipt'];
        if ($archiveName !== '') {
            $expected[] = $archiveName;
        }
        if (($entry['snapshot_scope'] ?? '') !== 'setup_changes' || (int) ($entry['files_count'] ?? 0) !== count($expected)) {
            throw new \RuntimeException('The Google Drive setup restore catalog is unavailable.');
        }
        $files = [];
        $this->catalogReadFailed = false;
        foreach ($this->catalogFileEntries($entry) as $file) {
            $name = (string) ($file['relative_path'] ?? '');
            $id = (string) ($file['google_file_id'] ?? '');
            $size = (int) ($file['size'] ?? 0);
            $hash = strtolower((string) ($file['sha256'] ?? ''));
            $md5 = strtolower((string) ($file['md5_checksum'] ?? ''));
            if (!in_array($name, $expected, true) || isset($files[$name]) || $id === '' || $size < 1
                || ($name !== $archiveName && $size > 16777216) || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1
                || preg_match('/^[a-f0-9]{32}$/', $md5) !== 1) {
                throw new \RuntimeException('The Google Drive setup restore catalog is invalid.');
            }
            $files[$name] = ['name' => $name, 'id' => $id, 'size' => $size, 'algorithm' => 'sha256', 'hash' => $hash, 'md5' => $md5];
        }
        if ($this->catalogReadFailed || count($files) !== count($expected) || !isset($files['manifest.json'], $files['setup-scope.receipt'])) {
            throw new \RuntimeException('The Google Drive setup restore catalog is incomplete.');
        }
        $plan = [$files['manifest.json'], $files['setup-scope.receipt']];
        $dbId = (string) ($entry['database_backup_id'] ?? '');
        if ($archiveName !== '') {
            $item = $files[$archiveName];
            if ($dbId !== '' || $item['size'] !== ($archive['size'] ?? null) || $item['hash'] !== ($archive['sha256'] ?? null)) {
                throw new \RuntimeException('The Google Drive archive differs from its signed scope.');
            }
            $plan[] = $item;
        }
        if ($dbId !== '') {
            $fileId = (string) ($entry['database_google_file_id'] ?? '');
            $size = (int) ($entry['database_size'] ?? 0);
            $hash = strtolower((string) ($entry['database_md5_checksum'] ?? ''));
            if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $dbId) !== 1 || $fileId === '' || $size < 1
                || preg_match('/^[a-f0-9]{32}$/', $hash) !== 1 || (string) ($entry['database_archive_format'] ?? '') !== 'zip') {
                throw new \RuntimeException('The Google Drive visitor event archive catalog is invalid.');
            }
            $plan[] = ['name' => $dbId . '.zip', 'id' => $fileId, 'size' => $size, 'algorithm' => 'md5', 'hash' => $hash, 'md5' => $hash];
        }
        return $plan;
    }

    /** @return array<string,mixed> */
    public function scopedSetupRemoteSummary(string $restoreId): array
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            return [];
        }
        $entry = $this->restorePointCatalogEntry($restoreId);
        $scope = (array) ($entry['scope_summary'] ?? []);
        $mode = (string) ($scope['scope_mode'] ?? '');
        [$archiveName] = self::scopedStream($scope, $mode);
        $expected = $archiveName === '' ? 2 : 3;
        if (($entry['snapshot_scope'] ?? '') !== 'setup_changes' || (int) ($entry['files_count'] ?? 0) !== $expected) {
            return [];
        }
        $ready = empty($scope['scope_requires_settings_commit']) || RemoteSettingsSave::hasAppliedChange($restoreId, $mode);
        return [
            'restore_id' => $restoreId,
            'snapshot_scope' => 'setup_changes',
            'scope_status' => $ready ? 'sealed' : 'prepared',
            'created_at' => (string) ($entry['created_at'] ?? ''),
            'reason' => (string) ($entry['reason'] ?? ''),
        ] + $scope;
    }

    private static function scopedStream(array $scope, string $mode): array
    {
        if ($mode === RestorePointManager::PACKAGE_UPDATE && isset($scope['scope_package_update']['archive'])) {
            return [NativePackageArchive::FILE, $scope['scope_package_update']['archive']];
        }
        if (ScopedFileStream::supports($mode) && isset($scope['scope_file_archive'])) {
            return [ScopedFileStream::FILE, $scope['scope_file_archive']];
        }
        return ['', []];
    }

    /**
     * @param array<string,mixed> $entry
     * @return array<string,mixed>
     */
    private function verifyRestorePointGoogleFiles(array $entry, bool $includeDatabase): array
    {
        $archiveFileId = (string) ($entry['archive_google_file_id'] ?? '');
        if ($archiveFileId !== '') {
            $available = $this->google->fileAvailable($archiveFileId);
            if (empty($available['ok'])) {
                return [
                    'ok' => false,
                    'message' => (string) ($available['message'] ?? 'The Google Drive restore point archive is not available.'),
                ];
            }

            $verified = $this->verifyGoogleFileMetadata($entry, $available, 'archive_size', 'archive_md5_checksum');
            if (empty($verified['ok'])) {
                return $verified;
            }

            return $this->verifyRestorePointGoogleDatabaseFile($entry, $includeDatabase);
        }

        $files = isset($entry['files']) && is_array($entry['files']) ? $entry['files'] : [];
        $hasParts = isset($entry['files_parts']) && is_array($entry['files_parts']) && $entry['files_parts'] !== [];
        if (empty($files) && !$hasParts) {
            return [
                'ok' => false,
                'message' => 'No Google Drive files were recorded for this restore point.',
            ];
        }

        $fileCount = 0;
        foreach ($this->catalogFileEntries($entry) as $file) {
            if (!is_array($file)) {
                continue;
            }
            $fileCount++;

            $fileId = (string) ($file['google_file_id'] ?? '');
            if ($fileId === '') {
                return [
                    'ok' => false,
                    'message' => 'A Google Drive restore point file is missing its file identifier.',
                ];
            }

            $available = $this->google->fileAvailable($fileId);
            if (empty($available['ok'])) {
                return [
                    'ok' => false,
                    'message' => (string) ($available['message'] ?? 'A Google Drive restore point file is not available.'),
                ];
            }
            $expectedSize = (int) ($file['size'] ?? -1);
            $actualSize = (int) ($available['size'] ?? -1);
            if ($expectedSize >= 0 && $actualSize >= 0 && $expectedSize !== $actualSize) {
                return [
                    'ok' => false,
                    'message' => 'Google Drive restore point file size verification failed.',
                ];
            }
            $expectedMd5 = strtolower((string) ($file['md5_checksum'] ?? ''));
            $actualMd5 = strtolower((string) ($available['md5Checksum'] ?? ''));
            if ($expectedMd5 !== '' && $actualMd5 !== '' && !hash_equals($expectedMd5, $actualMd5)) {
                return [
                    'ok' => false,
                    'message' => 'Google Drive restore point file checksum verification failed.',
                ];
            }
        }

        if ($this->catalogReadFailed || $fileCount < 1) {
            return [
                'ok' => false,
                'message' => 'The Google Drive restore point catalog parts failed integrity verification.',
            ];
        }

        return $this->verifyRestorePointGoogleDatabaseFile($entry, $includeDatabase);
    }

    /**
     * @param array<string,mixed> $entry
     * @return array<string,mixed>
     */
    private function verifyDatabaseBackupGoogleFile(array $entry): array
    {
        if ((string) ($entry['archive_format'] ?? '') === 'parts-v2'
            || !empty($entry['files_parts'])
            || (!empty($entry['files']) && is_array($entry['files']) && (int) ($entry['files_count'] ?? 0) > 0)) {
            $fileCount = 0;
            foreach ($this->catalogFileEntries($entry) as $file) {
                if (!is_array($file)) {
                    continue;
                }
                $fileCount++;
                $fileId = trim((string) ($file['google_file_id'] ?? ''));
                if ($fileId === '') {
                    return [
                        'ok' => false,
                        'message' => 'A Google Drive database backup part is missing its file identifier.',
                    ];
                }
                $available = $this->google->fileAvailable($fileId);
                if (empty($available['ok'])) {
                    return [
                        'ok' => false,
                        'message' => (string) ($available['message'] ?? 'A Google Drive database backup part is not available.'),
                    ];
                }
                $expectedSize = max(0, (int) ($file['size'] ?? 0));
                if ($expectedSize > 0 && (int) ($available['size'] ?? 0) !== $expectedSize) {
                    return [
                        'ok' => false,
                        'message' => 'Google Drive database backup part size verification failed.',
                    ];
                }
            }
            if ($this->catalogReadFailed || $fileCount < 1 || (int) ($entry['files_count'] ?? $fileCount) !== $fileCount) {
                return [
                    'ok' => false,
                    'message' => 'The Google Drive database backup parts failed integrity verification.',
                ];
            }

            return ['ok' => true];
        }

        $fileId = (string) ($entry['google_file_id'] ?? '');
        if ($fileId === '') {
            return [
                'ok' => false,
                'message' => 'Google Drive database backup file was not recorded.',
            ];
        }

        $available = $this->google->fileAvailable($fileId);
        if (empty($available['ok'])) {
            return [
                'ok' => false,
                'message' => (string) ($available['message'] ?? 'The Google Drive database backup is not available.'),
            ];
        }

        return $this->verifyGoogleFileMetadata($entry, $available, 'size', 'md5_checksum');
    }

    /**
     * @param array<string,mixed> $entry
     * @return array<string,mixed>
     */
    private function verifyRestorePointGoogleDatabaseFile(array $entry, bool $includeDatabase): array
    {
        $databaseBackupId = (string) ($entry['database_backup_id'] ?? '');
        $databaseFileId = (string) ($entry['database_google_file_id'] ?? '');
        $databaseHasParts = (string) ($entry['database_archive_format'] ?? '') === 'parts-v2'
            || !empty($entry['database_files_parts'])
            || (!empty($entry['database_files']) && is_array($entry['database_files']) && (int) ($entry['database_files_count'] ?? 0) > 0);
        if ($includeDatabase && $databaseBackupId !== '' && $databaseHasParts) {
            $databaseEntry = [
                'files' => isset($entry['database_files']) && is_array($entry['database_files']) ? $entry['database_files'] : [],
                'files_parts' => isset($entry['database_files_parts']) && is_array($entry['database_files_parts']) ? $entry['database_files_parts'] : [],
                'files_count' => max(0, (int) ($entry['database_files_count'] ?? 0)),
            ];
            $fileCount = 0;
            foreach ($this->catalogFileEntries($databaseEntry) as $file) {
                if (!is_array($file)) {
                    continue;
                }
                $fileCount++;
                $relative = $this->databaseArchiveEntryRelativePath((string) ($file['relative_path'] ?? ''), $databaseBackupId);
                $fileId = trim((string) ($file['google_file_id'] ?? ''));
                if ($relative === '' || $relative === 'parts' || $fileId === '') {
                    return [
                        'ok' => false,
                        'message' => 'A Google Drive restore point database part is unsafe or missing its file identifier.',
                    ];
                }
                $available = $this->google->fileAvailable($fileId);
                if (empty($available['ok'])) {
                    return [
                        'ok' => false,
                        'message' => (string) ($available['message'] ?? 'A Google Drive restore point database part is not available.'),
                    ];
                }
                $expectedSize = max(0, (int) ($file['size'] ?? 0));
                if ($expectedSize > 0 && (int) ($available['size'] ?? 0) !== $expectedSize) {
                    return [
                        'ok' => false,
                        'message' => 'Google Drive restore point database part size verification failed.',
                    ];
                }
            }
            if ($this->catalogReadFailed || $fileCount < 1 || (int) ($entry['database_files_count'] ?? $fileCount) !== $fileCount) {
                return [
                    'ok' => false,
                    'message' => 'The Google Drive restore point database parts failed integrity verification.',
                ];
            }

            return ['ok' => true];
        }
        if ($includeDatabase && $databaseBackupId !== '' && $databaseFileId !== '') {
            $available = $this->google->fileAvailable($databaseFileId);
            if (empty($available['ok'])) {
                return [
                    'ok' => false,
                    'message' => (string) ($available['message'] ?? 'The Google Drive database backup is not available.'),
                ];
            }

            $verified = $this->verifyGoogleFileMetadata($entry, $available, 'database_size', 'database_md5_checksum');
            if (empty($verified['ok'])) {
                return $verified;
            }
        }

        return ['ok' => true];
    }

    /**
     * @param array<string,mixed> $entry
     * @param array<string,mixed> $available
     * @return array<string,mixed>
     */
    private function verifyGoogleFileMetadata(array $entry, array $available, string $sizeKey, string $md5Key): array
    {
        $expectedSize = (int) ($entry[$sizeKey] ?? 0);
        $actualSize = (int) ($available['size'] ?? 0);
        if ($expectedSize > 0 && $actualSize !== $expectedSize) {
            return [
                'ok' => false,
                'message' => 'Google Drive backup verification failed because the remote file size does not match the local backup.',
            ];
        }

        $expectedMd5 = strtolower((string) ($entry[$md5Key] ?? ''));
        $actualMd5 = strtolower((string) ($available['md5Checksum'] ?? ''));
        if ($expectedMd5 !== '' && $actualMd5 !== '' && !hash_equals($expectedMd5, $actualMd5)) {
            return [
                'ok' => false,
                'message' => 'Google Drive backup verification failed because the remote file checksum does not match the local backup.',
            ];
        }

        return ['ok' => true];
    }

    /**
     * @param array<int,string> $fileIds
     */
    private function deleteUploadedGoogleFiles(array $fileIds): void
    {
        $seen = [];
        foreach ($fileIds as $fileId) {
            $fileId = trim((string) $fileId);
            if ($fileId === '' || isset($seen[$fileId])) {
                continue;
            }

            $seen[$fileId] = true;
            try {
                $this->google->deleteFile($fileId);
            } catch (\Throwable $error) {
                continue;
            }
        }
    }

    private function sanitizeRestoreSource(string $source): string
    {
        $source = strtolower(trim($source));

        return in_array($source, ['auto', 'local', 'google'], true) ? $source : 'auto';
    }

    private function googleReady(): bool
    {
        return $this->googleSettings->credentialsAvailable()
            && GoogleDriveSettings::secretStorageReady()
            && $this->googleSettings->connected();
    }

    private function googleUnavailableMessage(): string
    {
        if (!$this->googleSettings->credentialsAvailable()) {
            return 'Google Drive sign-in is not configured yet. Local backup was retained.';
        }

        if (!GoogleDriveSettings::secretStorageReady()) {
            return 'OpenSSL and WordPress salts are required before Google Drive can store tokens locally.';
        }

        return 'Google Drive is not connected. Local backup was retained.';
    }

    /**
     * Read only the compact root manifest from a v2 database archive. Row
     * pages remain compressed as independent ZIP entries and are never loaded
     * while deciding which remote upload protocol to use.
     *
     * @return array<string,mixed>
     */
    private function readDatabaseBackupArchiveManifest(string $path, string $backupId): array
    {
        if (!class_exists('ZipArchive') || !is_file($path) || !is_readable($path)) {
            return [];
        }

        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            return [];
        }

        $raw = $zip->getFromName($backupId . '.json');
        $zip->close();
        if (!is_string($raw) || $raw === '') {
            return [];
        }

        $decoded = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);

        return is_array($decoded) ? $decoded : [];
    }

    private function databaseArchiveEntryRelativePath(string $name, string $backupId): string
    {
        $relative = trim(str_replace('\\', '/', $name), '/');
        if ($relative === '' || strpos($relative, "\0") !== false || strpos($relative, '..') !== false) {
            return '';
        }
        if ($relative === $backupId . '.json') {
            return $relative;
        }
        if (preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', $relative) === 1) {
            return $relative;
        }
        if ($relative === 'parts') {
            return $relative;
        }

        return '';
    }

    private function databaseUploadCheckpointPath(string $backupPath, string $backupId): string
    {
        return $this->storage->requiredSensitiveFile(dirname($backupPath) . '/.remote-upload-' . $backupId . '.json', true);
    }

    private function databaseUploadPartsDirectory(string $backupPath, string $backupId): string
    {
        return dirname($backupPath) . '/.remote-upload-' . $backupId . '-parts';
    }

    /**
     * @return array<string,mixed>
     */
    private function readDatabaseUploadCheckpoint(string $path, string $backupId): array
    {
        $checkpoint = $this->readJson($path);
        if ((string) ($checkpoint['backup_id'] ?? '') !== $backupId
            || (string) ($checkpoint['purpose'] ?? '') !== 'database_backup'
            || (int) ($checkpoint['format_version'] ?? 0) !== 3) {
            return [];
        }
        $hmac = (string) ($checkpoint['hmac'] ?? '');
        if ($hmac === '' || !hash_equals($hmac, $this->databaseUploadCheckpointHmac($checkpoint))) {
            return [];
        }

        return $checkpoint;
    }

    /**
     * @param array<string,mixed> $checkpoint
     */
    private function databaseUploadCheckpointHmac(array $checkpoint): string
    {
        unset($checkpoint['hmac']);

        return $this->catalogHmac($checkpoint);
    }

    private function databaseUploadPartPath(string $backupPath, string $relative, bool $forWrite = false): string
    {
        if (preg_match('#^\.remote-upload-[^/]+-parts/files-[0-9]{8}\.jsonl$#', $relative) !== 1) {
            return '';
        }
        $partsDirectory = $this->databaseUploadPartsDirectory($backupPath, basename(FileStorage::logicalFilename($backupPath), '.zip'));
        $root = realpath(dirname($backupPath));
        if (!is_string($root) || $root === '') {
            return '';
        }
        $partsRoot = realpath($partsDirectory);
        if (!is_string($partsRoot) || !$this->pathInside($partsRoot, $root)) {
            return '';
        }

        return $this->storage->sensitiveFile($partsRoot . '/' . basename($relative), $forWrite);
    }

    /**
     * @param array<string,mixed> $checkpoint
     * @return array<string,array<string,mixed>>|null
     */
    private function databaseUploadCheckpointFiles(string $backupPath, string $backupId, array $checkpoint): ?array
    {
        $parts = isset($checkpoint['files_parts']) && is_array($checkpoint['files_parts']) ? $checkpoint['files_parts'] : [];
        if ($parts === []) {
            return [];
        }

        $files = [];
        foreach ($parts as $part) {
            if (!is_array($part)) {
                return null;
            }
            $relativePart = (string) ($part['path'] ?? '');
            $path = $this->databaseUploadPartPath($backupPath, $relativePart);
            $expectedBytes = max(0, (int) ($part['bytes'] ?? -1));
            $expectedHash = strtolower((string) ($part['sha256'] ?? ''));
            $size = $path !== '' && is_file($path) ? @filesize($path) : false;
            $actualHash = $path !== '' && is_file($path) ? hash_file('sha256', $path) : false;
            if ($path === '' || !is_readable($path) || !is_int($size) || $size !== $expectedBytes
                || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || !is_string($actualHash)
                || !hash_equals($expectedHash, strtolower($actualHash))) {
                return null;
            }

            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                return null;
            }
            $items = 0;
            try {
                while (($line = fgets($handle)) !== false) {
                    $record = \ShieldX\Support\Json::decodeArrayRaw((string) $line, 0);
                    $relative = is_array($record) ? $this->databaseArchiveEntryRelativePath((string) ($record['relative_path'] ?? ''), $backupId) : '';
                    if (!is_array($record) || $relative === '' || $relative === 'parts' || (string) ($record['google_file_id'] ?? '') === '') {
                        return null;
                    }
                    $record['relative_path'] = $relative;
                    $files[$relative] = $record;
                    $items++;
                }
            } finally {
                fclose($handle);
            }
            if (isset($part['items']) && (int) $part['items'] !== $items) {
                return null;
            }
        }

        return $files;
    }

    /**
     * Append a completed database part to the signed JSONL checkpoint. The
     * checkpoint state stays compact even when the archive has many pages.
     *
     * @param array<string,mixed> $record
     * @param array<string,mixed> $checkpoint
     */
    private function appendDatabaseUploadRecord(string $backupPath, string $checkpointPath, string $backupId, array $record, array &$checkpoint): bool
    {
        $partsDirectory = $this->databaseUploadPartsDirectory($backupPath, $backupId);
        $this->ensureDirectory($partsDirectory);
        if (!is_dir($partsDirectory)) {
            return false;
        }

        $parts = isset($checkpoint['files_parts']) && is_array($checkpoint['files_parts']) ? array_values($checkpoint['files_parts']) : [];
        $partIndex = count($parts) - 1;
        $part = $partIndex >= 0 && isset($parts[$partIndex]) && is_array($parts[$partIndex]) ? $parts[$partIndex] : [];
        if ($part === [] || (int) ($part['items'] ?? 0) >= self::REMOTE_UPLOAD_PART_ITEMS) {
            $partIndex++;
            $part = [
                'path' => '.remote-upload-' . $backupId . '-parts/files-' . sprintf('%08d', $partIndex) . '.jsonl',
                'items' => 0,
                'bytes' => 0,
                'sha256' => hash('sha256', ''),
            ];
            $parts[$partIndex] = $part;
        }

        $relativePart = (string) ($part['path'] ?? '');
        $path = $this->databaseUploadPartPath($backupPath, $relativePart, true);
        $line = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
        if ($path === '' || !is_string($line)) {
            return false;
        }
        $line .= "\n";
        $handle = fopen($path, 'ab');
        if (!is_resource($handle)) {
            return false;
        }
        $written = fwrite($handle, $line);
        fclose($handle);
        if ($written !== strlen($line)) {
            return false;
        }

        $size = @filesize($path);
        $hash = hash_file('sha256', $path);
        if (!is_int($size) || !is_string($hash)) {
            return false;
        }
        $part['items'] = max(0, (int) ($part['items'] ?? 0)) + 1;
        $part['bytes'] = $size;
        $part['sha256'] = strtolower($hash);
        $parts[$partIndex] = $part;
        $checkpoint = [
            'backup_id' => $backupId,
            'purpose' => 'database_backup',
            'format_version' => 3,
            'files_parts' => array_values($parts),
            'files_count' => max(0, (int) ($checkpoint['files_count'] ?? 0)) + 1,
            'bytes_completed' => max(0, (int) ($checkpoint['bytes_completed'] ?? 0)) + max(0, (int) ($record['size'] ?? 0)),
            'last_relative_path' => (string) ($record['relative_path'] ?? ''),
            'updated_at' => self::now(),
        ];
        $checkpoint['hmac'] = $this->databaseUploadCheckpointHmac($checkpoint);
        $json = wp_json_encode($checkpoint, JSON_UNESCAPED_SLASHES);

        return is_string($json) && $this->writeAtomicPrivateFile($checkpointPath, $json . "\n");
    }

    /**
     * Upload each signed v2 database manifest/page entry as an independent
     * Google Drive object. A local signed checkpoint makes retries idempotent
     * after worker termination without requiring one provider-sized archive.
     *
     * @return array<string,mixed>
     */
    private function uploadDatabaseBackupParts(string $path, string $backupId, string $remoteFolderId): array
    {
        if (!class_exists('ZipArchive') || !is_file($path) || !is_readable($path) || $remoteFolderId === '') {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => 'The part-based database backup is unavailable for Google upload.',
            ];
        }

        $checkpointPath = $this->databaseUploadCheckpointPath($path, $backupId);
        $checkpoint = $this->readDatabaseUploadCheckpoint($checkpointPath, $backupId);
        $completed = $this->databaseUploadCheckpointFiles($path, $backupId, $checkpoint);
        $uploaded = is_array($completed) ? $completed : [];
        if ((int) ($checkpoint['format_version'] ?? 0) !== 3) {
            $checkpoint = [
                'backup_id' => $backupId,
                'purpose' => 'database_backup',
                'format_version' => 3,
                'files_parts' => [],
                'files_count' => 0,
                'bytes_completed' => 0,
                'updated_at' => self::now(),
            ];
        }

        $remote = $this->google->ensureFolder($backupId, $remoteFolderId);
        if (empty($remote['ok']) || (string) ($remote['id'] ?? '') === '') {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => (string) ($remote['message'] ?? 'Google Drive database backup folder could not be prepared.'),
            ];
        }

        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => 'The part-based database backup archive could not be opened for Google upload.',
            ];
        }

        $temporaryDirectory = $this->databaseUploadPartsDirectory($path, $backupId) . '-tmp';
        $this->ensureDirectory($temporaryDirectory);
        $folderCache = ['' => (string) $remote['id']];
        $files = [];
        $uploadedIds = [];
        $manifestUploaded = false;
        try {
            for ($index = 0; $index < $zip->numFiles; $index++) {
                $name = $zip->getNameIndex($index);
                if (!is_string($name)) {
                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'The database backup contains an invalid archive entry.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                $relative = $this->databaseArchiveEntryRelativePath($name, $backupId);
                if ($relative === '') {
                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'The database backup contains an unsafe archive entry.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                if (substr($name, -1) === '/') {
                    continue;
                }

                $stream = $zip->getStream($name);
                if (!is_resource($stream)) {
                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'A database backup archive entry could not be read.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                $temporary = $temporaryDirectory . '/part-' . sprintf('%012d', $index) . '.bin';
                $destination = fopen($temporary, 'wb');
                if (!is_resource($destination)) {
                    fclose($stream);

                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'A temporary database backup part could not be created.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                $hashContext = hash_init('sha256');
                $bytes = 0;
                $readError = false;
                while (!feof($stream)) {
                    $chunk = fread($stream, 1048576);
                    if (!is_string($chunk)) {
                        $readError = true;
                        break;
                    }
                    if ($chunk === '') {
                        continue;
                    }
                    hash_update($hashContext, $chunk);
                    $bytes += strlen($chunk);
                    if (fwrite($destination, $chunk) !== strlen($chunk)) {
                        $readError = true;
                        break;
                    }
                }
                fclose($stream);
                fclose($destination);
                if ($readError) {
                    $this->deleteFile($temporary);

                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'A database backup archive entry could not be copied.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                $sha256 = strtolower(hash_final($hashContext));
                $record = isset($uploaded[$relative]) && is_array($uploaded[$relative]) ? $uploaded[$relative] : [];
                $fileId = (string) ($record['google_file_id'] ?? '');
                $reusable = $fileId !== '' && (int) ($record['size'] ?? -1) === $bytes
                    && hash_equals(strtolower((string) ($record['sha256'] ?? '')), $sha256);
                if ($reusable) {
                    $available = $this->google->fileAvailable($fileId);
                    $reusable = !empty($available['ok']);
                }
                if (!$reusable) {
                    $parent = dirname($relative);
                    $parent = $parent === '.' ? '' : trim(str_replace('\\', '/', $parent), '/');
                    $parentId = $this->ensureRemoteRelativeFolder($parent, $folderCache);
                    if ($parentId === '') {
                        $this->deleteFile($temporary);

                        return [
                            'ok' => false,
                            'resumable' => true,
                            'message' => 'Google Drive could not prepare a database backup part folder.',
                            'uploaded_ids' => $uploadedIds,
                        ];
                    }
                    $upload = $this->google->uploadFileResumable($temporary, basename($relative), $parentId, $this->mimeTypeForPath($relative));
                    if (empty($upload['ok']) || (string) ($upload['id'] ?? '') === '') {
                        $this->deleteFile($temporary);

                        return [
                            'ok' => false,
                            'resumable' => true,
                            'message' => (string) ($upload['message'] ?? 'Google Drive database backup part upload failed.'),
                            'uploaded_ids' => $uploadedIds,
                        ];
                    }
                    $fileId = (string) $upload['id'];
                    $record = [
                        'relative_path' => $relative,
                        'google_file_id' => $fileId,
                        'size' => $bytes,
                        'sha256' => $sha256,
                        'md5_checksum' => (string) ($upload['md5Checksum'] ?? ''),
                    ];
                    if (!$this->appendDatabaseUploadRecord($path, $checkpointPath, $backupId, $record, $checkpoint)) {
                        $this->deleteFile($temporary);

                        return [
                            'ok' => false,
                            'resumable' => true,
                            'message' => 'A database backup part could not be checkpointed locally.',
                            'uploaded_ids' => $uploadedIds,
                        ];
                    }
                    $uploaded[$relative] = $record;
                    $uploadedIds[] = $fileId;
                } else {
                    $record['relative_path'] = $relative;
                }
                $files[$relative] = $record;
                $manifestUploaded = $manifestUploaded || $relative === $backupId . '.json';
                $this->deleteFile($temporary);
            }
        } finally {
            $zip->close();
            $this->deleteLocalDirectoryIfSafe($temporaryDirectory, $this->databaseBackupDirectory());
        }

        if (!$manifestUploaded || $files === []) {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => 'Google Drive upload did not include a complete v2 database backup manifest.',
                'uploaded_ids' => $uploadedIds,
            ];
        }

        $this->deleteFile($checkpointPath);
        $this->deleteLocalDirectoryIfSafe($this->databaseUploadPartsDirectory($path, $backupId), $this->databaseBackupDirectory());
        uksort($files, 'strcmp');

        return [
            'ok' => true,
            'archive_format' => 'parts-v2',
            'files' => array_values($files),
            'files_count' => count($files),
            'uploaded_ids' => array_values(array_unique($uploadedIds)),
        ];
    }

    /**
     * Rebuild a local ZIP from independently stored database parts. The
     * target is replaced atomically only after every remote part has passed
     * its catalog size and SHA-256 checks.
     *
     * @return array<string,mixed>
     */
    private function downloadDatabaseBackupParts(string $backupId, array $entry, string $target): array
    {
        if (!class_exists('ZipArchive') || $target === '') {
            return [
                'ok' => false,
                'message' => 'The PHP ZIP extension is required to restore a part-based database backup.',
            ];
        }

        $token = $this->temporaryToken();
        if ($token === '') {
            return [
                'ok' => false,
                'message' => 'Could not create a private database restore temp name.',
            ];
        }
        $temporaryDirectory = dirname($target) . '/.google-db-parts-' . $backupId . '-' . $token;
        $temporaryArchive = $this->storage->newSensitiveFile(dirname($target) . '/.google-db-' . $backupId . '-' . $token . '.zip');
        $this->ensureDirectory($temporaryDirectory);
        $zip = new \ZipArchive();
        if ($zip->open($temporaryArchive, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            $this->deleteLocalDirectoryIfSafe($temporaryDirectory, $this->databaseBackupDirectory());

            return [
                'ok' => false,
                'message' => 'Could not create the local database restore archive.',
            ];
        }

        $fileCount = 0;
        $manifestFound = false;
        $ok = true;
        $message = '';
        try {
            foreach ($this->catalogFileEntries($entry) as $file) {
                if (!is_array($file)) {
                    continue;
                }
                $relative = $this->databaseArchiveEntryRelativePath((string) ($file['relative_path'] ?? ''), $backupId);
                $fileId = trim((string) ($file['google_file_id'] ?? ''));
                if ($relative === '' || $relative === 'parts' || $fileId === '') {
                    $ok = false;
                    $message = 'The Google Drive database backup contains an unsafe part path.';
                    break;
                }
                $localPart = $this->storage->newSensitiveFile($temporaryDirectory . '/' . $relative);
                $this->ensureDirectory(dirname($localPart));
                $download = $this->google->downloadFile($fileId, $localPart);
                if (empty($download['ok']) || !is_file($localPart)) {
                    $ok = false;
                    $message = (string) ($download['message'] ?? 'Google Drive database backup part download failed.');
                    break;
                }
                $expectedBytes = max(0, (int) ($file['size'] ?? -1));
                $expectedHash = strtolower((string) ($file['sha256'] ?? ''));
                $actualBytes = @filesize($localPart);
                $actualHash = hash_file('sha256', $localPart);
                if (!is_int($actualBytes) || $actualBytes !== $expectedBytes || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1
                    || !is_string($actualHash) || !hash_equals($expectedHash, strtolower($actualHash))) {
                    $ok = false;
                    $message = 'Google Drive database backup part integrity verification failed.';
                    break;
                }
                if (!$zip->addFile($localPart, $relative)) {
                    $ok = false;
                    $message = 'The local database restore archive could not include a downloaded part.';
                    break;
                }
                $fileCount++;
                $manifestFound = $manifestFound || $relative === $backupId . '.json';
            }
            if ($this->catalogReadFailed) {
                $ok = false;
                $message = 'The Google Drive database backup catalog parts failed integrity verification.';
            }
        } catch (\Throwable $error) {
            $ok = false;
            $message = 'Google Drive database backup parts could not be staged locally.';
        }

        if (!$zip->close()) {
            $ok = false;
            $message = $message !== '' ? $message : 'The local database restore archive could not be finalized.';
        }
        if (!$ok || !$manifestFound || $fileCount < 1) {
            $this->deleteFile($temporaryArchive);
            $this->deleteLocalDirectoryIfSafe($temporaryDirectory, $this->databaseBackupDirectory());

            return [
                'ok' => false,
                'message' => $message !== '' ? $message : 'Google Drive database backup parts were incomplete.',
            ];
        }

        chmod($temporaryArchive, 0600);
        if ($this->targetedUploadPinsEnabled()) {
            $published = @link($temporaryArchive, $target);
            if ($published) { $this->deleteFile($temporaryArchive); }
        } else {
            $this->deleteLocalFileIfSafe($target, $this->databaseBackupDirectory());
            $published = rename($temporaryArchive, $target);
        }
        if (!$published) {
            $this->deleteFile($temporaryArchive);
            $this->deleteLocalDirectoryIfSafe($temporaryDirectory, $this->databaseBackupDirectory());

            return [
                'ok' => false,
                'message' => 'Could not stage the Google Drive database backup locally.',
            ];
        }
        chmod($target, 0600);
        $this->deleteLocalDirectoryIfSafe($temporaryDirectory, $this->databaseBackupDirectory());

        return [
            'ok' => true,
            'path' => $target,
            'files_count' => $fileCount,
        ];
    }

    /**
     * Upload a v2 restore point as independent files. This avoids creating a
     * single provider object whose size can become the effective backup cap.
     * A compact signed checkpoint makes completed uploads reusable after a
     * worker interruption.
     *
     * @return array<string,mixed>
     */
    private function uploadRestorePointParts(string $directory, string $restoreId, string $remoteFolderId): array
    {
        $directory = rtrim(str_replace('\\', '/', $directory), '/');
        $root = realpath($directory);
        $manifestPath = $this->storage->restoreManifest($directory);
        if (!is_string($root) || !is_dir($root) || $remoteFolderId === '' || !is_file($manifestPath) || !is_readable($manifestPath)) {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => 'The v2 restore point files are unavailable for Google upload.',
            ];
        }

        $checkpointPath = $this->storage->requiredSensitiveFile($directory . '/remote-upload.json', true);
        $checkpoint = $this->readRestorePointUploadCheckpoint($checkpointPath, $restoreId);
        $checkpointFiles = $this->restorePointUploadCheckpointFiles($directory, $checkpoint);
        $uploaded = is_array($checkpointFiles) ? $checkpointFiles : [];
        if ((int) ($checkpoint['format_version'] ?? 0) !== 3) {
            $checkpoint = [
                'restore_id' => $restoreId,
                'format_version' => 3,
                'files_parts' => [],
                'files_count' => 0,
                'updated_at' => self::now(),
            ];
        }
        $uploadedIds = [];
        $files = [];
        $folderCache = ['' => $remoteFolderId];
        $manifestUploaded = false;

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::SELF_FIRST,
                \RecursiveIteratorIterator::CATCH_GET_CHILD
            );
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => 'The v2 restore point directory could not be inspected.',
            ];
        }

        foreach ($iterator as $item) {
            if (!$item instanceof \SplFileInfo || !$item->isFile()) {
                continue;
            }
            $path = str_replace('\\', '/', $item->getPathname());
            if (is_link($path) || !$this->pathInside($path, $root)) {
                return [
                    'ok' => false,
                    'resumable' => true,
                    'message' => 'The v2 restore point contains an unsafe part path.',
                    'uploaded_ids' => $uploadedIds,
                ];
            }
            $relative = $this->cleanRelativePath(ltrim(substr($path, strlen($root)), '/'));
            $relative = FileStorage::importedRelativePath($relative);
            if (strpos($relative, '/') === false && in_array(FileStorage::logicalFilename($relative), ['manifest.json', 'setup-scope.receipt', 'remote-upload.json'], true)) {
                $relative = FileStorage::logicalFilename($relative);
            }
            if ($relative === '' || $relative === 'remote-upload.json' || strpos($relative, 'remote-upload-parts/') === 0) {
                continue;
            }
            $size = @filesize($path);
            $sha256 = hash_file('sha256', $path);
            if (!is_int($size) || $size < 0 || !is_string($sha256) || preg_match('/^[a-f0-9]{64}$/', $sha256) !== 1) {
                return [
                    'ok' => false,
                    'resumable' => true,
                    'message' => 'A v2 restore point part failed local integrity inspection.',
                    'uploaded_ids' => $uploadedIds,
                ];
            }

            $record = isset($uploaded[$relative]) && is_array($uploaded[$relative]) ? $uploaded[$relative] : [];
            $fileId = (string) ($record['google_file_id'] ?? '');
            $reusable = $fileId !== ''
                && (int) ($record['size'] ?? -1) === $size
                && hash_equals(strtolower((string) ($record['sha256'] ?? '')), strtolower($sha256));
            if ($reusable) {
                $available = $this->google->fileAvailable($fileId);
                $reusable = !empty($available['ok']);
            }

            if (!$reusable) {
                $parent = dirname($relative);
                $parent = $parent === '.' ? '' : trim(str_replace('\\', '/', $parent), '/');
                $parentId = $this->ensureRemoteRelativeFolder($parent, $folderCache);
                if ($parentId === '') {
                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'Google Drive could not prepare a restore point part folder.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                $upload = $this->google->uploadFileResumable($path, basename($relative), $parentId, $this->mimeTypeForPath($relative));
                if (empty($upload['ok']) || (string) ($upload['id'] ?? '') === '') {
                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => (string) ($upload['message'] ?? 'Google Drive restore point part upload failed.'),
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
                $fileId = (string) $upload['id'];
                $uploadedIds[] = $fileId;
                $record = [
                    // Keep the path in the checkpoint record. Without it a
                    // worker restart cannot match the immutable local part to
                    // the corresponding archive entry and would have to
                    // re-upload every part after the last checkpoint.
                    'relative_path' => $relative,
                    'google_file_id' => $fileId,
                    'size' => $size,
                    'sha256' => strtolower($sha256),
                    'md5_checksum' => (string) ($upload['md5Checksum'] ?? ''),
                ];
                $uploaded[$relative] = $record;
                if (!$this->appendRestorePointUploadRecord($directory, $checkpointPath, $restoreId, $record, $checkpoint)) {
                    return [
                        'ok' => false,
                        'resumable' => true,
                        'message' => 'Google Drive upload progress could not be checkpointed locally.',
                        'uploaded_ids' => $uploadedIds,
                    ];
                }
            } else {
                $uploadedIds[] = $fileId;
            }

            $files[] = [
                'relative_path' => $relative,
                'google_file_id' => $fileId,
                'size' => $size,
                'sha256' => strtolower($sha256),
                'md5_checksum' => (string) ($record['md5_checksum'] ?? ''),
            ];
            if ($relative === 'manifest.json') {
                $manifestUploaded = true;
            }
        }

        if (!$manifestUploaded || $files === []) {
            return [
                'ok' => false,
                'resumable' => true,
                'message' => 'Google Drive upload did not include a complete v2 restore point manifest.',
                'uploaded_ids' => $uploadedIds,
            ];
        }

        $this->deleteFile($checkpointPath);
        $this->deleteLocalDirectoryIfSafe($directory . '/remote-upload-parts', $directory);
        usort($files, static function (array $left, array $right): int {
            return strcmp((string) ($left['relative_path'] ?? ''), (string) ($right['relative_path'] ?? ''));
        });

        return [
            'ok' => true,
            'archive_format' => 'parts-v2',
            'files' => $files,
            'files_count' => count($files),
            'uploaded_ids' => array_values(array_unique($uploadedIds)),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function readRestorePointUploadCheckpoint(string $path, string $restoreId): array
    {
        $checkpoint = $this->readJson($path);
        if ((string) ($checkpoint['restore_id'] ?? '') !== $restoreId || !in_array((int) ($checkpoint['format_version'] ?? 0), [2, 3], true)) {
            return [];
        }
        $hmac = (string) ($checkpoint['hmac'] ?? '');
        if ($hmac === '' || !hash_equals($hmac, $this->restorePointUploadCheckpointHmac($checkpoint))) {
            return [];
        }

        return $checkpoint;
    }

    /**
     * Read completed remote-upload descriptors from a v3 JSONL checkpoint.
     * Invalid checkpoints are ignored so the worker can safely re-upload a
     * part; no malformed local state is treated as proof that remote data is
     * complete.
     *
     * @param array<string,mixed> $checkpoint
     * @return array<string,array<string,mixed>>|null
     */
    private function restorePointUploadCheckpointFiles(string $directory, array $checkpoint): ?array
    {
        if ((int) ($checkpoint['format_version'] ?? 0) === 2) {
            return isset($checkpoint['files']) && is_array($checkpoint['files']) ? $checkpoint['files'] : [];
        }
        if ((int) ($checkpoint['format_version'] ?? 0) !== 3) {
            return [];
        }

        $parts = isset($checkpoint['files_parts']) && is_array($checkpoint['files_parts']) ? $checkpoint['files_parts'] : [];
        $files = [];
        foreach ($parts as $part) {
            if (!is_array($part)) {
                return null;
            }
            $path = $this->restorePointUploadPartPath($directory, (string) ($part['path'] ?? ''));
            $expectedBytes = max(0, (int) ($part['bytes'] ?? -1));
            $expectedHash = strtolower((string) ($part['sha256'] ?? ''));
            $size = $path !== '' && is_file($path) ? @filesize($path) : false;
            $actualHash = $path !== '' && is_file($path) ? hash_file('sha256', $path) : false;
            if ($path === '' || !is_readable($path) || !is_int($size) || $size !== $expectedBytes
                || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || !is_string($actualHash)
                || !hash_equals($expectedHash, strtolower($actualHash))) {
                return null;
            }

            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                return null;
            }
            try {
                while (($line = fgets($handle)) !== false) {
                    $record = \ShieldX\Support\Json::decodeArrayRaw((string) $line, 0);
                    $relative = is_array($record) ? $this->cleanRelativePath((string) ($record['relative_path'] ?? '')) : '';
                    if (!is_array($record) || $relative === '' || (string) ($record['google_file_id'] ?? '') === '') {
                        return null;
                    }
                    $record['relative_path'] = $relative;
                    $files[$relative] = $record;
                }
            } finally {
                fclose($handle);
            }
        }

        return $files;
    }

    /**
     * Append one completed remote upload to an authenticated JSONL part and
     * atomically checkpoint only the compact part descriptors. The descriptor
     * list grows by one entry per part, never by one entry per file.
     *
     * @param array<string,mixed> $record
     * @param array<string,mixed> $checkpoint
     */
    private function appendRestorePointUploadRecord(string $directory, string $checkpointPath, string $restoreId, array $record, array &$checkpoint): bool
    {
        $partsDirectory = $directory . '/remote-upload-parts';
        $this->ensureDirectory($partsDirectory);
        if (!is_dir($partsDirectory)) {
            return false;
        }

        $parts = isset($checkpoint['files_parts']) && is_array($checkpoint['files_parts']) ? array_values($checkpoint['files_parts']) : [];
        $partIndex = count($parts) - 1;
        $part = $partIndex >= 0 && isset($parts[$partIndex]) && is_array($parts[$partIndex]) ? $parts[$partIndex] : [];
        if ($part === [] || (int) ($part['items'] ?? 0) >= self::REMOTE_UPLOAD_PART_ITEMS) {
            $partIndex++;
            $part = [
                'path' => 'remote-upload-parts/files-' . sprintf('%08d', $partIndex) . '.jsonl',
                'items' => 0,
                'bytes' => 0,
                'sha256' => hash('sha256', ''),
            ];
            $parts[$partIndex] = $part;
        }

        $relativePath = $this->restorePointUploadPartPath($directory, (string) ($part['path'] ?? ''), true);
        $line = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
        if ($relativePath === '' || !is_string($line)) {
            return false;
        }
        $line .= "\n";
        $handle = fopen($relativePath, 'ab');
        if (!is_resource($handle)) {
            return false;
        }
        $written = fwrite($handle, $line);
        fclose($handle);
        if ($written !== strlen($line)) {
            return false;
        }

        $size = @filesize($relativePath);
        $hash = hash_file('sha256', $relativePath);
        if (!is_int($size) || !is_string($hash)) {
            return false;
        }
        $part['items'] = max(0, (int) ($part['items'] ?? 0)) + 1;
        $part['bytes'] = $size;
        $part['sha256'] = strtolower($hash);
        $parts[$partIndex] = $part;
        $checkpoint = [
            'restore_id' => $restoreId,
            'format_version' => 3,
            'files_parts' => array_values($parts),
            'files_count' => max(0, (int) ($checkpoint['files_count'] ?? 0)) + 1,
            'last_relative_path' => (string) ($record['relative_path'] ?? ''),
            'updated_at' => self::now(),
        ];
        $checkpoint['hmac'] = $this->restorePointUploadCheckpointHmac($checkpoint);
        $json = wp_json_encode($checkpoint, JSON_UNESCAPED_SLASHES);

        return is_string($json) && $this->writeAtomicPrivateFile($checkpointPath, $json . "\n");
    }

    private function restorePointUploadPartPath(string $directory, string $relative, bool $forWrite = false): string
    {
        if (preg_match('#^remote-upload-parts/files-[0-9]{8}\.jsonl$#', $relative) !== 1) {
            return '';
        }
        $root = realpath($directory);
        if (!is_string($root) || $root === '' || !is_dir($root)) {
            return '';
        }
        $partsRoot = $root . '/remote-upload-parts';
        $this->ensureDirectory($partsRoot);
        $partsRoot = realpath($partsRoot);
        if (!is_string($partsRoot) || !$this->pathInside($partsRoot, $root)) {
            return '';
        }

        return $this->storage->sensitiveFile($partsRoot . '/' . basename($relative), $forWrite);
    }

    /**
     * @param array<string,array<string,mixed>> $files
     */
    private function writeRestorePointUploadCheckpoint(string $path, string $restoreId, array $files): bool
    {
        $checkpoint = [
            'restore_id' => $restoreId,
            'format_version' => 2,
            'files' => $files,
            'updated_at' => self::now(),
        ];
        $checkpoint['hmac'] = $this->restorePointUploadCheckpointHmac($checkpoint);
        $json = wp_json_encode($checkpoint, JSON_UNESCAPED_SLASHES);

        return is_string($json) && $this->writeAtomicPrivateFile($path, $json . "\n");
    }

    /**
     * @param array<string,mixed> $checkpoint
     */
    private function restorePointUploadCheckpointHmac(array $checkpoint): string
    {
        unset($checkpoint['hmac']);

        return $this->catalogHmac($checkpoint);
    }

    /**
     * @return array<string,mixed>
     */
    private function uploadRestorePointArchive(string $directory, string $restoreId, string $remoteFolderId): array
    {
        $archive = $this->createRestorePointArchive($directory, $restoreId);
        if (empty($archive['ok'])) {
            return $archive;
        }

        $path = (string) ($archive['path'] ?? '');
        $name = (string) ($archive['name'] ?? ($restoreId . '.zip'));
        $size = is_file($path) ? (int) filesize($path) : 0;
        $md5 = is_file($path) ? (string) md5_file($path) : '';
        $upload = $this->google->uploadFileResumable($path, $name, $remoteFolderId, 'application/zip');
        $this->deleteFile($path);
        if (empty($upload['ok'])) {
            return $upload;
        }

        return [
            'ok' => true,
            'archive_google_file_id' => (string) ($upload['id'] ?? ''),
            'archive_name' => $name,
            'archive_size' => $size,
            'archive_md5_checksum' => $md5,
            'archive_google_size' => (int) ($upload['size'] ?? 0),
            'archive_google_md5_checksum' => (string) ($upload['md5Checksum'] ?? ''),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function createRestorePointArchive(string $directory, string $restoreId): array
    {
        if (!class_exists('\ZipArchive')) {
            return [
                'ok' => false,
                'message' => 'PHP ZipArchive is required before SHIELD-X can store restore points as Google Drive archives.',
            ];
        }

        $files = $this->restorePointFiles($directory);
        if (empty($files) || !isset($files['manifest.json'])) {
            return [
                'ok' => false,
                'message' => 'Local restore point files were not found for Google archive upload.',
            ];
        }

        $archiveDirectory = $this->storage->baseDir() . '/tmp/google-restore-archives';
        $this->ensureDirectory($archiveDirectory);
        $archiveToken = $this->temporaryToken();
        if ($archiveToken === '') {
            return [
                'ok' => false,
                'message' => 'Could not create a private restore point archive name.',
            ];
        }
        $archivePath = $this->storage->newSensitiveFile($archiveDirectory . '/' . $restoreId . '-' . $archiveToken . '.zip');
        $zip = new \ZipArchive();
        if ($zip->open($archivePath, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            return [
                'ok' => false,
                'message' => 'Could not create the restore point archive for Google Drive.',
            ];
        }

        foreach ($files as $relative => $path) {
            $relative = $this->cleanRelativePath($relative);
            if ($relative === '') {
                continue;
            }
            if (!$zip->addFile($path, $relative)) {
                $zip->close();
                $this->deleteFile($archivePath);

                return [
                    'ok' => false,
                    'message' => 'Could not add restore point files to the Google Drive archive.',
                ];
            }
        }

        if (!$zip->close()) {
            $this->deleteFile($archivePath);

            return [
                'ok' => false,
                'message' => 'Could not finalize the restore point archive for Google Drive.',
            ];
        }
        chmod($archivePath, 0600);

        return [
            'ok' => true,
            'path' => $archivePath,
            'name' => $restoreId . '.zip',
        ];
    }

    private function importedRestorePointPath(string $directory, string $relative): string
    {
        $logical = $directory . '/' . $relative;
        if (strpos($relative, '/') === false) {
            return $this->storage->requiredSensitiveFile($logical, true);
        }
        $path = $this->storage->importedFile($logical, true);
        if ($path === '') {
            throw new \RuntimeException('The restore point download path is unsafe.');
        }
        return $path;
    }

    /** @return array<string,mixed> */
    private function extractRestorePointArchive(string $archivePath, string $targetDirectory): array
    {
        if (!class_exists('\ZipArchive')) {
            return [
                'ok' => false,
                'message' => 'PHP ZipArchive is required before SHIELD-X can restore Google Drive archive backups.',
            ];
        }

        if (!is_file($archivePath) || !is_readable($archivePath)) {
            return [
                'ok' => false,
                'message' => 'Google Drive restore point archive was not downloaded.',
            ];
        }

        $zip = new \ZipArchive();
        if ($zip->open($archivePath) !== true) {
            return [
                'ok' => false,
                'message' => 'Google Drive restore point archive could not be opened.',
            ];
        }

        $validationError = $this->restorePointArchiveValidationError($zip);
        if ($validationError !== '') {
            $zip->close();

            return [
                'ok' => false,
                'message' => $validationError,
            ];
        }

        for ($index = 0; $index < $zip->numFiles; $index++) {
            $name = $zip->getNameIndex($index);
            $isDirectory = is_string($name) && substr($name, -1) === '/';
            $relative = is_string($name) ? $this->cleanRelativePath($name) : '';
            if ($relative === '') {
                $zip->close();

                return [
                    'ok' => false,
                    'message' => 'Google Drive restore point archive contains an unsafe path.',
                ];
            }

            if ($isDirectory) {
                $this->ensureDirectory($targetDirectory . '/' . $relative);
                continue;
            }

            $source = $zip->getStream($name);
            if (!is_resource($source)) {
                $zip->close();

                return [
                    'ok' => false,
                    'message' => 'Google Drive restore point archive could not be extracted.',
                ];
            }

            $target = $this->importedRestorePointPath($targetDirectory, $relative);
            $this->ensureDirectory(dirname($target));
            $destination = fopen($target, 'wb');
            if (!is_resource($destination)) {
                fclose($source);
                $zip->close();

                return [
                    'ok' => false,
                    'message' => 'Could not write extracted Google Drive restore point files.',
                ];
            }

            while (!feof($source)) {
                $chunk = fread($source, 1048576);
                if (!is_string($chunk)) {
                    fclose($source);
                    fclose($destination);
                    $zip->close();

                    return [
                        'ok' => false,
                        'message' => 'Google Drive restore point archive could not be extracted.',
                    ];
                }

                if ($chunk !== '' && fwrite($destination, $chunk) === false) {
                    fclose($source);
                    fclose($destination);
                    $zip->close();

                    return [
                        'ok' => false,
                        'message' => 'Could not write extracted Google Drive restore point files.',
                    ];
                }
            }
            fclose($source);
            fclose($destination);
            chmod($target, 0600);
        }

        $zip->close();

        return ['ok' => true];
    }

    private function restorePointArchiveValidationError(\ZipArchive $zip): string
    {
        $entries = (int) $zip->numFiles;
        if ($entries < 0) {
            return 'Google Drive restore point archive contains an invalid file count.';
        }

        $uncompressed = 0;
        $compressed = 0;
        for ($index = 0; $index < $entries; $index++) {
            $name = $zip->getNameIndex($index);
            $relative = is_string($name) ? $this->cleanRelativePath($name) : '';
            if ($relative === '') {
                return 'Google Drive restore point archive contains an unsafe path.';
            }

            if (is_string($name) && substr($name, -1) === '/') {
                continue;
            }

            $stat = $zip->statIndex($index);
            $size = is_array($stat) && isset($stat['size']) && is_numeric($stat['size']) ? (int) $stat['size'] : -1;
            $compressedSize = is_array($stat) && isset($stat['comp_size']) && is_numeric($stat['comp_size']) ? (int) $stat['comp_size'] : -1;
            if ($size < 0 || $compressedSize < 0 || $size > PHP_INT_MAX - $uncompressed || $compressedSize > PHP_INT_MAX - $compressed) {
                return 'Google Drive restore point archive contains invalid size metadata.';
            }

            $uncompressed += $size;
            $compressed += $compressedSize;
            $limitError = self::restorePointArchiveLimitError($entries, $uncompressed, $compressed);
            if ($limitError !== '') {
                return $limitError;
            }
        }

        return '';
    }

    private static function restorePointArchiveLimitError(int $entries, int $uncompressed, int $compressed): string
    {
        if ($entries < 0) {
            return 'Google Drive restore point archive contains an invalid file count.';
        }

        if ($uncompressed < 0 || $compressed < 0) {
            return 'Google Drive restore point archive contains invalid size metadata.';
        }

        if (
            $uncompressed > 0
            && ($compressed <= 0 || intdiv($uncompressed - 1, self::MAX_RESTORE_ARCHIVE_COMPRESSION_RATIO) >= $compressed)
        ) {
            return 'Google Drive restore point archive exceeds the allowed compression ratio.';
        }

        return '';
    }

    /**
     * @param array<string,string> $folderCache
     */
    private function ensureRemoteRelativeFolder(string $relative, array &$folderCache): string
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');
        if (isset($folderCache[$relative])) {
            return $folderCache[$relative];
        }

        $parts = $relative === '' ? [] : explode('/', $relative);
        $path = '';
        foreach ($parts as $part) {
            $parent = $path;
            $path = $path === '' ? $part : $path . '/' . $part;
            if (isset($folderCache[$path])) {
                continue;
            }

            $folder = $this->google->ensureFolder($part, $folderCache[$parent] ?? '');
            if (empty($folder['ok'])) {
                return '';
            }

            $folderCache[$path] = (string) ($folder['id'] ?? '');
        }

        return $folderCache[$relative] ?? '';
    }

    /**
     * @return array<string,string>
     */
    private function restorePointFiles(string $directory): array
    {
        $directory = rtrim(str_replace('\\', '/', $directory), '/');
        $items = [];
        if (!is_dir($directory)) {
            return $items;
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST
        );

        foreach ($iterator as $item) {
            if (!$item instanceof \SplFileInfo || !$item->isFile()) {
                continue;
            }

            $path = str_replace('\\', '/', $item->getPathname());
            $relative = ltrim(substr($path, strlen($directory)), '/');
            $relative = FileStorage::importedRelativePath($relative);
            if (strpos($relative, '/') === false && in_array(FileStorage::logicalFilename($relative), ['manifest.json', 'setup-scope.receipt', 'remote-upload.json'], true)) {
                $relative = FileStorage::logicalFilename($relative);
            }
            if ($relative !== '') {
                $items[$relative] = $path;
            }
        }

        ksort($items);

        return $items;
    }

    /**
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    private function targetedUploadPinsEnabled(): bool
    {
        return defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') === true;
    }

    /** @param callable():array<string,mixed> $upload @param array<string,mixed> $original @return array<string,mixed> */
    private function withDatabaseUploadPin(string $databaseId, string $operationId, callable $upload, array $original): array
    {
        $lock = null;
        try {
            if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $databaseId) !== 1
                || preg_match('/^[a-f0-9]{32}$/D', $operationId) !== 1) {
                throw new \RuntimeException('The database upload identity is invalid.');
            }
            \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
            $dir = $this->storage->baseDir() . '/db-backups';
            if (!is_dir($dir) || is_link($dir)) { throw new \RuntimeException('The database upload lock directory is unavailable.'); }
            $lockPath = $dir . '/.upload-' . hash('sha256', $databaseId . '|' . $operationId) . '.lock';
            if (is_link($lockPath)) { throw new \RuntimeException('The database upload lock is unsafe.'); }
            $lock = @fopen($lockPath, 'c');
            if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) { throw new \RuntimeException('The database upload is already running.'); }
            $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operationId): void {
                $registry->pin($databaseId, $operationId, 'remote_upload');
            });
            $result = $upload();
            if (($result['remote_status'] ?? '') === 'uploaded') {
                $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operationId): void {
                    if ($registry->hasPin($databaseId, $operationId)) { $registry->release($databaseId, $operationId); }
                });
            }
            return $result;
        } catch (\Throwable $error) {
            return $this->withStorageState($original, $this->settings->mode(), 'failed', 'The database upload could not be protected. The local backup was retained.');
        } finally {
            if (is_resource($lock)) { flock($lock, LOCK_UN); fclose($lock); }
        }
    }

    private function withStorageState(array $result, string $provider, string $status, string $message = ''): array
    {
        $result['storage_provider'] = $provider;
        $result['remote_status'] = $status;
        $result['local_exists'] = !empty($result['path']) && (is_file((string) $result['path']) || is_dir((string) $result['path']));
        if ($message !== '') {
            $result['storage_message'] = $message;
            $result['warning_count'] = max(0, (int) ($result['warning_count'] ?? 0)) + 1;
        }

        return $result;
    }

    /**
     * @param array<int,array<string,mixed>> $items
     * @return array<int,array<string,mixed>>
     */
    private function sortAndLimit(array $items, int $limit): array
    {
        usort($items, static function (array $left, array $right): int {
            return strtotime((string) ($right['created_at'] ?? '')) <=> strtotime((string) ($left['created_at'] ?? ''));
        });

        return array_slice($items, 0, max(1, min(50, $limit)));
    }

    /**
     * @param callable $updater Receives the catalog array by reference and returns whether it changed safely.
     */
    private function updateCatalogLocked(callable $updater): bool
    {
        return $this->withCatalogLock(function () use ($updater): bool {
            $this->catalogReadFailed = false;
            $catalog = $this->readCatalog();
            if ($this->catalogReadFailed) {
                return false;
            }

            if (!$updater($catalog)) {
                return false;
            }

            return $this->writeCatalog($catalog);
        });
    }

    private function catalogReadableForWrite(): bool
    {
        return $this->withCatalogLock(function (): bool {
            $this->catalogReadFailed = false;
            $this->readCatalog();

            return !$this->catalogReadFailed;
        });
    }

    /**
     * @return bool
     */
    private function withCatalogLock(callable $callback): bool
    {
        $this->storage->ensure();
        $directory = dirname($this->catalogPath());
        if (!is_dir($directory)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($directory);
            } else {
                mkdir($directory, 0755, true);
            }
        }

        $lockPath = $this->catalogPath() . '.lock';
        $handle = @fopen($lockPath, 'c');
        if (!is_resource($handle)) {
            return false;
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                return false;
            }

            return (bool) $callback();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /**
     * @return array<string,mixed>
     */
    private function readCatalog(): array
    {
        $sharded = $this->readShardedCatalog();
        if ($sharded !== null) {
            return $sharded;
        }
        if ($this->catalogReadFailed) {
            return $this->emptyCatalog();
        }

        $path = $this->catalogPath();
        if (!is_file($path) || !is_readable($path)) {
            return $this->emptyCatalog();
        }

        $raw = file_get_contents($path);
        $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
        if (!is_array($decoded)) {
            if (is_string($raw) && trim($raw) !== '') {
                $this->catalogReadFailed = true;
                $this->quarantineCatalog($path);
            }

            return $this->emptyCatalog();
        }

        $hmac = isset($decoded['catalog_hmac']) && is_scalar($decoded['catalog_hmac']) ? (string) $decoded['catalog_hmac'] : '';
        if ($hmac === '' || !hash_equals($hmac, $this->catalogHmac($decoded))) {
            $this->catalogReadFailed = true;
            $this->quarantineCatalog($path);

            return $this->emptyCatalog();
        }

        $decoded['database_backups'] = isset($decoded['database_backups']) && is_array($decoded['database_backups']) ? $decoded['database_backups'] : [];
        $decoded['restore_points'] = isset($decoded['restore_points']) && is_array($decoded['restore_points']) ? $decoded['restore_points'] : [];

        return $decoded;
    }

    private function quarantineCatalog(string $path): void
    {
        if (!is_file($path)) {
            return;
        }

        $directory = dirname($path);
        $quarantine = $this->storage->newSensitiveFile($directory . '/corrupt-' . gmdate('Ymd-His') . '-' . FileStorage::logicalFilename($path));
        if (is_file($quarantine)) {
            $quarantine .= '-' . bin2hex(random_bytes(4));
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Preserve the damaged private catalog for manual recovery instead of overwriting it.
        if (@rename($path, $quarantine) || (@copy($path, $quarantine) && @unlink($path))) {
            @chmod($quarantine, 0600);
        }
    }

    /**
     * @param array<string,mixed> $catalog
     */
    private function writeCatalog(array $catalog): bool
    {
        if ($this->catalogReadFailed) {
            return false;
        }

        $this->storage->ensure();
        $directory = dirname($this->catalogPath());
        if (!is_dir($directory)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($directory);
            } else {
                mkdir($directory, 0755, true);
            }
        }

        $catalog = $this->externalizeCatalogFileCollections($catalog);
        $catalog['updated_at'] = self::now();
        $catalog['catalog_hmac'] = $this->catalogHmac($catalog);
        $json = wp_json_encode($catalog, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            return false;
        }

        // Existing v2 catalogs stay sharded. New catalogs migrate as soon as
        // their inline representation reaches the target size; no entry is
        // discarded and the legacy reader remains available for old sites.
        if (is_file($this->catalogIndexPath()) || !empty($catalog['_has_file_parts']) || strlen($json) > self::CATALOG_INLINE_TARGET_BYTES) {
            return $this->writeShardedCatalog($catalog);
        }

        $temporary = FileStorage::temporaryFile($directory, 'shieldx-remote-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        if (file_put_contents($temporary, $json . "\n", LOCK_EX) === false) {
            $this->deleteFile($temporary);
            return false;
        }

        chmod($temporary, 0600);
        if (!rename($temporary, $this->catalogPath())) {
            $this->deleteFile($temporary);
            return false;
        }
        chmod($this->catalogPath(), 0600);

        return true;
    }

    /**
     * Read the signed v2 catalog index and its independently signed records.
     * The returned shape intentionally matches the legacy catalog so existing
     * callers can migrate without changing their public method signatures.
     *
     * @return array<string,mixed>|null Null means no v2 index exists.
     */
    private function readShardedCatalog(): ?array
    {
        $indexPath = $this->catalogIndexPath();
        if (!is_file($indexPath) || !is_readable($indexPath)) {
            return null;
        }

        $raw = file_get_contents($indexPath);
        $index = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
        $hmac = is_array($index) && isset($index['catalog_hmac']) && is_scalar($index['catalog_hmac'])
            ? (string) $index['catalog_hmac']
            : '';
        if (!is_array($index) || (int) ($index['version'] ?? 0) !== 2 || $hmac === '' || !hash_equals($hmac, $this->catalogHmac($index))) {
            $this->catalogReadFailed = true;

            return [];
        }

        $catalog = [
            'version' => 2,
            'provider' => 'google_drive',
            'database_backups' => [],
            'restore_points' => [],
            'updated_at' => (string) ($index['updated_at'] ?? ''),
            'catalog_hmac' => $hmac,
        ];
        foreach (['database_backups', 'restore_points'] as $kind) {
            $records = isset($index[$kind]) && is_array($index[$kind]) ? $index[$kind] : [];
            foreach ($records as $recordId => $metadata) {
                $recordId = trim((string) $recordId);
                if (!is_array($metadata) || !$this->validCatalogRecordId($recordId)) {
                    $this->catalogReadFailed = true;

                    return [];
                }

                $path = $this->catalogShardPath($kind, $recordId);
                $recordRaw = is_readable($path) ? file_get_contents($path) : false;
                $record = is_string($recordRaw) ? \ShieldX\Support\Json::decodeArrayRaw($recordRaw, 0) : null;
                $expectedHash = strtolower((string) ($metadata['sha256'] ?? ''));
                $expectedBytes = (int) ($metadata['bytes'] ?? -1);
                if (!is_string($recordRaw) || !is_array($record) || $expectedBytes < 0 || strlen($recordRaw) !== $expectedBytes || !preg_match('/^[a-f0-9]{64}$/', $expectedHash) || !hash_equals($expectedHash, hash('sha256', $recordRaw)) || (string) ($record['backup_id'] ?? $record['restore_id'] ?? '') !== $recordId) {
                    $this->catalogReadFailed = true;

                    return [];
                }

                $catalog[$kind][$recordId] = $record;
            }
        }

        return $catalog;
    }

    /**
     * Move a large restore-point file descriptor list out of its catalog
     * record. The record remains small enough for the signed catalog index;
     * each JSONL shard is independently hashed and referenced by the record.
     *
     * @param array<string,mixed> $catalog
     * @return array<string,mixed>
     */
    private function externalizeCatalogFileCollections(array $catalog): array
    {
        $hasParts = !empty($catalog['_has_file_parts']);
        foreach (['database_backups', 'restore_points'] as $kind) {
            $records = isset($catalog[$kind]) && is_array($catalog[$kind]) ? $catalog[$kind] : [];
            foreach ($records as $recordId => $record) {
                if (!is_array($record)) {
                    continue;
                }
                $originalRecordKey = (string) $recordId;
                $files = isset($record['files']) && is_array($record['files']) ? $record['files'] : [];
                $recordId = trim((string) ($record['restore_id'] ?? $record['backup_id'] ?? $recordId));
                if (count($files) > self::CATALOG_INLINE_FILE_ENTRIES
                    && empty($record['files_parts'])
                    && $this->validCatalogRecordId($recordId)) {
                    $parts = $this->writeCatalogFileParts($kind, $recordId, $files);
                    if ($parts !== []) {
                        $record['files'] = [];
                        $record['files_parts'] = $parts;
                        $record['files_count'] = count($files);
                        if ($recordId !== $originalRecordKey) {
                            unset($records[$originalRecordKey]);
                        }
                        $records[$recordId] = $record;
                        $hasParts = true;
                    }
                }

                // A restore point may carry its database backup in the same
                // catalog record. Keep that independent collection sharded as
                // well so a large database cannot re-expand the restore-point
                // metadata document.
                $databaseFiles = isset($record['database_files']) && is_array($record['database_files']) ? $record['database_files'] : [];
                $databaseRecordId = trim((string) ($record['database_backup_id'] ?? ''));
                if (count($databaseFiles) > self::CATALOG_INLINE_FILE_ENTRIES
                    && empty($record['database_files_parts'])
                    && $this->validCatalogRecordId($databaseRecordId)) {
                    $databaseParts = $this->writeCatalogFileParts('database_backups', $databaseRecordId, $databaseFiles);
                    if ($databaseParts !== []) {
                        $record['database_files'] = [];
                        $record['database_files_parts'] = $databaseParts;
                        $record['database_files_count'] = count($databaseFiles);
                        $records[$recordId] = $record;
                        $hasParts = true;
                    }
                }
                if ($this->validCatalogRecordId($recordId) && $recordId !== $originalRecordKey) {
                    unset($records[$originalRecordKey]);
                    $records[$recordId] = $record;
                }
            }
            $catalog[$kind] = $records;
        }
        if ($hasParts) {
            $catalog['_has_file_parts'] = true;
        }

        return $catalog;
    }

    /**
     * @param array<int,mixed> $files
     * @return array<int,array<string,mixed>>
     */
    private function writeCatalogFileParts(string $kind, string $recordId, array $files): array
    {
        $root = $this->catalogShardRoot() . '/' . ($kind === 'restore_points' ? 'restore_points' : 'database_backups') . '/' . $recordId;
        $this->ensureDirectory($root);
        if (!is_dir($root)) {
            return [];
        }

        $parts = [];
        $batch = [];
        $partNumber = 0;
        $total = 0;
        foreach ($files as $file) {
            if (!is_array($file)) {
                continue;
            }
            $relative = $this->cleanRelativePath((string) ($file['relative_path'] ?? ''));
            $fileId = trim((string) ($file['google_file_id'] ?? ''));
            if ($relative === '' || $fileId === '') {
                continue;
            }
            $batch[] = [
                'relative_path' => $relative,
                'google_file_id' => $fileId,
                'size' => max(0, (int) ($file['size'] ?? 0)),
                'sha256' => strtolower((string) ($file['sha256'] ?? '')),
                'md5_checksum' => strtolower((string) ($file['md5_checksum'] ?? '')),
            ];
            $total++;
            if (count($batch) >= self::CATALOG_INLINE_FILE_ENTRIES) {
                $part = $this->writeCatalogFilePart($root, $kind, $recordId, $partNumber, $batch);
                if ($part === null) {
                    return [];
                }
                $parts[] = $part;
                $partNumber++;
                $batch = [];
            }
        }
        if ($batch !== []) {
            $part = $this->writeCatalogFilePart($root, $kind, $recordId, $partNumber, $batch);
            if ($part === null) {
                return [];
            }
            $parts[] = $part;
        }

        return $total > 0 ? $parts : [];
    }

    /**
     * @param array<int,array<string,mixed>> $files
     * @return array<string,mixed>|null
     */
    private function writeCatalogFilePart(string $root, string $kind, string $recordId, int $partNumber, array $files): ?array
    {
        $lines = [];
        foreach ($files as $file) {
            $json = wp_json_encode($file, JSON_UNESCAPED_SLASHES);
            if (!is_string($json)) {
                return null;
            }
            $lines[] = $json;
        }
        $contents = implode("\n", $lines) . "\n";
        $name = 'files-' . sprintf('%08d', max(0, $partNumber)) . '.jsonl';
        $path = $this->storage->sensitiveFile($root . '/' . $name, true);
        if (!$this->writeAtomicPrivateFile($path, $contents)) {
            return null;
        }

        return [
            'path' => ($kind === 'restore_points' ? 'restore_points' : 'database_backups') . '/' . $recordId . '/' . $name,
            'items' => count($files),
            'bytes' => strlen($contents),
            'sha256' => hash('sha256', $contents),
        ];
    }

    /**
     * @param array<string,mixed> $catalog
     */
    private function writeShardedCatalog(array $catalog): bool
    {
        $catalog = $this->externalizeCatalogFileCollections($catalog);
        $root = $this->catalogShardRoot();
        $this->ensureDirectory($root . '/database_backups');
        $this->ensureDirectory($root . '/restore_points');
        $index = [
            'version' => 2,
            'provider' => 'google_drive',
            'database_backups' => [],
            'restore_points' => [],
            'updated_at' => (string) ($catalog['updated_at'] ?? self::now()),
        ];

        foreach (['database_backups', 'restore_points'] as $kind) {
            $records = isset($catalog[$kind]) && is_array($catalog[$kind]) ? $catalog[$kind] : [];
            foreach ($records as $recordId => $record) {
                $recordId = trim((string) $recordId);
                if (!$this->validCatalogRecordId($recordId) || !is_array($record)) {
                    continue;
                }

                $json = wp_json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                if (!is_string($json)) {
                    return false;
                }
                $path = $this->catalogShardPath($kind, $recordId, true);
                if (!$this->writeAtomicPrivateFile($path, $json . "\n")) {
                    return false;
                }
                $index[$kind][$recordId] = [
                    'path' => $kind . '/' . $recordId . '.json',
                    'bytes' => strlen($json . "\n"),
                    'sha256' => hash('sha256', $json . "\n"),
                ];
            }
        }

        $index['catalog_hmac'] = $this->catalogHmac($index);
        $json = wp_json_encode($index, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || !$this->writeAtomicPrivateFile($this->catalogIndexPath(), $json . "\n")) {
            return false;
        }

        // Keep the v1 file as a rollback/read fallback, but v2 is authoritative
        // whenever its signed index is present.
        return true;
    }

    private function catalogIndexPath(): string
    {
        return $this->storage->sensitiveFile($this->storage->baseDir() . '/remote-storage/' . self::CATALOG_INDEX_FILE, true);
    }

    private function catalogShardRoot(): string
    {
        return $this->storage->baseDir() . '/remote-storage/' . self::CATALOG_SHARD_DIRECTORY;
    }

    private function catalogShardPath(string $kind, string $recordId, bool $forWrite = false): string
    {
        $kind = $kind === 'restore_points' ? 'restore_points' : 'database_backups';

        return $this->storage->sensitiveFile($this->catalogShardRoot() . '/' . $kind . '/' . $recordId . '.json', $forWrite);
    }

    /**
     * Yield remote restore-point files from either the legacy inline list or
     * signed catalog JSONL parts. Invalid parts fail closed through the same
     * catalogReadFailed flag used by the catalog reader.
     *
     * @return iterable<int,array<string,mixed>>
     */
    private function catalogFileEntries(array $entry, string $prefix = ''): iterable
    {
        $inlineKey = $prefix . 'files';
        $partsKey = $prefix . 'files_parts';
        $inline = isset($entry[$inlineKey]) && is_array($entry[$inlineKey]) ? $entry[$inlineKey] : [];
        foreach ($inline as $file) {
            if (is_array($file)) {
                yield $file;
            }
        }

        $parts = isset($entry[$partsKey]) && is_array($entry[$partsKey]) ? $entry[$partsKey] : [];
        foreach ($parts as $part) {
            if (!is_array($part)) {
                $this->catalogReadFailed = true;
                return;
            }
            $path = $this->catalogFilePartPath((string) ($part['path'] ?? ''));
            $expectedBytes = max(0, (int) ($part['bytes'] ?? 0));
            $expectedHash = strtolower((string) ($part['sha256'] ?? ''));
            $size = $path !== '' && is_file($path) ? @filesize($path) : false;
            $actualHash = $path !== '' && is_file($path) ? hash_file('sha256', $path) : false;
            if ($path === '' || !is_readable($path) || !is_int($size) || $size !== $expectedBytes
                || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || !is_string($actualHash)
                || !hash_equals($expectedHash, strtolower($actualHash))) {
                $this->catalogReadFailed = true;
                return;
            }
            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                $this->catalogReadFailed = true;
                return;
            }
            while (($line = fgets($handle)) !== false) {
                $file = \ShieldX\Support\Json::decodeArrayRaw((string) $line, 0);
                if (!is_array($file) || $this->cleanRelativePath((string) ($file['relative_path'] ?? '')) === '' || (string) ($file['google_file_id'] ?? '') === '') {
                    fclose($handle);
                    $this->catalogReadFailed = true;
                    return;
                }
                yield $file;
            }
            fclose($handle);
        }
    }

    private function catalogFilePartPath(string $relative): string
    {
        if (preg_match('#^(?:restore_points|database_backups)/(?:restore|db)-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}/files-[0-9]{8}\.jsonl$#', $relative) !== 1) {
            return '';
        }
        $root = realpath($this->catalogShardRoot());
        if (!is_string($root) || $root === '') {
            return '';
        }
        $candidate = $root . '/' . $relative;
        $parent = realpath(dirname($candidate));
        if (!is_string($parent) || !$this->pathInside($parent, $root)) {
            return '';
        }

        return $this->storage->sensitiveFile($parent . '/' . basename($candidate));
    }

    private function validCatalogRecordId(string $recordId): bool
    {
        return preg_match('/^(?:db|restore)-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', strtolower($recordId)) === 1;
    }

    private function writeAtomicPrivateFile(string $path, string $contents): bool
    {
        if ($path === '') {
            return false;
        }
        $directory = dirname($path);
        $this->ensureDirectory($directory);
        $temporary = FileStorage::temporaryFile($directory, 'shieldx-remote-');
        if (!is_string($temporary) || $temporary === '' || file_put_contents($temporary, $contents, LOCK_EX) === false) {
            if (is_string($temporary) && $temporary !== '' && is_file($temporary)) {
                $this->deleteFile($temporary);
            }

            return false;
        }
        chmod($temporary, 0600);
        if (!rename($temporary, $path)) {
            $this->deleteFile($temporary);

            return false;
        }
        chmod($path, 0600);

        return true;
    }

    /**
     * @return array<string,mixed>
     */
    private function emptyCatalog(): array
    {
        return [
            'version' => 1,
            'provider' => 'google_drive',
            'database_backups' => [],
            'restore_points' => [],
            'updated_at' => '',
            'catalog_hmac' => '',
        ];
    }

    /**
     * @param array<string,mixed> $catalog
     */
    private function catalogHmac(array $catalog): string
    {
        unset($catalog['catalog_hmac']);
        $json = wp_json_encode($this->canonicalizeForHmac($catalog), JSON_UNESCAPED_SLASHES);

        return hash_hmac('sha256', is_string($json) ? $json : '', $this->catalogHmacKey());
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function canonicalizeForHmac($value)
    {
        if (!is_array($value)) {
            return $value;
        }

        $isList = array_keys($value) === range(0, count($value) - 1);
        if (!$isList) {
            ksort($value);
        }

        foreach ($value as $key => $item) {
            $value[$key] = $this->canonicalizeForHmac($item);
        }

        return $value;
    }

    private function catalogHmacKey(): string
    {
        $auth = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        $secure = function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
        $material = $auth . '|' . $secure;
        if ($material === '|') {
            $material = __FILE__;
        }

        return hash('sha256', $material . '|shieldx-google-drive-catalog-hmac', true);
    }

    private function catalogPath(): string
    {
        return $this->storage->sensitiveFile($this->storage->baseDir() . '/remote-storage/' . self::CATALOG_FILE, true);
    }

    private function databaseBackupDirectory(): string
    {
        return $this->storage->baseDir() . '/db-backups';
    }

    private function localDatabaseBackupPath(string $backupId): string
    {
        $backupId = strtolower(trim($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        foreach (['zip', 'json'] as $extension) {
            $path = $this->storage->sensitiveFile($this->databaseBackupDirectory() . '/' . $backupId . '.' . $extension);
            if (is_file($path)) {
                return $path;
            }
        }

        return '';
    }

    /**
     * @param array<string,mixed> $entry
     */
    private function databaseBackupTargetPath(string $backupId, array $entry = [], string $prefix = ''): string
    {
        $backupId = strtolower(trim($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        return $this->storage->requiredSensitiveFile($this->databaseBackupDirectory() . '/' . $backupId . '.' . $this->databaseBackupExtensionFromEntry($entry, $prefix), true);
    }

    /**
     * @param array<string,mixed> $entry
     */
    private function databaseBackupExtensionFromEntry(array $entry, string $prefix = ''): string
    {
        $fileName = (string) ($entry[$prefix . 'file_name'] ?? '');
        if ($fileName !== '') {
            $extension = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));
            if ($extension === 'zip' || $extension === 'json') {
                return $extension;
            }
        }

        $format = strtolower((string) ($entry[$prefix . 'archive_format'] ?? ''));

        return $format === 'zip' ? 'zip' : 'json';
    }

    private function alternateDatabaseBackupPath(string $backupId, string $currentPath): string
    {
        $backupId = strtolower(trim($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        $extension = strtolower(pathinfo($currentPath, PATHINFO_EXTENSION));
        $alternate = $extension === 'zip' ? 'json' : 'zip';

        return $this->storage->sensitiveFile($this->databaseBackupDirectory() . '/' . $backupId . '.' . $alternate);
    }

    private function databaseBackupArchiveFormat(string $path): string
    {
        return strtolower(pathinfo($path, PATHINFO_EXTENSION)) === 'zip' ? 'zip' : 'json';
    }

    private function databaseBackupMimeType(string $path): string
    {
        return strtolower(pathinfo($path, PATHINFO_EXTENSION)) === 'zip' ? 'application/zip' : 'application/json';
    }

    private function restorePointDirectory(): string
    {
        return $this->storage->baseDir() . '/restore-points';
    }

    private function siteFolderName(): string
    {
        $url = function_exists('home_url') ? (string) home_url('/') : (function_exists('site_url') ? (string) site_url('/') : '');
        $host = '';
        $path = '';
        if ($url !== '') {
            $parsed = function_exists('wp_parse_url') ? wp_parse_url($url) : [];
            if (is_array($parsed)) {
                $host = isset($parsed['host']) ? (string) $parsed['host'] : '';
                $path = isset($parsed['path']) ? trim((string) $parsed['path'], '/') : '';
            }
        }

        $name = trim($host . ($path !== '' ? '-' . $path : ''));
        if ($name === '') {
            $name = 'wordpress-site';
        }

        $name = preg_replace('/[^A-Za-z0-9._-]+/', '-', strtolower($name)) ?: 'wordpress-site';

        return substr(trim($name, '-'), 0, 120) ?: 'wordpress-site';
    }

    private function createdAtFromBackupFile(string $path): string
    {
        $decoded = $this->readJson($path);

        return (string) ($decoded['created_at'] ?? '');
    }

    /**
     * @return array<string,mixed>
     */
    private function readJson(string $path): array
    {
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }

        $raw = file_get_contents($path);
        $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;

        return is_array($decoded) ? $decoded : [];
    }

    private function cleanRelativePath(string $path): string
    {
        $path = trim(str_replace('\\', '/', $path), '/');
        if ($path === '' || strpos($path, '..') !== false || strpos($path, "\0") !== false) {
            return '';
        }

        return $path;
    }

    /**
     * @param array<int,mixed> $warnings
     * @return array<int,string>
     */
    private function sanitizeWarningDetails(array $warnings): array
    {
        $clean = [];
        foreach ($warnings as $warning) {
            $warning = trim(preg_replace('/[\r\n\t]+/', ' ', (string) $warning) ?: '');
            if ($warning === '') {
                continue;
            }

            $clean[] = substr($warning, 0, 240);
            if (count($clean) >= 20) {
                break;
            }
        }

        return array_values(array_unique($clean));
    }

    private function temporaryToken(): string
    {
        try {
            return bin2hex(random_bytes(16));
        } catch (\Throwable $error) {
            return '';
        }
    }

    private function mimeTypeForPath(string $path): string
    {
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if ($extension === 'zip') {
            return 'application/zip';
        }

        if ($extension === 'json') {
            return 'application/json';
        }

        if ($extension === 'txt' || $extension === 'log') {
            return 'text/plain';
        }

        return 'application/octet-stream';
    }

    private function deleteLocalFileIfSafe(string $path, string $allowedRoot): void
    {
        $real = realpath($path);
        $root = realpath($allowedRoot);
        if (!is_string($real) || !is_string($root) || !$this->pathInside($real, $root) || !is_file($real)
            || TargetedFileRetention::overlapsProtectedStorage($this->storage, $real)) {
            return;
        }

        $this->deleteFile($real);
    }

    private function deleteLocalDirectoryIfSafe(string $path, string $allowedRoot): void
    {
        $real = realpath($path);
        $root = realpath($allowedRoot);
        if (!is_string($real) || !is_string($root) || !$this->pathInside($real, $root) || !is_dir($real)
            || TargetedFileRetention::overlapsProtectedStorage($this->storage, $real)) {
            return;
        }

        $this->deleteDirectory($real);
    }

    private function ensureDirectory(string $directory): void
    {
        if (is_dir($directory)) {
            return;
        }

        if (function_exists('wp_mkdir_p')) {
            wp_mkdir_p($directory);
        } else {
            mkdir($directory, 0755, true);
        }
    }

    private function pathInside(string $path, string $root): bool
    {
        $path = rtrim(str_replace('\\', '/', $path), '/');
        $root = rtrim(str_replace('\\', '/', $root), '/');

        return $path === $root || strpos($path, $root . '/') === 0;
    }

    private function deleteDirectory(string $path): void
    {
        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $child = $path . DIRECTORY_SEPARATOR . $item;
            if (is_dir($child) && !is_link($child)) {
                $this->deleteDirectory($child);
            } else {
                $this->deleteFile($child);
            }
        }

        rmdir($path);
    }

    private function deleteFile(string $path): void
    {
        if (is_file($path) || is_link($path)) {
            unlink($path);
        }
    }

    private static function now(): string
    {
        return function_exists('current_time') ? current_time('mysql', true) : gmdate('Y-m-d H:i:s');
    }
}
