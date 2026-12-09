<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Database backup/export must inspect dynamic WordPress table names and create plugin-owned backup folders.
// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.rename_rename -- Plugin-owned private backup streams need bounded writes and atomic archive replacement.

use ShieldX\Storage\FileStorage;
use ShieldX\Storage\DurableJobStore;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;

final class DatabaseBackupManager
{
    private const PROGRESSIVE_PAGE_MIN_ROWS = 250;
    private const PROGRESSIVE_PAGE_MAX_ROWS = 1000;
    private const PROGRESSIVE_PAGE_TARGET_BYTES = 524288;
    private const PROGRESSIVE_PAGE_MAX_BYTES = 1048576;
    private const PROGRESSIVE_PAGE_FAST_SECONDS = 0.40;
    private const PROGRESSIVE_PAGE_SLOW_SECONDS = 1.50;
    private const PROGRESSIVE_WORK_RESERVE_SECONDS = 0.35;
    private const RESTORE_INSERT_BATCH_ROWS = 1000;
    private const RESTORE_INSERT_BATCH_BYTES = 2097152;
    /**
     * Keep a small inline row view for legacy integrations. Larger progressive
     * exports are represented by immutable archive parts and never assembled
     * into one JSON document. This is a format-compatibility choice, not a
     * processing or retention ceiling.
     */
    private const LEGACY_INLINE_PART_COUNT = 32;
    private const LEGACY_INLINE_BYTES = 16777216;

    /** @var object|null */
    private $wpdb;

    /** @var FileStorage */
    private $storage;

    /** @var DurableJobStore */
    private $durableJobs;

    /** @var ResumableJobStore */
    private $resumableJobs;

    /** @var array<string,array<int,string>> */
    private $primaryKeyColumns = [];

    /** @var array<string,string> */
    private $numericPrimaryKeyColumns = [];

    public function __construct($wpdb, FileStorage $storage, ?DurableJobStore $durableJobs = null, ?ResumableJobStore $resumableJobs = null)
    {
        $this->wpdb = $wpdb;
        $this->storage = $storage;
        $this->durableJobs = $durableJobs ?: new DurableJobStore();
        $this->resumableJobs = $resumableJobs ?: new ResumableJobStore($storage);
    }

    public static function fromWordPress(): self
    {
        global $wpdb;

        return new self($wpdb, FileStorage::fromWordPress(), new DurableJobStore());
    }

    /**
     * @param array<int,string> $tables
     * @return array<string,mixed>
     */
    public function create(array $tables = [], int $maxRowsPerTable = 0, bool $syncRemote = true, int $maxSeconds = 0, bool $completeTableExport = false): array
    {
        if (!$this->hasDatabase()) {
            return [
                'ok' => false,
                'message' => 'Database is not available.',
            ];
        }

        // Normal authenticated exports use the resumable worker even when the
        // caller asks for a synchronous result. This keeps the durable page
        // protocol in the primary path and lets large exports finish as v2
        // part archives. A positive legacy time budget remains a compatibility
        // mode for integrations that explicitly expect a bounded one-shot
        // attempt and its existing timeout response.
        if ($maxSeconds <= 0) {
            $progress = $this->startProgressiveBackup($tables, $maxRowsPerTable, $syncRemote, $completeTableExport);
            $backupId = (string) ($progress['backup_id'] ?? '');
            if ($backupId === '' || (string) ($progress['status'] ?? '') === 'failed') {
                return $progress;
            }
            $state = $progress;
            while ((string) ($state['status'] ?? '') === 'running') {
                $state = $this->runProgressiveBackupBatch($backupId, 1000, 8);
            }

            return $state;
        }

        $this->storage->ensure();
        $this->ensureDirectory($this->backupDirectory());

        $available = $this->discoverTables();
        $selected = $this->selectedTables($tables, $available);
        if (empty($selected)) {
            return [
                'ok' => false,
                'message' => 'No matching WordPress tables were selected.',
                'available_tables' => $available,
            ];
        }

        $started = microtime(true);
        $backupId = $this->newBackupId();
        try { ExperimentalBackupCatalog::register($this->storage, 'database', $backupId, $tables === [] ? 'all' : 'selected'); }
        catch (\Throwable $error) { return ['ok' => false, 'message' => 'The v3 backup catalog is unavailable; no database backup was started.']; }
        $createdAt = gmdate('c');
        // The former row limit is retained in the signature for integrations
        // that still pass it, but new exports always process every row. The
        // continuation budget below controls request size only.
        unset($maxRowsPerTable);
        $maxRows = 0;
        $completeTableExport = true;
        $maxSeconds = $maxSeconds > 0 ? max(2, min(20, $maxSeconds)) : 0;
        $path = $this->backupPath($backupId, true);
        $temporaryDirectory = $this->temporaryBackupDirectory($backupId);
        if ($path === '' || $temporaryDirectory === '') {
            return [
                'ok' => false,
                'message' => 'Could not prepare database backup storage.',
            ];
        }

        $this->ensureDirectory($temporaryDirectory);
        $jsonPath = $this->storage->newSensitiveFile($temporaryDirectory . '/' . $backupId . '.json');
        $streamed = $this->writeDatabaseBackupStream($jsonPath, $backupId, $createdAt, $selected, $maxRows, $started, $maxSeconds, $completeTableExport);

        if (empty($streamed['ok'])) {
            $this->removeDirectory($temporaryDirectory);

            return [
                'ok' => false,
                'message' => (string) ($streamed['message'] ?? 'Could not write database backup file.'),
            ];
        }

        $zipped = $this->createDatabaseBackupZip($jsonPath, $path);
        $this->removeDirectory($temporaryDirectory);
        if (empty($zipped['ok'])) {
            $this->removeTemporaryFile($path);

            return [
                'ok' => false,
                'message' => (string) ($zipped['message'] ?? 'Could not compress database backup file.'),
            ];
        }

        $result = [
            'ok' => true,
            'message' => 'Database backup created.',
            'backup_id' => $backupId,
            'path' => $path,
            'created_at' => $createdAt,
            'tables' => (int) ($streamed['table_count'] ?? 0),
            'rows_exported' => (int) ($streamed['rows_exported'] ?? 0),
            'truncated_tables' => (int) ($streamed['truncated_tables'] ?? 0),
            'warning_count' => (int) ($streamed['truncated_tables'] ?? 0),
            'warning_details' => $this->sanitizeWarningDetails((array) ($streamed['warning_details'] ?? [])),
            'duration_ms' => (int) ($streamed['duration_ms'] ?? 0),
            'size' => is_file($path) ? (int) filesize($path) : 0,
            'row_export_mode' => $completeTableExport ? 'complete' : 'capped',
        ];
        $this->writeBackupMetadata($path, $result);

        return $syncRemote ? BackupStorageManager::fromWordPress()->handleDatabaseBackupCreated($result) : $result;
    }

    /**
     * @param array<int,string> $tables
     * @return array<string,mixed>
     */
    public function startProgressiveBackup(array $tables = [], int $maxRowsPerTable = 0, bool $syncRemote = true, bool $completeTableExport = false, string $setupRestoreId = '', array $restoreIntent = []): array
    {
        if (!$this->hasDatabase()) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => 'Database is not available.',
            ];
        }

        if ($restoreIntent !== []) {
            if ($tables === [] || $setupRestoreId !== '' || !class_exists('ZipArchive') || !CryptoBox::isAvailable()
                || !function_exists('wp_salt') || wp_salt('auth') === '') {
                throw new \RuntimeException('Encrypted storage for the exact database restore scope is unavailable.');
            }
            PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        }
        $this->storage->ensure();
        $this->ensureDirectory($this->backupDirectory());
        $this->ensureDirectory($this->backupJobDirectory());

        $available = $this->discoverTables();
        $setupEventCount = null;
        if ($setupRestoreId !== '') {
            try {
                $stage = (new SetupDatabaseSnapshot($this->wpdb))->eventStageStatus($setupRestoreId);
                if (($stage['status'] ?? '') !== 'captured' || (string) ($stage['stage'] ?? '') === ''
                    || $tables !== [(string) $stage['stage']]) {
                    throw new \RuntimeException('The scoped visitor event stage is unavailable.');
                }
                $available = [(string) $stage['stage']];
                $setupEventCount = (int) ($stage['event_count'] ?? -1);
                if ($setupEventCount < 0) {
                    throw new \RuntimeException('The scoped visitor event count is invalid.');
                }
            } catch (\Throwable $error) {
                return ['ok' => false, 'status' => 'failed', 'message' => 'The scoped visitor event stage could not be verified.'];
            }
        }
        $selected = $this->selectedTables($tables, $available);
        if ($restoreIntent !== [] && $selected !== $tables) {
            throw new \RuntimeException('The database restore scope changed before backup.');
        }
        if (empty($selected)) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => 'No matching WordPress tables were selected.',
                'available_tables' => $available,
            ];
        }

        $backupId = $this->newBackupId();
        try { ExperimentalBackupCatalog::register($this->storage, 'database', $backupId, $tables === [] ? 'all' : 'selected'); }
        catch (\Throwable $error) { return ['ok' => false, 'status' => 'failed', 'message' => 'The v3 backup catalog is unavailable; no database backup was started.']; }
        // New jobs are unbounded. Keep the argument only for source-level
        // compatibility with older callers and job readers.
        unset($maxRowsPerTable);
        $maxRows = 0;
        $completeTableExport = true;
        $progressiveDataDirectory = $this->progressiveBackupDataDirectory($backupId);
        if ($progressiveDataDirectory === '') {
            return [
                'ok' => false,
                'status' => 'failed',
                'backup_id' => $backupId,
                'message' => 'Could not prepare progressive database backup storage.',
            ];
        }
        $this->ensureDirectory($progressiveDataDirectory);
        if (!is_dir($progressiveDataDirectory)) {
            return [
                'ok' => false,
                'status' => 'failed',
                'backup_id' => $backupId,
                'message' => 'Could not prepare progressive database backup storage.',
            ];
        }
        $job = [
            'backup_id' => $backupId,
            'status' => 'running',
            'created_at' => gmdate('c'),
            'updated_at' => gmdate('c'),
            'started_at' => microtime(true),
            'tables_selected' => array_values($selected),
            'table_index' => 0,
            'row_offset' => 0,
            'row_cursor' => '',
            'rows_exported' => 0,
            'batches' => 0,
            'pages_processed' => 0,
            'adaptive_page_size' => self::PROGRESSIVE_PAGE_MIN_ROWS,
            'last_page_rows' => 0,
            'last_page_bytes' => 0,
            'last_page_elapsed_ms' => 0,
            'elapsed_ms' => 0,
            'rows_per_second' => 0.0,
            'estimated_remaining_seconds' => 0,
            'max_rows_per_table' => $maxRows,
            'complete_table_export' => $completeTableExport,
            'sync_remote' => $syncRemote,
            'setup_event_count' => $setupEventCount,
            'payload' => [
                'backup_id' => $backupId,
                'created_at' => gmdate('c'),
                'site_url' => function_exists('site_url') ? site_url() : '',
                'prefix' => (string) $this->wpdb->prefix,
                'format' => 'shieldx-db-json-v1',
                'row_export_mode' => $completeTableExport ? 'complete' : 'capped',
                'setup_restore_id' => $setupRestoreId,
                'restore_intent' => $restoreIntent,
                'max_rows_per_table' => $maxRows,
                'tables' => [],
            ],
        ];

        if (!$this->writeBackupJob($backupId, $job)) {
            $this->removeDirectory($progressiveDataDirectory);

            return [
                'ok' => false,
                'status' => 'failed',
                'backup_id' => $backupId,
                'message' => 'Could not write database backup job state.',
            ];
        }

        $this->resumableJobs->start('database_backup', $backupId, [
            'phase' => 'tables',
            'cursor' => ['table_index' => 0, 'row_offset' => 0, 'row_cursor' => ''],
            'items_total' => null,
            'bytes_total' => null,
        ]);

        return $this->publicProgressiveBackupState($job);
    }

    /** @return array<string,mixed> */
    public function startProgressiveSetupEventBackup(string $restoreId): array
    {
        try {
            $stage = (new SetupDatabaseSnapshot($this->wpdb))->eventStageStatus($restoreId);
            if (($stage['status'] ?? '') !== 'captured') {
                throw new \RuntimeException('The visitor event stage has not been captured.');
            }
            return $this->startProgressiveBackup([(string) $stage['stage']], 0, false, true, $restoreId);
        } catch (\Throwable $error) {
            return ['ok' => false, 'status' => 'failed', 'message' => 'The scoped visitor event stage could not be verified.'];
        }
    }

    /**
     * Verify the authenticated archive's scope and page descriptors without
     * writing database rows. Page bytes are checked during rehydration.
     *
     * @return array<string,mixed>
     */
    public function inspectSetupEventBackup(string $backupId, string $restoreId, int $expectedCount, string $archivePinOwner = ''): array
    {
        try {
            $snapshot = new SetupDatabaseSnapshot($this->wpdb);
            $stage = $snapshot->eventStageName($restoreId);
            $backup = $this->backupById($backupId, false, $archivePinOwner);
            $tables = is_array($backup) && isset($backup['tables']) && is_array($backup['tables']) ? array_values($backup['tables']) : [];
            if (!is_array($backup) || (string) ($backup['setup_restore_id'] ?? '') !== $restoreId
                || (string) ($backup['row_export_mode'] ?? '') !== 'complete'
                || !in_array((string) ($backup['format'] ?? ''), ['shieldx-db-json-v1', 'shieldx-db-json-v2'], true)
                || $expectedCount < 0 || count($tables) !== 1 || !is_array($tables[0])
                || (string) ($tables[0]['name'] ?? '') !== $stage || !empty($tables[0]['truncated'])
                || (int) ($tables[0]['rows_exported'] ?? -1) !== $expectedCount) {
                throw new \RuntimeException('The setup visitor event archive scope is invalid.');
            }
            $table = $tables[0];
            $pages = [];
            if ((string) $backup['format'] === 'shieldx-db-json-v2' && !empty($table['pages'])) {
                $count = 0;
                foreach ((array) $table['pages'] as $page) {
                    if (!is_array($page) || preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', (string) ($page['path'] ?? '')) !== 1
                        || preg_match('/^[a-f0-9]{64}$/', (string) ($page['sha256'] ?? '')) !== 1
                        || (int) ($page['bytes'] ?? 0) < 1 || (int) $page['bytes'] > 8388608
                        || (int) ($page['rows'] ?? -1) < 0 || (int) $page['rows'] > 1000) {
                        throw new \RuntimeException('A setup visitor event archive page is invalid.');
                    }
                    $pages[] = $page;
                    $count += (int) $page['rows'];
                }
                if ($count !== $expectedCount || count(array_unique(array_column($pages, 'path'))) !== count($pages)) {
                    throw new \RuntimeException('The setup visitor event archive page counts are invalid.');
                }
            } else {
                $rows = isset($table['rows']) && is_array($table['rows']) ? array_values($table['rows']) : [];
                if (count($rows) !== $expectedCount) {
                    throw new \RuntimeException('The setup visitor event archive row count is invalid.');
                }
                $pages = array_fill(0, max(1, (int) ceil(count($rows) / 250)), null);
            }
            return ['ok' => true, 'stage' => $stage, 'pages' => count($pages), 'event_count' => $expectedCount];
        } catch (\Throwable $error) {
            return ['ok' => false, 'message' => 'The scoped visitor event archive could not be verified.'];
        }
    }

    /**
     * Import one authenticated page into a private stage. Each page and its
     * cursor commit together; live visitor data is not touched here.
     *
     * @return array<string,mixed>
     */
    public function rehydrateSetupEventBackupBatch(string $backupId, string $restoreId, int $expectedCount): array
    {
        $owner = SetupScopeRestore::setupArchivePinOwner($restoreId);
        $check = $this->inspectSetupEventBackup($backupId, $restoreId, $expectedCount, $owner);
        if (empty($check['ok'])) {
            return ['status' => 'failed', 'message' => (string) ($check['message'] ?? '')];
        }
        try {
            $snapshot = new SetupDatabaseSnapshot($this->wpdb);
            $state = $snapshot->prepareEventRehydration($restoreId, $backupId, $expectedCount);
            if (($state['status'] ?? '') === 'captured') {
                return ['status' => 'completed', 'rows' => $expectedCount, 'page' => (int) ($state['page'] ?? 0)];
            }
            $page = (int) ($state['page'] ?? -1);
            if ($page < 0 || $page >= (int) $check['pages']) {
                throw new \RuntimeException('The setup event archive cursor is invalid.');
            }
            $backup = $this->backupById($backupId, false, $owner);
            $rows = $this->setupEventArchivePage($backup, $page);
            $state = $snapshot->importEventPage($restoreId, $backupId, $page, $rows, $page + 1 === (int) $check['pages'], function (string $tableName, array $pageRows): int {
                return $this->restoreRows($tableName, $pageRows);
            });
            return ['status' => ($state['status'] ?? '') === 'captured' ? 'completed' : 'running', 'rows' => (int) ($state['rows'] ?? 0), 'page' => (int) ($state['page'] ?? 0)];
        } catch (\Throwable $error) {
            return ['status' => 'failed', 'message' => 'The scoped visitor event archive could not be safely rehydrated.'];
        }
    }

    /** @return array<string,mixed> */
    public function verifySetupEventBackupBatch(string $backupId, string $restoreId, int $expectedCount): array
    {
        $owner = SetupScopeRestore::setupArchivePinOwner($restoreId);
        $check = $this->inspectSetupEventBackup($backupId, $restoreId, $expectedCount, $owner);
        if (empty($check['ok'])) {
            return ['status' => 'failed', 'message' => (string) ($check['message'] ?? '')];
        }
        try {
            $snapshot = new SetupDatabaseSnapshot($this->wpdb);
            $state = $snapshot->eventArchiveVerificationStatus($restoreId, $backupId);
            $backup = $this->backupById($backupId, false, $owner);
            $identity = $this->setupEventArchiveIdentity($backup);
            if (!empty($state['identity']) && !hash_equals((string) $state['identity'], $identity)) {
                throw new \RuntimeException('The visitor event archive changed during verification.');
            }
            if (($state['status'] ?? '') === 'completed') {
                return $state;
            }
            $page = (int) ($state['page'] ?? -1);
            if ($page < 0 || $page >= (int) $check['pages']) {
                throw new \RuntimeException('The setup event verification cursor is invalid.');
            }
            $rows = $this->setupEventArchivePage($backup, $page);
            if (!hash_equals($identity, $this->setupEventArchiveIdentity($backup))) {
                throw new \RuntimeException('The visitor event archive changed during verification.');
            }
            return $snapshot->recordVerifiedEventPage($restoreId, $backupId, $page, count($rows), $page + 1 === (int) $check['pages'], $identity);
        } catch (\Throwable $error) {
            return ['status' => 'failed', 'message' => 'The scoped visitor event archive could not be fully verified.'];
        }
    }

    public function releaseVerifiedSetupEventStage(string $backupId, string $restoreId, int $expectedCount): void
    {
        $owner = SetupScopeRestore::setupArchivePinOwner($restoreId);
        if (empty($this->inspectSetupEventBackup($backupId, $restoreId, $expectedCount, $owner)['ok'])) {
            throw new \RuntimeException('The scoped visitor event archive is unavailable.');
        }
        $backup = $this->backupById($backupId, false, $owner);
        $identity = $this->setupEventArchiveIdentity($backup);
        (new SetupDatabaseSnapshot($this->wpdb))->deleteOriginalEventStageAfterVerified($restoreId, $backupId, $expectedCount, $identity);
    }

    /**
     * Delete only a signed scoped archive belonging to the explicitly
     * deleted restore point. Never delete an ordinary database backup here.
     */
    public function deleteSetupEventBackup(string $backupId, string $restoreId, int $expectedCount): bool
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return false;
        }
        $path = $this->existingBackupPath($backupId);
        if ($path === '') {
            $metadataPath = $this->backupMetadataPath($this->backupPath($backupId));
            return $metadataPath === '' || !file_exists($metadataPath);
        }
        if (empty($this->inspectSetupEventBackup($backupId, $restoreId, $expectedCount)['ok'])) {
            return false;
        }
        $root = realpath($this->backupDirectory());
        if (!is_string($root) || $root === '') {
            return false;
        }
        $metadataPath = $this->backupMetadataPath($path);
        // Delete the optional sidecar first: if the ZIP deletion is interrupted,
        // the signed archive still identifies its owner on the next attempt.
        if ($metadataPath !== '' && file_exists($metadataPath) && !$this->deleteFileInsideRoot($metadataPath, $root)) {
            return false;
        }
        return $this->deleteFileInsideRoot($path, $root);
    }

    /** @param array<string,mixed>|null $backup */
    private function setupEventArchiveIdentity(?array $backup): string
    {
        $path = is_array($backup) ? (string) ($backup['_path'] ?? '') : '';
        if ($path === '' || is_link($path)) {
            throw new \RuntimeException('The scoped visitor event archive is unavailable.');
        }
        clearstatcache(true, $path);
        $stat = @stat($path);
        if (!is_array($stat) || !isset($stat['mode'], $stat['size'], $stat['mtime'], $stat['ctime'], $stat['ino'], $stat['dev'])
            || (((int) $stat['mode'] & 0170000) !== 0100000) || (int) $stat['size'] < 1) {
            throw new \RuntimeException('The scoped visitor event archive identity is unavailable.');
        }
        return hash('sha256', implode(':', [(string) $stat['dev'], (string) $stat['ino'], (string) $stat['size'], (string) $stat['mtime'], (string) $stat['ctime']]));
    }

    /** @param array<string,mixed>|null $backup @return array<int,array<string,mixed>> */
    private function setupEventArchivePage(?array $backup, int $page): array
    {
        if (!is_array($backup) || !isset($backup['tables'][0]) || !is_array($backup['tables'][0])) {
            throw new \RuntimeException('The setup event archive is unavailable.');
        }
        $table = $backup['tables'][0];
        if ((string) ($backup['format'] ?? '') !== 'shieldx-db-json-v2' || empty($table['pages'])) {
            return array_slice((array) ($table['rows'] ?? []), $page * 250, 250);
        }
        $descriptor = array_values((array) $table['pages'])[$page] ?? null;
        if (!is_array($descriptor)) {
            throw new \RuntimeException('The setup event archive page is unavailable.');
        }
        $zip = new \ZipArchive();
        if ($zip->open((string) ($backup['_path'] ?? '')) !== true) {
            throw new \RuntimeException('The setup event archive is unavailable.');
        }
        try {
            $stat = $zip->statName((string) $descriptor['path']);
            if (!is_array($stat) || (int) ($stat['size'] ?? -1) !== (int) $descriptor['bytes']) {
                throw new \RuntimeException('The setup event archive page size is invalid.');
            }
            $raw = $zip->getFromName((string) $descriptor['path']);
        } finally {
            $zip->close();
        }
        if (!is_string($raw) || strlen($raw) !== (int) $descriptor['bytes']
            || !hash_equals((string) $descriptor['sha256'], hash('sha256', $raw))) {
            throw new \RuntimeException('The setup event archive page failed verification.');
        }
        $rows = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
        if (!is_array($rows) || count($rows) !== (int) $descriptor['rows']) {
            throw new \RuntimeException('The setup event archive page row count is invalid.');
        }
        return array_values($rows);
    }

    /**
     * @return array<string,mixed>
     */
    public function runProgressiveBackupBatch(string $backupId, int $rowBatch = 500, int $maxSeconds = 8): array
    {
        try { ExperimentalBackupCatalog::requireRegistered($this->storage, 'database', $backupId); }
        catch (\Throwable $error) { return ['ok' => false, 'status' => 'failed', 'backup_id' => $backupId, 'message' => 'The database backup job is not registered in the v3 catalog.']; }
        $job = $this->readBackupJob($backupId);
        if (!$job) {
            return [
                'ok' => false,
                'status' => 'failed',
                'backup_id' => $backupId,
                'message' => 'Database backup job was not found.',
            ];
        }
        if (empty($job['payload']['restore_intent'])) {
            return $this->runProgressiveBackupBatchFromState($backupId, $job, $rowBatch, $maxSeconds);
        }
        $path = $this->backupJobDirectory() . '/' . $backupId . '.capture.lock';
        $lock = is_link($path) ? false : @fopen($path, 'c+b');
        if (!is_resource($lock)) {
            return ['ok' => false, 'status' => 'failed', 'backup_id' => $backupId, 'message' => 'Could not lock the required database backup.'];
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                return $this->publicProgressiveBackupState($job);
            }
            $job = $this->readBackupJob($backupId);
            if ($job === []) {
                if ($this->existingBackupPath($backupId) !== '') {
                    // A sibling request completed the archive before this lock.
                    return ['ok' => true, 'status' => 'completed', 'backup_id' => $backupId, 'prepare_restore_apply' => true];
                }
                return ['ok' => false, 'status' => 'failed', 'backup_id' => $backupId, 'message' => 'The required database backup job is unavailable.'];
            }
            return $this->runProgressiveBackupBatchFromState($backupId, $job, $rowBatch, $maxSeconds);
        } finally {
            fclose($lock);
        }
    }

    private function runProgressiveBackupBatchFromState(string $backupId, array $job, int $rowBatch, int $maxSeconds): array
    {
        if ((string) ($job['status'] ?? '') !== 'running') {
            return $this->publicProgressiveBackupState($job);
        }

        $started = microtime(true);
        $rowBatch = max(25, min(self::PROGRESSIVE_PAGE_MAX_ROWS, $rowBatch));
        // Browser and admin requests leave time for signed checkpoint writes and
        // JSON responses. The caller may ask for less work, never more than the
        // portable eight-second work target.
        $maxSeconds = max(2, min(8, $maxSeconds));
        $tables = isset($job['tables_selected']) && is_array($job['tables_selected'])
            ? array_values(array_map('strval', $job['tables_selected']))
            : [];
        $tableIndex = max(0, (int) ($job['table_index'] ?? 0));
        $rowOffset = max(0, (int) ($job['row_offset'] ?? 0));
        $rowCursor = isset($job['row_cursor']) && is_scalar($job['row_cursor']) ? (string) $job['row_cursor'] : '';
        $completeTableExport = !empty($job['complete_table_export']);
        $maxRowsPerTable = $completeTableExport || (int) ($job['max_rows_per_table'] ?? 0) <= 0
            ? 0
            : max(1, (int) ($job['max_rows_per_table'] ?? 0));
        $completeTableExport = $completeTableExport || $maxRowsPerTable === 0;
        $payload = isset($job['payload']) && is_array($job['payload']) ? $job['payload'] : [];

        try {
            $this->migrateProgressivePayloadRows($backupId, $payload);
            $queriesProcessed = 0;
            while ($tableIndex < count($tables)) {
                if ((microtime(true) - $started) >= ($maxSeconds - self::PROGRESSIVE_WORK_RESERVE_SECONDS)) {
                    break;
                }

                $table = $tables[$tableIndex];
                if (!$this->validTableName($table)) {
                    $tableIndex++;
                    $rowOffset = 0;
                    $rowCursor = '';
                    continue;
                }

                if (!isset($payload['tables'][$tableIndex]) || !is_array($payload['tables'][$tableIndex])) {
                    $payload['tables'][$tableIndex] = [
                        'name' => $table,
                        'create_sql' => $this->createSql($table),
                        'rows_exported' => 0,
                        'truncated' => false,
                    ];
                }

                $pageSize = $this->progressivePageSize($job, $rowBatch);
                $remainingForTable = $completeTableExport ? $pageSize : max(0, $maxRowsPerTable - $rowOffset);
                $limit = min($pageSize, $remainingForTable);
                $pageOffset = $rowOffset;
                $cursorColumn = $this->tableNumericPrimaryKeyColumn($table);
                $pageStarted = microtime(true);
                $rows = $limit > 0
                    ? $this->tableRowsPage($table, $limit, $rowOffset, $cursorColumn, $rowCursor)
                    : [];
                $pageElapsed = max(0.0, microtime(true) - $pageStarted);
                $count = count($rows);
                $queriesProcessed++;
                $pageBytes = $this->progressiveRowsJsonBytes($rows);

                if ($count > 0) {
                    if (!$this->writeProgressiveBackupPage($backupId, $tableIndex, $pageOffset, $rows, !empty($payload['restore_intent']))) {
                        throw new \RuntimeException('Could not persist database backup row page.');
                    }
                    $payload['tables'][$tableIndex]['rows_exported'] = (int) $payload['tables'][$tableIndex]['rows_exported'] + $count;
                    $job['rows_exported'] = (int) ($job['rows_exported'] ?? 0) + $count;
                    $rowOffset += $count;
                    if ($cursorColumn !== '') {
                        $cursor = $this->progressiveCursorValue($rows, $cursorColumn);
                        if ($cursor === '') {
                            throw new \RuntimeException('A numeric primary-key cursor could not be checkpointed.');
                        }
                        $rowCursor = $cursor;
                    }
                }

                if ($count < $limit || (!$completeTableExport && $rowOffset >= $maxRowsPerTable) || $limit === 0) {
                    $payload['tables'][$tableIndex]['truncated'] = !$completeTableExport && $rowOffset >= $maxRowsPerTable;
                    $tableIndex++;
                    $rowOffset = 0;
                    $rowCursor = '';
                }

                $job['payload'] = $payload;
                $job['table_index'] = $tableIndex;
                $job['row_offset'] = $rowOffset;
                $job['row_cursor'] = $rowCursor;
                $job['pages_processed'] = (int) ($job['pages_processed'] ?? 0) + 1;
                $job['last_page_rows'] = $count;
                $job['last_page_bytes'] = $pageBytes;
                $job['last_page_elapsed_ms'] = (int) round($pageElapsed * 1000);
                $job['adaptive_page_size'] = $this->nextProgressivePageSize(
                    $pageSize,
                    $count,
                    $pageBytes,
                    $pageElapsed,
                    $this->memoryHeadroomBytes()
                );
                $job['elapsed_ms'] = $this->progressiveElapsedMilliseconds($job);
                $job['rows_per_second'] = $this->progressiveRowsPerSecond($job);
                $job['estimated_remaining_seconds'] = $this->progressiveEstimatedRemainingSeconds($job, count($tables), $tableIndex);
                $job['updated_at'] = gmdate('c');

                // Persist every completed page and its cursor before doing more
                // work. If the request is interrupted, the next request resumes
                // from this page boundary without duplicate or skipped rows.
                if (!$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                    throw new \RuntimeException('Could not persist database backup progress.');
                }
                $this->checkpointResumableBackup($job);

                if ($tableIndex >= count($tables)
                    || $queriesProcessed >= 100
                    || (microtime(true) - $started) >= ($maxSeconds - self::PROGRESSIVE_WORK_RESERVE_SECONDS)) {
                    break;
                }
            }

            $job['payload'] = $payload;
            $job['table_index'] = $tableIndex;
            $job['row_offset'] = $rowOffset;
            $job['row_cursor'] = $rowCursor;
            $job['batches'] = (int) ($job['batches'] ?? 0) + 1;
            $job['elapsed_ms'] = $this->progressiveElapsedMilliseconds($job);
            $job['rows_per_second'] = $this->progressiveRowsPerSecond($job);
            $job['estimated_remaining_seconds'] = $this->progressiveEstimatedRemainingSeconds($job, count($tables), $tableIndex);
            $job['updated_at'] = gmdate('c');

            if ($tableIndex >= count($tables)) {
                return $this->completeProgressiveBackup($job);
            }

            if (!$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                $job['status'] = 'failed';
                $job['message'] = 'Could not persist database backup progress.';

                return $this->publicProgressiveBackupState($job);
            }
            $this->checkpointResumableBackup($job);

            return $this->publicProgressiveBackupState($job);
        } catch (\Throwable $error) {
            $pause = $this->isResumableStorageError($error);
            $job['status'] = $pause ? 'paused' : 'failed';
            $job['paused_reason'] = $pause ? $this->safeProgressMessage($error->getMessage()) : '';
            $job['message'] = $pause
                ? 'Database backup paused and can resume after storage becomes available.'
                : 'Database backup failed during batch processing.';
            $job['updated_at'] = gmdate('c');
            if (!$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                $job['message'] = $pause
                    ? 'Database backup paused, but its pause state could not be persisted.'
                    : 'Database backup failed during batch processing and could not persist failure state.';
            }
            if ($pause) {
                $this->resumableJobs->pause('database_backup', (string) ($job['backup_id'] ?? $backupId), (string) ($job['paused_reason'] ?? $job['message'] ?? 'Storage unavailable.'));
            } else {
                $this->resumableJobs->fail('database_backup', (string) ($job['backup_id'] ?? $backupId), (string) ($job['message'] ?? 'Database backup failed.'));
            }

            return $this->publicProgressiveBackupState($job);
        }
    }

    /**
     * Resume a database worker paused by storage pressure or an unavailable
     * archive provider. Completed page checkpoints remain immutable.
     *
     * @return array<string,mixed>
     */
    public function resumeProgressiveBackup(string $backupId): array
    {
        $job = $this->readBackupJob($backupId);
        if (!$job) {
            return [
                'ok' => false,
                'status' => 'failed',
                'backup_id' => $backupId,
                'message' => 'Database backup job was not found.',
            ];
        }
        if ((string) ($job['status'] ?? '') === 'paused') {
            $job['status'] = 'running';
            $job['message'] = '';
            $job['paused_reason'] = '';
            $job['updated_at'] = gmdate('c');
            if (!$this->writeBackupJob($backupId, $job)) {
                return $this->publicProgressiveBackupState($job);
            }
            $this->resumableJobs->resume('database_backup', $backupId);
        }

        return $this->publicProgressiveBackupState($job);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function recent(int $limit = 8, bool $metadataOnly = false, ?bool &$classificationIncomplete = null): array
    {
        $classificationIncomplete = false;
        $files = $this->localBackupFiles();
        if (!is_array($files)) {
            return BackupStorageManager::fromWordPress()->mergeDatabaseBackups([], $limit);
        }

        $entries = [];
        foreach ($files as $file) {
            $backup = $this->backupInfoFromFilename($file);
            if (!is_array($backup)) {
                continue;
            }

            $backupId = (string) ($backup['backup_id'] ?? '');
            if ($backupId === '') {
                continue;
            }

            $backup['path'] = $file;
            if (!isset($entries[$backupId]) || substr($file, -4) === '.zip') {
                $entries[$backupId] = $backup;
            }
        }

        $entries = array_values($entries);
        usort($entries, static function (array $left, array $right): int {
            return strcmp((string) ($right['backup_id'] ?? ''), (string) ($left['backup_id'] ?? ''));
        });

        $items = [];
        $excludedIds = [];
        if ($metadataOnly) {
            foreach ($entries as $entry) {
                $excludedIds[(string) ($entry['backup_id'] ?? '')] = true;
            }
        }
        $visibleLimit = max(1, min(50, $limit));
        foreach ($entries as $entry) {
            if (count($items) >= $visibleLimit) {
                break;
            }

            $file = (string) ($entry['path'] ?? '');
            $stat = $this->backupFileStat($file);
            if (!is_array($stat)) {
                continue;
            }

            $backupId = (string) ($entry['backup_id'] ?? '');
            $metadata = $this->readBackupMetadata($file);
            if ($metadataOnly && (!is_array($metadata) || !isset($metadata['setup_restore_id']) || !is_string($metadata['setup_restore_id'])
                || (string) ($metadata['backup_id'] ?? '') !== $backupId)) {
                // An older sidecar cannot distinguish a full backup from a private setup archive.
                $classificationIncomplete = true;
                $excludedIds[$backupId] = true;
                continue;
            }
            if ($this->isScopedSetupArchive($file, $metadata)) {
                // Scoped event archives are private parts of setup points,
                // never independent full database backups.
                $excludedIds[$backupId] = true;
                continue;
            }
            $metadataComplete = false;
            $tableCount = null;
            $rowsExported = null;
            $warningCount = 0;
            $warningDetails = [];
            if (is_array($metadata) && $this->backupMetadataIsComplete($metadata, $backupId)) {
                $metadataComplete = true;
                $tableCount = max(0, (int) ($metadata['table_count'] ?? 0));
                $rowsExported = max(0, (int) ($metadata['rows_exported'] ?? 0));
                $warningCount = max(0, (int) ($metadata['warning_count'] ?? 0));
                $warningDetails = $this->sanitizeWarningDetails((array) ($metadata['warning_details'] ?? []));
            }

            $items[] = [
                'backup_id' => $backupId,
                'created_at' => (string) ($entry['created_at'] ?? ''),
                'table_count' => $tableCount,
                'rows_exported' => $rowsExported,
                'metadata_complete' => $metadataComplete,
                'path' => $file,
                'size' => max(0, (int) ($stat['size'] ?? 0)),
                'warning_count' => $warningCount,
                'warning_details' => $warningDetails,
                'pre_change_restore' => !empty($metadata['pre_change_restore']),
                'table_scope' => (array) ($metadata['table_scope'] ?? []),
                'restore_apply_status' => empty($metadata['prepare_restore_apply']) ? ''
                    : (string) ($this->resumableJobs->read('database_restore_apply', $backupId)['status'] ?? 'ready'),
            ];
            unset($excludedIds[$backupId]);
        }

        $merged = BackupStorageManager::fromWordPress()->mergeDatabaseBackups($items, 50);
        if ($metadataOnly && $excludedIds !== []) {
            $merged = array_values(array_filter($merged, static function (array $entry) use ($excludedIds): bool {
                return !isset($excludedIds[(string) ($entry['backup_id'] ?? '')]);
            }));
        }

        $items = $this->sortRecentDatabaseBackups($merged, $limit);
        foreach ($items as &$item) {
            if (empty($item['local_exists']) && !empty($item['pre_change_restore'])) {
                $state = $this->resumableJobs->read('database_restore_apply', $item['backup_id']);
                $item['restore_apply_status'] = (string) ($state['status'] ?? '');
            }
        }
        unset($item);
        return $items;
    }

    /** Keep an existing complete recovery copy before deleting eligible local archives. */
    public function deleteConfirmedBackupsBefore(string $beforeDate): array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->deleteBeforeDate($beforeDate, '', []);
        }
        $cutoff = $this->backupCleanupCutoff($beforeDate);
        if ($cutoff === null) {
            return ['ok' => false, 'message' => __('Choose a valid before date.', 'xerotact-shield-x-security')];
        }
        $files = $this->localBackupFiles();
        $hasOlderBackup = false;
        foreach ($files as $path) {
            $info = $this->backupInfoFromFilename($path);
            if ($info !== null && strtotime($info['created_at']) < $cutoff) {
                $hasOlderBackup = true;
                break;
            }
        }
        if (!$hasOlderBackup) {
            return $this->deleteBeforeDate($beforeDate, '', []);
        }

        $archiveLock = $this->openCleanupLock(LOCK_EX);
        if (!is_resource($archiveLock)) {
            return ['ok' => false, 'message' => __('Database backup storage is busy or read-only. Try cleanup again when restores have finished.', 'xerotact-shield-x-security')];
        }
        try {
            $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
            return $pins->withExclusiveLock(function (ArchivePinRegistry $registry) use ($beforeDate, $cutoff, $files): array {
                $protected = array_fill_keys($registry->pinnedArchiveIds(), true);
                $restorePoints = new RestorePointManager($this->storage, $this);
                $manifests = FileStorage::restoreManifests($this->storage->baseDir() . '/restore-points');
                if ($manifests === false) {
                    throw new \RuntimeException('Restore point manifests could not be listed.');
                }
                foreach ($manifests as $path) {
                    $reference = $restorePoints->databaseArchiveReferenceForInventory(basename(dirname($path)));
                    if ($reference !== '') {
                        $protected[$reference] = true;
                    }
                }

                $survivor = '';
                $eligible = [];
                $tables = $this->discoverTables();
                rsort($files, SORT_STRING);
                foreach ($files as $path) {
                    $info = $this->backupInfoFromFilename($path);
                    if ($info === null) {
                        continue;
                    }
                    $id = $info['backup_id'];
                    $old = strtotime($info['created_at']) < $cutoff;
                    if ($survivor !== '' && (!$old || isset($protected[$id]))) {
                        continue;
                    }
                    $manifest = $this->readCleanupArchiveManifest($path, $id, $survivor === '' ? $tables : []);
                    if ($manifest === null || !empty($manifest['setup_restore_id'])) {
                        continue;
                    }
                    if ($survivor === '' && $manifest['retention_candidate']) {
                        $survivor = $id;
                    }
                    if ($old && $id !== $survivor && !isset($protected[$id])) {
                        $eligible[$id] = true;
                    }
                }
                if ($eligible !== [] && $survivor === '') {
                    return ['ok' => false, 'message' => __('Keep a complete local database backup before cleaning up older backups.', 'xerotact-shield-x-security')];
                }

                return $this->deleteBeforeDate($beforeDate, $survivor, $eligible);
            });
        } catch (\Throwable $error) {
            return ['ok' => false, 'message' => __('SHIELD-X could not finish database backup cleanup safely. Review the remaining backups before retrying.', 'xerotact-shield-x-security')];
        } finally {
            fclose($archiveLock);
        }
    }

    /** @return resource|false */
    private function openCleanupLock(int $mode)
    {
        $directory = $this->backupDirectory();
        $path = $directory . '/.cleanup.lock';
        $lock = is_link($directory) || is_link($path) ? false : @fopen($path, $mode === LOCK_SH && is_file($path) ? 'rb' : 'c+b');
        if (is_resource($lock) && flock($lock, $mode | LOCK_NB)) {
            return $lock;
        }
        if (is_resource($lock)) {
            fclose($lock);
        }
        return false;
    }

    /**
     * @param string[] $tables Current tables to check for the retained backup.
     * @return array<string,mixed>|null
     */
    private function readCleanupArchiveManifest(string $path, string $id, array $tables): ?array
    {
        if (!class_exists('ZipArchive') || is_link($path) || !is_file($path)) {
            return null;
        }
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::CHECKCONS) !== true) {
            return null;
        }
        try {
            $entry = $id . '.json';
            $stat = $zip->statName($entry);
            if (!is_array($stat) || $stat['size'] < 1 || $stat['size'] > 8388608) {
                return null;
            }
            $raw = $zip->getFromName($entry, 8388609);
            $manifest = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 8388608) : null;
            if (!is_array($manifest) || ($manifest['backup_id'] ?? '') !== $id || !$this->verifyPayloadSignature($manifest, $raw)) {
                return null;
            }
            $format = $manifest['format'] ?? '';
            $manifest['retention_candidate'] = $tables !== [] && in_array($format, ['shieldx-db-json-v1', 'shieldx-db-json-v2'], true)
                && ($manifest['row_export_mode'] ?? '') === 'complete' && empty($manifest['warning_count'])
                && empty($manifest['truncated_tables']) && is_array($manifest['tables'] ?? null)
                && array_diff($tables, array_column($manifest['tables'], 'name')) === [];
            if ($manifest['retention_candidate']) {
                foreach ($manifest['tables'] as $table) {
                    if (!empty($table['truncated']) || !isset($table['rows_exported'], $table['create_sql'])) {
                        $manifest['retention_candidate'] = false;
                        break;
                    }
                    if ($format === 'shieldx-db-json-v1') {
                        if (!is_array($table['rows'] ?? null) || count($table['rows']) !== (int) $table['rows_exported']) {
                            $manifest['retention_candidate'] = false;
                            break;
                        }
                        continue;
                    }
                    if (!is_array($table['pages'] ?? null)) {
                        $manifest['retention_candidate'] = false;
                        break;
                    }
                    $rows = 0;
                    foreach ($table['pages'] as $page) {
                        if (!is_string($page['path'] ?? null) || !is_int($page['rows'] ?? null) || $page['rows'] < 0) {
                            $manifest['retention_candidate'] = false;
                            break 2;
                        }
                        $part = $zip->statName((string) ($page['path'] ?? ''));
                        if (!is_array($part) || (int) ($part['size'] ?? -1) !== (int) ($page['bytes'] ?? -2)) {
                            $manifest['retention_candidate'] = false;
                            break 2;
                        }
                        $rows += $page['rows'];
                    }
                    if ($rows !== (int) $table['rows_exported']) {
                        $manifest['retention_candidate'] = false;
                        break;
                    }
                }
            }

            return $manifest;
        } finally {
            $zip->close();
        }
    }

    /**
     * @param array<string,bool>|null $eligibleArchives Signed ordinary archives eligible for confirmed cleanup.
     * @return array<string,mixed>
     */
    public function deleteBeforeDate(string $beforeDate, string $excludeBackupId = '', ?array $eligibleArchives = null): array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return ['ok' => false, 'message' => 'Database backup cleanup is unavailable until backup references and active operations can be protected.',
                'deleted_backups' => 0, 'deleted_files' => 0, 'deleted_bytes' => 0, 'failed_files' => 0];
        }
        $cutoff = $this->backupCleanupCutoff($beforeDate);
        if ($cutoff === null) {
            return [
                'ok' => false,
                'message' => 'Choose a valid before date.',
                'deleted_backups' => 0,
                'deleted_files' => 0,
                'deleted_bytes' => 0,
                'failed_files' => 0,
            ];
        }

        $excludeBackupId = trim($excludeBackupId);

        $directory = $this->backupDirectory();
        if (!is_dir($directory)) {
            return [
                'ok' => true,
                'deleted_backups' => 0,
                'deleted_files' => 0,
                'deleted_bytes' => 0,
                'failed_files' => 0,
                'before_date' => $beforeDate,
            ];
        }

        $root = realpath($directory);
        if (!is_string($root) || $root === '') {
            return [
                'ok' => false,
                'message' => 'Database backup storage could not be inspected.',
            ];
        }

        $files = $this->localBackupFiles();
        $metadataFiles = array_merge(glob($directory . '/db-*.meta.json') ?: [], glob($directory . '/*-db-*.meta.json') ?: []);
        if (!is_array($files) || !is_array($metadataFiles)) {
            return [
                'ok' => false,
                'message' => 'Database backup storage could not be listed.',
            ];
        }

        $deletedBackups = 0;
        $deletedFiles = 0;
        $deletedBytes = 0;
        $failedFiles = 0;
        $processedMetadata = [];

        $processedBackups = [];
        foreach ($files as $file) {
            $backup = $this->backupInfoFromFilename($file);
            if (!is_array($backup)) {
                continue;
            }

            $backupId = (string) ($backup['backup_id'] ?? '');
            if (isset($processedBackups[$backupId])) {
                continue;
            }
            if ($backupId === $excludeBackupId || ($eligibleArchives !== null && !isset($eligibleArchives[$backupId]))) {
                continue;
            }
            $created = strtotime((string) ($backup['created_at'] ?? ''));
            if (!is_int($created) || $created >= $cutoff) {
                continue;
            }
            if ($eligibleArchives === null && $this->isScopedSetupArchive($file, $this->readBackupMetadata($file), true)) {
                // Preserve scoped archives and archives that cannot be verified.
                continue;
            }

            $stat = $this->backupFileStat($file);
            if (!is_array($stat)) {
                continue;
            }

            $size = max(0, (int) ($stat['size'] ?? 0));
            if (!$this->deleteFileInsideRoot($file, $root)) {
                $failedFiles++;
                continue;
            }

            $deletedBackups++;
            $deletedFiles++;
            $deletedBytes += $size;
            $processedBackups[$backupId] = true;

            $metadataPath = $this->backupMetadataPath($file);
            if ($metadataPath !== '' && is_file($metadataPath)) {
                $processedMetadata[$metadataPath] = true;
                $metadataStat = $this->backupFileStat($metadataPath);
                if ($this->deleteFileInsideRoot($metadataPath, $root)) {
                    $deletedFiles++;
                    $deletedBytes += is_array($metadataStat) ? max(0, (int) ($metadataStat['size'] ?? 0)) : 0;
                } else {
                    $failedFiles++;
                }
            }
        }

        foreach ($metadataFiles as $metadataPath) {
            if (isset($processedMetadata[$metadataPath])) {
                continue;
            }

            $backupPath = $this->backupPathFromMetadataPath($metadataPath);
            $backup = $backupPath !== '' ? $this->backupInfoFromFilename($backupPath) : null;
            $backupId = is_array($backup) ? (string) ($backup['backup_id'] ?? '') : '';
            if (($excludeBackupId !== '' && $backupId === $excludeBackupId) || $eligibleArchives !== null) {
                continue;
            }
            $backupExists = $backupPath !== '' && is_file($backupPath);
            if ($backupExists) {
                // Only orphan metadata can be removed in this pass.
                continue;
            }

            $metadataStat = $this->backupFileStat($metadataPath);
            if (!is_array($metadataStat)) {
                continue;
            }

            if ($this->deleteFileInsideRoot($metadataPath, $root)) {
                $deletedFiles++;
                $deletedBytes += max(0, (int) ($metadataStat['size'] ?? 0));
            } else {
                $failedFiles++;
            }
        }

        return [
            'ok' => $failedFiles === 0,
            'deleted_backups' => $deletedBackups,
            'deleted_files' => $deletedFiles,
            'deleted_bytes' => $deletedBytes,
            'failed_files' => $failedFiles,
            'before_date' => $beforeDate,
            'message' => $failedFiles > 0 ? 'Some database backup files could not be deleted.' : 'Database backup cleanup completed.',
        ];
    }

    /**
     * @return array<string,mixed>|null
     */
    private function archiveReadProtected(string $backupId, string $archivePinOwner): bool
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) { return true; }
        if ($archivePinOwner === '' && TargetedMutationFence::inEmergencyPreparation()) { return true; }
        if ($archivePinOwner === '') { return false; }
        try {
            $pins = new ArchivePinRegistry($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
            return $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backupId, $archivePinOwner): bool {
                return $registry->hasPin($backupId, $archivePinOwner);
            });
        } catch (\Throwable $error) { return false; }
    }

    /** Consume a verified archive only while this short-lived read pin is held. @return mixed */
    public function withPinnedArchiveRead(string $backupId, bool $allowRemoteDownload, callable $consumer)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return $consumer($this->backupById($backupId, $allowRemoteDownload));
        }
        $owner = bin2hex(random_bytes(16));
        $pins = new ArchivePinRegistry($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
        $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backupId, $owner): void {
            $registry->pin($backupId, $owner, 'backup');
        });
        try {
            return $consumer($this->backupById($backupId, $allowRemoteDownload, $owner));
        } finally {
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backupId, $owner): void {
                $registry->release($backupId, $owner);
            });
        }
    }

    public function backupById(string $backupId, bool $allowRemoteDownload = true, string $archivePinOwner = ''): ?array
    {
        if (!$this->archiveReadProtected($backupId, $archivePinOwner)) { return null; }
        $path = $this->existingBackupPath($backupId);
        if ($path === '') {
            if (!$allowRemoteDownload || !BackupStorageManager::fromWordPress()->ensureDatabaseBackupLocal($backupId)) {
                return null;
            }
            $path = $this->existingBackupPath($backupId);
            if ($path === '') {
                return null;
            }
        }

        return $this->readVerifiedLocalBackup($path, $backupId);
    }

    /** Consume the result before releasing the provided same-storage registry lock. */
    public function backupByIdUnderArchiveLock(string $backupId, ArchivePinRegistry $pins, string $archivePinOwner = ''): ?array
    {
        $pins->assertLockedFor($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
        if ($archivePinOwner !== '' && !$pins->hasPin($backupId, $archivePinOwner)) {
            throw new \RuntimeException('The caller does not own the archive pin.');
        }
        $path = $this->existingBackupPath($backupId);
        return $path === '' ? null : $this->readVerifiedLocalBackup($path, $backupId);
    }

    private function readVerifiedLocalBackup(string $path, string $backupId): ?array
    {
        $payload = $this->readDatabaseBackupPayload($path, $backupId);
        $contents = is_array($payload) ? (string) ($payload['raw'] ?? '') : '';
        $decoded = isset($payload['decoded']) && is_array($payload['decoded']) ? $payload['decoded'] : null;

        if (!is_array($decoded)) {
            return null;
        }

        if (!$this->verifyPayloadSignature($decoded, $contents)) {
            return null;
        }

        $decoded['_path'] = $path;

        return $decoded;
    }

    /**
     * Return the bounded sidecar metadata needed to start an isolated restore.
     *
     * This deliberately does not decompress or decode the database archive.
     * Large complete backups can approach the configured archive ceiling and
     * loading them during a normal WordPress admin request can exhaust memory
     * before the standalone Recovery controller is created.
     *
     * @return array<string,mixed>|null
     */
    public function restorePackageMetadata(string $backupId, bool $allowRemoteDownload = true, bool $allowLegacyCompleteSidecar = false, string $archivePinOwner = ''): ?array
    {
        if (!$this->archiveReadProtected($backupId, $archivePinOwner)) { return null; }
        $path = $this->existingBackupPath($backupId);
        if ($path === '') {
            if (!$allowRemoteDownload || !BackupStorageManager::fromWordPress()->ensureDatabaseBackupLocal($backupId)) {
                return null;
            }
            $path = $this->existingBackupPath($backupId);
            if ($path === '') {
                return null;
            }
        }

        $metadata = $this->readBackupMetadata($path);
        if (!is_array($metadata) || !empty($metadata['pre_change_restore']) || !$this->backupMetadataIsComplete($metadata, strtolower($backupId))) {
            return null;
        }

        $rowExportMode = strtolower((string) ($metadata['row_export_mode'] ?? ''));
        if ($rowExportMode === '' && $allowLegacyCompleteSidecar && (int) ($metadata['warning_count'] ?? 0) === 0) {
            // RestorePointManager only enables this compatibility path after a
            // signed restore manifest identifies the backup created by its
            // complete-table export flow. Ordinary database backups must carry
            // an explicit mode in their current sidecar metadata.
            $rowExportMode = 'complete';
        }
        if ($rowExportMode !== 'complete' || (int) ($metadata['table_count'] ?? 0) < 1) {
            return null;
        }

        $hash = hash_file('sha256', $path);
        if (!is_string($hash) || preg_match('/^[a-f0-9]{64}$/', strtolower($hash)) !== 1) {
            return null;
        }

        return [
            'backup_id' => strtolower($backupId),
            'backup_path' => $path,
            'backup_sha256' => strtolower($hash),
            'backup_size' => max(0, (int) filesize($path)),
            'row_export_mode' => $rowExportMode,
            'table_count' => max(0, (int) ($metadata['table_count'] ?? 0)),
            'rows_exported' => max(0, (int) ($metadata['rows_exported'] ?? 0)),
            'warning_count' => max(0, (int) ($metadata['warning_count'] ?? 0)),
        ];
    }

    /**
     * @param array<int,string>|null $selectedTables Null restores every table in the backup.
     * @return array<string,mixed>
     */
    public function startRestoreFromBackupPage(string $backupId, int $userId): array
    {
        if (!RestorePointSettings::fromWordPress()->enabled()) {
            return $this->restore($backupId) + ['automatic_backup_disabled' => true];
        }
        try {
            $wasLocal = $this->existingBackupPath($backupId) !== '';
            $backup = $this->backupById($backupId);
            if (!is_array($backup) || !empty($backup['setup_restore_id'])) {
                throw new \RuntimeException('The database backup was not found or cannot be restored from Backup.');
            }
            if (!empty($backup['restore_intent'])) {
                try {
                    return $this->restore($backupId);
                } finally {
                    if (!$wasLocal && !empty($backup['restore_intent']['drive_required'])) {
                        BackupStorageManager::fromWordPress()->retirePreparedDatabaseRestoreBackup($backup['_path']);
                    }
                }
            }
            $tables = $this->tablesForRestore((array) ($backup['tables'] ?? []), null);
            if ($tables === [] || $this->truncatedTableNames($tables) !== []) {
                throw new \RuntimeException('The database backup does not contain a complete set of matching WordPress tables.');
            }
            if ($userId <= 0) {
                throw new \RuntimeException('The database restore preparation has no authorized administrator.');
            }
            $driveRequired = BackupStorageManager::requiredNativeUpdateStorage() !== null;
            return $this->startRestoreTableBackup($backup, $tables, $userId, $driveRequired);
        } catch (\Throwable $error) {
            return ['ok' => false, 'backup_id' => $backupId, 'message' => $error->getMessage()];
        }
    }

    /** Return null when the ID is not a completed pre-restore capture. */
    public function finishRestoreFromBackupPage(string $backupId, int $userId): ?array
    {
        $jobType = 'database_restore_apply';
        $recorded = $this->resumableJobs->read($jobType, $backupId);
        if (($recorded['status'] ?? '') === 'completed' && ($recorded['user_id'] ?? null) === $userId) {
            return ['ok' => true, 'pre_change_backup_id' => $backupId, 'backup_id' => $recorded['source_backup']];
        }
        $path = $this->existingBackupPath($backupId);
        if ($path === '' || empty($this->readBackupMetadata($path)['prepare_restore_apply'])) {
            return null;
        }
        $failure = ['ok' => false, 'backup_id' => $backupId, 'message' => 'The prepared database restore could not be verified.'];
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $failure;
        }
        $archiveLock = $this->openCleanupLock(LOCK_SH);
        if (!is_resource($archiveLock)) {
            return $failure;
        }
        $lock = null;
        try {
            $saved = $this->backupById($backupId, false);
            $intent = $saved['restore_intent'] ?? [];
            if ((int) ($intent['authorized_user'] ?? 0) !== $userId || $userId <= 0) {
                return $failure;
            }
            $lockPath = $this->backupJobDirectory() . '/' . $backupId . '.apply.lock';
            $lock = is_link($lockPath) ? null : @fopen($lockPath, 'c+b');
            if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
                return ['ok' => false, 'status' => 'running', 'backup_id' => $backupId,
                    'message' => 'The prepared database restore is running in another request.'];
            }
            $state = $this->resumableJobs->read($jobType, $backupId);
            $sourceId = (string) ($intent['source'] ?? '');
            if (($state['status'] ?? '') === 'completed') {
                return ['ok' => true, 'pre_change_backup_id' => $backupId, 'backup_id' => $sourceId];
            }
            if (($state['status'] ?? '') === 'failed') {
                $failure['message'] = (string) ($state['last_error'] ?? $failure['message']);
                return $failure;
            }
            $source = $this->backupById($sourceId, false);
            if ($source === null) {
                return $failure;
            }
            $tables = $this->tablesForRestore((array) ($source['tables'] ?? []), null);
            $saved = $this->verifiedPreChangeDatabaseArchive($backupId, $source, $tables);
            $retry = ($state['phase'] ?? '') === 'applying';
            $driveRequired = !empty($intent['drive_required']);
            if (!$retry) {
                if ($driveRequired !== BackupStorageSettings::fromWordPress()->usesGoogle() || !RestorePointSettings::fromWordPress()->enabled()) {
                    throw new \RuntimeException('The automatic backup policy changed while preparing the database restore. Start the restore again.');
                }
                if ($state === null) {
                    $phase = $driveRequired ? 'digest' : 'apply_ready';
                    $state = $this->resumableJobs->start($jobType, $backupId, ['phase' => $phase, 'user_id' => $userId,
                        'source_backup' => $sourceId] + ($driveRequired ? DatabaseRestoreBackupUpload::prepare($path) : []));
                }
                if (($state['user_id'] ?? null) !== $userId || ($state['source_backup'] ?? '') !== $sourceId) {
                    return $failure;
                }
                if ($driveRequired) {
                    $remote = BackupStorageManager::requiredNativeUpdateStorage();
                    if ($remote === null) {
                        return $failure;
                    }
                    if ($state['phase'] !== 'apply_ready') {
                        if ($state['phase'] === 'upload' && !$this->resumableJobs->checkpoint($jobType, $backupId, ['phase' => 'probe'])) {
                            return $failure;
                        }
                        $next = $remote->advancePreparedDatabaseRestoreUpload($saved, $state);
                        if (!$this->resumableJobs->checkpoint($jobType, $backupId, $next)) {
                            return $failure;
                        }
                        $state = array_replace($state, $next);
                        $messages = [
                            'digest' => __('Checking the local database backup before uploading.', 'xerotact-shield-x-security'),
                            'verify_remote' => __('Verifying the uploaded Google Drive database backup.', 'xerotact-shield-x-security'),
                            'apply_ready' => __('Google Drive backup verified. Checking the live tables before restoring.', 'xerotact-shield-x-security'),
                        ];
                        $message = $messages[$state['phase']] ?? __('Uploading the pre-restore database backup to Google Drive.', 'xerotact-shield-x-security');
                        return ['ok' => true, 'status' => 'running', 'type' => 'database_backup', 'backup_id' => $backupId,
                            'prepare_restore_apply' => true, 'message' => $message, 'scope_label' => $message,
                            'backup_phase' => $state['phase'],
                            'percent' => (int) floor(50 * ($state['digest_offset'] + $state['bytes_completed']) / $state['identity']['size'])];
                    }
                    DatabaseRestoreBackupUpload::assertIdentity($path, $state);
                    $remote->assertPreparedDatabaseRestoreUpload($backupId, $state);
                }
                if (!$this->resumableJobs->checkpoint($jobType, $backupId, ['phase' => 'applying'])) {
                    return $failure;
                }
            }
            $result = $this->restoreWithTableGuard($source, $tables, $saved, $retry);
            if (!empty($result['ok'])) {
                if ($this->resumableJobs->complete($jobType, $backupId) && $driveRequired) {
                    BackupStorageManager::fromWordPress()->retirePreparedDatabaseRestoreBackup($path);
                }
            } else {
                // An ambiguous commit is reconciled from exact table states on retry.
                if (empty($result['commit_uncertain'])) {
                    $this->resumableJobs->fail($jobType, $backupId, (string) ($result['message'] ?? $failure['message']));
                }
            }
            $result['pre_change_backup_id'] = $backupId;
            return $result;
        } catch (\Throwable $error) {
            $state = $this->resumableJobs->read($jobType, $backupId);
            if ($state !== null && ($state['phase'] ?? '') !== 'applying' && ($state['user_id'] ?? null) === $userId) {
                $this->resumableJobs->fail($jobType, $backupId, 'The required database backup could not be uploaded or verified. The restore did not start.');
                $failure['message'] = 'The required database backup could not be uploaded or verified. The restore did not start.';
            }
            return $failure;
        } finally {
            if (is_resource($lock)) {
                fclose($lock);
            }
            fclose($archiveLock);
        }
    }

    public function restore(string $backupId, ?array $selectedTables = null, bool $allowTruncated = false, bool $allowRemoteDownload = true): array
    {
        if (!$this->hasDatabase()) {
            return [
                'ok' => false,
                'message' => 'Database is not available.',
            ];
        }

        $archivePin = '';
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            try {
                $archivePin = bin2hex(random_bytes(16));
                (new ArchivePinRegistry($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : ''))->withExclusiveLock(function (ArchivePinRegistry $pins) use ($backupId, $archivePin): void {
                    $pins->pin($backupId, $archivePin, 'restore');
                });
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => 'Database restore could not protect its archive. No restore was started.', 'backup_id' => $backupId];
            }
            try {
                $result = TargetedMutationFence::withRecoveryBroadMutation(function () use ($backupId, $selectedTables, $allowTruncated, $allowRemoteDownload, $archivePin): array {
                    return TargetedMutationFence::fromWordPress()->withMutation(function () use ($backupId, $selectedTables, $allowTruncated, $allowRemoteDownload, $archivePin): array {
                        return $this->restorePinnedBackup($backupId, $selectedTables, $allowTruncated, $allowRemoteDownload, $archivePin);
                    });
                });
                if (!empty($result['ok'])) {
                    try {
                        (new ArchivePinRegistry($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : ''))->withExclusiveLock(function (ArchivePinRegistry $pins) use ($backupId, $archivePin): void {
                            $pins->release($backupId, $archivePin);
                        });
                    } catch (\Throwable $error) {
                        $result['archive_pin_retained'] = true;
                    }
                } else {
                    $result['archive_pin_retained'] = true;
                }
                return $result;
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => 'Database restore could not verify its targeted-backup interlock. Review Recovery before retrying.',
                    'backup_id' => $backupId, 'archive_pin_retained' => true];
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Restoration needs a writable local private archive directory.
        if (!is_dir($this->backupDirectory()) || (!is_writable($this->backupDirectory())
            && !file_exists($this->backupDirectory() . '/.cleanup.lock'))) {
            return $this->restorePinnedBackup($backupId, $selectedTables, $allowTruncated, $allowRemoteDownload, '');
        }
        $archiveLock = $this->openCleanupLock(LOCK_SH);
        if (!is_resource($archiveLock)) {
            return ['ok' => false, 'message' => 'Database backup storage is busy. Try the restore again after backup cleanup finishes.', 'backup_id' => $backupId];
        }
        try {
            return $this->restorePinnedBackup($backupId, $selectedTables, $allowTruncated, $allowRemoteDownload, '');
        } finally {
            fclose($archiveLock);
        }
    }

    private function restorePinnedBackup(string $backupId, ?array $selectedTables, bool $allowTruncated, bool $allowRemoteDownload, string $archivePin): array
    {
        $backup = $this->backupById($backupId, $allowRemoteDownload, $archivePin);
        if (!$backup) {
            return [
                'ok' => false,
                'message' => 'Database backup was not found.',
                'archive_pin_retained' => $archivePin !== '',
            ];
        }

        if ((string) ($backup['setup_restore_id'] ?? '') !== '') {
            return [
                'ok' => false,
                'message' => 'This is a scoped setup backup and cannot be restored as ordinary database tables.',
                'backup_id' => $backupId,
                'archive_pin_retained' => $archivePin !== '',
            ];
        }

        if ($archivePin !== '') {
            try {
                DatabaseDownloadPin::withLock($this->storage, $backupId, function () use ($backupId, $archivePin): void {
                    (new ArchivePinRegistry($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : ''))->withExclusiveLock(
                        static function (ArchivePinRegistry $pins) use ($backupId, $archivePin): void {
                            if (!$pins->hasPin($backupId, $archivePin)) {
                                throw new \RuntimeException('The database restore pin is unavailable.');
                            }
                            $downloadPin = DatabaseDownloadPin::operationId($backupId);
                            if ($pins->hasPin($backupId, $downloadPin)) {
                                $pins->release($backupId, $downloadPin);
                            }
                        }
                    );
                });
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => 'Database restore could not safely retain its downloaded archive.',
                    'backup_id' => $backupId, 'archive_pin_retained' => true];
            }
        }

        $tables = $this->tablesForRestore((array) ($backup['tables'] ?? []), $selectedTables);
        $expected = null;
        try {
            if (!empty($backup['restore_intent'])) {
                $expected = $this->restoreIntentScope($backup, $tables);
            }
        } catch (\Throwable $error) {
            return ['ok' => false, 'backup_id' => $backupId, 'message' => $error->getMessage()];
        }
        $result = $expected === null
            ? $this->restoreValidatedBackup($backup, $backupId, $tables, $allowTruncated)
            : $this->restoreWithTableGuard($backup, $tables, $expected);
        if (!empty($result['ok']) && $selectedTables !== null) {
            $result['tables_skipped'] = count((array) ($backup['tables'] ?? [])) - count($tables);
        }
        return $result;
    }

    /** Capture exactly the existing base tables that a verified restore would replace. */
    private function startRestoreTableBackup(array $backup, array $tables, int $userId, bool $driveRequired): array
    {
        $names = array_column($tables, 'name');
        if (count($names) !== count(array_unique($names)) || $names !== $this->selectedTables($names, $this->discoverTables())) {
            throw new \RuntimeException('The required backup could not cover a missing, ambiguous, or non-table target. The database restore did not start.');
        }
        $this->assertScopedRestoreTables($tables);
        $intent = [
            'version' => 1,
            'source' => (string) ($backup['backup_id'] ?? ''),
            'source_signature' => (string) ($backup['signature']['value'] ?? ''),
            'authorized_user' => $userId,
            'drive_required' => $driveRequired,
            'tables' => $this->archiveRestoreScope($backup, $tables),
        ];
        if ($intent['source'] === '' || $intent['source_signature'] === '') {
            throw new \RuntimeException('The intended database restore archive could not be verified.');
        }
        return $this->startProgressiveBackup($names, 0, false, true, '', $intent);
    }

    private function verifiedPreChangeDatabaseArchive(string $id, array $source, array $tables): array
    {
        $saved = $this->backupById($id, false);
        $intent = $saved['restore_intent'] ?? [];
        $names = array_column($tables, 'name');
        if (!is_array($saved) || ($intent['version'] ?? null) !== 1
            || ($intent['source'] ?? '') !== ($source['backup_id'] ?? '')
            || !hash_equals((string) ($source['signature']['value'] ?? ''), (string) ($intent['source_signature'] ?? ''))
            || array_keys((array) ($intent['tables'] ?? [])) !== $names || $names === []
            || array_column((array) ($saved['tables'] ?? []), 'name') !== $names
            || $this->truncatedTableNames($saved['tables']) !== []) {
            throw new \RuntimeException('The required database table backup could not be verified. The restore did not start.');
        }
        return $saved;
    }

    private function restoreIntentScope(array $backup, array $tables): array
    {
        $intent = $backup['restore_intent'];
        $scope = is_array($intent) && ($intent['version'] ?? 0) === 1 && is_array($intent['tables'] ?? null)
            ? $intent['tables'] : [];
        $names = array_column($tables, 'name');
        $scope = array_intersect_key($scope, array_fill_keys($names, true));
        if ($names === [] || array_keys($scope) !== $names) {
            throw new \RuntimeException('The protected restore archive does not contain a complete conflict check.');
        }
        return ['locked_scope' => $scope];
    }

    private function assertScopedRestoreTables(array $tables): void
    {
        foreach ($tables as $table) {
            $name = (string) $table['name'];
            $row = $this->wpdb->get_row($this->wpdb->prepare('SHOW TABLE STATUS WHERE Name = %s', $name), ARRAY_A);
            if (!is_array($row) || strcasecmp((string) ($row['Engine'] ?? ''), 'InnoDB') !== 0
                || $this->tablePrimaryKeyColumns($name) === []) {
                throw new \RuntimeException('A protected restore requires existing InnoDB tables with primary keys.');
            }
            $triggers = $this->wpdb->get_var($this->wpdb->prepare(
                'SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = %s',
                $name
            ));
            if ((string) $triggers !== '0') {
                throw new \RuntimeException('A selected restore table can trigger changes outside the database backup scope.');
            }
            $schema = static function (string $sql): string {
                return (string) preg_replace('/\sAUTO_INCREMENT=\d+\b/i', '', $sql);
            };
            $current = $this->createSql($name);
            if ($current === '' || $schema($current) !== $schema((string) ($table['create_sql'] ?? ''))) {
                throw new \RuntimeException('A database table schema differs from the restore archive.');
            }
        }
    }

    private function restoreWithTableGuard(array $backup, array $tables, array $expected, bool $retry = false): array
    {
        $failure = ['ok' => false, 'backup_id' => (string) ($backup['backup_id'] ?? ''),
            'message' => 'The database restore could not reserve a dedicated database transaction. No tables were changed.'];
        if (get_class($this->wpdb) !== 'wpdb' || !defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_NAME')
            || !defined('DB_HOST') || stripos((string) DB_HOST, 'p:') === 0) {
            return $failure;
        }
        try {
            $guard = [
                'before' => $expected['locked_scope'] ?? $this->archiveRestoreScope($expected, $tables),
                'after' => $expected['restore_intent']['tables'] ?? $this->archiveRestoreScope($backup, $tables),
                'retry' => $retry,
            ];
        } catch (\Throwable $error) {
            return ['ok' => false, 'backup_id' => $failure['backup_id'],
                'message' => 'A required database backup archive failed verification. No tables were changed.'];
        }
        $connection = new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        try {
            $connection->suppress_errors(true);
            $connection->claimPristine();
            if ($connection->query('SET SESSION innodb_lock_wait_timeout = 5') === false
                || $connection->query('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false) {
                return $failure;
            }
            $connection->prefix = $this->wpdb->prefix;
            $connection->options = $this->wpdb->options;
            $worker = clone $this;
            $worker->wpdb = $connection;
            $worker->primaryKeyColumns = [];
            $worker->numericPrimaryKeyColumns = [];
            return $worker->restoreValidatedBackup($backup, $failure['backup_id'], $tables, false, $guard);
        } catch (\Throwable $error) {
            return $failure;
        } finally {
            $connection->close();
        }
    }

    private function archiveRestoreScope(array $backup, array $targets): array
    {
        $names = array_column($targets, 'name');
        $tables = $this->tablesForRestore((array) ($backup['tables'] ?? []), $names);
        if (array_column($tables, 'name') !== $names || $this->truncatedTableNames($tables) !== []) {
            throw new \RuntimeException('The database restore table scope could not be verified.');
        }
        $zip = null;
        if (($backup['format'] ?? '') === 'shieldx-db-json-v2') {
            $archive = new \ZipArchive();
            if ($archive->open((string) ($backup['_path'] ?? '')) !== true) {
                throw new \RuntimeException('A required database backup archive is unavailable.');
            }
            $zip = $archive;
        }
        try {
            $scope = [];
            foreach ($tables as $table) {
                $digest = hash_init('sha256');
                $total = 0;
                $pages = (array) ($table['pages'] ?? []);
                if ($pages !== [] && $zip !== null) {
                    foreach ($pages as $page) {
                        $rows = $this->readRestorePage($backup, $zip, $page);
                        $total += $this->updateRestoreRowDigest($digest, $rows);
                        unset($rows);
                    }
                } else {
                    $total = $this->updateRestoreRowDigest($digest, (array) ($table['rows'] ?? []));
                }
                if ($total !== (int) ($table['rows_exported'] ?? -1)) {
                    throw new \RuntimeException('An intended database restore table has an invalid row count.');
                }
                $scope[$table['name']] = ['rows' => $total, 'sha256' => hash_final($digest), 'create_sql' => (string) ($table['create_sql'] ?? '')];
            }
            return $scope;
        } finally {
            if ($zip !== null) {
                $zip->close();
            }
        }
    }

    /** Compare the exact rows while holding record and range locks. */
    private function verifyLockedRestoreTables(array $scope, array $targets): void
    {
        if (array_keys($scope) !== array_column($targets, 'name')) {
            throw new \RuntimeException('The database restore table scope changed.');
        }
        $schemas = [];
        foreach ($scope as $name => $table) {
            $digest = hash_init('sha256');
            $expectedCount = (int) $table['rows'];
            $cursorColumn = $this->tableNumericPrimaryKeyColumn($name);
            $cursor = '';
            $offset = 0;
            do {
                $limit = min(self::PROGRESSIVE_PAGE_MIN_ROWS, $expectedCount - $offset + 1);
                $query = $cursorColumn !== '' && $cursor !== ''
                    ? $this->prepareTableRowsKeysetQuery($name, $cursorColumn, $cursor, $limit)
                    : $this->prepareTableRowsQuery($name, $limit, $offset);
                $rows = $query === '' ? null : $this->wpdb->get_results($query . ' FOR UPDATE', ARRAY_A);
                if (!is_array($rows) || $this->wpdb->hasFailedQuery()) {
                    throw new \RuntimeException('A database restore table could not be locked and verified.');
                }
                $count = $this->updateRestoreRowDigest($digest, $rows);
                $offset += $count;
                if ($count > 0 && $cursorColumn !== '') {
                    $cursor = (string) ($rows[$count - 1][$cursorColumn] ?? '');
                }
            } while ($count === $limit && $offset <= $expectedCount);
            if ($offset !== $expectedCount || !hash_equals((string) $table['sha256'], hash_final($digest))) {
                throw new \RuntimeException('A database restore table changed after its backup.');
            }
            $schemas[] = ['name' => $name, 'create_sql' => $table['create_sql']];
        }
        $this->assertScopedRestoreTables($schemas);
    }

    private function needsGuardedRestore(array $guard, array $tables): bool
    {
        if ($guard['retry']) {
            try {
                $this->verifyLockedRestoreTables($guard['after'], $tables);
                return false;
            } catch (\RuntimeException $error) {
                if ($this->wpdb->hasFailedQuery()) {
                    throw $error;
                }
            }
        }
        $this->verifyLockedRestoreTables($guard['before'], $tables);
        return true;
    }

    /** @param resource|\HashContext $digest */
    private function updateRestoreRowDigest($digest, array $rows): int
    {
        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new \RuntimeException('A database restore archive contains an invalid row.');
            }
            ksort($row, SORT_STRING);
            $bytes = serialize($row);
            hash_update($digest, strlen($bytes) . ':' . $bytes);
        }
        return count($rows);
    }

    /** @return array<int,array<string,mixed>> */
    private function tablesForRestore(array $tables, ?array $selectedTables): array
    {
        $selectedMap = $selectedTables === null ? null : array_fill_keys(array_map(static function ($name): string {
            return is_scalar($name) ? trim((string) $name) : '';
        }, $selectedTables), true);
        $tablesToRestore = [];
        foreach ($tables as $table) {
            if (!is_array($table)) {
                continue;
            }

            $name = (string) ($table['name'] ?? '');
            if (!$this->validTableName($name) || strpos($name, (string) $this->wpdb->prefix) !== 0) {
                continue;
            }

            if (is_array($selectedMap) && !isset($selectedMap[$name])) {
                continue;
            }

            $tablesToRestore[] = $table;
        }
        return $tablesToRestore;
    }

    /** @param array<string,mixed> $backup @param array<int,array<string,mixed>> $tablesToRestore @return array<string,mixed> */
    private function restoreValidatedBackup(array $backup, string $backupId, array $tablesToRestore, bool $allowTruncated, ?array $expected = null): array
    {
        if ($tablesToRestore === []) {
            return [
                'ok' => false,
                'message' => 'No matching WordPress tables were restored.',
                'backup_id' => $backupId,
            ];
        }

        $truncatedTables = $this->truncatedTableNames($tablesToRestore);
        if (!$allowTruncated && !empty($truncatedTables)) {
            return [
                'ok' => false,
                'message' => 'Database backup restore was not started because the backup is truncated. Confirm truncated restore explicitly before proceeding.',
                'backup_id' => $backupId,
                'truncated_tables' => $truncatedTables,
            ];
        }
        if ((string) ($backup['format'] ?? '') === 'shieldx-db-json-v2') {
            return $this->restorePartBasedBackup($backup, $tablesToRestore, $expected);
        }

        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            try {
                $this->assertTransactionalOptionsRestore($tablesToRestore);
                $this->preflightRestoredRateOption($tablesToRestore, null);
            } catch (\Throwable $error) {
                return [
                    'ok' => false,
                    'message' => 'Database backup restore was not started because its options or transaction safeguards could not be verified.',
                    'backup_id' => $backupId,
                ];
            }
        }

        try {
            if ($expected === null) {
                $this->createMissingRestoreTables($tablesToRestore);
            }
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'message' => 'Database backup restore failed before data changes because a table schema could not be prepared.',
                'backup_id' => $backupId,
            ];
        }

        $transactionStarted = $this->beginTransaction();
        if (!$transactionStarted) {
            return [
                'ok' => false,
                'message' => 'Database backup restore was not started because a database transaction could not be opened.',
                'backup_id' => $backupId,
            ];
        }

        $restored = 0;
        $rowsRestored = 0;
        $foreignKeyChecksDisabled = false;
        $verifiedBefore = $expected === null;
        $committing = false;

        try {
            if ($expected !== null) {
                if (!$this->needsGuardedRestore($expected, $tablesToRestore)) {
                    $committing = true;
                    $this->commitTransaction($transactionStarted);
                    return ['ok' => true, 'message' => 'The prepared database restore is already applied.', 'backup_id' => $backupId];
                }
                $verifiedBefore = true;
            }
            $foreignKeyChecksDisabled = $this->setForeignKeyChecks(false);
            if ($expected !== null && !$foreignKeyChecksDisabled) {
                throw new \RuntimeException('The restore session could not disable foreign-key cascades.');
            }
            foreach ($tablesToRestore as $table) {
                $name = (string) ($table['name'] ?? '');

                $deleteSql = $this->prepareIdentifierSql('DELETE FROM %i', $name);
                if ($deleteSql === '' || $this->wpdb->query($deleteSql) === false) {
                    throw new \RuntimeException('Could not clear table before restore.');
                }

                $rows = isset($table['rows']) && is_array($table['rows']) ? $table['rows'] : [];
                $rowsRestored += $this->restoreRows($name, $rows);

                $restored++;
            }

            if ($expected !== null) {
                $this->verifyLockedRestoreTables($expected['after'], $tablesToRestore);
            }
            if ($foreignKeyChecksDisabled) {
                $this->setForeignKeyChecks(true);
                $foreignKeyChecksDisabled = false;
            }

            $committing = true;
            $this->commitTransaction($transactionStarted);
        } catch (\Throwable $error) {
            if ($foreignKeyChecksDisabled) {
                $this->setForeignKeyChecks(true);
            }
            $this->rollbackTransaction($transactionStarted);

            return [
                'ok' => false,
                'commit_uncertain' => $expected !== null && $committing,
                'message' => !$verifiedBefore
                    ? 'A protected database table changed after the backup or could not be verified. No restore was applied.'
                    : 'Database backup restore failed. Data changes were rolled back when supported; storage engines without transactional rollback may require manual review.',
                'backup_id' => $backupId,
            ];
        }

        return [
            'ok' => true,
            'message' => 'Database backup restored.',
            'backup_id' => $backupId,
            'tables' => $restored,
            'rows_restored' => $rowsRestored,
            'tables_skipped' => 0,
        ];
    }

    /**
     * Restore a v2 archive one authenticated page at a time. The manifest is
     * compact enough for the normal request, while each row page is bounded by
     * the export worker and released before the next page is read.
     *
     * @param array<string,mixed> $backup
     * @param array<int,string>|null $selectedTables
     * @return array<string,mixed>
     */
    private function restorePartBasedBackup(array $backup, array $tablesToRestore, ?array $expected = null): array
    {
        $backupId = (string) ($backup['backup_id'] ?? '');
        $path = (string) ($backup['_path'] ?? '');
        if ($backupId === '' || $path === '' || !is_file($path) || !is_readable($path)) {
            return [
                'ok' => false,
                'message' => 'The part-based database backup is unavailable.',
                'backup_id' => $backupId,
            ];
        }
        if (!class_exists('ZipArchive')) {
            return [
                'ok' => false,
                'message' => 'The PHP ZIP extension is required to restore a part-based database backup.',
                'backup_id' => $backupId,
            ];
        }

        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            return [
                'ok' => false,
                'message' => 'The part-based database backup archive could not be opened.',
                'backup_id' => $backupId,
            ];
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            try {
                $this->assertTransactionalOptionsRestore($tablesToRestore);
                $this->preflightRestoredRateOption($tablesToRestore, $zip);
            } catch (\Throwable $error) {
                $zip->close();
                return [
                    'ok' => false,
                    'message' => 'Database backup restore was not started because its options or transaction safeguards could not be verified.',
                    'backup_id' => $backupId,
                ];
            }
        }
        try {
            if ($expected === null) {
                $this->createMissingRestoreTables($tablesToRestore);
            }
        } catch (\Throwable $error) {
            $zip->close();
            return [
                'ok' => false,
                'message' => 'Database backup restore failed before data changes because a table schema could not be prepared.',
                'backup_id' => $backupId,
            ];
        }
        $transactionStarted = $this->beginTransaction();
        if (!$transactionStarted) {
            $zip->close();

            return [
                'ok' => false,
                'message' => 'Database backup restore was not started because a database transaction could not be opened.',
                'backup_id' => $backupId,
            ];
        }

        $restored = 0;
        $rowsRestored = 0;
        $foreignKeyChecksDisabled = false;
        $verifiedBefore = $expected === null;
        $committing = false;
        try {
            if ($expected !== null) {
                if (!$this->needsGuardedRestore($expected, $tablesToRestore)) {
                    $committing = true;
                    $this->commitTransaction($transactionStarted);
                    $zip->close();
                    return ['ok' => true, 'message' => 'The prepared database restore is already applied.', 'backup_id' => $backupId];
                }
                $verifiedBefore = true;
            }
            $foreignKeyChecksDisabled = $this->setForeignKeyChecks(false);
            if ($expected !== null && !$foreignKeyChecksDisabled) {
                throw new \RuntimeException('The restore session could not disable foreign-key cascades.');
            }
            foreach ($tablesToRestore as $table) {
                $name = (string) ($table['name'] ?? '');
                $deleteSql = $this->prepareIdentifierSql('DELETE FROM %i', $name);
                if ($deleteSql === '' || $this->wpdb->query($deleteSql) === false) {
                    throw new \RuntimeException('Could not clear table before restore.');
                }

                $tableRows = 0;
                $pages = isset($table['pages']) && is_array($table['pages']) ? $table['pages'] : [];
                if ($pages !== []) {
                    foreach ($pages as $page) {
                        $rows = $this->readRestorePage($backup, $zip, $page);
                        $rowsRestored += $this->restoreRows($name, $rows);
                        $tableRows += count($rows);
                        unset($rows);
                    }
                } elseif (isset($table['rows']) && is_array($table['rows'])) {
                    // Small v2 exports retain an inline view for integrations
                    // that cannot enumerate archive parts yet.
                    $rowsRestored += $this->restoreRows($name, $table['rows']);
                    $tableRows = count($table['rows']);
                }
                $expectedTotal = max(0, (int) ($table['rows_exported'] ?? 0));
                if ($expectedTotal !== $tableRows) {
                    throw new \RuntimeException('A database backup table row count does not match its manifest.');
                }
                $restored++;
            }

            if ($expected !== null) {
                $this->verifyLockedRestoreTables($expected['after'], $tablesToRestore);
            }
            if ($foreignKeyChecksDisabled) {
                $this->setForeignKeyChecks(true);
                $foreignKeyChecksDisabled = false;
            }
            $committing = true;
            $this->commitTransaction($transactionStarted);
            $zip->close();
        } catch (\Throwable $error) {
            if ($foreignKeyChecksDisabled) {
                $this->setForeignKeyChecks(true);
            }
            $this->rollbackTransaction($transactionStarted);
            $zip->close();

            return [
                'ok' => false,
                'commit_uncertain' => $expected !== null && $committing,
                'message' => !$verifiedBefore
                    ? 'A protected database table changed after the backup or could not be verified. No restore was applied.'
                    : 'Database backup restore failed. Data changes were rolled back when supported; storage engines without transactional rollback may require manual review.',
                'backup_id' => $backupId,
            ];
        }

        return [
            'ok' => true,
            'message' => 'Database backup restored.',
            'backup_id' => $backupId,
            'tables' => $restored,
            'rows_restored' => $rowsRestored,
            'tables_skipped' => 0,
        ];
    }

    private function beginTransaction(): bool
    {
        if (!method_exists($this->wpdb, 'query')) {
            return false;
        }

        return $this->wpdb->query('START TRANSACTION') !== false;
    }

    private function commitTransaction(bool $started): void
    {
        if ($started && method_exists($this->wpdb, 'query')) {
            if ($this->wpdb instanceof TargetedWriteConnection
                && ($this->wpdb->hasFailedQuery() || $this->wpdb->query('COMMIT') === false)) {
                throw new \RuntimeException('The protected database restore transaction could not be confirmed.');
            }
            if (!$this->wpdb instanceof TargetedWriteConnection) {
                $this->wpdb->query('COMMIT');
            }
        }
    }

    private function rollbackTransaction(bool $started): void
    {
        if ($started && method_exists($this->wpdb, 'query')) {
            $this->wpdb->query('ROLLBACK');
        }
    }

    /**
     * @param array<int,array<string,mixed>> $tables
     */
    private function createMissingRestoreTables(array $tables): void
    {
        foreach ($tables as $table) {
            $name = (string) ($table['name'] ?? '');
            if (!$this->validTableName($name)) {
                continue;
            }

            $createSql = (string) ($table['create_sql'] ?? '');
            if ($createSql === '') {
                continue;
            }

            $createSql = $this->safeCreateTableStatement($createSql, $name);
            if ($createSql === '') {
                throw new \RuntimeException('Backup create statement failed validation.');
            }

            if ($this->wpdb->query($this->createTableIfMissingStatement($createSql)) === false) {
                throw new \RuntimeException('Could not prepare table schema before restore.');
            }
        }
    }

    private function createTableIfMissingStatement(string $sql): string
    {
        return preg_replace('/^\s*CREATE\s+TABLE\s+/i', 'CREATE TABLE IF NOT EXISTS ', $sql, 1) ?? $sql;
    }

    private function setForeignKeyChecks(bool $enabled): bool
    {
        if (!method_exists($this->wpdb, 'query')) {
            return false;
        }

        return $this->wpdb->query($enabled ? 'SET FOREIGN_KEY_CHECKS=1' : 'SET FOREIGN_KEY_CHECKS=0') !== false;
    }

    /**
     * @param array<int,array<string,mixed>> $tables
     * @return array<int,string>
     */
    private function truncatedTableNames(array $tables): array
    {
        $truncated = [];
        foreach ($tables as $table) {
            if (is_array($table) && !empty($table['truncated'])) {
                $name = (string) ($table['name'] ?? '');
                if ($this->validTableName($name)) {
                    $truncated[] = $name;
                }
            }
        }

        return array_values(array_unique($truncated));
    }

    /**
     * @param array<int,mixed> $tables
     * @return array<int,string>
     */
    private function databaseBackupWarningsFromTables(array $tables, int $maxRows): array
    {
        $warnings = [];
        foreach ($tables as $table) {
            if (!is_array($table) || empty($table['truncated'])) {
                continue;
            }

            $name = (string) ($table['name'] ?? '');
            if (!$this->validTableName($name)) {
                continue;
            }

            $rows = max(0, (int) ($table['rows_exported'] ?? 0));
            $limit = $maxRows > 0 ? $maxRows : $rows;
            $warnings[] = sprintf('Table %s reached the per-table export cap of %d rows and was truncated.', $name, $limit);
        }

        return $this->sanitizeWarningDetails($warnings);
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

    public function backupDirectory(): string
    {
        return $this->storage->baseDir() . '/db-backups';
    }

    public function backupJobDirectory(): string
    {
        return $this->backupDirectory() . '/jobs';
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function completeProgressiveBackup(array $job): array
    {
        $payload = isset($job['payload']) && is_array($job['payload']) ? $job['payload'] : [];
        $backupId = (string) ($payload['backup_id'] ?? $job['backup_id'] ?? '');
        if ((string) ($payload['setup_restore_id'] ?? '') !== ''
            && (!isset($job['setup_event_count']) || (int) $job['setup_event_count'] !== (int) ($job['rows_exported'] ?? -1))) {
            $job['status'] = 'failed';
            $job['message'] = 'The staged visitor event count changed during export.';
            $this->writeBackupJob($backupId, $job);
            return $this->publicProgressiveBackupState($job);
        }
        $path = $this->backupPath($backupId, true);
        $temporaryDirectory = $this->temporaryBackupDirectory($backupId);
        if ($path === '' || $temporaryDirectory === '') {
            $job['status'] = 'failed';
            $job['message'] = 'Could not prepare database backup storage.';
            $this->writeBackupJob($backupId, $job);

            return $this->publicProgressiveBackupState($job);
        }

        $this->ensureDirectory($temporaryDirectory);
        $jsonPath = $this->storage->newSensitiveFile($temporaryDirectory . '/' . $backupId . '.json');
        $usePartArchive = !empty($payload['restore_intent']) || $this->progressiveBackupNeedsPartArchive($backupId, $job);
        $streamed = $usePartArchive
            ? $this->writeProgressiveBackupPartArchive($jsonPath, $backupId, $job, $path)
            : $this->writeProgressiveBackupStream($jsonPath, $job);
        if (empty($streamed['ok'])) {
            $this->removeDirectory($temporaryDirectory);
            $job['status'] = 'failed';
            $job['message'] = (string) ($streamed['message'] ?? 'Could not write database backup file.');
            $this->writeBackupJob($backupId, $job);

            return $this->publicProgressiveBackupState($job);
        }

        $zipped = !empty($streamed['archive_created'])
            ? ['ok' => true]
            : $this->createDatabaseBackupZip($jsonPath, $path);
        $this->removeDirectory($temporaryDirectory);
        if (empty($zipped['ok'])) {
            $this->removeTemporaryFile($path);
            $job['status'] = 'failed';
            $job['message'] = (string) ($zipped['message'] ?? 'Could not compress database backup file.');
            $this->writeBackupJob($backupId, $job);

            return $this->publicProgressiveBackupState($job);
        }

        $job['status'] = 'completed';
        $job['message'] = 'Database backup created.';
        $job['path'] = $path;
        $job['size'] = is_file($path) ? (int) filesize($path) : 0;
        $job['warning_count'] = (int) ($streamed['warning_count'] ?? 0);
        $job['warning_details'] = $this->sanitizeWarningDetails((array) ($streamed['warning_details'] ?? []));
        $job['updated_at'] = gmdate('c');
        $this->removeBackupJob($backupId);

        $this->resumableJobs->complete('database_backup', $backupId);

        $state = $this->publicProgressiveBackupState($job);
        $this->writeBackupMetadata($path, $state);

        return !empty($job['sync_remote']) ? BackupStorageManager::fromWordPress()->handleDatabaseBackupCreated($state) : $state;
    }

    /**
     * Publish the compact v2 cursor after the durable legacy-compatible job
     * file has been committed. Failure is deliberately non-fatal here: the
     * existing job file remains a valid fallback for older workers.
     *
     * @param array<string,mixed> $job
     */
    private function checkpointResumableBackup(array $job): void
    {
        $backupId = (string) ($job['backup_id'] ?? '');
        if ($backupId === '') {
            return;
        }

        $this->resumableJobs->checkpoint('database_backup', $backupId, [
            'phase' => 'tables',
            'cursor' => [
                'table_index' => max(0, (int) ($job['table_index'] ?? 0)),
                'row_offset' => max(0, (int) ($job['row_offset'] ?? 0)),
                'row_cursor' => (string) ($job['row_cursor'] ?? ''),
            ],
            'items_completed' => max(0, (int) ($job['rows_exported'] ?? 0)),
            'status' => (string) ($job['status'] ?? 'running'),
            'last_error' => (string) ($job['message'] ?? ''),
            'retry_count' => max(0, (int) ($job['batches'] ?? 0)),
        ]);
    }

    /**
     * Decide whether a progressive export needs the part-based archive
     * representation. The check is made from durable page files, so it does
     * not depend on the size of the in-memory job document and it never stops
     * an export. Small jobs keep an inline compatibility view for v1 readers;
     * larger jobs are packaged directly from their immutable pages.
     */
    private function progressiveBackupNeedsPartArchive(string $backupId, array $job): bool
    {
        if (!class_exists('ZipArchive')) {
            // PclZip remains the compatibility fallback for hosts without the
            // PHP ZIP extension. It can still read the v1 stream safely.
            return false;
        }

        $tables = isset($job['payload']['tables']) && is_array($job['payload']['tables'])
            ? $job['payload']['tables']
            : [];
        $parts = 0;
        $bytes = 0;
        foreach ($tables as $tableIndex => $table) {
            if (!is_array($table)) {
                continue;
            }
            foreach ($this->progressiveBackupPagePaths($backupId, (int) $tableIndex) as $pagePath) {
                $parts++;
                $stat = @stat($pagePath);
                if (is_array($stat)) {
                    $bytes += max(0, (int) ($stat['size'] ?? 0));
                }
                if ($parts > self::LEGACY_INLINE_PART_COUNT || $bytes > self::LEGACY_INLINE_BYTES) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Write a signed v2 manifest and package the already checkpointed pages
     * without first rebuilding a giant rows array or JSON document.
     *
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function writeProgressiveBackupPartArchive(string $manifestPath, string $backupId, array $job, string $zipPath): array
    {
        $payload = isset($job['payload']) && is_array($job['payload']) ? $job['payload'] : [];
        $protected = !empty($payload['restore_intent']);
        $sourceTables = isset($payload['tables']) && is_array($payload['tables']) ? $payload['tables'] : [];
        $tables = [];
        $archiveParts = [];
        $inlineAllowed = !$protected;
        $inlineBytes = 0;
        $tableCount = 0;
        $rowsExported = 0;

        foreach ($sourceTables as $tableIndex => $sourceTable) {
            if (!is_array($sourceTable)) {
                continue;
            }
            $name = (string) ($sourceTable['name'] ?? '');
            if (!$this->validTableName($name)) {
                continue;
            }

            $table = [
                'name' => $name,
                'create_sql' => (string) ($sourceTable['create_sql'] ?? ''),
                'rows_exported' => max(0, (int) ($sourceTable['rows_exported'] ?? 0)),
                'truncated' => !empty($sourceTable['truncated']),
                'pages' => [],
            ];
            $inlineRows = [];
            foreach ($this->progressiveBackupPagePaths($backupId, (int) $tableIndex) as $pagePath) {
                $basename = FileStorage::logicalFilename($pagePath);
                if (preg_match('/^table-[0-9]{6}-page-[0-9]{12}\.json$/', $basename) !== 1 || !is_readable($pagePath)) {
                    throw new \RuntimeException('A progressive database backup page has an invalid path.');
                }
                $stat = @stat($pagePath);
                $bytes = is_array($stat) ? max(0, (int) ($stat['size'] ?? 0)) : 0;
                $sha256 = hash_file('sha256', $pagePath);
                if ($bytes < 1 || !is_string($sha256) || preg_match('/^[a-f0-9]{64}$/', $sha256) !== 1) {
                    throw new \RuntimeException('A progressive database backup page failed integrity inspection.');
                }
                $raw = file_get_contents($pagePath);
                if ($protected && is_string($raw)) {
                    $raw = $this->revealRestoreArchivePart($raw, $backupId, $basename);
                }
                $pageRows = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
                if (!is_array($pageRows)) {
                    throw new \RuntimeException('A progressive database backup page could not be decoded.');
                }
                $inlineBytes += $bytes;
                if ($inlineBytes > self::LEGACY_INLINE_BYTES) {
                    $inlineAllowed = false;
                }
                if (count($table['pages']) >= self::LEGACY_INLINE_PART_COUNT) {
                    $inlineAllowed = false;
                }

                $archivePath = 'parts/' . $basename;
                $table['pages'][] = [
                    'path' => $archivePath,
                    'rows' => count($pageRows),
                    'bytes' => $bytes,
                    'sha256' => strtolower($sha256),
                ];
                $archiveParts[] = [
                    'path' => $archivePath,
                    'source' => $pagePath,
                ];
                if ($inlineAllowed) {
                    foreach ($pageRows as $pageRow) {
                        if (is_array($pageRow)) {
                            $inlineRows[] = $pageRow;
                        }
                    }
                }
            }
            if ($inlineAllowed && $inlineRows !== []) {
                $table['rows'] = $inlineRows;
            }
            $tableCount++;
            $rowsExported += (int) $table['rows_exported'];
            $tables[] = $table;
        }

        $warningDetails = $this->databaseBackupWarningsFromTables($tables, 0);
        $manifest = [
            'backup_id' => $backupId,
            'created_at' => (string) ($payload['created_at'] ?? $job['created_at'] ?? ''),
            'site_url' => (string) ($payload['site_url'] ?? ''),
            'prefix' => (string) ($payload['prefix'] ?? ''),
            'format' => 'shieldx-db-json-v2',
            'row_export_mode' => 'complete',
            'max_rows_per_table' => 0,
            'tables' => $tables,
            'table_count' => $tableCount,
            'rows_exported' => max($rowsExported, (int) ($job['rows_exported'] ?? 0)),
            'truncated_tables' => 0,
            'warning_count' => count($warningDetails),
            'warning_details' => $warningDetails,
            'duration_ms' => $this->progressiveElapsedMilliseconds($job),
            'parts_format_version' => 2,
        ];
        if ((string) ($payload['setup_restore_id'] ?? '') !== '') {
            $manifest['setup_restore_id'] = (string) $payload['setup_restore_id'];
        }
        if ($protected) {
            $manifest['restore_intent'] = $payload['restore_intent'];
        }
        $manifest['signature'] = [
            'alg' => 'hmac-sha256-parts-v1',
            'value' => $this->signPayload($manifest),
        ];
        $json = wp_json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        if ($protected && is_string($json)) {
            $json = CryptoBox::protect($json, (string) wp_salt('auth'), $this->restoreArchiveCipherContext($backupId, FileStorage::logicalFilename($manifestPath)));
        }
        if (!is_string($json) || $json === '' || !$this->writeBackupJson($manifestPath, $json . "\n")) {
            return [
                'ok' => false,
                'message' => 'Could not write the signed database backup manifest.',
            ];
        }

        $archive = $this->createDatabaseBackupPartsZip($manifestPath, $archiveParts, $zipPath);
        if (empty($archive['ok'])) {
            return $archive;
        }

        return [
            'ok' => true,
            'archive_created' => true,
            'format' => 'shieldx-db-json-v2',
            'table_count' => $tableCount,
            'rows_exported' => (int) $manifest['rows_exported'],
            'truncated_tables' => 0,
            'warning_count' => count($warningDetails),
            'warning_details' => $warningDetails,
            'duration_ms' => (int) ($manifest['duration_ms'] ?? 0),
        ];
    }

    /**
     * Create a private archive from a compact manifest and immutable page
     * paths. ZipArchive is used when available because it accepts each source
     * path directly and keeps memory bounded by the current page.
     *
     * @param array<int,array{path:string,source:string}> $parts
     * @return array<string,mixed>
     */
    private function createDatabaseBackupPartsZip(string $manifestPath, array $parts, string $zipPath): array
    {
        if (!class_exists('ZipArchive')) {
            return [
                'ok' => false,
                'message' => 'The PHP ZIP extension is required for a part-based database backup.',
            ];
        }

        $this->ensureDirectory(dirname($zipPath));
        $temporary = FileStorage::temporaryFile(dirname($zipPath), 'shieldx-db-zip-');
        if (!is_string($temporary) || $temporary === '') {
            return [
                'ok' => false,
                'message' => 'Could not create a temporary database backup archive.',
            ];
        }
        $this->removeTemporaryFile($temporary);

        $zip = new \ZipArchive();
        if ($zip->open($temporary, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not open a temporary database backup archive.',
            ];
        }
        $manifestName = FileStorage::logicalFilename($manifestPath);
        if (!$zip->addFile($manifestPath, $manifestName)) {
            $zip->close();
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not add the database backup manifest to the archive.',
            ];
        }
        foreach ($parts as $part) {
            $archivePath = (string) ($part['path'] ?? '');
            $source = (string) ($part['source'] ?? '');
            if (preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', $archivePath) !== 1 || !is_readable($source)) {
                $zip->close();
                $this->removeTemporaryFile($temporary);

                return [
                    'ok' => false,
                    'message' => 'A database backup part could not be added safely.',
                ];
            }
            if (!$zip->addFile($source, $archivePath)) {
                $zip->close();
                $this->removeTemporaryFile($temporary);

                return [
                    'ok' => false,
                    'message' => 'Could not add a database backup part to the archive.',
                ];
            }
        }
        if (!$zip->close()) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not finalize the database backup archive.',
            ];
        }

        chmod($temporary, 0600);
        $this->removeTemporaryFile($zipPath);
        if (!rename($temporary, $zipPath)) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not move the database backup archive into place.',
            ];
        }
        chmod($zipPath, 0600);

        return ['ok' => true];
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function writeProgressiveBackupStream(string $path, array $job): array
    {
        $payload = isset($job['payload']) && is_array($job['payload']) ? $job['payload'] : [];
        $tables = isset($payload['tables']) && is_array($payload['tables']) ? $payload['tables'] : [];
        $backupId = (string) ($payload['backup_id'] ?? $job['backup_id'] ?? '');
        $warningDetails = $this->databaseBackupWarningsFromTables($tables, (int) ($job['max_rows_per_table'] ?? 0));
        $durationMs = (int) round((microtime(true) - (float) ($job['started_at'] ?? microtime(true))) * 1000);
        $directory = dirname($path);
        $this->ensureDirectory($directory);

        $temporary = FileStorage::temporaryFile($directory, 'shieldx-db-');
        if (!is_string($temporary) || $temporary === '') {
            return [
                'ok' => false,
                'message' => 'Could not prepare database backup temp file.',
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming page files avoids loading a full database backup into memory.
        $handle = fopen($temporary, 'wb');
        if (!$handle) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not open database backup temp file.',
            ];
        }

        $hash = hash_init('sha256', HASH_HMAC, $this->signatureKey());
        $payloadBytes = 0;

        try {
            $writePayload = function (string $chunk) use ($handle, $hash, &$payloadBytes): void {
                $payloadBytes += strlen($chunk);
                $this->writeStreamChunk($handle, $chunk);
                hash_update($hash, $chunk);
            };
            $json = static function ($value): string {
                $encoded = wp_json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
                if (!is_string($encoded)) {
                    throw new \RuntimeException('Could not encode database backup chunk.');
                }

                return $encoded;
            };

            $writePayload('{');
            $writePayload('"backup_id":' . $json($backupId));
            $writePayload(',"created_at":' . $json((string) ($payload['created_at'] ?? $job['created_at'] ?? '')));
            $writePayload(',"site_url":' . $json((string) ($payload['site_url'] ?? '')));
            $writePayload(',"prefix":' . $json((string) ($payload['prefix'] ?? '')));
            $writePayload(',"format":"shieldx-db-json-v1"');
            $writePayload(',"row_export_mode":' . $json((string) ($payload['row_export_mode'] ?? 'complete')));
            if ((string) ($payload['setup_restore_id'] ?? '') !== '') {
                $writePayload(',"setup_restore_id":' . $json((string) $payload['setup_restore_id']));
            }
            $writePayload(',"max_rows_per_table":' . max(0, (int) ($payload['max_rows_per_table'] ?? 0)));
            $writePayload(',"tables":[');

            $firstTable = true;
            foreach ($tables as $tableIndex => $table) {
                if (!is_array($table)) {
                    continue;
                }
                if (!$firstTable) {
                    $writePayload(',');
                }
                $firstTable = false;
                $writePayload('{');
                $writePayload('"name":' . $json((string) ($table['name'] ?? '')));
                $writePayload(',"create_sql":' . $json((string) ($table['create_sql'] ?? '')));
                $writePayload(',"rows":[');

                $firstRow = true;
                foreach ($this->progressiveBackupPagePaths($backupId, (int) $tableIndex) as $pagePath) {
                    $raw = file_get_contents($pagePath);
                    $rows = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
                    if (!is_array($rows)) {
                        throw new \RuntimeException('A progressive database backup row page could not be read.');
                    }
                    foreach ($rows as $row) {
                        if (!is_array($row)) {
                            continue;
                        }
                        if (!$firstRow) {
                            $writePayload(',');
                        }
                        $firstRow = false;
                        $writePayload($json($row));
                    }
                }

                $writePayload(']');
                $writePayload(',"rows_exported":' . max(0, (int) ($table['rows_exported'] ?? 0)));
                $writePayload(',"truncated":' . (!empty($table['truncated']) ? 'true' : 'false'));
                $writePayload('}');
            }

            $truncatedTables = count(array_filter($tables, static function ($table): bool {
                return is_array($table) && !empty($table['truncated']);
            }));
            $writePayload(']');
            $writePayload(',"table_count":' . count($tables));
            $writePayload(',"rows_exported":' . max(0, (int) ($job['rows_exported'] ?? 0)));
            $writePayload(',"truncated_tables":' . $truncatedTables);
            $writePayload(',"warning_count":' . count($warningDetails));
            $writePayload(',"warning_details":' . $json($warningDetails));
            $writePayload(',"duration_ms":' . $durationMs);
            hash_update($hash, '}');

            $signature = hash_final($hash);
            $this->writeStreamChunk($handle, ',"signature":{"alg":"hmac-sha256-stream-v1","value":' . $json($signature) . '}}' . "\n");

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for the private database backup file.
            chmod($temporary, 0600);
        } catch (\Throwable $error) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Native stream is required for chunked database backup JSON.
            fclose($handle);
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => $error->getMessage(),
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Native stream is required for chunked database backup JSON.
        fclose($handle);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory replacement prevents partial backup reads.
        if (!rename($temporary, $path)) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not move database backup file into place.',
            ];
        }

        return [
            'ok' => true,
            'warning_count' => count($warningDetails),
            'warning_details' => $warningDetails,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function progressivePageSize(array $job, int $requested): int
    {
        $stored = (int) ($job['adaptive_page_size'] ?? 0);
        if ($stored < 25) {
            // Older jobs do not carry an adaptive value. Keep explicitly small
            // caller values for tests and CLI, while browser jobs start at 250.
            $stored = min(self::PROGRESSIVE_PAGE_MIN_ROWS, max(25, $requested));
        }

        return max(25, min(self::PROGRESSIVE_PAGE_MAX_ROWS, $stored));
    }

    private function nextProgressivePageSize(int $current, int $rows, int $bytes, float $elapsedSeconds, int $memoryHeadroom): int
    {
        $current = max(25, min(self::PROGRESSIVE_PAGE_MAX_ROWS, $current));
        if ($rows < 1) {
            return $current;
        }

        if ($bytes >= self::PROGRESSIVE_PAGE_MAX_BYTES
            || $elapsedSeconds >= self::PROGRESSIVE_PAGE_SLOW_SECONDS
            || ($memoryHeadroom > 0 && $memoryHeadroom < (16 * 1024 * 1024))) {
            return max(25, (int) floor($current / 2));
        }

        if ($rows >= $current
            && $bytes <= self::PROGRESSIVE_PAGE_TARGET_BYTES
            && $elapsedSeconds <= self::PROGRESSIVE_PAGE_FAST_SECONDS
            && ($memoryHeadroom === 0 || $memoryHeadroom >= (32 * 1024 * 1024))) {
            return min(self::PROGRESSIVE_PAGE_MAX_ROWS, $current + self::PROGRESSIVE_PAGE_MIN_ROWS);
        }

        return $current;
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     */
    private function progressiveRowsJsonBytes(array $rows): int
    {
        $json = wp_json_encode(array_values($rows), JSON_UNESCAPED_SLASHES);

        return is_string($json) ? strlen($json) : 0;
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     */
    private function progressiveCursorValue(array $rows, string $column): string
    {
        $last = end($rows);
        if (!is_array($last) || !array_key_exists($column, $last)) {
            return '';
        }

        $value = (string) $last[$column];

        return preg_match('/^-?\d+$/', $value) === 1 ? $value : '';
    }

    private function progressiveElapsedMilliseconds(array $job): int
    {
        $startedAt = isset($job['started_at']) && is_numeric($job['started_at']) ? (float) $job['started_at'] : 0.0;

        return $startedAt > 0.0 ? max(0, (int) round((microtime(true) - $startedAt) * 1000)) : 0;
    }

    private function progressiveRowsPerSecond(array $job): float
    {
        $elapsedMs = max(0, (int) ($job['elapsed_ms'] ?? 0));
        if ($elapsedMs < 1) {
            return 0.0;
        }

        return round(max(0, (int) ($job['rows_exported'] ?? 0)) / ($elapsedMs / 1000), 2);
    }

    private function progressiveEstimatedRemainingSeconds(array $job, int $tableCount, int $tableIndex): int
    {
        $completed = max(0, min($tableCount, $tableIndex));
        if ($completed < 1 || $tableCount <= $completed) {
            return 0;
        }

        $elapsedMs = max(0, (int) ($job['elapsed_ms'] ?? 0));
        if ($elapsedMs < 1) {
            return 0;
        }

        return max(1, (int) ceil(($elapsedMs / 1000 / $completed) * ($tableCount - $completed)));
    }

    private function memoryHeadroomBytes(): int
    {
        $limit = $this->phpMemoryLimitBytes();
        if ($limit < 1) {
            return 0;
        }

        return max(0, $limit - memory_get_usage(true));
    }

    private function phpMemoryLimitBytes(): int
    {
        $value = trim((string) ini_get('memory_limit'));
        if ($value === '' || $value === '-1') {
            return 0;
        }

        if (preg_match('/^(\d+)\s*([KMG])?$/i', $value, $matches) !== 1) {
            return 0;
        }

        $bytes = (int) $matches[1];
        $unit = strtoupper((string) ($matches[2] ?? ''));
        if ($unit === 'G') {
            $bytes *= 1024;
        }
        if ($unit === 'G' || $unit === 'M') {
            $bytes *= 1024;
        }
        if ($unit === 'G' || $unit === 'M' || $unit === 'K') {
            $bytes *= 1024;
        }

        return $bytes;
    }

    private function publicProgressiveBackupState(array $job): array
    {
        $tables = isset($job['tables_selected']) && is_array($job['tables_selected']) ? $job['tables_selected'] : [];
        $total = max(1, count($tables));
        $tableIndex = max(0, (int) ($job['table_index'] ?? 0));
        $offset = max(0, (int) ($job['row_offset'] ?? 0));
        $completeTableExport = !empty($job['complete_table_export']);
        $maxRowsPerTable = max(1, (int) ($job['max_rows_per_table'] ?? 5000));
        $status = (string) ($job['status'] ?? 'running');
        $percent = $status === 'completed'
            ? 100
            : min(99, (int) floor((($tableIndex + ($completeTableExport ? 0 : min(1, $offset / $maxRowsPerTable))) / $total) * 100));
        $currentTable = isset($tables[min($tableIndex, max(0, count($tables) - 1))]) ? (string) $tables[min($tableIndex, max(0, count($tables) - 1))] : '';
        $elapsedMilliseconds = max(0, (int) ($job['elapsed_ms'] ?? 0));
        $elapsedSeconds = (int) floor($elapsedMilliseconds / 1000);
        $rowsPerSecond = max(0.0, (float) ($job['rows_per_second'] ?? 0.0));
        $adaptivePageSize = max(25, min(self::PROGRESSIVE_PAGE_MAX_ROWS, (int) ($job['adaptive_page_size'] ?? self::PROGRESSIVE_PAGE_MIN_ROWS)));
        $remainingSeconds = max(0, (int) ($job['estimated_remaining_seconds'] ?? 0));
        $tableProgress = sprintf(
            /* translators: 1: current table number, 2: total tables, 3: exported rows. */
            __('Table %1$d / %2$d, %3$d rows', 'xerotact-shield-x-security'),
            max(0, min($tableIndex + 1, count($tables))),
            count($tables),
            (int) ($job['rows_exported'] ?? 0)
        );
        $throughput = $rowsPerSecond > 0
            ? sprintf(
                /* translators: 1: exported rows per second, 2: current adaptive page size. */
                __('%1$.0f rows/s, page %2$d', 'xerotact-shield-x-security'),
                $rowsPerSecond,
                $adaptivePageSize
            )
            : sprintf(
                /* translators: %d: current adaptive page size. */
                __('Page %d, measuring speed', 'xerotact-shield-x-security'),
                $adaptivePageSize
            );
        $scope = $currentTable !== ''
            /* translators: %s: database table currently being exported. */
            ? sprintf(__('Database backup: exporting %s.', 'xerotact-shield-x-security'), $currentTable)
            : __('Database backup is finalizing.', 'xerotact-shield-x-security');
        if ($status === 'running') {
            $scope .= ' ' . ($remainingSeconds > 0
                /* translators: %s: estimated remaining duration. */
                ? sprintf(__('Estimated %s remaining.', 'xerotact-shield-x-security'), $this->progressiveDurationLabel($remainingSeconds))
                : __('Estimating remaining time.', 'xerotact-shield-x-security'));
        }

        return [
            'ok' => $status !== 'failed',
            'type' => 'database_backup',
            'status' => $status,
            'backup_id' => (string) ($job['backup_id'] ?? ''),
            'message' => (string) ($job['message'] ?? ''),
            'paused_reason' => (string) ($job['paused_reason'] ?? ''),
            'path' => (string) ($job['path'] ?? ''),
            'size' => (int) ($job['size'] ?? 0),
            'warning_count' => max(0, (int) ($job['warning_count'] ?? 0)),
            'warning_details' => $this->sanitizeWarningDetails((array) ($job['warning_details'] ?? [])),
            'tables' => max(0, min($tableIndex, count($tables))),
            'table_count' => count($tables),
            'rows_exported' => (int) ($job['rows_exported'] ?? 0),
            'row_export_mode' => $completeTableExport ? 'complete' : 'capped',
            'setup_restore_id' => (string) ($job['payload']['setup_restore_id'] ?? ''),
            'pre_change_restore' => !empty($job['payload']['restore_intent']),
            'prepare_restore_apply' => (int) ($job['payload']['restore_intent']['authorized_user'] ?? 0) > 0,
            'drive_backup_required' => !empty($job['payload']['restore_intent']['drive_required']),
            'table_scope' => empty($job['payload']['restore_intent']) ? [] : $tables,
            'percent' => max(0, min(100, $percent)),
            'elapsed_ms' => $elapsedMilliseconds,
            'rows_per_second' => $rowsPerSecond,
            'adaptive_page_size' => $adaptivePageSize,
            'last_page_bytes' => max(0, (int) ($job['last_page_bytes'] ?? 0)),
            'last_page_elapsed_ms' => max(0, (int) ($job['last_page_elapsed_ms'] ?? 0)),
            'estimated_remaining_seconds' => $remainingSeconds,
            'percent_label' => __('Elapsed', 'xerotact-shield-x-security'),
            'percent_value_label' => $this->progressiveDurationLabel($elapsedSeconds),
            'files_processed' => max(0, min($tableIndex, count($tables))),
            'files_total' => count($tables),
            'files_metric_label' => __('Table progress', 'xerotact-shield-x-security'),
            'files_label' => $tableProgress,
            'batches' => max(0, (int) ($job['batches'] ?? 0)),
            'batches_metric_label' => __('Throughput', 'xerotact-shield-x-security'),
            'batches_label' => $throughput,
            'scope_label' => $scope,
        ];
    }

    private function progressiveDurationLabel(int $seconds): string
    {
        $seconds = max(0, $seconds);
        $minutes = (int) floor($seconds / 60);
        $remainder = $seconds % 60;
        if ($minutes > 0) {
            /* translators: 1: elapsed minutes, 2: elapsed seconds. */
            return sprintf(__('%1$dm %2$ds', 'xerotact-shield-x-security'), $minutes, $remainder);
        }

        /* translators: %d: elapsed seconds. */
        return sprintf(__('%ds', 'xerotact-shield-x-security'), $remainder);
    }

    /**
     * Moves row data created by versions before bounded page storage out of the
     * durable job document so an in-progress backup can resume after updating.
     *
     * @param array<string,mixed> $payload
     */
    private function migrateProgressivePayloadRows(string $backupId, array &$payload): void
    {
        if (!isset($payload['tables']) || !is_array($payload['tables'])) {
            return;
        }

        foreach ($payload['tables'] as $tableIndex => &$table) {
            if (!is_array($table)) {
                continue;
            }
            $rows = isset($table['rows']) && is_array($table['rows']) ? array_values(array_filter($table['rows'], 'is_array')) : [];
            if (!empty($rows) && !$this->writeProgressiveBackupPage($backupId, (int) $tableIndex, 0, $rows)) {
                throw new \RuntimeException('Could not migrate database backup progress.');
            }
            unset($table['rows']);
        }
        unset($table);
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     */
    private function writeProgressiveBackupPage(string $backupId, int $tableIndex, int $rowOffset, array $rows, bool $protected = false): bool
    {
        $path = $this->progressiveBackupPagePath($backupId, $tableIndex, $rowOffset);
        if ($path === '') {
            return false;
        }

        $rows = array_values($rows);
        $json = wp_json_encode($rows, JSON_UNESCAPED_SLASHES);
        if ($protected && is_string($json)) {
            if (\ShieldX\Support\Json::decodeArrayRaw($json, 0) !== $rows) {
                return false;
            }
            $json = CryptoBox::protect($json, (string) wp_salt('auth'), $this->restoreArchiveCipherContext($backupId, FileStorage::logicalFilename($path)));
        }

        return is_string($json) && $json !== '' && $this->writeBackupJson($path, $json . "\n");
    }

    private function restoreArchiveCipherContext(string $backupId, string $part): string
    {
        return 'database-restore:' . hash('sha256', $backupId . '/' . $part);
    }

    private function revealRestoreArchivePart(string $stored, string $backupId, string $part): string
    {
        if (!CryptoBox::isV3($stored) || !function_exists('wp_salt')) {
            return '';
        }
        return CryptoBox::reveal($stored, (string) wp_salt('auth'), $this->restoreArchiveCipherContext($backupId, $part));
    }

    private function readRestorePage(array $backup, \ZipArchive $zip, array $page): array
    {
        $path = (string) ($page['path'] ?? '');
        $bytes = (int) ($page['bytes'] ?? 0);
        $hash = (string) ($page['sha256'] ?? '');
        if ($bytes < 1 || preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', $path) !== 1
            || preg_match('/^[a-f0-9]{64}$/iD', $hash) !== 1) {
            throw new \RuntimeException('A database backup page description is invalid.');
        }
        $raw = $zip->getFromName($path, $bytes + 1);
        if (!is_string($raw) || strlen($raw) !== $bytes || !hash_equals(strtolower($hash), hash('sha256', $raw))) {
            throw new \RuntimeException('A database backup page failed integrity verification.');
        }
        if (!empty($backup['restore_intent'])) {
            $raw = $this->revealRestoreArchivePart($raw, (string) $backup['backup_id'], basename($path));
        }
        $rows = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
        if (!is_array($rows) || count($rows) !== (int) ($page['rows'] ?? -1)) {
            throw new \RuntimeException('A database backup page could not be decoded or has an invalid row count.');
        }
        return $rows;
    }

    /**
     * @return array<int,string>
     */
    private function progressiveBackupPagePaths(string $backupId, int $tableIndex): array
    {
        $directory = $this->progressiveBackupDataDirectory($backupId);
        if ($directory === '' || $tableIndex < 0) {
            return [];
        }

        $pattern = 'table-' . sprintf('%06d', $tableIndex) . '-page-*.json';
        $paths = array_merge(glob($directory . '/' . $pattern) ?: [], glob($directory . '/*-' . $pattern) ?: []);
        usort($paths, static function (string $a, string $b): int {
            return strcmp(FileStorage::logicalFilename($a), FileStorage::logicalFilename($b));
        });

        return array_values($paths);
    }

    private function progressiveBackupPagePath(string $backupId, int $tableIndex, int $rowOffset): string
    {
        $directory = $this->progressiveBackupDataDirectory($backupId);
        if ($directory === '' || $tableIndex < 0 || $rowOffset < 0) {
            return '';
        }

        $this->ensureDirectory($directory);
        if (!is_dir($directory)) {
            return '';
        }

        return $this->storage->sensitiveFile($directory . '/table-' . sprintf('%06d', $tableIndex) . '-page-' . sprintf('%012d', $rowOffset) . '.json', true);
    }

    private function progressiveBackupDataDirectory(string $backupId): string
    {
        $backupId = trim(strtolower($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        return $this->backupJobDirectory() . '/' . $backupId . '-data';
    }

    /**
     * @return array<string,mixed>
     */
    public function migrateLegacyCheckpoints(): void
    {
        $directory = $this->backupJobDirectory();
        if ($directory === '' || !is_dir($directory)) {
            return;
        }
        foreach (glob($directory . '/*.json', GLOB_NOSORT) ?: [] as $entry) {
            if (is_link($entry)) {
                continue;
            }
            $id = basename(FileStorage::logicalFilename($entry), '.json');
            if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)) {
                $this->readBackupJob($id);
            }
        }
    }

    private function readBackupJob(string $backupId): array
    {
        $path = $this->backupJobPath($backupId);
        if ($path !== '' && is_file($path) && is_readable($path)) {
            $original = file_get_contents($path);
            $raw = $original;
            $protected = is_string($raw) && CryptoBox::isProtected($raw);
            if ($protected) {
                $raw = $this->revealRestoreArchivePart($raw, $backupId, 'progressive-job');
            }
            $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
            if (is_array($decoded) && ($decoded['backup_id'] ?? '') === $backupId
                && $this->jobChecksumValid($decoded) && (empty($decoded['payload']['restore_intent']) || $protected)) {
                $copy = $decoded;
                if ($protected) {
                    $copy = ['backup_id' => $backupId, 'protected_checkpoint' => $original];
                    $copy['job_checksum'] = $this->jobChecksum($copy);
                }
                if ($this->durableJobs->repairUnsignedCopy('database_backup', $backupId, 'backup_id', $copy)) {
                    (new \ShieldX\Security\AuditLogger($this->storage))->info('maintenance.job_resigned', ['job_id' => $backupId, 'source' => 'durable']);
                }
                return $decoded;
            }
            (new \ShieldX\Security\AuditLogger($this->storage))->warning('backup.job_unsigned', ['job_id' => $backupId]);
        }

        $durable = $this->durableJobs->read('database_backup', $backupId);
        if (!is_array($durable)) {
            return [];
        }
        if (($durable['backup_id'] ?? '') !== $backupId || !$this->jobChecksumValid($durable)) {
            (new \ShieldX\Security\AuditLogger($this->storage))->warning('backup.job_unsigned', ['job_id' => $backupId, 'source' => 'durable']);
            return [];
        }
        if (isset($durable['protected_checkpoint'])) {
            $raw = $this->revealRestoreArchivePart((string) $durable['protected_checkpoint'], $backupId, 'progressive-job');
            $durable = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
            if (!is_array($durable) || ($durable['backup_id'] ?? '') !== $backupId || !$this->jobChecksumValid($durable)) {
                return [];
            }
        }
        // Migrate each active checkpoint on first access. A worker must use only
        // the independently verified database copy when rebuilding the file.
        if (isset($decoded) && is_array($decoded) && !array_key_exists('job_checksum', $decoded)) {
            if (!$this->durableJobs->rebuildUnsignedFile($path, $original, function () use ($backupId, $durable): bool {
                return $this->writeBackupJob($backupId, $durable);
            })) {
                return [];
            }
            (new \ShieldX\Security\AuditLogger($this->storage))->info('maintenance.job_resigned', ['job_id' => $backupId]);
        }
        return $durable;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeBackupJob(string $backupId, array $job): bool
    {
        $path = $this->backupJobPath($backupId, true);
        if ($path === '') {
            return false;
        }

        $job['job_checksum'] = $this->jobChecksum($job);
        $json = wp_json_encode($job, JSON_UNESCAPED_SLASHES);
        if (is_string($json) && !empty($job['payload']['restore_intent'])) {
            $json = CryptoBox::protect($json, (string) wp_salt('auth'), $this->restoreArchiveCipherContext($backupId, 'progressive-job'));
        }
        if (is_string($json) && $json !== '' && $this->writeBackupJson($path, $json . "\n")) {
            $this->durableJobs->delete('database_backup', $backupId);

            return true;
        }

        // New jobs are filesystem-backed. WordPress options are retained only
        // as a reader for pre-v2 jobs, so an unavailable private filesystem
        // pauses/fails the worker instead of introducing a hidden option-size
        // ceiling.
        return false;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function jobChecksum(array $job): string
    {
        unset($job['job_checksum']);
        ksort($job);
        $json = wp_json_encode($job, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->jobSigningKey()) : '';
    }

    /**
     * @param array<string,mixed> $job
     */
    private function jobChecksumValid(array $job): bool
    {
        $checksum = is_string($job['job_checksum'] ?? null) ? $job['job_checksum'] : '';

        return preg_match('/^[a-f0-9]{64}$/i', $checksum) === 1
            && hash_equals(strtolower($checksum), $this->jobChecksum($job));
    }

    private function jobSigningKey(): string
    {
        return function_exists('wp_salt') ? (string) wp_salt('auth') : 'shieldx-database-backup-job';
    }

    private function removeBackupJob(string $backupId): void
    {
        $this->durableJobs->delete('database_backup', $backupId);
        $progressiveDataDirectory = $this->progressiveBackupDataDirectory($backupId);
        if ($progressiveDataDirectory !== '') {
            $this->removeDirectory($progressiveDataDirectory);
        }
        $path = $this->backupJobPath($backupId);
        if ($path !== '' && is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes private progressive DB-backup job state after successful completion.
            unlink($path);
        }
    }

    private function backupJobPath(string $backupId, bool $forWrite = false): string
    {
        $backupId = trim(strtolower($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        return $this->storage->sensitiveFile($this->backupJobDirectory() . '/' . $backupId . '.json', $forWrite);
    }

    /**
     * @param array<int,string> $tables
     * @return array<string,mixed>
     */
    private function writeDatabaseBackupStream(string $path, string $backupId, string $createdAt, array $tables, int $maxRows, float $started, int $maxSeconds, bool $completeTableExport): array
    {
        $directory = dirname($path);
        $this->ensureDirectory($directory);

        $temporary = FileStorage::temporaryFile($directory, 'shieldx-db-');
        if (!is_string($temporary) || $temporary === '') {
            return [
                'ok' => false,
                'message' => 'Could not prepare database backup temp file.',
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming private backup JSON avoids building large database payloads in memory.
        $handle = fopen($temporary, 'wb');
        if (!$handle) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not open database backup temp file.',
            ];
        }

        $hash = hash_init('sha256', HASH_HMAC, $this->signatureKey());
        $tableCount = 0;
        $rowsExported = 0;
        $truncatedTables = 0;
        $warningDetails = [];
        $payloadBytes = 0;

        try {
            $writePayload = function (string $chunk) use ($handle, $hash, &$payloadBytes): void {
                $payloadBytes += strlen($chunk);
                $this->writeStreamChunk($handle, $chunk);
                hash_update($hash, $chunk);
            };
            $json = function ($value): string {
                $encoded = wp_json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
                if (!is_string($encoded)) {
                    throw new \RuntimeException('Could not encode database backup chunk.');
                }

                return $encoded;
            };
            $ensureWithinTime = static function () use ($maxSeconds, $started): void {
                if ($maxSeconds > 0 && (microtime(true) - $started) >= $maxSeconds) {
                    throw new \RuntimeException('Database backup timed out before it could be completed.');
                }
            };

            $writePayload('{');
            $writePayload('"backup_id":' . $json($backupId));
            $writePayload(',"created_at":' . $json($createdAt));
            $writePayload(',"site_url":' . $json(function_exists('site_url') ? site_url() : ''));
            $writePayload(',"prefix":' . $json((string) $this->wpdb->prefix));
            $writePayload(',"format":"shieldx-db-json-v1"');
            $writePayload(',"row_export_mode":' . $json($completeTableExport ? 'complete' : 'capped'));
            $writePayload(',"max_rows_per_table":' . ($completeTableExport ? 0 : $maxRows));
            $writePayload(',"tables":[');

            $firstTable = true;
            foreach ($tables as $table) {
                $ensureWithinTime();
                if (!$this->validTableName($table)) {
                    continue;
                }

                if (!$firstTable) {
                    $writePayload(',');
                }
                $firstTable = false;
                $tableCount++;

                $writePayload('{');
                $writePayload('"name":' . $json($table));
                $writePayload(',"create_sql":' . $json($this->createSql($table)));
                $writePayload(',"rows":[');

                $firstRow = true;
                $tableRows = 0;
                $rowOffset = 0;
                while ($completeTableExport || $rowOffset < $maxRows) {
                    $ensureWithinTime();
                    $limit = $completeTableExport ? 1000 : min(1000, $maxRows - $rowOffset);
                    $rows = $this->tableRowsPage($table, $limit, $rowOffset);
                    $ensureWithinTime();
                    $count = count($rows);
                    if ($count === 0) {
                        break;
                    }

                    foreach ($rows as $row) {
                        if (!$firstRow) {
                            $writePayload(',');
                        }
                        $firstRow = false;
                        $writePayload($json($row));
                    }

                    $tableRows += $count;
                    $rowOffset += $count;

                    if ($count < $limit) {
                        break;
                    }
                }

                $truncated = !$completeTableExport && $tableRows >= $maxRows;
                if ($truncated) {
                    $truncatedTables++;
                    $warningDetails[] = sprintf('Table %s reached the per-table export cap of %d rows and was truncated.', $table, $maxRows);
                }
                $rowsExported += $tableRows;

                $writePayload(']');
                $writePayload(',"rows_exported":' . $tableRows);
                $writePayload(',"truncated":' . ($truncated ? 'true' : 'false'));
                $writePayload('}');
            }

            $ensureWithinTime();
            $durationMs = (int) round((microtime(true) - $started) * 1000);
            $writePayload(']');
            $writePayload(',"table_count":' . $tableCount);
            $writePayload(',"rows_exported":' . $rowsExported);
            $writePayload(',"truncated_tables":' . $truncatedTables);
            $writePayload(',"warning_count":' . count($warningDetails));
            $writePayload(',"warning_details":' . $json($warningDetails));
            $writePayload(',"duration_ms":' . $durationMs);
            hash_update($hash, '}');

            $signature = hash_final($hash);
            $this->writeStreamChunk($handle, ',"signature":{"alg":"hmac-sha256-stream-v1","value":' . $json($signature) . '}}' . "\n");

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private backup JSON alongside deny rules.
            chmod($temporary, 0600);
        } catch (\Throwable $exception) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Native stream is required for chunked database backup JSON without loading all rows into memory.
            fclose($handle);
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => $exception->getMessage(),
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Native stream is required for chunked database backup JSON without loading all rows into memory.
        fclose($handle);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory replacement prevents readers from seeing partial backup JSON.
        if (!rename($temporary, $path)) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not move database backup file into place.',
            ];
        }

        return [
            'ok' => true,
            'table_count' => $tableCount,
            'rows_exported' => $rowsExported,
            'truncated_tables' => $truncatedTables,
            'warning_details' => $warningDetails,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param resource $handle
     */
    private function writeStreamChunk($handle, string $chunk): void
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Streaming private backup JSON avoids large memory spikes.
        if (fwrite($handle, $chunk) === false) {
            throw new \RuntimeException('Could not write database backup chunk.');
        }
    }

    private function writeBackupJson(string $path, string $json): bool
    {
        $directory = dirname($path);
        $this->ensureDirectory($directory);

        $temporary = FileStorage::temporaryFile($directory, 'shieldx-db-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- This writes a private backup file under SHIELD-X managed storage, not a host-managed WordPress file.
        if (file_put_contents($temporary, $json, LOCK_EX) === false) {
            $this->removeTemporaryFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private backup JSON alongside deny rules.
        chmod($temporary, 0600);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory replacement prevents readers from seeing partial backup JSON.
        if (!rename($temporary, $path)) {
            $this->removeTemporaryFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep final database backup JSON private where the filesystem honors modes.
        chmod($path, 0600);

        return true;
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function writeBackupMetadata(string $backupPath, array $metadata): void
    {
        $path = $this->backupMetadataPath($backupPath, true);
        if ($path === '') {
            return;
        }

        $payload = [
            'backup_id' => (string) ($metadata['backup_id'] ?? $this->backupIdFromPath($backupPath)),
            'created_at' => (string) ($metadata['created_at'] ?? $metadata['updated_at'] ?? ''),
            'table_count' => (int) ($metadata['table_count'] ?? $metadata['tables'] ?? 0),
            'rows_exported' => (int) ($metadata['rows_exported'] ?? 0),
            'row_export_mode' => strtolower((string) ($metadata['row_export_mode'] ?? '')),
            'setup_restore_id' => (string) ($metadata['setup_restore_id'] ?? ''),
            'pre_change_restore' => !empty($metadata['pre_change_restore']),
            'prepare_restore_apply' => !empty($metadata['prepare_restore_apply']),
            'table_scope' => array_slice((array) ($metadata['table_scope'] ?? []), 0, 30),
            'warning_count' => max(0, (int) ($metadata['warning_count'] ?? 0)),
            'warning_details' => $this->sanitizeWarningDetails((array) ($metadata['warning_details'] ?? [])),
            'path' => $backupPath,
            'size' => is_file($backupPath) ? (int) filesize($backupPath) : (int) ($metadata['size'] ?? 0),
            'archive_format' => substr($backupPath, -4) === '.zip' ? 'zip' : 'json',
            'metadata_complete' => true,
        ];
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);
        if (is_string($json)) {
            $this->writeBackupJson($path, $json . "\n");
        }
    }

    /**
     * @return array<string,mixed>|null
     */
    private function readBackupMetadata(string $backupPath): ?array
    {
        $path = $this->backupMetadataPath($backupPath);
        if ($path === '' || !is_readable($path)) {
            return null;
        }

        $raw = file_get_contents($path);
        $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArray($raw, 65536) : null;

        return is_array($decoded) ? $decoded : null;
    }

    /** @param array<string,mixed>|null $metadata */
    private function isScopedSetupArchive(string $path, ?array $metadata, bool $forDeletion = false): bool
    {
        if (is_array($metadata) && (string) ($metadata['setup_restore_id'] ?? '') !== '') {
            return true;
        }
        if (!$forDeletion && is_array($metadata) && array_key_exists('setup_restore_id', $metadata)) {
            return false;
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            // An unowned archive cannot be inspected safely while cleanup may run.
            return true;
        }
        // A missing legacy sidecar must not cause a scoped archive to be
        // listed or deleted as an ordinary full database backup.
        $backupId = $this->backupIdFromPath($path);
        $backup = $backupId !== '' && is_file($path) ? $this->backupById($backupId, false) : null;
        return !is_array($backup) ? $forDeletion : (string) ($backup['setup_restore_id'] ?? '') !== '';
    }

    private function backupMetadataPath(string $backupPath, bool $forWrite = false): string
    {
        $backupId = $this->backupIdFromPath($backupPath);

        return $backupId !== '' ? $this->storage->sensitiveFile(dirname($backupPath) . '/' . $backupId . '.meta.json', $forWrite) : '';
    }

    private function backupPathFromMetadataPath(string $metadataPath): string
    {
        $filename = FileStorage::logicalFilename($metadataPath);
        if (!preg_match('/^(db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32})\.meta\.json$/', $filename, $matches)) {
            return '';
        }

        $existing = $this->existingBackupPath((string) $matches[1]);

        return $existing !== '' ? $existing : $this->backupPath((string) $matches[1]);
    }

    public function canDeleteBeforeDate(string $beforeDate): bool
    {
        return $this->backupCleanupCutoff($beforeDate) !== null;
    }

    private function backupCleanupCutoff(string $beforeDate): ?int
    {
        $beforeDate = trim($beforeDate);
        if (!preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/', $beforeDate, $matches)) {
            return null;
        }

        $year = (int) $matches[1];
        $month = (int) $matches[2];
        $day = (int) $matches[3];
        if (!checkdate($month, $day, $year)) {
            return null;
        }

        $cutoff = gmmktime(0, 0, 0, $month, $day, $year);
        if ($cutoff === false) {
            return null;
        }

        $today = gmmktime(0, 0, 0, (int) gmdate('m'), (int) gmdate('d'), (int) gmdate('Y'));
        if ($today === false || $cutoff > $today) {
            return null;
        }

        return $cutoff;
    }

    private function deleteFileInsideRoot(string $path, string $root): bool
    {
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $real = realpath($path);
        if (is_link($path) || !is_string($real) || $real === '') {
            return false;
        }

        $real = str_replace('\\', '/', $real);
        if ($real === $root || strpos($real, $root . '/') !== 0 || !is_file($real)) {
            return false;
        }

        if (function_exists('wp_delete_file')) {
            return (bool) wp_delete_file($real);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes admin-selected private database backup artifacts when WordPress helpers are unavailable in tests.
        return unlink($real);
    }

    /**
     * @return array{backup_id:string,created_at:string}|null
     */
    private function backupInfoFromFilename(string $file): ?array
    {
        $filename = FileStorage::logicalFilename($file);
        if (!preg_match('/^(db-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32})\.zip$/', $filename, $matches)) {
            return null;
        }

        $year = (int) $matches[2];
        $month = (int) $matches[3];
        $day = (int) $matches[4];
        $hour = (int) $matches[5];
        $minute = (int) $matches[6];
        $second = (int) $matches[7];
        if (!checkdate($month, $day, $year) || $hour > 23 || $minute > 59 || $second > 59) {
            return null;
        }

        return [
            'backup_id' => (string) $matches[1],
            'created_at' => sprintf('%04d-%02d-%02dT%02d:%02d:%02d+00:00', $year, $month, $day, $hour, $minute, $second),
        ];
    }

    /**
     * @return array<string,int>|null
     */
    private function backupFileStat(string $path): ?array
    {
        // A backup can be deleted between glob() and the listing pass.
        $stat = @stat($path);
        if (!is_array($stat) || !isset($stat['mode']) || (((int) $stat['mode'] & 0170000) !== 0100000)) {
            return null;
        }

        return $stat;
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function backupMetadataIsComplete(array $metadata, string $backupId): bool
    {
        return strtolower((string) ($metadata['backup_id'] ?? '')) === $backupId
            && isset($metadata['table_count'], $metadata['rows_exported'])
            && is_numeric($metadata['table_count'])
            && is_numeric($metadata['rows_exported']);
    }

    /**
     * @param array<int,array<string,mixed>> $backups
     * @return array<int,array<string,mixed>>
     */
    private function sortRecentDatabaseBackups(array $backups, int $limit): array
    {
        usort($backups, static function (array $left, array $right): int {
            $leftId = (string) ($left['backup_id'] ?? '');
            $rightId = (string) ($right['backup_id'] ?? '');
            $leftIsTimestamped = preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $leftId) === 1;
            $rightIsTimestamped = preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $rightId) === 1;
            if ($leftIsTimestamped && $rightIsTimestamped) {
                return strcmp($rightId, $leftId);
            }

            return strtotime((string) ($right['created_at'] ?? '')) <=> strtotime((string) ($left['created_at'] ?? ''));
        });

        return array_slice($backups, 0, max(1, min(50, $limit)));
    }

    private function removeTemporaryFile(string $path): void
    {
        if (is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove failed private backup temp file from SHIELD-X managed storage.
            unlink($path);
        }
    }

    /**
     * @return array<int,string>
     */
    private function discoverTables(): array
    {
        if (!$this->hasDatabase() || !method_exists($this->wpdb, 'get_results') || !method_exists($this->wpdb, 'prepare') || !method_exists($this->wpdb, 'esc_like')) {
            return [];
        }

        $prefix = (string) $this->wpdb->prefix;
        $like = $this->wpdb->esc_like($prefix) . '%';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Enumerates local WordPress tables for a user-requested private backup.
        $rows = $this->wpdb->get_results($this->wpdb->prepare('SHOW FULL TABLES LIKE %s', $like), defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        if (!is_array($rows)) {
            return [];
        }

        $tables = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }

            $tableName = '';
            $tableType = 'BASE TABLE';
            foreach ($row as $key => $value) {
                $key = (string) $key;
                if (stripos($key, 'table_type') !== false) {
                    $tableType = strtoupper((string) $value);
                } elseif ($tableName === '') {
                    $tableName = (string) $value;
                }
            }

            if ($tableType === 'BASE TABLE' && $this->validTableName($tableName)
                && preg_match('/^sxsetup_[emrp]_[a-f0-9]{32}$/', $tableName) !== 1) {
                $tables[] = $tableName;
            }
        }

        return array_values(array_unique($tables));
    }

    /**
     * @param array<int,string> $requested
     * @param array<int,string> $available
     * @return array<int,string>
     */
    private function selectedTables(array $requested, array $available): array
    {
        $availableMap = array_fill_keys($available, true);
        if (empty($requested)) {
            return $available;
        }

        $selected = [];
        foreach ($requested as $table) {
            $table = trim((string) $table);
            if (isset($availableMap[$table])) {
                $selected[] = $table;
            }
        }

        return array_values(array_unique($selected));
    }

    private function createSql(string $table): string
    {
        if (!$this->validTableName($table)) {
            return '';
        }

        $row = $this->wpdb->get_row('SHOW CREATE TABLE `' . str_replace('`', '``', $table) . '`', defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        if (!is_array($row)) {
            return '';
        }

        foreach ($row as $value) {
            if (is_string($value) && stripos($value, 'CREATE TABLE') !== false) {
                return $value;
            }
        }

        return '';
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function tableRowsPage(string $table, int $limit, int $offset, string $cursorColumn = '', string $cursorValue = ''): array
    {
        if (!$this->validTableName($table)) {
            return [];
        }

        $limit = max(1, min(1000, $limit));
        $offset = max(0, $offset);
        $query = $cursorColumn !== '' && $cursorValue !== ''
            ? $this->prepareTableRowsKeysetQuery($table, $cursorColumn, $cursorValue, $limit)
            : $this->prepareTableRowsQuery($table, $limit, $offset);
        if ($query === '') {
            return [];
        }

        $rows = $this->wpdb->get_results($query, defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');

        return is_array($rows) ? $rows : [];
    }

    private function prepareTableRowsKeysetQuery(string $table, string $column, string $cursor, int $limit): string
    {
        if (!$this->validTableName($table) || !$this->validTableName($column)
            || preg_match('/^-?\d+$/', $cursor) !== 1
            || !method_exists($this->wpdb, 'prepare')) {
            return '';
        }

        $identifierSql = $this->prepareIdentifierSql('SELECT * FROM %i', $table);
        if ($identifierSql === '') {
            return '';
        }

        $prepared = $this->wpdb->prepare(
            $identifierSql . ' WHERE ' . $this->quoteIdentifier($column) . ' > %s ORDER BY ' . $this->quoteIdentifier($column) . ' LIMIT %d',
            $cursor,
            $limit
        );

        return is_string($prepared) ? $prepared : '';
    }

    private function prepareTableRowsQuery(string $table, int $limit, ?int $offset = null): string
    {
        $identifierSql = $this->prepareIdentifierSql('SELECT * FROM %i', $table);
        if ($identifierSql === '' || !method_exists($this->wpdb, 'prepare')) {
            return '';
        }

        $orderBy = $this->tableOrderBySql($table);
        if ($offset === null) {
            $prepared = $this->wpdb->prepare($identifierSql . $orderBy . ' LIMIT %d', $limit);
        } else {
            $prepared = $this->wpdb->prepare($identifierSql . $orderBy . ' LIMIT %d, %d', $offset, $limit);
        }

        return is_string($prepared) ? $prepared : '';
    }

    private function tableOrderBySql(string $table): string
    {
        $columns = $this->tablePrimaryKeyColumns($table);
        if (empty($columns)) {
            return '';
        }

        $quoted = [];
        foreach ($columns as $column) {
            if (!$this->validTableName($column)) {
                return '';
            }
            $quoted[] = $this->quoteIdentifier($column);
        }

        return ' ORDER BY ' . implode(', ', $quoted);
    }

    /**
     * @return array<int,string>
     */
    private function tablePrimaryKeyColumns(string $table): array
    {
        if (!$this->validTableName($table)) {
            return [];
        }

        if (array_key_exists($table, $this->primaryKeyColumns)) {
            return $this->primaryKeyColumns[$table];
        }

        if (!method_exists($this->wpdb, 'get_results')) {
            $this->primaryKeyColumns[$table] = [];

            return [];
        }

        $query = 'SHOW KEYS FROM ' . $this->quoteIdentifier($table) . " WHERE Key_name = 'PRIMARY'";
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads table metadata to make paged backup exports deterministic.
        $rows = $this->wpdb->get_results($query, defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        if (!is_array($rows)) {
            $this->primaryKeyColumns[$table] = [];

            return [];
        }

        usort($rows, static function (array $left, array $right): int {
            return (int) ($left['Seq_in_index'] ?? $left['seq_in_index'] ?? 0) <=> (int) ($right['Seq_in_index'] ?? $right['seq_in_index'] ?? 0);
        });

        $columns = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }

            $column = (string) ($row['Column_name'] ?? $row['column_name'] ?? '');
            if ($this->validTableName($column)) {
                $columns[] = $column;
            }
        }

        $this->primaryKeyColumns[$table] = array_values(array_unique($columns));

        return $this->primaryKeyColumns[$table];
    }

    private function tableNumericPrimaryKeyColumn(string $table): string
    {
        if (!$this->validTableName($table)) {
            return '';
        }

        if (array_key_exists($table, $this->numericPrimaryKeyColumns)) {
            return $this->numericPrimaryKeyColumns[$table];
        }

        $primaryKey = $this->tablePrimaryKeyColumns($table);
        if (count($primaryKey) !== 1 || !method_exists($this->wpdb, 'get_results') || !method_exists($this->wpdb, 'prepare')) {
            $this->numericPrimaryKeyColumns[$table] = '';

            return '';
        }

        $column = (string) $primaryKey[0];
        $prepared = $this->wpdb->prepare(
            'SHOW COLUMNS FROM ' . $this->quoteIdentifier($table) . ' WHERE Field = %s',
            $column
        );
        if (!is_string($prepared) || $prepared === '') {
            $this->numericPrimaryKeyColumns[$table] = '';

            return '';
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads table metadata once to choose a deterministic resumable cursor.
        $rows = $this->wpdb->get_results($prepared, defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        $type = is_array($rows) && isset($rows[0]) && is_array($rows[0])
            ? (string) ($rows[0]['Type'] ?? $rows[0]['type'] ?? '')
            : '';
        $this->numericPrimaryKeyColumns[$table] = preg_match('/^(?:tinyint|smallint|mediumint|int|bigint)(?:\(\d+\))?(?:\s+unsigned)?$/i', trim($type)) === 1
            ? $column
            : '';

        return $this->numericPrimaryKeyColumns[$table];
    }

    private function validTableName(string $table): bool
    {
        return preg_match('/^[A-Za-z0-9_]+$/', $table) === 1;
    }

    private function isCreateSqlForTable(string $sql, string $table): bool
    {
        if (!$this->validTableName($table)) {
            return false;
        }

        $pattern = '/^\s*CREATE\s+TABLE\s+`?' . preg_quote($table, '/') . '`?\s*\(/i';

        return preg_match($pattern, $sql) === 1;
    }

    private function safeCreateTableStatement(string $sql, string $table): string
    {
        $statements = $this->splitSqlStatements($sql);
        if (count($statements) !== 1) {
            return '';
        }

        $statement = trim($statements[0]);
        if ($statement === '' || !$this->isCreateSqlForTable($statement, $table)) {
            return '';
        }

        return $statement;
    }

    /**
     * @return array<int,string>
     */
    private function splitSqlStatements(string $sql): array
    {
        $statements = [];
        $buffer = '';
        $quote = '';
        $length = strlen($sql);
        $lineComment = false;
        $blockComment = false;

        for ($index = 0; $index < $length; $index++) {
            $char = $sql[$index];
            $next = $index + 1 < $length ? $sql[$index + 1] : '';

            if ($lineComment) {
                $buffer .= $char;
                if ($char === "\n") {
                    $lineComment = false;
                }
                continue;
            }

            if ($blockComment) {
                $buffer .= $char;
                if ($char === '*' && $next === '/') {
                    $buffer .= $next;
                    $index++;
                    $blockComment = false;
                }
                continue;
            }

            if ($quote !== '') {
                $buffer .= $char;
                if ($char === '\\' && $quote !== '`' && $next !== '') {
                    $buffer .= $next;
                    $index++;
                    continue;
                }

                if ($char === $quote) {
                    if ($quote !== '`' && $next === $quote) {
                        $buffer .= $next;
                        $index++;
                        continue;
                    }
                    $quote = '';
                }
                continue;
            }

            if (($char === '-' && $next === '-') || $char === '#') {
                $lineComment = true;
                $buffer .= $char;
                if ($char === '-' && $next === '-') {
                    $buffer .= $next;
                    $index++;
                }
                continue;
            }

            if ($char === '/' && $next === '*') {
                $blockComment = true;
                $buffer .= $char . $next;
                $index++;
                continue;
            }

            if ($char === '\'' || $char === '"' || $char === '`') {
                $quote = $char;
                $buffer .= $char;
                continue;
            }

            if ($char === ';') {
                $statement = trim($buffer);
                if ($statement !== '') {
                    $statements[] = $statement;
                }
                $buffer = '';
                continue;
            }

            $buffer .= $char;
        }

        if ($quote !== '' || $blockComment) {
            return [];
        }

        $statement = trim($buffer);
        if ($statement !== '') {
            $statements[] = $statement;
        }

        return $statements;
    }

    private function prepareIdentifierSql(string $sql, string $identifier): string
    {
        if (!$this->validTableName($identifier)) {
            return '';
        }

        if ($this->supportsIdentifierPlaceholders()) {
            $prepared = $this->wpdb->prepare($sql, $identifier);
            if (is_string($prepared) && $prepared !== '') {
                return $prepared;
            }
        }

        return str_replace('%i', '`' . str_replace('`', '``', $identifier) . '`', $sql);
    }

    /**
     * @param array<int,mixed> $rows
     */
    private function assertTransactionalOptionsRestore(array $tables): void
    {
        $optionsTable = $this->restoredOptionsTable();
        $includesOptions = false;
        foreach ($tables as $table) {
            $name = is_array($table) ? (string) ($table['name'] ?? '') : '';
            if ($name !== $optionsTable && strcasecmp($name, $optionsTable) === 0) {
                if (!method_exists($this->wpdb, 'get_var')) {
                    throw new \RuntimeException('The database table name rules cannot be verified.');
                }
                $mode = $this->wpdb->get_var('SELECT @@lower_case_table_names');
                if (!empty($this->wpdb->last_error) || !in_array((string) $mode, ['0', '1', '2'], true) || (string) $mode !== '0') {
                    throw new \RuntimeException('An ambiguous options table alias cannot be restored safely.');
                }
            }
            if ($name === $optionsTable) {
                $includesOptions = true;
            }
        }
        if (!$includesOptions) {
            return;
        }
        if (!method_exists($this->wpdb, 'get_row') || !method_exists($this->wpdb, 'prepare')) {
            throw new \RuntimeException('Transactional restore safety is unavailable.');
        }
        foreach ($tables as $table) {
            $name = is_array($table) ? (string) ($table['name'] ?? '') : '';
            if (!$this->validTableName($name)) {
                throw new \RuntimeException('A restore table name is invalid.');
            }
            $row = $this->wpdb->get_row($this->wpdb->prepare('SHOW TABLE STATUS WHERE Name = %s', $name), ARRAY_A);
            $engine = is_array($row) ? (string) ($row['Engine'] ?? '') : '';
            if (!empty($this->wpdb->last_error) || strtolower($engine) !== 'innodb') {
                throw new \RuntimeException('A selected restore table does not support transactional rollback.');
            }
        }
    }

    private function preflightRestoredRateOption(array $tables, ?\ZipArchive $zip): void
    {
        $optionsTable = $this->restoredOptionsTable();
        foreach ($tables as $table) {
            if (!is_array($table) || (string) ($table['name'] ?? '') !== $optionsTable) {
                continue;
            }
            $pages = isset($table['pages']) && is_array($table['pages']) ? $table['pages'] : [];
            if ($pages === []) {
                $this->validateRestoredRateRows(isset($table['rows']) && is_array($table['rows']) ? $table['rows'] : []);
                continue;
            }
            if (!$zip) {
                throw new \RuntimeException('The saved options table pages are unavailable.');
            }
            foreach ($pages as $page) {
                if (!is_array($page) || preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#', (string) ($page['path'] ?? '')) !== 1) {
                    throw new \RuntimeException('The saved options page is invalid.');
                }
                $raw = $zip->getFromName((string) $page['path']);
                $hash = strtolower((string) ($page['sha256'] ?? ''));
                if (!is_string($raw) || $raw === '' || strlen($raw) !== (int) ($page['bytes'] ?? -1)
                    || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1 || !hash_equals($hash, hash('sha256', $raw))) {
                    throw new \RuntimeException('The saved options page failed verification.');
                }
                $rows = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
                if (!is_array($rows) || count($rows) !== (int) ($page['rows'] ?? -1)) {
                    throw new \RuntimeException('The saved options page could not be validated.');
                }
                $this->validateRestoredRateRows($rows);
            }
        }
    }

    /** @param array<int,mixed> $rows */
    private function validateRestoredRateRows(array $rows): void
    {
        foreach ($rows as $row) {
            if (!is_array($row) || !isset($row['option_value']) || !is_string($row['option_value'])
                || strpos($row['option_value'], \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS) === false) {
                continue;
            }
            if (($row['option_name'] ?? '') !== \ShieldX\Security\RateLimitSettings::OPTION_NAME) {
                if ($this->restoredOptionNameMatchesRateOption((string) ($row['option_name'] ?? ''))
                    && \ShieldX\Security\RateLimitRecoveryMetadata::hasMarkers($row['option_value'])) {
                    throw new \RuntimeException('An ambiguous saved option contains targeted recovery metadata.');
                }
            } else {
                \ShieldX\Security\RateLimitRecoveryMetadata::stripFromSerialized($row['option_value']);
            }
        }
    }

    private function restoredOptionNameMatchesRateOption(string $name): bool
    {
        if (!method_exists($this->wpdb, 'get_row') || !method_exists($this->wpdb, 'get_var')) {
            throw new \RuntimeException('The options table collation cannot be verified.');
        }
        $sql = $this->prepareIdentifierSql("SHOW FULL COLUMNS FROM %i WHERE Field = 'option_name'", $this->restoredOptionsTable());
        $column = $sql !== '' ? $this->wpdb->get_row($sql, ARRAY_A) : null;
        $collation = is_array($column) ? (string) ($column['Collation'] ?? '') : '';
        $charset = strpos($collation, '_') !== false ? strstr($collation, '_', true) : $collation;
        if (!is_string($charset) || preg_match('/^[a-zA-Z0-9_]+$/D', $charset) !== 1
            || preg_match('/^[a-zA-Z0-9_]+$/D', $collation) !== 1 || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('The options table collation cannot be verified.');
        }
        $query = $this->wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The server metadata supplies both SQL grammar tokens and the allowlist above rejects all punctuation.
            "SELECT CONVERT(%s USING {$charset}) COLLATE {$collation} = CONVERT(%s USING {$charset}) COLLATE {$collation}",
            $name,
            \ShieldX\Security\RateLimitSettings::OPTION_NAME
        );
        $result = $this->wpdb->get_var($query);
        if (!empty($this->wpdb->last_error) || !in_array((string) $result, ['0', '1'], true)) {
            throw new \RuntimeException('The saved option name cannot be compared safely.');
        }
        return (string) $result === '1';
    }

    private function restoredOptionsTable(): string
    {
        $name = isset($this->wpdb->options) ? (string) $this->wpdb->options : (isset($this->wpdb->prefix) ? (string) $this->wpdb->prefix . 'options' : '');
        if (!$this->validTableName($name)) {
            throw new \RuntimeException('The WordPress options table is unavailable.');
        }
        return $name;
    }

    /** @param array<int,mixed> $rows */
    private function restoreRows(string $table, array $rows): int
    {
        $restored = 0;
        $batch = [];
        $batchColumns = [];
        $batchBytes = 0;

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }

            $insert = $this->cleanRestoreRow($row);
            if (empty($insert)) {
                continue;
            }

            if (isset($insert['option_name'], $insert['option_value']) && is_string($insert['option_value'])
                && strpos($insert['option_value'], \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS) !== false
                && strcasecmp($table, $this->restoredOptionsTable()) === 0) {
                if ($insert['option_name'] === \ShieldX\Security\RateLimitSettings::OPTION_NAME) {
                    $insert['option_value'] = \ShieldX\Security\RateLimitRecoveryMetadata::stripFromSerialized($insert['option_value']);
                } else {
                    $this->validateRestoredRateRows([$insert]);
                }
            }

            $columns = array_keys($insert);
            if (!empty($batch) && $columns !== $batchColumns) {
                $restored += $this->insertRestoreRows($table, $batchColumns, $batch);
                $batch = [];
                $batchColumns = [];
                $batchBytes = 0;
            }

            if (empty($batchColumns)) {
                $batchColumns = $columns;
            }

            $rowBytes = $this->estimatedRestoreRowSqlBytes($insert);
            if (!empty($batch) && ($batchBytes + $rowBytes) > self::RESTORE_INSERT_BATCH_BYTES) {
                $restored += $this->insertRestoreRows($table, $batchColumns, $batch);
                $batch = [];
                $batchColumns = $columns;
                $batchBytes = 0;
            }

            $batch[] = $insert;
            $batchBytes += $rowBytes;
            if (count($batch) >= self::RESTORE_INSERT_BATCH_ROWS) {
                $restored += $this->insertRestoreRows($table, $batchColumns, $batch);
                $batch = [];
                $batchColumns = [];
                $batchBytes = 0;
            }
        }

        if (!empty($batch)) {
            $restored += $this->insertRestoreRows($table, $batchColumns, $batch);
        }

        return $restored;
    }

    /**
     * @param array<string,mixed> $row
     */
    private function estimatedRestoreRowSqlBytes(array $row): int
    {
        $bytes = 32;
        foreach ($row as $value) {
            if ($value === null) {
                $bytes += 4;
            } elseif (is_int($value) || is_float($value)) {
                $bytes += strlen((string) $value);
            } else {
                $bytes += strlen((string) $value) * 2 + 3;
            }
        }

        return $bytes;
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function cleanRestoreRow(array $row): array
    {
        $insert = [];
        foreach ($row as $key => $value) {
            $column = (string) $key;
            if (!$this->validTableName($column)) {
                continue;
            }

            if (is_bool($value)) {
                $insert[$column] = $value ? 1 : 0;
            } elseif (is_scalar($value) || $value === null) {
                $insert[$column] = $value;
            }
        }

        return $insert;
    }

    /**
     * @param array<int,string>              $columns
     * @param array<int,array<string,mixed>> $rows
     */
    private function insertRestoreRows(string $table, array $columns, array $rows): int
    {
        if (empty($columns) || empty($rows) || !$this->validTableName($table) || !method_exists($this->wpdb, 'prepare')) {
            return 0;
        }

        $columnSql = [];
        foreach ($columns as $column) {
            if (!$this->validTableName($column)) {
                return 0;
            }

            $columnSql[] = $this->quoteIdentifier($column);
        }

        $args = [];
        $valueRows = [];
        foreach ($rows as $row) {
            $placeholders = [];
            foreach ($columns as $column) {
                $value = $row[$column] ?? null;
                if ($value === null) {
                    $placeholders[] = 'NULL';
                } elseif (is_int($value)) {
                    $placeholders[] = '%d';
                    $args[] = $value;
                } elseif (is_float($value)) {
                    $placeholders[] = '%f';
                    $args[] = $value;
                } else {
                    $placeholders[] = '%s';
                    $args[] = (string) $value;
                }
            }
            $valueRows[] = '(' . implode(',', $placeholders) . ')';
        }

        $sql = 'INSERT INTO ' . $this->quoteIdentifier($table) . ' (' . implode(',', $columnSql) . ') VALUES ' . implode(',', $valueRows);
        $prepared = $this->wpdb->prepare($sql, ...$args);
        if (!is_string($prepared) || $prepared === '') {
            throw new \RuntimeException('Could not prepare backup rows for restore.');
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Prepared immediately above; identifiers are validated and quoted by SHIELD-X.
        if ($this->wpdb->query($prepared) === false) {
            throw new \RuntimeException('Could not insert backup rows.');
        }

        return count($rows);
    }

    private function quoteIdentifier(string $identifier): string
    {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    private function supportsIdentifierPlaceholders(): bool
    {
        return is_object($this->wpdb)
            && method_exists($this->wpdb, 'has_cap')
            && (bool) $this->wpdb->has_cap('identifier_placeholders');
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function signPayload(array $payload): string
    {
        unset($payload['signature'], $payload['_path']);
        $this->sortRecursive($payload);
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->signatureKey()) : '';
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function verifyPayloadSignature(array $payload, string $raw = ''): bool
    {
        $signature = isset($payload['signature']) && is_array($payload['signature'])
            ? $payload['signature']
            : [];
        $value = (string) ($signature['value'] ?? '');
        $alg = (string) ($signature['alg'] ?? 'hmac-sha256');

        if ($value === '') {
            return false;
        }

        if ($alg === 'hmac-sha256-stream-v1') {
            $rawSignature = $raw !== '' ? $this->signRawStreamPayload($raw) : '';
            if ($rawSignature !== '' && hash_equals($rawSignature, $value)) {
                return true;
            }

            return hash_equals($this->signPayloadInDocumentOrder($payload), $value);
        }

        return hash_equals($this->signPayload($payload), $value);
    }

    /**
     * Verify a bounded manifest extracted by the setup upload worker without
     * triggering the legacy whole-archive extraction path.
     * @param array<string,mixed> $payload
     */
    public function verifySetupUploadDatabaseManifest(array $payload, string $raw): bool
    {
        return $this->verifyPayloadSignature($payload, $raw);
    }

    private function signRawStreamPayload(string $raw): string
    {
        $trimmed = rtrim($raw);
        if (preg_match('/,"signature"\s*:\s*\{\s*"alg"\s*:\s*"hmac-sha256-stream-v1"\s*,\s*"value"\s*:\s*"[a-f0-9]{64}"\s*\}\s*\}\z/s', $trimmed, $match) !== 1) {
            return '';
        }

        $unsigned = substr($trimmed, 0, -strlen($match[0])) . '}';

        return hash_hmac('sha256', $unsigned, $this->signatureKey());
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function signPayloadInDocumentOrder(array $payload): string
    {
        unset($payload['signature'], $payload['_path']);
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->signatureKey()) : '';
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function sortRecursive(array &$payload): void
    {
        ksort($payload);
        foreach ($payload as &$value) {
            if (is_array($value)) {
                $this->sortRecursive($value);
            }
        }
        unset($value);
    }

    private function signatureKey(): string
    {
        $salt = function_exists('wp_salt') ? (string) wp_salt('auth') : '';

        return hash('sha256', $salt . '|shieldx-db-backup|' . $this->storage->baseDir(), true);
    }

    private function newBackupId(): string
    {
        return 'db-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    }

    /**
     * @return array<int,string>
     */
    private function localBackupFiles(): array
    {
        $dir = $this->backupDirectory();
        return array_merge(glob($dir . '/db-*.zip') ?: [], glob($dir . '/*-db-*.zip') ?: []);
    }

    private function backupPath(string $backupId, bool $forWrite = false): string
    {
        $backupId = trim(strtolower($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        return $this->storage->sensitiveFile($this->backupDirectory() . '/' . $backupId . '.zip', $forWrite);
    }

    private function existingBackupPath(string $backupId): string
    {
        $zipPath = $this->backupPath($backupId);
        if ($zipPath !== '' && is_file($zipPath) && is_readable($zipPath)) {
            return $zipPath;
        }

        return '';
    }

    private function backupIdFromPath(string $path): string
    {
        $filename = FileStorage::logicalFilename($path);
        if (!preg_match('/^(db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32})\.zip$/', $filename, $matches)) {
            return '';
        }

        return (string) $matches[1];
    }

    private function temporaryBackupDirectory(string $backupId, string $purpose = 'pack'): string
    {
        $backupId = trim(strtolower($backupId));
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
            return '';
        }

        $purpose = preg_replace('/[^a-z0-9-]+/', '-', strtolower($purpose)) ?: 'tmp';
        try {
            $token = bin2hex(random_bytes(8));
        } catch (\Throwable $error) {
            return '';
        }

        return $this->backupDirectory() . '/.' . $purpose . '-' . $backupId . '-' . $token;
    }

    /**
     * @return array<string,mixed>
     */
    private function createDatabaseBackupZip(string $jsonPath, string $zipPath): array
    {
        if (!$this->loadWordPressZipApi()) {
            return [
                'ok' => false,
                'message' => 'WordPress ZIP support is not available.',
            ];
        }

        if (!is_file($jsonPath) || !is_readable($jsonPath)) {
            return [
                'ok' => false,
                'message' => 'Database backup JSON was not prepared for compression.',
            ];
        }

        $this->ensureDirectory(dirname($zipPath));
        $temporary = FileStorage::temporaryFile(dirname($zipPath), 'shieldx-db-zip-');
        if (!is_string($temporary) || $temporary === '') {
            return [
                'ok' => false,
                'message' => 'Could not create a temporary database backup archive.',
            ];
        }
        $this->removeTemporaryFile($temporary);

        $archive = new \PclZip($temporary);
        $created = $this->storage->isExposed()
            ? $archive->create([[PCLZIP_ATT_FILE_NAME => $jsonPath, PCLZIP_ATT_FILE_NEW_FULL_NAME => FileStorage::logicalFilename($jsonPath)]])
            : $archive->create($jsonPath, PCLZIP_OPT_REMOVE_PATH, dirname($jsonPath));
        if ($created === 0 || $created === false) {
            $message = method_exists($archive, 'errorInfo') ? (string) $archive->errorInfo(true) : '';
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => $message !== '' ? 'WordPress could not create the database backup ZIP: ' . $message : 'WordPress could not create the database backup ZIP.',
            ];
        }

        if (!is_file($temporary)) {
            return [
                'ok' => false,
                'message' => 'WordPress did not create the database backup ZIP.',
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep private database backup archive unreadable to other users where modes are honored.
        chmod($temporary, 0600);
        $this->removeTemporaryFile($zipPath);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory replacement prevents readers from seeing partial backup archives.
        if (!rename($temporary, $zipPath)) {
            $this->removeTemporaryFile($temporary);

            return [
                'ok' => false,
                'message' => 'Could not finalize the database backup ZIP.',
            ];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep final database backup archive private where modes are honored.
        chmod($zipPath, 0600);

        return ['ok' => true];
    }

    private function loadWordPressZipApi(): bool
    {
        if (!class_exists('\PclZip', false) && defined('ABSPATH')) {
            $path = rtrim(str_replace('\\', '/', (string) ABSPATH), '/') . '/wp-admin/includes/class-pclzip.php';
            if (is_readable($path)) {
                require_once $path;
            }
        }

        return class_exists('\PclZip', false) && defined('PCLZIP_OPT_REMOVE_PATH');
    }

    /**
     * @return array{raw:string,decoded:array<string,mixed>}|null
     */
    private function readDatabaseBackupPayload(string $path, string $backupId): ?array
    {
        return substr($path, -4) === '.zip'
            ? $this->readDatabaseBackupZipPayload($path, $backupId)
            : null;
    }

    /**
     * @return array{raw:string,decoded:array<string,mixed>}|null
     */
    private function readDatabaseBackupZipPayload(string $path, string $backupId): ?array
    {
        // A v2 archive keeps the signed manifest as a small root entry and
        // leaves row pages compressed as independent parts. Read only that
        // entry here; restore() streams and verifies each part on demand.
        if (class_exists('ZipArchive')) {
            $zip = new \ZipArchive();
            if ($zip->open($path) === true) {
                $manifestName = $backupId . '.json';
                $contents = $zip->getFromName($manifestName);
                $zip->close();
                if (is_string($contents)) {
                    if (CryptoBox::isProtected($contents)) {
                        $contents = $this->revealRestoreArchivePart($contents, $backupId, $manifestName);
                        if ($contents === '') {
                            return null;
                        }
                    }
                    $decoded = \ShieldX\Support\Json::decodeArrayRaw($contents, 0);
                    if (is_array($decoded)) {
                        return [
                            'raw' => $contents,
                            'decoded' => $decoded,
                        ];
                    }
                }
            }
        }

        if ($this->storage->isExposed()) {
            if (!$this->loadWordPressZipApi()) {
                return null;
            }
            $name = $backupId . '.json';
            $entries = (new \PclZip($path))->extract(PCLZIP_OPT_BY_NAME, $name, PCLZIP_OPT_EXTRACT_AS_STRING);
            $entry = is_array($entries) ? ($entries[0] ?? []) : [];
            $raw = $entry['content'] ?? null;
            if (($entry['filename'] ?? '') !== $name || ($entry['status'] ?? '') !== 'ok' || !is_string($raw)) {
                return null;
            }
            $decoded = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
            return is_array($decoded) ? ['raw' => $raw, 'decoded' => $decoded] : null;
        }

        if (!$this->loadWordPressUnzipApi() || !$this->ensureWordPressFilesystem()) {
            return null;
        }

        $temporaryDirectory = $this->temporaryBackupDirectory($backupId, 'unzip');
        if ($temporaryDirectory === '') {
            return null;
        }

        $this->ensureDirectory($temporaryDirectory);
        $result = unzip_file($path, $temporaryDirectory);
        if ((function_exists('is_wp_error') && is_wp_error($result)) || $result !== true) {
            $this->removeDirectory($temporaryDirectory);

            return null;
        }

        $jsonPath = $temporaryDirectory . '/' . $backupId . '.json';
        $root = realpath($temporaryDirectory);
        $real = realpath($jsonPath);
        if (!is_string($root) || !is_string($real) || !$this->pathInside($real, $root) || !is_readable($real)) {
            $this->removeDirectory($temporaryDirectory);

            return null;
        }

        $contents = file_get_contents($real);
        $decoded = is_string($contents) ? \ShieldX\Support\Json::decodeArrayRaw($contents, 0) : null;
        $this->removeDirectory($temporaryDirectory);
        if (!is_string($contents) || !is_array($decoded)) {
            return null;
        }

        return [
            'raw' => $contents,
            'decoded' => $decoded,
        ];
    }

    private function loadWordPressUnzipApi(): bool
    {
        if (!function_exists('unzip_file') && defined('ABSPATH')) {
            $path = rtrim(str_replace('\\', '/', (string) ABSPATH), '/') . '/wp-admin/includes/file.php';
            if (is_readable($path)) {
                require_once $path;
            }
        }

        return function_exists('unzip_file');
    }

    private function ensureWordPressFilesystem(): bool
    {
        if (!function_exists('WP_Filesystem')) {
            return true;
        }

        global $wp_filesystem;
        if (is_object($wp_filesystem)) {
            return true;
        }

        return (bool) WP_Filesystem(false, false, true);
    }

    private function removeDirectory(string $path): void
    {
        $root = realpath($this->backupDirectory());
        $real = realpath($path);
        if (!is_string($root) || !is_string($real) || !$this->pathInside($real, $root) || !is_dir($real)) {
            return;
        }

        $items = scandir($real);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $child = $real . DIRECTORY_SEPARATOR . $item;
            if (is_dir($child) && !is_link($child)) {
                $this->removeDirectory($child);
            } elseif (is_file($child) || is_link($child)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes temporary private backup files created by SHIELD-X.
                unlink($child);
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Removes temporary private backup directories created by SHIELD-X.
        rmdir($real);
    }

    private function pathInside(string $path, string $root): bool
    {
        $path = rtrim(str_replace('\\', '/', $path), '/');
        $root = rtrim(str_replace('\\', '/', $root), '/');

        return $path === $root || strpos($path, $root . '/') === 0;
    }

    private function isResumableStorageError(\Throwable $error): bool
    {
        $message = strtolower($error->getMessage());

        return strpos($message, 'persist') !== false
            || strpos($message, 'write') !== false
            || strpos($message, 'storage') !== false
            || strpos($message, 'disk') !== false
            || strpos($message, 'zip extension') !== false;
    }

    private function safeProgressMessage(string $message): string
    {
        $message = trim((string) (preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message) ?: ''));

        return substr($message, 0, 500);
    }

    private function hasDatabase(): bool
    {
        return is_object($this->wpdb) && isset($this->wpdb->prefix);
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
}
