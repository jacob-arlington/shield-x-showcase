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
     * processing or retention ceiling. Formatting can make the inline rows
     * several times larger, and the result must stay below
     * BackupZip::MAX_DATABASE_PAYLOAD_BYTES or it cannot be read again.
     */
    private const LEGACY_INLINE_PART_COUNT = 32;
    private const LEGACY_INLINE_BYTES = 2097152;
    private const TABLE_COPY_ATTEMPTS = 4;
    private const UNIQUE_CHECK_ROWS = 200000;
    private const UNIQUE_CHECK_PAGES = 20;
    private const UNSTABLE_TABLE = 1248;

    private const RESTORE_TABLE_REFUSED = 4702;

    private const LATE_COPY_SECONDS = 60;

    private const RESTORE_UPLOAD_SECONDS = 8;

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

    /** @var array<string,array<string,string>> */
    private $keysetColumns = [];

    /** @var array<string,array<int,array<int,array<string,mixed>>>> */
    private $uniqueIndexes = [];

    /** @var array<int,string> Tables that failed the last locked comparison. */
    private $changedRestoreTables = [];

    /** @var array{other:array<int,string>,changed:array<int,string>,undone:array<int,string>,unclear:array<int,string>} What the last restore plan found out about another WordPress installation. */
    private $siteNotes = ['other' => [], 'changed' => [], 'undone' => [], 'unclear' => []];

    /** @var array<string,bool> Tables of another installation that an earlier restore overwrote. This undo puts them back, or not when the value is false. */
    private $otherSiteUndo = [];

    /** @var array<int,string> Missing tables that this restore created and must remove again when it fails. */
    private $createdRestoreTables = [];

    /** @var array<string,array<string,mixed>> Tables that an undo empties together with its other changes and removes afterwards, with the rows that they must still hold. */
    private $removedByUndo = [];

    /** @var array<string,bool> Tables that an earlier restore created and that this undo leaves in place. */
    private $keptByUndo = [];

    /** @var string Why the last archive check refused a table, or empty for any other reason. */
    private $restoreRefusal = '';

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

        $unsupported = false;
        $available = $this->discoverTables($unsupported);
        if ($tables === [] && $unsupported) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => __('The full backup cannot include a table with an unsupported name. Review the database table names before retrying.', 'xerotact-shield-x-security'),
            ];
        }
        $selected = $this->selectedTables($tables, $available);
        if (empty($selected)) {
            return [
                'ok' => false,
                'message' => 'The complete selection of WordPress tables is unavailable. No backup was started.',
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

        if (!$this->captureConsistent($path, $backupId, $selected)) {
            $this->removeTemporaryFile($path);
            return ['ok' => false, 'message' => 'Could not verify related backup rows. Retry capture when the site is quiet and check temporary table permissions.'];
        }

        $result = [
            'ok' => true,
            'message' => trim('Database backup created. ' . ($tables === [] ? $this->scopeNotice() : '')),
            'backup_id' => $backupId,
            'path' => $path,
            'created_at' => $createdAt,
            'tables' => (int) ($streamed['table_count'] ?? 0),
            'rows_exported' => (int) ($streamed['rows_exported'] ?? 0),
            'truncated_tables' => (int) ($streamed['truncated_tables'] ?? 0),
            'warning_count' => (int) ($streamed['truncated_tables'] ?? 0),
            'warning_details' => $this->sanitizeWarningDetails((array) ($streamed['warning_details'] ?? [])),
            'restore_engines' => (array) ($streamed['restore_engines'] ?? []),
            'duration_ms' => (int) ($streamed['duration_ms'] ?? 0),
            'size' => is_file($path) ? (int) filesize($path) : 0,
            'row_export_mode' => $completeTableExport ? 'complete' : 'capped',
        ];
        $this->writeBackupMetadata($path, $result);
        BackupIntegrity::remember('database', $backupId);

        return $syncRemote ? BackupStorageManager::fromWordPress()->handleDatabaseBackupCreated($result) : $result;
    }

    /**
     * @param array<int,string> $tables
     * @return array<string,mixed>
     */
    public function startProgressiveBackup(array $tables = [], int $maxRowsPerTable = 0, bool $syncRemote = true, bool $completeTableExport = false, string $setupRestoreId = '', array $restoreIntent = []): array
    {
        $maintenanceLock = CleanupVault::reserve($this->storage);
        if (!$maintenanceLock) {
            return ['ok' => false, 'status' => 'failed', 'message' => 'Database maintenance is busy. Retry after the current operation.'];
        }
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
            $this->storage->ensure();
            PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        }
        $this->storage->ensure();
        $this->ensureDirectory($this->backupDirectory());
        $this->ensureDirectory($this->backupJobDirectory());

        $unsupported = false;
        $available = $this->discoverTables($unsupported);
        if ($tables === [] && $unsupported) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => __('The full backup cannot include a table with an unsupported name. Review the database table names before retrying.', 'xerotact-shield-x-security'),
            ];
        }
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
                'message' => 'The complete selection of WordPress tables is unavailable. No backup was started.',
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
            'drive_destination' => $syncRemote ? ScheduledTransferQueue::captureDestination() : '',
            'setup_event_count' => $setupEventCount,
            'scope_notice' => $tables === [] ? $this->scopeNotice() : '',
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
            return array_map([$this, 'decodeDatabaseRow'], array_slice((array) ($table['rows'] ?? []), $page * 250, 250));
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
            $raw = BackupZip::readEntry($zip, (string) $descriptor['path'], BackupZip::MAX_MANIFEST_BYTES, (int) $descriptor['bytes']);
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
        return array_map([$this, 'decodeDatabaseRow'], array_values($rows));
    }

    /**
     * @return array<string,mixed>
     */
    public function runProgressiveBackupBatch(string $backupId, int $rowBatch = 500, int $maxSeconds = 8, bool $scheduled = false): array
    {
        $maintenanceLock = CleanupVault::reserve($this->storage);
        if (!$maintenanceLock) {
            return ['ok' => false, 'status' => 'failed', 'busy' => true, 'backup_id' => $backupId,
                'message' => 'Database maintenance is busy. Retry after the current operation.'];
        }
        try { ExperimentalBackupCatalog::requireRegistered($this->storage, 'database', $backupId); }
        catch (\Throwable $error) { return ['ok' => false, 'status' => 'failed', 'backup_id' => $backupId, 'message' => 'The database backup job is not registered in the v3 catalog.']; }
        $lock = $this->openCaptureLock($backupId);
        if ($lock === false) {
            return ['ok' => false, 'status' => 'failed', 'backup_id' => $backupId, 'message' => 'Could not lock the required database backup.'];
        }
        if ($lock === null) {
            // Another request is still working on this backup. Report it, never run the same step twice.
            $job = $this->readBackupJob($backupId);
            $state = $this->publicProgressiveBackupState($job + ['backup_id' => $backupId]);
            return $job === [] ? ['percent' => 99] + $state : $state;
        }
        $finished = false;
        try {
            $job = $this->readBackupJob($backupId);
            if ($job === []) {
                $finished = true;
                return $this->recoverFinishedBackup($backupId, $scheduled) ?? [
                    'ok' => false,
                    'status' => 'failed',
                    'backup_id' => $backupId,
                    'message' => 'Database backup job was not found.',
                ];
            }
            if ($scheduled) {
                // Older workers embedded automatic delivery in the capture job.
                $job['sync_remote'] = false;
            }
            $state = $this->runProgressiveBackupBatchFromState($backupId, $job, $rowBatch, $maxSeconds);
            $finished = ($state['status'] ?? '') === 'completed';
            if (($state['status'] ?? '') === 'failed') {
                $this->retireSourceOfFailedCapture($job);
            }
            return $state;
        } finally {
            $this->closeCaptureLock($lock, $backupId, $finished);
        }
    }

    /**
     * One worker at a time may advance a backup or restore point. The system releases the lock
     * when a worker stops, so a crash never leaves a job blocked.
     *
     * @return resource|false|null False when the lock is unavailable, null when another worker holds it.
     */
    public function openCaptureLock(string $id)
    {
        if (preg_match('/^(?:db|restore)-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            return false;
        }
        $this->ensureDirectory($this->backupJobDirectory());
        $path = $this->backupJobDirectory() . '/' . $id . '.capture.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Private advisory lock.
        $lock = is_link($path) ? false : @fopen($path, 'c+b');
        if (!is_resource($lock)) {
            return false;
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Private advisory lock.
            fclose($lock);
            return null;
        }
        return $lock;
    }

    /** @param resource $lock */
    public function closeCaptureLock($lock, string $id, bool $finished): void
    {
        if ($finished) {
            // The job is gone, so a request that still waits on this file can only read the finished result.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes one empty private lock file.
            @unlink($this->backupJobDirectory() . '/' . $id . '.capture.lock');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Private advisory lock.
        fclose($lock);
    }

    /**
     * The last answer can be lost after the archive is complete and the job is removed.
     * Report completion only for an archive that passes the full signature and row check.
     *
     * @return array<string,mixed>|null
     */
    private function recoverFinishedBackup(string $id, bool $scheduled): ?array
    {
        if ($scheduled) {
            return $this->recoverScheduledArchive($id);
        }
        $job = $this->backupJobPath($id);
        if ($job === '' || is_file($job)) {
            // An unreadable job is not a finished one.
            return null;
        }
        $path = $this->existingBackupPath($id);
        if ($path === '') {
            return $this->recoverDeliveredBackup($id);
        }
        $metadata = $this->readBackupMetadata($path) ?? [];
        if (!empty($metadata['pre_change_restore'])) {
            $archive = $this->readVerifiedLocalBackup($path, $id);
            $intent = (array) ($archive['restore_intent'] ?? []);
            return $intent === [] ? null : [
                'ok' => true, 'status' => 'completed', 'backup_id' => $id, 'path' => $path,
                'pre_change_restore' => true,
                'prepare_restore_apply' => (int) ($intent['authorized_user'] ?? 0) > 0,
                'drive_backup_required' => !empty($intent['drive_required']),
            ];
        }
        $verified = $this->verifiedSiteArchive($path, ['ok' => true, 'backup_id' => $id]);
        $state = $verified !== null ? $this->recoverScheduledArchive($id) : null;
        if ($state === null) {
            return null;
        }
        $state['table_count'] = (int) $verified['table_count'];
        $state['integrity_checked'] = true;
        $state['percent'] = 100;
        $data = $this->progressiveBackupDataDirectory($id);
        if ($data !== '' && is_dir($data)) {
            $this->removeDirectory($data);
        }
        $destination = (string) ($metadata['manual_destination'] ?? '');
        if ($destination === '') {
            return $state;
        }
        // Finish the upload that belongs to this backup. An upload that already succeeded is only verified.
        $state['archive_sha256'] = (string) $verified['archive_sha256'];
        return self::finishManualDelivery(BackupStorageManager::fromWordPress()->deliverScheduled($id, $state, $destination));
    }

    /** With Drive-only storage the local archive is removed after its upload, so the verified Drive copy is the result. */
    private function recoverDeliveredBackup(string $id): ?array
    {
        $destination = ScheduledTransferQueue::captureDestination();
        if ($destination === '') {
            return null;
        }
        $result = BackupStorageManager::fromWordPress()->deliverScheduled($id, ['ok' => false, 'status' => 'failed'], $destination);
        return !empty($result['ok']) && ($result['status'] ?? '') === 'completed' && ($result['remote_status'] ?? '') === 'uploaded'
            ? self::finishManualDelivery($result) : null;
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
        if (!BackupScope::allowsTables($this->wpdb, $tables, (string) ($job['payload']['setup_restore_id'] ?? ''))) {
            return ['ok' => false, 'status' => 'failed', 'backup_id' => $backupId, 'message' => 'The database backup job is outside the current site scope.'];
        }
        $tableIndex = max(0, (int) ($job['table_index'] ?? 0));
        $rowOffset = max(0, (int) ($job['row_offset'] ?? 0));
        $rowCursor = isset($job['row_cursor']) && is_scalar($job['row_cursor']) ? (string) $job['row_cursor'] : '';
        $completeTableExport = !empty($job['complete_table_export']);
        $maxRowsPerTable = $completeTableExport || (int) ($job['max_rows_per_table'] ?? 0) <= 0
            ? 0
            : max(1, (int) ($job['max_rows_per_table'] ?? 0));
        $completeTableExport = $completeTableExport || $maxRowsPerTable === 0;
        $payload = isset($job['payload']) && is_array($job['payload']) ? $job['payload'] : [];
        // How the current table is kept consistent when it needs more than one page.
        $copy = isset($job['table_copy']) && is_array($job['table_copy']) ? $job['table_copy'] : [];
        $snapshot = '';
        $keysChecked = false;

        try {
            $this->migrateProgressivePayloadRows($backupId, $payload);
            $queriesProcessed = 0;
            while ($tableIndex < count($tables)) {
                $unbounded = $snapshot !== '' && ($copy['mode'] ?? '') === 'final';
                if (!$unbounded && (microtime(true) - $started) >= ($maxSeconds - self::PROGRESSIVE_WORK_RESERVE_SECONDS)) {
                    break;
                }

                $table = $tables[$tableIndex];
                if (!$this->validTableName($table)) {
                    $tableIndex++;
                    $rowOffset = 0;
                    $rowCursor = '';
                    $copy = [];
                    continue;
                }

                if (isset($copy['verify']) && is_array($copy['verify'])) {
                    $repeated = $this->pagesRepeatUniqueKey(
                        $backupId,
                        $tableIndex,
                        $table,
                        !empty($payload['restore_intent']),
                        $copy['verify'],
                        $started + $maxSeconds - self::PROGRESSIVE_WORK_RESERVE_SECONDS
                    );
                    $files = (int) ceil($copy['verify']['page'] / self::UNIQUE_CHECK_PAGES);
                    if ($repeated === false && $copy['verify']['rows'] !== $rowOffset) {
                        throw new \RuntimeException('The unique keys of a database backup could not be verified.');
                    }
                    if ($repeated === true) {
                        $copy = ['attempt' => (int) $copy['attempt'] + 1];
                        $this->restartTableExport($job, $payload, $tableIndex, $rowOffset, $rowCursor, $copy);
                    } elseif ($repeated === false) {
                        $copy = [];
                        $payload['tables'][$tableIndex]['truncated'] = false;
                    }
                    $verifiedTable = $tableIndex;
                    $keysChecked = true;
                    if ($repeated === false) {
                        $tableIndex++;
                        $rowOffset = 0;
                        $rowCursor = '';
                    }
                    $job['payload'] = $payload;
                    $job['table_index'] = $tableIndex;
                    $job['row_offset'] = $rowOffset;
                    $job['row_cursor'] = $rowCursor;
                    $job['table_copy'] = $copy;
                    $job['updated_at'] = gmdate('c');
                    if (!$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                        throw new \RuntimeException('Could not persist database backup progress.');
                    }
                    $this->checkpointResumableBackup($job);
                    if ($repeated === null) {
                        break;
                    }
                    // The saved job no longer needs these files.
                    for ($file = 0; $file < $files; $file++) {
                        $this->removeTemporaryFile($this->uniqueKeyPath($backupId, $verifiedTable, $file));
                    }
                    $queriesProcessed++;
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
                $cursorColumn = $this->tableNumericPrimaryKeyColumn($table);
                $keyColumns = $cursorColumn === '' ? $this->tableKeysetColumns($table) : [];
                $keyed = $cursorColumn !== '' || $keyColumns !== [];

                if ($rowOffset > 0 && $completeTableExport) {
                    if (!$keyed && $copy === [] || $keyColumns !== [] && $rowCursor === ''
                        || !$keyed && ($copy['mode'] ?? '') === 'snapshot' && $snapshot === '') {
                        // Pages already read by offset, or a snapshot that ended with its request, cannot be continued.
                        $copy = ['attempt' => 1];
                        $this->restartTableExport($job, $payload, $tableIndex, $rowOffset, $rowCursor, $copy);
                    } elseif (($copy['mode'] ?? '') === 'final' && $snapshot === '') {
                        throw $this->unstableTable($table);
                    } elseif ($copy === [] && $this->tableUniqueIndexes($table) !== []
                        || ($copy['mode'] ?? '') === 'snapshot' && $snapshot === '') {
                        $copy = ['attempt' => max(1, (int) ($copy['attempt'] ?? 1)), 'mode' => 'split'];
                    }
                }
                if ($rowOffset === 0 && $copy !== []) {
                    $mode = $this->tableCopyMode($table, (int) $copy['attempt'], $keyed);
                    if (in_array($mode, ['snapshot', 'final'], true) && $queriesProcessed > 0 && (microtime(true) - $started) > $maxSeconds / 4) {
                        // Give one consistent read the time of a whole request.
                        break;
                    }
                    foreach ($this->progressiveBackupPagePaths($backupId, $tableIndex) as $stale) {
                        $this->removeTemporaryFile($stale);
                    }
                    $copy['mode'] = $mode;
                    if ($mode === 'snapshot' || $mode === 'final') {
                        // Record the next attempt first. A request that is stopped inside a snapshot must not repeat it forever.
                        $job['table_copy'] = ['attempt' => (int) $copy['attempt'] + 1];
                        $job['payload'] = $payload;
                        $job['table_index'] = $tableIndex;
                        $job['row_offset'] = 0;
                        $job['row_cursor'] = '';
                        if (!$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                            throw new \RuntimeException('Could not persist database backup progress.');
                        }
                    }
                    if ($mode === 'final' && function_exists('set_time_limit')) {
                        // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- One table has to be read in one database snapshot.
                        @set_time_limit(300);
                    }
                    if ($mode === 'checksum') {
                        $copy['checksum'] = $this->tableChecksum($table);
                    } elseif ($mode !== 'split') {
                        $snapshot = $this->beginSnapshot();
                        if ($snapshot === '') {
                            throw new \RuntimeException('The database could not start a consistent read.');
                        }
                    }
                }

                $pageOffset = $rowOffset;
                $pageStarted = microtime(true);
                $rows = $limit > 0
                    ? $this->tableRowsPage($table, $limit, $rowOffset, $cursorColumn, $rowCursor, $keyColumns)
                    : [];
                $pageElapsed = max(0.0, microtime(true) - $pageStarted);
                $count = count($rows);
                $queriesProcessed++;
                if ($rowOffset === 0 && $copy === [] && $completeTableExport && $count === $limit
                    && (!$keyed || $this->tableUniqueIndexes($table) !== [])) {
                    // One full page cannot show a consistent table without a key order. Read it again as a guarded copy.
                    $copy = ['attempt' => 0];
                    continue;
                }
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
                    } elseif ($keyColumns !== []) {
                        $rowCursor = $this->keysetCursor($rows, $keyColumns);
                    }
                }

                if ($count < $limit || (!$completeTableExport && $rowOffset >= $maxRowsPerTable) || $limit === 0) {
                    if ($copy !== [] && !$this->tableCopyConsistent($table, $copy, $snapshot)) {
                        $this->endSnapshot($snapshot);
                        $snapshot = '';
                        $copy = ['attempt' => (int) $copy['attempt'] + 1];
                        $this->restartTableExport($job, $payload, $tableIndex, $rowOffset, $rowCursor, $copy);
                        if (!$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                            throw new \RuntimeException('Could not persist database backup progress.');
                        }
                        $this->checkpointResumableBackup($job);
                        continue;
                    }
                    $this->endSnapshot($snapshot);
                    $snapshot = '';
                    if (($copy['mode'] ?? '') === 'split' && $this->tableUniqueIndexes($table) !== []) {
                        // Save the complete copy first. The key check then continues over as many requests as it needs.
                        $copy['verify'] = [];
                    } else {
                        $copy = [];
                        $payload['tables'][$tableIndex]['truncated'] = !$completeTableExport && $rowOffset >= $maxRowsPerTable;
                        $tableIndex++;
                        $rowOffset = 0;
                        $rowCursor = '';
                    }
                }

                $job['payload'] = $payload;
                $job['table_index'] = $tableIndex;
                $job['row_offset'] = $rowOffset;
                $job['row_cursor'] = $rowCursor;
                $job['table_copy'] = $copy;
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
                // Pages of an open snapshot cannot be resumed, and its transaction must not hold locks on job options.
                if ($snapshot === '' && !$this->writeBackupJob((string) ($job['backup_id'] ?? $backupId), $job)) {
                    throw new \RuntimeException('Could not persist database backup progress.');
                }
                if ($snapshot === '') {
                    $this->checkpointResumableBackup($job);
                }

                if ($tableIndex >= count($tables)) {
                    break;
                }
                if (($copy['mode'] ?? '') === 'final' && $snapshot !== '') {
                    continue;
                }
                if ($queriesProcessed >= 100
                    || (microtime(true) - $started) >= ($maxSeconds - self::PROGRESSIVE_WORK_RESERVE_SECONDS)) {
                    break;
                }
            }
            $this->endSnapshot($snapshot);
            $snapshot = '';

            $job['payload'] = $payload;
            $job['table_index'] = $tableIndex;
            $job['row_offset'] = $rowOffset;
            $job['row_cursor'] = $rowCursor;
            $job['table_copy'] = $copy;
            $job['batches'] = (int) ($job['batches'] ?? 0) + 1;
            $job['elapsed_ms'] = $this->progressiveElapsedMilliseconds($job);
            $job['rows_per_second'] = $this->progressiveRowsPerSecond($job);
            $job['estimated_remaining_seconds'] = $this->progressiveEstimatedRemainingSeconds($job, count($tables), $tableIndex);
            $job['updated_at'] = gmdate('c');

            // Writing the archive of a large table is one step. Give it a whole request after a long key check.
            if ($tableIndex >= count($tables) && (!$keysChecked || (microtime(true) - $started) <= $maxSeconds / 4)) {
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
            $this->endSnapshot($snapshot);
            $unstable = $error->getCode() === self::UNSTABLE_TABLE;
            $pause = !$unstable && $this->isResumableStorageError($error);
            $job['status'] = $pause ? 'paused' : 'failed';
            $job['paused_reason'] = $pause ? $this->safeProgressMessage($error->getMessage()) : '';
            $job['message'] = $pause
                ? 'Database backup paused and can resume after storage becomes available.'
                : ($unstable ? $this->safeProgressMessage($error->getMessage()) : (isset($tables[$tableIndex])
                    /* translators: %s: database table name. */
                    ? sprintf(__('Database backup failed while copying table %s.', 'xerotact-shield-x-security'), $tables[$tableIndex])
                    : 'Database backup failed during batch processing.'));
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
     * Forget the pages of one table so it can be copied again from its first row.
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $payload
     * @param array<string,mixed> $copy
     */
    private function restartTableExport(array &$job, array &$payload, int $tableIndex, int &$rowOffset, string &$rowCursor, array $copy): void
    {
        $job['rows_exported'] = max(0, (int) ($job['rows_exported'] ?? 0) - (int) $payload['tables'][$tableIndex]['rows_exported']);
        $payload['tables'][$tableIndex]['rows_exported'] = 0;
        // The definition may have changed together with the rows.
        $payload['tables'][$tableIndex]['create_sql'] = $this->createSql((string) $payload['tables'][$tableIndex]['name']);
        $rowOffset = 0;
        $rowCursor = '';
        $job['payload'] = $payload;
        $job['row_offset'] = 0;
        $job['row_cursor'] = '';
        $job['table_copy'] = $copy;
    }

    /** Stable keys allow a copy over several requests. Every other table needs one snapshot or proof that it did not change. */
    private function tableCopyMode(string $table, int $attempt, bool $keyed): string
    {
        $transactional = $this->tableIsTransactional($table);
        if ($attempt > self::TABLE_COPY_ATTEMPTS || ($attempt === self::TABLE_COPY_ATTEMPTS && !$transactional)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The caller escapes messages when displaying them.
            throw $this->unstableTable($table);
        }
        if ($attempt === self::TABLE_COPY_ATTEMPTS) {
            return 'final';
        }
        if ($attempt === 0 && $transactional) {
            return 'snapshot';
        }

        return $keyed ? 'split' : 'checksum';
    }

    /** @param array<string,mixed> $copy */
    private function tableCopyConsistent(string $table, array $copy, string $snapshot): bool
    {
        switch ((string) ($copy['mode'] ?? '')) {
            case 'snapshot':
            case 'final':
                return $snapshot !== '' && $snapshot === (string) $this->wpdb->get_var('SELECT CONNECTION_ID()');
            case 'checksum':
                return (string) ($copy['checksum'] ?? '') === $this->tableChecksum($table);
            default:
                // Repeated unique keys are looked for in a separate step.
                return true;
        }
    }

    private function unstableTable(string $table): \RuntimeException
    {
        return new \RuntimeException(sprintf(
            /* translators: %s: database table name. */
            __('The database backup stopped because table %s kept changing while it was being copied. Try again when the site is quieter.', 'xerotact-shield-x-security'),
            $table
        ), self::UNSTABLE_TABLE);
    }

    private static function schemaEngine(string $sql): string
    {
        return preg_match('/\)\s*ENGINE\s*=\s*([a-z0-9_]+)\b/i', $sql, $match) ? strtoupper($match[1]) : 'UNKNOWN';
    }

    /** @return array<string,string> Source hints only. Restore checks the live engine again. */
    private function restoreEngines(array $tables): array
    {
        $engines = [];
        foreach ($tables as $table) {
            $name = (string) ($table['name'] ?? '');
            if ($this->validTableName($name)) {
                $engines[$name] = self::schemaEngine((string) ($table['create_sql'] ?? ''));
            }
        }
        return $engines;
    }

    private function tableIsTransactional(string $table): bool
    {
        $row = $this->tableStatus($table);

        return is_array($row) && strcasecmp((string) ($row['Engine'] ?? $row['engine'] ?? ''), 'InnoDB') === 0;
    }

    /** @return string The connection that owns the snapshot, or an empty string. */
    private function beginSnapshot(): string
    {
        $connection = (string) $this->wpdb->get_var('SELECT CONNECTION_ID()');
        if (!ctype_digit($connection)
            || $this->wpdb->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false
            || $this->wpdb->query('START TRANSACTION WITH CONSISTENT SNAPSHOT') === false) {
            return '';
        }

        return $connection;
    }

    private function endSnapshot(string $snapshot): void
    {
        if ($snapshot === '') {
            return;
        }
        try {
            $this->wpdb->query('COMMIT');
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('The database did not acknowledge the end of a backup read.');
        }
    }

    private function tableChecksum(string $table): string
    {
        $format = defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A';
        $row = $this->wpdb->get_row('CHECKSUM TABLE ' . $this->quoteIdentifier($table), $format);
        $checksum = is_array($row) ? ($row['Checksum'] ?? $row['checksum'] ?? null) : null;
        if ($checksum === null || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('Could not verify a database table without a usable primary key.');
        }

        return (string) $checksum;
    }

    /**
     * A row that moved between two requests can be captured twice. Such an archive could never be restored.
     * Every page is read once. Its key digests go to small files, and one share of all digests is compared at a time.
     *
     * @param array<string,mixed> $state Saved with the job, so a later request continues after the last finished step.
     * @return bool|null Null when the time is over and more work remains.
     */
    private function pagesRepeatUniqueKey(string $backupId, int $tableIndex, string $table, bool $protected, array &$state = [], ?float $until = null): ?bool
    {
        $indexes = $this->tableUniqueIndexes($table);
        $signature = hash('sha256', (string) wp_json_encode($indexes));
        if ($state === []) {
            if ($indexes === []) {
                return false;
            }
            $state = ['indexes' => $signature, 'page' => 0, 'rows' => 0, 'keys' => 0, 'share' => 0, 'checked' => 0];
        } elseif (($state['indexes'] ?? '') !== $signature) {
            // The definition changed after the copy, so the table has to be copied again.
            return true;
        }
        $paths = $this->progressiveBackupPagePaths($backupId, $tableIndex);
        while ($state['page'] < count($paths)) {
            $batch = array_slice($paths, $state['page'], self::UNIQUE_CHECK_PAGES);
            $this->writeUniqueKeyFile($backupId, $tableIndex, $batch, $indexes, $protected, $state);
            if ($until !== null && microtime(true) >= $until) {
                return null;
            }
        }
        $files = (int) ceil(count($paths) / self::UNIQUE_CHECK_PAGES);
        $shares = min(256, max(1, (int) ceil($state['keys'] / self::UNIQUE_CHECK_ROWS)));
        while ($state['share'] < $shares) {
            $first = intdiv($state['share'] * 256, $shares);
            $last = intdiv(($state['share'] + 1) * 256, $shares);
            $keys = '';
            for ($file = 0; $file < $files; $file++) {
                $keys .= $this->readUniqueKeyShare($this->uniqueKeyPath($backupId, $tableIndex, $file), $first, $last);
            }
            $count = intdiv(strlen($keys), 16);
            if ($count > 0 && count(array_flip(str_split($keys, 16))) !== $count) {
                return true;
            }
            $state['checked'] += $count;
            $state['share']++;
            if ($state['share'] < $shares && $until !== null && microtime(true) >= $until) {
                return null;
            }
        }
        if ($state['checked'] !== $state['keys']) {
            throw new \RuntimeException('The unique keys of a database backup could not be verified.');
        }

        return false;
    }

    /**
     * Store the key digests of some pages, grouped by their first byte after a table of 256 group sizes.
     *
     * @param array<int,string> $paths
     * @param array<int,array<int,array<string,mixed>>> $indexes
     * @param array<string,mixed> $state
     */
    private function writeUniqueKeyFile(string $backupId, int $tableIndex, array $paths, array $indexes, bool $protected, array &$state): void
    {
        $groups = array_fill(0, 256, '');
        $rowCount = 0;
        $secret = $this->jobSigningKey();
        foreach ($paths as $path) {
            $raw = (string) file_get_contents($path);
            if ($protected) {
                $raw = $this->revealRestoreArchivePart(rtrim($raw, "\n"), $backupId, FileStorage::logicalFilename($path));
            }
            $rows = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
            if (!is_array($rows)) {
                throw new \RuntimeException('A database backup page could not be verified.');
            }
            foreach ($rows as $row) {
                $row = $this->decodeDatabaseRow($row);
                foreach ($indexes as $index => $columns) {
                    $key = $this->uniqueKeyDigest($row, $columns);
                    if ($key !== '') {
                        $key = hash_hmac('md5', $index . '|' . $key, $secret, true);
                        $groups[ord($key[0])] .= $key;
                    }
                }
            }
            $rowCount += count($rows);
        }
        $bytes = pack('N*', ...array_map('strlen', $groups)) . implode('', $groups);
        $path = $this->uniqueKeyPath($backupId, $tableIndex, intdiv($state['page'], self::UNIQUE_CHECK_PAGES), true);
        if ($path === '' || @file_put_contents($path, $bytes, LOCK_EX) !== strlen($bytes)) {
            throw new \RuntimeException('Could not persist the unique key check of a database backup.');
        }
        $state['page'] += count($paths);
        $state['rows'] += $rowCount;
        $state['keys'] += intdiv(strlen($bytes) - 1024, 16);
    }

    private function readUniqueKeyShare(string $path, int $first, int $last): string
    {
        $handle = $path !== '' && is_file($path) ? fopen($path, 'rb') : false;
        if (is_resource($handle)) {
            try {
                $sizes = array_values((array) unpack('N*', (string) stream_get_contents($handle, 1024)));
                if (count($sizes) === 256 && (int) (fstat($handle)['size'] ?? 0) === 1024 + array_sum($sizes)) {
                    $length = (int) array_sum(array_slice($sizes, $first, $last - $first));
                    $keys = $length > 0 ? stream_get_contents($handle, $length, 1024 + (int) array_sum(array_slice($sizes, 0, $first))) : '';
                    if (is_string($keys) && strlen($keys) === $length) {
                        return $keys;
                    }
                }
            } finally {
                fclose($handle);
            }
        }

        throw new \RuntimeException('The unique keys of a database backup could not be verified.');
    }

    private function uniqueKeyPath(string $backupId, int $tableIndex, int $file, bool $forWrite = false): string
    {
        $directory = $this->progressiveBackupDataDirectory($backupId);

        return $directory === '' ? '' : $this->storage->sensitiveFile($directory . '/table-' . sprintf('%06d', $tableIndex) . '-keys-' . sprintf('%06d', $file) . '.bin', $forWrite);
    }

    /** @param array<int,array<string,mixed>> $columns @return string Empty when a NULL value exempts the row. */
    private function uniqueKeyDigest(array $row, array $columns): string
    {
        $values = [];
        foreach ($columns as $column) {
            $value = $row[$column['name']] ?? null;
            if ($value === null) {
                return '';
            }
            $value = (string) $value;
            if ($column['length'] > 0) {
                // Prefix lengths count characters for text columns and bytes for binary columns.
                $value = $column['text'] && preg_match('/^.{0,' . min(65535, $column['length']) . '}/us', $value, $match) === 1
                    ? $match[0]
                    : substr($value, 0, $column['length']);
            }
            // Only plain letters are folded. A missed exotic match is safer than rejecting a valid backup.
            $value = $column['fold'] ? strtr($value, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz') : $value;
            $values[] = strlen($value) . ':' . $value;
        }

        return md5(implode('|', $values), true);
    }

    /** @return array<int,array<int,array<string,mixed>>> Unique indexes besides the primary key. */
    private function tableUniqueIndexes(string $table): array
    {
        if (isset($this->uniqueIndexes[$table])) {
            return $this->uniqueIndexes[$table];
        }
        $rows = $this->wpdb->get_results(
            'SHOW KEYS FROM ' . $this->quoteIdentifier($table) . " WHERE Non_unique = 0 AND Key_name <> 'PRIMARY'",
            defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A'
        );
        if (!is_array($rows) || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('Could not read the unique keys of a database table.');
        }
        $collations = [];
        foreach ($rows ? $this->columnMetadata($table) : [] as $column) {
            $collations[(string) $column['Field']] = (string) ($column['Collation'] ?? '');
        }
        $indexes = [];
        $skip = [];
        foreach ($rows as $row) {
            $index = (string) ($row['Key_name'] ?? '');
            $name = (string) ($row['Column_name'] ?? '');
            if ($index === '' || $index === 'PRIMARY' || !isset($collations[$name])) {
                $skip[$index] = true;
                continue;
            }
            $indexes[$index][(int) ($row['Seq_in_index'] ?? 0)] = [
                'name' => $name,
                'length' => (int) ($row['Sub_part'] ?? 0),
                'text' => $collations[$name] !== '',
                'fold' => substr($collations[$name], -3) === '_ci',
            ];
        }

        return $this->uniqueIndexes[$table] = array_values(array_diff_key($indexes, $skip));
    }

    /**
     * Primary key columns whose exported value can be used to continue after the last row.
     *
     * @return array<string,string> Column name => number, text, binary or date. Empty when any part is unsuitable.
     */
    private function tableKeysetColumns(string $table): array
    {
        if (isset($this->keysetColumns[$table])) {
            return $this->keysetColumns[$table];
        }
        $primary = $this->tablePrimaryKeyColumns($table);
        $types = [];
        foreach ($primary ? $this->columnMetadata($table) : [] as $column) {
            $types[(string) ($column['Field'] ?? '')] = strtolower((string) ($column['Type'] ?? ''));
        }
        $keys = [];
        foreach ($primary as $name) {
            $type = $types[$name] ?? '';
            if (preg_match('/^(?:tinyint|smallint|mediumint|int|bigint|decimal|year)\b/', $type) === 1) {
                $keys[$name] = 'number';
            } elseif (preg_match('/^(?:date|datetime|time)\b/', $type) === 1) {
                $keys[$name] = 'date';
            } elseif (preg_match('/^(?:var)?binary\b|^(?:tiny|medium|long)?blob\b/', $type) === 1) {
                $keys[$name] = 'binary';
            } elseif (preg_match('/^(?:var)?char\b|^(?:tiny|medium|long)?text\b/', $type) === 1 && $this->connectionCharset() !== '') {
                $keys[$name] = 'text';
            } else {
                // ENUM, SET, FLOAT, BIT and TIMESTAMP do not compare the way they are exported.
                $keys = [];
                break;
            }
        }

        return $this->keysetColumns[$table] = $keys;
    }

    private function connectionCharset(): string
    {
        $charset = (string) ($this->wpdb->charset ?? '');

        return preg_match('/^[A-Za-z0-9_]+$/D', $charset) === 1 ? $charset : '';
    }

    /** @param array<string,string> $keyColumns */
    private function keysetCursor(array $rows, array $keyColumns): string
    {
        $last = $this->decodeDatabaseRow((array) end($rows));
        $values = [];
        foreach ($keyColumns as $name => $kind) {
            if (!isset($last[$name]) || !is_scalar($last[$name])
                || ($kind === 'number' && preg_match('/^-?[0-9]+(?:\.[0-9]+)?$/D', (string) $last[$name]) !== 1)) {
                throw new \RuntimeException('A primary-key cursor could not be checkpointed.');
            }
            $values[] = bin2hex((string) $last[$name]);
        }

        return (string) wp_json_encode($values);
    }

    /**
     * Continue after a complete key tuple. Text literals stay hexadecimal, so the column's own collation decides the order.
     *
     * @param array<string,string> $keyColumns
     */
    private function prepareTableRowsTupleQuery(string $table, array $keyColumns, string $cursor, int $limit): string
    {
        $values = \ShieldX\Support\Json::decodeArrayRaw($cursor, 0);
        $select = $this->exportSelect($table);
        if ($select === '' || !is_array($values) || count($values) !== count($keyColumns)) {
            return '';
        }
        $equal = [];
        $after = [];
        $order = [];
        foreach (array_map('strval', array_keys($keyColumns)) as $position => $name) {
            $hex = $values[$position] ?? null;
            if (!is_string($hex) || preg_match('/^(?:[0-9a-f]{2})*$/D', $hex) !== 1) {
                return '';
            }
            $kind = $keyColumns[$name];
            $value = (string) hex2bin($hex);
            if ($kind === 'number') {
                if (preg_match('/^-?[0-9]+(?:\.[0-9]+)?$/D', $value) !== 1) {
                    return '';
                }
                $literal = $value;
            } elseif ($kind === 'date') {
                if (preg_match('/^[0-9 :.\-]+$/D', $value) !== 1) {
                    return '';
                }
                $literal = "'" . $value . "'";
            } else {
                $literal = ($kind === 'text' ? '_' . $this->connectionCharset() . ' ' : '') . "X'" . $hex . "'";
            }
            $column = $this->quoteIdentifier($name);
            $order[] = $column;
            $after[] = '(' . implode(' AND ', array_merge($equal, [$column . ' > ' . $literal])) . ')';
            $equal[] = $column . ' = ' . $literal;
        }

        return $select . ' WHERE ' . implode(' OR ', $after) . ' ORDER BY ' . implode(', ', $order) . ' LIMIT ' . max(1, $limit);
    }

    /**
     * Resume a database worker paused by storage pressure or an unavailable
     * archive provider. Completed page checkpoints remain immutable.
     *
     * @return array<string,mixed>
     */
    public function resumeProgressiveBackup(string $backupId): array
    {
        $lock = $this->openCaptureLock($backupId);
        if ($lock === null) {
            // The worker that holds the job already continues it.
            return $this->publicProgressiveBackupState($this->readBackupJob($backupId) + ['backup_id' => $backupId]);
        }
        try {
            return $this->resumeProgressiveBackupLocked($backupId);
        } finally {
            if (is_resource($lock)) {
                $this->closeCaptureLock($lock, $backupId, false);
            }
        }
    }

    private function resumeProgressiveBackupLocked(string $backupId): array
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
        if (!BackupScope::currentUserAllowed() && !(function_exists('wp_doing_cron') && wp_doing_cron())) {
            return [];
        }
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
                'restore_engines' => (array) ($metadata['restore_engines'] ?? []),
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
        $cutoff = self::backupCleanupCutoff($beforeDate);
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

        $points = new RestorePointManager($this->storage, $this);
        return $points->withRecoveryIdle(function () use ($points, $beforeDate, $cutoff, $files): array {
            return $this->deleteConfirmedUnderInventoryLock($points, $beforeDate, $cutoff, $files);
        });
    }

    private function deleteConfirmedUnderInventoryLock(RestorePointManager $points, string $beforeDate, int $cutoff, array $files): array
    {
        $archiveLock = $this->openCleanupLock(LOCK_EX);
        if (!is_resource($archiveLock)) {
            return ['ok' => false, 'message' => __('Database backup storage is busy or read-only. Try cleanup again when restores have finished.', 'xerotact-shield-x-security')];
        }
        try {
            $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
            return $pins->withExclusiveLock(function (ArchivePinRegistry $registry) use ($points, $beforeDate, $cutoff, $files): array {
                $protected = $this->restorePointReferences($points) + array_fill_keys($registry->pinnedArchiveIds(), true);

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

    /** Caller holds the restore inventory lock. A manifest glob could omit inaccessible directories. */
    private function restorePointReferences(RestorePointManager $points): array
    {
        $entries = @scandir($points->restoreDirectory());
        if ($entries === false) {
            throw new \RuntimeException('Restore points could not be listed.');
        }
        $references = [];
        foreach ($entries as $id) {
            if (strpos($id, 'restore-') !== 0) {
                continue;
            }
            $reference = $points->databaseArchiveReferenceForInventory($id);
            if ($reference !== '') {
                $references[$reference] = true;
            }
        }
        return $references;
    }

    /** A standalone upload has no restore-chain inventory of its own. */
    public function retireUploadedArchive(string $path, string $sha256 = '', string $md5 = ''): bool
    {
        $points = new RestorePointManager($this->storage, $this);
        try {
            $result = $points->withRecoveryIdle(function () use ($points, $path, $sha256, $md5): array {
                $id = pathinfo(FileStorage::logicalFilename($path), PATHINFO_FILENAME);
                if (isset($this->restorePointReferences($points)[$id])) {
                    return ['ok' => false];
                }
                return ['ok' => $this->retireUnreferencedArchiveUnderInventoryLock($path, $sha256, $md5)];
            });
            return !empty($result['ok']);
        } catch (\Throwable $error) {
            return false;
        }
    }

    /** Caller has verified all local references under the exclusive restore inventory lock. */
    public function retireUnreferencedArchiveUnderInventoryLock(string $path, string $sha256, string $md5): bool
    {
        if (!preg_match('/^(db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32})\.(zip|json)$/D', FileStorage::logicalFilename($path), $match)) {
            return false;
        }
        $lock = $this->openCleanupLock(LOCK_EX);
        if (!is_resource($lock)) {
            return false;
        }
        try {
            $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
            return $pins->withExclusiveLock(function (ArchivePinRegistry $registry) use ($match, $path, $sha256, $md5): bool {
                $root = realpath($this->backupDirectory());
                if (!$root || is_link($path) || realpath(dirname($path)) !== $root || !is_file($path)
                    || in_array($match[1], $registry->pinnedArchiveIds(), true)
                    || TargetedFileRetention::overlapsProtectedStorage($this->storage, $path)
                    || ($sha256 !== '' && !hash_equals($sha256, (string) hash_file('sha256', $path)))
                    || ($md5 !== '' && !hash_equals($md5, (string) md5_file($path)))) {
                    return false;
                }
                return $this->deleteFileInsideRoot($path, $root);
            });
        } catch (\Throwable $error) {
            return false;
        } finally {
            fclose($lock);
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
                && array_diff($tables, array_column($this->configuredTables($manifest['tables']), 'name')) === [];
            if ($manifest['retention_candidate']) {
                foreach ($manifest['tables'] as $table) {
                    if (!empty($table['truncated']) || !isset($table['rows_exported'], $table['create_sql'])) {
                        $manifest['retention_candidate'] = false;
                        break;
                    }
                }
                if ($manifest['retention_candidate']) {
                    $manifest['retention_candidate'] = $this->archiveRowsValid(
                        $manifest, $manifest['tables'], $format === 'shieldx-db-json-v2' ? $zip : null
                    );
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
        $cutoff = self::backupCleanupCutoff($beforeDate);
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

        $checkpoint = $this->scheduledCheckpoint();
        if ($checkpoint === null) {
            return ['ok' => false, 'message' => __('Scheduled database backup progress could not be verified.', 'xerotact-shield-x-security')];
        }
        if (ScheduledTransferQueue::unreadable(ScheduledBackupRunner::HOOK) || ScheduledTransferQueue::unreadable(ScheduledRestorePointRunner::HOOK)) {
            return ['ok' => false, 'message' => __('Cleanup paused because the upload queue needs repair.', 'xerotact-shield-x-security')];
        }
        $pending = ScheduledTransferQueue::pending(ScheduledBackupRunner::HOOK);
        foreach (ScheduledTransferQueue::pending(ScheduledRestorePointRunner::HOOK) as $item) {
            $pending[$item['database_backup_id'] ?? ''] = true;
        }
        $active = $checkpoint ?: get_option(ScheduledBackupRunner::PROGRESS_OPTION, []);
        $pending[$active['backup_id'] ?? ''] = true;

        $processedBackups = [];
        foreach ($files as $file) {
            $backup = $this->backupInfoFromFilename($file);
            if (!is_array($backup)) {
                continue;
            }

            $backupId = (string) ($backup['backup_id'] ?? '');
            if (isset($processedBackups[$backupId]) || isset($pending[$backupId])) {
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
            BackupIntegrity::retired('database', $backupId);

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
            if ($backupExists || $backupId === '' || isset($pending[$backupId])
                || strtotime((string) $backup['created_at']) >= $cutoff) {
                // Only orphan metadata can be removed in this pass.
                continue;
            }

            $remoteIds = $remoteIds ?? (new BackupStorageManager($this->storage))->catalogDatabaseReferences();
            if (isset($remoteIds[$backupId]) || isset($remoteIds['*'])) {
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
        $local = $path !== '' ? $this->readVerifiedLocalBackup($path, $backupId) : null;
        if (!$allowRemoteDownload || ($local && $this->archivePagesIntact($path, $local))) {
            return $local;
        }
        unset($local);
        if (!BackupStorageManager::fromWordPress()->ensureDatabaseBackupLocal($backupId)) {
            return null;
        }
        $path = $this->existingBackupPath($backupId);
        return $path === '' ? null : $this->readVerifiedLocalBackup($path, $backupId);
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

        if (($decoded['backup_id'] ?? '') !== $backupId
            || !$this->verifyPayloadSignature($decoded, $contents) || !$this->archiveTablesAllowed($decoded)) {
            return null;
        }

        $decoded['_path'] = $path;

        return $this->configuredArchive($decoded);
    }

    /** Bind the ZIP and its signed manifest. A parts download can rebuild the ZIP
     * with different compression or timestamps while preserving every entry. */
    public function siteArchiveIdentity(string $path, string $id): array
    {
        if (is_link($path) || !is_file($path) || !is_readable($path) || !class_exists('ZipArchive')) {
            return [];
        }
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::CHECKCONS) !== true) {
            return [];
        }
        try {
            $stream = $zip->getStream($id . '.json');
            if (!$stream) {
                return [];
            }
            try {
                $context = hash_init('sha256');
                $bytes = hash_update_stream($context, $stream, BackupZip::MAX_DATABASE_PAYLOAD_BYTES + 1);
                if ($bytes < 1 || $bytes > BackupZip::MAX_DATABASE_PAYLOAD_BYTES || !feof($stream)) {
                    return [];
                }
                $digest = hash_file('sha256', $path);
                return $digest ? ['archive_sha256' => $digest, 'manifest_sha256' => hash_final($context)] : [];
            } finally {
                fclose($stream);
            }
        } finally {
            $zip->close();
        }
    }

    /** Called only with a database reference from an authenticated site manifest. */
    public function verifiedSiteArchive(string $path, array $reference, bool $forRestore = false): ?array
    {
        $id = (string) ($reference['backup_id'] ?? '');
        if (empty($reference['ok']) || !preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)) {
            return null;
        }
        $identity = $this->siteArchiveIdentity($path, $id);
        if (!$identity || (isset($reference['manifest_sha256'])
            && !hash_equals((string) $reference['manifest_sha256'], $identity['manifest_sha256']))) {
            return null;
        }
        $exact = hash_equals((string) ($reference['archive_sha256'] ?? ''), $identity['archive_sha256']);
        if ($exact && (!$forRestore || !empty($reference['integrity_checked'])) && !BackupScope::multisite()
            && !empty($reference['table_count']) && isset($reference['rows_exported'])) {
            return $identity + $reference;
        }

        // Legacy and repacked archives need the signed payload. Verify one
        // page at a time instead of assembling an entire multipart database.
        $payload = $this->readVerifiedLocalBackup($path, $id);
        if (!$payload || ($payload['backup_id'] ?? '') !== $id || !empty($payload['setup_restore_id'])
            || !empty($payload['restore_intent']) || empty($payload['tables'])
            || ($payload['row_export_mode'] ?? 'complete') !== 'complete') {
            return null;
        }
        if (($payload['format'] ?? '') === 'shieldx-db-json-v2') {
            $zip = new \ZipArchive();
            if ($zip->open($path, \ZipArchive::CHECKCONS) !== true) {
                return null;
            }
            try {
                if (!$this->archiveRowsValid($payload, $payload['tables'], $zip)) {
                    return null;
                }
            } finally {
                $zip->close();
            }
        } elseif (($payload['format'] ?? '') !== 'shieldx-db-json-v1' || (!$exact && isset($reference['archive_sha256']))
            || !$this->archiveRowsValid($payload, $payload['tables'], null)) {
            return null;
        }
        if ($forRestore) {
            try {
                $keys = $this->foreignKeys($this->restoreTableNames($payload['tables']), false);
                if ($keys) {
                    $this->verifyCapturedKeys($payload, $keys);
                }
            } catch (\Throwable $error) {
                return null;
            }
        }
        return $identity + [
            'backup_id' => $id, 'table_count' => count($payload['tables']),
            'rows_exported' => (int) ($payload['rows_exported'] ?? 0),
            'row_export_mode' => 'complete', 'created_at' => (string) ($payload['created_at'] ?? ''),
            'warning_count' => (int) ($payload['warning_count'] ?? 0),
            'warning_details' => (array) ($payload['warning_details'] ?? []),
            'restore_engines' => (array) ($payload['restore_engines'] ?? []),
        ];
    }

    /**
     * Return the bounded sidecar metadata needed to start an isolated restore.
     *
     * Signed references from checked captures use a streaming hash. Older or
     * repacked archives require row verification before they can be offered.
     *
     * @return array<string,mixed>|null
     */
    public function restorePackageMetadata(string $backupId, bool $allowRemoteDownload = true, bool $allowLegacyCompleteSidecar = false, string $archivePinOwner = '', array $reference = []): ?array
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

        if ($reference !== []) {
            if (($reference['backup_id'] ?? '') !== $backupId) {
                return null;
            }
            $metadata = $this->verifiedSiteArchive($path, $reference, true);
            if ($metadata && !$this->readBackupMetadata($path)) {
                $this->writeBackupMetadata($path, $metadata);
            }
        } else {
            if (BackupScope::multisite() && $this->readVerifiedLocalBackup($path, $backupId) === null) {
                return null;
            }
            $metadata = $this->readBackupMetadata($path);
        }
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

        $hash = $reference !== [] ? $metadata['archive_sha256'] : hash_file('sha256', $path);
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
     * @return array<string,mixed>
     */
    public function startRestoreFromBackupPage(string $backupId, int $userId): array
    {
        if (!RestorePointSettings::fromWordPress()->enabled()) {
            return $this->restoreWithoutLocalCopy($backupId) + ['automatic_backup_disabled' => true];
        }
        $download = '';
        try {
            $wasLocal = $this->existingBackupPath($backupId) !== '';
            $backup = $this->backupById($backupId);
            if (!is_array($backup) || !empty($backup['setup_restore_id'])) {
                throw new \RuntimeException('The database backup was not found or cannot be restored from Backup.');
            }
            $this->otherSiteUndo = [];
            if (!empty($backup['restore_intent'])) {
                $undo = [];
                $this->allowOtherSiteUndo($backup);
                $names = $this->restoreTableNames((array) ($backup['tables'] ?? []));
                try {
                    // A saved table that was deleted since then has no rows to compare. Restore this copy like any other backup.
                    $undo = $this->missingRestoreTables($names) === [] ? $this->restore($backupId) : ['changed_tables' => $names];
                } finally {
                    if (!$wasLocal && !empty($backup['restore_intent']['drive_required']) && empty($undo['changed_tables'])) {
                        BackupStorageManager::fromWordPress()->retirePreparedDatabaseRestoreBackup($backup['_path']);
                    }
                }
                if (empty($undo['changed_tables'])) {
                    return $undo;
                }
                // The site was used after the restore. Save its current tables first, as for any other restore.
                $download = !$wasLocal && !empty($backup['restore_intent']['drive_required']) ? $backup['_path'] : '';
            } elseif (!$wasLocal) {
                $download = $backup['_path'];
            }
            $tables = $this->tablesForRestore((array) ($backup['tables'] ?? []), null);
            if ($tables === [] || $this->truncatedTableNames($tables) !== []) {
                throw new \RuntimeException('The database backup does not contain a complete set of matching WordPress tables.');
            }
            if ($userId <= 0) {
                throw new \RuntimeException('The database restore preparation has no authorized administrator.');
            }
            if (!$this->restoreTablesTransactional($tables, true, $blocked)) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Escaped by the admin notice.
                throw new \RuntimeException($this->engineRefusal($blocked));
            }
            $driveRequired = BackupStorageManager::requiredNativeUpdateStorage() !== null;
            $started = $this->startRestoreTableBackup($backup, $tables, $userId, $driveRequired, $download !== '');
            if ($download !== '' && ($started['status'] ?? '') !== 'running') {
                BackupStorageManager::fromWordPress()->retireDownloadedDatabaseBackup($download);
            }
            return $started;
        } catch (\Throwable $error) {
            if ($download !== '') {
                BackupStorageManager::fromWordPress()->retireDownloadedDatabaseBackup($download);
            }
            return ['ok' => false, 'backup_id' => $backupId, 'message' => $error->getMessage()];
        }
    }

    /** Restore directly. A copy that this call downloaded goes away again when backups are kept only on Google Drive. */
    public function restoreWithoutLocalCopy(string $backupId): array
    {
        $wasLocal = $this->existingBackupPath($backupId) !== '';
        $result = $this->restore($backupId);
        $path = $wasLocal || !empty($result['commit_uncertain']) ? '' : $this->existingBackupPath($backupId);
        if ($path !== '') {
            BackupStorageManager::fromWordPress()->retireDownloadedDatabaseBackup($path);
        }

        return $result;
    }

    /** The safety copy failed, so its restore can no longer start. */
    private function retireSourceOfFailedCapture(array $job): void
    {
        $intent = (array) ($job['payload']['restore_intent'] ?? []);
        $path = empty($intent['source_downloaded']) ? '' : $this->existingBackupPath((string) ($intent['source'] ?? ''));
        if ($path !== '') {
            BackupStorageManager::fromWordPress()->retireDownloadedDatabaseBackup($path);
        }
    }

    /** Return null when the ID is not a completed pre-restore capture. */
    public function finishRestoreFromBackupPage(string $backupId, int $userId): ?array
    {
        $jobType = 'database_restore_apply';
        $recorded = $this->resumableJobs->read($jobType, $backupId);
        if (($recorded['status'] ?? '') === 'completed' && ($recorded['user_id'] ?? null) === $userId) {
            return ['ok' => true, 'pre_change_backup_id' => $backupId, 'backup_id' => $recorded['source_backup'],
                'late_backup' => !empty($recorded['late_backup']), 'notice' => (string) ($recorded['restore_notice'] ?? '')];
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
        $download = '';
        try {
            $saved = $this->backupById($backupId, false);
            $intent = $saved['restore_intent'] ?? [];
            if ((int) ($intent['authorized_user'] ?? 0) !== $userId || $userId <= 0) {
                return $failure;
            }
            $lockPath = $this->backupJobDirectory() . '/' . $backupId . '.apply.lock';
            $lock = is_link($lockPath) ? null : @fopen($lockPath, 'c+b');
            if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
                return ['ok' => false, 'status' => 'running', 'backup_id' => $backupId, 'restore_busy' => true,
                    'message' => 'The prepared database restore is running in another request.'];
            }
            $state = $this->resumableJobs->read($jobType, $backupId);
            $sourceId = (string) ($intent['source'] ?? '');
            if (($state['status'] ?? '') === 'completed') {
                return ['ok' => true, 'pre_change_backup_id' => $backupId, 'backup_id' => $sourceId,
                    'late_backup' => !empty($state['late_backup']), 'notice' => (string) ($state['restore_notice'] ?? '')];
            }
            if (($state['status'] ?? '') === 'failed') {
                $failure['message'] = (string) ($state['last_error'] ?? $failure['message']);
                return $failure;
            }
            $source = $this->backupById($sourceId, false);
            if ($source === null) {
                return $failure;
            }
            // Remove only a copy that this undo downloaded. A copy that was already here may be the last one.
            $download = !empty($intent['source_downloaded']) ? $source['_path'] : '';
            // The first step included a table of another site only after its check, so the signed scope names it.
            $written = (array) ($source['restore_intent']['tables'] ?? []);
            $this->otherSiteUndo = array_map('is_array', array_intersect_key($written, (array) ($intent['tables'] ?? [])))
                + array_fill_keys(array_keys($written), false);
            $tables = $this->tablesForRestore((array) ($source['tables'] ?? []), null);
            $siteNotes = $this->siteNotes;
            $saved = $this->verifiedPreChangeDatabaseArchive($backupId, $source, $tables);
            foreach ($tables as $table) {
                // The other site stayed open. The new copy must still show exactly the rows of the restore that is undone.
                if (in_array($table['name'], $siteNotes['undone'], true)
                    && !hash_equals((string) $written[$table['name']]['sha256'], $this->savedRestoreScope($saved, [$table])[$table['name']]['sha256'])) {
                    /* translators: %s: database table name. */
                    $failure['message'] = sprintf(__('Table %s of another WordPress site changed while the restore was prepared. No tables were changed. Start the restore again.', 'xerotact-shield-x-security'), (string) $table['name']);
                    return $failure;
                }
            }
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
                        // The site is closed meanwhile, so take several short steps in each request.
                        $until = microtime(true) + self::RESTORE_UPLOAD_SECONDS;
                        do {
                            if ($state['phase'] === 'upload' && !$this->resumableJobs->checkpoint($jobType, $backupId, ['phase' => 'probe'])) {
                                return $failure;
                            }
                            $retries = (int) ($state['retry_count'] ?? 0);
                            $next = $remote->advancePreparedDatabaseRestoreUpload($saved, $state);
                            if (!$this->resumableJobs->checkpoint($jobType, $backupId, $next)) {
                                return $failure;
                            }
                            $state = array_replace($state, $next);
                            // Leave a pause before Google Drive is asked again after an error.
                        } while ($state['phase'] !== 'apply_ready' && (int) ($state['retry_count'] ?? 0) <= $retries && microtime(true) < $until);
                        $messages = [
                            'digest' => __('Checking the local database backup before uploading.', 'xerotact-shield-x-security'),
                            'verify_remote' => __('Verifying the uploaded Google Drive database backup.', 'xerotact-shield-x-security'),
                            'apply_ready' => __('Google Drive backup verified. Checking the live tables before restoring.', 'xerotact-shield-x-security'),
                        ];
                        $message = $messages[$state['phase']] ?? __('Uploading the pre-restore database backup to Google Drive.', 'xerotact-shield-x-security');
                        return ['ok' => true, 'status' => 'running', 'type' => 'database_backup', 'backup_id' => $backupId,
                            'prepare_restore_apply' => true, 'message' => $message, 'scope_label' => $message,
                            'backup_phase' => $state['phase'], 'drive_backup_required' => true, 'table_count' => count($tables),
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
            // Edits made while the site was open are never replaced. A repeated step may belong to an old, already applied restore.
            $closed = !$retry && DatabaseRestoreMaintenance::active($backupId);
            for ($attempt = 0; $closed && $attempt < 2 && !empty($result['changed_tables'])
                && array_intersect($result['changed_tables'], $siteNotes['undone']) === []; $attempt++) {
                // The site was closed, so only plugins loaded by the restore steps wrote here. Save those tables again first.
                try {
                    $saved['locked_scope'] = array_replace(
                        $saved['locked_scope'] ?? $this->savedRestoreScope($saved, $tables),
                        $this->captureLateRestoreTables($source, $tables, (array) $result['changed_tables'])
                    );
                    if (!DatabaseRestoreMaintenance::active($backupId)) {
                        // This copy may already contain a visitor's edit. Refuse, and keep that edit live.
                        break;
                    }
                } catch (\Throwable $error) {
                    break;
                }
                // Record it first: a lost response must not lose this notice.
                $this->resumableJobs->checkpoint($jobType, $backupId, ['late_backup' => true]);
                $result = $this->restoreWithTableGuard($source, $tables, $saved, false);
                $result['late_backup'] = true;
            }
            if (!empty($state['late_backup'])) {
                $result['late_backup'] = true;
            }
            if (!empty($result['ok'])) {
                // The site was used since an earlier restore created these tables, so they stay.
                $kept = array_values(array_diff((array) ($source['restore_intent']['missing'] ?? []), $this->missingRestoreTables((array) ($source['restore_intent']['missing'] ?? []), false)));
                $result = $this->withRestoreNotice($result, $siteNotes, $kept);
                if (($result['notice'] ?? '') !== '') {
                    $this->resumableJobs->checkpoint($jobType, $backupId, ['restore_notice' => $result['notice']]);
                }
                if ($this->resumableJobs->complete($jobType, $backupId) && $driveRequired) {
                    // Release our reader before requesting exclusive retirement. Keep the apply lock.
                    fclose($archiveLock);
                    BackupStorageManager::fromWordPress()->retirePreparedDatabaseRestoreBackup($path);
                }
            } else {
                // An ambiguous commit is reconciled from exact table states on retry.
                if (empty($result['commit_uncertain'])) {
                    $this->resumableJobs->fail($jobType, $backupId, (string) ($result['message'] ?? $failure['message']));
                }
            }
            if ($download !== '' && empty($result['commit_uncertain'])) {
                if (is_resource($archiveLock)) {
                    fclose($archiveLock);
                }
                BackupStorageManager::fromWordPress()->retireDownloadedDatabaseBackup($download);
            }
            $result['pre_change_backup_id'] = $backupId;
            return $result;
        } catch (\Throwable $error) {
            $state = $this->resumableJobs->read($jobType, $backupId);
            if ($state !== null && ($state['phase'] ?? '') !== 'applying' && ($state['user_id'] ?? null) === $userId) {
                $this->resumableJobs->fail($jobType, $backupId, 'The required database backup could not be uploaded or verified. The restore did not start.');
                $failure['message'] = 'The required database backup could not be uploaded or verified. The restore did not start.';
                if ($download !== '') {
                    if (is_resource($archiveLock)) {
                        fclose($archiveLock);
                    }
                    BackupStorageManager::fromWordPress()->retireDownloadedDatabaseBackup($download);
                }
            }
            return $failure;
        } finally {
            if (is_resource($lock)) {
                fclose($lock);
            }
            if (is_resource($archiveLock)) {
                fclose($archiveLock);
            }
        }
    }

    public function restore(string $backupId, ?array $selectedTables = null, bool $allowTruncated = false, bool $allowRemoteDownload = true): array
    {
        $maintenanceLock = CleanupVault::reserve($this->storage);
        if (!$maintenanceLock) {
            return ['ok' => false, 'status' => 'failed', 'message' => 'Database maintenance is busy. Retry after the current operation.'];
        }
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

        $this->allowOtherSiteUndo($backup);
        $tables = $this->tablesForRestore((array) ($backup['tables'] ?? []), $selectedTables);
        $siteNotes = $this->siteNotes;
        $otherSiteTables = array_merge($siteNotes['other'], $siteNotes['changed']);
        if ($tables === [] && $otherSiteTables !== []) {
            return [
                'ok' => false, 'backup_id' => $backupId, 'skipped' => true, 'other_site_tables' => $otherSiteTables,
                'message' => implode(' ', $this->otherSiteNotices($siteNotes)) . ' ' . __('No tables were changed.', 'xerotact-shield-x-security'),
            ];
        }
        if ($selectedTables !== null && $tables === []) {
            return [
                'ok' => false, 'backup_id' => $backupId, 'skipped' => true,
                'message' => 'Select one or more tables available in this backup. No tables were changed.',
            ];
        }
        $expected = null;
        try {
            if (!empty($backup['restore_intent'])) {
                $expected = $this->restoreIntentScope($backup, $tables);
                if ($selectedTables === null) {
                    // The restore that this backup undoes had to create these tables.
                    $expected['remove'] = array_intersect_key(
                        (array) ($backup['restore_intent']['tables'] ?? []),
                        array_fill_keys(array_map('strval', (array) ($backup['restore_intent']['missing'] ?? [])), true)
                    );
                }
            }
        } catch (\Throwable $error) {
            return ['ok' => false, 'backup_id' => $backupId, 'message' => $error->getMessage()];
        }
        $result = $expected === null
            ? $this->withLiveRunState($tables, function () use ($backup, $backupId, $tables, $allowTruncated): array {
                return $this->restoreValidatedBackup($backup, $backupId, $tables, $allowTruncated);
            })
            : $this->restoreWithTableGuard($backup, $tables, $expected);
        if (!empty($result['ok']) && $selectedTables !== null) {
            $result['tables_skipped'] = count((array) ($backup['tables'] ?? [])) - count($tables);
        }
        return $this->withRestoreNotice($result, $siteNotes, (array) ($result['kept_tables'] ?? []));
    }

    /**
     * Name what a finished restore left alone. The restored row and table counts never include these tables.
     *
     * @param array<string,mixed> $result
     * @param array{other:array<int,string>,changed:array<int,string>,undone:array<int,string>,unclear:array<int,string>} $siteNotes
     * @param array<int,string> $kept
     * @return array<string,mixed>
     */
    private function withRestoreNotice(array $result, array $siteNotes, array $kept): array
    {
        if (empty($result['ok'])) {
            return $result;
        }
        $notices = $this->otherSiteNotices($siteNotes);
        $skipped = array_merge($siteNotes['other'], $siteNotes['changed']);
        if ($skipped !== []) {
            $result['other_site_tables'] = $skipped;
        }
        if ($siteNotes['undone'] !== []) {
            $result['other_site_restored'] = $siteNotes['undone'];
        }
        if ($siteNotes['unclear'] !== []) {
            $result['unclear_tables'] = $siteNotes['unclear'];
        }
        if ($kept !== []) {
            $notices[] = sprintf(
                /* translators: %s: comma-separated database table names. */
                __('These tables were created by the earlier restore. SHIELD-X could not remove them safely, so they were kept: %s.', 'xerotact-shield-x-security'),
                self::tableNameList($kept)
            );
        }
        if ($notices !== []) {
            $result['notice'] = implode(' ', $notices);
        }

        return $result;
    }

    /**
     * @param array{other:array<int,string>,changed:array<int,string>,undone:array<int,string>,unclear:array<int,string>} $siteNotes
     * @return array<int,string>
     */
    private function otherSiteNotices(array $siteNotes): array
    {
        $texts = [
            /* translators: %s: comma-separated database table names. */
            'other' => __('Not restored, because these tables belong to another WordPress site in the same database: %s.', 'xerotact-shield-x-security'),
            /* translators: %s: comma-separated database table names. */
            'changed' => __('These tables belong to another WordPress site in the same database. They changed after the earlier restore, or depend on a table that changed, so they were not put back: %s.', 'xerotact-shield-x-security'),
            /* translators: %s: comma-separated database table names. */
            'undone' => __('The earlier restore had also replaced these tables of another WordPress site in the same database. They were put back too: %s.', 'xerotact-shield-x-security'),
            /* translators: %s: comma-separated database table names. */
            'unclear' => __('These tables were restored too, but they can also belong to another WordPress site in the same database. Check that site: %s.', 'xerotact-shield-x-security'),
        ];
        $notices = [];
        foreach ($texts as $key => $text) {
            if ($siteNotes[$key] !== []) {
                $notices[] = sprintf($text, self::tableNameList($siteNotes[$key]));
            }
        }

        return $notices;
    }

    /** @param array<int,string> $tables */
    private static function tableNameList(array $tables): string
    {
        return implode(', ', array_slice($tables, 0, 40)) . (count($tables) > 40 ? ', …' : '');
    }

    /** Capture exactly the existing base tables that a verified restore would replace. */
    private function startRestoreTableBackup(array $backup, array $tables, int $userId, bool $driveRequired, bool $sourceDownloaded = false): array
    {
        $names = array_column($tables, 'name');
        $repeated = array_diff_assoc($names, array_unique($names));
        if ($repeated !== []) {
            $error = $this->unclearRestoreTable((string) reset($repeated));
            throw $error;
        }
        if (!BackupScope::allowsTables($this->wpdb, $names)) {
            throw new \RuntimeException('The requested database tables are outside the current site scope.');
        }
        $missing = $this->missingRestoreTables($names);
        $existing = array_values(array_filter($tables, static function (array $table) use ($missing): bool {
            return !in_array($table['name'], $missing, true);
        }));
        foreach ($tables as $table) {
            if (in_array($table['name'], $missing, true) && $this->missingTableSql($table) === '') {
                /* translators: %s: database table name. */
                $error = $this->restoreTableError(__('Table %s is missing, and the backup cannot create it as an InnoDB table. No tables were changed.', 'xerotact-shield-x-security'), (string) $table['name']);
                throw $error;
            }
        }
        if ($existing === []) {
            // Every table is missing, so there is nothing to save first.
            return $this->restore((string) ($backup['backup_id'] ?? ''));
        }
        $this->assertScopedRestoreTables($existing);
        $intent = [
            'version' => 1,
            'source' => (string) ($backup['backup_id'] ?? ''),
            'source_signature' => (string) ($backup['signature']['value'] ?? ''),
            'authorized_user' => $userId,
            'drive_required' => $driveRequired,
            'source_downloaded' => $sourceDownloaded,
            'tables' => $this->archiveRestoreScope($backup, $tables, true),
        ];
        if ($missing !== []) {
            // The safety copy has no rows of these tables. An undo removes them again.
            $intent['missing'] = $missing;
        }
        if ($intent['source'] === '' || $intent['source_signature'] === '') {
            throw new \RuntimeException('The intended database restore archive could not be verified.');
        }
        $started = $this->startProgressiveBackup(array_column($existing, 'name'), 0, false, true, '', $intent);
        if (($started['status'] ?? '') === 'running') {
            // Without the marker, the exact table check before the restore still refuses any change.
            DatabaseRestoreMaintenance::begin((string) $started['backup_id']);
        }
        return $started;
    }

    private function unclearRestoreTable(string $name): \RuntimeException
    {
        return $this->restoreTableError(
            /* translators: %s: database table name. */
            __('Table %s is a view, or its name is not unique on this database server. The database restore did not start.', 'xerotact-shield-x-security'),
            $name
        );
    }

    /**
     * Tables of a backup that do not exist on this site. A view, or a name that the server matches to another table, is refused.
     *
     * @param array<int,string> $names
     * @return array<int,string>
     */
    private function missingRestoreTables(array $names, bool $refuseUnclear = true): array
    {
        $missing = $names === [] ? [] : array_values(array_diff($names, $this->discoverTables()));
        $unclear = array_values(array_filter($missing, [$this, 'restoreTargetExists']));
        if ($unclear !== [] && $refuseUnclear) {
            $error = $this->unclearRestoreTable((string) $unclear[0]);
            throw $error;
        }

        return array_values(array_diff($missing, $unclear));
    }

    /** SHOW TABLE STATUS ignores case, but on a server with case-sensitive names wp_posts and WP_posts can belong to two different sites. */
    private function tableStatus(string $name): ?array
    {
        $row = $this->wpdb->get_row($this->wpdb->prepare(
            'SHOW TABLE STATUS WHERE Name = %s AND (@@lower_case_table_names <> 0 OR CAST(Name AS BINARY) = %s)',
            $name,
            $name
        ), defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');

        return is_array($row) ? $row : null;
    }

    private function restoreTargetExists(string $name): bool
    {
        $row = $this->tableStatus($name);
        if (!empty($this->wpdb->last_error)) {
            throw new \RuntimeException('The live database tables could not be listed.');
        }

        return is_array($row) && $row !== [];
    }

    /** The checked CREATE statement for a missing table, or an empty string when a failed restore could not be undone. */
    private function missingTableSql(array $table): string
    {
        $sql = (string) ($table['create_sql'] ?? '');

        return preg_match('/\bENGINE\s*=\s*InnoDB\b/i', $sql) === 1 ? $this->safeCreateTableStatement($sql, (string) ($table['name'] ?? '')) : '';
    }

    /**
     * Keep the late rows in their own local safety copy. The next locked check proves that this copy is exact.
     *
     * @param array<int,string> $changed
     * @return array<string,array<string,mixed>>
     */
    private function captureLateRestoreTables(array $source, array $tables, array $changed): array
    {
        $tables = array_values(array_filter($tables, static function (array $table) use ($changed): bool {
            return in_array($table['name'], $changed, true);
        }));
        $state = $this->startProgressiveBackup(array_column($tables, 'name'), 0, false, true, '', [
            'version' => 1,
            'source' => (string) $source['backup_id'],
            'source_signature' => (string) ($source['signature']['value'] ?? ''),
            'authorized_user' => 0,
            'drive_required' => false,
            'tables' => $this->archiveRestoreScope($source, $tables, true),
        ]);
        $id = (string) ($state['backup_id'] ?? '');
        $until = microtime(true) + self::LATE_COPY_SECONDS;
        while (($state['status'] ?? '') === 'running' && microtime(true) < $until) {
            $state = $this->runProgressiveBackupBatch($id);
        }
        if (($state['status'] ?? '') !== 'completed') {
            throw new \RuntimeException('The changed database tables could not be saved.');
        }

        return $this->archiveRestoreScope($this->verifiedPreChangeDatabaseArchive($id, $source, $tables), $tables);
    }

    private function verifiedPreChangeDatabaseArchive(string $id, array $source, array $tables): array
    {
        $saved = $this->backupById($id, false);
        $intent = $saved['restore_intent'] ?? [];
        $names = array_column($tables, 'name');
        $savedNames = array_values(array_diff($names, array_map('strval', (array) ($intent['missing'] ?? []))));
        if (!is_array($saved) || ($intent['version'] ?? null) !== 1
            || ($intent['source'] ?? '') !== ($source['backup_id'] ?? '')
            || !hash_equals((string) ($source['signature']['value'] ?? ''), (string) ($intent['source_signature'] ?? ''))
            || array_keys((array) ($intent['tables'] ?? [])) !== $names || $savedNames === []
            || array_column((array) ($saved['tables'] ?? []), 'name') !== $savedNames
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
        if (!BackupScope::allowsTables($this->wpdb, array_column($tables, 'name'))) {
            throw new \RuntimeException('The requested database tables are outside the current site scope.');
        }
        foreach ($tables as $table) {
            $name = (string) $table['name'];
            $row = $this->tableStatus($name);
            if (!is_array($row) || strcasecmp((string) ($row['Engine'] ?? ''), 'InnoDB') !== 0) {
                /* translators: %s: database table name. */
                $error = $this->restoreTableError(__('Table %s is missing or does not use InnoDB, so a failed restore could not be undone. No tables were changed.', 'xerotact-shield-x-security'), $name);
                throw $error;
            }
            $triggers = $this->wpdb->get_var($this->wpdb->prepare(
                'SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = %s',
                $name
            ));
            if ((string) $triggers !== '0') {
                /* translators: %s: database table name. */
                $error = $this->restoreTableError(__('Table %s has a database trigger that can change other tables. No tables were changed.', 'xerotact-shield-x-security'), $name);
                throw $error;
            }
            $current = $this->createSql($name);
            if ($current === '' || self::comparableStructure($current) !== self::comparableStructure((string) ($table['create_sql'] ?? ''))) {
                /* translators: %s: database table name. */
                $error = $this->restoreTableError(__('The structure of table %s is different from the backup. No tables were changed.', 'xerotact-shield-x-security'), $name);
                throw $error;
            }
        }
    }

    /**
     * The structure that a table definition describes, without the spelling of one server version.
     *
     * Left out: constraint names, index order, integer display widths, the next automatic number, words that repeat a default,
     * and utf8mb3 for utf8. Types, lengths, null rules, defaults, collations, keys and expressions stay.
     */
    private static function comparableStructure(string $sql): string
    {
        // Names, literals and comments keep their exact bytes behind a number, so only the grammar changes below.
        $kept = [];
        $text = (string) preg_replace_callback(
            '~`(?:``|[^`])*+`|\'(?:\'\'|\\\\.|[^\'\\\\])*+\'|"(?:""|\\\\.|[^"\\\\])*+"~s',
            static function (array $match) use (&$kept): string {
                $kept[] = $match[0];

                return "\x01" . (count($kept) - 1) . "\x02";
            },
            $sql
        );
        $text = strtolower((string) preg_replace('~/\*M?!\d*|\*/~', ' ', $text));
        $text = (string) preg_replace(
            ['/\butf8mb3(?![a-z0-9])/', '/\b_utf8(?:mb4)?\s*(?=\x01)/', '/\bcurrent_timestamp\(\s*\)/', '/\s+/'],
            ['utf8', '', 'current_timestamp', ' '],
            $text
        );
        $restore = static function (string $part) use (&$kept): string {
            return (string) preg_replace_callback('/\x01(\d+)\x02/', static function (array $match) use (&$kept): string {
                return $kept[(int) $match[1]];
            }, $part);
        };

        $members = [];
        $start = $depth = 0;
        $end = strlen($text);
        for ($at = 0; $at < $end; $at++) {
            if ($text[$at] === '(' && ++$depth === 1 && $start === 0) {
                $members[] = substr($text, 0, $at);
                $start = $at + 1;
            } elseif (($text[$at] === ',' && $depth === 1) || ($text[$at] === ')' && --$depth === 0)) {
                $members[] = trim(substr($text, $start, $at - $start));
                $start = $at + 1;
                if ($depth === 0) {
                    break;
                }
            }
        }
        $head = trim((string) array_shift($members));
        $options = substr($text, $start);
        $charset = preg_match('/\bcharset=(\w+)/', $options, $match) === 1 ? $match[1] : '';
        $collation = preg_match('/\bcollate=(\w+)/', $options, $match) === 1 ? $match[1] : self::serverCollation($charset);
        $options = (string) preg_replace('/\bauto_increment=\d+|(?:\bdefault )?\b(?:charset|collate)=\w+/', ' ', $options);
        // MySQL 8 states that a table is not encrypted. Older servers leave that out.
        $options = (string) preg_replace("/\\bdefault encryption='n'/i", ' ', $restore($options));

        $columns = $others = [];
        foreach ($members as $member) {
            if (preg_match('/^(\x01\d+\x02) ([a-z]+(?: ?\([^)]*\))?)(?: character set (\w+))?(?: collate (\w+))?(.*)$/', $member, $match) !== 1) {
                $member = (string) preg_replace(
                    ['/^constraint \x01\d+\x02 (?=foreign key\b|check\b)/', '/ on (?:delete|update) (?:no action|restrict)\b/', '/ using btree\b/'],
                    '',
                    $member
                );
                $others[] = $restore($member);
                continue;
            }
            [, $name, $type, $set, $collate, $rest] = $match;
            if (preg_match('/^ (?:unsigned )?zerofill\b/', $rest) !== 1) {
                // The width of an ordinary number changes nothing. With ZEROFILL it changes the value that is read.
                $type = (string) preg_replace('/^((?:tiny|small|medium|big)?int|year) ?\(\d+\)$/', '$1', $type);
            }
            if (preg_match('/^(?:(?:var)?char|(?:tiny|medium|long)?text|enum|set)\b/', $type) === 1) {
                $type .= ' collate ' . ($collate !== '' ? $collate : ($set !== '' ? self::serverCollation($set) : $collation));
            }
            $rest = (string) preg_replace(
                ['/ default null\b/', '/ default (-?\d+(?:\.\d+)?(?:e[+-]?\d+)?)(?= |$)/', '/\) persistent\b/'],
                ['', " default '$1'", ') stored'],
                $rest
            );
            $columns[] = $restore($name . ' ' . $type . $rest);
        }
        sort($others, SORT_STRING);

        return $restore($head) . "\n" . implode("\n", array_merge($columns, $others)) . "\n"
            . $collation . trim((string) preg_replace('/\s+/', ' ', $options));
    }

    /** The collation that a server means when it writes only the character set. Newer servers always write their newer defaults. */
    private static function serverCollation(string $charset): string
    {
        $other = ['latin1' => 'swedish', 'swe7' => 'swedish', 'dec8' => 'swedish', 'latin5' => 'turkish', 'hp8' => 'english',
            'big5' => 'chinese', 'gbk' => 'chinese', 'gb2312' => 'chinese', 'gb18030' => 'chinese', 'sjis' => 'japanese',
            'ujis' => 'japanese', 'cp932' => 'japanese', 'eucjpms' => 'japanese', 'euckr' => 'korean', 'tis620' => 'thai'];

        return $charset === '' || $charset === 'binary' ? $charset : $charset . '_' . ($other[$charset] ?? 'general') . '_ci';
    }

    private function restoreTableError(string $message, string ...$tables): \RuntimeException
    {
        return new \RuntimeException(vsprintf($message, $tables), self::RESTORE_TABLE_REFUSED);
    }

    /** @return array<string,mixed> Rows without a primary key have no fixed order, so their digest must not depend on it. */
    private static function startRestoreDigest(string $createSql): array
    {
        return preg_match('/^\s*PRIMARY KEY\b/mi', $createSql) === 1
            ? ['hash' => hash_init('sha256')]
            : ['sums' => array_fill(0, 16, 0)];
    }

    /** @param array<string,mixed> $digest */
    private static function finishRestoreDigest(array $digest): string
    {
        return isset($digest['hash']) ? hash_final($digest['hash']) : hash('sha256', implode(':', $digest['sums']));
    }

    private function restoreWithTableGuard(array $backup, array $tables, array $expected, bool $retry = false): array
    {
        $maintenanceLock = CleanupVault::reserve($this->storage);
        if (!$maintenanceLock) {
            return ['ok' => false, 'status' => 'failed', 'message' => 'Database maintenance is busy. Retry after the current operation.'];
        }
        $failure = ['ok' => false, 'backup_id' => (string) ($backup['backup_id'] ?? ''),
            'message' => 'The database restore could not reserve a dedicated database transaction. No tables were changed.'];
        if (!$this->canOpenOwnConnection()) {
            return $failure;
        }
        try {
            $guard = [
                'before' => $expected['locked_scope'] ?? $this->savedRestoreScope($expected, $tables),
                'after' => $expected['restore_intent']['tables'] ?? $this->archiveRestoreScope($backup, $tables, true),
                'retry' => $retry,
                'create' => [],
            ];
            $scope = [];
            foreach ($tables as $table) {
                $name = (string) $table['name'];
                if (!isset($guard['before'][$name]) && in_array($name, (array) ($expected['restore_intent']['missing'] ?? []), true)) {
                    // Only an empty table with this structure may be there: this restore creates it.
                    $sql = (string) ($table['create_sql'] ?? '');
                    $guard['before'][$name] = self::emptyRestoreScope($sql);
                    $guard['create'][] = $table;
                }
                if (isset($guard['before'][$name])) {
                    $scope[$name] = $guard['before'][$name];
                }
            }
            $guard['before'] = $scope;
        } catch (\Throwable $error) {
            return ['ok' => false, 'backup_id' => $failure['backup_id'],
                'message' => 'A required database backup archive failed verification. No tables were changed.'];
        }
        $connection = new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        try {
            $worker = $this->workerOn($connection);
            if ($worker === null) {
                return $failure;
            }
            $remove = (array) ($expected['remove'] ?? []);
            $remove = array_intersect_key($remove, array_fill_keys(array_filter(array_map('strval', array_keys($remove)), [$worker, 'restoreTargetExists']), true));
            // Decide now which tables stay, so that the restore also checks the rows that link them to the restored tables.
            $unused = $remove !== [] && $worker->tablesMatchScope($remove) ? $worker->withoutReferencedTables($remove) : [];
            $worker->removedByUndo = $unused;
            $worker->keptByUndo = array_diff_key(
                array_fill_keys(array_map('strval', (array) ($backup['restore_intent']['missing'] ?? [])), true),
                $worker->removedByUndo
            );
            $result = $this->withLiveRunState($tables, static function () use ($worker, $backup, $failure, $tables, $guard): array {
                return $worker->restoreValidatedBackup($backup, $failure['backup_id'], $tables, false, $guard);
            });
            if (!empty($result['ok']) && $remove !== []) {
                $removed = $worker->removeRecreatedTables($worker->removedByUndo);
                $result = array_filter([
                    'removed_tables' => array_map('strval', array_keys($removed)),
                    'kept_tables' => array_map('strval', array_keys(array_diff_key($remove, $removed))),
                ]) + $result;
            }
            return $result;
        } catch (\Throwable $error) {
            return $failure;
        } finally {
            $connection->close();
        }
    }

    private function canOpenOwnConnection(): bool
    {
        return get_class($this->wpdb) === 'wpdb' && defined('DB_USER') && defined('DB_PASSWORD') && defined('DB_NAME')
            && defined('DB_HOST') && stripos((string) DB_HOST, 'p:') !== 0;
    }

    private function workerOn(TargetedWriteConnection $connection): ?self
    {
        $connection->suppress_errors(true);
        $connection->claimPristine();
        if ($connection->query('SET SESSION innodb_lock_wait_timeout = 5') === false
            || $connection->query('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false) {
            return null;
        }
        $connection->prefix = $this->wpdb->prefix;
        $connection->base_prefix = $this->wpdb->base_prefix;
        $connection->options = $this->wpdb->options;
        $worker = clone $this;
        $worker->wpdb = $connection;
        $worker->primaryKeyColumns = [];
        $worker->numericPrimaryKeyColumns = [];

        return $worker;
    }

    /**
     * An older version also overwrote the tables of another WordPress site, and its safety copy holds the only earlier rows.
     * Allow this undo for each of them that still holds exactly what that restore wrote.
     */
    private function allowOtherSiteUndo(array $backup): void
    {
        $this->otherSiteUndo = [];
        $intent = $backup['restore_intent'] ?? null;
        if (!is_array($intent) || ($intent['version'] ?? 0) !== 1 || !is_array($intent['tables'] ?? null)) {
            return;
        }
        $own = $this->restoreTableNames((array) ($backup['tables'] ?? []));
        $written = array_intersect_key($intent['tables'], array_fill_keys($this->siteNotes['other'], true));
        if ($written === []) {
            return;
        }
        $this->otherSiteUndo = array_fill_keys(array_keys($written), false);
        if (!$this->canOpenOwnConnection()) {
            return;
        }
        $connection = new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        try {
            $worker = $this->workerOn($connection);
            if ($worker === null) {
                return;
            }
            $same = array_filter($written, static function ($table, $name) use ($worker): bool {
                return is_array($table) && $worker->tablesMatchScope([(string) $name => $table]);
            }, ARRAY_FILTER_USE_BOTH);
            $rows = $same === [] ? [] : $worker->relationshipRows();
            do {
                // Half of a linked pair would leave rows without their partner.
                $count = count($same);
                $scope = $same + array_fill_keys($own, true);
                foreach ($rows as $row) {
                    if ($worker->relationshipKind($row, $scope) === 'crossing') {
                        unset($same[(string) $row['child_name']], $same[(string) $row['parent_name']]);
                    }
                }
            } while (count($same) !== $count);
            $this->otherSiteUndo = array_fill_keys(array_keys($same), true) + $this->otherSiteUndo;
        } catch (\Throwable $error) {
            // Without this proof the tables stay as they are, and the result names them.
            return;
        } finally {
            $connection->close();
        }
    }

    /** The rows that a safety copy saved. Tables that were missing when it was made have none. */
    private function savedRestoreScope(array $saved, array $tables): array
    {
        $missing = array_map('strval', (array) ($saved['restore_intent']['missing'] ?? []));

        return $this->archiveRestoreScope($saved, array_values(array_filter($tables, static function (array $table) use ($missing): bool {
            return !in_array($table['name'], $missing, true);
        })));
    }

    /** @param array<string,array<string,mixed>> $scope */
    private function tablesMatchScope(array $scope): bool
    {
        try {
            $this->verifyLockedRestoreTables($scope, array_map(static function ($name): array {
                return ['name' => (string) $name];
            }, array_keys($scope)));
        } catch (\Throwable $error) {
            return false;
        }

        return true;
    }

    /**
     * Leave out every table that a remaining table still refers to with a foreign key.
     *
     * @param array<string,array<string,mixed>> $tables
     * @return array<string,array<string,mixed>>
     */
    private function withoutReferencedTables(array $tables): array
    {
        $rows = $this->relationshipRows();
        do {
            $count = count($tables);
            foreach ($rows as $row) {
                if (!empty($row['parent_local']) && (empty($row['child_local']) || !isset($tables[(string) $row['child_name']]))) {
                    unset($tables[(string) $row['parent_name']]);
                }
            }
        } while (count($tables) !== $count);

        return $tables;
    }

    /**
     * Lock the tables that this undo removes and compare them again. A table that changed or was linked since the first check stays,
     * and the later relationship check then includes its rows.
     */
    private function lockRemovedTables(): void
    {
        if ($this->removedByUndo === []) {
            return;
        }
        $same = [];
        foreach ($this->removedByUndo as $name => $table) {
            if ($this->tablesMatchScope([(string) $name => $table])) {
                $same[(string) $name] = $table;
            }
        }
        $this->changedRestoreTables = [];
        if ($this->wpdb->hasFailedQuery()) {
            throw new \RuntimeException('A table that the undo removes could not be locked and verified.');
        }
        $same = $same === [] ? [] : $this->withoutReferencedTables($same);
        foreach (array_keys(array_diff_key($this->removedByUndo, $same)) as $name) {
            $this->keptByUndo[(string) $name] = true;
        }
        $this->removedByUndo = $same;
    }

    /** Part of the restore transaction, so no row can stay behind without its parent when the table itself cannot be removed. */
    private function emptyRemovedTables(): void
    {
        foreach (array_keys($this->removedByUndo) as $name) {
            if ($this->wpdb->query('DELETE FROM ' . $this->quoteIdentifier((string) $name)) === false) {
                throw new \RuntimeException('Could not clear a table that the undo removes.');
            }
        }
    }

    /**
     * Remove the tables that an undo emptied, while a lock proves that nobody used them since.
     *
     * @param array<string,array<string,mixed>> $tables
     * @return array<string,array<string,mixed>> The removed tables.
     */
    private function removeRecreatedTables(array $tables): array
    {
        if ($tables === []) {
            return [];
        }
        $quote = function (array $scope): array {
            return array_map([$this, 'quoteIdentifier'], array_map('strval', array_keys($scope)));
        };
        try {
            if ($this->wpdb->query('LOCK TABLES ' . implode(' WRITE, ', $quote($tables)) . ' WRITE') === false) {
                return [];
            }
            try {
                foreach ($tables as $name => $table) {
                    if (!$this->tablesMatchScope([(string) $name => self::emptyRestoreScope((string) $table['create_sql'])])) {
                        unset($tables[$name]);
                    }
                }
                $tables = $tables === [] ? [] : $this->withoutReferencedTables($tables);

                return $tables !== [] && $this->setForeignKeyChecks(false)
                    && $this->wpdb->query('DROP TABLE ' . implode(', ', $quote($tables))) !== false ? $tables : [];
            } finally {
                $this->setForeignKeyChecks(true);
                $this->wpdb->query('UNLOCK TABLES');
            }
        } catch (\Throwable $error) {
            return [];
        }
    }

    /** @return array<string,mixed> */
    private static function emptyRestoreScope(string $createSql): array
    {
        return ['rows' => 0, 'sha256' => self::finishRestoreDigest(self::startRestoreDigest($createSql)), 'create_sql' => $createSql];
    }

    /**
     * An options table from a backup also holds the lock, progress and upload queue of the day it was made.
     * They describe files and Drive copies that the restore does not change, so keep the current queue and
     * let the next scheduled run start from the local checkpoint.
     *
     * @param array<int,array<string,mixed>> $tables
     */
    private function withLiveRunState(array $tables, callable $restore): array
    {
        $options = is_object($this->wpdb) && isset($this->wpdb->options) ? (string) $this->wpdb->options : '';
        if ($options === '' || !in_array($options, array_column($tables, 'name'), true)
            || !function_exists('get_option') || !function_exists('update_option') || !function_exists('delete_option')) {
            return $restore();
        }
        $live = [];
        foreach ([ScheduledBackupRunner::HOOK, ScheduledRestorePointRunner::HOOK] as $hook) {
            $live[$hook . '_transfers'] = get_option($hook . '_transfers', null);
            $live[$hook . '_verified_transfers'] = get_option($hook . '_verified_transfers', null);
        }
        $live[ScheduledTransferQueue::DEFERRED_PARENTS] = get_option(ScheduledTransferQueue::DEFERRED_PARENTS, null);
        $result = $restore();
        if (empty($result['ok'])) {
            return $result;
        }
        try {
            ScheduledBackupRunner::forgetRestoredRun();
            ScheduledRestorePointRunner::forgetRestoredRun();
            foreach ($live as $name => $value) {
                if (get_option($name, null) === $value) {
                    continue;
                }
                if ($value === null) {
                    delete_option($name);
                } else {
                    update_option($name, $value, false);
                }
            }
        } catch (\Throwable $error) {
            // The restore is committed. A stale entry can only delay the next scheduled backup.
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not refresh the backup schedule state after a database restore.');
        }

        return $result;
    }

    /** @param bool $written Describe the rows as the restore writes them, so without the internal key of old rate limit changes. */
    private function archiveRestoreScope(array $backup, array $targets, bool $written = false): array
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
                $digest = self::startRestoreDigest((string) ($table['create_sql'] ?? ''));
                $total = 0;
                $pages = (array) ($table['pages'] ?? []);
                if ($pages !== [] && $zip !== null) {
                    foreach ($pages as $page) {
                        $rows = $this->readRestorePage($backup, $zip, $page);
                        $total += $this->updateRestoreRowDigest($digest, $rows, $written ? (string) $table['name'] : '');
                        unset($rows);
                    }
                } else {
                    $total = $this->updateRestoreRowDigest($digest, (array) ($table['rows'] ?? []), $written ? (string) $table['name'] : '');
                }
                if ($total !== (int) ($table['rows_exported'] ?? -1)) {
                    throw new \RuntimeException('An intended database restore table has an invalid row count.');
                }
                $scope[$table['name']] = ['rows' => $total, 'sha256' => self::finishRestoreDigest($digest), 'create_sql' => (string) ($table['create_sql'] ?? '')];
            }
            return $scope;
        } finally {
            if ($zip !== null) {
                $zip->close();
            }
        }
    }

    /** Compare the exact rows while holding record and range locks. */
    private function verifyLockedRestoreTables(array $scope, array $targets, bool $written = false): void
    {
        if (array_keys($scope) !== array_column($targets, 'name')) {
            throw new \RuntimeException('The database restore table scope changed.');
        }
        $schemas = [];
        $this->changedRestoreTables = [];
        foreach ($scope as $name => $table) {
            $digest = self::startRestoreDigest((string) $table['create_sql']);
            $expectedCount = (int) $table['rows'];
            $cursorColumn = $this->tableNumericPrimaryKeyColumn($name);
            $cursor = '';
            $offset = 0;
            $pageSize = self::PROGRESSIVE_PAGE_MIN_ROWS;
            do {
                $limit = min($pageSize, $expectedCount - $offset + 1);
                $query = $cursorColumn !== '' && $cursor !== ''
                    ? $this->prepareTableRowsKeysetQuery($name, $cursorColumn, $cursor, $limit)
                    : $this->prepareTableRowsQuery($name, $limit, $offset);
                $rows = $query === '' ? null : $this->withoutCharsetGuess($query, function () use ($query) {
                    return $this->wpdb->get_results($query . ' FOR UPDATE', ARRAY_A);
                });
                if (!is_array($rows) || $this->wpdb->hasFailedQuery()) {
                    throw new \RuntimeException('A database restore table could not be locked and verified.');
                }
                $count = $this->updateRestoreRowDigest($digest, $rows);
                $offset += $count;
                if ($count > 0 && $cursorColumn !== '') {
                    $cursor = (string) ($rows[$count - 1][$cursorColumn] ?? '');
                } elseif ($cursorColumn === '') {
                    // Every page skips all earlier rows again, so read small rows in few pages.
                    $bytes = $this->progressiveRowsJsonBytes($rows);
                    $pageSize = $bytes > 0 && $bytes < 1048576 ? self::PROGRESSIVE_PAGE_MAX_ROWS : self::PROGRESSIVE_PAGE_MIN_ROWS;
                }
            } while ($count === $limit && $offset <= $expectedCount);
            if ($offset !== $expectedCount || !hash_equals((string) $table['sha256'], self::finishRestoreDigest($digest))) {
                $this->changedRestoreTables[] = (string) $name;
            }
            $schemas[] = ['name' => $name, 'create_sql' => $table['create_sql']];
        }
        if ($this->changedRestoreTables !== [] && $written) {
            /* translators: %s: database table names. */
            $error = $this->restoreTableError(__('SHIELD-X wrote these tables, but the result was not exactly the same as the backup: %s. The restore was undone, so your data did not change. Visitors did not cause this. Try another database backup.', 'xerotact-shield-x-security'), implode(', ', array_slice($this->changedRestoreTables, 0, 5)));
            throw $error;
        }
        if ($this->changedRestoreTables !== []) {
            /* translators: %s: database table names. */
            $error = $this->restoreTableError(__('These tables changed after the safety copy was made: %s. No restore was applied. Try again when the site is quieter.', 'xerotact-shield-x-security'), implode(', ', array_slice($this->changedRestoreTables, 0, 5)));
            throw $error;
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

    /** @param array<string,mixed> $digest */
    private function updateRestoreRowDigest(array &$digest, array $rows, string $writtenTo = ''): int
    {
        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new \RuntimeException('A database restore archive contains an invalid row.');
            }
            $row = $this->decodeDatabaseRow($row);
            if ($writtenTo !== '') {
                $row = $this->withoutTargetedRevisions($writtenTo, $row);
            }
            ksort($row, SORT_STRING);
            $bytes = serialize($row);
            if (isset($digest['hash'])) {
                hash_update($digest['hash'], strlen($bytes) . ':' . $bytes);
                continue;
            }
            // Adding the row hashes counts repeated rows and gives the same total in every order.
            foreach (array_values((array) unpack('n16', hash('sha256', $bytes, true))) as $index => $part) {
                $digest['sums'][$index] = ($digest['sums'][$index] + $part) % 65536;
            }
        }
        return count($rows);
    }

    /**
     * The saved tables under the names that this site uses. Without it, a server that ignores the case of table names
     * lists wp_options for the prefix WP_, and no restore would find its tables.
     *
     * @param array<array-key,mixed> $tables
     * @return array<array-key,mixed>
     */
    private function configuredTables(array $tables): array
    {
        $names = [];
        foreach ($tables as $index => $table) {
            if (is_array($table) && is_string($table['name'] ?? null)) {
                $names[$index] = $table['name'];
            }
        }
        foreach (BackupScope::configuredNames($this->wpdb, $names) as $index => $name) {
            $tables[$index]['name'] = $name;
        }

        return $tables;
    }

    /** Use the names of this site everywhere in a verified archive, also in the plan of a safety copy. */
    private function configuredArchive(array $backup): array
    {
        if (is_array($backup['tables'] ?? null)) {
            $backup['tables'] = $this->configuredTables($backup['tables']);
        }
        if (is_array($backup['restore_intent']['tables'] ?? null)) {
            $tables = $backup['restore_intent']['tables'];
            $names = BackupScope::configuredNames($this->wpdb, array_map('strval', array_keys($tables)));
            $backup['restore_intent']['tables'] = $tables === [] ? [] : array_combine($names, $tables);
        }
        if (is_array($backup['restore_intent']['missing'] ?? null)) {
            $backup['restore_intent']['missing'] = BackupScope::configuredNames($this->wpdb, array_map('strval', $backup['restore_intent']['missing']));
        }

        return $backup;
    }

    /** @return array<int,array<string,mixed>> */
    private function tablesForRestore(array $tables, ?array $selectedTables): array
    {
        $tables = $this->configuredTables($tables);
        $selectedMap = $selectedTables === null ? null : array_fill_keys(BackupScope::configuredNames($this->wpdb, array_map(static function ($name): string {
            return is_scalar($name) ? trim((string) $name) : '';
        }, $selectedTables)), true);
        $tablesToRestore = [];
        $found = $this->archivedForeignTables($tables);
        $otherSite = array_fill_keys($found['other'], true);
        $unclear = array_fill_keys($found['unclear'], true);
        $notes = ['other' => [], 'changed' => [], 'undone' => [], 'unclear' => []];
        foreach ($tables as $table) {
            if (!is_array($table)) {
                continue;
            }

            $name = (string) ($table['name'] ?? '');
            if (isset($otherSite[$name]) && empty($this->otherSiteUndo[$name])) {
                if (!is_array($selectedMap) || isset($selectedMap[$name])) {
                    $notes[isset($this->otherSiteUndo[$name]) ? 'changed' : 'other'][] = $name;
                    unset($selectedMap[$name]);
                }
                continue;
            }
            if (!$this->validTableName($name) || strpos($name, (string) $this->wpdb->prefix) !== 0) {
                continue;
            }

            if (is_array($selectedMap) && !isset($selectedMap[$name])) {
                continue;
            }

            $tablesToRestore[] = $table;
            unset($selectedMap[$name]);
            if (isset($otherSite[$name]) || isset($unclear[$name])) {
                $notes[isset($otherSite[$name]) ? 'undone' : 'unclear'][] = $name;
            }
        }
        $this->siteNotes = $notes;
        // A stale selection must never become a smaller destructive restore.
        return empty($selectedMap) ? $tablesToRestore : [];
    }

    /** @return array{other:array<int,string>,unclear:array<int,string>} Tables in a backup that belong, or can belong, to another WordPress installation. */
    private function archivedForeignTables(array $tables): array
    {
        $definitions = [];
        foreach ($tables as $table) {
            if (is_array($table) && is_string($table['name'] ?? null)) {
                $definitions[$table['name']] = (string) ($table['create_sql'] ?? '');
            }
        }

        return BackupScope::foreignTables($this->wpdb, array_map('strval', array_keys($definitions)), function (string $table) use ($definitions): array {
            return array_map('strval', array_keys($this->archiveColumns($definitions[$table] ?? '')));
        });
    }

    /**
     * The tables of a backup that a restore on this site writes.
     *
     * @return array<int,string>
     */
    public function restoreTableNames(array $tables): array
    {
        return array_column($this->tablesForRestore($tables, null), 'name');
    }

    /**
     * Verify page bytes and row totals before any DDL or table clear, one page at a time.
     *
     * @param bool $forRestore Also check that the tables of this site can take every saved column.
     */
    private function archiveRowsValid(array $backup, array $tables, ?\ZipArchive $zip, bool $forRestore = false): bool
    {
        $this->restoreRefusal = '';
        try {
            foreach ($tables as $table) {
                $rows = 0;
                $columns = $forRestore ? $this->restoreTargetColumns($table) : [];
                $required = $this->invisibleArchiveFields((string) ($table['create_sql'] ?? ''));
                if ($zip !== null && !empty($table['pages'])) {
                    foreach ($table['pages'] as $page) {
                        $batch = $this->readRestorePage($backup, $zip, $page);
                        $this->requireInvisibleFields($batch, $required);
                        $this->requireTargetColumns($table, $batch, $columns);
                        $rows += count($batch);
                        unset($batch);
                    }
                } elseif (isset($table['rows']) && is_array($table['rows'])) {
                    $this->requireInvisibleFields($table['rows'], $required);
                    $this->requireTargetColumns($table, $table['rows'], $columns);
                    $rows = count($table['rows']);
                } elseif ($zip === null || ($table['pages'] ?? null) !== []) {
                    return false;
                }
                if ($rows !== (int) ($table['rows_exported'] ?? -1)) {
                    return false;
                }
            }
        } catch (\Throwable $error) {
            if ($error->getCode() === self::RESTORE_TABLE_REFUSED) {
                $this->restoreRefusal = $error->getMessage();
            }
            return false;
        }
        return true;
    }

    /** @return array<string,bool> Every column of the table that the restore writes to, true when the server fills it. */
    private function restoreTargetColumns(array $table): array
    {
        $name = (string) ($table['name'] ?? '');
        $columns = [];
        if (!$this->validTableName($name)) {
            return $columns;
        }
        if ($this->tableStatus($name)) {
            foreach ($this->columnMetadata($name) as $column) {
                $columns[(string) $column['Field']] = self::isGeneratedColumn($column);
            }
            return $columns;
        }
        foreach ($this->archiveColumns((string) ($table['create_sql'] ?? '')) as $column => $definition) {
            $columns[$column] = self::definesGeneratedColumn($definition);
        }
        return $columns;
    }

    /** @return array<string,string> Column name => definition, as SHOW CREATE TABLE wrote them. */
    private function archiveColumns(string $sql): array
    {
        $columns = [];
        if (preg_match_all('/^\s*`((?:``|[^`])+)`\s+(.+)$/m', $sql, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $columns[str_replace('``', '`', $match[1])] = $match[2];
            }
        }
        return $columns;
    }

    private static function definesGeneratedColumn(string $definition): bool
    {
        return preg_match('/\bAS\s*\(/i', $definition) === 1;
    }

    private static function isGeneratedColumn(array $column): bool
    {
        return preg_match('/\b(?:VIRTUAL|STORED|PERSISTENT)\s+GENERATED\b/i', (string) ($column['Extra'] ?? '')) === 1;
    }

    /**
     * A saved value without a place in the table would be lost, so refuse it before anything changes.
     *
     * @param array<string,bool> $columns
     */
    private function requireTargetColumns(array $table, array $rows, array $columns): void
    {
        if ($columns === []) {
            return;
        }
        $saved = [];
        foreach ($rows as $row) {
            $saved += is_array($row) ? $row : [];
        }
        $source = null;
        foreach (array_keys($saved) as $column) {
            $target = self::targetColumn((string) $column, $columns);
            if ($target !== null && $columns[$target]) {
                // The server fills this column. The saved value may only be left out when it was computed before, too.
                $source = $source ?? $this->archiveColumns((string) ($table['create_sql'] ?? ''));
                $target = isset($source[$column]) && !self::definesGeneratedColumn($source[$column]) ? null : $target;
            }
            if ($target === null) {
                $error = $this->unknownColumn((string) $table['name']);
                throw $error;
            }
        }
    }

    private function unknownColumn(string $table): \RuntimeException
    {
        return $this->restoreTableError(
            /* translators: %s: database table name. */
            __('The backup of table %s contains a column that the table on this site cannot store. No tables were changed.', 'xerotact-shield-x-security'),
            $table
        );
    }

    /** Only a name that the server reported is used in a statement. Like the server, ignore the case of plain letters. */
    private static function targetColumn(string $column, array $columns): ?string
    {
        if (isset($columns[$column])) {
            return $column;
        }
        foreach (array_keys($columns) as $name) {
            if (strcasecmp((string) $name, $column) === 0) {
                return (string) $name;
            }
        }
        return null;
    }

    /** @return array<int,array<string,mixed>> Every foreign key column that touches this database. */
    private function relationshipRows(): array
    {
        $sql = 'SELECT TABLE_SCHEMA = DATABASE() AS child_local, TABLE_NAME AS child_name,'
            . ' REFERENCED_TABLE_SCHEMA = DATABASE() AS parent_local, REFERENCED_TABLE_NAME AS parent_name,'
            . ' CONSTRAINT_NAME AS fk_name, COLUMN_NAME AS child_column, REFERENCED_COLUMN_NAME AS parent_column'
            . ' FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_NAME IS NOT NULL'
            . ' AND (TABLE_SCHEMA = DATABASE() OR REFERENCED_TABLE_SCHEMA = DATABASE())'
            . ' ORDER BY TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION';
        $rows = $this->wpdb->get_results($sql, ARRAY_A);
        if (!is_array($rows) || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('Could not verify table relationships.');
        }
        foreach (['child', 'parent'] as $side) {
            $names = BackupScope::configuredNames($this->wpdb, array_map('strval', array_column($rows, $side . '_name')));
            foreach ($names as $index => $name) {
                $rows[$index][$side . '_name'] = $name;
            }
        }

        return $rows;
    }

    /** @param array<string,mixed> $row @param array<string,bool> $scope @return string inside, live, crossing or outside. */
    private function relationshipKind(array $row, array $scope): string
    {
        $insideChild = !empty($row['child_local']) && isset($scope[(string) ($row['child_name'] ?? '')]);
        $insideParent = !empty($row['parent_local']) && isset($scope[(string) ($row['parent_name'] ?? '')]);
        if ($insideChild && $insideParent) {
            return 'inside';
        }
        // A site backup never contains tables of the network or of another site. Check such rows against the live parent.
        // A leftover recovery copy is no such table.
        if ($insideChild && !empty($row['parent_local']) && BackupScope::multisite()
            && preg_match('/_sxr[psolf]_[a-f0-9]{10}$/D', (string) ($row['parent_name'] ?? '')) !== 1
            && !BackupScope::allowsTables($this->wpdb, [(string) ($row['parent_name'] ?? '')])) {
            return 'live';
        }

        return $insideChild || $insideParent ? 'crossing' : 'outside';
    }

    /** Group all columns of each composite constraint in their server-defined order. */
    private function foreignKeys(array $names, bool $strict = true): array
    {
        $scope = array_fill_keys($names, true);
        $rows = $this->relationshipRows();
        $keys = $stays = [];
        foreach ($rows as $row) {
            $child = (string) ($row['child_name'] ?? '');
            $parent = (string) ($row['parent_name'] ?? '');
            if ((!empty($row['child_local']) && isset($this->removedByUndo[$child]))
                || (!empty($row['parent_local']) && isset($this->removedByUndo[$parent]))) {
                continue;
            }
            $key = $child . ':' . (string) ($row['fk_name'] ?? '');
            $kind = $this->relationshipKind($row, $scope);
            $outside = !empty($row['child_local']) && isset($scope[$child]) ? $parent : $child;
            if ($outside === $parent && $kind === 'crossing' && !empty($row['parent_local']) && isset($this->keptByUndo[$parent])) {
                // This parent did not exist when the safety copy was made, so the undo takes no parent away from the saved rows.
                continue;
            }
            if ($strict && $kind === 'crossing' && !empty($row['child_local']) && !empty($row['parent_local'])) {
                // The backup cannot contain these tables. They stay as they are, so compare their rows after the restore.
                $stays[$outside] = $stays[$outside] ?? (isset($this->keptByUndo[$outside]) || BackupScope::belongsToOtherInstallation($this->wpdb, $outside));
                $kind = $stays[$outside] ? 'live' : $kind;
            }
            if ($kind === 'live' && $strict) {
                $keys[$key][$outside === $parent ? 'live_parent' : 'live_child'] = true;
            } elseif ($kind !== 'inside') {
                if ($strict && $kind === 'crossing') {
                    $selected = !empty($row['child_local']) && isset($scope[$child]) ? $child : $parent;
                    // phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The caller escapes messages when displaying them.
                    throw new \RuntimeException(sprintf(
                        /* translators: 1: selected database table, 2: database table outside the selection. */
                        __('Table %1$s is linked to table %2$s by a foreign key, but %2$s is not selected. Select both tables, or leave %1$s out and restore the other tables.', 'xerotact-shield-x-security'),
                        $selected,
                        $selected === $child ? $parent : $child
                    ));
                    // phpcs:enable WordPress.Security.EscapeOutput.ExceptionNotEscaped
                }
                continue;
            }
            $keys[$key]['child'] = $child;
            $keys[$key]['parent'] = $parent;
            $keys[$key]['columns'][$row['child_column']] = $row['parent_column'];
        }
        return $keys;
    }

    /** MySQL does not revisit rows inserted with FOREIGN_KEY_CHECKS disabled. */
    private function verifyRelationships(array $keys): void
    {
        foreach ($keys as $key) {
            $rows = $this->rowsWithoutParent($key);
            if ($rows === []) {
                continue;
            }
            if ($rows !== null && !empty($key['live_child'])) {
                /* translators: 1: database table that the restore does not change, 2: restored database table. */
                $error = $this->restoreTableError(__('Table %1$s is not part of this restore, but one of its rows needs a row in table %2$s that this backup does not contain. The restore was undone, so your data did not change. Try another backup, or leave %2$s out and restore the other tables.', 'xerotact-shield-x-security'), $key['child'], $key['parent']);
                throw $error;
            }
            if ($rows !== null && !empty($key['live_parent'])) {
                /* translators: 1: restored database table, 2: database table that the restore does not change. */
                $error = $this->restoreTableError(__('A row of table %1$s in this backup needs a row in table %2$s that does not exist now. This restore does not change %2$s. The restore was undone, so your data did not change. Try another backup, or leave %1$s out and restore the other tables.', 'xerotact-shield-x-security'), $key['child'], $key['parent']);
                throw $error;
            }
            throw new \RuntimeException('The backup has missing or unverifiable related rows. Create a new consistent backup.');
        }
    }

    /**
     * Find a row whose parent does not exist. A key column without a value needs no parent.
     *
     * @param array<string,mixed> $key
     * @return array<int,mixed>|null Null when the server could not answer.
     */
    private function rowsWithoutParent(array $key): ?array
    {
        $join = [];
        $required = [];
        foreach ($key['columns'] as $column => $reference) {
            $field = 'c.' . $this->quoteIdentifier((string) $column);
            $join[] = $field . ' = p.' . $this->quoteIdentifier($reference);
            $required[] = $field . ' IS NOT NULL';
        }
        // Other visitors can change a table that stays in place. A locking read sees their latest rows, not those from the start of the transaction.
        $lock = ' LOCK IN SHARE MODE';
        $sql = 'SELECT 1 FROM ' . $this->quoteIdentifier($key['child']) . ' c WHERE '
            . implode(' AND ', $required) . ' AND NOT EXISTS (SELECT 1 FROM '
            . $this->quoteIdentifier($key['parent']) . ' p WHERE ' . implode(' AND ', $join)
            . (!empty($key['live_parent']) ? $lock : '') . ') LIMIT 1' . (!empty($key['live_child']) ? $lock : '');
        $rows = $this->withoutCharsetGuess($sql, function () use ($sql) {
            return $this->wpdb->get_results($sql, ARRAY_A);
        });

        return is_array($rows) && empty($this->wpdb->last_error) ? $rows : null;
    }

    /**
     * Validate the captured values, never a fresh read of the source rows.
     * Only FK columns are copied. Separate session-local tables also support
     * self-references, composite keys and the original MySQL collations.
     */
    private function verifyCapturedKeys(array $backup, array $keys): void
    {
        $tables = array_column($backup['tables'], null, 'name');
        $zip = null;
        if (($backup['format'] ?? '') === 'shieldx-db-json-v2') {
            $zip = new \ZipArchive();
            if ($zip->open($backup['_path'], \ZipArchive::CHECKCONS) !== true) {
                throw new \RuntimeException('Could not open the completed database backup.');
            }
        }
        try {
            foreach ($keys as $key) {
                $temporary = [];
                try {
                    // A table that stays in place is compared as it is.
                    foreach (array_filter(['parent', 'child'], static function (string $side) use ($key): bool {
                        return empty($key['live_' . $side]);
                    }) as $side) {
                        $name = $key[$side];
                        $table = $tables[$name];
                        $columns = $side === 'child' ? array_keys($key['columns']) : array_values($key['columns']);
                        $projection = implode(', ', array_map([$this, 'quoteIdentifier'], $columns));
                        $scratch = 'sx_check_' . bin2hex(random_bytes(12));
                        $sql = 'CREATE TEMPORARY TABLE ' . $this->quoteIdentifier($scratch)
                            . ($side === 'parent' ? ' (INDEX (' . $projection . '))' : '')
                            . ' ENGINE=InnoDB AS SELECT ' . $projection . ' FROM ' . $this->quoteIdentifier($name) . ' WHERE 0';
                        $created = $this->withoutCharsetGuess($sql, function () use ($sql) {
                            return $this->wpdb->query($sql);
                        });
                        if ($created === false) {
                            throw new \RuntimeException('Could not create a temporary table to verify related backup rows.');
                        }
                        $temporary[] = $scratch;
                        $key[$side] = $scratch;
                        $count = 0;
                        $mask = array_fill_keys($columns, true);
                        [$bits, $texts] = self::writeColumnKinds($this->columnMetadata($name));
                        foreach ($this->archiveBatches($backup, $table, $zip) as $batch) {
                            $values = [];
                            foreach ($batch as $row) {
                                $tuple = array_intersect_key($this->decodeDatabaseRow($row), $mask);
                                if (count($tuple) !== count($columns)) {
                                    throw new \RuntimeException('A required key column is missing.');
                                }
                                $values[] = $tuple;
                            }
                            $count += $this->insertRestoreRows($scratch, $columns, $values, $bits, $texts);
                        }
                        if ($count !== (int) ($table['rows_exported'] ?? -1)) {
                            throw new \RuntimeException('Backup key verification was incomplete.');
                        }
                    }
                    $this->verifyRelationships([$key]);
                } finally {
                    foreach ($temporary as $scratch) {
                        $this->wpdb->query('DROP TEMPORARY TABLE IF EXISTS ' . $this->quoteIdentifier($scratch));
                    }
                }
            }
        } finally {
            if ($zip !== null) {
                $zip->close();
            }
        }
    }

    private function archiveBatches(array $backup, array $table, ?\ZipArchive $zip): \Generator
    {
        if ($zip !== null && !empty($table['pages'])) {
            foreach ($table['pages'] as $page) {
                yield $this->readRestorePage($backup, $zip, $page);
            }
            return;
        }
        $rows = $table['rows'] ?? [];
        for ($offset = 0; $offset < count($rows); $offset += 500) {
            yield array_slice($rows, $offset, 500);
        }
    }

    /** A resumed job may contain pages written by an older exporter. */
    private function checkInvisiblePages(array $payload): void
    {
        foreach ($payload['tables'] as $index => $table) {
            $required = $this->invisibleArchiveFields((string) ($table['create_sql'] ?? ''));
            if (!$required) {
                continue;
            }
            $id = (string) $payload['backup_id'];
            foreach ($this->progressiveBackupPagePaths($id, (int) $index) as $path) {
                $raw = file_get_contents($path);
                if (!empty($payload['restore_intent'])) {
                    $raw = $this->revealRestoreArchivePart((string) $raw, $id, FileStorage::logicalFilename($path));
                }
                $rows = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
                $this->requireInvisibleFields($rows, $required);
            }
        }
    }

    private function captureConsistent(string $path, string $id, array $names): bool
    {
        try {
            $keys = $this->foreignKeys(BackupScope::configuredNames($this->wpdb, $names), false);
            if ($keys) {
                $backup = $this->readVerifiedLocalBackup($path, $id);
                if (!$backup) {
                    return false;
                }
                $this->verifyCapturedKeys($backup, $keys);
            }
            return true;
        } catch (\Throwable $error) {
            return false;
        }
    }

    private function lockRestoreDependencies(array $tables): array
    {
        // Acquire transaction-scoped metadata locks before the final dependency
        // check so ALTER TABLE or CREATE TRIGGER cannot race the first DELETE.
        foreach ($tables as $table) {
            $sql = $this->prepareIdentifierSql('SELECT 1 FROM %i LIMIT 0', (string) $table['name']);
            if ($sql === '' || !is_array($this->wpdb->get_results($sql, ARRAY_A)) || !empty($this->wpdb->last_error)) {
                throw new \RuntimeException('Could not lock the selected table definitions.');
            }
        }
        $keys = $this->restoreDependencies($tables);
        foreach ($keys as $key) {
            if (empty($key['live_child'])) {
                continue;
            }
            // Lock these rows before the first change. A visitor who adds one now waits for the restore. Without an index the server
            // locks the rows themselves, which every writer needs first, so the two cannot block each other.
            $sql = 'SELECT COUNT(*) FROM ' . $this->quoteIdentifier($key['child']) . ' USE INDEX () LOCK IN SHARE MODE';
            if (!is_array($this->wpdb->get_results($sql, ARRAY_A)) || !empty($this->wpdb->last_error)) {
                throw new \RuntimeException('Could not lock a linked table.');
            }
        }

        return $keys;
    }

    private function restoreDependencies(array $tables): array
    {
        $names = array_column($tables, 'name');
        $rows = $this->wpdb->get_results(
            'SELECT EVENT_OBJECT_TABLE AS trigger_table FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()',
            ARRAY_A
        );
        if (!is_array($rows) || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('Could not verify table triggers.');
        }
        if (array_intersect($names, BackupScope::configuredNames($this->wpdb, array_map('strval', array_column($rows, 'trigger_table'))))) {
            throw new \RuntimeException('The selection includes a table with triggers. Use a restore method that preserves trigger behavior.');
        }
        return $this->foreignKeys($names);
    }

    /** A failed transaction must be able to undo every table clear. */
    private function restoreTablesTransactional(array $tables, bool $allowMissing, ?array &$blocked = null): bool
    {
        $blocked = [];
        foreach ($tables as $table) {
            $name = (string) ($table['name'] ?? '');
            $row = $this->tableStatus($name);
            $engine = (string) ($row['Engine'] ?? $row['engine'] ?? '');
            if (!$row && empty($this->wpdb->last_error) && $allowMissing) {
                $engine = self::schemaEngine((string) ($table['create_sql'] ?? ''));
            }
            if (!empty($this->wpdb->last_error) || strcasecmp($engine, 'InnoDB') !== 0) {
                $blocked[] = $name . ' (' . ($engine !== '' && empty($this->wpdb->last_error) ? $engine : 'UNKNOWN') . ')';
            }
        }
        return !$blocked;
    }

    private function engineRefusal(array $blocked): string
    {
        return __('Restore requires InnoDB tables so a failed operation can be rolled back. No data was changed.', 'xerotact-shield-x-security')
            . ' ' . implode(', ', array_slice($blocked, 0, 10));
    }

    /** Used by the manual restore preflight while the archive is pinned. */
    public function manualRestoreDatabaseReady(array $backup): bool
    {
        $tables = $this->tablesForRestore((array) ($backup['tables'] ?? []), null);
        if (!$tables || !$this->restoreTablesTransactional($tables, true)) {
            return false;
        }
        try {
            $keys = $this->restoreDependencies($tables);
            if ($keys) {
                $this->verifyCapturedKeys($backup, $keys);
            }
        } catch (\Throwable $error) {
            return false;
        }
        if (($backup['format'] ?? '') !== 'shieldx-db-json-v2') {
            return $this->archiveRowsValid($backup, $tables, null, true);
        }
        $zip = new \ZipArchive();
        if ($zip->open((string) ($backup['_path'] ?? ''), \ZipArchive::CHECKCONS) !== true) {
            return false;
        }
        try {
            return $this->archiveRowsValid($backup, $tables, $zip, true);
        } finally {
            $zip->close();
        }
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

        if (!BackupScope::allowsTables($this->wpdb, array_column($tablesToRestore, 'name'))) {
            return ['ok' => false, 'backup_id' => $backupId, 'message' => 'The requested database tables are outside the current site scope.'];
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
        try {
            $this->restoreDependencies($tablesToRestore);
        } catch (\RuntimeException $error) {
            return ['ok' => false, 'backup_id' => $backupId, 'message' => $error->getMessage()];
        }
        if (!$this->restoreTablesTransactional($tablesToRestore, true, $blocked)) {
            return ['ok' => false, 'backup_id' => $backupId, 'message' => $this->engineRefusal($blocked)];
        }
        if ((string) ($backup['format'] ?? '') === 'shieldx-db-json-v2') {
            return $this->restorePartBasedBackup($backup, $tablesToRestore, $expected);
        }
        if (!$this->archiveRowsValid($backup, $tablesToRestore, null, true)) {
            return ['ok' => false, 'backup_id' => $backupId,
                'message' => $this->restoreRefusal !== '' ? $this->restoreRefusal : 'Database backup row verification failed before restore.'];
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
            $this->prepareRestoreTables($tablesToRestore, $expected);
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'message' => 'Database backup restore failed before data changes because a table schema could not be prepared.',
                'backup_id' => $backupId,
            ];
        }

        $transactionStarted = $this->beginTransaction($sessionId);
        if (!$transactionStarted) {
            $this->dropCreatedRestoreTables();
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
            $this->allowZeroIds();
            if ($expected !== null) {
                $this->lockRemovedTables();
                if (!$this->needsGuardedRestore($expected, $tablesToRestore)) {
                    $committing = true;
                    $this->commitTransaction($sessionId);
                    $this->flushObjectCache();
                    return ['ok' => true, 'message' => 'The prepared database restore is already applied.', 'backup_id' => $backupId];
                }
                $verifiedBefore = true;
            }
            $keys = $this->lockRestoreDependencies($tablesToRestore);
            $foreignKeyChecksDisabled = $this->setForeignKeyChecks(false);
            if (!$foreignKeyChecksDisabled) {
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

            $this->emptyRemovedTables();
            $this->verifyRelationships($keys);
            if ($expected !== null) {
                $this->verifyLockedRestoreTables($expected['after'], $tablesToRestore, true);
            }
            if ($foreignKeyChecksDisabled) {
                if (!$this->setForeignKeyChecks(true)) {
                    throw new \RuntimeException('Could not restore foreign-key checks.');
                }
                $foreignKeyChecksDisabled = false;
            }

            $committing = true;
            $this->commitTransaction($sessionId);
        } catch (\Throwable $error) {
            if ($foreignKeyChecksDisabled) {
                $this->setForeignKeyChecks(true);
            }
            $this->rollbackTransaction($transactionStarted);
            if (!$committing) {
                $this->dropCreatedRestoreTables();
            }

            return $this->restoreTransactionFailure($backupId, $verifiedBefore, $committing, $error);
        } finally {
            $this->restoreSqlMode();
        }
        $this->flushObjectCache();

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
     * @param array<int,array<string,mixed>> $tablesToRestore
     * @param array<string,mixed>|null $expected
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
        if (!$this->archiveRowsValid($backup, $tablesToRestore, $zip, true)) {
            $zip->close();
            return ['ok' => false, 'backup_id' => $backupId,
                'message' => $this->restoreRefusal !== '' ? $this->restoreRefusal
                    : __('Database backup page verification failed. No tables were changed.', 'xerotact-shield-x-security')];
        }
        try {
            $this->prepareRestoreTables($tablesToRestore, $expected);
        } catch (\Throwable $error) {
            $zip->close();
            return [
                'ok' => false,
                'message' => 'Database backup restore failed before data changes because a table schema could not be prepared.',
                'backup_id' => $backupId,
            ];
        }
        $transactionStarted = $this->beginTransaction($sessionId);
        if (!$transactionStarted) {
            $this->dropCreatedRestoreTables();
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
            $this->allowZeroIds();
            if ($expected !== null) {
                $this->lockRemovedTables();
                if (!$this->needsGuardedRestore($expected, $tablesToRestore)) {
                    $committing = true;
                    $this->commitTransaction($sessionId);
                    $this->flushObjectCache();
                    $zip->close();
                    return ['ok' => true, 'message' => 'The prepared database restore is already applied.', 'backup_id' => $backupId];
                }
                $verifiedBefore = true;
            }
            $keys = $this->lockRestoreDependencies($tablesToRestore);
            $foreignKeyChecksDisabled = $this->setForeignKeyChecks(false);
            if (!$foreignKeyChecksDisabled) {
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

            $this->emptyRemovedTables();
            $this->verifyRelationships($keys);
            if ($expected !== null) {
                $this->verifyLockedRestoreTables($expected['after'], $tablesToRestore, true);
            }
            if ($foreignKeyChecksDisabled) {
                if (!$this->setForeignKeyChecks(true)) {
                    throw new \RuntimeException('Could not restore foreign-key checks.');
                }
                $foreignKeyChecksDisabled = false;
            }
            $committing = true;
            $this->commitTransaction($sessionId);
            $zip->close();
        } catch (\Throwable $error) {
            if ($foreignKeyChecksDisabled) {
                $this->setForeignKeyChecks(true);
            }
            $this->rollbackTransaction($transactionStarted);
            if (!$committing) {
                $this->dropCreatedRestoreTables();
            }
            $zip->close();

            return $this->restoreTransactionFailure($backupId, $verifiedBefore, $committing, $error);
        } finally {
            $this->restoreSqlMode();
        }
        $this->flushObjectCache();

        return [
            'ok' => true,
            'message' => 'Database backup restored.',
            'backup_id' => $backupId,
            'tables' => $restored,
            'rows_restored' => $rowsRestored,
            'tables_skipped' => 0,
        ];
    }

    private function restoreTransactionFailure(string $backupId, bool $verifiedBefore, bool $committing, \Throwable $error): array
    {
        $message = 'Database backup restore failed. Data changes were rolled back when supported; storage engines without transactional rollback may require manual review.';
        if ($committing) {
            // The commit may have reached the database, so cached rows can no longer be trusted.
            $this->flushObjectCache();
            $message = 'The database did not confirm the restore transaction. Check the restored tables before retrying.';
        } elseif ($error->getCode() === self::RESTORE_TABLE_REFUSED) {
            $message = $error->getMessage();
        } elseif (!$verifiedBefore) {
            $message = 'A protected database table changed after the backup or could not be verified. No restore was applied.';
        }
        $changed = !$committing && !$verifiedBefore ? $this->changedRestoreTables : [];
        return ['ok' => false, 'changed_tables' => $changed, 'commit_uncertain' => $committing, 'message' => $message, 'backup_id' => $backupId];
    }

    /** Keep a stored ID of 0. Without this mode MySQL replaces it with the next automatic number. */
    private function allowZeroIds(): void
    {
        if ($this->wpdb->query("SET @shieldx_sql_mode = @@SESSION.sql_mode, SESSION sql_mode = CONCAT_WS(',', NULLIF(@@SESSION.sql_mode, ''), 'NO_AUTO_VALUE_ON_ZERO')") === false) {
            throw new \RuntimeException('The restore session could not preserve stored ID values.');
        }
    }

    private function restoreSqlMode(): void
    {
        try {
            $restored = $this->wpdb->query('SET SESSION sql_mode = COALESCE(@shieldx_sql_mode, @@SESSION.sql_mode)') !== false;
        } catch (\Throwable $error) {
            $restored = false;
        }
        if (!$restored) {
            \ShieldX\Support\ErrorLog::write('The database session kept its restore mode. It ends with this request.');
        }
    }

    /** Restored rows bypass the WordPress cache API. A cache failure must not undo a committed restore. */
    private function flushObjectCache(): void
    {
        if (!function_exists('wp_cache_flush')) {
            return;
        }
        try {
            $flushed = wp_cache_flush() !== false;
        } catch (\Throwable $error) {
            $flushed = false;
        }
        if (!$flushed) {
            \ShieldX\Support\ErrorLog::write('The object cache could not be cleared after a database restore. Clear it manually.');
        }
    }

    private function beginTransaction(?string &$sessionId): bool
    {
        if (!method_exists($this->wpdb, 'query')) {
            return false;
        }

        $sessionId = null;
        if ($this->wpdb instanceof \wpdb && !$this->wpdb instanceof TargetedWriteConnection) {
            // wpdb can reconnect and replay COMMIT on a fresh session after a disconnect.
            $sessionId = (string) $this->wpdb->get_var('SELECT CONNECTION_ID()');
            if (!ctype_digit($sessionId)) {
                return false;
            }
        }
        return $this->wpdb->query('START TRANSACTION') !== false;
    }

    private function commitTransaction(?string $sessionId): void
    {
        if (($this->wpdb instanceof TargetedWriteConnection && $this->wpdb->hasFailedQuery())
            || $this->wpdb->query('COMMIT') === false
            || ($sessionId !== null && $sessionId !== (string) $this->wpdb->get_var('SELECT CONNECTION_ID()'))) {
            throw new \RuntimeException('The database restore transaction could not be confirmed.');
        }
    }

    private function rollbackTransaction(bool $started): void
    {
        if ($started && method_exists($this->wpdb, 'query')) {
            try {
                $this->wpdb->query('ROLLBACK');
            } catch (\Throwable $error) {
                // A lost session may also reject rollback. Preserve the original restore result.
                \ShieldX\Support\ErrorLog::write('The database did not acknowledge the restore rollback.');
            }
        }
    }

    /**
     * @param array<int,array<string,mixed>> $tables
     */
    private function prepareRestoreTables(array $tables, ?array $expected): void
    {
        $this->createdRestoreTables = [];
        if ($expected === null) {
            $this->createMissingRestoreTables($tables);
            return;
        }
        $create = array_filter((array) ($expected['create'] ?? []), function (array $table): bool {
            return !$this->restoreTargetExists((string) $table['name']);
        });
        if ($create === []) {
            return;
        }
        try {
            // The tables may refer to each other, so their order must not matter.
            if (!$this->setForeignKeyChecks(false)) {
                throw new \RuntimeException('Could not prepare table schema before restore.');
            }
            foreach ($create as $table) {
                $sql = $this->missingTableSql($table);
                if ($sql === '' || $this->wpdb->query($sql) === false) {
                    throw new \RuntimeException('Could not prepare table schema before restore.');
                }
                $this->createdRestoreTables[] = (string) $table['name'];
            }
        } catch (\Throwable $error) {
            $this->dropCreatedRestoreTables();
            throw $error;
        } finally {
            $this->setForeignKeyChecks(true);
        }
    }

    /** Take back the tables that a failed restore created. A table that received rows meanwhile stays. */
    private function dropCreatedRestoreTables(): void
    {
        $tables = $this->createdRestoreTables;
        $this->createdRestoreTables = [];
        if ($tables === []) {
            return;
        }
        try {
            $this->setForeignKeyChecks(false);
            foreach ($tables as $name) {
                if ($this->wpdb->get_results('SELECT 1 FROM ' . $this->quoteIdentifier($name) . ' LIMIT 1', ARRAY_A) === []) {
                    $this->wpdb->query('DROP TABLE ' . $this->quoteIdentifier($name));
                }
            }
        } catch (\Throwable $error) {
            // An empty table that stays behind does not block the next restore.
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not remove an empty table after a failed database restore.');
        } finally {
            $this->setForeignKeyChecks(true);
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
        if (!$this->restoreTablesTransactional($tables, false)) {
            throw new \RuntimeException('Restore tables must support transactional rollback.');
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

    /** The local cursor lets the scheduler recover a job after a rejected option write. */
    public function saveScheduledCheckpoint(array $state): bool
    {
        $state['kind'] = 'scheduled_database';
        $state['job_checksum'] = $this->jobChecksum($state);
        $json = wp_json_encode($state, JSON_UNESCAPED_SLASHES);
        $path = $this->storage->sensitiveFile($this->backupJobDirectory() . '/scheduled-progress.json', true);
        return $path !== '' && $state['job_checksum'] !== '' && is_string($json) && $this->writeBackupJson($path, $json);
    }

    public function scheduledCheckpoint(): ?array
    {
        clearstatcache();
        $path = $this->storage->sensitiveFile($this->backupJobDirectory() . '/scheduled-progress.json');
        if ($path === '' || is_link($path)) {
            return null;
        }
        if (!file_exists($path)) {
            return [];
        }
        if (!is_file($path) || !is_readable($path) || filesize($path) > 4096) {
            return null;
        }
        $state = \ShieldX\Support\Json::decodeArray((string) file_get_contents($path), 4096);
        if (($state['kind'] ?? '') !== 'scheduled_database' || !$this->jobChecksumValid($state)
            || !is_string($state['backup_id'] ?? null) || $this->backupPath($state['backup_id']) === '') {
            return null;
        }
        unset($state['kind'], $state['job_checksum']);
        return $state;
    }

    /** A job file remains until its archive is complete. */
    public function hasUnfinishedBackup(string $id): bool
    {
        $path = $this->backupJobPath($id);

        return $path !== '' && is_file($path);
    }

    public function clearScheduledCheckpoint(): bool
    {
        $path = $this->storage->sensitiveFile($this->backupJobDirectory() . '/scheduled-progress.json');
        return $path !== '' && !is_link($path) && (!file_exists($path) || (is_file($path) && $this->deleteFileInsideRoot($path, $this->backupJobDirectory())));
    }

    private function recoverScheduledArchive(string $id): ?array
    {
        $path = $this->existingBackupPath($id);
        $archive = $path !== '' ? $this->readVerifiedLocalBackup($path, $id) : null;
        if (!$archive || ($archive['backup_id'] ?? '') !== $id || !empty($archive['setup_restore_id'])
            || !empty($archive['restore_intent']) || !empty($archive['pre_change_restore'])) {
            return null;
        }
        $state = [
            'ok' => true, 'status' => 'completed', 'backup_id' => $id, 'path' => $path,
            'size' => (int) filesize($path), 'tables' => count((array) ($archive['tables'] ?? [])),
            'rows_exported' => (int) ($archive['rows_exported'] ?? 0),
            'created_at' => (string) ($archive['created_at'] ?? ''),
            'row_export_mode' => (string) ($archive['row_export_mode'] ?? ''),
            'warning_count' => (int) ($archive['warning_count'] ?? 0),
            'warning_details' => $this->sanitizeWarningDetails((array) ($archive['warning_details'] ?? [])),
            'restore_engines' => (array) ($archive['restore_engines'] ?? []),
        ];
        if (!$this->readBackupMetadata($path)) {
            $this->writeBackupMetadata($path, $state);
        }
        return $state;
    }

    /** Only reuse a completed local archive, never a new dump of the current database. */
    public function retryScheduledUpload(string $id, string $destination, string $digest = ''): array
    {
        $path = $this->existingBackupPath($id);
        $metadata = $path !== '' ? $this->readBackupMetadata($path) : null;
        // A pre-upgrade cursor has no capture digest. Authenticate the archive,
        // even when a complete sidecar survived the interruption.
        if ($digest === '' || !$metadata) {
            $local = $this->recoverScheduledArchive($id);
        } elseif (($metadata['backup_id'] ?? '') === $id && empty($metadata['setup_restore_id'])
            && empty($metadata['pre_change_restore']) && !empty($metadata['metadata_complete'])) {
            $local = ['ok' => true, 'path' => $path, 'backup_id' => $id, 'status' => 'completed'] + $metadata;
        }
        $local = $local ?? ['status' => 'failed', 'backup_id' => $id,
            'message' => __('The scheduled database archive is unavailable or failed verification.', 'xerotact-shield-x-security')];
        if ($digest !== '') {
            $local['archive_sha256'] = $digest;
        }
        return BackupStorageManager::fromWordPress()->deliverScheduled($id, $local, $destination);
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
        $this->checkInvisiblePages($payload);
        $usePartArchive = !empty($payload['restore_intent']) || $this->progressiveBackupNeedsPartArchive($backupId, $job);
        $streamed = $usePartArchive
            ? $this->writeProgressiveBackupPartArchive($jsonPath, $backupId, $job, $path)
            : $this->writeProgressiveBackupStream($jsonPath, $job);
        clearstatcache(true, $jsonPath);
        if (!empty($streamed['ok']) && (int) filesize($jsonPath) > BackupZip::MAX_DATABASE_PAYLOAD_BYTES) {
            // Every reader refuses a larger list, so this copy could never be restored.
            $this->removeTemporaryFile($path);
            $streamed = ['ok' => false, 'message' => 'The list of saved tables is too large to be read again. No database backup was kept.'];
        }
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

        if (!$this->captureConsistent($path, $backupId, array_column($payload['tables'], 'name'))) {
            $this->removeTemporaryFile($path);
            $job['status'] = 'failed';
            $job['message'] = 'Could not verify related backup rows. Retry capture when the site is quiet and check temporary table permissions.';
            $this->writeBackupJob($backupId, $job);
            return $this->publicProgressiveBackupState($job);
        }

        $job['status'] = 'completed';
        $job['message'] = trim('Database backup created. ' . (string) ($job['scope_notice'] ?? ''));
        $job['path'] = $path;
        $job['size'] = is_file($path) ? (int) filesize($path) : 0;
        $job['warning_count'] = (int) ($streamed['warning_count'] ?? 0);
        $job['warning_details'] = $this->sanitizeWarningDetails((array) ($streamed['warning_details'] ?? []));
        $job['restore_engines'] = (array) ($streamed['restore_engines'] ?? []);
        $job['updated_at'] = gmdate('c');
        $state = $this->publicProgressiveBackupState($job);
        $state['integrity_checked'] = true;
        $destination = empty($job['sync_remote']) ? '' : (string) ($job['drive_destination'] ?? ScheduledTransferQueue::UNBOUND);
        $this->writeBackupMetadata($path, $state + ['manual_destination' => $destination]);
        if (empty($state['pre_change_restore']) && empty($state['setup_restore_id']) && empty($job['setup_restore_id']) && empty($job['payload']['setup_restore_id'])) {
            BackupIntegrity::remember('database', (string) $state['backup_id']);
        }
        $this->removeBackupJob($backupId);
        $this->resumableJobs->complete('database_backup', $backupId);

        if ($destination === '') {
            return $state;
        }
        $state['archive_sha256'] = (string) hash_file('sha256', $path);
        return self::finishManualDelivery(BackupStorageManager::fromWordPress()->deliverScheduled($backupId, $state, $destination));
    }

    public function retryManualUpload(string $id, string $destination, string $digest): array
    {
        return self::finishManualDelivery($this->retryScheduledUpload($id, $destination, $digest));
    }

    private static function finishManualDelivery(array $result): array
    {
        if (($result['remote_status'] ?? '') === 'uploaded') {
            $result['percent'] = 100;
            $result['scope_label'] = __('Database backup uploaded to Google Drive.', 'xerotact-shield-x-security');
        }
        if (($result['retire_local'] ?? null) instanceof \Closure) {
            $result['retire_local']();
            unset($result['retire_local']);
            $result['local_exists'] = is_file((string) ($result['path'] ?? ''));
        }
        return $result;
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
            $pageOffset = 0;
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
                $pageOffset = $this->advanceBackupPage($basename, (int) $tableIndex, $pageOffset, $pageRows);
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
            if ($pageOffset !== $table['rows_exported']) {
                throw new \RuntimeException('Database backup page count does not match the saved export.');
            }
            if ($inlineAllowed && $inlineRows !== []) {
                $table['rows'] = $inlineRows;
            }
            $tableCount++;
            $rowsExported += (int) $table['rows_exported'];
            $tables[] = $table;
        }

        $restoreEngines = $this->restoreEngines($tables);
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
            'restore_engines' => $restoreEngines,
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
            'restore_engines' => $restoreEngines,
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
        $restoreEngines = $this->restoreEngines($tables);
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
                $pageOffset = 0;
                foreach ($this->progressiveBackupPagePaths($backupId, (int) $tableIndex) as $pagePath) {
                    $raw = file_get_contents($pagePath);
                    $rows = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
                    if (!is_array($rows)) {
                        throw new \RuntimeException('A progressive database backup row page could not be read.');
                    }
                    $pageOffset = $this->advanceBackupPage(FileStorage::logicalFilename($pagePath), (int) $tableIndex, $pageOffset, $rows);
                    foreach ($rows as $row) {
                        if (!$firstRow) {
                            $writePayload(',');
                        }
                        $firstRow = false;
                        $writePayload($json($row));
                    }
                }

                $writePayload(']');
                if ($pageOffset !== (int) ($table['rows_exported'] ?? -1)) {
                    throw new \RuntimeException('Database backup page count does not match the saved export.');
                }
                $writePayload(',"rows_exported":' . $pageOffset);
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
            if (!fflush($handle) || ftell($handle) !== (fstat($handle)['size'] ?? null)) {
                throw new \RuntimeException('Could not verify database backup length.');
            }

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
            'restore_engines' => $restoreEngines,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param array<string,mixed> $job
     * @return int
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
            'created_at' => (string) ($job['created_at'] ?? '') ?: self::createdAtFromId((string) ($job['backup_id'] ?? '')),
            'message' => (string) ($job['message'] ?? ''),
            'paused_reason' => (string) ($job['paused_reason'] ?? ''),
            'path' => (string) ($job['path'] ?? ''),
            'size' => (int) ($job['size'] ?? 0),
            'warning_count' => max(0, (int) ($job['warning_count'] ?? 0)),
            'warning_details' => $this->sanitizeWarningDetails((array) ($job['warning_details'] ?? [])),
            'restore_engines' => (array) ($job['restore_engines'] ?? []),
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

    private function advanceBackupPage(string $name, int $table, int $offset, array $rows): int
    {
        if ($name !== sprintf('table-%06d-page-%012d.json', $table, $offset) || !$rows) {
            throw new \RuntimeException('Database backup pages are missing or out of order.');
        }
        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new \RuntimeException('Database backup contains an invalid row.');
            }
        }
        return $offset + count($rows);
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
        if (isset($original, $decoded) && is_string($original) && is_array($decoded) && !array_key_exists('job_checksum', $decoded)) {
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
        return (function_exists('wp_salt') ? (string) wp_salt('auth') : 'shieldx-database-backup-job') . BackupScope::binding();
    }

    private function removeBackupJob(string $backupId): void
    {
        // Remove the job before its pages. A job without pages would fail a backup that is complete.
        $this->durableJobs->delete('database_backup', $backupId);
        $path = $this->backupJobPath($backupId);
        if ($path !== '' && is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes private progressive DB-backup job state after successful completion.
            unlink($path);
        }
        $progressiveDataDirectory = $this->progressiveBackupDataDirectory($backupId);
        if ($progressiveDataDirectory !== '') {
            $this->removeDirectory($progressiveDataDirectory);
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
        $restoreEngines = [];
        $payloadBytes = 0;
        $snapshot = '';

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
            // One snapshot covers every InnoDB table. Other engines are compared before and after the copy.
            $snapshot = $this->beginSnapshot();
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
                $schema = $this->createSql($table);
                $restoreEngines[$table] = self::schemaEngine($schema);
                $writePayload(',"create_sql":' . $json($schema));
                $writePayload(',"rows":[');

                $firstRow = true;
                $tableRows = 0;
                $rowOffset = 0;
                $rowCursor = '';
                $checksum = null;
                $cursorColumn = $this->tableNumericPrimaryKeyColumn($table);
                $keyColumns = $cursorColumn === '' ? $this->tableKeysetColumns($table) : [];
                while ($completeTableExport || $rowOffset < $maxRows) {
                    $ensureWithinTime();
                    $limit = $completeTableExport ? 1000 : min(1000, $maxRows - $rowOffset);
                    $rows = $this->tableRowsPage($table, $limit, $rowOffset, $cursorColumn, $rowCursor, $keyColumns);
                    $count = count($rows);
                    if ($rowOffset === 0 && $checksum === null && $count === $limit
                        && (($cursorColumn === '' && $keyColumns === []) || $this->tableUniqueIndexes($table) !== [])
                        && ($snapshot === '' || !$this->tableIsTransactional($table))) {
                        $checksum = $this->tableChecksum($table);
                        continue;
                    }
                    $ensureWithinTime();
                    if ($count === 0) {
                        break;
                    }
                    if ($cursorColumn !== '') {
                        $rowCursor = $this->progressiveCursorValue($rows, $cursorColumn);
                        if ($rowCursor === '') {
                            throw new \RuntimeException('A numeric primary-key cursor could not be checkpointed.');
                        }
                    } elseif ($keyColumns !== []) {
                        $rowCursor = $this->keysetCursor($rows, $keyColumns);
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

                if ($checksum !== null && $checksum !== $this->tableChecksum($table)) {
                    throw $this->unstableTable($table);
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
            if ($snapshot !== '' && $snapshot !== (string) $this->wpdb->get_var('SELECT CONNECTION_ID()')) {
                throw new \RuntimeException('The database connection changed during the backup. Try again.');
            }
            $this->endSnapshot($snapshot);
            $snapshot = '';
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
            if (!fflush($handle) || ftell($handle) !== (fstat($handle)['size'] ?? null)) {
                throw new \RuntimeException('Could not verify database backup length.');
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private backup JSON alongside deny rules.
            chmod($temporary, 0600);
        } catch (\Throwable $exception) {
            $this->endSnapshot($snapshot);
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
            'restore_engines' => $restoreEngines,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param resource $handle
     */
    private function writeStreamChunk($handle, string $chunk): void
    {
        $length = strlen($chunk);
        $offset = 0;
        while ($offset < $length) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Private JSON stream.
            $written = fwrite($handle, $offset === 0 ? $chunk : substr($chunk, $offset));
            if (!$written) {
                throw new \RuntimeException('Could not write database backup chunk.');
            }
            $offset += $written;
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
        if (file_put_contents($temporary, $json, LOCK_EX) !== strlen($json)) {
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
            'restore_engines' => (array) ($metadata['restore_engines'] ?? []),
            'path' => $backupPath,
            'size' => is_file($backupPath) ? (int) filesize($backupPath) : (int) ($metadata['size'] ?? 0),
            'archive_format' => substr($backupPath, -4) === '.zip' ? 'zip' : 'json',
            'metadata_complete' => true,
        ];
        if (($metadata['manual_destination'] ?? '') !== '') {
            $payload['manual_destination'] = (string) $metadata['manual_destination'];
        }
        if (BackupScope::multisite()) {
            $payload['signature'] = $this->signPayload($payload);
        }
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);
        if (is_string($json)) {
            $this->writeBackupJson($path, $json . "\n");
        }
    }

    /**
     * @return array<string,mixed>|null
     */
    public function completionWarnings(string $id): array
    {
        if (!preg_match('/^db-\d{8}-\d{6}-[a-f0-9]{32}$/D', $id)) {
            return [];
        }
        $path = $this->existingBackupPath($id);
        return $path !== '' ? ($this->readBackupMetadata($path) ?? []) : [];
    }

    private function readBackupMetadata(string $backupPath): ?array
    {
        $path = $this->backupMetadataPath($backupPath);
        if ($path === '' || !is_readable($path)) {
            return null;
        }

        $raw = file_get_contents($path);
        $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArray($raw, 65536) : null;
        if (BackupScope::multisite() && (!is_array($decoded) || !is_string($decoded['signature'] ?? null)
            || !$this->signedHereOrBeforeMove($decoded, function (string $folder) use ($decoded): bool {
                return hash_equals($this->signPayload($decoded, $folder), $decoded['signature']);
            }))) {
            return null;
        }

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
        return self::backupCleanupCutoff($beforeDate) !== null;
    }

    /** Calendar dates in all backup cleanup screens use the WordPress site timezone. */
    public static function backupCleanupCutoff(string $beforeDate): ?int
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

        $zone = function_exists('wp_timezone') ? wp_timezone() : new \DateTimeZone('UTC');
        $cutoff = (new \DateTimeImmutable($beforeDate, $zone))->getTimestamp();
        if ($cutoff > (new \DateTimeImmutable('today', $zone))->getTimestamp()) {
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
        $id = substr($filename, -4) === '.zip' ? substr($filename, 0, -4) : '';
        $created = self::createdAtFromId($id);

        return $created === '' ? null : ['backup_id' => $id, 'created_at' => $created];
    }

    /** A backup ID holds its UTC start time. */
    public static function createdAtFromId(string $id): string
    {
        if (!preg_match('/^db-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}$/D', $id, $matches)) {
            return '';
        }

        [$year, $month, $day, $hour, $minute, $second] = array_map('intval', array_slice($matches, 1));
        if (!checkdate($month, $day, $year) || $hour > 23 || $minute > 59 || $second > 59) {
            return '';
        }

        return sprintf('%04d-%02d-%02dT%02d:%02d:%02d+00:00', $year, $month, $day, $hour, $minute, $second);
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

    /** @return list<string> Tables outside this site that its tables may reference but a site restore never replaces. */
    public function sharedNetworkTables(): array
    {
        if (!BackupScope::multisite() || !is_object($this->wpdb) || !method_exists($this->wpdb, 'tables')) {
            return [];
        }

        $tables = BackupScope::globalTables($this->wpdb);
        foreach ($this->otherSiteLinks() as [$kind, , $other]) {
            if ($kind === 'live') {
                $tables[] = $other;
            }
        }

        return array_values(array_unique($tables));
    }

    /** @return list<array{0:string,1:string,2:string}> Kind of link, table of this site, linked table outside this site. */
    private function otherSiteLinks(): array
    {
        $links = [];
        try {
            $scope = array_fill_keys(BackupScope::siteTables($this->wpdb), true);
            foreach ($this->relationshipRows() as $row) {
                $kind = $this->relationshipKind($row, $scope);
                if ($kind === 'live' || $kind === 'crossing') {
                    $child = (string) $row['child_name'];
                    $parent = (string) $row['parent_name'];
                    $link = !empty($row['child_local']) && isset($scope[$child]) ? [$kind, $child, $parent] : [$kind, $parent, $child];
                    $links[implode('|', $link)] = $link;
                }
            }
        } catch (\Throwable $error) {
            // The restore repeats this check and refuses what it cannot verify.
            return array_values($links);
        }

        return array_values($links);
    }

    /** Linked tables of another site are reported with the backup, not first when it has to be restored. */
    private function linkNotice(): string
    {
        if (!BackupScope::multisite() || !is_callable([$this->wpdb, 'get_results'])) {
            return '';
        }
        $names = ['crossing' => [], 'live' => []];
        foreach ($this->otherSiteLinks() as [$kind, $table, $other]) {
            if ($kind === 'crossing' || !BackupScope::isGlobalTable($this->wpdb, $other)) {
                $names[$kind][] = $table . ' (' . $other . ')';
            }
        }
        $notice = [];
        foreach (array_filter($names) as $kind => $links) {
            $notice[] = sprintf(
                $kind === 'crossing'
                    /* translators: %s: database tables, each followed by the linked table in parentheses. */
                    ? __('Linked by a foreign key from outside this site, so leave these tables out when you restore this backup: %s.', 'xerotact-shield-x-security')
                    /* translators: %s: database tables, each followed by the linked table in parentheses. */
                    : __('Linked by a foreign key to a table of another site, which must still hold the related rows when you restore this backup: %s.', 'xerotact-shield-x-security'),
                implode(', ', array_slice($links, 0, 20)) . (count($links) > 20 ? ', …' : '')
            );
        }

        return implode(' ', $notice);
    }

    /** Name the tables a backup leaves out or cannot place, so shared data is not assumed to be saved. */
    private function scopeNotice(): string
    {
        $notices = [];
        $excluded = BackupScope::excludedTables($this->wpdb);
        if ($excluded !== []) {
            $notices[] = sprintf(
                BackupScope::multisite()
                    /* translators: %s: comma-separated database table names. */
                    ? __('Not included, because they are shared by the network or belong to another site: %s.', 'xerotact-shield-x-security')
                    /* translators: %s: comma-separated database table names. */
                    : __('Not included, because they belong to another WordPress site in the same database: %s.', 'xerotact-shield-x-security'),
                self::tableNameList($excluded)
            );
        }
        $unclear = BackupScope::unclearTables($this->wpdb);
        if ($unclear !== []) {
            $notices[] = sprintf(
                /* translators: %s: comma-separated database table names. */
                __('These tables are included, but they can also belong to another WordPress site in the same database. A restore of this backup replaces them: %s.', 'xerotact-shield-x-security'),
                self::tableNameList($unclear)
            );
        }
        $notices[] = $this->linkNotice();

        return implode(' ', array_filter($notices));
    }

    /**
     * @return array<int,string>
     */
    private function discoverTables(?bool &$unsupported = null): array
    {
        $checkSelection = $unsupported !== null;
        $unsupported = false;
        if (!$this->hasDatabase() || !method_exists($this->wpdb, 'get_results') || !method_exists($this->wpdb, 'prepare') || !method_exists($this->wpdb, 'esc_like')) {
            return [];
        }

        if (BackupScope::multisite()) {
            $names = array_filter(BackupScope::siteTables($this->wpdb), static function (string $name): bool {
                return preg_match('/_sxr[psolf]_[a-f0-9]{10}$/D', $name) !== 1;
            });
            $valid = array_filter($names, [$this, 'validTableName']);
            $unsupported = count($valid) !== count($names);

            return $unsupported && !$checkSelection ? [] : array_values($valid);
        }
        $prefix = (string) $this->wpdb->prefix;
        $like = $this->wpdb->esc_like($prefix) . '%';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Enumerates local WordPress tables for a user-requested private backup.
        $rows = $this->wpdb->get_results($this->wpdb->prepare('SHOW FULL TABLES LIKE %s', $like), defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        if (!is_array($rows)) {
            return [];
        }

        $names = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }

            $tableName = '';
            $tableType = 'BASE TABLE';
            foreach ($row as $key => $value) {
                $key = (string) $key;
                if (strcasecmp($key, 'table_type') === 0) {
                    $tableType = strtoupper((string) $value);
                } elseif ($tableName === '') {
                    $tableName = (string) $value;
                }
            }

            if ($tableType === 'BASE TABLE') {
                $names[] = $tableName;
            }
        }

        $names = BackupScope::configuredNames($this->wpdb, $names);
        $tables = [];
        $other = array_diff(BackupScope::foreignTables($this->wpdb, $names)['other'], array_keys(array_filter($this->otherSiteUndo)));
        foreach (array_diff($names, $other) as $tableName) {
            if (!$this->validTableName($tableName)) {
                $unsupported = true;
                if (!$checkSelection) {
                    return [];
                }
                continue;
            }

            if (preg_match('/_sxr[psolf]_[a-f0-9]{10}$/D', $tableName) !== 1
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
        $requested = BackupScope::configuredNames($this->wpdb, array_map(static function ($table): string {
            return is_string($table) ? trim($table) : '';
        }, $requested));
        foreach ($requested as $table) {
            if ($table === '' || !isset($availableMap[$table])) {
                return [];
            }
            $selected[] = $table;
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
    private function tableRowsPage(string $table, int $limit, int $offset, string $cursorColumn = '', string $cursorValue = '', array $keyColumns = []): array
    {
        if (!$this->validTableName($table)) {
            throw new \RuntimeException('Invalid database backup table.');
        }

        $limit = max(1, min(1000, $limit));
        $offset = max(0, $offset);
        if ($cursorValue !== '' && $keyColumns !== []) {
            $query = $this->prepareTableRowsTupleQuery($table, $keyColumns, $cursorValue, $limit);
        } else {
            $query = $cursorColumn !== '' && $cursorValue !== ''
                ? $this->prepareTableRowsKeysetQuery($table, $cursorColumn, $cursorValue, $limit)
                : $this->prepareTableRowsQuery($table, $limit, $offset);
        }
        if ($query === '') {
            throw new \RuntimeException('Could not prepare a database backup page query.');
        }

        $rows = $this->withoutCharsetGuess($query, function () use ($query) {
            return $this->wpdb->get_results($query, defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        });
        if (!is_array($rows) || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('Could not read a database backup page.');
        }
        // SQL returns scalars. Preserve bytes that cannot be represented as a JSON string.
        foreach ($rows as &$row) {
            foreach ($row as &$value) {
                if (is_string($value) && preg_match('//u', $value) !== 1) {
                    $value = ['shieldx_binary_hex' => bin2hex($value)];
                }
            }
            unset($value);
        }
        unset($row);
        return $rows;
    }

    private function decodeDatabaseRow(array $row): array
    {
        foreach ($row as &$value) {
            if (is_array($value)) {
                $hex = $value['shieldx_binary_hex'] ?? null;
                if (count($value) !== 1 || !is_string($hex) || !ctype_xdigit($hex) || strlen($hex) % 2 !== 0) {
                    throw new \RuntimeException('Invalid binary database backup value.');
                }
                $value = hex2bin($hex);
            }
        }
        unset($value);
        return $row;
    }

    /** SHOW CREATE keeps the original column definitions even for a missing live table. */
    private function invisibleArchiveFields(string $sql): array
    {
        $fields = [];
        foreach (explode("\n", $sql) as $definition) {
            if (preg_match('/^\s*`((?:``|[^`])+)`\s+.*\bINVISIBLE\b/i', $definition, $match)
                && !preg_match('/\bGENERATED\s+ALWAYS\b/i', $definition)) {
                $fields[str_replace('``', '`', $match[1])] = true;
            }
        }
        return $fields;
    }

    private function requireInvisibleFields(array $rows, array $required): void
    {
        if (!$required) {
            return;
        }
        foreach ($rows as $row) {
            if (!is_array($row) || array_diff_key($required, $row)) {
                throw new \RuntimeException('The archive lacks values for invisible columns. Create a new backup.');
            }
        }
    }

    private function columnMetadata(string $table): array
    {
        $sql = $this->prepareIdentifierSql('SHOW FULL COLUMNS FROM %i', $table);
        $metadata = $sql !== '' ? $this->wpdb->get_results($sql, defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A') : null;
        if (!is_array($metadata) || !empty($this->wpdb->last_error)) {
            throw new \RuntimeException('Could not verify column metadata.');
        }
        return $metadata;
    }

    private static function isBitColumn(array $column): bool
    {
        return preg_match('/^bit\b/i', (string) ($column['Type'] ?? $column['type'] ?? '')) === 1;
    }

    private function exportSelect(string $table): string
    {
        $columns = [];
        $explicit = false;
        foreach ($this->columnMetadata($table) as $column) {
            if ((string) ($column['Field'] ?? '') !== '') {
                $field = $this->quoteIdentifier((string) $column['Field']);
                $bit = self::isBitColumn($column);
                // Database drivers return BIT either as bytes or as a number. Always export the number.
                $columns[] = $bit ? 'CAST(' . $field . ' AS UNSIGNED) AS ' . $field : $field;
                $explicit = $explicit || $bit || stripos((string) ($column['Extra'] ?? ''), 'INVISIBLE') !== false;
            }
        }
        // A wildcard omits invisible fields. Use the server's full ordered list in that case.
        $from = $this->prepareIdentifierSql('FROM %i', $table);
        return $from === '' ? '' : 'SELECT ' . ($explicit ? implode(', ', $columns) : '*') . ' ' . $from;
    }

    private function prepareTableRowsKeysetQuery(string $table, string $column, string $cursor, int $limit): string
    {
        if (!$this->validTableName($table) || $column === ''
            || preg_match('/^-?\d+$/', $cursor) !== 1
            || !method_exists($this->wpdb, 'prepare')) {
            return '';
        }

        $identifierSql = $this->exportSelect($table);
        if ($identifierSql === '') {
            return '';
        }

        $prepared = $this->wpdb->prepare(
            self::preparableSql($identifierSql . ' WHERE ' . $this->quoteIdentifier($column)) . ' > %s ORDER BY '
                . self::preparableSql($this->quoteIdentifier($column)) . ' LIMIT %d',
            $cursor,
            $limit
        );

        return is_string($prepared) ? $prepared : '';
    }

    private function prepareTableRowsQuery(string $table, int $limit, ?int $offset = null): string
    {
        $identifierSql = $this->exportSelect($table);
        if ($identifierSql === '' || !method_exists($this->wpdb, 'prepare')) {
            return '';
        }

        $sql = self::preparableSql($identifierSql . $this->tableOrderBySql($table));
        if ($offset === null) {
            $prepared = $this->wpdb->prepare($sql . ' LIMIT %d', $limit);
        } else {
            $prepared = $this->wpdb->prepare($sql . ' LIMIT %d, %d', $offset, $limit);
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
            $column = (string) ($row['Column_name'] ?? $row['column_name'] ?? '');
            if ($column === '') {
                throw new \RuntimeException('Cannot export an incomplete primary key.');
            }
            $columns[] = $column;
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
        $type = '';
        foreach (is_array($rows) ? $rows : [] as $row) {
            // The comparison above may also find a name with another accent.
            if (($row['Field'] ?? $column) === $column) {
                $type = (string) ($row['Type'] ?? $row['type'] ?? '');
                break;
            }
        }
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

        $pattern = '/^\s*CREATE\s+TABLE\s+`?(' . preg_quote($table, '/') . ')`?\s*\(/i';

        // On a server with case-sensitive names, wp_posts and WP_posts can belong to two different sites.
        return preg_match($pattern, $sql, $match) === 1 && ($match[1] === $table || BackupScope::configuredNames($this->wpdb, [$match[1]]) === [$table]);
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
     * @param array<int,array<string,mixed>> $tables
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
            $row = $this->tableStatus($name);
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
                $raw = BackupZip::readEntry($zip, (string) $page['path'], BackupZip::MAX_MANIFEST_BYTES, (int) ($page['bytes'] ?? -1));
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
            $row = is_array($row) ? $this->decodeDatabaseRow($row) : [];
            if (!isset($row['option_value']) || !is_string($row['option_value'])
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
        $generated = [];
        $required = [];
        $targets = [];
        $metadata = $this->columnMetadata($table);
        foreach ($metadata as $column) {
            $targets[(string) $column['Field']] = true;
            if (self::isGeneratedColumn($column)) {
                $generated[$column['Field']] = true;
            } elseif (stripos((string) ($column['Extra'] ?? ''), 'INVISIBLE') !== false) {
                $required[$column['Field']] = true;
            }
        }
        [$bits, $texts] = self::writeColumnKinds($metadata);
        $this->requireInvisibleFields($rows, $required);

        $restored = 0;
        $batch = [];
        $batchColumns = [];
        $batchBytes = 0;

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }

            $insert = $this->cleanRestoreRow($this->decodeDatabaseRow($row), $targets);
            if ($insert === null) {
                $error = $this->unknownColumn($table);
                throw $error;
            }
            if (empty($insert)) {
                continue;
            }

            $insert = $this->withoutTargetedRevisions($table, $insert);

            $insert = array_diff_key($insert, $generated);
            if (!$insert) {
                throw new \RuntimeException('The backup row contains no writable values.');
            }
            $columns = array_keys($insert);
            if (!empty($batch) && $columns !== $batchColumns) {
                $restored += $this->insertRestoreRows($table, $batchColumns, $batch, $bits, $texts);
                $batch = [];
                $batchColumns = [];
                $batchBytes = 0;
            }

            if (empty($batchColumns)) {
                $batchColumns = $columns;
            }

            $rowBytes = $this->estimatedRestoreRowSqlBytes($insert);
            if (!empty($batch) && ($batchBytes + $rowBytes) > self::RESTORE_INSERT_BATCH_BYTES) {
                $restored += $this->insertRestoreRows($table, $batchColumns, $batch, $bits, $texts);
                $batch = [];
                $batchColumns = $columns;
                $batchBytes = 0;
            }

            $batch[] = $insert;
            $batchBytes += $rowBytes;
            if (count($batch) >= self::RESTORE_INSERT_BATCH_ROWS) {
                $restored += $this->insertRestoreRows($table, $batchColumns, $batch, $bits, $texts);
                $batch = [];
                $batchColumns = [];
                $batchBytes = 0;
            }
        }

        if (!empty($batch)) {
            $restored += $this->insertRestoreRows($table, $batchColumns, $batch, $bits, $texts);
        }

        return $restored;
    }

    /**
     * Every restored row passes here, and so does every row of the expected result.
     *
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function withoutTargetedRevisions(string $table, array $row): array
    {
        if (isset($row['option_name'], $row['option_value']) && is_string($row['option_value'])
            && strpos($row['option_value'], \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS) !== false
            && strcasecmp($table, $this->restoredOptionsTable()) === 0) {
            if ($row['option_name'] === \ShieldX\Security\RateLimitSettings::OPTION_NAME) {
                $row['option_value'] = \ShieldX\Security\RateLimitRecoveryMetadata::stripFromSerialized($row['option_value']);
            } else {
                $this->validateRestoredRateRows([$row]);
            }
        }

        return $row;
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

    /** @return array{0:array<string,bool>,1:array<string,bool>} The BIT columns, and the columns that hold text. */
    private static function writeColumnKinds(array $metadata): array
    {
        $bits = $texts = [];
        foreach ($metadata as $column) {
            $name = (string) ($column['Field'] ?? '');
            if (self::isBitColumn($column)) {
                $bits[$name] = true;
            } elseif ((string) ($column['Collation'] ?? '') !== '' || strcasecmp((string) ($column['Type'] ?? ''), 'json') === 0) {
                $texts[$name] = true;
            }
        }
        return [$bits, $texts];
    }

    /**
     * @param array<string,mixed> $row
     * @param array<string,bool>  $targets Columns that the server reported.
     * @return array<string,mixed>|null Null when a saved column has no place in the table.
     */
    private function cleanRestoreRow(array $row, array $targets = []): ?array
    {
        $insert = [];
        foreach ($row as $key => $value) {
            $column = (string) $key;
            if ($targets !== [] && !isset($targets[$column])) {
                $column = self::targetColumn($column, $targets);
                if ($column === null || array_key_exists($column, $insert)) {
                    return null;
                }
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
     * @param array<int,int|string>          $columns Names that the server reported. PHP turns a name such as 2024 into a number.
     * @param array<int,array<string,mixed>> $rows
     * @param array<string,bool>             $bits BIT columns, stored as a decimal number or as raw bytes.
     * @param array<string,bool>             $texts Columns that hold text in the character set of the connection.
     */
    private function insertRestoreRows(string $table, array $columns, array $rows, array $bits = [], array $texts = []): int
    {
        if (empty($columns) || empty($rows) || !$this->validTableName($table) || !method_exists($this->wpdb, 'prepare')) {
            return 0;
        }

        $columnSql = [];
        foreach ($columns as $column) {
            $columnSql[] = $this->quoteIdentifier((string) $column);
        }

        $args = [];
        $valueRows = [];
        $charset = $this->connectionCharset();
        foreach ($rows as $row) {
            $placeholders = [];
            foreach ($columns as $column) {
                $value = $row[$column] ?? null;
                if ($value === null) {
                    $placeholders[] = 'NULL';
                } elseif (isset($bits[$column]) && (is_int($value) || is_string($value))) {
                    // A quoted '1' would be stored as the byte 0x31, not as the number 1.
                    if (preg_match('/^[0-9]{1,20}$/D', (string) $value) === 1) {
                        $placeholders[] = (string) $value;
                    } else {
                        $placeholders[] = 'UNHEX(%s)';
                        $args[] = bin2hex((string) $value);
                    }
                } elseif (is_int($value)) {
                    $placeholders[] = '%d';
                    $args[] = $value;
                } elseif (is_float($value)) {
                    $placeholders[] = '%f';
                    $args[] = $value;
                } elseif (is_string($value) && preg_match('//u', $value) !== 1 && isset($texts[$column]) && $charset !== '') {
                    // Text of a connection without UTF-8. Plain bytes would skip the conversion to the column's character set.
                    $placeholders[] = '_' . $charset . " X'" . bin2hex($value) . "'";
                } elseif (is_string($value) && preg_match('//u', $value) !== 1) {
                    $placeholders[] = 'UNHEX(%s)';
                    $args[] = bin2hex($value);
                } else {
                    $placeholders[] = '%s';
                    $args[] = (string) $value;
                }
            }
            $valueRows[] = '(' . implode(',', $placeholders) . ')';
        }

        $sql = 'INSERT INTO ' . $this->quoteIdentifier($table) . ' (' . implode(',', $columnSql) . ')';
        $prepared = $args === [] ? $sql . ' VALUES ' . implode(',', $valueRows)
            // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- One placeholder is generated for every value above; every value is passed to prepare.
            : $this->wpdb->prepare(self::preparableSql($sql) . ' VALUES ' . implode(',', $valueRows), ...$args);
        if (!is_string($prepared) || $prepared === '') {
            throw new \RuntimeException('Could not prepare backup rows for restore.');
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Prepared immediately above; identifiers are validated and quoted by SHIELD-X.
        $written = $this->withoutCharsetGuess($prepared, function () use ($prepared) {
            return $this->wpdb->query($prepared);
        });
        if ($written === false || !$this->textStoredExactly($prepared)) {
            /* translators: %s: database table name. */
            $error = $this->restoreTableError(__('The restore stopped because the saved rows of table %s could not be written unchanged. All changes were undone.', 'xerotact-shield-x-security'), $table);
            throw $error;
        }

        return count($rows);
    }

    /** Without strict mode the server replaces a character that the column cannot hold and only leaves a warning. */
    private function textStoredExactly(string $sql): bool
    {
        if (preg_match('/[^\x00-\x7F]| X\'/', $sql) !== 1) {
            return true;
        }
        $warnings = $this->wpdb->get_results('SHOW WARNINGS', ARRAY_A);
        foreach (is_array($warnings) ? $warnings : [] as $warning) {
            // 1366: incorrect string value. 1300: invalid character string.
            if (in_array((int) ($warning['Code'] ?? 0), [1300, 1366], true)) {
                return false;
            }
        }
        return is_array($warnings);
    }

    /**
     * WordPress checks a whole statement against the most limited character set of its table, and then refuses correct text
     * in another column. The server converts every value for its own column, so let the statement pass as it is.
     *
     * @return mixed
     */
    private function withoutCharsetGuess(string $sql, callable $run)
    {
        if (preg_match('/[^\x00-\x7F]/', $sql) !== 1 || !function_exists('add_filter') || !function_exists('remove_filter')) {
            return $run();
        }
        $unchecked = static function (): string {
            return 'binary';
        };
        add_filter('pre_get_table_charset', $unchecked, PHP_INT_MAX);
        try {
            return $run();
        } finally {
            remove_filter('pre_get_table_charset', $unchecked, PHP_INT_MAX);
        }
    }

    /** A percent sign in a column name is no placeholder. */
    private static function preparableSql(string $sql): string
    {
        return (string) preg_replace_callback('/`(?:``|[^`])*`/', static function (array $match): string {
            return str_replace('%', '%%', $match[0]);
        }, $sql);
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
    private function signPayload(array $payload, ?string $folder = null): string
    {
        unset($payload['signature'], $payload['_path']);
        $this->sortRecursive($payload);
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->signatureKey($folder)) : '';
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

        return $this->signedHereOrBeforeMove($payload, function (string $folder) use ($payload, $raw, $value, $alg): bool {
            if ($alg === 'hmac-sha256-stream-v1') {
                $rawSignature = $raw !== '' ? $this->signRawStreamPayload($raw, $folder) : '';
                if ($rawSignature !== '' && hash_equals($rawSignature, $value)) {
                    return true;
                }

                return hash_equals($this->signPayloadInDocumentOrder($payload, $folder), $value);
            }

            return hash_equals($this->signPayload($payload, $folder), $value);
        });
    }

    /**
     * @param array<string,mixed> $payload
     * @param callable(string):bool $isSignedIn
     */
    private function signedHereOrBeforeMove(array $payload, callable $isSignedIn): bool
    {
        if ($isSignedIn($this->storage->baseDir())) {
            return true;
        }
        $created = $payload['created_at'] ?? '';
        foreach ($this->storage->earlierFolders(is_string($created) ? $created : '') as $folder) {
            if ($isSignedIn($folder)) {
                return true;
            }
        }

        return false;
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

    private function signRawStreamPayload(string $raw, ?string $folder = null): string
    {
        $trimmed = rtrim($raw);
        if (preg_match('/,"signature"\s*:\s*\{\s*"alg"\s*:\s*"hmac-sha256-stream-v1"\s*,\s*"value"\s*:\s*"[a-f0-9]{64}"\s*\}\s*\}\z/s', $trimmed, $match) !== 1) {
            return '';
        }

        $unsigned = substr($trimmed, 0, -strlen($match[0])) . '}';

        return hash_hmac('sha256', $unsigned, $this->signatureKey($folder));
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function signPayloadInDocumentOrder(array $payload, ?string $folder = null): string
    {
        unset($payload['signature'], $payload['_path']);
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->signatureKey($folder)) : '';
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

    private function signatureKey(?string $folder = null): string
    {
        $salt = function_exists('wp_salt') ? (string) wp_salt('auth') : '';

        return hash('sha256', $salt . '|shieldx-db-backup|' . ($folder ?? $this->storage->baseDir()) . BackupScope::binding(), true);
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
        $created = $archive->create([[
            PCLZIP_ATT_FILE_NAME => $jsonPath,
            PCLZIP_ATT_FILE_NEW_FULL_NAME => FileStorage::logicalFilename($jsonPath),
        ]]);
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

        return class_exists('\PclZip', false) && defined('PCLZIP_ATT_FILE_NAME') && defined('PCLZIP_ATT_FILE_NEW_FULL_NAME');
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
        if (!class_exists('ZipArchive') || !is_file($path)) {
            return null;
        }
        $size = filesize($path);
        if (!is_int($size) || $size < 1 || $size > BackupZip::MAX_ARCHIVE_BYTES) {
            return null;
        }
        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            return null;
        }
        $manifestName = $backupId . '.json';
        try {
            $contents = $zip->numFiles <= BackupZip::MAX_ENTRIES
                ? BackupZip::readEntry($zip, $manifestName, BackupZip::MAX_DATABASE_PAYLOAD_BYTES)
                : null;
        } finally {
            $zip->close();
        }
        if ($contents !== null && CryptoBox::isProtected($contents)) {
            $contents = $this->revealRestoreArchivePart($contents, $backupId, $manifestName);
        }
        $decoded = \ShieldX\Support\Json::decodeArrayRaw($contents, BackupZip::MAX_DATABASE_PAYLOAD_BYTES);
        return is_array($decoded) && is_string($contents) ? ['raw' => $contents, 'decoded' => $decoded] : null;
    }

    private function archiveTablesAllowed(array $manifest): bool
    {
        if (!BackupScope::multisite()) {
            return true;
        }
        $tables = $manifest['tables'] ?? [];
        $names = is_array($tables) ? array_column($tables, 'name') : [];
        return is_array($tables) && count($tables) === count($names) && BackupScope::allowsTables($this->wpdb, $names, (string) ($manifest['setup_restore_id'] ?? ''));
    }

    /**
     * Verify signed pages under the same shared lock used for restores. Only counters and
     * an identity digest may survive a request. The optional offline writer receives
     * decoded pages, including those protected with the source installation's salts.
     */
    public function verifyArchiveIntegrity(string $id, float $seconds = 4.0, array $cursor = [], ?callable $writer = null): array
    {
        $deadline = microtime(true) + max(0, $seconds);
        $path = $this->backupPath($id);
        if ($path === '' || !is_file($path)) {
            return ['status' => 'missing'];
        }
        if (is_link($path) || !is_readable($path) || !class_exists('ZipArchive') || !($lock = $this->openCleanupLock(LOCK_SH))) {
            return ['status' => 'unavailable'];
        }
        $zip = new \ZipArchive();
        $opened = false;
        $bad = ['status' => 'invalid'];
        try {
            $stat = stat($path);
            $backup = $this->readVerifiedLocalBackup($path, $id);
            if (!$stat || !$backup || empty($backup['tables']) || !empty($backup['setup_restore_id'])
                || !in_array($backup['format'] ?? '', ['shieldx-db-json-v1', 'shieldx-db-json-v2'], true)
                || (isset($backup['table_count']) && (int) $backup['table_count'] !== count($backup['tables']))) {
                return $bad;
            }
            if (!empty($backup['truncated_tables'])) {
                return ['status' => 'incomplete'];
            }
            $identity = hash('sha256', implode('|', [$id, $stat['ino'], $stat['ctime'], $stat['mtime'], $stat['size'], $backup['signature']['value'] ?? '']));
            if ($cursor && ($cursor['identity'] ?? '') !== $identity) {
                return ['status' => 'changed'];
            }
            $opened = $zip->open($path, \ZipArchive::CHECKCONS) === true;
            if (!$opened) {
                return $bad;
            }
            $tables = array_values($backup['tables']);
            $i = (int) ($cursor['table'] ?? 0);
            $j = (int) ($cursor['page'] ?? 0);
            $rows = (int) ($cursor['rows'] ?? 0);
            if ($i < 0 || $j < 0 || $rows < 0 || !isset($tables[$i])) {
                return $bad;
            }
            if ($writer) {
                $meta = $backup;
                unset($meta['tables'], $meta['_path'], $meta['signature']);
                $writer($id . '/metadata.json', $meta);
            }
            while (isset($tables[$i])) {
                $table = $tables[$i];
                $pages = $table['pages'] ?? [];
                if (!is_array($pages) || !empty($table['truncated']) || (!$pages && !isset($table['rows']) && !isset($table['pages']))) {
                    return ['status' => 'incomplete'];
                }
                if ($writer && !$j) {
                    $schema = $table;
                    unset($schema['rows'], $schema['pages']);
                    $writer($id . '/' . $i . '/table.json', $schema);
                }
                $batch = $pages ? $this->readRestorePage($backup, $zip, $pages[$j]) : ($table['rows'] ?? []);
                if (!is_array($batch)) {
                    return $bad;
                }
                $this->requireInvisibleFields($batch, $this->invisibleArchiveFields((string) ($table['create_sql'] ?? '')));
                $rows += count($batch);
                if ($writer) {
                    $writer($id . '/' . $i . '/' . $j . '.json', $batch);
                }
                unset($batch);
                if (++$j >= count($pages)) {
                    if ($rows !== (int) ($table['rows_exported'] ?? -1)) {
                        return $bad;
                    }
                    $j = $rows = 0;
                    ++$i;
                }
                if (!$writer && isset($tables[$i]) && microtime(true) >= $deadline) {
                    return ['status' => 'running', 'cursor' => ['identity' => $identity, 'table' => $i, 'page' => $j, 'rows' => $rows]];
                }
            }
            clearstatcache(true, $path);
            $after = stat($path);
            foreach (['ino', 'ctime', 'mtime', 'size'] as $field) {
                if (!$after || $after[$field] !== $stat[$field]) {
                    return ['status' => 'changed'];
                }
            }
            return ['status' => 'verified'];
        } catch (\Throwable $error) {
            return $bad;
        } finally {
            if ($opened) {
                $zip->close();
            }
            fclose($lock);
        }
    }

    /** Authenticate a bounded legacy database payload before the caller publishes the downloaded copy. */
    public function verifyDownloadedArchive(string $path, string $backupId, string $extension): bool
    {
        if ($extension === 'zip') {
            $payload = $this->readDatabaseBackupZipPayload($path, $backupId);
        } else {
            $raw = file_get_contents($path, false, null, 0, BackupZip::MAX_DATABASE_PAYLOAD_BYTES + 1);
            $decoded = \ShieldX\Support\Json::decodeArrayRaw($raw, BackupZip::MAX_DATABASE_PAYLOAD_BYTES);
            $payload = is_array($decoded) && is_string($raw) ? ['raw' => $raw, 'decoded' => $decoded] : null;
        }
        return $payload !== null && ($payload['decoded']['backup_id'] ?? '') === $backupId
            && $this->verifyPayloadSignature($payload['decoded'], $payload['raw'])
            && $this->archiveTablesAllowed($payload['decoded'])
            && $this->archivePagesIntact($path, $payload['decoded']);
    }

    private function archivePagesIntact(string $path, array $manifest): bool
    {
        if (($manifest['format'] ?? '') !== 'shieldx-db-json-v2') {
            return true;
        }
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::CHECKCONS) !== true) {
            return false;
        }
        try {
            return $this->archiveRowsValid($manifest, (array) ($manifest['tables'] ?? []), $zip);
        } finally {
            $zip->close();
        }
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
