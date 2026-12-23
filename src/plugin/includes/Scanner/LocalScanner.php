<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_copy,WordPress.WP.AlternativeFunctions.rename_rename -- Private scan checkpoints, recovery copies and worker locks require atomic native filesystem operations.

use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\ShadowIndexBusy;
use ShieldX\Core\FileTypeSettings;
use ShieldX\Storage\DurableJobStore;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Storage\ScanResultStore;
use ShieldX\Support\WordPressPaths;

final class LocalScanner
{
    private const MAX_CONTENT_BYTES = 262144;
    private const MAX_CONTENT_BYTES_PER_RUN = 16777216;
    private const PROGRESSIVE_BATCH_FILES = 400;
    private const PROGRESSIVE_BATCH_SECONDS = 8;
    private const PROGRESSIVE_SHADOW_BATCH_FILES = 5000;
    private const PROGRESSIVE_CHUNK_FILES = 50;
    private const PROGRESSIVE_SHADOW_CHUNK_FILES = 1000;
    private const PROGRESSIVE_EXTERNAL_FILE_LIST_THRESHOLD = 2000;
    private const PROGRESSIVE_FILE_LIST_LINE_BYTES = 8192;
    private const PROGRESSIVE_JOB_TIMEOUT_SECONDS = 3600;
    // A checkpoint is control data, not an unbounded findings archive.
    private const MAX_JOB_CHECKPOINT_BYTES = 4194304;
    private const SCOPE_COUNT_CACHE_TTL = 600;
    private const QUICK_SCAN_MAX_SECONDS = 8;
    /** Deprecated compatibility values. Zero means an unbounded queue. */
    public const DEFAULT_MAX_FILES = 0;
    public const DEFAULT_SHADOW_MAX_FILES = 0;

    /** @var ScanRepository */
    private $repository;

    /** @var ScanRuleEngine */
    private $engine;

    /** @var string */
    private $rootDir;

    /** @var string */
    private $contentDir;

    /** @var DatabaseScanner|null */
    private $databaseScanner;

    /** @var FileShadowCopyManager|null */
    private $shadowCopies;

    /** @var CoreFileVerifier|null */
    private $coreVerifier;

    /** @var bool */
    private $coreVerificationUnavailable = false;

    /** @var FileStorage|null */
    private $storage;

    /** @var DurableJobStore */
    private $durableJobs;

    /** @var ResumableJobStore */
    private $resumableJobs;

    /** @var ScanResultStore|null */
    private $scanResults;

    /** @var PluginFileVerifier|null */
    private $pluginVerifier;

    /** @var FileTypeSettings */
    private $fileTypes;

    /** @var int */
    private $contentBytesRead = 0;

    /** @var bool */
    private $unboundedContentMode = false;

    /** @var array<string,array{file_count:int,count_truncated:bool}> */
    private static $scopeCountCache = [];

    public function __construct(ScanRepository $repository, ScanRuleEngine $engine, string $rootDir, string $contentDir, ?DatabaseScanner $databaseScanner = null, ?FileShadowCopyManager $shadowCopies = null, ?CoreFileVerifier $coreVerifier = null, ?FileStorage $storage = null, ?PluginFileVerifier $pluginVerifier = null, ?FileTypeSettings $fileTypes = null, ?DurableJobStore $durableJobs = null, ?ResumableJobStore $resumableJobs = null)
    {
        $this->repository = $repository;
        $this->engine = $engine;
        $this->rootDir = rtrim($rootDir, '/\\');
        $this->contentDir = rtrim($contentDir, '/\\');
        $this->databaseScanner = $databaseScanner;
        $this->shadowCopies = $shadowCopies;
        $this->coreVerifier = $coreVerifier;
        $this->storage = $storage;
        $this->pluginVerifier = $pluginVerifier;
        $this->fileTypes = $fileTypes ?: FileTypeSettings::fromWordPress();
        $this->durableJobs = $durableJobs ?: new DurableJobStore();
        $this->resumableJobs = $resumableJobs ?: new ResumableJobStore($storage ?: FileStorage::fromWordPress());
    }

    public static function fromWordPress(): self
    {
        $root = WordPressPaths::root();
        $content = WordPressPaths::contentDir();

        return new self(ScanRepository::fromWordPress(), new ScanRuleEngine(), $root, $content, DatabaseScanner::fromWordPress(), FileShadowCopyManager::fromWordPress(), CoreFileVerifier::fromWordPress(), FileStorage::fromWordPress(), PluginFileVerifier::fromWordPress(), FileTypeSettings::fromWordPress(), new DurableJobStore());
    }

    /**
     * @param string|array<int,string>|null $scopes
     * @return array<string,mixed>
     */
    public function runQuickScan(?int $maxFiles = null, $scopes = null, string $type = 'quick'): array
    {
        $this->assertWordPressRootReady();

        // WP-CLI has no request timeout to protect, so run the authenticated
        // scan through the same durable continuation protocol as the admin
        // worker. The public signature remains compatible with callers that
        // still pass --max-files, but the old total file ceiling is ignored.
        if ($type === 'cli') {
            $state = $this->startProgressiveScan($maxFiles, $scopes, 'shield-x-scan', true, 'scan', 'quick');
            $scanId = (string) ($state['scan_id'] ?? '');
            while ($scanId !== '' && (string) ($state['status'] ?? '') === 'running') {
                $state = $this->runProgressiveScanBatch($scanId);
            }

            return isset($state['result']) && is_array($state['result']) ? $state['result'] : $state;
        }

        // Quick scans are authenticated administrator operations.  Keep the
        // per-invocation deadline so a request remains responsive, but let
        // the file evaluator stream every eligible text file and continue on
        // the next worker invocation instead of treating a file-size budget
        // as a coverage limit.
        $this->unboundedContentMode = true;
        $this->resetContentBudget();
        // The argument remains for API compatibility. New jobs ignore the
        // former product count ceiling and discover every eligible file.
        $maxFiles = 0;
        $scanId = self::newScanId();
        $started = microtime(true);
        $scanStartedAt = gmdate('c');
        $scopeDetails = $this->scanScopes($scopes);
        $fileTypeContext = $type === 'admin_change' ? FileTypeSettings::CONTEXT_BACKUP : FileTypeSettings::CONTEXT_MALWARE;
        $discovery = $this->discoverFiles($maxFiles, $scopeDetails, $fileTypeContext, true);
        $files = isset($discovery['files']) && is_array($discovery['files']) ? $discovery['files'] : [];
        $fileInfos = isset($discovery['file_infos']) && is_array($discovery['file_infos']) ? $discovery['file_infos'] : $files;
        $scopeIds = $this->scopeIds($scopeDetails);
        $scopeLabels = $this->scopeLabels($scopeDetails);
        $scopePaths = $this->scopePaths($scopeDetails);
        $databaseSelected = $this->databaseScopeSelected($scopeDetails);
        $activeThreatIds = [];
        $inspectedPaths = [];
        $issues = [];
        $filesScanned = 0;
        $filesSkipped = 0;
        $filesNew = 0;
        $filesChanged = 0;
        $filesHashChecked = 0;
        $filesHashUnchanged = 0;
        $bytesScanned = 0;
        $shadowCopiesCreated = 0;
        $shadowChangesPending = 0;
        $shadowChangedItems = [];
        $baselineRecordsLoaded = 0;
        $activeIssuePathsLoaded = 0;

        try {
            $this->repository->startScan($scanId, $type === 'scheduled' ? 'scheduled' : 'quick');
        } catch (\RuntimeException $error) {
            return ['status' => 'failed', 'reason' => 'history_start_failed', 'scan_id' => '', 'error' => $error->getMessage()];
        }

        try {
            $batch = $this->processFileBatch($fileInfos, $scanId, $scanStartedAt, $started + self::QUICK_SCAN_MAX_SECONDS);
            $activeThreatIds = $batch['active_threat_ids'];
            $inspectedPaths = $batch['inspected_paths'];
            $issues = $batch['issues'];
            $filesScanned = (int) $batch['files_scanned'];
            $filesSkipped = (int) $batch['files_skipped'];
            $filesNew = (int) $batch['files_new'];
            $filesChanged = (int) $batch['files_changed'];
            $filesHashChecked = (int) $batch['files_hash_checked'];
            $filesHashUnchanged = (int) $batch['files_hash_unchanged'];
            $shadowCopiesCreated = (int) $batch['shadow_copies_created'];
            $shadowChangesPending = (int) $batch['shadow_changes_pending'];
            $shadowChangedItems = $batch['shadow_changed_items'];
            $baselineRecordsLoaded = (int) $batch['baseline_records_loaded'];
            $activeIssuePathsLoaded = (int) $batch['active_issue_paths_loaded'];
            $bytesScanned = (int) ($batch['bytes_scanned'] ?? 0);

            $timeLimited = !empty($batch['time_limited']);
            $databaseResult = $timeLimited ? [
                'available' => false,
                'engine_version' => DatabaseScanner::ENGINE_VERSION,
                'items_scanned' => 0,
                'issues_found' => 0,
                'inspected_paths' => [],
                'issues' => [],
            ] : $this->scanDatabaseIfSelected($databaseSelected, $started + self::QUICK_SCAN_MAX_SECONDS);
            $timeLimited = $timeLimited || !empty($databaseResult['time_limited']);
            $status = ($databaseResult['status'] ?? '') === 'partial' ? 'partial'
                : (!empty($databaseResult['error']) ? 'failed' : ($timeLimited ? 'partial' : 'completed'));
            if ($discovery['unreadable_directories'] && $status !== 'failed') {
                $status = 'partial';
                $databaseResult['error'] = trim(($databaseResult['error'] ?? '') . ' Some directories could not be read.');
            }
            $databaseIssues = isset($databaseResult['issues']) && is_array($databaseResult['issues']) ? $databaseResult['issues'] : [];
            foreach ($databaseIssues as $issue) {
                if (!is_array($issue)) {
                    continue;
                }

                $issues[] = $issue;
                $activeThreatIds[] = (string) ($issue['threat_id'] ?? '');
                $this->persistIssue($issue);
            }
            $inspectedPaths = array_merge(
                $inspectedPaths,
                isset($databaseResult['inspected_paths']) && is_array($databaseResult['inspected_paths']) ? array_map('strval', $databaseResult['inspected_paths']) : []
            );

            $activeThreatIds = array_values(array_unique($activeThreatIds));
            $this->repository->resolveScannerIssuesForInspectedPaths($activeThreatIds, $inspectedPaths);
            $this->repository->resolveScannerIssuesForInspectedPaths([], $this->engine->retiredFalsePositivePaths());
            $result = [
                'scan_id' => $scanId,
                'status' => $status,
                'error' => (string) ($databaseResult['error'] ?? ''),
                'engine_version' => ScanRuleEngine::ENGINE_VERSION,
                'smart_mode' => 'mtime_hash_incremental',
                'scope' => implode(',', $scopeIds),
                'scope_label' => implode(', ', $scopeLabels),
                'scope_path' => implode(', ', $scopePaths),
                'scope_count' => count($scopeIds),
                'truncated' => !empty($discovery['truncated']),
                'time_limited' => $timeLimited,
                'unreadable_directories' => $discovery['unreadable_directories'],
                'files_total' => count($files),
                'files_scanned' => $filesScanned,
                'files_skipped' => $filesSkipped + (int) ($discovery['excluded'] ?? 0),
                'files_new' => $filesNew,
                'files_changed' => $filesChanged,
                'files_hash_checked' => $filesHashChecked,
                'files_hash_unchanged' => $filesHashUnchanged,
                'baseline_records_loaded' => $baselineRecordsLoaded,
                'active_issue_paths_loaded' => $activeIssuePathsLoaded,
                'bytes_scanned' => $bytesScanned,
                'shadow_copies_created' => $shadowCopiesCreated,
                'shadow_changes_pending' => $shadowChangesPending,
                'shadow_changed_items' => $this->shadowChangedItemSummaries($shadowChangedItems),
                'database_selected' => $databaseSelected,
                'database_available' => !empty($databaseResult['available']),
                'database_engine_version' => (string) ($databaseResult['engine_version'] ?? DatabaseScanner::ENGINE_VERSION),
                'database_items_scanned' => (int) ($databaseResult['items_scanned'] ?? 0),
                'database_unread_rows' => (int) ($databaseResult['unread_rows'] ?? 0),
                'database_issues_found' => (int) ($databaseResult['issues_found'] ?? 0),
                'issues_found' => count($issues),
                'duration_ms' => (int) round((microtime(true) - $started) * 1000),
                'issues' => $issues,
            ];
            $this->repository->finishScan($scanId, $status, count($files), $filesScanned, count($issues), $result);

            return $result;
        } catch (\Throwable $error) {
            $result = [
                'scan_id' => $scanId,
                'status' => 'failed',
                'engine_version' => ScanRuleEngine::ENGINE_VERSION,
                'smart_mode' => 'mtime_hash_incremental',
                'scope' => implode(',', $scopeIds),
                'scope_label' => implode(', ', $scopeLabels),
                'scope_path' => implode(', ', $scopePaths),
                'scope_count' => count($scopeIds),
                'truncated' => !empty($discovery['truncated']),
                'files_total' => count($files),
                'files_scanned' => $filesScanned,
                'files_skipped' => $filesSkipped + (int) ($discovery['excluded'] ?? 0),
                'files_new' => $filesNew,
                'files_changed' => $filesChanged,
                'files_hash_checked' => $filesHashChecked,
                'files_hash_unchanged' => $filesHashUnchanged,
                'baseline_records_loaded' => $baselineRecordsLoaded,
                'active_issue_paths_loaded' => $activeIssuePathsLoaded,
                'bytes_scanned' => $bytesScanned,
                'shadow_copies_created' => $shadowCopiesCreated,
                'shadow_changes_pending' => $shadowChangesPending,
                'shadow_changed_items' => $this->shadowChangedItemSummaries($shadowChangedItems),
                'database_selected' => $databaseSelected,
                'database_available' => false,
                'database_engine_version' => DatabaseScanner::ENGINE_VERSION,
                'database_items_scanned' => 0,
                'database_issues_found' => 0,
                'issues_found' => count($issues),
                'duration_ms' => (int) round((microtime(true) - $started) * 1000),
                'error' => $error->getMessage(),
            ];
            $this->repository->finishScan($scanId, 'failed', count($files), $filesScanned, count($issues), $result);

            return $result;
        }
    }

    /**
     * Start a resumable admin scan. Each continuation request processes a
     * bounded file batch so large sites do not hit web-server timeouts.
     *
     * @param string|array<int,string>|null $scopes
     * @param callable|null $reserveId Scheduled workers must persist the ID before creating a running job.
     * @return array<string,mixed>
     */
    public function startProgressiveScan(?int $maxFiles = null, $scopes = null, string $redirectPage = 'shield-x-scan', bool $precheckQueue = true, string $scanMode = 'scan', string $databaseDepth = 'quick', ?callable $reserveId = null): array
    {
        $this->assertWordPressRootReady();
        $this->reapAbandonedProgressiveJobs();
        $scanId = self::newScanId();
        $scanStartedAt = gmdate('c');
        $scopeDetails = $this->scanScopes($scopes);
        $redirectPage = in_array($redirectPage, ['shield-x-scan', 'shield-x-backup'], true) ? $redirectPage : 'shield-x-scan';
        $scanMode = $scanMode === 'shadow' ? 'shadow' : 'scan';
        $databaseSelected = $this->databaseScopeSelected($scopeDetails);
        $databaseDepth = $databaseDepth === 'deep' ? 'deep' : 'quick';
        // The argument remains for API compatibility. New authenticated jobs
        // always use the unbounded queue mode; per-request batch budgets below
        // protect responsiveness without limiting total work.
        $maxFiles = 0;

        $fileTypeContext = $scanMode === 'shadow' ? FileTypeSettings::CONTEXT_BACKUP : FileTypeSettings::CONTEXT_MALWARE;
        $scopeIds = $this->scopeIds($scopeDetails);
        $aggregate = $this->emptyProgressiveAggregate();

        $job = [
            'scan_id' => $scanId,
            'status' => 'running',
            'started_at' => microtime(true),
            'scan_started_at' => $scanStartedAt,
            'created_at' => gmdate('c'),
            'updated_at' => gmdate('c'),
            'engine_version' => ScanRuleEngine::ENGINE_VERSION,
            'smart_mode' => 'mtime_hash_incremental',
            'scope' => implode(',', $scopeIds),
            'scope_label' => implode(', ', $this->scopeLabels($scopeDetails)),
            'scope_path' => implode(', ', $this->scopePaths($scopeDetails)),
            'scope_count' => count($scopeIds),
            'scan_mode' => $scanMode,
            'truncated' => false,
            'files' => [],
            'files_external' => false,
            'files_durable' => false,
            'files_ref' => '',
            'files_byte_offset' => 0,
            'files_total' => 0,
            'files_discovered' => 0,
            'files_prechecked_skipped' => 0,
            'cursor' => 0,
            'stream_resume' => null,
            'database_selected' => $databaseSelected,
            'database_done' => !$databaseSelected,
            'database_depth' => $databaseDepth,
            'database_state' => $databaseSelected && $this->databaseScanner
                ? (new ProgressiveDatabaseScanner($this->databaseScanner))->start($databaseDepth)
                : [],
            // Recursive discovery runs in the first continuation request so opening the admin scan UI does not walk the whole site.
            'discovery_pending' => true,
            'discovery_scopes' => $scopeDetails,
            'discovery_file_type_context' => $fileTypeContext,
            'discovery_max_files' => $maxFiles,
            'discovery_precheck_queue' => $precheckQueue,
            'redirect_page' => $redirectPage,
            'batches' => 0,
            'aggregate' => $aggregate,
            'results_external' => true,
            'result_counts' => [],
        ];

        if ($reserveId !== null && !$reserveId($scanId)) {
            return ['status' => 'paused', 'reason' => 'progress_write_failed', 'scan_id' => ''];
        }
        try {
            $this->repository->startScan($scanId, $databaseSelected && $databaseDepth === 'deep' ? 'deep' : 'quick');
        } catch (\RuntimeException $error) {
            return ['status' => 'failed', 'reason' => 'history_start_failed', 'scan_id' => '', 'error' => $error->getMessage()];
        }
        $this->writeScanJob($job);
        $this->resumableJobs->start('scan', $scanId, [
            'phase' => 'discovery',
            'cursor' => 0,
            'items_total' => null,
            'bytes_total' => null,
        ]);

        return $this->publicProgressiveState($job);
    }

    /**
     * @return array<string,mixed>
     */
    public function runProgressiveScanBatch(string $scanId, int $batchFiles = self::PROGRESSIVE_BATCH_FILES, int $maxSeconds = self::PROGRESSIVE_BATCH_SECONDS): array
    {
        $wouldBlock = 0;
        $lock = $this->lockScanJob($scanId, $wouldBlock);
        if (!is_resource($lock)) {
            return [
                'scan_id' => $scanId, 'status' => 'paused', 'busy' => (bool) $wouldBlock,
                'error' => $wouldBlock ? 'Scan worker is already running.' : 'Scan lock could not be acquired.',
            ];
        }

        try {
            return $this->runLockedProgressiveScanBatch($scanId, $batchFiles, $maxSeconds);
        } finally {
            $this->scanResults = null;
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @return array<string,mixed> */
    private function runLockedProgressiveScanBatch(string $scanId, int $batchFiles, int $maxSeconds): array
    {
        // Progressive authenticated workers stream every text file. The
        // invocation budget protects responsiveness and is not a total-work
        // or total-content ceiling.
        $this->unboundedContentMode = true;
        $this->reapAbandonedProgressiveJobs($scanId);
        $job = $this->readScanJob($scanId);
        if (!$job) {
            return [
                'scan_id' => $scanId,
                'status' => 'failed',
                'error' => 'Scan job was not found.',
            ];
        }

        if ((string) ($job['status'] ?? '') !== 'running') {
            return $this->publicProgressiveState($job);
        }

        $this->resetContentBudget();
        $started = microtime(true);
        $shadowMode = $this->progressiveShadowMode($job);
        if ($shadowMode && $batchFiles === self::PROGRESSIVE_BATCH_FILES) {
            $batchFiles = self::PROGRESSIVE_SHADOW_BATCH_FILES;
        }
        $batchFiles = max(1, min($shadowMode ? self::PROGRESSIVE_SHADOW_BATCH_FILES : 500, $batchFiles));
        $maxSeconds = max(2, min(20, $maxSeconds));
        $chunkLimit = $shadowMode ? self::PROGRESSIVE_SHADOW_CHUNK_FILES : self::PROGRESSIVE_CHUNK_FILES;
        $files = [];
        $total = 0;
        $cursor = 0;
        $processedThisRequest = 0;
        $aggregate = $this->emptyProgressiveAggregate();
        $retryChunk = false;

        try {
            $this->scanResults = new ScanResultStore($this->storage ?: FileStorage::fromWordPress(), $scanId);
            foreach ((array) ($job['result_counts'] ?? []) as $collection => $count) {
                if ($this->scanResults->count((string) $collection) < (int) $count) {
                    throw new \RuntimeException('Scan result collection is incomplete. State has been preserved.');
                }
            }
            $job['aggregate'] = $this->archiveProgressiveAggregate((array) ($job['aggregate'] ?? []));
            $job['results_external'] = true;
            if (!empty($job['discovery_pending'])) {
                $job = $this->initializeProgressiveJobFiles($job);
            }

            $files = !empty($job['files_durable'])
                ? $this->readDurableProgressiveJobFiles((string) ($job['scan_id'] ?? ''))
                : (isset($job['files']) && is_array($job['files']) ? array_values(array_map('strval', $job['files'])) : []);
            $total = max(count($files), (int) ($job['files_total'] ?? 0));
            $cursor = max(0, (int) ($job['cursor'] ?? 0));
            $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : $this->emptyProgressiveAggregate();
            $streamOffsets = [];
            if (isset($job['stream_resume']) && is_array($job['stream_resume'])) {
                $resumePath = (string) ($job['stream_resume']['path'] ?? '');
                if ($resumePath !== '') {
                    $streamOffsets[$resumePath] = $job['stream_resume'];
                }
            }
            $fileList = $this->openProgressiveJobFileList($job);
            $batchDeadline = $started + max(0.1, $maxSeconds - 0.35);
            while ($cursor < $total && $processedThisRequest < $batchFiles && (microtime(true) - $started) < $maxSeconds) {
                $remaining = $batchFiles - $processedThisRequest;
                $chunkSize = min($chunkLimit, $remaining, $total - $cursor);
                $chunkCursor = $cursor;
                $chunkOffset = $fileList ? $fileList->ftell() : 0;
                $chunk = $fileList ? $this->readProgressiveJobFileChunk($fileList, $chunkSize) : array_slice($files, $cursor, $chunkSize);
                if (count($chunk) !== $chunkSize) {
                    throw new \RuntimeException('Scan queue ended before all expected files were read.');
                }

                try {
                    $batch = $shadowMode
                        ? $this->processShadowFileBatch($chunk, (string) $job['scan_id'], (string) ($job['scan_started_at'] ?? gmdate('c')))
                        : $this->processFileBatch($chunk, (string) $job['scan_id'], (string) ($job['scan_started_at'] ?? gmdate('c')), $batchDeadline, $streamOffsets);
                } catch (ShadowIndexBusy $error) {
                    // The chunk has not written anything. Leave its inputs for the next worker call.
                    if ($fileList && $fileList->fseek($chunkOffset) !== 0) {
                        throw new \RuntimeException('The scan queue could not be rewound after shadow index contention.', 0, $error);
                    }
                    break;
                }
                $aggregate = $this->mergeProgressiveAggregate($aggregate, $batch);
                $inputProcessed = max(0, min(count($chunk), (int) ($batch['input_processed'] ?? count($chunk))));
                $streamPending = isset($batch['stream_resume']) && is_array($batch['stream_resume'])
                    ? $batch['stream_resume']
                    : null;
                if (!$shadowMode && ($streamPending !== null || $inputProcessed < count($chunk))) {
                    // Commit completed inputs instead of replaying changed
                    // files at the start of a partially processed chunk.
                    $retryChunk = true;
                    $cursor = $chunkCursor + $inputProcessed;
                    if ($fileList && is_int($chunkOffset) && $chunkOffset >= 0) {
                        if ($fileList->fseek($chunkOffset) !== 0) {
                            throw new \RuntimeException('Scan queue could not be rewound.');
                        }
                        if ($inputProcessed > 0) {
                            $this->readProgressiveJobFileChunk($fileList, $inputProcessed);
                        }
                        $job['files_byte_offset'] = $fileList->ftell();
                    }
                    $job['stream_resume'] = $streamPending;
                    if ($streamPending === null && $inputProcessed >= count($chunk)) {
                        unset($job['stream_resume']);
                    }
                    break;
                }

                $cursor += count($chunk);
                $processedThisRequest += count($chunk);
                if ($streamPending === null) {
                    unset($job['stream_resume']);
                    $streamOffsets = [];
                } else {
                    $streamOffsets = [
                        (string) ($streamPending['path'] ?? '') => $streamPending,
                    ];
                }

                if ((microtime(true) - $started) >= $maxSeconds) {
                    break;
                }
            }

            $job['cursor'] = $cursor;
            $job['aggregate'] = $aggregate;
            $job['batches'] = (int) ($job['batches'] ?? 0) + 1;
            $job['updated_at'] = gmdate('c');
            if ($fileList && !$retryChunk) {
                $byteOffset = $fileList->ftell();
                $job['files_byte_offset'] = is_int($byteOffset) ? $byteOffset : 0;
            }

            if ($cursor >= $total && empty($job['database_done']) && (microtime(true) - $started) < $maxSeconds) {
                if (!empty($job['database_selected']) && $this->databaseScanner) {
                    $depth = (string) ($job['database_depth'] ?? 'quick');
                    $databaseEngine = new ProgressiveDatabaseScanner($this->databaseScanner, $this->scanResults);
                    $databaseState = !empty($job['database_state']) && is_array($job['database_state'])
                        ? $job['database_state']
                        : $databaseEngine->start($depth);
                    $databaseStep = $databaseEngine->step($databaseState, ProgressiveDatabaseScanner::BATCH_SIZE, $started + $maxSeconds);
                    $job['database_state'] = $databaseStep['state'];
                    $aggregate = $this->mergeProgressiveDatabaseBatch($aggregate, $databaseStep['batch'], $depth);
                    $job['aggregate'] = $aggregate;

                    $completedPhase = (string) ($databaseStep['completed_phase'] ?? '');
                    if ($completedPhase !== '' && $depth === 'deep') {
                        $job['completed_database_prefixes'] = array_values(array_unique(array_merge(
                            (array) ($job['completed_database_prefixes'] ?? []),
                            $this->databasePhasePrefixes($completedPhase)
                        )));
                    }

                    $databaseStatus = (string) ($job['database_state']['status'] ?? 'failed');
                    if ($databaseStatus === 'failed') {
                        throw new \RuntimeException((string) ($job['database_state']['error'] ?? 'Database scan failed.'));
                    }
                    $job['database_done'] = in_array($databaseStatus, ['completed', 'partial'], true);
                } else {
                    $job['database_done'] = true;
                }
            }

            if ($cursor >= $total && !empty($job['database_done'])) {
                $resolution = $this->repository->resolveScannerIssuesFromResults(
                    $this->scanResults,
                    array_merge((array) ($job['completed_database_prefixes'] ?? []), $this->emptyBackupPrefixes($job)),
                    (int) ($job['result_resolution_cursor'] ?? 0),
                    (string) ($job['scan_started_at'] ?? '')
                );
                $job['result_resolution_cursor'] = $resolution['cursor'];
                if (!$resolution['done']) {
                    $this->writeScanJob($job);
                    $this->checkpointResumableScan($job);

                    return $this->publicProgressiveState($job);
                }
                // Count the committed records once, including resumed batches. Keep
                // this work bounded even when the ten-row preview is much smaller.
                $counted = (int) ($job['severity_cursor'] ?? 0);
                foreach ($this->scanResults->records('issues', $counted, 500) as $issue) {
                    $severity = strtolower((string) ($issue['severity'] ?? ''));
                    $kind = strpos((string) ($issue['affected_path'] ?? $issue['path'] ?? ''), 'db:') === 0 ? 'database' : 'file';
                    $job['severity_counts'][$severity] = ($job['severity_counts'][$severity] ?? 0) + 1;
                    $job[$kind . '_severity_counts'][$severity] = ($job[$kind . '_severity_counts'][$severity] ?? 0) + 1;
                    ++$counted;
                }
                if ($counted < $this->scanResults->count('issues')) {
                    $job['severity_cursor'] = $counted;
                    $this->writeScanJob($job);
                    $this->checkpointResumableScan($job);
                    return $this->publicProgressiveState($job);
                }
                $job['severity_cursor'] = $counted;
                $result = $this->completeProgressiveScan($job);
                try {
                    $this->repository->finishScan(
                        $scanId, $result['status'], (int) $result['files_total'], (int) $result['files_scanned'], (int) $result['issues_found'], $result
                    );
                } catch (\Throwable $historyError) {
                    // Keep the running checkpoint so a retry only repeats finalization.
                    $this->writeScanJob($job);
                    $this->checkpointResumableScan($job);
                    $job['status'] = 'paused';
                    $job['error'] = 'Could not save scan history. Retry the final batch.';
                    return $this->publicProgressiveState($job);
                }
                $job['status'] = $result['status'];
                $job['error'] = $result['error'];
                $job['result'] = $result;
                $job['updated_at'] = gmdate('c');
                $this->resumableJobs->checkpoint('scan', (string) ($job['scan_id'] ?? $scanId), [
                    'phase' => 'complete',
                    'cursor' => $job['cursor'] ?? 0,
                    'items_completed' => max(0, (int) ($job['cursor'] ?? 0)),
                    'status' => 'completed',
                ]);
                $this->resumableJobs->complete('scan', (string) ($job['scan_id'] ?? $scanId));
                $this->deleteScanJob((string) ($job['scan_id'] ?? $scanId));

                return $this->publicProgressiveState($job);
            }

            $this->writeScanJob($job);
            $this->checkpointResumableScan($job);

            return $this->publicProgressiveState($job);
        } catch (\Throwable $error) {
            $job['status'] = 'paused';
            $job['recovery_required'] = true;
            $job['error'] = $error->getMessage();
            $job['updated_at'] = gmdate('c');
            $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : $this->emptyProgressiveAggregate();
            $issuesFound = (int) ($aggregate['issues_found'] ?? count($aggregate['issues'] ?? []));
            $filesTotalForResult = (int) ($job['files_discovered'] ?? $total);
            $this->repository->finishScan($scanId, 'failed', $filesTotalForResult, (int) ($aggregate['files_scanned'] ?? 0), $issuesFound, [
                'scan_id' => $scanId,
                'status' => 'failed',
                'error' => $error->getMessage(),
                'files_total' => $filesTotalForResult,
                'files_scanned' => (int) ($aggregate['files_scanned'] ?? 0),
                'issues_found' => $issuesFound,
            ]);
            // Preserve the last signed checkpoint byte-for-byte for recovery.
            $checkpoint = $this->scanJobPath($scanId);
            $marker = $checkpoint . '.blocked';
            if ($checkpoint !== '' && !is_link($marker)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Private scan marker under the job lock.
                @file_put_contents($marker, '1', LOCK_EX);
            }
            $this->resumableJobs->fail('scan', $scanId, (string) ($job['error'] ?? 'Scan failed.'));

            return $this->publicProgressiveState($job);
        }
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(bool $withScopeCounts = true): array
    {
        $summary = $this->repository->summary();
        $summary['available'] = $summary['available'] ?? $this->repository->available();
        $summary['scopes'] = $this->availableScopes($withScopeCounts);

        return $summary;
    }

    public function sanitizeScope(string $scope): string
    {
        if ($scope === 'all' || $scope === 'content') {
            return 'all';
        }

        foreach ($this->availableScopes(false) as $candidate) {
            if ((string) $candidate['id'] === $scope) {
                return $scope;
            }
        }

        return 'all';
    }

    /** @param array<int,string> $scopes
     * @return array<int,string>
     */
    public function sanitizeFileScopes(array $scopes): array
    {
        return array_values(array_diff($this->sanitizeScopes($scopes, false), ['database']));
    }

    /**
     * @param array<int,string> $scopes
     * @return array<int,string>
     */
    public function sanitizeScopes(array $scopes, bool $fallbackToAll = true): array
    {
        $available = [];

        foreach ($this->availableScopes(false) as $scope) {
            $available[(string) $scope['id']] = true;
        }

        $selected = [];

        foreach ($scopes as $scope) {
            $scope = $this->sanitizeScopeId((string) $scope);

            if ($scope === 'all' || $scope === 'content') {
                return array_keys($available);
            }

            if (isset($available[$scope])) {
                $selected[$scope] = true;
            }
        }

        return $selected || ($scopes && !$fallbackToAll) ? array_keys($selected) : array_keys($available);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function availableScopes(bool $withCounts = true): array
    {
        $scopes = [];

        foreach ($this->scopeDefinitions() as $scope) {
            if (!empty($scope['database'])) {
                if ($withCounts) {
                    $scope['file_count'] = 0;
                    $scope['count_label'] = 'Database checks';
                }

                $scope['selected_default'] = true;
                $scopes[] = $scope;
                continue;
            }

            $absolutePath = (string) ($scope['absolute_path'] ?? '');

            if (empty($scope['root_probes']) && ($absolutePath === '' || !is_dir($absolutePath))) {
                continue;
            }

            if ($withCounts) {
                $count = $this->cachedScopeCount($scope);
                $scope['file_count'] = $count['file_count'];
                $scope['count_truncated'] = $count['count_truncated'];
            }

            $scope['selected_default'] = true;
            $scopes[] = $scope;
        }

        return $scopes;
    }

    /**
     * Scope counts are only an admin-card hint; cache briefly so large sites do
     * not walk the same directories on every SHIELD-X page render.
     *
     * @param array<string,mixed> $scope
     * @return array{file_count:int,count_truncated:bool}
     */
    private function cachedScopeCount(array $scope): array
    {
        $cacheKey = $this->scopeCountCacheKey($scope);
        if (isset(self::$scopeCountCache[$cacheKey])) {
            return self::$scopeCountCache[$cacheKey];
        }

        if (function_exists('get_transient')) {
            $cached = get_transient($cacheKey);
            if (is_array($cached) && isset($cached['file_count'], $cached['count_truncated'])) {
                self::$scopeCountCache[$cacheKey] = [
                    'file_count' => max(0, (int) $cached['file_count']),
                    'count_truncated' => (bool) $cached['count_truncated'],
                ];

                return self::$scopeCountCache[$cacheKey];
            }
        }

        // Scope cards are informational and must not turn the discovery pass
        // into a product file-count ceiling. The progressive worker still
        // stores the queue on disk when it is large.
        $counted = $this->discoverFiles(0, [$scope]);
        $files = isset($counted['files']) && is_array($counted['files']) ? $counted['files'] : [];
        $result = [
            'file_count' => count($files),
            'count_truncated' => false,
        ];

        self::$scopeCountCache[$cacheKey] = $result;
        if (function_exists('set_transient')) {
            set_transient($cacheKey, $result, self::SCOPE_COUNT_CACHE_TTL);
        }

        return $result;
    }

    /**
     * @param array<string,mixed> $scope
     */
    private function scopeCountCacheKey(array $scope): string
    {
        $id = (string) ($scope['id'] ?? '');
        $path = (string) ($scope['absolute_path'] ?? '');
        $probes = isset($scope['root_probes']) && is_array($scope['root_probes']) ? implode('|', array_map('strval', $scope['root_probes'])) : '';

        $types = $this->fileTypes->selected(FileTypeSettings::CONTEXT_MALWARE);
        sort($types, SORT_STRING);
        return 'shieldx_scope_count_' . md5($this->rootDir . '|' . $id . '|' . $path . '|' . $probes . '|' . implode(',', $types));
    }

    /**
     * @param array<int,array<string,mixed>> $scopes
     * @return array<string,mixed>
     */
    private function discoverFiles(int $maxFiles, array $scopes, string $fileTypeContext = FileTypeSettings::CONTEXT_MALWARE, bool $includeFileInfo = false): array
    {
        $files = [];
        $fileInfos = [];
        $truncated = false;
        $excluded = 0;
        $unreadable = 0;
        $malware = $fileTypeContext === FileTypeSettings::CONTEXT_MALWARE;
        $ids = array_column($scopes, 'id');
        $wholeSite = $malware && in_array('root', $ids, true) && count($ids) > 1
            && !array_diff(array_column($this->availableScopes(false), 'id'), $ids, ['database']);

        foreach ($scopes as $scope) {
            if ($wholeSite && $scope['id'] !== 'root' && $this->resolvedPathInsideRoot((string) ($scope['absolute_path'] ?? ''))) {
                continue;
            }
            $scope['malware'] = $malware;
            if (!empty($scope['database'])) {
                continue;
            }

            if (!empty($scope['root_probes'])) {
                foreach ($this->rootProbeFiles() as $file) {
                    if (is_file($file) && $this->fileTypeAllowed($file, $fileTypeContext)) {
                        $files[$file] = $file;
                        if ($includeFileInfo) {
                            $fileInfos[$file] = new \SplFileInfo($file);
                        }
                    }

                    if ($maxFiles > 0 && count($files) >= $maxFiles) {
                        $truncated = true;
                        break 2;
                    }
                }
            }

            $scanDir = (string) ($scope['absolute_path'] ?? '');

            if ($malware && is_link($scanDir) && is_dir($scanDir)) {
                $files[$scanDir] = $scanDir;
                $fileInfos[$scanDir] = new \SplFileInfo($scanDir);
                continue;
            }
            if ($this->withinScanRoots($scanDir) && is_dir($scanDir)) {
                if (!is_readable($scanDir)) {
                    ++$unreadable;
                    continue;
                }
                if (!$wholeSite && !empty($scope['root_only'])) {
                    foreach ($this->topLevelFiles($scanDir) as $path) {
                        if ($this->shouldSkipPath($path, $scope) || !$this->fileTypeAllowed($path, $fileTypeContext)) {
                            $excluded++;
                            continue;
                        }

                        $files[$path] = $path;
                        if ($includeFileInfo) {
                            $fileInfos[$path] = new \SplFileInfo($path);
                        }
                        if ($maxFiles > 0 && count($files) >= $maxFiles) {
                            $truncated = true;
                            break 2;
                        }
                    }

                    continue;
                }

                $directoryFlags = \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_FILEINFO;
                // Intentionally do not include FilesystemIterator::FOLLOW_SYMLINKS; scans must stay within the resolved WordPress root.
                $iterator = new \RecursiveIteratorIterator(
                    new \RecursiveCallbackFilterIterator(new \RecursiveDirectoryIterator($scanDir, $directoryFlags), function (\SplFileInfo $item) use ($scope, &$unreadable): bool {
                        if ($this->shouldSkipPath($item->getPathname(), $scope)) {
                            return false;
                        }
                        if (!$item->isLink() && $item->isDir() && !$item->isReadable()) {
                            ++$unreadable;
                            return false;
                        }
                        return true;
                    }),
                    \RecursiveIteratorIterator::LEAVES_ONLY
                );

                foreach ($iterator as $item) {
                    if (!$item instanceof \SplFileInfo || (!$item->isFile() && !($malware && $item->isLink() && $item->isDir()))) {
                        continue;
                    }

                    $path = $item->getPathname();
                    if ($this->shouldSkipPath($path, $scope) || !$this->fileTypeAllowed($path, $fileTypeContext)) {
                        $excluded++;
                        continue;
                    }

                    $files[$path] = $path;
                    if ($includeFileInfo) {
                        $fileInfos[$path] = $item;
                    }
                    if ($maxFiles > 0 && count($files) >= $maxFiles) {
                        $truncated = true;
                        break 2;
                    }

                }
            }
        }

        ksort($files);

        $discoveredFiles = $maxFiles > 0
            ? array_values(array_slice($files, 0, $maxFiles))
            : array_values($files);
        $result = [
            'files' => $discoveredFiles,
            'excluded' => $excluded,
            'unreadable_directories' => $unreadable,
            'truncated' => $maxFiles > 0 && ($truncated || count($files) > $maxFiles),
        ];

        if ($includeFileInfo) {
            $result['file_infos'] = [];
            foreach ($discoveredFiles as $path) {
                if (isset($fileInfos[$path]) && $fileInfos[$path] instanceof \SplFileInfo) {
                    $result['file_infos'][] = $fileInfos[$path];
                }
            }
        }

        return $result;
    }

    private function fileTypeAllowed(string $path, string $context): bool
    {
        if ($context === FileTypeSettings::CONTEXT_MALWARE && is_link($path) && is_dir($path)) {
            return true;
        }
        return $this->fileTypes->allowsPath($this->relativePath($path), $context)
            || ($context === FileTypeSettings::CONTEXT_MALWARE && !is_link($path) && $this->withinScanRoots($path) && $this->hasEmbeddedPhp($path));
    }

    /**
     * @return array<int,string>
     */
    private function rootProbeFiles(): array
    {
        $names = [
            '.htaccess',
            '.user.ini',
            'php.ini',
            '.env',
            '.env.local',
            'debug.log',
            'index.php',
            'info.php',
            'license.txt',
            'phpinfo.php',
            'readme.html',
            'wp-config.php.bak',
            'wp-config.php.old',
            'wp-config.php.save',
            'wp-config.php.swp',
            'wp-config.php.txt',
            'wp-config-sample.php',
            'wp-config-docker.php',
        ];
        $files = [];

        foreach ($names as $name) {
            $files[] = $this->rootDir . '/' . $name;
        }

        return $files;
    }

    private function assertWordPressRootReady(): void
    {
        if ($this->rootDir === '' || !is_dir($this->rootDir) || !is_readable($this->rootDir)) {
            throw new \RuntimeException('WordPress root directory is unavailable for scanning.');
        }
    }

    private function withinScanRoots(string $path): bool
    {
        $resolved = WordPressPaths::canonicalPath($path);
        return WordPressPaths::contains(WordPressPaths::canonicalPath($this->rootDir), $resolved)
            || WordPressPaths::contains(WordPressPaths::authorizedContentDir($this->rootDir, $this->contentDir), $resolved);
    }

    /**
     * @return array<int,string>
     */
    private function topLevelFiles(string $directory): array
    {
        $files = [];
        $items = scandir($directory);

        if (!is_array($items)) {
            return $files;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $path = rtrim($directory, '/\\') . '/' . $item;

            if (is_file($path)) {
                $files[] = $path;
            }
        }

        sort($files);

        return $files;
    }

    /**
     * @param array<string,mixed> $scope
     */
    private function shouldSkipPath(string $path, array $scope = []): bool
    {
        $relative = ScanRuleEngine::normalizePath($this->relativePath($path));
        $skipPrefixes = [
            '.shield-x/',
            '.' . 'shieldx/',
            'node_modules/',
            'vendor/',
            'wp-content/cache/',
            'wp-content/upgrade/',
            'wp-content/plugins/xerotact-shield-x-security/',
            'wp-content/plugins/xerotact-shield-x-extensions/',
        ];

        if (!empty($scope['malware'])) {
            if (preg_match('~(?:^|/)(?:node_modules|\.git)(?:/|$)~', $relative)) {
                return true;
            }
            $skipPrefixes = [];
        }
        $storagePrefix = $this->managedStoragePrefix();
        if ($storagePrefix !== '') {
            $skipPrefixes[] = $storagePrefix;
        }

        foreach ($skipPrefixes as $prefix) {
            if ($this->relativePathHasPrefix($relative, $prefix)) {
                return true;
            }
        }

        $scopeExcludeSegments = isset($scope['exclude_segments']) && is_array($scope['exclude_segments']) ? $scope['exclude_segments'] : [];

        foreach ($scopeExcludeSegments as $segment) {
            if ($this->relativePathHasPrefix($relative, (string) $segment)) {
                return true;
            }
        }

        return false;
    }

    private function managedStoragePrefix(): string
    {
        if ($this->storage === null) {
            return '';
        }

        $root = rtrim(str_replace('\\', '/', $this->rootDir), '/');
        $storage = rtrim(str_replace('\\', '/', $this->storage->baseDir()), '/');
        if ($root === '' || $storage === '' || $storage === $root || strpos($storage, $root . '/') !== 0) {
            return '';
        }

        return ltrim(substr($storage, strlen($root) + 1), '/');
    }

    private function relativePathHasPrefix(string $path, string $prefix): bool
    {
        $path = trim(ScanRuleEngine::normalizePath($path), '/');
        $prefix = trim(ScanRuleEngine::normalizePath($prefix), '/');

        return $prefix !== '' && ($path === $prefix || strpos($path . '/', $prefix . '/') === 0);
    }

    /**
     * @return array<string,mixed>|null
     */
    private function fileMetadata(string $filePath): ?array
    {
        if (!is_file($filePath) && !(is_link($filePath) && is_dir($filePath))) {
            return null;
        }

        $size = filesize($filePath);
        $modified = filemtime($filePath);
        if (!is_int($size) || !is_int($modified)) {
            return null;
        }
        $changed = filectime($filePath);
        if (!is_int($changed)) {
            $changed = $modified;
        }

        return $this->fileMetadataValues($filePath, $size, $modified, $changed);
    }

    /**
     * @return array<string,mixed>|null
     */
    private function fileMetadataFromInfo(\SplFileInfo $file): ?array
    {
        try {
            $filePath = $file->getPathname();
            $size = (int) $file->getSize();
            $modified = (int) $file->getMTime();
        } catch (\RuntimeException $exception) {
            unset($exception);

            return null;
        }
        try {
            $changed = (int) $file->getCTime();
        } catch (\RuntimeException $exception) {
            unset($exception);
            $changed = $modified;
        }

        return $this->fileMetadataValues($filePath, $size, $modified, $changed);
    }

    /**
     * @return array<string,mixed>|null
     */
    private function fileMetadataValues(string $filePath, int $size, int $modified, int $changed): ?array
    {
        $relative = $this->relativePath($filePath);
        $pluginSlug = '';
        $isLink = is_link($filePath);
        $resolved = realpath($filePath);
        $resolvedPath = is_string($resolved) ? $resolved : '';
        if (!$isLink && !$this->withinScanRoots($resolvedPath)) {
            return null;
        }
        if (preg_match('~^wp-content/plugins/([^/]+)/~', $relative, $matches)) {
            $pluginSlug = (string) $matches[1];
        }

        return [
            'path' => $relative,
            'absolute_path' => $filePath,
            'size' => $size,
            'modified_at' => $modified > 0 ? gmdate('Y-m-d H:i:s', $modified) : current_time('mysql', true),
            'metadata_changed_at' => $changed > 0 ? gmdate('Y-m-d H:i:s', $changed) : ($modified > 0 ? gmdate('Y-m-d H:i:s', $modified) : current_time('mysql', true)),
            'plugin_slug' => $pluginSlug,
            'is_core' => strpos($relative, 'wp-admin/') === 0 || strpos($relative, 'wp-includes/') === 0,
            'is_symlink' => $isLink,
            'directory_link' => $isLink && is_dir($filePath),
            'real_path' => $resolvedPath,
            'symlink_outside_root' => $isLink && !$this->resolvedPathInsideRoot($resolvedPath),
        ];
    }

    private function resolvedPathInsideRoot(string $resolvedPath): bool
    {
        if ($resolvedPath === '') {
            return false;
        }

        $root = realpath($this->rootDir);
        if (!is_string($root) || $root === '') {
            return false;
        }

        $root = rtrim(str_replace('\\', '/', $root), '/') . '/';
        $candidate = rtrim(str_replace('\\', '/', $resolvedPath), '/');

        return $candidate === rtrim($root, '/') || strpos($candidate . '/', $root) === 0;
    }

    /**
     * @param array<int,string|\SplFileInfo> $filePaths
     * @return array<int,array<string,mixed>>
     */
    private function fileMetadataList(array $filePaths, bool $preservePositions = false): array
    {
        $metadata = [];

        foreach ($filePaths as $filePath) {
            $file = $filePath instanceof \SplFileInfo
                ? $this->fileMetadataFromInfo($filePath)
                : $this->fileMetadata((string) $filePath);
            if (is_array($file)) {
                $metadata[] = $file;
            } elseif ($preservePositions) {
                $metadata[] = ['path' => '', 'absolute_path' => '', 'missing' => true];
            }
        }

        return $metadata;
    }

    /**
     * @param array<int,array<string,mixed>> $metadataList
     * @return array<int,string>
     */
    private function metadataPaths(array $metadataList): array
    {
        $paths = [];

        foreach ($metadataList as $metadata) {
            $path = (string) ($metadata['path'] ?? '');
            if ($path !== '') {
                $paths[] = $path;
            }
        }

        return array_values(array_unique($paths));
    }

    /** WordPress removes temporary plugin copies after successful upgrades.
     * Only an explicitly empty directory proves that no plugin copy remains.
     *
     * @return string[]
     */
    private function emptyBackupPrefixes(array $job): array
    {
        $scopes = explode(',', (string) ($job['scope'] ?? ''));
        if (($job['scan_mode'] ?? '') !== 'scan' || !empty($job['truncated']) || !empty($job['unreadable_directories'])
            || !in_array('root', $scopes, true) || !in_array('plugins', $scopes, true)
            || $this->contentDir !== $this->rootDir . '/wp-content' || is_link($this->contentDir)) {
            return [];
        }
        $backup = $this->contentDir . '/upgrade-temp-backup';
        if (is_link($backup) || !is_dir($backup) || !is_readable($backup) || @scandir($backup) !== ['.', '..']) {
            return [];
        }
        return ['wp-content/upgrade-temp-backup/plugins/'];
    }

    private function isPhpErrorLogAppend(string $path, string $absolute, string $hash, int $size, string $knownHash, int $knownSize): bool
    {
        if (!in_array($path, ['error_log', 'wp-admin/error_log'], true) || $knownSize < 0
            || $size <= $knownSize || $size > 1048576 || is_link($absolute) || !is_readable($absolute)) {
            return false;
        }
        $bytes = file_get_contents($absolute, false, null, 0, $size + 1);
        if (!is_string($bytes) || strlen($bytes) !== $size || !hash_equals($hash, hash('sha256', $bytes))
            || !hash_equals($knownHash, hash('sha256', substr($bytes, 0, $knownSize)))) {
            return false;
        }
        $appended = substr($bytes, $knownSize);
        if (strpos($appended, '<') !== false || substr($appended, -1) !== "\n") {
            return false;
        }
        foreach (explode("\n", rtrim($appended, "\r\n")) as $line) {
            if (!preg_match('~^\[\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2} [^]]{1,48}\] PHP ~', $line)) {
                return false;
            }
        }
        return true;
    }

    private function isProtectedJsonLog(string $path, string $absolute, string $hash): bool
    {
        if (!preg_match('~^wp-content/plugins/jch-optimize/logs/jch-optimize-general(?:\.1)?\.log\.php$~D', $path)
            || is_link($absolute) || !is_readable($absolute)) {
            return false;
        }
        $handle = fopen($absolute, 'rb');
        if (!$handle) {
            return false;
        }
        try {
            $header = fgets($handle, 64);
            if (!is_string($header) || rtrim($header, "\r\n") !== "#<?php die('Forbidden.'); ?>") {
                return false;
            }
            $context = hash_init('sha256');
            hash_update($context, $header);
            $bytes = 0;
            while (($line = fgets($handle, 262145)) !== false) {
                $bytes += strlen($line);
                if ($bytes > 4194304 || strpos($line, '<?') !== false || substr($line, -1) !== "\n") {
                    return false;
                }
                $item = \ShieldX\Support\Json::decodeArrayRaw($line, 262144, 32);
                if (!is_array($item) || !is_string($item['time'] ?? null) || !is_string($item['level'] ?? null)
                    || !is_string($item['message'] ?? null) || array_diff(array_keys($item), ['time', 'level', 'message', 'context'])) {
                    return false;
                }
                hash_update($context, $line);
            }
            return $bytes > 0 && feof($handle) && hash_equals($hash, hash_final($context));
        } finally {
            fclose($handle);
        }
    }

    private function metadataMatchesBaseline(string $knownModified, string $currentModified, int $knownSize, int $currentSize, string $knownChanged = '', string $currentChanged = ''): bool
    {
        if ($knownModified === '' || $knownModified !== $currentModified) {
            return false;
        }

        if ($knownSize >= 0 && $knownSize !== $currentSize) {
            return false;
        }

        return $knownChanged === '' || $currentChanged === '' || $knownChanged === $currentChanged;
    }

    /**
     * @param array<string,mixed> $metadata
     * @return array<string,mixed>|null
     */
    private function filePayload(array $metadata, string $hash): ?array
    {
        $filePath = (string) ($metadata['absolute_path'] ?? '');

        if ($filePath === '' || $hash === '' || is_link($filePath) || !$this->withinScanRoots($filePath)) {
            return null;
        }

        $contents = '';
        $size = (int) ($metadata['size'] ?? 0);
        $contentRead = true;

        $metadata['embedded_php'] = $this->hasEmbeddedPhp($filePath);
        $text = $metadata['embedded_php'] || $this->isTextCandidate($filePath);
        $contentRead = !$text;
        if ($this->unboundedContentMode && $text) {
            // Large authenticated scans are evaluated through a bounded
            // stream by ScanRuleEngine; no file is rejected because of size.
            $contentRead = true;
            $metadata['content_stream'] = true;
            $metadata['content_stream_path'] = $filePath;
            $metadata['content_stream_size'] = $size;
        } elseif ($size <= self::MAX_CONTENT_BYTES && $text) {
            $bytesToRead = min($size, self::MAX_CONTENT_BYTES);
            $contentRead = $bytesToRead === 0;
            if ($bytesToRead > 0 && ($this->contentBytesRead + $bytesToRead) <= self::MAX_CONTENT_BYTES_PER_RUN) {
                $read = file_get_contents($filePath, false, null, 0, self::MAX_CONTENT_BYTES);
                $contents = is_string($read) ? $read : '';
                $this->contentBytesRead += strlen($contents);
                $contentRead = is_string($read) && strlen($read) === $size;
            }
        }

        $metadata['contents'] = $contents;
        $metadata['hash'] = $hash;
        $metadata['content_read'] = $contentRead;

        return $metadata;
    }

    private function resetContentBudget(): void
    {
        $this->contentBytesRead = 0;
    }

    private function fileHash(string $filePath): string
    {
        $hash = !is_link($filePath) && $this->withinScanRoots($filePath) && is_file($filePath) ? hash_file('sha256', $filePath) : false;

        return is_string($hash) ? $hash : '';
    }

    private function hasEmbeddedPhp(string $path): bool
    {
        if (is_link($path) || !is_file($path) || !is_readable($path) || preg_match('~\.(?:php[0-9]?|inc|phtml|phar)$~i', $path)) {
            return false;
        }
        $prefix = file_get_contents($path, false, null, 0, 4096);
        return is_string($prefix) && (stripos($prefix, '<?php') !== false || strpos($prefix, '<?=') !== false);
    }

    private function isTextCandidate(string $filePath): bool
    {
        $basename = strtolower(basename($filePath));
        $extension = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));

        if ($basename === '.env' || strpos($basename, '.env.') === 0 || in_array($basename, ['.htaccess', '.user.ini', 'web.config'], true)
            || ScanRuleEngine::isPhpIniFile($basename)) {
            return true;
        }

        return (bool) preg_match('~^php[0-9]?$~', $extension)
            || in_array($extension, ['phtml', 'phar', 'inc', 'js', 'css', 'html', 'htm', 'txt', 'log', 'sql', 'xml', 'json', 'md', 'bak', 'old', 'orig', 'save', 'swp'], true);
    }

    /**
     * @param array<string,mixed> $file
     */
    private function isOfficialCoreMatch(array $file): bool
    {
        if (!$this->coreVerifier) {
            return false;
        }

        $path = (string) ($file['path'] ?? '');
        if ($path === '') {
            return false;
        }

        try {
            return $this->coreVerifier->isOfficialCoreMatch(
                $path,
                (string) ($file['hash'] ?? '')
            );
        } catch (\Throwable $error) {
            $this->coreVerificationUnavailable = true;

            return false;
        }
    }

    /**
     * @param array<string,mixed> $file
     */
    private function isOfficialPluginMatch(array $file): bool
    {
        if (!$this->pluginVerifier) {
            return false;
        }

        $path = (string) ($file['path'] ?? '');
        if ($path === '') {
            return false;
        }

        try {
            return $this->pluginVerifier->isOfficialPluginMatch(
                $path,
                (string) ($file['hash'] ?? '')
            );
        } catch (\Throwable $error) {
            return false;
        }
    }

    /**
     * @param array<string,mixed> $file
     */
    private function resolveVerifiedCoreIssues(array $file, string $hash): bool
    {
        if ($hash === '') {
            return false;
        }

        $file['hash'] = $hash;
        if (!$this->isOfficialCoreMatch($file)) {
            return false;
        }

        $this->repository->resolveVerifiedCoreFileIssues((string) ($file['path'] ?? ''));

        return true;
    }

    /**
     * @param array<string,mixed> $file
     */
    private function resolveVerifiedPluginIssues(array $file, string $hash): bool
    {
        if ($hash === '') {
            return false;
        }

        $file['hash'] = $hash;
        if (!$this->isOfficialPluginMatch($file)) {
            return false;
        }

        $this->repository->resolveVerifiedCoreFileIssues((string) ($file['path'] ?? ''));

        return true;
    }

    private function relativePath(string $filePath): string
    {
        $normalized = ScanRuleEngine::normalizePath($filePath);
        $root = ScanRuleEngine::normalizePath($this->rootDir);

        if ($root !== '' && strpos($normalized, $root . '/') === 0) {
            return substr($normalized, strlen($root) + 1);
        }

        return $normalized;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function scopeDefinitions(): array
    {
        return [
            [
                'id' => 'root',
                'label' => 'Site root',
                'relative_path' => 'WordPress root files',
                'absolute_path' => $this->rootDir,
                'root_probes' => true,
                'root_only' => true,
                'description' => 'Top-level WordPress files such as index.php, wp-login.php, config files, readme, and license.',
            ],
            [
                'id' => 'core-admin',
                'label' => 'Core admin',
                'relative_path' => 'wp-admin',
                'absolute_path' => $this->rootDir . '/wp-admin',
                'root_probes' => false,
                'description' => 'WordPress admin core files.',
            ],
            [
                'id' => 'core-includes',
                'label' => 'Core includes',
                'relative_path' => 'wp-includes',
                'absolute_path' => $this->rootDir . '/wp-includes',
                'root_probes' => false,
                'description' => 'WordPress core libraries and assets.',
            ],
            [
                'id' => 'plugins',
                'label' => 'Plugins',
                'relative_path' => 'wp-content/plugins',
                'absolute_path' => $this->contentDir . '/plugins',
                'root_probes' => false,
                'description' => 'Installed plugin directories.',
            ],
            [
                'id' => 'themes',
                'label' => 'Themes',
                'relative_path' => 'wp-content/themes',
                'absolute_path' => $this->contentDir . '/themes',
                'root_probes' => false,
                'description' => 'Installed theme directories.',
            ],
            [
                'id' => 'uploads',
                'label' => 'Uploads',
                'relative_path' => 'wp-content/uploads',
                'absolute_path' => $this->contentDir . '/uploads',
                'root_probes' => false,
                'description' => 'Media uploads and generated files.',
            ],
            [
                'id' => 'mu-plugins',
                'label' => 'MU Plugins',
                'relative_path' => 'wp-content/mu-plugins',
                'absolute_path' => $this->contentDir . '/mu-plugins',
                'root_probes' => false,
                'description' => 'Must-use plugin files.',
            ],
            [
                'id' => 'content-other',
                'label' => 'Other wp-content',
                'relative_path' => 'wp-content other',
                'absolute_path' => $this->contentDir,
                'root_probes' => false,
                'exclude_segments' => [
                    $this->relativePath($this->contentDir . '/plugins'),
                    $this->relativePath($this->contentDir . '/themes'),
                    $this->relativePath($this->contentDir . '/uploads'),
                    $this->relativePath($this->contentDir . '/mu-plugins'),
                ],
                'description' => 'Languages, drop-ins, and other content not covered by plugin/theme/upload folders.',
            ],
            [
                'id' => 'database',
                'label' => 'Database',
                'relative_path' => 'wp_options, users, posts, widgets, cron',
                'absolute_path' => '',
                'database' => true,
                'root_probes' => false,
                'description' => 'Options, admin users, posts, widgets, cron hooks, redirects, scripts, and autoloaded values.',
            ],
        ];
    }

    /**
     * @param string|array<int,string>|null $scopes
     * @return array<int,array<string,mixed>>
     */
    private function scanScopes($scopes): array
    {
        if (is_string($scopes)) {
            if ($scopes === 'all' || $scopes === 'content') {
                $scopes = [];
            } else {
                $scopes = explode(',', $scopes);
            }
        } elseif (!is_array($scopes)) {
            $scopes = [];
        }

        $selected = $this->sanitizeScopes(array_map('strval', $scopes));
        $available = $this->availableScopes(false);
        $scanScopes = [];

        foreach ($available as $scope) {
            if (in_array((string) $scope['id'], $selected, true)) {
                $scanScopes[] = $scope;
            }
        }

        return $scanScopes ?: $available;
    }

    /**
     * @param array<int,array<string,mixed>> $scopes
     * @return array<int,string>
     */
    private function scopeIds(array $scopes): array
    {
        $ids = [];

        foreach ($scopes as $scope) {
            $ids[] = (string) ($scope['id'] ?? '');
        }

        return array_values(array_filter($ids));
    }

    /**
     * @param array<int,array<string,mixed>> $scopes
     * @return array<int,string>
     */
    private function scopeLabels(array $scopes): array
    {
        $labels = [];

        foreach ($scopes as $scope) {
            $labels[] = (string) ($scope['label'] ?? $scope['id'] ?? '');
        }

        return array_values(array_filter($labels));
    }

    /**
     * @param array<int,array<string,mixed>> $scopes
     * @return array<int,string>
     */
    private function scopePaths(array $scopes): array
    {
        $paths = [];

        foreach ($scopes as $scope) {
            $paths[] = (string) ($scope['relative_path'] ?? '');
        }

        return array_values(array_filter($paths));
    }

    private function sanitizeScopeId(string $scope): string
    {
        if (function_exists('sanitize_key')) {
            return sanitize_key($scope);
        }

        $scope = strtolower($scope);

        return preg_replace('~[^a-z0-9_-]+~', '', $scope) ?: '';
    }

    /**
     * @param array<int,array<string,mixed>> $scopes
     */
    private function databaseScopeSelected(array $scopes): bool
    {
        foreach ($scopes as $scope) {
            if (!empty($scope['database']) || (string) ($scope['id'] ?? '') === 'database') {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string,mixed>
     */
    private function scanDatabaseIfSelected(bool $selected, float $deadline): array
    {
        if (!$selected || !$this->databaseScanner) {
            return [
                'engine_version' => DatabaseScanner::ENGINE_VERSION,
                'available' => false,
                'items_scanned' => 0,
                'issues_found' => 0,
                'inspected_paths' => [],
                'active_threat_ids' => [],
                'issues' => [],
            ];
        }

        return $this->databaseScanner->scan($deadline);
    }

    /**
     * Build a smaller progressive queue before the modal opens. This keeps the
     * second scan from walking every unchanged file through the visible batch
     * progress, while still reporting skipped files in the final result.
     *
     * @param array<int,string|\SplFileInfo> $files
     * @return array<string,mixed>
     */
    private function prepareProgressiveFileQueue(array $files): array
    {
        $metadataList = $this->fileMetadataList($files);
        $paths = $this->metadataPaths($metadataList);
        $fileRecords = $this->repository->fileRecords($paths);
        if (empty($fileRecords) && !$this->repository->available()) {
            foreach ($paths as $path) {
                $record = $this->repository->fileRecord($path);
                if (is_array($record)) {
                    $fileRecords[$path] = $record;
                }
            }
        }

        $activeIssuePaths = $this->repository->activeScannerIssuePaths($paths);
        if (empty($activeIssuePaths) && !$this->repository->available()) {
            foreach ($paths as $path) {
                if ($this->repository->activeIssueCountForPath($path) > 0) {
                    $activeIssuePaths[] = $path;
                }
            }
        }

        $activeIssueLookup = array_fill_keys($activeIssuePaths, true);
        $queued = [];
        $skipped = 0;

        foreach ($metadataList as $file) {
            $path = (string) ($file['path'] ?? '');
            $absolutePath = (string) ($file['absolute_path'] ?? '');
            if ($path === '' || $absolutePath === '') {
                continue;
            }
            if (!empty($file['symlink_outside_root']) || !empty($file['directory_link'])) {
                $queued[] = $absolutePath;
                continue;
            }

            $known = $fileRecords[$path] ?? null;
            $knownHash = is_array($known) ? (string) ($known['file_hash'] ?? '') : '';
            $knownModified = is_array($known) ? (string) ($known['last_modified'] ?? '') : '';
            $knownChanged = is_array($known) ? (string) ($known['metadata_changed'] ?? '') : '';
            $knownSize = is_array($known) ? (int) ($known['file_size'] ?? -1) : -1;
            $currentModified = (string) ($file['modified_at'] ?? '');
            $currentChanged = (string) ($file['metadata_changed_at'] ?? '');
            $currentSize = (int) ($file['size'] ?? 0);
            $preserveExistingBaseline = false;

            if (is_array($known) && ($known['engine_version'] ?? '') === ScanRuleEngine::ENGINE_VERSION && $knownHash !== '' && !isset($activeIssueLookup[$path]) && $this->metadataMatchesBaseline($knownModified, $currentModified, $knownSize, $currentSize, $knownChanged, $currentChanged)) {
                $skipped++;
                continue;
            }

            $queued[] = $absolutePath;
        }

        return [
            'files' => $queued,
            'files_prechecked_skipped' => $skipped,
            'baseline_records_loaded' => count($fileRecords),
            'active_issue_paths_loaded' => count($activeIssuePaths),
        ];
    }

    /**
     * Populate a newly-created progressive scan job outside the initial admin
     * request. This keeps recursive traversal out of the modal-open path while
     * preserving the existing queue precheck and external-file-list behavior.
     *
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function initializeProgressiveJobFiles(array $job): array
    {
        $scopeDetails = isset($job['discovery_scopes']) && is_array($job['discovery_scopes']) ? $job['discovery_scopes'] : [];
        $maxFiles = max(0, (int) ($job['discovery_max_files'] ?? 0));
        $fileTypeContext = (string) ($job['discovery_file_type_context'] ?? FileTypeSettings::CONTEXT_MALWARE);
        if (!in_array($fileTypeContext, [FileTypeSettings::CONTEXT_MALWARE, FileTypeSettings::CONTEXT_BACKUP], true)) {
            $fileTypeContext = FileTypeSettings::CONTEXT_MALWARE;
        }

        $precheckQueue = !empty($job['discovery_precheck_queue']);
        $discovery = $this->discoverFiles($maxFiles, $scopeDetails, $fileTypeContext, $precheckQueue);
        $discoveredFiles = isset($discovery['files']) && is_array($discovery['files']) ? array_values(array_map('strval', $discovery['files'])) : [];
        $discoveredFileInfos = isset($discovery['file_infos']) && is_array($discovery['file_infos']) ? $discovery['file_infos'] : $discoveredFiles;
        $queue = $precheckQueue
            ? $this->prepareProgressiveFileQueue($discoveredFileInfos)
            : [
                'files' => $discoveredFiles,
                'files_prechecked_skipped' => 0,
                'baseline_records_loaded' => 0,
                'active_issue_paths_loaded' => 0,
            ];
        $files = isset($queue['files']) && is_array($queue['files']) ? array_values(array_map('strval', $queue['files'])) : [];
        $fileQueue = $this->prepareProgressiveJobFiles((string) ($job['scan_id'] ?? ''), $files);
        $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : $this->emptyProgressiveAggregate();
        $aggregate['files_skipped'] = (int) ($queue['files_prechecked_skipped'] ?? 0) + (int) ($discovery['excluded'] ?? 0);
        $aggregate['baseline_records_loaded'] = (int) ($queue['baseline_records_loaded'] ?? 0);
        $aggregate['active_issue_paths_loaded'] = (int) ($queue['active_issue_paths_loaded'] ?? 0);

        $job['unreadable_directories'] = $discovery['unreadable_directories'];
        $job['truncated'] = !empty($discovery['truncated']);
        $job['files'] = $fileQueue['files'];
        $job['files_external'] = (bool) ($fileQueue['files_external'] ?? false);
        $job['files_durable'] = (bool) ($fileQueue['files_durable'] ?? false);
        $job['files_ref'] = (string) ($fileQueue['files_ref'] ?? '');
        $job['files_byte_offset'] = 0;
        $job['files_total'] = count($files);
        $job['files_discovered'] = count($discoveredFiles);
        $job['files_prechecked_skipped'] = (int) ($queue['files_prechecked_skipped'] ?? 0);
        $job['cursor'] = 0;
        $job['aggregate'] = $aggregate;
        $job['discovery_pending'] = false;
        unset(
            $job['discovery_scopes'],
            $job['discovery_file_type_context'],
            $job['discovery_max_files'],
            $job['discovery_precheck_queue']
        );

        return $job;
    }

    /**
     * @param array<int,string|\SplFileInfo> $files
     * @return array<string,mixed>
     */
    private function processFileBatch(array $files, string $scanId, string $scanStartedAt, ?float $deadline = null, array $streamOffsets = []): array
    {
        $metadataList = $this->fileMetadataList($files, true);
        $paths = $this->metadataPaths($metadataList);
        $fileRecords = $this->repository->fileRecords($paths);
        if (empty($fileRecords) && !$this->repository->available()) {
            foreach ($paths as $path) {
                $record = $this->repository->fileRecord($path);
                if (is_array($record)) {
                    $fileRecords[$path] = $record;
                }
            }
        }

        $activeIssuePaths = $this->repository->activeScannerIssuePaths($paths);
        if (empty($activeIssuePaths) && !$this->repository->available()) {
            foreach ($paths as $path) {
                if ($this->repository->activeIssueCountForPath($path) > 0) {
                    $activeIssuePaths[] = $path;
                }
            }
        }

        $activeIssueLookup = array_fill_keys($activeIssuePaths, true);
        $issues = [];
        $activeThreatIds = [];
        $inspectedPaths = [];
        $filesScanned = 0;
        $filesSkipped = 0;
        $filesNew = 0;
        $filesChanged = 0;
        $filesHashChecked = 0;
        $filesHashUnchanged = 0;
        $shadowCopiesCreated = 0;
        $shadowChangesPending = 0;
        $shadowChangedItems = [];
        $timeLimited = false;
        $inputProcessed = 0;
        $streamResume = null;
        $streamResumeIndex = -1;
        $bytesScanned = 0;
        $addFileBytes = static function (array $file) use (&$bytesScanned): void {
            $bytesScanned += max(0, (int) ($file['size'] ?? 0));
        };

        $shadowIndexBatch = $this->beginShadowIndexBatch();
        try {
        foreach ($metadataList as $fileIndex => $file) {
            if ($deadline !== null && microtime(true) >= $deadline) {
                $timeLimited = true;
                break;
            }

            $path = (string) ($file['path'] ?? '');
            $absolutePath = (string) ($file['absolute_path'] ?? '');
            if ($path === '' || $absolutePath === '') {
                $filesSkipped++;
                $addFileBytes($file);
                $inputProcessed = $fileIndex + 1;
                continue;
            }

            if (!empty($file['symlink_outside_root']) || !empty($file['directory_link'])) {
                $issue = $this->symlinkOutsideRootIssue($file);
                $issues[] = $issue;
                $activeThreatIds[] = (string) ($issue['threat_id'] ?? '');
                $this->persistIssue($issue);
                $inspectedPaths[] = $path;
                $filesScanned++;
                $addFileBytes($file);
                $inputProcessed = $fileIndex + 1;
                continue;
            }

            $known = $fileRecords[$path] ?? null;
            $knownHash = is_array($known) ? (string) ($known['file_hash'] ?? '') : '';
            $knownModified = is_array($known) ? (string) ($known['last_modified'] ?? '') : '';
            $knownChanged = is_array($known) ? (string) ($known['metadata_changed'] ?? '') : '';
            $knownSize = is_array($known) ? (int) ($known['file_size'] ?? -1) : -1;
            $hasActiveIssue = isset($activeIssueLookup[$path]);
            $currentModified = (string) ($file['modified_at'] ?? '');
            $currentChanged = (string) ($file['metadata_changed_at'] ?? '');
            $currentSize = (int) ($file['size'] ?? 0);
            $preserveExistingBaseline = false;

            if (is_array($known) && ($known['engine_version'] ?? '') === ScanRuleEngine::ENGINE_VERSION && $knownHash !== '' && !$hasActiveIssue && $this->metadataMatchesBaseline($knownModified, $currentModified, $knownSize, $currentSize, $knownChanged, $currentChanged)) {
                $filesSkipped++;
                $addFileBytes($file);
                $inputProcessed = $fileIndex + 1;
                continue;
            }

            $hash = $this->fileHash($absolutePath);
            if ($hash === '') {
                $filesSkipped++;
                $addFileBytes($file);
                $inputProcessed = $fileIndex + 1;
                continue;
            }

            if (is_array($known) && $knownHash !== '') {
                $filesHashChecked++;

                if ($hash === $knownHash) {
                    $filesHashUnchanged++;
                    $file['hash'] = $hash;

                    if ($this->resolveVerifiedCoreIssues($file, $hash) || $this->resolveVerifiedPluginIssues($file, $hash)) {
                        if (($known['engine_version'] ?? '') !== ScanRuleEngine::ENGINE_VERSION) {
                            $file['engine_version'] = ScanRuleEngine::ENGINE_VERSION;
                            $this->repository->recordFileBaseline($file);
                        } else {
                            $this->repository->refreshFileMetadata($file);
                        }
                        $inspectedPaths[] = $path;
                        $filesSkipped++;
                        $addFileBytes($file);
                        $inputProcessed = $fileIndex + 1;
                        continue;
                    }

                    if (!$hasActiveIssue && ($known['engine_version'] ?? '') === ScanRuleEngine::ENGINE_VERSION) {
                        $this->repository->refreshFileMetadata($file);
                        $filesSkipped++;
                        $addFileBytes($file);
                        $inputProcessed = $fileIndex + 1;
                        continue;
                    }
                } else {
                    $file['hash'] = $hash;
                    if ($this->isOfficialCoreMatch($file)) {
                        $file['official_core_verified'] = true;
                        $this->repository->recordFileBaseline($file);
                        $this->repository->resolveVerifiedCoreFileIssues($path);
                        $inspectedPaths[] = $path;
                        $filesScanned++;
                        $addFileBytes($file);
                        $inputProcessed = $fileIndex + 1;
                        continue;
                    }

                    if ($this->isOfficialPluginMatch($file)) {
                        $file['official_plugin_verified'] = true;
                        $this->repository->recordFileBaseline($file);
                        $this->repository->resolveVerifiedCoreFileIssues($path);
                        $inspectedPaths[] = $path;
                        $filesScanned++;
                        $addFileBytes($file);
                        $inputProcessed = $fileIndex + 1;
                        continue;
                    }

                    $filesChanged++;
                    // A guarded data log still goes through the entire content scan below.
                    if (!$this->isProtectedJsonLog($path, $absolutePath, $hash)
                        && !$this->isPhpErrorLogAppend($path, $absolutePath, $hash, $currentSize, $knownHash, $knownSize)) {
                        $preserveExistingBaseline = true;
                        $integrityIssue = $this->fileModifiedIssue($file, $knownHash);
                        $issues[] = $integrityIssue;
                        $activeThreatIds[] = (string) ($integrityIssue['threat_id'] ?? '');
                        $this->persistIssue($integrityIssue);

                        $shadowChange = $this->markShadowChange($file, $knownHash, $scanId, $scanStartedAt);
                        if (is_array($shadowChange)) {
                            $shadowChangedItems[] = $shadowChange;
                            $shadowChangesPending++;
                        }
                    }
                }
            } else {
                $filesNew++;
            }

            $payload = $this->filePayload($file, $hash);
            if (!is_array($payload)) {
                $filesSkipped++;
                $addFileBytes($file);
                $inputProcessed = $fileIndex + 1;
                continue;
            }

            if (array_key_exists('content_read', $payload) && empty($payload['content_read'])) {
                $filesSkipped++;
                $addFileBytes($file);
                $inputProcessed = $fileIndex + 1;
                continue;
            }

            if ($this->isOfficialCoreMatch($payload)) {
                $payload['official_core_verified'] = true;
                $this->repository->resolveVerifiedCoreFileIssues($path);
            } elseif ($this->isOfficialPluginMatch($payload)) {
                $payload['official_plugin_verified'] = true;
                $this->repository->resolveVerifiedCoreFileIssues($path);
            }

            $streamComplete = true;
            if (!empty($payload['content_stream']) && method_exists($this->engine, 'evaluateFileStreamProgress')) {
                $saved = $streamOffsets[$path] ?? [];
                $valid = ($saved['hash'] ?? '') === $hash && ($saved['engine_version'] ?? '') === ScanRuleEngine::ENGINE_VERSION;
                $streamOffset = $valid ? max(0, (int) ($saved['offset'] ?? 0)) : 0;
                $payload['scan_indicators'] = $valid ? (array) ($saved['scan_indicators'] ?? []) : [];
                $stream = $this->engine->evaluateFileStreamProgress($payload, $deadline, $streamOffset);
                if (!empty($stream['read_failed'])) {
                    $filesSkipped++;
                    $addFileBytes($file);
                    $inputProcessed = $fileIndex + 1;
                    continue;
                }
                $evaluatedIssues = isset($stream['issues']) && is_array($stream['issues']) ? $stream['issues'] : [];
                $streamComplete = !empty($stream['complete']);
                if (!$streamComplete) {
                    $streamResume = [
                        'path' => $path,
                        'offset' => max(0, (int) ($stream['next_offset'] ?? $streamOffset)),
                        'engine_version' => ScanRuleEngine::ENGINE_VERSION,
                        'scan_indicators' => (array) ($stream['scan_indicators'] ?? []),
                        'hash' => $hash,
                    ];
                    $streamResumeIndex = $fileIndex;
                }
            } elseif (!empty($payload['content_stream']) && method_exists($this->engine, 'evaluateFileStream')) {
                $evaluatedIssues = $this->engine->evaluateFileStream($payload, $deadline);
            } else {
                $evaluatedIssues = $this->engine->evaluateFile($payload);
            }
            foreach ($evaluatedIssues as $issue) {
                $issue['content_hash'] = $hash;
                $issues[] = $issue;
                $activeThreatIds[] = (string) ($issue['threat_id'] ?? '');
                $this->persistIssue($issue);
            }

            if (!$streamComplete) {
                $timeLimited = true;
                break;
            }

            if (!$preserveExistingBaseline) {
                $payload['engine_version'] = ScanRuleEngine::ENGINE_VERSION;
                $this->repository->recordFileBaseline($payload);
            }
            if (!$preserveExistingBaseline && $this->ensureTrustedShadow($path, $absolutePath, $hash, $payload)) {
                $shadowCopiesCreated++;
            }

            $inspectedPaths[] = $path;
            $filesScanned++;
            $addFileBytes($file);
            $inputProcessed = $fileIndex + 1;
        }
        } finally {
            $this->commitShadowIndexBatch($shadowIndexBatch);
        }

        return [
            'active_threat_ids' => array_values(array_unique(array_filter($activeThreatIds))),
            'inspected_paths' => array_values(array_unique($inspectedPaths)),
            'issues' => $issues,
            'files_scanned' => $filesScanned,
            'files_skipped' => $filesSkipped,
            'files_new' => $filesNew,
            'files_changed' => $filesChanged,
            'files_hash_checked' => $filesHashChecked,
            'files_hash_unchanged' => $filesHashUnchanged,
            'shadow_copies_created' => $shadowCopiesCreated,
            'shadow_changes_pending' => $shadowChangesPending,
            'shadow_changed_items' => $shadowChangedItems,
            'baseline_records_loaded' => count($fileRecords),
            'active_issue_paths_loaded' => count($activeIssuePaths),
            'bytes_scanned' => $bytesScanned,
            'time_limited' => $timeLimited,
            'input_processed' => $inputProcessed,
            'stream_resume' => is_array($streamResume) ? $streamResume : null,
            'stream_resume_index' => $streamResumeIndex,
        ];
    }

    /**
     * Shadow-copy scans only need metadata, hashes for changed candidates, and
     * shadow index updates. Keeping rule evaluation out of this pass makes
     * large backup-page shadow scans much cheaper on shared hosting.
     *
     * @param array<int,string|\SplFileInfo> $files
     * @return array<string,mixed>
     */
    private function processShadowFileBatch(array $files, string $scanId, string $scanStartedAt): array
    {
        $metadataList = $this->fileMetadataList($files);
        $paths = $this->metadataPaths($metadataList);
        $fileRecords = $this->repository->fileRecords($paths);
        if (empty($fileRecords) && !$this->repository->available()) {
            foreach ($paths as $path) {
                $record = $this->repository->fileRecord($path);
                if (is_array($record)) {
                    $fileRecords[$path] = $record;
                }
            }
        }

        $filesScanned = 0;
        $filesSkipped = 0;
        $filesNew = 0;
        $filesChanged = 0;
        $filesHashChecked = 0;
        $filesHashUnchanged = 0;
        $shadowCopiesCreated = 0;
        $shadowChangesPending = 0;
        $shadowChangedItems = [];
        $bytesScanned = 0;
        $addFileBytes = static function (array $file) use (&$bytesScanned): void {
            $bytesScanned += max(0, (int) ($file['size'] ?? 0));
        };

        $shadowIndexBatch = $this->beginShadowIndexBatch();
        try {
        foreach ($metadataList as $fileIndex => $file) {
            $path = (string) ($file['path'] ?? '');
            $absolutePath = (string) ($file['absolute_path'] ?? '');
            if ($path === '' || $absolutePath === '') {
                $addFileBytes($file);
                continue;
            }

            if (!empty($file['symlink_outside_root']) || !empty($file['directory_link'])) {
                $filesSkipped++;
                $addFileBytes($file);
                continue;
            }

            $known = $fileRecords[$path] ?? null;
            $knownHash = is_array($known) ? (string) ($known['file_hash'] ?? '') : '';
            $knownModified = is_array($known) ? (string) ($known['last_modified'] ?? '') : '';
            $knownChanged = is_array($known) ? (string) ($known['metadata_changed'] ?? '') : '';
            $knownSize = is_array($known) ? (int) ($known['file_size'] ?? -1) : -1;
            $currentModified = (string) ($file['modified_at'] ?? '');
            $currentChanged = (string) ($file['metadata_changed_at'] ?? '');
            $currentSize = (int) ($file['size'] ?? 0);

            if (is_array($known) && $knownHash !== '' && $this->metadataMatchesBaseline($knownModified, $currentModified, $knownSize, $currentSize, $knownChanged, $currentChanged)) {
                $filesSkipped++;
                $addFileBytes($file);
                continue;
            }

            $hash = $this->fileHash($absolutePath);
            if ($hash === '') {
                $filesSkipped++;
                $addFileBytes($file);
                continue;
            }

            $file['hash'] = $hash;

            if (is_array($known) && $knownHash !== '') {
                $filesHashChecked++;

                if ($hash === $knownHash) {
                    $filesHashUnchanged++;
                    $this->repository->recordFileBaseline($file);
                    $filesSkipped++;
                    $addFileBytes($file);
                    continue;
                }

                $filesChanged++;
                $shadowChange = $this->markShadowChange($file, $knownHash, $scanId, $scanStartedAt);
                if (is_array($shadowChange)) {
                    $shadowChangedItems[] = $shadowChange;
                    $shadowChangesPending++;
                }
            } else {
                $filesNew++;
                if ($this->ensureTrustedShadow($path, $absolutePath, $hash, $file)) {
                    $shadowCopiesCreated++;
                }
            }

            $this->repository->recordFileBaseline($file);
            $filesScanned++;
            $addFileBytes($file);
        }
        } finally {
            $this->commitShadowIndexBatch($shadowIndexBatch);
        }

        return [
            'active_threat_ids' => [],
            'inspected_paths' => [],
            'issues' => [],
            'files_scanned' => $filesScanned,
            'files_skipped' => $filesSkipped,
            'files_new' => $filesNew,
            'files_changed' => $filesChanged,
            'files_hash_checked' => $filesHashChecked,
            'files_hash_unchanged' => $filesHashUnchanged,
            'shadow_copies_created' => $shadowCopiesCreated,
            'shadow_changes_pending' => $shadowChangesPending,
            'shadow_changed_items' => $shadowChangedItems,
            'baseline_records_loaded' => count($fileRecords),
            'active_issue_paths_loaded' => 0,
            'bytes_scanned' => $bytesScanned,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function emptyProgressiveAggregate(): array
    {
        return [
            'active_threat_ids' => [],
            'inspected_paths' => [],
            'issues' => [],
            'issues_found' => 0,
            'files_scanned' => 0,
            'files_skipped' => 0,
            'files_new' => 0,
            'files_changed' => 0,
            'files_hash_checked' => 0,
            'files_hash_unchanged' => 0,
            'bytes_scanned' => 0,
            'shadow_copies_created' => 0,
            'shadow_changes_pending' => 0,
            'shadow_changed_items' => [],
            'baseline_records_loaded' => 0,
            'active_issue_paths_loaded' => 0,
            'database_available' => false,
            'database_engine_version' => DatabaseScanner::ENGINE_VERSION,
            'database_items_scanned' => 0,
            'database_issues_found' => 0,
        ];
    }

    /**
     * @param array<string,mixed> $aggregate
     * @param array<string,mixed> $batch
     * @return array<string,mixed>
     */
    private function mergeProgressiveAggregate(array $aggregate, array $batch): array
    {
        if ($this->scanResults) {
            foreach (['files_scanned', 'files_skipped', 'files_new', 'files_changed', 'files_hash_checked', 'files_hash_unchanged', 'bytes_scanned', 'shadow_copies_created', 'baseline_records_loaded', 'active_issue_paths_loaded'] as $key) {
                $aggregate[$key] = (int) ($aggregate[$key] ?? 0) + (int) ($batch[$key] ?? 0);
            }
            $this->archiveProgressiveAggregate($batch);

            return $this->archiveProgressiveAggregate($aggregate);
        }
        foreach (['active_threat_ids', 'inspected_paths'] as $key) {
            $left = isset($aggregate[$key]) && is_array($aggregate[$key]) ? $aggregate[$key] : [];
            $right = isset($batch[$key]) && is_array($batch[$key]) ? $batch[$key] : [];
            $aggregate[$key] = array_values(array_unique(array_merge(array_map('strval', $left), array_map('strval', $right))));
        }

        $batchIssues = isset($batch['issues']) && is_array($batch['issues']) ? $batch['issues'] : [];
        $existingIssues = isset($aggregate['issues']) && is_array($aggregate['issues']) ? $aggregate['issues'] : [];
        $issueKeys = [];
        foreach ($existingIssues as $existingIssue) {
            if (is_array($existingIssue)) {
                $issueKeys[$this->progressiveIssueFingerprint($existingIssue)] = true;
            }
        }
        $newIssues = [];
        foreach ($batchIssues as $batchIssue) {
            if (!is_array($batchIssue)) {
                continue;
            }
            $fingerprint = $this->progressiveIssueFingerprint($batchIssue);
            if (isset($issueKeys[$fingerprint])) {
                continue;
            }
            $issueKeys[$fingerprint] = true;
            $newIssues[] = $batchIssue;
        }
        $aggregate['issues_found'] = (int) ($aggregate['issues_found'] ?? 0) + count($newIssues);
        $aggregate['issues'] = array_merge($existingIssues, $newIssues);

        $batchShadowItems = isset($batch['shadow_changed_items']) && is_array($batch['shadow_changed_items']) ? $batch['shadow_changed_items'] : [];
        $aggregate['shadow_changed_items'] = array_merge(
            isset($aggregate['shadow_changed_items']) && is_array($aggregate['shadow_changed_items']) ? $aggregate['shadow_changed_items'] : [],
            $batchShadowItems
        );

        foreach (['files_scanned', 'files_skipped', 'files_new', 'files_changed', 'files_hash_checked', 'files_hash_unchanged', 'bytes_scanned', 'shadow_copies_created', 'shadow_changes_pending', 'baseline_records_loaded', 'active_issue_paths_loaded'] as $key) {
            $aggregate[$key] = (int) ($aggregate[$key] ?? 0) + (int) ($batch[$key] ?? 0);
        }

        return $aggregate;
    }

    /** @param array<string,mixed> $issue */
    private function persistIssue(array $issue): void
    {
        $this->archiveScanIssue($issue);
        $this->repository->upsertIssue($issue);
    }

    /** @param array<string,mixed> $issue */
    private function archiveScanIssue(array $issue): void
    {
        if (!$this->scanResults) {
            return;
        }
        $this->scanResults->put('issues', $this->progressiveIssueFingerprint($issue), $issue);
        $id = (string) ($issue['threat_id'] ?? '');
        if ($id !== '') {
            $this->scanResults->put('active', $id, ['id' => $id]);
        }
    }

    /**
     * @param array<string,mixed> $aggregate
     * @return array<string,mixed>
     */
    private function archiveProgressiveAggregate(array $aggregate): array
    {
        if (!$this->scanResults) {
            return $aggregate;
        }
        foreach ((array) ($aggregate['issues'] ?? []) as $issue) {
            if (is_array($issue)) {
                $this->archiveScanIssue($issue);
            }
        }
        foreach ((array) ($aggregate['inspected_paths'] ?? []) as $path) {
            $this->scanResults->put('paths', (string) $path, ['path' => (string) $path]);
        }
        foreach ((array) ($aggregate['active_threat_ids'] ?? []) as $id) {
            if ((string) $id !== '') {
                $this->scanResults->put('active', (string) $id, ['id' => (string) $id]);
            }
        }
        foreach ((array) ($aggregate['shadow_changed_items'] ?? []) as $item) {
            if (is_array($item)) {
                $identity = (string) ($item['path'] ?? '') . '|' . (string) ($item['current_hash'] ?? '');
                $this->scanResults->put('shadow', $identity, $item);
            }
        }
        foreach (['issues', 'inspected_paths', 'active_threat_ids', 'shadow_changed_items'] as $key) {
            $aggregate[$key] = [];
        }
        $aggregate['issues_found'] = $this->scanResults->count('issues');
        $aggregate['shadow_changes_pending'] = $this->scanResults->count('shadow');

        return $aggregate;
    }

    /** @return \Generator<int,array<string,mixed>> */
    public function scanResultRecords(string $scanId, string $collection, int $offset = 0, int $limit = 100): \Generator
    {
        $results = new ScanResultStore($this->storage ?: FileStorage::fromWordPress(), $scanId);
        yield from $results->records($collection, max(0, $offset), max(1, min(1000, $limit)));
    }

    /**
     * Retries can revisit a small queue chunk after a large file stream pauses.
     * Repository upserts are idempotent; keep the progress summary idempotent
     * as well so a finding is never counted twice after a worker restart.
     *
     * @param array<string,mixed> $issue
     */
    private function progressiveIssueFingerprint(array $issue): string
    {
        $fingerprint = wp_json_encode([
            (string) ($issue['rule_id'] ?? ''),
            (string) ($issue['affected_path'] ?? $issue['path'] ?? ''),
            (string) ($issue['evidence'] ?? ''),
            (string) ($issue['content_hash'] ?? ''),
        ], JSON_UNESCAPED_SLASHES);

        return is_string($fingerprint) ? $fingerprint : serialize($issue);
    }

    /**
     * @param array<string,mixed> $aggregate
     * @param array<string,mixed> $databaseBatch
     * @return array<string,mixed>
     */
    private function mergeProgressiveDatabaseBatch(array $aggregate, array $databaseBatch, string $depth): array
    {
        $databaseIssues = isset($databaseBatch['issues']) && is_array($databaseBatch['issues']) ? $databaseBatch['issues'] : [];
        foreach ($databaseIssues as $issue) {
            if (!is_array($issue)) {
                continue;
            }

            $aggregate['issues'][] = $issue;
            $aggregate['issues_found'] = (int) ($aggregate['issues_found'] ?? 0) + 1;
            $aggregate['active_threat_ids'][] = (string) ($issue['threat_id'] ?? '');
            $this->persistIssue($issue);
        }

        $activeThreatIds = isset($aggregate['active_threat_ids']) && is_array($aggregate['active_threat_ids']) ? $aggregate['active_threat_ids'] : [];
        $aggregate['active_threat_ids'] = array_values(array_unique(array_filter(array_map('strval', $activeThreatIds))));
        $aggregate['database_available'] = !empty($databaseBatch['available']) || !empty($aggregate['database_available']);
        if ($depth === 'quick') {
            // Quick mode only resolves paths it actually inspected (not whole database phases).
            $aggregate['inspected_paths'] = array_merge((array) ($aggregate['inspected_paths'] ?? []), (array) ($databaseBatch['inspected_paths'] ?? []));
        }
        $aggregate['database_engine_version'] = (string) ($databaseBatch['engine_version'] ?? $aggregate['database_engine_version'] ?? '');
        $aggregate['database_items_scanned'] = (int) ($aggregate['database_items_scanned'] ?? 0) + (int) ($databaseBatch['items_scanned'] ?? 0);
        $aggregate['database_issues_found'] = (int) ($aggregate['database_issues_found'] ?? 0) + (int) ($databaseBatch['issues_found'] ?? 0);

        return $this->archiveProgressiveAggregate($aggregate);
    }

    /**
     * @return array<int,string>
     */
    private function databasePhasePrefixes(string $phase): array
    {
        if ($phase === DatabaseScanner::DEEP_PHASE_OPTIONS) {
            return ['db:options:', 'db:cron:'];
        }
        if ($phase === DatabaseScanner::DEEP_PHASE_POSTS) {
            return ['db:posts:'];
        }
        if ($phase === DatabaseScanner::DEEP_PHASE_POSTMETA) {
            return ['db:postmeta:'];
        }
        if ($phase === DatabaseScanner::DEEP_PHASE_COMMENTS) {
            return ['db:comments:'];
        }
        if ($phase === DatabaseScanner::DEEP_PHASE_ADMINISTRATORS) {
            return ['db:users:'];
        }

        return [];
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function completeProgressiveScan(array $job): array
    {
        $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : $this->emptyProgressiveAggregate();
        $issues = isset($aggregate['issues']) && is_array($aggregate['issues']) ? $aggregate['issues'] : [];
        $issuesFound = (int) ($aggregate['issues_found'] ?? count($issues));
        $activeThreatIds = isset($aggregate['active_threat_ids']) && is_array($aggregate['active_threat_ids']) ? array_values(array_unique(array_filter(array_map('strval', $aggregate['active_threat_ids'])))) : [];
        $inspectedPaths = isset($aggregate['inspected_paths']) && is_array($aggregate['inspected_paths']) ? array_values(array_unique(array_filter(array_map('strval', $aggregate['inspected_paths'])))) : [];

        if ($this->scanResults) {
            $issues = iterator_to_array($this->scanResults->records('issues', 0, 10), false);
            $aggregate['shadow_changed_items'] = iterator_to_array($this->scanResults->records('shadow', 0, 10), false);
        } else {
            $this->repository->resolveScannerIssuesForInspectedPaths($activeThreatIds, $inspectedPaths);
        }
        $this->repository->resolveScannerIssuesForInspectedPaths([], $this->engine->retiredFalsePositivePaths());

        $filesTotal = (int) ($job['files_discovered'] ?? $job['files_total'] ?? 0);
        $filesScanned = (int) ($aggregate['files_scanned'] ?? 0);
        $durationMs = (int) round((microtime(true) - (float) ($job['started_at'] ?? microtime(true))) * 1000);

        $result = [
            'scan_id' => (string) ($job['scan_id'] ?? ''),
            'status' => !empty($job['database_state']['unread_rows']) || !empty($job['unreadable_directories']) ? 'partial' : 'completed',
            'unreadable_directories' => (int) ($job['unreadable_directories'] ?? 0),
            'database_unread_rows' => (int) ($job['database_state']['unread_rows'] ?? 0),
            'error' => trim(($job['database_state']['error'] ?? '') . (!empty($job['unreadable_directories']) ? ' Some directories could not be read.' : '')),
            'engine_version' => ScanRuleEngine::ENGINE_VERSION,
            'smart_mode' => 'mtime_hash_incremental',
            'scan_mode' => (string) ($job['scan_mode'] ?? 'scan'),
            'progressive' => true,
            'batches' => (int) ($job['batches'] ?? 0),
            'scope' => (string) ($job['scope'] ?? ''),
            'scope_label' => (string) ($job['scope_label'] ?? ''),
            'scope_path' => (string) ($job['scope_path'] ?? ''),
            'scope_count' => (int) ($job['scope_count'] ?? 0),
            'truncated' => !empty($job['truncated']),
            'files_total' => $filesTotal,
            'files_scanned' => $filesScanned,
            'files_skipped' => (int) ($aggregate['files_skipped'] ?? 0),
            'files_new' => (int) ($aggregate['files_new'] ?? 0),
            'files_changed' => (int) ($aggregate['files_changed'] ?? 0),
            'files_hash_checked' => (int) ($aggregate['files_hash_checked'] ?? 0),
            'files_hash_unchanged' => (int) ($aggregate['files_hash_unchanged'] ?? 0),
            'bytes_scanned' => (int) ($aggregate['bytes_scanned'] ?? 0),
            'baseline_records_loaded' => (int) ($aggregate['baseline_records_loaded'] ?? 0),
            'active_issue_paths_loaded' => (int) ($aggregate['active_issue_paths_loaded'] ?? 0),
            'shadow_copies_created' => (int) ($aggregate['shadow_copies_created'] ?? 0),
            'shadow_changes_pending' => (int) ($aggregate['shadow_changes_pending'] ?? 0),
            'shadow_changed_items' => $this->shadowChangedItemSummaries(isset($aggregate['shadow_changed_items']) && is_array($aggregate['shadow_changed_items']) ? $aggregate['shadow_changed_items'] : []),
            'database_selected' => !empty($job['database_selected']),
            'database_depth' => (string) ($job['database_depth'] ?? 'quick'),
            'database_available' => !empty($aggregate['database_available']),
            'database_engine_version' => (string) ($aggregate['database_engine_version'] ?? DatabaseScanner::ENGINE_VERSION),
            'database_items_scanned' => (int) ($aggregate['database_items_scanned'] ?? 0),
            'database_issues_found' => (int) ($aggregate['database_issues_found'] ?? 0),
            'database_phase_totals' => isset($job['database_state']['phase_totals']) && is_array($job['database_state']['phase_totals'])
                ? $job['database_state']['phase_totals']
                : [],
            'issues_found' => $issuesFound,
            'duration_ms' => $durationMs,
            'issues' => $issues,
            'issues_external' => $this->scanResults !== null,
            'issues_preview_count' => count($issues),
            'severity_counts' => $job['severity_counts'] ?? [],
            'file_severity_counts' => $job['file_severity_counts'] ?? [],
            'database_severity_counts' => $job['database_severity_counts'] ?? [],
            'result_storage' => $this->scanResults ? ['format' => 'shieldx-scan-records-v1', 'scan_id' => (string) $job['scan_id']] : null,
            'shadow_items_external' => $this->scanResults !== null,
        ];

        return $result;
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function publicProgressiveState(array $job): array
    {
        $filesTotal = (int) ($job['files_total'] ?? 0);
        $cursor = min($filesTotal, max(0, (int) ($job['cursor'] ?? 0)));
        $status = (string) ($job['status'] ?? 'running');
        $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : [];
        $percent = $filesTotal > 0 ? (int) floor(($cursor / max(1, $filesTotal)) * 100) : 100;
        if (!empty($job['discovery_pending'])) {
            $percent = 0;
        } elseif (in_array($status, ['completed', 'partial'], true)) {
            $percent = 100;
        } elseif ($percent >= 100) {
            $percent = 99;
        }
        $databaseRunning = empty($job['discovery_pending']) && $cursor >= $filesTotal
            && empty($job['database_done']) && !empty($job['database_state']);
        if ($databaseRunning) {
            $databasePhaseIndex = max(0, min(5, (int) ($job['database_state']['phase_index'] ?? 0)));
            $percent = min(99, (int) floor(($databasePhaseIndex / 5) * 100));
        }

        $state = [
            'scan_id' => (string) ($job['scan_id'] ?? ''),
            'status' => $status,
            'percent' => $percent,
            'files_total' => $filesTotal,
            'files_processed' => $cursor,
            'files_discovered' => (int) ($job['files_discovered'] ?? $filesTotal),
            'stream_resume' => isset($job['stream_resume']) && is_array($job['stream_resume'])
                ? [
                    'path' => (string) ($job['stream_resume']['path'] ?? ''),
                    'offset' => max(0, (int) ($job['stream_resume']['offset'] ?? 0)),
                ]
                : null,
            'files_prechecked_skipped' => (int) ($job['files_prechecked_skipped'] ?? 0),
            'files_scanned' => (int) ($aggregate['files_scanned'] ?? 0),
            'files_skipped' => (int) ($aggregate['files_skipped'] ?? 0),
            'files_hash_checked' => (int) ($aggregate['files_hash_checked'] ?? 0),
            'bytes_scanned' => (int) ($aggregate['bytes_scanned'] ?? 0),
            'issues_found' => (int) ($aggregate['issues_found'] ?? 0),
            'discovery_pending' => !empty($job['discovery_pending']),
            'batches' => (int) ($job['batches'] ?? 0),
            'scope' => (string) ($job['scope'] ?? ''),
            'scope_label' => (string) ($job['scope_label'] ?? ''),
            'scan_mode' => (string) ($job['scan_mode'] ?? 'scan'),
            'redirect_page' => (string) ($job['redirect_page'] ?? 'shield-x-scan'),
            'database_depth' => (string) ($job['database_depth'] ?? 'quick'),
            'database_status' => isset($job['database_state']['status']) ? (string) $job['database_state']['status'] : (!empty($job['database_done']) ? 'completed' : 'pending'),
            'database_phase' => isset($job['database_state']['phase']) ? (string) $job['database_state']['phase'] : '',
            'database_items_scanned' => (int) ($aggregate['database_items_scanned'] ?? 0),
            'error' => (string) ($job['error'] ?? ''),
            'recovery_required' => !empty($job['recovery_required']),
        ];
        if ($databaseRunning) {
            $state['indeterminate'] = true;
            $state['stage_label'] = sprintf(
                ($job['database_depth'] ?? 'quick') === 'deep'
                    /* translators: %s: current database scan phase. */
                    ? __('Deep database scan: %s', 'xerotact-shield-x-security')
                    /* translators: %s: current database scan phase. */
                    : __('Quick database scan: %s', 'xerotact-shield-x-security'),
                ucwords(str_replace('_', ' ', (string) ($job['database_state']['phase'] ?? 'database')))
            );
            $state['files_metric_label'] = __('Database records', 'xerotact-shield-x-security');
            $state['files_label'] = sprintf(
                /* translators: %d: database records checked. */
                __('%d records checked', 'xerotact-shield-x-security'),
                (int) ($aggregate['database_items_scanned'] ?? 0)
            );
        }

        if (isset($job['result']) && is_array($job['result'])) {
            $state['result'] = $job['result'];
            $state['shadow_changed_items'] = isset($job['result']['shadow_changed_items']) && is_array($job['result']['shadow_changed_items']) ? $job['result']['shadow_changed_items'] : [];
        }

        return $state;
    }

    /**
     * @param array<int,string> $files
     * @return array{files:array<int,string>,files_external:bool,files_durable:bool,files_ref:string}
     */
    private function prepareProgressiveJobFiles(string $scanId, array $files): array
    {
        $files = array_values(array_map('strval', $files));
        $inline = count($files) <= self::PROGRESSIVE_EXTERNAL_FILE_LIST_THRESHOLD ? wp_json_encode($files) : false;
        if (is_string($inline) && strlen($inline) <= 65536) {
            return [
                'files' => $files,
                'files_external' => false,
                'files_durable' => false,
                'files_ref' => '',
            ];
        }

        // Keep all queues larger than the small inline view on disk. This
        // prevents a WordPress-option chunk count or JSON payload size from
        // becoming an implicit total-work ceiling; old durable option queues
        // are still readable through readDurableProgressiveJobFiles().
        $path = $this->scanJobFileListPath($scanId, true);
        if ($path === '') {
            throw new \RuntimeException('The scan file list path is unavailable.');
        }
        $temporary = FileStorage::temporaryFile(dirname($path), 'scan-files-');
        if (!is_string($temporary)) {
            throw new \RuntimeException('Scan file list temporary file could not be created.');
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Internal private scan queue file; large queues stay out of repeatedly rewritten job JSON.
        $handle = fopen($temporary, 'wb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Scan file list could not be opened.');
        }

        try {
            foreach ($files as $file) {
                $line = base64_encode($file) . "\n";
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Internal private scan queue file.
                if (fwrite($handle, $line) !== strlen($line)) {
                    throw new \RuntimeException('Scan file list could not be written completely.');
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Internal private scan queue file.
            fclose($handle);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private scan queue metadata.
        chmod($temporary, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replacement inside SHIELD-X private storage.
        if (!rename($temporary, $path)) {
            throw new \RuntimeException('Scan file list could not be committed atomically.');
        }

        return [
            'files' => [],
            'files_external' => true,
            'files_durable' => false,
            'files_ref' => basename($path),
        ];
    }

    /**
     * @return array<int,string>
     */
    private function readDurableProgressiveJobFiles(string $scanId): array
    {
        $queue = $this->durableJobs->read('scan_queue', $scanId);
        $files = is_array($queue) && isset($queue['files']) && is_array($queue['files'])
            ? array_values(array_filter(array_map('strval', $queue['files'])))
            : [];
        if (empty($files)) {
            throw new \RuntimeException('Scan file list was not found.');
        }

        return $files;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function openProgressiveJobFileList(array $job): ?\SplFileObject
    {
        if (empty($job['files_external'])) {
            return null;
        }

        $path = $this->scanJobFileListPath((string) ($job['scan_id'] ?? ''));
        if (!is_file($path)) {
            throw new \RuntimeException('Scan file list was not found.');
        }

        $file = new \SplFileObject($path, 'rb');
        $file->setMaxLineLen(self::PROGRESSIVE_FILE_LIST_LINE_BYTES);
        $byteOffset = max(0, (int) ($job['files_byte_offset'] ?? 0));
        if ($byteOffset > 0 && $file->fseek($byteOffset) !== 0) {
            throw new \RuntimeException('Scan queue offset is unavailable.');
        }

        return $file;
    }

    /**
     * @return array<int,string>
     */
    private function readProgressiveJobFileChunk(\SplFileObject $file, int $limit): array
    {
        $files = [];
        while (!$file->eof() && count($files) < $limit) {
            $line = $file->fgets();
            $decoded = is_string($line) ? base64_decode(trim($line), true) : false;
            if (!is_string($decoded) || $decoded === '' || substr($line, -1) !== "\n" || base64_encode($decoded) !== trim($line)) {
                throw new \RuntimeException('Scan queue contains an incomplete or invalid entry.');
            }

            $files[] = $decoded;
        }

        return $files;
    }

    /**
     * Shadow scans are metadata-heavy and usually skip unchanged files. They
     * can safely use larger chunks than malware/content scans.
     *
     * @param array<string,mixed> $job
     */
    private function progressiveShadowMode(array $job): bool
    {
        return (string) ($job['scan_mode'] ?? '') === 'shadow'
            || ((string) ($job['redirect_page'] ?? '') === 'shield-x-backup' && empty($job['database_selected']));
    }

    private function scanJobDirectory(): string
    {
        $storage = $this->storage ?: FileStorage::fromWordPress();
        $storage->ensure();
        $directory = $storage->baseDir() . '/jobs/scans';
        if (!is_dir($directory)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($directory);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Unit tests run without WordPress; production uses wp_mkdir_p() above.
                mkdir($directory, 0755, true);
            }
        }

        return $directory;
    }

    private function scanJobPath(string $scanId, bool $forWrite = false): string
    {
        if (preg_match('/^[a-f0-9]{32}$/', $scanId) !== 1) {
            throw new \RuntimeException('Invalid scan job id.');
        }

        return ($this->storage ?: FileStorage::fromWordPress())->sensitiveFile($this->scanJobDirectory() . '/' . strtolower($scanId) . '.json', $forWrite);
    }

    private function scanJobFileListPath(string $scanId, bool $forWrite = false): string
    {
        if (preg_match('/^[a-f0-9]{32}$/', $scanId) !== 1) {
            throw new \RuntimeException('Invalid scan job id.');
        }

        return ($this->storage ?: FileStorage::fromWordPress())->sensitiveFile($this->scanJobDirectory() . '/' . strtolower($scanId) . '.files', $forWrite);
    }

    /**
     * @return array<string,mixed>|null
     */
    private function readScanJob(string $scanId): ?array
    {
        $path = $this->scanJobPath($scanId);
        if (is_file($path) && is_readable($path)) {
            clearstatcache(true, $path);
            $size = filesize($path);
            if (!is_int($size) || $size > self::MAX_JOB_CHECKPOINT_BYTES) {
                return $this->blockedScanJob($scanId, 'Scan checkpoint exceeds the safe memory budget. State has been preserved for recovery.');
            }
            // Bound the read too, in case a legacy writer replaces the file
            // between stat and open. Never decode an unrestricted checkpoint.
            $raw = file_get_contents($path, false, null, 0, self::MAX_JOB_CHECKPOINT_BYTES + 1);
            if (!is_string($raw) || strlen($raw) > self::MAX_JOB_CHECKPOINT_BYTES) {
                return $this->blockedScanJob($scanId, 'Scan checkpoint cannot be read within the safe memory budget. State has been preserved for recovery.');
            }
            $prefix = '{"format":"shieldx-scan-v3","checksum":"';
            $signed = strpos($raw, $prefix) === 0;
            if ($signed) {
                $checksum = substr($raw, strlen($prefix), 64);
                $separator = '","state":';
                $json = substr($raw, strlen($prefix) + 64 + strlen($separator), -1);
                if (substr($raw, strlen($prefix) + 64, strlen($separator)) !== $separator || substr($raw, -1) !== '}' || !hash_equals(hash_hmac('sha256', $json, $this->jobSigningKey()), $checksum)) {
                    return $this->blockedScanJob($scanId, 'Scan checkpoint integrity validation failed. State has been preserved for recovery.');
                }
                $raw = $json;
            }
            $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
            if (!is_array($decoded)) {
                return $this->blockedScanJob($scanId, 'Scan checkpoint is corrupt. State has been preserved for recovery.');
            }
            if ((!$signed && isset($decoded['format'], $decoded['state'])) || (string) ($decoded['scan_id'] ?? '') !== $scanId) {
                return $this->blockedScanJob($scanId, 'Scan checkpoint format or identity is invalid. State has been preserved for recovery.');
            }
            if (!$signed && array_key_exists('job_checksum', $decoded) && !$this->jobChecksumValid($decoded)) {
                return $this->blockedScanJob($scanId, 'Scan checkpoint integrity validation failed. State has been preserved for recovery.');
            }

            if (($decoded['status'] ?? '') === 'running' && is_file($path . '.blocked')) {
                return $this->blockedScanJob($scanId, 'Scan stopped after a batch failure. State has been preserved for recovery.') + $decoded;
            }
            return $decoded;
        }

        // Read pre-v2 option jobs only when no filesystem job exists. New
        // jobs never write their potentially large payload into options.
        $durable = $this->durableJobs->read('scan', $scanId);

        return is_array($durable) ? $durable : null;
    }

    /** @return array<string,mixed> */
    private function blockedScanJob(string $scanId, string $reason): array
    {
        return ['scan_id' => $scanId, 'status' => 'paused', 'recovery_required' => true, 'error' => $reason];
    }

    private function archiveCopyMatches(string $path, ?string $hash): bool
    {
        return !is_link($path) && (!file_exists($path)
            || ($hash !== null && is_file($path) && hash_file('sha256', $path) === $hash));
    }

    private function archiveScanFile(string $source, string $target, string $hash): void
    {
        if (is_file($target)) {
            return;
        }
        $temporary = FileStorage::temporaryFile(dirname($target), 'archive-');
        if (!is_string($temporary)) {
            throw new \RuntimeException('Scan recovery staging failed.');
        }
        try {
            if (!copy($source, $temporary) || !chmod($temporary, 0600)
                || hash_file('sha256', $temporary) !== $hash || !rename($temporary, $target)) {
                throw new \RuntimeException('Scan recovery copy could not be verified or committed.');
            }
        } finally {
            $this->deleteScanJobFile($temporary);
        }
    }

    /**
     * Preserve an unprocessable legacy job intact before allowing a new scan.
     * No findings are deleted; the original signed state remains recoverable.
     * @return array<string,mixed>
     */
    public function retireBlockedScan(string $scanId, string $reason): array
    {
        $reason = trim($reason);
        if ($reason === '') {
            throw new \InvalidArgumentException('A scan retirement reason is required.');
        }
        $lock = $this->lockScanJob($scanId);
        if (!is_resource($lock)) {
            throw new \RuntimeException('Scan worker is already running.');
        }
        try {
            $job = $this->readScanJob($scanId);
            if (!is_array($job) || empty($job['recovery_required'])) {
                throw new \RuntimeException('Only a blocked scan can be retired through recovery.');
            }
            $path = $this->scanJobPath($scanId);
            $queue = $this->scanJobFileListPath($scanId);
            $queueHash = is_file($queue) ? hash_file('sha256', $queue) : null;
            $checkpointHash = hash_file('sha256', $path);
            if (!is_string($checkpointHash) || $queueHash === false) {
                throw new \RuntimeException('Scan recovery data could not be read.');
            }
            $archive = $scanId;
            $directory = dirname($path) . '/retired/' . $archive;
            // Reuse verified copies after a failed history write. Never overwrite another archive.
            if (is_link($directory) || (is_dir($directory) && (
                !$this->archiveCopyMatches($directory . '/checkpoint.json', $checkpointHash)
                || !$this->archiveCopyMatches($directory . '/queue.files', $queueHash)
            ))) {
                $archive .= '-' . bin2hex(random_bytes(8));
                $directory = dirname($path) . '/retired/' . $archive;
            }
            if (!is_dir($directory) && !wp_mkdir_p($directory)) {
                throw new \RuntimeException('Scan recovery directory could not be created.');
            }
            chmod(dirname($directory), 0700);
            chmod($directory, 0700);
            if ($queueHash !== null) {
                $this->archiveScanFile($queue, $directory . '/queue.files', $queueHash);
            }
            $this->archiveScanFile($path, $directory . '/checkpoint.json', $checkpointHash);
            $retirement = [
                'scan_id' => $scanId,
                'status' => 'failed',
                'retired_at' => gmdate('c'),
                'reason' => $reason,
                'archive_ref' => 'jobs/scans/retired/' . $archive,
                'checkpoint_sha256' => $checkpointHash,
                'queue_sha256' => $queueHash,
                'restart_required' => true,
            ];
            // Keep the original blocked job retryable until both records have been committed.
            $audit = new ScanResultStore($this->storage ?: FileStorage::fromWordPress(), $scanId);
            $audit->put('recovery', 'retirement', $retirement);
            $this->repository->retireScan($scanId);
            $this->writeScanJob($retirement);
            $this->deleteScanJobFile($path . '.blocked');

            return $retirement;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @return resource|false */
    private function lockScanJob(string $scanId, int &$wouldBlock = 0)
    {
        // Keep the inode after release: unlinking a lock permits two workers
        // holding different inodes to enter the same checkpoint concurrently.
        $jobPath = $this->scanJobPath($scanId, true);
        if ($jobPath === '') {
            throw new \RuntimeException('The scan job path is unavailable.');
        }
        $lockPath = $jobPath . '.lock';
        $lock = fopen($lockPath, 'c');
        if (!is_resource($lock)) {
            return false;
        }
        chmod($lockPath, 0600);
        if (!flock($lock, LOCK_EX | LOCK_NB, $wouldBlock)) {
            fclose($lock);
            return false;
        }

        return $lock;
    }

    private function deleteScanJob(string $scanId): void
    {
        $this->durableJobs->delete('scan', $scanId);
        $this->durableJobs->delete('scan_queue', $scanId);
        try {
            $paths = [
                $this->scanJobPath($scanId),
                $this->scanJobFileListPath($scanId),
            ];
        } catch (\Throwable $error) {
            return;
        }

        foreach ($paths as $path) {
            $this->deleteScanJobFile($path);
        }
    }

    /**
     * Publish a compact v2 scan cursor after the existing job checkpoint.
     * Findings remain independently persisted in ScanRepository; this state
     * only describes continuation progress.
     *
     * @param array<string,mixed> $job
     */
    private function checkpointResumableScan(array $job): void
    {
        $scanId = (string) ($job['scan_id'] ?? '');
        if ($scanId === '') {
            return;
        }

        $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : [];
        $cursor = max(0, (int) ($job['cursor'] ?? 0));
        $total = max(0, (int) ($job['files_total'] ?? 0));
        $databaseRunning = $cursor >= $total && empty($job['database_done']);
        $this->resumableJobs->checkpoint('scan', $scanId, [
            'phase' => !empty($job['discovery_pending']) ? 'discovery' : ($databaseRunning ? 'database' : 'files'),
            'cursor' => $cursor,
            'stream_resume' => isset($job['stream_resume']) && is_array($job['stream_resume'])
                ? [
                    'path' => (string) ($job['stream_resume']['path'] ?? ''),
                    'offset' => max(0, (int) ($job['stream_resume']['offset'] ?? 0)),
                    'hash' => (string) ($job['stream_resume']['hash'] ?? ''),
                ]
                : null,
            'items_completed' => $cursor,
            'items_total' => $total,
            'status' => (string) ($job['status'] ?? 'running'),
            'last_error' => (string) ($job['error'] ?? ''),
            'retry_count' => max(0, (int) ($job['batches'] ?? 0)),
            'bytes_completed' => max(0, (int) ($aggregate['bytes_scanned'] ?? 0)),
        ]);
    }

    private function deleteScanJobFile(string $path): void
    {
        if (!is_file($path)) {
            return;
        }
        if (function_exists('wp_delete_file')) {
            wp_delete_file($path);
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Unit tests can run without WordPress; production uses wp_delete_file() above.
        unlink($path);
    }

    private function reapAbandonedProgressiveJobs(string $activeScanId = ''): void
    {
        $cutoff = time() - self::PROGRESSIVE_JOB_TIMEOUT_SECONDS;
        $directory = $this->scanJobDirectory();
        $jobFiles = glob($directory . '/*.json');
        if (is_array($jobFiles)) {
            foreach ($jobFiles as $file) {
                $scanId = strtolower((string) preg_replace('/\.json$/', '', FileStorage::logicalFilename((string) $file)));
                if (preg_match('/^[a-f0-9]{32}$/', $scanId) !== 1 || $scanId === strtolower($activeScanId)) {
                    continue;
                }

                $modified = @filemtime((string) $file);
                if (!is_int($modified) || $modified > $cutoff) {
                    continue;
                }

                $lock = $this->lockScanJob($scanId);
                if (!is_resource($lock)) {
                    continue;
                }
                try {
                    clearstatcache(true, (string) $file);
                    $modified = @filemtime((string) $file);
                    if (!is_int($modified) || $modified > $cutoff) {
                        continue;
                    }
                    $job = $this->readScanJob($scanId);
                    // Unreadable, oversized and tampered state needs recovery, not
                    // deletion. Its queue and findings can still be useful.
                    if (!is_array($job) || !empty($job['recovery_required']) || (string) ($job['status'] ?? '') === 'paused') {
                        continue;
                    }
                    if ((string) ($job['status'] ?? 'running') !== 'running') {
                        $this->deleteScanJob($scanId);
                        continue;
                    }
                    $aggregate = isset($job['aggregate']) && is_array($job['aggregate']) ? $job['aggregate'] : [];
                    $aggregateIssues = isset($aggregate['issues']) && is_array($aggregate['issues']) ? $aggregate['issues'] : [];
                    $issuesFound = (int) ($aggregate['issues_found'] ?? count($aggregateIssues));
                    $filesTotal = (int) ($job['files_discovered'] ?? $job['files_total'] ?? 0);
                    $filesScanned = (int) ($aggregate['files_scanned'] ?? 0);
                    $reason = 'Progressive scan job expired before completion.';
                    // Keep the checkpoint for a later cleanup pass if the running lease cannot be retired.
                    if (!$this->resumableJobs->fail('scan', $scanId, $reason)
                        && ($this->resumableJobs->read('scan', $scanId)['status'] ?? '') === 'running') {
                        continue;
                    }
                    $this->repository->finishScan($scanId, 'failed', $filesTotal, $filesScanned, $issuesFound, [
                        'scan_id' => $scanId,
                        'status' => 'failed',
                        'error' => $reason,
                        'files_total' => $filesTotal,
                        'files_scanned' => $filesScanned,
                        'issues_found' => $issuesFound,
                    ]);
                    $this->deleteScanJob($scanId);
                } finally {
                    flock($lock, LOCK_UN);
                    fclose($lock);
                }
            }
        }

        $queueFiles = glob($directory . '/*.files');
        if (is_array($queueFiles)) {
            foreach ($queueFiles as $file) {
                $modified = @filemtime((string) $file);
                $scanId = strtolower((string) preg_replace('/\.files$/', '', FileStorage::logicalFilename((string) $file)));
                if (preg_match('/^[a-f0-9]{32}$/', $scanId) !== 1 || $scanId === strtolower($activeScanId) || !is_int($modified) || $modified > $cutoff || is_file($this->scanJobPath($scanId))) {
                    continue;
                }

                $lock = $this->lockScanJob($scanId);
                if (is_resource($lock)) {
                    try {
                        if (!is_file($this->scanJobPath($scanId))) {
                            $this->deleteScanJobFile((string) $file);
                        }
                    } finally {
                        flock($lock, LOCK_UN);
                        fclose($lock);
                    }
                }
            }
        }

        // Creation time cannot identify an abandoned scan: a healthy worker
        // can keep advancing an old job. Reap only the locked stale checkpoints.
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeScanJob(array $job): void
    {
        $scanId = (string) ($job['scan_id'] ?? '');
        $path = $this->scanJobPath($scanId, true);
        if ($path === '') {
            throw new \RuntimeException('The scan checkpoint path is unavailable.');
        }
        if ($this->scanResults) {
            $job['aggregate'] = $this->archiveProgressiveAggregate((array) ($job['aggregate'] ?? []));
            foreach (['issues', 'paths', 'active', 'shadow', 'administrators'] as $collection) {
                $job['result_counts'][$collection] = $this->scanResults->count($collection);
            }
        }
        // Sign the encoded control data directly; no second whole-job encode.
        unset($job['job_checksum']);
        $json = wp_json_encode($job, JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            throw new \RuntimeException('Scan job could not be encoded.');
        }
        $json = '{"format":"shieldx-scan-v3","checksum":"' . hash_hmac('sha256', $json, $this->jobSigningKey()) . '","state":' . $json . '}';
        if (strlen($json) > self::MAX_JOB_CHECKPOINT_BYTES) {
            throw new \RuntimeException('Scan checkpoint exceeds the safe memory budget. Previous state has been preserved.');
        }

        $temporary = FileStorage::temporaryFile(dirname($path), 'scan-');
        if (!is_string($temporary)) {
            throw new \RuntimeException('Scan job temporary file could not be created.');
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Internal private storage write; atomic temp+rename prevents partial job JSON.
        $fileWritten = file_put_contents($temporary, $json) === strlen($json);
        if ($fileWritten) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private scan job metadata.
            chmod($temporary, 0600);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replacement inside SHIELD-X private storage.
            $fileWritten = rename($temporary, $path);
        }
        if (!$fileWritten && is_file($temporary)) {
            $this->deleteScanJobFile($temporary);
        }
        if (!$fileWritten) {
            throw new \RuntimeException('Scan job could not be persisted.');
        }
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
        $checksum = (string) ($job['job_checksum'] ?? '');

        return preg_match('/^[a-f0-9]{64}$/i', $checksum) === 1
            && hash_equals(strtolower($checksum), $this->jobChecksum($job));
    }

    private function jobSigningKey(): string
    {
        return function_exists('wp_salt') ? (string) wp_salt('auth') : 'shieldx-scan-job';
    }

    private function beginShadowIndexBatch(): bool
    {
        if (!$this->shadowCopies) {
            return false;
        }

        $this->shadowCopies->beginIndexBatch();

        return true;
    }

    private function commitShadowIndexBatch(bool $started): void
    {
        if ($started && $this->shadowCopies) {
            $this->shadowCopies->commitIndexBatch();
        }
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function ensureTrustedShadow(string $path, string $absolutePath, string $hash, array $metadata): bool
    {
        if (!$this->shadowCopies || $path === '' || $absolutePath === '' || $hash === '') {
            return false;
        }

        if ($this->shadowCopies->hasTrustedCopy($path)) {
            return false;
        }

        $result = $this->shadowCopies->ensureTrusted($path, $absolutePath, $hash, $metadata);

        return !empty($result['ok']);
    }

    /**
     * @param array<string,mixed> $file
     */
    private function markShadowChange(array $file, string $knownHash, string $scanId, string $scanStartedAt): ?array
    {
        if (!$this->shadowCopies) {
            return null;
        }

        $file['scan_id'] = $scanId;
        $file['scan_started_at'] = $scanStartedAt;
        $result = $this->shadowCopies->markChanged(
            (string) ($file['path'] ?? ''),
            (string) ($file['absolute_path'] ?? ''),
            $knownHash,
            (string) ($file['hash'] ?? ''),
            $file
        );

        if (empty($result['ok']) || !isset($result['item']) || !is_array($result['item'])) {
            return null;
        }

        return $result['item'];
    }

    /**
     * @param array<int,array<string,mixed>> $items
     * @return array<int,array<string,mixed>>
     */
    private function shadowChangedItemSummaries(array $items): array
    {
        $summaries = [];

        foreach ($items as $item) {
            $trustedHash = (string) ($item['trusted_hash'] ?? '');
            $currentHash = (string) ($item['current_hash'] ?? '');
            if ($trustedHash === '' || $currentHash === '' || $trustedHash === $currentHash) {
                continue;
            }

            $summaries[] = [
                'path' => (string) ($item['path'] ?? ''),
                'status' => (string) ($item['status'] ?? 'pending'),
                'trusted_hash' => $trustedHash,
                'previous_hash' => (string) ($item['previous_hash'] ?? ''),
                'current_hash' => $currentHash,
                'trusted_at' => (string) ($item['trusted_at'] ?? ''),
                'changed_at' => (string) ($item['changed_at'] ?? ''),
                'last_seen_at' => (string) ($item['last_seen_at'] ?? ''),
                'last_scan_id' => (string) ($item['last_scan_id'] ?? ''),
                'last_scan_at' => (string) ($item['last_scan_at'] ?? ''),
                'shadow_available' => !empty($item['shadow_available']),
            ];
        }

        return $summaries;
    }

    /**
     * @param array<string,mixed> $file
     * @return array<string,mixed>
     */
    private function fileModifiedIssue(array $file, string $knownHash): array
    {
        $path = (string) ($file['path'] ?? '');
        $unverified = $this->coreVerificationUnavailable && $this->coreVerifier && $this->coreVerifier->isCorePath($path)
            ? '; the official WordPress files were unavailable for comparison, so a WordPress update can also cause this change' : '';

        return [
            'rule_id' => 'SX-SCAN-INTEGRITY-001',
            'type' => 'file_modified',
            'severity' => 'medium',
            'status' => 'active',
            'source' => 'scanner',
            'description' => 'Tracked file hash changed from the first SHIELD-X baseline.',
            'affected_path' => $path,
            'content_hash' => (string) ($file['hash'] ?? ''),
            'evidence' => 'baseline ' . substr($knownHash, 0, 12) . ' -> current ' . substr((string) ($file['hash'] ?? ''), 0, 12) . $unverified,
            'threat_id' => 'sx-' . substr(sha1('SX-SCAN-INTEGRITY-001|' . $path), 0, 29),
        ];
    }

    /**
     * @param array<string,mixed> $file
     * @return array<string,mixed>
     */
    private function symlinkOutsideRootIssue(array $file): array
    {
        $path = (string) ($file['path'] ?? '');

        return [
            'rule_id' => !empty($file['directory_link']) ? 'SX-SCAN-FS-001' : 'SX-SCAN-FILE-001',
            'type' => 'suspicious_symlink',
            'severity' => 'high',
            'status' => 'active',
            'source' => 'scanner',
            'description' => !empty($file['directory_link']) ? 'A directory symlink was discovered and its target was skipped.' : 'A symlinked file resolves outside the WordPress root and was not followed.',
            'affected_path' => $path,
            'evidence' => !empty($file['directory_link']) ? 'directory symlink' : 'target outside WordPress root',
            'threat_id' => 'sx-' . substr(sha1('SX-SCAN-FILE-001|' . $path), 0, 29),
        ];
    }

    private static function newScanId(): string
    {
        for ($attempt = 0; $attempt < 3; $attempt++) {
            try {
                $scanId = substr(bin2hex(random_bytes(16)), 0, 32);
                if (preg_match('/^[a-f0-9]{32}$/', $scanId) === 1) {
                    return $scanId;
                }
            } catch (\Throwable $error) {
                continue;
            }
        }

        return substr(preg_replace('/[^a-z0-9_]/i', '', uniqid('scan_', true)) ?: 'scan_' . gmdate('YmdHis'), 0, 32);
    }
}
