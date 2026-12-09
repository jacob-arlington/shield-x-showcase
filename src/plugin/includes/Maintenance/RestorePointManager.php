<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Database\SetupLock;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_copy,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Restore points intentionally stage file/database backups and adjust plugin-owned archive permissions.

use ShieldX\Core\FileTypeSettings;
use ShieldX\Scanner\DatabaseRemediation;
// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.rename_rename -- Private restore-point queues and archives require bounded streams and atomic checkpoint replacement.
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\DurableJobStore;
use ShieldX\Storage\FilesystemAdapter;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Support\Json;
use ShieldX\Support\WordPressPaths;

final class RestorePointManager
{
    public const HARDENING_FILES = 'hardening_files';
    public const SETTINGS_IMPORT = 'settings_import';
    public const SETUP_PROFILE = 'setup_profile';
    public const RATE_OPTIONS = 'rate_options';
    public const LOCKDOWN_POLICY = 'lockdown_policy';
    public const LOCKDOWN_ACTIVATION = 'lockdown_activation';
    public const WAF_IMPORT = 'waf_import';
    public const WORDPRESS_REWRITE = 'wordpress_rewrite';
    public const CONFIG_CLEANUP = 'config_cleanup';
    public const SCANNER_QUARANTINE = 'scanner_quarantine';
    public const REVIEWED_FILE_EDIT = 'reviewed_file_edit';
    public const CORE_FILE_REPAIR = 'core_file_repair';
    public const DATABASE_REPAIR = 'database_repair';
    public const SHADOW_RESTORE = 'shadow_restore';
    public const LOCKDOWN_DISABLE = 'lockdown_disable';
    public const LOCKDOWN_ENABLE = 'lockdown_enable';
    public const LOCKDOWN_REAPPLY = 'lockdown_reapply';
    public const SCANNER_TRUST = 'scanner_trust';
    public const TRANSLATION_UPDATE = 'translation_update';
    public const PACKAGE_UPDATE = 'package_update';
    public const UPDATE_FILES_EXPORT = 'installed_update_files';
    private const PREVIEW_MAX_BYTES = 262144;
    private const MANIFEST_PART_ITEMS = 1000;
    /**
     * Inline queue entries are kept only for compatibility with small jobs.
     * Once traversal produces more entries, the queue moves to an append-only
     * JSONL file and continues without a job-state size ceiling.
     */
    private const INLINE_QUEUE_ENTRIES = 10000;
    /**
     * Small incremental baselines remain inline for legacy callers. Larger
     * baselines are materialized as deterministic hash buckets on disk so a
     * job checkpoint never contains the complete file index.
     */
    private const INLINE_BASE_INDEX_ENTRIES = 1000;
    private const BASE_INDEX_BUCKETS = 256;
    private const BASE_INDEX_CHUNK_ENTRIES = 500;
    private const BASE_INDEX_CHUNK_BYTES = 524288;
    private const BASE_INDEX_SOURCE_MAX_BYTES = 8388608;
    private const BASE_INDEX_LINE_MAX_BYTES = 65536;
    private const BASE_INDEX_MAX_LOOKUP_PARTS = 64;
    private const BASE_INDEX_MAX_LOOKUP_BYTES = 16777216;
    private const RESTORE_CHAIN_INDEX_BUCKETS = 256;
    private const SNAPSHOT_SUFFIX = '.shieldx-snapshot';

    /** @var FileStorage */
    private $storage;

    /** @var DurableJobStore */
    private $durableJobs;

    /** @var ResumableJobStore */
    private $resumableJobs;

    /** @var DatabaseBackupManager */
    private $databaseBackups;

    /** @var string */
    private $rootDir;

    /** @var RestorePointSettings */
    private $settings;

    /** @var FileTypeSettings */
    private $fileTypes;

    /** @var FilesystemAdapter */
    private $filesystem;

    /** @var array<string,bool> */
    private $baseFileIndexVerified = [];

    /** @var array<string,array<int,array<int,array<string,mixed>>>> */
    private $baseFileIndexBuckets = [];

    public function __construct(FileStorage $storage, DatabaseBackupManager $databaseBackups, string $rootDir = '', ?RestorePointSettings $settings = null, ?FileTypeSettings $fileTypes = null, ?DurableJobStore $durableJobs = null, ?ResumableJobStore $resumableJobs = null)
    {
        $this->storage = $storage;
        $this->databaseBackups = $databaseBackups;
        $this->durableJobs = $durableJobs ?: new DurableJobStore();
        $this->resumableJobs = $resumableJobs ?: new ResumableJobStore($storage);
        $this->rootDir = rtrim(str_replace('\\', '/', $rootDir), '/');
        $this->settings = $settings ?: RestorePointSettings::fromWordPress();
        $this->fileTypes = $fileTypes ?: FileTypeSettings::fromWordPress();
        $this->filesystem = FilesystemAdapter::fromWordPress();
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), DatabaseBackupManager::fromWordPress(), '', RestorePointSettings::fromWordPress(), FileTypeSettings::fromWordPress(), new DurableJobStore());
    }

    /** Persist before publishing a restore-point reference to a database archive. */
    private function retainDatabaseArchiveForRestorePoint(string $backupId, string $restoreId): void
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return;
        }
        $pins = new ArchivePinRegistry($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
        $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($backupId, $restoreId): void {
            $registry->pin($backupId, $restoreId, 'restore_point');
        });
    }

    /** Authenticate one bounded existing manifest before inventory pins its DB reference. */
    public function databaseArchiveReferenceForInventory(string $restoreId): string
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId)) {
            throw new \RuntimeException('An unrecognized restore-point directory prevents database cleanup.');
        }
        $root = $this->restoreDirectory();
        $directory = $root . '/' . $restoreId;
        $path = $this->storage->restoreManifest($directory);
        $page = $directory . '/db-reference-v3.json';
        if (file_exists($page) || is_link($page)) {
            throw new \RuntimeException('A v3 reference requires bounded manifest digest verification.');
        }
        $size = !is_link($root) && !is_link($directory) && !is_link($path) && is_file($path) ? @filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 1048576 || !is_readable($path)) {
            throw new \RuntimeException('A restore-point manifest is missing, oversized or unreadable.');
        }
        $raw = file_get_contents($path, false, null, 0, 1048577);
        if (!is_string($raw) || strlen($raw) !== $size) {
            throw new \RuntimeException('The restore-point manifest changed during inventory.');
        }
        $manifest = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 1048576) : null;
        if (!is_array($manifest) || !in_array($manifest['format'] ?? '', ['shieldx-restore-point-v1', 'shieldx-restore-point-v2'], true)
            || ($manifest['restore_id'] ?? '') !== $restoreId || !$this->manifestHmacValid($manifest)) {
            throw new \RuntimeException('A restore-point manifest could not be authenticated.');
        }
        return $this->databaseReferenceFromManifest($manifest);
    }

    /** @return array<string,mixed> Authenticated intent; caller must stream and verify the digest. */
    public function prepareDatabaseReferenceInventory(string $restoreId): array
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId)) {
            throw new \RuntimeException('An unrecognized restore-point directory prevents database cleanup.');
        }
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $path = $this->storage->restoreManifest($directory);
        $pagePath = $directory . '/db-reference-v3.json';
        if (!file_exists($pagePath) && !is_link($pagePath)) {
            return ['kind' => 'legacy', 'reference' => $this->databaseArchiveReferenceForInventory($restoreId)];
        }
        $page = $this->readDatabaseReferenceIndexPage($restoreId, $directory, $path, $pagePath);
        return ['kind' => 'v3', 'reference' => $page['database_backup_id'], 'sha256' => $page['manifest_sha256'],
            'identity' => $page['manifest_identity'], 'path' => $path];
    }

    /** @param array<string,mixed> $manifest */
    private function databaseReferenceFromManifest(array $manifest): string
    {
        $database = $manifest['database_backup'] ?? null;
        if ($database === null) {
            if (!empty($manifest['include_database']) && !(($manifest['snapshot_scope'] ?? '') === 'setup_changes'
                && ($manifest['scope_status'] ?? '') === 'sealed'
                && in_array(($manifest['scope_events']['status'] ?? ''), ['unchanged', 'captured_empty'], true))) {
                throw new \RuntimeException('A restore-point database reference is incomplete.');
            }
            return '';
        }
        $id = is_array($database) ? ($database['backup_id'] ?? null) : null;
        if (!is_string($id) || !preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) || empty($database['ok'])) {
            throw new \RuntimeException('A restore-point database reference is invalid.');
        }
        return $id;
    }

    private function readDatabaseReferenceIndexPage(string $restoreId, string $directory, string $manifestPath, string $pagePath): array
    {
        $size = !is_link($this->restoreDirectory()) && !is_link($directory) && !is_link($pagePath) && is_file($pagePath) ? @filesize($pagePath) : false;
        $stat = !is_link($manifestPath) ? @stat($manifestPath) : false;
        if (!is_int($size) || $size < 1 || $size > 8192 || !is_array($stat)) {
            throw new \RuntimeException('A restore-point reference index is unavailable.');
        }
        $raw = file_get_contents($pagePath, false, null, 0, 8193);
        if (!is_string($raw) || strlen($raw) !== $size) {
            throw new \RuntimeException('A restore-point reference index changed during inventory.');
        }
        $page = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 8192) : null;
        if (!is_array($page) || ($page['format'] ?? '') !== 'shieldx-restore-db-reference-v3'
            || ($page['restore_id'] ?? '') !== $restoreId || !is_string($page['hmac'] ?? null)) {
            throw new \RuntimeException('A restore-point reference index is invalid.');
        }
        $hmac = $page['hmac'];
        unset($page['hmac']);
        $json = wp_json_encode($page, JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || !hash_equals(hash_hmac('sha256', $json, $this->manifestHmacKey()), $hmac)
            || ($page['manifest_identity'] ?? null) !== $this->referenceManifestIdentity($stat)) {
            throw new \RuntimeException('A restore-point reference index failed authentication or is stale.');
        }
        if (($page['state'] ?? '') !== 'ready' || !is_string($page['database_backup_id'] ?? null)
            || !is_string($page['manifest_sha256'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $page['manifest_sha256'])) {
            throw new \RuntimeException('A restore-point database reference is incomplete.');
        }
        return $page;
    }

    /** @param array<string|int,mixed> $stat @return array<string,int> */
    private function referenceManifestIdentity(array $stat): array
    {
        return ['dev' => (int) $stat['dev'], 'ino' => (int) $stat['ino'], 'size' => (int) $stat['size'],
            'mtime' => (int) $stat['mtime'], 'ctime' => (int) $stat['ctime']];
    }

    /**
     * A setup-only point cannot be restored until its receipts and events are sealed.
     *
     * @param array<string,array<mixed>> $beforeComponents
     * @return array<string,mixed>
     */
    public function createSetupRestorePoint(string $mode, int $userId, array $beforeComponents, string $eventPolicy = 'legacy'): array
    {
        if (!$this->settings->enabled() || (!$this->settings->includeDatabase() && $eventPolicy !== 'retain')) {
            throw new \RuntimeException('A setup restore point requires restore points to be enabled; visitor-event capture also requires database backup.');
        }
        if (!in_array($mode, ['normal', 'extreme', 'panic'], true)) {
            throw new \InvalidArgumentException('The setup profile is invalid.');
        }
        if (!in_array($eventPolicy, ['retain', 'legacy'], true)) {
            throw new \InvalidArgumentException('The setup visitor-event policy is invalid.');
        }
        \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        return $this->createScopedRestorePoint($mode, $userId, $beforeComponents, $eventPolicy);
    }

    /** @param array<string,array<mixed>> $beforeComponents @return array<string,mixed> */
    public function createRuntimeScopedRestorePoint(string $mode, int $userId, array $beforeComponents, array $rateScope = [], array $activationScope = [], string $reservedId = ''): array
    {
        $optionComponent = 'option.' . ScopedChangeBackup::optionName($mode);
        $allowed = [$optionComponent];
        if (self::optionSetScopeKey($mode) !== '') {
            $allowed = ['file.config', 'file.root', 'file.uploads', 'file.cache', 'file.upgrade'];
            if ($mode === self::SETUP_PROFILE) {
                $allowed[] = LockdownChangeBackup::COMPONENT;
            }
            foreach (self::optionSetNames($mode) as $name) {
                $allowed[] = 'option.' . $name;
            }
        } elseif ($mode === self::HARDENING_FILES) {
            $allowed = array_merge($allowed, [ScopedChangeBackup::RATE_COMPONENT, 'file.config', 'file.root', 'file.uploads', 'file.cache', 'file.upgrade']);
        } elseif ($mode === self::LOCKDOWN_ACTIVATION) {
            $allowed[] = 'lockdown';
        } elseif ($mode === self::WORDPRESS_REWRITE) {
            $allowed = [WordPressRewriteRepair::COMPONENT];
        } elseif ($mode === self::CONFIG_CLEANUP) {
            $allowed = [ConfigCleanupBackup::COMPONENT];
        } elseif ($mode === self::SCANNER_QUARANTINE) {
            $allowed = [QuarantineBackup::COMPONENT];
        } elseif ($mode === self::REVIEWED_FILE_EDIT) {
            $allowed = [ReviewedFileBackup::COMPONENT];
        } elseif ($mode === self::CORE_FILE_REPAIR) {
            $allowed = [CoreFileRepairBackup::COMPONENT];
        } elseif ($mode === self::DATABASE_REPAIR) {
            $allowed = [DatabaseRemediation::REMOTE_COMPONENT];
        } elseif ($mode === self::SHADOW_RESTORE) {
            $allowed = [ShadowRestoreBackup::COMPONENT];
        } elseif (self::isLockdownChangeMode($mode)) {
            $allowed = [LockdownChangeBackup::COMPONENT];
        } elseif ($mode === self::SCANNER_TRUST) {
            $allowed = [ScannerTrustBackup::COMPONENT];
        } elseif ($mode === self::TRANSLATION_UPDATE) {
            $allowed = [TranslationUpdateBackup::COMPONENT];
        } elseif ($mode === self::PACKAGE_UPDATE) {
            $allowed = [PackageUpdateBackup::COMPONENT];
        }
        if (!$this->settings->enabled() || $beforeComponents === [] || array_diff(array_keys($beforeComponents), $allowed) !== []) {
            throw new \RuntimeException('A valid settings backup scope is required.');
        }
        if ($rateScope !== [] && (!is_string($rateScope['restore_id'] ?? null)
            || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $rateScope['restore_id']) !== 1
            || !is_array($rateScope['fields'] ?? null) || $rateScope['fields'] === [])) {
            throw new \RuntimeException('A valid rate-limit backup scope is required.');
        }
        \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());

        if ($reservedId !== '' && (!ScopedFileStream::supports($mode)
            || preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $reservedId) !== 1)) {
            throw new \RuntimeException('The reserved file restore point identity is invalid.');
        }
        return $this->createScopedRestorePoint($mode, $userId, $beforeComponents, 'retain', $rateScope, $activationScope, $reservedId);
    }

    public static function isRuntimeScopedMode(string $mode): bool
    {
        return in_array($mode, [self::HARDENING_FILES, self::SETTINGS_IMPORT, self::SETUP_PROFILE, self::RATE_OPTIONS, self::LOCKDOWN_POLICY, self::LOCKDOWN_ACTIVATION, self::WAF_IMPORT,
            self::WORDPRESS_REWRITE, self::CONFIG_CLEANUP, self::SCANNER_QUARANTINE, self::REVIEWED_FILE_EDIT, self::CORE_FILE_REPAIR,
            self::SHADOW_RESTORE, self::SCANNER_TRUST, self::TRANSLATION_UPDATE, self::PACKAGE_UPDATE, self::DATABASE_REPAIR], true)
            || self::isLockdownChangeMode($mode);
    }

    public static function optionSetScopeKey(string $mode): string
    {
        return [self::SETTINGS_IMPORT => 'scope_import_option_fields', self::SETUP_PROFILE => 'scope_setup_option_fields'][$mode] ?? '';
    }

    public static function optionSetNames(string $mode): array
    {
        return $mode === self::SETUP_PROFILE ? SetupDatabaseSnapshot::optionNames() : SettingsImportBackup::OPTIONS;
    }

    /** @param array<string,array<mixed>> $beforeComponents @return array<string,mixed> */
    private function createScopedRestorePoint(string $mode, int $userId, array $beforeComponents, string $eventPolicy, array $rateScope = [], array $activationScope = [], string $reservedId = ''): array
    {
        $runtimeScoped = self::isRuntimeScopedMode($mode);
        $this->storage->ensure();
        $restoreId = $reservedId !== '' ? $reservedId : $this->newRestoreId();
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        if ($reservedId !== '' && !@mkdir($directory, 0700)) {
            throw new \RuntimeException('The reserved restore point could not be created.');
        }
        ExperimentalBackupCatalog::register($this->storage, 'restore', $restoreId);
        $this->ensureDirectory($directory);
        if ($runtimeScoped) {
            $lockMarker = @fopen($directory . '/hardening-write.lock', 'x');
            if (!is_resource($lockMarker)) {
                throw new \RuntimeException('Could not initialize the private backup lock.');
            }
            fclose($lockMarker);
        }
        $journal = new SetupScopeJournal($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
        $journal->create($restoreId, $beforeComponents, !$runtimeScoped);
        $reason = $this->sanitizeReason('setup_mode_' . $mode);
        $optionComponent = $runtimeScoped ? 'option.' . ScopedChangeBackup::optionName($mode) : '';
        if ($mode === self::HARDENING_FILES) {
            $reason = isset($beforeComponents[$optionComponent]) ? 'pre_hardening_changes' : 'pre_hardening_files';
        } elseif ($mode === self::RATE_OPTIONS) {
            $reason = 'pre_rate_settings';
        } elseif ($mode === self::SETTINGS_IMPORT) {
            $reason = 'pre_settings_import';
        } elseif ($mode === self::SETUP_PROFILE) {
            $reason = 'pre_setup_profile';
        } elseif ($mode === self::LOCKDOWN_POLICY) {
            $reason = 'pre_lockdown_policy';
        } elseif (in_array($mode, [self::LOCKDOWN_ACTIVATION, self::LOCKDOWN_ENABLE], true)) {
            $reason = 'pre_lockdown_activation';
        } elseif ($mode === self::WAF_IMPORT) {
            $reason = 'pre_waf_import';
        } elseif ($mode === self::WORDPRESS_REWRITE) {
            $reason = 'pre_wordpress_rewrite';
        } elseif ($mode === self::CONFIG_CLEANUP) {
            $reason = 'pre_config_cleanup';
        } elseif ($mode === self::SCANNER_QUARANTINE) {
            $reason = 'pre_scanner_quarantine';
        } elseif ($mode === self::REVIEWED_FILE_EDIT) {
            $reason = 'pre_reviewed_file_edit';
        } elseif ($mode === self::CORE_FILE_REPAIR) {
            $reason = 'pre_core_file_repair';
        } elseif ($mode === self::DATABASE_REPAIR) {
            $reason = 'pre_database_repair';
        } elseif ($mode === self::SHADOW_RESTORE) {
            $reason = 'pre_shadow_restore';
        } elseif ($mode === self::LOCKDOWN_DISABLE) {
            $reason = 'pre_lockdown_disable';
        } elseif ($mode === self::LOCKDOWN_REAPPLY) {
            $reason = 'pre_lockdown_reapply';
        } elseif ($mode === self::SCANNER_TRUST) {
            $reason = isset($beforeComponents[ScannerTrustBackup::COMPONENT]['session']) ? 'shadow_review_session' : 'pre_scanner_trust';
        } elseif ($mode === self::TRANSLATION_UPDATE) {
            $reason = 'pre_translation_update';
        } elseif ($mode === self::PACKAGE_UPDATE) {
            $reason = 'pre_package_update';
        }
        $manifest = [
            'format' => 'shieldx-restore-point-v2',
            'restore_id' => $restoreId,
            'created_at' => gmdate('c'),
            'created_by' => $userId,
            'reason' => $reason,
            'setup_mode' => $mode,
            'site_url' => function_exists('site_url') ? site_url() : '',
            'root' => $this->rootPath(),
            'snapshot_scope' => 'setup_changes',
            'snapshot_mode' => $runtimeScoped ? 'targeted' : 'full',
            'scope_status' => 'prepared',
            'files' => [],
            'file_index' => [],
            'files_count' => 0,
            'hashes_count' => 0,
            'bytes_exported' => 0,
            'include_database' => !$runtimeScoped,
            'database_backup' => null,
            'truncated' => false,
        ];
        if ($runtimeScoped) {
            $stateComponents = [$optionComponent, 'lockdown'];
            if ($mode === self::DATABASE_REPAIR) {
                $stateComponents[] = DatabaseRemediation::REMOTE_COMPONENT;
                $manifest['scope_database_repair'] = DatabaseRemediation::remoteBackupScope($beforeComponents[DatabaseRemediation::REMOTE_COMPONENT]);
            }
            if ($mode === self::HARDENING_FILES && isset($beforeComponents[ScopedChangeBackup::RATE_COMPONENT])) {
                $stateComponents[] = ScopedChangeBackup::RATE_COMPONENT;
                $manifest['scope_rate_option_fields'] = ScopedOptionChange::paths($beforeComponents[ScopedChangeBackup::RATE_COMPONENT]);
            }
            $optionSetKey = self::optionSetScopeKey($mode);
            if ($optionSetKey !== '') {
                foreach ($beforeComponents as $component => $scope) {
                    if (strpos($component, 'option.') === 0) {
                        $stateComponents[] = $component;
                        $manifest[$optionSetKey][substr($component, 7)] = ScopedOptionChange::paths($scope);
                    }
                }
            }
            $manifest['scope_file_targets'] = array_values(array_diff(array_keys($beforeComponents), $stateComponents));
            if (isset($beforeComponents[$optionComponent])) {
                $manifest['scope_option_fields'] = ScopedOptionChange::paths($beforeComponents[$optionComponent]);
            }
            if ($rateScope !== []) {
                $manifest['scope_rate_backup'] = ['restore_id' => $rateScope['restore_id'], 'fields' => $rateScope['fields']];
            }
            if ($mode === self::LOCKDOWN_ACTIVATION) {
                $manifest['scope_lockdown_targets'] = $activationScope;
            }
            if ($mode === self::SCANNER_QUARANTINE) {
                $capture = $beforeComponents[QuarantineBackup::COMPONENT];
                $manifest['scope_quarantine'] = ['path' => $capture['path'], 'finding' => $capture['finding']];
            }
            if ($mode === self::REVIEWED_FILE_EDIT) {
                $manifest['scope_reviewed_file'] = $beforeComponents[ReviewedFileBackup::COMPONENT]['relative'];
            }
            if (ScopedFileStream::supports($mode) && isset($beforeComponents[$manifest['scope_file_targets'][0]]['archive'])) {
                $manifest['scope_file_archive'] = $beforeComponents[$manifest['scope_file_targets'][0]]['archive'];
            }
            if ($mode === self::CORE_FILE_REPAIR) {
                $capture = $beforeComponents[CoreFileRepairBackup::COMPONENT];
                $manifest['scope_core_repair'] = [
                    'path' => $capture['relative'],
                    'file_changed' => $capture['file_changed'],
                    'baseline' => $capture['rows']['baseline'] !== [],
                    'findings' => array_keys($capture['rows']['findings']),
                ];
            }
            if ($mode === self::SHADOW_RESTORE) {
                $capture = $beforeComponents[ShadowRestoreBackup::COMPONENT];
                $manifest['scope_shadow_restore'] = [
                    'path' => $capture['relative'],
                    'file_changed' => $capture['file_changed'],
                    'index_fields' => array_keys($capture['index']),
                ];
            }
            if (isset($beforeComponents[LockdownChangeBackup::COMPONENT])) {
                $capture = $beforeComponents[LockdownChangeBackup::COMPONENT];
                $manifest['scope_lockdown_change'] = [
                    'rules' => count($capture['rules']),
                    'permissions' => count($capture['permissions']),
                    'fields' => $capture['option'] === null ? [] : ScopedOptionChange::paths($capture['option']),
                ];
            }
            if ($mode === self::SCANNER_TRUST) {
                $capture = $beforeComponents[ScannerTrustBackup::COMPONENT];
                $manifest['scope_scanner_trust'] = isset($capture['items']) ? [
                    'scan_id' => $capture['scan_id'] ?? '', 'paths' => array_column($capture['items'], 'relative'),
                ] : [
                    'path' => $capture['relative'],
                    'shadow' => $capture['shadow'] !== null,
                    'index_fields' => array_map(static function (array $field): string { return implode('.', $field['path']); }, $capture['index']),
                    'missing_acknowledgement' => $capture['rows'] === null,
                    'baseline' => $capture['rows'] !== null && $capture['rows']['baseline'] !== [],
                    'findings' => array_keys($capture['rows']['findings'] ?? []),
                ];
            }
            if ($mode === self::TRANSLATION_UPDATE) {
                $capture = $beforeComponents[TranslationUpdateBackup::COMPONENT];
                $manifest['scope_translation'] = ['pack' => $capture['label'], 'files' => array_keys($capture['files'])];
            }
            if ($mode === self::PACKAGE_UPDATE) {
                $capture = $beforeComponents[PackageUpdateBackup::COMPONENT];
                $manifest['scope_package_update'] = [
                    'package' => $capture['label'],
                    'action' => $capture['action'],
                    'base' => $capture['base'],
                    'files' => array_keys($capture['files'] ?? []),
                    'directories' => array_keys($capture['dirs'] ?? []),
                ];
                if (isset($capture['stream'])) {
                    $manifest['scope_package_update']['stream'] = $capture['stream'];
                }
            }
        }
        if ($eventPolicy === 'retain') {
            $manifest['event_policy'] = 'retain';
        }
        if (!$this->writeManifest($restoreId, $manifest)) {
            throw new \RuntimeException('Could not save the setup restore point manifest.');
        }
        return ['ok' => true, 'status' => 'prepared', 'restore_id' => $restoreId];
    }

    /** @return array<string,mixed> */
    public function preparedSetupRestorePoint(string $restoreId, string $mode): array
    {
        $manifest = $this->manifestById($restoreId, 'local');
        if (!is_array($manifest) || ($manifest['snapshot_scope'] ?? '') !== 'setup_changes'
            || !in_array(($manifest['scope_status'] ?? ''), ['prepared', 'sealed'], true) || ($manifest['setup_mode'] ?? '') !== $mode) {
            throw new \RuntimeException('The interrupted setup restore point cannot be authenticated.');
        }
        return $manifest;
    }

    /** Stage the two authenticated files for conditional undo from Drive. */
    public function stageUpdateRemoteCopy(string $id, string $mode, string $component): array
    {
        $manifest = $this->preparedSetupRestorePoint($id, $mode);
        if (!in_array($mode, [self::PACKAGE_UPDATE, self::TRANSLATION_UPDATE], true)
            || ($manifest['scope_status'] ?? '') !== 'prepared' || !empty($manifest['include_database'])
            || ($manifest['scope_file_targets'] ?? []) !== [$component]) {
            throw new \RuntimeException('The update backup is not ready for remote storage.');
        }
        return $this->stageRemoteCopy($id, $manifest, [$component]);
    }

    public function stageChangeRemoteCopy(string $id, string $mode): array
    {
        $manifest = $this->preparedSetupRestorePoint($id, $mode);
        if (!self::isStagedChangeMode($mode)
            || ($manifest['scope_status'] ?? '') !== 'prepared' || !empty($manifest['include_database'])) {
            throw new \RuntimeException('The targeted backup is not ready for Drive storage.');
        }
        $components = $manifest['scope_file_targets'];
        if ($mode === self::DATABASE_REPAIR) {
            $components[] = DatabaseRemediation::REMOTE_COMPONENT;
        }
        if (!empty($manifest['scope_option_fields'])) {
            $components[] = 'option.' . ScopedChangeBackup::optionName($mode);
        }
        if (!empty($manifest['scope_rate_option_fields'])) {
            $components[] = ScopedChangeBackup::RATE_COMPONENT;
        }
        foreach (array_keys((array) ($manifest[self::optionSetScopeKey($mode)] ?? [])) as $name) {
            $components[] = 'option.' . $name;
        }
        return $this->stageRemoteCopy($id, $manifest, $components);
    }

    public static function isStagedChangeMode(string $mode): bool
    {
        return in_array($mode, [self::HARDENING_FILES, self::SETTINGS_IMPORT, self::SETUP_PROFILE, self::LOCKDOWN_POLICY,
            self::CONFIG_CLEANUP, self::WORDPRESS_REWRITE, self::REVIEWED_FILE_EDIT, self::DATABASE_REPAIR, self::SCANNER_QUARANTINE,
            self::CORE_FILE_REPAIR, self::SHADOW_RESTORE, self::SCANNER_TRUST], true) || self::isLockdownChangeMode($mode);
    }

    public static function isLockdownChangeMode(string $mode): bool
    {
        return in_array($mode, [self::LOCKDOWN_ENABLE, self::LOCKDOWN_DISABLE, self::LOCKDOWN_REAPPLY], true);
    }

    private function stageRemoteCopy(string $id, array $manifest, array $components): array
    {
        $directory = $this->restoreDirectory() . '/' . $id . '/.pre-write-remote';
        \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot(dirname($directory));
        if (!@mkdir($directory, 0700) || is_link($directory)) {
            throw new \RuntimeException('The private update upload directory is unavailable.');
        }
        try {
            $artifact = SetupScopeJournal::fromWordPress()->exportPreparedProjection($id, $components, $directory);
            $manifest['scope_receipt'] = $artifact;
            $manifest['scope_events'] = ['status' => 'unchanged', 'stage' => '', 'event_count' => 0];
            $manifest['scope_status'] = 'sealed';
            $manifest['scope_changed_file_targets'] = $manifest['scope_file_targets'];
            if (self::isStagedChangeMode($manifest['setup_mode'])) {
                $manifest['scope_requires_settings_commit'] = true;
            }
            $manifest['bytes_exported'] = $artifact['size'];
            if (isset($manifest['scope_file_archive'])) {
                $path = dirname($directory) . '/' . ScopedFileStream::FILE;
                if (is_link($path) || !is_file($path) || filesize($path) !== $manifest['scope_file_archive']['size']
                    || !@link($path, $directory . '/' . ScopedFileStream::FILE)) {
                    throw new \RuntimeException('The encrypted quarantine file could not be prepared for Google Drive.');
                }
                $manifest['bytes_exported'] += $manifest['scope_file_archive']['size'];
            }
            if (!$this->writeManifestUnlocked($id, $manifest, $directory)) {
                throw new \RuntimeException('The remote update copy manifest could not be saved.');
            }
            return ['directory' => $directory, 'manifest' => $manifest];
        } catch (\Throwable $error) {
            $this->discardUpdateRemoteStage($id);
            throw $error;
        }
    }

    public function finishUpdateRemoteCopy(string $id, string $mode): void
    {
        $copy = $this->nativeUpdateRemoteManifest($id, $mode);
        $pointPath = $this->restoreDirectory() . '/' . $id;
        if (self::isStagedChangeMode($mode)) {
            SetupScopeJournal::fromWordPress()->publishPreparedProjection($id, $copy['scope_receipt']);
            if (!@rename($pointPath . '/.pre-write-remote/manifest.json', $this->storage->restoreManifest($pointPath, true))) {
                throw new \RuntimeException('The verified targeted backup could not be made available locally.');
            }
            return;
        }
        $receipt = $pointPath . '/.pre-write-remote/setup-scope.receipt';
        if (($copy['scope_receipt']['sha256'] ?? null) !== hash_file('sha256', $receipt)
            || !@rename($receipt, $pointPath . '/setup-scope.receipt')) {
            throw new \RuntimeException('The verified remote update receipt could not be finalized locally.');
        }
        $this->finalizeSetupRestorePoint($id);
    }

    /** Authenticate the staged manifest without rereading the large receipt on every upload step. */
    public function nativeUpdateRemoteManifest(string $id, string $mode): array
    {
        if ($mode === self::RATE_OPTIONS) {
            $manifest = $this->completedSetupManifest($id);
            if (($manifest['setup_mode'] ?? '') !== $mode || empty($manifest['scope_option_fields'])
                || ($manifest['scope_file_targets'] ?? null) !== []) {
                throw new \RuntimeException('The rate settings backup failed authentication.');
            }
            return $manifest;
        }
        if (!in_array($mode, [self::PACKAGE_UPDATE, self::TRANSLATION_UPDATE], true) && !self::isStagedChangeMode($mode)) {
            throw new \InvalidArgumentException('The native update backup mode is invalid.');
        }
        if ($mode === self::PACKAGE_UPDATE) {
            $sealed = $this->completedSetupManifest($id);
            if (isset($sealed['scope_package_update']['archive'])) {
                return $sealed;
            }
        }
        $local = $this->preparedSetupRestorePoint($id, $mode);
        $stage = $this->restoreDirectory() . '/' . $id . '/.pre-write-remote';
        \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot($stage);
        $path = $stage . '/manifest.json';
        $receipt = $stage . '/setup-scope.receipt';
        $copy = !is_link($stage) && !is_link($path) && is_file($path) && filesize($path) <= self::BASE_INDEX_SOURCE_MAX_BYTES ? $this->readJson($path) : null;
        if (($local['scope_status'] ?? '') !== 'prepared' || !is_array($copy)
            || ($copy['restore_id'] ?? '') !== $id || ($copy['setup_mode'] ?? '') !== $mode
            || ($copy['scope_status'] ?? '') !== 'sealed' || !empty($copy['include_database'])
            || !$this->manifestHmacValid($copy) || is_link($receipt) || !is_file($receipt)
            || ($copy['scope_receipt']['size'] ?? null) !== filesize($receipt)) {
            throw new \RuntimeException('The staged update backup failed authentication.');
        }
        return $copy;
    }

    public function finishNativePackageArchive(string $id, array $reference, array $archive): void
    {
        $manifest = $this->completedSetupManifest($id);
        $path = $this->restoreDirectory() . '/' . $id . '/' . NativePackageArchive::FILE;
        if (($manifest['scope_package_update']['stream'] ?? null) !== $reference || is_link($path)
            || !is_file($path) || ($archive['size'] ?? 0) < 1 || filesize($path) !== $archive['size']
            || preg_match('/^[a-f0-9]{64}$/D', $archive['sha256'] ?? '') !== 1) {
            throw new \RuntimeException('The completed package archive does not match the sealed restore point.');
        }
        if (($manifest['scope_package_update']['archive'] ?? null) === $archive) {
            return;
        }
        $manifest['scope_package_update']['archive'] = $archive;
        $manifest['bytes_exported'] = $manifest['scope_receipt']['size'] + $archive['size'];
        if (!$this->writeManifest($id, $manifest)) {
            throw new \RuntimeException('The verified package archive could not be linked to the restore point.');
        }
    }

    public function discardUpdateRemoteStage(string $id): void
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)) {
            return;
        }
        $point = $this->restoreDirectory() . '/' . $id;
        $stage = $point . '/.pre-write-remote';
        if (is_link($point) || is_link($stage) || !is_dir($stage)) {
            return;
        }
        foreach (['manifest.json', 'setup-scope.receipt', 'db-reference-v3.json', ScopedFileStream::FILE] as $file) {
            if (is_file($stage . '/' . $file)) {
                @unlink($stage . '/' . $file);
            }
        }
        @rmdir($stage);
    }

    /** @return array<string,mixed> */
    public function finalizeSetupRestorePoint(string $restoreId, string $databaseBackupId = ''): array
    {
        $manifest = $this->manifestById($restoreId, 'local');
        if (!is_array($manifest) || ($manifest['snapshot_scope'] ?? '') !== 'setup_changes'
            || !in_array(($manifest['scope_status'] ?? ''), ['prepared', 'sealed'], true)) {
            throw new \RuntimeException('The setup restore point is not ready to finalize.');
        }
        $alreadySealed = ($manifest['scope_status'] ?? '') === 'sealed';
        if ($alreadySealed && (string) ($manifest['database_backup']['backup_id'] ?? '') !== $databaseBackupId) {
            throw new \RuntimeException('The sealed setup restore point has a different visitor-event archive.');
        }
        $events = ['status' => 'unchanged', 'stage' => '', 'event_count' => 0];
        $backupPath = '';
        $eventPolicy = (string) ($manifest['event_policy'] ?? 'legacy');
        if (!in_array($eventPolicy, ['retain', 'legacy'], true)) {
            throw new \RuntimeException('The setup visitor-event policy is invalid.');
        }
        if (($manifest['setup_mode'] ?? '') !== 'panic' && $eventPolicy !== 'retain') {
            $eventState = SetupDatabaseSnapshot::fromWordPress()->eventStageStatus($restoreId);
            $eventStatus = (string) ($eventState['status'] ?? '');
            if (!in_array($eventStatus, ['captured', 'captured_empty'], true)) {
                throw new \RuntimeException('The setup visitor-event snapshot is incomplete.');
            }
            $events = ['status' => $eventStatus, 'stage' => (string) ($eventState['stage'] ?? ''), 'event_count' => max(0, (int) ($eventState['event_count'] ?? 0))];
            if (($eventState['strategy'] ?? '') === 'remap_ids') {
                $events['restore_strategy'] = 'remap_ids';
            }
            if ($eventStatus === 'captured') {
                $this->retainDatabaseArchiveForRestorePoint($databaseBackupId, $restoreId);
                $backup = $this->databaseBackups->backupById($databaseBackupId, false, $restoreId);
                $tables = is_array($backup) && isset($backup['tables']) && is_array($backup['tables']) ? array_values($backup['tables']) : [];
                if (count($tables) !== 1 || !is_array($tables[0]) || (string) ($tables[0]['name'] ?? '') !== $events['stage']
                    || !isset($tables[0]['rows_exported']) || (int) $tables[0]['rows_exported'] !== $events['event_count']
                    || !empty($tables[0]['truncated']) || !empty($backup['truncated_tables']) || (string) ($backup['row_export_mode'] ?? '') !== 'complete') {
                    throw new \RuntimeException('The setup visitor-event archive failed validation.');
                }
                $inspection = $this->databaseBackups->inspectSetupEventBackup($databaseBackupId, $restoreId, $events['event_count'], $restoreId);
                if (empty($inspection['ok']) || (string) ($inspection['stage'] ?? '') !== $events['stage']) {
                    throw new \RuntimeException('The setup visitor-event archive does not belong to this restore point.');
                }
                $backupPath = (string) ($backup['_path'] ?? '');
                if ($backupPath === '' || is_link($backupPath) || !is_file($backupPath) || !is_readable($backupPath) || (int) filesize($backupPath) < 1) {
                    throw new \RuntimeException('The setup visitor-event archive is unavailable.');
                }
            } elseif ($databaseBackupId !== '') {
                throw new \RuntimeException('The empty setup visitor-event snapshot is inconsistent.');
            }
        } elseif ($databaseBackupId !== '') {
            throw new \RuntimeException('The setup visitor-event snapshot is inconsistent.');
        }
        $journal = new SetupScopeJournal($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
        $artifact = $journal->sealedArtifact($restoreId);
        if ($alreadySealed) {
            if (($manifest['scope_events'] ?? null) !== $events
                || ($manifest['scope_receipt'] ?? null) !== ['size' => $artifact['size'], 'sha256' => $artifact['sha256']]
                || (string) ($manifest['database_backup']['path'] ?? '') !== $backupPath) {
                throw new \RuntimeException('The sealed setup restore point failed verification.');
            }
            return ['ok' => true, 'status' => 'completed', 'restore_id' => $restoreId, 'database_backup_id' => $databaseBackupId];
        }
        $manifest['scope_receipt'] = ['size' => $artifact['size'], 'sha256' => $artifact['sha256']];
        $manifest['scope_events'] = $events;
        $manifest['scope_status'] = 'sealed';
        $data = $journal->read($restoreId);
        if (self::isRuntimeScopedMode((string) ($manifest['setup_mode'] ?? ''))) {
            $optionComponent = 'option.' . ScopedChangeBackup::optionName($manifest['setup_mode']);
            $completed = array_filter((array) ($data['components'] ?? []), static function (array $component): bool {
                return ($component['status'] ?? '') === 'completed';
            });
            $stateComponents = [$optionComponent, 'lockdown'];
            if (($manifest['setup_mode'] ?? '') === self::DATABASE_REPAIR) {
                $stateComponents[] = DatabaseRemediation::REMOTE_COMPONENT;
            }
            if (isset($manifest['scope_rate_option_fields'])) {
                $stateComponents[] = ScopedChangeBackup::RATE_COMPONENT;
                if (!isset($completed[ScopedChangeBackup::RATE_COMPONENT])) {
                    $manifest['scope_changed_rate_option_fields'] = [];
                }
            }
            $optionSetKey = self::optionSetScopeKey($manifest['setup_mode']);
            if ($optionSetKey !== '' && isset($manifest[$optionSetKey])) {
                $changedKey = 'scope_changed_' . substr($optionSetKey, 6);
                $manifest[$changedKey] = [];
                foreach ($manifest[$optionSetKey] as $name => $paths) {
                    $component = 'option.' . $name;
                    $stateComponents[] = $component;
                    if (isset($completed[$component])) {
                        $manifest[$changedKey][$name] = $paths;
                    }
                }
            }
            $manifest['scope_changed_file_targets'] = array_values(array_diff(array_keys($completed), $stateComponents));
            if (($manifest['setup_mode'] ?? '') === self::LOCKDOWN_ACTIVATION && empty($completed['lockdown']['intent']['present'])) {
                $manifest['scope_lockdown_targets'] = ['rules' => 0, 'permissions' => 0, 'manifest' => false];
            }
            if (isset($manifest['scope_option_fields']) && !isset($completed[$optionComponent])) {
                $manifest['scope_changed_option_fields'] = [];
            }
        } else {
            $targets = [];
            foreach (SetupDatabaseSnapshot::optionNames() as $name) {
                $scope = $data['components']['option.' . $name]['option_scope'] ?? null;
                if (is_array($scope)) {
                    $targets[$name] = SetupOptionDiff::fieldNames($scope);
                }
            }
            if ($targets !== []) {
                $manifest['scope_setup_option_fields'] = $targets;
            }
            $manifest['scope_file_targets'] = [];
            foreach ((array) ($data['components'] ?? []) as $name => $component) {
                if (strpos($name, 'file.') === 0 && ($component['status'] ?? '') === 'completed') {
                    $manifest['scope_file_targets'][] = $name;
                }
            }
        }
        $manifest['database_backup'] = $databaseBackupId !== '' ? ['ok' => true, 'backup_id' => $databaseBackupId, 'path' => $backupPath] : null;
        $manifest['bytes_exported'] = $artifact['size'] + ($backupPath !== '' ? (int) filesize($backupPath) : 0)
            + (int) ($manifest['scope_file_archive']['size'] ?? 0);
        if (!$this->writeManifest($restoreId, $manifest)) {
            throw new \RuntimeException('Could not finalize the setup restore point.');
        }
        return ['ok' => true, 'status' => 'completed', 'restore_id' => $restoreId, 'database_backup_id' => $databaseBackupId];
    }

    /**
     * @param array<int,string> $paths
     * @return array<string,mixed>
     */
    public function create(string $reason, array $paths = [], int $userId = 0, bool $includeDatabase = true, bool $forceFullSiteSnapshot = false, bool $updateFileScope = false): array
    {
        if (!$this->settings->enabled()) {
            return [
                'ok' => false,
                'message' => 'Restore points are disabled by policy.',
                'restore_id' => '',
                'path' => '',
                'files' => 0,
                'bytes_exported' => 0,
                'database_backup_id' => '',
                'truncated' => false,
            ];
        }

        // Synchronous callers run the same checkpointed worker as the browser
        // and scheduler, processing all its batches within this request.
        $state = $this->startProgressiveCreate($reason, $paths, $userId, $includeDatabase, $forceFullSiteSnapshot, $updateFileScope);
        $restoreId = (string) ($state['restore_id'] ?? '');
        while ($restoreId !== '' && (string) ($state['status'] ?? '') === 'running') {
            $state = $this->runProgressiveCreateBatch($restoreId, 2500, 8);
        }

        if ($restoreId !== '' && (string) ($state['status'] ?? '') === 'completed') {
            // Progressive UI workers upload explicitly after completion. The
            // synchronous compatibility method preserves its historical
            // storage behavior by finalizing the local result here.
            return BackupStorageManager::fromWordPress()->handleRestorePointCreated($state);
        }

        return $state;
    }

    /**
     * @param array<int,string> $paths
     * @return array<string,mixed>
     */
    public function startProgressiveCreate(string $reason, array $paths = [], int $userId = 0, bool $includeDatabase = true, bool $forceFullSiteSnapshot = false, bool $updateFileScope = false): array
    {
        if (!$this->settings->enabled()) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => 'Restore points are disabled by policy.',
                'restore_id' => '',
            ];
        }

        if ($updateFileScope && ($paths === [] || $includeDatabase || $forceFullSiteSnapshot)) {
            throw new \InvalidArgumentException('An update backup requires explicit installed file targets.');
        }

        $this->storage->ensure();
        $restoreId = $this->newRestoreId();
        try { ExperimentalBackupCatalog::register($this->storage, 'restore', $restoreId); }
        catch (\Throwable $error) { return ['ok' => false, 'status' => 'failed', 'message' => 'The v3 backup catalog is unavailable; no restore point was started.']; }
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $filesDirectory = $directory . '/files';
        $this->ensureDirectory($filesDirectory);

        $includeDatabase = $includeDatabase && $this->settings->includeDatabase();
        $selectedPaths = $this->expandBackupTargets($paths, $forceFullSiteSnapshot);
        $baseManifest = empty($paths) && !$forceFullSiteSnapshot ? $this->latestFullSiteManifest() : null;
        if (is_array($baseManifest) && !empty($baseManifest['_baseline_too_large'])) {
            return ['ok' => false, 'status' => 'failed', 'restore_id' => '', 'message' => 'The previous restore point has an oversized legacy index manifest. Review or replace that baseline before retrying.'];
        }
        $baseFileIndex = [];
        $baseFileIndexParts = [];
        $baseFileIndexPath = '';
        $baseFileIndexCount = is_array($baseManifest) ? $this->manifestFileIndexCount($baseManifest) : 0;
        $incremental = empty($paths) && $baseFileIndexCount > 0;
        // Materializing a baseline can be larger than the entire request
        // timeout. Its authenticated chunks are prepared by the worker.
        $prepareBaseline = $incremental;
        if ($incremental && $baseFileIndexCount <= self::INLINE_BASE_INDEX_ENTRIES && empty($baseManifest['file_index_parts'])) {
            $baseFileIndex = $this->manifestFileIndex($baseManifest);
            $baseFileIndexCount = count($baseFileIndex);
            $prepareBaseline = false;
        }
        $manifest = [
            'restore_id' => $restoreId,
            // Every newly created restore point uses the v2 manifest contract.
            // Small collections may remain inline, while larger collections
            // are moved to authenticated JSONL parts during the worker.
            'format' => 'shieldx-restore-point-v2',
            'created_at' => gmdate('c'),
            'created_by' => $userId,
            'reason' => $this->sanitizeReason($reason),
            'site_url' => function_exists('site_url') ? site_url() : '',
            'root' => $this->rootPath(),
            'include_database' => $includeDatabase,
            'database_backup' => null,
            'snapshot_scope' => empty($paths) ? 'full_site' : 'selected_paths',
            'snapshot_mode' => $incremental ? 'incremental' : 'full',
            'file_export_mode' => $updateFileScope ? self::UPDATE_FILES_EXPORT : ($forceFullSiteSnapshot ? 'full_root_policy' : 'policy'),
            'full_root_export' => $forceFullSiteSnapshot,
            'base_restore_id' => $incremental ? (string) ($baseManifest['restore_id'] ?? '') : '',
            'hash_algorithm' => 'sha256',
            'files' => [],
            'file_index' => [],
            'files_count' => 0,
            'hashes_count' => 0,
            'indexed_files_count' => 0,
            'metadata_checked_count' => 0,
            'metadata_skipped_count' => 0,
            'hash_checks_count' => 0,
            'file_type_policy' => $this->backupFileTypePolicySummary(),
            'bytes_exported' => 0,
            'truncated' => false,
            'limits' => [
                'max_files' => 0,
                'max_bytes' => 0,
            ],
        ];

        // Creating a browser-visible job must not wait for a potentially slow
        // database connection or table discovery. The first progressive batch
        // initializes the database export after this durable job state has
        // already been returned to the administrator.
        $phase = $prepareBaseline ? 'base_index_prepare' : ($includeDatabase ? 'database_prepare' : 'files');
        $dbBackupId = '';
        $dbProgress = [];

        $job = [
            'backup_type' => 'restore_point',
            'restore_id' => $restoreId,
            'status' => 'running',
            'phase' => $phase,
            'created_at' => gmdate('c'),
            'updated_at' => gmdate('c'),
            'started_at' => microtime(true),
            'directory' => $directory,
            'files_directory' => $filesDirectory,
            'selected_paths' => $selectedPaths,
            'pending_paths' => array_reverse($selectedPaths),
            'pending_paths_external' => false,
            'pending_queue_path' => '',
            'pending_queue_offset' => 0,
            'pending_queue_entries' => 0,
            'base_file_index' => $baseFileIndex,
            'base_file_index_path' => $baseFileIndexPath,
            'base_file_index_parts' => $baseFileIndexParts,
            'base_file_index_count' => $baseFileIndexCount,
            'base_index_source_part' => 0,
            'base_index_source_offset' => 0,
            'base_index_inline_offset' => 0,
            'base_index_buffers' => [],
            'base_index_chunks' => [],
            'base_index_sequences' => [],
            'base_index_written' => 0,
            'base_file_keys' => $baseFileIndexPath === '' ? array_keys($baseFileIndex) : [],
            'deleted_cursor' => 0,
            'deleted_done' => !$incremental,
            'incremental' => $incremental,
            'database_backup_id' => $dbBackupId,
            'database_progress' => $dbProgress,
            'files_seen' => 0,
            'directories_seen' => 0,
            'batches' => 0,
            'manifest' => $manifest,
        ];

        if (!$this->writeRestoreJob($restoreId, $job)) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => 'Could not write restore point job state.',
                'restore_id' => $restoreId,
            ];
        }

        $this->resumableJobs->start('restore_point', $restoreId, [
            'phase' => $phase,
            'cursor' => ['files_seen' => 0, 'deleted_cursor' => 0],
            'items_total' => null,
            'bytes_total' => null,
        ]);

        return $this->publicProgressiveCreateState($job);
    }

    /**
     * @return array<string,mixed>
     */
    public function runProgressiveCreateBatch(string $restoreId, int $batchFiles = 2500, int $maxSeconds = 8): array
    {
        try { ExperimentalBackupCatalog::requireRegistered($this->storage, 'restore', $restoreId); }
        catch (\Throwable $error) { return ['ok' => false, 'status' => 'failed', 'restore_id' => $restoreId, 'message' => 'The restore point job is not registered in the v3 catalog.']; }
        $job = $this->readRestoreJob($restoreId);
        if (!$job) {
            return [
                'ok' => false,
                'status' => 'failed',
                'restore_id' => $restoreId,
                'message' => 'Restore point job was not found.',
            ];
        }

        if ((string) ($job['status'] ?? '') !== 'running') {
            return $this->publicProgressiveCreateState($job);
        }

        $started = microtime(true);
        $batchFiles = max(10, min(2500, $batchFiles));
        $maxSeconds = max(2, min(20, $maxSeconds));
        $restoreId = (string) ($job['restore_id'] ?? $restoreId);
        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        $manifest['limits'] = ['max_files' => 0, 'max_bytes' => 0];

        try {
            $existingDatabaseId = (string) ($job['database_backup_id'] ?? '');
            if ($existingDatabaseId !== '') {
                $this->retainDatabaseArchiveForRestorePoint($existingDatabaseId, $restoreId);
            }
            if (in_array((string) ($job['phase'] ?? ''), ['base_index_prepare', 'base_index_indexing'], true)) {
                if ((string) $job['phase'] === 'base_index_prepare') {
                    $this->prepareBaseFileIndexBatch($job, $batchFiles, $maxSeconds, $started);
                } else {
                    $this->indexBaseFileIndexBatch($job, $maxSeconds, $started);
                }
                $job['updated_at'] = gmdate('c');
                if (!$this->writeRestoreJob($restoreId, $job)) {
                    throw new \RuntimeException('Could not persist incremental baseline preparation.');
                }
                $this->checkpointResumableRestore($job);
                return $this->publicProgressiveCreateState($job);
            }
            if ((string) ($job['phase'] ?? 'files') === 'database_prepare') {
                $dbProgress = $this->databaseBackups->startProgressiveBackup([], 0, false, true);
                $dbBackupId = (string) ($dbProgress['backup_id'] ?? '');

                if ($dbBackupId === '' || (string) ($dbProgress['status'] ?? '') === 'failed') {
                    $job['status'] = 'failed';
                    $job['message'] = (string) ($dbProgress['message'] ?? 'Database backup could not be started.');
                    $job['database_progress'] = $dbProgress;
                    $job['updated_at'] = gmdate('c');
                    $this->writeRestoreJob($restoreId, $job);

                    return $this->publicProgressiveCreateState($job);
                }

                $this->retainDatabaseArchiveForRestorePoint($dbBackupId, $restoreId);
                $job['database_backup_id'] = $dbBackupId;
                $job['database_progress'] = $dbProgress;
                $job['phase'] = 'database';
                $job['updated_at'] = gmdate('c');
                if (!$this->writeRestoreJob($restoreId, $job)) {
                    $job['status'] = 'failed';
                    $job['message'] = 'Could not persist restore point progress.';

                    return $this->publicProgressiveCreateState($job);
                }
                $this->checkpointResumableRestore($job);

                // Return the selected-table count before the first export
                // batch. This lets the browser render real backup progress
                // immediately, even when exporting the first table is slow.
                return $this->publicProgressiveCreateState($job);
            }

            if ((string) ($job['phase'] ?? 'files') === 'database') {
                $dbBackupId = (string) ($job['database_backup_id'] ?? '');
                $dbProgress = $dbBackupId !== '' ? $this->databaseBackups->runProgressiveBackupBatch($dbBackupId, 500, $maxSeconds) : [];
                $job['database_progress'] = $dbProgress;

                if ((string) ($dbProgress['status'] ?? '') === 'running') {
                    $job['batches'] = (int) ($job['batches'] ?? 0) + 1;
                    $job['updated_at'] = gmdate('c');
                    if (!$this->writeRestoreJob($restoreId, $job)) {
                        $job['status'] = 'failed';
                        $job['message'] = 'Could not persist restore point progress.';

                        return $this->publicProgressiveCreateState($job);
                    }
                    $this->checkpointResumableRestore($job);

                    return $this->publicProgressiveCreateState($job);
                }

                $databaseStatus = (string) ($dbProgress['status'] ?? 'failed');
                if ($databaseStatus === 'paused') {
                    // A restore point must never continue with files while its
                    // required complete database side is unavailable. Keep the
                    // immutable database pages and resume this phase later.
                    $job['status'] = 'paused';
                    $job['paused_reason'] = (string) ($dbProgress['paused_reason'] ?? $dbProgress['message'] ?? 'Database backup is paused.');
                    $job['message'] = 'Restore point paused until the database backup can resume.';
                    $job['updated_at'] = gmdate('c');
                    $this->writeRestoreJob($restoreId, $job);
                    $this->resumableJobs->pause('restore_point', $restoreId, $job['paused_reason']);

                    return $this->publicProgressiveCreateState($job);
                }
                if ($databaseStatus !== 'completed') {
                    $job['status'] = 'failed';
                    $job['message'] = (string) ($dbProgress['message'] ?? 'Database backup failed before the restore point could be completed.');
                    $job['updated_at'] = gmdate('c');
                    $this->writeRestoreJob($restoreId, $job);
                    $this->resumableJobs->fail('restore_point', $restoreId, $job['message']);

                    return $this->publicProgressiveCreateState($job);
                }

                $manifest['database_backup'] = [
                    'ok' => !empty($dbProgress['ok']) && (string) ($dbProgress['status'] ?? '') === 'completed',
                    'backup_id' => (string) ($dbProgress['backup_id'] ?? $dbBackupId),
                    'path' => (string) ($dbProgress['path'] ?? ''),
                    'message' => (string) ($dbProgress['message'] ?? ''),
                    'warning_count' => max(0, (int) ($dbProgress['warning_count'] ?? 0)),
                    'warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($dbProgress['warning_details'] ?? [])),
                ];
                $job['manifest'] = $manifest;
                $job['phase'] = 'files';
            }

            $processedFiles = 0;
            $processedEntries = 0;
            $pending = isset($job['pending_paths']) && is_array($job['pending_paths']) ? array_values(array_map('strval', $job['pending_paths'])) : [];
            $pendingExternal = !empty($job['pending_paths_external']);
            if (!$pendingExternal && count($pending) > self::INLINE_QUEUE_ENTRIES) {
                if (!$this->externalizePendingPaths($restoreId, $job, $pending)) {
                    throw new \RuntimeException('Could not persist the restore point traversal queue.');
                }
                $pending = [];
                $pendingExternal = true;
            }
            $filesDirectory = (string) ($job['files_directory'] ?? ($this->restoreDirectory() . '/' . $restoreId . '/files'));
            $baseFileIndex = isset($job['base_file_index']) && is_array($job['base_file_index']) ? $job['base_file_index'] : [];
            $baseFileIndexPath = (string) ($job['base_file_index_path'] ?? '');
            $baseFileIndexParts = isset($job['base_file_index_parts']) && is_array($job['base_file_index_parts']) ? $job['base_file_index_parts'] : [];
            $incremental = !empty($job['incremental']);

            while (($pendingExternal ? $this->pendingQueueHasEntries($job) : !empty($pending))
                && $processedFiles < $batchFiles
                && $processedEntries < ($batchFiles * 20)) {
                $path = $pendingExternal
                    ? (string) $this->readPendingQueueEntry($job)
                    : (string) array_pop($pending);
                $updateFileScope = ($manifest['file_export_mode'] ?? '') === self::UPDATE_FILES_EXPORT;
                if ($updateFileScope && (!$this->pathHasNoSymlinks($path) || $this->isInsideStorage($path))) {
                    throw new \RuntimeException('An installed update path is unsafe to back up.');
                }
                $absolute = $this->normalizePath($path);
                $processedEntries++;
                if ($updateFileScope && $absolute !== str_replace('\\', '/', $path)) {
                    throw new \RuntimeException('An installed update path changed while preparing the backup.');
                }
                if ($absolute === '') {
                    continue;
                }

                if (is_dir($absolute)) {
                    $job['directories_seen'] = (int) ($job['directories_seen'] ?? 0) + 1;
                    $children = $this->directoryChildren($absolute, $updateFileScope);
                    if ($pendingExternal) {
                        if (!$this->appendPendingPaths($job, $children)) {
                            throw new \RuntimeException('Could not append to the restore point traversal queue.');
                        }
                    } else {
                        foreach ($children as $child) {
                            $pending[] = $child;
                        }
                        if (count($pending) > self::INLINE_QUEUE_ENTRIES) {
                            if (!$this->externalizePendingPaths($restoreId, $job, $pending)) {
                                throw new \RuntimeException('Could not persist the restore point traversal queue.');
                            }
                            $pending = [];
                            $pendingExternal = true;
                        }
                    }
                } elseif (is_file($absolute)) {
                    $this->captureFile($absolute, $filesDirectory, $manifest, $baseFileIndex, $incremental, $baseFileIndexPath, $baseFileIndexParts);
                    if (!empty($manifest['storage_error'])) {
                        throw new \RuntimeException((string) $manifest['storage_error']);
                    }
                    $processedFiles++;
                    $job['files_seen'] = (int) ($job['files_seen'] ?? 0) + 1;
                } elseif ($updateFileScope) {
                    throw new \RuntimeException('An installed update file disappeared during backup.');
                } elseif ($this->pathHasNoSymlinks($absolute)) {
                    // A selected path may be missing at snapshot time. Keep a
                    // deletion marker so overlay restores leave a file that
                    // was created after the snapshot untouched, while a full
                    // restore can still remove the previously absent target.
                    $this->captureFile($absolute, $filesDirectory, $manifest, $baseFileIndex, $incremental, $baseFileIndexPath, $baseFileIndexParts);
                    if (!empty($manifest['storage_error'])) {
                        throw new \RuntimeException((string) $manifest['storage_error']);
                    }
                    $processedFiles++;
                    $job['files_seen'] = (int) ($job['files_seen'] ?? 0) + 1;
                }

                if (!empty($manifest['truncated']) || (microtime(true) - $started) >= $maxSeconds) {
                    break;
                }
            }

            $job['pending_paths'] = $pendingExternal ? [] : $pending;
            $job['pending_paths_external'] = $pendingExternal;
            $job['manifest'] = $manifest;

            if (!empty($manifest['truncated'])) {
                $job['deleted_done'] = true;
            }

            $pendingAvailable = $pendingExternal ? $this->pendingQueueHasEntries($job) : !empty($pending);
            if (!$pendingAvailable && empty($manifest['truncated']) && empty($job['deleted_done'])) {
                $this->processDeletedFileBatch($job, $manifest, $batchFiles, $maxSeconds, $started, $baseFileIndex, $baseFileIndexPath, $baseFileIndexParts);
                if (!empty($manifest['storage_error'])) {
                    throw new \RuntimeException((string) $manifest['storage_error']);
                }
                $job['manifest'] = $manifest;
            }

            $job['batches'] = (int) ($job['batches'] ?? 0) + 1;
            $job['updated_at'] = gmdate('c');

            $pendingAvailable = !empty($job['pending_paths']) || ($pendingExternal && $this->pendingQueueHasEntries($job));
            if ((!$pendingAvailable || !empty($manifest['truncated'])) && !empty($job['deleted_done'])) {
                return $this->completeProgressiveCreate($job);
            }

            $this->updateManifestCollectionCounters($manifest);
            $this->compactProgressiveManifest($restoreId, $manifest, (int) ($job['batches'] ?? 0));
            if (!empty($manifest['storage_error'])) {
                throw new \RuntimeException((string) $manifest['storage_error']);
            }
            $job['manifest'] = $manifest;
            if (!$this->writeRestoreJob($restoreId, $job)) {
                $job['status'] = 'failed';
                $job['message'] = 'Could not persist restore point progress.';

                return $this->publicProgressiveCreateState($job);
            }
            $this->checkpointResumableRestore($job);

            return $this->publicProgressiveCreateState($job);
        } catch (\Throwable $error) {
            $pause = $this->isResumableStorageError($error);
            $job['status'] = $pause ? 'paused' : 'failed';
            $job['paused_reason'] = $pause ? $this->safeProgressMessage($error->getMessage()) : '';
            $job['message'] = $pause
                ? 'Restore point paused and can resume after storage becomes available.'
                : (in_array((string) ($job['phase'] ?? ''), ['base_index_prepare', 'base_index_indexing'], true) || strpos($error->getMessage(), 'The incremental baseline index bucket exceeds') === 0
                    ? $this->safeProgressMessage($error->getMessage())
                    : 'Restore point failed during batch processing.');
            $job['updated_at'] = gmdate('c');
            if (!$this->writeRestoreJob($restoreId, $job)) {
                $job['message'] = $pause
                    ? 'Restore point paused, but its pause state could not be persisted.'
                    : 'Restore point failed during batch processing and could not persist failure state.';
            }
            if ($pause) {
                $this->resumableJobs->pause('restore_point', $restoreId, (string) ($job['paused_reason'] ?? $job['message'] ?? 'Storage unavailable.'));
            } else {
                $this->resumableJobs->fail('restore_point', $restoreId, (string) ($job['message'] ?? 'Restore point failed.'));
            }

            return $this->publicProgressiveCreateState($job);
        }
    }

    /**
     * Resume a progressive restore-point worker after an availability pause.
     * The immutable file snapshots and manifest shards are reused.
     *
     * @return array<string,mixed>
     */
    public function resumeProgressiveCreate(string $restoreId): array
    {
        $job = $this->readRestoreJob($restoreId);
        if (!$job) {
            return [
                'ok' => false,
                'status' => 'failed',
                'restore_id' => $restoreId,
                'message' => 'Restore point job was not found.',
            ];
        }
        if ((string) ($job['status'] ?? '') === 'paused') {
            $job['status'] = 'running';
            $job['message'] = '';
            $job['paused_reason'] = '';
            $job['updated_at'] = gmdate('c');
            if (!$this->writeRestoreJob($restoreId, $job)) {
                return $this->publicProgressiveCreateState($job);
            }
            $databaseBackupId = (string) ($job['database_backup_id'] ?? '');
            if ($databaseBackupId !== '') {
                $this->databaseBackups->resumeProgressiveBackup($databaseBackupId);
            }
            $this->resumableJobs->resume('restore_point', $restoreId);
        }

        return $this->publicProgressiveCreateState($job);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function recent(int $limit = 8): array
    {
        $files = FileStorage::restoreManifests($this->restoreDirectory());
        if (!is_array($files)) {
            return BackupStorageManager::fromWordPress()->mergeRestorePoints([], $limit);
        }

        usort($files, static function (string $left, string $right): int {
            return self::restorePointPathTimestamp($right) <=> self::restorePointPathTimestamp($left);
        });

        $items = $this->summarizeManifests(array_slice($files, 0, max(1, min(50, $limit))));
        return BackupStorageManager::fromWordPress()->mergeRestorePoints($items, $limit);
    }

    public function historyPage(int $page, bool $pluginsOnly = false): array
    {
        $files = [];
        foreach (FileStorage::restoreManifests($this->restoreDirectory()) as $path) {
            if ($pluginsOnly) {
                // Most records are scanner reviews. Their manifest header identifies them without reading the file index.
                $header = file_get_contents($path, false, null, 0, 1024);
                if (is_string($header) && preg_match('/^    "reason": "([a-z0-9_]+)",$/m', $header, $match) && $match[1] !== 'pre_package_update') {
                    continue;
                }
                $manifest = $this->readJson($path);
                if (strpos((string) ($manifest['scope_package_update']['package'] ?? ''), 'plugin/') !== 0) {
                    continue;
                }
            }
            $files[basename(dirname($path))] = $path;
        }
        $storage = BackupStorageManager::fromWordPress();
        $remote = $storage->catalogedRestorePointIds($pluginsOnly);
        $ids = array_values(array_unique(array_merge(array_keys($files), $remote)));
        rsort($ids, SORT_STRING);
        $total = count($ids);
        $pages = max(1, (int) ceil($total / 8));
        $page = max(1, min($pages, $page));
        $selected = array_flip(array_slice($ids, ($page - 1) * 8, 8));
        $local = $this->summarizeManifests(array_intersect_key($files, $selected));
        return ['plugins_only' => $pluginsOnly, 'items' => $storage->mergeRestorePoints($local, 8, $selected), 'page' => $page, 'pages' => $pages, 'total' => $total];
    }

    private function summarizeManifests(array $files): array
    {
        $items = [];
        foreach ($files as $file) {
            $manifest = $this->readJson($file);
            if (empty($manifest)) {
                continue;
            }

            $items[] = [
                'package' => (string) ($manifest['scope_package_update']['package'] ?? ''),
                'restore_id' => (string) ($manifest['restore_id'] ?? basename(dirname($file))),
                'created_at' => (string) ($manifest['created_at'] ?? ''),
                'reason' => (string) ($manifest['reason'] ?? ''),
                'files_count' => (int) ($manifest['files_count'] ?? count((array) ($manifest['files'] ?? []))),
                'hashes_count' => (int) ($manifest['hashes_count'] ?? 0),
                'indexed_files_count' => (int) ($manifest['indexed_files_count'] ?? count((array) ($manifest['file_index'] ?? []))),
                'bytes_exported' => (int) ($manifest['bytes_exported'] ?? 0),
                'snapshot_scope' => (string) ($manifest['snapshot_scope'] ?? ''),
                'scope_status' => (string) ($manifest['scope_status'] ?? ''),
                'snapshot_mode' => (string) ($manifest['snapshot_mode'] ?? 'full'),
                'file_export_mode' => (string) ($manifest['file_export_mode'] ?? 'policy'),
                'base_restore_id' => (string) ($manifest['base_restore_id'] ?? ''),
                'database_backup_id' => (string) ($manifest['database_backup']['backup_id'] ?? ''),
                'database_warning_count' => max(0, (int) ($manifest['database_backup']['warning_count'] ?? 0)),
                'database_warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($manifest['database_backup']['warning_details'] ?? [])),
                'truncated' => !empty($manifest['truncated']),
                'restored_at' => (string) ($manifest['restored_at'] ?? ''),
            ];
        }

        return $items;
    }

    /**
     * @return array<string,mixed>
     */
    public function deleteBeforeDate(string $beforeDate): array
    {
        $cutoff = $this->restorePointCleanupCutoff($beforeDate);
        if ($cutoff === null) {
            return [
                'ok' => false,
                'message' => 'Choose a valid before date.',
            ];
        }

        $directory = $this->restoreDirectory();
        if (!is_dir($directory)) {
            return [
                'ok' => true,
                'deleted_restore_points' => 0,
                'skipped_restore_points' => 0,
                'skipped_active_restore_points' => 0,
                'skipped_required_restore_points' => 0,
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
                'message' => 'Restore point storage could not be inspected.',
            ];
        }

        $directories = glob($directory . '/restore-*', GLOB_ONLYDIR);
        if (!is_array($directories)) {
            return [
                'ok' => false,
                'message' => 'Restore point storage could not be listed.',
            ];
        }

        $deletedRestorePoints = 0;
        $skippedRestorePoints = 0;
        $skippedActiveRestorePoints = 0;
        $skippedRequiredRestorePoints = 0;
        $deletedFiles = 0;
        $deletedBytes = 0;
        $failedFiles = 0;
        $restorePoints = [];
        $fileByRestoreId = [];

        foreach ($directories as $restoreDirectory) {
            $restorePoint = $this->restorePointInfoFromDirectory($restoreDirectory);
            if (!is_array($restorePoint)) {
                continue;
            }

            $created = strtotime((string) ($restorePoint['created_at'] ?? ''));
            if (!is_int($created)) {
                continue;
            }

            $restorePoints[] = [
                'restore_id' => (string) ($restorePoint['restore_id'] ?? ''),
                'directory' => $restoreDirectory,
                'created' => $created,
                'manifest_file' => $this->storage->restoreManifest($restoreDirectory),
            ];

            $restoreId = (string) ($restorePoint['restore_id'] ?? '');
            if ($restoreId !== '') {
                $fileByRestoreId[$restoreId] = $this->storage->restoreManifest($restoreDirectory);
            }
        }

        usort($restorePoints, static function (array $left, array $right): int {
            $comparison = (int) ($right['created'] ?? 0) <=> (int) ($left['created'] ?? 0);
            if ($comparison !== 0) {
                return $comparison;
            }

            return strcmp((string) ($right['restore_id'] ?? ''), (string) ($left['restore_id'] ?? ''));
        });

        $requiredRestorePoints = [];
        foreach ($restorePoints as $restorePoint) {
            if ((int) ($restorePoint['created'] ?? 0) < $cutoff) {
                continue;
            }

            $manifestFile = (string) ($restorePoint['manifest_file'] ?? '');
            if ($manifestFile !== '') {
                $this->markRestorePointAndAncestorsRetained($manifestFile, $fileByRestoreId, $requiredRestorePoints);
            }
        }

        foreach ($restorePoints as $restorePoint) {
            $created = (int) ($restorePoint['created'] ?? 0);
            if ($created >= $cutoff) {
                continue;
            }

            $restoreDirectory = (string) ($restorePoint['directory'] ?? '');
            $restoreId = (string) ($restorePoint['restore_id'] ?? '');
            if ($this->hasActiveProgressiveRestorePointJob($restoreDirectory, $root)) {
                $skippedRestorePoints++;
                $skippedActiveRestorePoints++;
                continue;
            }

            if ($restoreId !== '' && isset($requiredRestorePoints[$restoreId])) {
                $skippedRestorePoints++;
                $skippedRequiredRestorePoints++;
                continue;
            }

            $manifest = $restoreId !== '' ? $this->manifestById($restoreId, 'local') : null;
            if (is_array($manifest) && QuarantineBackup::requiresRetention($manifest)) {
                $skippedRestorePoints++;
                $skippedRequiredRestorePoints++;
                continue;
            }
            $deleted = $this->deleteScopedRestoreDirectory($restoreDirectory, $root, is_array($manifest) ? $manifest : []);
            if (empty($deleted['ok'])) {
                $skippedRestorePoints++;
            }
            $deletedFiles += max(0, (int) ($deleted['deleted_files'] ?? 0));
            $deletedBytes += max(0, (int) ($deleted['deleted_bytes'] ?? 0));
            $failedFiles += max(0, (int) ($deleted['failed_files'] ?? 0));

            if (!empty($deleted['ok'])) {
                $deletedRestorePoints++;
            }
        }

        return [
            'ok' => $failedFiles === 0,
            'deleted_restore_points' => $deletedRestorePoints,
            'skipped_restore_points' => $skippedRestorePoints,
            'skipped_active_restore_points' => $skippedActiveRestorePoints,
            'skipped_required_restore_points' => $skippedRequiredRestorePoints,
            'deleted_files' => $deletedFiles,
            'deleted_bytes' => $deletedBytes,
            'failed_files' => $failedFiles,
            'before_date' => $beforeDate,
            'message' => $failedFiles > 0 ? 'Some restore point files could not be deleted.' : 'Restore point cleanup completed.',
        ];
    }

    /**
     * Delete one local restore point after proving no other restore point
     * depends on it.
     *
     * @return array<string,mixed>
     */
    public function deleteById(string $restoreId): array
    {
        $restoreId = trim($restoreId);
        if ($restoreId === '' || $this->restorePointInfoFromDirectory($restoreId) === null) {
            return [
                'ok' => false,
                'message' => 'Choose a valid restore point.',
            ];
        }

        $directory = $this->restoreDirectory();
        $root = is_dir($directory) ? realpath($directory) : false;
        if (!is_string($root) || $root === '') {
            return [
                'ok' => false,
                'message' => 'Restore point storage could not be inspected.',
            ];
        }

        $targetDirectory = $directory . '/' . $restoreId;
        $targetReal = realpath($targetDirectory);
        if (
            !is_string($targetReal)
            || $targetReal === ''
            || is_link($targetDirectory)
            || basename(str_replace('\\', '/', $targetReal)) !== $restoreId
            || !$this->pathInsideRootByString($targetReal, $root)
            || !is_dir($targetReal)
        ) {
            return [
                'ok' => false,
                'message' => 'The local restore point was not found.',
            ];
        }

        if ($this->hasActiveProgressiveRestorePointJob($targetReal, $root)) {
            return [
                'ok' => false,
                'message' => 'An in-progress restore point cannot be deleted.',
            ];
        }

        $manifestFiles = FileStorage::restoreManifests($directory);
        if (!is_array($manifestFiles)) {
            return [
                'ok' => false,
                'message' => 'Restore point dependencies could not be inspected.',
            ];
        }

        $fileByRestoreId = [];
        foreach ($manifestFiles as $manifestFile) {
            $candidateDirectory = dirname($manifestFile);
            $candidate = $this->restorePointInfoFromDirectory($candidateDirectory);
            if (!is_array($candidate)) {
                continue;
            }

            $candidateId = (string) ($candidate['restore_id'] ?? '');
            if ($candidateId !== '') {
                $fileByRestoreId[$candidateId] = $manifestFile;
            }
        }

        if (!isset($fileByRestoreId[$restoreId])) {
            return [
                'ok' => false,
                'message' => 'The restore point manifest was not found.',
            ];
        }

        $requiredRestorePoints = [];
        foreach ($fileByRestoreId as $candidateId => $manifestFile) {
            if ($candidateId === $restoreId) {
                continue;
            }

            if (!is_array($this->readJson($manifestFile))) {
                return [
                    'ok' => false,
                    'message' => 'Restore point dependencies could not be verified safely.',
                ];
            }

            $this->markRestorePointAndAncestorsRetained($manifestFile, $fileByRestoreId, $requiredRestorePoints);
        }

        if (isset($requiredRestorePoints[$restoreId])) {
            return [
                'ok' => false,
                'message' => 'This restore point is required by a newer incremental restore point and cannot be deleted.',
            ];
        }

        $manifest = $this->manifestById($restoreId, 'local');
        if (is_array($manifest) && QuarantineBackup::requiresRetention($manifest)) {
            return [
                'ok' => false,
                'message' => 'This restore point contains a quarantined file and is required until the file is restored.',
            ];
        }
        $deleted = $this->deleteScopedRestoreDirectory($targetReal, $root, is_array($manifest) ? $manifest : []);

        return [
            'ok' => !empty($deleted['ok']),
            'restore_id' => $restoreId,
            'deleted_restore_points' => !empty($deleted['ok']) ? 1 : 0,
            'deleted_files' => max(0, (int) ($deleted['deleted_files'] ?? 0)),
            'deleted_bytes' => max(0, (int) ($deleted['deleted_bytes'] ?? 0)),
            'failed_files' => max(0, (int) ($deleted['failed_files'] ?? 0)),
            'message' => !empty($deleted['ok'])
                ? 'The local restore point was deleted.'
                : 'The restore point could not be deleted safely. Check for an active setup or restore operation and retry.',
        ];
    }

    /** @param array<string,mixed> $manifest @return array<string,mixed> */
    private function deleteScopedRestoreDirectory(string $directory, string $root, array $manifest): array
    {
        $marker = $directory . '/hardening-write.lock';
        if (($manifest['snapshot_scope'] ?? '') !== 'setup_changes' && !file_exists($marker) && !is_link($marker)) {
            return $this->deleteDirectoryInsideRoot($directory, $root);
        }
        global $wpdb;
        if (!isset($wpdb->options, $wpdb->dbname) || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'get_var')) {
            return ['ok' => false, 'failed_files' => 1];
        }
        $name = SetupLock::name($wpdb);
        if (SetupLock::acquire($wpdb, $name) !== true) {
            return ['ok' => false, 'failed_files' => 1];
        }
        $useLock = null;
        try {
            if (isset($manifest['scope_package_update']['stream']) || isset($manifest['scope_file_archive'])) {
                $restore = get_option(SetupScopeRestore::OPTION, []);
                if (($restore['restore_id'] ?? '') === ($manifest['restore_id'] ?? null)
                    && in_array($restore['status'] ?? '', ['running', 'paused', 'uncertain'], true)) {
                    return ['ok' => false, 'failed_files' => 1];
                }
            }
            if (file_exists($marker) || is_link($marker)) {
                try {
                    $useLock = ScopedChangeBackup::acquireRestorePointUseLock($this, basename($directory));
                } catch (\Throwable $busy) {
                    return ['ok' => false, 'failed_files' => 1];
                }
            }
            if (!$this->cleanupSetupEventStage($manifest)) {
                return ['ok' => false, 'failed_files' => 1];
            }
            $deleted = $this->deleteDirectoryInsideRoot($directory, $root);
            if (!empty($deleted['ok'])) {
                $restoreId = (string) ($manifest['restore_id'] ?? '');
                if (BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($restoreId) === []) {
                    try {
                        SetupDatabaseSnapshot::fromWordPress()->deleteEventStage($restoreId);
                    } catch (\Throwable $error) {
                        return ['ok' => false, 'failed_files' => 1];
                    }
                }
                SetupScopeRestore::forgetStageCleanup($restoreId);
            }
            return $deleted;
        } finally {
            if (is_resource($useLock)) {
                fclose($useLock);
            }
            SetupLock::release($wpdb, $name);
        }
    }

    /** Retire the staging copy after a verified Drive-only save. This scope cannot be a site backup base. */
    public function retireUploadedChangeRestorePoint(string $id, string $mode): void
    {
        $manifest = $this->completedSetupManifest($id);
        if (($mode !== self::RATE_OPTIONS && !self::isStagedChangeMode($mode))
            || ($manifest['setup_mode'] ?? '') !== $mode
            || (BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id)['scope_mode'] ?? '') !== $mode) {
            return;
        }
        $root = realpath($this->restoreDirectory());
        $path = $this->restoreDirectory() . '/' . $id;
        $directory = realpath($path);
        if (is_string($root) && is_string($directory) && !is_link($path)
            && basename($directory) === $id && $this->pathInsideRootByString($directory, $root)) {
            $this->deleteScopedRestoreDirectory($directory, $root, $manifest);
        }
    }

    /** @param array<string,mixed> $manifest */
    private function cleanupSetupEventStage(array $manifest): bool
    {
        if (($manifest['snapshot_scope'] ?? '') !== 'setup_changes') {
            return true;
        }
        if (($manifest['scope_status'] ?? '') !== 'sealed') {
            return RemoteSettingsSave::abortedBeforeMutation((string) ($manifest['restore_id'] ?? ''), (string) ($manifest['setup_mode'] ?? ''));
        }
        $setupState = \ShieldX\Core\SetupModeJob::fromWordPress()->status();
        if ((string) ($setupState['restore_id'] ?? '') === (string) ($manifest['restore_id'] ?? '')
            && in_array((string) ($setupState['status'] ?? ''), ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true)) {
            return false;
        }
        $restoreState = (new SetupScopeRestore())->status();
        if ((string) ($restoreState['restore_id'] ?? '') === (string) ($manifest['restore_id'] ?? '')
            && in_array((string) ($restoreState['status'] ?? ''), ['running', 'paused', 'uncertain'], true)) {
            return false;
        }
        $events = isset($manifest['scope_events']) && is_array($manifest['scope_events']) ? $manifest['scope_events'] : [];
        if (($events['status'] ?? '') === 'captured' && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')
            && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return false;
        }
        if (($events['status'] ?? '') === 'unchanged') {
            return true;
        }
        $id = (string) ($manifest['restore_id'] ?? '');
        if (($events['status'] ?? '') === 'captured') {
            $inspection = $this->databaseBackups->inspectSetupEventBackup((string) ($manifest['database_backup']['backup_id'] ?? ''), $id, (int) ($events['event_count'] ?? -1));
            if (empty($inspection['ok']) || (string) ($inspection['stage'] ?? '') !== (string) ($events['stage'] ?? '')) {
                return false;
            }
        } elseif (($events['status'] ?? '') !== 'captured_empty') {
            return false;
        }
        try {
            // Keep identity receipts until the local point is actually gone.
            // A remote copy may still need them after local deletion.
            SetupDatabaseSnapshot::fromWordPress()->deleteEventStage($id, true);
            if (($events['status'] ?? '') === 'captured'
                && !$this->databaseBackups->deleteSetupEventBackup((string) ($manifest['database_backup']['backup_id'] ?? ''), $id, (int) ($events['event_count'] ?? -1))) {
                return false;
            }
            return true;
        } catch (\Throwable $error) {
            return false;
        }
    }

    /**
     * @return array<string,mixed>|null
     */
    public function details(string $restoreId, int $page = 0, int $pageSize = 0, string $search = ''): ?array
    {
        $manifest = $this->manifestById($restoreId, 'local');
        if (!$manifest) {
            $scopedRemote = BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($restoreId);
            if ($scopedRemote !== []) {
                return $scopedRemote;
            }
            $manifest = $this->manifestById($restoreId);
        }
        if (!$manifest) {
            return null;
        }

        if (($manifest['snapshot_scope'] ?? '') === 'setup_changes') {
            $details = [
                'restore_id' => (string) ($manifest['restore_id'] ?? $restoreId),
                'created_at' => (string) ($manifest['created_at'] ?? ''),
                'snapshot_scope' => 'setup_changes',
                'scope_status' => (string) ($manifest['scope_status'] ?? ''),
            ];
            if (self::isRuntimeScopedMode((string) ($manifest['setup_mode'] ?? ''))) {
                $details['scope_mode'] = $manifest['setup_mode'];
                $details['scope_file_targets'] = (array) ($manifest['scope_changed_file_targets'] ?? $manifest['scope_file_targets'] ?? []);
                if (isset($manifest['scope_option_fields'])) {
                    $details['scope_option_fields'] = (array) ($manifest['scope_changed_option_fields'] ?? $manifest['scope_option_fields']);
                }
                if (isset($manifest['scope_rate_backup'])) {
                    $details['scope_rate_backup'] = $manifest['scope_rate_backup'];
                }
                if (isset($manifest['scope_rate_option_fields'])) {
                    $details['scope_rate_option_fields'] = (array) ($manifest['scope_changed_rate_option_fields'] ?? $manifest['scope_rate_option_fields']);
                }
                if (isset($manifest['scope_import_option_fields'])) {
                    $details['scope_import_option_fields'] = (array) ($manifest['scope_changed_import_option_fields'] ?? $manifest['scope_import_option_fields']);
                }
                if (isset($manifest['scope_lockdown_targets'])) {
                    $details['scope_lockdown_targets'] = (array) $manifest['scope_lockdown_targets'];
                }
                if (isset($manifest['scope_quarantine'])) {
                    $details['scope_quarantine'] = (array) $manifest['scope_quarantine'];
                    $details['scope_quarantine']['restored'] = QuarantineBackup::wasRestored($restoreId);
                }
                if (isset($manifest['scope_reviewed_file'])) {
                    $details['scope_reviewed_file'] = (string) $manifest['scope_reviewed_file'];
                }
                if (isset($manifest['scope_database_repair'])) {
                    $details['scope_database_repair'] = (array) $manifest['scope_database_repair'];
                }
                if (isset($manifest['scope_core_repair'])) {
                    $details['scope_core_repair'] = (array) $manifest['scope_core_repair'];
                }
                if (isset($manifest['scope_shadow_restore'])) {
                    $details['scope_shadow_restore'] = (array) $manifest['scope_shadow_restore'];
                }
                if (isset($manifest['scope_lockdown_change'])) {
                    $details['scope_lockdown_change'] = (array) $manifest['scope_lockdown_change'];
                }
                if (isset($manifest['scope_scanner_trust'])) {
                    $details['scope_scanner_trust'] = (array) $manifest['scope_scanner_trust'];
                }
                if (isset($manifest['scope_translation'])) {
                    $details['scope_translation'] = (array) $manifest['scope_translation'];
                }
                if (isset($manifest['scope_package_update'])) {
                    $details['scope_package_update'] = (array) $manifest['scope_package_update'];
                    $stream = $details['scope_package_update']['stream'] ?? null;
                    if (is_array($stream)) {
                        $capture = NativePackageCapture::fromWordPress();
                        try {
                            if ($capture->reference($stream['job_id']) !== $stream) {
                                throw new \RuntimeException('The package manifest could not be authenticated.');
                            }
                            for ($entry = 0; $entry < min(40, $stream['entries']); $entry++) {
                                $record = $capture->record($stream['job_id'], $entry);
                                $key = $record['kind'] === 'directory' ? 'directories' : 'files';
                                $details['scope_package_update'][$key][] = $record['path'];
                            }
                        } catch (\Throwable $error) {
                            $details['scope_status'] = 'unavailable';
                        }
                    }
                }
            }
            $eventStatus = (string) ($manifest['scope_events']['status'] ?? '');
            if (isset($manifest['scope_setup_option_fields'])) {
                $details['scope_setup_option_fields'] = (array) ($manifest['scope_changed_setup_option_fields'] ?? $manifest['scope_setup_option_fields']);
            }
            if (isset($manifest['scope_file_targets']) && !isset($details['scope_file_targets'])) {
                $details['scope_file_targets'] = (array) $manifest['scope_file_targets'];
            }
            if (in_array($eventStatus, ['captured', 'captured_empty', 'unchanged'], true)) {
                $details['scope_events'] = ['status' => $eventStatus];
            }
            return $details;
        }

        $manifestRestoreId = (string) ($manifest['restore_id'] ?? $restoreId);
        $filesRoot = $this->restoreDirectory() . '/' . $manifestRestoreId . '/files';
        $manifestFiles = function () use ($manifest): iterable {
            yield from $this->manifestCollectionEntries($manifest, 'files');
        };
        $paginated = $pageSize > 0;
        $pageSize = $paginated ? max(1, min(100, $pageSize)) : 0;
        $search = strtolower(trim($search));
        $fileTotal = 0;
        $fileMatched = 0;
        $fileHashes = 0;

        foreach ($manifestFiles() as $file) {
            if (!is_array($file)) {
                continue;
            }

            $fileTotal++;
            if ((string) ($file['hash'] ?? '') !== '') {
                $fileHashes++;
            }
            if ($this->restoreDetailFileMatchesSearch($file, $search)) {
                $fileMatched++;
            }
        }

        $fileTotalPages = $paginated ? max(1, (int) ceil($fileMatched / $pageSize)) : 1;
        $filePage = $paginated ? min(max(1, $page), $fileTotalPages) : 1;
        $fileOffset = $paginated ? ($filePage - 1) * $pageSize : 0;
        $fileEnd = $paginated ? $fileOffset + $pageSize : PHP_INT_MAX;
        $files = [];
        $matchedIndex = 0;

        foreach ($manifestFiles() as $file) {
            if (!is_array($file) || !$this->restoreDetailFileMatchesSearch($file, $search)) {
                continue;
            }

            if ($matchedIndex < $fileOffset || $matchedIndex >= $fileEnd) {
                $matchedIndex++;
                continue;
            }

            $backupPath = $this->safeBackupPath((string) ($file['backup_path'] ?? ''), $filesRoot);
            $files[] = [
                'relative_path' => (string) ($file['relative_path'] ?? ''),
                'existed' => !empty($file['existed']),
                'size' => (int) ($file['size'] ?? 0),
                'modified_at' => (string) ($file['modified_at'] ?? ''),
                'hash' => (string) ($file['hash'] ?? ''),
                'hash_algorithm' => (string) ($file['hash_algorithm'] ?? ($manifest['hash_algorithm'] ?? 'sha256')),
                'backup_relative_path' => (string) ($file['backup_relative_path'] ?? ''),
                'backup_available' => $backupPath !== '' && is_file($backupPath),
                'change_type' => (string) ($file['change_type'] ?? 'full'),
            ];
            $matchedIndex++;
        }

        $database = null;
        $databaseBackup = isset($manifest['database_backup']) && is_array($manifest['database_backup']) ? $manifest['database_backup'] : [];
        $databaseBackupId = (string) ($databaseBackup['backup_id'] ?? '');
        if ($databaseBackupId !== '') {
            $summarize = function ($backup) use ($databaseBackupId, $databaseBackup): array {
                $tables = [];
                if (is_array($backup)) {
                    foreach ((array) ($backup['tables'] ?? []) as $table) {
                        if (!is_array($table)) { continue; }
                        $tables[] = ['name' => (string) ($table['name'] ?? ''), 'rows_exported' => (int) ($table['rows_exported'] ?? 0), 'truncated' => !empty($table['truncated'])];
                    }
                }
                return [
                    'backup_id' => $databaseBackupId,
                    'ok' => !empty($databaseBackup['ok']),
                    'message' => (string) ($databaseBackup['message'] ?? ''),
                    'created_at' => is_array($backup) ? (string) ($backup['created_at'] ?? '') : '',
                    'table_count' => is_array($backup) ? (int) ($backup['table_count'] ?? count($tables)) : 0,
                    'rows_exported' => is_array($backup) ? (int) ($backup['rows_exported'] ?? 0) : 0,
                    'size' => is_array($backup) && isset($backup['_path']) && is_file((string) $backup['_path']) ? (int) filesize((string) $backup['_path']) : 0,
                    'warning_count' => max(0, (int) ($databaseBackup['warning_count'] ?? ($backup['warning_count'] ?? 0))),
                    'warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($databaseBackup['warning_details'] ?? ($backup['warning_details'] ?? []))),
                    'tables' => $tables,
                    'available' => is_array($backup),
                ];
            };
            try { $database = $this->databaseBackups->withPinnedArchiveRead($databaseBackupId, true, $summarize); }
            catch (\Throwable $error) { $database = $summarize(null); }
        }

        return [
            'restore_id' => $manifestRestoreId,
            'format' => (string) ($manifest['format'] ?? ''),
            'created_at' => (string) ($manifest['created_at'] ?? ''),
            'created_by' => (int) ($manifest['created_by'] ?? 0),
            'reason' => (string) ($manifest['reason'] ?? ''),
            'site_url' => (string) ($manifest['site_url'] ?? ''),
            'snapshot_scope' => (string) ($manifest['snapshot_scope'] ?? ''),
            'file_export_mode' => (string) ($manifest['file_export_mode'] ?? 'policy'),
            'scope_status' => (string) ($manifest['scope_status'] ?? ''),
            'snapshot_mode' => (string) ($manifest['snapshot_mode'] ?? 'full'),
            'base_restore_id' => (string) ($manifest['base_restore_id'] ?? ''),
            'hash_algorithm' => (string) ($manifest['hash_algorithm'] ?? 'sha256'),
            'files' => $files,
            'files_paginated' => $paginated,
            'files_total' => $fileTotal,
            'files_matched' => $fileMatched,
            'file_page' => $filePage,
            'file_page_size' => $pageSize,
            'file_total_pages' => $fileTotalPages,
            'files_count' => (int) ($manifest['files_count'] ?? $fileTotal),
            'hashes_count' => (int) ($manifest['hashes_count'] ?? $fileHashes),
            'indexed_files_count' => (int) ($manifest['indexed_files_count'] ?? count((array) ($manifest['file_index'] ?? []))),
            'metadata_checked_count' => (int) ($manifest['metadata_checked_count'] ?? 0),
            'metadata_skipped_count' => (int) ($manifest['metadata_skipped_count'] ?? 0),
            'hash_checks_count' => (int) ($manifest['hash_checks_count'] ?? 0),
            'bytes_exported' => (int) ($manifest['bytes_exported'] ?? 0),
            'truncated' => !empty($manifest['truncated']),
            'limits' => isset($manifest['limits']) && is_array($manifest['limits']) ? $manifest['limits'] : [],
            'database' => $database,
            'restored_at' => (string) ($manifest['restored_at'] ?? ''),
            'last_restore_ok' => isset($manifest['last_restore_ok']) ? (bool) $manifest['last_restore_ok'] : null,
            'last_restore_errors' => isset($manifest['last_restore_errors']) && is_array($manifest['last_restore_errors']) ? array_values(array_map('strval', $manifest['last_restore_errors'])) : [],
            'last_restore_protected_paths' => isset($manifest['last_restore_protected_paths']) && is_array($manifest['last_restore_protected_paths']) ? array_values(array_map('strval', $manifest['last_restore_protected_paths'])) : [],
        ];
    }

    /**
     * @param array<string,mixed> $file
     */
    private function restoreDetailFileMatchesSearch(array $file, string $search): bool
    {
        if ($search === '') {
            return true;
        }

        $haystack = strtolower(implode(' ', [
            (string) ($file['relative_path'] ?? ''),
            (string) ($file['backup_relative_path'] ?? ''),
            (string) ($file['hash'] ?? ''),
        ]));

        return strpos($haystack, $search) !== false;
    }

    /**
     * @return array<string,mixed>
     */
    public function previewFile(string $restoreId, string $relativePath): array
    {
        $manifest = $this->manifestById($restoreId);
        if (!$manifest) {
            return [
                'ok' => false,
                'error' => 'Restore point was not found or its manifest is invalid.',
            ];
        }

        $relativePath = trim(str_replace('\\', '/', $relativePath), '/');
        if ($relativePath === '' || strpos($relativePath, '..') !== false) {
            return [
                'ok' => false,
                'error' => 'The requested restore file path is not allowed.',
            ];
        }

        $manifestRestoreId = (string) ($manifest['restore_id'] ?? $restoreId);
        $filesRoot = $this->restoreDirectory() . '/' . $manifestRestoreId . '/files';
        $matched = null;
        foreach ($this->manifestCollectionEntries($manifest, 'files') as $file) {
            if (!is_array($file) || (string) ($file['relative_path'] ?? '') !== $relativePath) {
                continue;
            }

            $matched = $file;
            break;
        }

        if (!$matched) {
            return [
                'ok' => false,
                'error' => 'The requested file is not part of this restore point.',
                'restore_id' => $manifestRestoreId,
                'relative_path' => $relativePath,
            ];
        }

        if (empty($matched['existed'])) {
            return [
                'ok' => false,
                'error' => 'This restore point records that the file did not exist, so there is no snapshot to preview.',
                'restore_id' => $manifestRestoreId,
                'relative_path' => $relativePath,
            ];
        }

        $backupPath = $this->safeBackupPath((string) ($matched['backup_path'] ?? ''), $filesRoot);
        if ($backupPath === '' || !is_file($backupPath) || !is_readable($backupPath)) {
            return [
                'ok' => false,
                'error' => 'The backed-up file snapshot is missing or unreadable.',
                'restore_id' => $manifestRestoreId,
                'relative_path' => $relativePath,
            ];
        }

        $size = filesize($backupPath);
        $modified = filemtime($backupPath);
        $preview = $this->readSnapshotPreview($backupPath);

        return [
            'ok' => true,
            'restore_id' => $manifestRestoreId,
            'relative_path' => $relativePath,
            'size' => is_int($size) ? $size : (int) ($matched['size'] ?? 0),
            'modified' => is_int($modified) ? $modified : 0,
            'hash' => (string) ($matched['hash'] ?? ''),
            'contents' => (string) ($preview['contents'] ?? ''),
        ];
    }

    /**
     * @param array<string,mixed> $options
     * @return array<string,mixed>
     */
    public function restore(string $restoreId, int $userId = 0, array $options = []): array
    {
        $restoreSource = $this->sanitizeRestoreSource((string) ($options['restore_source'] ?? 'auto'));
        $includeDatabase = !array_key_exists('include_database', $options) || !empty($options['include_database']);
        $storage = BackupStorageManager::fromWordPress();
        if ($restoreSource !== 'auto') {
            $prepared = $storage->ensureRestorePointLocalFromSource($restoreId, $restoreSource, $includeDatabase);
            if (empty($prepared['ok'])) {
                return [
                    'ok' => false,
                    'message' => (string) ($prepared['message'] ?? 'Requested restore point storage source is not available.'),
                ];
            }
        }

        $manifest = $this->manifestById($restoreId, $restoreSource === 'auto' ? 'auto' : 'local');
        if (!$manifest) {
            return [
                'ok' => false,
                'message' => 'Restore point was not found.',
            ];
        }
        if (($manifest['snapshot_scope'] ?? '') === 'setup_changes') {
            return [
                'ok' => false,
                'message' => 'This restore point contains setup changes only. Use the setup restore action.',
            ];
        }
        $manifestRestoreId = (string) ($manifest['restore_id'] ?? $restoreId);
        $includeFiles = !array_key_exists('include_files', $options) || !empty($options['include_files']);
        $fileSelection = array_key_exists('file_paths', $options)
            ? array_fill_keys($this->cleanRelativePaths((array) $options['file_paths']), true)
            : null;

        $manifestChain = $includeFiles ? $this->restoreManifestChain($manifest) : [$manifest];
        if ($includeFiles && empty($manifestChain)) {
            return [
                'ok' => false,
                'message' => 'Restore point cannot be restored because its incremental baseline chain is incomplete.',
                'restore_id' => $manifestRestoreId,
                'files_restored' => 0,
                'files_removed' => 0,
                'files_skipped' => 0,
                'protected_files_skipped' => 0,
                'file_errors' => ['incremental_chain'],
                'database' => [
                    'ok' => false,
                    'message' => 'Database restore was not started because the file restore chain is incomplete.',
                    'skipped' => true,
                ],
            ];
        }

        $snapshotIntegrityErrors = [];
        foreach ($manifestChain as $chainManifest) {
            if (!is_array($chainManifest)) {
                continue;
            }

            $chainRestoreId = (string) ($chainManifest['restore_id'] ?? '');
            if ($chainRestoreId === '') {
                continue;
            }

            $snapshotIntegrityErrors = array_merge(
                $snapshotIntegrityErrors,
                $this->restoreSnapshotIntegrityErrors($chainManifest, $this->restoreDirectory() . '/' . $chainRestoreId . '/files', $includeFiles, $fileSelection)
            );
        }

        if (!empty($snapshotIntegrityErrors)) {
            return [
                'ok' => false,
                'message' => 'Restore point aborted because one or more backed-up files failed integrity verification.',
                'restore_id' => $manifestRestoreId,
                'files_restored' => 0,
                'files_removed' => 0,
                'files_skipped' => 0,
                'protected_files_skipped' => 0,
                'file_errors' => $snapshotIntegrityErrors,
                'database' => [
                    'ok' => false,
                    'message' => 'Database restore was not started because file snapshot integrity verification failed.',
                    'skipped' => true,
                ],
            ];
        }

        $selectedTables = array_key_exists('table_names', $options) ? $this->cleanTableNames((array) $options['table_names']) : null;
        $allowTruncatedDatabaseRestore = !empty($options['allow_truncated_database_restore']);
        $databaseResult = ['ok' => true, 'message' => 'No database backup in restore point.', 'skipped' => false];
        $databaseBackupId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        if ($databaseBackupId !== '' && $includeDatabase) {
            if (is_array($selectedTables) && empty($selectedTables)) {
                $databaseResult = [
                    'ok' => true,
                    'message' => 'Database restore skipped because no tables were selected.',
                    'backup_id' => $databaseBackupId,
                    'tables' => 0,
                    'rows_restored' => 0,
                    'skipped' => true,
                ];
            } else {
                $databaseResult = $this->databaseBackups->restore(
                    $databaseBackupId,
                    $selectedTables,
                    $allowTruncatedDatabaseRestore,
                    $restoreSource !== 'local'
                );
                if (empty($databaseResult['ok'])) {
                    return [
                        'ok' => false,
                        'message' => 'Restore point aborted because the database restore failed before file changes were applied.',
                        'restore_id' => $manifestRestoreId,
                        'files_restored' => 0,
                        'files_removed' => 0,
                        'files_skipped' => 0,
                        'protected_files_skipped' => 0,
                        'file_errors' => [],
                        'database' => $databaseResult,
                    ];
                }
            }
        } elseif ($databaseBackupId !== '' && !$includeDatabase) {
            $databaseResult = [
                'ok' => true,
                'message' => 'Database restore skipped.',
                'backup_id' => $databaseBackupId,
                'tables' => 0,
                'rows_restored' => 0,
                'skipped' => true,
            ];
        }

        $filesRestored = 0;
        $filesRemoved = 0;
        $filesSkipped = 0;
        $errors = [];
        $protectedSkipped = [];

        foreach ($this->restoreFileEntriesFromManifestChain($manifestChain) as $file) {
            if (!is_array($file)) {
                continue;
            }

            $relative = (string) ($file['relative_path'] ?? '');
            if (!$includeFiles || (is_array($fileSelection) && !isset($fileSelection[$relative]))) {
                $filesSkipped++;
                continue;
            }

            if ($this->isProtectedRestorePath($relative)) {
                $filesSkipped++;
                $protectedSkipped[] = $relative;
                continue;
            }

            $target = $this->absolutePath($relative);
            if ($target === '') {
                $errors[] = $relative;
                continue;
            }

            $existed = !empty($file['existed']);
            if (!$existed) {
                // Restore points are policy-filtered overlays, not complete
                // filesystem mirrors. A missing snapshot must never delete a
                // live file that may have been excluded by backup policy.
                $filesSkipped++;
                continue;
            }

            $filesRoot = (string) ($file['_files_root'] ?? ($this->restoreDirectory() . '/' . $manifestRestoreId . '/files'));
            $backupPath = $this->safeBackupPath((string) ($file['backup_path'] ?? ''), $filesRoot);
            if ($backupPath === '' || !is_file($backupPath)) {
                $errors[] = $relative;
                continue;
            }

            $this->ensureDirectory(dirname($target));
            if ($this->copyWithTemporaryWrite($backupPath, $target)) {
                $filesRestored++;
            } else {
                $errors[] = $relative;
            }
        }

        $ok = empty($errors) && !empty($databaseResult['ok']);
        $manifest['restored_at'] = gmdate('c');
        $manifest['restored_by'] = $userId;
        $manifest['last_restore_ok'] = $ok;
        $manifest['last_restore_errors'] = $errors;
        $manifest['last_restore_protected_paths'] = $protectedSkipped;
        $manifest['last_restore_selection'] = [
            'files_selected' => is_array($fileSelection) ? count($fileSelection) : null,
            'files_skipped' => $filesSkipped,
            'protected_files_skipped' => count($protectedSkipped),
            'database_included' => $includeDatabase,
            'tables_selected' => is_array($selectedTables) ? count($selectedTables) : null,
        ];
        $this->writeManifest((string) ($manifest['restore_id'] ?? $restoreId), $manifest);

        return [
            'ok' => $ok,
            'message' => $ok ? 'Restore point restored.' : 'Restore point completed with errors.',
            'restore_id' => (string) ($manifest['restore_id'] ?? $restoreId),
            'files_restored' => $filesRestored,
            'files_removed' => $filesRemoved,
            'files_skipped' => $filesSkipped,
            'protected_files_skipped' => count($protectedSkipped),
            'file_errors' => $errors,
            'database' => $databaseResult,
        ];
    }

    /**
     * Build a safe, display-only preflight summary for the manual WP-CLI
     * restore route. It deliberately performs the same source, manifest,
     * chain, snapshot, and database-completeness checks before a user can
     * confirm a destructive restore.
     *
     * @return array<string,mixed>
     */
    public function manualRestoreSummary(string $restoreId, string $restoreSource = 'auto'): array
    {
        $restoreSource = strtolower(trim($restoreSource));
        if (!in_array($restoreSource, ['auto', 'local', 'google'], true)) {
            return [
                'ok' => false,
                'message' => 'Restore source must be auto, local, or google.',
            ];
        }

        $storage = BackupStorageManager::fromWordPress();
        if ($restoreSource !== 'auto') {
            $prepared = $storage->ensureRestorePointLocalFromSource($restoreId, $restoreSource, true);
            if (empty($prepared['ok'])) {
                return [
                    'ok' => false,
                    'message' => (string) ($prepared['message'] ?? 'Requested restore point storage source is not available.'),
                ];
            }
        }

        $manifest = $this->manifestById($restoreId, $restoreSource === 'auto' ? 'auto' : 'local');
        if (!$manifest) {
            return [
                'ok' => false,
                'message' => 'Restore point was not found.',
            ];
        }
        if (($manifest['snapshot_scope'] ?? '') === 'setup_changes') {
            return [
                'ok' => false,
                'message' => 'This restore point contains setup changes only and cannot be used for a full-site restore.',
            ];
        }
        $chain = $this->restoreManifestChain($manifest);
        if ($chain === []) {
            return [
                'ok' => false,
                'message' => 'Restore point cannot be restored because its incremental baseline chain is incomplete.',
            ];
        }

        $integrityErrors = [];
        foreach ($chain as $chainManifest) {
            if (!is_array($chainManifest)) {
                continue;
            }

            $chainRestoreId = (string) ($chainManifest['restore_id'] ?? '');
            if ($chainRestoreId === '' || !empty($chainManifest['truncated'])) {
                $integrityErrors[] = $chainRestoreId !== '' ? $chainRestoreId : 'incremental_chain';
                continue;
            }

            $integrityErrors = array_merge(
                $integrityErrors,
                $this->restoreSnapshotIntegrityErrors(
                    $chainManifest,
                    $this->restoreDirectory() . '/' . $chainRestoreId . '/files',
                    true,
                    null
                )
            );
        }

        if ($integrityErrors !== []) {
            return [
                'ok' => false,
                'message' => 'Restore point contains snapshots that failed integrity verification or were truncated.',
                'file_errors' => array_values(array_unique($integrityErrors)),
            ];
        }

        $filesTotal = 0;
        $protectedFiles = 0;
        foreach ($this->restoreFileEntriesFromManifestChain($chain) as $file) {
            if (!is_array($file)) {
                continue;
            }

            $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
            if ($relative === '') {
                continue;
            }

            if ($this->isProtectedRestorePath($relative)) {
                $protectedFiles++;
                continue;
            }

            $filesTotal++;
        }

        $database = [
            'included' => false,
            'backup_id' => '',
            'tables' => 0,
        ];
        $databaseBackupId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        if ($databaseBackupId === '') {
            return [
                'ok' => false,
                'message' => 'Manual full restore requires the complete database backup recorded with this restore point.',
            ];
        }

        try {
            $tableCount = $this->databaseBackups->withPinnedArchiveRead($databaseBackupId, $restoreSource !== 'local', static function ($backup): int {
                $path = is_array($backup) ? (string) ($backup['_path'] ?? '') : '';
                $tables = is_array($backup) && isset($backup['tables']) && is_array($backup['tables']) ? $backup['tables'] : [];
                if (!is_array($backup) || (string) ($backup['row_export_mode'] ?? '') !== 'complete'
                    || $tables === [] || $path === '' || !is_file($path) || !is_readable($path)) { return 0; }
                foreach ($tables as $table) { if (is_array($table) && !empty($table['truncated'])) { return 0; } }
                return count($tables);
            });
        } catch (\Throwable $error) { $tableCount = 0; }

        if ($tableCount < 1) {
            return [
                'ok' => false,
                'message' => 'The complete database backup required for manual full restore is unavailable or truncated.',
            ];
        }

        $database = [
            'included' => true,
            'backup_id' => $databaseBackupId,
            'tables' => $tableCount,
        ];

        return [
            'ok' => true,
            'restore_id' => (string) ($manifest['restore_id'] ?? $restoreId),
            'restore_source' => $restoreSource,
            'created_at' => (string) ($manifest['created_at'] ?? ''),
            'reason' => (string) ($manifest['reason'] ?? ''),
            'snapshot_mode' => (string) ($manifest['snapshot_mode'] ?? 'full'),
            'files_total' => $filesTotal,
            'protected_files' => $protectedFiles,
            'database' => $database,
        ];
    }

    /**
     * Execute the manual WP-CLI full-site restore only after its complete
     * preflight passed. The lower-level restore method repeats integrity checks
     * immediately before writes to protect against changes after confirmation.
     *
     * @return array<string,mixed>
     */
    public function restoreManualFullSite(string $restoreId, int $userId = 0, string $restoreSource = 'auto'): array
    {
        $summary = $this->manualRestoreSummary($restoreId, $restoreSource);
        if (empty($summary['ok'])) {
            return [
                'ok' => false,
                'message' => (string) ($summary['message'] ?? 'Manual full restore preflight failed.'),
                'preflight' => $summary,
            ];
        }

        $result = $this->restore($restoreId, $userId, [
            'restore_source' => (string) ($summary['restore_source'] ?? $restoreSource),
        ]);
        $result['preflight'] = $summary;

        return $result;
    }

    /**
     * @param array<string,mixed> $manifest
     * @return array<int,array<string,mixed>>
     */
    private function restoreManifestChain(array $manifest): array
    {
        $chain = [];
        $seen = [];
        $cursor = $manifest;

        // The chain is bounded by the signed, acyclic restore IDs rather than
        // by an arbitrary generation ceiling. A repeated ID is the only
        // termination condition; a missing ancestor remains an integrity
        // failure instead of silently dropping older files.
        while (true) {
            $restoreId = (string) ($cursor['restore_id'] ?? '');
            if ($restoreId === '' || isset($seen[$restoreId])) {
                return [];
            }

            $seen[$restoreId] = true;
            $chain[] = $cursor;

            if ((string) ($cursor['snapshot_mode'] ?? 'full') !== 'incremental') {
                return array_reverse($chain);
            }

            $baseRestoreId = (string) ($cursor['base_restore_id'] ?? '');
            if ($baseRestoreId === '') {
                return [];
            }

            $base = $this->manifestById($baseRestoreId);
            if (empty($base)) {
                return [];
            }

            $cursor = $base;
        }

        return [];
    }

    /**
     * Iterate the effective file set without duplicating every manifest entry.
     * A normal full restore yields directly from its single manifest. For an
     * incremental chain, retain only compact source locations while preserving
     * the latest entry for each relative path.
     *
     * @param array<int,array<string,mixed>> $chain
     * @return iterable<int,array<string,mixed>>
     */
    private function restoreFileEntriesFromManifestChain(array $chain): iterable
    {
        // Validate every referenced shard before yielding records. A signed
        // manifest protects the descriptor, while this check protects the
        // immutable JSONL bytes themselves; silently skipping a missing or
        // malformed shard would turn a restore into an incomplete overlay.
        foreach ($chain as $chainManifest) {
            if (!is_array($chainManifest) || $this->manifestPartIntegrityErrors($chainManifest, 'files') !== []) {
                throw new \RuntimeException('The restore point file manifest contains an invalid or incomplete part.');
            }
        }

        if (count($chain) === 1) {
            $manifest = reset($chain);
            if (!is_array($manifest)) {
                return;
            }

            $restoreId = (string) ($manifest['restore_id'] ?? '');
            if ($restoreId === '') {
                return;
            }

            $filesRoot = $this->restoreDirectory() . '/' . $restoreId . '/files';
            foreach ($this->manifestCollectionEntries($manifest, 'files') as $file) {
                if (!is_array($file)) {
                    continue;
                }
                $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
                if ($relative === '') {
                    continue;
                }

                $file['_files_root'] = $filesRoot;
                yield $file;
            }

            return;
        }

        // Incremental chains can contain millions of records. Build a
        // deterministic on-disk overlay index instead of retaining every
        // relative path in one PHP array. Each hash bucket is reduced in
        // memory independently, so peak memory is proportional to one
        // bucket while the complete effective file set remains available.
        $token = '';
        try {
            $token = bin2hex(random_bytes(12));
        } catch (\Throwable $error) {
            $token = substr(hash('sha256', implode('|', array_map(static function (array $manifest): string {
                return (string) ($manifest['restore_id'] ?? '');
            }, $chain))), 0, 24);
        }
        $indexDirectory = $this->restoreDirectory() . '/.restore-chain-index-' . $token;
        $this->ensureDirectory($indexDirectory);
        if (!is_dir($indexDirectory)) {
            throw new \RuntimeException('The incremental restore overlay index could not be created.');
        }

        $handles = [];
        $paths = [];
        $ok = true;
        try {
            foreach ($chain as $manifestIndex => $manifest) {
                if (!is_array($manifest)) {
                    continue;
                }
                foreach ($this->manifestCollectionEntries($manifest, 'files') as $file) {
                    if (!is_array($file)) {
                        continue;
                    }
                    $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
                    if ($relative === '') {
                        continue;
                    }
                    $bucket = hexdec(substr(hash('sha256', $relative), 0, 2));
                    if (!isset($handles[$bucket])) {
                        $path = $this->storage->newSensitiveFile($indexDirectory . '/bucket-' . sprintf('%02x', $bucket) . '.jsonl');
                        $handle = fopen($path, 'ab');
                        if (!is_resource($handle)) {
                            $ok = false;
                            break 2;
                        }
                        chmod($path, 0600);
                        $handles[$bucket] = $handle;
                        $paths[$bucket] = $path;
                    }
                    $record = [
                        'relative_path' => $relative,
                        'manifest_index' => (int) $manifestIndex,
                        'file' => $file,
                    ];
                    $line = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
                    if (!is_string($line) || fwrite($handles[$bucket], $line . "\n") !== strlen($line . "\n")) {
                        $ok = false;
                        break 2;
                    }
                }
            }
        } finally {
            foreach ($handles as $handle) {
                if (is_resource($handle)) {
                    fclose($handle);
                }
            }
        }

        if (!$ok) {
            $this->removePath($indexDirectory);
            throw new \RuntimeException('The incremental restore overlay index could not be written.');
        }

        try {
            for ($bucket = 0; $bucket < self::RESTORE_CHAIN_INDEX_BUCKETS; $bucket++) {
                $path = $paths[$bucket] ?? '';
                if (!is_string($path) || $path === '' || !is_readable($path)) {
                    continue;
                }

                $handle = fopen($path, 'rb');
                if (!is_resource($handle)) {
                    throw new \RuntimeException('The incremental restore overlay index could not be read.');
                }
                $locations = [];
                try {
                    while (($line = fgets($handle)) !== false) {
                        $record = Json::decodeArrayRaw(trim($line), 0);
                        if (!is_array($record)) {
                            throw new \RuntimeException('The incremental restore overlay index contains malformed data.');
                        }
                        $relative = trim(str_replace('\\', '/', (string) ($record['relative_path'] ?? '')), '/');
                        $manifestIndex = (int) ($record['manifest_index'] ?? -1);
                        $file = isset($record['file']) && is_array($record['file']) ? $record['file'] : [];
                        if ($relative === '' || $manifestIndex < 0 || $file === []) {
                            throw new \RuntimeException('The incremental restore overlay index contains an invalid record.');
                        }
                        // Chain records are written oldest to newest; the
                        // final record for a path is therefore authoritative.
                        $locations[$relative] = [$manifestIndex, $file];
                    }
                } finally {
                    fclose($handle);
                }

                foreach ($locations as $location) {
                    $manifestIndex = isset($location[0]) ? (int) $location[0] : -1;
                    $file = isset($location[1]) && is_array($location[1]) ? $location[1] : [];
                    $manifest = $manifestIndex >= 0 && isset($chain[$manifestIndex]) && is_array($chain[$manifestIndex])
                        ? $chain[$manifestIndex]
                        : [];
                    $restoreId = (string) ($manifest['restore_id'] ?? '');
                    if ($file === [] || $restoreId === '') {
                        continue;
                    }

                    $file['_files_root'] = $this->restoreDirectory() . '/' . $restoreId . '/files';
                    yield $file;
                }
                unset($locations);
            }
        } finally {
            $this->removePath($indexDirectory);
        }
    }

    /**
     * Return one integrity-checked restore-file slice without writing to the
     * WordPress root. Recovery uses this to verify a complete snapshot first,
     * then restore it in bounded requests instead of risking a timed-out
     * all-in-one restore.
     *
     * @return array{ok:bool,message:string,file_paths:array<int,string>,total_files:int,has_database:bool,file_errors:array<int,string>}
     */
    public function progressiveRestoreBatchPlan(string $restoreId, int $offset = 0, int $limit = 150): array
    {
        $manifest = $this->manifestById($restoreId);
        if (!$manifest) {
            return [
                'ok' => false,
                'message' => 'Restore point was not found.',
                'file_paths' => [],
                'total_files' => 0,
                'has_database' => false,
                'file_errors' => [],
            ];
        }

        $offset = max(0, $offset);
        $limit = max(1, min(1000, $limit));
        $manifestChain = $this->restoreManifestChain($manifest);
        if (empty($manifestChain)) {
            return [
                'ok' => false,
                'message' => 'Restore point cannot be restored because its incremental baseline chain is incomplete.',
                'file_paths' => [],
                'total_files' => 0,
                'has_database' => false,
                'file_errors' => ['incremental_chain'],
            ];
        }

        $batch = [];
        $totalFiles = 0;
        $batchEnd = $offset + $limit;
        try {
            foreach ($this->restoreFileEntriesFromManifestChain($manifestChain) as $file) {
                if (!is_array($file)) {
                    continue;
                }

                $paths = $this->cleanRelativePaths([(string) ($file['relative_path'] ?? '')]);
                if ($paths === [] || empty($file['existed'])) {
                    continue;
                }

                $entryIndex = $totalFiles;
                $totalFiles++;
                if ($entryIndex < $offset || $entryIndex >= $batchEnd) {
                    continue;
                }

                $batch[] = [
                    'relative_path' => $paths[0],
                    'file' => $file,
                ];
            }
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'message' => 'Restore point could not build its complete incremental file index.',
                'file_paths' => [],
                'total_files' => 0,
                'has_database' => false,
                'file_errors' => ['incremental_chain'],
            ];
        }

        $paths = [];
        $errors = [];
        foreach ($batch as $entry) {
            $relative = (string) ($entry['relative_path'] ?? '');
            $file = isset($entry['file']) && is_array($entry['file']) ? $entry['file'] : [];
            if ($relative === '') {
                continue;
            }

            $paths[] = $relative;
            if ($this->isProtectedRestorePath($relative) || empty($file['existed'])) {
                continue;
            }

            $filesRoot = (string) ($file['_files_root'] ?? '');
            $backupPath = $this->safeBackupPath((string) ($file['backup_path'] ?? ''), $filesRoot);
            if ($backupPath === '' || !is_file($backupPath) || !is_readable($backupPath) || !$this->snapshotHashMatchesManifest($backupPath, $file)) {
                $errors[] = $relative;
            }
        }

        return [
            'ok' => $errors === [],
            'message' => $errors === [] ? 'Restore snapshot batch verified.' : 'Restore point contains files that failed integrity verification.',
            'file_paths' => $paths,
            'total_files' => $totalFiles,
            'has_database' => (string) ($manifest['database_backup']['backup_id'] ?? '') !== '',
            'file_errors' => $errors,
        ];
    }

    /**
     * Build an integrity-checked immutable plan for the out-of-root Recovery
     * runtime. Absolute paths are written only into the signed private vault
     * job and are never returned by the browser controller.
     *
     * @return array<string,mixed>
     */
    /** Authenticated local reference only; it does not open or download the DB archive. */
    public function isolatedDatabaseReference(string $restoreId): string
    {
        $manifest = $this->manifestById($restoreId, 'local');
        $backupId = is_array($manifest) ? (string) ($manifest['database_backup']['backup_id'] ?? '') : '';
        if (!is_array($manifest) || !empty($manifest['truncated']) || empty($manifest['include_database'])
            || ($manifest['snapshot_scope'] ?? '') === 'setup_changes'
            || preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $backupId) !== 1) {
            return '';
        }
        return $backupId;
    }

    public function isolatedRestorePlan(string $restoreId, string $archivePinOwner = ''): array
    {
        $manifest = $this->manifestById($restoreId);
        if (!$manifest) {
            return [
                'ok' => false,
                'message' => 'Restore point was not found.',
            ];
        }
        if (($manifest['snapshot_scope'] ?? '') === 'setup_changes') {
            return [
                'ok' => false,
                'message' => 'This restore point contains setup changes only and cannot be used for a full-site restore.',
            ];
        }
        if (!empty($manifest['truncated'])) {
            return [
                'ok' => false,
                'message' => 'A truncated restore point cannot be used for an isolated full restore.',
            ];
        }

        $chain = $this->restoreManifestChain($manifest);
        if ($chain === []) {
            return [
                'ok' => false,
                'message' => 'Restore point cannot be restored because its incremental baseline chain is incomplete.',
            ];
        }

        $integrityErrors = [];
        foreach ($chain as $chainManifest) {
            if (!is_array($chainManifest)) {
                continue;
            }
            $chainRestoreId = (string) ($chainManifest['restore_id'] ?? '');
            if ($chainRestoreId === '' || !empty($chainManifest['truncated'])) {
                $integrityErrors[] = $chainRestoreId !== '' ? $chainRestoreId : 'incremental_chain';
                continue;
            }
            $integrityErrors = array_merge(
                $integrityErrors,
                $this->restoreSnapshotIntegrityErrors(
                    $chainManifest,
                    $this->restoreDirectory() . '/' . $chainRestoreId . '/files',
                    true,
                    null
                )
            );
        }
        if ($integrityErrors !== []) {
            return [
                'ok' => false,
                'message' => 'Restore point contains snapshots that failed integrity verification.',
                'file_errors' => array_values(array_unique($integrityErrors)),
            ];
        }

        $manifestChain = [];
        foreach ($chain as $chainManifest) {
            if (!is_array($chainManifest)) {
                continue;
            }
            $manifestChain[] = [
                'restore_id' => (string) ($chainManifest['restore_id'] ?? ''),
                'snapshot_mode' => (string) ($chainManifest['snapshot_mode'] ?? 'full'),
                'base_restore_id' => (string) ($chainManifest['base_restore_id'] ?? ''),
                'manifest_hmac' => (string) ($chainManifest['manifest_hmac'] ?? ''),
            ];
        }

        $fileTypePolicy = isset($manifest['file_type_policy']) && is_array($manifest['file_type_policy'])
            ? $manifest['file_type_policy']
            : [];
        $allowedFileTypes = array_fill_keys(
            FileTypeSettings::sanitizeTypes((array) ($fileTypePolicy['selected'] ?? [])),
            true
        );
        $files = [];
        foreach ($this->restoreFileEntriesFromManifestChain($chain) as $file) {
            if (!is_array($file)) {
                continue;
            }
            $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
            if (
                $relative === ''
                || empty($file['existed'])
                || $this->isProtectedRecoveryRuntimePath($relative)
                || !isset($allowedFileTypes[FileTypeSettings::tokenForPath($relative)])
            ) {
                continue;
            }

            $entry = [
                'relative_path' => $relative,
                'existed' => !empty($file['existed']),
                'source_path' => '',
                'size' => max(0, (int) ($file['size'] ?? 0)),
                'hash' => strtolower((string) ($file['hash'] ?? '')),
                'mode' => 0,
            ];
            if (!empty($entry['existed'])) {
                $filesRoot = (string) ($file['_files_root'] ?? '');
                $source = $this->safeBackupPath((string) ($file['backup_path'] ?? ''), $filesRoot);
                if ($source === '' || !is_file($source) || !is_readable($source)) {
                    return [
                        'ok' => false,
                        'message' => 'A restore snapshot became unavailable while the isolated plan was being prepared.',
                        'file_errors' => [$relative],
                    ];
                }
                $entry['source_path'] = $source;
            }
            $files[] = $entry;
        }
        if ($files === []) {
            return [
                'ok' => false,
                'message' => 'Restore point does not contain files that can be restored.',
            ];
        }

        $database = [
            'included' => false,
            'backup_id' => '',
            'backup_path' => '',
            'backup_sha256' => '',
            'backup_size' => 0,
            'row_export_mode' => '',
            'table_count' => 0,
            'rows_exported' => 0,
        ];
        $databaseBackupId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        if ($databaseBackupId !== '') {
            $backup = $this->databaseBackups->restorePackageMetadata($databaseBackupId, true, true, $archivePinOwner);
            $backupPath = is_array($backup) ? (string) ($backup['backup_path'] ?? '') : '';
            if (!is_array($backup) || $backupPath === '' || !is_file($backupPath) || !is_readable($backupPath)) {
                return [
                    'ok' => false,
                    'message' => 'The complete database backup metadata required for isolated full restore is unavailable. Create a new full backup with the current SHIELD-X version.',
                ];
            }

            $database = [
                'included' => true,
                'backup_id' => $databaseBackupId,
                'backup_path' => $backupPath,
                'backup_sha256' => (string) ($backup['backup_sha256'] ?? ''),
                'backup_size' => max(0, (int) ($backup['backup_size'] ?? 0)),
                'row_export_mode' => (string) ($backup['row_export_mode'] ?? ''),
                'table_count' => max(0, (int) ($backup['table_count'] ?? 0)),
                'rows_exported' => max(0, (int) ($backup['rows_exported'] ?? 0)),
            ];
        }

        return [
            'ok' => true,
            'restore_id' => (string) ($manifest['restore_id'] ?? $restoreId),
            'site_root' => $this->rootPath(),
            'site_url' => function_exists('site_url') ? (string) site_url('/') : '',
            'files' => $files,
            'database' => $database,
            'manifest_chain' => $manifestChain,
            'file_type_policy' => $fileTypePolicy,
        ];
    }

    /**
     * Verify every selected snapshot before a restore writes anything to the
     * WordPress root. The manifest HMAC protects the expected hash; this check
     * protects the private snapshot file itself between creation and restore.
     *
     * @param array<string,mixed>      $manifest
     * @param array<string,bool>|null $fileSelection
     * @return array<int,string>
     */
    private function restoreSnapshotIntegrityErrors(array $manifest, string $filesRoot, bool $includeFiles, ?array $fileSelection): array
    {
        if (!$includeFiles) {
            return [];
        }

        $errors = $this->manifestPartIntegrityErrors($manifest, 'files');
        foreach ($this->manifestCollectionEntries($manifest, 'files') as $file) {
            if (!is_array($file)) {
                continue;
            }

            $relative = (string) ($file['relative_path'] ?? '');
            if ((is_array($fileSelection) && !isset($fileSelection[$relative])) || $this->isProtectedRestorePath($relative) || empty($file['existed'])) {
                continue;
            }

            $backupPath = $this->safeBackupPath((string) ($file['backup_path'] ?? ''), $filesRoot);
            if ($backupPath === '' || !is_file($backupPath) || !is_readable($backupPath) || !$this->snapshotHashMatchesManifest($backupPath, $file)) {
                $errors[] = $relative;
            }
        }

        return array_values(array_unique($errors));
    }

    /**
     * @param array<string,mixed> $file
     */
    private function snapshotHashMatchesManifest(string $backupPath, array $file): bool
    {
        $algorithm = strtolower((string) ($file['hash_algorithm'] ?? 'sha256'));
        $expected = strtolower((string) ($file['hash'] ?? ''));
        if ($algorithm !== 'sha256' || preg_match('/^[a-f0-9]{64}$/', $expected) !== 1) {
            return false;
        }

        $actual = hash_file('sha256', $backupPath);

        return is_string($actual) && hash_equals($expected, strtolower($actual));
    }

    /**
     * @param array<int,string> $paths
     * @return array<int,string>
     */
    public function updatePathsFromHookExtra(array $hookExtra): array
    {
        $content = $this->contentPath();
        $type = strtolower((string) ($hookExtra['type'] ?? ''));
        $action = strtolower((string) ($hookExtra['action'] ?? ''));

        if (in_array($type, ['plugin', 'theme'], true) && in_array($action, ['update', 'upgrade'], true)) {
            $plugins = $this->rootDir === '' && defined('WP_PLUGIN_DIR') ? (string) WP_PLUGIN_DIR : $content . '/plugins';
            $planner = new \ShieldX\Core\UpdateTargetPlanner($plugins, function (string $theme) use ($content): string {
                return $this->rootDir === '' && function_exists('get_theme_root') ? (string) get_theme_root($theme) : $content . '/themes';
            });
            $plan = $planner->installedTargets($hookExtra);
            $paths = array_column($plan['targets'], 'path');
            foreach ($paths as $path) {
                if ($this->relativePath($path) === '' || $this->isInsideStorage($path)) {
                    return [];
                }
            }
            return $paths;
        }

        $paths = $this->defaultCriticalPaths();

        if ($content !== '') {
            foreach (['plugin', 'plugins'] as $key) {
                foreach ($this->hookExtraItems($hookExtra, $key) as $pluginFile) {
                    $slug = trim(str_replace('\\', '/', $pluginFile), '/');
                    $slug = strpos($slug, '/') !== false ? substr($slug, 0, strpos($slug, '/')) : preg_replace('/\.php$/i', '', $slug);
                    if (is_string($slug) && $slug !== '') {
                        $paths[] = $content . '/plugins/' . $slug;
                    }
                }
            }

            foreach (['theme', 'themes'] as $key) {
                foreach ($this->hookExtraItems($hookExtra, $key) as $theme) {
                    $theme = trim($theme);
                    if ($theme !== '') {
                        $paths[] = $content . '/themes/' . $theme;
                    }
                }
            }
        }

        if ($type === 'core') {
            $paths[] = $this->rootPath() . '/wp-admin';
            $paths[] = $this->rootPath() . '/wp-includes';
        }

        return array_values(array_unique(array_filter(array_map('strval', $paths))));
    }

    /**
     * @return array<int,string>
     */
    public function defaultCriticalPaths(): array
    {
        $root = $this->rootPath();
        $content = $this->contentPath();
        $paths = [
            $root . '/.htaccess',
            $root . '/index.php',
        ];

        if ($content !== '') {
            $paths[] = $content . '/.htaccess';
            $paths[] = $content . '/uploads/.htaccess';
            $paths[] = $content . '/mu-plugins';
        }

        return $paths;
    }

    public function restoreDirectory(): string
    {
        return $this->storage->baseDir() . '/restore-points';
    }

    /**
     * @return array<string,mixed>
     */
    public function localRestorePointResult(string $restoreId): array
    {
        $restoreId = strtolower(trim($restoreId));
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            return [
                'ok' => false,
                'status' => 'failed',
                'restore_id' => $restoreId,
                'message' => 'Restore point identifier is invalid.',
            ];
        }

        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $manifest = $this->readJson($this->storage->restoreManifest($directory));
        if (empty($manifest) || !$this->manifestHmacValid($manifest)) {
            return [
                'ok' => false,
                'status' => 'failed',
                'restore_id' => $restoreId,
                'message' => 'Local restore point files were not found or failed integrity verification.',
            ];
        }

        $filesCount = (int) ($manifest['files_count'] ?? count((array) ($manifest['files'] ?? [])));
        $metadataSkipped = (int) ($manifest['metadata_skipped_count'] ?? 0);
        $hashChecks = (int) ($manifest['hash_checks_count'] ?? 0);

        return [
            'ok' => true,
            'type' => 'restore_point',
            'status' => 'completed',
            'restore_id' => $restoreId,
            'message' => 'Restore point created.',
            'path' => $directory,
            'files' => $filesCount,
            'bytes_exported' => (int) ($manifest['bytes_exported'] ?? 0),
            'metadata_skipped' => $metadataSkipped,
            'hash_checks' => $hashChecks,
            'database_backup_id' => (string) ($manifest['database_backup']['backup_id'] ?? ''),
            'database_warning_count' => max(0, (int) ($manifest['database_backup']['warning_count'] ?? 0)),
            'database_warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($manifest['database_backup']['warning_details'] ?? [])),
            'truncated' => !empty($manifest['truncated']),
            'percent' => 100,
            'files_processed' => $metadataSkipped + $hashChecks,
            'files_total' => max(1, $metadataSkipped + $hashChecks),
            /* translators: %d: number of files captured in the restore point. */
            'files_label' => sprintf(__('%d files captured', 'xerotact-shield-x-security'), $filesCount),
            'batches' => 0,
            'batches_label' => __('Ready', 'xerotact-shield-x-security'),
            'scope_label' => __('Restore point: local snapshot is ready.', 'xerotact-shield-x-security'),
        ];
    }

    /**
     * Recover the completed state after the worker's job file has been removed.
     * This checks the signed completion evidence without scanning backup data.
     *
     * @return array<string,mixed>
     */
    public function recoverCompletedProgressiveCreate(string $restoreId, bool $requireDatabase = false): array
    {
        $restoreId = strtolower(trim($restoreId));
        $manifest = $this->completedLocalManifest($restoreId, $requireDatabase);
        $failure = [
            'ok' => false,
            'status' => 'failed',
            'restore_id' => $restoreId,
            'message' => 'The completed local restore point could not be verified.',
        ];
        if ($manifest === []) {
            return $failure;
        }

        return $this->publicProgressiveCreateState([
            'status' => 'completed',
            'restore_id' => $restoreId,
            'message' => 'Restore point created.',
            'directory' => $this->restoreDirectory() . '/' . $restoreId,
            'manifest' => $manifest,
        ]);
    }

    /** @return array<string,mixed> */
    public function completedLocalManifest(string $restoreId, bool $requireDatabase = false): array
    {
        $restoreId = strtolower(trim($restoreId));
        $manifest = $this->manifestById($restoreId, 'local');
        if (!is_array($manifest) || (string) ($manifest['restore_id'] ?? '') !== $restoreId || !empty($manifest['truncated'])) {
            return [];
        }

        if (($manifest['snapshot_scope'] ?? '') === 'setup_changes') {
            $receipt = isset($manifest['scope_receipt']) && is_array($manifest['scope_receipt']) ? $manifest['scope_receipt'] : [];
            try {
                $journal = new SetupScopeJournal($this->storage, function_exists('wp_salt') ? (string) wp_salt('auth') : '');
                $artifact = $journal->sealedArtifact($restoreId);
            } catch (\Throwable $error) {
                return [];
            }
            if (($manifest['scope_status'] ?? '') !== 'sealed'
                || (int) ($receipt['size'] ?? -1) !== $artifact['size']
                || !isset($receipt['sha256']) || !is_string($receipt['sha256'])
                || !hash_equals($receipt['sha256'], $artifact['sha256'])) {
                return [];
            }
        }

        $isSetupScope = ($manifest['snapshot_scope'] ?? '') === 'setup_changes';
        $includesDatabase = !empty($manifest['include_database']);
        if ($requireDatabase && !$includesDatabase) {
            return [];
        }
        $hasSetupEventArchive = $isSetupScope && (($manifest['scope_events']['status'] ?? '') === 'captured');
        if ($isSetupScope && !in_array(($manifest['scope_events']['status'] ?? ''), ['captured', 'captured_empty', 'unchanged'], true)) {
            return [];
        }
        if ($includesDatabase && (!$isSetupScope || $hasSetupEventArchive)) {
            $database = isset($manifest['database_backup']) && is_array($manifest['database_backup']) ? $manifest['database_backup'] : [];
            $backupId = (string) ($database['backup_id'] ?? '');
            if (empty($database['ok']) || !preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId)) {
                return [];
            }
            $backupPath = $this->storage->sensitiveFile($this->storage->baseDir() . '/db-backups/' . $backupId . '.zip');
            if (!is_file($backupPath) || !is_readable($backupPath) || (int) filesize($backupPath) <= 0) {
                return [];
            }
        }

        return $manifest;
    }

    /** @return array<string,mixed> */
    public function verifiedSetupRestorePoint(string $restoreId, string $source = 'auto'): array
    {
        if (!in_array($source, ['auto', 'local', 'google'], true)) {
            throw new \InvalidArgumentException('The restore point source is invalid.');
        }
        if ($source !== 'google') {
            $local = $this->completedLocalManifest($restoreId);
            if (($local['snapshot_scope'] ?? '') === 'setup_changes' && self::isRuntimeScopedMode((string) ($local['setup_mode'] ?? ''))
                && empty($local['include_database']) && ($local['scope_events']['status'] ?? '') === 'unchanged') {
                return $local;
            }
        }
        $prepared = BackupStorageManager::fromWordPress()->ensureRestorePointLocalFromSource($restoreId, $source, true);
        if (empty($prepared['ok'])) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The caller escapes messages when displaying them.
            throw new \RuntimeException((string) ($prepared['message'] ?? 'The restore point is unavailable.'));
        }
        $manifest = $this->completedSetupManifest($restoreId);
        if ($manifest === []) {
            throw new \RuntimeException('The setup restore point is incomplete or failed integrity verification.');
        }
        return $manifest;
    }

    public function completedSetupManifest(string $restoreId): array
    {
        $manifest = $this->completedLocalManifest($restoreId);
        if (($manifest['snapshot_scope'] ?? '') !== 'setup_changes') {
            return [];
        }
        if (empty($manifest['include_database']) && (!self::isRuntimeScopedMode((string) ($manifest['setup_mode'] ?? ''))
            || ($manifest['scope_events']['status'] ?? '') !== 'unchanged' || !empty($manifest['database_backup']))) {
            return [];
        }
        return $manifest;
    }

    /**
     * Enumerate only files required by the signed manifest, in bounded batches.
     * @param array<string,mixed> $cursor Authenticated by the upload worker.
     * @return array<string,mixed>
     */
    public function nextSetupUploadRequiredFile(string $restoreId, array $cursor = []): array
    {
        $failure = ['ok' => false, 'message' => 'The local restore point manifest or one of its required files is invalid.'];
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            return $failure;
        }
        $manifestPath = $this->storage->restoreManifest($this->restoreDirectory() . '/' . $restoreId);
        $manifestSize = is_file($manifestPath) ? @filesize($manifestPath) : false;
        if (!is_int($manifestSize) || $manifestSize > self::BASE_INDEX_SOURCE_MAX_BYTES || is_link($manifestPath)) {
            return $failure;
        }
        $manifest = $this->completedLocalManifest($restoreId);
        if ($manifest === [] || !in_array((string) ($manifest['format'] ?? 'shieldx-restore-point-v1'), ['shieldx-restore-point-v1', 'shieldx-restore-point-v2'], true)) {
            return $failure;
        }
        $stage = (string) ($cursor['stage'] ?? 'manifest');
        $partIndex = max(0, (int) ($cursor['part'] ?? 0));
        $offset = max(0, (int) ($cursor['offset'] ?? 0));
        $inlineIndex = max(0, (int) ($cursor['inline'] ?? 0));
        $seen = max(0, (int) ($cursor['seen'] ?? 0));
        $announced = !empty($cursor['announced']);
        $entries = [];
        if ($stage === 'manifest') {
            $digest = hash_file('sha256', $manifestPath);
            if (!is_string($digest)) {
                return $failure;
            }
            $entries[] = ['relative_path' => 'manifest.json', 'size' => $manifestSize, 'sha256' => strtolower($digest)];
            $stage = ($manifest['snapshot_scope'] ?? '') === 'setup_changes' ? 'scope_receipt' : 'index_parts';
        } elseif ($stage === 'scope_receipt') {
            $receipt = isset($manifest['scope_receipt']) && is_array($manifest['scope_receipt']) ? $manifest['scope_receipt'] : [];
            $path = $this->storage->requiredSensitiveFile($this->restoreDirectory() . '/' . $restoreId . '/setup-scope.receipt');
            $size = !is_link($path) && is_file($path) ? filesize($path) : false;
            $hash = is_int($size) ? hash_file('sha256', $path) : false;
            if (!is_int($size) || $size !== (int) ($receipt['size'] ?? -1) || !is_string($hash)
                || !isset($receipt['sha256']) || !is_string($receipt['sha256']) || !hash_equals($receipt['sha256'], $hash)) {
                return $failure;
            }
            $entries[] = ['relative_path' => 'setup-scope.receipt', 'size' => $size, 'sha256' => $hash];
            $stage = 'index_parts';
        } elseif ($stage === 'index_parts' || $stage === 'files_parts') {
            $partsKey = $stage === 'index_parts' ? 'file_index_parts' : 'files_parts';
            $parts = isset($manifest[$partsKey]) && is_array($manifest[$partsKey]) ? array_values($manifest[$partsKey]) : [];
            if ($partIndex >= count($parts)) {
                $stage = $stage === 'index_parts' ? 'files_parts' : 'inline';
                $partIndex = 0;
                $offset = 0;
                $announced = false;
            } else {
                $part = $parts[$partIndex];
                if (!is_array($part)) {
                    return $failure;
                }
                $relative = (string) ($part['path'] ?? '');
                $path = $this->manifestPartPath($restoreId, $relative);
                $size = $path !== '' && is_file($path) ? @filesize($path) : false;
                $expected = strtolower((string) ($part['sha256'] ?? ''));
                if (!is_int($size) || $size < 1 || $size > self::BASE_INDEX_SOURCE_MAX_BYTES || is_link($path) || $size !== (int) ($part['bytes'] ?? -1) || preg_match('/^[a-f0-9]{64}$/', $expected) !== 1) {
                    return $failure;
                }
                if (!$announced) {
                    $entries[] = ['relative_path' => $relative, 'size' => $size, 'sha256' => $expected];
                    if ($stage === 'index_parts') {
                        $partIndex++;
                    } else {
                        $announced = true;
                    }
                } else {
                    $actual = hash_file('sha256', $path);
                    if (!is_string($actual) || !hash_equals($expected, strtolower($actual))) {
                        return $failure;
                    }
                    $handle = fopen($path, 'rb');
                    if (!is_resource($handle) || fseek($handle, $offset) !== 0) {
                        if (is_resource($handle)) {
                            fclose($handle);
                        }
                        return $failure;
                    }
                    $processed = 0;
                    try {
                        while ($processed < 100) {
                            $line = fgets($handle, self::BASE_INDEX_LINE_MAX_BYTES + 1);
                            if ($line === false) {
                                $partIndex++;
                                $offset = 0;
                                $announced = false;
                                break;
                            }
                            $record = Json::decodeArrayRaw($line, 0);
                            if (substr($line, -1) !== "\n" || !is_array($record)) {
                                return $failure;
                            }
                            $position = ftell($handle);
                            if (!is_int($position)) {
                                return $failure;
                            }
                            $offset = $position;
                            $seen++;
                            $processed++;
                            $entry = $this->setupUploadSnapshotEntry($record);
                            if ($entry === false) {
                                return $failure;
                            }
                            if (is_array($entry)) {
                                $entries[] = $entry;
                            }
                        }
                    } finally {
                        fclose($handle);
                    }
                }
            }
        } elseif ($stage === 'inline') {
            $inline = isset($manifest['files']) && is_array($manifest['files']) ? array_values($manifest['files']) : [];
            foreach (array_slice($inline, $inlineIndex, 100) as $record) {
                if (!is_array($record)) {
                    return $failure;
                }
                $entry = $this->setupUploadSnapshotEntry($record);
                if ($entry === false) {
                    return $failure;
                }
                if (is_array($entry)) {
                    $entries[] = $entry;
                }
                $inlineIndex++;
                $seen++;
            }
            if ($inlineIndex >= count($inline)) {
                if (isset($manifest['files_count']) && (int) $manifest['files_count'] !== $seen) {
                    return $failure;
                }
                $stage = 'done';
            }
        } elseif ($stage !== 'done') {
            return $failure;
        }
        return [
            'ok' => true,
            'done' => $stage === 'done',
            'entries' => $entries,
            'cursor' => ['stage' => $stage, 'part' => $partIndex, 'offset' => $offset, 'inline' => $inlineIndex, 'seen' => $seen, 'announced' => $announced],
        ];
    }

    /** @param array<string,mixed> $record @return array<string,mixed>|false|null */
    private function setupUploadSnapshotEntry(array $record)
    {
        if (empty($record['existed'])) {
            return null;
        }
        $relative = (string) ($record['backup_relative_path'] ?? $record['backup_path'] ?? '');
        $hash = strtolower((string) ($record['hash'] ?? ''));
        $size = $record['size'] ?? -1;
        if ($relative === '' || strpos($relative, '\\') !== false || $this->cleanRelativePaths([$relative]) !== [$relative] || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1 || !is_numeric($size) || (int) $size < 0) {
            return false;
        }
        return ['relative_path' => 'files/' . $relative, 'size' => (int) $size, 'sha256' => $hash];
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function completeProgressiveCreate(array $job): array
    {
        $restoreId = (string) ($job['restore_id'] ?? '');
        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        $this->updateManifestCollectionCounters($manifest);
        $this->compactProgressiveManifest($restoreId, $manifest, (int) ($job['batches'] ?? 0));

        if (!$this->writeManifest($restoreId, $manifest)) {
            $job['status'] = 'paused';
            $job['manifest'] = $manifest;
            $job['paused_reason'] = 'Could not persist the restore point manifest. Free storage or fix permissions, then resume.';
            $job['message'] = 'Restore point paused until its manifest can be saved.';
            $job['updated_at'] = gmdate('c');
            $this->writeRestoreJob($restoreId, $job);
            $this->resumableJobs->pause('restore_point', $restoreId, $job['paused_reason']);

            return $this->publicProgressiveCreateState($job);
        }
        $this->enforceRetention();

        $job['status'] = 'completed';
        $job['manifest'] = $manifest;
        $job['message'] = 'Restore point created.';
        $job['updated_at'] = gmdate('c');
        $this->removeRestoreJob($restoreId, $job);
        $this->resumableJobs->complete('restore_point', $restoreId);

        return $this->publicProgressiveCreateState($job);
    }

    /**
     * Publish the compact v2 cursor after the legacy-compatible job file is
     * committed. The legacy file remains the fallback for older workers.
     *
     * @param array<string,mixed> $job
     */
    private function checkpointResumableRestore(array $job): void
    {
        $restoreId = (string) ($job['restore_id'] ?? '');
        if ($restoreId === '') {
            return;
        }

        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        $this->resumableJobs->checkpoint('restore_point', $restoreId, [
            'phase' => (string) ($job['phase'] ?? 'files'),
            'cursor' => [
                'files_seen' => max(0, (int) ($job['files_seen'] ?? 0)),
                'deleted_cursor' => max(0, (int) ($job['deleted_cursor'] ?? 0)),
                'pending_paths' => null,
            ],
            'items_completed' => max(0, (int) ($job['files_seen'] ?? 0)),
            'bytes_completed' => max(0, (int) ($manifest['bytes_exported'] ?? 0)),
            'status' => (string) ($job['status'] ?? 'running'),
            'last_error' => (string) ($job['message'] ?? ''),
            'retry_count' => max(0, (int) ($job['batches'] ?? 0)),
        ]);
    }

    /**
     * Keep the resumable job compact by moving completed metadata records to
     * immutable JSONL shards after each invocation. The manifest retains only
     * counters and shard descriptors; the records themselves never live in a
     * WordPress option or grow the checkpoint state without bound.
     *
     * @param array<string,mixed> $manifest
     */
    private function compactProgressiveManifest(string $restoreId, array &$manifest, int $batchNumber): void
    {
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $batchNumber = max(0, $batchNumber);
        $collections = [
            [
                'key' => 'files',
                'parts' => 'files_parts',
                'prefix' => 'files-batch-' . sprintf('%08d', $batchNumber),
                'preserve_keys' => false,
            ],
            [
                'key' => 'file_index',
                'parts' => 'file_index_parts',
                'prefix' => 'file-index-batch-' . sprintf('%08d', $batchNumber),
                'preserve_keys' => true,
            ],
        ];

        foreach ($collections as $collection) {
            $key = (string) $collection['key'];
            $records = isset($manifest[$key]) && is_array($manifest[$key]) ? $manifest[$key] : [];
            if ($records === []) {
                continue;
            }

            $partsKey = (string) $collection['parts'];
            $existing = isset($manifest[$partsKey]) && is_array($manifest[$partsKey])
                ? $manifest[$partsKey]
                : [];
            // Keep tiny progressive manifests inline for backwards-compatible
            // inspection. Once a collection grows beyond this small display
            // window it is permanently moved to shards, so job state remains
            // bounded as the total backup grows.
            $counterKey = $key === 'files' ? 'files_count' : 'indexed_files_count';
            if ($existing === [] && count($records) < 100 && (int) ($manifest[$counterKey] ?? 0) < 100) {
                continue;
            }

            $parts = $this->writeManifestCollectionParts(
                $directory,
                (string) $collection['prefix'],
                $records,
                !empty($collection['preserve_keys'])
            );
            if ($parts === []) {
                // Leave records inline if disk pressure or an atomic write
                // failure prevents checkpointing the shard. The worker must
                // pause instead of continuing with a silently incomplete
                // manifest.
                $manifest['storage_error'] = 'Could not persist restore point manifest parts.';
                continue;
            }

            $manifest[$partsKey] = array_values(array_merge($existing, $parts));
            $manifest[$key] = [];
            $manifest['format'] = 'shieldx-restore-point-v2';
        }
    }

    /**
     * Flush completed synchronous-capture records before their in-memory
     * arrays can grow with the site. The final manifest keeps only shard
     * descriptors and counters; each shard is immutable and authenticated by
     * the manifest HMAC.
     *
     * @param array<string,mixed> $manifest
     */
    private function maybeFlushManifestCollections(string $filesDirectory, array &$manifest): void
    {
        $directory = dirname(rtrim($filesDirectory, '/\\'));
        if ($directory === '' || !is_dir($directory)) {
            return;
        }

        $collections = [
            ['key' => 'files', 'parts' => 'files_parts', 'prefix' => 'files', 'preserve_keys' => false],
            ['key' => 'file_index', 'parts' => 'file_index_parts', 'prefix' => 'file-index', 'preserve_keys' => true],
        ];
        foreach ($collections as $collection) {
            $key = (string) $collection['key'];
            $records = isset($manifest[$key]) && is_array($manifest[$key]) ? $manifest[$key] : [];
            if (count($records) < self::MANIFEST_PART_ITEMS) {
                continue;
            }

            $partsKey = (string) $collection['parts'];
            $existing = isset($manifest[$partsKey]) && is_array($manifest[$partsKey]) ? $manifest[$partsKey] : [];
            $parts = $this->writeManifestCollectionParts(
                $directory,
                (string) $collection['prefix'],
                $records,
                !empty($collection['preserve_keys']),
                count($existing)
            );
            if ($parts === []) {
                $manifest['storage_error'] = 'Could not persist restore point manifest parts.';
                continue;
            }

            $manifest[$partsKey] = array_values(array_merge($existing, $parts));
            $manifest[$key] = [];
            $manifest['format'] = 'shieldx-restore-point-v2';
            $this->updateManifestCollectionCounters($manifest);
        }
    }

    /**
     * Increment counters before a batch's records are moved out of the job.
     * Existing counters are retained so a later checkpoint never needs to
     * reload every shard just to render progress.
     *
     * @param array<string,mixed> $manifest
     */
    private function updateManifestCollectionCounters(array &$manifest): void
    {
        $files = isset($manifest['files']) && is_array($manifest['files']) ? $manifest['files'] : [];
        $index = isset($manifest['file_index']) && is_array($manifest['file_index']) ? $manifest['file_index'] : [];
        $fileParts = isset($manifest['files_parts']) && is_array($manifest['files_parts']) ? $manifest['files_parts'] : [];
        $indexParts = isset($manifest['file_index_parts']) && is_array($manifest['file_index_parts']) ? $manifest['file_index_parts'] : [];
        $storedFiles = 0;
        $storedHashes = 0;
        foreach ($fileParts as $part) {
            if (!is_array($part)) {
                continue;
            }
            $storedFiles += max(0, (int) ($part['items'] ?? 0));
            $storedHashes += max(0, (int) ($part['hashes'] ?? 0));
        }
        $storedIndex = 0;
        foreach ($indexParts as $part) {
            if (is_array($part)) {
                $storedIndex += max(0, (int) ($part['items'] ?? 0));
            }
        }

        $manifest['files_count'] = $storedFiles + count($files);
        $manifest['hashes_count'] = $storedHashes + count(array_filter($files, static function ($file): bool {
            return is_array($file) && (string) ($file['hash'] ?? '') !== '';
        }));
        $manifest['indexed_files_count'] = $storedIndex + count($index);
    }

    /**
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function publicProgressiveCreateState(array $job): array
    {
        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        $pending = isset($job['pending_paths']) && is_array($job['pending_paths']) ? count($job['pending_paths']) : 0;
        $pendingExternal = !empty($job['pending_paths_external']);
        $pendingQueueEntries = $pendingExternal ? max(0, (int) ($job['pending_queue_entries'] ?? 0)) : 0;
        $baseKeys = isset($job['base_file_keys']) && is_array($job['base_file_keys']) ? count($job['base_file_keys']) : 0;
        $baseKeys = max($baseKeys, max(0, (int) ($job['base_file_index_count'] ?? 0)));
        $deletedCursor = max(0, (int) ($job['deleted_cursor'] ?? 0));
        $filesSeen = max(0, (int) ($job['files_seen'] ?? 0));
        $dbProgress = isset($job['database_progress']) && is_array($job['database_progress']) ? $job['database_progress'] : [];
        $status = (string) ($job['status'] ?? 'running');
        $phase = (string) ($job['phase'] ?? 'files');
        $baselinePreparing = in_array($phase, ['base_index_prepare', 'base_index_indexing'], true);
        $databasePreparing = $phase === 'database_prepare';
        $databaseExporting = $phase === 'database';
        $databaseLiveMetrics = $databaseExporting && (
            (int) ($dbProgress['pages_processed'] ?? 0) > 0
            || (int) ($dbProgress['rows_exported'] ?? 0) > 0
        );
        $databaseTablesProcessed = max(0, (int) ($dbProgress['tables'] ?? 0));
        $databaseTablesTotal = max(0, (int) ($dbProgress['table_count'] ?? 0));
        $databaseRowsExported = max(0, (int) ($dbProgress['rows_exported'] ?? 0));

        if ($status === 'completed') {
            $percent = 100;
        } elseif ($databasePreparing || $baselinePreparing) {
            $percent = 1;
        } elseif ($phase === 'database') {
            $percent = max(1, min(30, (int) floor(max(0, min(100, (int) ($dbProgress['percent'] ?? 0))) * 0.3)));
        } else {
            $remainingDeletes = empty($job['deleted_done']) ? max(0, $baseKeys - $deletedCursor) : 0;
            // Once the traversal stack moves to disk, use its checkpointed
            // entry count in the denominator. Without this, the UI reaches a
            // fixed 95% while thousands of queued paths still remain.
            $totalGuess = max(1, $filesSeen + ($pendingExternal ? $pendingQueueEntries : $pending) + $remainingDeletes);
            $percent = min(99, max(5, (int) floor(($filesSeen / $totalGuess) * 95)));
        }

        $filesCount = (int) ($manifest['files_count'] ?? count((array) ($manifest['files'] ?? [])));
        $bytesExported = (int) ($manifest['bytes_exported'] ?? 0);
        $metadataSkipped = (int) ($manifest['metadata_skipped_count'] ?? 0);
        $hashChecks = (int) ($manifest['hash_checks_count'] ?? 0);
        $fullRootExport = !empty($manifest['full_root_export']);
        $batches = max(0, (int) ($job['batches'] ?? 0));

        return [
            'ok' => $status !== 'failed',
            'type' => 'restore_point',
            'status' => $status,
            'restore_id' => (string) ($job['restore_id'] ?? ''),
            'message' => (string) ($job['message'] ?? ''),
            'paused_reason' => (string) ($job['paused_reason'] ?? ''),
            'path' => (string) ($job['directory'] ?? ''),
            'files' => $filesCount,
            'bytes_exported' => $bytesExported,
            'metadata_skipped' => $metadataSkipped,
            'hash_checks' => $hashChecks,
            'database_backup_id' => (string) ($manifest['database_backup']['backup_id'] ?? $job['database_backup_id'] ?? ''),
            'database_warning_count' => max(0, (int) ($manifest['database_backup']['warning_count'] ?? 0)),
            'database_warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($manifest['database_backup']['warning_details'] ?? [])),
            'truncated' => !empty($manifest['truncated']),
            'percent' => max(0, min(100, $percent)),
            // The first database request only selects tables. Once an export
            // page is checkpointed, its table/throughput metrics are real and
            // the browser must show determinate progress instead of a spinner.
            'indeterminate' => $status === 'running' && ($baselinePreparing || $databasePreparing || ($databaseExporting && !$databaseLiveMetrics)),
            'stage_label' => $baselinePreparing
                ? __('Preparing the incremental restore-point index.', 'xerotact-shield-x-security')
                : ($databasePreparing
                ? __('Preparing the complete database export before files are captured.', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? __('Exporting database tables before files are captured.', 'xerotact-shield-x-security')
                    : '')),
            'percent_label' => ($baselinePreparing || $databasePreparing || ($databaseExporting && !$databaseLiveMetrics))
                ? __('Database', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? (string) ($dbProgress['percent_label'] ?? __('Database', 'xerotact-shield-x-security'))
                    : __('Progress', 'xerotact-shield-x-security')),
            'percent_value_label' => $databasePreparing
                ? __('Starting', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? ($databaseLiveMetrics
                        ? (string) ($dbProgress['percent_value_label'] ?? __('Working', 'xerotact-shield-x-security'))
                        : __('Working', 'xerotact-shield-x-security'))
                    : ''),
            'files_metric_label' => ($databasePreparing || ($databaseExporting && !$databaseLiveMetrics))
                ? __('Tables', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? (string) ($dbProgress['files_metric_label'] ?? __('Table progress', 'xerotact-shield-x-security'))
                    : __('Files', 'xerotact-shield-x-security')),
            'batches_metric_label' => ($databasePreparing || ($databaseExporting && !$databaseLiveMetrics))
                ? __('Rows', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? (string) ($dbProgress['batches_metric_label'] ?? __('Throughput', 'xerotact-shield-x-security'))
                    : __('Batches', 'xerotact-shield-x-security')),
            'files_processed' => $databaseExporting ? $databaseTablesProcessed : ($filesSeen + $deletedCursor),
            'files_total' => $databaseExporting
                ? max($databaseTablesTotal, 1)
                : max($filesSeen + ($pendingExternal ? $pendingQueueEntries : $pending) + (empty($job['deleted_done']) ? $baseKeys : 0), 1),
            'files_label' => $databasePreparing
                ? __('Preparing database export', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? (string) ($dbProgress['files_label'] ?? __('Preparing database tables', 'xerotact-shield-x-security'))
                    : ($fullRootExport
                ? sprintf(
                    /* translators: %d: number of files captured in the full backup. */
                    __('%d files captured', 'xerotact-shield-x-security'),
                    $filesCount
                )
                : sprintf(
                    /* translators: %d: number of file metadata records checked for an incremental restore point. */
                    __('%d metadata checks', 'xerotact-shield-x-security'),
                    $filesSeen
                ))),
            'batches' => $databaseExporting ? $databaseRowsExported : $batches,
            'batches_label' => $databasePreparing
                ? __('Queued', 'xerotact-shield-x-security')
                : ($databaseExporting
                    ? (string) ($dbProgress['batches_label'] ?? __('Preparing rows', 'xerotact-shield-x-security'))
                    : sprintf(
                        /* translators: %d: number of progressive backup batches completed. */
                        __('%d completed', 'xerotact-shield-x-security'),
                        $batches
                    )),
            'scope_label' => $databasePreparing
                ? ($fullRootExport
                    ? __('Full backup: preparing the complete database export.', 'xerotact-shield-x-security')
                    : __('Restore point: preparing the database export.', 'xerotact-shield-x-security'))
                : ($databaseExporting
                    ? (string) ($dbProgress['scope_label'] ?? ($fullRootExport
                        ? __('Full backup: exporting the complete database first.', 'xerotact-shield-x-security')
                        : __('Restore point: exporting database first.', 'xerotact-shield-x-security')))
                : ($fullRootExport
                    ? sprintf(
                        /* translators: 1: number of files captured, 2: number of files checked. */
                        __('Full backup: captured %1$d files after checking %2$d files.', 'xerotact-shield-x-security'),
                        $filesCount,
                        $filesSeen
                    )
                    : sprintf(
                        /* translators: 1: number of files skipped by unchanged metadata, 2: number of files hashed. */
                        __('Restore point: skipped %1$d unchanged files, hashed %2$d changed candidates.', 'xerotact-shield-x-security'),
                        $metadataSkipped,
                        $hashChecks
                    ))),
        ];
    }

    private function pendingQueuePath(string $restoreId, bool $forWrite = false): string
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId)) {
            return '';
        }

        return $this->storage->sensitiveFile($this->restoreDirectory() . '/' . $restoreId . '/pending.paths.jsonl', $forWrite);
    }

    /**
     * Move the in-memory traversal stack into a private append-only queue.
     * Each line is an independently encoded path so a worker can resume from
     * the byte cursor after a process termination.
     *
     * @param array<int,string> $paths
     * @param array<string,mixed> $job
     */
    private function externalizePendingPaths(string $restoreId, array &$job, array $paths): bool
    {
        $path = $this->pendingQueuePath($restoreId, true);
        if ($path === '') {
            return false;
        }
        $directory = dirname($path);
        $this->ensureDirectory($directory);
        $temporary = FileStorage::temporaryFile($directory, 'shieldx-queue-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }
        $handle = fopen($temporary, 'wb');
        if (!is_resource($handle)) {
            $this->removeTemporaryFile($temporary);
            return false;
        }
        $ok = true;
        foreach ($paths as $entry) {
            $json = wp_json_encode((string) $entry, JSON_UNESCAPED_SLASHES);
            $line = is_string($json) ? $json . "\n" : '';
            if ($line === '' || fwrite($handle, $line) !== strlen($line)) {
                $ok = false;
                break;
            }
        }
        fclose($handle);
        if (!$ok || !rename($temporary, $path)) {
            $this->removeTemporaryFile($temporary);
            return false;
        }
        chmod($path, 0600);
        $job['pending_queue_path'] = $path;
        $job['pending_queue_offset'] = 0;
        $job['pending_queue_entries'] = count($paths);

        return true;
    }

    /**
     * @param array<string,mixed> $job
     * @param array<int,string> $paths
     */
    private function appendPendingPaths(array &$job, array $paths): bool
    {
        if ($paths === []) {
            return true;
        }
        $path = $this->safePendingQueuePath($job);
        if ($path === '') {
            return false;
        }
        $contents = '';
        foreach ($paths as $entry) {
            $json = wp_json_encode((string) $entry, JSON_UNESCAPED_SLASHES);
            if (!is_string($json)) {
                return false;
            }
            $contents .= $json . "\n";
        }

        $written = file_put_contents($path, $contents, FILE_APPEND | LOCK_EX) !== false;
        if ($written) {
            $job['pending_queue_entries'] = max(0, (int) ($job['pending_queue_entries'] ?? 0)) + count($paths);
        }

        return $written;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function readPendingQueueEntry(array &$job): ?string
    {
        $path = $this->safePendingQueuePath($job);
        if ($path === '' || !is_readable($path)) {
            return null;
        }
        $offset = max(0, (int) ($job['pending_queue_offset'] ?? 0));
        $handle = fopen($path, 'rb');
        if (!is_resource($handle)) {
            return null;
        }
        fseek($handle, $offset);
        $line = fgets($handle);
        $nextOffset = ftell($handle);
        fclose($handle);
        if (!is_int($nextOffset) || $nextOffset < $offset) {
            return null;
        }
        $job['pending_queue_offset'] = $nextOffset;
        if (!is_string($line)) {
            return null;
        }
        $job['pending_queue_entries'] = max(0, (int) ($job['pending_queue_entries'] ?? 0) - 1);
        return Json::decodeStringRaw($line, 0);
    }

    /**
     * @param array<string,mixed> $job
     */
    private function pendingQueueHasEntries(array $job): bool
    {
        $path = $this->safePendingQueuePath($job);
        if ($path === '' || !is_readable($path)) {
            return false;
        }
        $offset = max(0, (int) ($job['pending_queue_offset'] ?? 0));
        $size = @filesize($path);

        return is_int($size) && $size > $offset;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function safePendingQueuePath(array $job): string
    {
        $restoreId = (string) ($job['restore_id'] ?? '');
        $expected = $this->pendingQueuePath($restoreId);
        $candidate = (string) ($job['pending_queue_path'] ?? $expected);

        return $expected !== '' && $candidate === $expected ? $candidate : '';
    }

    /**
     * @return array<int,string>
     */
    private function directoryChildren(string $directory, bool $updateFileScope = false): array
    {
        $items = scandir($directory);
        if (!is_array($items)) {
            if ($updateFileScope) {
                throw new \RuntimeException('An installed update directory could not be read.');
            }
            return [];
        }

        $children = [];
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $path = $directory . '/' . $item;
            if (is_link($path) || $this->isInsideStorage($path)) {
                if ($updateFileScope) {
                    throw new \RuntimeException('An installed update directory contains an unsafe backup path.');
                }
                continue;
            }

            if (is_dir($path) || is_file($path)) {
                $children[] = $path;
            } elseif ($updateFileScope) {
                throw new \RuntimeException('An installed update directory contains an unsupported file.');
            }
        }

        return array_reverse($children);
    }

    /**
     * @param array<string,mixed> $job
     * @param array<string,mixed> $manifest
     */
    private function processDeletedFileBatch(array &$job, array &$manifest, int $batchFiles, int $maxSeconds, float $started, array $baseFileIndex = [], string $baseFileIndexPath = '', array $baseFileIndexParts = []): void
    {
        $selectedPaths = isset($job['selected_paths']) && is_array($job['selected_paths']) ? array_values(array_map('strval', $job['selected_paths'])) : [];

        if ($baseFileIndexPath !== '' && $baseFileIndexParts !== []) {
            $partIndex = max(0, (int) ($job['deleted_part'] ?? 0));
            if (!isset($job['deleted_part']) && !empty($job['deleted_bucket'])) {
                $legacyBucket = (int) $job['deleted_bucket'];
                while ($partIndex < count($baseFileIndexParts) && (int) ($baseFileIndexParts[$partIndex]['bucket'] ?? -1) < $legacyBucket) {
                    $partIndex++;
                }
            }
            $offset = max(0, (int) ($job['deleted_offset'] ?? 0));
            $processed = 0;
            while ($partIndex < count($baseFileIndexParts) && $processed < $batchFiles) {
                $part = $baseFileIndexParts[$partIndex];
                if (!is_array($part) || !$this->baseFileIndexPartValid($baseFileIndexPath, $part)) {
                    $manifest['storage_error'] = 'The incremental restore point file index failed its integrity check.';
                    return;
                }
                $path = $this->baseFileIndexPartPath($baseFileIndexPath, $part);
                if ($path === '' || !is_readable($path)) {
                    $manifest['storage_error'] = 'Could not read the incremental restore point file index.';
                    return;
                }
                $handle = fopen($path, 'rb');
                if (!is_resource($handle)) {
                    $manifest['storage_error'] = 'Could not read the incremental restore point file index.';
                    return;
                }
                if (fseek($handle, $offset) !== 0) {
                    fclose($handle);
                    $manifest['storage_error'] = 'Could not seek the incremental restore point file index.';
                    return;
                }
                $line = fgets($handle);
                $nextOffset = ftell($handle);
                fclose($handle);
                if (!is_string($line) || !is_int($nextOffset) || $nextOffset < $offset) {
                    $partIndex++;
                    $offset = 0;
                    continue;
                }
                $offset = $nextOffset;
                $record = Json::decodeArrayRaw(trim($line), 0);
                if (is_array($record)) {
                    $relative = trim(str_replace('\\', '/', (string) ($record['relative_path'] ?? '')), '/');
                    if ($relative !== '') {
                        $this->captureDeletedFileCandidate($relative, $record, $selectedPaths, $manifest);
                        $processed++;
                    }
                } else {
                    $manifest['storage_error'] = 'The incremental restore point file index contains an invalid record.';
                    return;
                }

                if (!empty($manifest['storage_error']) || !empty($manifest['truncated']) || (microtime(true) - $started) >= $maxSeconds) {
                    break;
                }
            }

            $job['deleted_part'] = $partIndex;
            $job['deleted_offset'] = $offset;
            $job['deleted_cursor'] = max(0, (int) ($job['deleted_cursor'] ?? 0)) + $processed;
            $job['deleted_done'] = $partIndex >= count($baseFileIndexParts) || !empty($manifest['truncated']);

            return;
        }

        $keys = isset($job['base_file_keys']) && is_array($job['base_file_keys']) ? array_values(array_map('strval', $job['base_file_keys'])) : [];
        $cursor = max(0, (int) ($job['deleted_cursor'] ?? 0));
        $processed = 0;

        while ($cursor < count($keys) && $processed < $batchFiles) {
            $relative = trim(str_replace('\\', '/', (string) $keys[$cursor]), '/');
            $previous = isset($baseFileIndex[$relative]) && is_array($baseFileIndex[$relative]) ? $baseFileIndex[$relative] : [];
            $this->captureDeletedFileCandidate($relative, $previous, $selectedPaths, $manifest);
            $cursor++;
            $processed++;

            if (!empty($manifest['truncated']) || (microtime(true) - $started) >= $maxSeconds) {
                break;
            }
        }

        $job['deleted_cursor'] = $cursor;
        $job['deleted_done'] = $cursor >= count($keys) || !empty($manifest['truncated']);
    }

    /**
     * @param array<string,mixed> $manifest
     */
    private function capturePath(string $path, string $filesDirectory, array &$manifest, array $baseFileIndex = [], bool $incremental = false): void
    {
        $absolute = $this->normalizePath($path);
        if ($absolute === '') {
            return;
        }

        if (is_dir($absolute)) {
            $this->captureDirectory($absolute, $filesDirectory, $manifest, $baseFileIndex, $incremental);
            return;
        }

        $this->captureFile($absolute, $filesDirectory, $manifest, $baseFileIndex, $incremental);
    }

    /**
     * @param array<int,mixed> $paths
     * @return array<int,string>
     */
    private function cleanRelativePaths(array $paths): array
    {
        $clean = [];
        foreach ($paths as $path) {
            $path = trim(str_replace('\\', '/', (string) $path), '/');
            $path = preg_replace('#/+#', '/', $path);
            $path = is_string($path) ? str_replace("\0", '', $path) : '';
            if ($path === '' || strpos($path, '..') !== false) {
                continue;
            }

            $clean[] = $path;
        }

        return array_values(array_unique($clean));
    }

    /**
     * @param array<int,mixed> $tables
     * @return array<int,string>
     */
    private function cleanTableNames(array $tables): array
    {
        $clean = [];
        foreach ($tables as $table) {
            $table = trim((string) $table);
            if (preg_match('/^[A-Za-z0-9_]+$/', $table) === 1) {
                $clean[] = $table;
            }
        }

        return array_values(array_unique($clean));
    }

    /**
     * @param array<string,mixed> $manifest
     */
    private function captureDirectory(string $directory, string $filesDirectory, array &$manifest, array $baseFileIndex = [], bool $incremental = false): void
    {
        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::SELF_FIRST
            );
        } catch (\UnexpectedValueException $error) {
            $manifest['scan_errors_count'] = (int) ($manifest['scan_errors_count'] ?? 0) + 1;

            return;
        }

        try {
            foreach ($iterator as $file) {
                if (!$file instanceof \SplFileInfo || $file->isLink() || !$file->isFile()) {
                    continue;
                }

                $path = $file->getPathname();
                if ($this->isInsideStorage($path)) {
                    continue;
                }

                $this->captureFile($path, $filesDirectory, $manifest, $baseFileIndex, $incremental);
                if (!empty($manifest['truncated'])) {
                    break;
                }
            }
        } catch (\UnexpectedValueException $error) {
            $manifest['scan_errors_count'] = (int) ($manifest['scan_errors_count'] ?? 0) + 1;
        }
    }

    /**
     * @param array<string,mixed> $manifest
     */
    private function captureFile(string $path, string $filesDirectory, array &$manifest, array $baseFileIndex = [], bool $incremental = false, string $baseFileIndexPath = '', array $baseFileIndexParts = []): void
    {
        $updateFileScope = ($manifest['file_export_mode'] ?? '') === self::UPDATE_FILES_EXPORT;
        if (is_file($path) || is_link($path)) {
            $path = $this->safeSnapshotSourcePath($path);
            if ($path === '') {
                if ($updateFileScope) {
                    throw new \RuntimeException('An installed update file no longer has a safe backup source.');
                }
                return;
            }
        } elseif ($updateFileScope) {
            throw new \RuntimeException('An installed update file disappeared during backup.');
        } elseif (!$this->pathHasNoSymlinks($path) || $this->isInsideStorage($path)) {
            return;
        }

        $relative = $this->relativePath($path);
        if ($relative === '' || $this->isInsideStorage($path) || $this->isProtectedRecoveryRuntimePath($relative)) {
            if ($updateFileScope) {
                throw new \RuntimeException('An installed update file is outside the supported backup scope.');
            }
            return;
        }

        // wp-config.php can contain database credentials and site salts. It is
        // intentionally excluded unless the administrator opted into a full
        // site snapshot policy.
        $fullRootExport = !empty($manifest['full_root_export']);
        if ($relative === 'wp-config.php' && !$fullRootExport && !$this->settings->allowFullSiteSnapshots()) {
            return;
        }

        if (!$this->fileTypes->allowsPath($relative, FileTypeSettings::CONTEXT_BACKUP)) {
            return;
        }

        clearstatcache(true, $path);
        $exists = is_file($path);
        if ($updateFileScope && !$exists) {
            throw new \RuntimeException('An installed update file disappeared during backup.');
        }
        $size = $exists ? (int) filesize($path) : 0;
        $modifiedAt = $exists ? $this->fileModifiedAt($path) : '';
        $previousIndex = isset($baseFileIndex[$relative]) && is_array($baseFileIndex[$relative]) ? $baseFileIndex[$relative] : null;
        if ($previousIndex === null && $baseFileIndexPath !== '' && $baseFileIndexParts !== []) {
            $previousIndex = $this->lookupBaseFileIndex($baseFileIndexPath, $baseFileIndexParts, $relative);
            if (is_array($previousIndex) && !empty($previousIndex['_storage_error'])) {
                $manifest['storage_error'] = (string) ($previousIndex['message'] ?? 'The incremental restore point file index failed integrity verification.');

                return;
            }
        }
        $currentMetadata = [
            'relative_path' => $relative,
            'existed' => $exists,
            'size' => $size,
            'modified_at' => $modifiedAt,
            'hash_algorithm' => 'sha256',
            'hash' => '',
        ];
        $manifest['metadata_checked_count'] = (int) ($manifest['metadata_checked_count'] ?? 0) + 1;

        if ($incremental && $this->sameFileMetadata($currentMetadata, $previousIndex) && $this->canSkipIncrementalHash($relative)) {
            $currentMetadata['hash'] = (string) ($previousIndex['hash'] ?? '');
            $manifest['file_index'][$relative] = $currentMetadata;
            $manifest['metadata_skipped_count'] = (int) ($manifest['metadata_skipped_count'] ?? 0) + 1;
            $this->maybeFlushManifestCollections($filesDirectory, $manifest);
            return;
        }

        $hash = $exists ? (string) hash_file('sha256', $path) : '';
        if ($exists) {
            $manifest['hash_checks_count'] = (int) ($manifest['hash_checks_count'] ?? 0) + 1;
        }

        $currentIndex = $currentMetadata;
        $currentIndex['hash'] = $hash;
        $manifest['file_index'][$relative] = $currentIndex;

        if ($incremental && $this->sameFileState($currentIndex, $previousIndex)) {
            $this->maybeFlushManifestCollections($filesDirectory, $manifest);
            return;
        }

        $backupPath = '';
        $backupRelative = '';
        if ($exists) {
            $backupRelative = $this->snapshotRelativePath($relative);
            if ($backupRelative === '') {
                if ($updateFileScope) {
                    throw new \RuntimeException('An installed update file has an unsupported backup path.');
                }
                return;
            }

            $backupPath = $this->storage->newSensitiveFile($filesDirectory . '/' . $backupRelative);
            $backupRelative = substr($backupPath, strlen($filesDirectory) + 1);
            $this->ensureDirectory(dirname($backupPath));
            if (!$this->safeSnapshotDestination($backupPath, $filesDirectory) || !$this->copySnapshotFile($path, $backupPath)) {
                $manifest['storage_error'] = 'Could not persist a restore point file snapshot.';

                return;
            }
            if ($updateFileScope && ($hash === '' || filesize($backupPath) !== $size || hash_file('sha256', $backupPath) !== $hash
                || $this->safeSnapshotSourcePath($path) !== $path || hash_file('sha256', $path) !== $hash)) {
                throw new \RuntimeException('An installed update file changed during backup.');
            }
        }

        $manifest['files'][] = [
            'relative_path' => $relative,
            'backup_path' => $backupRelative,
            'backup_relative_path' => $backupRelative,
            'existed' => $exists,
            'size' => $size,
            'modified_at' => $modifiedAt,
            'hash_algorithm' => 'sha256',
            'hash' => $hash,
            'change_type' => $this->changeType($currentIndex, $previousIndex),
        ];
        $manifest['bytes_exported'] = (int) $manifest['bytes_exported'] + $size;
        $this->maybeFlushManifestCollections($filesDirectory, $manifest);
    }

    private function canSkipIncrementalHash(string $relative): bool
    {
        $relative = strtolower(trim(str_replace('\\', '/', $relative), '/'));
        if ($relative === 'wp-config.php' || $relative === '.htaccess' || $relative === 'web.config' || $relative === 'index.php') {
            return false;
        }

        $extension = strtolower((string) pathinfo($relative, PATHINFO_EXTENSION));
        if (in_array($extension, ['php', 'phtml', 'phar', 'js', 'htaccess'], true)) {
            return false;
        }

        return true;
    }

    /**
     * @param array<int,string> $paths
     * @return array<int,string>
     */
    private function expandBackupTargets(array $paths, bool $forceFullSiteSnapshot = false): array
    {
        if ($paths !== []) {
            return array_values(array_unique(array_filter(array_map('strval', $paths))));
        }
        if ($forceFullSiteSnapshot) {
            return $this->fullSitePaths();
        }

        $fallback = $this->settings->allowFullSiteSnapshots()
            ? $this->fullSitePaths()
            : $this->defaultCriticalPaths();
        $targets = $this->settings->defaultPaths($fallback);

        return array_values(array_unique(array_filter(array_map('strval', $targets))));
    }

    /**
     * @param array<int,string> $selectedPaths
     * @param array<string,array<string,mixed>> $baseFileIndex
     * @param array<string,mixed> $manifest
     */
    private function captureDeletedFiles(array $selectedPaths, array &$manifest, array $baseFileIndex): void
    {
        foreach ($baseFileIndex as $relative => $previous) {
            $this->captureDeletedFileCandidate((string) $relative, is_array($previous) ? $previous : [], $selectedPaths, $manifest);
            if (!empty($manifest['truncated'])) {
                return;
            }
        }
    }

    /**
     * @param array<string,mixed> $previous
     * @param array<int,string> $selectedPaths
     * @param array<string,mixed> $manifest
     */
    private function captureDeletedFileCandidate(string $relative, array $previous, array $selectedPaths, array &$manifest): void
    {
        $relative = trim(str_replace('\\', '/', (string) $relative), '/');
        if ($relative === '' || isset($manifest['file_index'][$relative]) || !$this->relativePathMatchesTargets($relative, $selectedPaths)) {
            return;
        }

        if (!$this->fileTypes->allowsPath($relative, FileTypeSettings::CONTEXT_BACKUP)) {
            return;
        }

        $absolute = $this->absolutePath($relative);
        if ($absolute !== '' && file_exists($absolute)) {
            return;
        }

        $currentIndex = [
            'relative_path' => $relative,
            'existed' => false,
            'size' => 0,
            'modified_at' => '',
            'hash_algorithm' => 'sha256',
            'hash' => '',
        ];
        $manifest['file_index'][$relative] = $currentIndex;
        $this->maybeFlushManifestCollections($this->restoreDirectory() . '/' . (string) ($manifest['restore_id'] ?? '') . '/files', $manifest);

        if (empty($previous['existed'])) {
            return;
        }

        $manifest['files'][] = [
            'relative_path' => $relative,
            'backup_path' => '',
            'backup_relative_path' => '',
            'existed' => false,
            'size' => 0,
            'modified_at' => '',
            'hash_algorithm' => 'sha256',
            'hash' => '',
            'change_type' => 'deleted',
        ];
        $this->maybeFlushManifestCollections($this->restoreDirectory() . '/' . (string) ($manifest['restore_id'] ?? '') . '/files', $manifest);
    }

    /**
     * @return array<string,mixed>
     */
    private function backupFileTypePolicySummary(): array
    {
        return [
            'context' => FileTypeSettings::CONTEXT_BACKUP,
            'selected' => $this->fileTypes->selected(FileTypeSettings::CONTEXT_BACKUP),
            'media_selected' => array_values(array_intersect($this->fileTypes->selected(FileTypeSettings::CONTEXT_BACKUP), FileTypeSettings::mediaTypes())),
        ];
    }

    /**
     * Full-site incremental restore points need a complete full-site index.
     * A selected-path or truncated manifest would make unrelated files look new
     * and force unnecessary hashing on the next restore point.
     *
     * @return array<string,mixed>|null
     */
    private function latestFullSiteManifest(): ?array
    {
        $files = FileStorage::restoreManifests($this->restoreDirectory());
        if (!is_array($files) || empty($files)) {
            return null;
        }

        usort($files, static function (string $left, string $right): int {
            return self::restorePointPathTimestamp($right) <=> self::restorePointPathTimestamp($left);
        });

        foreach ($files as $file) {
            $size = @filesize($file);
            if (is_int($size) && $size > self::BASE_INDEX_SOURCE_MAX_BYTES) {
                // Selected-path points cannot be a full-site baseline, and a
                // non-object cannot be a valid signed manifest. Ambiguous
                // oversized files still fail closed without an unbounded read.
                $handle = fopen($file, 'rb');
                $prefix = is_resource($handle) ? fread($handle, 65536) : false;
                if (is_resource($handle)) {
                    fclose($handle);
                }
                if (is_string($prefix) && (ltrim($prefix) !== '' && substr(ltrim($prefix), 0, 1) !== '{'
                    || $this->prefixHasSelectedPathScope($prefix))) {
                    continue;
                }
                return ['_baseline_too_large' => true];
            }
            $manifest = $this->readJson($file);
            if (empty($manifest) || !$this->manifestHmacValid($manifest)) {
                continue;
            }

            if ((string) ($manifest['snapshot_scope'] ?? '') !== 'full_site' || !empty($manifest['truncated'])) {
                continue;
            }

            if ((empty($manifest['file_index']) || !is_array($manifest['file_index']))
                && empty($manifest['file_index_parts'])) {
                continue;
            }

            return $manifest;
        }

        return null;
    }

    /** A bounded hint is used only to exclude a candidate, never to trust it. */
    private function prefixHasSelectedPathScope(string $prefix): bool
    {
        $depth = 0;
        $length = strlen($prefix);
        for ($i = 0; $i < $length; $i++) {
            $char = $prefix[$i];
            if ($char === '{' || $char === '[') {
                $depth++;
                continue;
            }
            if ($char === '}' || $char === ']') {
                $depth--;
                if ($depth <= 0) {
                    return false;
                }
                continue;
            }
            if ($char !== '"') {
                continue;
            }
            $start = $i;
            for ($i++; $i < $length; $i++) {
                if ($prefix[$i] === '\\') {
                    $i++;
                } elseif ($prefix[$i] === '"') {
                    break;
                }
            }
            if ($i >= $length) {
                return false;
            }
            if ($depth !== 1 || Json::decodeStringRaw(substr($prefix, $start, $i - $start + 1), 0) !== 'snapshot_scope') {
                continue;
            }
            $tail = substr($prefix, $i + 1);
            return preg_match('/^\s*:\s*"selected_paths"\s*[,}]/', $tail) === 1;
        }
        return false;
    }

    /**
     * Count the effective file-index records without materializing the index.
     * Part descriptors carry their own item totals; legacy manifests fall back
     * to the streaming collection reader.
     *
     * @param array<string,mixed> $manifest
     */
    private function manifestFileIndexCount(array $manifest): int
    {
        $declared = max(0, (int) ($manifest['indexed_files_count'] ?? 0));
        if ($declared > 0) {
            return $declared;
        }

        $parts = isset($manifest['file_index_parts']) && is_array($manifest['file_index_parts']) ? $manifest['file_index_parts'] : [];
        if ($parts !== []) {
            $count = 0;
            foreach ($parts as $part) {
                if (is_array($part)) {
                    $count += max(0, (int) ($part['items'] ?? 0));
                }
            }
            if ($count > 0) {
                return $count;
            }
        }

        $inline = isset($manifest['file_index']) && is_array($manifest['file_index']) ? $manifest['file_index'] : [];
        if ($inline !== []) {
            return count($inline);
        }

        // Older shard descriptors may not have item counts. Their contents
        // are counted while the worker prepares the authenticated index.
        return $parts !== [] ? 1 : 0;
    }

    /**
     * Prepare a bounded set of signed-baseline records as authenticated chunks.
     * Each buffer is checked against the signed job checkpoint before appending;
     * interrupted writes are truncated to that checkpoint on the next request.
     *
     * @param array<string,mixed> $job
     */
    private function prepareBaseFileIndexBatch(array &$job, int $batchFiles, int $maxSeconds, float $started): void
    {
        $restoreId = (string) ($job['restore_id'] ?? '');
        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        $baseId = (string) ($manifest['base_restore_id'] ?? '');
        $baseline = $this->manifestById($baseId, 'local');
        if (!is_array($baseline) || !empty($baseline['truncated'])) {
            throw new \RuntimeException('The incremental baseline is unavailable or failed its integrity check.');
        }
        $directory = $this->restoreDirectory() . '/' . $restoreId . '/base-index';
        $this->ensureDirectory($directory);
        $root = realpath($this->restoreDirectory() . '/' . $restoreId);
        $realDirectory = realpath($directory);
        if (!is_string($root) || !is_string($realDirectory) || !self::pathEqualsOrInside($realDirectory, $root) || is_link($directory)) {
            throw new \RuntimeException('Could not prepare the incremental baseline index directory.');
        }

        $parts = isset($baseline['file_index_parts']) && is_array($baseline['file_index_parts']) ? array_values($baseline['file_index_parts']) : [];
        $partIndex = max(0, (int) ($job['base_index_source_part'] ?? 0));
        $offset = max(0, (int) ($job['base_index_source_offset'] ?? 0));
        $inlineOffset = max(0, (int) ($job['base_index_inline_offset'] ?? 0));
        $limit = min(100, max(1, $batchFiles));
        $records = [];
        if ($partIndex < count($parts)) {
            $part = $parts[$partIndex];
            if (!is_array($part)) {
                throw new \RuntimeException('The incremental baseline index descriptor is invalid.');
            }
            $path = $this->manifestPartPath($baseId, (string) ($part['path'] ?? ''));
            $bytes = $path !== '' && is_file($path) ? @filesize($path) : false;
            if (!is_int($bytes) || $bytes > self::BASE_INDEX_SOURCE_MAX_BYTES) {
                throw new \RuntimeException('A baseline index part is missing or exceeds the safe request size. Review the previous restore point before retrying.');
            }
            $expected = strtolower((string) ($part['sha256'] ?? ''));
            $actual = hash_file('sha256', $path);
            if ($bytes !== (int) ($part['bytes'] ?? -1) || preg_match('/^[a-f0-9]{64}$/', $expected) !== 1 || !is_string($actual) || !hash_equals($expected, strtolower($actual))) {
                throw new \RuntimeException('A baseline index part failed its integrity check.');
            }
            $handle = fopen($path, 'rb');
            if (!is_resource($handle) || fseek($handle, $offset) !== 0) {
                if (is_resource($handle)) {
                    fclose($handle);
                }
                throw new \RuntimeException('Could not read the incremental baseline index.');
            }
            try {
                while (count($records) < $limit && (microtime(true) - $started) < $maxSeconds) {
                    $line = fgets($handle, self::BASE_INDEX_LINE_MAX_BYTES + 1);
                    if ($line === false) {
                        $partIndex++;
                        $offset = 0;
                        break;
                    }
                    if (substr($line, -1) !== "\n" || !is_array($record = Json::decodeArrayRaw($line, 0))) {
                        throw new \RuntimeException('A baseline index record is invalid or exceeds the safe request size.');
                    }
                    $position = ftell($handle);
                    if (!is_int($position)) {
                        throw new \RuntimeException('Could not checkpoint the incremental baseline index.');
                    }
                    $offset = $position;
                    $records[] = [(string) ($record['relative_path'] ?? ''), $record];
                }
            } finally {
                fclose($handle);
            }
        } else {
            $inline = isset($baseline['file_index']) && is_array($baseline['file_index']) ? $baseline['file_index'] : [];
            foreach (array_slice($inline, $inlineOffset, $limit, true) as $key => $record) {
                if (!is_array($record)) {
                    throw new \RuntimeException('A baseline index record is invalid.');
                }
                $records[] = [(string) ($record['relative_path'] ?? $key), $record];
                $inlineOffset++;
            }
        }

        $groups = [];
        foreach ($records as $entry) {
            $relative = trim(str_replace('\\', '/', $entry[0]), '/');
            if ($relative === '' || $this->cleanRelativePaths([$relative]) === []) {
                continue;
            }
            $bucket = hexdec(substr(hash('sha256', $relative), 0, 2));
            $line = wp_json_encode($this->fileIndexEntry($relative, $entry[1]), JSON_UNESCAPED_SLASHES);
            if (!is_string($line) || strlen($line) > self::BASE_INDEX_LINE_MAX_BYTES) {
                throw new \RuntimeException('A baseline index record exceeds the safe request size.');
            }
            $groups[$bucket][] = $line . "\n";
        }
        $buffers = isset($job['base_index_buffers']) && is_array($job['base_index_buffers']) ? $job['base_index_buffers'] : [];
        $chunks = isset($job['base_index_chunks']) && is_array($job['base_index_chunks']) ? $job['base_index_chunks'] : [];
        $sequences = isset($job['base_index_sequences']) && is_array($job['base_index_sequences']) ? $job['base_index_sequences'] : [];
        foreach ($groups as $bucket => $lines) {
            $sequence = max(0, (int) ($sequences[$bucket] ?? 0));
            $name = sprintf('%02x-%08d.jsonl', $bucket, $sequence);
            $path = $this->storage->sensitiveFile($realDirectory . '/' . $name, true);
            $name = basename($path);
            if (is_link($path)) {
                throw new \RuntimeException('The incremental baseline index path is invalid.');
            }
            $previous = isset($buffers[$bucket]) && is_array($buffers[$bucket]) ? $buffers[$bucket] : [];
            $expectedBytes = max(0, (int) ($previous['bytes'] ?? 0));
            $handle = fopen($path, 'c+b');
            if (!is_resource($handle)) {
                throw new \RuntimeException('Could not write the incremental baseline index.');
            }
            try {
                $stat = fstat($handle);
                if (!is_array($stat) || (int) ($stat['size'] ?? -1) < $expectedBytes || !ftruncate($handle, $expectedBytes)) {
                    throw new \RuntimeException('An incremental baseline index checkpoint is missing.');
                }
                if ($expectedBytes > 0) {
                    clearstatcache(true, $path);
                    $hash = hash_file('sha256', $path);
                    if (!is_string($hash) || !hash_equals((string) ($previous['sha256'] ?? ''), $hash)) {
                        throw new \RuntimeException('An incremental baseline index checkpoint failed its integrity check.');
                    }
                }
                if (fseek($handle, $expectedBytes) !== 0) {
                    throw new \RuntimeException('Could not resume the incremental baseline index.');
                }
                $data = implode('', $lines);
                if (fwrite($handle, $data) !== strlen($data) || !fflush($handle)) {
                    throw new \RuntimeException('Could not write the incremental baseline index.');
                }
            } finally {
                fclose($handle);
            }
            chmod($path, 0600);
            clearstatcache(true, $path);
            $hash = hash_file('sha256', $path);
            if (!is_string($hash)) {
                throw new \RuntimeException('Could not verify the incremental baseline index.');
            }
            $buffer = ['bucket' => (int) $bucket, 'path' => 'base-index/' . $name, 'items' => (int) ($previous['items'] ?? 0) + count($lines), 'bytes' => $expectedBytes + strlen($data), 'sha256' => $hash];
            $job['base_index_written'] = max(0, (int) ($job['base_index_written'] ?? 0)) + count($lines);
            if ($buffer['items'] >= self::BASE_INDEX_CHUNK_ENTRIES || $buffer['bytes'] >= self::BASE_INDEX_CHUNK_BYTES) {
                $chunks[] = $buffer;
                unset($buffers[$bucket]);
                $sequences[$bucket] = $sequence + 1;
            } else {
                $buffers[$bucket] = $buffer;
            }
        }
        $job['base_index_source_part'] = $partIndex;
        $job['base_index_source_offset'] = $offset;
        $job['base_index_inline_offset'] = $inlineOffset;
        $job['base_index_buffers'] = $buffers;
        $job['base_index_chunks'] = $chunks;
        $job['base_index_sequences'] = $sequences;
        $inline = isset($baseline['file_index']) && is_array($baseline['file_index']) ? $baseline['file_index'] : [];
        if ($partIndex >= count($parts) && $inlineOffset >= count($inline)) {
            $chunks = array_merge($chunks, array_values($buffers));
            if ($chunks === []) {
                throw new \RuntimeException('The incremental baseline index is empty. Review the previous restore point before retrying.');
            }
            usort($chunks, static function (array $left, array $right): int {
                $bucket = (int) $left['bucket'] <=> (int) $right['bucket'];
                return $bucket !== 0 ? $bucket : strcmp((string) $left['path'], (string) $right['path']);
            });
            $job['base_file_index_path'] = $realDirectory;
            $job['base_file_index_parts'] = $chunks;
            $job['base_file_index_count'] = max(0, (int) $job['base_index_written']);
            $job['base_index_buffers'] = [];
            $job['base_index_chunks'] = [];
            $job['base_index_sequences'] = [];
            $job['base_index_lookup_cursor'] = 0;
            $job['phase'] = 'base_index_indexing';
        }
    }

    /** @param array<string,mixed> $job */
    private function indexBaseFileIndexBatch(array &$job, int $maxSeconds, float $started): void
    {
        $directory = (string) ($job['base_file_index_path'] ?? '');
        $parts = isset($job['base_file_index_parts']) && is_array($job['base_file_index_parts']) ? $job['base_file_index_parts'] : [];
        $cursor = max(0, (int) ($job['base_index_lookup_cursor'] ?? 0));
        $processed = 0;
        while ($cursor < count($parts) && $processed < 4 && (microtime(true) - $started) < $maxSeconds) {
            $part = $parts[$cursor];
            if (!is_array($part) || !$this->baseFileIndexPartValid($directory, $part)) {
                throw new \RuntimeException('The incremental baseline index failed its integrity check.');
            }
            $path = $this->baseFileIndexPartPath($directory, $part);
            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                throw new \RuntimeException('Could not read the incremental baseline index.');
            }
            $records = [];
            try {
                while (true) {
                    $offset = ftell($handle);
                    $line = fgets($handle, self::BASE_INDEX_LINE_MAX_BYTES + 1);
                    if ($line === false) {
                        break;
                    }
                    $record = Json::decodeArrayRaw($line, 0);
                    if (!is_int($offset) || !is_array($record) || substr($line, -1) !== "\n") {
                        throw new \RuntimeException('An incremental baseline index record is invalid.');
                    }
                    $relative = trim(str_replace('\\', '/', (string) ($record['relative_path'] ?? '')), '/');
                    $digest = hash('sha256', $relative);
                    if ($relative === '' || hexdec(substr($digest, 0, 2)) !== (int) ($part['bucket'] ?? -1)) {
                        throw new \RuntimeException('An incremental baseline index record is invalid.');
                    }
                    $records[] = $digest . sprintf('%08x', $offset);
                    if (count($records) > self::BASE_INDEX_CHUNK_ENTRIES + 100) {
                        throw new \RuntimeException('An incremental baseline index chunk exceeds the safe lookup size.');
                    }
                }
            } finally {
                fclose($handle);
            }
            sort($records, SORT_STRING);
            $contents = '';
            foreach ($records as $record) {
                $binary = hex2bin($record);
                if (!is_string($binary) || strlen($binary) !== 36) {
                    throw new \RuntimeException('Could not build the incremental baseline lookup index.');
                }
                $contents .= $binary;
            }
            $indexPath = $path . '.idx';
            $temporary = FileStorage::temporaryFile($directory, 'lookup-');
            if (!is_string($temporary) || is_link($indexPath) || file_put_contents($temporary, $contents, LOCK_EX) !== strlen($contents)) {
                if (is_string($temporary)) {
                    $this->removeTemporaryFile($temporary);
                }
                throw new \RuntimeException('Could not write the incremental baseline lookup index.');
            }
            chmod($temporary, 0600);
            if (is_file($indexPath)) {
                $existing = @filesize($indexPath) === strlen($contents) ? hash_file('sha256', $indexPath) : false;
                $this->removeTemporaryFile($temporary);
                if (!is_string($existing) || !hash_equals(hash('sha256', $contents), $existing)) {
                    throw new \RuntimeException('The incremental baseline lookup index failed its integrity check.');
                }
            } elseif (!rename($temporary, $indexPath)) {
                $this->removeTemporaryFile($temporary);
                throw new \RuntimeException('Could not publish the incremental baseline lookup index.');
            }
            $parts[$cursor]['lookup_bytes'] = strlen($contents);
            $parts[$cursor]['lookup_sha256'] = hash('sha256', $contents);
            $cursor++;
            $processed++;
        }
        $job['base_file_index_parts'] = $parts;
        $job['base_index_lookup_cursor'] = $cursor;
        if ($cursor >= count($parts)) {
            $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
            $job['phase'] = !empty($manifest['include_database']) ? 'database_prepare' : 'files';
        }
    }

    /**
     * Materialize a large baseline index as deterministic hash buckets. Each
     * bucket is independently checksummed and can be read line by line during
     * the incremental worker without putting the complete index in job state.
     *
     * @param array<string,mixed> $manifest
     * @return array{path:string,parts:array<int,array<string,mixed>>,count:int}|array{}
     */
    private function materializeBaseFileIndex(string $restoreId, array $manifest): array
    {
        if ($this->manifestPartIntegrityErrors($manifest, 'file_index') !== []) {
            return [];
        }

        $restoreDirectory = $this->restoreDirectory() . '/' . $restoreId;
        $directory = $restoreDirectory . '/base-index';
        $this->ensureDirectory($directory);
        if (!is_dir($directory)) {
            return [];
        }

        $handles = [];
        $temporaryPaths = [];
        $counts = [];
        $bytes = [];
        $total = 0;
        $ok = true;
        try {
            foreach ($this->manifestCollectionEntries($manifest, 'file_index') as $key => $file) {
                if (!is_array($file)) {
                    continue;
                }
                $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? $key)), '/');
                if ($relative === '' || $this->cleanRelativePaths([$relative]) === []) {
                    continue;
                }
                $bucket = hexdec(substr(hash('sha256', $relative), 0, 2));
                if (!isset($handles[$bucket])) {
                    $temporary = FileStorage::temporaryFile($directory, 'base-index-');
                    if (!is_string($temporary) || $temporary === '') {
                        $ok = false;
                        break;
                    }
                    $handle = fopen($temporary, 'wb');
                    if (!is_resource($handle)) {
                        $this->removeTemporaryFile($temporary);
                        $ok = false;
                        break;
                    }
                    chmod($temporary, 0600);
                    $handles[$bucket] = $handle;
                    $temporaryPaths[$bucket] = $temporary;
                    $counts[$bucket] = 0;
                    $bytes[$bucket] = 0;
                }
                $record = $this->fileIndexEntry($relative, $file);
                $line = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
                if (!is_string($line) || fwrite($handles[$bucket], $line . "\n") !== strlen($line . "\n")) {
                    $ok = false;
                    break;
                }
                $counts[$bucket]++;
                $bytes[$bucket] += strlen($line . "\n");
                $total++;
            }
        } catch (\Throwable $error) {
            $ok = false;
        }

        foreach ($handles as $handle) {
            if (is_resource($handle)) {
                fclose($handle);
            }
        }
        if (!$ok || $total < 1) {
            foreach ($temporaryPaths as $temporary) {
                $this->removeTemporaryFile((string) $temporary);
            }
            $this->removePath($directory);

            return [];
        }

        $parts = [];
        foreach ($temporaryPaths as $bucket => $temporary) {
            $name = sprintf('%02x.jsonl', (int) $bucket);
            $target = $this->storage->sensitiveFile($directory . '/' . $name, true);
            $name = basename($target);
            if (!rename((string) $temporary, $target)) {
                foreach ($temporaryPaths as $leftover) {
                    $this->removeTemporaryFile((string) $leftover);
                }
                $this->removePath($directory);

                return [];
            }
            chmod($target, 0600);
            $hash = hash_file('sha256', $target);
            if (!is_string($hash) || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1) {
                $this->removePath($directory);

                return [];
            }
            $parts[] = [
                'bucket' => (int) $bucket,
                'path' => 'base-index/' . $name,
                'items' => (int) ($counts[$bucket] ?? 0),
                'bytes' => (int) ($bytes[$bucket] ?? 0),
                'sha256' => strtolower($hash),
            ];
        }
        usort($parts, static function (array $left, array $right): int {
            return (int) ($left['bucket'] ?? 0) <=> (int) ($right['bucket'] ?? 0);
        });

        return [
            'path' => $directory,
            'parts' => $parts,
            'count' => $total,
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $parts
     * @return array<string,mixed>|null
     */
    private function lookupBaseFileIndex(string $directory, array $parts, string $relative): ?array
    {
        $bucket = hexdec(substr(hash('sha256', $relative), 0, 2));
        $cacheKey = strtolower($directory);
        if (!isset($this->baseFileIndexBuckets[$cacheKey])) {
            $buckets = [];
            foreach ($parts as $part) {
                if (is_array($part) && isset($part['bucket'])) {
                    $buckets[(int) $part['bucket']][] = $part;
                }
            }
            $this->baseFileIndexBuckets[$cacheKey] = $buckets;
        }
        $matching = $this->baseFileIndexBuckets[$cacheKey][$bucket] ?? [];
        $totalBytes = 0;
        foreach ($matching as $part) {
            if (!isset($part['lookup_sha256'])) {
                $totalBytes += max(0, (int) ($part['bytes'] ?? 0));
            }
        }
        if (count($matching) > self::BASE_INDEX_MAX_LOOKUP_PARTS || $totalBytes > self::BASE_INDEX_MAX_LOOKUP_BYTES) {
            return ['_storage_error' => true, 'message' => 'The incremental baseline index bucket exceeds the safe lookup limit. Review the previous restore point before retrying.'];
        }
        foreach ($matching as $part) {
            if (!is_array($part)) {
                return ['_storage_error' => true];
            }
            if (isset($part['lookup_sha256'])) {
                $result = $this->lookupIndexedBaseFileIndexPart($directory, $part, $relative);
                if ($result !== null) {
                    return $result;
                }
                continue;
            }
            $path = $this->baseFileIndexPartPath($directory, $part);
            if ($path === '' || !is_readable($path)) {
                return ['_storage_error' => true];
            }
            if (!$this->baseFileIndexPartValid($directory, $part)) {
                return ['_storage_error' => true];
            }
            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                return ['_storage_error' => true];
            }
            while (($line = fgets($handle)) !== false) {
                $record = Json::decodeArrayRaw(trim($line), 0);
                if (!is_array($record)) {
                    fclose($handle);

                    return ['_storage_error' => true];
                }
                $candidate = trim(str_replace('\\', '/', (string) ($record['relative_path'] ?? '')), '/');
                if ($candidate === $relative) {
                    fclose($handle);

                    return $this->fileIndexEntry($relative, $record);
                }
            }
            fclose($handle);
        }

        return null;
    }

    /** @param array<string,mixed> $part @return array<string,mixed>|null */
    private function lookupIndexedBaseFileIndexPart(string $directory, array $part, string $relative): ?array
    {
        $path = $this->baseFileIndexPartPath($directory, $part);
        $index = $path !== '' ? $this->storage->importedFile(FileStorage::importedRelativePath(str_replace('\\', '/', $path)) . '.idx') : '';
        $expectedBytes = (int) ($part['lookup_bytes'] ?? -1);
        $expectedHash = strtolower((string) ($part['lookup_sha256'] ?? ''));
        if ($path === '' || is_link($index) || $expectedBytes < 0 || $expectedBytes % 36 !== 0
            || $expectedBytes > (self::BASE_INDEX_CHUNK_ENTRIES + 100) * 36
            || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || !is_readable($index)) {
            return ['_storage_error' => true];
        }
        $cacheKey = strtolower($index);
        if (!array_key_exists($cacheKey, $this->baseFileIndexVerified)) {
            $size = @filesize($index);
            $actual = is_int($size) && $size === $expectedBytes ? hash_file('sha256', $index) : false;
            $this->baseFileIndexVerified[$cacheKey] = is_string($actual) && hash_equals($expectedHash, strtolower($actual));
        }
        if (empty($this->baseFileIndexVerified[$cacheKey])) {
            return ['_storage_error' => true];
        }
        $handle = fopen($index, 'rb');
        if (!is_resource($handle)) {
            return ['_storage_error' => true];
        }
        $digest = hash('sha256', $relative, true);
        $low = 0;
        $high = intdiv($expectedBytes, 36);
        try {
            while ($low < $high) {
                $middle = intdiv($low + $high, 2);
                if (fseek($handle, $middle * 36) !== 0 || strlen($entry = (string) fread($handle, 36)) !== 36) {
                    return ['_storage_error' => true];
                }
                if (strcmp(substr($entry, 0, 32), $digest) < 0) {
                    $low = $middle + 1;
                } else {
                    $high = $middle;
                }
            }
            if (fseek($handle, $low * 36) !== 0) {
                return ['_storage_error' => true];
            }
            while (($entry = fread($handle, 36)) !== false && strlen($entry) === 36 && hash_equals($digest, substr($entry, 0, 32))) {
                if (!$this->baseFileIndexPartValid($directory, $part)) {
                    return ['_storage_error' => true];
                }
                $offset = unpack('Noffset', substr($entry, 32, 4));
                $data = fopen($path, 'rb');
                if (!is_resource($data)) {
                    return ['_storage_error' => true];
                }
                try {
                    if (!is_array($offset) || fseek($data, (int) $offset['offset']) !== 0) {
                        return ['_storage_error' => true];
                    }
                    $line = fgets($data, self::BASE_INDEX_LINE_MAX_BYTES + 1);
                    $record = is_string($line) ? Json::decodeArrayRaw($line, 0) : null;
                    if (!is_array($record)) {
                        return ['_storage_error' => true];
                    }
                    $candidate = trim(str_replace('\\', '/', (string) ($record['relative_path'] ?? '')), '/');
                    if ($candidate === $relative) {
                        return $this->fileIndexEntry($relative, $record);
                    }
                } finally {
                    fclose($data);
                }
            }
            return null;
        } finally {
            fclose($handle);
        }
    }

    /** @param array<string,mixed> $part */
    private function baseFileIndexPartValid(string $directory, array $part): bool
    {
        $path = $this->baseFileIndexPartPath($directory, $part);
        if ($path === '' || !is_readable($path)) {
            return false;
        }
        $cacheKey = strtolower($path);
        if (!array_key_exists($cacheKey, $this->baseFileIndexVerified)) {
            $expectedBytes = max(0, (int) ($part['bytes'] ?? 0));
            $expectedHash = strtolower((string) ($part['sha256'] ?? ''));
            $size = @filesize($path);
            $actualHash = is_int($size) && $size <= self::BASE_INDEX_SOURCE_MAX_BYTES ? hash_file('sha256', $path) : false;
            $this->baseFileIndexVerified[$cacheKey] = is_int($size) && $size <= self::BASE_INDEX_SOURCE_MAX_BYTES
                && $size === $expectedBytes
                && preg_match('/^[a-f0-9]{64}$/', $expectedHash) === 1
                && is_string($actualHash)
                && hash_equals($expectedHash, strtolower($actualHash));
        }
        return !empty($this->baseFileIndexVerified[$cacheKey]);
    }

    /**
     * @param array<string,mixed> $part
     */
    private function baseFileIndexPartPath(string $directory, array $part): string
    {
        $directory = rtrim(str_replace('\\', '/', $directory), '/');
        $root = realpath($this->restoreDirectory());
        $realDirectory = realpath($directory);
        $relative = (string) ($part['path'] ?? '');
        $bucket = (int) ($part['bucket'] ?? -1);
        if (!is_string($root) || !is_string($realDirectory) || !self::pathEqualsOrInside($realDirectory, $root)
            || basename($realDirectory) !== 'base-index'
            || $bucket < 0 || $bucket >= self::BASE_INDEX_BUCKETS
            || preg_match('#^base-index/(?:[0-9a-f]{32}-)?[0-9a-f]{2}(?:-[0-9]{8})?\.jsonl$#', $relative) !== 1
            || substr(FileStorage::logicalFilename($relative), 0, 2) !== sprintf('%02x', $bucket)) {
            return '';
        }

        return $this->storage->importedFile($realDirectory . '/' . basename($relative));
    }

    /**
     * @param array<string,mixed> $manifest
     * @return array<string,array<string,mixed>>
     */
    private function manifestFileIndex(array $manifest): array
    {
        $index = [];
        $source = isset($manifest['file_index']) && is_array($manifest['file_index']) ? $manifest['file_index'] : [];

        if (!empty($source) && empty($manifest['file_index_parts'])) {
            foreach ($source as $relative => $file) {
                if (!is_array($file)) {
                    continue;
                }

                $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? $relative)), '/');
                if ($relative !== '') {
                    $index[$relative] = $this->fileIndexEntry($relative, $file);
                }
            }

            return $index;
        }

        foreach ($this->manifestCollectionEntries($manifest, 'file_index') as $key => $file) {
            if (!is_array($file)) {
                continue;
            }

            $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? $key)), '/');
            if ($relative !== '') {
                $index[$relative] = $this->fileIndexEntry($relative, $file);
            }
        }

        return $index;
    }

    /**
     * @param array<string,mixed> $file
     * @return array<string,mixed>
     */
    private function fileIndexEntry(string $relative, array $file): array
    {
        return [
            'relative_path' => $relative,
            'existed' => !empty($file['existed']),
            'size' => (int) ($file['size'] ?? 0),
            'modified_at' => (string) ($file['modified_at'] ?? ''),
            'hash_algorithm' => (string) ($file['hash_algorithm'] ?? 'sha256'),
            'hash' => (string) ($file['hash'] ?? ''),
        ];
    }

    /**
     * @param array<string,mixed>|null $previous
     * @param array<string,mixed> $current
     */
    private function sameFileState(array $current, ?array $previous): bool
    {
        if ($previous === null) {
            return false;
        }

        return !empty($current['existed']) === !empty($previous['existed'])
            && (string) ($current['hash'] ?? '') === (string) ($previous['hash'] ?? '')
            && (int) ($current['size'] ?? 0) === (int) ($previous['size'] ?? 0);
    }

    /**
     * @param array<string,mixed>|null $previous
     * @param array<string,mixed> $current
     */
    private function sameFileMetadata(array $current, ?array $previous): bool
    {
        if ($previous === null || (string) ($previous['hash'] ?? '') === '') {
            return false;
        }

        return !empty($current['existed']) === !empty($previous['existed'])
            && (int) ($current['size'] ?? 0) === (int) ($previous['size'] ?? 0)
            && (string) ($current['modified_at'] ?? '') === (string) ($previous['modified_at'] ?? '');
    }

    /**
     * @param array<string,mixed>|null $previous
     * @param array<string,mixed> $current
     */
    private function changeType(array $current, ?array $previous): string
    {
        if ($previous === null || empty($previous['existed'])) {
            return !empty($current['existed']) ? 'new' : 'deleted';
        }

        if (empty($current['existed'])) {
            return 'deleted';
        }

        return 'modified';
    }

    /**
     * @param array<int,string> $selectedPaths
     */
    private function relativePathMatchesTargets(string $relative, array $selectedPaths): bool
    {
        $absolute = $this->absolutePath($relative);
        if ($absolute === '') {
            return false;
        }

        foreach ($selectedPaths as $target) {
            $target = $this->normalizePath($target);
            if ($target === '') {
                continue;
            }

            if ($absolute === $target || strpos($absolute, rtrim($target, '/') . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int,string>
     */
    private function fullSitePaths(): array
    {
        $root = $this->rootPath();

        return $root !== '' ? [$root] : $this->defaultCriticalPaths();
    }

    private function enforceRetention(): void
    {
        if ($this->settings->retentionMode() === 'unlimited') {
            return;
        }

        $limit = $this->settings->retentionCount();
        $files = FileStorage::restoreManifests($this->restoreDirectory());
        if (!is_array($files) || empty($files)) {
            return;
        }

        usort($files, static function (string $left, string $right): int {
            return self::restorePointPathTimestamp($right) <=> self::restorePointPathTimestamp($left);
        });

        $fileByRestoreId = [];
        foreach ($files as $file) {
            $restoreId = basename(dirname($file));
            if ($restoreId !== '') {
                $fileByRestoreId[$restoreId] = $file;
            }
        }

        $retained = [];
        if ($this->settings->retentionMode() === 'days') {
            $cutoff = time() - ($this->settings->retentionDays() * 86400);
            foreach ($files as $file) {
                if (self::restorePointPathTimestamp($file) >= $cutoff) {
                    $this->markRestorePointAndAncestorsRetained($file, $fileByRestoreId, $retained);
                }
            }
        } else {
            foreach (array_slice($files, 0, $limit) as $file) {
                $this->markRestorePointAndAncestorsRetained($file, $fileByRestoreId, $retained);
            }
        }

        foreach ($files as $file) {
            $restoreId = basename(dirname($file));
            if ($restoreId !== '' && isset($retained[$restoreId])) {
                continue;
            }

            $manifest = $restoreId !== '' ? $this->manifestById($restoreId, 'local') : null;
            if (is_array($manifest) && QuarantineBackup::requiresRetention($manifest)) {
                continue;
            }
            $this->deleteScopedRestoreDirectory(dirname($file), $this->restoreDirectory(), is_array($manifest) ? $manifest : []);
        }
    }

    /**
     * @param array<string,string> $fileByRestoreId
     * @param array<string,bool>   $retained
     */
    private function markRestorePointAndAncestorsRetained(string $file, array $fileByRestoreId, array &$retained): void
    {
        $seen = [];
        while (true) {
            $restoreId = basename(dirname($file));
            if ($restoreId === '' || isset($retained[$restoreId]) || isset($seen[$restoreId])) {
                return;
            }

            $seen[$restoreId] = true;
            $retained[$restoreId] = true;
            $manifest = $this->readJson($file);
            $baseRestoreId = is_array($manifest) ? (string) ($manifest['base_restore_id'] ?? '') : '';
            if ($baseRestoreId === '' || !isset($fileByRestoreId[$baseRestoreId])) {
                return;
            }

            $file = $fileByRestoreId[$baseRestoreId];
        }
    }

    /**
     * @param array<string,mixed> $hookExtra
     * @return array<int,string>
     */
    private function hookExtraItems(array $hookExtra, string $key): array
    {
        if (!isset($hookExtra[$key])) {
            return [];
        }

        $value = $hookExtra[$key];
        if (is_array($value)) {
            return array_values(array_filter(array_map('strval', $value)));
        }

        return is_scalar($value) ? [(string) $value] : [];
    }

    /**
     * @return array<string,mixed>|null
     */
    private function manifestById(string $restoreId, string $source = 'auto'): ?array
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId)) {
            return null;
        }

        $source = $this->sanitizeRestoreSource($source);
        $manifest = $this->readJson($this->storage->restoreManifest($this->restoreDirectory() . '/' . $restoreId));
        $valid = !empty($manifest) && $this->manifestHmacValid($manifest);
        if (!$valid && $source === 'auto') {
            if (!BackupStorageManager::fromWordPress()->ensureRestorePointLocal($restoreId)) {
                return null;
            }

            $manifest = $this->readJson($this->storage->restoreManifest($this->restoreDirectory() . '/' . $restoreId));
            $valid = !empty($manifest) && $this->manifestHmacValid($manifest);
        }
        if (!$valid) {
            return null;
        }

        return $manifest;
    }

    private function sanitizeRestoreSource(string $source): string
    {
        $source = strtolower(trim($source));

        return in_array($source, ['auto', 'local', 'google'], true) ? $source : 'auto';
    }

    private function restorePointCleanupCutoff(string $beforeDate): ?int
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

    /**
     * @return array{restore_id:string,created_at:string}|null
     */
    private function restorePointInfoFromDirectory(string $directory): ?array
    {
        $restoreId = basename($directory);
        if (!preg_match('/^restore-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}$/', $restoreId, $matches)) {
            return null;
        }

        $year = (int) $matches[1];
        $month = (int) $matches[2];
        $day = (int) $matches[3];
        $hour = (int) $matches[4];
        $minute = (int) $matches[5];
        $second = (int) $matches[6];
        if (!checkdate($month, $day, $year) || $hour > 23 || $minute > 59 || $second > 59) {
            return null;
        }

        return [
            'restore_id' => $restoreId,
            'created_at' => gmdate('c', gmmktime($hour, $minute, $second, $month, $day, $year)),
        ];
    }

    private static function restorePointPathTimestamp(string $manifestPath): int
    {
        $restoreId = basename(dirname($manifestPath));
        if (!preg_match('/^restore-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}$/', $restoreId, $matches)) {
            return 0;
        }

        $timestamp = gmmktime((int) $matches[4], (int) $matches[5], (int) $matches[6], (int) $matches[2], (int) $matches[3], (int) $matches[1]);

        return is_int($timestamp) ? $timestamp : 0;
    }

    private function hasActiveProgressiveRestorePointJob(string $directory, string $root): bool
    {
        $realDirectory = realpath($directory);
        if (!is_string($realDirectory) || $realDirectory === '' || !$this->pathInsideRootByString($realDirectory, $root)) {
            return false;
        }

        $realDirectory = rtrim(str_replace('\\', '/', $realDirectory), '/');
        $hardeningLock = $realDirectory . '/hardening-write.lock';
        if (is_file($hardeningLock) || is_link($hardeningLock)) {
            $manifest = $this->manifestById(basename($realDirectory), 'local');
            if (($manifest['scope_status'] ?? '') !== 'sealed'
                && !RemoteSettingsSave::abortedBeforeMutation(basename($realDirectory), (string) ($manifest['setup_mode'] ?? ''))) {
                return true;
            }
        }
        $jobPath = $this->storage->sensitiveFile($realDirectory . '/job.json');
        if (!is_file($jobPath) && !is_link($jobPath)) {
            return false;
        }

        if (is_link($jobPath)) {
            return true;
        }

        $raw = is_readable($jobPath) ? file_get_contents($jobPath) : false;
        $job = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
        if (is_array($job) && (string) ($job['status'] ?? '') === 'running') {
            return true;
        }

        $modified = filemtime($jobPath);

        return is_int($modified) && $modified >= (time() - 7200);
    }

    /**
     * @return array{ok:bool,deleted_files:int,deleted_bytes:int,failed_files:int}
     */
    private function deleteDirectoryInsideRoot(string $path, string $root): array
    {
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $real = realpath($path);
        if (!is_string($real) || $real === '') {
            return [
                'ok' => false,
                'deleted_files' => 0,
                'deleted_bytes' => 0,
                'failed_files' => 1,
            ];
        }

        $real = rtrim(str_replace('\\', '/', $real), '/');
        if ($real === $root || strpos($real, $root . '/') !== 0 || !is_dir($real)
            || TargetedFileRetention::overlapsProtectedStorage($this->storage, $real)) {
            return [
                'ok' => false,
                'deleted_files' => 0,
                'deleted_bytes' => 0,
                'failed_files' => 1,
            ];
        }

        $deletedFiles = 0;
        $deletedBytes = 0;
        $failedFiles = 0;

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($real, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'deleted_files' => 0,
                'deleted_bytes' => 0,
                'failed_files' => 1,
            ];
        }

        foreach ($iterator as $item) {
            if (!$item instanceof \SplFileInfo) {
                continue;
            }

            $itemPath = $item->getPathname();
            if (!$this->pathInsideRootByString($itemPath, $real)) {
                $failedFiles++;
                continue;
            }

            if ($item->isDir() && !$item->isLink()) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Removes private restore-point cleanup directories selected by an administrator.
                if (!rmdir($itemPath)) {
                    $failedFiles++;
                }
                continue;
            }

            $size = $item->isFile() ? max(0, (int) $item->getSize()) : 0;
            if ($this->deletePrivateFile($itemPath)) {
                $deletedFiles++;
                $deletedBytes += $size;
            } else {
                $failedFiles++;
            }
        }

        if ($failedFiles === 0) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Removes the private restore-point root directory after all child files are removed.
            if (!rmdir($real)) {
                $failedFiles++;
            }
        }

        return [
            'ok' => $failedFiles === 0,
            'deleted_files' => $deletedFiles,
            'deleted_bytes' => $deletedBytes,
            'failed_files' => $failedFiles,
        ];
    }

    private function pathInsideRootByString(string $path, string $root): bool
    {
        $path = str_replace('\\', '/', $path);
        $root = rtrim(str_replace('\\', '/', $root), '/');

        return $path !== $root && strpos($path, $root . '/') === 0;
    }

    private function deletePrivateFile(string $path): bool
    {
        if (!is_file($path) && !is_link($path)) {
            return false;
        }

        if (function_exists('wp_delete_file') && !is_link($path)) {
            return (bool) wp_delete_file($path);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes administrator-selected private restore-point files when WordPress helpers are unavailable in tests or for symlinks.
        return unlink($path);
    }

    /**
     * @param array<string,mixed> $manifest
     */
    private function writeManifest(string $restoreId, array $manifest): bool
    {
        try { ExperimentalBackupCatalog::requireRegistered($this->storage, 'restore', $restoreId); }
        catch (\Throwable $error) { return false; }
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $this->ensureDirectory($directory);
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return $this->writeManifestUnlocked($restoreId, $manifest, $directory);
        }
        $lockPath = $directory . '/.manifest-v3.lock';
        if (is_link($directory) || is_link($lockPath)) { return false; }
        $lock = @fopen($lockPath, 'c+b');
        if (!is_resource($lock)) { return false; }
        try {
            if (!flock($lock, LOCK_EX)) { return false; }
            $handleStat = fstat($lock);
            $pathStat = !is_link($lockPath) ? @stat($lockPath) : false;
            if (!is_array($handleStat) || !is_array($pathStat) || $handleStat['dev'] !== $pathStat['dev']
                || $handleStat['ino'] !== $pathStat['ino']) { return false; }
            return $this->writeManifestUnlocked($restoreId, $manifest, $directory);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function writeManifestUnlocked(string $restoreId, array $manifest, string $directory): bool
    {
        $manifest = $this->externalizeManifestCollections($restoreId, $manifest);
        if (!empty($manifest['storage_error'])) {
            return false;
        }
        $manifest['manifest_hmac'] = $this->manifestHmac($manifest);
        $json = wp_json_encode($manifest, JSON_PRETTY_PRINT);

        if (!is_string($json) || !$this->writeJsonFile($this->storage->restoreManifest($directory, true), $json . "\n")) {
            return false;
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->writeDatabaseReferenceIndexPage($restoreId, $manifest, $directory, hash('sha256', $json . "\n"));
        }
        return true;
    }

    /** Write one signed, bounded reference page after durable manifest publication. */
    private function writeDatabaseReferenceIndexPage(string $restoreId, array $manifest, string $directory, string $manifestSha256): bool
    {
        $path = $this->storage->restoreManifest($directory);
        if (!function_exists('fsync') || is_link($directory) || is_link($path)) { return false; }
        $handle = @fopen($path, 'rb');
        if (!is_resource($handle)) { return false; }
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || !fsync($handle)) { return false; }
        } finally { fclose($handle); }
        clearstatcache(true, $path);
        $current = @stat($path);
        if (!is_array($current) || $this->referenceManifestIdentity($stat) !== $this->referenceManifestIdentity($current)) { return false; }
        try {
            if (($manifest['restore_id'] ?? '') !== $restoreId
                || !in_array($manifest['format'] ?? '', ['shieldx-restore-point-v1', 'shieldx-restore-point-v2'], true)
                || !$this->manifestHmacValid($manifest)) {
                throw new \RuntimeException('The restore manifest is invalid.');
            }
            $reference = $this->databaseReferenceFromManifest($manifest);
            $state = 'ready';
        } catch (\Throwable $error) {
            $reference = '';
            $state = 'incomplete';
        }
        $page = ['format' => 'shieldx-restore-db-reference-v3', 'restore_id' => $restoreId,
            'manifest_identity' => $this->referenceManifestIdentity($stat), 'manifest_sha256' => $manifestSha256,
            'state' => $state, 'database_backup_id' => $reference];
        $payload = wp_json_encode($page, JSON_UNESCAPED_SLASHES);
        if (!is_string($payload)) { return false; }
        $page['hmac'] = hash_hmac('sha256', $payload, $this->manifestHmacKey());
        $json = wp_json_encode($page, JSON_UNESCAPED_SLASHES);
        $tmp = $directory . '/db-reference-' . bin2hex(random_bytes(8));
        $file = @fopen($tmp, 'xb');
        if (!is_string($json) || !is_resource($file)) { return false; }
        try {
            if (!@chmod($tmp, 0600) || fwrite($file, $json) !== strlen($json) || !fflush($file) || !fsync($file)) {
                return false;
            }
        } finally { fclose($file); }
        if (!@rename($tmp, $directory . '/db-reference-v3.json')) { @unlink($tmp); return false; }
        $parent = @fopen($directory, 'r');
        if (!is_resource($parent)) { return false; }
        try { return @fsync($parent); } finally { fclose($parent); }
    }

    /**
     * Keep small legacy manifests directly readable while moving large file
     * and index collections into authenticated JSONL shards. A shard size is a
     * per-request memory bound, never a cap on the total restore point.
     *
     * @param array<string,mixed> $manifest
     * @return array<string,mixed>
     */
    private function externalizeManifestCollections(string $restoreId, array $manifest): array
    {
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $manifest['format'] = (string) ($manifest['format'] ?? 'shieldx-restore-point-v1');

        $files = isset($manifest['files']) && is_array($manifest['files']) ? $manifest['files'] : [];
        if (count($files) > self::MANIFEST_PART_ITEMS && empty($manifest['files_parts'])) {
            $parts = $this->writeManifestCollectionParts($directory, 'files', $files, false);
            if ($parts !== []) {
                $manifest['files_parts'] = $parts;
                $manifest['files'] = [];
                $manifest['format'] = 'shieldx-restore-point-v2';
            } else {
                $manifest['storage_error'] = 'Could not persist restore point file manifest parts.';
            }
        }

        $index = isset($manifest['file_index']) && is_array($manifest['file_index']) ? $manifest['file_index'] : [];
        if (count($index) > self::MANIFEST_PART_ITEMS && empty($manifest['file_index_parts'])) {
            $parts = $this->writeManifestCollectionParts($directory, 'file-index', $index, true);
            if ($parts !== []) {
                $manifest['file_index_parts'] = $parts;
                $manifest['file_index'] = [];
                $manifest['format'] = 'shieldx-restore-point-v2';
            } else {
                $manifest['storage_error'] = 'Could not persist restore point file index parts.';
            }
        }

        return $manifest;
    }

    /**
     * @param array<int|string,mixed> $records
     * @return array<int,array<string,mixed>>
     */
    private function writeManifestCollectionParts(string $directory, string $prefix, array $records, bool $preserveKeys, int $partNumberOffset = 0): array
    {
        $this->ensureDirectory($directory . '/parts');
        $parts = [];
        $handle = null;
        $temporary = '';
        $partNumber = 0;
        $partItems = 0;
        $partBytes = 0;
        $partHashes = 0;
        $partHash = null;

        $finish = function () use (&$parts, &$handle, &$temporary, &$partNumber, &$partItems, &$partBytes, &$partHashes, &$partHash, $directory, $prefix, $partNumberOffset): bool {
            if (!is_resource($handle) || $partItems < 1 || $temporary === '' || (!is_object($partHash) && !is_resource($partHash))) {
                return true;
            }

            fclose($handle);
            $partNumber++;
            $relative = 'parts/' . $prefix . '-' . sprintf('%08d', $partNumber + max(0, $partNumberOffset)) . '.jsonl';
            $target = $this->storage->sensitiveFile($directory . '/' . $relative, true);
            if ($target === '') {
                unlink($temporary);
                return false;
            }
            $relative = 'parts/' . basename($target);
            if (is_file($target)) {
                $existingHash = hash_file('sha256', $target);
                if (!is_string($existingHash) || !hash_equals(hash_final($partHash), $existingHash)) {
                    unlink($temporary);

                    return false;
                }
                unlink($temporary);
            } elseif (!rename($temporary, $target)) {
                unlink($temporary);

                return false;
            }
            chmod($target, 0600);
            $parts[] = [
                'path' => $relative,
                'items' => $partItems,
                'bytes' => $partBytes,
                'hashes' => $partHashes,
                'sha256' => hash_file('sha256', $target),
            ];
            $handle = null;
            $temporary = '';
            $partItems = 0;
            $partBytes = 0;
            $partHashes = 0;
            $partHash = null;

            return true;
        };

        foreach ($records as $key => $record) {
            if (!is_array($record)) {
                continue;
            }
            if ($preserveKeys && !isset($record['relative_path'])) {
                $record['relative_path'] = (string) $key;
            }
            $line = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
            if (!is_string($line)) {
                continue;
            }
            $line .= "\n";
            if (!is_resource($handle) || $partItems >= self::MANIFEST_PART_ITEMS) {
                if (!$finish()) {
                    return [];
                }
                $temporary = FileStorage::temporaryFile($directory . '/parts', 'manifest-');
                if (!is_string($temporary) || $temporary === '') {
                    return [];
                }
                $handle = fopen($temporary, 'wb');
                if (!is_resource($handle)) {
                    unlink($temporary);
                    return [];
                }
                chmod($temporary, 0600);
                $partHash = hash_init('sha256');
            }
            if (fwrite($handle, $line) !== strlen($line)) {
                fclose($handle);
                unlink($temporary);
                return [];
            }
            hash_update($partHash, $line);
            $partItems++;
            $partBytes += strlen($line);
            if ($prefix === 'files' || strpos($prefix, 'files-') === 0) {
                if ((string) ($record['hash'] ?? '') !== '') {
                    $partHashes++;
                }
            }
        }

        if (!$finish()) {
            return [];
        }

        return $parts;
    }

    /**
     * @return iterable<int|string,array<string,mixed>>
     */
    private function manifestCollectionEntries(array $manifest, string $collection): iterable
    {
        $inlineKey = $collection === 'file_index' ? 'file_index' : 'files';
        $partsKey = $collection === 'file_index' ? 'file_index_parts' : 'files_parts';
        $inline = isset($manifest[$inlineKey]) && is_array($manifest[$inlineKey]) ? $manifest[$inlineKey] : [];
        $restoreId = (string) ($manifest['restore_id'] ?? '');
        $parts = isset($manifest[$partsKey]) && is_array($manifest[$partsKey]) ? $manifest[$partsKey] : [];
        foreach ($parts as $part) {
            if (!is_array($part)) {
                continue;
            }
            $path = $this->manifestPartPath($restoreId, (string) ($part['path'] ?? ''));
            if ($path === '' || !is_readable($path)) {
                continue;
            }
            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                continue;
            }
            $lineIndex = 0;
            try {
                while (($line = fgets($handle)) !== false) {
                    $record = Json::decodeArrayRaw((string) $line, 0);
                    if (is_array($record)) {
                        $key = $collection === 'file_index'
                            ? (string) ($record['relative_path'] ?? $lineIndex)
                            : $lineIndex;
                        yield $key => $record;
                    }
                    $lineIndex++;
                }
            } finally {
                fclose($handle);
            }
        }

        // A synchronous capture may finish with a small inline tail after
        // earlier records were flushed to shards. Yield the tail after the
        // shards so later file-index entries replace older metadata naturally.
        foreach ($inline as $key => $record) {
            if (is_array($record)) {
                yield $key => $record;
            }
        }
    }

    private function manifestPartPath(string $restoreId, string $relative): string
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1
            || preg_match('#^parts/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\\.jsonl$#', $relative) !== 1) {
            return '';
        }

        $root = realpath($this->restoreDirectory() . '/' . $restoreId);
        $parent = realpath($this->restoreDirectory() . '/' . $restoreId . '/parts');
        if (!is_string($root) || !is_string($parent) || !$this->pathInsideRootByString($parent, $root)) {
            return '';
        }

        return $this->storage->importedFile($parent . '/' . basename($relative));
    }

    /**
     * @return array<int,string>
     */
    private function manifestPartIntegrityErrors(array $manifest, string $collection): array
    {
        $partsKey = $collection === 'file_index' ? 'file_index_parts' : 'files_parts';
        $restoreId = (string) ($manifest['restore_id'] ?? '');
        $errors = [];
        $parts = isset($manifest[$partsKey]) && is_array($manifest[$partsKey]) ? $manifest[$partsKey] : [];
        foreach ($parts as $part) {
            if (!is_array($part)) {
                $errors[] = $restoreId . ':' . $collection;
                continue;
            }
            $path = $this->manifestPartPath($restoreId, (string) ($part['path'] ?? ''));
            $expected = strtolower((string) ($part['sha256'] ?? ''));
            $actual = $path !== '' && is_file($path) ? hash_file('sha256', $path) : false;
            $size = $path !== '' && is_file($path) ? @filesize($path) : false;
            if (!is_string($actual) || !is_int($size) || preg_match('/^[a-f0-9]{64}$/', $expected) !== 1 || !hash_equals($expected, strtolower($actual)) || (int) ($part['bytes'] ?? -1) !== $size) {
                $errors[] = $restoreId . ':' . $collection;
                continue;
            }
            $handle = fopen($path, 'rb');
            if (!is_resource($handle)) {
                $errors[] = $restoreId . ':' . $collection;
                continue;
            }
            while (($line = fgets($handle)) !== false) {
                if (!is_array(Json::decodeArrayRaw((string) $line, 0))) {
                    $errors[] = $restoreId . ':' . $collection;
                    break;
                }
            }
            fclose($handle);
        }

        return array_values(array_unique($errors));
    }

    /**
     * @return array<string,mixed>
     */
    public function migrateLegacyCheckpoints(): void
    {
        $directory = $this->restoreDirectory();
        if ($directory === '' || !is_dir($directory)) {
            return;
        }
        foreach (glob($directory . '/restore-*', GLOB_NOSORT) ?: [] as $entry) {
            if (is_link($entry)) {
                continue;
            }
            $id = basename($entry);
            if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)) {
                $this->readRestoreJob($id);
            }
        }
    }

    private function readRestoreJob(string $restoreId): array
    {
        $path = $this->restoreJobPath($restoreId);
        if ($path !== '' && is_file($path) && is_readable($path)) {
            $original = file_get_contents($path);
            $raw = $original;
            $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArrayRaw($raw, 0) : null;
            if (is_array($decoded) && ($decoded['restore_id'] ?? '') === $restoreId
                && $this->jobChecksumValid($decoded)) {
                if ($this->durableJobs->repairUnsignedCopy('restore_point', $restoreId, 'restore_id', $decoded)) {
                    (new \ShieldX\Security\AuditLogger($this->storage))->info('maintenance.job_resigned', ['job_id' => $restoreId, 'source' => 'durable']);
                }
                return $decoded;
            }
            (new \ShieldX\Security\AuditLogger($this->storage))->warning('restore.job_unsigned', ['job_id' => $restoreId]);
        }

        $durable = $this->durableJobs->read('restore_point', $restoreId);
        if (!is_array($durable)) {
            return [];
        }
        if (($durable['restore_id'] ?? '') !== $restoreId || !$this->jobChecksumValid($durable)) {
            (new \ShieldX\Security\AuditLogger($this->storage))->warning('restore.job_unsigned', ['job_id' => $restoreId, 'source' => 'durable']);
            return [];
        }
        // Migrate each active checkpoint on first access. A worker must use only
        // the independently verified database copy when rebuilding the file.
        if (isset($decoded) && is_array($decoded) && !array_key_exists('job_checksum', $decoded)) {
            if (!$this->durableJobs->rebuildUnsignedFile($path, $original, function () use ($restoreId, $durable): bool {
                return $this->writeRestoreJob($restoreId, $durable);
            })) {
                return [];
            }
            (new \ShieldX\Security\AuditLogger($this->storage))->info('maintenance.job_resigned', ['job_id' => $restoreId]);
        }
        return $durable;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeRestoreJob(string $restoreId, array $job): bool
    {
        $path = $this->restoreJobPath($restoreId, true);
        if ($path === '') {
            return false;
        }

        $job['job_checksum'] = $this->jobChecksum($job);
        $json = wp_json_encode($job, JSON_UNESCAPED_SLASHES);
        if (is_string($json) && $this->writeJsonFile($path, $json . "\n")) {
            // Large progressive manifests must stay in private file storage.
            // Duplicating them into wp_options makes persistent object caches
            // allocate the entire job repeatedly on every batch request.
            $this->durableJobs->delete('restore_point', $restoreId);

            return true;
        }

        // New jobs never fall back to a WordPress-option payload. A private
        // storage failure is surfaced to the resumable worker so it can pause
        // safely instead of hitting a hidden option-size ceiling.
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
        return function_exists('wp_salt') ? (string) wp_salt('auth') : 'shieldx-restore-point-job';
    }

    private function removeRestoreJob(string $restoreId, array $job = []): void
    {
        $this->durableJobs->delete('restore_point', $restoreId);
        $baseIndexPath = (string) ($job['base_file_index_path'] ?? '');
        if ($baseIndexPath !== '' && is_dir($baseIndexPath)) {
            $restoreRoot = realpath($this->restoreDirectory() . '/' . $restoreId);
            $baseIndexReal = realpath($baseIndexPath);
            if (is_string($restoreRoot) && is_string($baseIndexReal) && self::pathEqualsOrInside($baseIndexReal, $restoreRoot)) {
                $this->removePath($baseIndexReal);
            }
        }
        $queuePath = $this->pendingQueuePath($restoreId);
        if ($queuePath !== '' && is_file($queuePath)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes private traversal queue after a restore point is complete.
            unlink($queuePath);
        }
        $path = $this->restoreJobPath($restoreId);
        if ($path !== '' && is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes private progressive restore-point job state after completion.
            unlink($path);
        }
    }

    private function restoreJobPath(string $restoreId, bool $forWrite = false): string
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId)) {
            return '';
        }

        return $this->storage->sensitiveFile($this->restoreDirectory() . '/' . $restoreId . '/job.json', $forWrite);
    }

    private function writeJsonFile(string $path, string $json): bool
    {
        $directory = dirname($path);
        $this->ensureDirectory($directory);

        $temporary = FileStorage::temporaryFile($directory, 'shieldx-restore-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Private restore-point metadata under SHIELD-X storage.
        if (file_put_contents($temporary, $json, LOCK_EX) === false) {
            $this->removeTemporaryFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private backup metadata.
        chmod($temporary, 0600);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replacement avoids partial restore-point metadata.
        if (!rename($temporary, $path)) {
            $this->removeTemporaryFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep final restore-point metadata private where modes are honored.
        chmod($path, 0600);

        return true;
    }

    private function removeTemporaryFile(string $path): void
    {
        if (is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove failed private restore-point temp file.
            unlink($path);
        }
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

    /**
     * @return array{hash:string,contents:string}
     */
    private function readSnapshotPreview(string $path): array
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streams a private restore-point snapshot for bounded preview without loading large files.
        $handle = fopen($path, 'rb');
        if (!is_resource($handle)) {
            return [
                'hash' => '',
                'contents' => '',
            ];
        }

        $contents = '';

        try {
            while (!feof($handle)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Streams a private restore-point snapshot in small chunks for bounded preview.
                $chunk = fread($handle, 8192);
                if (!is_string($chunk) || $chunk === '') {
                    break;
                }

                $remaining = self::PREVIEW_MAX_BYTES - strlen($contents);
                if ($remaining > 0) {
                    $contents .= substr($chunk, 0, $remaining);
                } else {
                    break;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the private restore-point snapshot preview stream opened above.
            fclose($handle);
        }

        return [
            'hash' => '',
            'contents' => $contents,
        ];
    }

    private function newRestoreId(): string
    {
        return 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    }

    private function sanitizeReason(string $reason): string
    {
        $reason = trim($reason);
        if ($reason === '') {
            return 'manual';
        }

        $reason = preg_replace('/[^A-Za-z0-9 .:_-]+/', '-', $reason);

        return is_string($reason) ? substr($reason, 0, 120) : 'manual';
    }

    /**
     * @param array<int,mixed> $warnings
     * @return array<int,string>
     */
    private function sanitizeDatabaseWarningDetails(array $warnings): array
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

    private function normalizePath(string $path): string
    {
        $path = str_replace('\\', '/', trim($path));
        if ($path === '') {
            return '';
        }

        if (!$this->isAbsolute($path)) {
            $path = $this->rootPath() . '/' . ltrim($path, '/');
        }

        $real = realpath($path);
        if ($real !== false) {
            $path = $real;
        }

        $path = str_replace('\\', '/', $path);
        $root = $this->rootPath();

        return self::pathEqualsOrInside($path, $root) ? $path : '';
    }

    private function absolutePath(string $relative): string
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');
        if ($relative === '' || strpos($relative, '..') !== false) {
            return '';
        }

        return $this->rootPath() . '/' . $relative;
    }

    private function safeBackupPath(string $backupPath, string $filesRoot): string
    {
        if ($backupPath === '' || $filesRoot === '') {
            return '';
        }

        $filesRootReal = realpath($filesRoot);
        $candidate = $this->isAbsolutePath($backupPath) ? $backupPath : rtrim($filesRoot, '/\\') . '/' . ltrim($backupPath, '/\\');
        $candidate = $this->storage->importedFile($candidate);
        $backupReal = $candidate !== '' ? realpath($candidate) : false;
        if (!is_string($filesRootReal) || !is_string($backupReal) || !is_file($backupReal)) {
            return '';
        }

        $filesRootReal = rtrim(str_replace('\\', '/', $filesRootReal), '/');
        $backupReal = str_replace('\\', '/', $backupReal);

        return ($backupReal === $filesRootReal || strpos($backupReal, $filesRootReal . '/') === 0) ? $backupReal : '';
    }

    private function snapshotRelativePath(string $relative): string
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');
        if ($relative === '' || strpos($relative, "\0") !== false || strpos($relative, '../') !== false || strpos($relative, '/..') !== false) {
            return '';
        }

        return $relative . self::SNAPSHOT_SUFFIX;
    }

    private function safeSnapshotSourcePath(string $path): string
    {
        $path = str_replace('\\', '/', $path);
        $root = realpath($this->rootPath());
        $real = realpath($path);
        if (
            !is_string($root)
            || !is_string($real)
            || $root === ''
            || $real === ''
            || is_link($path)
            || !$this->pathHasNoSymlinks($path)
            || !is_file($real)
            || !self::pathEqualsOrInside($real, $root)
            || $this->isInsideStorage($real)
        ) {
            return '';
        }

        return $path;
    }

    private function safeSnapshotDestination(string $path, string $filesDirectory): bool
    {
        $filesRoot = realpath($filesDirectory);
        $parent = realpath(dirname($path));

        return is_string($filesRoot)
            && is_string($parent)
            && $filesRoot !== ''
            && $parent !== ''
            && !is_link($path)
            && self::pathEqualsOrInside($parent, $filesRoot);
    }

    private function pathHasNoSymlinks(string $path): bool
    {
        $root = rtrim(str_replace('\\', '/', $this->rootPath()), '/');
        $path = str_replace('\\', '/', $path);
        if (!self::pathEqualsOrInside($path, $root)) {
            return false;
        }

        $relative = ltrim(substr($path, strlen($root)), '/');
        $candidate = $root;
        foreach (explode('/', $relative) as $segment) {
            if ($segment === '') {
                continue;
            }

            $candidate .= '/' . $segment;
            if (is_link($candidate)) {
                return false;
            }
        }

        return true;
    }

    private function copySnapshotFile(string $source, string $destination): bool
    {
        $result = $this->filesystem->copy($source, $destination, 0600);
        if (!empty($result['ok'])) {
            return true;
        }

        // Private restore-point storage remains usable for cron and recovery on
        // hosts where WordPress cannot initialize its filesystem API.
        return (string) ($result['code'] ?? '') === 'filesystem_unavailable' && copy($source, $destination);
    }

    private function isAbsolutePath(string $path): bool
    {
        return preg_match('#^(?:[A-Za-z]:[\\\\/]|[\\\\/]{2}|/)#', $path) === 1;
    }

    /**
     * @param array<string,mixed> $manifest
     */
    private function manifestHmacValid(array $manifest): bool
    {
        $hmac = (string) ($manifest['manifest_hmac'] ?? '');

        return $hmac !== '' && hash_equals($hmac, $this->manifestHmac($manifest));
    }

    /**
     * @param array<string,mixed> $manifest
     */
    private function manifestHmac(array $manifest): string
    {
        $context = hash_init('sha256', HASH_HMAC, $this->manifestHmacKey());
        if (!$this->hashCanonicalJson($context, $manifest, true)) {
            return hash_hmac('sha256', '', $this->manifestHmacKey());
        }

        return hash_final($context);
    }

    /**
     * Stream the same canonical JSON produced by the legacy recursive-copy
     * implementation into the HMAC context. Large restore manifests otherwise
     * require the decoded manifest, a second canonicalized copy, and the full
     * encoded JSON payload to coexist in memory.
     *
     * @param resource|\HashContext $context
     * @param mixed $value
     */
    private function hashCanonicalJson($context, $value, bool $excludeManifestHmac = false): bool
    {
        if (!is_array($value)) {
            $encoded = wp_json_encode($value, JSON_UNESCAPED_SLASHES);

            return is_string($encoded) && hash_update($context, $encoded);
        }

        $keys = array_keys($value);
        if ($excludeManifestHmac) {
            $keys = array_values(array_filter($keys, static function ($key): bool {
                return $key !== 'manifest_hmac';
            }));
        }
        $isList = empty($keys) || $keys === range(0, count($keys) - 1);
        if ($isList) {
            if (!hash_update($context, '[')) {
                return false;
            }

            foreach ($keys as $index => $key) {
                if ($index > 0 && !hash_update($context, ',')) {
                    return false;
                }
                if (!$this->hashCanonicalJson($context, $value[$key])) {
                    return false;
                }
            }

            return hash_update($context, ']');
        }

        sort($keys);
        if (!hash_update($context, '{')) {
            return false;
        }
        foreach ($keys as $index => $key) {
            $encodedKey = wp_json_encode((string) $key, JSON_UNESCAPED_SLASHES);
            if (!is_string($encodedKey)
                || ($index > 0 && !hash_update($context, ','))
                || !hash_update($context, $encodedKey . ':')
                || !$this->hashCanonicalJson($context, $value[$key])
            ) {
                return false;
            }
        }

        return hash_update($context, '}');
    }

    private function manifestHmacKey(): string
    {
        if (function_exists('wp_salt')) {
            return wp_salt('secure_auth');
        }

        return 'shield-x-restore-point|' . $this->rootPath() . '|' . $this->storage->baseDir();
    }

    private function relativePath(string $path): string
    {
        $path = str_replace('\\', '/', $path);
        $root = rtrim($this->rootPath(), '/') . '/';
        if (strpos($path, $root) !== 0) {
            return '';
        }

        return ltrim(substr($path, strlen($root)), '/');
    }

    private function fileModifiedAt(string $path): string
    {
        $modified = is_file($path) ? filemtime($path) : false;

        return is_int($modified) && $modified > 0 ? gmdate('Y-m-d H:i:s', $modified) : '';
    }

    private function isInsideStorage(string $path): bool
    {
        $path = str_replace('\\', '/', $path);
        $storage = str_replace('\\', '/', $this->storage->baseDir());

        return self::pathEqualsOrInside($path, $storage);
    }

    private static function pathEqualsOrInside(string $path, string $root): bool
    {
        $path = rtrim(str_replace('\\', '/', $path), '/');
        $root = rtrim(str_replace('\\', '/', $root), '/');

        return $root !== '' && ($path === $root || strpos($path, $root . '/') === 0);
    }

    private function isAbsolute(string $path): bool
    {
        return preg_match('/^[A-Za-z]:\//', $path) === 1 || strpos($path, '/') === 0;
    }

    private function rootPath(): string
    {
        $root = $this->rootDir !== '' ? $this->rootDir : WordPressPaths::root();
        $root = $root !== '' ? $root : getcwd();
        $root = str_replace('\\', '/', (string) $root);

        return rtrim($root, '/');
    }

    private function contentPath(): string
    {
        $storage = $this->normalizeDirectory($this->storage->baseDir());
        $uploads = $storage !== '' ? $this->normalizeDirectory(dirname($storage)) : '';
        if ($uploads !== '' && basename($storage) === '.shield-x' && basename($uploads) === 'uploads') {
            $content = $this->normalizeDirectory(dirname($uploads));
            $root = $this->rootPath();
            if ($root === '' || self::pathEqualsOrInside($content, $root)) {
                return $content;
            }
        }

        $content = $this->definedDirectory('SHIELDX_CONTENT_DIR');
        if ($content !== '') {
            return $content;
        }

        return WordPressPaths::contentDir();
    }

    private function definedDirectory(string $constant): string
    {
        if (!defined($constant)) {
            return '';
        }

        $value = constant($constant);

        return is_string($value) ? $this->normalizeDirectory($value) : '';
    }

    private function normalizeDirectory(string $path): string
    {
        $path = trim(str_replace('\\', '/', $path));
        if ($path === '') {
            return '';
        }

        $real = realpath($path);
        if (is_string($real) && $real !== '') {
            $path = str_replace('\\', '/', $real);
        }

        return rtrim($path, '/');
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

    private function copyWithTemporaryWrite(string $source, string $target): bool
    {
        $parent = dirname($target);

        if (!is_file($source) || !is_readable($source)) {
            return false;
        }

        if (!$this->restoreParentPathAllowed($parent) || !is_writable($parent)) {
            return false;
        }

        if (is_link($target)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Replace a live restore-target symlink itself; never follow it outside the WordPress root.
            if (!unlink($target)) {
                return false;
            }
        } elseif (file_exists($target) && !is_file($target)) {
            return false;
        } elseif (is_file($target) && !is_writable($target)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_tempnam -- Restore writes use same-directory temp files so rename publishes a complete file.
        $temporary = tempnam($parent, 'shieldx-restore-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        if (!copy($source, $temporary)) {
            $this->removeTemporaryRestoreFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish keeps restored PHP files from being half-written.
        if (!rename($temporary, $target)) {
            $this->removeTemporaryRestoreFile($temporary);
            return false;
        }

        return true;
    }

    private function deleteWithTemporaryWrite(string $target): bool
    {
        $parent = dirname($target);

        if (!$this->restoreParentPathAllowed($parent)) {
            return false;
        }

        if (is_link($target)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Delete the restore-target symlink itself; never follow it.
            return unlink($target);
        }

        if (!is_file($target) || !is_writable($target)) {
            return false;
        }

        if (!is_writable($parent)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Applies a signed restore-point deletion to a verified in-root target.
        return unlink($target);
    }

    private function restoreParentPathAllowed(string $parent): bool
    {
        if (!is_dir($parent)) {
            return false;
        }

        $root = realpath($this->rootPath());
        $parentReal = realpath($parent);
        if (!is_string($root) || !is_string($parentReal) || $root === '' || $parentReal === '') {
            return false;
        }

        $root = rtrim(str_replace('\\', '/', $root), '/');
        $parentReal = rtrim(str_replace('\\', '/', $parentReal), '/');

        return self::pathEqualsOrInside($parentReal, $root) && $this->pathHasNoSymlinks($parentReal);
    }

    private function removeTemporaryRestoreFile(string $path): void
    {
        if (is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes failed same-directory restore temp file.
            unlink($path);
        }
    }

    private function isProtectedRestorePath(string $relative): bool
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');
        if ($relative === '') {
            return false;
        }

        if ($this->isProtectedRecoveryRuntimePath($relative)) {
            return true;
        }

        $protectedRoots = ['wp-content/plugins/xerotact-shield-x-security'];
        if (defined('SHIELDX_PLUGIN_DIR')) {
            $pluginRelative = $this->relativePath((string) SHIELDX_PLUGIN_DIR);
            if ($pluginRelative !== '') {
                $protectedRoots[] = $pluginRelative;
            }
        }

        foreach (array_unique($protectedRoots) as $root) {
            $root = trim(str_replace('\\', '/', $root), '/');
            if ($root !== '' && ($relative === $root || strpos($relative, $root . '/') === 0)) {
                return true;
            }
        }

        return false;
    }

    private function isProtectedRecoveryRuntimePath(string $relative): bool
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');

        return in_array($relative, [
            'wp-content/shieldx-recovery-gateway.php',
            'wp-content/mu-plugins/shieldx-restore-health.php',
        ], true);
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            unlink($path);
            return;
        }

        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $this->removePath($path . DIRECTORY_SEPARATOR . $item);
        }

        rmdir($path);
    }

    private function isResumableStorageError(\Throwable $error): bool
    {
        $message = strtolower($error->getMessage());

        return strpos($message, 'persist') !== false
            || strpos($message, 'write') !== false
            || strpos($message, 'storage') !== false
            || strpos($message, 'disk') !== false
            || strpos($message, 'queue') !== false;
    }

    private function safeProgressMessage(string $message): string
    {
        $message = trim((string) (preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message) ?: ''));

        return substr($message, 0, 500);
    }
}
