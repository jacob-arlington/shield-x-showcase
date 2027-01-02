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
use ShieldX\Support\SiteIdentity;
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
    public const CLEANUP_ISSUE_OPTION = 'shieldx_restore_point_cleanup_issue';
    private const PREVIEW_MAX_BYTES = 262144;
    private const ROOT_CHANGED_ERROR = 'The WordPress folder changed while the restore point was being created. Start a new restore point.';
    private const SKIPPED_LINKS_LISTED = 50;
    /** File names listed for each note. The count is always complete. */
    private const FILE_NOTES_LISTED = 20;
    /** More files that cannot be copied mean a problem with the storage, not with a file. */
    private const COPY_FAILURES_MAX = 20;
    /** A file that keeps changing is copied again a few times, but not for long. */
    private const CHANGED_FILE_TRIES = 3;
    private const CHANGED_FILE_SECONDS = 10;
    /** Room for the prefix that private files get in some storage folders. File systems allow 255 bytes. */
    private const SNAPSHOT_NAME_BYTES = 222;
    /** Exception codes. The message names the file and is shown to the administrator. */
    private const CAPTURE_FAILED = 134501;
    private const CAPTURE_PAUSED = 134502;
    private const CAPTURE_NO_SPACE = 134503;
    /** A default point without all site files: the fixed critical paths, or a configured list of paths. */
    public const IMPORTANT_FILES = 'important_files';
    /** Never fill the disk completely. The site and the database need room too. */
    private const SPACE_RESERVE_BYTES = 134217728;
    /** Small points made before updates and setting changes have their own limit. */
    public const CHANGE_POINTS_KEPT = 20;
    /** Marks a stored path that is not UTF-8. A real path can never contain a zero byte. */
    private const ENCODED_PATH = "\0b64:";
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
    /** With Drive-only storage, this folder keeps the file list of the newest uploaded point, without file copies. */
    private const DRIVE_BASELINE_DIRECTORY = '.drive-baseline';
    /** Every upload checks each point below it, and one lost Drive file breaks all points above it. */
    private const DRIVE_CHAIN_POINTS = 30;
    private const BASE_INDEX_BUCKETS = 256;
    private const BASE_INDEX_CHUNK_ENTRIES = 500;
    private const BASE_INDEX_CHUNK_BYTES = 524288;
    private const BASE_INDEX_SOURCE_MAX_BYTES = 8388608;
    private const BASE_INDEX_LINE_MAX_BYTES = 65536;
    private const BASE_INDEX_MAX_LOOKUP_PARTS = 64;
    private const BASE_INDEX_MAX_LOOKUP_BYTES = 16777216;
    private const RESTORE_CHAIN_INDEX_BUCKETS = 256;
    private const RESTORE_CHAIN_OPEN_FILES = 16;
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

    /** @var array<string,true> Update captures of points that this request deleted. */
    private $retiredCaptures = [];

    /** @var string */
    private $networkStoragePattern = '';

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

    /** Verify the identity and site signature of a bounded, staged restore-point manifest. */
    public function verifyDownloadedManifest(array $manifest, string $restoreId): bool
    {
        return ($manifest['restore_id'] ?? '') === $restoreId
            && in_array($manifest['format'] ?? '', ['shieldx-restore-point-v1', 'shieldx-restore-point-v2'], true)
            && $this->manifestHmacValid($manifest);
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
        if (!is_array($manifest) || !$this->verifyDownloadedManifest($manifest, $restoreId)) {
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
        $this->storage->ensure();
        \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir());
        return $this->createScopedRestorePoint($mode, $userId, $beforeComponents, $eventPolicy);
    }

    /** @return array<int,string> */
    private static function hardeningFileComponents(): array
    {
        return array_map(static function (string $name): string {
            return 'file.' . $name;
        }, array_merge(['config', 'root'], \ShieldX\Security\Hardening::dataDirectoryNames()));
    }

    /** @param array<string,array<mixed>> $beforeComponents @return array<string,mixed> */
    public function createRuntimeScopedRestorePoint(string $mode, int $userId, array $beforeComponents, array $rateScope = [], array $activationScope = [], string $reservedId = ''): array
    {
        $optionComponent = 'option.' . ScopedChangeBackup::optionName($mode);
        $allowed = [$optionComponent];
        if (self::optionSetScopeKey($mode) !== '') {
            $allowed = self::hardeningFileComponents();
            if ($mode === self::SETUP_PROFILE) {
                $allowed[] = LockdownChangeBackup::COMPONENT;
            }
            foreach (self::optionSetNames($mode) as $name) {
                $allowed[] = 'option.' . $name;
            }
        } elseif ($mode === self::HARDENING_FILES) {
            $allowed = array_merge($allowed, [ScopedChangeBackup::RATE_COMPONENT], self::hardeningFileComponents());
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
        $this->storage->ensure();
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
        $created = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $restoreId = $reservedId !== '' ? $reservedId : $this->newRestoreId($created);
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
            'created_at' => $created->format('c'),
            'created_us' => $created->format('Uu'),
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
        SetupScopeJournal::fromWordPress()->publishPreparedProjection($id, $copy['scope_receipt']);
        if (!@rename($pointPath . '/.pre-write-remote/manifest.json', $this->storage->restoreManifest($pointPath, true))) {
            throw new \RuntimeException('The verified targeted backup could not be made available locally.');
        }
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
        if (in_array($mode, [self::PACKAGE_UPDATE, self::TRANSLATION_UPDATE], true)) {
            $sealed = $this->completedSetupManifest($id);
            if (($sealed['setup_mode'] ?? '') === $mode && isset($sealed['scope_receipt'])
                && (isset($sealed['scope_package_update']['archive']) || !isset($sealed['scope_package_update']['stream']))) {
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
            // A local baseline that never reached Drive is sent before this point.
            return BackupStorageManager::fromWordPress()->handleRestorePointCreated($state, true);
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
        $this->removeFailedRestorePoints();
        // Keep the chosen baseline protected until the initial signed job is visible to cleanup.
        $result = $this->withRestoreInventoryLock(LOCK_SH, function () use ($reason, $paths, $userId, $includeDatabase, $forceFullSiteSnapshot, $updateFileScope): array {
            return $this->initializeProgressiveCreate($reason, $paths, $userId, $includeDatabase, $forceFullSiteSnapshot, $updateFileScope);
        });
        return $result + ['status' => 'failed', 'restore_id' => ''];
    }

    private function initializeProgressiveCreate(string $reason, array $paths, int $userId, bool $includeDatabase, bool $forceFullSiteSnapshot, bool $updateFileScope): array
    {
        $created = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $restoreId = $this->newRestoreId($created);
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        $filesDirectory = $directory . '/files';

        $includeDatabase = $includeDatabase && $this->settings->includeDatabase();
        $selectedPaths = $this->expandBackupTargets($paths, $forceFullSiteSnapshot);
        // Only reuse a baseline captured from the same roots with the same configuration opt-in.
        $scope = $this->captureScopeHash($selectedPaths, $forceFullSiteSnapshot);
        $root = $this->normalizePath($this->rootPath());
        $baseManifest = empty($paths) && !$forceFullSiteSnapshot ? $this->latestBaseManifest($scope) : null;
        if (is_array($baseManifest) && !empty($baseManifest['_baseline_too_large'])) {
            return ['ok' => false, 'status' => 'failed', 'restore_id' => '', 'message' => 'The previous restore point has an oversized legacy index manifest. Review or replace that baseline before retrying.'];
        }
        $driveBaseline = empty($paths) && !$forceFullSiteSnapshot ? $this->newestDriveBaseline($scope) : null;
        if ($driveBaseline !== null && strcmp((string) ($driveBaseline['created_us'] ?? ''), (string) ($baseManifest['created_us'] ?? '')) > 0) {
            $baseManifest = $driveBaseline;
        } else {
            $driveBaseline = null;
        }
        $baseFileIndex = [];
        $baseFileIndexParts = [];
        $baseFileIndexPath = '';
        $siteProof = BackupStorageManager::siteProof($this->storage);
        if (is_array($baseManifest) && BackupStorageSettings::fromWordPress()->usesGoogle()) {
            $remote = BackupStorageManager::fromWordPress();
            // This site is a copy, was moved, or has a new address. The site that made the old points can delete them in Drive.
            if ($remote->needsPointOfAnotherSite($baseManifest)) {
                $baseManifest = null;
            }
        }
        if (is_array($baseManifest) && isset($remote)) {
            $baseId = (string) ($baseManifest['restore_id'] ?? '');
            if (!($reason === 'scheduled_restore_point' || $driveBaseline !== null ? $remote->scheduledBaseAvailable($baseId) : $remote->newPointCanUseBase($baseId))) {
                // Start a fresh chain without changing the selected backup paths.
                $baseManifest = null;
            }
        }
        if (is_array($baseManifest) && $this->retentionNeedsNewChain($baseManifest)) {
            // Points that build on each other can only expire together.
            $baseManifest = null;
        }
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
        $coversRoot = empty($paths) && $root !== '' && in_array($root, array_map([$this, 'normalizePath'], $selectedPaths), true);
        // A site keeps some of its folders elsewhere. Without them the copy is useful, but it is not the full site.
        $outside = $coversRoot && WordPressPaths::canonicalPath($root) === WordPressPaths::canonicalPath(WordPressPaths::siteRoot())
            ? self::foldersOutsideSite() : [];
        $manifest = [
            'restore_id' => $restoreId,
            // Every newly created restore point uses the v2 manifest contract.
            // Small collections may remain inline, while larger collections
            // are moved to authenticated JSONL parts during the worker.
            'format' => 'shieldx-restore-point-v2',
            'created_at' => $created->format('c'),
            'created_us' => $created->format('Uu'),
            'created_by' => $userId,
            'reason' => $this->sanitizeReason($reason),
            'site_url' => function_exists('site_url') ? site_url() : '',
            'root' => $this->rootPath(),
            // Every batch compares its own root with the one above.
            'root_checked' => true,
            'include_database' => $includeDatabase,
            'database_backup' => null,
            'snapshot_scope' => !empty($paths) ? 'selected_paths' : ($coversRoot && $outside === [] ? 'full_site' : self::IMPORTANT_FILES),
            'folders_outside' => $outside,
            'site_proof' => $siteProof,
            // Such a point is never replaced by one that has only a part of the site folder.
            'whole_folder' => !$updateFileScope && $root !== '' && in_array($root, array_map([$this, 'normalizePath'], $selectedPaths), true),
            'snapshot_mode' => $incremental ? 'incremental' : 'full',
            'file_export_mode' => $updateFileScope ? self::UPDATE_FILES_EXPORT : ($forceFullSiteSnapshot ? 'full_root_policy' : 'policy'),
            'full_root_export' => $forceFullSiteSnapshot,
            'capture_scope_sha256' => $scope,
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

        if ($userId > 0 && empty($paths) && !$updateFileScope) {
            // The signed manifest carries the original choice across admin requests.
            $manifest['manual_drive_destination'] = ScheduledTransferQueue::captureDestination();
        }

        // Creating a browser-visible job must not wait for a potentially slow
        // database connection or table discovery. The first progressive batch
        // initializes the database export after this durable job state has
        // already been returned to the administrator.
        $phase = $prepareBaseline ? 'base_index_prepare' : ($includeDatabase ? 'database_prepare' : $this->filesPhase($manifest));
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
            'selected_paths' => array_map([self::class, 'encodePath'], $selectedPaths),
            'pending_paths' => array_map([self::class, 'encodePath'], array_reverse($selectedPaths)),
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
            'verify_base' => $incremental ? ['id' => $manifest['base_restore_id']] : [],
            'incremental' => $incremental,
            'database_backup_id' => $dbBackupId,
            'database_progress' => $dbProgress,
            'files_seen' => 0,
            'directories_seen' => 0,
            'batches' => 0,
            'manifest' => $manifest,
        ];

        try {
            ExperimentalBackupCatalog::register($this->storage, 'restore', $restoreId);
        } catch (\Throwable $error) {
            return ['ok' => false, 'status' => 'failed', 'restore_id' => '', 'message' => 'The v3 backup catalog is unavailable; no restore point was started.'];
        }
        if (!$this->publishInitialRestoreJob($restoreId, $job)) {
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

    /** Check parent snapshots in resumable pages before using their file index. */
    private function verifyBaselineBatch(array &$job, float $deadline, int $limit): bool
    {
        $state = $job['verify_base'];
        $id = $state['id'];
        $checked = 0;
        do {
            $directory = $this->restoreDirectory() . '/' . $id;
            $base = $this->manifestById($id, 'local');
            if (!$base && !is_dir($directory) && !isset($state['seen'][$id]) && self::driveOnly()
                && ($id !== $job['manifest']['base_restore_id'] || $this->driveBaseline($id) !== null)
                && BackupStorageManager::fromWordPress()->driveBaselineIntact($id)) {
                unset($job['verify_base']);
                return true;
            }
            if (!$base || !empty($base['truncated']) || isset($state['seen'][$id])
                || self::effectiveScope($base) !== self::effectiveScope($job['manifest'])
                || (empty($state['cursor']) && $this->restoreRootError([$base]) !== '')) {
                break;
            }
            do {
                $page = $this->verifySnapshotPage($base, $directory, $state['cursor'] ?? []);
                if (!$page) {
                    break 2;
                }
                $state['cursor'] = $page['cursor'];
                $checked += count($page['entries']);
                if ($page['done']) {
                    if (($base['snapshot_mode'] ?? 'full') !== 'incremental') {
                        unset($job['verify_base']);
                        return true;
                    }
                    $state['seen'][$id] = true;
                    $state['id'] = $id = (string) ($base['base_restore_id'] ?? '');
                    $state['cursor'] = [];
                    break;
                }
            } while ($checked < $limit && microtime(true) < $deadline);
            if ($checked >= $limit || microtime(true) >= $deadline) {
                $job['verify_base'] = $state;
                return false;
            }
        } while ($id !== '');

        // Keep the original paths and file policy. Only discard the dependency.
        unset($job['verify_base']);
        $job['manifest']['snapshot_mode'] = 'full';
        $job['manifest']['base_restore_id'] = '';
        $job['incremental'] = false;
        $job['deleted_done'] = true;
        $job['base_file_index'] = $job['base_file_keys'] = $job['base_file_index_parts'] = [];
        $job['base_file_index_count'] = 0;
        $job['phase'] = !empty($job['manifest']['include_database']) ? 'database_prepare' : $this->filesPhase($job['manifest']);
        return true;
    }

    /**
     * @return array<string,mixed>
     */
    public function runProgressiveCreateBatch(string $restoreId, int $batchFiles = 2500, int $maxSeconds = 8): array
    {
        try { ExperimentalBackupCatalog::requireRegistered($this->storage, 'restore', $restoreId); }
        catch (\Throwable $error) { return ['ok' => false, 'status' => 'failed', 'restore_id' => $restoreId, 'message' => 'The restore point job is not registered in the v3 catalog.']; }
        $lock = $this->databaseBackups->openCaptureLock($restoreId);
        if ($lock === false) {
            return ['ok' => false, 'status' => 'failed', 'restore_id' => $restoreId, 'message' => 'Could not lock the restore point job.'];
        }
        if ($lock === null) {
            // Another request is still working on this restore point. Report it, never run the same step twice.
            $job = $this->readRestoreJob($restoreId);
            $state = $this->publicProgressiveCreateState($job + ['restore_id' => $restoreId]);
            return $job === [] ? ['percent' => 99] + $state : $state;
        }
        $finished = false;
        try {
            $job = $this->readRestoreJob($restoreId);
            if ($job === []) {
                $finished = true;
                // The last answer can be lost after the manifest is complete and the job is removed.
                return !is_file($this->restoreJobPath($restoreId)) && $this->completedLocalManifest($restoreId) !== []
                    ? $this->recoverCompletedProgressiveCreate($restoreId)
                    : ['ok' => false, 'status' => 'failed', 'restore_id' => $restoreId, 'message' => 'Restore point job was not found.'];
            }
            $state = $this->runProgressiveCreateBatchFromState($restoreId, $job, $batchFiles, $maxSeconds);
            $finished = ($state['status'] ?? '') === 'completed';
            return $state;
        } finally {
            $this->databaseBackups->closeCaptureLock($lock, $restoreId, $finished);
        }
    }

    private function runProgressiveCreateBatchFromState(string $restoreId, array $job, int $batchFiles, int $maxSeconds): array
    {
        if ((string) ($job['status'] ?? '') !== 'running') {
            return $this->publicProgressiveCreateState($job);
        }

        $started = microtime(true);
        $batchFiles = max(10, min(2500, $batchFiles));
        $maxSeconds = max(2, min(20, $maxSeconds));
        $restoreId = (string) ($job['restore_id'] ?? $restoreId);
        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        $manifest['limits'] = ['max_files' => 0, 'max_bytes' => 0];
        $beforeFiles = null;
        error_clear_last();

        try {
            if ((string) ($manifest['root'] ?? '') !== '' && $this->comparableRoot((string) $manifest['root']) !== $this->comparableRoot($this->rootPath())) {
                throw new \RuntimeException(self::ROOT_CHANGED_ERROR);
            }
            if (!empty($job['verify_base'])) {
                if (!$this->verifyBaselineBatch($job, $started + $maxSeconds, $batchFiles)) {
                    $job['updated_at'] = gmdate('c');
                    if (!$this->writeRestoreJob($restoreId, $job)) {
                        throw new \RuntimeException('Could not checkpoint baseline verification.');
                    }
                    $this->checkpointResumableRestore($job);
                    return $this->publicProgressiveCreateState($job);
                }
                $manifest = $job['manifest'];
            }
            $existingDatabaseId = (string) ($job['database_backup_id'] ?? '');
            if ($existingDatabaseId !== '') {
                $this->retainDatabaseArchiveForRestorePoint($existingDatabaseId, $restoreId);
            }
            if (in_array((string) ($job['phase'] ?? ''), ['base_index_prepare', 'base_index_indexing'], true)) {
                if ((string) $job['phase'] === 'base_index_prepare') {
                    // One pass reads at most 100 records. Use the size and time of the whole batch.
                    $passes = max(1, intdiv($batchFiles, 100));
                    do {
                        $this->prepareBaseFileIndexBatch($job, $batchFiles, $maxSeconds, $started);
                    } while (--$passes > 0 && $job['phase'] === 'base_index_prepare' && (microtime(true) - $started) < $maxSeconds);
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

                $identity = $this->databaseBackups->siteArchiveIdentity((string) ($dbProgress['path'] ?? ''), $dbBackupId);
                if (!$identity) {
                    throw new \RuntimeException('Could not verify the completed database archive.');
                }
                $manifest['database_backup'] = $identity + [
                    'integrity_checked' => !empty($dbProgress['integrity_checked']),
                    'table_count' => (int) ($dbProgress['table_count'] ?? 0),
                    'rows_exported' => (int) ($dbProgress['rows_exported'] ?? 0),
                    'row_export_mode' => (string) ($dbProgress['row_export_mode'] ?? ''),
                    'created_at' => (string) ($job['created_at'] ?? ''),
                    'ok' => !empty($dbProgress['ok']) && (string) ($dbProgress['status'] ?? '') === 'completed',
                    'backup_id' => (string) ($dbProgress['backup_id'] ?? $dbBackupId),
                    'path' => (string) ($dbProgress['path'] ?? ''),
                    'message' => (string) ($dbProgress['message'] ?? ''),
                    'warning_count' => max(0, (int) ($dbProgress['warning_count'] ?? 0)),
                    'warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($dbProgress['warning_details'] ?? [])),
                    'restore_engines' => (array) ($dbProgress['restore_engines'] ?? []),
                ];
                $job['manifest'] = $manifest;
                $job['phase'] = $this->filesPhase($manifest);
            }

            if (in_array((string) ($job['phase'] ?? 'files'), ['space_check', 'space_discard'], true)) {
                $done = $job['phase'] === 'space_check'
                    ? $this->measureFullSiteBatch($job, $maxSeconds, $started)
                    : $this->discardCapturedFiles($restoreId, $started + $maxSeconds);
                if ($done) {
                    $job['phase'] = !empty($job['manifest']['include_database']) && empty($job['manifest']['database_backup'])
                        ? 'database_prepare' : 'files';
                }
                $manifest = $job['manifest'];
                if ($job['phase'] !== 'files') {
                    $job['updated_at'] = gmdate('c');
                    if (!$this->writeRestoreJob($restoreId, $job)) {
                        throw new \RuntimeException('Could not persist restore point progress.');
                    }
                    $this->checkpointResumableRestore($job);

                    return $this->publicProgressiveCreateState($job);
                }
            }

            $processedFiles = 0;
            $processedEntries = 0;
            // A stopped batch starts again from here. Its files are not in the saved manifest yet.
            $beforeFiles = $job;
            $pending = isset($job['pending_paths']) && is_array($job['pending_paths'])
                ? array_values(array_map([self::class, 'decodePath'], array_map('strval', $job['pending_paths']))) : [];
            $pendingExternal = !empty($job['pending_paths_external']);
            if ($pendingExternal && !$this->rewindPendingQueue($job)) {
                throw new \RuntimeException('Could not read the restore point traversal queue.');
            }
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
                    ? $this->readPendingQueueEntry($job)
                    : (string) array_pop($pending);
                if ($path === null) {
                    throw new \RuntimeException('Could not read the restore point traversal queue.');
                }
                $updateFileScope = ($manifest['file_export_mode'] ?? '') === self::UPDATE_FILES_EXPORT;
                if ($updateFileScope && (!$this->pathHasNoSymlinks($path) || $this->isInsideStorage($path))) {
                    throw new \RuntimeException('An installed update path is unsafe to back up.');
                }
                if (DIRECTORY_SEPARATOR === '/' && strpos($path, '\\') !== false && file_exists($path)) {
                    // Backups use this character between folders, so the name could be taken for another path.
                    if ($updateFileScope) {
                        throw new \RuntimeException('An installed update path has an unsupported name.');
                    }
                    $processedEntries++;
                    if (is_dir($path) || $this->fileTypes->backsUp($path)) {
                        self::noteFile($manifest, 'name', substr($path, strlen($this->rootPath()) + 1));
                    }
                    continue;
                }
                $absolute = $this->normalizePath($path);
                $processedEntries++;
                if ($updateFileScope && $absolute !== str_replace('\\', '/', $path)) {
                    throw new \RuntimeException('An installed update path changed while preparing the backup.');
                }
                if ($absolute === '') {
                    $this->noteSkippedLink($manifest, $path);
                    continue;
                }

                if (is_dir($absolute)) {
                    $job['directories_seen'] = (int) ($job['directories_seen'] ?? 0) + 1;
                    $children = $this->directoryChildren($absolute, $updateFileScope, $manifest);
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

            $job['pending_paths'] = $pendingExternal ? [] : array_map([self::class, 'encodePath'], $pending);
            $job['pending_paths_external'] = $pendingExternal;
            $job['manifest'] = $manifest;
            $beforeFiles = null;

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
            $job = $beforeFiles ?? $job;
            if ($this->useImportantFilesInstead($restoreId, $job, $error)) {
                return $this->publicProgressiveCreateState($job);
            }
            $explained = in_array($error->getCode(), [self::CAPTURE_FAILED, self::CAPTURE_PAUSED], true);
            $pause = $explained ? $error->getCode() === self::CAPTURE_PAUSED : $this->isResumableStorageError($error);
            $job['status'] = $pause ? 'paused' : 'failed';
            $job['paused_reason'] = $pause ? $this->safeProgressMessage($error->getMessage()) : '';
            $job['message'] = $explained ? $this->safeProgressMessage($error->getMessage()) : ($pause
                ? 'Restore point paused and can resume after storage becomes available.'
                : (in_array((string) ($job['phase'] ?? ''), ['base_index_prepare', 'base_index_indexing'], true)
                    || $error->getMessage() === self::ROOT_CHANGED_ERROR
                    || strpos($error->getMessage(), 'The incremental baseline index bucket exceeds') === 0
                    ? $this->safeProgressMessage($error->getMessage())
                    : 'Restore point failed during batch processing.'));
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
        $lock = $this->databaseBackups->openCaptureLock($restoreId);
        if ($lock === null) {
            // The worker that holds the job already continues it.
            return $this->publicProgressiveCreateState($this->readRestoreJob($restoreId) + ['restore_id' => $restoreId]);
        }
        try {
            return $this->resumeProgressiveCreateLocked($restoreId);
        } finally {
            if (is_resource($lock)) {
                $this->databaseBackups->closeCaptureLock($lock, $restoreId, false);
            }
        }
    }

    private function resumeProgressiveCreateLocked(string $restoreId): array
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
        if ((string) ($job['status'] ?? '') === 'paused' && !empty($job['pending_paths_external']) && !isset($job['pending_queue_size'])) {
            // Version 2.7.13 removed files from the disk queue before it saved them, so they would be missing without a warning.
            $job['status'] = 'failed';
            $job['message'] = __('An earlier version of SHIELD-X paused this restore point and lost some of its waiting files, so it cannot be completed. Start a new restore point.', 'xerotact-shield-x-security');
            $job['updated_at'] = gmdate('c');
            $this->writeRestoreJob($restoreId, $job);
            $this->resumableJobs->fail('restore_point', $restoreId, $job['message']);
        } elseif ((string) ($job['status'] ?? '') === 'paused') {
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

        $files = $this->newestManifestPaths($files);

        $limit = max(1, min(50, $limit));
        $items = [];
        for ($offset = 0; $offset < count($files) && count($items) < $limit;) {
            $batch = array_slice($files, $offset, $limit - count($items));
            $offset += count($batch);
            $items = array_merge($items, $this->summarizeManifests($batch));
        }
        return BackupStorageManager::fromWordPress()->mergeRestorePoints($items, $limit);
    }

    /**
     * Search retained backups without re-listing the directory on every page.
     * Skip large partial snapshots when their headers already identify the scope.
     *
     * @param bool $partial Also return points of the site without all its files.
     * @return \Generator<int,array<int,array<string,mixed>>>
     */
    public function fullSiteHistoryBatches(bool $partial = false): \Generator
    {
        $files = [];
        foreach (FileStorage::restoreManifests($this->restoreDirectory()) as $path) {
            $header = file_get_contents($path, false, null, 0, 1024);
            if (is_string($header) && preg_match('/^    "snapshot_scope": "([a-z0-9_]+)",$/m', $header, $match) && $match[1] !== 'full_site'
                && (!$partial || $match[1] !== self::IMPORTANT_FILES)) {
                continue;
            }
            $files[basename(dirname($path))] = $path;
        }
        $storage = BackupStorageManager::fromWordPress();
        $ids = $this->newestRestoreIds($files, $storage->catalogedRestorePointOrder());
        foreach (array_chunk($ids, 50) as $batch) {
            $selected = array_flip($batch);
            $paths = [];
            foreach ($batch as $id) {
                if (isset($files[$id])) {
                    $paths[] = $files[$id];
                }
            }
            $local = $this->summarizeManifests($paths);
            yield $storage->mergeRestorePoints($local, 50, $selected);
        }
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
        $ids = $this->newestRestoreIds($files, $storage->catalogedRestorePointOrder($pluginsOnly));
        $total = count($ids);
        $pages = max(1, (int) ceil($total / 8));
        $page = max(1, min($pages, $page));
        $selected = array_flip(array_slice($ids, ($page - 1) * 8, 8));
        $local = $this->summarizeManifests(array_intersect_key($files, $selected));
        return ['plugins_only' => $pluginsOnly, 'items' => $storage->mergeRestorePoints($local, 8, $selected), 'page' => $page, 'pages' => $pages, 'total' => $total];
    }

    /**
     * One point as the history shows it, without its file list or a download. Empty when it is unknown.
     *
     * @return array<string,mixed>
     */
    public function listedPoint(string $restoreId): array
    {
        if ($this->restorePointInfoFromDirectory($restoreId) === null) {
            return [];
        }
        $path = $this->storage->restoreManifest($this->restoreDirectory() . '/' . $restoreId);
        $local = $path !== '' && is_file($path) ? $this->summarizeManifests([$path]) : [];

        return BackupStorageManager::fromWordPress()->mergeRestorePoints($local, 1, [$restoreId => true])[0] ?? [];
    }

    /** Legacy manifests were written at finalization. A later rewrite delays eligibility. */
    public function localManifestCompletionTime(string $restoreId): string
    {
        if (($this->restorePointInfoFromDirectory($restoreId)['restore_id'] ?? '') !== $restoreId || $restoreId === '') {
            return '';
        }
        $file = $this->storage->restoreManifest($this->restoreDirectory() . '/' . $restoreId);
        return self::manifestModifiedTime($file);
    }

    private static function manifestModifiedTime(string $file): string
    {
        $modified = is_file($file) && !is_link($file) ? @filemtime($file) : false;
        return $modified === false ? '' : gmdate('c', $modified);
    }

    private function summarizeManifests(array $files): array
    {
        $items = [];
        $sizeDeadline = microtime(true) + 1.5;
        foreach ($files as $file) {
            $manifest = $this->readJson($file);
            if (empty($manifest)) {
                continue;
            }

            $completedAt = (string) ($manifest['completed_at'] ?? '');
            if ($completedAt === '') {
                $completedAt = self::manifestModifiedTime($file);
            }
            $items[] = [
                'package' => (string) ($manifest['scope_package_update']['package'] ?? ''),
                'restore_id' => (string) ($manifest['restore_id'] ?? basename(dirname($file))),
                'created_at' => (string) ($manifest['created_at'] ?? ''),
                'created_us' => (string) ($manifest['created_us'] ?? ''),
                'completed_at' => $completedAt,
                'reason' => (string) ($manifest['reason'] ?? ''),
                'files_count' => (int) ($manifest['files_count'] ?? count((array) ($manifest['files'] ?? []))),
                'hashes_count' => (int) ($manifest['hashes_count'] ?? 0),
                'indexed_files_count' => (int) ($manifest['indexed_files_count'] ?? count((array) ($manifest['file_index'] ?? []))),
                'bytes_exported' => (int) ($manifest['bytes_exported'] ?? 0),
                'encrypted_bytes' => $this->encryptedBytes($manifest, $sizeDeadline),
                'snapshot_scope' => self::effectiveScope($manifest),
                'space_limited' => !empty($manifest['space_limited']),
                'folders_outside' => self::outsideFolders($manifest),
                'file_types' => self::savedFileTypes($manifest),
                'file_notes' => self::fileNotes($manifest),
                'scope_status' => (string) ($manifest['scope_status'] ?? ''),
                'manual_drive_destination' => (string) ($manifest['manual_drive_destination'] ?? ''),
                'snapshot_mode' => (string) ($manifest['snapshot_mode'] ?? 'full'),
                'file_export_mode' => (string) ($manifest['file_export_mode'] ?? 'policy'),
                'base_restore_id' => (string) ($manifest['base_restore_id'] ?? ''),
                'database_backup_id' => (string) ($manifest['database_backup']['backup_id'] ?? ''),
                'database_warning_count' => max(0, (int) ($manifest['database_backup']['warning_count'] ?? 0)),
                'database_warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($manifest['database_backup']['warning_details'] ?? [])),
                'database_restore_engines' => (array) ($manifest['database_backup']['restore_engines'] ?? []),
                'truncated' => !empty($manifest['truncated']),
                'skipped_links_count' => max(0, (int) ($manifest['skipped_links_count'] ?? 0)),
                'restored_at' => (string) ($manifest['restored_at'] ?? ''),
            ];
        }

        return $items;
    }

    /** Size of the separate encrypted copies of an update point. Null when it is not known yet. */
    private function encryptedBytes(array $manifest, float $deadline): ?int
    {
        $id = $manifest['scope_package_update']['stream']['job_id'] ?? '';

        return is_string($id) && $id !== '' ? NativePackageCapture::fromWordPress()->storedBytes($id, $deadline) : 0;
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

        return $this->withRestoreInventoryLock(LOCK_EX, function () use ($root, $cutoff, $beforeDate): array {
            $inventory = $this->verifiedCleanupInventory($root);
            if (!isset($inventory['points'])) {
                return $inventory;
            }
            $points = $inventory['points'];
            $keep = array_filter($points, static function (array $point) use ($cutoff): bool {
                return $point['created'] >= $cutoff;
            });
            $others = array_diff_key(self::pointsOfOtherSites($points), $keep);
            $result = $this->pruneRestorePoints($root, $points, $keep + $others);
            $result['before_date'] = $beforeDate;
            $result['message'] = $result['ok'] ? 'Restore point cleanup completed.' : 'Some restore point files could not be deleted.';
            if ($others !== []) {
                $result['skipped_restore_points'] += count($others);
                $result['message'] .= ' ' . __('Restore points of another WordPress site in the same backup folder were kept.', 'xerotact-shield-x-security');
            }
            return $result;
        });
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

        return $this->withRestoreInventoryLock(LOCK_EX, function () use ($root, $restoreId): array {
            return $this->deleteUnusedRestorePoint($root, $restoreId);
        });
    }

    /**
     * Delete a restore point that only exists in Google Drive.
     *
     * @return array<string,mixed>
     */
    public function deleteDriveCopy(string $restoreId): array
    {
        $restoreId = trim($restoreId);
        if ($this->restorePointInfoFromDirectory($restoreId) === null) {
            return ['ok' => false, 'message' => 'Choose a valid restore point.'];
        }

        return $this->withRecoveryIdle(function () use ($restoreId): array {
            $inventory = $this->verifiedCleanupInventory($this->restoreDirectory());
            if (!isset($inventory['points'])) {
                return $inventory;
            }
            if (isset($inventory['points'][$restoreId])) {
                return ['ok' => false, 'message' => __('This restore point is also stored on this server. Delete the local copy first.', 'xerotact-shield-x-security')];
            }
            if (in_array($restoreId, array_column($inventory['points'], 'parent'), true)) {
                return ['ok' => false, 'message' => __('A newer restore point on this server needs this copy. Delete the newer restore point first.', 'xerotact-shield-x-security')];
            }
            $storage = BackupStorageManager::fromWordPress();
            $scope = $storage->scopedSetupRemoteSummary($restoreId);
            $restore = (new SetupScopeRestore())->status();
            $setup = \ShieldX\Core\SetupModeJob::fromWordPress()->status();
            if (($scope !== [] && $scope['scope_status'] !== 'sealed')
                || (($restore['restore_id'] ?? '') === $restoreId && in_array($restore['status'] ?? '', ['running', 'paused', 'uncertain'], true))
                || (($setup['restore_id'] ?? '') === $restoreId
                    && in_array($setup['status'] ?? '', ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true))) {
                return ['ok' => false, 'message' => __('A running setup or restore still needs this restore point.', 'xerotact-shield-x-security')];
            }

            return $storage->forgetDrivePoint($restoreId) + ['restore_id' => $restoreId, 'deleted_files' => 0, 'deleted_bytes' => 0];
        });
    }

    /** Apply the retention limit to site backups in Google Drive. Nothing happens until the owner turns this on. */
    public function enforceDriveRetention(): void
    {
        if (!$this->settings->retentionDrive() || $this->settings->retentionMode() === 'unlimited') {
            return;
        }
        $this->withRecoveryIdle(function (): array {
            $storage = BackupStorageManager::fromWordPress();
            $inventory = $this->settings->retentionStillCurrent() ? $this->verifiedCleanupInventory($this->restoreDirectory()) : [];
            $points = isset($inventory['points']) ? $storage->driveSiteBackups() : null;
            // On any doubt nothing is deleted. A copied site can share the private catalog. Its backups must not expire here.
            if ($points === null || self::pointsOfOtherSites($inventory['points']) !== []) {
                return ['ok' => false];
            }
            foreach ($points as $id => $point) {
                $points[$id] = $point + ['id' => $id, 'pending' => false, 'failed' => false, 'quarantine' => false];
            }
            uasort($points, [self::class, 'newestFirst']);
            $checked = [];
            $available = static function (string $id) use ($storage, &$checked): bool {
                return $checked[$id] = $checked[$id] ?? $storage->driveChainAvailable($id);
            };
            $keep = $this->retainedPoints($points, $available);
            $expired = array_diff_key($points, $keep, $inventory['points']);
            if ($expired === []) {
                return ['ok' => true];
            }
            // Drive must still have the newest copy, or it can have a problem that hides the others too.
            $proof = '';
            foreach (['site', 'folder', 'partial'] as $group) {
                $proof = $proof !== '' ? $proof : (string) array_search($group, array_column($points, 'group', 'id'), true);
            }
            if ($proof === '' || !$available($proof) || in_array(false, $checked, true)) {
                return ['ok' => false];
            }
            $needed = array_fill_keys(array_column(array_diff_key($points, $expired), 'parent'), true)
                + array_fill_keys(array_column($inventory['points'], 'parent'), true);
            $deleted = 0;
            // The newest point comes first, so a child is always handled before the points that it needs.
            foreach ($expired as $id => $point) {
                if (isset($needed[$id]) || $deleted >= 10 || empty($storage->forgetDrivePoint((string) $id)['ok'])) {
                    $needed[$point['parent']] = true;
                    continue;
                }
                ++$deleted;
            }

            return ['ok' => true];
        });
    }

    /** Called with the scheduled site runner lease held. */
    public function cancelBlockedTransfer(string $id): array
    {
        return $this->withRestoreInventoryLock(LOCK_EX, function () use ($id): array {
            $inventory = $this->verifiedCleanupInventory($this->restoreDirectory());
            if (!isset($inventory['points'])) {
                return $inventory;
            }
            $point = $inventory['points'][$id] ?? [];
            $active = $this->scheduledCheckpoint();
            $progress = get_option(ScheduledRestorePointRunner::PROGRESS_OPTION, []);
            // A verified inventory may no longer contain the blocked point. Cancel only its queue pin.
            if (!empty($point['pending']) || $active === null || ($active['restore_id'] ?? '') === $id
                || ($progress['restore_id'] ?? '') === $id) {
                return ['ok' => false, 'message' => __('An active backup still needs this restore point.', 'xerotact-shield-x-security')];
            }
            $queued = ScheduledTransferQueue::pending(ScheduledRestorePointRunner::HOOK);
            foreach ($inventory['points'] as $childId => $child) {
                if ($child['parent'] === $id && ($child['pending'] || isset($queued[$childId])
                    || ($active['restore_id'] ?? '') === $childId || ($progress['restore_id'] ?? '') === $childId)) {
                    return ['ok' => false, 'message' => __('Finish or cancel the dependent child upload first.', 'xerotact-shield-x-security')];
                }
            }
            if (!ScheduledTransferQueue::cancelBlockedSiteUpload($id)) {
                return ['ok' => false, 'message' => __('The blocked transfer could not be canceled. Refresh the backup list and try again.', 'xerotact-shield-x-security')];
            }
            return ['ok' => true];
        });
    }

    /** The child upload has just verified all its Drive parents. Only revisit
     * ancestors whose own Drive-only cleanup was deferred by a local child. */
    public function retireUploadedChain(string $id, string $destination, array $receipts, callable $removeDatabase): void
    {
        $this->withRestoreInventoryLock(LOCK_EX, function () use ($id, $destination, $receipts, $removeDatabase): array {
            $root = $this->restoreDirectory();
            $inventory = $this->verifiedCleanupInventory($root);
            if (!isset($inventory['points'][$id])) {
                return $inventory;
            }
            $points = $inventory['points'];
            $children = array_count_values(array_column($points, 'parent'));
            $references = array_count_values(array_column($points, 'database'));
            $deferred = ScheduledTransferQueue::deferredParents();
            $remaining = array_intersect_key($deferred, $points);
            do {
                $point = $points[$id];
                $entry = $receipts[$id] ?? [];
                $path = $this->storage->restoreManifest($root . '/' . $id);
                if ($point['pending'] || $point['quarantine'] || !empty($point['scheduled'])
                    || $this->hasActiveProgressiveRestorePointJob($root . '/' . $id, $root)
                    || ($entry['restore_id'] ?? '') !== $id || ($entry['destination'] ?? '') !== $destination
                    || ($entry['base_restore_id'] ?? '') !== $point['parent']
                    || ($entry['database_backup_id'] ?? '') !== $point['database']
                    || empty($entry['manifest_sha256']) || !is_file($path)
                    || !hash_equals($entry['manifest_sha256'], (string) hash_file('sha256', $path))) {
                    break;
                }
                if (!empty($children[$id])) {
                    $remaining[$id] = $destination;
                    break;
                }
                $this->saveDriveBaseline($id, $points);
                if (empty($this->deleteVerifiedRestorePoint($root, $id, $point, true)['ok'])) {
                    break;
                }
                unset($remaining[$id]);
                $database = $point['database'];
                if ($database !== '' && --$references[$database] === 0) {
                    $removeDatabase($entry);
                }
                $id = $point['parent'];
                if ($id !== '') {
                    --$children[$id];
                }
            } while ($id !== '' && ($remaining[$id] ?? '') === $destination);
            if ($remaining !== $deferred) {
                ScheduledTransferQueue::saveDeferredParents($remaining);
            }
            return ['ok' => true];
        });
    }

    /** Retire only the setup generation whose complete Drive chain was just verified. */
    public function retireSetupUpload(string $id, string $manifestSha, string $databaseId, string $databaseSha): bool
    {
        if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) || $manifestSha === '') {
            return false;
        }
        $result = $this->withRecoveryIdle(function () use ($id, $manifestSha, $databaseId, $databaseSha): array {
            $root = $this->restoreDirectory();
            $directory = $root . '/' . $id;
            $inventory = $this->verifiedCleanupInventory($root, $id);
            $points = $inventory['points'] ?? [];
            $point = $points[$id] ?? null;
            $restore = get_option(SetupScopeRestore::OPTION, []);
            $manifest = $this->storage->restoreManifest($directory);
            if (!$point || $point['pending'] || $point['quarantine'] || !empty($point['scheduled'])
                || $point['database'] !== $databaseId || in_array($id, array_column($points, 'parent'), true)
                || $this->hasActiveProgressiveRestorePointJob($directory, $root)
                || (($restore['restore_id'] ?? '') === $id && in_array($restore['status'] ?? '', ['running', 'paused', 'uncertain'], true))
                || is_link($manifest) || !is_file($manifest) || !hash_equals($manifestSha, (string) hash_file('sha256', $manifest))) {
                return ['ok' => false];
            }
            $archive = '';
            if ($databaseId !== '') {
                unset($points[$id]);
                if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $databaseId)
                    || in_array($databaseId, array_column($points, 'database'), true)
                    || isset(ScheduledTransferQueue::pending(ScheduledBackupRunner::HOOK)[$databaseId])) {
                    return ['ok' => false];
                }
                $archive = $this->storage->sensitiveFile($this->databaseBackups->backupDirectory() . '/' . $databaseId . '.zip');
                if ($databaseSha === '' || is_link($archive) || !is_file($archive)
                    || !hash_equals($databaseSha, (string) hash_file('sha256', $archive))) {
                    return ['ok' => false];
                }
            }
            // Setup owns its event staging area until the job finishes. Remove only
            // the uploaded snapshot, keeping its signed manifest until the last step.
            $captures = self::captureIds((string) file_get_contents($manifest));
            if (self::isolatedRestoreActive() || empty($this->deleteDirectoryInsideRoot($directory, $root)['ok'])) {
                return ['ok' => false];
            }
            $this->retiredCaptures += $captures;
            $this->releaseRetiredCaptures();
            return ['ok' => $archive === '' || (!self::isolatedRestoreActive()
                && $this->databaseBackups->retireUnreferencedArchiveUnderInventoryLock($archive, $databaseSha, ''))];
        });
        return !empty($result['ok']);
    }

    private function deleteUnusedRestorePoint(string $root, string $restoreId): array
    {
        $inventory = $this->verifiedCleanupInventory($root);
        if (!isset($inventory['points'])) {
            return $inventory;
        }
        $points = $inventory['points'];
        if (!isset($points[$restoreId])) {
            return ['ok' => false, 'message' => 'The local restore point was not found.'];
        }
        if (!empty($points[$restoreId]['scheduled'])) {
            return ['ok' => false, 'message' => __('This restore point is still needed by a scheduled backup or upload.', 'xerotact-shield-x-security')];
        }
        if ($points[$restoreId]['pending']) {
            return ['ok' => false, 'message' => 'An unfinished restore point cannot be deleted.'];
        }
        if (in_array($restoreId, array_column($points, 'parent'), true)) {
            return ['ok' => false, 'message' => 'This restore point is required by a newer incremental restore point and cannot be deleted.'];
        }
        if ($points[$restoreId]['quarantine']) {
            return ['ok' => false, 'message' => 'This restore point contains a quarantined file and is required until the file is restored.'];
        }
        $deleted = $this->deleteVerifiedRestorePoint($root, $restoreId, $points[$restoreId]);
        $released = $this->releaseRetiredCaptures();
        $deleted['deleted_files'] = (int) ($deleted['deleted_files'] ?? 0) + $released['files'];
        $deleted['deleted_bytes'] = (int) ($deleted['deleted_bytes'] ?? 0) + $released['bytes'];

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
                $this->retiredCaptures += self::captureIds((string) wp_json_encode($manifest));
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
            || (BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id, true)['scope_mode'] ?? '') !== $mode) {
            return;
        }
        $root = realpath($this->restoreDirectory());
        $path = $this->restoreDirectory() . '/' . $id;
        $directory = realpath($path);
        if (is_string($root) && is_string($directory) && !is_link($path)
            && basename($directory) === $id && $this->pathInsideRootByString($directory, $root)) {
            $this->deleteScopedRestoreDirectory($directory, $root, $manifest);
            if ($this->retiredCaptures !== []) {
                $this->withRestoreInventoryLock(LOCK_EX, function (): array {
                    return $this->releaseRetiredCaptures();
                });
            }
        }
    }

    /** @return array<string,true> */
    private static function captureIds(string $contents): array
    {
        return preg_match_all('/update-[a-f0-9]{32}/', $contents, $matches) ? array_fill_keys($matches[0], true) : [];
    }

    /** Every capture that a manifest or an unfinished job in this storage still names. Null when one cannot be read. */
    private function referencedCaptures(): ?array
    {
        $found = [];
        foreach ((array) @scandir($this->restoreDirectory()) as $id) {
            $directory = $this->restoreDirectory() . '/' . $id;
            if (strpos((string) $id, '.scope-download-') === 0) {
                if ((int) @filemtime($directory) > time() - 2 * 86400) {
                    // A download from Drive installs the copies before its point is visible.
                    return null;
                }
                continue;
            }
            if ($this->restorePointInfoFromDirectory((string) $id) === null) {
                continue;
            }
            $known = false;
            foreach ([$this->storage->restoreManifest($directory), $this->restoreJobPath((string) $id)] as $path) {
                if ($path !== '' && is_file($path)) {
                    // Only small change points name a capture, near the start of their manifest.
                    $contents = @file_get_contents($path, false, null, 0, self::BASE_INDEX_SOURCE_MAX_BYTES);
                    if (!is_string($contents)) {
                        return null;
                    }
                    $found += self::captureIds($contents);
                    $known = true;
                }
            }
            if (!$known) {
                return null;
            }
        }

        return $found;
    }

    /** A restore or a rollback can still read the copies of a point that is gone. */
    private static function packageRestoreActive(): bool
    {
        $restore = get_option(SetupScopeRestore::OPTION, []);

        return in_array(is_array($restore) ? ($restore['status'] ?? '') : 'uncertain', ['running', 'paused', 'uncertain'], true)
            || self::isolatedRestoreActive();
    }

    /**
     * Remove the encrypted copies of deleted update points. Called with the inventory lock held.
     * What does not fit in the time is left for the daily cleanup.
     *
     * @return array{files:int,bytes:int}
     */
    private function releaseRetiredCaptures(): array
    {
        $result = ['files' => 0, 'bytes' => 0];
        $captures = array_keys($this->retiredCaptures);
        $this->retiredCaptures = [];
        if ($captures === []) {
            return $result;
        }
        $deadline = microtime(true) + 8.0;
        $finished = false;
        try {
            $referenced = self::packageRestoreActive() ? null : $this->referencedCaptures();
            $finished = $referenced !== null;
            $service = NativePackageCapture::fromWordPress();
            foreach ($referenced === null ? [] : $captures as $id) {
                if (!isset($referenced[$id])) {
                    $freed = $service->discard($id, $deadline);
                    $result['files'] += $freed['files'];
                    $result['bytes'] += $freed['bytes'];
                    $finished = $finished && $freed['done'];
                }
            }
        } catch (\Throwable $error) {
            $finished = false;
        }
        if (!$finished && $captures !== []) {
            wp_schedule_single_event(time() + 300, 'shieldx_temp_cleanup');
        }

        return $result;
    }

    /**
     * Daily: apply the retention policy, and remove old update copies that no restore point can use any more.
     *
     * @return array<string,mixed>
     */
    public function cleanupUnusedCopies(): array
    {
        if (!is_dir($this->restoreDirectory())) {
            return ['ok' => true];
        }
        // Small points are also created between two complete ones.
        $this->enforceRetention();

        return $this->withRestoreInventoryLock(LOCK_EX, function (): array {
            $points = $this->cleanupInventory($this->restoreDirectory())['points'] ?? null;
            if ($points !== null) {
                $this->dropDriveBaselines((self::driveOnly() ? BackupStorageManager::fromWordPress()->driveParents() : []) + self::unfinishedBases($points));
            }
            $referenced = self::packageRestoreActive() ? null : $this->referencedCaptures();
            if ($referenced === null) {
                return ['ok' => false];
            }
            $result = NativePackageCapture::fromWordPress()->sweep($referenced, microtime(true) + 8.0);
            if (!$result['done']) {
                wp_schedule_single_event(time() + 300, 'shieldx_temp_cleanup');
            }

            return ['ok' => true] + $result;
        });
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
                    'restore_engines' => (array) ($databaseBackup['restore_engines'] ?? []),
                    'tables' => $tables,
                    'available' => is_array($backup),
                ];
            };
            try {
                // The signed table list of a local archive is enough to show it. A restore reads and checks all its rows.
                $database = $this->databaseBackups->withPinnedArchiveRead($databaseBackupId, false, $summarize);
                if (!$database['available']) {
                    $database = $this->databaseBackups->withPinnedArchiveRead($databaseBackupId, true, $summarize);
                }
            }
            catch (\Throwable $error) { $database = $summarize(null); }
        }

        return [
            'restore_id' => $manifestRestoreId,
            'format' => (string) ($manifest['format'] ?? ''),
            'created_at' => (string) ($manifest['created_at'] ?? ''),
            'created_by' => (int) ($manifest['created_by'] ?? 0),
            'reason' => (string) ($manifest['reason'] ?? ''),
            'site_url' => (string) ($manifest['site_url'] ?? ''),
            'snapshot_scope' => self::effectiveScope($manifest),
            'space_limited' => !empty($manifest['space_limited']),
            'folders_outside' => self::outsideFolders($manifest),
            'file_types' => self::savedFileTypes($manifest),
            'file_notes' => self::fileNotes($manifest),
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
            'skipped_links_count' => max(0, (int) ($manifest['skipped_links_count'] ?? 0)),
            'skipped_links' => array_values(array_filter((array) ($manifest['skipped_links'] ?? []), 'is_string')),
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
        if (!self::validSnapshotPath($relativePath)) {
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
        // The coordinator holds the shared inventory lock until its active marker is durable.
        // Hold the exclusive lock across both the idle check and the last live write.
        return $this->withRecoveryIdle(function () use ($restoreId, $userId, $options): array {
            return $this->restoreWhileIdle($restoreId, $userId, $options);
        });
    }

    private function restoreWhileIdle(string $restoreId, int $userId, array $options): array
    {
        $restoreSource = $this->sanitizeRestoreSource((string) ($options['restore_source'] ?? 'auto'));
        $includeDatabase = !array_key_exists('include_database', $options) || !empty($options['include_database']);
        $storage = new BackupStorageManager($this->storage);
        // Selected local files are verified below against the authenticated chain.
        // A table-only restore has no dependency on any snapshot files.
        $selectiveLocal = $restoreSource === 'local'
            && (array_key_exists('file_paths', $options) || (isset($options['include_files']) && !$options['include_files']));
        if ($restoreSource !== 'auto' && !$selectiveLocal) {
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
        $fileSelection = null;
        if ($includeFiles && array_key_exists('file_paths', $options)) {
            $fileSelection = [];
            foreach ((array) $options['file_paths'] as $requested) {
                $paths = is_string($requested) ? $this->cleanRelativePaths([$requested]) : [];
                if ($paths === []) {
                    return $this->invalidFileSelection($manifestRestoreId);
                }
                $fileSelection[$paths[0]] = true;
            }
            if ($fileSelection === []) {
                return $this->invalidFileSelection($manifestRestoreId);
            }
        }

        $manifestChain = $includeFiles ? $this->restoreManifestChain($manifest, $restoreSource === 'auto' ? 'auto' : 'local') : [$manifest];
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

        $rootError = $includeFiles ? $this->restoreRootError($manifestChain) : '';
        if ($rootError !== '') {
            return [
                'ok' => false,
                'message' => $rootError,
                'restore_id' => $manifestRestoreId,
                'files_restored' => 0, 'files_removed' => 0, 'files_skipped' => 0, 'protected_files_skipped' => 0,
                'file_errors' => ['restore_root'],
                'database' => ['ok' => false, 'skipped' => true, 'message' => 'Database restore was not started.'],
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

        // Exhaust the lazy overlay before any database changes. Keep only a
        // small prefix in memory and replay this same private stream afterwards.
        $plannedFiles = 0;
        $plan = null;
        $filesSkipped = 0;
        $protectedSkipped = [];
        try {
            if ($includeFiles) {
                $plan = new \SplTempFileObject();
                $unmatched = $fileSelection;
                foreach ($this->restoreFileEntriesFromManifestChain($manifestChain) as $file) {
                    $relative = (string) ($file['relative_path'] ?? '');
                    if (is_array($fileSelection) && !isset($fileSelection[$relative])) {
                        ++$filesSkipped;
                        continue;
                    }
                    if ($this->isProtectedRestorePath($relative)) {
                        ++$filesSkipped;
                        $protectedSkipped[] = $relative;
                        continue;
                    }
                    // Policy-filtered overlays never remove live files for missing snapshots.
                    if (empty($file['existed'])) {
                        ++$filesSkipped;
                        continue;
                    }
                    $line = wp_json_encode($file, JSON_UNESCAPED_SLASHES);
                    if (!$this->canPrepareRestoreTarget($this->absolutePath($relative)) || !is_string($line)
                        || $plan->fwrite($line . "\n") !== strlen($line) + 1) {
                        throw new \RuntimeException('The restore file plan could not be written.');
                    }
                    unset($unmatched[$relative]);
                    ++$plannedFiles;
                }
                if (!empty($unmatched)) {
                    return $this->invalidFileSelection($manifestRestoreId);
                }
                if (!$plan->fflush() || $plan->fseek(0) !== 0) {
                    throw new \RuntimeException('The restore file plan could not be rewound.');
                }
            }
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'message' => 'Restore aborted because the file plan could not be prepared. Check the backup, destination permissions and temporary storage.',
                'restore_id' => $manifestRestoreId,
                'files_restored' => 0, 'files_removed' => 0, 'files_skipped' => 0, 'protected_files_skipped' => 0,
                'file_errors' => ['file_plan'],
                'database' => ['ok' => false, 'skipped' => true, 'message' => 'Database restore was not started.'],
            ];
        }

        $selectedTables = array_key_exists('table_names', $options) ? $this->cleanTableNames((array) $options['table_names']) : null;
        $allowTruncatedDatabaseRestore = !empty($options['allow_truncated_database_restore']);
        $databaseResult = ['ok' => true, 'message' => 'No database backup in restore point.', 'skipped' => true];
        $databaseBackupId = (string) ($manifest['database_backup']['backup_id'] ?? '');
        // An implicit restore of a files-only point remains a files-only operation.
        $databaseRequired = !$includeFiles || $selectedTables !== null || !empty($options['include_database'])
            || !empty($manifest['include_database']);
        if ($includeDatabase && ($selectedTables === [] || ($databaseRequired && $databaseBackupId === ''))) {
            $message = $databaseBackupId === ''
                ? 'This restore point has no database backup. No changes were made.'
                : 'Select one or more valid database tables. No changes were made.';
            return [
                'ok' => false, 'message' => $message, 'restore_id' => $manifestRestoreId,
                'files_restored' => 0, 'files_removed' => 0, 'files_skipped' => 0, 'protected_files_skipped' => 0,
                'file_errors' => [],
                'database' => ['ok' => false, 'message' => $message, 'skipped' => true, 'tables' => 0, 'rows_restored' => 0],
            ];
        }
        if ($databaseBackupId !== '' && $includeDatabase) {
            $databaseResult = $this->databaseBackups->restore(
                $databaseBackupId,
                $selectedTables,
                $allowTruncatedDatabaseRestore,
                $restoreSource !== 'local'
            );
            if (empty($databaseResult['ok'])) {
                return [
                    'ok' => false,
                    'message' => !empty($databaseResult['other_site_tables'])
                        ? (string) $databaseResult['message']
                        : 'Restore point aborted because the database restore failed before file changes were applied.',
                    'restore_id' => $manifestRestoreId,
                    'files_restored' => 0,
                    'files_removed' => 0,
                    'files_skipped' => 0,
                    'protected_files_skipped' => 0,
                    'file_errors' => [],
                    'database' => $databaseResult,
                ];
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
        $errors = [];
        for ($index = 0; $plan !== null && $index < $plannedFiles; ++$index) {
            try {
                $file = Json::decodeArrayRaw($plan->fgets(), 0);
            } catch (\Throwable $error) {
                $file = null;
            }
            if (!is_array($file) || empty($file['relative_path'])) {
                $errors[] = 'file_plan';
                break;
            }
            $relative = (string) $file['relative_path'];
            $target = $this->absolutePath($relative);
            $filesRoot = (string) ($file['_files_root'] ?? ($this->restoreDirectory() . '/' . $manifestRestoreId . '/files'));
            $backupPath = $this->safeBackupPath((string) ($file['backup_path'] ?? ''), $filesRoot);
            if ($backupPath === '' || !is_file($backupPath)) {
                $errors[] = $relative;
                continue;
            }

            $this->ensureDirectory(dirname($target));
            if ($this->copyWithTemporaryWrite($backupPath, $target, $file)) {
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
        try {
            return $this->buildManualRestoreSummary($restoreId, $restoreSource);
        } catch (\RuntimeException $error) {
            return ['ok' => false, 'message' => 'The manual restore file plan could not be prepared.', 'file_errors' => ['file_plan']];
        }
    }

    private function buildManualRestoreSummary(string $restoreId, string $restoreSource): array
    {
        $restoreSource = strtolower(trim($restoreSource));
        if (!in_array($restoreSource, ['auto', 'local', 'google'], true)) {
            return [
                'ok' => false,
                'message' => 'Restore source must be auto, local, or google.',
            ];
        }

        $storage = new BackupStorageManager($this->storage);
        if ($restoreSource !== 'auto' || !empty($storage->restorePointStorageState($restoreId)['google_cataloged'])) {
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
        $chain = $this->restoreManifestChain($manifest, $restoreSource === 'auto' ? 'auto' : 'local');
        if ($chain === []) {
            return [
                'ok' => false,
                'message' => 'Restore point cannot be restored because its incremental baseline chain is incomplete.',
            ];
        }
        $rootError = $this->restoreRootError($chain);
        if ($rootError !== '') {
            return ['ok' => false, 'message' => $rootError, 'file_errors' => ['restore_root']];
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

            if (!empty($file['existed']) && !$this->canPrepareRestoreTarget($this->absolutePath($relative))) {
                return ['ok' => false, 'message' => 'A restore destination is unavailable. Check directory and file permissions.', 'file_errors' => [$relative]];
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
            $tableCount = $this->databaseBackups->withPinnedArchiveRead($databaseBackupId, $restoreSource !== 'local', function ($backup): int {
                $path = is_array($backup) ? (string) ($backup['_path'] ?? '') : '';
                $tables = is_array($backup) && isset($backup['tables']) && is_array($backup['tables']) ? $backup['tables'] : [];
                if (!is_array($backup) || (string) ($backup['row_export_mode'] ?? '') !== 'complete'
                    || $tables === [] || $path === '' || !is_file($path) || !is_readable($path)) { return 0; }
                foreach ($tables as $table) { if (is_array($table) && !empty($table['truncated'])) { return 0; } }
                return $this->databaseBackups->manualRestoreDatabaseReady($backup) ? count($this->databaseBackups->restoreTableNames($tables)) : 0;
            });
        } catch (\Throwable $error) { $tableCount = 0; }

        if ($tableCount < 1) {
            return [
                'ok' => false,
                'message' => 'The complete database backup required for manual full restore is unavailable or truncated, failed verification, or requires non-InnoDB tables.',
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
            'not_included' => self::coverageNotice(['snapshot_scope' => self::effectiveScope($manifest), 'space_limited' => !empty($manifest['space_limited']),
                'folders_outside' => self::outsideFolders($manifest), 'file_types' => self::savedFileTypes($manifest),
                'file_notes' => self::fileNotes($manifest)]),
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
    private function restoreManifestChain(array $manifest, string $source = 'auto'): array
    {
        if (($manifest['snapshot_mode'] ?? '') === 'incremental'
            && $this->manifestPartIntegrityErrors($manifest, 'file_index') !== []) {
            return [];
        }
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

            $base = $this->manifestById($baseRestoreId, $source);
            if (empty($base)) {
                return [];
            }

            $cursor = $base;
        }

        return [];
    }

    /** Reopen the same physical file on eviction, including randomized storage names. */
    private function appendOverlayRecord(string $directory, array &$paths, array &$handles, string $relative, array $record): void
    {
        $bucket = hexdec(substr(hash('sha256', $relative), 0, 2));
        if (!isset($handles[$bucket])) {
            if (count($handles) >= self::RESTORE_CHAIN_OPEN_FILES) {
                $oldest = array_key_first($handles);
                $closed = fclose($handles[$oldest]);
                unset($handles[$oldest]);
                if (!$closed) {
                    throw new \RuntimeException('The incremental restore overlay could not be saved.');
                }
            }
            $new = !isset($paths[$bucket]);
            if ($new) {
                $paths[$bucket] = $this->storage->newSensitiveFile($directory . '/bucket-' . sprintf('%02x', $bucket) . '.jsonl');
            }
            $handle = fopen($paths[$bucket], $new ? 'xb' : 'ab');
            if (!is_resource($handle)) {
                throw new \RuntimeException('The incremental restore overlay index could not be opened.');
            }
            $handles[$bucket] = $handle;
            if ($new) {
                chmod($paths[$bucket], 0600);
            }
        }
        $line = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
        if (!is_string($line) || fwrite($handles[$bucket], $line . "\n") !== strlen($line) + 1) {
            throw new \RuntimeException('The incremental restore overlay index could not be written.');
        }
    }

    private function buildRestoreOverlay(array $chain, string $directory): array
    {
        $handles = [];
        $paths = [];
        try {
            foreach ($chain as $manifestIndex => $manifest) {
                foreach ($this->manifestCollectionEntries($manifest, 'files') as $file) {
                    $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
                    if ($relative !== '') {
                        $this->appendOverlayRecord($directory, $paths, $handles, $relative, [
                            'relative_path' => $relative, 'manifest_index' => (int) $manifestIndex, 'file' => $file,
                        ]);
                    }
                }
            }
            // Only paths in the selected generation belong to the restore, even for legacy chains.
            $latest = $chain[count($chain) - 1];
            if ($this->manifestPartIntegrityErrors($latest, 'file_index') !== []) {
                throw new \RuntimeException('The incremental restore membership index is incomplete.');
            }
            foreach ($this->manifestCollectionEntries($latest, 'file_index') as $key => $entry) {
                $relative = trim(str_replace('\\', '/', (string) ($entry['relative_path'] ?? $key)), '/');
                $this->appendOverlayRecord($directory, $paths, $handles, $relative, [
                    'member' => $relative, 'required' => !empty($entry['existed']),
                ]);
            }
        } finally {
            $saved = true;
            foreach ($handles as $handle) {
                $saved = fclose($handle) && $saved;
            }
        }
        if (!$saved) {
            throw new \RuntimeException('The incremental restore overlay could not be saved.');
        }
        return $paths;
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

        try {
            $paths = $this->buildRestoreOverlay($chain, $indexDirectory);
            for ($bucket = 0; $bucket < self::RESTORE_CHAIN_INDEX_BUCKETS; $bucket++) {
                if (!isset($paths[$bucket])) {
                    continue;
                }
                $path = $paths[$bucket];

                $handle = fopen($path, 'rb');
                if (!is_resource($handle)) {
                    throw new \RuntimeException('The incremental restore overlay index could not be read.');
                }
                $members = [];
                $locations = [];
                try {
                    while (($line = fgets($handle)) !== false) {
                        $record = Json::decodeArrayRaw(trim($line), 0);
                        if (!is_array($record)) {
                            throw new \RuntimeException('The incremental restore overlay index contains malformed data.');
                        }
                        if (isset($record['member'])) {
                            $members[$record['member']] = !empty($record['required']);
                            continue;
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
                    if (!feof($handle)) {
                        throw new \RuntimeException('The incremental restore overlay could not be read completely.');
                    }
                } finally {
                    fclose($handle);
                }

                foreach ($members as $relative => $required) {
                    if ($required && empty($locations[$relative][1]['existed'])) {
                        throw new \RuntimeException('The incremental restore overlay is missing a required file.');
                    }
                }
                foreach ($locations as $relative => $location) {
                    if (!isset($members[$relative])) {
                        continue;
                    }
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
            $rootError = $this->restoreRootError($manifestChain);
            if ($rootError !== '') {
                return [
                    'ok' => false,
                    'message' => $rootError,
                    'file_paths' => [],
                    'total_files' => 0,
                    'has_database' => false,
                    'file_errors' => ['restore_root'],
                ];
            }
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

    /** The signed file index includes inherited files and deletion markers. */
    public function hasRecoveryFiles(array $manifest): bool
    {
        $types = array_fill_keys(FileTypeSettings::sanitizeTypes((array) ($manifest['file_type_policy']['selected'] ?? [])), true);
        foreach ($this->manifestCollectionEntries($manifest, 'file_index') as $key => $file) {
            $relative = (string) ($file['relative_path'] ?? $key);
            if (!empty($file['existed']) && $relative !== '' && !$this->isProtectedRecoveryRuntimePath($relative)
                && self::typeSelected($types, $relative)) {
                return true;
            }
        }
        return false;
    }

    /** Up to 2.8.0 a point saved archives and media without their own checkbox as "other". @param array<string,bool> $types */
    private static function typeSelected(array $types, string $relative): bool
    {
        return isset($types[FileTypeSettings::tokenForPath($relative)]) || isset($types[FileTypeSettings::backupTokenForPath($relative)]);
    }

    public function recoveryReady(string $restoreId): bool
    {
        $state = $this->recoveryState($restoreId);
        if (!$this->supportsScopedRecovery()) {
            return false;
        }
        $ready = $this->verifiedRecoverySnapshot($restoreId);
        RecoveryStatusMemory::store('local|' . $restoreId, $state, $ready);

        return $ready;
    }

    /**
     * Status for a page. It repeats the complete check when a manifest or a database archive changed, or after some hours.
     * Use recoveryReady() before a restore.
     */
    public function recoveryStatus(string $restoreId): bool
    {
        $state = $this->recoveryState($restoreId);

        return $state !== '' && $this->supportsScopedRecovery() && RecoveryStatusMemory::remember('local|' . $restoreId, $state, function () use ($restoreId): bool {
            return $this->verifiedRecoverySnapshot($restoreId);
        });
    }

    /** Like recoveryStatus(), but the page does not wait for the complete check. Null means that the result is not known yet. */
    public function recoveryPageStatus(string $restoreId): ?bool
    {
        return $this->supportsScopedRecovery() ? RecoveryStatusMemory::status('local|' . $restoreId, $this->recoveryState($restoreId), function () use ($restoreId): bool {
            return $this->verifiedRecoverySnapshot($restoreId);
        }) : false;
    }

    /** What a quick look can tell about a local point and the points that it needs. Empty when a part is missing. */
    private function recoveryState(string $restoreId): string
    {
        try {
            $manifest = $this->completedLocalManifest($restoreId, true);
            $chain = $manifest !== [] ? $this->restoreManifestChain($manifest, 'local') : [];
            $database = $chain !== [] ? $this->storage->sensitiveFile($this->storage->baseDir() . '/db-backups/' . (string) ($manifest['database_backup']['backup_id'] ?? '') . '.zip') : '';
            if ($database === '' || !is_file($database)) {
                return '';
            }
            $state = [(string) filesize($database), (string) filemtime($database)];
            foreach ($chain as $point) {
                $state[] = (string) ($point['restore_id'] ?? '') . '|' . (string) ($point['manifest_hmac'] ?? '');
                foreach (array_merge((array) ($point['files_parts'] ?? []), (array) ($point['file_index_parts'] ?? [])) as $part) {
                    $path = $this->manifestPartPath((string) ($point['restore_id'] ?? ''), (string) ($part['path'] ?? ''));
                    if ($path === '' || !is_file($path)) {
                        return '';
                    }
                    $state[] = (string) filesize($path) . '|' . (string) filemtime($path);
                }
                // A point without changed files has no such folder after a download from Drive.
                $state[] = is_dir($this->restoreDirectory() . '/' . (string) ($point['restore_id'] ?? '') . '/files') ? 'files' : 'no files';
            }

            return implode("\n", $state);
        } catch (\Throwable $error) {
            return '';
        }
    }

    private function supportsScopedRecovery(): bool
    {
        $coordinator = 'ShieldXRecovery\\IsolatedRestoreCoordinator';
        return (!defined('SHIELDX_RECOVERY_VERSION') || version_compare((string) SHIELDX_RECOVERY_VERSION, '2.0.106', '>='))
            && (!class_exists($coordinator, false) || defined($coordinator . '::SCOPED_DATABASE_RESTORE'));
    }

    /** Verify the local backup independently of the currently installed restore runner. */
    private function verifiedRecoverySnapshot(string $restoreId): bool
    {
        try {
            $plan = $this->buildIsolatedPlan($restoreId, '', true);
            return !empty($plan['ok']) && !empty($plan['database']['included']);
        } catch (\Throwable $error) {
            return false;
        }
    }

    public function isolatedRestorePlan(string $restoreId, string $archivePinOwner = ''): array
    {
        try {
            return $this->buildIsolatedPlan($restoreId, $archivePinOwner, false);
        } catch (\RuntimeException $error) {
            return ['ok' => false, 'message' => 'The isolated restore file plan could not be prepared.', 'file_errors' => ['file_plan']];
        }
    }

    private function buildIsolatedPlan(string $restoreId, string $archivePinOwner, bool $readinessOnly): array
    {
        // Old coordinators expand the database plan to the entire schema. Gate
        // only new plans so existing jobs can still be inspected or rolled back.
        if (!$readinessOnly && !$this->supportsScopedRecovery()) {
            return ['ok' => false, 'message' => __('Update SHIELD-X Recovery to 2.0.106 or later before starting a full restore.', 'xerotact-shield-x-security')];
        }
        $manifest = $readinessOnly ? $this->completedLocalManifest($restoreId, true) : $this->manifestById($restoreId);
        if ($readinessOnly && self::effectiveScope($manifest) !== 'full_site') {
            return ['ok' => false];
        }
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

        $chain = $this->restoreManifestChain($manifest, $readinessOnly ? 'local' : 'auto');
        if ($chain === []) {
            return [
                'ok' => false,
                'message' => 'Restore point cannot be restored because its incremental baseline chain is incomplete.',
            ];
        }
        $rootError = $this->restoreRootError($chain);
        if ($rootError !== '') {
            return ['ok' => false, 'message' => $rootError, 'file_errors' => ['restore_root']];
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
            // Drain the overlay to detect late membership errors without keeping the entire plan.
            if ($readinessOnly && $files !== []) {
                continue;
            }
            if (!is_array($file)) {
                continue;
            }
            $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
            if (
                $relative === ''
                || empty($file['existed'])
                || $this->isProtectedRecoveryRuntimePath($relative)
                || $this->isRuntimeLogPath($relative)
                || !self::typeSelected($allowedFileTypes, $relative)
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
                'missing_mode' => $this->missingTargetMode($file),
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
            $backup = $this->databaseBackups->restorePackageMetadata($databaseBackupId, false, true, $archivePinOwner, $manifest['database_backup']);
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
                'shared_tables' => $this->databaseBackups->sharedNetworkTables(),
            ];
        }

        return [
            'ok' => true,
            'restore_id' => (string) ($manifest['restore_id'] ?? $restoreId),
            'site_root' => $this->rootPath(),
            // WordPress reads .maintenance and wp-load.php here, which can be a folder below the site root.
            'core_root' => defined('ABSPATH') ? WordPressPaths::normalizeDirectory((string) ABSPATH) : '',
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
     * @param array<string,mixed> $hookExtra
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
        $manifest = $this->verifiedLocalCapture($restoreId, false);
        if ($manifest === []) {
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
            'message' => trim('Restore point created. ' . $this->completionNotice($manifest)),
            'manual_drive_destination' => (string) ($manifest['manual_drive_destination'] ?? ''),
            'path' => $directory,
            'files' => $filesCount,
            'bytes_exported' => (int) ($manifest['bytes_exported'] ?? 0),
            'metadata_skipped' => $metadataSkipped,
            'hash_checks' => $hashChecks,
            'database_backup_id' => (string) ($manifest['database_backup']['backup_id'] ?? ''),
            'database_warning_count' => max(0, (int) ($manifest['database_backup']['warning_count'] ?? 0)),
            'database_warning_details' => $this->sanitizeDatabaseWarningDetails((array) ($manifest['database_backup']['warning_details'] ?? [])),
            'database_restore_engines' => (array) ($manifest['database_backup']['restore_engines'] ?? []),
            'truncated' => !empty($manifest['truncated']),
            'snapshot_scope' => self::effectiveScope($manifest),
            'space_limited' => !empty($manifest['space_limited']),
            'folders_outside' => self::outsideFolders($manifest),
            'file_types' => self::savedFileTypes($manifest),
            'file_notes' => self::fileNotes($manifest),
            'percent' => 100,
            'files_processed' => $metadataSkipped + $hashChecks,
            'files_total' => max(1, $metadataSkipped + $hashChecks),
            /* translators: %d: number of files captured in the restore point or full backup. */
            'files_label' => sprintf(__('%d files captured', 'xerotact-shield-x-security'), $filesCount),
            'batches' => 0,
            'batches_label' => __('Ready', 'xerotact-shield-x-security'),
            'scope_label' => __('Restore point: local snapshot is ready.', 'xerotact-shield-x-security'),
        ];
    }

    /** @return array<string,mixed> */
    private function verifiedLocalCapture(string $restoreId, bool $requireDatabase): array
    {
        $manifest = $this->completedLocalManifest($restoreId, $requireDatabase);
        if ($manifest === []) {
            return [];
        }
        if (($manifest['snapshot_scope'] ?? '') === 'setup_changes') {
            // Setup has its own sealed journal and event archive, not a site database.
            return $this->verifyDownloadedManifest($manifest, $restoreId)
                && $this->snapshotFilesValid($manifest, $this->restoreDirectory() . '/' . $restoreId) ? $manifest : [];
        }
        // Use restore preflight for the captured database and every required parent.
        $storage = new BackupStorageManager($this->storage);
        return $storage->localRestoreChainValid($restoreId, $manifest) ? $manifest : [];
    }

    /**
     * Recover the completed state after the worker's job file has been removed.
     *
     * @return array<string,mixed>
     */
    public function recoverCompletedProgressiveCreate(string $restoreId, bool $requireDatabase = false): array
    {
        $restoreId = strtolower(trim($restoreId));
        $manifest = $this->verifiedLocalCapture($restoreId, $requireDatabase);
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
            'message' => trim('Restore point created. ' . $this->completionNotice($manifest)),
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
        return $this->snapshotPage($manifest, $this->restoreDirectory() . '/' . $restoreId, $cursor);
    }

    /** Verify a signed generation in its original or temporary download directory. */
    public function verifyPointIntegrity(string $id, float $seconds = 4.0, array $cursor = [], ?callable $writer = null): array
    {
        if (!preg_match('/^restore-\d{8}-\d{6}-[a-f0-9]{32}$/D', $id) || !is_dir($this->restoreDirectory() . '/' . $id)) {
            return ['status' => 'missing'];
        }
        $deadline = microtime(true) + $seconds;
        return $this->withRestoreInventoryLock(LOCK_SH, function () use ($id, $cursor, $deadline, $writer): array {
            $manifest = $this->manifestById($id, 'local');
            $chain = $manifest ? $this->restoreManifestChain($manifest, 'local') : [];
            if (!$chain) {
                return ['status' => 'invalid'];
            }
            $identity = hash('sha256', implode('|', array_column($chain, 'manifest_hmac')));
            if ($cursor && ($cursor['identity'] ?? '') !== $identity) {
                return ['status' => 'changed'];
            }
            $index = (int) ($cursor['index'] ?? 0);
            $page = $cursor['page'] ?? [];
            $db = $cursor['db'] ?? [];
            $offset = (int) ($cursor['offset'] ?? 0);
            if (!isset($chain[$index])) {
                return ['status' => 'invalid'];
            }
            while (isset($chain[$index])) {
                $part = $chain[$index];
                $point = $part['restore_id'];
                if (!empty($part['truncated']) || ($part['snapshot_scope'] ?? '') === 'setup_changes') {
                    return ['status' => 'incomplete'];
                }
                if (!$page && !empty($part['include_database'])) {
                    $result = $this->databaseBackups->verifyArchiveIntegrity((string) ($part['database_backup']['backup_id'] ?? ''), $deadline - microtime(true), $db, $writer);
                    if ($result['status'] === 'running') {
                        return ['status' => 'running', 'cursor' => ['identity' => $identity, 'index' => $index, 'db' => $result['cursor']]];
                    }
                    if ($result['status'] !== 'verified') {
                        return $result;
                    }
                    $db = [];
                }
                $directory = $this->restoreDirectory() . '/' . $point;
                $batch = $this->snapshotPage($part, $directory, $page);
                if (empty($batch['ok'])) {
                    return ['status' => 'invalid'];
                }
                foreach ($batch['entries'] as $position => $entry) {
                    if ($position < $offset) {
                        continue;
                    }
                    if (!$writer && $position > $offset && microtime(true) >= $deadline) {
                        return ['status' => 'running', 'cursor' => compact('identity', 'index', 'page') + ['offset' => $position]];
                    }
                    $path = $this->safeBackupPath($entry['relative_path'], $directory);
                    if ($path === '' || !is_readable($path)) {
                        return ['status' => $path === '' ? 'missing' : 'unavailable'];
                    }
                    if (filesize($path) !== $entry['size']) {
                        return ['status' => 'corrupt'];
                    }
                    if ($writer) {
                        $writer($point . '/' . $entry['relative_path'], null, $path, $entry['sha256']);
                    } elseif (!hash_equals($entry['sha256'], (string) hash_file('sha256', $path))) {
                        return ['status' => 'corrupt'];
                    }
                }
                $offset = 0;
                $page = $batch['cursor'];
                if ($batch['done']) {
                    ++$index;
                    $page = [];
                }
                if (!$writer && isset($chain[$index]) && microtime(true) >= $deadline) {
                    return ['status' => 'running', 'cursor' => compact('identity', 'index', 'page')];
                }
            }
            return ['status' => 'verified'];
        }) + ['status' => 'unavailable'];
    }

    public function snapshotFilesValid(array $manifest, string $directory): bool
    {
        $cursor = [];
        do {
            $page = $this->verifySnapshotPage($manifest, $directory, $cursor);
            if (!$page) {
                return false;
            }
            $cursor = $page['cursor'];
        } while (!$page['done']);
        return true;
    }

    private function verifySnapshotPage(array $manifest, string $directory, array $cursor): array
    {
        $page = $this->snapshotPage($manifest, $directory, $cursor + ['stage' => 'index_parts']);
        if (empty($page['ok'])) {
            return [];
        }
        foreach ($page['entries'] as $entry) {
            $path = $this->safeBackupPath($entry['relative_path'], $directory);
            if ($path === '' || !is_readable($path) || filesize($path) !== $entry['size']
                || !hash_equals($entry['sha256'], (string) hash_file('sha256', $path))) {
                return [];
            }
        }
        return $page;
    }

    private function snapshotPage(array $manifest, string $directory, array $cursor): array
    {
        $failure = ['ok' => false, 'message' => 'The local restore point manifest or one of its required files is invalid.'];
        $restoreId = (string) ($manifest['restore_id'] ?? '');
        $stage = (string) ($cursor['stage'] ?? 'manifest');
        $partIndex = max(0, (int) ($cursor['part'] ?? 0));
        $offset = max(0, (int) ($cursor['offset'] ?? 0));
        $inlineIndex = max(0, (int) ($cursor['inline'] ?? 0));
        $seen = max(0, (int) ($cursor['seen'] ?? 0));
        $announced = !empty($cursor['announced']);
        $entries = [];
        if ($stage === 'manifest') {
            $manifestPath = $this->storage->restoreManifest($directory);
            $manifestSize = filesize($manifestPath);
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
                $path = $this->manifestPartPath($restoreId, $relative, $directory);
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

        $manifest['completed_at'] = gmdate('c');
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

        $job['status'] = 'completed';
        $job['manifest'] = $manifest;
        $job['message'] = trim('Restore point created. ' . $this->completionNotice($manifest));
        $job['updated_at'] = gmdate('c');
        $this->removeRestoreJob($restoreId, $job);
        $this->resumableJobs->complete('restore_point', $restoreId);
        if (empty($manifest['truncated'])) {
            BackupIntegrity::remember('point', $restoreId);
        }
        // Checking and removing old backups can outlast the request. The new point must already be finished then.
        $this->enforceRetention();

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
        $spaceChecking = in_array($phase, ['space_check', 'space_discard'], true);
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
            'manual_drive_destination' => $manifest['manual_drive_destination'] ?? null,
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
            'database_restore_engines' => (array) ($manifest['database_backup']['restore_engines'] ?? []),
            'truncated' => !empty($manifest['truncated']),
            'snapshot_scope' => self::effectiveScope($manifest),
            'space_limited' => !empty($manifest['space_limited']),
            'folders_outside' => self::outsideFolders($manifest),
            'file_types' => self::savedFileTypes($manifest),
            'file_notes' => self::fileNotes($manifest),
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
                    : ($spaceChecking ? __('Checking if all site files fit on this server.', 'xerotact-shield-x-security') : ''))),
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
                    /* translators: %d: number of files captured in the restore point or full backup. */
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
            $json = wp_json_encode(self::encodePath((string) $entry), JSON_UNESCAPED_SLASHES);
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
        clearstatcache(true, $path);
        $job['pending_queue_size'] = (int) filesize($path);

        return true;
    }

    /** Names are bytes on most servers, but job files hold UTF-8 only. Keep every byte. */
    private static function encodePath(string $path): string
    {
        return preg_match('//u', $path) === 1 ? $path : self::ENCODED_PATH . base64_encode($path);
    }

    private static function decodePath(string $path): string
    {
        return strpos($path, self::ENCODED_PATH) === 0
            ? (string) base64_decode(substr($path, strlen(self::ENCODED_PATH)), true) : $path;
    }

    /** Drop entries added by a batch that stopped before it saved its progress. */
    private function rewindPendingQueue(array $job): bool
    {
        if (!isset($job['pending_queue_size'])) {
            return true;
        }
        $path = $this->safePendingQueuePath($job);
        clearstatcache(true, $path);
        $size = $path !== '' ? @filesize($path) : false;
        $saved = (int) $job['pending_queue_size'];
        if (!is_int($size) || $size <= $saved) {
            return $size === $saved;
        }
        $handle = @fopen($path, 'r+b');
        if (!is_resource($handle)) {
            return false;
        }
        $truncated = ftruncate($handle, $saved);
        $closed = fclose($handle);
        clearstatcache(true, $path);
        return $truncated && $closed;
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
            $json = wp_json_encode(self::encodePath((string) $entry), JSON_UNESCAPED_SLASHES);
            if (!is_string($json)) {
                return false;
            }
            $contents .= $json . "\n";
        }

        $written = file_put_contents($path, $contents, FILE_APPEND | LOCK_EX) === strlen($contents);
        if ($written) {
            clearstatcache(true, $path);
            $job['pending_queue_size'] = (int) filesize($path);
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
        $entry = Json::decodeStringRaw($line, 0);
        return $entry === null ? null : self::decodePath($entry);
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
    private function directoryChildren(string $directory, bool $updateFileScope, array &$manifest): array
    {
        $searchable = DIRECTORY_SEPARATOR !== '/' || is_executable($directory);
        $items = $searchable && is_readable($directory) ? @scandir($directory) : false;
        if (!is_array($items)) {
            if ($updateFileScope) {
                throw new \RuntimeException('An installed update directory could not be read.');
            }
            $this->stopUnreadableDirectory($directory);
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
                $this->noteSkippedLink($manifest, $path);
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
     * Linked files and folders are never followed. Record them so the administrator knows they are not in the backup.
     *
     * @param array<string,mixed> $manifest
     */
    private function noteSkippedLink(array &$manifest, string $path): void
    {
        $relative = $this->relativePath($this->isAbsolute(str_replace('\\', '/', $path)) ? $path : $this->rootPath() . '/' . $path);
        if ($relative === '' || $this->isInsideStorage($path) || $this->pathHasNoSymlinks($this->rootPath() . '/' . $relative)) {
            return;
        }
        $manifest['skipped_links_count'] = (int) ($manifest['skipped_links_count'] ?? 0) + 1;
        if (count((array) ($manifest['skipped_links'] ?? [])) < self::SKIPPED_LINKS_LISTED) {
            // The signed manifest is JSON, so names in another encoding are counted but not listed.
            if (preg_match('//u', $relative) === 1) {
                $manifest['skipped_links'][] = $relative;
            }
        }
    }

    public static function spaceNotice(): string
    {
        return __('Not enough free disk space for all site files. This backup has only the important files, and the database if you chose it. Free up space, then create a new backup.', 'xerotact-shield-x-security');
    }

    /**
     * Say in plain words what a backup of the site does not contain. Empty when it leaves out nothing.
     *
     * @param array<string,mixed> $point A restore point from recent(), historyPage(), details() or a finished backup.
     */
    public static function coverageNotice(array $point): string
    {
        return trim(self::scopeNotice($point) . ' ' . self::fileNotice($point));
    }

    /** @param array<string,mixed> $point */
    private static function scopeNotice(array $point): string
    {
        $scope = $point['snapshot_scope'] ?? '';
        $outside = array_filter((array) ($point['folders_outside'] ?? []), 'is_string');
        if ($scope === self::IMPORTANT_FILES && $outside === []) {
            return !empty($point['space_limited']) ? self::spaceNotice() : __('This backup does not contain all site files.', 'xerotact-shield-x-security');
        }
        if ($scope !== 'full_site' && $outside === []) {
            return '';
        }

        return trim(self::outsideNotice($outside) . ' ' . FileTypeSettings::leftOutNotice($point['file_types'] ?? []));
    }

    /**
     * Name the files that are not in a backup as they are on the site. Empty when there are none.
     *
     * @param array<string,mixed> $point
     */
    public static function fileNotice(array $point): string
    {
        $notices = [];
        foreach (self::fileNotes($point) as $kind => $note) {
            $names = implode(', ', array_slice($note['paths'], 0, 3)) . ($note['count'] > 3 ? ', ...' : '');
            if ($kind === 'changed') {
                /* translators: 1: number of files, 2: file paths. */
                $text = _n('%1$d file changed while it was copied, so its copy may be incomplete: %2$s.', '%1$d files changed while they were copied, so their copies may be incomplete: %2$s.', $note['count'], 'xerotact-shield-x-security');
            } elseif ($kind === 'name') {
                /* translators: 1: number of files and folders, 2: file paths. */
                $text = _n('%1$d file or folder with a backslash in its name is not in this backup: %2$s. Rename it, then create a new backup.', '%1$d files or folders with a backslash in their names are not in this backup: %2$s. Rename them, then create a new backup.', $note['count'], 'xerotact-shield-x-security');
            } else {
                /* translators: 1: number of files, 2: file paths. */
                $text = _n('%1$d file could not be copied and is not in this backup: %2$s. Check this file, then create a new backup.', '%1$d files could not be copied and are not in this backup: %2$s. Check these files, then create a new backup.', $note['count'], 'xerotact-shield-x-security');
            }
            $notices[] = sprintf($text, $note['count'], $names);
        }

        return implode(' ', $notices);
    }

    /**
     * Files with a note: 'changed' during the copy, with a 'name' that cannot be saved, or whose 'copy' failed.
     *
     * @param array<string,mixed> $point
     * @return array<string,array{count:int,paths:array<int,string>}>
     */
    public static function fileNotes(array $point): array
    {
        $notes = [];
        foreach (['changed', 'name', 'copy'] as $kind) {
            $note = is_array($point['file_notes'] ?? null) ? $point['file_notes'][$kind] ?? null : null;
            $count = is_array($note) ? (int) ($note['count'] ?? 0) : 0;
            if ($count > 0) {
                $paths = array_values(array_filter((array) ($note['paths'] ?? []), 'is_string'));
                $notes[$kind] = ['count' => $count, 'paths' => array_slice($paths, 0, self::FILE_NOTES_LISTED)];
            }
        }

        return $notes;
    }

    /** @param array<string,mixed> $manifest */
    private static function noteFile(array &$manifest, string $kind, string $relative): void
    {
        $manifest['file_notes'][$kind]['count'] = (int) ($manifest['file_notes'][$kind]['count'] ?? 0) + 1;
        if (count((array) ($manifest['file_notes'][$kind]['paths'] ?? [])) < self::FILE_NOTES_LISTED) {
            $manifest['file_notes'][$kind]['paths'][] = self::displayPath($relative);
        }
    }

    /** @param array<int,string> $folders */
    public static function outsideNotice(array $folders): string
    {
        return $folders === [] ? '' : sprintf(
            /* translators: %s: list of server folders. */
            __('This is not a full site backup. These folders are outside the main site folder and are not included: %s. Back them up separately.', 'xerotact-shield-x-security'),
            implode(', ', $folders)
        );
    }

    /**
     * Folders of this site that a copy of the main site folder does not contain.
     * A folder that is only linked into the site also counts, because backups never follow links.
     *
     * @return array<int,string>
     */
    public static function foldersOutsideSite(): array
    {
        $root = WordPressPaths::canonicalPath(WordPressPaths::siteRoot());
        if ($root === '') {
            return [];
        }
        $uploads = function_exists('wp_get_upload_dir') ? (array) wp_get_upload_dir() : [];
        $folders = [
            defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : '', defined('WP_PLUGIN_DIR') ? WP_PLUGIN_DIR : '',
            defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : '', $uploads['basedir'] ?? '',
        ];
        $outside = [];
        foreach ($folders as $folder) {
            $folder = is_string($folder) ? WordPressPaths::normalizeDirectory($folder) : '';
            $real = WordPressPaths::canonicalPath($folder);
            if ($folder === '' || !is_dir($folder) || WordPressPaths::contains($root, $real)) {
                continue;
            }
            foreach ($outside as $known) {
                if (WordPressPaths::contains($known, $real !== '' ? $real : $folder)) {
                    continue 2;
                }
            }
            $outside[$folder] = $real !== '' ? $real : $folder;
        }

        return array_map('strval', array_keys($outside));
    }

    /**
     * Folders that were missing from a point that copied the main site folder. Up to 2.7.16 this was not recorded.
     *
     * @param array<string,mixed> $manifest
     * @return array<int,string>
     */
    public static function outsideFolders(array $manifest): array
    {
        if (isset($manifest['folders_outside'])) {
            return array_values(array_filter((array) $manifest['folders_outside'], 'is_string'));
        }
        $root = is_string($manifest['root'] ?? null) ? WordPressPaths::canonicalPath($manifest['root']) : '';

        return $root !== '' && self::capturedScope($manifest) === 'full_site'
            && $root === WordPressPaths::canonicalPath(WordPressPaths::siteRoot()) ? self::foldersOutsideSite() : [];
    }

    /** @param array<string,mixed> $manifest @return array<int,string> */
    private static function savedFileTypes(array $manifest): array
    {
        return array_values(array_filter((array) ($manifest['file_type_policy']['selected'] ?? []), 'is_string'));
    }

    /** @param array<string,mixed> $manifest */
    private function completionNotice(array $manifest): string
    {
        $notices = [];
        $links = max(0, (int) ($manifest['skipped_links_count'] ?? 0));
        if ($links > 0) {
            $notices[] = sprintf(
                /* translators: 1: number of symbolic links, 2: example path. */
                _n(
                    '%1$d symbolic link was not followed, so its contents are not in this restore point: %2$s. Back up the linked location separately.',
                    '%1$d symbolic links were not followed, so their contents are not in this restore point. First link: %2$s. Back up the linked locations separately.',
                    $links,
                    'xerotact-shield-x-security'
                ),
                $links,
                (string) ($manifest['skipped_links'][0] ?? '-')
            );
        }
        if (!empty($manifest['space_limited'])) {
            $notices[] = self::spaceNotice();
        }
        if (self::outsideFolders($manifest) !== []) {
            $notices[] = self::outsideNotice(self::outsideFolders($manifest));
        }
        if (self::fileNotes($manifest) !== []) {
            $notices[] = self::fileNotice($manifest);
        }
        // The database backup names the tables it left out. Repeat only that part.
        $database = (string) ($manifest['database_backup']['message'] ?? '');
        $created = 'Database backup created. ';
        if (strpos($database, $created) === 0) {
            $notices[] = substr($database, strlen($created));
        }

        return implode(' ', $notices);
    }

    /**
     * @param array<string,mixed> $job
     * @param array<string,mixed> $manifest
     */
    private function processDeletedFileBatch(array &$job, array &$manifest, int $batchFiles, int $maxSeconds, float $started, array $baseFileIndex = [], string $baseFileIndexPath = '', array $baseFileIndexParts = []): void
    {
        $selectedPaths = isset($job['selected_paths']) && is_array($job['selected_paths'])
            ? array_values(array_map([self::class, 'decodePath'], array_map('strval', $job['selected_paths']))) : [];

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
            $path = str_replace('\\', '/', (string) $path);
            $path = preg_replace('#/+#', '/', $path);
            if (!is_string($path) || !self::validSnapshotPath($path)) {
                continue;
            }

            $clean[] = $path;
        }

        return array_values(array_unique($clean));
    }

    private function invalidFileSelection(string $restoreId): array
    {
        return [
            'ok' => false,
            'message' => 'Select files available in this restore point. No files or database tables were changed.',
            'restore_id' => $restoreId,
            'files_restored' => 0, 'files_removed' => 0, 'files_skipped' => 0, 'protected_files_skipped' => 0,
            'file_errors' => ['file_selection'],
            'database' => ['ok' => false, 'skipped' => true, 'message' => 'Database restore was not started.'],
        ];
    }

    /**
     * @param array<int,mixed> $tables
     * @return array<int,string>
     */
    private function cleanTableNames(array $tables): array
    {
        $clean = [];
        foreach ($tables as $table) {
            $table = is_string($table) ? trim($table) : '';
            if (preg_match('/^[A-Za-z0-9_]+$/', $table) !== 1) {
                return [];
            }
            $clean[] = $table;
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
    private function captureFile(string $path, string $filesDirectory, array &$manifest, array $baseFileIndex = [], bool $incremental = false, string $baseFileIndexPath = '', array $baseFileIndexParts = [], int $try = 1, float $firstTry = 0.0): void
    {
        $firstTry = $firstTry > 0 ? $firstTry : microtime(true);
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

        if (!$this->fileTypes->backsUp($relative)) {
            return;
        }

        clearstatcache(true, $path);
        $exists = is_file($path);
        if (!$exists) {
            $this->assertMissingPathAccessible($path);
        }
        if ($updateFileScope && !$exists) {
            throw new \RuntimeException('An installed update file disappeared during backup.');
        }
        if (preg_match('//u', $relative) !== 1) {
            if (!$exists) {
                // There is nothing to copy, and the name cannot be recorded as a deletion.
                return;
            }
            // Restore points are signed JSON. Never save a changed name that a restore could delete or create.
            $this->stopCapture(self::CAPTURE_FAILED, sprintf(
                /* translators: %s: file path. Unreadable characters are shown as codes. */
                __('The name of %s has characters that are not UTF-8, so it cannot be saved in a restore point. Rename the file or its folder, or turn off its file type for backups. Then start a new restore point.', 'xerotact-shield-x-security'),
                self::displayPath($relative)
            ));
        }
        if ($exists && !is_readable($path)) {
            $this->stopUnreadableFile($relative);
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

        // Equal size and whole-second mtime do not prove equal content. Reuse
        // the parent copy only after sameFileState confirms its digest.
        $hash = $exists ? (string) @hash_file('sha256', $path) : '';
        if ($exists && $hash === '') {
            clearstatcache(true, $path);
            if (is_file($path)) {
                $this->stopUnreadableFile($relative);
            }
            // The file was deleted after it was listed. Record it as absent.
            $this->captureFile($path, $filesDirectory, $manifest, $baseFileIndex, $incremental, $baseFileIndexPath, $baseFileIndexParts);
            return;
        }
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
            if (self::copiesSiteRoot($manifest) && empty($manifest['full_root_export'])) {
                $free = $this->freeSpace();
                if ($free !== null && $free < $size + self::SPACE_RESERVE_BYTES / 2) {
                    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The second value is a fixed error number.
                    throw new \RuntimeException('Not enough free storage for the site files.', self::CAPTURE_NO_SPACE);
                }
            }
            error_clear_last();
            if (!$this->safeSnapshotDestination($backupPath, $filesDirectory) || !$this->copySnapshotFile($path, $backupPath)) {
                clearstatcache(true, $path);
                if (!is_file($path)) {
                    $this->removeTemporaryFile($backupPath);
                    unset($manifest['file_index'][$relative]);
                    $this->captureFile($path, $filesDirectory, $manifest, $baseFileIndex, $incremental, $baseFileIndexPath, $baseFileIndexParts);
                    return;
                }
                if (!is_readable($path)) {
                    $this->stopUnreadableFile($relative);
                }
                $full = self::storageIsFull();
                $free = $this->freeSpace();
                if (!$updateFileScope && !$full && ($free === null || $free > $size) && $this->storageAcceptsFiles($filesDirectory)) {
                    // Only this file is the problem. Without this, it would stop every later backup too.
                    $this->removeTemporaryFile($backupPath);
                    unset($manifest['file_index'][$relative]);
                    self::noteFile($manifest, 'copy', $relative);
                    if ($manifest['file_notes']['copy']['count'] > self::COPY_FAILURES_MAX) {
                        $this->stopCapture(self::CAPTURE_FAILED, sprintf(
                            /* translators: 1: number of files, 2: file path. */
                            __('More than %1$d files could not be copied to the backup storage. First file: %2$s. Check this file and the backup storage, then start a new restore point.', 'xerotact-shield-x-security'),
                            self::COPY_FAILURES_MAX,
                            (string) ($manifest['file_notes']['copy']['paths'][0] ?? '-')
                        ));
                    }
                    return;
                }
                $manifest['storage_error'] = 'Could not persist a restore point file snapshot.';

                return;
            }
            // A successful copy can contain different bytes if the source changed after hashing.
            // Never record a size or hash that is not that of the copy.
            clearstatcache(true, $backupPath);
            $changed = false;
            if ($hash === '' || !is_file($backupPath) || filesize($backupPath) !== $size
                || hash_file('sha256', $backupPath) !== $hash
                || ($updateFileScope && ($this->safeSnapshotSourcePath($path) !== $path || hash_file('sha256', $path) !== $hash))) {
                if ($updateFileScope) {
                    throw new \RuntimeException('An installed update file changed during backup.');
                }
                if ($try < self::CHANGED_FILE_TRIES && microtime(true) - $firstTry < self::CHANGED_FILE_SECONDS) {
                    $this->removeTemporaryFile($backupPath);
                    unset($manifest['file_index'][$relative]);
                    usleep(100000);
                    $this->captureFile($path, $filesDirectory, $manifest, $baseFileIndex, $incremental, $baseFileIndexPath, $baseFileIndexParts, $try + 1, $firstTry);
                    return;
                }
                $size = is_file($backupPath) ? (int) filesize($backupPath) : 0;
                $copied = is_file($backupPath) ? (string) hash_file('sha256', $backupPath) : '';
                clearstatcache(true, $path);
                $changed = $hash !== '' && $copied !== '' && (string) @hash_file('sha256', $path) !== $hash;
                if (!$changed) {
                    // The file stayed the same, so the copy itself is wrong.
                    $this->stopCapture(self::CAPTURE_FAILED, sprintf(
                        /* translators: %s: file path. */
                        __('%s changed during the backup, or its copy could not be verified. Start a new restore point.', 'xerotact-shield-x-security'),
                        self::displayPath($relative)
                    ));
                }
                // Something writes to this file all the time. Keep the bytes that were copied, and say so.
                $hash = $copied;
                $currentIndex = ['size' => $size, 'hash' => $hash] + $currentIndex;
                $manifest['file_index'][$relative] = $currentIndex;
                self::noteFile($manifest, 'changed', $relative);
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
        ] + (!empty($changed) ? ['changed_during_copy' => true] : []) + $this->capturedMode($path, $exists);
        $manifest['bytes_exported'] = (int) $manifest['bytes_exported'] + $size;
        $this->maybeFlushManifestCollections($filesDirectory, $manifest);
    }

    /** What the last failed write reported. */
    private static function storageIsFull(): bool
    {
        return preg_match('/errno=(?:28|122)\b|No space left|quota exceeded/i', (string) (error_get_last()['message'] ?? '')) === 1;
    }

    /** Whether the backup storage still accepts an ordinary file. */
    private function storageAcceptsFiles(string $filesDirectory): bool
    {
        $probe = $this->storage->newSensitiveFile($filesDirectory . '/.write-test-' . bin2hex(random_bytes(8)));
        $written = @file_put_contents($probe, str_repeat('0', 65536)) === 65536;
        $this->removeTemporaryFile($probe);

        return $written;
    }

    /** @return never */
    private function stopCapture(int $code, string $message): void
    {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The caller escapes messages when displaying them.
        throw new \RuntimeException($message, $code);
    }

    /** The point can continue after the owner corrects the permissions. @return never */
    private function stopUnreadableFile(string $relative): void
    {
        $this->stopCapture(self::CAPTURE_PAUSED, sprintf(
            /* translators: %s: file path. */
            __('PHP cannot read %s, so the restore point is paused. Correct the permissions or owner of this file, or turn off its file type for backups if you do not need it. Then resume.', 'xerotact-shield-x-security'),
            self::displayPath($relative)
        ));
    }

    /** @return never */
    private function stopUnreadableDirectory(string $directory): void
    {
        $this->stopCapture(self::CAPTURE_FAILED, sprintf(
            /* translators: %s: directory path. */
            __('The directory %s could not be read. Check its permissions, then start a new restore point.', 'xerotact-shield-x-security'),
            self::displayPath($this->relativePath($directory) ?: '/')
        ));
    }

    /** Show the exact bytes of an unusual name, and keep the end of a long path. */
    private static function displayPath(string $path): string
    {
        $characters = '/[\x00-\x1F\x7F]/';
        if (preg_match('//u', $path) !== 1) {
            $characters = '/[^\x20-\x7E]/';
        }
        $path = (string) preg_replace_callback($characters, static function (array $match): string {
            return sprintf('\\x%02X', ord($match[0]));
        }, $path);
        if (strlen($path) <= 180) {
            return $path;
        }
        $start = strlen($path) - 177;
        while ((ord($path[$start]) & 0xC0) === 0x80) {
            ++$start;
        }
        return '...' . substr($path, $start);
    }

    /**
     * @param array<int,string> $paths
     * @return array<int,string>
     */
    private function expandBackupTargets(array $paths, bool $forceFullSiteSnapshot = false): array
    {
        if ($paths !== []) {
            return array_values(array_unique(array_filter(array_map('strval', $paths), 'strlen')));
        }
        if ($forceFullSiteSnapshot) {
            return $this->fullSitePaths();
        }

        $targets = array_values(array_unique(array_filter(array_map('strval', $this->settings->defaultPaths($this->fullSitePaths())), 'strlen')));
        $site = array_search($this->normalizePath($this->rootPath()), array_map([$this, 'normalizePath'], $targets), true);

        // The site folder already contains every other path in the list.
        return $site !== false && $this->rootPath() !== '' ? [$targets[$site]] : $targets;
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

        // A file whose type is no longer saved is not a deleted file.
        if (!$this->fileTypes->backsUp($relative)) {
            return;
        }

        $absolute = $this->absolutePath($relative);
        if ($absolute !== '' && file_exists($absolute)) {
            return;
        }
        if ($absolute !== '') {
            $this->assertMissingPathAccessible($absolute);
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

    /** @param array<int,string> $targets */
    private function captureScopeHash(array $targets, bool $forceFullSiteSnapshot): string
    {
        $roots = array_map([$this, 'normalizePath'], $targets);
        sort($roots, SORT_STRING);

        return hash('sha256', ($forceFullSiteSnapshot || $this->settings->allowFullSiteSnapshots() ? '1' : '0')
            . "\0" . implode("\0", array_unique($roots)));
    }

    /**
     * What a point really covers. Up to 2.7.16 a default point was marked full_site, but held only a few critical paths.
     *
     * @param array<string,mixed> $manifest
     */
    public static function effectiveScope(array $manifest): string
    {
        $scope = self::capturedScope($manifest);

        return $scope === 'full_site' && self::outsideFolders($manifest) !== [] ? self::IMPORTANT_FILES : $scope;
    }

    /** @param array<string,mixed> $manifest */
    private static function copiesSiteRoot(array $manifest): bool
    {
        return ($manifest['snapshot_scope'] ?? '') === 'full_site' || !empty($manifest['folders_outside']);
    }

    /**
     * Whether a point copied the whole site folder, even when the site keeps other folders elsewhere.
     *
     * @param array<string,mixed> $manifest
     */
    public static function copiedWholeFolder(array $manifest): bool
    {
        // Up to 2.7.16 this was not recorded.
        return isset($manifest['whole_folder']) ? $manifest['whole_folder'] === true
            : self::capturedScope($manifest) === 'full_site' || !empty($manifest['folders_outside']);
    }

    /**
     * The group in which a site backup is counted and replaced: 'site' is complete, 'folder' has the whole site folder but not
     * everything of the site, and 'partial' is all the rest. A point is only replaced by newer ones of its own group.
     */
    public static function contentGroup(string $scope, bool $wholeFolder, bool $hasFiles): string
    {
        return !$hasFiles || !$wholeFolder ? 'partial' : ($scope === 'full_site' ? 'site' : 'folder');
    }

    /** @param array<string,mixed> $manifest */
    private static function capturedScope(array $manifest): string
    {
        $scope = $manifest['snapshot_scope'] ?? '';
        $scope = is_string($scope) ? $scope : '';
        if ($scope !== 'full_site' || !empty($manifest['full_root_export'])) {
            return $scope;
        }
        $targets = $manifest['capture_scope_sha256'] ?? '';
        if (is_string($targets) && $targets !== '') {
            $root = $manifest['root'] ?? '';
            $root = is_string($root) ? $root : '';
            // Up to 2.7.16 the site folder could be saved together with paths inside it.
            $saved = array_map(static function (string $path): string {
                return str_replace('\\', '/', (string) @realpath($path));
            }, RestorePointSettings::fromWordPress()->defaultPaths([]));
            foreach (array_unique([$root, str_replace('\\', '/', (string) @realpath($root))]) as $candidate) {
                $list = array_unique(array_merge([$candidate], $saved));
                sort($list, SORT_STRING);
                foreach (in_array($candidate, $saved, true) ? [$candidate, implode("\0", $list)] : [$candidate] as $paths) {
                    foreach (['0', '1'] as $configuration) {
                        if ($candidate !== '' && hash_equals(hash('sha256', $configuration . "\0" . $paths), $targets)) {
                            return $scope;
                        }
                    }
                }
            }
            return self::IMPORTANT_FILES;
        }
        // Points from before version 2.0.258 do not record their paths. A list without any ordinary file cannot be the site.
        $index = isset($manifest['file_index']) && is_array($manifest['file_index']) ? $manifest['file_index'] : [];
        if ($index === [] || !empty($manifest['file_index_parts'])) {
            return $scope;
        }
        foreach ($index as $relative => $entry) {
            if (preg_match('~^(?:index\.php|(?:.+/)?\.htaccess|[^/]+/mu-plugins/.+)$~D', (string) $relative) !== 1) {
                return $scope;
            }
        }

        return self::IMPORTANT_FILES;
    }

    /** @param array<string,mixed> $manifest */
    private function filesPhase(array $manifest): string
    {
        return self::copiesSiteRoot($manifest) && empty($manifest['full_root_export'])
            && ($manifest['base_restore_id'] ?? '') === '' ? 'space_check' : 'files';
    }

    /** Null when the server does not tell. A host with its own quota can report the real value through the filter. */
    private function freeSpace(): ?float
    {
        $free = function_exists('disk_free_space') ? @disk_free_space($this->storage->baseDir()) : false;
        $free = apply_filters('shieldx_backup_free_bytes', $free === false ? null : $free);

        return is_numeric($free) ? max(0.0, (float) $free) : null;
    }

    /**
     * Read the file sizes before the first full copy, so a site that does not fit never fills the disk.
     *
     * @param array<string,mixed> $job
     * @return bool True when the check is finished.
     */
    private function measureFullSiteBatch(array &$job, int $maxSeconds, float $started): bool
    {
        $free = $this->freeSpace();
        if ($free === null) {
            return true;
        }
        $pending = array_map([self::class, 'decodePath'], array_map('strval', (array) ($job['space_pending'] ?? $job['selected_paths'] ?? [])));
        $needed = (float) ($job['space_needed'] ?? 0);
        while ($pending !== []) {
            $directory = (string) array_pop($pending);
            // The capture itself reports a folder that cannot be read.
            foreach (is_dir($directory) ? (array) @scandir($directory) : [] as $item) {
                $path = $directory . '/' . $item;
                if (!is_string($item) || $item === '.' || $item === '..' || is_link($path) || $this->isInsideStorage($path)) {
                    continue;
                }
                if (is_dir($path)) {
                    $pending[] = $path;
                    continue;
                }
                $relative = $this->relativePath($path);
                if ($relative === '' || !is_file($path) || $this->isProtectedRecoveryRuntimePath($relative)
                    || ($relative === 'wp-config.php' && !$this->settings->allowFullSiteSnapshots())
                    || !$this->fileTypes->backsUp($relative)) {
                    continue;
                }
                // Disks store whole blocks, and every file also has a record in the backup.
                $needed += ceil((float) @filesize($path) / 4096) * 4096 + 1024;
            }
            if ($needed > $free - self::SPACE_RESERVE_BYTES) {
                $this->switchToImportantFiles($job, $free);
                return false;
            }
            if (count($pending) > self::INLINE_QUEUE_ENTRIES) {
                // Keep the job file small. The copy step checks the free space again before each file.
                break;
            }
            if ((microtime(true) - $started) >= $maxSeconds && $pending !== []) {
                $job['space_pending'] = array_map([self::class, 'encodePath'], $pending);
                $job['space_needed'] = $needed;
                return false;
            }
        }
        unset($job['space_pending'], $job['space_needed']);

        return true;
    }

    /**
     * A small backup with an honest name is better than none. The database copy in this job stays valid.
     *
     * @param array<string,mixed> $job
     */
    private function switchToImportantFiles(array &$job, ?float $free): void
    {
        $targets = $this->defaultCriticalPaths();
        $job['manifest'] = array_merge($job['manifest'], [
            'snapshot_scope' => self::IMPORTANT_FILES, 'snapshot_mode' => 'full', 'base_restore_id' => '',
            'capture_scope_sha256' => $this->captureScopeHash($targets, false), 'folders_outside' => [], 'whole_folder' => false,
            'space_limited' => ['free_bytes' => $free === null ? -1 : (int) min($free, PHP_INT_MAX / 2)],
            'files' => [], 'file_index' => [], 'files_count' => 0, 'hashes_count' => 0, 'indexed_files_count' => 0,
            'metadata_checked_count' => 0, 'metadata_skipped_count' => 0, 'hash_checks_count' => 0, 'bytes_exported' => 0,
        ]);
        unset($job['manifest']['files_parts'], $job['manifest']['file_index_parts'], $job['manifest']['storage_error'],
            $job['manifest']['skipped_links_count'], $job['manifest']['skipped_links'], $job['manifest']['file_notes']);
        $job = array_merge($job, [
            'phase' => 'space_discard', 'incremental' => false, 'verify_base' => [],
            'selected_paths' => array_map([self::class, 'encodePath'], $targets),
            'pending_paths' => array_map([self::class, 'encodePath'], array_reverse($targets)),
            'pending_paths_external' => false, 'pending_queue_path' => '', 'pending_queue_offset' => 0, 'pending_queue_entries' => 0,
            'base_file_index' => [], 'base_file_index_path' => '', 'base_file_index_parts' => [], 'base_file_index_count' => 0,
            'base_file_keys' => [], 'base_index_buffers' => [], 'base_index_chunks' => [], 'base_index_sequences' => [],
            'deleted_cursor' => 0, 'deleted_done' => true, 'files_seen' => 0, 'directories_seen' => 0,
        ]);
        unset($job['space_pending'], $job['space_needed'], $job['pending_queue_size'], $job['deleted_part'], $job['deleted_offset']);
    }

    /**
     * The disk became full while an ordinary point copied the site. The new job is saved first, then the copies are removed.
     *
     * @param array<string,mixed> $job
     */
    private function useImportantFilesInstead(string $restoreId, array &$job, \Throwable $error): bool
    {
        $manifest = isset($job['manifest']) && is_array($job['manifest']) ? $job['manifest'] : [];
        if ((self::effectiveScope($manifest) !== 'full_site' && empty($manifest['folders_outside'])) || !empty($manifest['full_root_export'])
            || !in_array($job['phase'] ?? '', ['files', 'base_index_prepare', 'base_index_indexing'], true)) {
            return false;
        }
        $full = self::storageIsFull();
        $free = $this->freeSpace();
        if ($error->getCode() !== self::CAPTURE_NO_SPACE && !$full) {
            return false;
        }
        $changed = $job;
        $this->switchToImportantFiles($changed, $free);
        $changed['updated_at'] = gmdate('c');
        if (!$this->writeRestoreJob($restoreId, $changed)) {
            return false;
        }
        $job = $changed;
        $this->checkpointResumableRestore($job);

        return true;
    }

    /** Remove the copies of a site that did not fit. The signed job no longer refers to them. */
    private function discardCapturedFiles(string $restoreId, float $deadline): bool
    {
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        foreach (['files', 'parts', 'base-index'] as $name) {
            if (!$this->removePathBefore($directory . '/' . $name, $deadline)) {
                if (microtime(true) >= $deadline) {
                    return false;
                }
                throw new \RuntimeException('Could not remove unfinished copies from backup storage.');
            }
        }
        $this->removeTemporaryFile($this->pendingQueuePath($restoreId));
        $this->ensureDirectory($directory . '/files');

        return true;
    }

    private function removePathBefore(string $path, float $deadline): bool
    {
        if (is_link($path) || is_file($path)) {
            return @unlink($path) && microtime(true) < $deadline;
        }
        if (!is_dir($path)) {
            return true;
        }
        foreach (array_diff((array) @scandir($path), ['.', '..']) as $item) {
            if (!$this->removePathBefore($path . '/' . $item, $deadline)) {
                return false;
            }
        }

        return @rmdir($path);
    }

    /** Drive holds the only copy of the site backups. */
    private static function driveOnly(): bool
    {
        $settings = BackupStorageSettings::fromWordPress();

        return $settings->usesGoogle() && !$settings->keepsLocal();
    }

    /** A signed file list whose copies are only in Drive. It is never a backup by itself. */
    private function driveBaseline(string $id): ?array
    {
        $store = $this->restoreDirectory() . '/' . self::DRIVE_BASELINE_DIRECTORY;
        if ($this->restorePointInfoFromDirectory($id) === null || is_link($store) || is_link($store . '/' . $id)) {
            return null;
        }
        $path = $this->storage->restoreManifest($store . '/' . $id);
        if ($path === '' || !is_file($path) || filesize($path) > self::BASE_INDEX_SOURCE_MAX_BYTES) {
            return null;
        }
        $manifest = $this->readJson($path);

        return ($manifest['restore_id'] ?? '') === $id && $this->manifestHmacValid($manifest) ? $manifest : null;
    }

    /** @return array<string,mixed>|null */
    private function newestDriveBaseline(string $scope): ?array
    {
        $store = $this->restoreDirectory() . '/' . self::DRIVE_BASELINE_DIRECTORY;
        if (!self::driveOnly() || !is_dir($store) || is_link($store)) {
            return null;
        }
        $names = (array) @scandir($store);
        rsort($names);
        foreach ($names as $id) {
            $manifest = is_string($id) ? $this->driveBaseline($id) : null;
            if ($manifest === null || !$this->canBeBaseline($manifest, $scope)
                || $this->comparableRoot((string) ($manifest['root'] ?? '')) !== $this->comparableRoot($this->rootPath())) {
                continue;
            }
            foreach ((array) ($manifest['file_index_parts'] ?? []) as $part) {
                if (!is_array($part) || !$this->indexPartValid($this->manifestPartPath($id, (string) ($part['path'] ?? ''), $store . '/' . $id), $part)) {
                    continue 2;
                }
            }

            return $manifest;
        }

        return null;
    }

    /** @param array<string,mixed> $manifest */
    private function canBeBaseline(array $manifest, string $scope): bool
    {
        return in_array($manifest['snapshot_scope'] ?? '', ['full_site', self::IMPORTANT_FILES], true) && empty($manifest['truncated'])
            && ($manifest['capture_scope_sha256'] ?? '') === $scope && $this->coversFileTypes($manifest)
            && (!empty($manifest['file_index']) || !empty($manifest['file_index_parts']));
    }

    /**
     * A base must hold every kind of file that the new point saves. After the owner adds a kind, a new full copy
     * starts. After the owner removes a kind, the chain stays correct, because each point only uses its own kinds.
     *
     * @param array<string,mixed> $manifest
     */
    private function coversFileTypes(array $manifest): bool
    {
        return array_diff($this->fileTypes->selected(FileTypeSettings::CONTEXT_BACKUP), self::savedFileTypes($manifest)) === [];
    }

    /** @param array<string,mixed> $part */
    private function indexPartValid(string $path, array $part): bool
    {
        $size = $path !== '' && is_file($path) ? @filesize($path) : false;

        return is_int($size) && $size <= self::BASE_INDEX_SOURCE_MAX_BYTES && $size === (int) ($part['bytes'] ?? -1)
            && preg_match('/^[a-f0-9]{64}$/', strtolower((string) ($part['sha256'] ?? ''))) === 1
            && hash_equals(strtolower((string) $part['sha256']), (string) hash_file('sha256', $path));
    }

    /**
     * Keep the file list of an uploaded point before its local copy is deleted, so that the next point only
     * needs the changes. Without this list the next point is a full copy.
     *
     * @param array<string,array<string,mixed>> $points
     */
    private function saveDriveBaseline(string $id, array $points): void
    {
        $manifest = self::driveOnly() ? $this->manifestById($id, 'local') : null;
        $scope = (string) ($manifest['capture_scope_sha256'] ?? '');
        // Full backups on request, update points and points that did not fit are never a base.
        if ($manifest === null || ($manifest['file_export_mode'] ?? '') !== 'policy' || !empty($manifest['space_limited'])
            || !$this->canBeBaseline($manifest, $scope)) {
            return;
        }
        $newest = $this->newestDriveBaseline($scope);
        if ($newest !== null && strcmp((string) ($newest['created_us'] ?? ''), (string) ($manifest['created_us'] ?? '')) >= 0) {
            return;
        }
        $store = $this->restoreDirectory() . '/' . self::DRIVE_BASELINE_DIRECTORY;
        $target = $store . '/' . $id;
        $source = $this->storage->restoreManifest($this->restoreDirectory() . '/' . $id);
        if (is_link($store) || is_link($target) || filesize($source) > self::BASE_INDEX_SOURCE_MAX_BYTES) {
            return;
        }
        $this->ensureDirectory($target . '/parts');
        $saved = true;
        foreach ((array) ($manifest['file_index_parts'] ?? []) as $part) {
            $relative = is_array($part) ? (string) ($part['path'] ?? '') : '';
            $from = $this->manifestPartPath($id, $relative);
            $to = $target . '/parts/' . basename($relative);
            $saved = $saved && $from !== '' && @copy($from, $to) && @chmod($to, 0600) && $this->indexPartValid($to, $part);
        }
        // The signed manifest comes last. A folder without it is never used.
        $path = $this->storage->restoreManifest($target, true);
        if ($saved && $path !== '' && $this->writeJsonFile($path, (string) file_get_contents($source))) {
            $this->dropDriveBaselines([$id => true] + self::unfinishedBases($points));
        } else {
            $this->removePathBefore($target, microtime(true) + 5);
        }
    }

    /** @param array<string,array<string,mixed>> $points @return array<string,bool> */
    private static function unfinishedBases(array $points): array
    {
        return array_fill_keys(array_column(array_filter($points, static function (array $point): bool {
            return $point['pending'];
        }), 'parent'), true);
    }

    /** @param array<string,mixed> $keep Point identifiers as keys. */
    public function dropDriveBaselines(array $keep = []): void
    {
        $store = $this->restoreDirectory() . '/' . self::DRIVE_BASELINE_DIRECTORY;
        if (!is_dir($store) || is_link($store)) {
            return;
        }
        foreach (array_diff((array) @scandir($store), ['.', '..']) as $id) {
            if (!isset($keep[$id])) {
                $this->removePathBefore($store . '/' . $id, microtime(true) + 5);
            }
        }
    }

    /**
     * An incremental point needs a complete index of exactly the same paths.
     * Points with other paths would make unrelated files look new or deleted.
     *
     * @return array<string,mixed>|null
     */
    private function latestBaseManifest(string $scope): ?array
    {
        $files = FileStorage::restoreManifests($this->restoreDirectory());
        if (!is_array($files) || empty($files)) {
            return null;
        }

        $files = $this->newestManifestPaths($files);
        $otherScope = false;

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
                // A readable newer point already proves that a new chain is needed.
                return $otherScope ? null : ['_baseline_too_large' => true];
            }
            $manifest = $this->readJson($file);
            if (empty($manifest) || !$this->manifestHmacValid($manifest)) {
                continue;
            }

            if (!in_array($manifest['snapshot_scope'] ?? '', ['full_site', self::IMPORTANT_FILES], true) || !empty($manifest['truncated'])) {
                continue;
            }
            if (($manifest['capture_scope_sha256'] ?? '') !== $scope || !$this->coversFileTypes($manifest)) {
                $otherScope = true;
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
        $baseDirectory = '';
        if ($baseline === null) {
            $baseline = $this->driveBaseline($baseId);
            $baseDirectory = $this->restoreDirectory() . '/' . self::DRIVE_BASELINE_DIRECTORY . '/' . $baseId;
        }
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
            $path = $this->manifestPartPath($baseId, (string) ($part['path'] ?? ''), $baseDirectory);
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
        while ($cursor < count($parts) && (microtime(true) - $started) < $maxSeconds) {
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
            $job['phase'] = !empty($manifest['include_database']) ? 'database_prepare' : $this->filesPhase($manifest);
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

    /** @param array<string,mixed> $settings */
    public function saveRetentionPolicy(array $settings): bool
    {
        $this->storage->ensure();
        $result = $this->withRestoreInventoryLock(LOCK_EX, function () use ($settings): array {
            return ['ok' => $this->settings->save($settings)];
        });
        return !empty($result['ok']);
    }

    private function enforceRetention(): void
    {
        if ($this->settings->retentionMode() === 'unlimited') {
            return;
        }

        $this->withRestoreInventoryLock(LOCK_EX, function (): array {
            if (!$this->settings->retentionStillCurrent()) {
                return ['ok' => false, 'message' => 'Retention deferred because the current policy could not be confirmed.'];
            }
            return $this->pruneByRetentionPolicy();
        });
    }

    /** Keep the entire source chain available until the standalone engine publishes its active marker. */
    public function withRestorePreparation(callable $work): array
    {
        $this->storage->ensure();
        return $this->withRestoreInventoryLock(LOCK_SH, $work);
    }

    /** Exclude starts until destructive cleanup finishes. The engine removes its marker on rollback or finalization. */
    public function withRecoveryIdle(callable $work): array
    {
        $this->storage->ensure();
        return $this->withRestoreInventoryLock(LOCK_EX, static function () use ($work): array {
            return self::isolatedRestoreActive()
                ? ['ok' => false, 'busy' => true, 'message' => __('Finish or roll back the active Recovery job first.', 'xerotact-shield-x-security')]
                : $work();
        });
    }

    /** A site that was deleted, or that has its own backup folder, must not hold the cleanup of this one. */
    private static function siteUsesTheseBackups(string $vault): bool
    {
        $file = $vault . '/config.json';
        $config = @is_file($file) && !is_link($file) && @is_readable($file) ? \ShieldX\Support\Json::decodeArray((string) @file_get_contents($file)) : null;
        $payload = is_array($config) && is_array($config['payload'] ?? null) ? $config['payload'] : [];
        $points = is_string($payload['restore_points_dir'] ?? null) ? str_replace('\\', '/', $payload['restore_points_dir']) : '';
        $site = is_string($payload['site_root'] ?? null) && strpos($payload['site_root'], "\0") === false ? $payload['site_root'] : '';

        return $points !== '' && $site !== '' && @is_file($site . '/wp-includes/version.php')
            && $points === str_replace('\\', '/', FileStorage::fromWordPress()->baseDir()) . '/restore-points';
    }

    /** A restore can outlive WordPress, change its options or disable the Recovery add-on. */
    public static function isolatedRestoreActive(): bool
    {
        $registered = function_exists('get_option') ? get_option('shieldx_recovery_settings', []) : [];
        $vaults = [$registered['vault_dir'] ?? '', defined('SHIELDX_RECOVERY_PRIVATE_VAULT') ? SHIELDX_RECOVERY_PRIVATE_VAULT : ''];
        if (class_exists('\ShieldXRecovery\RecoveryRepository')) {
            $vaults[] = \ShieldXRecovery\RecoveryRepository::fromWordPress()->vaultDir();
        }
        // Sites beside each other have a Recovery folder each. A copied site can still share its backup folder with the original.
        foreach ($vaults as $vault) {
            if (!is_string($vault) || strpos($vault, "\0") !== false || strpos($vault, '://') !== false
                || preg_match('~^shieldx-recovery(-[a-f0-9]{16})?$~D', basename($vault)) !== 1) {
                continue;
            }
            foreach ((array) @scandir(dirname($vault)) as $entry) {
                $sibling = dirname($vault) . '/' . $entry;
                if (preg_match('~^shieldx-recovery(-[a-f0-9]{16})?$~D', (string) $entry) === 1 && is_dir($sibling) && !is_link($sibling)
                    && self::siteUsesTheseBackups($sibling)) {
                    $vaults[] = $sibling;
                }
            }
        }
        $vaults = array_unique(array_filter($vaults, 'is_string'));
        clearstatcache();
        foreach ($vaults as $vault) {
            if (!is_string($vault) || $vault === '' || strpos($vault, "\0") !== false || strpos($vault, '://') !== false) {
                continue;
            }
            $jobs = rtrim($vault, '/\\') . '/jobs';
            if (DIRECTORY_SEPARATOR === '/' && !file_exists($vault)) {
                // Distinguish an uncreated vault from one hidden by an unsearchable ancestor.
                $ancestor = dirname($vault);
                while (!file_exists($ancestor) && dirname($ancestor) !== $ancestor) {
                    $ancestor = dirname($ancestor);
                }
                if (is_dir($ancestor) && !is_executable($ancestor)) {
                    return true;
                }
            }
            // Listing a POSIX directory does not imply permission to look up its active marker.
            foreach ([$vault, $jobs] as $directory) {
                if (is_link($directory) || (file_exists($directory) && (!is_dir($directory)
                    || !is_readable($directory) || (DIRECTORY_SEPARATOR === '/' && !is_executable($directory))))) {
                    return true;
                }
            }
            if (file_exists($jobs . '/.active') || is_link($jobs . '/.active')) {
                return true;
            }
        }
        return false;
    }

    /** Serialize destructive inventories against another cleanup or a new incremental capture. */
    private function withRestoreInventoryLock(int $mode, callable $work): array
    {
        $root = $this->restoreDirectory();
        $path = $root . '/.dependencies.lock';
        $handle = is_link($root) || is_link($path) ? false : @fopen($path, 'c+b');
        if (!is_resource($handle)) {
            return ['ok' => false, 'message' => 'Could not open the restore point storage lock.'];
        }
        try {
            if (!flock($handle, $mode | LOCK_NB)) {
                return ['ok' => false, 'busy' => true, 'message' => 'Restore point storage is busy. Retry after the current operation finishes.'];
            }
            return $work();
        } finally {
            fclose($handle);
        }
    }

    /**
     * An incremental point needs every point before it. Without a new full point, the first one could never expire.
     * The old points stay until the retention policy no longer needs any of them.
     *
     * @param array<string,mixed> $base
     */
    private function retentionNeedsNewChain(array $base): bool
    {
        $mode = $this->settings->retentionMode();
        $remote = self::driveOnly() ? BackupStorageManager::fromWordPress()->driveParents() : [];
        if ($mode === 'unlimited' && $remote === []) {
            return false;
        }
        $limit = max(2, $this->settings->retentionCount());
        $cutoff = time() - $this->settings->retentionDays() * 86400;
        $seen = [];
        $counted = 0;
        while (true) {
            $id = (string) ($base['restore_id'] ?? '');
            $seen[$id] = true;
            $info = $this->restorePointInfoFromDirectory($id);
            // The limit covers Drive copies only when the owner chose that.
            $limited = $mode !== 'unlimited' && (!isset($remote[$id]) || $this->settings->retentionDrive());
            $counted += $limited ? 1 : 0;
            if (($remote !== [] && count($seen) >= self::DRIVE_CHAIN_POINTS)
                || ($limited && ($mode === 'days' ? $info !== null && strtotime($info['created_at']) < $cutoff : $counted >= $limit))) {
                return true;
            }
            $parent = (string) ($base['base_restore_id'] ?? '');
            $base = $parent === '' || isset($seen[$parent]) ? null : ($this->manifestById($parent, 'local')
                ?? (isset($remote[$parent]) ? ['restore_id' => $parent, 'base_restore_id' => $remote[$parent]] : null));
            if ($base === null) {
                return false;
            }
        }
    }

    /** A failed capture never resumes. Remove its partial copy before the next one starts. */
    private function removeFailedRestorePoints(): void
    {
        $this->withRestoreInventoryLock(LOCK_EX, function (): array {
            $root = $this->restoreDirectory();
            $failed = array_filter((array) @scandir($root), function ($id) use ($root): bool {
                return is_string($id) && $this->restorePointInfoFromDirectory($id) !== null && !is_link($root . '/' . $id)
                    && $this->failedCapture($id);
            });
            if ($failed === []) {
                return ['ok' => true];
            }
            $inventory = $this->verifiedCleanupInventory($root);
            foreach ($failed as $id) {
                $point = $inventory['points'][$id] ?? [];
                if (!empty($point['failed']) && empty($point['scheduled']) && self::pointsOfOtherSites([$point]) === []) {
                    $this->deleteFailedRestorePoint($root, $id);
                }
            }
            return ['ok' => true];
        });
    }

    /** Only a signed job that ended in failure, without a finished manifest. */
    private function failedCapture(string $id): bool
    {
        $manifest = $this->storage->restoreManifest($this->restoreDirectory() . '/' . $id);
        $path = $this->restoreJobPath($id);
        if ($manifest === '' || file_exists($manifest) || is_link($manifest) || $path === '' || is_link($path) || !is_file($path)) {
            return false;
        }
        $job = $this->readJson($path);

        return ($job['restore_id'] ?? '') === $id && ($job['status'] ?? '') === 'failed' && $this->jobChecksumValid($job);
    }

    private function deleteFailedRestorePoint(string $root, string $id): array
    {
        $lock = $this->databaseBackups->openCaptureLock($id);
        if (!is_resource($lock)) {
            return ['ok' => false, 'failed_files' => 1];
        }
        $deleted = ['ok' => false, 'failed_files' => 1];
        try {
            // Check again while no worker can write this job.
            if ($this->failedCapture($id)) {
                $deleted = $this->deleteDirectoryInsideRoot($root . '/' . $id, $root, true);
            }
            return $deleted;
        } finally {
            $this->databaseBackups->closeCaptureLock($lock, $id, !empty($deleted['ok']));
        }
    }

    private function pruneByRetentionPolicy(): array
    {
        $root = $this->restoreDirectory();
        $inventory = $this->verifiedCleanupInventory($root);
        if (!isset($inventory['points'])) {
            \ShieldX\Support\ErrorLog::write('Restore point retention was deferred. ' . $inventory['message']);
            return $inventory;
        }
        // Only the site that made a restore point may let it expire.
        $others = self::pointsOfOtherSites($inventory['points']);
        $points = array_diff_key($inventory['points'], $others);
        $checked = [];
        $keep = $this->retainedPoints($points, function (string $id) use ($points, &$checked): bool {
            return $checked[$id] = $checked[$id] ?? $this->verifiedLocalPoint($id, $points[$id]);
        });
        return $this->pruneRestorePoints($root, $inventory['points'], $keep + $others);
    }

    /** Copied sites can still share one backup folder. A site that moved or was deleted is not another site. */
    private static function pointsOfOtherSites(array $points): array
    {
        $known = [];

        return array_filter($points, static function (array $point) use (&$known): bool {
            $root = $point['root'] ?? '';
            $known[$root] = $known[$root] ?? ($root !== '' && SiteIdentity::isOtherSite($root) !== false);

            return $known[$root];
        });
    }

    /**
     * The points that automatic cleanup must keep, for local points and for Google Drive copies.
     * Besides the limit of the owner, these always stay, whatever their age: in each group the newest usable point, the newest
     * one with files, with a database and with both, and every point that a kept one needs.
     *
     * @param array<string,array<string,mixed>> $points
     * @param callable(string):bool $confirmed Whether the stored files of a point are still there.
     * @return array<string,array<string,mixed>>
     */
    private function retainedPoints(array $points, callable $confirmed): array
    {
        uasort($points, [self::class, 'newestFirst']);
        $usable = array_filter($points, static function (array $point): bool {
            return $point['usable'] && !$point['pending'] && !$point['failed'] && !$point['quarantine'];
        });
        $days = $this->settings->retentionMode() === 'days';
        $cutoff = time() - $this->settings->retentionDays() * 86400;
        $keep = [];
        if (!$days) {
            $count = $this->settings->retentionCount();
            // Small points must never use up the number that the owner chose for backups of the whole site.
            $keep = self::newestInGroup($points, 'site', $count) + self::newestInGroup($points, 'folder', $count)
                + self::newestInGroup($points, 'partial', $count) + self::newestInGroup($points, 'change', max(self::CHANGE_POINTS_KEPT, $count));
        }
        foreach ($points as $id => $point) {
            if (!$point['failed'] && ($point['group'] === '' || $point['pending'] || $point['quarantine']
                || ($days && $point['created'] >= $cutoff))) {
                $keep[$id] = $point;
            }
        }
        foreach (['site', 'folder', 'partial', 'change'] as $group) {
            foreach ([['usable'], ['has_files'], ['has_database'], ['has_files', 'has_database'], ['ready']] as $content) {
                $older = array_filter($usable, static function (array $point) use ($group, $content): bool {
                    return $point['group'] === $group && count(array_filter(array_intersect_key($point, array_flip($content)))) === count($content);
                });
                $keep = self::withParents($points, $keep);
                $found = null;
                // Keep every point down to the first one that is certainly good. Without one, all of them stay.
                foreach ($older as $id => $point) {
                    if (array_diff_key($older, $keep) === [] || ($found !== null && !self::sameMoment($point, $found))) {
                        break;
                    }
                    $keep[$id] = $point;
                    unset($older[$id]);
                    if ($found === null && array_diff_key($older, $keep) !== [] && $confirmed((string) $id)) {
                        $found = $point;
                    }
                }
            }
        }

        return self::withParents($points, $keep);
    }

    /** @param array<string,array<string,mixed>> $points @param array<string,array<string,mixed>> $keep @return array<string,array<string,mixed>> */
    private static function withParents(array $points, array $keep): array
    {
        foreach ($keep as $point) {
            for ($id = $point['parent']; $id !== '' && isset($points[$id]) && !isset($keep[$id]); $id = $points[$id]['parent']) {
                $keep[$id] = $points[$id];
            }
        }

        return $keep;
    }

    /** @param array<string,mixed> $a @param array<string,mixed> $b */
    private static function newestFirst(array $a, array $b): int
    {
        return ($b['created'] <=> $a['created']) ?: strcmp($b['created_us'], $a['created_us']);
    }

    /**
     * A legacy point without fractional time could be anywhere in its second.
     *
     * @param array<string,mixed> $a
     * @param array<string,mixed> $b
     */
    private static function sameMoment(array $a, array $b): bool
    {
        return $a['created'] === $b['created'] && ($a['created_us'] === '' || $b['created_us'] === '' || $a['created_us'] === $b['created_us']);
    }

    /** @param array<string,array<string,mixed>> $points Newest first. @return array<string,array<string,mixed>> */
    private static function newestInGroup(array $points, string $group, int $count): array
    {
        $byAge = array_filter($points, static function (array $point) use ($group): bool {
            return !$point['pending'] && !$point['failed'] && $point['group'] === $group
                // A quarantined original is always kept, so it does not count.
                && ($group !== 'change' || !$point['quarantine']);
        });
        $keep = array_slice($byAge, 0, $count, true);
        $boundary = end($keep);

        return $keep + array_filter($byAge, static function (array $point) use ($boundary): bool {
            return $boundary !== false && self::sameMoment($point, $boundary);
        });
    }

    /**
     * Signed metadata names what a point holds, but does not prove that the files or the database still exist.
     *
     * @param array<string,mixed> $point
     */
    private function verifiedLocalPoint(string $id, array $point): bool
    {
        if ($point['group'] === 'change' || !$point['has_files']) {
            return true;
        }
        if ($point['ready']) {
            return $this->verifiedRecoverySnapshot($id);
        }
        try {
            $manifest = $this->manifestById($id, 'local');
            $chain = $manifest !== null ? $this->restoreManifestChain($manifest, 'local') : [];
            if ($chain === [] || $this->restoreRootError($chain) !== '') {
                return false;
            }
            foreach ($chain as $part) {
                if (!empty($part['truncated']) || $this->restoreSnapshotIntegrityErrors($part, $this->restoreDirectory() . '/' . $part['restore_id'] . '/files', true, null) !== []) {
                    return false;
                }
            }

            return !$point['has_database']
                || is_array($this->databaseBackups->restorePackageMetadata($point['database'], false, true, '', $manifest['database_backup']));
        } catch (\Throwable $error) {
            return false;
        }
    }

    public static function cleanupBlockerMessage(): string
    {
        $issue = get_option(self::CLEANUP_ISSUE_OPTION, []);
        return is_array($issue) ? self::describeCleanupIssue($issue) : '';
    }

    private static function describeCleanupIssue(array $issue): string
    {
        $reason = $issue['reason'] ?? '';
        if ($reason === 'inventory') {
            return __('Cleanup paused because the restore point directory could not be listed. Check storage access and retry.', 'xerotact-shield-x-security');
        }
        $id = $issue['restore_id'] ?? '';
        $idPattern = '/\Arestore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}\z/';
        if (!is_string($id) || !preg_match($idPattern, $id)) {
            return '';
        }
        switch ($reason) {
            case 'directory':
                $detail = __('Its local entry is not a regular directory. Check the backup storage.', 'xerotact-shield-x-security');
                break;
            case 'missing':
                $detail = __('Its manifest is missing and no verified unfinished capture is available. Recover the manifest and retry.', 'xerotact-shield-x-security');
                break;
            case 'unreadable':
                $detail = __('Its manifest could not be read. Check storage access and retry.', 'xerotact-shield-x-security');
                break;
            case 'malformed':
                $detail = __('Its manifest contains invalid data. Recover a verified copy and retry.', 'xerotact-shield-x-security');
                break;
            case 'signature':
                $detail = __('Its manifest signature could not be verified. Check the signing key and recover a verified copy if needed.', 'xerotact-shield-x-security');
                break;
            case 'metadata':
                $detail = __('Its manifest has an unexpected ID, format, or dependency. Inspect the original backup metadata.', 'xerotact-shield-x-security');
                break;
            case 'baseline':
                $base = $issue['base_restore_id'] ?? '';
                if (!is_string($base) || !preg_match($idPattern, $base)) {
                    return '';
                }
                /* translators: %s: validated ID of a missing local baseline. */
                $detail = sprintf(__('Its required local baseline %s is missing. Recover the baseline and retry.', 'xerotact-shield-x-security'), $base);
                break;
            case 'cycle':
                $detail = __('Its dependency chain contains a cycle. Inspect the original backup metadata.', 'xerotact-shield-x-security');
                break;
            default:
                return '';
        }
        /* translators: 1: validated restore point ID, 2: reason cleanup paused and suggested action. */
        return sprintf(__('Cleanup paused for %1$s. %2$s', 'xerotact-shield-x-security'), $id, $detail);
    }

    /** Keep the source pinned across requests, even if WordPress rejects the progress option. */
    public function saveScheduledCheckpoint(array $state): bool
    {
        $state['kind'] = 'scheduled_restore_point';
        $state['job_checksum'] = $this->jobChecksum($state);
        $path = $this->storage->sensitiveFile($this->restoreDirectory() . '/scheduled-progress.json', true);
        $json = wp_json_encode($state, JSON_UNESCAPED_SLASHES);
        return $path !== '' && $state['job_checksum'] !== '' && is_string($json) && $this->writeJsonFile($path, $json);
    }

    /** An empty array means absent. Null means cleanup and scheduling must stop. */
    public function scheduledCheckpoint(): ?array
    {
        clearstatcache();
        $path = $this->storage->sensitiveFile($this->restoreDirectory() . '/scheduled-progress.json');
        if ($path === '' || is_link($path)) {
            return null;
        }
        if (!file_exists($path)) {
            return [];
        }
        if (!is_file($path) || !is_readable($path) || filesize($path) > 4096) {
            return null;
        }
        $state = $this->readJson($path);
        if (($state['kind'] ?? '') !== 'scheduled_restore_point' || !$this->jobChecksumValid($state)
            || !is_string($state['restore_id'] ?? null) || $this->restorePointInfoFromDirectory($state['restore_id']) === null) {
            return null;
        }
        unset($state['kind'], $state['job_checksum']);
        return $state;
    }

    /** A job file remains until its restore point is complete. */
    public function hasUnfinishedCreate(string $restoreId): bool
    {
        $path = $this->restoreJobPath($restoreId);

        return $path !== '' && is_file($path);
    }

    public function clearScheduledCheckpoint(): bool
    {
        $path = $this->storage->sensitiveFile($this->restoreDirectory() . '/scheduled-progress.json');
        return $path !== '' && !is_link($path) && (!file_exists($path) || (is_file($path) && $this->deletePrivateFile($path)));
    }

    /** Called under the inventory lock so the last verified state also reaches the admin page. */
    private function verifiedCleanupInventory(string $root, string $verifiedRemoteLeaf = ''): array
    {
        if (self::isolatedRestoreActive()) {
            return ['ok' => false, 'message' => __('Restore point cleanup is on hold. Finish or roll back the active Recovery job first.', 'xerotact-shield-x-security')];
        }
        $checkpoint = $this->scheduledCheckpoint();
        if ($checkpoint === null) {
            return ['ok' => false, 'message' => __('Cleanup paused because scheduled backup progress could not be verified.', 'xerotact-shield-x-security')];
        }
        if (ScheduledTransferQueue::unreadable(ScheduledRestorePointRunner::HOOK)) {
            return ['ok' => false, 'message' => __('Cleanup paused because the upload queue needs repair.', 'xerotact-shield-x-security')];
        }
        $inventory = $this->cleanupInventory($root, $verifiedRemoteLeaf);
        $state = $checkpoint ?: get_option(ScheduledRestorePointRunner::PROGRESS_OPTION, []);
        $pending = array_keys(ScheduledTransferQueue::pending(ScheduledRestorePointRunner::HOOK));
        $pending[] = $state['restore_id'] ?? '';
        foreach ($pending as $id) {
            if (is_string($id) && isset($inventory['points'][$id])) {
                $inventory['points'][$id]['scheduled'] = true;
            }
        }
        $previous = get_option(self::CLEANUP_ISSUE_OPTION, false);
        if (isset($inventory['points'])) {
            if ($previous !== false) {
                delete_option(self::CLEANUP_ISSUE_OPTION);
            }
            return $inventory;
        }
        if ($previous !== $inventory) {
            update_option(self::CLEANUP_ISSUE_OPTION, $inventory, false);
        }
        return ['ok' => false, 'message' => self::describeCleanupIssue($inventory)];
    }

    /** Authenticate every local dependency before removing files. Keep only bounded metadata per point. */
    private function cleanupInventory(string $root, string $verifiedRemoteLeaf = ''): array
    {
        $names = @scandir($root);
        if (!is_array($names)) {
            return ['reason' => 'inventory'];
        }
        $points = [];
        foreach ($names as $id) {
            $info = $this->restorePointInfoFromDirectory($id);
            if ($info === null) {
                continue;
            }
            $directory = $root . '/' . $id;
            if (is_link($directory) || !is_dir($directory)) {
                return ['reason' => 'directory', 'restore_id' => $id];
            }
            $pending = $failed = false;
            $path = $this->storage->restoreManifest($directory);
            if ($path !== '' && !file_exists($path) && !is_link($path)) {
                // A signed, unfinished capture identifies its base before its final manifest exists.
                $job = $this->readJson($this->restoreJobPath($id));
                if (($job['restore_id'] ?? '') === $id && $this->jobChecksumValid($job)
                    && in_array($job['status'] ?? '', ['running', 'paused', 'failed'], true)
                    && is_array($job['manifest'] ?? null)) {
                    $manifest = $job['manifest'];
                    $failed = $job['status'] === 'failed';
                    $pending = !$failed;
                } else {
                    return ['reason' => 'missing', 'restore_id' => $id];
                }
            } else {
                $manifest = $this->readJson($path, $readFailure);
                if ($readFailure !== '') {
                    return ['reason' => $readFailure, 'restore_id' => $id];
                }
                if (!$this->manifestHmacValid($manifest)) {
                    return ['reason' => 'signature', 'restore_id' => $id];
                }
            }
            if (($manifest['restore_id'] ?? '') !== $id
                || !in_array($manifest['format'] ?? 'shieldx-restore-point-v1', ['shieldx-restore-point-v1', 'shieldx-restore-point-v2'], true)) {
                return ['reason' => 'metadata', 'restore_id' => $id];
            }
            $mode = $manifest['snapshot_mode'] ?? 'full';
            $parent = $manifest['base_restore_id'] ?? '';
            if (!in_array($mode, ['full', 'targeted', 'incremental'], true) || !is_string($parent)
                || ($mode === 'incremental') !== ($parent !== '')
                || ($parent !== '' && ($this->restorePointInfoFromDirectory($parent)['restore_id'] ?? '') !== $parent)) {
                return ['reason' => 'metadata', 'restore_id' => $id];
            }
            if ($failed) {
                // It can never be finished or restored, so it does not need its base.
                $parent = '';
            }
            $stamp = $manifest['created_us'] ?? '';
            $capture = '';
            $copies = 0;
            // Very old manifests have no scope. They always covered the site.
            $scope = isset($manifest['snapshot_scope']) ? self::effectiveScope($manifest) : 'full_site';
            if (!$pending && !$failed && in_array($scope, ['full_site', self::IMPORTANT_FILES, 'selected_paths'], true)) {
                // Incrementals with zero changed files still retain their entire parent chain.
                $copies = (int) ($manifest['hashes_count'] ?? $manifest['files_count'] ?? count((array) ($manifest['files'] ?? [])));
                $capture = $parent !== '' || $copies > 0 ? 'files' : 'empty';
            }
            $databaseId = (string) ($manifest['database_backup']['backup_id'] ?? '');
            // Count what is really there. A point without its copies or its database archive cannot replace an older one.
            $hasFiles = $capture === 'files' && ((int) $copies < 1 || is_dir($directory . '/files'));
            $archive = $capture !== '' && $databaseId !== '' ? $this->storage->sensitiveFile($this->storage->baseDir() . '/db-backups/' . $databaseId . '.zip') : '';
            $hasDatabase = $archive !== '' && is_file($archive);
            $points[$id] = [
                'has_files' => $hasFiles, 'has_database' => $hasDatabase,
                'usable' => !$pending && !$failed && empty($manifest['truncated']) && ($capture === '' ? ($manifest['scope_status'] ?? '') === 'sealed'
                    : $hasFiles || $hasDatabase || !isset($manifest['snapshot_scope'])),
                'group' => $capture === '' ? 'change' : self::contentGroup($scope, !isset($manifest['snapshot_scope']) || self::copiedWholeFolder($manifest),
                    empty($manifest['truncated']) && ($capture === 'files' || !isset($manifest['snapshot_scope']))),
                'ready' => $capture === 'files' && isset($manifest['snapshot_scope']) && $scope === 'full_site'
                    && $databaseId !== '' && empty($manifest['truncated']),
                'created_us' => is_string($stamp) && preg_match('/^[0-9]{16}$/D', $stamp) ? $stamp : '',
                'parent' => $parent, 'created' => (int) strtotime($info['created_at']), 'children' => 0,
                'database' => (string) ($manifest['database_backup']['backup_id'] ?? ($pending || $failed ? ($job['database_backup_id'] ?? '') : '')),
                'root' => is_string($manifest['root'] ?? null) ? $manifest['root'] : '',
                'hmac' => $manifest['manifest_hmac'] ?? '', 'pending' => $pending, 'failed' => $failed, 'quarantine' => QuarantineBackup::requiresRetention($manifest),
            ];
        }
        foreach ($points as $id => $point) {
            $parent = $point['parent'];
            if ($parent !== '') {
                if (!isset($points[$parent])) {
                    // Only this upload may have a verified Drive-only parent.
                    if ($id === $verifiedRemoteLeaf) {
                        $points[$id]['parent'] = '';
                        continue;
                    }
                    $remote = $remote ?? BackupStorageManager::fromWordPress()->driveParents();
                    if (isset($remote[$parent])) {
                        // With Drive-only storage the base is in Drive. The parent name still protects that copy.
                        continue;
                    }
                    return ['reason' => 'baseline', 'restore_id' => $id, 'base_restore_id' => $parent];
                }
                ++$points[$parent]['children'];
            }
        }
        // Child-first order protects ancestors if deleting a child subsequently fails.
        $leaves = array_keys(array_filter($points, static function (array $point): bool {
            return $point['children'] === 0;
        }));
        $ordered = [];
        while ($leaves !== []) {
            $id = array_pop($leaves);
            $ordered[$id] = $points[$id];
            $parent = $points[$id]['parent'];
            if ($parent !== '' && isset($points[$parent]) && --$points[$parent]['children'] === 0) {
                $leaves[] = $parent;
            }
        }
        if (count($ordered) !== count($points)) {
            foreach ($points as $id => $point) {
                if ($point['children'] > 0) {
                    return ['reason' => 'cycle', 'restore_id' => $id];
                }
            }
        }
        return ['points' => $ordered];
    }

    private function pruneRestorePoints(string $root, array $points, array $keep): array
    {
        $result = ['ok' => true, 'deleted_restore_points' => 0, 'skipped_restore_points' => 0,
            'skipped_active_restore_points' => 0, 'skipped_required_restore_points' => 0,
            'deleted_files' => 0, 'deleted_bytes' => 0, 'failed_files' => 0];
        $required = [];
        foreach ($points as $id => $point) {
            if (!isset($keep[$id])) {
                if ($point['pending'] || !empty($point['scheduled']) || $this->hasActiveProgressiveRestorePointJob($root . '/' . $id, $root)) {
                    ++$result['skipped_active_restore_points'];
                } elseif (isset($required[$id]) || $point['quarantine']) {
                    ++$result['skipped_required_restore_points'];
                } else {
                    $deleted = $this->deleteVerifiedRestorePoint($root, $id, $point);
                    foreach (['deleted_files', 'deleted_bytes', 'failed_files'] as $key) {
                        $result[$key] += (int) ($deleted[$key] ?? 0);
                    }
                    if (!empty($deleted['ok'])) {
                        ++$result['deleted_restore_points'];
                        continue;
                    }
                    $result['ok'] = false;
                }
                ++$result['skipped_restore_points'];
            }
            if ($point['parent'] !== '') {
                $required[$point['parent']] = true;
            }
        }
        $released = $this->releaseRetiredCaptures();
        $result['deleted_files'] += $released['files'];
        $result['deleted_bytes'] += $released['bytes'];
        return $result;
    }

    private function deleteVerifiedRestorePoint(string $root, string $id, array $point, bool $retainedOnDrive = false): array
    {
        if ($point['failed']) {
            return $this->deleteFailedRestorePoint($root, $id);
        }
        $manifest = $this->manifestById($id, 'local');
        if ($manifest === null || !hash_equals($point['hmac'], (string) ($manifest['manifest_hmac'] ?? ''))
            || QuarantineBackup::requiresRetention($manifest)) {
            return ['ok' => false, 'failed_files' => 1];
        }
        $remote = BackupStorageManager::fromWordPress();
        if ($remote->madeHere($manifest)) {
            // A copied site has the same upload record, but the files in Drive can belong to the original.
            $remote->releaseUnfinishedUpload($id, $root . '/' . $id, $point['database']);
        }
        $removed = $this->deleteScopedRestoreDirectory($root . '/' . $id, $root, $manifest);
        if (!$retainedOnDrive && !empty($removed['ok'])) {
            BackupIntegrity::retired('point', $id);
        }
        return $removed;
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
        $valid = ($manifest['restore_id'] ?? '') === $restoreId && $this->manifestHmacValid($manifest);
        if (!$valid && $source === 'auto') {
            if (!BackupStorageManager::fromWordPress()->ensureRestorePointLocal($restoreId)) {
                return null;
            }

            $manifest = $this->readJson($this->storage->restoreManifest($this->restoreDirectory() . '/' . $restoreId));
            $valid = ($manifest['restore_id'] ?? '') === $restoreId && $this->manifestHmacValid($manifest);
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
        return DatabaseBackupManager::backupCleanupCutoff($beforeDate);
    }

    /**
     * @return array{restore_id:string,created_at:string}|null
     */
    private function restorePointInfoFromDirectory(string $directory): ?array
    {
        $restoreId = basename($directory);
        if (!preg_match('/\Arestore-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2})([0-9]{2})-[a-f0-9]{32}\z/', $restoreId, $matches)) {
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

    /**
     * @param string[] $paths
     * @return string[]
     */
    private function newestManifestPaths(array $paths): array
    {
        $files = [];
        foreach ($paths as $path) {
            $files[basename(dirname($path))] = $path;
        }
        $ordered = [];
        foreach ($this->newestRestoreIds($files) as $id) {
            $ordered[] = $files[$id];
        }
        return $ordered;
    }

    /**
     * Read only a bounded header for local IDs that share a second.
     * @param array<string,string> $files
     * @param array<string,string> $remote
     * @return string[]
     */
    private function newestRestoreIds(array $files, array $remote = []): array
    {
        $ids = array_keys($files + $remote);
        rsort($ids, SORT_STRING);
        for ($start = 0, $n = count($ids); $start < $n; $start = $end) {
            $end = $start + 1;
            while ($end < $n && strncmp($ids[$start], $ids[$end], 23) === 0) {
                ++$end;
            }
            if ($end === $start + 1) {
                continue;
            }
            $order = [];
            for ($i = $start; $i < $end; ++$i) {
                $id = $ids[$i];
                $order[$id] = $remote[$id] ?? '';
                if (isset($files[$id])) {
                    $header = @file_get_contents($files[$id], false, null, 0, 512);
                    if (is_string($header) && preg_match('/^    "created_us": "([0-9]{16})",$/m', $header, $match)) {
                        $order[$id] = $match[1];
                    }
                }
            }
            uksort($order, static function (string $a, string $b) use ($order): int {
                return strcmp($order[$b], $order[$a]) ?: strcmp($b, $a);
            });
            foreach (array_keys($order) as $i => $id) {
                $ids[$start + $i] = $id;
            }
        }
        return $ids;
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

        if ($this->failedCapture(basename($realDirectory))) {
            return false;
        }

        $modified = filemtime($jobPath);

        return is_int($modified) && $modified >= (time() - 7200);
    }

    /**
     * A failed capture has a signed job instead of a manifest. It stays until everything else is removed.
     *
     * @return array{ok:bool,deleted_files:int,deleted_bytes:int,failed_files:int}
     */
    private function deleteDirectoryInsideRoot(string $path, string $root, bool $failedCapture = false): array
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
            $manifest = $failedCapture ? $this->storage->sensitiveFile($real . '/job.json') : $this->storage->restoreManifest($real);
            if ($manifest === '' || is_link($manifest) || !is_file($manifest)
                || !self::canPruneDirectory($root) || !self::canPruneDirectory($real)) {
                throw new \RuntimeException('Restore point storage is unavailable.');
            }
            // Preflight the whole tree before touching siblings. Stream both passes to bound memory.
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($real, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iterator as $item) {
                if (!$this->pathInsideRootByString($item->getPathname(), $real)
                    || (!$item->isLink() && $item->isDir() && !self::canPruneDirectory($item->getPathname()))) {
                    throw new \RuntimeException('Restore point contents cannot be removed safely.');
                }
            }

            // Keep the signed manifest available for inventory and retry if any payload removal fails.
            foreach ($iterator as $item) {
                $itemPath = $item->getPathname();
                if (!$this->pathInsideRootByString($itemPath, $real)) {
                    ++$failedFiles;
                    break;
                }
                if (str_replace('\\', '/', $itemPath) === str_replace('\\', '/', $manifest)) {
                    continue;
                }
                if (!$item->isLink() && $item->isDir()) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Private restore point subdirectory.
                    if (!@rmdir($itemPath)) {
                        ++$failedFiles;
                        break;
                    }
                    continue;
                }
                $size = !$item->isLink() && $item->isFile() ? max(0, (int) $item->getSize()) : 0;
                if (!$this->deletePrivateFile($itemPath)) {
                    ++$failedFiles;
                    break;
                }
                ++$deletedFiles;
                $deletedBytes += $size;
            }
            unset($iterator);
            if ($failedFiles === 0) {
                $size = (int) filesize($manifest);
                $entries = @scandir($real);
                if (!$entries || array_values(array_diff($entries, ['.', '..'])) !== [basename($manifest)]
                    || !$this->finishDirectoryRemoval($real, $manifest, $size)) {
                    ++$failedFiles;
                } else {
                    ++$deletedFiles;
                    $deletedBytes += $size;
                }
            }
        } catch (\Throwable $error) {
            // RecursiveDirectoryIterator can fail lazily when entering a nested directory.
            ++$failedFiles;
        }

        return [
            'ok' => $failedFiles === 0,
            'deleted_files' => $deletedFiles,
            'deleted_bytes' => $deletedBytes,
            'failed_files' => $failedFiles,
        ];
    }

    /** A late writer can prevent rmdir even after the final directory listing. */
    private function finishDirectoryRemoval(string $directory, string $manifest, int $size): bool
    {
        $rollback = FileStorage::temporaryFile(dirname($directory), 'cleanup-manifest');
        if ($rollback === null) {
            return false;
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy -- Private same-filesystem rollback copy.
            if (!@copy($manifest, $rollback) || filesize($rollback) !== $size) {
                return false;
            }
            try {
                if (!$this->deletePrivateFile($manifest)) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Empty private restore point directory.
                return @rmdir($directory);
            } finally {
                clearstatcache();
                if (is_dir($directory) && !is_link($directory) && !file_exists($manifest) && !is_link($manifest)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Restore the signed inventory record for a later retry.
                    if (!@rename($rollback, $manifest)) {
                        \ShieldX\Support\ErrorLog::write('SHIELD-X could not restore the cleanup manifest. The private rollback copy was retained.');
                        $rollback = null;
                    }
                }
            }
        } finally {
            if ($rollback !== null) {
                $this->removeTemporaryFile($rollback);
            }
        }
    }

    private static function canPruneDirectory(string $path): bool
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Require permission to remove entries in private backup storage.
        return is_readable($path) && is_writable($path) && (DIRECTORY_SEPARATOR !== '/' || is_executable($path));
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
        if (!BackupSync::available() || is_link($directory) || is_link($path)) { return false; }
        $handle = @fopen($path, 'rb');
        if (!is_resource($handle)) { return false; }
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || !BackupSync::sync($handle)) { return false; }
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
            if (!@chmod($tmp, 0600) || fwrite($file, $json) !== strlen($json) || !fflush($file) || !BackupSync::sync($file)) {
                return false;
            }
        } finally { fclose($file); }
        if (!@rename($tmp, $directory . '/db-reference-v3.json')) { @unlink($tmp); return false; }
        $parent = @fopen($directory, 'r');
        if (!is_resource($parent)) { return false; }
        try { return @BackupSync::sync($parent); } finally { fclose($parent); }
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
            // An existing file with this name is left from a batch that stopped before it saved its progress.
            if (!rename($temporary, $target)) {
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
                // Never leave a record out of a manifest that would still be signed as complete.
                if (is_resource($handle)) {
                    fclose($handle);
                    unlink($temporary);
                }
                return [];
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

    private function manifestPartPath(string $restoreId, string $relative, string $directory = ''): string
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1
            || preg_match('#^parts/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\\.jsonl$#', $relative) !== 1) {
            return '';
        }

        $directory = $directory !== '' ? $directory : $this->restoreDirectory() . '/' . $restoreId;
        $root = realpath($directory);
        $parent = realpath($directory . '/parts');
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
                return $this->withCurrentPaths($restoreId, $decoded);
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
        if (isset($original, $decoded) && is_string($original) && is_array($decoded) && !array_key_exists('job_checksum', $decoded)) {
            if (!$this->durableJobs->rebuildUnsignedFile($path, $original, function () use ($restoreId, $durable): bool {
                return $this->writeRestoreJob($restoreId, $durable);
            })) {
                return [];
            }
            (new \ShieldX\Security\AuditLogger($this->storage))->info('maintenance.job_resigned', ['job_id' => $restoreId]);
        }
        return $this->withCurrentPaths($restoreId, $durable);
    }

    /** A saved job can name an earlier storage folder. Copies must always go to the point that a restore reads. */
    private function withCurrentPaths(string $restoreId, array $job): array
    {
        $directory = $this->restoreDirectory() . '/' . $restoreId;
        foreach (['directory' => $directory, 'files_directory' => $directory . '/files'] as $name => $path) {
            if (isset($job[$name])) {
                $job[$name] = $path;
            }
        }
        if (($job['base_file_index_path'] ?? '') !== '') {
            $job['base_file_index_path'] = realpath($directory . '/base-index') ?: $directory . '/base-index';
        }
        if (($job['pending_queue_path'] ?? '') !== '') {
            $job['pending_queue_path'] = $this->pendingQueuePath($restoreId);
        }

        return $job;
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeRestoreJob(string $restoreId, array $job): bool
    {
        $path = $this->restoreJobPath($restoreId, true);
        return $this->writeRestoreJobAtPath($restoreId, $job, $path);
    }

    /** Publish the initial checkpoint and files directory together, after successful preflight. */
    private function publishInitialRestoreJob(string $restoreId, array $job): bool
    {
        $path = $this->restoreJobPath($restoreId, true);
        $stage = $this->restoreDirectory() . '/.starting-' . $restoreId;
        if ($path === '' || !@mkdir($stage, 0700)) {
            return false;
        }
        $checkpoint = $stage . '/' . basename($path);
        try {
            return mkdir($stage . '/files', 0700)
                && $this->writeRestoreJobAtPath($restoreId, $job, $checkpoint)
                && rename($stage, dirname($path));
        } finally {
            if (is_dir($stage)) {
                if (is_file($checkpoint)) {
                    $this->removeTemporaryFile($checkpoint);
                }
                @rmdir($stage . '/files');
                @rmdir($stage);
            }
        }
    }

    private function writeRestoreJobAtPath(string $restoreId, array $job, string $path): bool
    {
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
        if (file_put_contents($temporary, $json, LOCK_EX) !== strlen($json)) {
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
    private function readJson(string $path, ?string &$failure = null): array
    {
        if (!is_file($path) || !is_readable($path)) {
            $failure = 'unreadable';
            return [];
        }

        $raw = file_get_contents($path);
        if (!is_string($raw)) {
            $failure = 'unreadable';
            return [];
        }
        $decoded = \ShieldX\Support\Json::decodeArrayRaw($raw, 0);
        $failure = is_array($decoded) ? '' : 'malformed';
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

    private function newRestoreId(\DateTimeImmutable $created): string
    {
        return 'restore-' . $created->format('Ymd-His') . '-' . bin2hex(random_bytes(16));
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
        // A file name can start or end with a space, so the path stays exactly as it is on the disk.
        $path = str_replace('\\', '/', $path);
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

    /** Validate a slash-normalized relative path, allowing dots inside ordinary filenames. */
    public static function validSnapshotPath(string $relative): bool
    {
        return $relative !== '' && strpos($relative, "\0") === false && strpos($relative, '\\') === false
            && preg_match('~^(/|[A-Za-z]:)|(^|/)\.\.?(/|$)~', $relative) === 0;
    }

    private function absolutePath(string $relative): string
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');
        if (!self::validSnapshotPath($relative)) {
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
        if (!self::validSnapshotPath($relative)) {
            return '';
        }

        $folder = strrpos($relative, '/');
        $name = ($folder === false ? $relative : substr($relative, $folder + 1)) . self::SNAPSHOT_SUFFIX;
        if (strlen($name) > self::SNAPSHOT_NAME_BYTES) {
            // The manifest keeps the original name, and a restore uses only that one.
            $name = hash('sha256', $relative) . self::SNAPSHOT_SUFFIX;
        }

        return ($folder === false ? '' : substr($relative, 0, $folder + 1)) . $name;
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
        $hmac = $manifest['manifest_hmac'] ?? null;
        return is_string($hmac) && $hmac !== '' && hash_equals($hmac, $this->manifestHmac($manifest));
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

        return self::pathEqualsOrInside($path, $storage) || $this->isNetworkStoragePath($this->relativePath($path));
    }

    /**
     * Each site of a network can keep its private SHIELD-X folder inside the site files. Its records belong to that site
     * alone, so they never go into a restore point, and an older point that has them never puts them back.
     */
    private function isNetworkStoragePath(string $relative): bool
    {
        if (strpos($relative, 'shield-x') === false || !function_exists('is_multisite') || !is_multisite()) {
            return false;
        }
        if ($this->networkStoragePattern === '') {
            $uploads = function_exists('wp_upload_dir') ? (string) (wp_upload_dir(null, false)['basedir'] ?? '') : '';
            $uploads = (string) preg_replace('~(?:/sites/[0-9]+|/[0-9]+/files)$~D', '', str_replace('\\', '/', $uploads));
            $core = WordPressPaths::corePrefix();
            $core = $core === '' ? '' : trim($core, '/') . '/';
            $folders = [$core . 'wp-content/uploads', $core . 'wp-content/blogs.dir'];
            $root = $this->comparableRoot($this->rootPath());
            foreach ([$uploads, $this->contentPath() . '/uploads', $this->contentPath() . '/blogs.dir'] as $folder) {
                $real = WordPressPaths::canonicalPath($folder);
                $folders[] = $this->relativePath($folder);
                $folders[] = $real !== $root && self::pathEqualsOrInside($real, $root) ? substr($real, strlen($root) + 1) : '';
            }
            $folders = array_map(static function (string $folder): string {
                return preg_quote($folder, '~');
            }, array_unique(array_filter($folders, 'strlen')));
            $this->networkStoragePattern = '~^(?:(?:' . implode('|', $folders) . ')(?:/sites/[0-9]+|/[0-9]+/files)?/\.shield-x(?:-[a-f0-9]{32})?'
                . '|(?:' . preg_quote($core, '~') . ')?shield-x-storage(?:-[a-f0-9]{16})?)(?:/|$)~D';
        }

        return preg_match($this->networkStoragePattern, $relative) === 1;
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

    private function comparableRoot(string $root): string
    {
        $canonical = WordPressPaths::canonicalPath($root);

        return $canonical !== '' ? $canonical : WordPressPaths::normalizeDirectory($root);
    }

    /**
     * Files are stored relative to the site root. When WordPress lives in its own folder, older scheduled points
     * could use that folder instead, or change from one to the other halfway. Restoring them would overwrite the
     * wrong files. A site that moved to another path keeps the same relative layout and is not refused.
     *
     * @param array<int,array<string,mixed>> $chain
     */
    private function restoreRootError(array $chain): string
    {
        $root = $this->comparableRoot($this->rootPath());
        $core = defined('ABSPATH') ? $this->comparableRoot((string) ABSPATH) : '';
        // A linked WordPress folder can give a web request and the command line two unrelated roots.
        $folder = WordPressPaths::innerFolder();
        $inner = $root !== '' && $core !== $root && self::pathEqualsOrInside($core, $root) ? substr($core, strlen($root)) : '';
        foreach ($chain as $manifest) {
            $saved = $this->comparableRoot((string) ($manifest['root'] ?? ''));
            $wrong = $saved !== '' && $saved !== $root && (($core !== '' && ($saved === $core
                    || ($folder !== '' && $this->comparableRoot($saved . '/' . $folder) === $core)))
                || self::pathEqualsOrInside($saved, $root) || self::pathEqualsOrInside($root, $saved)
                || ($inner !== '' && substr($saved, -strlen($inner)) === $inner));
            if ($wrong || ($inner !== '' && empty($manifest['root_checked']) && $this->manifestMixesRoots($manifest, $root, $core))) {
                return __('This restore point saved its files relative to a different WordPress folder, so restoring them would overwrite the wrong files. No files or database tables were changed. You can restore its database tables separately, or create a new restore point.', 'xerotact-shield-x-security');
            }
            // A site that moved can be restored, because its earlier folder is gone.
            $other = SiteIdentity::isOtherSite((string) ($manifest['root'] ?? ''));
            if ($other || ($other === null && self::isOtherAddress((string) ($manifest['site_url'] ?? '')))) {
                /* translators: %s: folder of another WordPress site. */
                return sprintf(__('This restore point belongs to another WordPress site, in the folder %s, which still exists. No files or database tables were changed. Restore it from the SHIELD-X page of that site. If that folder is only an old copy of this site, rename or delete the folder and try again.', 'xerotact-shield-x-security'), (string) $manifest['root']);
            }
        }

        return '';
    }

    private static function isOtherAddress(string $address): bool
    {
        $clean = static function (string $url): string {
            return strtolower(rtrim((string) preg_replace('~^https?:~i', '', $url), '/'));
        };

        return $address !== '' && function_exists('site_url') && $clean($address) !== $clean((string) site_url());
    }

    /** @param array<string,mixed> $manifest */
    private function manifestMixesRoots(array $manifest, string $root, string $core): bool
    {
        // A point from before WordPress moved into its own folder has another site address and a correct layout.
        if (function_exists('site_url') && (string) wp_parse_url((string) ($manifest['site_url'] ?? ''), PHP_URL_PATH) !== (string) wp_parse_url(site_url(), PHP_URL_PATH)) {
            return false;
        }
        foreach ($this->manifestCollectionEntries($manifest, 'files') as $file) {
            $relative = trim(str_replace('\\', '/', (string) ($file['relative_path'] ?? '')), '/');
            if (empty($file['existed']) || preg_match('~^(wp-(?:admin|includes|content)(?=/)|wp-(?:load|settings|cron|login|blog-header)\.php$)~D', $relative, $match) !== 1) {
                continue;
            }
            if (!file_exists($root . '/' . $match[1]) && file_exists($core . '/' . $match[1])) {
                return true;
            }
        }

        return false;
    }

    private function rootPath(): string
    {
        $root = $this->rootDir !== '' ? $this->rootDir : WordPressPaths::siteRoot();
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

    private function existingParent(string $target): string
    {
        $parent = dirname($target);
        while (!file_exists($parent) && !is_link($parent)) {
            $next = dirname($parent);
            if ($next === $parent) {
                return '';
            }
            $parent = $next;
        }
        return $parent;
    }

    /** A queued child can appear absent if its parent lost search permission between batches. */
    private function assertMissingPathAccessible(string $path): void
    {
        $parent = $this->existingParent($path);
        if (!is_dir($parent) || !is_readable($parent) || (DIRECTORY_SEPARATOR === '/' && !is_executable($parent))) {
            $this->stopUnreadableDirectory($parent);
        }
    }

    /** Check the closest existing directory without creating anything during preflight. */
    private function canPrepareRestoreTarget(string $target): bool
    {
        if ($target === '' || (!is_link($target) && file_exists($target) && (!is_file($target) || !is_writable($target)))) {
            return false;
        }
        $parent = $this->existingParent($target);
        return $this->pathHasNoSymlinks($parent) && $this->restoreParentPathAllowed($parent) && is_writable($parent)
            && (DIRECTORY_SEPARATOR !== '/' || is_executable($parent));
    }

    private function copyWithTemporaryWrite(string $source, string $target, array $file): bool
    {
        $parent = dirname($target);

        if (!is_file($source) || !is_readable($source)) {
            return false;
        }

        if (!$this->restoreParentPathAllowed($parent) || !is_writable($parent) || (DIRECTORY_SEPARATOR === '/' && !is_executable($parent))) {
            return false;
        }

        clearstatcache(true, $target);
        $existing = !is_link($target) && file_exists($target);
        if ($existing && (!is_file($target) || !is_writable($target))) {
            return false;
        }
        $permissions = $existing ? @fileperms($target) : null;
        if ($permissions === false) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_tempnam -- Restore writes use same-directory temp files so rename publishes a complete file.
        $temporary = tempnam($parent, 'shieldx-restore-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        try {
            if (!copy($source, $temporary) || !$this->snapshotHashMatchesManifest($temporary, $file)) {
                return false;
            }
            if (!$this->preserveRestoreMode($temporary, is_int($permissions) ? $permissions & 0777 : $this->missingTargetMode($file))) {
                return false;
            }
            // Replace the directory entry only after verification, including for a symlink.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish.
            return rename($temporary, $target);
        } finally {
            $this->removeTemporaryRestoreFile($temporary);
        }
    }

    /** @return array{mode?:int} */
    private function capturedMode(string $path, bool $exists): array
    {
        $mode = $exists && DIRECTORY_SEPARATOR === '/' ? @fileperms($path) : false;

        // Never store execute-as-owner bits or write access for everyone.
        return is_int($mode) ? ['mode' => ($mode & 0775) | 0600] : [];
    }

    /** Permissions for a file that no longer exists. A new temporary file is readable by its owner only. */
    private function missingTargetMode(array $file): int
    {
        $mode = $file['mode'] ?? null;
        if (is_int($mode) && $mode > 0) {
            return ($mode & 0775) | 0600;
        }
        // Older restore points did not record permissions. Files with passwords stay private.
        if (preg_match('/^(?:wp-config.*|\.env.*)$/iD', basename((string) ($file['relative_path'] ?? ''))) === 1) {
            return 0600;
        }

        return defined('FS_CHMOD_FILE') ? ((int) FS_CHMOD_FILE & 0775) | 0600 : 0644;
    }

    private function preserveRestoreMode(string $temporary, int $mode): bool
    {
        // Only the private replacement is changed. Never relax host-managed live permissions.
        if (DIRECTORY_SEPARATOR !== '/') {
            return true;
        }
        if (!@chmod($temporary, $mode)) {
            return false;
        }
        clearstatcache(true, $temporary);
        $actual = @fileperms($temporary);
        return is_int($actual) && ($actual & 0777) === $mode;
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

    /** Logs keep growing during a restore. Putting an old copy back would lose entries and could never be verified. */
    private function isRuntimeLogPath(string $relative): bool
    {
        $name = strtolower(basename($relative));
        if (in_array($name, ['error_log', 'php_errorlog', 'debug.log', 'php_errors.log', 'php-errors.log'], true)) {
            return true;
        }
        $logs = [(string) ini_get('error_log'), defined('WP_DEBUG_LOG') && is_string(WP_DEBUG_LOG) ? WP_DEBUG_LOG : ''];
        foreach ($logs as $log) {
            // A code file is never treated as a log, whatever the server configuration says.
            if ($log !== '' && preg_match('/\.(?:php\d*|phtml|phar|inc|js|css|html?|htaccess|ini)$/i', $log) !== 1
                && $this->relativePath($log) === trim($relative, '/')) {
                return true;
            }
        }

        return false;
    }

    private function isProtectedRecoveryRuntimePath(string $relative): bool
    {
        $relative = trim(str_replace('\\', '/', $relative), '/');

        return $this->isNetworkStoragePath($relative) || in_array($relative, [
            'wp-content/shieldx-recovery-gateway.php',
            'wp-content/shieldx-recovery-gateway-own.php',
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

        $limit = 500;
        // Never cut a character in half. An invalid message could not be saved.
        while (isset($message[$limit]) && (ord($message[$limit]) & 0xC0) === 0x80) {
            --$limit;
        }

        return substr($message, 0, $limit);
    }
}
