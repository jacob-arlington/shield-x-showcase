<?php

declare(strict_types=1);

namespace ShieldX\Storage;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- SHIELD-X manages its own local storage tree under uploads for logs, cache, quarantine, and restore data.

use ShieldX\Support\Json;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\WordPressPaths;

final class FileStorage
{
    public const EXPOSURE_OPTION = 'shieldx_storage_exposed';
    public const FALLBACK_NAMES_OPTION = 'shieldx_fallback_names_used';
    public const FALLBACK_ID_OPTION = 'shieldx_storage_fallback_id';
    public const FALLBACK_MARKER_PREFIX = 'shieldx_storage_marker_';
    /** What the last web request used, and for which SHIELDX_STORAGE_DIR. A command-line task may not know which folder is served. */
    public const LOCATION_OPTION = 'shieldx_storage_location';
    private const MARKER_FILE = '.shield-x-storage.json';
    private const MARKER_VERSION = 2;

    /**
     * Per-request guard. Most SHIELD-X request paths need storage paths, but
     * only the first call should touch every directory/protection file.
     *
     * @var array<string,bool>
     */
    private static $ensured = [];

    /** @var string|null */
    private static $wordpressBaseDir;
    private static $wordpressExposed = false;
    private $exposed;

    /** @var string */
    private $baseDir;

    /**
     * @var string[]
     */
    private $children = ['cache', 'logs', 'profiles', 'jobs', 'jobs-v2', 'restore', 'restore-points', 'lockdown', 'quarantine', 'db-backups', 'shadow', 'remote-storage', 'addons', 'tmp'];

    public function __construct(string $baseDir, bool $exposed = false)
    {
        $this->exposed = $exposed;
        $this->baseDir = rtrim($baseDir, '/\\');
    }

    public static function fromWordPress(): self
    {
        if (self::$wordpressBaseDir !== null) {
            return new self(self::$wordpressBaseDir, self::$wordpressExposed);
        }

        $configured = self::acceptedConfiguredPath();
        [$path, $exposed] = $configured !== '' ? [$configured, false] : self::defaultStorage();
        $location = ['configured' => self::configuredStoragePath(), 'used' => $path];
        if (self::isWebRequest() && function_exists('get_option') && self::lastLocation() !== $location) {
            update_option(self::LOCATION_OPTION, $location, true);
        }

        return self::selectStorage($path, $exposed);
    }

    /** @return array{configured:string,used:string} */
    private static function lastLocation(): array
    {
        $saved = function_exists('get_option') ? get_option(self::LOCATION_OPTION, []) : [];

        return ['configured' => (string) ($saved['configured'] ?? ''), 'used' => (string) ($saved['used'] ?? '')];
    }

    private static function configuredStoragePath(): string
    {
        return defined('SHIELDX_STORAGE_DIR') ? trim((string) constant('SHIELDX_STORAGE_DIR')) : '';
    }

    /** The command line cannot tell which folder is served, so there it follows the web requests. */
    private static function acceptedConfiguredPath(): string
    {
        $path = self::safeConfiguredStoragePath(self::configuredStoragePath());
        if ($path === '' || self::isWebRequest()) {
            return $path;
        }
        // A new setting is accepted until a web request has decided about it.
        $last = self::lastLocation();

        return $last['configured'] === self::configuredStoragePath() && $last['used'] !== $path ? '' : $path;
    }

    /** Only a web request knows the served folder. WP-CLI reports the WordPress folder instead. */
    private static function isWebRequest(): bool
    {
        return !PrivateStoragePath::isCommandLine() && PrivateStoragePath::documentRoot() !== '';
    }

    /**
     * Every request type must find the same folder. A folder that holds records is never replaced by an empty one.
     *
     * @return array{0:string,1:bool} The folder, and whether the web server may be able to serve it.
     */
    private static function defaultStorage(): array
    {
        $uploads = self::uploadsStoragePath();
        [$outside, $beside] = self::privateLocations();
        $lastUsed = self::lastLocation()['used'];
        // A command-line task may run as another user and see other folders as usable. It follows the web requests.
        if (!self::isWebRequest() && in_array($lastUsed, array_filter([$uploads, $outside, $beside]), true)) {
            return [$lastUsed, $lastUsed === $uploads];
        }

        $outside = self::usablePrivatePath($outside);
        $beside = self::storageBesideWordPress();
        $private = array_filter([$beside, $outside]);
        foreach ($private as $path) {
            if ($path === $lastUsed && self::isRecognizedStorageRootAt($path)) {
                return [$path, false];
            }
        }
        $uploadsRecognized = $uploads !== '' && self::isRecognizedStorageRootAt($uploads);
        foreach ($private as $path) {
            // Only a site with WordPress in its own folder could use two folders at once. There, logs alone do not count,
            // and approvals alone do not hide the backups that visitor and cron requests saved in uploads.
            if (self::isRecognizedStorageRootAt($path) && (self::storageHoldsRecords($path, false) || (WordPressPaths::corePrefix() === '' && self::storagePathHasUserData($path)))) {
                return [$path, false];
            }
        }
        if ($uploadsRecognized && self::storageHoldsRecords($uploads)) {
            return [$uploads, true];
        }
        foreach ($private as $path) {
            if (self::isRecognizedStorageRootAt($path)) {
                return [$path, false];
            }
        }
        // Only a web request may leave an existing folder for a new one.
        $new = $outside !== '' ? $outside : $beside;
        if ($new !== '' && (!$uploadsRecognized || self::isWebRequest())) {
            return [$new, false];
        }

        return [$uploads !== '' ? $uploads : self::fallbackStoragePath(sys_get_temp_dir()), true];
    }

    /** Backups, restore points, quarantine, jobs, keys, approved plugin versions and everything else that SHIELD-X cannot build again. */
    private static function storageHoldsRecords(string $path, bool $countApprovals = true): bool
    {
        $entries = is_dir($path) ? @scandir($path) : [];
        if ($entries === false) {
            return true;
        }
        $ignored = ['.', '..', '.htaccess', 'web.config', 'index.php', self::MARKER_FILE, 'cache', 'logs', 'tmp', $countApprovals ? '' : 'profiles'];
        foreach (array_diff($entries, $ignored) as $entry) {
            $entry = $path . '/' . $entry;
            try {
                $files = is_dir($entry) && !is_link($entry)
                    ? new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($entry, \FilesystemIterator::SKIP_DOTS)) : [new \SplFileInfo($entry)];
                foreach ($files as $file) {
                    if (substr($file->getFilename(), -5) !== '.lock') {
                        return true;
                    }
                }
            } catch (\RuntimeException $error) {
                // A folder that cannot be read may hold records.
                return true;
            }
        }

        return false;
    }

    /** What the administrator must know about the location of the storage. Empty when nothing needs attention. */
    public function locationWarning(): string
    {
        $warnings = [];
        $configured = self::configuredStoragePath();
        if ($configured !== '' && self::acceptedConfiguredPath() === '') {
            $warnings[] = sprintf(
                /* translators: 1: folder path from wp-config.php, 2: folder in use. */
                __('SHIELD-X does not use the folder %1$s that SHIELDX_STORAGE_DIR in wp-config.php names. It uses %2$s instead. The folder must be a full path outside every website folder. It must not be a link, and its name must contain shield-x. Correct the path in wp-config.php.', 'xerotact-shield-x-security'),
                $configured,
                $this->baseDir
            );
        }
        if ($this->exposed || $this->isInsideWebRoot()) {
            $warnings[] = sprintf(
                /* translators: 1: folder path, 2: line for wp-config.php. */
                __('SHIELD-X stores backups, restore points, quarantine samples and logs in %1$s. Visitors may be able to open files there, because this folder is not confirmed to be private. To use a private folder: 1. Create a folder outside every website folder. PHP must be able to write to it, and its name must contain shield-x. 2. Add %2$s to wp-config.php, above the line that loads wp-settings.php, with the path of your folder. 3. Create a new backup and a new restore point, and approve your trusted plugin versions again. SHIELD-X does not move the older files, and they work only in their current folder. Restore or download what you still need before step 2, and keep the old folder until the new backups are complete.', 'xerotact-shield-x-security'),
                $this->baseDir,
                "define('SHIELDX_STORAGE_DIR', '/full/path/shield-x-storage');"
            );
        }
        foreach (array_filter(array_merge([self::uploadsStoragePath()], self::privateLocations())) as $path) {
            if (!self::sameNormalizedPath($path, $this->baseDir) && self::isRecognizedStorageRootAt($path) && self::storageHoldsRecords($path)) {
                $warnings[] = sprintf(
                    /* translators: 1: path of the unused folder, 2: path of the folder in use. */
                    __('An earlier version of SHIELD-X or another setting also stored records in %1$s. SHIELD-X now uses only %2$s and does not use the records in the other folder, for example backups and approved plugin versions. Nothing was deleted. Keep the other folder while you may need its backups. After you have new backups, you can delete it.', 'xerotact-shield-x-security'),
                    $path,
                    $this->baseDir
                );
            }
        }

        return implode(' ', $warnings);
    }

    private static function selectStorage(string $path, bool $exposed): self
    {
        self::$wordpressBaseDir = $path;
        self::$wordpressExposed = $exposed;
        if (!function_exists('get_option')) {
            return new self($path, $exposed);
        }
        if ((bool) get_option(self::EXPOSURE_OPTION, false) !== $exposed) {
            update_option(self::EXPOSURE_OPTION, $exposed ? 1 : 0, false);
        }
        if ($exposed && !get_option(self::FALLBACK_NAMES_OPTION, false)) {
            update_option(self::FALLBACK_NAMES_OPTION, 1, false);
        }
        return new self($path, $exposed);
    }

    public function ensure(): void
    {
        $key = $this->ensureKey();
        if (isset(self::$ensured[$key])) {
            return;
        }

        $this->makeDirectory($this->baseDir);
        if (is_link($this->baseDir) || !is_dir($this->baseDir)) {
            return;
        }

        foreach ($this->expectedDirectories() as $directory) {
            $this->makeDirectory($directory);
        }

        // The marker comes first, because an unmarked folder with an index file is not accepted as private.
        $this->writeMarkerFile();
        $this->writeProtectionFiles();
        $this->protectLegacyAuditLogs();
        self::$ensured[$key] = true;
    }

    public function baseDir(): string
    {
        return $this->baseDir;
    }

    /**
     * @return string[]
     */
    public function expectedDirectories(): array
    {
        return array_map(
            function (string $child): string {
                return $this->baseDir . '/' . $child;
            },
            $this->children
        );
    }

    public function isWritable(): bool
    {
        return is_dir($this->baseDir) && is_writable($this->baseDir);
    }

    public function isInsideWebRoot(): bool
    {
        $baseReal = realpath($this->baseDir);
        $base = is_string($baseReal) ? $baseReal : $this->baseDir;
        $documentRoot = WordPressPaths::canonicalPath(PrivateStoragePath::documentRoot());
        $wordpressRoot = WordPressPaths::canonicalPath(WordPressPaths::root());
        $base = WordPressPaths::normalizeDirectory($base);

        return WordPressPaths::contains($documentRoot, $base)
            || (WordPressPaths::contains($wordpressRoot, $base) && !self::privateCandidate($this->baseDir, WordPressPaths::coreDir(WordPressPaths::root())));
    }

    public const AUDIT_LOG_PROTECTION_OPTION = 'shieldx_audit_log_protection_failed';

    public function logFile(?int $timestamp = null): string
    {
        if (!$this->protectLegacyAuditLogs()) {
            return '';
        }
        $timestamp = $timestamp ?: time();
        $date = function_exists('wp_date') ? wp_date('Y-m-d', $timestamp) : gmdate('Y-m-d', $timestamp);

        return $this->sensitiveFile($this->logDirectory() . '/' . $date . '.log', true);
    }

    /** Move predictable legacy audit files aside before they can be opened by the writer. */
    public function protectLegacyAuditLogs(): bool
    {
        $directories = [];
        if ($this->exposed || $this->isInsideWebRoot()) {
            $directories[] = $this->logDirectory();
        }
        $uploads = self::uploadsBaseDir();
        if ($uploads !== '') {
            $legacy = rtrim($uploads, '/\\') . '/.shield-x';
            if (!self::sameNormalizedPath($legacy, $this->baseDir) && self::isRecognizedStorageRootAt($legacy)) {
                $directories[] = $legacy . '/logs';
            }
        }

        $ok = true;
        foreach ($directories as $directory) {
            $ok = self::protectAuditDirectory($directory) && $ok;
        }
        if (function_exists('get_option') && (bool) get_option(self::AUDIT_LOG_PROTECTION_OPTION, false) !== !$ok) {
            update_option(self::AUDIT_LOG_PROTECTION_OPTION, $ok ? 0 : 1, false);
        }
        return $ok;
    }

    private static function isLegacyAuditName(string $name): bool
    {
        return preg_match('/^\d{4}-\d{2}-\d{2}\.log(?:\.\d+(?:\.gz)?|\.gz)?$/D', $name) === 1;
    }

    private static function protectedAuditPath(string $path): string
    {
        $salt = function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
        if ($salt === '') {
            return '';
        }
        $prefix = substr(hash_hmac('sha256', 'shieldx-audit-log|' . $path, $salt), 0, 32);
        return dirname($path) . '/' . $prefix . '-' . basename($path);
    }

    private static function protectAuditDirectory(string $directory): bool
    {
        if (is_link($directory) || is_link(dirname($directory))) {
            return false;
        }
        if (!is_dir($directory)) {
            return true;
        }
        if (!is_readable($directory)) {
            return false;
        }

        $matches = glob($directory . '/????-??-??.log*');
        if ($matches === false) {
            return false;
        }
        $legacy = array_values(array_filter($matches, static function (string $path): bool {
            return self::isLegacyAuditName(basename($path));
        }));
        if ($legacy === []) {
            return true;
        }

        $lockPath = $directory . '/.shieldx-audit.lock';
        $before = @lstat($lockPath);
        if (is_array($before) && (($before['mode'] & 0170000) !== 0100000 || $before['nlink'] !== 1)) {
            return false;
        }
        $mask = umask(0077);
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Share the audit writer's rotation lock during an in-place migration.
            $lock = @fopen($lockPath, 'c+b');
        } finally {
            umask($mask);
        }
        if (!is_resource($lock)) {
            return false;
        }

        try {
            $opened = fstat($lock);
            clearstatcache(true, $lockPath);
            $current = @lstat($lockPath);
            if (!is_array($opened) || !is_array($current) || ($current['mode'] & 0170000) !== 0100000
                || $current['nlink'] !== 1 || $current['dev'] !== $opened['dev'] || $current['ino'] !== $opened['ino']
                || !flock($lock, LOCK_EX | LOCK_NB)) {
                return false;
            }
            $ok = true;
            foreach ($legacy as $path) {
                $ok = self::protectOneAuditLog($path) && $ok;
            }
            return $ok;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the exclusive audit migration lock.
            fclose($lock);
        }
    }

    private static function protectOneAuditLog(string $path): bool
    {
        clearstatcache(true, $path);
        $source = @lstat($path);
        if ($source === false) {
            return true;
        }
        if (($source['mode'] & 0170000) !== 0100000 || $source['nlink'] !== 1) {
            return false;
        }

        $target = self::protectedAuditPath($path);
        if ($target === '') {
            return false;
        }
        if (file_exists($target) || is_link($target)) {
            $target = dirname($path) . '/' . bin2hex(random_bytes(16)) . '-' . basename($path);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Secure the owned audit inode before publishing its opaque name.
        if (!@chmod($path, 0600) || file_exists($target) || is_link($target)) {
            return false;
        }
        clearstatcache(true, $path);
        $current = @lstat($path);
        if (!is_array($current) || $current['dev'] !== $source['dev'] || $current['ino'] !== $source['ino'] || $current['nlink'] !== 1) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic rename within the owned audit directory removes the predictable link.
        return @rename($path, $target);
    }

    public static function logicalFilename(string $path): string
    {
        return (string) preg_replace('/^[0-9a-f]{32}-/', '', basename($path));
    }

    /** Locate manifests in both generations of restore-point storage. */
    public static function restoreManifests(string $directory): array
    {
        $pattern = rtrim($directory, '/\\') . '/restore-*/';
        $files = array_merge(glob($pattern . 'manifest.json') ?: [], glob($pattern . '*-manifest.json') ?: []);
        return array_values(array_filter($files, static function (string $path): bool {
            return self::logicalFilename($path) === 'manifest.json' && !is_link($path) && is_file($path);
        }));
    }

    public function restoreManifest(string $directory, bool $forWrite = false): string
    {
        return $this->sensitiveFile($directory . '/manifest.json', $forWrite);
    }

    /** Create a private, same-directory staging file for an atomic write. */
    public static function temporaryFile(string $directory, string $label): ?string
    {
        $path = rtrim($directory, '/\\') . '/' . bin2hex(random_bytes(16)) . '-' . basename($label) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive creation reserves the destination for this writer.
        $handle = @fopen($path, 'xb');
        if ($handle === false) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the empty staging file before returning its path.
        fclose($handle);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- The staging file must be private before a caller writes its content.
        if (!chmod($path, 0600)) {
            wp_delete_file($path);
            return null;
        }
        return $path;
    }

    /** Use when the creating operation records the physical path in its manifest. */
    public function newSensitiveFile(string $path): string
    {
        if (!$this->exposed) {
            return $path;
        }
        $name = basename($path);
        if (strlen($name) > 222) {
            $name = hash('sha256', $name) . '.data';
        }
        return dirname($path) . '/' . bin2hex(random_bytes(16)) . '-' . $name;
    }

    public function isExposed(): bool
    {
        return $this->exposed;
    }

    /** Preserve names referenced by signed remote manifests, including names at the filesystem length limit. */
    public function importedFile(string $logical, bool $create = false): string
    {
        if (is_link($logical)) {
            return '';
        }
        if (is_file($logical) || (!$create && !is_dir(dirname($logical) . '/.shieldx-imported')) || ($create && !$this->exposed)) {
            return $logical;
        }
        $container = dirname($logical) . '/.shieldx-imported';
        $directory = $container . '/' . basename($logical);
        if (is_link($container) || is_link($directory)) {
            return '';
        }
        if (!is_dir($directory)) {
            if (!$create) {
                return $logical;
            }
            if (!wp_mkdir_p($directory)) {
                return '';
            }
        }
        $entries = scandir($directory);
        if ($entries === false) {
            return '';
        }
        $entries = array_values(array_diff($entries, ['.', '..']));
        if ($entries === []) {
            return $create ? $directory . '/' . bin2hex(random_bytes(16)) . '-data' : $logical;
        }
        $path = $directory . '/' . $entries[0];
        return count($entries) === 1 && preg_match('/^[a-f0-9]{32}-data$/D', $entries[0]) && is_file($path) && !is_link($path) ? $path : '';
    }

    public static function importedRelativePath(string $relative): string
    {
        return (string) preg_replace('#(?:^|(?<=/))\.shieldx-imported/([^/]+)/[a-f0-9]{32}-data$#D', '$1', $relative);
    }

    /** Resolve a mandatory file for a resumable operation which cannot proceed without it. */
    public function requiredSensitiveFile(string $path, bool $forWrite = false): string
    {
        $resolved = $this->sensitiveFile($path, $forWrite);
        if ($resolved === '') {
            throw new \RuntimeException('The private storage path is unsafe or unavailable.');
        }
        return $resolved;
    }

    /**
     * True when a folder needs no search for protected names. Storage that is not exposed never creates them, so one
     * listing stays valid for the caller's whole request.
     */
    public function hasOnlyPlainNames(string $directory): bool
    {
        if ($this->exposed || is_link($directory)) {
            return false;
        }
        if (!get_option(self::FALLBACK_NAMES_OPTION, false) || !is_dir($directory)) {
            return true;
        }
        $handle = @opendir($directory);
        if ($handle === false) {
            return false;
        }
        while (($name = readdir($handle)) !== false) {
            // An unfinished staging file is never a record.
            if (substr($name, -4) !== '.tmp' && self::logicalFilename($name) !== $name) {
                closedir($handle);
                return false;
            }
        }
        closedir($handle);

        return true;
    }

    /** Resolve a storage-owned logical path. Existing archives can predate the filename index. */
    public function sensitiveFile(string $path, bool $forWrite = false): string
    {
        if (is_link($path)) {
            return '';
        }
        if (is_file($path) && $this->exposed && self::sameNormalizedPath(dirname($path), $this->logDirectory())
            && self::isLegacyAuditName(basename($path))) {
            return '';
        }
        if (is_file($path) || (!$this->exposed && !get_option(self::FALLBACK_NAMES_OPTION, false))) {
            return $path;
        }
        $name = basename($path);
        if (!preg_match('/^[a-zA-Z0-9._-]+$/D', $name) || !self::pathStartsWith($path, $this->baseDir)) {
            return '';
        }
        if (self::sameNormalizedPath(dirname($path), $this->logDirectory()) && self::isLegacyAuditName($name)) {
            $migrated = self::protectedAuditPath($path);
            if ($migrated !== '' && !is_link($migrated) && is_file($migrated)) {
                return $migrated;
            }
        }
        $option = 'shieldx_private_name_' . hash('sha256', $path);
        $prefix = get_option($option, '');
        $indexedPath = '';
        if (is_string($prefix) && preg_match('/^[a-f0-9]{32}$/D', $prefix)) {
            $indexedPath = dirname($path) . '/' . $prefix . '-' . $name;
            if (is_link($indexedPath)) {
                return '';
            }
            if (is_file($indexedPath)) {
                return $indexedPath;
            }
        }
        foreach (glob(dirname($path) . '/*-' . $name) ?: [] as $candidate) {
            if (self::logicalFilename($candidate) === $name && !is_link($candidate) && is_file($candidate)) {
                return $candidate;
            }
        }
        if ($indexedPath !== '') {
            return $indexedPath;
        }
        if (!$forWrite || !$this->exposed) {
            return $path;
        }
        $prefix = bin2hex(random_bytes(16));
        global $wpdb;
        if (isset($wpdb->options) && is_callable([$wpdb, 'prepare']) && is_callable([$wpdb, 'query']) && is_callable([$wpdb, 'get_var'])) {
            // The unique option_name indexes the first writer. add_option can replace the winner on a duplicate key.
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- A unique option row elects one filename prefix across concurrent writers.
            $inserted = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $wpdb->options, $option, $prefix));
            if ($inserted === false) {
                return '';
            }
            if (!$inserted) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Read the winning prefix directly by unique name after losing the insert race.
                $prefix = $wpdb->get_var($wpdb->prepare('SELECT LEFT(option_value, 33) FROM %i WHERE option_name = %s', $wpdb->options, $option));
            }
            wp_cache_delete('notoptions', 'options');
            wp_cache_delete($option, 'options');
        } elseif (!add_option($option, $prefix, '', false)) {
            $prefix = get_option($option, '');
        }
        if (!is_string($prefix) || !preg_match('/^[a-f0-9]{32}$/D', $prefix)) {
            return '';
        }
        $indexedPath = dirname($path) . '/' . $prefix . '-' . $name;
        return is_link($indexedPath) ? '' : $indexedPath;
    }

    public function logDirectory(): string
    {
        return $this->baseDir . '/logs';
    }

    public function remove(): void
    {
        if (!$this->isManagedStorageRoot()) {
            return;
        }

        $this->removePath($this->baseDir);
        unset(self::$ensured[$this->ensureKey()]);
        if (self::$wordpressBaseDir === $this->baseDir) {
            self::$wordpressBaseDir = null;
        }
    }

    public static function clearRuntimeCache(): void
    {
        self::$ensured = [];
        self::$wordpressBaseDir = null;
    }

    public function isManagedStorageRoot(): bool
    {
        return $this->storageMarker() !== [];
    }

    private function makeDirectory(string $path): void
    {
        if (is_link($path)) {
            return;
        }
        if (!is_dir($path)) {
            @mkdir($path, 0700, true);
        }
        $mode = is_dir($path) ? @fileperms($path) : false;
        if (is_int($mode) && ($mode & 0777) !== 0700) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- These are plugin-owned runtime directories.
            @chmod($path, 0700);
        }
    }

    private function writeProtectionFiles(): void
    {
        $htaccess = $this->baseDir . '/.htaccess';
        $apacheRules = $this->apacheDenyRules();
        $existingHtaccess = is_file($htaccess) ? file_get_contents($htaccess) : '';
        if (!is_string($existingHtaccess) || strpos($existingHtaccess, 'SHIELD-X private storage') === false || strpos($existingHtaccess, 'Require all denied') === false) {
            // Storage can be pointed at a pre-existing private directory.
            // Keep unrelated host directives intact and append only the
            // SHIELD-X protection block.
            $existingHtaccess = is_string($existingHtaccess) ? rtrim($existingHtaccess) : '';
            file_put_contents($htaccess, ($existingHtaccess !== '' ? $existingHtaccess . "\n\n" : '') . $apacheRules);
        }

        $webConfig = $this->baseDir . '/web.config';
        $iisRules = $this->iisDenyRules();
        $existingWebConfig = is_file($webConfig) ? file_get_contents($webConfig) : '';
        if (!is_string($existingWebConfig) || strpos($existingWebConfig, '<authorization>') === false) {
            file_put_contents($webConfig, $iisRules);
        }

        $index = $this->baseDir . '/index.php';
        if (!file_exists($index)) {
            file_put_contents($index, "<?php\n// Silence is golden.\n");
        }
    }

    private function writeMarkerFile(): void
    {
        $markerPath = $this->baseDir . '/' . self::MARKER_FILE;
        $existing = $this->storageMarker();
        $createdAt = (string) ($existing['created_at'] ?? gmdate('c'));

        $marker = [
            'product' => 'SHIELD-X',
            'purpose' => 'private-plugin-storage',
            'base_dir' => $this->normalizedBaseDir(),
            'marker_version' => self::MARKER_VERSION,
            'created_at' => $createdAt,
            'updated_at' => gmdate('c'),
        ];
        $hmac = $this->markerHmac($marker);
        if ($hmac !== '') {
            $marker['hmac'] = $hmac;
        }
        if ($this->exposed || $this->isInsideWebRoot()) {
            $option = $this->markerOption();
            if (!$this->markerIsValid((array) get_option($option, []))) {
                update_option($option, $marker, false);
            }
            if ($this->markerIsValid((array) get_option($option, [])) && $this->markerPath() !== '') {
                @unlink($markerPath);
            }
            return;
        }
        $json = wp_json_encode($marker, JSON_PRETTY_PRINT);
        if (is_string($json) && !is_link($markerPath)) {
            file_put_contents($markerPath, $json . "\n");
        }
    }

    private function ensureKey(): string
    {
        return strtolower(str_replace('\\', '/', $this->baseDir));
    }

    /** @return array{0:string,1:string} The folder above the site, and the folder beside WordPress when it has its own folder. */
    private static function privateLocations(): array
    {
        $root = WordPressPaths::root();
        $real = $root !== '' ? realpath($root) : false;
        $parent = dirname(rtrim(is_string($real) ? $real : $root, '/\\'));

        return [
            in_array($parent, ['', '.', $real], true) ? '' : $parent . DIRECTORY_SEPARATOR . 'shield-x-storage',
            WordPressPaths::corePrefix() !== '' ? $root . DIRECTORY_SEPARATOR . 'shield-x-storage' : '',
        ];
    }

    private static function usablePrivatePath(string $path, string $siteRoot = ''): string
    {
        return $path !== '' && self::privateCandidate($path, $siteRoot) && is_writable(is_dir($path) ? $path : dirname($path)) ? $path : '';
    }

    /**
     * Older versions looked beside the WordPress folder. When WordPress has its own folder, that place is inside the
     * site, and it is private only when the web server serves another folder. Existing storage there stays in use. New
     * storage may start there only in a web request.
     */
    private static function storageBesideWordPress(): string
    {
        $path = self::usablePrivatePath(self::privateLocations()[1], WordPressPaths::coreDir(WordPressPaths::root()));

        return $path !== '' && (self::isWebRequest() || self::isRecognizedStorageRootAt($path)) ? $path : '';
    }

    private static function uploadsStoragePath(): string
    {
        $base = self::uploadsBaseDir();
        if ($base === '') {
            return '';
        }
        $legacy = rtrim($base, '/\\') . '/.shield-x';
        return self::isRecognizedStorageRootAt($legacy) ? $legacy : self::fallbackStoragePath($base);
    }

    private static function fallbackStoragePath(string $base): string
    {
        $id = (string) get_option(self::FALLBACK_ID_OPTION, '');
        if (!preg_match('/^[a-f0-9]{32}$/D', $id)) {
            $id = substr(hash_hmac('sha256', 'shieldx-fallback-directory|' . WordPressPaths::root(), wp_salt('secure_auth')), 0, 32);
            add_option(self::FALLBACK_ID_OPTION, $id, '', false);
        }

        return rtrim($base, '/\\') . '/.shield-x-' . $id;
    }

    private static function isRecognizedStorageRootAt(string $path): bool
    {
        return (new self($path))->hasRecognizedStorageMarker();
    }

    private function hasRecognizedStorageMarker(): bool
    {
        return $this->storageMarker() !== [];
    }

    private function markerOption(): string
    {
        return self::FALLBACK_MARKER_PREFIX . hash('sha256', $this->normalizedBaseDir());
    }

    private function storageMarker(): array
    {
        $stored = function_exists('get_option') ? get_option($this->markerOption(), []) : [];
        if (is_array($stored) && $this->markerIsValid($stored)) {
            return $stored;
        }
        $marker = $this->markerPath();
        if ($marker === '') {
            return [];
        }

        $raw = file_get_contents($marker);
        $decoded = Json::decodeArray($raw);

        return is_array($decoded) && $this->markerIsValid($decoded) ? $decoded : [];
    }

    /**
     * @param array<string,mixed> $marker
     */
    private function markerIsValid(array $marker): bool
    {
        if (
            (string) ($marker['product'] ?? '') !== 'SHIELD-X'
            || (string) ($marker['purpose'] ?? '') !== 'private-plugin-storage'
            || (string) ($marker['base_dir'] ?? '') !== $this->normalizedBaseDir()
        ) {
            return false;
        }

        if ((int) ($marker['marker_version'] ?? 0) !== self::MARKER_VERSION || !isset($marker['hmac']) || !is_scalar($marker['hmac'])) {
            return false;
        }

        $expected = $this->markerHmac($marker);

        return $expected !== '' && hash_equals($expected, (string) $marker['hmac']);
    }

    /**
     * @param array<string,mixed> $marker
     */
    private function markerHmac(array $marker): string
    {
        $key = function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
        if ($key === '') {
            return '';
        }

        $payload = implode("\n", [
            'v' . self::MARKER_VERSION,
            (string) ($marker['product'] ?? ''),
            (string) ($marker['purpose'] ?? ''),
            (string) ($marker['base_dir'] ?? ''),
            (string) ($marker['created_at'] ?? ''),
            (string) ($marker['updated_at'] ?? ''),
        ]);

        return hash_hmac('sha256', $payload, $key);
    }

    private static function storagePathHasUserData(string $path): bool
    {
        if (!is_dir($path)) {
            return false;
        }

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::SELF_FIRST
            );
        } catch (\Exception $error) {
            return false;
        }

        $root = rtrim(str_replace('\\', '/', $path), '/');
        foreach ($iterator as $item) {
            if (!$item instanceof \SplFileInfo || !$item->isFile()) {
                continue;
            }

            $itemPath = str_replace('\\', '/', $item->getPathname());
            $relative = ltrim(substr($itemPath, strlen($root)), '/');
            if (in_array($relative, ['.htaccess', 'web.config', 'index.php', self::MARKER_FILE], true)) {
                continue;
            }

            return true;
        }

        return false;
    }

    private static function safeConfiguredStoragePath(string $path): string
    {
        $path = trim($path);
        if ($path === '' || strpos($path, "\0") !== false) {
            return '';
        }

        $path = rtrim(str_replace('\\', '/', $path), '/');
        if ($path === '' || preg_match('~^(?:[A-Za-z]:)?/$~', $path) === 1) {
            return '';
        }
        if (preg_match('~(?:^|/)\.\.(?:/|$)~', $path) === 1) {
            return '';
        }

        $basename = strtolower(basename($path));
        if (strpos($basename, 'shield-x') === false) {
            return '';
        }

        $blocked = array_filter([
            WordPressPaths::root(),
            WordPressPaths::contentDir(),
            self::uploadsBaseDir(),
            sys_get_temp_dir(),
        ]);

        foreach ($blocked as $blockedPath) {
            if (self::sameNormalizedPath($path, (string) $blockedPath)) {
                return '';
            }
        }

        // Never let an opt-in override turn the plugin directory (or the
        // WordPress plugins directory that contains it) into runtime storage.
        // Unlike the exact-match root/temp guards above, descendants are also
        // unsafe here because plugin updates replace plugin files.
        $pluginsDirectory = WordPressPaths::pluginParentDir();
        if ($pluginsDirectory !== '' && self::pathStartsWith($path, $pluginsDirectory)) {
            return '';
        }

        // A folder beside WordPress is private when the web server serves another folder.
        return self::privateCandidate($path, WordPressPaths::coreDir(WordPressPaths::root())) ? $path : '';
    }

    private static function ownSiteConfigDirectory(string $siteRoot): string
    {
        $root = $siteRoot !== '' ? realpath($siteRoot) : false;
        if ($root === false || is_file($root . '/wp-config.php')) {
            return '';
        }
        $parent = dirname($root);
        return is_file($parent . '/wp-config.php') && !is_file($parent . '/wp-settings.php') ? $parent : '';
    }

    private static function privateCandidate(string $path, string $siteRoot = ''): bool
    {
        if (!preg_match('~^(?:/|[A-Za-z]:[/\\\\])~', $path)) {
            return false;
        }
        $ancestor = $path;
        $missing = [];
        while (!is_dir($ancestor)) {
            if (is_link($ancestor) || file_exists($ancestor) || dirname($ancestor) === $ancestor) {
                return false;
            }
            array_unshift($missing, basename($ancestor));
            $ancestor = dirname($ancestor);
        }
        $canonical = realpath($ancestor);
        if ($canonical === false || is_link($path)) {
            return false;
        }
        $target = $canonical . ($missing ? '/' . implode('/', $missing) : '');
        $siteRoot = $siteRoot !== '' ? $siteRoot : WordPressPaths::root();
        foreach (array_filter([PrivateStoragePath::documentRoot(), $siteRoot]) as $root) {
            $realRoot = realpath($root);
            if ($realRoot === false || self::pathStartsWith($target, $realRoot)) {
                return false;
            }
        }
        $ownConfig = self::ownSiteConfigDirectory($siteRoot);
        for ($dir = $canonical; ; $dir = dirname($dir)) {
            if ((is_file($dir . '/wp-config.php') && ($ownConfig === '' || !self::sameNormalizedPath($dir, $ownConfig))) || is_file($dir . '/wp-load.php') || is_dir($dir . '/wp-includes')
                || (is_file($dir . '/index.php') && !($dir === $canonical && !$missing && self::isRecognizedStorageRootAt($dir)))) {
                return false;
            }
            if ($dir === dirname($dir)) {
                return true;
            }
        }
    }

    private static function uploadsBaseDir(): string
    {
        $uploads = function_exists('wp_upload_dir') ? wp_upload_dir(null, false) : [];

        return isset($uploads['basedir']) && is_string($uploads['basedir']) ? $uploads['basedir'] : '';
    }

    private static function sameNormalizedPath(string $left, string $right): bool
    {
        $leftReal = realpath($left);
        $rightReal = realpath($right);
        $left = is_string($leftReal) ? $leftReal : $left;
        $right = is_string($rightReal) ? $rightReal : $right;

        return rtrim(str_replace('\\', '/', $left), '/') === rtrim(str_replace('\\', '/', $right), '/');
    }

    private static function pathStartsWith(string $path, string $prefix): bool
    {
        $path = rtrim(str_replace('\\', '/', $path), '/');
        $prefix = rtrim(str_replace('\\', '/', $prefix), '/');
        if (DIRECTORY_SEPARATOR === '\\') {
            $path = strtolower($path);
            $prefix = strtolower($prefix);
        }

        return $path === $prefix || strpos($path, $prefix . '/') === 0;
    }

    private function markerPath(): string
    {
        $marker = $this->baseDir . '/' . self::MARKER_FILE;

        return !is_link($marker) && is_file($marker) ? $marker : '';
    }

    private function apacheDenyRules(): string
    {
        return "# SHIELD-X private storage\n"
            . "<IfModule mod_authz_core.c>\n"
            . "    Require all denied\n"
            . "</IfModule>\n"
            . "<IfModule !mod_authz_core.c>\n"
            . "    Order allow,deny\n"
            . "    Deny from all\n"
            . "</IfModule>\n";
    }

    private function iisDenyRules(): string
    {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            . "<configuration>\n"
            . "  <system.webServer>\n"
            . "    <directoryBrowse enabled=\"false\" />\n"
            . "    <security>\n"
            . "      <authorization>\n"
            . "        <remove users=\"*\" roles=\"\" verbs=\"\" />\n"
            . "        <add accessType=\"Deny\" users=\"*\" />\n"
            . "      </authorization>\n"
            . "    </security>\n"
            . "  </system.webServer>\n"
            . "</configuration>\n";
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            if (!$this->canDeletePath($path)) {
                return;
            }

            if (function_exists('wp_delete_file')) {
                wp_delete_file($path);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Unit tests can run without WordPress; production uses wp_delete_file() above.
                unlink($path);
            }
            return;
        }

        $items = scandir($path);
        if ($items === false) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $this->removePath($path . DIRECTORY_SEPARATOR . $item);
        }

        if ($this->canDeletePath($path) && $this->directoryIsEmpty($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Storage cleanup removes SHIELD-X-owned directories after child files are removed.
            rmdir($path);
        }
    }

    private function canDeletePath(string $path): bool
    {
        $parent = dirname($path);

        return is_writable($path) || ($parent !== '' && is_writable($parent));
    }

    private function normalizedBaseDir(): string
    {
        $real = realpath($this->baseDir);
        $path = is_string($real) && $real !== '' ? $real : $this->baseDir;

        return rtrim(str_replace('\\', '/', $path), '/');
    }

    private function directoryIsEmpty(string $path): bool
    {
        $items = scandir($path);
        if ($items === false) {
            return false;
        }

        foreach ($items as $item) {
            if ($item !== '.' && $item !== '..') {
                return false;
            }
        }

        return true;
    }
}
