<?php

declare(strict_types=1);

namespace ShieldX\Storage;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- SHIELD-X manages its own local storage tree under uploads for logs, cache, quarantine, and restore data.

use ShieldX\Support\Json;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\SiteIdentity;
use ShieldX\Support\WordPressPaths;

final class FileStorage
{
    public const EXPOSURE_OPTION = 'shieldx_storage_exposed';
    public const FALLBACK_NAMES_OPTION = 'shieldx_fallback_names_used';
    public const FALLBACK_ID_OPTION = 'shieldx_storage_fallback_id';
    public const FALLBACK_MARKER_PREFIX = 'shieldx_storage_marker_';
    /**
     * What the last web request used, and for which SHIELDX_STORAGE_DIR. A command-line task may not know which folder is served.
     * Also which site that was, because a copy has the same options, and which folder the site used before. A site with the
     * same address as the one that used that folder can be a copy or a replacement.
     */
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
        $location = ['configured' => self::configuredStoragePath(), 'used' => $path] + self::leftFolder($path)
            + ['site' => ['root' => SiteIdentity::root(), 'database' => SiteIdentity::database(), 'address' => SiteIdentity::address()]];
        if (self::isWebRequest() && function_exists('get_option') && self::lastLocation() !== $location) {
            if ($exposed && is_dir($path)) {
                // The marker of a moved uploads folder is found only through the old location.
                (new self($path, true))->writeMarkerFile();
            }
            update_option(self::LOCATION_OPTION, $location, true);
        }

        return self::selectStorage($path, $exposed);
    }

    /** @return array{configured:string,used:string,left:string,left_at:int,same_address:array<string,string>,site:array<string,string>} Version 2.7.16 and older did not save the site. */
    private static function lastLocation(): array
    {
        $saved = function_exists('get_option') ? get_option(self::LOCATION_OPTION, []) : [];

        return self::location($saved);
    }

    /** @param mixed $saved */
    private static function location($saved): array
    {
        $saved = is_array($saved) ? $saved : [];

        return ['configured' => (string) ($saved['configured'] ?? ''), 'used' => (string) ($saved['used'] ?? ''), 'left' => (string) ($saved['left'] ?? ''),
            'left_at' => (int) ($saved['left_at'] ?? 0),
            'same_address' => is_array($saved['same_address'] ?? null) ? $saved['same_address'] : [], 'site' => is_array($saved['site'] ?? null) ? $saved['site'] : []];
    }

    /** The sites of a network share one private folder, so the main site knows it too. */
    private static function networkLocation(): array
    {
        $last = self::lastLocation();
        if ($last['used'] === '' && function_exists('is_multisite') && is_multisite() && function_exists('get_main_site_id') && function_exists('get_blog_option')) {
            $last = self::location(get_blog_option((int) get_main_site_id(), self::LOCATION_OPTION, []));
        }

        return $last;
    }

    /**
     * The folder that this site used before the given one. Its records stay there, and the owner must know where.
     *
     * @return array{left:string,left_at:int,same_address:array<string,string>}
     */
    private static function leftFolder(string $path): array
    {
        $last = self::networkLocation();
        $used = $last['used'];
        if ($used === '' || strpos($used, "\0") !== false || self::sameNormalizedPath($used, $path)) {
            return ['left' => $last['left'], 'left_at' => $last['left_at'], 'same_address' => $last['same_address']];
        }
        if (!@is_dir($used)) {
            // The account folder can have another name now. Then the folder at the new place knows the old path.
            $moved = dirname($path) . '/' . basename($used);
            $used = !self::sameNormalizedPath($moved, $path) && isset((new self($moved))->folderHistory((new self($moved))->storageMarker())[$used]) ? $moved : '';
        }
        $site = $last['site'];
        // The options of a copy name the folder of the original. A site at another place with the same address can be a new release.
        $other = $site !== [] && ($site['root'] ?? '') !== SiteIdentity::root() && ($site['database'] ?? '') !== SiteIdentity::database()
            && @is_file(($site['root'] ?? '') . '/wp-includes/version.php');
        if ($used === '' || ($other && ($site['address'] ?? '') !== SiteIdentity::address())) {
            return ['left' => '', 'left_at' => 0, 'same_address' => []];
        }

        return ['left' => $used, 'left_at' => time(), 'same_address' => $other ? ['folder' => $used, 'address' => SiteIdentity::address()] : $last['same_address']];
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
            if (self::isRecognizedStorageRootAt($path) && (self::holdsRecords($path, false) || (WordPressPaths::corePrefix() === '' && self::storagePathHasUserData($path)))) {
                return [$path, false];
            }
        }
        if ($uploadsRecognized && self::holdsRecords($uploads)) {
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
    public static function holdsRecords(string $path, bool $countApprovals = true): bool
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
            $reason = $this->unusedFolderWarning($configured);
            $reason .= $reason !== '' ? $this->alsoHolds($configured, $this->uncopiedRecords($configured)) : '';
            $warnings[] = sprintf(
                /* translators: 1: folder path from wp-config.php, 2: folder in use. */
                __('SHIELD-X does not use the folder %1$s that SHIELDX_STORAGE_DIR in wp-config.php names. It uses %2$s instead.', 'xerotact-shield-x-security'),
                $configured,
                $this->baseDir
            ) . ' ' . ($reason !== '' ? $reason : __('The folder must be a full path outside every website folder. It must not be a link, and its name must contain shield-x. Correct the path in wp-config.php.', 'xerotact-shield-x-security'));
        }
        if ($this->exposed || $this->isInsideWebRoot()) {
            $warnings[] = sprintf(
                /* translators: 1: folder path, 2: line for wp-config.php. */
                __('SHIELD-X stores backups, restore points, quarantine samples and logs in %1$s. Visitors may be able to open files there, because this folder is not confirmed to be private. To use a private folder: 1. Create a folder outside every website folder. PHP must be able to write to it, and its name must contain shield-x. 2. Add %2$s to wp-config.php, above the line that loads wp-settings.php, with the path of your folder. 3. Create a new backup and a new restore point. SHIELD-X does not move the older files. This message then names the old folder and tells you which folders you can copy from it into the new one. Keep the old folder until you have copied what you still need.', 'xerotact-shield-x-security'),
                $this->baseDir,
                "define('SHIELDX_STORAGE_DIR', '/full/path/shield-x-storage');"
            );
        }
        if ($this->owner() === StorageOwner::UNSURE) {
            $warnings[] = sprintf(
                /* translators: 1: folder path, 2: line for wp-config.php. */
                __('A copy of this site can use the same private folder %1$s, and SHIELD-X cannot tell which of the two sites had it first. Both sites keep using it, so both show the backups of the other one. Automatic cleanup does not delete the restore points of the other site. To separate the sites, add %2$s to the wp-config.php of the copy, above the line that loads wp-settings.php, with the path of a new folder.', 'xerotact-shield-x-security'),
                $this->baseDir,
                "define('SHIELDX_STORAGE_DIR', '/full/path/shield-x-storage-copy');"
            );
        }
        $seen = [];
        // Each folder gets one text only.
        foreach (array_filter(array_merge([self::defaultOutsidePath()], array_keys($this->foldersBefore()), [self::uploadsStoragePath()], self::privateLocations())) as $path) {
            $known = array_filter($seen, static function (string $other) use ($path): bool {
                return self::sameNormalizedPath($path, $other);
            });
            if ($known === [] && !self::sameNormalizedPath($path, $this->baseDir) && !($configured !== '' && self::sameNormalizedPath($path, $configured))) {
                $warnings[] = $this->otherFolderWarning($path);
            }
            $seen[] = $path;
        }

        return implode(' ', array_filter($warnings));
    }

    /** What the administrator must know about a folder that this site does not use. */
    private function otherFolderWarning(string $path): string
    {
        $folder = new self($path);
        $marker = @is_dir($path) ? $folder->storageMarker() : [];
        $isDefault = self::sameNormalizedPath($path, self::defaultOutsidePath());
        if ($marker === []) {
            return $isDefault ? $this->unusedFolderWarning($path) : '';
        }
        $owner = $folder->owner();
        $gone = self::privateCandidate(dirname($path)) && StorageOwner::siteIsGone($folder->normalizedBaseDir(), $marker);
        $line = "define('SHIELDX_STORAGE_DIR', '" . $path . "');";
        // PHP ignores a second line with the same name.
        $replace = self::configuredStoragePath() !== '';
        $useAgain = $gone || self::safeConfiguredStoragePath($path) !== '' ? ' ' . sprintf(
            $replace
                /* translators: %s: line for wp-config.php. */
                ? __('To use the earlier folder again instead, replace the SHIELDX_STORAGE_DIR line in wp-config.php with %s.', 'xerotact-shield-x-security')
                /* translators: %s: line for wp-config.php. */
                : __('To use the earlier folder again instead, add %s to wp-config.php, above the line that loads wp-settings.php.', 'xerotact-shield-x-security'),
            $line
        ) : '';
        /* translators: %s: folder path. */
        $mayBeShared = ' ' . sprintf(__('Another WordPress site may use the folder %s too, so do not delete it.', 'xerotact-shield-x-security'), $path);
        $usedBefore = isset($this->foldersBefore()[$path]);
        $kinds = $this->uncopiedRecords($path);
        $warning = $isDefault && !$gone && $owner === StorageOwner::OTHER ? $this->unusedFolderWarning($path) : '';
        if ($warning !== '') {
            unset($kinds['restore-points']);

            return $warning . $this->alsoHolds($path, $kinds);
        }
        $kinds = implode(', ', $kinds);
        if ($kinds !== '' && (self::lastLocation()['same_address']['folder'] ?? '') === $path) {
            return sprintf(
                /* translators: 1: folder of the other site, 2: folder in use, 3: list of folder names, for example "db-backups (database backups), quarantine (quarantined files)". */
                __('Another WordPress site with the same address as this one used the folder %1$s before this site got its own folder, %2$s. If this site is a copy, you do not need to do anything. This message goes away when the copy has its own address. If this site replaces the other one, you can use its records here: copy these folders from there into the new folder, and keep the files that are already there: %3$s.', 'xerotact-shield-x-security'),
                $path,
                $this->baseDir,
                $kinds
            ) . ($gone ? $useAgain : $mayBeShared);
        }
        if ($kinds !== '') {
            return sprintf(
                /* translators: 1: earlier folder, 2: folder in use, 3: list of folder names, for example "db-backups (database backups), quarantine (quarantined files)". */
                __('This site used the folder %1$s before and now uses %2$s. The earlier folder still holds records that are not in the new one: %3$s. Nothing was deleted. To use these records here, copy those folders into the new folder, and keep the files that are already there.', 'xerotact-shield-x-security'),
                $path,
                $this->baseDir,
                $kinds
            ) . ($gone || $owner === StorageOwner::OWN ? $useAgain : $mayBeShared);
        }
        if ($gone && $isDefault && !$usedBefore && self::holdsRecords($path)) {
            return sprintf(
                $replace
                    /* translators: 1: folder of the deleted site, 2: folder in use, 3: line for wp-config.php. */
                    ? __('The private folder %1$s holds records, for example backups, of a WordPress site that no longer exists. This site uses %2$s and does not use those records. If this site replaces the deleted one and you need them, replace the SHIELDX_STORAGE_DIR line in wp-config.php with %3$s. SHIELD-X then uses that folder instead. Nothing is deleted.', 'xerotact-shield-x-security')
                    /* translators: 1: folder of the deleted site, 2: folder in use, 3: line for wp-config.php. */
                    : __('The private folder %1$s holds records, for example backups, of a WordPress site that no longer exists. This site uses %2$s and does not use those records. If this site replaces the deleted one and you need them, add %3$s to wp-config.php, above the line that loads wp-settings.php. SHIELD-X then uses that folder instead. Nothing is deleted.', 'xerotact-shield-x-security'),
                $path,
                $this->baseDir,
                $line
            );
        }
        $isStorageOfThisSite = $isDefault || in_array($path, array_merge([self::uploadsStoragePath()], self::privateLocations()), true);
        if (!$isStorageOfThisSite || $owner === StorageOwner::OTHER || !self::holdsRecords($path)) {
            return '';
        }

        return sprintf(
            $usedBefore
                /* translators: 1: earlier folder, 2: folder in use. */
                ? __('The restore points, database backups, quarantined files and approved plugin versions from %1$s are also in %2$s now, so this site no longer needs the earlier folder for them.', 'xerotact-shield-x-security')
                /* translators: 1: path of the unused folder, 2: path of the folder in use. */
                : __('An earlier version of SHIELD-X or another setting also stored records in %1$s. SHIELD-X now uses only %2$s and does not use the records in the other folder, for example backups and approved plugin versions. Nothing was deleted. Keep the other folder while you may need its backups.', 'xerotact-shield-x-security'),
            $path,
            $this->baseDir
        ) . ($owner === StorageOwner::UNSURE ? $mayBeShared : ($owner === StorageOwner::OWN && !$usedBefore ? $useAgain : ''));
    }

    /** @return array<string,int> The folders that this site used before this one, and until when. */
    private function foldersBefore(): array
    {
        $last = self::lastLocation();
        $folders = $this->folderHistory($this->storageMarker());
        if ($last['left'] !== '' && self::sameNormalizedPath($last['used'], $this->baseDir)) {
            $folders[$last['left']] = max($last['left_at'], $folders[$last['left']] ?? 0);
        }
        if ($last['same_address'] !== [] && ($last['same_address']['address'] ?? '') !== SiteIdentity::address()) {
            // It was a copy that did not have its own address yet, so it never used that folder.
            unset($folders[$last['same_address']['folder'] ?? '']);
        }
        unset($folders[$this->baseDir]);

        return $folders;
    }

    /** @param array<string,string> $kinds Records that are not in the folder in use. */
    private function alsoHolds(string $path, array $kinds): string
    {
        return $kinds === [] ? '' : ' ' . sprintf(
            /* translators: 1: earlier folder, 2: folder in use, 3: list of folder names, for example "db-backups (database backups), quarantine (quarantined files)". */
            __('This site used the folder %1$s before, so its other records can be there too. To use them here, copy these folders from there into %2$s, and keep the files that are already there: %3$s.', 'xerotact-shield-x-security'),
            $path,
            $this->baseDir,
            implode(', ', $kinds)
        );
    }

    /**
     * The kinds of records from before this site left a folder that are not in the folder in use. They work here after the owner copies them.
     *
     * @return array<string,string>
     */
    private function uncopiedRecords(string $path): array
    {
        $before = $this->foldersBefore();
        if (!isset($before[$path])) {
            return [];
        }
        $kinds = [
            'restore-points' => __('restore points', 'xerotact-shield-x-security'),
            'db-backups' => __('database backups', 'xerotact-shield-x-security'),
            'quarantine' => __('quarantined files', 'xerotact-shield-x-security'),
            'profiles' => __('approved plugin versions', 'xerotact-shield-x-security'),
        ];
        $found = [];
        foreach ($kinds as $name => $label) {
            if (self::holdsMoreThan($path . '/' . $name, $this->baseDir . '/' . $name, $before[$path])) {
                $found[$name] = $name . ' (' . $label . ')';
            }
        }

        return $found;
    }

    /** Whether a folder holds records from before a moment that another folder does not have. */
    private static function holdsMoreThan(string $folder, string $other, int $until): bool
    {
        $names = [];
        foreach ([$folder, $other] as $path) {
            $entries = @is_dir($path) ? @scandir($path) : [];
            if ($entries === false && $path === $folder) {
                return true;
            }
            $names[] = array_map([self::class, 'logicalFilename'], (array) $entries);
        }
        foreach (array_diff($names[0], $names[1]) as $name) {
            // The names of backups contain their time. Later ones are from the other site.
            $later = $until > 0 && preg_match('~^(?:restore|db)-(\d{8})-(\d{6})-~', $name, $made) === 1 && (int) strtotime($made[1] . 'T' . $made[2] . 'Z') > $until;
            if (!$later && $name !== '' && $name[0] !== '.' && $name !== 'index.php' && $name !== 'web.config' && preg_match('~\.(?:lock|tmp)$~D', $name) !== 1) {
                return true;
            }
        }

        return false;
    }

    /** Why SHIELD-X does not use a private folder that holds its own marker. Empty when it has no marker or needs no attention. */
    private function unusedFolderWarning(string $path): string
    {
        $folder = new self($path);
        if (self::sameNormalizedPath($path, $this->baseDir) || $folder->markerPath() === '') {
            return '';
        }
        $marker = $folder->storageMarker();
        if ($marker !== []) {
            if ($folder->owner() !== StorageOwner::OTHER) {
                return '';
            }
            if (self::sameNormalizedPath($path, self::configuredStoragePath())) {
                /* translators: %s: folder path. */
                return sprintf(__('The private folder %s belongs to another WordPress site on this account. This site is a copy and must not use it. Nothing in that folder was changed. Remove the SHIELDX_STORAGE_DIR line from the wp-config.php of this site, or enter the path of a new folder.', 'xerotact-shield-x-security'), $path);
            }

            return StorageOwner::holdsPointsOfThisSite($folder->normalizedBaseDir(), $marker) ? sprintf(
                /* translators: 1: folder of the other site, 2: folder in use. */
                __('This site now has a private folder of its own, %2$s. Older restore points of this site are still in %1$s, which belongs to another WordPress site on this account. Nothing was deleted. To use such a restore point here: 1. Copy its folder from restore-points in the other folder to restore-points in the new one. 2. Open manifest.json in the copied folder. If base_restore_id is not empty, repeat steps 1 and 2 for the restore point with that name. 3. If database_backup in the manifest.json of the restore point that you want has a backup_id, copy the .zip file with that name from db-backups in the other folder to db-backups in the new one.', 'xerotact-shield-x-security'),
                $path,
                $this->baseDir
            ) : '';
        }
        if (!$this->exposed && !self::sameNormalizedPath($path, self::configuredStoragePath())) {
            // The folder in use is private, and a folder with other keys normally belongs to an unrelated site.
            return '';
        }
        $signed = Json::decodeArray((string) file_get_contents($folder->markerPath()));
        if (is_array($signed) && $folder->markerIsSigned($signed)) {
            /* translators: 1: folder path, 2: path of the original folder. */
            return sprintf(__('SHIELD-X does not use the private folder %1$s, because it is a copy of %2$s and that folder still exists. If the site moved and no other site uses the old folder, rename that folder. SHIELD-X then uses the new one.', 'xerotact-shield-x-security'), $path, (string) $signed['base_dir']);
        }

        /* translators: %s: folder path. */
        return sprintf(__('SHIELD-X does not use the private folder %s, because the signature in it does not match the security keys in wp-config.php. This happens after the keys were replaced, or when the folder belongs to another site. Nothing in it was changed. To use it again, put back the earlier keys.', 'xerotact-shield-x-security'), $path);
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
     * Signatures in this folder contain its path. After a move, a signature can still contain an earlier path that the
     * signed marker names. A path that was given up cannot have signed anything later.
     *
     * @param string $signedAt When the signed data was made, as the data itself says.
     * @return array<int,string>
     */
    public function earlierFolders(string $signedAt): array
    {
        $signed = strtotime($signedAt);
        $folders = [];
        foreach ($this->folderHistory($this->storageMarker()) as $folder => $until) {
            if ($folder !== $this->baseDir && ($until === 0 || ($signed !== false && $signed <= $until))) {
                $folders[] = $folder;
            }
        }

        return $folders;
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
        StorageOwner::forget();
        self::$ensured = [];
        self::$wordpressBaseDir = null;
    }

    public function isManagedStorageRoot(): bool
    {
        return $this->hasRecognizedStorageMarker();
    }

    /** True for the folder that a site gets for itself, because the default one belongs to another site. */
    public function isOwnSeparateFolder(): bool
    {
        return preg_match('~^shield-x-storage-[a-f0-9]{16}$~D', basename($this->baseDir)) === 1 && $this->owner() === StorageOwner::OWN;
    }

    /** False when the folder is known to belong to another site, or when nothing proves whose it is. */
    public function isProvenOwn(): bool
    {
        return $this->owner() === StorageOwner::OWN;
    }

    /** Whose folder this is, or an empty string when no valid marker is in it. */
    private function owner(): string
    {
        $marker = $this->storageMarker();
        // The options of this site hold the marker of a folder below uploads, so that one needs no other proof.
        if ($marker === [] || isset($marker['in_options'])) {
            return $marker === [] ? '' : StorageOwner::OWN;
        }

        $owner = StorageOwner::of($this->normalizedBaseDir(), $marker, $this->lastUsed());

        // Nobody claims or leaves the folder while a restore still reads it.
        return $owner === StorageOwner::OTHER && $this->recoveryStillUses() ? StorageOwner::UNSURE : $owner;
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
        $marker = $this->withFolders($marker, $this->foldersFrom($existing));
        if ($this->exposed || $this->isInsideWebRoot()) {
            $option = $this->markerOption();
            $stored = (array) get_option($option, []);
            if (!$this->markerIsValid($stored) || !$this->namesThisFolder($stored) || !$this->namesLeftFolder($stored)) {
                update_option($option, $marker, false);
            }
            if ($this->markerIsValid((array) get_option($option, [])) && $this->markerPath() !== '') {
                @unlink($markerPath);
            }
            return;
        }
        // Older versions ignore the site and read the same signature.
        $site = StorageOwner::identity();
        $marker += $site;
        $marker['site_hmac'] = $this->siteHmac($marker);
        if ($existing !== []) {
            // Only a web request may say that a folder now belongs to this site, or that it moved.
            $owner = self::isWebRequest() ? $this->owner() : '';
            if ($owner === StorageOwner::UNSURE && !isset($existing['in_options']) && !($this->namesThisFolder($existing) && $this->namesLeftFolder($existing))) {
                // Only the path is noted. The marker still does not say whose folder this is.
                $marker = $this->withFolders($existing, $this->foldersFrom($existing));
            } elseif ($owner !== StorageOwner::OWN || (array_intersect_key($existing, $site) === $site && $existing['base_dir'] === $marker['base_dir']
                && $this->namesThisFolder($existing) && $this->namesLeftFolder($existing) && $this->markerPath() !== '')) {
                return;
            }
        }
        $json = wp_json_encode($marker, JSON_PRETTY_PRINT);
        if (!is_string($json) || is_link($markerPath)) {
            return;
        }
        // Another request can read the marker at the same time. A half-written one would look like a foreign folder.
        $temporary = self::temporaryFile($this->baseDir, 'marker');
        if ($temporary === null || file_put_contents($temporary, $json . "\n") !== strlen($json) + 1 || !FilesystemAdapter::nativeChmod($temporary, 0644, $this->baseDir)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replacement inside the private storage folder.
            || !@rename($temporary, $markerPath)) {
            $temporary !== null && @unlink($temporary);
        }
    }

    /**
     * Every path that this folder had, and until when. Zero means that the path was not given up.
     *
     * @param array<string,mixed> $marker
     * @return array<string,int>
     */
    private function folderHistory(array $marker): array
    {
        if ($marker === []) {
            return [];
        }
        $folders = $marker['folders'] ?? null;
        $signed = is_array($folders) && is_string($marker['folders_hmac'] ?? null) && hash_equals($this->foldersHmac($marker), $marker['folders_hmac']);

        // Version 2.7.16 and older recorded only the last path.
        return ($signed ? array_map('intval', $folders) : []) + [(string) $marker['base_dir'] => 0];
    }

    /** @param array<string,mixed> $marker */
    private function namesThisFolder(array $marker): bool
    {
        return ($this->folderHistory($marker)[$this->baseDir] ?? -1) === 0;
    }

    /** @return array{left:string,left_at:int} The folder that this site used before this one. Other folders than that of the site have none. */
    private function left(): array
    {
        return self::$wordpressBaseDir === $this->baseDir ? self::leftFolder($this->baseDir) : ['left' => '', 'left_at' => 0];
    }

    /** @param array<string,mixed> $marker */
    private function namesLeftFolder(array $marker): bool
    {
        $left = $this->left();

        return $left['left'] === '' || ($this->folderHistory($marker)[$left['left']] ?? -1) >= $left['left_at'];
    }

    /**
     * @param array<string,mixed> $existing The marker before this change, or an empty array for a new folder.
     * @return array<string,int>
     */
    private function foldersFrom(array $existing): array
    {
        $folders = $this->folderHistory($existing);
        $left = $this->left();
        if ($left['left'] !== '') {
            // The records in the folder that this site leaves keep their signatures when they are copied here.
            $before = new self($left['left']);
            $folders = [$left['left'] => $left['left_at']] + $folders + $before->folderHistory($before->storageMarker());
        }
        foreach ($folders as $folder => $until) {
            // A link can give the same folder two paths at the same time.
            if ($until === 0 && $folder !== $this->baseDir && WordPressPaths::canonicalPath($folder) !== $this->normalizedBaseDir()) {
                $folders[$folder] = time();
            }
        }

        return [$this->baseDir => 0] + $folders;
    }

    /**
     * @param array<string,mixed> $marker
     * @param array<string,int> $folders
     * @return array<string,mixed>
     */
    private function withFolders(array $marker, array $folders): array
    {
        $marker['folders'] = $folders;
        $marker['folders_hmac'] = $this->foldersHmac($marker);

        return $marker;
    }

    /** @param array<string,mixed> $marker */
    private function foldersHmac(array $marker): string
    {
        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- Exact bytes for a signature. Nothing is unserialized.
        return hash_hmac('sha256', implode("\n", ['shieldx-storage-folders', (string) ($marker['hmac'] ?? ''), serialize($marker['folders'])]),
            function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '');
    }

    private function ensureKey(): string
    {
        return strtolower(str_replace('\\', '/', $this->baseDir));
    }

    /** @return array{0:string,1:string} The folder above the site, and the folder beside WordPress when it has its own folder. */
    private static function privateLocations(): array
    {
        return [
            self::outsideOfThisSite(self::defaultOutsidePath()),
            WordPressPaths::corePrefix() !== '' ? WordPressPaths::root() . DIRECTORY_SEPARATOR . 'shield-x-storage' : '',
        ];
    }

    /** Sites beside each other all start with this folder. */
    private static function defaultOutsidePath(): string
    {
        $root = WordPressPaths::root();
        $real = $root !== '' ? realpath($root) : false;
        $parent = dirname(rtrim(is_string($real) ? $real : $root, '/\\'));

        return in_array($parent, ['', '.', $real], true) ? '' : $parent . DIRECTORY_SEPARATOR . 'shield-x-storage';
    }

    /**
     * The site that had the default folder first keeps it. A copy of that site gets a folder of its own, because both
     * have the same security keys, and one would delete or restore the backups of the other.
     */
    private static function outsideOfThisSite(string $shared): string
    {
        if ($shared === '') {
            return '';
        }
        $separate = $shared . '-' . substr(hash('sha256', implode("\0", [(string) StorageOwner::identity()['site_root'], (string) StorageOwner::identity()['database']])), 0, 16);
        $last = self::networkLocation()['used'];
        $lastIsSeparate = strpos($last, $shared . '-') === 0 && dirname($last) === dirname($shared);
        $find = static function (array $paths, bool $byDatabase): string {
            foreach ($paths as $path) {
                if ((new self($path))->namesThisSite($byDatabase)) {
                    return $path;
                }
            }

            return '';
        };
        // A marker with the database of this site is the best proof, in whatever folder it is. Then comes a marker with the
        // folder of this site, also after the site moved or got another database. Of two such folders the one in use stays.
        $usual = $lastIsSeparate ? [$last, $shared, $separate] : [$shared, $separate];
        $path = $find($usual, true);
        $others = $path === '' ? (glob(addcslashes($shared, '*?[]') . '-????????????????', GLOB_ONLYDIR) ?: []) : [];
        $path = $path ?: ($find($others, true) ?: $find(array_merge($usual, $others), false));
        if ($path !== '') {
            return $path;
        }
        // The options come last, because they can be from a copy whose database replaced that of this site.
        $owner = (new self($shared))->owner();
        if (in_array($owner, [StorageOwner::OWN, StorageOwner::UNSURE], true) && self::holdsRecords($shared)) {
            return $shared;
        }
        if ($lastIsSeparate && (new self($last))->isOwnSeparateFolder()) {
            return $last;
        }
        if ($owner === StorageOwner::OWN || $owner === StorageOwner::UNSURE) {
            return $shared;
        }
        foreach ($others as $path) {
            if ((new self($path))->isOwnSeparateFolder()) {
                return $path;
            }
        }

        return $owner === StorageOwner::OTHER ? $separate : $shared;
    }

    /** The folder that the settings of this site name. One in wp-config.php is the choice of the site owner. */
    private function lastUsed(): string
    {
        $configured = self::configuredStoragePath();

        return $configured !== '' && self::sameNormalizedPath($configured, $this->baseDir) ? $this->normalizedBaseDir() : self::networkLocation()['used'];
    }

    private function namesThisSite(bool $byDatabase): bool
    {
        $marker = $this->storageMarker();

        return $marker !== [] && !isset($marker['in_options'])
            && ($byDatabase ? StorageOwner::namesDatabase($marker) : StorageOwner::namesFolder($this->normalizedBaseDir(), $marker, $this->lastUsed()));
    }

    /** An unfinished restore of this site can still read the folder that both sites used. */
    private function recoveryStillUses(): bool
    {
        $settings = get_option('shieldx_recovery_settings', []);
        $vault = is_array($settings) && is_string($settings['vault_dir'] ?? null) && strpos($settings['vault_dir'], "\0") === false ? $settings['vault_dir'] : '';

        return $vault !== '' && self::sameNormalizedPath(self::lastLocation()['used'], $this->baseDir) && @file_exists($vault . '/jobs/.active');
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
        return !in_array($this->owner(), ['', StorageOwner::OTHER], true);
    }

    private function markerOption(): string
    {
        return self::FALLBACK_MARKER_PREFIX . hash('sha256', $this->normalizedBaseDir());
    }

    /** @return array<string,mixed> The signed marker of this folder, also after the folder moved. The site in it is optional. */
    private function storageMarker(): array
    {
        $stored = function_exists('get_option') ? get_option($this->markerOption(), []) : [];
        if (is_array($stored) && $this->markerIsValid($stored)) {
            return ['in_options' => true] + $stored;
        }
        $marker = $this->markerPath();
        if ($marker !== '') {
            $decoded = Json::decodeArray(file_get_contents($marker));

            return is_array($decoded) && $this->markerIsSigned($decoded) && $this->markerIsHere($decoded) ? $this->withVerifiedSite($decoded) : [];
        }
        // After a move, the options still name the old uploads folder and hold its marker.
        $last = self::lastLocation()['used'];
        if ($last === '' || basename($last) !== basename($this->baseDir) || strpos(basename($last), '.shield-x') !== 0 || !is_dir($this->baseDir)) {
            return [];
        }
        $stored = get_option((new self($last))->markerOption(), []);

        return is_array($stored) && $this->markerIsSigned($stored) && $this->markerIsHere($stored) ? ['in_options' => true] + $stored : [];
    }

    /**
     * @param array<string,mixed> $marker
     */
    private function markerIsValid(array $marker): bool
    {
        return $this->markerIsSigned($marker) && $marker['base_dir'] === $this->normalizedBaseDir();
    }

    /** False for a copy of a storage folder that still exists. The folder at the recorded path is the original. */
    private function markerIsHere(array $marker): bool
    {
        $recorded = (string) $marker['base_dir'];

        return $recorded === $this->normalizedBaseDir() || ($recorded !== '' && strpos($recorded, "\0") === false
            && (!@file_exists($recorded) || WordPressPaths::canonicalPath($recorded) === $this->normalizedBaseDir()));
    }

    /** @param array<string,mixed> $marker */
    private function markerIsSigned(array $marker): bool
    {
        if (
            ($marker['product'] ?? '') !== 'SHIELD-X'
            || ($marker['purpose'] ?? '') !== 'private-plugin-storage'
            || !is_string($marker['base_dir'] ?? null)
        ) {
            return false;
        }

        if ((int) ($marker['marker_version'] ?? 0) !== self::MARKER_VERSION || !isset($marker['hmac']) || !is_scalar($marker['hmac'])) {
            return false;
        }

        $expected = $this->markerHmac($marker);

        return $expected !== '' && hash_equals($expected, (string) $marker['hmac']);
    }

    /** An older version rewrites the marker without the site. A site with another signature does not count. */
    private function withVerifiedSite(array $marker): array
    {
        if (is_string($marker['site_root'] ?? null) && $marker['site_root'] !== '' && is_int($marker['site_folder'] ?? null) && is_string($marker['database'] ?? null)
            && is_string($marker['site_hmac'] ?? null) && hash_equals($this->siteHmac($marker), $marker['site_hmac'])) {
            return $marker;
        }

        return array_diff_key($marker, StorageOwner::identity() + ['site_hmac' => '', 'in_options' => '']);
    }

    /** @param array<string,mixed> $marker */
    private function siteHmac(array $marker): string
    {
        return hash_hmac('sha256', implode("\n", ['shieldx-storage-site', (string) ($marker['hmac'] ?? ''), (string) $marker['site_root'],
            (string) $marker['site_folder'], (string) $marker['database']]), function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '');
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

        // A copied wp-config.php names the folder of the original.
        if ((new self($path))->owner() === StorageOwner::OTHER) {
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
