<?php

declare(strict_types=1);

namespace ShieldX\Storage;

defined('ABSPATH') || exit;

use ShieldX\Support\Json;
use ShieldX\Support\SiteIdentity;
use ShieldX\Support\WordPressPaths;

/**
 * Decides whose private storage a folder is. Sites beside each other have the same default folder, and a copied site has
 * the same security keys, so a valid signature alone does not name the owner.
 */
final class StorageOwner
{
    public const OWN = 'own';
    public const OTHER = 'other';
    /** Two sites can have used the folder and nothing proves whose it is. It stays in use and nobody claims it. */
    public const UNSURE = 'unsure';

    private const CACHE = 'shieldx_storage_owner';

    /** @var array<string,string> */
    private static $known = [];

    public static function forget(): void
    {
        self::$known = [];
    }

    /** @return array<string,int|string> What the marker of a storage folder says about its site. */
    public static function identity(): array
    {
        return ['site_root' => SiteIdentity::root(), 'site_folder' => SiteIdentity::folderNumber(SiteIdentity::root()), 'database' => SiteIdentity::database()];
    }

    /**
     * @param array<string,mixed> $marker The signed marker in the folder.
     * @param string $lastUsed The folder that the options of this site name. A copied site has the same options.
     */
    public static function of(string $folder, array $marker, string $lastUsed): string
    {
        $key = hash('sha256', implode("\0", array_merge([$folder, (string) ($marker['hmac'] ?? ''), $lastUsed], array_map('strval', array_values(self::identity())))));
        if (isset(self::$known[$key])) {
            return self::$known[$key];
        }
        $owner = self::quickAnswer($folder, $marker);
        if ($owner !== '') {
            return self::$known[$key] = $owner;
        }
        $cached = function_exists('get_transient') ? get_transient(self::CACHE) : false;
        if (is_array($cached) && ($cached['key'] ?? '') === $key && in_array($cached['owner'] ?? '', [self::OTHER, self::UNSURE], true)) {
            return self::$known[$key] = $cached['owner'];
        }
        $owner = isset($marker['site_root']) ? self::afterMove($folder, $marker, $lastUsed) : self::withoutIdentity($folder, $marker);
        if ($owner !== self::OWN && function_exists('set_transient')) {
            set_transient(self::CACHE, ['key' => $key, 'owner' => $owner], 3600);
        }

        return self::$known[$key] = $owner;
    }

    /** @param array<string,mixed> $marker Whether the marker names the database of this site. That is the best proof. */
    public static function namesDatabase(array $marker): bool
    {
        return isset($marker['site_root']) && $marker['database'] !== '' && $marker['database'] === SiteIdentity::database();
    }

    /**
     * Whether the marker names the folder of this site. The options prove less, because they can come from a copy.
     *
     * @param array<string,mixed> $marker
     */
    public static function namesFolder(string $folder, array $marker, string $lastUsed): bool
    {
        if (!isset($marker['site_root'])) {
            return false;
        }
        $own = SiteIdentity::root();

        return (($marker['site_folder'] !== 0 && $marker['site_folder'] === SiteIdentity::folderNumber($own)) || self::currentPath($marker['site_root'], $folder, $marker) === $own)
            && self::of($folder, $marker, $lastUsed) === self::OWN;
    }

    /**
     * Whether the site that used this folder is deleted, and no other site can still need it.
     *
     * @param array<string,mixed> $marker
     */
    public static function siteIsGone(string $folder, array $marker): bool
    {
        $named = isset($marker['site_root']);
        $own = SiteIdentity::root();
        if ($named && (self::namesDatabase($marker) || ($marker['site_folder'] !== 0 && $marker['site_folder'] === SiteIdentity::folderNumber($own)))) {
            return false;
        }
        // This site can have the path of the deleted one now.
        $roots = $named ? array_diff([self::currentPath($marker['site_root'], $folder, $marker)], [$own]) : self::savedRoots($folder, $marker);
        if (!$named && $roots === []) {
            return false;
        }
        foreach ($roots as $root) {
            if (@is_file($root . '/wp-includes/version.php')) {
                return false;
            }
        }
        [$near, $complete] = self::sitesNear(array_merge([$folder, $marker['site_root'] ?? $folder], $roots));

        return $complete && ($named ? !self::isNamedOne($marker, $near) : self::rivals($near, [], $folder) === []);
    }

    /**
     * @param array<string,mixed> $marker
     * @param array<int,string> $sites Other sites than this one.
     */
    private static function isNamedOne(array $marker, array $sites): bool
    {
        foreach ($sites as $site) {
            if (($marker['database'] !== '' && SiteIdentity::databaseOf($site) === $marker['database'])
                || ($marker['site_folder'] !== 0 && SiteIdentity::folderNumber($site) === $marker['site_folder'])) {
                return true;
            }
        }

        return false;
    }

    /** @param array<string,mixed> $marker */
    public static function holdsPointsOfThisSite(string $folder, array $marker): bool
    {
        return in_array(SiteIdentity::root(), self::savedRoots($folder, $marker), true);
    }

    /** @param array<string,mixed> $marker */
    private static function quickAnswer(string $folder, array $marker): string
    {
        if (!isset($marker['site_root'])) {
            return '';
        }
        $root = self::currentPath($marker['site_root'], $folder, $marker);
        $own = SiteIdentity::root();
        $lives = $root !== $own && @is_file($root . '/wp-includes/version.php');
        $database = $lives ? SiteIdentity::databaseOf($root) : '';
        // A new release folder has the same database.
        if (self::namesDatabase($marker)) {
            // An old copy can have the earlier database settings of the site that the folder, and its first backup, belong to.
            $first = $database !== '' && $database !== $marker['database'] && $marker['site_folder'] !== 0
                && $marker['site_folder'] === SiteIdentity::folderNumber($root) ? self::savedRoots($folder, $marker) : [];

            return $first !== [] && $first[0] === $root ? self::UNSURE : self::OWN;
        }
        // The folder was renamed. A copy can already have the old name, but not the old database. Folders on two disks can have the same number.
        if ($marker['site_folder'] !== 0 && $marker['site_folder'] === SiteIdentity::folderNumber($own)
            && (!$lives || ($database !== $marker['database'] && $marker['site_folder'] !== SiteIdentity::folderNumber($root)))) {
            return $lives && $database === '' ? self::UNSURE : '';
        }
        if (!$lives) {
            return '';
        }
        if ($database !== '' && $database === SiteIdentity::database()) {
            return self::OWN;
        }

        return ($database !== '' || $marker['database'] !== '') && SiteIdentity::database() !== '' ? self::OTHER : self::UNSURE;
    }

    /** The marker names a folder that is now gone, or that is the folder of this site with another database. The site can have been renamed. */
    private static function afterMove(string $folder, array $marker, string $lastUsed): string
    {
        $root = self::currentPath($marker['site_root'], $folder, $marker);
        [$near, $complete] = self::sitesNear([$marker['site_root'], $root, $folder]);
        $renamed = $marker['site_folder'] !== 0 && $marker['site_folder'] === SiteIdentity::folderNumber(SiteIdentity::root());
        // The owner was only renamed, or this site used the database of the owner for a short time.
        if (self::isNamedOne($renamed ? ['site_folder' => 0] + $marker : $marker, $near)) {
            if (!$renamed && ($root !== SiteIdentity::root() || self::isNamedOne(['database' => ''] + $marker, $near))) {
                return self::OTHER;
            }
            // Only the database speaks for the other site. It can be an old copy that kept the settings this site had before.
            $roots = self::savedRoots($folder, $marker);
            $first = (string) reset($roots);

            return $first !== '' && $first !== SiteIdentity::root() && $marker['database'] !== '' && SiteIdentity::databaseOf($first) === $marker['database']
                && @is_file($first . '/wp-includes/version.php') ? self::OTHER : self::UNSURE;
        }
        if ($renamed) {
            return self::OWN;
        }
        if ($root === SiteIdentity::root()) {
            return $complete ? self::OWN : self::UNSURE;
        }
        // A host can rename the folder and the database together. The options of this site still name its storage folder.
        $last = $lastUsed !== '' ? WordPressPaths::normalizeDirectory($lastUsed) : '';
        if ($last !== $folder && $last !== $marker['base_dir'] && $marker['database'] !== '' && SiteIdentity::database() !== '') {
            return self::OTHER;
        }

        // Only a site that had a separate folder of its own can name one.
        return ($last !== '' && preg_match('~-[a-f0-9]{16}$~D', $last) === 1) || ($complete && self::rivals($near, [], $folder) === []) ? self::OWN : self::UNSURE;
    }

    /** Version 2.7.16 and older did not record the site. */
    private static function withoutIdentity(string $folder, array $marker): string
    {
        $roots = self::savedRoots($folder, $marker);
        $own = SiteIdentity::root();
        $first = reset($roots);
        [$near, $complete] = self::sitesNear([$folder]);
        $rivals = self::rivals($near, $roots, $folder);
        if ($complete && $rivals === [] && ($first === $own || !self::namesOtherSites($folder))) {
            return self::OWN;
        }
        if (self::isOlderThan((string) ($marker['created_at'] ?? ''))) {
            // Two sites from one template are both older than the folder. The one with the first backup keeps it.
            return $first === $own || ($complete && $rivals === []) || !FileStorage::holdsRecords($folder) ? self::OWN : self::UNSURE;
        }

        // Backups of this site in the folder mean that both sites used it. The older ones can already be deleted.
        return $first !== false && !in_array($own, $roots, true) && !empty($rivals[$first]) ? self::OTHER : self::UNSURE;
    }

    /**
     * Other WordPress sites that can use the same signed folder.
     *
     * @param array<int,string> $near
     * @param array<int,string> $users Sites that certainly used the folder.
     * @return array<string,bool> The value tells whether their database is known.
     */
    private static function rivals(array $near, array $users, string $folder): array
    {
        $rivals = [];
        foreach (array_unique(array_merge($users, $near)) as $site) {
            $database = $site !== '' && $site !== SiteIdentity::root() && @is_file($site . '/wp-includes/version.php') ? SiteIdentity::databaseOf($site) : null;
            if ($database === null || ($database !== '' && $database === SiteIdentity::database())
                || (!in_array($site, $users, true) && !SiteIdentity::canShareFiles($site))
                || !in_array(SiteIdentity::storageSettingOf($site), ['', $folder], true)) {
                continue;
            }
            $rivals[$site] = $database !== '' && SiteIdentity::database() !== '';
        }

        return $rivals;
    }

    /**
     * @param array<int,string> $paths
     * @return array{0:array<int,string>,1:bool} The other WordPress folders beside these paths and beside this site, and whether those are all.
     */
    private static function sitesNear(array $paths): array
    {
        $sites = [];
        $complete = true;
        foreach (array_unique(array_map('dirname', array_merge($paths, [SiteIdentity::root(), WordPressPaths::root()]))) as $parent) {
            $entries = @is_dir($parent) ? @scandir($parent) : [];
            $complete = $complete && $entries !== false && count($entries) <= 202;
            foreach (array_slice(array_diff((array) $entries, ['.', '..', false]), 0, 200) as $entry) {
                $site = @is_dir($parent . '/' . $entry) ? SiteIdentity::wordPressIn($parent . '/' . $entry) : '';
                if ($site !== '' && $site !== SiteIdentity::root()) {
                    $sites[] = $site;
                }
            }
        }

        return [array_values(array_unique($sites)), $complete];
    }

    /** A renamed account folder moves the site and its storage together. */
    private static function currentPath(string $path, string $folder, array $marker): string
    {
        $real = WordPressPaths::canonicalPath($path);
        $before = dirname((string) $marker['base_dir']);
        if ($real !== '' || $marker['base_dir'] === $folder || $before === '/' || !WordPressPaths::contains($before, $path)) {
            return $real !== '' ? $real : $path;
        }
        $moved = rtrim(dirname($folder), '/') . substr($path, strlen($before));
        $real = WordPressPaths::canonicalPath($moved);

        return $real !== '' ? $real : $path;
    }

    /** @return array<int,string> The WordPress folders that the restore points name, oldest point first. */
    private static function savedRoots(string $folder, array $marker): array
    {
        $roots = [];
        $manifests = FileStorage::restoreManifests($folder . '/restore-points');
        // The folder name of a restore point starts with its date.
        usort($manifests, static function (string $left, string $right): int {
            return strcmp(basename(dirname($left)), basename(dirname($right)));
        });
        foreach (array_slice($manifests, 0, 500) as $manifest) {
            // The root comes before the list of files.
            $start = (string) @file_get_contents($manifest, false, null, 0, 16384);
            $root = preg_match('~"root"\s*:\s*("(?:[^"\\\\]|\\\\.)*")~', $start, $match) === 1 ? (Json::decodeArray('{"root":' . $match[1] . '}')['root'] ?? null) : null;
            if (is_string($root) && $root !== '' && strpos($root, "\0") === false) {
                $root = self::currentPath($root, $folder, $marker);
                $site = SiteIdentity::wordPressIn($root);
                $own = in_array($root, [SiteIdentity::root(), WordPressPaths::canonicalPath(WordPressPaths::root())], true);
                $roots[] = $own ? SiteIdentity::root() : ($site !== '' ? $site : $root);
            }
        }

        return array_values(array_unique($roots));
    }

    /** Records of other sites, see Uninstaller::rememberStorageSite(). A site that moved also left an old one. */
    private static function namesOtherSites(string $folder): bool
    {
        $own = '.site-' . \ShieldX\Core\Uninstaller::siteIdentity();
        foreach ((array) @scandir($folder) as $entry) {
            if (is_string($entry) && strpos($entry, '.site-') === 0 && $entry !== $own) {
                return true;
            }
        }

        return false;
    }

    /**
     * The tables of a copied site are younger than the storage folder that it found, and a site that joined later was
     * activated later. Only the first site is older on both counts.
     */
    private static function isOlderThan(string $createdAt): bool
    {
        global $wpdb;
        $created = strtotime($createdAt);
        $network = function_exists('is_multisite') && is_multisite() && function_exists('get_main_site_id') && function_exists('get_blog_option');
        $activated = $network ? get_blog_option((int) get_main_site_id(), 'shieldx_activated_at', '') : get_option('shieldx_activated_at', '');
        $activated = is_string($activated) ? strtotime($activated) : false;
        if ($created === false || $activated === false || $activated > $created + 300
            || !is_object($wpdb) || !method_exists($wpdb, 'get_var') || !method_exists($wpdb, 'prepare') || !defined('DB_NAME')) {
            return false;
        }
        $prefix = (string) ($wpdb->base_prefix ?? $wpdb->prefix ?? '');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Asked once, before this site claims an older storage folder.
        $oldest = $wpdb->get_var($wpdb->prepare(
            'SELECT MIN(UNIX_TIMESTAMP(CREATE_TIME)) FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_NAME IN (%s, %s, %s, %s)',
            (string) constant('DB_NAME'),
            $prefix . 'options',
            $prefix . 'users',
            $prefix . 'posts',
            $prefix . 'terms'
        ));

        return is_numeric($oldest) && (int) $oldest > 0 && (int) $oldest < $created;
    }
}
