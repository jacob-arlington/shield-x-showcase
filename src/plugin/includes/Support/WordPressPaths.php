<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

final class WordPressPaths
{
    /**
     * The folder that every scan, file action and storage choice starts from. It must be the same in admin, visitor,
     * cron, REST and command-line requests, so it never uses the running script. Without a home folder that holds
     * WordPress and can be read, it is the WordPress folder.
     */
    public static function root(): string
    {
        return self::layout()[0];
    }

    /** The WordPress folder below root(), for example wp. Empty when both are the same folder. */
    public static function corePrefix(): string
    {
        return self::layout()[1];
    }

    /** @return array{0:string,1:string} The site root and the WordPress folder below it. */
    private static function layout(): array
    {
        static $known = [];
        $core = defined('ABSPATH') ? self::normalizeDirectory((string) ABSPATH) : '';
        $key = implode('|', $core !== '' && function_exists('get_option') ? self::siteAddresses() : ['', '']);
        if (isset($known[$key])) {
            return $known[$key];
        }
        $inner = $core !== '' ? self::innerFolder() : '';
        $suffix = '/' . $inner;
        $realCore = self::canonicalPath($core);
        foreach ($inner !== '' ? array_unique([$core, $realCore]) : [] as $folder) {
            $home = strcasecmp(substr($folder, -strlen($suffix)), $suffix) === 0 ? substr($folder, 0, -strlen($suffix)) : '';
            $realHome = $home !== '' && @is_dir($home) && @is_readable($home) ? self::canonicalPath($home) : '';
            // A WordPress folder that is only a link to another place is not inside the home folder.
            if ($realHome !== '' && $realHome !== $realCore && self::contains($realHome, $realCore)) {
                return $known[$key] = [$home, substr($realCore, strlen($realHome) + 1)];
            }
        }

        return $known[$key] = [$core, ''];
    }

    /** The WordPress folder as seen from the given site root. */
    public static function coreDir(string $root): string
    {
        $prefix = self::normalizeDirectory($root) === self::root() ? self::corePrefix() : '';

        return $prefix !== '' ? self::normalizeDirectory($root) . '/' . $prefix : $root;
    }

    /**
     * A name relative to root(), made relative to the WordPress folder. Content files always start with wp-content, also
     * when the content folder is next to the WordPress folder. Empty for a file outside both folders.
     */
    public static function corePath(string $path): string
    {
        $prefix = self::corePrefix();
        if ($prefix === '') {
            return $path;
        }

        if (strncasecmp($path, $prefix . '/', strlen($prefix) + 1) === 0) {
            return substr($path, strlen($prefix) + 1);
        }
        $content = self::separateContentFolder();

        return $content !== '' && strpos($path, $content . '/') === 0 ? 'wp-content' . substr($path, strlen($content)) : '';
    }

    /** The content folder relative to root() when it is not inside the WordPress folder. Otherwise empty. */
    private static function separateContentFolder(): string
    {
        static $known = [];
        [$root, $prefix] = self::layout();
        $key = $root . '|' . $prefix;
        if (!isset($known[$key])) {
            $content = self::contentDir();
            $known[$key] = $content !== $root && self::contains($root, $content) && !self::contains($root . '/' . $prefix, $content)
                ? substr($content, strlen($root) + 1) : '';
        }

        return $known[$key];
    }

    /** The wp-config.php that WordPress loads, relative to root(). WordPress also looks one folder above its own folder. */
    public static function configPath(): string
    {
        $prefix = self::corePrefix();
        if ($prefix === '') {
            return 'wp-config.php';
        }
        $core = self::root() . '/' . $prefix;
        $higher = dirname($core);
        if (is_file($core . '/wp-config.php') || !is_file($higher . '/wp-config.php') || is_file($higher . '/wp-settings.php')) {
            return $prefix . '/wp-config.php';
        }

        return ltrim(substr($higher, strlen(self::root())) . '/wp-config.php', '/');
    }

    /**
     * The folder that serves the site's home address, the same in every request type.
     * get_home_path() exists only in admin requests, so its answer cannot be compared with one from a cron request.
     */
    public static function siteRoot(): string
    {
        $core = defined('ABSPATH') ? self::normalizeDirectory((string) ABSPATH) : '';
        if ($core === '' || !function_exists('get_option')) {
            return $core;
        }
        $inner = self::innerFolder();
        if ($inner === '') {
            return $core;
        }
        $suffix = '/' . $inner;
        if (strcasecmp(substr($core, -strlen($suffix)), $suffix) === 0) {
            return substr($core, 0, -strlen($suffix));
        }
        // The address does not match the folder name. Fall back to the running script, as WordPress does.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Server path, only compared with the installation folder.
        $script = $_SERVER['SCRIPT_FILENAME'] ?? '';
        $script = str_replace('\\', '/', (string) (function_exists('wp_unslash') ? wp_unslash($script) : $script));
        $position = strripos($script, $suffix . '/');

        return $position ? substr($script, 0, $position) : $core;
    }

    /** The folder of WordPress below the home address, for example wp, or an empty string when both are the same. */
    public static function innerFolder(): string
    {
        if (!function_exists('get_option') || !function_exists('wp_parse_url')) {
            return '';
        }
        [$home, $site] = self::siteAddresses();
        $home = trim((string) wp_parse_url($home, PHP_URL_PATH), '/');
        $site = trim((string) wp_parse_url($site, PHP_URL_PATH), '/');

        return $home === '' ? $site : (strpos($site, $home . '/') === 0 ? substr($site, strlen($home) + 1) : '');
    }

    /** @return array{0:string,1:string} Every site of a network is served from the folder of its main site. */
    private static function siteAddresses(): array
    {
        static $network = [];
        $main = function_exists('is_multisite') && is_multisite() && function_exists('get_main_site_id') && function_exists('get_blog_option')
            ? (int) get_main_site_id() : 0;
        if ($main < 1 || $main === (int) get_current_blog_id()) {
            return [(string) get_option('home'), (string) get_option('siteurl')];
        }

        return $network[$main] = $network[$main] ?? [(string) get_blog_option($main, 'home'), (string) get_blog_option($main, 'siteurl')];
    }

    public static function contentDir(): string
    {
        if (defined('WP_CONTENT_DIR')) {
            return self::belowRoot((string) WP_CONTENT_DIR);
        }
        if (defined('SHIELDX_CONTENT_DIR')) {
            return self::authorizedContentDir(self::root(), (string) SHIELDX_CONTENT_DIR);
        }

        $fromUploads = self::contentDirFromUploads();
        if ($fromUploads !== '') {
            return $fromUploads;
        }

        $pluginParent = self::pluginParentDir();
        return $pluginParent !== '' ? self::authorizedContentDir(self::root(), dirname($pluginParent)) : '';
    }

    /** The content folder exactly as the site names it. Older scans outside the admin area saved this name. */
    public static function configuredContentDir(): string
    {
        return defined('WP_CONTENT_DIR') ? self::normalizeDirectory((string) WP_CONTENT_DIR) : self::contentDir();
    }

    /**
     * A configured folder. When its path reaches the site through a link, for example /srv/current for /srv/releases/7,
     * it is named below root(), so that file names stay relative to the site.
     */
    public static function belowRoot(string $folder): string
    {
        static $known = [];
        $folder = self::normalizeDirectory($folder);
        [$root, $prefix] = self::layout();
        if ($prefix === '' || self::contains($root, $folder)) {
            return $folder;
        }
        $key = $root . '|' . $folder;
        if (!isset($known[$key])) {
            $known[$key] = $folder;
            $realRoot = self::canonicalPath($root);
            for ($parent = $folder; $parent !== dirname($parent); $parent = dirname($parent)) {
                if (self::canonicalPath($parent) === $realRoot) {
                    $known[$key] = $root . substr($folder, strlen($parent));
                    break;
                }
            }
        }

        return $known[$key];
    }

    public static function pluginParentDir(): string
    {
        if (defined('SHIELDX_PLUGINS_DIR')) {
            return self::normalizeDirectory((string) SHIELDX_PLUGINS_DIR);
        }

        if (defined('SHIELDX_PLUGIN_FILE')) {
            $pluginFile = (string) SHIELDX_PLUGIN_FILE;
            if ($pluginFile !== '') {
                if (function_exists('plugin_dir_path')) {
                    return self::normalizeDirectory(dirname(plugin_dir_path($pluginFile)));
                }

                return self::normalizeDirectory(dirname(dirname($pluginFile)));
            }
        }

        if (defined('SHIELDX_PLUGIN_DIR')) {
            return self::normalizeDirectory(dirname(rtrim((string) SHIELDX_PLUGIN_DIR, '/\\')));
        }

        return '';
    }

    public static function adminIncludesPath(string $file): string
    {
        $file = trim(str_replace('\\', '/', $file));
        if ($file === '' || strpos($file, "\0") !== false || strpos($file, '..') !== false || strpos($file, '/') !== false) {
            return '';
        }

        // wp-admin is always inside the WordPress folder, also when the site address is served from its parent folder.
        $core = defined('ABSPATH') ? self::normalizeDirectory((string) ABSPATH) : '';
        return $core !== '' ? $core . '/wp-admin/includes/' . $file : '';
    }

    public static function normalizeDirectory(string $path): string
    {
        $path = trim(str_replace('\\', '/', $path));

        return $path !== '' ? rtrim($path, '/') : '';
    }

    public static function canonicalPath(string $path): string
    {
        $resolved = $path !== '' ? realpath($path) : false;
        return is_string($resolved) ? self::normalizeDirectory($resolved) : '';
    }

    public static function contains(string $root, string $path): bool
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            $root = strtolower($root);
            $path = strtolower($path);
        }
        return $root !== '' && ($root === $path || strpos($path, $root . '/') === 0);
    }

    public static function authorizedContentDir(string $root, string $content): string
    {
        $root = self::canonicalPath($root);
        $content = self::canonicalPath($content);
        if ($root === '' || $content === '' || self::contains($content, $root)) {
            return '';
        }
        $configured = defined('WP_CONTENT_DIR') ? self::canonicalPath((string) WP_CONTENT_DIR) : '';

        return self::contains($root, $content) || ($configured !== '' && self::contains($configured, $content) && self::contains($content, $configured))
            ? $content : '';
    }

    private static function contentDirFromUploads(): string
    {
        if (!function_exists('wp_upload_dir')) {
            return '';
        }

        $uploads = wp_upload_dir(null, false);
        if (!is_array($uploads) || empty($uploads['basedir']) || !is_scalar($uploads['basedir'])) {
            return '';
        }

        $baseDir = self::normalizeDirectory((string) $uploads['basedir']);
        if (basename($baseDir) !== 'uploads') {
            return '';
        }
        $root = self::canonicalPath(self::root());
        $candidate = self::canonicalPath(dirname($baseDir));

        return $candidate !== $root && self::contains($root, $candidate) ? $candidate : '';
    }
}
