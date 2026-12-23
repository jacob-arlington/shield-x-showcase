<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

final class WordPressPaths
{
    public static function root(): string
    {
        $root = '';

        if (function_exists('get_home_path')) {
            $root = (string) get_home_path();
        }

        if ($root === '' && defined('ABSPATH')) {
            $root = (string) ABSPATH;
        }

        return self::normalizeDirectory($root);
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
        if (!function_exists('get_option')) {
            return '';
        }
        $home = trim((string) wp_parse_url((string) get_option('home'), PHP_URL_PATH), '/');
        $site = trim((string) wp_parse_url((string) get_option('siteurl'), PHP_URL_PATH), '/');

        return $home === '' ? $site : (strpos($site, $home . '/') === 0 ? substr($site, strlen($home) + 1) : '');
    }

    public static function contentDir(): string
    {
        if (defined('WP_CONTENT_DIR')) {
            return self::normalizeDirectory((string) WP_CONTENT_DIR);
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

        $root = self::root();
        return $root !== '' ? $root . '/wp-admin/includes/' . $file : '';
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
