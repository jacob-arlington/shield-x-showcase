<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

/** Tells this site from a copy of it. A copy has the same options and security keys, but its own folder and database. */
final class SiteIdentity
{
    /** @var array<string,array<string,string>> What the wp-config.php of a WordPress folder says. */
    private static $configs = [];

    /** The database tables of this site, the same for every site of a network. Empty when that is not known. */
    public static function database(): string
    {
        global $wpdb;

        return defined('DB_NAME') && (string) constant('DB_NAME') !== '' ? self::databaseHash(
            defined('DB_HOST') ? (string) constant('DB_HOST') : '',
            (string) constant('DB_NAME'),
            (string) ($wpdb->base_prefix ?? $wpdb->prefix ?? '')
        ) : '';
    }

    /** The WordPress folder of this site. */
    public static function root(): string
    {
        return defined('ABSPATH') ? WordPressPaths::canonicalPath((string) ABSPATH) : '';
    }

    /** The address that wp-config.php or the database holds, as a hash, because tools that copy a site replace the address in every option. */
    public static function address(): string
    {
        // The saved value, because a site with several domains can filter it for every visitor. An address in wp-config.php
        // counts only when it is plain text there, for the same reason.
        $config = defined('WP_SITEURL') || defined('WP_HOME') ? self::config(self::root()) : [];
        $options = function_exists('wp_load_alloptions') ? wp_load_alloptions() : [];
        $address = $config['WP_SITEURL'] ?? $config['WP_HOME'] ?? $options['siteurl'] ?? (function_exists('get_option') ? get_option('siteurl', '') : '');

        return is_string($address) && $address !== '' ? hash('sha256', $address) : '';
    }

    /** A folder keeps this number when it is renamed on the same disk, and a copy gets another one. Zero means unknown. */
    public static function folderNumber(string $folder): int
    {
        $own = $folder !== '' ? @stat($folder) : false;
        $parent = $own !== false ? @stat(dirname($folder)) : false;

        // The top folder of every disk has the same number.
        return $own !== false && $parent !== false && $own['dev'] === $parent['dev'] ? (int) $own['ino'] : 0;
    }

    /** The WordPress folder that is, or is directly inside, this folder. Empty when there is none. */
    public static function wordPressIn(string $folder): string
    {
        $folder = WordPressPaths::canonicalPath($folder);
        if ($folder === '' || @is_file($folder . '/wp-includes/version.php')) {
            return $folder;
        }
        foreach (array_slice(array_diff((array) @scandir($folder), ['.', '..', false]), 0, 200) as $entry) {
            if (@is_file($folder . '/' . $entry . '/wp-includes/version.php')) {
                return WordPressPaths::canonicalPath($folder . '/' . $entry);
            }
        }

        return '';
    }

    /**
     * Whether the folder that a backup names is another WordPress site that still exists. A moved site, an earlier
     * release of this site and a deleted site are not. Null means that there is such a site, but its database is unknown.
     */
    public static function isOtherSite(string $root): ?bool
    {
        $root = WordPressPaths::canonicalPath($root);
        foreach ([self::root(), WordPressPaths::canonicalPath(WordPressPaths::root())] as $own) {
            if ($root === '' || $own === '' || WordPressPaths::contains($own, $root) || WordPressPaths::contains($root, $own)) {
                return false;
            }
        }
        $core = self::wordPressIn($root);
        if ($core === '' || $core === self::root()) {
            return false;
        }
        $database = self::databaseOf($core);

        return $database === '' || self::database() === '' ? null : $database !== self::database();
    }

    /** The database of another WordPress folder on this account, or an empty string when its settings do not show it. */
    public static function databaseOf(string $core): string
    {
        $config = self::config($core);

        return isset($config['DB_NAME'], $config['DB_HOST'], $config['$table_prefix']) && $config['DB_NAME'] !== ''
            ? self::databaseHash($config['DB_HOST'], $config['DB_NAME'], $config['$table_prefix']) : '';
    }

    /** False only when the other site certainly has another key, so that it cannot use the signed files of this one. */
    public static function canShareFiles(string $core): bool
    {
        $config = self::config($core);
        foreach (['SECURE_AUTH_KEY', 'SECURE_AUTH_SALT'] as $name) {
            if (isset($config[$name]) && defined($name) && $config[$name] !== (string) constant($name)) {
                return false;
            }
        }

        return true;
    }

    /** The private folder that the settings of another site name, or an empty string. */
    public static function storageSettingOf(string $core): string
    {
        $folder = WordPressPaths::normalizeDirectory(self::config($core)['SHIELDX_STORAGE_DIR'] ?? '');

        return WordPressPaths::canonicalPath($folder) ?: $folder;
    }

    private static function databaseHash(string $host, string $name, string $prefix): string
    {
        return hash('sha256', implode("\0", [$host, $name, $prefix]));
    }

    /** @return array<string,string> Only values that are written as plain text and only once. */
    private static function config(string $core): array
    {
        if (isset(self::$configs[$core])) {
            return self::$configs[$core];
        }
        $file = $core . '/wp-config.php';
        if (!@is_file($file) && !@is_file(dirname($core) . '/wp-settings.php')) {
            $file = dirname($core) . '/wp-config.php';
        }
        $code = function_exists('token_get_all') && @is_file($file) && @is_readable($file) ? @file_get_contents($file, false, null, 0, 262144) : false;
        if (!is_string($code)) {
            return self::$configs[$core] = [];
        }
        $tokens = [];
        foreach (@token_get_all($code) as $token) {
            if (!is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                $tokens[] = $token;
            }
        }
        $values = [];
        foreach ($tokens as $index => $token) {
            $name = '';
            if (is_array($token) && $token[0] === T_VARIABLE && $token[1] === '$table_prefix' && ($tokens[$index + 1] ?? '') === '=') {
                [$name, $value, $end] = ['$table_prefix', $tokens[$index + 2] ?? '', $tokens[$index + 3] ?? ''];
            } elseif (is_array($token) && $token[0] === T_STRING && strtolower($token[1]) === 'define' && ($tokens[$index + 1] ?? '') === '(') {
                [$name, $value, $end] = [self::text($tokens[$index + 2] ?? '') ?? '', $tokens[$index + 4] ?? '', $tokens[$index + 5] ?? ''];
            }
            // Nothing else is kept, because the file also holds passwords.
            if (in_array($name, ['DB_NAME', 'DB_HOST', '$table_prefix', 'SECURE_AUTH_KEY', 'SECURE_AUTH_SALT', 'SHIELDX_STORAGE_DIR', 'WP_SITEURL', 'WP_HOME'], true)) {
                $value = in_array($end, [')', ';', ','], true) ? self::text($value) : null;
                $values[$name] = array_key_exists($name, $values) && $values[$name] !== $value ? null : $value;
            }
        }

        return self::$configs[$core] = array_filter($values, 'is_string');
    }

    /** @param mixed $token */
    private static function text($token): ?string
    {
        if (!is_array($token) || $token[0] !== T_CONSTANT_ENCAPSED_STRING || ($token[1][0] === '"' && strpos($token[1], '\\') !== false)) {
            return null;
        }

        return strtr(substr($token[1], 1, -1), ["\\'" => "'", '\\\\' => '\\']);
    }
}
