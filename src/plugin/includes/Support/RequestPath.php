<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

final class RequestPath
{
    public static function decodeTwice(string $path): string
    {
        $decoded = $path;

        for ($i = 0; $i < 2; $i++) {
            $next = rawurldecode($decoded);
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }

        return $decoded;
    }

    /**
     * One clean form of a path: decoded, lower case, with single slashes and without "." and ".." parts.
     * A web server and WordPress open the same page for all of these spellings.
     */
    public static function clean(string $path): string
    {
        return self::withoutDotParts(strtolower(str_replace('\\', '/', self::decodeTwice($path))));
    }

    private static function withoutDotParts(string $path): string
    {
        $parts = [];
        $last = '';
        foreach (explode('/', $path) as $last) {
            if ($last === '..') {
                array_pop($parts);
            } elseif ($last !== '' && $last !== '.') {
                $parts[] = $last;
            }
        }
        $directory = in_array($last, ['', '.', '..'], true);

        return '/' . implode('/', $parts) . ($directory && $parts !== [] ? '/' : '');
    }

    /**
     * The clean paths of a request address: the full path, and the path inside the WordPress folder. Text after a PHP
     * file name is removed, except that /index.php/wp-json/x becomes /wp-json/x. The REST prefix is always "wp-json".
     *
     * @return array<int,string>
     */
    public static function cleanPaths(string $uri): array
    {
        // An address may contain a host. A leading "//" is part of the path here, not a host.
        $uri = (string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/?\#]*~i', '', $uri);
        $path = (string) preg_replace('~[?\#].*$~s', '', $uri);
        $decoded = '/' . ltrim((string) preg_replace('~/{2,}~', '/', strtolower(str_replace('\\', '/', self::decodeTwice($path)))), '/');
        // ".." after a PHP file or in a REST route can be a part that the server or WordPress does not resolve. So also use
        // the path as a server reads it (decoded once), cut after the first PHP file, and with ".." left in place.
        $spellings = array_unique([
            self::withoutDotParts($decoded),
            self::withoutDotParts(strtolower(rawurldecode($path))),
            self::withoutDotParts((string) preg_replace('~(/[^/]+\.php[0-9]?)/.*$~sU', '$1', $decoded)),
            $decoded,
        ]);
        $paths = [];
        foreach ($spellings as $clean) {
            array_push($paths, $clean, ...self::pathsInsideFolders($clean));
        }

        $prefix = function_exists('rest_get_url_prefix') ? trim(self::clean((string) rest_get_url_prefix()), '/') : 'wp-json';
        $result = [];
        foreach ($paths as $path) {
            // Use the first PHP file: in admin-ajax.php/x.php only admin-ajax.php runs.
            if (preg_match('~^(.*?/[^/]+\.php[0-9]?)(/.*)?$~s', $path, $matches) === 1) {
                $path = $matches[1] === '/index.php' && ($matches[2] ?? '/') !== '/' ? $matches[2] : $matches[1];
            }
            if ($prefix !== '' && $prefix !== 'wp-json' && strpos($path . '/', '/' . $prefix . '/') === 0) {
                $path = '/wp-json' . substr($path, strlen($prefix) + 1);
            }
            $result[] = $path;
        }

        return array_values(array_unique($result));
    }

    /** @return array<int,string> */
    private static function pathsInsideFolders(string $clean): array
    {
        $paths = [];
        foreach (['site_url', 'home_url'] as $function) {
            $folder = function_exists($function) && function_exists('wp_parse_url') ? wp_parse_url((string) $function('/'), PHP_URL_PATH) : '';
            $folder = rtrim(self::clean(is_string($folder) ? $folder : ''), '/');
            if ($folder !== '' && strpos($clean, $folder . '/') === 0) {
                $paths[] = substr($clean, strlen($folder));
            }
        }
        if (function_exists('is_multisite') && is_multisite()) {
            // The network rewrite rules accept any site name before a WordPress file.
            $paths[] = (string) preg_replace('~^/[_0-9a-z-]+(?=/(?:wp-(?:admin|content|includes)/|.*\.php(?:/|$)))~', '', $clean);
        }

        return $paths;
    }

    public static function stripExecutablePathInfo(string $path): string
    {
        $path = str_replace('\\', '/', $path);
        if (preg_match('~^(.+\\.(?:php[0-9]?|phar|phtml|pht|phps|cgi|pl|py|asp|aspx|sh|exe))(?:/.*)?$~i', $path, $matches) === 1) {
            return (string) $matches[1];
        }

        return $path;
    }

    public static function adminEndpointPath(string $endpoint): string
    {
        $endpoint = ltrim($endpoint, '/');
        $path = '';

        if (function_exists('admin_url') && function_exists('wp_parse_url')) {
            $parsed = wp_parse_url((string) admin_url($endpoint), PHP_URL_PATH);
            $path = is_string($parsed) ? $parsed : '';
        }

        if ($path === '') {
            $path = '/wp-admin/' . $endpoint;
        }

        return '/' . ltrim(strtolower(str_replace('\\', '/', self::decodeTwice($path))), '/');
    }
}
