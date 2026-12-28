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
        $path = self::pathPart($uri);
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

    /** An address may contain a host. A leading "//" is part of the path here, not a host. */
    private static function pathPart(string $uri): string
    {
        return (string) preg_replace('~[?\#].*$~s', '', (string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/?\#]*~i', '', $uri));
    }

    /**
     * The PHP file that the web server runs for this request, in lower case, or an empty text when the server does not
     * tell it. Text after the file name is not part of it.
     *
     * @param array<string,mixed> $server
     */
    public static function runningScript(array $server): string
    {
        foreach (['SCRIPT_NAME', 'PHP_SELF'] as $key) {
            $value = $server[$key] ?? '';
            // The command line gives a file without a leading slash here, and some CGI servers give the PHP program itself.
            if (is_string($value) && strpos($value, '/') === 0
                && preg_match('~^.*?/[^/]+\.php[0-9]?(?=/|$)~is', (string) preg_replace('~/{2,}~', '/', $value), $matches) === 1) {
                return strtolower($matches[0]);
            }
        }

        return '';
    }

    /**
     * Every path that can name the PHP file behind an address, and the file that really runs when it is known. A block
     * must look for one match in this list. An exception must fit all of them.
     *
     * @return array<int,string>
     */
    public static function scriptPaths(string $uri, string $script = ''): array
    {
        $paths = array_merge(self::cleanPaths($uri), $script !== '' ? self::cleanPaths($script) : []);
        // Windows ignores dots and spaces at the end of a file name.
        $path = (string) preg_replace('~(\.php[0-9]?)[. ]+(?=/|$)~', '$1', self::clean(self::pathPart($uri)));
        $paths[] = (string) preg_replace('~^(.*?/[^/]+\.php[0-9]?)/.*$~s', '$1', $path);
        // A folder name can end in ".php" too, so also use the last file name.
        $paths[] = self::stripExecutablePathInfo($path);

        return array_values(array_unique($paths));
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

    /** Cuts after the LAST script name. Use scriptPaths() to decide which file runs. */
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
