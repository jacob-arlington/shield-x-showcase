<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

/** Fail closed unless private storage is demonstrably outside the served root. */
final class PrivateStoragePath
{
    /** The served folder that an administrator's web request last proved, for tasks that run without a web server. */
    public const SERVED_ROOT_OPTION = 'shieldx_served_root';

    public static function assertOutsideServedRoot(string $path, string $documentRoot = '', string $wordpressRoot = ''): void
    {
        if ($documentRoot === '') {
            $documentRoot = self::documentRoot();
            if ($documentRoot === '' && self::commandLine(PHP_SAPI, $_SERVER)) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Callers escape backup errors where they are displayed.
                throw new \RuntimeException(__('Private storage cannot be checked on the command line until SHIELD-X knows which folder the web server serves. Sign in to WordPress in a browser and open any admin page once, then run the task again.', 'xerotact-shield-x-security'));
            }
        }
        $root = $documentRoot !== '' ? realpath($documentRoot) : false;
        $target = realpath($path);
        if (!is_string($root) || !is_dir($root) || !is_string($target) || !is_dir($target) || is_link($path)) {
            throw new \RuntimeException('Private storage or the served document root cannot be verified.');
        }
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $target = rtrim(str_replace('\\', '/', $target), '/');
        if (DIRECTORY_SEPARATOR === '\\') {
            $root = strtolower($root);
            $target = strtolower($target);
        }
        if ($root === '' || $target === '' || $target === $root || strpos($target . '/', $root . '/') === 0) {
            throw new \RuntimeException('Private storage must be outside the served document root.');
        }
        if ($wordpressRoot === '' && defined('ABSPATH')) {
            $wordpressRoot = (string) constant('ABSPATH');
        }
        if ($wordpressRoot !== '') {
            $siteRoot = realpath($wordpressRoot);
            if (!is_string($siteRoot) || !is_dir($siteRoot)) {
                throw new \RuntimeException('The WordPress root cannot be verified.');
            }
            $siteRoot = rtrim(str_replace('\\', '/', $siteRoot), '/');
            if (DIRECTORY_SEPARATOR === '\\') {
                $siteRoot = strtolower($siteRoot);
            }
            if ($siteRoot === '' || $target === $siteRoot || strpos($target . '/', $siteRoot . '/') === 0) {
                throw new \RuntimeException('Private storage must be outside the WordPress root.');
            }
        }
    }

    /** The served folder of this request. An empty string means that it is unknown and that callers must stop. */
    public static function documentRoot(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- This host path is canonicalized by realpath before it is used for a directory boundary check.
        $server = isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : '';
        if ($server !== '' || !self::commandLine(PHP_SAPI, $_SERVER)) {
            return $server;
        }

        $recorded = self::recordedRoot();

        return $recorded !== '' ? $recorded : self::wordPressAtWebRoot();
    }

    /** The proved served folder, for a task without a web request. Empty when a web request runs or nothing was proved. */
    public static function recordedRootForCommandLine(): string
    {
        return self::commandLine(PHP_SAPI, $_SERVER) ? self::recordedRoot() : '';
    }

    /** Record the served folder. Only a signed-in administrator's web request inside that folder can prove it. */
    public static function rememberServedRoot(): void
    {
        if (self::commandLine(PHP_SAPI, $_SERVER) || !function_exists('current_user_can') || !current_user_can('manage_options')) {
            return;
        }
        self::recordServedRoot($_SERVER);
    }

    /** @param array<string,mixed> $server */
    private static function recordServedRoot(array $server): void
    {
        $root = WordPressPaths::canonicalPath(is_string($server['DOCUMENT_ROOT'] ?? null) ? $server['DOCUMENT_ROOT'] : '');
        $script = WordPressPaths::canonicalPath(is_string($server['SCRIPT_FILENAME'] ?? null) ? $server['SCRIPT_FILENAME'] : '');
        $wordpress = WordPressPaths::canonicalPath((string) ABSPATH);
        // A shared server can report a folder that does not serve this site. Such a value proves nothing.
        if ($root === '' || !WordPressPaths::contains($root, $wordpress) || !WordPressPaths::contains($root, $script)) {
            return;
        }
        $record = ['root' => $root, 'signature' => self::rootSignature($root)];
        if ($record['signature'] !== '' && self::siteOption(self::SERVED_ROOT_OPTION) !== $record) {
            if (self::networkMainSite() > 0) {
                update_blog_option(self::networkMainSite(), self::SERVED_ROOT_OPTION, $record);
            } else {
                update_option(self::SERVED_ROOT_OPTION, $record, true);
            }
        }
    }

    private static function recordedRoot(): string
    {
        $record = self::siteOption(self::SERVED_ROOT_OPTION);
        $root = is_array($record) && is_string($record['root'] ?? null) ? $record['root'] : '';
        $signature = $root !== '' ? self::rootSignature($root) : '';

        return $signature !== '' && is_string($record['signature'] ?? null) && hash_equals($signature, $record['signature'])
            && WordPressPaths::canonicalPath($root) === $root
            && WordPressPaths::contains($root, WordPressPaths::canonicalPath((string) ABSPATH)) ? $root : '';
    }

    /** A moved site, a changed address or an edited record no longer matches. */
    private static function rootSignature(string $root): string
    {
        $key = function_exists('wp_salt') ? (string) wp_salt('auth') : '';

        return $key === '' ? '' : hash_hmac('sha256', implode("\0", ['shieldx-served-root', $root,
            WordPressPaths::canonicalPath((string) ABSPATH), self::storedAddress('home'), self::storedAddress('siteurl')]), $key);
    }

    /** The address in the database. wp-config.php can build the used address from the web request, which a task does not have. */
    private static function storedAddress(string $name): string
    {
        $options = self::networkMainSite() === 0 && function_exists('wp_load_alloptions') ? wp_load_alloptions() : [];

        return is_string($options[$name] ?? null) ? (string) preg_replace('~^https?:~i', '', $options[$name]) : '';
    }

    /** The WordPress folder is the served folder only when neither address has a path and no parent folder looks served. */
    private static function wordPressAtWebRoot(): string
    {
        $wordpress = WordPressPaths::canonicalPath((string) ABSPATH);
        // Content outside the WordPress folder means that a different folder is served.
        if (!defined('WP_CONTENT_DIR') || !WordPressPaths::contains($wordpress, WordPressPaths::canonicalPath((string) WP_CONTENT_DIR))) {
            return '';
        }
        foreach (['home', 'siteurl'] as $name) {
            $address = self::siteAddress($name);
            if (!function_exists('wp_parse_url') || !is_string(wp_parse_url($address, PHP_URL_HOST))
                || trim((string) wp_parse_url($address, PHP_URL_PATH), '/') !== '') {
                return '';
            }
        }
        foreach (['index.php', 'index.html', '.htaccess'] as $file) {
            if ($wordpress === '' || @file_exists(dirname($wordpress) . '/' . $file)) {
                return '';
            }
        }

        return $wordpress;
    }

    private static function siteAddress(string $name): string
    {
        $value = self::siteOption($name);

        return is_string($value) ? $value : '';
    }

    /** @return mixed Every site of a network is served from the folder of its main site. */
    private static function siteOption(string $name)
    {
        if (!function_exists('get_option')) {
            return null;
        }
        $main = self::networkMainSite();

        return $main > 0 ? get_blog_option($main, $name, null) : get_option($name, null);
    }

    private static function networkMainSite(): int
    {
        return function_exists('is_multisite') && is_multisite() && function_exists('get_main_site_id') && function_exists('get_blog_option')
            ? (int) get_main_site_id() : 0;
    }

    public static function isCommandLine(): bool
    {
        return self::commandLine(PHP_SAPI, $_SERVER);
    }

    /** @param array<string,mixed> $server A CGI or LiteSpeed program can also run from a shell. It then has no request. */
    private static function commandLine(string $sapi, array $server): bool
    {
        return in_array($sapi, ['cli', 'phpdbg'], true)
            || ((strncmp($sapi, 'cgi', 3) === 0 || $sapi === 'litespeed') && empty($server['REQUEST_METHOD']) && empty($server['GATEWAY_INTERFACE']) && empty($server['REMOTE_ADDR']));
    }
}
