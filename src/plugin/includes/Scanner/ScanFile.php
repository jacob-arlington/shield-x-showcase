<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- The scanner reads local files that WordPress did not write.

/** File naming and content rules that a scan and a recheck must share. */
final class ScanFile
{
    /** Bytes the database cannot store or would change. A slash or dot is never encoded, so decoding cannot leave the folder. */
    private const TOKEN = '\{x(?:0[1-9A-F]|1[0-9A-F]|20|5C|7B|7F|[89A-F][0-9A-F])\}';

    /** Stored name of a file: relative to the root, valid text, and reversible with decode(). */
    public static function relative(string $path, string $root): string
    {
        $path = self::slashes($path);
        $root = rtrim(self::slashes($root), '/');
        if ($root !== '' && strpos($path, $root . '/') === 0) {
            $path = substr($path, strlen($root) + 1);
        }

        return self::encode(ltrim($path, '/'));
    }

    /** Turn bytes that are not valid text into tokens such as {xE9}. Ordinary names stay as they are. */
    public static function encode(string $path): string
    {
        if (preg_match('~[^\x21-\x5B\x5D-\x7A\x7C-\x7E]~', $path) !== 1) {
            return $path;
        }
        $backslash = DIRECTORY_SEPARATOR === '\\' ? '' : '\\\\';

        return self::tokens($path, '\A\x20|\x20\z|\{(?=' . substr(self::TOKEN, 2) . ')|[\x01-\x1F\x7F' . $backslash . ']');
    }

    public static function decode(string $stored): string
    {
        if (strpos($stored, '{x') === false) {
            return $stored;
        }

        return (string) preg_replace_callback('~' . self::TOKEN . '~', static function (array $match): string {
            $byte = substr($match[0], 2, 2);

            return $byte === '5C' && DIRECTORY_SEPARATOR === '\\' ? $match[0] : chr((int) hexdec($byte));
        }, $stored);
    }

    /** Text such as a code sample from the file: keep lines and tabs, replace bytes that the database would refuse. */
    public static function text(string $value): string
    {
        return preg_match('~[^\x09\x0A\x0D\x20-\x7E]~', $value) === 1
            ? self::tokens($value, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]')
            : $value;
    }

    private static function tokens(string $value, string $pattern): string
    {
        $valid = '[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]';
        if (preg_match('~[\xF0-\xF4]~', $value) === 1 && self::storesFourByteText()) {
            $valid .= '|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}';
        }

        return preg_replace_callback('~(?:' . $valid . ')(*SKIP)(*FAIL)|' . $pattern . '|[\x80-\xFF]~', static function (array $match): string {
            return sprintf('{x%02X}', ord($match[0]));
        }, $value) ?? $value;
    }

    /** Emoji need utf8mb4 in the connection and in the columns. A converted or imported table can have less than the connection. */
    private static function storesFourByteText(): bool
    {
        global $wpdb;
        if (in_array(strtolower((string) ($wpdb->charset ?? '')), ['utf8', 'utf8mb3'], true)) {
            return false;
        }
        if (!is_object($wpdb) || !isset($wpdb->prefix) || !method_exists($wpdb, 'get_col_charset')) {
            return true;
        }
        // WordPress remembers the answer for the rest of the request. A missing table must not print an error.
        $suppressed = method_exists($wpdb, 'suppress_errors') ? $wpdb->suppress_errors(true) : null;
        $stores = true;
        foreach (['threats' => 'affected_path', 'files' => 'file_path'] as $table => $column) {
            $charset = $wpdb->get_col_charset($wpdb->prefix . 'shieldx_' . $table, $column);
            $stores = $stores && (!is_string($charset) || $charset === '' || strtolower($charset) === 'utf8mb4');
        }
        if ($suppressed !== null) {
            $wpdb->suppress_errors($suppressed);
        }

        return $stores;
    }

    /** Real location of a stored name. Content outside the root is stored with its full path. */
    public static function absolute(string $stored, string $root, string $content = ''): string
    {
        $real = self::decode($stored);
        $root = rtrim(self::slashes($root), '/');
        if ($root === '' || $real === '' || strpos($real, "\0") !== false || preg_match('~(?:^|/)\.\.?(?:/|$)~', $real) === 1) {
            return '';
        }
        $content = rtrim(self::slashes($content), '/');
        if ($content !== '' && strpos($content . '/', $root . '/') !== 0 && strpos($real, ltrim($content, '/') . '/') === 0) {
            return $content . substr($real, strlen(ltrim($content, '/')));
        }

        return $root . '/' . $real;
    }

    /**
     * Scans outside the admin area once saved names relative to the WordPress folder, also when the site root is its
     * parent folder. Returns the name that is used now, or the same name when nothing proves which file was meant:
     * the site root has no such WordPress folder at all, or only the file below WordPress has the saved content hash.
     */
    public static function currentPath(string $stored, string $hash = ''): string
    {
        $root = WordPressPaths::root();
        $other = self::otherPath($stored);
        if ($other === '') {
            return $stored;
        }
        $folder = self::slashes($stored);
        $content = ltrim(WordPressPaths::configuredContentDir(), '/');
        $folder = $content !== '' && strpos($folder, $content . '/') === 0 ? $content
            : (preg_match('~^wp-(?:content|admin|includes)(?=/)~', $folder, $match) === 1 ? $match[0] : '');
        if ($folder !== '' && self::pathIsGone($root . '/' . $folder, $root, '')) {
            return $other;
        }
        $own = $root . '/' . self::decode($stored);
        $proven = $hash !== '' && @hash_file('sha256', $root . '/' . self::decode($other)) === strtolower($hash)
            && (self::pathIsGone($own, $root, '') || (is_file($own) && !in_array(@hash_file('sha256', $own), [false, strtolower($hash)], true)));

        return $proven ? $other : $stored;
    }

    /** The name that an older scan could have saved for this current name. Empty when both are the same. */
    public static function olderName(string $path): string
    {
        $root = WordPressPaths::root();
        $core = WordPressPaths::coreDir($root);
        if ($core === $root || (WordPressPaths::corePath($path) === '' && strpos($path, self::relative(WordPressPaths::contentDir(), $root) . '/') !== 0)) {
            return '';
        }

        return self::relative(self::renameFolder($root . '/' . self::decode($path), WordPressPaths::contentDir(), WordPressPaths::configuredContentDir()), $core);
    }

    private static function renameFolder(string $path, string $from, string $to): string
    {
        return $from !== $to && strpos($path, $from . '/') === 0 ? $to . substr($path, strlen($from)) : $path;
    }

    /** The existing file that an older scan could have meant with this name, relative to the site root. Otherwise empty. */
    public static function otherPath(string $stored): string
    {
        $root = WordPressPaths::root();
        $core = WordPressPaths::coreDir($root);
        $old = $core !== $root && preg_match('~^[a-z][a-z0-9_-]*:~i', $stored) !== 1
            ? self::renameFolder(self::absolute($stored, $core, WordPressPaths::configuredContentDir()), WordPressPaths::configuredContentDir(), WordPressPaths::contentDir()) : '';
        if ($old === '' || strpos($old, $root . '/') !== 0) {
            return '';
        }
        clearstatcache(true, $old);

        return is_file($old) ? self::relative($old, $root) : '';
    }

    /**
     * True only when the file is certainly gone. An unreadable folder, a link, or an empty or missing main content
     * folder (a drive that is not mounted) gives false.
     */
    public static function isAbsent(string $stored, string $root, string $content): bool
    {
        if ($stored === '' || $root === '' || preg_match('~^[a-z][a-z0-9_-]*:~i', $stored) === 1) {
            return false;
        }
        // Admin and cron requests can use different roots when WordPress has its own folder.
        $roots = array_unique(array_filter([$root, WordPressPaths::root(), WordPressPaths::siteRoot(), defined('ABSPATH') ? (string) ABSPATH : '']));
        foreach ($roots as $candidate) {
            $candidate = rtrim(self::slashes($candidate), '/');
            $path = self::absolute($stored, $candidate, $content);
            if ($path === '' || !self::pathIsGone($path, strpos($path, $candidate . '/') === 0 ? $candidate : rtrim(self::slashes($content), '/'), $content)) {
                return false;
            }
        }

        return true;
    }

    /** True only when no file with this name exists below this one root. */
    public static function isGone(string $stored, string $root): bool
    {
        $root = rtrim(self::slashes($root), '/');
        $path = self::absolute($stored, $root);

        return $path !== '' && self::pathIsGone($path, $root, '');
    }

    private static function pathIsGone(string $path, string $base, string $content): bool
    {
        clearstatcache(true, $path);
        if (@lstat($path) !== false) {
            return false;
        }
        $content = rtrim(self::slashes($content), '/');
        $folders = [$content, $content . '/uploads', $content . '/plugins', $content . '/themes'];
        if (function_exists('wp_get_upload_dir')) {
            $folders[] = rtrim(self::slashes((string) (wp_get_upload_dir()['basedir'] ?? '')), '/');
        }
        foreach ($folders as $folder) {
            if ($folder !== '' && strpos($path, $folder . '/') === 0 && self::folderEntries($folder) < 1) {
                return false;
            }
        }
        $parent = dirname($path);
        while (strlen($parent) > strlen($base) && @lstat($parent) === false) {
            $parent = dirname($parent);
        }
        if (self::folderEntries($parent) < 0) {
            return false;
        }
        while (strlen($parent) > strlen($base)) {
            if (is_link($parent)) {
                return false;
            }
            $parent = dirname($parent);
        }

        return $parent === $base;
    }

    /** -1 when the folder cannot be read, 0 when it is empty, 1 when it has an entry. */
    private static function folderEntries(string $folder): int
    {
        $handle = self::openFolder($folder);
        if (!is_resource($handle)) {
            return -1;
        }
        do {
            $entry = readdir($handle);
        } while ($entry === '.' || $entry === '..');
        closedir($handle);

        return $entry === false ? 0 : 1;
    }

    /** @return resource|null Null when the folder, or the state of its entries, cannot be read. */
    public static function openFolder(string $folder)
    {
        clearstatcache(true, $folder);
        if (!is_dir($folder) || !is_readable($folder) || (DIRECTORY_SEPARATOR === '/' && !is_executable($folder))) {
            return null;
        }

        return @opendir($folder) ?: null;
    }

    /**
     * Content fields for the rule engine. Every text file is read as a stream, without a size limit.
     *
     * @param array<string,mixed> $file
     * @return array<string,mixed>
     */
    public static function payload(array $file, string $path, string $hash): array
    {
        $file['embedded_php'] = !empty($file['embedded_php']) || self::hasEmbeddedPhp($path);
        $file['contents'] = '';
        $file['hash'] = $hash;
        $file['content_read'] = true;
        if ($file['embedded_php'] || self::isTextCandidate($path)) {
            $file['content_stream'] = true;
            $file['content_stream_path'] = $path;
            $file['content_stream_size'] = (int) ($file['size'] ?? 0);
        }

        return $file;
    }

    public static function hasEmbeddedPhp(string $path): bool
    {
        if (preg_match('~\.(?:php[0-9]?|inc|phtml|pht|phps|phar)$~iD', $path) || is_link($path) || !is_file($path) || !is_readable($path)) {
            return false;
        }
        $stream = fopen($path, 'rb');
        if (!$stream) {
            return false;
        }
        try {
            $remaining = preg_match('~\.(?:jpe?g|png|gif|webp|bmp|ico|avif|svg)$~iD', $path) ? 1048576 : 4096;
            $tail = '';
            while ($remaining > 0 && !feof($stream)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read only the bounded scan sample from the open stream.
                $chunk = fread($stream, min(65536, $remaining));
                if ($chunk === '' || $chunk === false) {
                    break;
                }
                $remaining -= strlen($chunk);
                $window = $tail . $chunk;
                if (preg_match('~<\?(?:php\b|=\s{0,16}(?:\$[a-z_]|[a-z_][a-z0-9_]{0,63}\s{0,16}\(|[\x20-\x7e]{1,128}?\?>|[\x20-\x7e]{12})|\s{0,32}(?:\$[a-z_][\t\r\n\x20-\x7e]{12}|@?(?:eval|assert|system|exec|shell_exec|passthru|base64_decode|gzinflate)\s{0,16}\(|@(?:include|require)\b))~i', $window)) {
                    return true;
                }
                $tail = substr($window, -160);
            }
            return false;
        } finally {
            fclose($stream);
        }
    }

    public static function isTextCandidate(string $path): bool
    {
        $basename = strtolower(basename($path));
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));

        if ($basename === '.env' || strpos($basename, '.env.') === 0 || in_array($basename, ['.htaccess', '.user.ini', 'web.config', 'error_log'], true)
            || ScanRuleEngine::isPhpIniFile($basename)) {
            return true;
        }

        return (bool) preg_match('~^php[0-9]?$~', $extension)
            || in_array($extension, ['phtml', 'pht', 'phps', 'phar', 'inc', 'js', 'css', 'html', 'htm', 'txt', 'log', 'sql', 'xml', 'json', 'md', 'bak', 'old', 'orig', 'save', 'swp'], true);
    }

    /**
     * A normal change that needs no warning: a data log or a PHP error log. The content rules still check the whole file.
     *
     * @param array<string,mixed> $file
     */
    public static function isExpectedChange(array $file, string $hash, string $knownHash, int $knownSize): bool
    {
        $path = (string) ($file['path'] ?? '');
        $absolute = (string) ($file['absolute_path'] ?? '');

        return self::isProtectedJsonLog($path, $absolute, $hash)
            || self::isPhpErrorLog($path, $absolute, $hash, (int) ($file['size'] ?? 0), $knownHash, $knownSize);
    }

    /** Cache and update folders change all the time. Their changes are normal only when every content rule passed. */
    public static function isExpectedWhenClean(string $path): bool
    {
        $path = WordPressPaths::corePath($path);

        return strpos($path, 'wp-content/cache/') === 0 || strpos($path, 'wp-content/upgrade/') === 0;
    }

    /**
     * @param array<string,mixed> $file
     * @return array<string,mixed>
     */
    public static function modifiedIssue(array $file, string $knownHash, string $note = ''): array
    {
        $path = (string) ($file['path'] ?? '');

        return [
            'rule_id' => 'SX-SCAN-INTEGRITY-001',
            'type' => 'file_modified',
            'severity' => 'medium',
            'status' => 'active',
            'source' => 'scanner',
            'description' => 'Tracked file hash changed from the first SHIELD-X baseline.',
            'affected_path' => $path,
            'content_hash' => (string) ($file['hash'] ?? ''),
            'evidence' => 'baseline ' . substr($knownHash, 0, 12) . ' -> current ' . substr((string) ($file['hash'] ?? ''), 0, 12) . $note,
            'threat_id' => 'sx-' . substr(sha1('SX-SCAN-INTEGRITY-001|' . $path), 0, 29),
        ];
    }

    /** New entries after the known part, or a new log after rotation. Every line must have the form that PHP writes. */
    private static function isPhpErrorLog(string $path, string $absolute, string $hash, int $size, string $knownHash, int $knownSize): bool
    {
        if (!in_array(WordPressPaths::corePath($path) ?: $path, ['error_log', 'wp-admin/error_log', 'wp-content/debug.log'], true) || $size < 1 || is_link($absolute) || !is_readable($absolute)) {
            return false;
        }
        $handle = fopen($absolute, 'rb');
        if (!$handle) {
            return false;
        }
        try {
            $context = hash_init('sha256');
            $appended = $knownSize >= 0 && $knownSize < $size && hash_update_stream($context, $handle, $knownSize) === $knownSize
                && hash_equals($knownHash, hash_final(hash_copy($context)));
            if (!$appended) {
                $context = hash_init('sha256');
                rewind($handle);
            }
            $started = false;
            while (($line = fgets($handle, 262144)) !== false) {
                hash_update($context, $line);
                $entry = preg_match('~^\[\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2} [^]]{1,48}\] (?:PHP|WordPress database error) ~', $line) === 1;
                // A fatal error continues with its stack trace on the next lines.
                if (substr($line, -1) !== "\n" || strpos($line, '<?') !== false
                    || (!$entry && (!$started || !preg_match('~^(?:Stack trace:|\#\d+ |  thrown in |Next )|^\r?$~', $line)))) {
                    return false;
                }
                $started = true;
            }

            return $started && feof($handle) && hash_equals($hash, hash_final($context));
        } finally {
            fclose($handle);
        }
    }

    private static function isProtectedJsonLog(string $path, string $absolute, string $hash): bool
    {
        if (!preg_match('~^wp-content/plugins/jch-optimize/logs/jch-optimize-general(?:\.1)?\.log\.php$~D', $path)
            || is_link($absolute) || !is_readable($absolute)) {
            return false;
        }
        $handle = fopen($absolute, 'rb');
        if (!$handle) {
            return false;
        }
        try {
            $header = fgets($handle, 64);
            if (!is_string($header) || rtrim($header, "\r\n") !== "#<?php die('Forbidden.'); ?>") {
                return false;
            }
            $context = hash_init('sha256');
            hash_update($context, $header);
            $bytes = 0;
            while (($line = fgets($handle, 262145)) !== false) {
                $bytes += strlen($line);
                if ($bytes > 4194304 || strpos($line, '<?') !== false || substr($line, -1) !== "\n") {
                    return false;
                }
                $item = \ShieldX\Support\Json::decodeArrayRaw($line, 262144, 32);
                if (!is_array($item) || !is_string($item['time'] ?? null) || !is_string($item['level'] ?? null)
                    || !is_string($item['message'] ?? null) || array_diff(array_keys($item), ['time', 'level', 'message', 'context'])) {
                    return false;
                }
                hash_update($context, $line);
            }
            return $bytes > 0 && feof($handle) && hash_equals($hash, hash_final($context));
        } finally {
            fclose($handle);
        }
    }

    private static function slashes(string $path): string
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            $path = str_replace('\\', '/', $path);
        }

        return preg_replace('~/+~', '/', $path) ?? $path;
    }
}
