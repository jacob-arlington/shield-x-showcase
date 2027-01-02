<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Support\PrivateStoragePath;

// phpcs:disable WordPress.WP.AlternativeFunctions -- The core maintenance marker must be replaced atomically, also when WP_Filesystem needs credentials.

/**
 * Keeps visitors and background tasks from changing tables between the safety copy and the restore.
 *
 * WordPress reads the marker before plugins load. Only this restore's own steps pass, and they still need their nonce and
 * capability. The marker expires by itself, so an interrupted restore cannot keep the site offline.
 *
 * All sites of a network share the marker, so there it closes only the public pages of the restored site, after WordPress
 * knows which site was asked for. Administration and cron stay open, and a table they change is saved again first.
 */
final class DatabaseRestoreMaintenance
{
    private const LEASE_SECONDS = 120;

    /** A very long upload must not keep the site closed. The locked table check still protects the data afterwards. */
    private const TOTAL_SECONDS = 1800;

    /** Core treats a marker as expired when its time is 10 minutes old. */
    private const CORE_SECONDS = 600;

    public static function begin(string $backupId, int $seconds = self::LEASE_SECONDS): bool
    {
        if (!self::validId($backupId)) {
            return false;
        }
        if (self::owner() !== self::key($backupId) && self::present() && !self::expired()) {
            return false;
        }

        return self::write($backupId, $seconds, time());
    }

    /** Extend the marker of this restore. A marker of an update or another restore is never touched. */
    public static function renew(string $backupId, int $seconds = self::LEASE_SECONDS): bool
    {
        if (!self::validId($backupId) || self::owner() !== self::key($backupId)) {
            return false;
        }
        $started = preg_match('/^\/\/ Started (\d+)$/m', self::contents(), $match) === 1 ? (int) $match[1] : 0;
        if (self::expired() || time() - $started >= self::TOTAL_SECONDS) {
            // The site was open meanwhile, so this restore must treat every change as a real edit.
            self::remove();
            return false;
        }

        return self::write($backupId, $seconds, $started);
    }

    /** True only when no visitor or background task could use the site since begin(). */
    public static function active(string $backupId): bool
    {
        return self::validId($backupId) && self::owner() === self::key($backupId) && !self::expired();
    }

    public static function end(string $backupId): void
    {
        if (self::validId($backupId) && self::owner() === self::key($backupId)) {
            self::remove();
        }
    }

    /** A browser that was closed during a restore leaves an expired marker, which core reports as a failed update. */
    public static function removeExpired(): void
    {
        // This runs first in every admin request, so it also keeps the served folder current for command-line tasks.
        PrivateStoragePath::rememberServedRoot();
        if (self::present() && self::owner() !== '' && self::expired()) {
            self::remove();
            unset($GLOBALS['upgrading']);
        }
    }

    private static function path(): string
    {
        return rtrim((string) ABSPATH, '/\\') . '/.maintenance';
    }

    private static function present(): bool
    {
        clearstatcache(true, self::path());

        return is_file(self::path()) || is_link(self::path());
    }

    private static function contents(): string
    {
        return self::present() && !is_link(self::path()) ? (string) @file_get_contents(self::path(), false, null, 0, 4096) : '';
    }

    private static function owner(): string
    {
        return preg_match('/^<\?php\n\/\/ SHIELD-X database restore ([a-f0-9]{64})\n/', self::contents(), $match) === 1
            ? $match[1] : '';
    }

    private static function expired(): bool
    {
        return preg_match('/\$upgrading\s*=\s*(\d+)\s*;/', self::contents(), $match) === 1
            && time() - (int) $match[1] >= self::CORE_SECONDS;
    }

    private static function validId(string $backupId): bool
    {
        return preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $backupId) === 1;
    }

    /** Some servers show this file as text, so it holds only a digest of the ID that passes. */
    private static function key(string $backupId): string
    {
        return hash('sha256', $backupId);
    }

    private static function write(string $backupId, int $seconds, int $started): bool
    {
        $until = time() + max(30, min(600, $seconds)) - self::CORE_SECONDS;
        $source = "<?php\n// SHIELD-X database restore " . self::key($backupId) . "\n// Started " . $started . "\n"
            . '$upgrading = ' . $until . ";\n"
            . (function_exists('is_multisite') && is_multisite() ? self::networkRule($until, (int) get_current_blog_id()) : "if ((defined('WP_CLI') && WP_CLI)\n"
            . "    || (basename((string) (\$_SERVER['SCRIPT_NAME'] ?? '')) === 'admin-post.php'\n"
            . "        && (\$_SERVER['REQUEST_METHOD'] ?? '') === 'POST'\n"
            . "        && !isset(\$_GET['action']) && !isset(\$_GET['backup_id']) && !isset(\$_GET['_wpnonce'])\n"
            . "        && is_string(\$_POST['_wpnonce'] ?? null) && \$_POST['_wpnonce'] !== ''\n"
            . "        && in_array(\$_POST['action'] ?? '', ['shieldx_continue_backup', 'shieldx_resume_backup'], true)\n"
            . "        && is_string(\$_POST['backup_id'] ?? null)\n"
            . "        && hash('sha256', \$_POST['backup_id']) === '" . self::key($backupId) . "')) {\n"
            . "    \$upgrading = 0;\n"
            . "}\n");
        $path = self::path();
        $temporary = $path . '-shieldx-' . bin2hex(random_bytes(6));
        if (is_link($path) || @file_put_contents($temporary, $source, LOCK_EX) !== strlen($source)) {
            @unlink($temporary);
            return false;
        }
        @chmod($temporary, 0644);
        if (!@rename($temporary, $path)) {
            @unlink($temporary);
            return false;
        }
        self::forget();

        return true;
    }

    /** WordPress reads the marker before it knows the site. Let every request pass there, and decide on ms_loaded. */
    private static function networkRule(int $until, int $site): string
    {
        return "add_action('ms_loaded', static function () {\n"
            . "    unset(\$GLOBALS['upgrading']);\n"
            . "    if (time() - " . $until . " >= " . self::CORE_SECONDS . " || (int) get_current_blog_id() !== " . $site . "\n"
            . "        || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON) || (defined('WP_ADMIN') && WP_ADMIN)\n"
            . "        || basename((string) (\$_SERVER['SCRIPT_NAME'] ?? '')) === 'wp-login.php') {\n"
            . "        return;\n"
            . "    }\n"
            . "    \$request = explode('?', (string) (\$_SERVER['REQUEST_URI'] ?? ''), 2);\n"
            . "    \$home = rtrim((string) (\$GLOBALS['current_blog']->path ?? '/'), '/');\n"
            . "    if (rtrim(\$request[0], '/') === \$home . '/shieldx-recovery'\n"
            . "        || (\$request[0] === \$home . '/index.php' && (\$request[1] ?? '') === 'shieldx_recovery=1')) {\n"
            . "        return;\n"
            . "    }\n"
            . "    if (file_exists(WP_CONTENT_DIR . '/maintenance.php')) {\n"
            . "        require_once WP_CONTENT_DIR . '/maintenance.php';\n"
            . "        die();\n"
            . "    }\n"
            . "    wp_load_translations_early();\n"
            . "    header('Retry-After: 120');\n"
            . "    wp_die(__('Briefly unavailable for scheduled maintenance. Check back in a minute.'), __('Maintenance'), 503);\n"
            . "});\n"
            . "\$upgrading = 0;\n";
    }

    private static function remove(): void
    {
        @unlink(self::path());
        self::forget();
    }

    private static function forget(): void
    {
        clearstatcache(true, self::path());
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate(self::path(), true);
        }
    }
}
