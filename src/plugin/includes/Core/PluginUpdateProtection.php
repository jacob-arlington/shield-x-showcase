<?php

declare(strict_types=1);

namespace ShieldX\Core;

use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Security\Hardening;

defined('ABSPATH') || exit;

/** Keep the updater alive through WordPress's own maintenance and rollback cleanup. */
final class PluginUpdateProtection
{
    private const MARKER = 'SHIELD-X plugin updates';
    private const RULES = <<<'RULES'
# BEGIN SHIELD-X plugin updates
<IfModule LiteSpeed>
RewriteEngine On
RewriteCond %{QUERY_STRING} (^|&)action=(update-selected|upgrade-plugin)(&|$) [NC]
RewriteRule ^wp-admin/(network/)?update\.php$ - [E=noabort:1]
RewriteCond %{REQUEST_METHOD} ^POST$
RewriteCond %{QUERY_STRING} (^|&)shieldx_plugin_update=1(&|$)
RewriteRule ^wp-admin/admin-ajax\.php$ - [E=noabort:1]
</IfModule>
# END SHIELD-X plugin updates

RULES;

    private const ADMIN_MARKER = 'SHIELD-X admin plugin updates';
    private const CHECK = 'shieldx_plugin_update_routes';
    private const CREATED = "# SHIELD-X created wp-admin/.htaccess\n";
    private const ADMIN_RULES = <<<'RULES'
# BEGIN SHIELD-X admin plugin updates
<IfModule LiteSpeed>
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} (load-styles|load-scripts)\.php$ [NC]
RewriteRule .* - [F,L]
RewriteCond %{QUERY_STRING} (^|&)action=(update-selected|upgrade-plugin)(&|$) [NC]
RewriteRule ^(network/)?update\.php$ - [E=noabort:1]
RewriteCond %{REQUEST_METHOD} ^POST$
RewriteCond %{QUERY_STRING} (^|&)shieldx_plugin_update=1(&|$)
RewriteRule ^admin-ajax\.php$ - [E=noabort:1]
</IfModule>
# END SHIELD-X admin plugin updates

RULES;

    public static function register(): void
    {
        // LiteSpeed reads rewrite rules before PHP starts. Prepare on the preceding screen.
        add_action('load-plugins.php', [self::class, 'prepare']);
        add_action('load-update-core.php', [self::class, 'prepare']);
        add_action('init', [self::class, 'answerProbe'], 1);
        add_action('check_admin_referer', [self::class, 'keepRunning'], 10, 2);
        add_action('check_ajax_referer', [self::class, 'keepRunning'], 10, 2);
    }

    public static function keepRunning($action, $verified): void
    {
        if (!$verified || !is_string($action) || !function_exists('ignore_user_abort')) {
            return;
        }
        $ajax = $action === 'updates' && doing_action('wp_ajax_update-plugin');
        $screen = ($GLOBALS['pagenow'] ?? '') === 'update.php'
            && ($action === 'bulk-update-plugins' || strpos($action, 'upgrade-plugin_') === 0);
        if (($ajax || $screen) && current_user_can('update_plugins')) {
            ignore_user_abort(true);
        }
    }

    public static function prepare(): void
    {
        if ((defined('WP_CLI') && WP_CLI)
            || (PHP_SAPI !== 'litespeed' && stripos(sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'] ?? '')), 'litespeed') === false)
            || !current_user_can('update_plugins') || !current_user_can(is_multisite() ? 'manage_network_options' : 'manage_options')
            || !wp_is_file_mod_allowed('shieldx_plugin_updates')) {
            return;
        }
        $before = self::rootIdentity();
        if (!self::sync(true) || !self::verifyAdminRoutes($before !== self::rootIdentity())) {
            add_action(is_network_admin() ? 'network_admin_notices' : 'admin_notices', static function (): void {
                echo '<div class="notice notice-warning"><p>' . esc_html__('SHIELD-X could not verify LiteSpeed protection for plugin updates. Keep this tab open until updates finish. Ask your host to check loopback requests and the wp-admin noabort rules.', 'xerotact-shield-x-security') . '</p></div>';
            });
        }
    }

    public static function remove(): void
    {
        if (function_exists('wp_is_file_mod_allowed') && wp_is_file_mod_allowed('shieldx_plugin_updates')) {
            self::sync(false, true);
            self::sync(false);
            delete_transient(self::CHECK);
        }
    }

    /** Read-only loopback, before WordPress dispatches either updater. No login cookies or update nonce. */
    public static function answerProbe(): void
    {
        if (!isset($_SERVER['HTTP_X_SHIELDX_ROUTE']) || !is_admin()
            || sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
            return;
        }
        $page = $GLOBALS['pagenow'] ?? '';
        $value = sanitize_text_field(wp_unslash($_SERVER['HTTP_X_SHIELDX_ROUTE']));
        if (!in_array($page, ['update.php', 'admin-ajax.php'], true)
            || !preg_match('/^(\d{10}\.[a-f0-9]{32})\.([a-f0-9]{32,128})$/D', $value, $parts)
            || abs(time() - (int) substr($parts[1], 0, 10)) > 60
            || !hash_equals(wp_hash('shieldx-route:' . $page . ':' . $parts[1]), $parts[2])) {
            return;
        }
        $flag = sanitize_text_field(wp_unslash($_SERVER['noabort'] ?? ''));
        $protected = $flag === '1' || (function_exists('getenv') && getenv('noabort') === '1');
        nocache_headers();
        wp_send_json_success(['challenge' => $parts[1], 'protected' => $protected]);
    }

    /** A denied, redirected or cached response cannot establish that a rule is missing. */
    private static function routesProtected(float $deadline = 0.0): ?bool
    {
        $protected = true;
        foreach (['update.php' => 'action=update-selected', 'admin-ajax.php' => 'shieldx_plugin_update=1'] as $page => $query) {
            if ($deadline && microtime(true) >= $deadline) {
                return null;
            }
            $challenge = time() . '.' . bin2hex(random_bytes(16));
            $response = wp_safe_remote_post(admin_url($page . '?' . $query), [
                'timeout' => $deadline ? max(1, min(4, $deadline - microtime(true))) : 4,
                'redirection' => 0, 'limit_response_size' => 1024,
                'headers' => ['X-ShieldX-Route' => $challenge . '.' . wp_hash('shieldx-route:' . $page . ':' . $challenge)],
                'body' => ['shieldx_probe' => '1'],
            ]);
            if (wp_remote_retrieve_response_code($response) !== 200) {
                return null;
            }
            $result = \ShieldX\Support\Json::decodeArrayRaw(wp_remote_retrieve_body($response));
            if (($result['success'] ?? null) !== true || ($result['data']['challenge'] ?? '') !== $challenge
                || !is_bool($result['data']['protected'] ?? null)) {
                return null;
            }
            $protected = $protected && $result['data']['protected'];
        }
        return $protected;
    }

    private static function assetsRestricted(float $deadline = 0.0): bool
    {
        foreach (['load-styles.php', 'load-scripts.php'] as $asset) {
            if ($deadline && microtime(true) >= $deadline) {
                return false;
            }
            $response = wp_safe_remote_get(admin_url($asset), [
                'timeout' => $deadline ? max(1, min(4, $deadline - microtime(true))) : 4,
                'redirection' => 0, 'limit_response_size' => 512,
            ]);
            if (wp_remote_retrieve_response_code($response) !== 403) {
                return false;
            }
        }
        return true;
    }

    /** LiteSpeed workers can briefly keep the previous directory rules after publication. */
    private static function verifyPublishedRules(string $path, array $published): bool
    {
        $deadline = microtime(true) + 18;
        foreach ([0, 2, 5, 6] as $delay) {
            if (microtime(true) + $delay >= $deadline) {
                break;
            }
            if ($delay) {
                sleep($delay);
            }
            if (ScopedLocalFile::read($path) !== $published || !self::assetsRestricted($deadline)) {
                return false;
            }
            $protected = self::routesProtected($deadline);
            // Only retry authenticated negative replies. Unknown results require rollback.
            if ($protected !== false) {
                return $protected === true && ScopedLocalFile::read($path) === $published;
            }
        }
        return false;
    }

    private static function rootIdentity(): ?array
    {
        try {
            return ScopedLocalFile::currentIdentity(ABSPATH . '.htaccess');
        } catch (\Throwable $error) {
            return null;
        }
    }

    /** @param bool $fresh The rules in the site root were written in this request. */
    private static function verifyAdminRoutes(bool $fresh = false): bool
    {
        try {
            $root = ScopedLocalFile::currentIdentity(ABSPATH . '.htaccess');
            $identity = ScopedLocalFile::currentIdentity(ABSPATH . 'wp-admin/.htaccess');
            $cached = get_transient(self::CHECK);
            if (isset($cached['ok'], $cached['root'], $cached['url']) && $cached['root'] === $root
                && ($cached['admin'] ?? null) === $identity && $cached['url'] === admin_url()) {
                return $cached['ok'] || !empty($cached['new']);
            }
            $protected = self::routesProtected();
            $ok = $protected === true;
            // LiteSpeed can use the earlier rules for some seconds after they were written. Test again later before a warning.
            $new = $fresh && $protected === false;
            // WP Toolkit gives wp-admin its own rewrite context. Preserve both existing denies.
            if ($protected === false && self::assetsRestricted()) {
                $ok = self::sync(true, true);
                $new = false;
            }
            set_transient(self::CHECK, [
                'admin' => ScopedLocalFile::currentIdentity(ABSPATH . 'wp-admin/.htaccess'),
                'root' => $root, 'url' => admin_url(), 'ok' => $ok, 'new' => $new,
            ], $ok ? 12 * HOUR_IN_SECONDS : ($new ? MINUTE_IN_SECONDS : 5 * MINUTE_IN_SECONDS));
            return $ok || $new;
        } catch (\Throwable $error) {
            return false;
        }
    }

    /** The rules as this version writes them, whatever line endings the package was built with. */
    private static function rules(bool $admin): string
    {
        return str_replace("\r\n", "\n", $admin ? self::ADMIN_RULES : self::RULES);
    }

    /** Our unchanged block as it stands in the file. An earlier version may have written it with other line endings. */
    private static function ownedBlock(string $bytes, bool $admin): ?string
    {
        if (substr_count($bytes, $admin ? self::ADMIN_MARKER : self::MARKER) !== 2) {
            return null;
        }
        $prefix = $admin && strpos($bytes, self::CREATED) !== false ? self::CREATED : '';
        foreach ([self::rules($admin), str_replace("\n", "\r\n", self::rules($admin))] as $rules) {
            $offset = strpos($bytes, $prefix . $rules);
            if ($offset !== false && ($offset === 0 || $bytes[$offset - 1] === "\n")) {
                return $prefix . $rules;
            }
        }

        return null;
    }

    private static function sync(bool $install, bool $admin = false): bool
    {
        $relative = $admin ? 'wp-admin/.htaccess' : '.htaccess';
        $path = ABSPATH . $relative;
        $marker = $admin ? self::ADMIN_MARKER : self::MARKER;
        $rules = self::rules($admin);
        try {
            $parent = ScopedLocalFile::parentIdentity($path);
            $current = ScopedLocalFile::read($path);
            $bytes = $current['bytes'] ?? '';
            if ($admin && ($current === null || strpos($bytes, self::CREATED) !== false)) {
                $rules = self::CREATED . $rules;
            }
            $block = self::ownedBlock($bytes, $admin);
            $owned = $block !== null;
            if (!$owned && strpos($bytes, $marker) !== false) {
                return false; // A locally edited block belongs to the administrator.
            }
            if ($owned && $install) {
                // An existing admin block just failed a real probe. Never duplicate it.
                return !$admin;
            }
            if (!$owned && !$install) {
                return true;
            }
            if (!wp_is_writable(dirname($path)) || ($current && (!wp_is_writable($path) || ($current['state']['mode'] & 0222) === 0))) {
                return false;
            }
            $storage = ScopedLocalFile::stagingDirectory();
            $lock = ScopedLocalFile::lock($storage, $relative);
            try {
                if ($install) {
                    Hardening::verifyWordPressRewriteRules($rules);
                }
                $next = $install ? $rules . $bytes : str_replace((string) $block, '', $bytes);
                if (!$install && $admin && $bytes === $block && strpos($block, self::CREATED) === 0) {
                    ScopedLocalFile::removeAt($path, $parent, $current);
                    return true;
                }
                // A new file contains only public Core constants. Stage those beside the
                // target so the exclusive hard link also works across storage mounts.
                // Existing host directives must always stay in private staging.
                $stage = $current === null ? dirname($path) : $storage;
                $state = $current['state'] ?? stat($stage);
                $metadata = ['mode' => $current['state']['mode'] ?? 0644, 'uid' => $state['uid'], 'gid' => $state['gid']];
                ScopedLocalFile::publishAt($stage, $path, $parent, $current, $next, $metadata);
                if (!$install || !$admin) {
                    return true;
                }
                $published = ScopedLocalFile::read($path);
                if (($published['bytes'] ?? null) !== $next) {
                    return false;
                }
                $verified = false;
                try {
                    $verified = self::verifyPublishedRules($path, $published);
                } finally {
                    if (!$verified) {
                        // Recheck identity before undoing this write. Never undo a concurrent edit.
                        if ($current === null) {
                            ScopedLocalFile::removeAt($path, $parent, $published);
                        } else {
                            $metadata['mtime'] = $current['state']['mtime'];
                            ScopedLocalFile::publishAt($storage, $path, $parent, $published, $bytes, $metadata);
                        }
                    }
                }
                return $verified && ScopedLocalFile::read($path) === $published;
            } finally {
                // Dropping the only stream reference closes it and releases its advisory lock.
                unset($lock);
            }
        } catch (\Throwable $error) {
            return false;
        }
    }
}
