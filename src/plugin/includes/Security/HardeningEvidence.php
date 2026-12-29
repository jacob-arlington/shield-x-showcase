<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

use ShieldX\Support\WordPressPaths;

final class HardeningEvidence
{
    public const OPTION = 'shieldx_hardening_probe_results';
    public const HOOK = 'shieldx_verify_web_rules';
    /** @var string Why the latest test could not run: 'read_only' or 'no_answer'. */
    private static $reason = '';

    public static function schedule(): void
    {
        delete_option(self::OPTION);
        if (!wp_next_scheduled(self::HOOK)) {
            wp_schedule_single_event(time() + 1, self::HOOK);
        }
    }

    public static function refresh(): void
    {
        $prior = get_option(self::OPTION, []);
        if ((int) ($prior['time'] ?? 0) > time() - 86400) {
            return;
        }
        $settings = HardeningSettings::fromWordPress();
        $checks = [
            'uploads_php' => $settings->dataPhpExecutionProtection(),
            'directory_browsing' => $settings->directoryBrowsingProtection(),
            'sensitive_files' => $settings->sensitiveFileProtection(),
            'wp_includes_php' => $settings->directCoreAccessProtection(),
            'cache_php' => $settings->dataPhpExecutionProtection(),
            'wp_config' => $settings->sensitiveFileProtection(),
            'potential_sensitive' => $settings->sensitiveFileProtection(),
            'htaccess_htpasswd' => $settings->sensitiveFileProtection(),
            'direct_access' => $settings->directCoreAccessProtection() && $settings->sensitiveFileProtection(),
            'web_root' => $settings->webRootProtection(),
        ];
        $result = ['time' => time()];
        $reasons = [];
        self::$reason = '';
        if (array_filter($checks)) {
            $uploads = wp_upload_dir(null, false);
            $token = bin2hex(random_bytes(16));
            $answers = false;
            if (empty($uploads['error'])) {
                $answers = self::inTestFolder((string) $uploads['basedir'], (string) $uploads['baseurl'], $token, static function (string $dir, string $url) use ($checks, $token, &$result): void {
                    if ($checks['uploads_php']) {
                        $result['uploads_php'] = self::phpProbe($dir, $url, $token);
                    }
                    if ($checks['sensitive_files']) {
                        $result['sensitive_files'] = self::deniedProbe($dir, $url, 'debug.log', $token);
                        $result['wp_config'] = self::deniedProbe($dir, $url, 'wp-config.php', "<?php // " . $token);
                        $result['htaccess_htpasswd'] = self::both(self::deniedProbe($dir, $url, '.htaccess', '# ' . $token),
                            self::deniedProbe($dir, $url, '.htpasswd', '# ' . $token));
                    }
                    if ($checks['directory_browsing']) {
                        $status = self::response($url . '/')[0];
                        $result['directory_browsing'] = $status === 0 ? null : $status === 403;
                    }
                });
            }
            foreach (['uploads_php', 'sensitive_files', 'wp_config', 'htaccess_htpasswd', 'directory_browsing'] as $id) {
                $reasons[$id] = self::$reason;
            }
            if ($checks['potential_sensitive']) {
                self::$reason = '';
                // Uploads may hold archives for visitors, so this rule does not count there.
                foreach ([[WP_CONTENT_DIR, content_url()], [WordPressPaths::root(), WebRootRules::rootUrl()]] as [$folder, $address]) {
                    if (WordPressPaths::contains(WordPressPaths::root(), WordPressPaths::normalizeDirectory($folder))
                        && self::inTestFolder($folder, $address, $token, static function (string $dir, string $url) use ($token, &$result): void {
                            $result['potential_sensitive'] = self::deniedProbe($dir, $url, 'sample.sql', $token);
                        })) {
                        break;
                    }
                }
                $result['potential_sensitive'] = $result['potential_sensitive'] ?? self::missingArchiveDenied($token);
                $reasons['potential_sensitive'] = self::$reason;
            }
            if ($checks['wp_includes_php']) {
                // Both files belong to WordPress, so this also works while Lockdown keeps the folder read-only.
                self::$reason = 'no_answer';
                if (self::response(includes_url('images/blank.gif'))[0] === 200) {
                    $status = self::response(includes_url('version.php'))[0];
                    $result['wp_includes_php'] = $status === 0 ? null : $status === 403;
                }
                $reasons['wp_includes_php'] = self::$reason;
            }
            if ($checks['cache_php'] && is_dir(WP_CONTENT_DIR . '/cache') && !is_link(WP_CONTENT_DIR . '/cache')) {
                $cache = WP_CONTENT_DIR . '/cache';
                $cacheUrl = rtrim(content_url('/cache'), '/');
                self::$reason = '';
                if (self::write($cache . '/' . $token . '.txt', $token)) {
                    try {
                        [$status, $body] = self::response($cacheUrl . '/' . $token . '.txt');
                        // Many cache plugins close the whole folder. That counts only when the site answers this server elsewhere.
                        if (($status === 200 && $body === $token) || ($status === 403 && $answers)) {
                            $result['cache_php'] = self::phpProbe($cache, $cacheUrl, $token);
                        } else {
                            self::$reason = 'no_answer';
                        }
                    } finally {
                        wp_delete_file($cache . '/' . $token . '.txt');
                    }
                }
                $reasons['cache_php'] = self::$reason;
            }
            if ($checks['web_root']) {
                $base = WebRootRules::rootUrl();
                $hidden = $base . '/.shieldx-' . $token;
                $missing = $base . '/.well-known/shieldx-' . $token;
                $replies = WebRootRules::request([$hidden, $missing]);
                $result['web_root'] = $replies[$hidden][0] === 0 ? null : $replies[$hidden][0] === 403
                    && (is_multisite() || WebRootRules::answeredByServer($replies[$missing]));
            }
            $result['direct_access'] = self::both($result['wp_includes_php'] ?? null, $result['sensitive_files'] ?? null);
            $reasons['direct_access'] = isset($result['wp_includes_php']) ? $reasons['sensitive_files'] : ($reasons['wp_includes_php'] ?? '');
        }
        foreach (array_filter($checks) as $id => $enabled) {
            $result[$id] = ['passed' => !empty($result[$id]), 'checked' => isset($result[$id]), 'checked_at' => time()]
                + (isset($result[$id]) ? [] : ['reason' => $reasons[$id] ?? '']);
        }
        update_option(self::OPTION, $result, false);
    }

    /**
     * The rule for backup archives, without a test file. A refused name that does not exist proves the rule
     * when the same name with a harmless ending is not refused. Any other answer proves nothing.
     */
    private static function missingArchiveDenied(string $token): ?bool
    {
        $base = rtrim(WebRootRules::rootUrl(), '/') . '/shieldx-check-' . $token;
        $harmless = self::response($base . '.txt')[0];

        // WordPress can answer an unknown name with a redirect.
        return in_array($harmless, [200, 301, 302, 404, 410], true) && self::response($base . '.sql')[0] === 403 ? true : null;
    }

    /** One failed test is a failure. Without a failure, a test that could not run leaves the result open. */
    private static function both(?bool $first, ?bool $second): ?bool
    {
        return $first === false || $second === false ? false : ($first === null || $second === null ? null : true);
    }

    /**
     * Run a test in a new folder with a random name and remove the folder again.
     *
     * @return bool False when the folder cannot be made or its files cannot be opened, so nothing was tested.
     */
    private static function inTestFolder(string $parent, string $address, string $token, callable $test): bool
    {
        $parent = rtrim($parent, '/\\');
        $dir = $parent . '/shieldx-check-' . $token;
        $url = rtrim($address, '/') . '/shieldx-check-' . $token;
        // A stopped process can leave its folder behind.
        foreach (glob($parent . '/shieldx-check-*', GLOB_ONLYDIR) ?: [] as $old) {
            if (preg_match('~/shieldx-check-([a-f0-9]{32})$~D', $old, $match) === 1 && !is_link($old) && (int) @filemtime($old) < time() - 3600) {
                foreach (['control.txt', 'debug.log', 'wp-config.php', '.htaccess', '.htpasswd', 'sample.sql', $match[1] . '.php'] as $name) {
                    if (is_file($old . '/' . $name)) {
                        wp_delete_file($old . '/' . $name);
                    }
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Remove only an empty folder of an earlier test.
                @rmdir($old);
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Exclusive creation establishes ownership of the probe directory.
        if (!is_dir($parent) || !@mkdir($dir, 0755)) {
            self::$reason = 'read_only';
            return false;
        }
        try {
            if (!self::write($dir . '/control.txt', $token)) {
                return false;
            }
            self::$reason = 'no_answer';
            if (!self::control($url . '/control.txt', $token)) {
                return false;
            }
            $test($dir, $url);

            return true;
        } finally {
            wp_delete_file($dir . '/control.txt');
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Remove only the empty per-probe directory.
            rmdir($dir);
        }
    }

    /** @return bool|null Null when the test could not run. */
    private static function deniedProbe(string $dir, string $url, string $name, string $marker): ?bool
    {
        $path = $dir . '/' . $name;
        if (!self::write($path, $marker)) {
            return null;
        }
        try {
            $status = self::response($url . '/' . $name)[0];

            return $status === 0 ? null : $status === 403;
        } finally {
            wp_delete_file($path);
        }
    }

    /** @return bool|null Null when the test could not run. */
    private static function phpProbe(string $dir, string $url, string $token, bool $allowRawSource = true): ?bool
    {
        $file = $dir . '/' . $token . '.php';
        $source = "<?php echo '" . substr($token, 0, 16) . "' . '" . substr($token, 16) . "';";
        if (!self::write($file, $source)) {
            return null;
        }
        try {
            [$status, $body] = self::response($url . '/' . $token . '.php');
            return $status === 0 ? null : $status === 403 || ($allowRawSource && $status === 200 && $body === $source);
        } finally {
            wp_delete_file($file);
        }
    }

    private static function write(string $path, string $value): bool
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive creation prevents overwriting an existing host file.
        $handle = @fopen($path, 'xb');
        if (!$handle) {
            self::$reason = 'read_only';
            return false;
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Write through the exclusively created probe handle.
            $written = fwrite($handle, $value);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the exclusive probe handle before the HTTP check.
            fclose($handle);
        }
        if ($written !== strlen($value)) {
            wp_delete_file($path);
            return false;
        }
        return true;
    }

    private static function control(string $url, string $token): bool
    {
        [$code, $body] = self::response($url);
        return $code === 200 && $body === $token;
    }

    private static function response(string $url): array
    {
        $response = wp_safe_remote_get($url, ['timeout' => 3, 'redirection' => 0, 'limit_response_size' => 1024]);
        return [(int) wp_remote_retrieve_response_code($response), (string) wp_remote_retrieve_body($response)];
    }
}
