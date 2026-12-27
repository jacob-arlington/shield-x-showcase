<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

final class HardeningEvidence
{
    public const OPTION = 'shieldx_hardening_probe_results';
    public const HOOK = 'shieldx_verify_web_rules';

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
        if (array_filter($checks)) {
            $uploads = wp_upload_dir(null, false);
            $token = bin2hex(random_bytes(16));
            $dir = rtrim((string) $uploads['basedir'], '/\\') . '/shieldx-check-' . $token;
            $url = rtrim((string) $uploads['baseurl'], '/') . '/shieldx-check-' . $token;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Exclusive creation establishes ownership of the probe directory.
            if (empty($uploads['error']) && is_dir($uploads['basedir']) && @mkdir($dir, 0755)) {
                try {
                    if (self::write($dir . '/control.txt', $token) && self::control($url . '/control.txt', $token)) {
                        if ($checks['uploads_php']) {
                            $result['uploads_php'] = self::phpProbe($dir, $url, $token);
                        }
                        if ($checks['sensitive_files'] && self::write($dir . '/debug.log', $token)) {
                            $result['sensitive_files'] = self::response($url . '/debug.log')[0] === 403;
                            $result['wp_config'] = self::deniedProbe($dir, $url, 'wp-config.php', "<?php // " . $token);
                            $result['potential_sensitive'] = self::deniedProbe($dir, $url, 'sample.sql', $token);
                            $result['htaccess_htpasswd'] = self::deniedProbe($dir, $url, '.htaccess', '# ' . $token)
                                && self::deniedProbe($dir, $url, '.htpasswd', '# ' . $token);
                        }
                        if ($checks['directory_browsing']) {
                            $result['directory_browsing'] = self::response($url . '/')[0] === 403;
                        }
                    }
                } finally {
                    foreach (['debug.log', 'control.txt'] as $name) {
                        wp_delete_file($dir . '/' . $name);
                    }
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Remove only the empty per-probe directory.
                    rmdir($dir);
                }
            }
            if ($checks['wp_includes_php']) {
                $base = rtrim(ABSPATH, '/\\') . '/' . WPINC;
                $url = includes_url();
                if (self::write($base . '/' . $token . '.txt', $token)) {
                    try {
                        if (self::control($url . $token . '.txt', $token)) {
                            $result['wp_includes_php'] = self::phpProbe($base, rtrim($url, '/'), $token, false);
                        }
                    } finally {
                        wp_delete_file($base . '/' . $token . '.txt');
                    }
                }
            }
            if ($checks['cache_php'] && is_dir(WP_CONTENT_DIR . '/cache') && !is_link(WP_CONTENT_DIR . '/cache')) {
                $cache = WP_CONTENT_DIR . '/cache';
                $cacheUrl = rtrim(content_url('/cache'), '/');
                if (self::write($cache . '/' . $token . '.txt', $token)) {
                    try {
                        $result['cache_php'] = self::control($cacheUrl . '/' . $token . '.txt', $token)
                            && self::phpProbe($cache, $cacheUrl, $token);
                    } finally {
                        wp_delete_file($cache . '/' . $token . '.txt');
                    }
                }
            }
            if ($checks['web_root']) {
                $base = WebRootRules::rootUrl();
                $hidden = $base . '/.shieldx-' . $token;
                $missing = $base . '/.well-known/shieldx-' . $token;
                $answers = WebRootRules::request([$hidden, $missing]);
                $result['web_root'] = $answers[$hidden][0] === 403
                    && (is_multisite() || WebRootRules::answeredByServer($answers[$missing]));
            }
            $result['direct_access'] = !empty($result['wp_includes_php']) && !empty($result['sensitive_files']);
        }
        foreach (array_filter($checks) as $id => $enabled) {
            $result[$id] = ['passed' => !empty($result[$id]), 'checked_at' => time()];
        }
        update_option(self::OPTION, $result, false);
    }

    private static function deniedProbe(string $dir, string $url, string $name, string $marker): bool
    {
        $path = $dir . '/' . $name;
        if (!self::write($path, $marker)) {
            return false;
        }
        try {
            return self::response($url . '/' . $name)[0] === 403;
        } finally {
            wp_delete_file($path);
        }
    }

    private static function phpProbe(string $dir, string $url, string $token, bool $allowRawSource = true): bool
    {
        $file = $dir . '/' . $token . '.php';
        $source = "<?php echo '" . substr($token, 0, 16) . "' . '" . substr($token, 16) . "';";
        if (!self::write($file, $source)) {
            return false;
        }
        try {
            [$status, $body] = self::response($url . '/' . $token . '.php');
            return $status === 403 || ($allowRawSource && $status === 200 && $body === $source);
        } finally {
            wp_delete_file($file);
        }
    }

    private static function write(string $path, string $value): bool
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive creation prevents overwriting an existing host file.
        $handle = @fopen($path, 'xb');
        if (!$handle) {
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
