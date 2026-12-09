<?php
/**
 * SHIELD-X Cloudflare module.
 *
 * Module Name: SHIELD-X Cloudflare
 * Module ID: shieldx-cloudflare
 * Version: 1.0.62
 * Icon: cloud
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_CLOUDFLARE_VERSION')) {
    define('SHIELDX_CLOUDFLARE_VERSION', '1.0.62');
}

if (!defined('SHIELDX_CLOUDFLARE_DIR')) {
    define('SHIELDX_CLOUDFLARE_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXCloudflare\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_CLOUDFLARE_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXCloudflare\CloudflarePlugin::instance()->boot();
