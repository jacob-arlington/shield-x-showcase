<?php
/**
 * SHIELD-X Updates extension.
 *
 * Module Name: SHIELD-X Updates
 * Module ID: shieldx-updates
 * Version: 2.0.82
 * Icon: clock-rotate-right
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_UPDATES_VERSION')) {
    define('SHIELDX_UPDATES_VERSION', '2.0.82');
}

if (!defined('SHIELDX_UPDATES_DIR')) {
    define('SHIELDX_UPDATES_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXUpdates\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_UPDATES_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXUpdates\UpdatesPlugin::instance()->boot();
