<?php
/**
 * SHIELD-X Notifications module.
 *
 * Module Name: SHIELD-X Notifications
 * Module ID: shieldx-notifications
 * Version: 2.0.80
 * Requires SHIELD-X: 1.0.31
 * Icon: mail
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_NOTIFICATIONS_VERSION')) {
    define('SHIELDX_NOTIFICATIONS_VERSION', '2.0.80');
}

if (!defined('SHIELDX_NOTIFICATIONS_MIN_SHIELDX_VERSION')) {
    define('SHIELDX_NOTIFICATIONS_MIN_SHIELDX_VERSION', '1.0.31');
}

if (!defined('SHIELDX_VERSION') || version_compare((string) SHIELDX_VERSION, (string) SHIELDX_NOTIFICATIONS_MIN_SHIELDX_VERSION, '<')) {
    return;
}

if (!defined('SHIELDX_NOTIFICATIONS_DIR')) {
    define('SHIELDX_NOTIFICATIONS_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXNotifications\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_NOTIFICATIONS_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXNotifications\NotificationsPlugin::instance()->boot();
