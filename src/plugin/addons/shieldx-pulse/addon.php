<?php
/**
 * SHIELD-X Pulse module.
 *
 * Module Name: SHIELD-X Pulse
 * Module ID: shieldx-pulse
 * Version: 2.0.82
 * Icon: activity
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_PULSE_VERSION')) {
    define('SHIELDX_PULSE_VERSION', '2.0.82');
}

if (!defined('SHIELDX_PULSE_DIR')) {
    define('SHIELDX_PULSE_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXPulse\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_PULSE_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXPulse\PulsePlugin::instance()->boot();
