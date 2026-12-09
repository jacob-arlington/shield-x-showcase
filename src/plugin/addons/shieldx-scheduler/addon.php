<?php
/**
 * SHIELD-X Scheduler module.
 *
 * Module Name: SHIELD-X Scheduler
 * Module ID: shieldx-scheduler
 * Version: 2.0.83
 * Icon: calendar
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_SCHEDULER_VERSION')) {
define('SHIELDX_SCHEDULER_VERSION', '2.0.83');
}

if (!defined('SHIELDX_SCHEDULER_DIR')) {
    define('SHIELDX_SCHEDULER_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXScheduler\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_SCHEDULER_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

if (!class_exists('\ShieldX\Core\SchedulerBridge')) {
    return;
}

\ShieldXScheduler\SchedulerPlugin::instance()->boot();
