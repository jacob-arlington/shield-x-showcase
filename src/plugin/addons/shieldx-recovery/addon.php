<?php
/**
 * SHIELD-X Recovery module.
 *
 * Module Name: SHIELD-X Recovery
 * Module ID: shieldx-recovery
 * Version: 2.0.101
 * Icon: lifebelt
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_RECOVERY_VERSION')) {
define('SHIELDX_RECOVERY_VERSION', '2.0.101');
}

if (!defined('SHIELDX_RECOVERY_DIR')) {
    define('SHIELDX_RECOVERY_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXRecovery\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_RECOVERY_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXRecovery\RecoveryPlugin::instance()->boot();
