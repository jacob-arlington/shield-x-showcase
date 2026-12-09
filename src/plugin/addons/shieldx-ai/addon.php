<?php
/**
 * SHIELD-X AI Gateway module.
 *
 * Module Name: SHIELD-X AI Gateway
 * Module ID: shieldx-ai
 * Version: 1.0.65
 * Icon: spark
 * Loaded by private SHIELD-X Extensions companion.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_AI_DIR')) {
    define('SHIELDX_AI_DIR', plugin_dir_path(__FILE__));
}
if (!defined('SHIELDX_AI_VERSION')) {
    define('SHIELDX_AI_VERSION', '1.0.65');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXAI\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $file = SHIELDX_AI_DIR . 'includes/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXAI\AiPlugin::instance()->boot();
