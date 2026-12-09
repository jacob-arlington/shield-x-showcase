<?php
/**
 * SHIELD-X Threat Intelligence module.
 *
 * Module Name: SHIELD-X Threat Intelligence
 * Module ID: shieldx-threat-intelligence
 * Version: 1.0.12
 * Icon: shield-search
 *
 * Loaded by the private SHIELD-X Extensions companion plugin.
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_THREAT_INTELLIGENCE_VERSION')) {
    define('SHIELDX_THREAT_INTELLIGENCE_VERSION', '1.0.12');
}

if (!defined('SHIELDX_THREAT_INTELLIGENCE_DIR')) {
    define('SHIELDX_THREAT_INTELLIGENCE_DIR', __DIR__ . '/');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ShieldXThreatIntelligence\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }
    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = SHIELDX_THREAT_INTELLIGENCE_DIR . 'includes/' . $relative . '.php';
    if (is_readable($file)) {
        if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(__DIR__, $file);
        }
    }
});

\ShieldXThreatIntelligence\ThreatIntelligencePlugin::instance()->boot();
