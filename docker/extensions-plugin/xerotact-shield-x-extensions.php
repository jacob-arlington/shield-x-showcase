<?php
/**
 * Plugin Name: Xerotact SHIELD-X Extensions
 * Plugin URI: https://xerotact.com/
 * Description: Private companion plugin that loads licensed SHIELD-X extensions.
 * Version: 2.0.240
 * Author: Xerotact
 * Author URI: https://xerotact.com/
 * License: GPLv3
 * License URI: https://www.gnu.org/licenses/gpl-3.0.html
 * Requires at least: 6.4
 * Tested up to: 7.0
 * Requires PHP: 7.4
 * Requires Plugins: xerotact-shield-x-security
 * Text Domain: xerotact-shield-x-security
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_EXTENSIONS_VERSION')) {
    define('SHIELDX_EXTENSIONS_VERSION', '2.0.240');
}

if (!defined('SHIELDX_EXTENSIONS_DIR')) {
    define('SHIELDX_EXTENSIONS_DIR', plugin_dir_path(__FILE__));
}

if (!defined('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED')) {
    define('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED', true);
}

add_action('init', static function (): void {
    if (!defined('SHIELDX_VERSION')) {
        return;
    }

    if (!class_exists('ShieldX\\Licensing\\LicenseSettings')) {
        return;
    }

    $licenseSummary = [];
    if (class_exists('ShieldX\\Licensing\\LicenseManager')) {
        $licenseSummary = \ShieldX\Licensing\LicenseManager::fromWordPress()->summaryForCurrentSession();
    } else {
        $licenseSummary = \ShieldX\Licensing\LicenseSettings::fromWordPress()->summary();
    }

    if ((string) ($licenseSummary['status'] ?? '') !== \ShieldX\Licensing\LicenseSettings::STATUS_ACTIVE || empty($licenseSummary['has_stored_key'])) {
        return;
    }

    if (!class_exists('ShieldX\\Core\\AddonRegistry')) {
        return;
    }

    $addonsDir = realpath(SHIELDX_EXTENSIONS_DIR . 'addons');
    $registryPath = is_string($addonsDir) ? $addonsDir . DIRECTORY_SEPARATOR . '.shieldx-addons.json' : '';
    $registryRaw = $registryPath !== '' && is_readable($registryPath) ? file_get_contents($registryPath) : false;
    $registry = is_string($registryRaw) ? json_decode($registryRaw, true) : null;
    $extensions = is_array($registry) && isset($registry['addons']) && is_array($registry['addons']) ? $registry['addons'] : [];
    if (!is_string($addonsDir) || !is_array($extensions)) {
        return;
    }

    $addonsBase = rtrim(str_replace('\\', '/', $addonsDir), '/') . '/';
    foreach ($extensions as $extension) {
        if (!is_string($extension) || preg_match('/^[a-z0-9][a-z0-9_-]{1,80}$/', $extension) !== 1) {
            continue;
        }

        $file = $addonsDir . DIRECTORY_SEPARATOR . $extension . DIRECTORY_SEPARATOR . 'addon.php';
        $realFile = realpath($file);
        $normalizedFile = is_string($realFile) ? str_replace('\\', '/', $realFile) : '';
        if ($normalizedFile !== '' && strpos($normalizedFile, $addonsBase) === 0 && basename($normalizedFile) === 'addon.php' && is_readable($realFile)) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(dirname($realFile), $realFile);
        }
    }

    if (class_exists('ShieldX\\Core\\AddonRegistry')) {
        \ShieldX\Core\AddonRegistry::fromWordPress()->refreshRuntimeCaches();
    }
}, -20);

add_action('admin_notices', static function (): void {
    if (defined('SHIELDX_VERSION') || (function_exists('current_user_can') && !current_user_can('activate_plugins'))) {
        return;
    }

    echo '<div class="notice notice-error"><p>' . esc_html__('Xerotact SHIELD-X Extensions requires Xerotact SHIELD-X Security to be installed and active.', 'xerotact-shield-x-security') . '</p></div>';
});