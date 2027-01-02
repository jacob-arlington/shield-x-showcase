<?php
/**
 * Plugin Name: Xerotact SHIELD-X Security
 * Description: Shared-hosting security with WAF logging, opt-in enforcement, malware scanning, login protection, hardening, backups, and audit tools.
 * Version: 3.0.0
 * Plugin URI: https://xerotact.com/shield-x
 * Requires at least: 6.5
 * Requires PHP: 7.4
 * Author: Xerotact
 * Author URI: https://xerotact.com/
 * License: GPLv3
 * License URI: https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain: xerotact-shield-x-security
 * Domain Path: /languages
 */

declare(strict_types=1);

/*
 * Filesystem note for reviewers:
 * SHIELD-X reads WordPress files directly for local malware scans, restore
 * manifests, and plugin-owned runtime metadata outside the plugin directory.
 * Verifier archives and extracted source files use transient system-temp
 * workspaces only and are removed after each operation.
 * Admin-facing writes to host-managed files such as .htaccess, wp-config.php,
 * and lockdown permission changes use WordPress filesystem helpers
 * where credentials may be required, or fail closed with admin instructions.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (defined('SHIELDX_VERSION')) {
    return;
}

define('SHIELDX_VERSION', '3.0.0');
define('SHIELDX_PLUGIN_FILE', __FILE__);
define('SHIELDX_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('SHIELDX_PLUGIN_URL', plugin_dir_url(__FILE__));
$shieldxPluginsDir = rtrim(str_replace('\\', '/', dirname(plugin_dir_path(__FILE__))), '/') . '/';
$shieldxContentDir = defined('WP_CONTENT_DIR') ? (string) WP_CONTENT_DIR : ABSPATH . 'wp-content';
define('SHIELDX_PLUGINS_DIR', $shieldxPluginsDir);
define('SHIELDX_CONTENT_DIR', rtrim(str_replace('\\', '/', $shieldxContentDir), '/') . '/');
define('SHIELDX_PLUGIN_BASENAME', plugin_basename(__FILE__));
define('SHIELDX_TEXT_DOMAIN', 'xerotact-shield-x-security');
define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
define('SHIELDX_ADDON_API_VERSION', 1);

unset($shieldxPluginsDir, $shieldxContentDir);

add_filter('wp_consent_api_registered_' . SHIELDX_PLUGIN_BASENAME, '__return_true');
add_action('init', static function (): void {
    if (!function_exists('wp_add_cookie_info')) {
        return;
    }
    wp_add_cookie_info('shieldx_visitor', 'SHIELD-X', 'statistics', __('30 days', 'xerotact-shield-x-security'), __('Associate visits when optional visitor profiling is enabled.', 'xerotact-shield-x-security'), __('Random visitor ID', 'xerotact-shield-x-security'));
    wp_add_cookie_info('shieldx_cap_pass', 'SHIELD-X', 'functional', __('15 minutes', 'xerotact-shield-x-security'), __('Remember a successful security challenge.', 'xerotact-shield-x-security'));
    wp_add_cookie_info('shieldx_admin_gate', 'SHIELD-X', 'functional', __('One day by default', 'xerotact-shield-x-security'), __('Remember access to the protected administrator login.', 'xerotact-shield-x-security'));
    wp_add_cookie_info('shieldx_restore_session', 'SHIELD-X', 'functional', __('15 minutes', 'xerotact-shield-x-security'), __('Maintain an authenticated recovery session.', 'xerotact-shield-x-security'));
}, 20);


require_once SHIELDX_PLUGIN_DIR . 'includes/Autoloader.php';

\ShieldX\Autoloader::register(SHIELDX_PLUGIN_DIR . 'includes');

register_activation_hook(__FILE__, [\ShieldX\Core\Activator::class, 'activate']);
register_deactivation_hook(__FILE__, [\ShieldX\Core\Deactivator::class, 'deactivate']);

add_filter(
    'map_meta_cap',
    static function (array $caps, string $cap, int $userId, array $args): array {
        if ($cap === SHIELDX_MANAGE_CAPABILITY) {
            return ['manage_options'];
        }

        return $caps;
    },
    10,
    4
);

add_action(
    'plugins_loaded',
    static function (): void {
        \ShieldX\Core\Plugin::instance()->boot();
    },
    -100
);
