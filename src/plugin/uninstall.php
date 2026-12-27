<?php

declare(strict_types=1);

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// WordPress defines this constant again for the next plugin of the same request. Keep that warning out of the redirect.
if (ob_get_level() === 0) {
    ob_start();
}

if (!defined('SHIELDX_PLUGIN_DIR')) {
    define('SHIELDX_PLUGIN_DIR', __DIR__ . '/');
}

if (!defined('SHIELDX_PLUGINS_DIR')) {
    $shieldxPluginsDir = rtrim(str_replace('\\', '/', dirname(__DIR__)), '/') . '/';
    define('SHIELDX_PLUGINS_DIR', $shieldxPluginsDir);
}

if (!defined('SHIELDX_CONTENT_DIR')) {
    $shieldxContentDir = defined('WP_CONTENT_DIR') ? (string) WP_CONTENT_DIR : ABSPATH . 'wp-content';
    define('SHIELDX_CONTENT_DIR', rtrim(str_replace('\\', '/', $shieldxContentDir), '/') . '/');
}

unset($shieldxPluginsDir, $shieldxContentDir);

// WordPress deletes only inactive plugins, so shield-x.php did not run. Without the version every add-on is refused.
if (!defined('SHIELDX_VERSION')) {
    define('SHIELDX_VERSION', (string) get_file_data(__DIR__ . '/shield-x.php', ['Version' => 'Version'])['Version']);
}

// Activation gave this capability to the administrators. Deleting all data takes it back.
if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
    define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
}

// The same is true for the extensions plugin, which holds the code that removes the Recovery layers.
if (!defined('SHIELDX_EXTENSIONS_DIR') && is_dir(SHIELDX_PLUGINS_DIR . 'xerotact-shield-x-extensions/addons')) {
    define('SHIELDX_EXTENSIONS_DIR', SHIELDX_PLUGINS_DIR . 'xerotact-shield-x-extensions/');
    if (!defined('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED')) {
        define('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED', true);
    }
}

require_once SHIELDX_PLUGIN_DIR . 'includes/Autoloader.php';

\ShieldX\Autoloader::register(SHIELDX_PLUGIN_DIR . 'includes');
\ShieldX\Core\Uninstaller::uninstall();
