<?php

declare(strict_types=1);

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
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

require_once SHIELDX_PLUGIN_DIR . 'includes/Autoloader.php';

\ShieldX\Autoloader::register(SHIELDX_PLUGIN_DIR . 'includes');
\ShieldX\Core\Uninstaller::uninstall();
