<?php

if (!defined('WP_UNINSTALL_PLUGIN')) {
    define('WP_UNINSTALL_PLUGIN', 'xerotact-shield-x-security/shield-x.php');
}

$pluginDir = WP_PLUGIN_DIR . '/xerotact-shield-x-security/';
require_once $pluginDir . 'includes/Autoloader.php';
\ShieldX\Autoloader::register($pluginDir . 'includes');
$storageManager = \ShieldX\Storage\FileStorage::fromWordPress();
$storageManager->ensure();
$storage = $storageManager->baseDir();

delete_option('shieldx_purge_data_on_uninstall');
update_option('shieldx_waf_settings', ['mode' => 'log'], false);
file_put_contents($storage . '/uninstall-probe.log', 'remove me');
wp_mkdir_p($storage . '/lockdown');
file_put_contents($storage . '/lockdown/disable.json', '{"action":"disable_lockdown"}');
file_put_contents(WP_CONTENT_DIR . '/.shieldx-lockdown-disable', '1');

require WP_PLUGIN_DIR . '/xerotact-shield-x-security/uninstall.php';

echo 'storage=' . $storage . "\n";
echo "uninstalled\n";
