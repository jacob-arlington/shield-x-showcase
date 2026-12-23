<?php

if (!defined('WP_UNINSTALL_PLUGIN')) {
    define('WP_UNINSTALL_PLUGIN', 'xerotact-shield-x-security/shield-x.php');
}

if (!defined('SHIELDX_PURGE_ON_UNINSTALL')) {
    define('SHIELDX_PURGE_ON_UNINSTALL', true);
}

$pluginDir = WP_PLUGIN_DIR . '/xerotact-shield-x-security/';
require_once $pluginDir . 'includes/Autoloader.php';
\ShieldX\Autoloader::register($pluginDir . 'includes');
$storageManager = \ShieldX\Storage\FileStorage::fromWordPress();
$storageManager->ensure();
$storage = $storageManager->baseDir();

update_option('shieldx_purge_data_on_uninstall', '1', false);
update_option('shieldx_hardening_htaccess_preflight', ['checked_at' => gmdate('c')], false);
update_option('shieldx_file_type_settings', ['scan_media' => true], false);
update_option('shieldx_pulse_settings', ['enabled' => true], false);
update_option('shieldx_recovery_settings', ['enabled' => true], false);
update_option('shieldx_package_capture_' . str_repeat('a', 64), 'uninstall-smoke', false);
update_option('shieldx_package_zip_update-' . str_repeat('b', 32), 'uninstall-smoke', false);
$control = 'uninstall_smoke_' . wp_generate_uuid4();
add_option($control, 'preserve', '', false);
update_option('shieldx_native_core_' . str_repeat('b', 64), 'uninstall-smoke', false);
file_put_contents($storage . '/uninstall-probe.log', 'remove me');
wp_mkdir_p($storage . '/lockdown');
file_put_contents($storage . '/lockdown/disable.json', '{"action":"disable_lockdown"}');
file_put_contents(WP_CONTENT_DIR . '/.shieldx-lockdown-disable', '1');

require WP_PLUGIN_DIR . '/xerotact-shield-x-security/uninstall.php';

wp_cache_delete($control, 'options');
if (get_option($control) !== 'preserve') {
    throw new RuntimeException('Purge removed the unrelated control option.');
}
delete_option($control);

echo 'storage=' . $storage . "\n";
echo "purged\n";
