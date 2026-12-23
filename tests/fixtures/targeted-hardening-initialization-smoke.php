<?php
declare(strict_types=1);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
require '/var/www/html/wp-load.php';

use ShieldX\Admin\AdminPage;
use ShieldX\Core\RequestCache;
use ShieldX\Security\HardeningSettings;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$original = $wpdb->options;
$table = 'wp_shieldx_init_' . bin2hex(random_bytes(8));
$tableSql = '`' . $table . '`';
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
$reset = static function (): void {
    RequestCache::forgetOption(HardeningSettings::OPTION_NAME);
    wp_cache_delete(HardeningSettings::OPTION_NAME, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
};
$ready = new ReflectionMethod(AdminPage::class, 'hardeningStoredSettingsReady');
$ready->setAccessible(true);
try {
    if ($wpdb->query("CREATE TABLE {$tableSql} LIKE `{$original}`") === false) { throw new RuntimeException('Fixture table creation failed.'); }
    $wpdb->options = $table;
    $reset();
    HardeningSettings::fromWordPress();
    $assert($wpdb->get_var("SELECT COUNT(*) FROM {$tableSql}") === '0', 'A missing hardening option was initialized without backup.');
    $assert($ready->invoke(null) === false, 'A missing hardening option was accepted.');
    $legacy = serialize(['admin_gate_key' => 'sx-fixture', 'security_headers_enabled' => true]);
    $wpdb->query($wpdb->prepare("INSERT INTO {$tableSql} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", HardeningSettings::OPTION_NAME, $legacy));
    $reset();
    HardeningSettings::fromWordPress();
    $stored = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$tableSql} WHERE option_name=%s", HardeningSettings::OPTION_NAME));
    $assert($stored === $legacy, 'Legacy hardening settings were migrated without backup.');
    $assert($ready->invoke(null) === false, 'Legacy hardening settings were accepted.');
    $initialized = serialize(['admin_gate_key' => 'sx-fixture', 'response_headers' => []]);
    $wpdb->query($wpdb->prepare("UPDATE {$tableSql} SET option_value=%s WHERE option_name=%s", $initialized, HardeningSettings::OPTION_NAME));
    $reset();
    $assert($ready->invoke(null) === true, 'Initialized hardening settings were rejected.');
    HardeningSettings::fromWordPress();
    $assert($wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$tableSql} WHERE option_name=%s", HardeningSettings::OPTION_NAME)) === $initialized, 'Ready hardening settings changed during read.');
    echo "PASS {$count} targeted hardening initialization checks\n";
} finally {
    $wpdb->options = $original;
    $reset();
    $wpdb->query("DROP TABLE IF EXISTS {$tableSql}");
}
