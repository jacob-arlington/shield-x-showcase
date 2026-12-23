<?php

declare(strict_types=1);

define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$admins = get_users(['role' => 'administrator', 'number' => 1, 'fields' => 'ID']);
if (!is_array($admins) || empty($admins[0])) { throw new RuntimeException('The fixture administrator is unavailable.'); }
wp_set_current_user((int) $admins[0]);
$_POST = [
    'targeted_restore_id' => 'target-20261201-120000-' . str_repeat('a', 32),
    'targeted_action' => 'restore',
    'targeted_confirm' => '1',
    '_wpnonce' => wp_create_nonce('shieldx_restore_targeted_option'),
];
$_REQUEST = $_POST;
$redirectChecked = false;
register_shutdown_function(static function () use (&$redirectChecked): void {
    if ($redirectChecked) { echo "PASS guarded restore admin route remains closed\n"; }
});
add_filter('wp_redirect', static function (string $location) use (&$redirectChecked): string {
    if (strpos($location, 'shieldx_backup_error=') === false) { throw new RuntimeException('The guarded restore unexpectedly proceeded.'); }
    $redirectChecked = true;
    return $location;
});
$page = (new ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
$page->restoreTargetedOption();
throw new RuntimeException('The guarded restore route did not exit.');
