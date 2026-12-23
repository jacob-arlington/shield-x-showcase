<?php
declare(strict_types=1);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html/site';
require '/var/www/html/site/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || get_option('siteurl') !== 'http://127.0.0.1:18102' || !defined('SHIELDX_REVIEWED_FIXTURE')) {
    throw new RuntimeException('Only the disposable reviewed-file site is permitted.');
}
$mode = $argv[1] ?? '';
$admin = (int) (get_users(['role' => 'administrator', 'number' => 1, 'fields' => 'ID'])[0] ?? 0);
if ($admin < 1) { throw new RuntimeException('Fixture administrator unavailable.'); }
$tokens = WP_Session_Tokens::get_instance($admin);
if ($mode === 'auth') {
    $expiry = time() + 600;
    $token = $tokens->create($expiry);
    echo wp_json_encode(['token' => $token, 'auth_name' => AUTH_COOKIE,
        'auth_value' => wp_generate_auth_cookie($admin, $expiry, 'auth', $token),
        'logged_name' => LOGGED_IN_COOKIE, 'logged_value' => wp_generate_auth_cookie($admin, $expiry, 'logged_in', $token)]);
    exit;
}
if ($mode === 'cleanup-auth') {
    $token = trim((string) stream_get_contents(STDIN));
    if ($token === '') { throw new RuntimeException('Fixture session token required.'); }
    $tokens->destroy($token);
    echo "cleaned\n";
    exit;
}
if ($mode === 'status') {
    $path = WP_PLUGIN_DIR . '/shieldx-fixture-target/demo.php';
    $catalog = \ShieldX\Maintenance\TargetedFileCatalog::fromWordPress();
    $snapshots = new \ShieldX\Maintenance\TargetedFileSnapshot(\ShieldX\Storage\FileStorage::fromWordPress(), ABSPATH, (string) wp_salt('auth'), null, $catalog);
    echo wp_json_encode(['contents' => file_get_contents($path), 'catalog' => $catalog->page($snapshots, '', 50)]);
    exit;
}
throw new RuntimeException('Invalid reviewed file fixture operation.');
