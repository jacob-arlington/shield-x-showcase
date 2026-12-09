<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') { throw new RuntimeException('Disposable database required.'); }
$admins = get_users(['role' => 'administrator', 'number' => 1, 'fields' => 'ID']);
if (!is_array($admins) || empty($admins[0])) { throw new RuntimeException('Fixture administrator unavailable.'); }
$id = (int) $admins[0];
$tokens = WP_Session_Tokens::get_instance($id);
if (($argv[1] ?? '') === 'cleanup-all') {
    if (get_option('siteurl') !== 'http://127.0.0.1:18098') { throw new RuntimeException('Disposable local site required.'); }
    $tokens->destroy_all();
    echo "cleaned\n";
    exit;
}
if (($argv[1] ?? '') === 'cleanup') {
    $token = trim((string) stream_get_contents(STDIN));
    if ($token === '') { throw new RuntimeException('Fixture session token missing.'); }
    $tokens->destroy($token);
    echo "cleaned\n";
    exit;
}
$expiry = time() + 600;
$token = $tokens->create($expiry);
echo wp_json_encode([
    'token' => $token,
    'auth_name' => AUTH_COOKIE, 'auth_value' => wp_generate_auth_cookie($id, $expiry, 'auth', $token),
    'logged_name' => LOGGED_IN_COOKIE, 'logged_value' => wp_generate_auth_cookie($id, $expiry, 'logged_in', $token),
]) . "\n";
