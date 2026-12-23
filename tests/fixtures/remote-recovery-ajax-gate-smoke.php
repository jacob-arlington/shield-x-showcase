<?php

declare(strict_types=1);

define('DOING_AJAX', true);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$admins = get_users(['role' => 'administrator', 'number' => 1, 'fields' => 'ID']);
if (!is_array($admins) || empty($admins[0])) { throw new RuntimeException('The fixture administrator is unavailable.'); }
$endpoint = ($argv[1] ?? '') === 'discover' ? 'discover' : 'step';
$scenario = $argv[2] ?? 'gated';
wp_set_current_user($scenario === 'unauthorized' ? 0 : (int) $admins[0]);
$action = $endpoint === 'discover' ? 'shieldx_remote_recovery_discover' : 'shieldx_remote_recovery_claim_step';
$_POST = ['restore_id' => 'target-20261201-120000-' . str_repeat('a', 32),
    '_ajax_nonce' => $scenario === 'bad_nonce' ? 'invalid' : wp_create_nonce($action)];
$_REQUEST = $_POST;
$page = (new ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
if ($endpoint === 'discover') { $page->ajaxRemoteRecoveryDiscover(); } else { $page->ajaxRemoteRecoveryClaimStep(); }
throw new RuntimeException('The endpoint did not exit.');
