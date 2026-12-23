<?php

// This fixture may chmod WordPress files and is restricted to its disposable site.
if (get_option('blogname') !== 'SHIELD-X panic scoped test' || wp_get_environment_type() !== 'local') {
    throw new RuntimeException('The isolated Panic scoped-test site is required.');
}
$user = get_user_by('login', 'scopecheck');
if (!$user) {
    throw new RuntimeException('The isolated scoped-test administrator is missing.');
}
wp_set_current_user((int) $user->ID);
$lockdown = \ShieldX\Core\Plugin::instance()->lockdown();
$policy = [
    'read_only_enabled' => true, 'no_exec_enabled' => true, 'directory_index_off' => true,
    'disable_file_mods' => false, 'allowlist' => [],
];
if (!$lockdown->captureSetupState()['present']) {
    $existing = $lockdown->apply($policy, true, 'shieldx_apply_setup_mode', wp_create_nonce('shieldx_apply_setup_mode'));
    if (empty($existing['ok'])) {
        throw new RuntimeException('Could not establish the pre-existing isolated Lockdown: ' . (string) ($existing['message'] ?? ''));
    }
}
$before = $lockdown->captureSetupState();
$sentinel = rtrim(WP_CONTENT_DIR, '/') . '/plugins/shieldx-panic-sentinel.php';
clearstatcache(true, $sentinel);
if (empty($before['present']) || (fileperms($sentinel) & 0777) !== 0444) {
    throw new RuntimeException('The pre-existing isolated Lockdown was not active.');
}
$job = \ShieldX\Core\SetupModeJob::fromWordPress();
$state = $job->start('panic', true, (int) $user->ID);
if (empty($state['ok'])) {
    throw new RuntimeException('Could not start Panic setup with pre-existing Lockdown: ' . (string) ($state['message'] ?? ''));
}
if (($state['scope'] ?? '') !== 'setup_changes') {
    throw new RuntimeException('Panic did not select the scoped restore point by default.');
}
for ($step = 0; $step < 300; $step++) {
    $state = $job->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($state['status'] ?? '') !== 'completed') {
    throw new RuntimeException('Panic setup with pre-existing Lockdown did not finish: ' . (string) ($state['message'] ?? ''));
}
$afterApply = $lockdown->captureSetupState();
if (empty($afterApply['present']) || !hash_equals($before['hmac'], $afterApply['hmac'])) {
    throw new RuntimeException('Panic setup replaced the pre-existing Lockdown manifest.');
}
update_option('unrelated_panic_scope_fixture', 'later-preexisting', false);
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$restore->start((string) $state['restore_id'], 'local', (int) $user->ID);
for ($step = 0; $step < 300; $step++) {
    $restored = $restore->step();
    if (in_array((string) ($restored['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($restored['status'] ?? '') !== 'completed') {
    throw new RuntimeException('Panic restore with pre-existing Lockdown did not finish: ' . (string) ($restored['message'] ?? ''));
}
$afterRestore = $lockdown->captureSetupState();
clearstatcache(true, $sentinel);
if (empty($afterRestore['present']) || !hash_equals($before['hmac'], $afterRestore['hmac'])
    || (fileperms($sentinel) & 0777) !== 0444
    || get_option('unrelated_panic_scope_fixture') !== 'later-preexisting') {
    throw new RuntimeException('The pre-existing Lockdown or unrelated setting was not preserved.');
}
echo wp_json_encode(['status' => 'completed', 'scope' => 'panic-existing-lockdown', 'lockdown' => 'preserved']) . "\n";
