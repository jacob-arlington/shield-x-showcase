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
$root = rtrim(ABSPATH, '/');
$content = rtrim(WP_CONTENT_DIR, '/');
$sentinel = $content . '/plugins/shieldx-panic-sentinel.php';
$uploadsRules = $content . '/uploads/.htaccess';
$config = $root . '/wp-config.php';
$preexisting = "# BEGIN SHIELD-X LOCKDOWN NO-EXEC\n# pre-existing visitor rule\n# END SHIELD-X LOCKDOWN NO-EXEC\n";
file_put_contents($sentinel, "<?php // disposable test sentinel\n");
chmod($sentinel, 0640);
chmod($config, 0600);
file_put_contents($root . '/.htaccess', "# unrelated existing root rule\n");
file_put_contents($uploadsRules, $preexisting);
chmod($uploadsRules, 0640);
\ShieldX\Maintenance\RestorePointSettings::fromWordPress()->save(['enabled' => true, 'include_database' => true]);
\ShieldX\Security\LockdownSettings::fromWordPress()->savePolicy([
    'read_only_enabled' => true, 'no_exec_enabled' => true, 'directory_index_off' => true,
    'disable_file_mods' => false, 'allowlist' => [],
]);
update_option('unrelated_panic_scope_fixture', 'before', false);
$beforeFiles = \ShieldX\Security\Hardening::captureSetupFileState();
$job = \ShieldX\Core\SetupModeJob::fromWordPress();
$state = $job->start('panic', true, (int) $user->ID);
if (empty($state['ok'])) {
    throw new RuntimeException('Could not start the isolated Panic setup: ' . (string) ($state['message'] ?? ''));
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
if (($state['status'] ?? '') !== 'completed' || empty($state['result']['lockdown_applied'])) {
    throw new RuntimeException('Panic setup did not finish with Lockdown: ' . (string) ($state['message'] ?? ''));
}
clearstatcache(true, $sentinel);
if ((fileperms($sentinel) & 0777) !== 0444) {
    throw new RuntimeException('Panic did not apply the expected read-only file permission.');
}
$lockdown = \ShieldX\Core\Plugin::instance()->lockdown()->captureSetupState(true);
if (empty($lockdown['present']) || empty($lockdown['manifest']['setup_restore']['permissions'])) {
    throw new RuntimeException('Panic did not produce a scoped Lockdown receipt.');
}
file_put_contents($uploadsRules, file_get_contents($uploadsRules) . "# unrelated later rule\n");
update_option('unrelated_panic_scope_fixture', 'after', false);
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$restore->start((string) $state['restore_id'], 'local', (int) $user->ID);
for ($step = 0; $step < 300; $step++) {
    $restoreState = $restore->step();
    if (in_array((string) ($restoreState['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($restoreState['status'] ?? '') !== 'completed') {
    throw new RuntimeException('Panic scoped restore did not finish: ' . (string) ($restoreState['message'] ?? ''));
}
clearstatcache(true, $sentinel);
clearstatcache(true, $config);
if ((fileperms($sentinel) & 0777) !== 0640 || (fileperms($config) & 0777) !== 0600) {
    throw new RuntimeException('Panic restore did not recover the original file permissions.');
}
$uploadsAfter = file_get_contents($uploadsRules);
if (!is_string($uploadsAfter) || strpos($uploadsAfter, $preexisting) === false
    || strpos($uploadsAfter, '# unrelated later rule') === false
    || strpos($uploadsAfter, 'SHIELD-X HARDENING NO EXEC') !== false) {
    throw new RuntimeException('Panic restore did not preserve the pre-existing and later data rules.');
}
$afterFiles = \ShieldX\Security\Hardening::captureSetupFileState();
foreach (['config', 'root'] as $target) {
    if (($beforeFiles[$target]['state'] ?? null) !== ($afterFiles[$target]['state'] ?? null)) {
        throw new RuntimeException('Panic restore did not recover an original managed file fragment.');
    }
}
if (get_option('unrelated_panic_scope_fixture') !== 'after'
    || \ShieldX\Core\Plugin::instance()->lockdown()->manifestExists()) {
    throw new RuntimeException('Panic restore changed unrelated data or left Lockdown applied.');
}
echo wp_json_encode(['status' => 'completed', 'scope' => 'panic-lockdown', 'mixed_modes' => 'restored']) . "\n";
