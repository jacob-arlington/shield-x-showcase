<?php

if (get_option('blogname') !== 'SHIELD-X scoped test' || wp_get_environment_type() !== 'local') {
    throw new RuntimeException('The isolated scoped-test site is required.');
}
$user = get_user_by('login', 'scopecheck');
if (!$user) {
    throw new RuntimeException('The isolated test administrator is missing.');
}
wp_set_current_user((int) $user->ID);
$job = new \ShieldX\Core\SetupModeJob();
if (getenv('SHIELDX_RECOVERY_FIXTURE') === 'prepare') {
    $point = (new \ShieldX\Core\SetupScopedWorkflow())->prepare('normal', false, (int) $user->ID);
    \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureAndPurgeEvents((string) $point['restore_id']);
    update_option(\ShieldX\Core\SetupModeJob::OPTION, [
        'ok' => true, 'status' => 'uncertain', 'phase' => 'applying', 'scope' => 'setup_changes',
        'mode' => 'normal', 'apply_lockdown' => false, 'user_id' => (int) $user->ID,
        'restore_id' => (string) $point['restore_id'],
    ], false);
    echo "Prepared interrupted job.\n";
    return;
}
$state = $job->status();
if (($state['status'] ?? '') !== 'running' || empty($state['scope_reconciled'])) {
    throw new RuntimeException('The CLI did not start reviewed recovery.');
}
for ($step = 0; $step < 300; $step++) {
    $state = $job->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($state['status'] ?? '') !== 'completed' || empty($state['scope_reconciled'])) {
    throw new RuntimeException('The CLI recovery did not finish: ' . wp_json_encode($state));
}
$backupId = (string) ($state['database_backup_id'] ?? '');
$state['status'] = 'uncertain';
$state['phase'] = 'scope_finalize';
update_option(\ShieldX\Core\SetupModeJob::OPTION, $state, false);
$state = $job->recoverUncertain((int) $user->ID);
if (($state['phase'] ?? '') !== 'scope_finalize' || ($state['database_backup_id'] ?? '') !== $backupId) {
    throw new RuntimeException('Sealed recovery did not reuse its verified visitor-event archive.');
}
$state = $job->step();
if (($state['status'] ?? '') !== 'completed') {
    throw new RuntimeException('Already sealed recovery did not finish: ' . wp_json_encode($state));
}
echo "CLI reviewed recovery completed.\n";
