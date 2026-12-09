<?php

declare(strict_types=1);

// This fixture mutates settings and events; run only on its disposable site.
require '/var/www/html/wp-load.php';
if (get_option('blogname') !== 'SHIELD-X scoped test' || wp_get_environment_type() !== 'local') {
    throw new RuntimeException('A disposable scoped-test site is required.');
}

global $wpdb;
$admin = get_user_by('login', 'scopecheck');
if (!$admin) {
    throw new RuntimeException('The disposable administrator is missing.');
}
wp_set_current_user((int) $admin->ID);
\ShieldX\Maintenance\RestorePointSettings::fromWordPress()->save(['enabled' => true, 'include_database' => true]);
\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'local']);
\ShieldX\Security\UserProfiler::saveSettings(true);
$events = $wpdb->prefix . 'shieldx_user_events';
if ((int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}`") !== 0) {
    throw new RuntimeException('The disposable event table must be empty before this test.');
}
$insert = static function (string $visitor, string $uri, int $user = 0) use ($wpdb, $events): int {
    if ($wpdb->insert($events, [
        'visitor_id' => $visitor, 'ip' => '127.0.0.1', 'method' => 'GET', 'uri' => $uri,
        'path' => $uri, 'user_id' => $user, 'visited_at' => gmdate('Y-m-d H:i:s'),
    ]) !== 1) {
        throw new RuntimeException('Could not insert a disposable event: ' . $wpdb->last_error);
    }
    return (int) $wpdb->insert_id;
};
$privacyId = $insert('privacy-person', '/erase-me', 321);
$deleteId = $insert('delete-before-cutoff', '/delete-me');
$updateId = $insert('update-before-cutoff', '/update-me');
for ($n = 0; $n < 10; $n++) {
    if ($wpdb->query("INSERT INTO `{$events}` (visitor_id,ip,method,uri,path,visited_at) SELECT 'seed',ip,method,'/seed','/seed',visited_at FROM `{$events}`") === false) {
        throw new RuntimeException('Could not seed disposable events: ' . $wpdb->last_error);
    }
}
$before = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions();
$job = \ShieldX\Core\SetupModeJob::fromWordPress();
$state = $job->start('normal', false, (int) $admin->ID);
if (empty($state['ok'])) {
    throw new RuntimeException('Setup could not be queued: ' . wp_json_encode($state));
}
$policyOnly = getenv('SHIELDX_POLICY_ONLY') === '1';
$mutated = false;
$sawMirror = false;
for ($i = 0; $i < 400; $i++) {
    // Recreate the coordinator each time to exercise durable progress.
    $job = \ShieldX\Core\SetupModeJob::fromWordPress();
    $state = $job->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
    if (($state['phase'] ?? '') === 'scope_mirror' && !empty($state['restore_id'])) {
        $stageState = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->eventStageStatus((string) $state['restore_id']);
        if (($stageState['status'] ?? '') === 'mirroring') {
            $sawMirror = true;
            $stage = (string) ($stageState['stage'] ?? '');
            if (!$mutated && preg_match('/^sxsetup_e_[a-f0-9]{32}$/D', $stage) === 1
                && $wpdb->get_var($wpdb->prepare("SELECT id FROM `{$stage}` WHERE id=%d", $privacyId)) !== null) {
                $insert('concurrent-insert', '/inserted-during-copy');
                if ($wpdb->update($events, ['uri' => '/updated-during-copy'], ['id' => $updateId]) !== 1
                    || $wpdb->delete($events, ['id' => $deleteId]) !== 1
                    || \ShieldX\Security\UserProfiler::fromWordPress()->erasePersonalDataForUser(321) !== 1) {
                    throw new RuntimeException('Could not perform concurrent event changes.');
                }
                $mutated = true;
            }
        }
    }
}
if ($policyOnly) {
    if (($state['status'] ?? '') !== 'failed' || stripos((string) ($state['message'] ?? ''), 'trigger') === false
        || \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions() !== $before
        || (string) $wpdb->get_var($wpdb->prepare("SELECT visitor_id FROM `{$events}` WHERE id=%d", $privacyId)) !== 'privacy-person') {
        throw new RuntimeException('The trigger-policy failure was unsafe or not actionable: ' . wp_json_encode($state));
    }
    echo "Restricted binary-log policy safely blocked setup before changes.\n";
    exit;
}
if (!$sawMirror || !$mutated || ($state['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The shared-host setup job did not complete its mirror: ' . wp_json_encode($state));
}
$restoreId = (string) $state['restore_id'];
$insert('after-cutover', '/after-cutover');
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$restore->start($restoreId, 'local', (int) $admin->ID);
for ($i = 0; $i < 400; $i++) {
    $restore = new \ShieldX\Maintenance\SetupScopeRestore();
    $restoreState = $restore->step();
    if (in_array((string) ($restoreState['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($restoreState['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The shared-host restore did not finish: ' . wp_json_encode($restoreState));
}
$counts = [];
foreach (['concurrent-insert', 'update-before-cutoff', 'delete-before-cutoff', 'after-cutover', 'privacy-person'] as $visitor) {
    $counts[$visitor] = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$events}` WHERE visitor_id=%s", $visitor));
}
$updated = (string) $wpdb->get_var("SELECT uri FROM `{$events}` WHERE visitor_id='update-before-cutoff' LIMIT 1");
if ($counts !== ['concurrent-insert' => 1, 'update-before-cutoff' => 1, 'delete-before-cutoff' => 0, 'after-cutover' => 1, 'privacy-person' => 0]
    || $updated !== '/updated-during-copy'
    || (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}` WHERE uri='/erase-me' OR user_id=321") !== 0) {
    throw new RuntimeException('Restored events do not match the cutover and privacy changes: ' . wp_json_encode($counts));
}
echo wp_json_encode(['status' => 'completed', 'restore_id' => $restoreId, 'mirrored_mutations' => $counts]) . "\n";
