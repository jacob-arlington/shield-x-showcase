<?php

// This fixture must only run against its disposable Docker WordPress site.
if (get_option('blogname') !== 'SHIELD-X scoped test' || wp_get_environment_type() !== 'local') {
    throw new RuntimeException('The isolated scoped-test site is required.');
}

global $wpdb;
$user = get_user_by('login', 'scopecheck');
if (!$user) {
    throw new RuntimeException('The isolated scoped-test administrator is missing.');
}
wp_set_current_user((int) $user->ID);
\ShieldX\Maintenance\RestorePointSettings::fromWordPress()->save(['enabled' => true, 'include_database' => true]);
update_option('unrelated_scope_fixture', 'keep-before', false);
$table = $wpdb->prefix . 'shieldx_user_events';
$inserted = $wpdb->insert($table, [
    'visitor_id' => 'scope-fixture', 'ip' => '127.0.0.1', 'method' => 'GET',
    'uri' => '/scope-fixture', 'path' => '/scope-fixture', 'visited_at' => gmdate('Y-m-d H:i:s'),
]);
if ($inserted !== 1) {
    throw new RuntimeException('Could not create the scoped visitor fixture.');
}
$eventId = (int) $wpdb->insert_id;
$workflow = new \ShieldX\Core\SetupScopedWorkflow();
$point = $workflow->prepare('normal', false, (int) $user->ID);
$restoreId = (string) ($point['restore_id'] ?? '');
if ($restoreId === '') {
    throw new RuntimeException('The scoped point did not return an identifier.');
}
$result = $workflow->apply($restoreId, 'normal', false, (int) $user->ID);
if (($result['mode'] ?? '') !== 'normal') {
    throw new RuntimeException('The selected setup profile did not apply.');
}
$counter = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress();
while ($counter->countEventStageBatch($restoreId)['status'] === 'running') {}
$stage = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->eventStageStatus($restoreId);
if (($stage['status'] ?? '') !== 'captured' || (int) ($stage['event_count'] ?? 0) < 1) {
    throw new RuntimeException('The scoped visitor events were not captured.');
}
$eventAfter = $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE id = %d", $eventId));
if ($eventAfter !== null) {
    throw new RuntimeException('The captured visitor event was not purged.');
}
$backup = $workflow->startEventExport($restoreId, 'normal');
$manager = \ShieldX\Maintenance\DatabaseBackupManager::fromWordPress();
for ($batch = 0; ($backup['status'] ?? '') === 'running' && $batch < 100; $batch++) {
    $backup = $manager->runProgressiveBackupBatch((string) $backup['backup_id'], 500, 8);
}
if (($backup['status'] ?? '') !== 'completed' || empty($backup['ok'])) {
    throw new RuntimeException('The scoped visitor archive did not complete: ' . (string) ($backup['message'] ?? ''));
}
$final = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->finalizeSetupRestorePoint($restoreId, (string) $backup['backup_id']);
if (empty($final['ok']) || get_option('unrelated_scope_fixture') !== 'keep-before') {
    throw new RuntimeException('The scoped point or unrelated option check failed.');
}
echo wp_json_encode(['restore_id' => $restoreId, 'backup_id' => $backup['backup_id'], 'event_id' => $eventId]) . "\n";
