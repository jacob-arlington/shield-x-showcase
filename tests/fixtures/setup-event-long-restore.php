<?php
// Run solely in the disposable long-export site after the browser run.
if (get_option('blogname') !== 'SHIELD-X long export test') {
    throw new RuntimeException('The isolated long-export site is required.');
}
global $wpdb;
$user = get_user_by('login', getenv('SHIELDX_LONG_TEST_USER') ?: 'longtest');
if (!$user) {
    throw new RuntimeException('The isolated long-export administrator is missing.');
}
wp_set_current_user((int) $user->ID);
$job = \ShieldX\Core\SetupModeJob::fromWordPress()->status();
if (($job['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The setup job is not complete: ' . wp_json_encode($job));
}
$id = (string) $job['restore_id'];
$manifest = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->verifiedSetupRestorePoint($id, 'local');
$events = (array) ($manifest['scope_events'] ?? []);
$archive = \ShieldX\Maintenance\DatabaseBackupManager::fromWordPress()->backupById((string) $manifest['database_backup']['backup_id'], false);
$before = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}shieldx_user_events WHERE visitor_id = 'seed' OR visitor_id LIKE 'writer-%'");
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$restore->start($id, 'local', (int) $user->ID);
for ($i = 0; $i < 1000; $i++) {
    $state = $restore->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($state['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The scoped restore failed: ' . wp_json_encode($state));
}
$table = $wpdb->prefix . 'shieldx_user_events';
$after = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}` WHERE visitor_id = 'seed' OR visitor_id LIKE 'writer-%'");
$seed = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}` WHERE visitor_id = 'seed'");
$writer = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}` WHERE visitor_id LIKE 'writer-%'");
$writerUnique = (int) $wpdb->get_var("SELECT COUNT(DISTINCT visitor_id) FROM `{$table}` WHERE visitor_id LIKE 'writer-%'");
if ($seed !== 16384 || $writer !== $writerUnique || $after !== $before + (int) ($events['event_count'] ?? -1)) {
    throw new RuntimeException('Visitor-event restoration count mismatch: ' . wp_json_encode(compact('before', 'after', 'seed', 'writer', 'writerUnique', 'events')));
}
echo wp_json_encode(['restore_id' => $id, 'archive_rows' => $events['event_count'] ?? null, 'archive_format' => $archive['format'] ?? null, 'pre_restore_live' => $before, 'restored_seed' => $seed, 'restored_writer' => $writer, 'distinct_writer' => $writerUnique, 'post_restore_total' => $after]) . "\n";
