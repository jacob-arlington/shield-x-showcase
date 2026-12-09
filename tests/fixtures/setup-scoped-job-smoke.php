<?php

// This fixture changes security settings and must only run in its disposable site.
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
\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'local']);
$unrelated = 'newer-' . bin2hex(random_bytes(4));
update_option('unrelated_scope_fixture', $unrelated, false);
$largeTable = $wpdb->prefix . 'scope_unrelated_large';
if ($wpdb->query("CREATE TABLE IF NOT EXISTS {$largeTable} (id int unsigned NOT NULL PRIMARY KEY, payload longtext NOT NULL) ENGINE=InnoDB") === false) {
    throw new RuntimeException('Could not create the unrelated large-table fixture.');
}
for ($row = 1; $row <= 128; $row++) {
    if ($wpdb->query($wpdb->prepare("INSERT INTO {$largeTable} (id, payload) VALUES (%d, %s) ON DUPLICATE KEY UPDATE payload = VALUES(payload)", $row, str_repeat('unrelated-site-data', 2048))) === false) {
        throw new RuntimeException('Could not populate the unrelated large-table fixture.');
    }
}
$largeBefore = $wpdb->get_row("SELECT COUNT(*) AS rows_count, SUM(OCTET_LENGTH(payload)) AS bytes_count FROM {$largeTable}", ARRAY_A);
$table = $wpdb->prefix . 'shieldx_user_events';
if ($wpdb->insert($table, [
    'visitor_id' => 'scope-job-before', 'ip' => '127.0.0.1', 'method' => 'GET',
    'uri' => '/before', 'path' => '/before', 'visited_at' => gmdate('Y-m-d H:i:s'),
]) !== 1) {
    throw new RuntimeException('Could not insert the visitor event.');
}
$beforeEvent = (int) $wpdb->insert_id;
$job = \ShieldX\Core\SetupModeJob::fromWordPress();
$rejectLargeTableReads = static function ($sql) use ($largeTable) {
    if (is_string($sql) && preg_match('/^\s*SELECT\b.*\bFROM\s+`?' . preg_quote($largeTable, '/') . '`?(?=\s|$)/is', $sql) === 1) {
        throw new RuntimeException('The targeted setup job attempted to read the unrelated large table.');
    }
    return $sql;
};
add_filter('query', $rejectLargeTableReads, PHP_INT_MAX);
$state = $job->start('normal', false, (int) $user->ID);
if (empty($state['ok'])) {
    throw new RuntimeException('Could not start the isolated setup job: ' . (string) ($state['message'] ?? ''));
}
if (($state['scope'] ?? '') !== 'setup_changes') {
    throw new RuntimeException('A new setup submission did not use the targeted restore point.');
}
for ($step = 0; $step < 300; $step++) {
    $state = $job->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
remove_filter('query', $rejectLargeTableReads, PHP_INT_MAX);
if (($state['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The scoped setup job did not finish: ' . wp_json_encode($state));
}
$restoreId = (string) $state['restore_id'];
$manifest = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->verifiedSetupRestorePoint($restoreId, 'local');
if (($manifest['snapshot_scope'] ?? '') !== 'setup_changes' || ($manifest['scope_events']['status'] ?? '') !== 'captured') {
    throw new RuntimeException('The completed point is not the expected scoped backup.');
}
$archive = \ShieldX\Maintenance\DatabaseBackupManager::fromWordPress()->backupById((string) $manifest['database_backup']['backup_id'], false);
$archivedTables = array_column((array) ($archive['tables'] ?? []), 'name');
if ($archivedTables !== [(string) $manifest['scope_events']['stage']] || in_array($largeTable, $archivedTables, true)) {
    throw new RuntimeException('The scoped backup included an unexpected database table.');
}
if ($wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE id = %d", $beforeEvent)) !== null) {
    throw new RuntimeException('The backed-up visitor event was not purged.');
}
if ($wpdb->insert($table, [
    'visitor_id' => 'scope-job-after', 'ip' => '127.0.0.1', 'method' => 'GET',
    'uri' => '/after', 'path' => '/after', 'visited_at' => gmdate('Y-m-d H:i:s'),
]) !== 1) {
    throw new RuntimeException('Could not insert the newer visitor event.');
}
$afterEvent = (int) $wpdb->insert_id;
update_option('unrelated_scope_fixture', $unrelated . '-after', false);
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$beforeConflictOptions = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions();
$beforeConflictFiles = \ShieldX\Security\Hardening::captureSetupFileState();
if ($wpdb->insert($table, [
    'id' => $beforeEvent, 'visitor_id' => 'scope-job-conflict', 'ip' => '127.0.0.1', 'method' => 'GET',
    'uri' => '/conflict', 'path' => '/conflict', 'visited_at' => gmdate('Y-m-d H:i:s'),
]) !== 1) {
    throw new RuntimeException('Could not create the visitor conflict fixture.');
}
$restore->start($restoreId, 'local', (int) $user->ID);
for ($step = 0; $step < 300; $step++) {
    $conflictState = $restore->step();
    if (in_array((string) ($conflictState['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($conflictState['status'] ?? '') !== 'failed'
    || strpos((string) ($conflictState['message'] ?? ''), 'conflicts with the saved history') === false
    || \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions() !== $beforeConflictOptions
    || \ShieldX\Security\Hardening::captureSetupFileState() !== $beforeConflictFiles) {
    throw new RuntimeException('A visitor conflict did not stop the restore before setup changes: ' . wp_json_encode($conflictState));
}
if ($wpdb->delete($table, ['id' => $beforeEvent, 'visitor_id' => 'scope-job-conflict']) !== 1) {
    throw new RuntimeException('Could not remove the isolated visitor conflict fixture.');
}
$restore->start($restoreId, 'local', (int) $user->ID);
for ($step = 0; $step < 300; $step++) {
    $restoreState = $restore->step();
    if (in_array((string) ($restoreState['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($restoreState['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The scoped restore did not finish: ' . wp_json_encode($restoreState));
}
if ((int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE id IN (%d,%d)", $beforeEvent, $afterEvent)) !== 2
    || get_option('unrelated_scope_fixture') !== $unrelated . '-after'
    || $wpdb->get_row("SELECT COUNT(*) AS rows_count, SUM(OCTET_LENGTH(payload)) AS bytes_count FROM {$largeTable}", ARRAY_A) !== $largeBefore) {
    throw new RuntimeException('The scoped restore lost visitor events or changed an unrelated option.');
}
echo wp_json_encode(['restore_id' => $restoreId, 'status' => 'completed', 'visitor_events_preserved' => 2, 'unrelated_bytes_untouched' => (int) $largeBefore['bytes_count']]) . "\n";
