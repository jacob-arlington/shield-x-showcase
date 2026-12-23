<?php

// This fixture mutates settings and visitor events on the disposable test site.
if (get_option('blogname') !== 'SHIELD-X scoped test' || wp_get_environment_type() !== 'local') {
    throw new RuntimeException('The isolated scoped-test site is required.');
}
global $wpdb;
$user = get_user_by('login', 'scopecheck');
if (!$user) {
    throw new RuntimeException('The isolated test administrator is missing.');
}
wp_set_current_user((int) $user->ID);
\ShieldX\Maintenance\RestorePointSettings::fromWordPress()->save(['enabled' => true, 'include_database' => true]);
\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'local']);
$db = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress();
$workflow = new \ShieldX\Core\SetupScopedWorkflow();
$points = \ShieldX\Maintenance\RestorePointManager::fromWordPress();
$table = $wpdb->prefix . 'shieldx_user_events';
$insertEvent = static function (string $visitor) use ($wpdb, $table): int {
    if ($wpdb->insert($table, ['visitor_id' => $visitor, 'ip' => '127.0.0.1', 'method' => 'GET', 'uri' => '/', 'path' => '/', 'visited_at' => gmdate('Y-m-d H:i:s')]) !== 1) {
        throw new RuntimeException('Could not create a visitor event.');
    }
    return (int) $wpdb->insert_id;
};

// No cutover occurred: recovery must not purge any existing visitor events.
$untouchedId = $insertEvent('scope-interrupted-untouched');
$point = $workflow->prepare('normal', false, (int) $user->ID);
$id = (string) $point['restore_id'];
$recovery = $workflow->reconcile($id, 'normal', false);
if (empty($recovery['ok']) || $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE id = %d", $untouchedId)) === null) {
    throw new RuntimeException('Recovery removed an event before cutover.');
}
$emptyBackup = $workflow->startEventExport($id, 'normal');
$manager = \ShieldX\Maintenance\DatabaseBackupManager::fromWordPress();
for ($batch = 0; ($emptyBackup['status'] ?? '') === 'running' && $batch < 100; $batch++) {
    $emptyBackup = $manager->runProgressiveBackupBatch((string) $emptyBackup['backup_id'], 500, 8);
}
if (($emptyBackup['status'] ?? '') !== 'completed' || empty($emptyBackup['ok'])) {
    throw new RuntimeException('Unchanged event-stage export failed.');
}
$emptyBackupId = (string) ($emptyBackup['backup_id'] ?? '');
$points->finalizeSetupRestorePoint($id, $emptyBackupId);
$points->finalizeSetupRestorePoint($id, $emptyBackupId);
$recovery = $workflow->reconcile($id, 'normal', false);
if (empty($recovery['sealed']) || ($recovery['backup_id'] ?? null) !== $emptyBackupId) {
    throw new RuntimeException('Sealed empty recovery was not verified.');
}

// Simulate a crash after the transactional visitor cutover and option write.
$originalId = $insertEvent('scope-interrupted-before');
$point = $workflow->prepare('normal', false, (int) $user->ID);
$id = (string) $point['restore_id'];
$db->captureAndPurgeEvents($id);
while ($db->countEventStageBatch($id)['status'] === 'running') {}
$journal = \ShieldX\Maintenance\SetupScopeJournal::fromWordPress();
$components = $journal->read($id)['components'];
$optionName = '';
foreach ($components as $name => $component) {
    if (strpos($name, 'option.') === 0 && is_array($component['before']['row'] ?? null)) {
        $optionName = substr($name, 7);
        break;
    }
}
if ($optionName === '') {
    throw new RuntimeException('No setup option was available for the interruption fixture.');
}
$originalRow = $db->captureOptions()[$optionName];
$value = 'interrupted-' . bin2hex(random_bytes(6));
$journal->begin($id, 'option.' . $optionName, ['row' => $originalRow], ['row' => ['value' => base64_encode($value), 'autoload' => '*']]);
update_option($optionName, $value);
$newId = $insertEvent('scope-interrupted-after');
$recovery = $workflow->reconcile($id, 'normal', false);
if (empty($recovery['ok']) || ($recovery['events'] ?? '') !== 'captured' || get_option($optionName) !== $value) {
    throw new RuntimeException('Interrupted setup could not be reconciled without replay.');
}
$backup = $workflow->startEventExport($id, 'normal');
$manager = \ShieldX\Maintenance\DatabaseBackupManager::fromWordPress();
for ($batch = 0; ($backup['status'] ?? '') === 'running' && $batch < 100; $batch++) {
    $backup = $manager->runProgressiveBackupBatch((string) $backup['backup_id'], 500, 8);
}
if (($backup['status'] ?? '') !== 'completed' || empty($backup['ok'])) {
    throw new RuntimeException('Interrupted setup event export failed.');
}
$backupId = (string) $backup['backup_id'];
$points->finalizeSetupRestorePoint($id, $backupId);
$points->finalizeSetupRestorePoint($id, $backupId);
try {
    $points->finalizeSetupRestorePoint($id, 'wrong-backup');
    throw new RuntimeException('A different archive was accepted for an already sealed point.');
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'different visitor-event archive') === false) {
        throw $error;
    }
}
$recovery = $workflow->reconcile($id, 'normal', false);
if (empty($recovery['sealed']) || ($recovery['backup_id'] ?? '') !== $backupId) {
    throw new RuntimeException('The sealed event recovery was not verified.');
}
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$restore->start($id, 'local', (int) $user->ID);
for ($step = 0; $step < 300; $step++) {
    $state = $restore->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($state['status'] ?? '') !== 'completed' || $db->captureOptions()[$optionName] !== $originalRow
    || $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE id = %d", $originalId)) === null
    || $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE id = %d", $newId)) === null) {
    throw new RuntimeException('Interrupted setup recovery did not restore settings and both generations of events: ' . wp_json_encode($state));
}

// A change with no recorded write must never be treated as known setup state.
$unexpectedPoint = $workflow->prepare('normal', false, (int) $user->ID);
$unexpectedId = (string) $unexpectedPoint['restore_id'];
$originalValue = get_option($optionName);
update_option($optionName, 'unexpected-' . bin2hex(random_bytes(6)));
try {
    $workflow->reconcile($unexpectedId, 'normal', false);
    throw new RuntimeException('An unrecorded option change was accepted.');
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'state changed') === false) {
        throw $error;
    }
}
update_option($optionName, $originalValue);
if (($db->eventStageStatus($unexpectedId)['status'] ?? '') !== 'prepared'
    || $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE id = %d", $newId)) === null) {
    throw new RuntimeException('Ambiguous recovery changed visitor data.');
}
echo wp_json_encode(['status' => 'passed', 'restore_id' => $id, 'backup_id' => $backupId]) . "\n";
