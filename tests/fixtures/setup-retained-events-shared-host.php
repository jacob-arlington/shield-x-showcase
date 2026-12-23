<?php

declare(strict_types=1);

// This fixture changes settings and visitor events on its disposable WordPress site.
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
$grants = implode("\n", array_map('strval', $wpdb->get_col('SHOW GRANTS')));
if (preg_match('/\b(?:TRIGGER|LOCK TABLES|ALL PRIVILEGES)\b/i', $grants)
    || preg_match('/GRANT\s+[^\n]*\bSELECT\b[^\n]*\s+ON\s+\*\.\*/i', $grants)) {
    throw new RuntimeException('The disposable test account has excessive privileges: ' . $grants);
}
\ShieldX\Maintenance\RestorePointSettings::fromWordPress()->save(['enabled' => true, 'include_database' => true]);
\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'local']);
$restoreDisabled = getenv('SHIELDX_RESTORE_DISABLED') === '1';
if ($restoreDisabled) {
    update_option(\ShieldX\Security\UserProfiler::OPTION_NAME, ['enabled' => false, 'legacy_marker' => 'preserve']);
} else {
    \ShieldX\Security\UserProfiler::saveSettings(true);
}
$events = $wpdb->prefix . 'shieldx_user_events';
if ((int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}`") !== 0) {
    throw new RuntimeException('The disposable event table must begin empty.');
}
$insert = static function (string $visitor) use ($wpdb, $events): int {
    if ($wpdb->insert($events, [
        'visitor_id' => $visitor, 'ip' => '127.0.0.1', 'method' => 'GET',
        'uri' => '/retained', 'path' => '/retained', 'visited_at' => gmdate('Y-m-d H:i:s'),
    ]) !== 1) {
        throw new RuntimeException('Could not insert a test event: ' . $wpdb->last_error);
    }
    return (int) $wpdb->insert_id;
};
$originalId = $insert('existing-history');
// Keep this below normal retention limits while exercising a sizeable live history.
for ($i = 0; $i < 15; $i++) {
    if ($wpdb->query("INSERT INTO `{$events}` (visitor_id,ip,method,uri,path,visited_at) SELECT 'seed',ip,method,uri,path,visited_at FROM `{$events}`") === false) {
        throw new RuntimeException('Could not seed the disposable history: ' . $wpdb->last_error);
    }
}
$historyCount = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}`");
if ($historyCount !== 32768) {
    throw new RuntimeException('The disposable history was not seeded as expected.');
}
$manager = \ShieldX\Maintenance\RestorePointManager::fromWordPress();
$workflow = new \ShieldX\Core\SetupScopedWorkflow();
$before = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions();
$components = [];
foreach ($before as $name => $row) {
    $components['option.' . $name] = ['row' => $row];
}
foreach (['retain' => 'legacy', 'legacy' => 'retain'] as $actual => $expected) {
    $point = $manager->createSetupRestorePoint('normal', (int) $admin->ID, $components, $actual);
    try {
        $workflow->apply((string) $point['restore_id'], 'normal', false, (int) $admin->ID, $expected);
        throw new RuntimeException('A mismatched signed visitor policy was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'does not match') === false) {
            throw $error;
        }
    }
    if (\ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions() !== $before
        || (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}`") !== $historyCount) {
        throw new RuntimeException('A rejected visitor policy changed setup or event data.');
    }
}

$job = \ShieldX\Core\SetupModeJob::fromWordPress();
$started = microtime(true);
$state = $job->start('normal', false, (int) $admin->ID);
for ($i = 0; $i < 400 && !empty($state['ok']); $i++) {
    $state = \ShieldX\Core\SetupModeJob::fromWordPress()->step();
    if (in_array((string) ($state['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($state['status'] ?? '') !== 'completed') {
    throw new RuntimeException('The retained-history setup failed: ' . wp_json_encode($state));
}
$restoreId = (string) $state['restore_id'];
$manifest = $manager->verifiedSetupRestorePoint($restoreId, 'local');
if (($manifest['event_policy'] ?? '') !== 'retain'
    || ($manifest['scope_events']['status'] ?? '') !== 'unchanged'
    || !empty($manifest['database_backup'])
    || \ShieldX\Security\UserProfiler::enabled()
    || !\ShieldX\Security\UserProfiler::retainsHistory()
    || (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}`") !== $historyCount
    || (string) $wpdb->get_var($wpdb->prepare("SELECT visitor_id FROM `{$events}` WHERE id=%d", $originalId)) !== 'existing-history') {
    throw new RuntimeException('The completed point or retained event is incorrect.');
}
$afterId = $insert('after-setup');
$restore = new \ShieldX\Maintenance\SetupScopeRestore();
$restore->start($restoreId, 'local', (int) $admin->ID);
for ($i = 0; $i < 400; $i++) {
    $restoreState = (new \ShieldX\Maintenance\SetupScopeRestore())->step();
    if (in_array((string) ($restoreState['status'] ?? ''), ['completed', 'failed', 'paused', 'uncertain'], true)) {
        break;
    }
}
if (($restoreState['status'] ?? '') !== 'completed'
    || \ShieldX\Security\UserProfiler::enabled() === $restoreDisabled
    || ($restoreDisabled && (!\ShieldX\Security\UserProfiler::retainsHistory()
        || (get_option(\ShieldX\Security\UserProfiler::OPTION_NAME)['legacy_marker'] ?? '') !== 'preserve'
        || !wp_next_scheduled(\ShieldX\Security\UserProfiler::CLEANUP_CRON_HOOK)))
    || (string) $wpdb->get_var($wpdb->prepare("SELECT visitor_id FROM `{$events}` WHERE id=%d", $originalId)) !== 'existing-history'
    || (string) $wpdb->get_var($wpdb->prepare("SELECT visitor_id FROM `{$events}` WHERE id=%d", $afterId)) !== 'after-setup'
    || (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$events}`") !== $historyCount + 1) {
    throw new RuntimeException('The restore did not retain both original and later events: ' . wp_json_encode($restoreState));
}
echo wp_json_encode(['status' => 'completed', 'scope_events' => 'unchanged', 'restored_disabled' => $restoreDisabled, 'retained_events' => $historyCount + 1, 'seconds' => round(microtime(true) - $started, 3)]) . "\n";
