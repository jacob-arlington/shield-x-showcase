<?php

declare(strict_types=1);

// Run only inside a disposable, separately installed WordPress site.
require '/var/www/html/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';

use ShieldX\Core\SetupModeJob;
use ShieldX\Maintenance\SetupDatabaseSnapshot;

function deactivationAuditAssert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

/** @return array{0:SetupDatabaseSnapshot,1:string} */
function deactivationAuditStart(): array
{
    $snapshot = SetupDatabaseSnapshot::fromWordPress();
    $id = 'restore-20261122-120000-' . bin2hex(random_bytes(16));
    $snapshot->prepareEventStage($id);
    for ($i = 0; $i < 30; $i++) {
        if (($snapshot->mirrorEventStageBatch($id, 250)['status'] ?? '') === 'completed') {
            break;
        }
    }
    deactivationAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'ready', 'Could not prepare the temporary mirror.');
    update_option(SetupModeJob::OPTION, [
        'ok' => true, 'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_apply_ready',
        'mode' => 'normal', 'apply_lockdown' => false, 'restore_id' => $id, 'user_id' => 1,
    ], false);
    return [$snapshot, $id];
}

function deactivationAuditExpectFailure(callable $callback, string $message): void
{
    try {
        $callback();
    } catch (Throwable $error) {
        return;
    }
    throw new RuntimeException($message);
}

$slug = 'xerotact-shield-x-security/shield-x.php';
deactivationAuditAssert(is_plugin_active($slug), 'The test plugin is not active.');
add_filter('wp_die_handler', static function (): callable {
    return static function ($message): void {
        $text = is_wp_error($message) ? $message->get_error_message() : (is_scalar($message) ? (string) $message : 'WordPress stopped the operation.');
        throw new RuntimeException(wp_strip_all_tags($text));
    };
});

// Simulate a PHP stop after cutoff notices a late journal entry but before
// the worker saves its pending-result transition back to the job option.
$workflow = new \ShieldX\Core\SetupScopedWorkflow();
$point = $workflow->prepare('normal', false, 1);
$interruptedId = (string) ($point['restore_id'] ?? '');
deactivationAuditAssert($interruptedId !== '', 'Could not create an interrupted setup point.');
$interruptedSnapshot = SetupDatabaseSnapshot::fromWordPress();
for ($i = 0; $i < 30; $i++) {
    if (($interruptedSnapshot->mirrorEventStageBatch($interruptedId, 20)['status'] ?? '') === 'completed') {
        break;
    }
}
$eventTable = $wpdb->prefix . 'shieldx_user_events';
$oldProfiler = get_option(\ShieldX\Security\UserProfiler::OPTION_NAME, null);
$visitor = 'audit-late-' . bin2hex(random_bytes(6));
$values = [];
for ($i = 0; $i < 251; $i++) {
    $values[] = $wpdb->prepare('(%s,%s,%s,%s,%s,%s)', $visitor, '127.0.0.1', 'GET', '/audit-late', '/audit-late', gmdate('Y-m-d H:i:s'));
}
$inserted = $wpdb->query("INSERT INTO `{$eventTable}` (visitor_id,ip,method,uri,path,visited_at) VALUES " . implode(',', $values));
deactivationAuditAssert($inserted === 251, 'Could not insert the late test events.');
deactivationAuditExpectFailure(static function () use ($interruptedSnapshot, $interruptedId): void {
    $interruptedSnapshot->captureAndPurgeEvents($interruptedId);
}, 'A pending journal did not postpone cutover.');
deactivationAuditAssert(($interruptedSnapshot->eventStageStatus($interruptedId)['status'] ?? '') === 'draining', 'The pending journal did not persist its phase.');
update_option(SetupModeJob::OPTION, [
    'scope' => 'setup_changes', 'status' => 'applying', 'phase' => 'applying',
    'mode' => 'normal', 'apply_lockdown' => false, 'restore_id' => $interruptedId, 'user_id' => 1,
], false);
$interruptedJob = SetupModeJob::fromWordPress();
deactivationAuditAssert(($interruptedJob->step()['status'] ?? '') === 'uncertain', 'An interrupted apply was not marked uncertain.');
deactivationAuditAssert(($interruptedJob->recoverUncertain(1)['status'] ?? '') === 'failed', 'Reviewed recovery did not stop the interrupted mirror.');
deactivationAuditAssert(get_option(\ShieldX\Security\UserProfiler::OPTION_NAME, null) === $oldProfiler, 'Interrupted recovery changed profiler settings.');
deactivationAuditAssert((int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$eventTable}` WHERE visitor_id=%s", $visitor)) === 251, 'Interrupted recovery removed the late events.');
$remaining = $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=%s', $eventTable));
deactivationAuditAssert((int) $remaining === 0, 'Interrupted recovery left mirror triggers active.');

// A worker owning the shared advisory lock must prevent deactivation, before
// any triggers or state are removed.
[$snapshot, $id] = deactivationAuditStart();
$guard = new mysqli(DB_HOST, DB_USER, DB_PASSWORD, DB_NAME);
deactivationAuditAssert(!$guard->connect_errno, 'Could not open the isolated lock connection.');
$lockName = 'shieldx_setup_' . substr(hash('sha256', (string) $wpdb->dbname . ':' . (string) $wpdb->options), 0, 32);
$safeLock = $guard->real_escape_string($lockName);
$lockResult = $guard->query("SELECT GET_LOCK('{$safeLock}',0)");
deactivationAuditAssert($lockResult && (string) $lockResult->fetch_row()[0] === '1', 'Could not acquire the isolated test lock.');
deactivationAuditExpectFailure(static function () use ($slug): void {
    deactivate_plugins($slug, false, false);
}, 'Deactivation ignored an active setup worker.');
deactivationAuditAssert(is_plugin_active($slug), 'Plugin deactivated while a worker held its lock.');
deactivationAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'ready', 'Contention changed the mirror.');
$guard->query("SELECT RELEASE_LOCK('{$safeLock}')");
$guard->close();

// WordPress update flows use silent deactivation: no hook runs, so a normal
// activation followed by explicit deactivation must still stop the mirror.
deactivate_plugins($slug, true, false);
deactivationAuditAssert(!is_plugin_active($slug), 'Silent deactivation did not remove the active plugin.');
deactivationAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'ready', 'Silent deactivation unexpectedly removed the mirror.');
$activation = activate_plugin($slug, '', false, true);
deactivationAuditAssert(!is_wp_error($activation), 'The plugin could not be reactivated after silent update.');

$failDrop = static function (string $sql): string {
    return strpos($sql, 'DROP TRIGGER ') === 0 ? 'SELECT missing_column FROM missing_table' : $sql;
};
add_filter('query', $failDrop);
deactivationAuditExpectFailure(static function () use ($slug): void {
    deactivate_plugins($slug, false, false);
}, 'Deactivation ignored failed trigger cleanup.');
remove_filter('query', $failDrop);
deactivationAuditAssert(is_plugin_active($slug), 'Plugin deactivated after failed trigger cleanup.');
deactivationAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'aborted', 'Failed cleanup did not leave an inert marker.');
deactivate_plugins($slug, false, false);
deactivationAuditAssert(!is_plugin_active($slug), 'Normal deactivation did not complete after retry.');
deactivationAuditAssert((get_option(SetupModeJob::OPTION, [])['status'] ?? '') === 'failed', 'Stopped setup did not retain its result.');

// The site must remain able to deactivate when GET_LOCK is unavailable and no
// active setup job exists.
$activation = activate_plugin($slug, '', false, true);
deactivationAuditAssert(!is_wp_error($activation), 'The plugin could not be reactivated.');
delete_option(SetupModeJob::OPTION);
$unavailableLock = static function (string $sql): string {
    return strpos($sql, 'GET_LOCK(') !== false ? 'SELECT NULL' : $sql;
};
add_filter('query', $unavailableLock);
deactivate_plugins($slug, false, false);
remove_filter('query', $unavailableLock);
deactivationAuditAssert(!is_plugin_active($slug), 'An unavailable advisory lock blocked ordinary deactivation.');

// Uninstall must also stop a mirror when the prior deactivation was silent.
$activation = activate_plugin($slug, '', false, true);
deactivationAuditAssert(!is_wp_error($activation), 'The plugin could not be reactivated for uninstall.');
[$snapshot, $id] = deactivationAuditStart();
deactivate_plugins($slug, true, false);
update_option(\ShieldX\Core\Uninstaller::PURGE_DATA_OPTION, false, false);
$guard = new mysqli(DB_HOST, DB_USER, DB_PASSWORD, DB_NAME);
$safeLock = $guard->real_escape_string($lockName);
$lockResult = $guard->query("SELECT GET_LOCK('{$safeLock}',0)");
deactivationAuditAssert($lockResult && (string) $lockResult->fetch_row()[0] === '1', 'Could not acquire the uninstall test lock.');
deactivationAuditExpectFailure(static function (): void {
    \ShieldX\Core\Uninstaller::uninstall();
}, 'Uninstall ignored an active setup worker.');
deactivationAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'ready', 'Uninstall contention changed the mirror.');
$guard->query("SELECT RELEASE_LOCK('{$safeLock}')");
$guard->close();
\ShieldX\Core\Uninstaller::uninstall();
$job = get_option(SetupModeJob::OPTION, []);
deactivationAuditAssert(is_array($job) && ($job['status'] ?? '') === 'failed', 'Uninstall did not retain the stopped setup state.');
$triggers = $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=%s', $wpdb->prefix . 'shieldx_user_events'));
deactivationAuditAssert((int) $triggers === 0, 'Uninstall left event mirror triggers behind.');
deactivationAuditAssert($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($wpdb->prefix . 'shieldx_user_events'))) !== null, 'Uninstall unexpectedly purged preserved event data.');

echo "Visitor event deactivation audit checks passed.\n";
