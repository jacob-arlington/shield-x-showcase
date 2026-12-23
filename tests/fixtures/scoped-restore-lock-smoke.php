<?php

declare(strict_types=1);

use ShieldX\Database\SetupLock;
use ShieldX\Maintenance\SetupScopeRestore;

require '/var/www/html/wp-load.php';

if (!preg_match('/^shieldx_cas_[a-z0-9_]+$/D', DB_NAME) || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME) {
    throw new RuntimeException('Use the explicitly named disposable CAS database.');
}

global $wpdb;
$owner = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$name = SetupLock::name($wpdb);
$restore = new SetupScopeRestore();
$id = 'restore-20261207-000000-' . str_repeat('a', 32);
$admin = (int) get_user_by('login', 'admin')->ID;
$state = ['status' => 'paused', 'phase' => 'prepare', 'restore_id' => $id, 'user_id' => $admin, 'message' => 'Fixture'];
$wpdb->query('START TRANSACTION');
try {
    if (SetupLock::acquire($owner, $name) !== true) {
        throw new RuntimeException('Could not acquire the fixture lock.');
    }
    update_option(SetupScopeRestore::OPTION, $state, false);
    foreach (['start', 'resume', 'acknowledge'] as $action) {
        try {
            $action === 'start' ? $restore->start($id, 'local', $admin) : $restore->$action();
            throw new LogicException('A competing action acquired the lock.');
        } catch (RuntimeException $failure) {
            if (strpos($failure->getMessage(), 'Another setup operation is running') === false) {
                throw $failure;
            }
        }
        if (get_option(SetupScopeRestore::OPTION) !== $state) {
            throw new RuntimeException('A competing action modified the checkpoint.');
        }
    }
    $running = array_merge($state, ['status' => 'running']);
    update_option(SetupScopeRestore::OPTION, $running, false);
    do_action(SetupScopeRestore::HOOK);
    if (!wp_next_scheduled(SetupScopeRestore::HOOK) || get_option(SetupScopeRestore::OPTION) !== $running
        || strpos($restore->status()['message'], 'Another setup operation is running') === false) {
        throw new RuntimeException('The contended worker lost its checkpoint, diagnostic or retry.');
    }
    update_option(SetupScopeRestore::OPTION, $state, false);
    SetupLock::release($owner, $name);
    if ($restore->resume()['status'] !== 'running') {
        throw new RuntimeException('Resume failed after contention cleared.');
    }
    echo "PASS independent connection held ownership across start, resume, acknowledge and cron. Worker preserved checkpoint, exposed contention and queued retry. Resume succeeded after release.\n";
} finally {
    $owner->close();
    $wpdb->query('ROLLBACK');
}
