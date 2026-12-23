<?php

declare(strict_types=1);

use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';

if (PHP_SAPI !== 'cli' || wp_get_environment_type() !== 'local'
    || get_option('siteurl') !== 'http://localhost:18089' || getenv('SHIELDX_SHADOW_SMOKE_URL') !== get_option('siteurl')) {
    throw new RuntimeException('A disposable backup audit site is required.');
}

global $wpdb;
wp_set_current_user(1);
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$table = $wpdb->prefix . 'shieldx_schedule_fixture_' . bin2hex(random_bytes(4));
$options = [ScheduledBackupSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, ScheduledBackupSettings::LAST_RUN_OPTION];
$saved = array_map('get_option', $options);
$progressOption = 'shieldx_scheduled_backup_progress';
$assert(get_option($progressOption, false) === false, 'Another scheduled fixture backup is active.');
try {
    $assert($wpdb->query("CREATE TABLE `$table` (id int unsigned NOT NULL PRIMARY KEY, value varchar(128) NOT NULL)") !== false, 'Could not create the fixture table.');
    $assert($wpdb->insert($table, ['id' => 1, 'value' => str_repeat('sample ', 16)]) === 1, 'Could not seed the fixture table.');
    $rows = 1;
    while ($rows < 262144) {
        $assert($wpdb->query($wpdb->prepare("INSERT INTO `$table` SELECT id + %d, value FROM `$table`", $rows)) === $rows,
            'Could not enlarge the fixture table.');
        $rows *= 2;
    }

    foreach ([false, true] as $resume) {
        update_option($options[0], ['enabled' => $resume], false);
        update_option($options[1], ['mode' => 'local'], false);
        \ShieldX\Core\RequestCache::clear();
        $manager = DatabaseBackupManager::fromWordPress();
        $runner = new ScheduledBackupRunner($manager, ScheduledBackupSettings::fromWordPress());
        $args = [ScheduledBackupRunner::CONTINUATION_ARG];
        $reject = static function ($pre, $event) use ($args) {
            return $event->hook === ScheduledBackupRunner::HOOK && $event->args === $args ? false : $pre;
        };
        if (!$resume) {
            add_filter('pre_schedule_event', $reject, 10, 2);
        }
        try {
            $status = $runner->run(!$resume);
        } finally {
            remove_filter('pre_schedule_event', $reject, 10);
        }
        $id = (string) ($status['backup_id'] ?? '');
        $assert($id !== '' && $status['status'] === ($resume ? 'running' : 'paused') && $status['rows_exported'] < $rows,
            'The first scheduled invocation must return before the large table is finished.');
        if ($resume) {
            $assert(empty(get_option($progressOption)['forced']), 'A recurring run must start without a manual override.');
            ScheduledBackupSettings::fromWordPress()->save(['enabled' => false]);
            $status = $runner->run(true);
            $assert($status['status'] === 'running' && $status['backup_id'] === $id && !empty(get_option($progressOption)['forced']),
                'Run now must resume the existing job and allow its remaining batches to finish.');
            $event = wp_next_scheduled(ScheduledBackupRunner::HOOK, $args);
            $assert(is_int($event), 'The resumed job needs a timer.');
            $lock = 'shieldx_scheduled_backup_lock';
            $lease = ['owner' => bin2hex(random_bytes(16)), 'expires' => time() + 300];
            $assert(add_option($lock, $lease, '', false), 'A different backup is running.');
            try {
                wp_unschedule_event($event, ScheduledBackupRunner::HOOK, $args);
                do_action(ScheduledBackupRunner::HOOK, ...$args);
                $assert(get_option($lock) === $lease, 'A skipped batch changed the active lease.');
            } finally {
                if (get_option($lock) === $lease) {
                    delete_option($lock);
                }
            }
            \ShieldX\Core\SchedulerBridge::selfHeal();
            $assert((get_option($progressOption)['backup_id'] ?? '') === $id, 'The lock collision lost the job.');
        } else {
            $assert(($status['reason'] ?? '') === 'continuation_failed' && !wp_next_scheduled(ScheduledBackupRunner::HOOK, $args),
                'Refusal must pause the job and explain the missing continuation.');
            \ShieldX\Core\SchedulerBridge::selfHeal();
            $assert((get_option($progressOption)['backup_id'] ?? '') === $id, 'Maintenance changed the paused job.');
        }
        for ($tick = 0; $tick < 40; ++$tick) {
            $event = wp_next_scheduled(ScheduledBackupRunner::HOOK, $args);
            $assert(is_int($event), 'The backup stopped scheduling its continuation.');
            wp_unschedule_event($event, ScheduledBackupRunner::HOOK, $args);
            do_action(ScheduledBackupRunner::HOOK, ...$args);
            $last = ScheduledBackupSettings::fromWordPress()->all();
            $assert(($last['last_backup_id'] ?? '') === $id, 'The continuation switched to a different backup.');
            if (($last['last_status'] ?? '') !== 'running') {
                break;
            }
        }
        $assert(($last['last_status'] ?? '') === 'completed', 'The scheduled backup did not complete: ' . ($last['last_error'] ?? ''));
        $archive = $manager->backupById($id, false);
        $tables = array_column($archive['tables'] ?? [], null, 'name');
        $assert((int) ($tables[$table]['rows_exported'] ?? 0) === $rows && empty($tables[$table]['truncated']),
            'The finished archive did not include every row.');
        $assert(get_option($progressOption, false) === false && !wp_next_scheduled(ScheduledBackupRunner::HOOK, $args),
            'A finished backup left a scheduled continuation behind.');
        printf("Scheduled backup reused one job across %d continuation ticks and archived all %d fixture rows.\n", $tick + 1, $rows);
    }
} finally {
    $wpdb->query("DROP TABLE IF EXISTS `$table`");
    ScheduledBackupRunner::clearScheduled();
    foreach ($options as $index => $option) {
        if ($saved[$index] === false) {
            delete_option($option);
        } else {
            update_option($option, $saved[$index], false);
        }
    }
}
