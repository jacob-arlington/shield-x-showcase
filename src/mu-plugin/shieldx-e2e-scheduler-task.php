<?php
/* SHIELD-X E2E scheduler task fixture. */

defined('ABSPATH') || exit;

if (!(bool) get_option('shieldx_e2e_scheduler_fixture_enabled', false)) {
    return;
}

add_filter('shieldx_scheduler_tasks', static function (array $tasks): array {
    $state = get_option('shieldx_e2e_scheduler_probe_state', []);
    $state = is_array($state) ? $state : [];
    $tasks[] = [
        'id' => 'e2e.scheduler_probe',
        'module' => 'E2E Scheduler',
        'label' => 'E2E Scheduler Probe',
        'description' => 'Safe Playwright scheduler probe.',
        'hook' => 'shieldx_e2e_scheduler_probe',
        'enabled' => false,
        'recurrence' => 'daily',
        'custom_interval_minutes' => 15,
        'min_custom_minutes' => 5,
        'last_run_at' => (string) ($state['last_run_at'] ?? ''),
        'last_status' => (string) ($state['last_status'] ?? ''),
        'save_callback' => 'shieldx_e2e_scheduler_save_task',
        'run_callback' => 'shieldx_e2e_scheduler_run_task',
    ];

    return $tasks;
});

add_filter('shieldx_scheduler_wp_cron_disabled', static function (bool $disabled): bool {
    return $disabled || (bool) get_option('shieldx_e2e_scheduler_force_wp_cron_disabled', false);
});

add_filter('shieldx_scheduler_process_functions_status', static function (array $functions): array {
    if (!(bool) get_option('shieldx_e2e_scheduler_force_system_cron_unavailable', false)) {
        return $functions;
    }

    return [
        'exec' => false,
        'shell_exec' => false,
        'system' => false,
    ];
});

add_filter('shieldx_scheduler_crontab_path', static function (string $path): string {
    return (bool) get_option('shieldx_e2e_scheduler_force_system_cron_unavailable', false) ? '' : $path;
});

function shieldx_e2e_scheduler_save_task(string $taskId, array $settings): void
{
    update_option('shieldx_e2e_scheduler_last_save', [
        'task_id' => $taskId,
        'settings' => $settings,
        'saved_at' => gmdate('c'),
    ], false);
}

function shieldx_e2e_scheduler_run_task(string $taskId = 'hook'): void
{
    $state = get_option('shieldx_e2e_scheduler_probe_state', []);
    $state = is_array($state) ? $state : [];
    $state['runs'] = (int) ($state['runs'] ?? 0) + 1;
    $state['last_task_id'] = $taskId;
    $state['last_run_at'] = gmdate('c');
    $state['last_status'] = 'completed';
    update_option('shieldx_e2e_scheduler_probe_state', $state, false);
}

add_action('shieldx_e2e_scheduler_probe', static function (): void {
    shieldx_e2e_scheduler_run_task('hook');
});
