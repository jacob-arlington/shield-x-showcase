<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

final class SchedulerBridge
{
    public const ADDON_ID = 'shieldx-scheduler';
    public const TASKS_FILTER = 'shieldx_scheduler_tasks';
    public const ACTIVE_FILTER = 'shieldx_scheduler_active';
    public const CONTROLS_FILTER = 'shieldx_scheduler_controls_task';
    public const REFRESH_ACTION = 'shieldx_scheduler_refresh';
    public const SELF_HEAL_ACTION = 'shieldx_scheduler_self_heal';
    public const ADDON_SCHEDULES_ACTION = 'shieldx_scheduler_reconcile_addon_schedules';
    public const TASK_DISPLAY_FILTER = 'shieldx_scheduler_task_display';

    /** A concurrent request may already have scheduled the same worker. */
    public static function ensureSingleEvent(string $hook, int $delay = 10): bool
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_single_event')) {
            return false;
        }
        try {
            $due = time() + max(1, $delay);
            $old = wp_next_scheduled($hook);
            $recurrence = $old && function_exists('wp_get_schedule') ? wp_get_schedule($hook) : false;
            if ($old && !$recurrence && $old <= $due) {
                return true;
            }
            $next = $old === $due ? $due + 1 : $due;
            $added = wp_schedule_single_event($next, $hook);
            // WordPress rejects duplicates within ten minutes. Only displace a confirmed
            // conflicting event, and restore it if the replacement cannot be saved.
            if ($old && function_exists('wp_unschedule_event') && function_exists('wp_get_scheduled_event')
                && wp_get_scheduled_event($hook, [], $old)
                && (($added && wp_get_scheduled_event($hook, [], $next))
                    || (!$added && abs($old - $next) < 600 && wp_next_scheduled($hook) === $old))) {
                if (wp_unschedule_event($old, $hook) && !$added && !wp_schedule_single_event($next, $hook)) {
                    if ($recurrence) {
                        wp_schedule_event($old, $recurrence, $hook);
                    } else {
                        wp_schedule_single_event($old, $hook);
                    }
                }
            }
            $scheduled = wp_next_scheduled($hook);
            return $scheduled && $scheduled <= $next && (!function_exists('wp_get_schedule') || !wp_get_schedule($hook));
        } catch (\Throwable $error) {
            return false;
        }
    }

    /**
     * List recurring timers separately from one-off continuations with the same arguments.
     *
     * @return array<int,object>
     */
    public static function recurringEvents(string $hook, array $args = []): array
    {
        $events = [];
        if (function_exists('_get_cron_array')) {
            foreach (_get_cron_array() as $timestamp => $hooks) {
                $bucket = is_array($hooks) ? ($hooks[$hook] ?? []) : [];
                foreach (is_array($bucket) ? $bucket : [] as $row) {
                    if (is_array($row) && ($row['args'] ?? null) === $args && !empty($row['schedule'])) {
                        $events[(int) $timestamp] = (object) (['timestamp' => (int) $timestamp] + $row);
                    }
                }
            }
        }
        // Custom cron backends may expose their next event only through the public API.
        if (function_exists('wp_get_scheduled_event')) {
            $next = wp_get_scheduled_event($hook, $args);
            if ($next && !empty($next->schedule)) {
                $events[(int) $next->timestamp] = $next;
            }
        } elseif (function_exists('wp_get_schedule') && ($schedule = wp_get_schedule($hook, $args))) {
            $events[(int) wp_next_scheduled($hook, $args)] ??= (object) ['schedule' => $schedule];
        }
        ksort($events, SORT_NUMERIC);
        return $events;
    }

    /** Replace only the argument-free recurring timer. Progress and transfers use separate arguments. */
    public static function ensureBackupRecurrence(string $hook, string $recurrence, int $next, bool $force): void
    {
        $events = self::recurringEvents($hook);
        $old = (int) array_key_first($events);
        if ($old && !$force && $events[$old]->schedule === $recurrence) {
            return;
        }
        while (isset($events[$next]) || (function_exists('wp_get_scheduled_event')
            && (wp_get_scheduled_event($hook, [], $next)->timestamp ?? null) === $next)) {
            ++$next;
        }
        if (!wp_schedule_event($next, $recurrence, $hook, []) || !$old) {
            return;
        }
        // Some cron backends have already replaced the original slot in a single write.
        if (!function_exists('wp_get_scheduled_event') || !function_exists('wp_unschedule_event')) {
            return;
        }
        $replacement = wp_get_scheduled_event($hook, [], $next);
        if (!$replacement || (int) $replacement->timestamp !== $next || $replacement->schedule !== $recurrence) {
            return;
        }
        if (wp_get_scheduled_event($hook, [], $old) && wp_unschedule_event($old, $hook, []) !== true
            && wp_get_scheduled_event($hook, [], $old)) {
            wp_unschedule_event($next, $hook, []);
        }
    }

    public static function active(): bool
    {
        return filter_var(self::applyFilters(self::ACTIVE_FILTER, false), FILTER_VALIDATE_BOOLEAN);
    }

    public static function controlsTask(string $taskId): bool
    {
        if (!self::active()) {
            return false;
        }

        if (!function_exists('apply_filters')) {
            return true;
        }

        try {
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- SchedulerBridge constants are SHIELD-X-prefixed hooks; the indirection keeps scheduler integration centralized.
            return filter_var(apply_filters(self::CONTROLS_FILTER, true, self::sanitizeTaskId($taskId)), FILTER_VALIDATE_BOOLEAN);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scheduler filter %s failed: %s', self::CONTROLS_FILTER, $error->getMessage()));

            return false;
        }
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public static function tasks(): array
    {
        return self::normalizeTasks((array) self::applyFilters(self::TASKS_FILTER, []));
    }

    /**
     * Returns scheduler tasks enriched only for an explicit scheduler display.
     *
     * Reconciliation callers must use tasks() so routine cron registration does
     * not trigger status providers, filesystem scans, or reporting work.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function tasksForDisplay(): array
    {
        $tasks = self::tasks();
        return self::normalizeTasks((array) self::applyFilters(self::TASK_DISPLAY_FILTER, $tasks));
    }

    public static function refresh(): void
    {
        // Older Scheduler releases give saved overrides precedence over Core imports.
        if (self::active() && defined('ShieldXScheduler\SchedulerPlugin::OPTION_NAME')
            && !defined('ShieldXScheduler\SchedulerPlugin::SUPPORTS_SAVE_RESULT')) {
            self::releaseLegacyOverrides();
        }
        self::doAction(self::REFRESH_ACTION);
        // Explicit saves and imports must take effect even during the routine repair cooldown.
        if (!self::active() && function_exists('get_option') && get_option(Activator::CORE_SCAN_SCHEDULES)) {
            $settings = \ShieldX\Scanner\ScheduledScanSettings::fromWordPress();
            if (!\ShieldX\Scanner\ScheduledScanRunner::ensureScheduled($settings) && function_exists('delete_transient')) {
                delete_transient(Plugin::SCHEDULER_RECONCILE_TRANSIENT);
            }
        }
    }

    private static function releaseLegacyOverrides(): void
    {
        $option = \ShieldXScheduler\SchedulerPlugin::OPTION_NAME;
        $stored = get_option($option, []);
        if (!is_array($stored) || !is_array($stored['tasks'] ?? null)) {
            return;
        }
        $next = $stored;
        foreach ($stored['tasks'] as $id => $override) {
            if (!is_array($override) || !in_array($id, [
                'core.scan.file', 'core.scan.database', 'core.scan.vulnerability',
                'core.backup.database', 'core.backup.restore_point',
            ], true)) {
                continue;
            }
            unset($next['tasks'][$id]['enabled']);
            if (($override['recurrence'] ?? '') !== 'custom') {
                unset($next['tasks'][$id]['recurrence']);
            }
        }
        if ($next !== $stored) {
            update_option($option, $next, false);
        }
    }

    public static function selfHeal(): void
    {
        self::doAction(self::SELF_HEAL_ACTION);
    }

    /** Require a real one-off timer. A future recurring event may share the same arguments. */
    public static function ensureContinuation(string $hook, array $args, int $delay, bool $advance = false): bool
    {
        if (!function_exists('wp_schedule_single_event') || !function_exists('wp_next_scheduled')) {
            return false;
        }
        try {
            $due = time() + $delay;
            $next = wp_next_scheduled($hook, $args);
            $single = $next && (!function_exists('wp_get_schedule') || !wp_get_schedule($hook, $args));
            if ($single && (!$advance || $next <= $due)) {
                return true;
            }
            if ($next === $due) {
                ++$due;
            }
            wp_schedule_single_event($due, $hook, $args);
            // Confirm an earlier replacement before retiring the exact old timer.
            if ($single && $advance && $next > $due && wp_next_scheduled($hook, $args) === $due
                && function_exists('wp_unschedule_event')) {
                wp_unschedule_event($next, $hook, $args);
            }
            if (function_exists('wp_get_scheduled_event')) {
                $event = wp_get_scheduled_event($hook, $args, $due);
                if ($event && empty($event->schedule) && ($event->timestamp ?? null) === $due) {
                    return true;
                }
            }
            // A concurrent writer or custom cron backend may have selected a different time.
            $scheduled = wp_next_scheduled($hook, $args);
            return $scheduled && (!$advance || $scheduled <= $due)
                && (!function_exists('wp_get_schedule') || !wp_get_schedule($hook, $args));
        } catch (\Throwable $error) {
            return false;
        }
    }

    public static function pausedContinuation(array $result): array
    {
        $message = __('WordPress could not schedule the next batch. Check cron and use Run now to resume. Hourly maintenance will retry.', 'xerotact-shield-x-security');
        return array_replace($result, [
            'status' => 'paused',
            'reason' => 'continuation_failed',
            'error' => $message,
            'message' => $message,
            'paused_reason' => $message,
        ]);
    }

    public static function sanitizeTaskId(string $taskId): string
    {
        $taskId = strtolower(trim($taskId));

        return preg_match('/^[a-z0-9][a-z0-9_.-]{1,100}$/', $taskId) === 1 ? $taskId : '';
    }

    /**
     * @param array<int,array<string,mixed>> $tasks
     * @return array<int,array<string,mixed>>
     */
    private static function normalizeTasks(array $tasks): array
    {
        $clean = [];
        $seen = [];

        foreach ($tasks as $task) {
            if (!is_array($task) || !is_string($task['id'] ?? null)
                || (isset($task['hook']) && !is_string($task['hook']))
                || (array_key_exists('recurrence', $task) && !is_string($task['recurrence']))) {
                continue;
            }

            $id = self::sanitizeTaskId((string) ($task['id'] ?? ''));
            if ($id === '') {
                continue;
            }

            $task['id'] = $id;
            if (isset($seen[$id])) {
                $index = $seen[$id];
                $existing = $clean[$index];
                ksort($existing);
                ksort($task);
                if ($existing !== $task) {
                    $clean[$index]['registration_error'] = 'duplicate_id';
                }
                continue;
            }
            if (isset($task['hook']) && $task['hook'] !== '' && trim($task['hook']) === '') {
                $task['registration_error'] = 'invalid_hook';
            }
            if (array_key_exists('enabled', $task)) {
                $switch = $task['enabled'];
                if ((!is_bool($switch) && !is_int($switch) && !is_string($switch))
                    || (is_string($switch) && trim($switch) === '')
                    || filter_var($switch, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) === null) {
                    $task['registration_error'] = 'invalid_enabled';
                }
            }
            // WordPress serializes cron arguments even for a timer lookup.
            if (!self::validCronArgs($task['args'] ?? [])) {
                $task['registration_error'] = 'invalid_args';
                unset($task['args']);
            }
            $seen[$id] = count($clean);
            $clean[] = $task;
        }

        return $clean;
    }

    private static function validCronArgs($args, int $depth = 0): bool
    {
        if (!is_array($args) || $depth > 32) {
            return false;
        }
        foreach ($args as $value) {
            if (is_array($value) ? !self::validCronArgs($value, $depth + 1) : ($value !== null && !is_scalar($value))) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param mixed $value
     * @param mixed ...$args
     * @return mixed
     */
    private static function applyFilters(string $hook, $value, ...$args)
    {
        if (!function_exists('apply_filters')) {
            return $value;
        }

        try {
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- SchedulerBridge only receives SHIELD-X-prefixed hook constants through this helper.
            return apply_filters($hook, $value, ...$args);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scheduler filter %s failed: %s', $hook, $error->getMessage()));

            return $value;
        }
    }

    /**
     * @param mixed ...$args
     */
    private static function doAction(string $hook, ...$args): void
    {
        if (!function_exists('do_action')) {
            return;
        }

        try {
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- SchedulerBridge only receives SHIELD-X-prefixed action constants through this helper.
            do_action($hook, ...$args);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scheduler action %s failed: %s', $hook, $error->getMessage()));
        }
    }
}
