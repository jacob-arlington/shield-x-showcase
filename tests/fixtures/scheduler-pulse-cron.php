<?php

// Expose WordPress's timestamp-keyed inventory in the isolated Scheduler regressions.
function _get_cron_array(): array
{
    return $GLOBALS['shieldx_test_native_cron'];
}

function wp_unschedule_event($timestamp, $hook, $args = []): bool
{
    $key = md5(serialize($args));
    unset($GLOBALS['shieldx_test_native_cron'][$timestamp][$hook][$key]);
    $GLOBALS['shieldx_test_unschedules'][] = [$timestamp, $hook, $args];
    return true;
}

function wp_get_scheduled_event($hook, $args = [], $timestamp = null)
{
    // The shared wp_schedule_event stub stores new timers separately from the seeded inventory.
    $saved = $GLOBALS['shieldx_test_cron_events'][shieldx_test_cron_key($hook, $args)] ?? null;
    if (is_array($saved) && ($timestamp === null || $saved['timestamp'] === $timestamp)
        && empty($GLOBALS['shieldx_test_hide_new_timers'])) {
        return (object) ($saved + ['schedule' => $saved['recurrence'], 'interval' => wp_get_schedules()[$saved['recurrence']]['interval'] ?? 0]);
    }
    $key = md5(serialize($args));
    if ($timestamp === null) {
        foreach (_get_cron_array() as $time => $hooks) {
            if (isset($hooks[$hook][$key])) {
                $timestamp = $time;
                break;
            }
        }
    }
    $row = $timestamp === null ? null : (_get_cron_array()[$timestamp][$hook][$key] ?? null);
    return $row === null ? false : (object) ($row + ['timestamp' => $timestamp, 'hook' => $hook]);
}

function wp_doing_cron(): bool
{
    return true;
}

function wp_get_schedules(): array
{
    return apply_filters('cron_schedules', []);
}
