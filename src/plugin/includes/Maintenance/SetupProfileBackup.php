<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Core\RequestCache;
use ShieldX\Security\Lockdown;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\UserProfiler;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handles that protect Setup profile changes across coordinated steps.

final class SetupProfileBackup
{
    public static function planLockdown(array $projections): ?array
    {
        $lockdown = Lockdown::fromWordPress();
        $lock = $lockdown->lockRuntimeChange();
        try {
            if ($lockdown->manifestExists()) {
                $lockdown->captureSetupState(true);
                return null;
            }
            $plan = $lockdown->scopedEnablePlan([], $projections);
            return [
                'before' => $plan['before'] + ['option' => null],
                'after' => $plan['after'] + ['option' => null],
            ];
        } finally {
            fclose($lock);
        }
    }

    /** Keep the Lockdown lock across both stages of a combined filesystem change. */
    public static function withLockdownActivation(string $id, array $component, array $projections, callable $apply): void
    {
        $before = $component['before'];
        $after = $component['intent'];
        $manifest = $after['manifest']['manifest'];
        $lockdown = Lockdown::fromWordPress();
        $lock = $lockdown->lockRuntimeChange();
        try {
            $plan = $lockdown->scopedEnablePlan(LockdownSettings::fromWordPress()->policy(), $projections, $manifest['applied_at'], $manifest['server_profile'] ?? []);
            if ($before !== $plan['before'] + ['option' => null] || $after !== $plan['after'] + ['option' => null]) {
                throw new \RuntimeException('The settings or files selected for Lockdown changed while the Setup backup was pending.');
            }
            $apply(static function () use ($lockdown, $id, $before, $after): void {
                if (!$lockdown->matchesScopedLockdownState($before)) {
                    throw new \RuntimeException('The planned Hardening files could not be verified before Lockdown.');
                }
                $lockdown->changeScopedLockdownState($before, $after, false);
                SetupScopeJournal::fromWordPress()->complete($id, LockdownChangeBackup::COMPONENT, $after);
            });
        } finally {
            fclose($lock);
        }
    }

    public static function projectedModes(array $before): array
    {
        $modes = [];
        foreach ($before['rules'] + $before['permissions'] as $path => $change) {
            if (isset($change['mode'])) {
                $modes[hash('sha256', str_replace('\\', '/', $path))] = $change['mode'];
            }
        }
        return $modes;
    }

    /** Rebuild the schedules derived from the restored or published profile settings. */
    public static function refreshRuntime(): void
    {
        RequestCache::clear();
        UserProfiler::registerHooks();
        do_action('shieldx_settings_updated');
    }
}
