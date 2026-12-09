<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Core\RequestCache;
use ShieldX\Security\Lockdown;
use ShieldX\Security\LockdownSettings;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local locks that coordinate Lockdown receipts and guarded file writes.

/** Protect the exact rule files, modes and settings changed by a Lockdown transition. */
final class LockdownChangeBackup
{
    public const COMPONENT = 'file.lockdown_change';

    public static function setupActivationOptionScope(array $target): ?array
    {
        return self::optionPlan(LockdownSettings::fromWordPress(), $target)['scope'] ?? null;
    }

    public static function queueEnable(Lockdown $lockdown, LockdownSettings $settings, array $policy, int $userId): array
    {
        $lock = $lockdown->lockRuntimeChange();
        try {
            return self::prepareRemote($settings, $lockdown->scopedEnablePlan($policy), RestorePointManager::LOCKDOWN_ENABLE, $userId);
        } finally {
            fclose($lock);
        }
    }

    public static function apply(Lockdown $lockdown, LockdownSettings $settings, int $userId, bool $reapply = false): array
    {
        $lock = $lockdown->lockRuntimeChange();
        try {
            $plan = $reapply ? $lockdown->scopedReapplyPlan() : $lockdown->scopedDisablePlan();
            if ($plan === null) {
                if ($reapply) {
                    return ['ok' => true, 'status' => 'unchanged', 'message' => 'The active Lockdown already matches the saved policy.'];
                }
                return ['ok' => true, 'status' => 'no_manifest', 'message' => 'No Lockdown changes needed to be reverted.'];
            }
            $mode = $reapply ? RestorePointManager::LOCKDOWN_REAPPLY : RestorePointManager::LOCKDOWN_DISABLE;
            if (BackupStorageSettings::fromWordPress()->usesGoogle()) {
                return self::prepareRemote($settings, $plan, $mode, $userId);
            }
            $target = $plan['after']['manifest'];
            $option = self::optionPlan($settings, $target);
            $before = $plan['before'] + ['option' => $option['scope'] ?? null];
            $after = $plan['after'] + ['option' => $option === null ? null : ['applied' => true]];
            $backup = ScopedChangeBackup::prepareSingleHostFile($mode, self::COMPONENT, $before, $after, $userId);
            if ($option !== null && !ScopedOptionChange::matches(LockdownSettings::OPTION_NAME, $option['scope'], 'before')) {
                throw new \RuntimeException('The affected Lockdown settings changed while preparing the backup.');
            }
            self::assertTargetPolicy($target);
            $lockdown->changeScopedLockdownState($before, $after, false);
            if ($option !== null) {
                ScopedOptionChange::apply($option);
                $settings->rememberStoredState(self::targetValues($settings, $target));
            }
            SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $after);
            ScopedChangeBackup::seal($backup['id']);
            return ['ok' => true, 'status' => $reapply ? 'reapplied' : 'reverted', 'restore_id' => $backup['id'],
                'message' => $reapply ? 'The saved Lockdown policy was reapplied.' : 'Lockdown was disabled.'];
        } finally {
            fclose($lock);
        }
    }

    private static function prepareRemote(LockdownSettings $settings, array $plan, string $mode, int $userId): array
    {
        if (BackupStorageManager::requiredNativeUpdateStorage() === null) {
            throw new \RuntimeException('The required remote backup for this Lockdown change is unavailable.');
        }
        $option = self::optionPlan($settings, $plan['after']['manifest'], $mode === RestorePointManager::LOCKDOWN_ENABLE);
        $before = $plan['before'] + ['option' => $option['scope'] ?? null];
        $after = $plan['after'] + ['option' => $option === null ? null : ['applied' => true]];
        return [
            'ok' => true,
            'status' => 'backup_pending',
            'backup_job_id' => RemoteSettingsSave::queueFileChange($mode, $before, $after, $userId),
            'message' => __('Verifying the Lockdown backup before applying the changes.', 'xerotact-shield-x-security'),
        ];
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        $lockdown = Lockdown::fromWordPress();
        $lock = $lockdown->lockRuntimeChange();
        try {
            if (!$lockdown->matchesScopedLockdownState($before)) {
                throw new \RuntimeException('The selected Lockdown rules, permissions or manifest changed while their backup was pending.');
            }
            SetupDatabaseSnapshot::fromWordPress()->withLockedOptions([LockdownSettings::OPTION_NAME], static function () use (
                $lockdown, $before, $after, $checkpoint
            ): void {
                $scope = $before['option'];
                $option = $scope === null ? null : ScopedOptionChange::planPrepared(LockdownSettings::OPTION_NAME, $scope);
                self::assertTargetPolicy($after['manifest'], $option['values'] ?? null);
                $checkpoint();
                if ($option !== null) {
                    ScopedOptionChange::apply($option);
                }
                $lockdown->changeScopedLockdownState($before, $after, false);
            });
        } finally {
            fclose($lock);
        }
    }

    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The Lockdown receipt has no intended state.');
        }
        $lockdown = Lockdown::fromWordPress();
        $lock = $lockdown->lockRuntimeChange();
        try {
            $scope = $before['option'];
            $wasApplied = $scope === null || ScopedOptionChange::matches(LockdownSettings::OPTION_NAME, $scope, 'after');
            $settingsBefore = $scope === null || ScopedOptionChange::matches(LockdownSettings::OPTION_NAME, $scope, 'before');
            if ($settingsBefore && $lockdown->matchesScopedLockdownState($before)) {
                return $before;
            }
            if (!$settingsBefore && !$wasApplied) {
                throw new \RuntimeException('The affected Lockdown settings changed since the interrupted operation.');
            }
            $option = $wasApplied ? null : ScopedOptionChange::planPrepared(LockdownSettings::OPTION_NAME, $scope);
            if ($after['manifest']['present'] && !$lockdown->matchesScopedLockdownState($after)) {
                self::assertTargetPolicy($after['manifest'], $option['values'] ?? null);
            }
            $lockdown->changeScopedLockdownState($before, $after, false);
            if ($option !== null) {
                ScopedOptionChange::apply($option);
                RequestCache::clear();
            }
            return $after;
        } finally {
            fclose($lock);
        }
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false): void
    {
        $lockdown = Lockdown::fromWordPress();
        $lock = $lockdown->lockRuntimeChange();
        try {
            $scope = $before['option'];
            $settingsRestored = $scope === null || ($retry && ScopedOptionChange::matches(LockdownSettings::OPTION_NAME, $scope, 'before'));
            if (!$settingsRestored) {
                ScopedOptionChange::restore(LockdownSettings::OPTION_NAME, $scope, true);
            }
            if (!$retry && !$lockdown->matchesScopedLockdownState($after)) {
                throw new \RuntimeException('The affected Lockdown rules, permissions or manifest changed after the backup.');
            }
            if (!$preflight) {
                $lockdown->changeScopedLockdownState($before, $after, true);
                if (!$settingsRestored) {
                    ScopedOptionChange::restore(LockdownSettings::OPTION_NAME, $scope);
                    RequestCache::clear();
                }
            }
        } finally {
            fclose($lock);
        }
    }

    private static function optionPlan(LockdownSettings $settings, array $target, bool $includePolicy = false): ?array
    {
        $values = self::targetValues($settings, $target);
        if ($includePolicy) {
            $values['policy'] = $target['manifest']['policy'];
        }
        return ScopedOptionChange::plan(LockdownSettings::OPTION_NAME, $settings->all(), $values, [LockdownSettings::class, 'normalize']);
    }

    private static function assertTargetPolicy(array $target, ?array $values = null): void
    {
        if (!$target['present']) {
            return;
        }
        $stored = $values ?? ScopedOptionChange::currentValues(LockdownSettings::OPTION_NAME);
        if (LockdownSettings::normalize($stored)['policy'] !== $target['manifest']['policy']) {
            throw new \RuntimeException('The saved Lockdown policy changed while preparing the change.');
        }
    }

    private static function targetValues(LockdownSettings $settings, array $target): array
    {
        if ($target['present']) {
            $manifest = $target['manifest'];
            return array_replace($settings->all(), ['enabled' => true, 'applied_at' => $manifest['applied_at_utc'],
                'last_action' => 'enabled', 'last_error' => '', 'last_coverage' => $manifest['coverage']]);
        }
        return array_replace($settings->all(), ['enabled' => false, 'last_action' => 'reverted', 'last_error' => '',
            'last_coverage' => LockdownSettings::normalizeCoverage([])]);
    }
}
