<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\LockdownSettings;

defined('ABSPATH') || exit;

/** Prepare a field-only backup of the saved Lockdown option. */
final class LockdownPolicyBackup
{
    public static function prepare(LockdownSettings $current, array $proposed): ?array
    {
        $proposed = LockdownSettings::normalize($proposed);
        $plan = ScopedOptionChange::plan(LockdownSettings::OPTION_NAME, $current->all(), $proposed, [LockdownSettings::class, 'normalize']);
        if ($plan === null) {
            return null;
        }
        $policy = get_option(RestorePointSettings::OPTION_NAME, []);
        $protected = (new RestorePointSettings(is_array($policy) ? $policy : []))->enabled();
        if ($protected && BackupStorageSettings::fromWordPress()->usesGoogle()) {
            return ['job_id' => RemoteSettingsSave::queueLockdownPolicy($plan['scope'], (int) get_current_user_id())];
        }
        $backup = $protected
            ? ScopedChangeBackup::prepare([], (int) get_current_user_id(), $plan['scope'], [], RestorePointManager::LOCKDOWN_POLICY)
            : null;
        return ['current' => $current, 'desired' => $proposed, 'plan' => $plan, 'backup' => $backup];
    }

    public static function apply(array $change): void
    {
        $backup = $change['backup'];
        ScopedChangeBackup::applyOption($change['plan'], $backup);
        $change['current']->rememberStoredState($change['desired']);
        if ($backup !== null) {
            ScopedChangeBackup::seal($backup['id']);
        }
    }
}
