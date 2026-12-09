<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\Lockdown;
use ShieldX\Security\LockdownSettings;

defined('ABSPATH') || exit;

/** Capture a new Lockdown's planned filesystem changes and setting fields. */
final class LockdownActivationBackup
{
    public static function inactiveState(): array
    {
        return ['present' => false, 'hmac' => '', 'manifest' => null];
    }

    public static function prepare(LockdownSettings $settings, array $desired, array $activation): array
    {
        if (BackupStorageSettings::fromWordPress()->usesGoogle()) {
            throw new \RuntimeException('The required remote Lockdown backup is unavailable.');
        }
        $plan = ScopedOptionChange::plan(LockdownSettings::OPTION_NAME, $settings->all(), $desired, [LockdownSettings::class, 'normalize']);
        $backup = ScopedChangeBackup::prepare([], (int) get_current_user_id(), $plan['scope'] ?? null, [], RestorePointManager::LOCKDOWN_ACTIVATION, $activation);
        return ['backup' => $backup, 'plan' => $plan];
    }

    public static function commit(Lockdown $lockdown, LockdownSettings $settings, array $desired, array $activation, array $prepared): void
    {
        $id = $prepared['backup']['id'];
        $state = $lockdown->captureSetupState(true);
        self::assertAppliedPlan($id, $activation, $state);
        if (!$lockdown->matchesActivationState($activation, true)) {
            throw new \RuntimeException('The protected Lockdown paths changed before the activation could be verified.');
        }
        SetupScopeJournal::fromWordPress()->completeLockdown($id, $state, $activation);
        if ($prepared['plan'] !== null) {
            ScopedChangeBackup::applyOption($prepared['plan'], $prepared['backup']);
            $settings->rememberStoredState($desired);
        }
        ScopedChangeBackup::seal($id);
    }

    public static function verifyComponent(SetupScopeJournal $journal, string $id, array $component): void
    {
        $status = $component['status'] ?? '';
        if ($status === 'unchanged') {
            return;
        }
        $lockdown = Lockdown::fromWordPress();
        $state = $lockdown->captureSetupState(true);
        if ($status === 'completed' && $state === ($component['intent'] ?? null)
            && $lockdown->matchesActivationState($state['manifest']['setup_restore'], true)) {
            return;
        }
        if ($status === 'pending' && $state === self::inactiveState()) {
            $journal->confirmUnchanged($id, 'lockdown', $state);
            return;
        }
        $plan = $component['intent']['plan'] ?? null;
        if ($status !== 'attempted' || !is_array($plan)) {
            throw new \RuntimeException('The Lockdown activation outcome needs review.');
        }
        if (empty($state['present']) && $lockdown->matchesActivationState($plan, false)) {
            $journal->reconcileAttempt($id, 'lockdown', $state);
            return;
        }
        self::assertAppliedPlan($id, $plan, $state);
        if (!$lockdown->matchesActivationState($plan, true)) {
            throw new \RuntimeException('The protected Lockdown paths changed after the interrupted activation.');
        }
        $journal->completeLockdown($id, $state, $plan);
    }

    private static function assertAppliedPlan(string $id, array $plan, array $state): void
    {
        $manifest = $state['manifest'] ?? null;
        $receipt = $manifest['setup_restore'] ?? [];
        $actualBlocks = (array) ($receipt['blocks'] ?? []);
        $actualModes = (array) ($receipt['permissions'] ?? []);
        if (empty($state['present']) || ($manifest['apply_state'] ?? '') !== 'applied' || ($manifest['activation_restore_id'] ?? '') !== $id
            || ($manifest['policy'] ?? null) !== $plan['policy']
            || $actualBlocks !== $plan['blocks'] || $actualModes !== $plan['permissions']) {
            throw new \RuntimeException('The Lockdown activation differs from its saved backup scope.');
        }
    }
}
