<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Core\FileTypeSettings;
use ShieldX\Core\NotificationSettings;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\WafSettings;

defined('ABSPATH') || exit;

/** Apply and restore the option fields selected by one signed settings import. */
final class SettingsImportBackup
{
    public const OPTIONS = [
        WafSettings::OPTION_NAME, HardeningSettings::OPTION_NAME, LockdownSettings::OPTION_NAME, RateLimitSettings::OPTION_NAME,
        ScheduledScanSettings::OPTION_NAME, ScheduledBackupSettings::OPTION_NAME, ScheduledRestorePointSettings::OPTION_NAME,
        BackupStorageSettings::OPTION_NAME, LoginSecuritySettings::OPTION_NAME, HumanChallengeSettings::OPTION_NAME,
        RestorePointSettings::OPTION_NAME, FileTypeSettings::OPTION_NAME, NotificationSettings::OPTION_NAME,
    ];

    public static function apply(array $scopes, array $filePlan, HardeningSettings $settings, ?array $point, string $nonceAction, string $nonce, ?callable $beforeCommit = null): void
    {
        foreach ($scopes as $name => $scope) {
            ScopedOptionChange::planPrepared($name, $scope);
        }
        $result = ScopedChangeBackup::applyHardeningFiles($filePlan, $settings, $point, $nonceAction, $nonce);
        if (empty($result['ok'])) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The job error is escaped when shown to the administrator.
            throw new \RuntimeException(trim('The managed files for this change could not be updated. ' . (string) ($result['message'] ?? '')));
        }
        $id = $point['id'] ?? '';
        $write = static function () use ($scopes, $id, $beforeCommit): void {
            foreach ($scopes as $name => $scope) {
                if ($name === RateLimitSettings::OPTION_NAME) {
                    ScopedOptionChange::applyPreparedRate($scope, $id);
                } else {
                    ScopedOptionChange::apply(ScopedOptionChange::planPrepared($name, $scope));
                }
            }
            if ($beforeCommit !== null) {
                $beforeCommit();
            }
        };
        if ($scopes === []) {
            $write();
        } else {
            SetupDatabaseSnapshot::fromWordPress()->withLockedOptions(array_keys($scopes), $write);
        }
        if ($point !== null) {
            $journal = SetupScopeJournal::fromWordPress();
            foreach (array_keys($scopes) as $name) {
                $journal->complete($id, 'option.' . $name, ['written' => true]);
            }
            if (empty($point['defer_seal'])) {
                ScopedChangeBackup::seal($id);
            }
        }
    }

    public static function restore(array $scopes, string $id, bool $preflight = false): void
    {
        $restore = static function () use ($scopes, $id, $preflight): void {
            foreach ($scopes as $name => $scope) {
                ScopedOptionChange::restore($name, $scope, $preflight, $name === RateLimitSettings::OPTION_NAME ? $id : '');
            }
        };
        if ($preflight) {
            $restore();
        } else {
            SetupDatabaseSnapshot::fromWordPress()->withLockedOptions(array_keys($scopes), $restore);
        }
    }
}
