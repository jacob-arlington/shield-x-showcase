<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\ScopedOptionChange;
use ShieldX\Maintenance\HardeningOptionChange;
use ShieldX\Maintenance\LockdownPolicyBackup;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\SettingsImportBackup;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\ExperimentalGuardedRateReadiness;
use ShieldX\Maintenance\TargetedOptionBackup;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Maintenance\ScheduledRestorePointSettings;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningChangePlanner;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\ExperimentalGuardedRateService;
use ShieldX\Security\WafSettings;

final class SettingsPortability
{
    public const EXPORT_VERSION = 1;
    private const IMPORT_NONCE_ACTION = 'shieldx_import_settings';
    private const EXPORT_SIGNATURE_ALGORITHM = 'hmac-sha256-site-v2';
    /** These modules write files, or control backups, that every site of a network shares. */
    public const SHARED_MODULES = ['hardening', 'lockdown', 'scheduled_backups', 'scheduled_restore_points', 'backup_storage', 'restore_policy'];
    private const RATE_FIELDS = [
        'request_rate_enabled', 'request_rate_mode', 'request_limit', 'request_window_seconds',
        'burst_limit', 'burst_window_seconds', 'limit_cart_refreshes_early', 'login_protection_enabled', 'login_failure_limit',
        'login_window_seconds', 'login_lockout_seconds', 'endpoint_profiles',
    ];

    /**
     * @return array<string,mixed>
     */
    public static function export(): array
    {
        $settings = [
            'waf' => WafSettings::fromWordPress()->all(),
            'hardening' => self::hardeningExport(HardeningSettings::fromWordPress()->all()),
            'lockdown' => self::lockdownExport(LockdownSettings::fromWordPress()->all()),
            'rate_limit' => RateLimitSettings::fromWordPress()->all(),
            'scheduled_scans' => self::scheduledScanExport(ScheduledScanSettings::fromWordPress()->all()),
            'scheduled_backups' => self::scheduledBackupExport(ScheduledBackupSettings::fromWordPress()->all()),
            'scheduled_restore_points' => self::scheduledRestorePointExport(ScheduledRestorePointSettings::fromWordPress()->all()),
            'backup_storage' => self::backupStorageExport(BackupStorageSettings::fromWordPress()->all()),
            'login_security' => self::loginSecurityExport(LoginSecuritySettings::fromWordPress()->all()),
            'human_challenge' => self::humanChallengeExport(HumanChallengeSettings::fromWordPress()),
            'restore_policy' => array_diff_key(RestorePointSettings::fromWordPress()->all(), ['allow_full_site_snapshots' => true, 'retention_drive' => true]),
            'file_types' => FileTypeSettings::fromWordPress()->all(),
            'notifications' => NotificationSettings::fromWordPress()->export(),
        ];

        $export = [
            'product' => 'SHIELD-X',
            'type' => 'settings_export',
            'export_version' => self::EXPORT_VERSION,
            'plugin_version' => defined('SHIELDX_VERSION') ? SHIELDX_VERSION : 'unknown',
            'created_at_utc' => gmdate('c'),
            'site_url' => function_exists('home_url') ? home_url('/') : '',
            'settings' => $settings,
        ];
        $export['signature'] = self::signatureFor($export);

        return $export;
    }

    /**
     * @return array{ok:bool,message:string,modules:array<int,string>,remote_restore_id?:string,rate_save_id?:string,targeted_status?:string,notice?:string}
     */
    public static function import(string $json, string $mode = 'merge', string $nonceAction = '', string $nonce = '', ?array $guardedDependencies = null): array
    {
        $nonceAction = trim($nonceAction);
        $nonce = trim($nonce);
        $capability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';

        if (!function_exists('current_user_can') || !current_user_can($capability)) {
            return [
                'ok' => false,
                'message' => 'Administrator permission is required to import SHIELD-X settings.',
                'modules' => [],
            ];
        }

        if (
            $nonceAction !== self::IMPORT_NONCE_ACTION
            || $nonce === ''
            || !function_exists('wp_verify_nonce')
            || wp_verify_nonce($nonce, self::IMPORT_NONCE_ACTION) === false
        ) {
            return [
                'ok' => false,
                'message' => 'A valid SHIELD-X settings import security token is required.',
                'modules' => [],
            ];
        }

        // Settings exports are authenticated and schema-validated below;
        // their size is bounded by available storage/memory rather than a
        // product-imposed 1 MiB ceiling.
        $decoded = \ShieldX\Support\Json::decodeArrayRaw($json, 0);

        if (!is_array($decoded)) {
            return [
                'ok' => false,
                'message' => 'Import file is not valid JSON.',
                'modules' => [],
            ];
        }

        if (!self::verifyExportSignature($decoded)) {
            return [
                'ok' => false,
                'message' => 'Import file signature could not be verified for this site.',
                'modules' => [],
            ];
        }

        $settings = isset($decoded['settings']) && is_array($decoded['settings'])
            ? $decoded['settings']
            : (is_array($decoded) ? $decoded : []);

        if (empty($settings)) {
            return [
                'ok' => false,
                'message' => 'Import file does not contain SHIELD-X settings.',
                'modules' => [],
            ];
        }

        // Every export holds the shared modules. A site administrator of a network imports the other ones.
        $skipped = [];
        if (\ShieldX\Maintenance\BackupScope::sharedFilesError() !== '') {
            $skipped = array_values(array_intersect(self::SHARED_MODULES, array_keys($settings)));
            $settings = array_diff_key($settings, array_flip($skipped));
            if ($settings === []) {
                return [
                    'ok' => false,
                    'message' => __('This file contains only Hardening, Lockdown or backup settings. On a WordPress network only a network administrator can import them. No settings were changed.', 'xerotact-shield-x-security'),
                    'modules' => [],
                ];
            }
        }

        if (!self::validModuleShapes($settings)) {
            return ['ok' => false, 'message' => 'A settings module has an invalid format. No settings were changed.', 'modules' => []];
        }
        $replace = $mode === 'replace';
        $modules = [];

        $guarded = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        $rateOnly = $skipped === [] && count($settings) === 1 && isset($settings['rate_limit']) && is_array($settings['rate_limit']);
        if ($guarded || ($rateOnly && defined('WPINC'))) {
            if (!$rateOnly) {
                return ['ok' => false, 'message' => 'Only a rate-limit-only settings import is supported by targeted backups. No settings were changed.', 'modules' => []];
            }
            $ready = $guardedDependencies['ready'] ?? [ExperimentalGuardedRateReadiness::class, 'ready'];
            $apply = $guardedDependencies['apply'] ?? [ExperimentalGuardedRateService::class, 'apply'];
            if ($guarded && (!is_callable($ready) || !is_callable($apply) || $ready() !== true)) {
                return ['ok' => false, 'message' => 'Rate-limit import is unavailable until targeted recovery is ready. No settings were changed.', 'modules' => []];
            }
            $rawPolicy = function_exists('get_option') ? get_option(RestorePointSettings::OPTION_NAME, []) : [];
            $policy = new RestorePointSettings(is_array($rawPolicy) ? $rawPolicy : []);
            try {
                $incoming = self::allowKeys($settings['rate_limit'], self::RATE_FIELDS);
                if (count($incoming) !== count($settings['rate_limit'])) {
                    throw new \RuntimeException('The rate-limit import contains unsupported fields.');
                }
                $stored = RateLimitOptionStore::read();
                $baseline = (new RateLimitSettings($stored['exists'] ? $stored['value'] : []))->all();
                $base = $replace ? [] : $baseline;
                $proposed = (new RateLimitSettings(array_replace_recursive($base, $incoming)))->all();
                if ($baseline === $proposed) {
                    return ['ok' => true, 'message' => 'Rate-limit settings already match the import.', 'modules' => ['rate_limit']];
                }
                if ($policy->enabled() && function_exists('is_multisite') && is_multisite()) {
                    return ['ok' => false, 'message' => 'Targeted settings backups are unavailable on multisite installations. No settings were changed.', 'modules' => []];
                }
                if ($policy->enabled() && BackupStorageSettings::fromWordPress()->usesGoogle()) {
                    if (!$guarded) {
                        $id = RemoteSettingsSave::queueRate($baseline, $proposed, (int) get_current_user_id());
                        return ['ok' => true, 'message' => 'The import is waiting for its Google Drive backup.', 'modules' => [], 'rate_save_id' => $id];
                    }
                    $remoteReady = $guardedDependencies['remote_ready'] ?? static function (): bool {
                        return defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') && SHIELDX_EXPERIMENTAL_TARGETED_DRIVE === true;
                    };
                    $prepareRemote = $guardedDependencies['prepare_remote'] ?? [ExperimentalGuardedRateService::class, 'prepareRemote'];
                    if (!is_callable($remoteReady) || $remoteReady() !== true || !is_callable($prepareRemote)) {
                        return ['ok' => false, 'message' => 'The required remote targeted backup is unavailable. No settings were changed.', 'modules' => []];
                    }
                    $pending = $prepareRemote($baseline, $proposed, (int) get_current_user_id(), 'pre_settings_import');
                    $id = is_array($pending) ? ($pending['restore_id'] ?? '') : '';
                    if (($pending['status'] ?? '') !== 'prepared' || !is_string($id)
                        || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
                        throw new \RuntimeException('The remote backup was not prepared.');
                    }
                    return ['ok' => true, 'message' => 'The import is waiting for its remote backup.', 'modules' => [], 'remote_restore_id' => $id];
                }
                if (!$guarded) {
                    if ($policy->enabled()) {
                        TargetedOptionBackup::forLocalWrite()->apply('pre_settings_import', RateLimitSettings::OPTION_NAME, $baseline, $proposed);
                    } else {
                        (new RateLimitSettings($baseline))->save($proposed);
                    }
                    return ['ok' => true, 'message' => 'Imported rate-limit settings.', 'modules' => ['rate_limit'],
                        'targeted_status' => $policy->enabled() ? 'prepared' : 'unprotected'];
                }
                $result = $apply($baseline, $proposed, $policy->enabled(), false, 'pre_settings_import');
                if (!is_array($result) || !in_array(($result['status'] ?? ''), ['sealed', 'committed', 'unchanged'], true)) {
                    throw new \RuntimeException('The guarded rate import did not complete.');
                }
                $message = ($result['status'] ?? '') === 'unchanged'
                    ? 'Rate-limit settings already match the import.'
                    : 'Imported settings for: rate_limit.';
                if (($result['status'] ?? '') === 'committed') {
                    $message .= ' Automatic restore points were disabled; no automatic backup was made.';
                }
                $response = ['ok' => true, 'message' => $message, 'modules' => ['rate_limit']];
                if (($result['status'] ?? '') === 'committed') {
                    $response['targeted_status'] = 'unprotected';
                }
                return $response;
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => 'The rate-limit import or its targeted backup could not be completed. No other modules were changed.', 'modules' => []];
            }
        }

        if (self::wouldDisableRequiredTwoFactor($settings) && !self::currentAdminHasTwoFactor()) {
            return [
                'ok' => false,
                'message' => 'This import lists no roles that require 2FA. Enroll your administrator account in 2FA before importing these settings, even if the role list is unchanged.',
                'modules' => [],
            ];
        }

        if (self::wouldEnableReservedAdminGate($settings)) {
            return [
                'ok' => false,
                'message' => 'Settings import cannot enable the admin gate with the reserved secretpath keyword.',
                'modules' => [],
            ];
        }

        if (self::wouldImportInvalidAdminGateKey($settings)) {
            return [
                'ok' => false,
                'message' => 'Settings import cannot save an invalid admin gate keyword.',
                'modules' => [],
            ];
        }
        $notice = trim(self::skippedModulesNotice($skipped) . ' ' . self::localStateNotice($settings));
        if (defined('WPINC')) {
            $result = self::importRuntimeSettings($settings, $replace, $nonceAction, $nonce);
            return $result['ok'] && $notice !== ''
                ? array_replace($result, ['message' => $result['message'] . ' ' . $notice, 'notice' => $notice])
                : $result;
        }

        $hardening = null;
        $lockdown = null;
        try {
            if (isset($settings['hardening']) && is_array($settings['hardening'])) {
                $hardening = self::prepareHardening($settings['hardening'], $replace);
            }
            if (isset($settings['lockdown']) && is_array($settings['lockdown'])) {
                $lockdown = self::prepareLockdown($settings['lockdown'], $replace);
            }
            if (isset($settings['waf']) && is_array($settings['waf'])) {
                $desired = self::wafImportSettings($settings['waf'], $replace ? [] : WafSettings::fromWordPress()->all());
                (new WafSettings($desired))->save($desired['disabled_rules'], $desired['plugin_whitelist'], $desired);
                $modules[] = 'waf';
            }

            if (isset($settings['hardening']) && is_array($settings['hardening'])) {
                if ($hardening !== null) {
                    self::saveHardening($hardening, $nonceAction, $nonce);
                }
                $modules[] = 'hardening';
            }

            if (isset($settings['lockdown']) && is_array($settings['lockdown'])) {
                if ($lockdown !== null) {
                    LockdownPolicyBackup::apply($lockdown);
                }
                $modules[] = 'lockdown';
            }

            if (isset($settings['rate_limit']) && is_array($settings['rate_limit'])) {
                self::saveRateLimit($settings['rate_limit'], $replace);
                $modules[] = 'rate_limit';
            }

            if (isset($settings['scheduled_scans']) && is_array($settings['scheduled_scans'])) {
                self::saveScheduledScans($settings['scheduled_scans'], $replace);
                $modules[] = 'scheduled_scans';
            }

            if (isset($settings['scheduled_backups']) && is_array($settings['scheduled_backups'])) {
                self::saveScheduledBackups($settings['scheduled_backups'], $replace);
                $modules[] = 'scheduled_backups';
            }

            if (isset($settings['scheduled_restore_points']) && is_array($settings['scheduled_restore_points'])) {
                self::saveScheduledRestorePoints($settings['scheduled_restore_points'], $replace);
                $modules[] = 'scheduled_restore_points';
            }

            if (isset($settings['backup_storage']) && is_array($settings['backup_storage'])) {
                self::saveBackupStorage($settings['backup_storage'], $replace);
                $modules[] = 'backup_storage';
            }

            if (isset($settings['login_security']) && is_array($settings['login_security'])) {
                self::saveLoginSecurity($settings['login_security'], $replace);
                $modules[] = 'login_security';
            }

            if (isset($settings['human_challenge']) && is_array($settings['human_challenge'])) {
                self::saveHumanChallenge($settings['human_challenge'], $replace);
                $modules[] = 'human_challenge';
            }

            if (isset($settings['restore_policy']) && is_array($settings['restore_policy'])) {
                self::saveRestorePolicy($settings['restore_policy'], $replace);
                $modules[] = 'restore_policy';
            }

            if (isset($settings['file_types']) && is_array($settings['file_types'])) {
                self::saveFileTypes($settings['file_types'], $replace);
                $modules[] = 'file_types';
            }

            if (isset($settings['notifications']) && is_array($settings['notifications'])) {
                self::saveNotifications($settings['notifications'], $replace);
                $modules[] = 'notifications';
            }

            if (empty($modules)) {
                return [
                    'ok' => false,
                    'message' => 'No supported settings modules were found in the import file.',
                    'modules' => [],
                ];
            }

            if ($modules !== ['waf']) {
                SchedulerBridge::refresh();
            }
            self::safeDoAction('shieldx_settings_imported', $modules);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X settings import failed: ' . $error->getMessage());

            return [
                'ok' => false,
                'message' => 'Settings import failed: ' . $error->getMessage(),
                'modules' => $modules,
            ];
        }

        $result = [
            'ok' => true,
            'message' => 'Imported settings for: ' . implode(', ', $modules) . '.' . self::snapshotConsentNotice($settings),
            'modules' => $modules,
        ];
        if ($hardening !== null && $hardening['backup'] === null) {
            $result['message'] .= ' The Hardening changes were imported without an automatic backup because restore points were disabled.';
            $result['targeted_status'] = 'hardening_files_unprotected';
        } elseif ($lockdown !== null && $lockdown['backup'] === null) {
            $result['message'] .= ' The Lockdown policy was imported without an automatic backup because restore points were disabled.';
            $result['targeted_status'] = 'lockdown_policy_unprotected';
        }
        if ($notice !== '') {
            $result['message'] .= ' ' . $notice;
            $result['notice'] = $notice;
        }
        return $result;
    }

    private static function snapshotConsentNotice(array $settings): string
    {
        return is_array($settings['restore_policy'] ?? null) && array_key_exists('allow_full_site_snapshots', $settings['restore_policy'])
            ? ' Full-site snapshot permission is site-specific. The local choice was preserved.'
            : '';
    }

    /**
     * Exports up to 2.7.12 always said the login gate was off, without its address.
     * Only a file with both a state and a usable address may change the gate.
     *
     * @param array<string,mixed> $hardening
     */
    private static function carriesAdminGate(array $hardening): bool
    {
        return array_key_exists('admin_gate_enabled', $hardening) && is_scalar($hardening['admin_gate_key'] ?? null)
            && HardeningSettings::isValidAdminGateKey((string) $hardening['admin_gate_key']);
    }

    /** @param array<int,string> $skipped */
    private static function skippedModulesNotice(array $skipped): string
    {
        if ($skipped === []) {
            return '';
        }
        $labels = [
            'hardening' => __('Hardening', 'xerotact-shield-x-security'),
            'lockdown' => __('Lockdown', 'xerotact-shield-x-security'),
            'scheduled_backups' => __('Database backup schedule', 'xerotact-shield-x-security'),
            'scheduled_restore_points' => __('Restore point schedule', 'xerotact-shield-x-security'),
            'backup_storage' => __('Backup storage', 'xerotact-shield-x-security'),
            'restore_policy' => __('Restore point settings', 'xerotact-shield-x-security'),
        ];

        return sprintf(
            /* translators: %s: comma-separated names of settings groups. */
            __('Not imported: %s. On a WordPress network only a network administrator can import these settings.', 'xerotact-shield-x-security'),
            implode(', ', array_intersect_key($labels, array_flip($skipped)))
        );
    }

    /** Name what the import left alone, so its success message does not promise more than it did. */
    private static function localStateNotice(array $settings): string
    {
        $notices = [];
        if (is_array($settings['hardening'] ?? null) && !self::carriesAdminGate($settings['hardening'])) {
            $notices[] = __('The Login Entry Gate is not part of the import. This site kept its own on/off state and login address.', 'xerotact-shield-x-security');
        }
        if (self::containsSiteTokens($settings)) {
            $notices[] = __('Recovery and external cron tokens in this file were ignored. The current recovery and cron links did not change.', 'xerotact-shield-x-security');
        }
        return implode(' ', $notices);
    }

    private static function containsSiteTokens(array $settings): bool
    {
        $modules = [$settings['login_security'] ?? null, $settings['scheduled_backups'] ?? null, $settings['scheduled_restore_points'] ?? null, $settings['scheduled_scans'] ?? null];
        $sections = is_array($modules[3]) ? ($modules[3]['sections'] ?? null) : null;
        foreach (array_merge($modules, is_array($sections) ? array_values($sections) : []) as $values) {
            foreach (['external_token', 'external_token_hash', 'emergency_recovery_token', 'emergency_recovery_token_hash'] as $key) {
                if (is_array($values) && !empty($values[$key])) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function validModuleShapes(array $settings): bool
    {
        foreach ($settings as $module => $incoming) {
            if (is_string($module) && !is_array($incoming)
                && (in_array($module, ['hardening', 'waf', 'lockdown', 'rate_limit'], true)
                    || self::importOptionDefinition($module) !== null)) {
                return false;
            }
        }
        return true;
    }

    private static function importRuntimeSettings(array $settings, bool $replace, string $nonceAction, string $nonce): array
    {
        if (!self::validModuleShapes($settings)) {
            return ['ok' => false, 'message' => 'A settings module has an invalid format. No settings were changed.', 'modules' => []];
        }
        $policy = RestorePointSettings::fromWordPress();
        $protect = $policy->enabled();
        $modules = [];
        $scopes = [];
        $files = ['files' => [], 'guards' => []];
        $hardening = null;
        $point = null;
        try {
            foreach ($settings as $module => $incoming) {
                if (!is_string($module) || !is_array($incoming)) {
                    continue;
                }
                if ($module === 'hardening') {
                    $change = self::prepareHardening($incoming, $replace, true);
                    $plan = $change['option'] ?? null;
                    $files = $change['files'] ?? $files;
                    $hardening = $change['settings'] ?? null;
                } elseif ($module === 'waf') {
                    $plan = self::planWaf($incoming, $replace);
                } elseif ($module === 'lockdown') {
                    $current = LockdownSettings::fromWordPress();
                    $desired = self::lockdownImportSettings($incoming, $replace, $current, true);
                    $plan = ScopedOptionChange::plan(LockdownSettings::OPTION_NAME, $current->all(), $desired, [LockdownSettings::class, 'normalize']);
                } elseif ($module === 'rate_limit') {
                    $current = RateLimitSettings::fromWordPress()->all();
                    $plan = ScopedOptionChange::planRate($current, array_replace_recursive($replace ? [] : $current, self::allowKeys($incoming, self::RATE_FIELDS)));
                } else {
                    $definition = self::importOptionDefinition($module);
                    if ($definition === null) {
                        continue;
                    }
                    $plan = self::planImportOption($definition, $incoming, $replace);
                }
                $modules[] = $module;
                if ($plan !== null) {
                    $scopes[$plan['name']] = $plan['scope'];
                }
            }
            if ($modules === []) {
                return ['ok' => false, 'message' => 'No supported settings modules were found in the import file.', 'modules' => []];
            }
            $consent = self::snapshotConsentNotice($settings);
            if ($scopes === [] && $files['files'] === []) {
                $message = $consent === '' ? 'Settings already match the import.' : 'Portable settings already match.' . $consent;
                return ['ok' => true, 'message' => $message . self::importScheduleNotice($modules), 'modules' => $modules];
            }
            $userId = (int) get_current_user_id();
            if ($protect && BackupStorageSettings::fromWordPress()->usesGoogle()) {
                $id = RemoteSettingsSave::queueImport($files, $scopes, $modules, $userId);
                return ['ok' => true, 'message' => 'The import is waiting for its Google Drive backup.' . $consent, 'modules' => [], 'rate_save_id' => $id];
            }
            if ($protect) {
                $point = ScopedChangeBackup::prepare($files['files'], $userId, null, [], RestorePointManager::SETTINGS_IMPORT, null, null, $scopes);
            }
            SettingsImportBackup::apply($scopes, $files, $hardening ?? HardeningSettings::fromWordPress(), $point, $nonceAction, $nonce);
            self::finishRuntimeImport($modules);
            if ($hardening !== null) {
                if ($hardening->adminGateEnabled()) {
                    Hardening::setAccessCookie($hardening);
                } else {
                    Hardening::clearAccessCookie();
                }
            }
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X settings import failed: ' . $error->getMessage());
            return ['ok' => false, 'message' => 'The settings import or its backup could not be completed. Review the current settings before retrying.', 'modules' => []];
        } finally {
            if ($point !== null) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the private restore-point use lock.
                fclose($point['lock']);
            }
        }
        $message = 'Imported settings for: ' . implode(', ', $modules) . '.' . $consent . self::importScheduleNotice($modules);
        return $protect
            ? ['ok' => true, 'message' => $message, 'modules' => $modules]
            : ['ok' => true, 'message' => $message . ' Automatic restore points were disabled.', 'modules' => $modules, 'targeted_status' => 'unprotected'];
    }

    public static function importScheduleNotice(array $modules, string $scanType = ''): string
    {
        if (!function_exists('wp_get_scheduled_event')) {
            return '';
        }
        $notices = [];
        $tasks = [];
        if (in_array('scheduled_backups', $modules, true)) {
            $settings = ScheduledBackupSettings::fromWordPress();
            $events = SchedulerBridge::recurringEvents(ScheduledBackupRunner::HOOK);
            if (count($events) > 1) {
                $notices[] = 'Database backups have multiple recurring WordPress timers.';
            }
            $tasks['Database backups'] = [$settings->enabled(), $settings->recurrence(), reset($events)];
        }
        if (in_array('scheduled_restore_points', $modules, true)) {
            $settings = ScheduledRestorePointSettings::fromWordPress();
            $events = SchedulerBridge::recurringEvents(ScheduledRestorePointRunner::HOOK);
            if (count($events) > 1) {
                $notices[] = 'Restore points have multiple recurring WordPress timers.';
            }
            $tasks['Restore points'] = [$settings->enabled(), $settings->recurrence(), reset($events)];
        }
        if (in_array('scheduled_scans', $modules, true)) {
            $settings = ScheduledScanSettings::fromWordPress();
            foreach (ScheduledScanSettings::types() as $type) {
                if ($scanType !== '' && $type !== $scanType) {
                    continue;
                }
                $events = ScheduledScanRunner::recurringEvents($type);
                $label = ucfirst($type) . ' scans';
                if (count($events) > 1) {
                    $notices[] = $label . ' have multiple recurring WordPress timers.';
                }
                $tasks[$label] = [$settings->enabled($type), $settings->recurrence($type), reset($events)];
            }
        }
        $intervals = ['hourly' => 3600, 'twicedaily' => 43200, 'daily' => 86400, 'weekly' => 604800];
        foreach ($tasks as $label => [$enabled, $recurrence, $event]) {
            $interval = $intervals[$recurrence] ?? 0;
            if (!$enabled) {
                if ($event) {
                    $notices[] = $label . ' still have a WordPress timer.';
                }
            } elseif (!$event || empty($event->schedule)) {
                $notices[] = $label . ' have no recurring WordPress timer.';
            } elseif (!self::validTimerInterval($event->interval ?? null)) {
                $notices[] = $label . ' have an invalid timer interval.';
            } elseif ($event->schedule !== $recurrence || !$interval || (int) $event->interval !== $interval) {
                $minutes = (int) ($event->interval ?? 0) / 60;
                $notices[] = $label . ' still run every ' . $minutes . ' minutes instead of ' . $recurrence . '.';
            } elseif ((int) ($event->timestamp ?? 0) < time() - 60 || (int) $event->timestamp > time() + $interval + 60) {
                $notices[] = $label . ' have a missing or delayed next run.';
            }
        }
        $message = $notices === [] ? '' : ' ' . implode(' ', $notices) . ' Review these tasks in Scheduler.';
        if (in_array('notifications', $modules, true)) {
            $settings = NotificationSettings::fromWordPress();
            $event = wp_get_scheduled_event(NotificationManager::DIGEST_CRON_HOOK);
            if (NotificationDigestQueue::resetPending()) {
                $message .= ' Pending email alerts could not be cleared. Review Notifications and database access.';
            }
            $recurrence = $settings->digestRecurrence();
            $interval = $recurrence === NotificationSettings::DIGEST_CUSTOM_RECURRENCE
                ? $settings->digestCustomIntervalMinutes() * 60 : ($intervals[$recurrence] ?? 0);
            $matches = $event && $event->schedule === $recurrence
                && $interval > 0 && self::validTimerInterval($event->interval ?? null) && (int) $event->interval === $interval
                && (int) ($event->timestamp ?? 0) > 0 && (int) $event->timestamp <= time() + $interval + 60;
            $timers = NotificationManager::digestTimerTimestamps();
            if ($settings->digestEnabled() ? (!$matches || count($timers) !== 1) : (bool) $timers) {
                $message .= ' The WordPress digest timer differs from the imported settings. Review Notifications and cron.';
            }
        }
        return $message;
    }

    private static function validTimerInterval($value): bool
    {
        return (is_int($value) || is_string($value)) && ctype_digit((string) $value)
            && (string) (int) $value === (string) $value && (int) $value > 0;
    }

    public static function finishRuntimeImport(array $modules): void
    {
        // A suspended add-on has no import listener. Its saved queue still belongs to Core.
        if (in_array('notifications', $modules, true)) {
            NotificationManager::fromWordPress()->reconcileDigestQueue();
        }
        if ($modules !== ['waf']) {
            SchedulerBridge::refresh();
        }
        self::safeDoAction('shieldx_settings_imported', $modules);
    }

    /** List the portable fields so runtime state and site-bound credentials stay out of the plan. */
    private static function importOptionDefinition(string $module): ?array
    {
        $notificationFields = ['profile', 'enabled_events', 'recipients', 'delivery_mode', 'digest_cadence', 'digest_custom_interval_minutes'];
        $scheduleFields = ['enabled', 'recurrence', 'email_reports_enabled', 'alert_on_warning', 'alert_on_failure', 'external_runner_enabled', 'recipients'];
        $scanFields = ['enabled', 'recurrence', 'scopes', 'max_files', 'email_reports_enabled', 'alert_on_issues', 'alert_on_failure', 'external_runner_enabled', 'recipients'];
        return [
            'scheduled_scans' => [ScheduledScanSettings::class, $scanFields, array_merge($scanFields, ['database_depth'])],
            'scheduled_backups' => [ScheduledBackupSettings::class, array_merge($scheduleFields, ['max_rows_per_table'])],
            'scheduled_restore_points' => [ScheduledRestorePointSettings::class, array_merge($scheduleFields, ['include_database'])],
            'backup_storage' => [BackupStorageSettings::class, ['mode']],
            'login_security' => [LoginSecuritySettings::class, [
                'enabled', 'two_factor_required_roles', 'session_policy_enabled', 'session_protected_roles', 'session_maximum_age',
                'session_idle_timeout', 'magic_login_enabled', 'recovery_email',
            ]],
            'human_challenge' => [HumanChallengeSettings::class, [
                'provider', 'endpoint_url', 'site_key', 'timeout_seconds', 'fail_behavior', 'login_enabled',
                'login_fullscreen_enabled', 'password_reset_enabled', 'waf_enabled',
            ]],
            'restore_policy' => [RestorePointSettings::class, [
                'enabled', 'include_database', 'max_files', 'max_bytes', 'retention_mode', 'retention_count', 'retention_days', 'default_paths',
            ]],
            'file_types' => [FileTypeSettings::class, [FileTypeSettings::CONTEXT_MALWARE, FileTypeSettings::CONTEXT_BACKUP]],
            'notifications' => [NotificationSettings::class, $notificationFields],
        ][$module] ?? null;
    }

    private static function validateChallenge(array &$values, array $base): void
    {
        self::validateSwitches($values, ['login_enabled', 'login_fullscreen_enabled', 'password_reset_enabled', 'waf_enabled']);
        $fields = ['provider', 'fail_behavior', 'endpoint_url', 'site_key'];
        foreach ($fields as $field) {
            if (array_key_exists($field, $values) && !is_string($values[$field])) {
                throw new \InvalidArgumentException('Invalid Human Challenge setting.');
            }
        }
        $normalized = HumanChallengeSettings::normalize(array_replace($base, $values));
        foreach ($fields as $field) {
            if (isset($values[$field]) && $normalized[$field] !== trim($values[$field])) {
                throw new \InvalidArgumentException('Invalid Human Challenge setting.');
            }
        }
    }

    private static function validateSwitches(array &$values, array $fields): void
    {
        foreach ($fields as $field) {
            if (!array_key_exists($field, $values)) {
                continue;
            }
            $value = $values[$field];
            if (!is_bool($value)) {
                $value = is_string($value) || is_int($value) ? trim((string) $value) : '';
                $value = $value === '' ? null : filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            }
            if ($value === null) {
                throw new \InvalidArgumentException('Invalid settings switch.');
            }
            $values[$field] = $value;
        }
    }

    private static function validateLoginSettings(array &$values): void
    {
        self::validateSwitches($values, ['enabled', 'session_policy_enabled', 'magic_login_enabled']);
        foreach (['two_factor_required_roles', 'session_protected_roles'] as $field) {
            if (array_key_exists($field, $values) && !LoginSecuritySettings::validRoleList($values[$field])) {
                throw new \InvalidArgumentException('Invalid login security role list.');
            }
        }
        if (!array_key_exists('recovery_email', $values) || $values['recovery_email'] === '') {
            return;
        }
        $email = $values['recovery_email'];
        if (!is_string($email) || LoginSecuritySettings::isAdminEmail($email) || !filter_var(trim($email), FILTER_VALIDATE_EMAIL)
            || (function_exists('sanitize_email') && sanitize_email(trim($email)) !== trim($email))) {
            throw new \InvalidArgumentException('Invalid recovery email address.');
        }
    }

    private static function validateDurations(array $values): void
    {
        foreach (['session_maximum_age' => [3600, 2592000], 'session_idle_timeout' => [900, 604800], 'timeout_seconds' => [2, 20]] as $field => [$min, $max]) {
            if (!array_key_exists($field, $values)) {
                continue;
            }
            $seconds = $values[$field];
            if ((!is_int($seconds) && !is_string($seconds)) || !ctype_digit((string) $seconds)
                || (int) $seconds < $min || (int) $seconds > $max) {
                throw new \InvalidArgumentException('Invalid timeout in seconds.');
            }
        }
    }

    private static function planImportOption(array $definition, array $incoming, bool $replace): ?array
    {
        [$class, $fields] = $definition;
        $name = $class::OPTION_NAME;
        $normalize = static function (array $raw) use ($class, $fields, $definition): array {
            if ($class === RestorePointSettings::class) {
                $raw += ['retention_mode' => 'unlimited'];
            }
            $values = $class === HumanChallengeSettings::class ? HumanChallengeSettings::normalize($raw) : (new $class($raw))->all();
            $portable = self::allowKeys($values, $fields);
            if (isset($definition[2])) {
                foreach ($values['sections'] as $type => $section) {
                    $portable['sections'][$type] = self::allowKeys($section, $definition[2]);
                }
            }
            return $portable;
        };
        $raw = get_option($name, []);
        $before = $normalize(is_array($raw) ? $raw : []);
        $base = $replace ? [] : $before;
        $update = self::allowKeys($incoming, $fields);
        if ($class === LoginSecuritySettings::class) {
            self::validateLoginSettings($update);
        }
        self::validateDurations($update);
        if ($class === HumanChallengeSettings::class) {
            self::validateChallenge($update, $base);
        }
        if ($class === BackupStorageSettings::class && array_key_exists('mode', $update)
            && (!is_string($update['mode']) || BackupStorageSettings::sanitizeMode($update['mode']) !== strtolower(trim($update['mode'])))) {
            throw new \InvalidArgumentException('Invalid backup destination.');
        }
        if ($class === FileTypeSettings::class && !FileTypeSettings::validSelections($update)) {
            throw new \InvalidArgumentException('Invalid file type selection.');
        }
        if ($class === NotificationSettings::class) {
            self::validateNotificationEvents($update, $base);
        }
        if (array_key_exists('recipients', $update)
            && !NotificationSettings::validRecipientList($update['recipients'], $class !== NotificationSettings::class)) {
            throw new \InvalidArgumentException('Invalid notification recipient list.');
        }
        if (($class === ScheduledBackupSettings::class || $class === ScheduledRestorePointSettings::class)
            && !$class::validUpdate($update)) {
            throw new \InvalidArgumentException('Invalid maintenance schedule.');
        }
        if (isset($definition[2])) {
            if (!array_key_exists('sections', $incoming)) {
                $incoming['sections'] = [ScheduledScanSettings::TYPE_FILE => $update];
            }
            if (!is_array($incoming['sections'])) {
                throw new \InvalidArgumentException('Invalid scan schedule.');
            }
            foreach ($incoming['sections'] as $type => $section) {
                if (!in_array($type, ScheduledScanSettings::types(), true) || !is_array($section)
                    || !ScheduledScanSettings::validSection($type, $section)) {
                    throw new \InvalidArgumentException('Invalid scan schedule.');
                }
                $update['sections'][$type] = self::allowKeys($section, $definition[2]);
            }
            foreach ((array) ($update['sections'] ?? []) as $type => $section) {
                if (array_key_exists('recipients', $section) && !NotificationSettings::validRecipientList($section['recipients'], true)) {
                    throw new \InvalidArgumentException('Invalid scan report recipient list.');
                }
                $base['sections'][$type] = array_replace((array) ($base['sections'][$type] ?? []), $section);
            }
            unset($update['sections']);
        }
        $merged = array_replace($base, $update);
        if ($class === RestorePointSettings::class && !RestorePointSettings::validPathTypes($update)) {
            throw new \InvalidArgumentException('Invalid restore point paths.');
        }
        if ($class === RestorePointSettings::class && $replace && !array_key_exists('retention_mode', $merged)
            && array_key_exists('retention_count', $merged)) {
            // Count-only replacement imports follow the direct policy writer, unlike legacy stored rows.
            $merged['retention_mode'] = 'count';
        }
        if ($class === RestorePointSettings::class && !RestorePointSettings::validSwitches($update)) {
            throw new \InvalidArgumentException('Invalid restore point switch.');
        }
        if ($class === RestorePointSettings::class && !RestorePointSettings::validRetention($merged)) {
            throw new \InvalidArgumentException('Invalid restore point retention policy.');
        }
        $desired = $normalize($merged);
        if ($class === RestorePointSettings::class && array_key_exists('default_paths', $update)
            && $update['default_paths'] !== [] && !$desired['default_paths']) {
            throw new \InvalidArgumentException('Invalid restore point paths.');
        }
        $required = [];
        if ($class === NotificationSettings::class && $before['profile'] !== $desired['profile']
            && !array_key_exists('enabled_events', (array) $raw)) {
            // A profile change alters inherited subscriptions even if the portable list did not change.
            $required['enabled_events'] = $desired['enabled_events'];
        }
        return ScopedOptionChange::plan($name, $before, $desired, $normalize, $required);
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function lockdownExport(array $settings): array
    {
        unset($settings['enabled'], $settings['applied_at'], $settings['last_action'], $settings['last_error'], $settings['last_coverage']);

        return $settings;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function scheduledScanExport(array $settings): array
    {
        $settings = self::withoutRuntimeKeys($settings, [
            'external_url',
            'last_run_at',
            'last_scan_id',
            'last_status',
            'last_issues_found',
            'last_error',
            'last_report_sent_at',
        ]);

        unset($settings['external_token'], $settings['external_token_hash']);

        if (isset($settings['sections']) && is_array($settings['sections'])) {
            foreach ($settings['sections'] as $type => $section) {
                if (!is_array($section)) {
                    unset($settings['sections'][$type]);
                    continue;
                }

                if ($type === ScheduledScanSettings::TYPE_FILE && !ScheduledScanSettings::validSection($type, ['scopes' => $section['scopes'] ?? null])) {
                    throw new \InvalidArgumentException('Invalid file scan scope. Review the scan schedule before exporting settings.');
                }
                $section = self::withoutRuntimeKeys($section, [
                    'external_url',
                    'next_run',
                    'next_run_timestamp',
                    'wp_schedule',
                    'locked',
                    'last_run_at',
                    'last_scan_id',
                    'last_status',
                    'last_issues_found',
                    'last_error',
                    'last_report_sent_at',
                ]);

                unset($section['external_token'], $section['external_token_hash']);

                $settings['sections'][$type] = $section;
            }
        }

        return $settings;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function scheduledBackupExport(array $settings): array
    {
        $settings = self::withoutRuntimeKeys($settings, [
            'external_url',
            'next_run',
            'next_run_timestamp',
            'wp_schedule',
            'locked',
            'last_run_at',
            'last_backup_id',
            'last_status',
            'last_error',
            'last_report_sent_at',
            'last_rows_exported',
            'last_tables',
            'last_size',
            'last_warning_count',
        ]);

        unset($settings['external_token'], $settings['external_token_hash']);

        return $settings;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function scheduledRestorePointExport(array $settings): array
    {
        $settings = self::withoutRuntimeKeys($settings, [
            'external_url',
            'next_run',
            'next_run_timestamp',
            'wp_schedule',
            'locked',
            'last_run_at',
            'last_restore_id',
            'last_status',
            'last_error',
            'last_report_sent_at',
            'last_files',
            'last_bytes_exported',
            'last_database_backup_id',
            'last_warning_count',
        ]);

        unset($settings['external_token'], $settings['external_token_hash']);

        return $settings;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function backupStorageExport(array $settings): array
    {
        return [
            'mode' => BackupStorageSettings::sanitizeMode((string) ($settings['mode'] ?? BackupStorageSettings::MODE_LOCAL)),
        ];
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function loginSecurityExport(array $settings): array
    {
        return self::allowKeys($settings, self::importOptionDefinition('login_security')[1]);
    }

    /**
     * @return array<string,mixed>
     */
    private static function humanChallengeExport(HumanChallengeSettings $settings): array
    {
        $export = $settings->all(false);
        unset($export['configured'], $export['secret_key_configured']);

        unset(
            $export['secret_key'],
            $export['secret_key_plain'],
            $export['last_test_status'],
            $export['last_tested_at']
        );

        return $export;
    }

    /**
     * @param array<string,mixed> $settings
     * @param array<int,string> $keys
     * @return array<string,mixed>
     */
    private static function withoutRuntimeKeys(array $settings, array $keys): array
    {
        foreach ($keys as $key) {
            unset($settings[$key]);
        }

        return $settings;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function hardeningExport(array $settings): array
    {
        // The login address is secret, and a gate without its address cannot be restored.
        return self::withoutRuntimeKeys($settings, ['admin_entry_url', 'admin_gate_key', 'admin_gate_enabled']);
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function planWaf(array $incoming, bool $replace): ?array
    {
        $before = WafSettings::fromWordPress()->all();
        $desired = self::wafImportSettings($incoming, $replace ? [] : $before);
        return ScopedOptionChange::plan(WafSettings::OPTION_NAME, $before, $desired, static function (array $raw): array {
            return (new WafSettings($raw))->all();
        });
    }

    private static function wafImportSettings(array $incoming, array $base): array
    {
        $incoming = self::allowKeys($incoming, [
            'mode',
            'temporary_rule_block_minutes',
            'max_body_inspection_bytes',
            'anomaly_threshold_enabled',
            'anomaly_challenge_threshold',
            'anomaly_block_threshold',
            'disabled_rules',
            'rule_actions',
            'plugin_whitelist',
            'ip_allowlist',
            'ip_blocklist',
            'hostname_blocklist',
            'hostname_resolution_enabled',
            'reputation_enabled',
            'reputation_feed_url',
            'reputation_allowlist',
            'country_blocklist',
            'user_agent_blocklist',
            'referrer_blocklist',
            'trusted_proxy_header',
            'trusted_proxy_cidrs',
            'temporary_blocks',
        ]);
        return (new WafSettings(array_replace($base, $incoming)))->all();
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function prepareHardening(array $incoming, bool $replace, bool $planOnly = false): ?array
    {
        $incoming = self::allowKeys($incoming, [
            'hide_wordpress_signature',
            'force_ssl_enabled',
            'disable_file_edit',
            'response_headers',
            'block_xmlrpc',
            'allow_jetpack_xmlrpc',
            'disable_pingbacks',
            'disable_admin_scripts_concatenation',
            'generic_login_errors',
            'block_user_enumeration',
            'block_author_scans',
            'bot_protection_enabled',
            'direct_core_access_protection',
            'sensitive_file_protection',
            'directory_browsing_protection',
            'data_php_execution_protection',
            'web_root_protection',
            'well_known_paths',
            'blocked_backup_folders',
            'admin_gate_enabled',
            'admin_gate_key',
            'admin_gate_strict_cookie',
        ]);
        if (isset($incoming['block_xmlrpc']) && !isset($incoming['allow_jetpack_xmlrpc'])) {
            // A legacy export with XML-RPC blocking enabled meant block all.
            $incoming['allow_jetpack_xmlrpc'] = false;
        }
        $current = HardeningSettings::fromWordPress();
        $base = $current->all();
        $gate = ['admin_gate_enabled' => true, 'admin_gate_key' => true];
        if (!self::carriesAdminGate($incoming)) {
            $incoming = array_diff_key($incoming, $gate);
        }
        if (!$replace && is_string($incoming['well_known_paths'] ?? null)) {
            // Keep the addresses that this site already allows.
            $incoming['well_known_paths'] .= "\n" . $current->wellKnownPaths();
        }
        if (!(function_exists('is_multisite') && is_multisite()) && !empty($incoming['web_root_protection']) && !$current->webRootProtection()) {
            // Keep every .well-known address this site already answers, as the Hardening page does.
            $paths = $incoming['well_known_paths'] ?? ($replace ? '' : $current->wellKnownPaths());
            $incoming['well_known_paths'] = (is_string($paths) ? $paths : '') . "\n" . \ShieldX\Security\WebRootRules::detectPaths();
        }
        $settings = new HardeningSettings(array_replace_recursive($replace ? array_intersect_key($base, $gate) : $base, $incoming));
        $proposed = $settings->all();
        if ($current->all() === $proposed) {
            return null;
        }

        $storedPolicy = get_option(RestorePointSettings::OPTION_NAME, []);
        $protect = (new RestorePointSettings(is_array($storedPolicy) ? $storedPolicy : []))->enabled();
        if (!$planOnly && $protect && BackupStorageSettings::fromWordPress()->usesGoogle()) {
            throw new \RuntimeException('The required remote backup for this Hardening import is unavailable.');
        }
        $changes = HardeningChangePlanner::fileChanges($current->all(), $proposed);
        $files = Hardening::planFileWrites($settings, $changes['file_edit'], $changes['web_rules'], '', '', '', $protect);
        $option = HardeningOptionChange::plan($current, $settings);
        if ($planOnly) {
            return ['settings' => $settings, 'files' => $files, 'option' => $option];
        }
        $backup = $protect ? ScopedChangeBackup::prepare($files['files'], (int) get_current_user_id(), $option['scope']) : null;
        return ['settings' => $settings, 'files' => $files, 'option' => $option, 'backup' => $backup];
    }

    private static function saveHardening(array $change, string $nonceAction, string $nonce): void
    {
        $settings = $change['settings'];
        $result = ScopedChangeBackup::applyHardening($change['files'], $settings, $change['option'], $change['backup'], $nonceAction, $nonce);
        if (empty($result['ok'])) {
            throw new \RuntimeException('The managed files for this Hardening import could not be updated. Review the files and their backup.');
        }

        if ($settings->adminGateEnabled()) {
            Hardening::setAccessCookie($settings);
        } else {
            Hardening::clearAccessCookie();
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function prepareLockdown(array $incoming, bool $replace): ?array
    {
        $current = LockdownSettings::fromWordPress();
        return LockdownPolicyBackup::prepare($current, self::lockdownImportSettings($incoming, $replace, $current));
    }

    private static function lockdownImportSettings(array $incoming, bool $replace, LockdownSettings $current, bool $keepRuntime = false): array
    {
        $incoming = self::allowKeys($incoming, ['policy']);
        $base = $replace ? [] : $current->all();
        // A supplied allowlist replaces the previous ordered list as one field.
        if (isset($incoming['policy']) && is_array($incoming['policy'])) {
            $base['policy'] = array_replace((array) ($base['policy'] ?? []), $incoming['policy']);
        }
        $all = LockdownSettings::normalize($base);
        if ($keepRuntime) {
            return array_replace($current->all(), ['policy' => $all['policy']]);
        }
        $all['enabled'] = false;
        $all['applied_at'] = '';
        $all['last_action'] = 'imported_policy';
        $all['last_error'] = '';
        $all['last_coverage'] = [];
        return $all;
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveRateLimit(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, self::RATE_FIELDS);
        $rateSettings = RateLimitSettings::fromWordPress();
        $base = $replace ? [] : $rateSettings->all();
        $rateSettings->save(array_merge($base, $incoming));
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveScheduledScans(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            'sections',
            'enabled',
            'recurrence',
            'scopes',
            'max_files',
            'email_reports_enabled',
            'alert_on_issues',
            'alert_on_failure',
            'external_runner_enabled',
            'recipients',
        ]);
        $current = ScheduledScanSettings::fromWordPress();
        $base = $replace ? self::scheduledScanExport((new ScheduledScanSettings())->all()) : [];
        unset($base['external_url'], $incoming['external_url']);
        if (!array_key_exists('sections', $incoming)) {
            $incoming = ['sections' => [ScheduledScanSettings::TYPE_FILE => $incoming]];
        }
        if (isset($incoming['sections']) && is_array($incoming['sections'])) {
            foreach ($incoming['sections'] as $type => $section) {
                if (is_array($section)) {
                    $incoming['sections'][$type] = self::allowKeys($section, [
                        'enabled',
                        'recurrence',
                        'scopes',
                        'max_files',
                        'database_depth',
                        'email_reports_enabled',
                        'alert_on_issues',
                        'alert_on_failure',
                        'external_runner_enabled',
                        'recipients',
                    ]);
                    unset(
                        $incoming['sections'][$type]['external_url'],
                        $incoming['sections'][$type]['next_run'],
                        $incoming['sections'][$type]['next_run_timestamp'],
                        $incoming['sections'][$type]['wp_schedule'],
                        $incoming['sections'][$type]['locked']
                    );
                }
            }
        }
        if (!$current->save(array_replace_recursive($base, $incoming))) {
            throw new \RuntimeException('The scan schedule could not be saved.');
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveScheduledBackups(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            'enabled',
            'recurrence',
            'max_rows_per_table',
            'email_reports_enabled',
            'alert_on_warning',
            'alert_on_failure',
            'external_runner_enabled',
            'recipients',
        ]);
        $current = ScheduledBackupSettings::fromWordPress();
        $base = $replace ? self::scheduledBackupExport((new ScheduledBackupSettings())->all()) : [];
        unset(
            $base['external_url'],
            $incoming['external_url'],
            $incoming['next_run'],
            $incoming['next_run_timestamp'],
            $incoming['wp_schedule'],
            $incoming['locked']
        );
        if (!$current->save(array_merge($base, $incoming))) {
            throw new \RuntimeException('The database backup schedule could not be saved.');
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveScheduledRestorePoints(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            'enabled',
            'recurrence',
            'include_database',
            'email_reports_enabled',
            'alert_on_warning',
            'alert_on_failure',
            'external_runner_enabled',
            'recipients',
        ]);
        $current = ScheduledRestorePointSettings::fromWordPress();
        $base = $replace ? self::scheduledRestorePointExport((new ScheduledRestorePointSettings())->all()) : [];
        unset(
            $base['external_url'],
            $incoming['external_url'],
            $incoming['next_run'],
            $incoming['next_run_timestamp'],
            $incoming['wp_schedule'],
            $incoming['locked'],
            $incoming['last_run_at'],
            $incoming['last_restore_id'],
            $incoming['last_status'],
            $incoming['last_error'],
            $incoming['last_report_sent_at'],
            $incoming['last_files'],
            $incoming['last_bytes_exported'],
            $incoming['last_database_backup_id'],
            $incoming['last_warning_count']
        );
        if (!$current->save(array_merge($base, $incoming))) {
            throw new \RuntimeException('The restore point schedule could not be saved.');
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveBackupStorage(array $incoming, bool $replace): void
    {
        unset($replace);
        $incoming = self::allowKeys($incoming, ['mode']);
        if (!(new BackupStorageSettings())->save($incoming)) {
            throw new \RuntimeException('The backup destination could not be saved.');
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveLoginSecurity(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            'enabled',
            'two_factor_required_roles',
            'session_policy_enabled',
            'session_protected_roles',
            'session_maximum_age',
            'session_idle_timeout',
            'magic_login_enabled',
            'recovery_email',
        ]);
        self::validateLoginSettings($incoming);
        self::validateDurations($incoming);
        $base = $replace ? [] : LoginSecuritySettings::fromWordPress()->all();
        (new LoginSecuritySettings())->save(array_merge($base, $incoming));
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveHumanChallenge(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            'provider',
            'endpoint_url',
            'site_key',
            'timeout_seconds',
            'fail_behavior',
            'login_enabled',
            'login_fullscreen_enabled',
            'password_reset_enabled',
            'waf_enabled',
        ]);
        self::validateDurations($incoming);
        $base = $replace ? [] : HumanChallengeSettings::fromWordPress()->all(true);
        if (isset($base['secret_key_plain'])) {
            $base['secret_key'] = (string) $base['secret_key_plain'];
        }
        unset($incoming['secret_key']);
        unset($base['configured'], $base['secret_key_configured'], $base['secret_key_plain']);
        self::validateChallenge($incoming, $base);
        if (!(new HumanChallengeSettings())->save(array_merge($base, $incoming))) {
            throw new \RuntimeException('Human Challenge settings could not be saved.');
        }
    }

    /**
     * @param array<string,mixed> $settings
     */
    private static function wouldDisableRequiredTwoFactor(array $settings): bool
    {
        if (!isset($settings['login_security']) || !is_array($settings['login_security'])) {
            return false;
        }

        if (!array_key_exists('two_factor_required_roles', $settings['login_security'])) {
            return false;
        }

        $roles = $settings['login_security']['two_factor_required_roles'];

        return !is_array($roles) || $roles === [];
    }

    /**
     * @param array<string,mixed> $settings
     */
    private static function wouldEnableReservedAdminGate(array $settings): bool
    {
        if (!isset($settings['hardening']) || !is_array($settings['hardening'])) {
            return false;
        }

        $hardening = $settings['hardening'];

        return array_key_exists('admin_gate_enabled', $hardening)
            && self::toBool($hardening['admin_gate_enabled'])
            && HardeningSettings::isReservedAdminGateKey((string) ($hardening['admin_gate_key'] ?? ''));
    }

    /**
     * @param array<string,mixed> $settings
     */
    private static function wouldImportInvalidAdminGateKey(array $settings): bool
    {
        if (!isset($settings['hardening']) || !is_array($settings['hardening'])) {
            return false;
        }

        $hardening = $settings['hardening'];

        return array_key_exists('admin_gate_key', $hardening)
            && !HardeningSettings::isValidAdminGateKey((string) $hardening['admin_gate_key']);
    }

    private static function currentAdminHasTwoFactor(): bool
    {
        if (!function_exists('get_current_user_id')) {
            return false;
        }

        $userId = (int) get_current_user_id();
        if ($userId <= 0) {
            return false;
        }

        return (new \ShieldX\Security\LoginSecurity(LoginSecuritySettings::fromWordPress()))->isTwoFactorEnabled($userId);
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveRestorePolicy(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            'enabled',
            'include_database',
            'max_files',
            'max_bytes',
            'retention_mode',
            'retention_count',
            'retention_days',
            'default_paths',
        ]);
        $current = RestorePointSettings::fromWordPress();
        $base = $replace ? ['allow_full_site_snapshots' => $current->allowFullSiteSnapshots(), 'retention_drive' => $current->retentionDrive()] : $current->all();
        if (!RestorePointManager::fromWordPress()->saveRetentionPolicy(array_merge($base, $incoming))) {
            throw new \RuntimeException('The restore point policy could not be saved. Check the current limit and retry when backups are idle.');
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveFileTypes(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, [
            FileTypeSettings::CONTEXT_MALWARE,
            FileTypeSettings::CONTEXT_BACKUP,
        ]);
        $base = $replace ? [] : FileTypeSettings::fromWordPress()->all();
        if (!(new FileTypeSettings())->save(array_merge($base, $incoming))) {
            throw new \RuntimeException('The file types could not be saved.');
        }
    }

    /**
     * @param array<string,mixed> $incoming
     */
    private static function saveNotifications(array $incoming, bool $replace): void
    {
        $incoming = self::allowKeys($incoming, self::importOptionDefinition('notifications')[1]);
        $base = $replace ? [] : NotificationSettings::fromWordPress()->all();
        self::validateNotificationEvents($incoming, $base);
        unset($incoming['last_saved_at'], $incoming['last_saved_by']);
        NotificationSettings::save(array_merge($base, $incoming));
    }

    private static function validateNotificationEvents(array $settings, array $base): void
    {
        if (array_key_exists('profile', $settings) && (!is_string($settings['profile'])
            || !isset(NotificationSettings::profiles()[$settings['profile']]))) {
            throw new \InvalidArgumentException('Invalid notification profile.');
        }
        if (array_key_exists('delivery_mode', $settings) && (!is_string($settings['delivery_mode'])
            || NotificationSettings::sanitizeDeliveryMode($settings['delivery_mode']) !== $settings['delivery_mode'])) {
            throw new \InvalidArgumentException('Invalid notification delivery mode.');
        }
        if (array_key_exists('digest_cadence', $settings) && (!is_string($settings['digest_cadence'])
            || NotificationSettings::sanitizeDigestCadence($settings['digest_cadence']) !== $settings['digest_cadence'])) {
            throw new \InvalidArgumentException('Invalid notification digest cadence.');
        }
        $merged = new NotificationSettings(array_replace($base, $settings));
        if ($merged->digestEnabled() && $merged->digestCadence() === NotificationSettings::DIGEST_EVERY
            && $merged->digestCustomIntervalMinutes() <= 0) {
            throw new \InvalidArgumentException('Invalid notification digest interval.');
        }
        if (!array_key_exists('enabled_events', $settings)) {
            return;
        }
        if (!is_array($settings['enabled_events'])) {
            throw new \InvalidArgumentException('Invalid notification event list.');
        }
        $catalog = NotificationSettings::eventCatalog();
        foreach ($settings['enabled_events'] as $event) {
            // The add-on that owns an event may be turned off on this site.
            if (!is_string($event) || (!isset($catalog[$event]) && !NotificationSettings::isAddonEventName($event))) {
                throw new \InvalidArgumentException('Unknown notification event.');
            }
        }
    }

    /**
     * @param array<string,mixed> $incoming
     * @param array<int,string>   $allowed
     * @return array<string,mixed>
     */
    private static function allowKeys(array $incoming, array $allowed): array
    {
        return array_intersect_key($incoming, array_fill_keys($allowed, true));
    }

    /**
     * @param array<string,mixed> $export
     * @return array{alg:string,value:string}
     */
    private static function signatureFor(array $export): array
    {
        unset($export['signature']);

        return [
            'alg' => self::EXPORT_SIGNATURE_ALGORITHM,
            'value' => hash_hmac('sha256', self::canonicalJson($export), self::signatureKey()),
        ];
    }

    /**
     * @param array<string,mixed> $decoded
     */
    private static function verifyExportSignature(array $decoded): bool
    {
        if (($decoded['product'] ?? '') !== 'SHIELD-X' || ($decoded['type'] ?? '') !== 'settings_export') {
            return false;
        }

        $signature = isset($decoded['signature']) && is_array($decoded['signature']) ? $decoded['signature'] : [];
        $algorithm = isset($signature['alg']) && is_scalar($signature['alg']) ? (string) $signature['alg'] : '';
        $value = isset($signature['value']) && is_scalar($signature['value']) ? (string) $signature['value'] : '';
        if ($algorithm !== self::EXPORT_SIGNATURE_ALGORITHM || $value === '') {
            return false;
        }

        $expected = self::signatureFor($decoded);

        return hash_equals($expected['value'], $value);
    }

    /**
     * @param mixed $value
     */
    private static function canonicalJson($value): string
    {
        $normalized = self::canonicalValue($value);
        $json = wp_json_encode($normalized, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? $json : '';
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private static function canonicalValue($value)
    {
        if (!is_array($value)) {
            return $value;
        }

        $isList = array_keys($value) === range(0, count($value) - 1);
        if (!$isList) {
            ksort($value);
        }

        foreach ($value as $key => $item) {
            $value[$key] = self::canonicalValue($item);
        }

        return $value;
    }

    private static function signatureKey(): string
    {
        $auth = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        $secure = function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
        $key = $auth . '|' . $secure;

        if (trim($key, '|') === '') {
            throw new \RuntimeException('WordPress salts are required to sign SHIELD-X settings exports.');
        }

        return hash('sha256', 'shieldx-settings-export-v2|' . $key . '|' . self::siteBinding(), true);
    }

    private static function siteBinding(): string
    {
        $siteUrl = function_exists('home_url') ? (string) home_url('/') : '';
        $siteUrl = strtolower(rtrim(trim($siteUrl), '/'));
        $blogId = function_exists('get_current_blog_id') ? max(0, (int) get_current_blog_id()) : 0;

        if ($siteUrl === '') {
            throw new \RuntimeException('The WordPress site URL is required to sign SHIELD-X settings exports.');
        }

        return $siteUrl . '|blog=' . (string) $blogId;
    }

    /**
     * @param mixed ...$args
     */
    private static function safeDoAction(string $hook, ...$args): void
    {
        if (!function_exists('do_action')) {
            return;
        }

        try {
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- Settings portability dispatches only SHIELD-X-prefixed lifecycle hooks through this helper.
            do_action($hook, ...$args);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X settings action %s failed: %s', $hook, $error->getMessage()));
        }
    }

    /**
     * @param mixed $value
     */
    private static function toBool($value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return in_array(strtolower((string) $value), ['1', 'true', 'yes', 'on'], true);
    }
}
