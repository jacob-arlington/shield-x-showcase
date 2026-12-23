<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Database\SetupLock;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_scandir,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup removes plugin-owned files and plugin-owned option prefixes only.

use ShieldX\Database\SchemaInstaller;
use ShieldX\Licensing\LicenseSettings;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledRestorePointSettings;
use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Scanner\ComponentProvenance;
use ShieldX\Maintenance\AdminChangeShadowScanner;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningEvidence;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\Lockdown;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\LoginSecurity;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\ReputationFeed;
use ShieldX\Security\UserProfiler;
use ShieldX\Security\WafSettings;
use ShieldX\Storage\FileStorage;

final class Uninstaller
{
    public const PURGE_DATA_OPTION = 'shieldx_purge_data_on_uninstall';
    private const NETWORK_PAGE_SIZE = 100;

    /** @var array<int,string> */
    private const PURGE_OPTION_NAMES = [
        self::PURGE_DATA_OPTION,
        'shieldx_schema_version',
        SchemaInstaller::RETRY_OPTION,
        'shieldx_activated_at',
        'shieldx_activation_deferred_tasks',
        'shieldx_disabled_addons',
        AddonRegistry::RECONCILED_SCHEDULE_MODULES_OPTION,
        'shieldx_audit_known_tables',
        'shieldx_maintenance_last_result',
        'shieldx_update_coordination',
        UpdateCoordinator::PLUGIN_BACKUP_OPTION,
        'shieldx_waf_rules_refreshed_at',
        'shieldx_waf_access_dismissed_events',
        'shieldx_hardening_htaccess_preflight',
        'shieldx_scheduler_settings',
        'shieldx_scheduler_setup_wizard_completed',
        'shieldx_scheduler_self_heal_bootstrap',
        'shieldx_updates_settings',
        'shieldx_updates_state',
        'shieldx_updates_recovery_refreshed_version',
        'shieldx_log_rotation_settings',
        'shieldx_log_rotation_last_result',
        'shieldx_log_rotation_last_file_scan',
        'shieldx_temp_cleanup_last_result',
        'shieldx_cleanup_sessions',
        'shieldx_cleanup_policy',
        'shieldx_cleanup_reports',
        'shieldx_cleanup_commit',
        'shieldx_vulnerability_scanner_settings',
        // Virtual-patch definitions are private feed data. Keep every legacy
        // and repository-scoped index key here because the private Threat
        // Intelligence add-on may not be loaded during the core uninstall
        // request.
        'shieldx_virtual_patch_repository',
        'shieldx_virtual_patch_feed_state',
        'shieldx_virtual_patch_catalog_state',
        'shieldx_virtual_patch_repository_index',
        'shieldx_virtual_patch_repo_migration',
        'shieldx_db_admin_baseline',
        'shieldx_scanner_ignored_paths',
        'shieldx_scanner_ignored_path_hashes',
        'shieldx_scanner_ignored_rules',
        'shieldx_scheduled_scan_progress_file',
        'shieldx_scheduled_scan_progress_database',
        'shieldx_scheduled_scan_progress_vulnerability',
        'shieldx_scheduled_scan_last_run_file',
        'shieldx_scheduled_scan_last_run_database',
        'shieldx_scheduled_scan_last_run_vulnerability',
        'shieldx_scheduled_scan_last_run_file_reported_at',
        'shieldx_scheduled_scan_last_run_database_reported_at',
        'shieldx_scheduled_scan_last_run_vulnerability_reported_at',
        ScheduledBackupSettings::LAST_RUN_OPTION . '_reported_at',
        ScheduledRestorePointSettings::LAST_RUN_OPTION . '_reported_at',
        'shieldx_scheduled_restore_point_progress',
        'shieldx_scheduled_backup_progress',
        'shieldx_scheduled_backup_transfers',
        'shieldx_scheduled_restore_point_transfers',
        'shieldx_file_type_settings',
        // The core uninstall request does not load the private extensions
        // bootstrap, so keep the AI Gateway's encrypted connection metadata
        // in the core purge allow-list as a defense in depth cleanup.
        'shieldx_ai_settings',
        // Cloudflare is a private extension, but its encrypted connection
        // metadata must not survive an explicit core-data purge.
        'shieldx_cloudflare_settings',
        'shieldx_pulse_settings',
        'shieldx_recovery_settings',
        WafSettings::OPTION_NAME,
        HumanChallengeSettings::OPTION_NAME,
        HardeningSettings::OPTION_NAME,
        HardeningEvidence::OPTION,
        FileStorage::EXPOSURE_OPTION,
        FileStorage::FALLBACK_NAMES_OPTION,
        FileStorage::FALLBACK_ID_OPTION,
        LockdownSettings::OPTION_NAME,
        RateLimitSettings::OPTION_NAME,
        ScheduledScanSettings::OPTION_NAME,
        ScheduledBackupSettings::OPTION_NAME,
        ScheduledBackupSettings::LAST_RUN_OPTION,
        ScheduledRestorePointSettings::OPTION_NAME,
        ScheduledRestorePointSettings::LAST_RUN_OPTION,
        BackupStorageSettings::OPTION_NAME,
        GoogleDriveSettings::OPTION_NAME,
        LoginSecuritySettings::OPTION_NAME,
        ComponentProvenance::OPTION_NAME,
        NotificationSettings::OPTION_NAME,
        NotificationManager::DIGEST_QUEUE_OPTION,
        NotificationDigestQueue::RESET_PENDING,
        NotificationMail::LAST_SUCCESS,
        NotificationMail::LAST_ERROR,
        LicenseSettings::OPTION_NAME,
        'shieldx_job_checksum_migrated',
        Activator::CORE_SCAN_SCHEDULES,
        Activator::SETUP_PENDING,
        SetupModeManager::OPTION_NAME,
        SetupModeJob::OPTION,
        SetupModeJob::LOCK,
        \ShieldX\Maintenance\SetupScopeRestore::OPTION,
        \ShieldX\Maintenance\SetupScopeRestore::RETRY_OPTION,
        \ShieldX\Maintenance\SetupScopeRestore::CLEANUP_OPTION,
        RestorePointSettings::OPTION_NAME,
        RestorePointManager::CLEANUP_ISSUE_OPTION,
        \ShieldX\Maintenance\ScheduledTransferQueue::DEFERRED_PARENTS,
        UserProfiler::OPTION_NAME,
        AdminChangeShadowScanner::LAST_OPTION,
        AdminChangeShadowScanner::RECENT_OPTION,
        \ShieldX\Maintenance\ShadowReviewHistory::OPTION,
        // Keep last: deleting other options can recreate this through the database-table cache invalidation hook.
        'shieldx_audit_database_tables_cache_version',
    ];

    /** @var array<int,string> */
    private const PURGE_USER_META_KEYS = [
        '_shieldx_profiler_generation',
        'shieldx_2fa_enrolment_pending',
        'shieldx_overview_disabled_cards',
        'shieldx_overview_disabled_cards_initialized',
        'shieldx_admin_review_flag',
    ];

    /** @var bool Whether another site of the network keeps its SHIELD-X data. */
    private static $networkKeepsData = false;

    /** @var array<string,bool> Storage folders of the sites that keep their data. */
    private static $keptStorage = [];

    public static function uninstall(): void
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            // Uninstall removes the Recovery vault and its lock. Until an
            // uninstall latch can outlive that deletion and drain every
            // writer, do not tear down the interlock or purge any data.
            $message = function_exists('esc_html__')
                ? esc_html__('SHIELD-X cannot safely uninstall while experimental targeted recovery is enabled. No settings, backups, or recovery layers were removed.', 'xerotact-shield-x-security')
                : 'SHIELD-X cannot safely uninstall while experimental targeted recovery is enabled. No settings, backups, or recovery layers were removed.';
            if (function_exists('wp_die')) {
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The message is a literal fallback or was escaped by esc_html__ above.
                wp_die($message);
            }
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The same message is already escaped or literal for the non-WordPress fallback.
            throw new \RuntimeException($message);
        }
        if (self::isNetworkUninstall() && self::canIterateNetworkSites()) {
            self::$networkKeepsData = false;
            self::$keptStorage = [];
            // Storage and account data can be shared. Learn first which sites want to keep theirs.
            self::forEachNetworkSite([self::class, 'rememberKeptData']);
            self::forEachNetworkSite(static function (): void {
                if (self::siteHasData()) {
                    self::uninstallCurrentSite();
                }
            });
            return;
        }

        self::uninstallCurrentSite();
    }

    public static function purgeDataOnUninstall(): bool
    {
        if (!function_exists('get_option')) {
            return false;
        }

        $stored = get_option(self::PURGE_DATA_OPTION, false);

        return $stored === true || $stored === '1' || $stored === 1 || $stored === 'yes';
    }

    public static function savePurgeDataOnUninstall(bool $purge): void
    {
        if (!function_exists('update_option')) {
            return;
        }

        update_option(self::PURGE_DATA_OPTION, $purge ? '1' : '0', false);
        if (function_exists('wp_set_option_autoload')) {
            wp_set_option_autoload(self::PURGE_DATA_OPTION, false);
        }
    }

    private static function rememberKeptData(): void
    {
        if (self::siteHasData(false) && !self::shouldPurgeData()) {
            self::$networkKeepsData = true;
            self::$keptStorage[FileStorage::fromWordPress()->baseDir()] = true;
        }
    }

    /** SHIELD-X was never used on a site without any of its options. The main site is always cleaned. */
    private static function siteHasData(bool $alwaysMain = true): bool
    {
        global $wpdb;
        if (($alwaysMain && function_exists('is_main_site') && is_main_site())
            || !is_object($wpdb) || !isset($wpdb->options) || !method_exists($wpdb, 'get_var') || !method_exists($wpdb, 'esc_like')) {
            return true;
        }
        $found = $wpdb->get_var($wpdb->prepare("SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT 1", $wpdb->esc_like('shieldx_') . '%'));

        return $found !== null || (string) ($wpdb->last_error ?? '') !== '';
    }

    private static function uninstallCurrentSite(): void
    {
        if (\ShieldX\Maintenance\RestorePointManager::isolatedRestoreActive()) {
            wp_die(esc_html__('Finish or roll back the active Recovery job before uninstalling SHIELD-X.', 'xerotact-shield-x-security'));
            return;
        }
        try {
            SetupModeJob::fromWordPress()->prepareDeactivation();
        } catch (\Throwable $error) {
            wp_die(esc_html__('SHIELD-X could not safely stop an active setup backup. Review its progress before uninstalling.', 'xerotact-shield-x-security'));
        }
        AddonRegistry::fromWordPress()->dispatchLifecycle('shieldx_addon_uninstalled');
        if (!Hardening::removeOwnedMarkers()) {
            wp_die(esc_html__('SHIELD-X could not remove its managed hardening rules. Check file permissions and retry uninstall.', 'xerotact-shield-x-security'));
        }
        wp_clear_scheduled_hook(HardeningEvidence::HOOK);
        self::teardownRecoveryLayers();
        wp_clear_scheduled_hook('shieldx_hourly_maintenance');
        wp_clear_scheduled_hook('shieldx_temp_cleanup');
        wp_clear_scheduled_hook('shieldx_cleanup_report_continue');
        wp_clear_scheduled_hook('shieldx_updates_refresh_recovery');
        wp_clear_scheduled_hook(SchedulerBridge::SELF_HEAL_ACTION);
        wp_clear_scheduled_hook(NotificationManager::DIGEST_CRON_HOOK);
        wp_clear_scheduled_hook(UserProfiler::CLEANUP_CRON_HOOK);
        ReputationFeed::clearScheduled();
        ScheduledScanRunner::clearScheduled();
        ScheduledBackupRunner::clearScheduled(true);
        ScheduledRestorePointRunner::clearScheduled(true);
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(SetupModeJob::HOOK);
            wp_clear_scheduled_hook(\ShieldX\Maintenance\SetupScopeRestore::HOOK);
            wp_clear_scheduled_hook(\ShieldX\Maintenance\SetupScopeRestore::CLEANUP_HOOK);
        }

        self::removeAdministratorCapability();

        $storage = FileStorage::fromWordPress();
        self::removeAiGatewayData($storage);
        Lockdown::fromWordPress()->revert(false, 'uninstall');
        self::removeSafetyMarkers($storage);

        if (!self::shouldPurgeData()) {
            return;
        }

        // Private scoped visitor tables do not use the WordPress prefix.
        // Preserve all data if a setup/restore may still be using them.
        $scopeLock = self::acquireScopedPurgeLock();
        if ($scopeLock === '') {
            \ShieldX\Support\ErrorLog::write('[SHIELD-X] Data purge deferred because the setup lock is unavailable.');
            return;
        }
        try {
            if (self::hasActiveScopedOperation()) {
                \ShieldX\Support\ErrorLog::write('[SHIELD-X] Data purge deferred because a setup or scoped restore requires review.');
                return;
            }
            try {
                \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->purgeOwnedEventStages();
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('[SHIELD-X] Data purge deferred because private setup stage ownership could not be verified.');
                return;
            }

            try {
                SchemaInstaller::fromWordPress()->uninstall();
            } catch (\Throwable $error) {
                // A failed DROP TABLE must not prevent the remaining uninstall cleanup.
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- This is a non-sensitive, last-resort diagnostic for a failed purge.
                \ShieldX\Support\ErrorLog::write('[SHIELD-X] Schema cleanup failed during uninstall; continuing with remaining cleanup.');
            }
            self::deleteKnownOptions();
            self::deleteKnownOptionPrefixes([
                'shieldx_db_signal_',
                'shieldx_private_name_',
                'shieldx_cap_spent_',
                'shieldx_scheduled_scan_lease_',
                'shieldx_manual_cli_restore_',
                'shieldx_permission_fix_job_',
                'shieldx_durable_job_',
                'shieldx_virtual_patch_repo_',
                'shieldx_targeted_option_',
                'shieldx_targeted_file_',
                'shieldx_package_capture_',
                'shieldx_package_zip_',
                'shieldx_native_update_upload_',
                'shieldx_native_package_point_',
                'shieldx_native_core_',
            ]);
            if (!self::$networkKeepsData) {
                self::deleteKnownUserMeta();
            }
            self::resetLoginSecurityState();
            self::deleteKnownTransients();

            if (!isset(self::$keptStorage[$storage->baseDir()])) {
                $storage->remove();
            }
            self::deleteKnownOptionPrefixes([FileStorage::FALLBACK_MARKER_PREFIX]);
        } finally {
            self::releaseScopedPurgeLock($scopeLock);
        }
    }

    private static function hasActiveScopedOperation(): bool
    {
        if (!function_exists('get_option')) {
            return true;
        }
        foreach ([SetupModeJob::OPTION, \ShieldX\Maintenance\SetupScopeRestore::OPTION] as $name) {
            $state = get_option($name, []);
            if (is_array($state) && in_array((string) ($state['status'] ?? ''), ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true)) {
                return true;
            }
        }
        $cleanup = get_option(\ShieldX\Maintenance\SetupScopeRestore::CLEANUP_OPTION, []);
        return !is_array($cleanup) || $cleanup !== [];
    }

    private static function acquireScopedPurgeLock(): string
    {
        global $wpdb;
        if (!isset($wpdb->options, $wpdb->dbname) || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'get_var')) {
            return '';
        }
        $name = SetupLock::name($wpdb);
        return SetupLock::acquire($wpdb, $name) === true ? $name : '';
    }

    private static function releaseScopedPurgeLock(string $name): void
    {
        global $wpdb;
        if ($name !== '' && isset($wpdb) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'get_var')) {
            SetupLock::release($wpdb, $name);
        }
    }

    private static function isNetworkUninstall(): bool
    {
        // WordPress deletes only inactive plugins, so the earlier activation is no longer visible here.
        return function_exists('is_multisite') && is_multisite();
    }

    private static function canIterateNetworkSites(): bool
    {
        return function_exists('get_sites')
            && function_exists('switch_to_blog')
            && function_exists('restore_current_blog');
    }

    /**
     * @param callable():void $callback
     */
    private static function forEachNetworkSite(callable $callback): void
    {
        $offset = 0;
        do {
            $siteIds = get_sites([
                'fields' => 'ids',
                'number' => self::NETWORK_PAGE_SIZE,
                'offset' => $offset,
                'orderby' => 'id',
                'order' => 'ASC',
            ]);
            if (!is_array($siteIds)) {
                if ($offset === 0) {
                    $callback();
                }
                return;
            }

            foreach ($siteIds as $siteId) {
                $siteId = (int) $siteId;
                if ($siteId <= 0) {
                    continue;
                }
                $limit = (int) ini_get('max_execution_time');
                if ($limit > 0 && function_exists('set_time_limit')) {
                    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A large network needs more than one request limit. Give each site its own, never a shorter one.
                    @set_time_limit(max(60, $limit));
                }

                switch_to_blog($siteId);
                try {
                    RequestCache::clear();
                    FileStorage::clearRuntimeCache();
                    $callback();
                } finally {
                    restore_current_blog();
                    RequestCache::clear();
                    FileStorage::clearRuntimeCache();
                }
            }
            $offset += self::NETWORK_PAGE_SIZE;
        } while (count($siteIds) === self::NETWORK_PAGE_SIZE);
    }

    private static function teardownRecoveryLayers(): void
    {
        // Addon lifecycle discovery normally loads Recovery before this point.
        // Keep a guarded direct teardown as a last-resort safety net: a missing
        // addon class must never make core uninstall fatal, but a loaded one
        // must not leave its MU bridge or auto_prepend_file configuration live.
        if (!class_exists('\\ShieldXRecovery\\RecoveryInstaller')) {
            return;
        }

        try {
            $result = \ShieldXRecovery\RecoveryInstaller::fromWordPress()->uninstall(true, true);
        } catch (\Throwable $error) {
            unset($error);
            // The lifecycle path has already been attempted; continue core
            // uninstall cleanup rather than turning one Recovery filesystem
            // failure into an incomplete WordPress uninstall.
        }
        if (!empty($result['busy']) || \ShieldX\Maintenance\RestorePointManager::isolatedRestoreActive()) {
            wp_die(esc_html__('Restore storage is in use. Finish or roll back the active Recovery job before retrying uninstall.', 'xerotact-shield-x-security'));
        }
    }

    private static function removeAdministratorCapability(): void
    {
        if (!defined('SHIELDX_MANAGE_CAPABILITY') || !function_exists('get_role')) {
            return;
        }

        $role = get_role('administrator');
        if (is_object($role) && method_exists($role, 'remove_cap')) {
            $role->remove_cap((string) SHIELDX_MANAGE_CAPABILITY);
        }
    }

    private static function removeSafetyMarkers(FileStorage $storage): void
    {
        if (!defined('SHIELDX_CONTENT_DIR')) {
            return;
        }

        $signedLockdownKillswitch = $storage->baseDir() . '/lockdown/disable.json';
        if (is_file($signedLockdownKillswitch)) {
            self::deleteFile($signedLockdownKillswitch);
        }

        $contentDir = rtrim((string) SHIELDX_CONTENT_DIR, '/\\');
        $lockdownKillswitch = $contentDir . '/.shieldx-lockdown-disable';
        if (is_file($lockdownKillswitch)) {
            self::deleteFile($lockdownKillswitch);
        }
    }

    /**
     * Remove the AI Gateway's confidential data even when the administrator
     * keeps ordinary SHIELD-X settings. WordPress loads only the core plugin
     * during its uninstall request, so the private extension cannot reliably
     * dispatch its own cleanup hook here.
     */
    private static function removeAiGatewayData(FileStorage $storage): void
    {
        delete_option('shieldx_ai_settings');
        if (function_exists('delete_transient')) {
            delete_transient('shieldx_ai_openrouter_models');
            delete_transient('shieldx_ai_openrouter_pending_snapshot');
            delete_transient('shieldx_ai_openrouter_usage');
        }

        self::removePath(rtrim($storage->baseDir(), '/\\') . '/addons/shieldx-ai');
    }

    private static function shouldPurgeData(): bool
    {
        $purge = defined('SHIELDX_PURGE_ON_UNINSTALL') && in_array(constant('SHIELDX_PURGE_ON_UNINSTALL'), [true, 1, '1', 'true'], true);

        if (!$purge) {
            $purge = self::purgeDataOnUninstall();
        }

        if (function_exists('apply_filters')) {
            $purge = (bool) apply_filters('shieldx_purge_data_on_uninstall', $purge);
        }

        return $purge;
    }

    private static function resetLoginSecurityState(): void
    {
        // Uninstall must leave no SHIELD-X login gate behind, so a reinstall or
        // removal cannot strand administrators behind old 2FA/recovery state.
        delete_option(LoginSecuritySettings::OPTION_NAME);

        // Accounts are shared by the network. A site that keeps its data still needs their 2FA setup.
        foreach (self::$networkKeepsData ? [] : LoginSecurity::userMetaKeys() as $metaKey) {
            delete_metadata('user', 0, $metaKey, '', true);
        }

        self::deleteLoginSecurityTransients();
    }

    private static function deleteLoginSecurityTransients(): void
    {
        global $wpdb;

        if (!is_object($wpdb) || !isset($wpdb->options)) {
            return;
        }

        $prefixes = [
            'shieldx_2fa_codes_',
            'shieldx_2fa_reset_',
            'shieldx_recovery_reveal_',
        ];

        foreach ($prefixes as $prefix) {
            $transientLike = method_exists($wpdb, 'esc_like')
                ? $wpdb->esc_like('_transient_' . $prefix) . '%'
                : '_transient_' . $prefix . '%';
            $timeoutLike = method_exists($wpdb, 'esc_like')
                ? $wpdb->esc_like('_transient_timeout_' . $prefix) . '%'
                : '_transient_timeout_' . $prefix . '%';

            // phpcs:ignore -- Uninstall intentionally removes only SHIELD-X-owned login/recovery transients by escaped option_name prefix.
            $wpdb->query($wpdb->prepare(
                "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
                $transientLike,
                $timeoutLike
            ));
        }
    }

    private static function deleteKnownOptions(): void
    {
        foreach (self::PURGE_OPTION_NAMES as $optionName) {
            delete_option($optionName);
        }
    }

    /**
     * @param array<int,string> $prefixes
     */
    private static function deleteKnownOptionPrefixes(array $prefixes): void
    {
        global $wpdb;

        if (!is_object($wpdb) || !isset($wpdb->options)) {
            return;
        }

        foreach ($prefixes as $prefix) {
            $like = method_exists($wpdb, 'esc_like')
                ? $wpdb->esc_like($prefix) . '%'
                : $prefix . '%';

            // phpcs:ignore -- Purge-data uninstall removes only SHIELD-X-owned option names by explicit escaped prefix.
            $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $like));
        }
    }

    private static function deleteKnownUserMeta(): void
    {
        foreach (self::PURGE_USER_META_KEYS as $metaKey) {
            delete_metadata('user', 0, $metaKey, '', true);
        }
    }

    private static function deleteKnownTransients(): void
    {
        global $wpdb;

        if (!is_object($wpdb) || !isset($wpdb->options)) {
            return;
        }

        $prefixes = [
            '_transient_shieldx_',
            '_transient_timeout_shieldx_',
        ];

        foreach ($prefixes as $prefix) {
            $like = method_exists($wpdb, 'esc_like')
                ? $wpdb->esc_like($prefix) . '%'
                : $prefix . '%';

            // phpcs:ignore -- Purge-data uninstall removes only SHIELD-X-owned transient option names by escaped prefix.
            $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $like));
        }
    }

    private static function removePath(string $path): void
    {
        if (!file_exists($path) && !is_link($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            self::deleteFile($path);
            return;
        }

        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            self::removePath($path . DIRECTORY_SEPARATOR . $item);
        }

        rmdir($path);
    }

    private static function deleteFile(string $path): bool
    {
        if (!is_file($path) && !is_link($path)) {
            return true;
        }

        return unlink($path);
    }
}
