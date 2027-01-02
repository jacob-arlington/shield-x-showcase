<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Database\SetupLock;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_scandir,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup removes plugin-owned files and plugin-owned option prefixes only, and marks which site uses a plugin-owned private folder.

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

    /** Names the site whose add-on removed its code and secrets from the Recovery vault. Only its data is left. */
    public const RECOVERY_LEFT_FILE = '.left-by';
    private const RECOVERY_SITE_PREFIX = '.site-';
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
        'shieldx_updates_recovery_retry_pending',
        'shieldx_threat_intelligence_lock',
        'shieldx_threat_intelligence_progress',
        'shieldx_waf_rules_refreshed_at',
        'shieldx_waf_access_dismissed_events',
        'shieldx_hardening_htaccess_preflight',
        'shieldx_scheduler_settings',
        'shieldx_integrity_database',
        'shieldx_integrity_database_check',
        'shieldx_integrity_database_retired',
        'shieldx_integrity_point',
        'shieldx_integrity_point_check',
        'shieldx_integrity_point_retired',
        'shieldx_scheduler_setup_wizard_completed',
        'shieldx_scheduler_self_heal_bootstrap',
        'shieldx_updates_settings',
        'shieldx_updates_state',
        'shieldx_updates_recovery_refreshed_version',
        'shieldx_log_rotation_settings',
        'shieldx_scan_retention_pending',
        'shieldx_scan_leftover_pending',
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
        'shieldx_scanner_ignored_findings',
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
        \ShieldX\Maintenance\RecoveryStatusMemory::OPTION,
        WafSettings::OPTION_NAME,
        HumanChallengeSettings::OPTION_NAME,
        HardeningSettings::OPTION_NAME,
        HardeningEvidence::OPTION,
        FileStorage::EXPOSURE_OPTION,
        \ShieldX\Support\PrivateStoragePath::SERVED_ROOT_OPTION,
        FileStorage::FALLBACK_NAMES_OPTION,
        FileStorage::FALLBACK_ID_OPTION,
        FileStorage::LOCATION_OPTION,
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
        Activator::SITE_DEFAULTS,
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
        \ShieldX\Scanner\LocalScanner::SHADOW_GAP_OPTION,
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

    /** @var array<string,bool> Recovery vaults that the options of this site or network name. */
    private static $recoveryVaults = [];

    /** @var array<string,bool> Folders already reported as kept. */
    private static $reported = [];

    /** @var bool The Recovery add-on is damaged and the code that removes its layers was refused. */
    private static $recoveryCleanupRefused = false;

    public static function uninstall(): void
    {
        self::refuseDuringTargetedRecovery();
        try {
            self::uninstallSites();
        } finally {
            self::reportDamagedAddons();
            AddonRegistry::detachAddonCallbacks();
        }
    }

    /**
     * The extensions plugin is being deleted and Core stays. Remove what only the add-ons can remove.
     */
    public static function uninstallExtensions(): void
    {
        self::refuseDuringTargetedRecovery();
        if (\ShieldX\Maintenance\RestorePointManager::isolatedRestoreActive()) {
            wp_die(esc_html__('Finish or roll back the active Recovery job before uninstalling SHIELD-X.', 'xerotact-shield-x-security'));
            return;
        }
        try {
            self::$recoveryVaults = [];
            if (self::isNetworkUninstall() && self::canIterateNetworkSites()) {
                self::forEachNetworkSite([self::class, 'rememberRecoveryVault']);
            } else {
                self::rememberRecoveryVault();
            }
            AddonRegistry::fromWordPress()->loadForDeletion();
            self::removeMcpData();
            self::restoreVisitorCron();
            // Loading the Scheduler can plan its own timer again.
            wp_clear_scheduled_hook(SchedulerBridge::SELF_HEAL_ACTION);
            // Core and its data stay, so snapshots stay too. Deleting Core removes them when the owner chose to delete all data.
            self::teardownRecoveryLayers();
        } finally {
            self::reportDamagedAddons();
            AddonRegistry::detachAddonCallbacks();
        }
    }

    private static function refuseDuringTargetedRecovery(): void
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
    }

    private static function uninstallSites(): void
    {
        self::$recoveryVaults = [];
        if (self::isNetworkUninstall() && self::canIterateNetworkSites()) {
            self::$networkKeepsData = false;
            self::$keptStorage = [];
            // Storage and account data can be shared. Learn first which sites want to keep theirs.
            self::forEachNetworkSite(static function (): void {
                self::rememberKeptData();
                self::rememberRecoveryVault();
            });
            self::forEachNetworkSite(static function (): void {
                if (self::siteHasData()) {
                    self::uninstallCurrentSite();
                } else {
                    // Activation gives every site this capability, also a site without any data to keep.
                    self::removeAdministratorCapability();
                }
            });
            return;
        }

        self::rememberRecoveryVault();
        self::uninstallCurrentSite();
    }

    private static function rememberRecoveryVault(): void
    {
        $registered = function_exists('get_option') ? get_option('shieldx_recovery_settings', []) : [];
        $vault = is_array($registered) ? ($registered['vault_dir'] ?? '') : '';
        if (is_string($vault) && preg_match('~^(?:/|[a-z]:[/\\\\])~i', $vault) === 1 && strpos($vault, "\0") === false) {
            self::$recoveryVaults[$vault] = true;
        }
    }

    /**
     * Tell this site from a copy of it. A copy has the same options and can have the same address or, after folders
     * were renamed, the same path. It cannot also have the same folder on the disk and the same database tables.
     * An empty string means that this is not certain.
     */
    public static function siteIdentity(): string
    {
        global $wpdb;
        $root = realpath((string) ABSPATH);
        $folder = is_string($root) ? @fileinode($root) : false;
        if (!is_string($root) || !is_int($folder) || $folder === 0) {
            return '';
        }

        return hash('sha256', implode("\0", [
            $root,
            (string) $folder,
            defined('DB_HOST') ? (string) constant('DB_HOST') : '',
            defined('DB_NAME') ? (string) constant('DB_NAME') : '',
            (string) ($wpdb->base_prefix ?? $wpdb->prefix ?? ''),
        ]));
    }

    /** The add-on proved that only this site uses the vault, removed its code and secrets, and nobody used it since. */
    public static function leftRecoveryVaultIsOwn(string $vault, string $site, string $root = ABSPATH): bool
    {
        $marker = $vault . '/' . self::RECOVERY_LEFT_FILE;
        $state = $vault . '/state.json';
        if ($site === '' || is_link($vault) || is_link($marker) || is_link($state) || !is_file($marker) || !is_file($state)
            || !hash_equals($site, (string) @file_get_contents($marker))) {
            return false;
        }
        foreach (['config.json', 'secret.key', 'jobs/.active'] as $used) {
            if (file_exists($vault . '/' . $used) || is_link($vault . '/' . $used)) {
                return false;
            }
        }
        $state = \ShieldX\Support\Json::decodeArray((string) @file_get_contents($state));

        return is_array($state['sites'] ?? null) && array_keys($state['sites']) === [$site]
            && !self::otherSiteNearRecoveryVault($root, $vault, $site);
    }

    /**
     * The add-on keeps the record of sites, but it does not run without an active license, while the gateway and the
     * early firewall of a copied site still use the vault. Core therefore leaves a small file for every site, also
     * from the hourly event, because nobody may open the admin area of a copy.
     */
    public static function rememberRecoverySite(): void
    {
        self::rememberStorageSite();
        $registered = get_option('shieldx_recovery_settings', []);
        $vault = is_array($registered) && is_string($registered['vault_dir'] ?? null) ? rtrim($registered['vault_dir'], '/\\') : '';
        $site = $vault !== '' && strpos($vault, "\0") === false && @is_file($vault . '/state.json') && !is_link($vault) ? self::siteIdentity() : '';
        if ($site === '') {
            return;
        }
        self::recordSite($vault, $site);
    }

    /** A copied wp-config.php names the storage folder of the original. The records tell whether more sites use it. */
    public static function rememberStorageSite(): void
    {
        if (!defined('SHIELDX_STORAGE_DIR')) {
            return;
        }
        $storage = FileStorage::fromWordPress();
        $site = $storage->isManagedStorageRoot() && !is_link($storage->baseDir()) ? self::siteIdentity() : '';
        if ($site !== '') {
            self::recordSite($storage->baseDir(), $site);
        }
    }

    private static function recordSite(string $folder, string $site): void
    {
        $file = $folder . '/' . self::RECOVERY_SITE_PREFIX . $site;
        // A few names already prove that the folder is shared.
        if (!file_exists($file) && !is_link($file) && count((array) glob($folder . '/' . self::RECOVERY_SITE_PREFIX . '*')) < 10) {
            @touch($file);
            @chmod($file, 0600);
        }
    }

    /** True when another site can use this vault, or when that cannot be ruled out. */
    public static function otherSiteNearRecoveryVault(string $root, string $vault, string $site): bool
    {
        $files = @scandir($vault);
        foreach (is_array($files) ? $files : [self::RECOVERY_SITE_PREFIX] as $file) {
            if (strpos($file, self::RECOVERY_SITE_PREFIX) === 0 && $file !== self::RECOVERY_SITE_PREFIX . $site) {
                return true;
            }
        }
        if (is_array($files) && preg_match('~^shieldx-recovery-[a-f0-9]{16}$~D', basename($vault)) === 1) {
            // A site gets this folder for itself, just because there are other sites nearby.
            return false;
        }
        $root = realpath($root);
        $home = realpath(dirname($vault));
        if (!is_string($root) || !is_string($home)) {
            return true;
        }
        // Look in the WordPress folder and in every folder above it, up to the one that holds the vault.
        $folders = [$root, dirname($root), $home];
        if (strpos($root . DIRECTORY_SEPARATOR, rtrim($home, '/\\') . DIRECTORY_SEPARATOR) === 0) {
            for ($folder = $root; $folder !== $home && dirname($folder) !== $folder; $folder = dirname($folder)) {
                $folders[] = dirname($folder);
            }
        }
        foreach (array_unique($folders) as $folder) {
            if (self::hasOtherWordPress($folder, $root)) {
                return true;
            }
        }

        return self::hasDeeperWordPress([$home, $root], $root);
    }

    /**
     * Look three levels deep, for example at domains/example.com/public_html. True when there is too much to look at.
     *
     * @param array<int,string> $folders
     */
    private static function hasDeeperWordPress(array $folders, string $root): bool
    {
        $seen = [];
        $looked = 0;
        for ($level = 1; $level <= 3; ++$level) {
            $next = [];
            foreach ($folders as $folder) {
                $real = realpath($folder);
                if (!is_string($real) || isset($seen[$real])) {
                    continue;
                }
                $seen[$real] = true;
                // A folder that this account cannot read belongs to somebody else.
                foreach (array_diff((array) @scandir($real), ['.', '..', false]) as $entry) {
                    if (++$looked > 50000) {
                        return true;
                    }
                    $path = $real . DIRECTORY_SEPARATOR . $entry;
                    if (($real === $root && strpos($entry, 'wp-') === 0) || !@is_dir($path)) {
                        continue;
                    }
                    if ((@is_file($path . '/wp-includes/version.php') || @is_file($path . '/wp-settings.php')) && realpath($path) !== $root) {
                        return true;
                    }
                    $next[] = $path;
                }
            }
            $folders = $next;
        }

        return false;
    }

    /** Whether this folder is, or directly holds, a WordPress other than the given one. True when it cannot be read. */
    private static function hasOtherWordPress(string $folder, string $root): bool
    {
        $entries = @scandir($folder);
        if (!is_array($entries)) {
            return true;
        }
        foreach (array_diff($entries, ['..']) as $entry) {
            $path = $entry === '.' ? $folder : $folder . DIRECTORY_SEPARATOR . $entry;
            if ((@is_file($path . '/wp-includes/version.php') || @is_file($path . '/wp-settings.php')) && realpath($path) !== $root) {
                return true;
            }
        }

        return false;
    }

    /** The owner chose to delete all data. The placeholder stays, because PHP can still be told to load it. */
    private static function deleteLeftRecoveryVaults(): void
    {
        foreach (array_keys(self::$recoveryVaults) as $registered) {
            $real = realpath($registered);
            $vault = is_string($real) ? rtrim(str_replace('\\', '/', $real), '/') : '';
            $items = $vault !== '' && is_dir($vault) ? array_diff((array) scandir($vault), ['.', '..', 'early-waf.php']) : [];
            if ($items === []) {
                continue;
            }
            if (!self::leftRecoveryVaultIsOwn($vault, self::siteIdentity())) {
                self::reportKeptRecoveryVault($vault);
                continue;
            }
            foreach ($items as $item) {
                self::removePath($vault . '/' . $item);
            }
            if (!file_exists($vault . '/early-waf.php')) {
                @rmdir($vault);
            }
        }
    }

    private static function reportKeptRecoveryVault(string $vault): void
    {
        self::reportKept($vault, 'the Recovery folder %s completely, because it is not proven that only this site uses it. It can hold an active early firewall file, a secret key and snapshots. Delete it yourself only when no other site uses it and no PHP setting loads its early-waf.php.');
    }

    /**
     * A damaged add-on runs its cleanup with every file that still matches the signature. Where a file that the
     * cleanup needs was refused, the deletion still finishes. Say in one line each what stays on the site.
     */
    private static function reportDamagedAddons(): void
    {
        $reason = static function (string $id): string {
            $problem = AddonRegistry::packageProblem($id);
            $file = (string) ($problem['file'] ?? '');

            return str_replace('%', '%%', ($file !== '' ? 'its file ' . $file : 'the extension') . ' did not pass the signature check (' . (string) ($problem['error'] ?? '') . ')');
        };
        $notStarted = AddonRegistry::notStartedForDeletion();
        if (self::$recoveryCleanupRefused) {
            $content = rtrim(str_replace('\\', '/', defined('WP_CONTENT_DIR') ? (string) WP_CONTENT_DIR : ABSPATH . 'wp-content'), '/');
            $left = array_filter([$content . '/mu-plugins/shieldx-recovery-boot.php', $content . '/shieldx-recovery-gateway.php', $content . '/shieldx-recovery-gateway-own.php'], 'is_file');
            foreach (array_keys(self::$recoveryVaults) as $vault) {
                if (is_file($vault . '/secret.key') || is_dir($vault . '/bin')) {
                    $left[] = $vault;
                }
            }
            if ($left !== []) {
                self::reportKept(implode(', ', $left), 'the Recovery bridge, web gateway, secret key and command files, because ' . $reason('shieldx-recovery') . ' and the code that removes them could not be loaded: %s. They stay usable. Install the Recovery extension again and delete it once more, or delete them yourself.');
            }
        }
        // For Recovery the lines above and teardownRecoveryLayers() already say what stays.
        unset($notStarted['shieldx-recovery']);
        foreach (array_keys($notStarted) as $id) {
            $text = 'The extension ' . $id . ' could not be started for its own cleanup, because ' . str_replace('%%', '%', $reason((string) $id)) . '.';
            if ($id === 'shieldx-scheduler') {
                $text .= self::schedulerCronBlockLeft();
            }
            self::reportDeletion($text);
        }
    }

    private static function reportKept(string $path, string $text): void
    {
        if (isset(self::$reported[$path])) {
            return;
        }
        self::$reported[$path] = true;
        self::reportDeletion('Deletion kept ' . sprintf($text, $path));
    }

    /** What the Scheduler wrote outside the plugin folders and could not take back. */
    private static function schedulerCronBlockLeft(): string
    {
        $root = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $left = '';
        foreach ([$root . '/wp-config.php', dirname($root) . '/wp-config.php'] as $config) {
            if (!is_file($config)) {
                continue;
            }
            if (is_readable($config) && strpos((string) file_get_contents($config), '/* BEGIN SHIELD-X DISABLE_WP_CRON */') !== false) {
                $left = ' Its DISABLE_WP_CRON block is still in ' . $config . ', so visitors do not start scheduled tasks. Remove that block yourself.';
            }
            break;
        }

        return $left . ' If you set up its server cron, also remove the lines between "# BEGIN SHIELD-X Scheduler" and "# END SHIELD-X Scheduler" from the crontab.';
    }

    private static function reportDeletion(string $text): void
    {
        $message = '[SHIELD-X] ' . $text;
        \ShieldX\Support\ErrorLog::write($message);
        if (defined('WP_CLI') && constant('WP_CLI') && is_callable(['WP_CLI', 'warning'])) {
            \call_user_func(['WP_CLI', 'warning'], $message);
        }
    }

    /**
     * The default private folder lies beside the WordPress folder, so another WordPress there uses the same one, and
     * a copied wp-config.php can name the folder of the original. A folder with another name counts as this site's own
     * only when this site is the only one recorded in it and no other WordPress is near.
     */
    private static function storageMayBeShared(string $path): bool
    {
        $storage = realpath($path);
        $root = realpath((string) ABSPATH);
        if (!is_string($storage)) {
            return false;
        }
        if (!is_string($root)) {
            return true;
        }
        $inside = static function ($folder) use ($storage): bool {
            return is_string($folder) && strpos($storage . DIRECTORY_SEPARATOR, rtrim($folder, '/\\') . DIRECTORY_SEPARATOR) === 0;
        };
        if ($inside($root)) {
            return false;
        }
        if ($inside(defined('WP_CONTENT_DIR') ? realpath((string) WP_CONTENT_DIR) : false)) {
            // A separate content folder is this site's own, unless it is a link into another WordPress folder.
            for ($folder = $storage; dirname($folder) !== $folder; $folder = dirname($folder)) {
                if (@is_file($folder . '/wp-includes/version.php')) {
                    return true;
                }
            }
            return false;
        }
        $parent = dirname($root);

        if ($storage === rtrim($parent, '/\\') . DIRECTORY_SEPARATOR . 'shield-x-storage') {
            return self::hasOtherWordPress($parent, $root);
        }
        if (preg_match('~^shield-x-storage-[a-f0-9]{16}$~D', basename($storage)) === 1 && (new FileStorage($path))->isOwnSeparateFolder()) {
            // A site gets this folder for itself, just because there are other sites nearby.
            return false;
        }
        $site = self::siteIdentity();
        $record = $storage . '/' . self::RECOVERY_SITE_PREFIX . $site;

        return $site === '' || is_link($record) || !is_file($record) || self::otherSiteNearRecoveryVault($root, $storage, $site);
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
        AddonRegistry::fromWordPress()->stopForDeletion();
        self::restoreVisitorCron();
        if (!Hardening::removeOwnedMarkers()) {
            wp_die(esc_html__('SHIELD-X could not remove its managed hardening rules. Check file permissions and retry uninstall.', 'xerotact-shield-x-security'));
        }
        wp_clear_scheduled_hook(HardeningEvidence::HOOK);
        self::teardownRecoveryLayers();
        wp_clear_scheduled_hook('shieldx_hourly_maintenance');
        wp_clear_scheduled_hook('shieldx_verify_backup_step');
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
            wp_clear_scheduled_hook(\ShieldX\Maintenance\DriveFileCleanup::HOOK);
        }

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

            if (!self::$networkKeepsData) {
                // One Recovery vault serves the whole network.
                self::deleteLeftRecoveryVaults();
            }

            try {
                SchemaInstaller::fromWordPress()->uninstall();
            } catch (\Throwable $error) {
                // A failed DROP TABLE must not prevent the remaining uninstall cleanup.
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- This is a non-sensitive, last-resort diagnostic for a failed purge.
                \ShieldX\Support\ErrorLog::write('[SHIELD-X] Schema cleanup failed during uninstall; continuing with remaining cleanup.');
            }
            // Kept data also keeps the permission to use it.
            self::removeAdministratorCapability();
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

            if (!isset(self::$keptStorage[$storage->baseDir()]) && !self::storageMayBeShared($storage->baseDir())) {
                $storage->remove();
            } elseif (!isset(self::$keptStorage[$storage->baseDir()])) {
                self::reportKept($storage->baseDir(), 'the private storage folder %s, because it is not proven that only this site uses it. It can hold backups and logs. Delete it yourself only when no other site uses it.');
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

    /** Without the Scheduler add-on nobody could undo the DISABLE_WP_CRON block that SHIELD-X wrote. */
    private static function restoreVisitorCron(): void
    {
        if (!method_exists('\\ShieldXScheduler\\SchedulerPlugin', 'restoreVisitorCron')) {
            return;
        }
        try {
            \ShieldXScheduler\SchedulerPlugin::instance()->restoreVisitorCron();
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('[SHIELD-X] The Scheduler could not restore visitor cron during uninstall: ' . $error->getMessage());
        }
    }

    /** Remove the Recovery code and secrets that only this site uses. Snapshots and restore records stay here. */
    private static function teardownRecoveryLayers(): void
    {
        // Addon lifecycle discovery normally loads Recovery before this point.
        // Keep a guarded direct teardown as a last-resort safety net: a missing
        // addon class must never make core uninstall fatal, but a loaded one
        // must not leave its MU bridge or auto_prepend_file configuration live.
        // An older add-on has no uninstallForDeletion(). It would delete the early firewall file that PHP may still load.
        if (!class_exists('\\ShieldXRecovery\\RecoveryInstaller') || !method_exists('\\ShieldXRecovery\\RecoveryInstaller', 'uninstallForDeletion')) {
            // A refused file of a damaged add-on, not a site without Recovery: reportDamagedAddons() names what stays.
            self::$recoveryCleanupRefused = self::$recoveryCleanupRefused
                || (!class_exists('\\ShieldXRecovery\\RecoveryInstaller', false) && AddonRegistry::packageProblem('shieldx-recovery') !== []);

            return;
        }

        try {
            $result = \ShieldXRecovery\RecoveryInstaller::fromWordPress()->uninstallForDeletion(array_keys(self::$recoveryVaults));
        } catch (\Throwable $error) {
            // The lifecycle path has already been attempted; continue core
            // uninstall cleanup rather than turning one Recovery filesystem
            // failure into an incomplete WordPress uninstall.
            \ShieldX\Support\ErrorLog::write('[SHIELD-X] Recovery layers could not be removed during uninstall: ' . $error->getMessage());
            self::$recoveryCleanupRefused = self::$recoveryCleanupRefused || ($error instanceof \Error && AddonRegistry::packageProblem('shieldx-recovery') !== []);
            $result = [];
        }
        foreach ((array) ($result['kept'] ?? []) as $vault) {
            self::reportKeptRecoveryVault((string) $vault);
        }
        foreach ((array) ($result['kept_files'] ?? []) as $file) {
            self::reportKept((string) $file, 'the Recovery file %s, because its folder is a link that another site can use too. Delete it yourself only when no other site uses it.');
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
        if (is_file($signedLockdownKillswitch) && !self::storageMayBeShared($storage->baseDir())) {
            self::deleteFile($signedLockdownKillswitch);
        }

        $contentDir = rtrim((string) SHIELDX_CONTENT_DIR, '/\\');
        $lockdownKillswitch = $contentDir . '/.shieldx-lockdown-disable';
        if (is_file($lockdownKillswitch)) {
            self::deleteFile($lockdownKillswitch);
        }
    }

    /** Revoke credentials and transient MCP state even when the private add-on is absent. */
    public static function removeMcpData(): void
    {
        if (class_exists(\WP_Application_Passwords::class) && function_exists('get_users') && !is_multisite()) {
            $users = get_users([
                'fields' => 'ID',
                'count_total' => false,
                // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Runs once, when the plugin is removed.
                'meta_key' => '_application_passwords',
                'meta_compare' => 'EXISTS',
            ]);
            foreach ($users as $userId) {
                foreach (\WP_Application_Passwords::get_user_application_passwords((int) $userId) as $password) {
                    if (($password['app_id'] ?? '') === '9ec32169-22d9-458b-a8e1-24eda8c12971') {
                        \WP_Application_Passwords::delete_application_password((int) $userId, $password['uuid']);
                    }
                }
            }
        }
        if (function_exists('wp_unschedule_hook')) {
            foreach (['shieldx_ai_mcp_scan_batch', 'shieldx_ai_mcp_expire', 'shieldx_ai_mcp_end_lockdown', 'shieldx_ai_mcp_execute'] as $hook) {
                wp_unschedule_hook($hook);
            }
        }
        if (function_exists('delete_transient')) {
            delete_transient('shieldx_ai_mcp_lookups');
            delete_transient('shieldx_ai_mcp_failed_auth');
            delete_transient('shieldx_ai_mcp_health_snapshot');
            delete_transient('shieldx_ai_jetpack_refresh');
            delete_transient('shieldx_ai_health_archive_plugin_version');
            delete_transient('shieldx_ai_health_archive_theme_version');
            foreach (array_keys((array) get_option('shieldx_ai_mcp_requests', [])) as $key) {
                if (preg_match('/^[a-f0-9]{64}$/D', (string) $key)) {
                    delete_transient('shieldx_ai_mcp_undo_' . $key);
                    delete_transient('shieldx_ai_mcp_body_' . $key);
                }
            }
        }
        if (function_exists('delete_post_meta_by_key')) {
            delete_post_meta_by_key('_shieldx_mcp_agent');
        }
        // A lockdown that an assistant started has no one left to end it.
        $lease = get_option('shieldx_ai_mcp_lockdown_until');
        $lockdown = $lease ? LockdownSettings::fromWordPress() : null;
        if ($lockdown && $lockdown->enabled() && (!is_array($lease) || ($lease['applied'] ?? '') === $lockdown->all()['applied_at'])) {
            Lockdown::fromWordPress()->revert();
        }
        $options = ['shieldx_ai_mcp_agents', 'shieldx_ai_mcp_requests', 'shieldx_ai_mcp_scans', 'shieldx_ai_mcp_lockdown_until',
            'shieldx_ai_rest_diagnostic'];
        foreach (['loopback_requests', 'rest_availability', 'woocommerce_uploads_directory_protection'] as $test) {
            $options[] = 'shieldx_ai_health_allow_' . $test;
        }
        foreach (['rest_availability', 'dotorg_communication', 'php_version', 'neve_api_test', 'jetpack_test__wpcom_connection_test',
            'background_updates', 'php_extensions', 'http_requests', 'wp-consent-api'] as $test) {
            $options[] = 'shieldx_ai_health_fix_' . $test;
        }
        // The list of archived packages is the only record of which folder holds which plugin.
        if (!get_option('shieldx_ai_health_archived')) {
            $options[] = 'shieldx_ai_health_archived';
        }
        foreach ($options as $option) {
            delete_option($option);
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
        self::removeMcpData();
        delete_option('shieldx_ai_settings');
        if (function_exists('delete_transient')) {
            delete_transient('shieldx_ai_openrouter_models');
            delete_transient('shieldx_ai_openrouter_pending_snapshot');
            delete_transient('shieldx_ai_openrouter_usage');
        }

        $directory = rtrim($storage->baseDir(), '/\\') . '/addons/shieldx-ai';
        if (is_dir($directory) && !self::storageMayBeShared($storage->baseDir())) {
            self::removePath($directory);
        } elseif (is_dir($directory)) {
            self::reportKept($directory, 'the AI Gateway folder %s, because another WordPress site can use the same private storage. Delete it yourself only when no other site uses it.');
        }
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
