<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Database\SchemaInstaller;
use ShieldX\Security\LoginSecurity;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\RuntimeCacheInvalidator;

final class Activator
{
    public const CORE_SCAN_SCHEDULES = 'shieldx_core_scan_schedules';
    public const SETUP_PENDING = 'shieldx_setup_pending';
    /** Every site of a network starts with its own defaults. This marks a site that has them or that has older settings. */
    public const SITE_DEFAULTS = 'shieldx_site_defaults';
    private const DEFERRED_TASKS_OPTION = 'shieldx_activation_deferred_tasks';

    /** @param mixed $networkWide WordPress passes true for a whole network. */
    public static function activate($networkWide = false): void
    {
        if (defined('SHIELDX_PLUGIN_DIR') && is_string(SHIELDX_PLUGIN_DIR)) {
            RuntimeCacheInvalidator::invalidateDirectory((string) SHIELDX_PLUGIN_DIR);
            RuntimeCacheInvalidator::clearPluginUpdateCache();
        }

        self::grantAdministratorCapability();
        if (get_option('shieldx_activated_at', null) === null) {
            self::addDefaults();
        }
        self::addSetupReminder();
        add_option(self::SITE_DEFAULTS, 1, '', true);
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        Uninstaller::rememberStorageSite();

        $installer = SchemaInstaller::fromWordPress();
        $installer->install();

        self::queueDeferredActivationTasks();
        if ($networkWide && function_exists('is_multisite') && is_multisite()) {
            self::prepareNetworkSites();
        }
    }

    /** Nothing here replaces a saved setting. */
    private static function addDefaults(): void
    {
        $sections = array_fill_keys(\ShieldX\Scanner\ScheduledScanSettings::types(), ['enabled' => true, 'recurrence' => 'daily']);
        if (add_option(\ShieldX\Scanner\ScheduledScanSettings::OPTION_NAME, ['sections' => $sections], '', false)) {
            add_option(self::CORE_SCAN_SCHEDULES, 1, '', false);
            \ShieldX\Scanner\ScheduledScanRunner::ensureScheduled(new \ShieldX\Scanner\ScheduledScanSettings(['sections' => $sections]));
        }
        add_option(\ShieldX\Security\HardeningSettings::OPTION_NAME, [
            'disable_pingbacks' => true,
            'block_author_scans' => true,
            'block_user_enumeration' => true,
            'generic_login_errors' => true,
        ], '', false);
    }

    private static function addSetupReminder(): void
    {
        if (empty(SetupModeManager::lastApplied()['applied_at'])) {
            add_option(self::SETUP_PENDING, 1, '', false);
        }
    }

    /** The first request to a site of a network, also after an update from a version that prepared only the main site. */
    public static function prepareNetworkSite(): void
    {
        if (function_exists('is_multisite') && is_multisite() && get_option(self::SITE_DEFAULTS, false) === false
            && !(function_exists('wp_installing') && wp_installing()) && self::isNetworkActive()) {
            self::prepareCurrentSite();
        }
    }

    private static function prepareCurrentSite(): void
    {
        if (get_option(self::SITE_DEFAULTS, false) !== false) {
            return;
        }
        // activate() already prepared the main site. A site that somebody set up earlier stays as it is.
        if (!is_main_site() && !self::hasSettings()) {
            // Only the automatic value can be there, with every scan off.
            delete_option(\ShieldX\Scanner\ScheduledScanSettings::OPTION_NAME);
            RequestCache::clear();
            self::addDefaults();
            self::addSetupReminder();
        }
        self::grantAdministratorCapability();
        // The last step, so that an interrupted request is repeated.
        add_option(self::SITE_DEFAULTS, 1, '', true);
    }

    /** @param mixed $site The new WP_Site. */
    public static function prepareNewNetworkSite($site): void
    {
        $id = is_object($site) ? (int) ($site->blog_id ?? $site->id ?? 0) : 0;
        if ($id > 0 && self::isNetworkActive()) {
            self::forNetworkSite($id);
        }
    }

    /** WordPress lists the plugin as active only after activation. A large network would exceed the time limit. Every other site gets its defaults with its first request. */
    private static function prepareNetworkSites(): void
    {
        $stop = microtime(true) + 10;
        foreach ((array) get_sites(['fields' => 'ids', 'number' => 100, 'orderby' => 'id', 'order' => 'ASC']) as $id) {
            if (microtime(true) > $stop) {
                return;
            }
            self::forNetworkSite((int) $id);
        }
    }

    private static function forNetworkSite(int $id): void
    {
        switch_to_blog($id);
        try {
            RequestCache::clear();
            self::prepareCurrentSite();
        } catch (\Throwable $error) {
            // The first request to that site tries again.
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not prepare a site of the network: ' . $error->getMessage());
        } finally {
            restore_current_blog();
            RequestCache::clear();
        }
    }

    private static function isNetworkActive(): bool
    {
        $active = function_exists('get_site_option') ? get_site_option('active_sitewide_plugins', []) : [];

        return is_array($active) && defined('SHIELDX_PLUGIN_BASENAME') && isset($active[SHIELDX_PLUGIN_BASENAME]);
    }

    /** True when somebody already chose settings on this site, so that an update must not change it. */
    private static function hasSettings(): bool
    {
        foreach ([
            \ShieldX\Security\HardeningSettings::OPTION_NAME,
            \ShieldX\Security\WafSettings::OPTION_NAME,
            \ShieldX\Security\LockdownSettings::OPTION_NAME,
            \ShieldX\Security\RateLimitSettings::OPTION_NAME,
            \ShieldX\Security\HumanChallengeSettings::OPTION_NAME,
            \ShieldX\Maintenance\RestorePointSettings::OPTION_NAME,
            \ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME,
            NotificationSettings::OPTION_NAME,
            SetupModeManager::OPTION_NAME,
            SetupModeJob::OPTION,
        ] as $option) {
            if (get_option($option, null) !== null) {
                return true;
            }
        }

        // These save their automatic values as soon as somebody opens a page. Only other values are a choice.
        // Every site gets random addresses for external runs, which are off at first.
        $withoutTokens = static function (array $settings) use (&$withoutTokens): array {
            return array_map(static function ($value) use (&$withoutTokens) {
                return is_array($value) ? $withoutTokens($value) : $value;
            }, array_diff_key($settings, ['external_token' => 1, 'external_token_hash' => 1]));
        };
        foreach ([
            \ShieldX\Security\LoginSecuritySettings::class,
            \ShieldX\Scanner\ScheduledScanSettings::class,
            \ShieldX\Maintenance\ScheduledBackupSettings::class,
            \ShieldX\Maintenance\ScheduledRestorePointSettings::class,
        ] as $class) {
            $stored = get_option($class::OPTION_NAME, null);
            if ($stored !== null && (!is_array($stored) || $withoutTokens((new $class($stored))->all()) != $withoutTokens((new $class())->all()))) {
                return true;
            }
        }

        return false;
    }

    public static function renderSetupNotice(): void
    {
        if (current_user_can('manage_options') && get_option(self::SETUP_PENDING)) {
            echo '<div class="notice notice-warning is-dismissible shieldx-setup-reminder"><p><a href="' . esc_url(admin_url('admin.php?page=shield-x-setup')) . '">'
                . esc_html__('Choose a SHIELD-X setup profile to finish configuring protection.', 'xerotact-shield-x-security') . '</a></p></div>';
        }
    }

    public static function runDeferredActivationTasks(): void
    {
        if (!function_exists('get_option') || (string) get_option(self::DEFERRED_TASKS_OPTION, '') !== '1') {
            return;
        }

        if (function_exists('delete_option')) {
            delete_option(self::DEFERRED_TASKS_OPTION);
        }

        AddonRegistry::fromWordPress()->dispatchLifecycle('shieldx_addon_activated');
        SchedulerBridge::refresh();
        self::scheduleCoreFallbacks();
        \ShieldX\Maintenance\ScheduledBackupRunner::retryContinuation();
        \ShieldX\Maintenance\ScheduledRestorePointRunner::retryContinuation();

        LoginSecurity::sendActivationRecoveryEmail();
    }

    private static function queueDeferredActivationTasks(): void
    {
        if (function_exists('update_option')) {
            update_option(self::DEFERRED_TASKS_OPTION, '1', false);
        }
    }

    public static function scheduleCoreFallbacks(bool $force = false): void
    {
        if ((!$force && SchedulerBridge::active()) || !function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event')) {
            return;
        }

        if (!wp_next_scheduled('shieldx_hourly_maintenance')) {
            wp_schedule_event(time() + 300, 'hourly', 'shieldx_hourly_maintenance');
        }

        if (!wp_next_scheduled('shieldx_temp_cleanup')) {
            wp_schedule_event(time() + 900, 'daily', 'shieldx_temp_cleanup');
        }
    }

    public static function grantAdministratorCapability(): void
    {
        if (!defined('SHIELDX_MANAGE_CAPABILITY') || !function_exists('get_role')) {
            return;
        }

        $role = get_role('administrator');
        if (is_object($role) && method_exists($role, 'add_cap')) {
            $role->add_cap((string) SHIELDX_MANAGE_CAPABILITY);
        }
    }

}
