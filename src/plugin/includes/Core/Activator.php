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
    private const DEFERRED_TASKS_OPTION = 'shieldx_activation_deferred_tasks';

    public static function activate(): void
    {
        if (defined('SHIELDX_PLUGIN_DIR') && is_string(SHIELDX_PLUGIN_DIR)) {
            RuntimeCacheInvalidator::invalidateDirectory((string) SHIELDX_PLUGIN_DIR);
            RuntimeCacheInvalidator::clearPluginUpdateCache();
        }

        self::grantAdministratorCapability();
        if (get_option('shieldx_activated_at', null) === null) {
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

        if (empty(SetupModeManager::lastApplied()['applied_at'])) {
            add_option(self::SETUP_PENDING, 1, '', false);
        }
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        Uninstaller::rememberStorageSite();

        $installer = SchemaInstaller::fromWordPress();
        $installer->install();

        self::queueDeferredActivationTasks();
    }

    public static function renderSetupNotice(): void
    {
        if (current_user_can('manage_options') && get_option(self::SETUP_PENDING)) {
            echo '<div class="notice notice-warning"><p><a href="' . esc_url(admin_url('admin.php?page=shield-x-setup')) . '">'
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
