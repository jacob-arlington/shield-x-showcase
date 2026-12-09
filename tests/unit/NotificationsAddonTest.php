<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_NOTIFICATIONS_VERSION')) {
        define('SHIELDX_NOTIFICATIONS_VERSION', '1.1.2');
    }

    if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
        define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
    }

    if (!function_exists('sanitize_email')) {
        function sanitize_email($email): string
        {
            return filter_var(trim((string) $email), FILTER_SANITIZE_EMAIL) ?: '';
        }
    }

    if (!function_exists('is_email')) {
        function is_email($email): bool
        {
            return (bool) filter_var((string) $email, FILTER_VALIDATE_EMAIL);
        }
    }

    if (!function_exists('admin_url')) {
        function admin_url($path = ''): string
        {
            return 'wp-admin/' . ltrim((string) $path, '/');
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\NotificationSettings;
    use ShieldXNotifications\NotificationsPlugin;

    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-notifications/includes/NotificationsPlugin.php';

    final class NotificationsAddonTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_action_callbacks'] = [];
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_action_callbacks']);
        }

        public function testRegistersManifestAndModalHeaderAction(): void
        {
            $plugin = NotificationsPlugin::instance();
            $addons = $plugin->registerManifest([]);

            self::assertSame('shieldx-notifications', $addons[0]['id']);
            self::assertSame('SHIELD-X Notifications', $addons[0]['name']);
            self::assertSame('', $addons[0]['admin_page']);
            self::assertSame('mail', $addons[0]['icon']);

            $actions = $plugin->registerHeaderAction([], 'shield-x', ['shieldx-notifications' => $addons[0]]);

            self::assertSame('Notification settings', $actions[0]['label']);
            self::assertSame('shieldx-notification-settings-modal', $actions[0]['modal_id']);
            self::assertSame('mail', $actions[0]['icon']);
            self::assertSame(10, $actions[0]['priority']);
        }

        public function testModalRendersNotificationSettingsForm(): void
        {
            NotificationSettings::save([
                'enabled_events' => ['scanner.high_finding'],
                'recipients' => 'owner@example.test',
            ]);

            ob_start();
            NotificationsPlugin::instance()->renderModal('shield-x');
            $html = (string) ob_get_clean();

            self::assertStringContainsString('id="shieldx-notification-settings-modal"', $html);
            self::assertStringContainsString('name="action" value="shieldx_save_notification_settings"', $html);
            self::assertStringContainsString('owner@example.test', $html);
            self::assertStringContainsString('value="scanner.high_finding"', $html);
            self::assertStringContainsString('Accumulated report', $html);
            self::assertStringContainsString('name="notification_delivery_mode"', $html);
            self::assertStringContainsString('value="critical_only"', $html);
            self::assertStringContainsString('Send critical notifications only', $html);
            self::assertStringContainsString('value="digest"', $html);
            self::assertStringContainsString('value="digest_critical_immediate"', $html);
            self::assertStringContainsString('Accumulate, but send critical immediately', $html);
            self::assertStringContainsString('name="notification_digest_cadence"', $html);
            self::assertStringContainsString('name="notification_digest_custom_interval_minutes"', $html);
            self::assertStringContainsString('shieldx-notification-digest-custom', $html);
            self::assertStringContainsString('data-shieldx-notification-digest-custom hidden', $html);
        }

        public function testUninstallRemovesOnlyNotificationSettingsOption(): void
        {
            $GLOBALS['shieldx_test_options'][NotificationSettings::OPTION_NAME] = ['profile' => 'normal'];
            $GLOBALS['shieldx_test_options'][\ShieldX\Core\NotificationManager::DIGEST_QUEUE_OPTION] = ['items' => [['event_key' => 'login.lockout']]];
            $GLOBALS['shieldx_test_options']['shieldx_other_data'] = 'keep';

            NotificationsPlugin::instance()->uninstall(['id' => 'shieldx-notifications']);

            self::assertArrayNotHasKey(NotificationSettings::OPTION_NAME, $GLOBALS['shieldx_test_options']);
            self::assertArrayNotHasKey(\ShieldX\Core\NotificationManager::DIGEST_QUEUE_OPTION, $GLOBALS['shieldx_test_options']);
            self::assertSame('keep', $GLOBALS['shieldx_test_options']['shieldx_other_data']);
        }

        public function testBootLeavesDigestDeliveryToTheCoreNotificationManager(): void
        {
            $plugin = new NotificationsPlugin();
            $plugin->boot();

            $callbacks = $GLOBALS['shieldx_test_action_callbacks'][\ShieldX\Core\NotificationManager::DIGEST_CRON_HOOK] ?? [];
            self::assertSame([], $callbacks);
        }

    }
}
