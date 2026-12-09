<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_VERSION')) {
        define('SHIELDX_VERSION', '1.0.4');
    }

    if (!defined('SHIELDX_ADDON_API_VERSION')) {
        define('SHIELDX_ADDON_API_VERSION', 1);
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

    if (!function_exists('wp_mail')) {
        function wp_mail($to, $subject, $message, $headers = '', $attachments = []): bool
        {
            unset($attachments);

            $GLOBALS['shieldx_test_mail'][] = [
                'to' => $to,
                'subject' => $subject,
                'message' => $message,
                'headers' => $headers,
            ];

            return true;
        }
    }

    if (!function_exists('get_bloginfo')) {
        function get_bloginfo($show = '', $filter = 'raw'): string
        {
            unset($show, $filter);

            return 'WordPress Security Plugins | SHIELD-X by XEROTACT';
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
    use ShieldX\Core\AddonRegistry;
    use ShieldX\Core\NotificationManager;
    use ShieldX\Core\NotificationSettings;
    use ShieldX\Core\RequestCache;
    use ShieldX\Licensing\LicenseSettings;
    use ShieldX\Maintenance\ScheduledBackupRunner;
    use ShieldX\Maintenance\ScheduledBackupSettings;
    use ShieldX\Maintenance\ScheduledRestorePointRunner;
    use ShieldX\Maintenance\ScheduledRestorePointSettings;
    use ShieldX\Scanner\ScheduledScanRunner;
    use ShieldX\Scanner\ScheduledScanSettings;

    final class ScheduledNotificationDeliveryTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_options'] = [
                'admin_email' => 'admin@example.test',
                LicenseSettings::OPTION_NAME => [
                    'status' => LicenseSettings::STATUS_ACTIVE,
                    'license_key' => LicenseSettings::protectLicenseKey('SX-TEST-SCHEDULED-NOTIFY'),
                    'license_key_mask' => LicenseSettings::maskLicenseKey('SX-TEST-SCHEDULED-NOTIFY'),
                ],
            ];
            $GLOBALS['shieldx_test_mail'] = [];

            $this->resetRegistryRuntime();
            $this->enableNotificationsAddon();
            NotificationSettings::save([
                'enabled_events' => array_keys(NotificationSettings::eventCatalog()),
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_CRITICAL_ONLY,
            ]);
        }

        protected function tearDown(): void
        {
            $this->resetRegistryRuntime();
            unset($GLOBALS['shieldx_test_filter_callbacks'], $GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_mail']);
        }

        public function testCriticalOnlyModeSuppressesWarningOnlyScheduledBackupMail(): void
        {
            $runner = $this->runnerWithSettings(ScheduledBackupRunner::class, 'settings', new ScheduledBackupSettings([
                'alert_on_warning' => true,
                'alert_on_failure' => true,
                'recipients' => ['owner@example.test'],
            ]));

            self::assertFalse($this->invokeSendNotification($runner, [
                'status' => 'completed',
                'backup_id' => 'db-test-warning',
                'warning_count' => 2,
                'warning_details' => ['Table reached the export cap.'],
            ]));
            self::assertSame([], $GLOBALS['shieldx_test_mail']);

            self::assertTrue($this->invokeSendNotification($runner, [
                'status' => 'failed',
                'backup_id' => 'db-test-failed',
                'warning_count' => 0,
                'error' => 'Database export failed.',
            ]));
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Scheduled database backup failed', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
        }

        public function testCriticalOnlyModeSuppressesWarningOnlyScheduledRestorePointMail(): void
        {
            $runner = $this->runnerWithSettings(ScheduledRestorePointRunner::class, 'settings', new ScheduledRestorePointSettings([
                'alert_on_warning' => true,
                'alert_on_failure' => true,
                'recipients' => ['owner@example.test'],
            ]));

            self::assertFalse($this->invokeSendNotification($runner, [
                'status' => 'completed',
                'restore_id' => 'restore-test-warning',
                'warning_count' => 1,
                'warning_details' => ['Skipped unreadable cache file.'],
            ]));
            self::assertSame([], $GLOBALS['shieldx_test_mail']);

            self::assertTrue($this->invokeSendNotification($runner, [
                'status' => 'failed',
                'restore_id' => 'restore-test-failed',
                'warning_count' => 0,
                'error' => 'Restore point export failed.',
            ]));
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Scheduled restore point failed', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
        }

        public function testCriticalOnlyModeAllowsOnlyFailedOrHighSeverityScheduledScanMail(): void
        {
            $runner = $this->runnerWithSettings(ScheduledScanRunner::class, 'settings', new ScheduledScanSettings([
                'sections' => [
                    ScheduledScanSettings::TYPE_FILE => [
                        'alert_on_issues' => true,
                        'alert_on_failure' => true,
                        'recipients' => ['owner@example.test'],
                    ],
                ],
            ]));

            self::assertFalse($this->invokeSendNotification($runner, [
                'status' => 'completed',
                'scan_id' => 'scan-medium',
                'scan_type' => ScheduledScanSettings::TYPE_FILE,
                'issues_found' => 2,
                'issues' => [
                    ['severity' => 'medium'],
                    ['severity' => 'low'],
                ],
            ]));
            self::assertSame([], $GLOBALS['shieldx_test_mail']);

            self::assertTrue($this->invokeSendNotification($runner, [
                'status' => 'completed',
                'scan_id' => 'scan-high',
                'scan_type' => ScheduledScanSettings::TYPE_FILE,
                'issues_found' => 1,
                'severity_counts' => ['high' => 1],
            ]));
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Scheduled file scan found 1 issue(s)', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);

            self::assertTrue($this->invokeSendNotification($runner, [
                'status' => 'failed',
                'scan_id' => 'scan-failed',
                'scan_type' => ScheduledScanSettings::TYPE_FILE,
                'issues_found' => 0,
                'error' => 'Scanner failed.',
            ]));
            self::assertCount(2, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Scheduled file scan failed', (string) $GLOBALS['shieldx_test_mail'][1]['subject']);
        }

        public function testImmediateModeSendsRequestedBackupReportsWithoutAuditDuplicate(): void
        {
            NotificationSettings::save([
                'enabled_events' => array_keys(NotificationSettings::eventCatalog()),
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_IMMEDIATE,
            ]);

            $backupRunner = $this->runnerWithSettings(ScheduledBackupRunner::class, 'settings', new ScheduledBackupSettings([
                'email_reports_enabled' => true,
                'alert_on_warning' => true,
                'alert_on_failure' => true,
                'recipients' => ['owner@example.test'],
            ]));
            self::assertTrue($this->invokeSendNotification($backupRunner, [
                'status' => 'completed',
                'backup_id' => 'db-warning',
                'warning_count' => 2,
            ]));
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Scheduled database backup completed with warnings', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);

            $manager = new NotificationManager();
            $manager->handleAuditEvent('info', 'backup.scheduled_completed', [
                'backup_id' => 'db-warning',
                'status' => 'completed',
                'warning_count' => 2,
                'report_requested' => true,
                'notified' => true,
            ], []);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);

            $restoreRunner = $this->runnerWithSettings(ScheduledRestorePointRunner::class, 'settings', new ScheduledRestorePointSettings([
                'email_reports_enabled' => true,
                'alert_on_warning' => true,
                'alert_on_failure' => true,
                'recipients' => ['owner@example.test'],
            ]));
            self::assertFalse($this->invokeSendNotification($restoreRunner, [
                'status' => 'completed',
                'restore_id' => 'restore-clean',
                'warning_count' => 0,
            ]));

            $scanRunner = $this->runnerWithSettings(ScheduledScanRunner::class, 'settings', new ScheduledScanSettings([
                'sections' => [
                    ScheduledScanSettings::TYPE_DATABASE => [
                        'email_reports_enabled' => true,
                        'alert_on_issues' => true,
                        'alert_on_failure' => true,
                        'recipients' => ['owner@example.test'],
                    ],
                ],
            ]));
            self::assertFalse($this->invokeSendNotification($scanRunner, [
                'status' => 'completed',
                'scan_id' => 'db-clean',
                'scan_type' => ScheduledScanSettings::TYPE_DATABASE,
                'issues_found' => 0,
            ]));

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
        }

        public function testDigestModeQueuesRequestedBackupReportsThroughAuditFallback(): void
        {
            NotificationSettings::save([
                'enabled_events' => array_keys(NotificationSettings::eventCatalog()),
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_DIGEST,
            ]);

            $backupRunner = $this->runnerWithSettings(ScheduledBackupRunner::class, 'settings', new ScheduledBackupSettings([
                'email_reports_enabled' => true,
                'alert_on_warning' => true,
                'alert_on_failure' => true,
                'recipients' => ['owner@example.test'],
            ]));
            self::assertFalse($this->invokeSendNotification($backupRunner, [
                'status' => 'completed',
                'backup_id' => 'db-warning-digest',
                'warning_count' => 2,
            ]));

            $manager = new NotificationManager();
            $manager->handleAuditEvent('info', 'backup.scheduled_completed', [
                'backup_id' => 'db-warning-digest',
                'status' => 'completed',
                'warning_count' => 2,
                'report_requested' => true,
                'notified' => false,
            ], []);

            self::assertSame([], $GLOBALS['shieldx_test_mail']);
            $queue = $GLOBALS['shieldx_test_options'][NotificationManager::DIGEST_QUEUE_OPTION] ?? [];
            self::assertIsArray($queue);
            self::assertCount(1, $queue['items']);
            self::assertSame('backup.backup_completed', $queue['items'][0]['event_key']);
        }

        /**
         * @param class-string $className
         * @param object $settings
         * @return object
         */
        private function runnerWithSettings(string $className, string $propertyName, object $settings): object
        {
            $class = new \ReflectionClass($className);
            $runner = $class->newInstanceWithoutConstructor();
            $property = $class->getProperty($propertyName);
            if (PHP_VERSION_ID < 80100) {
                $property->setAccessible(true);
            }
            $property->setValue($runner, $settings);

            return $runner;
        }

        /**
         * @param object $runner
         * @param array<string,mixed> $result
         */
        private function invokeSendNotification(object $runner, array $result): bool
        {
            $method = new \ReflectionMethod($runner, 'sendNotification');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return (bool) $method->invoke($runner, $result);
        }

        private function enableNotificationsAddon(): void
        {
            add_filter('shieldx_addons', static function (array $addons): array {
                $manifest = [
                    'id' => NotificationManager::NOTIFICATIONS_ADDON_ID,
                    'name' => 'SHIELD-X Notifications',
                    'version' => '1.1.2',
                    'min_shieldx_version' => '1.0.1',
                    'addon_api_version' => 1,
                    'capability' => SHIELDX_MANAGE_CAPABILITY,
                    'icon' => 'mail',
                ];
                $manifest['signature'] = AddonRegistry::signManifest($manifest);
                $addons[] = $manifest;

                return $addons;
            });
        }

        private function resetRegistryRuntime(): void
        {
            RequestCache::clear();
            foreach (['discovered', 'loaded'] as $propertyName) {
                $property = new \ReflectionProperty(AddonRegistry::class, $propertyName);
                if (PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue(null, $propertyName === 'discovered' ? false : []);
            }
        }
    }
}
