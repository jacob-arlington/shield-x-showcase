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

    if (!defined('SHIELDX_PLUGIN_URL')) {
        define('SHIELDX_PLUGIN_URL', 'https://example.test/wp-content/plugins/xerotact-shield-x-security/');
    }

    if (!function_exists('get_option')) {
        function get_option($name, $default = false)
        {
            return $GLOBALS['shieldx_test_options'][(string) $name] ?? $default;
        }
    }

    if (!function_exists('update_option')) {
        function update_option($name, $value, $autoload = null): bool
        {
            $GLOBALS['shieldx_test_options'][(string) $name] = $value;

            return true;
        }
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

    if (!function_exists('wp_mail')) {
        function wp_mail($to, $subject, $message, $headers = '', $attachments = []): bool
        {
            $GLOBALS['shieldx_test_mail'][] = [
                'to' => $to,
                'subject' => $subject,
                'message' => $message,
                'headers' => $headers,
            ];

            return true;
        }
    }

    if (!function_exists('__')) {
        function __($text, $domain = 'default')
        {
            return $text;
        }
    }

    if (!function_exists('_n')) {
        function _n($single, $plural, $number, $domain = 'default')
        {
            return (int) $number === 1 ? $single : $plural;
        }
    }

    if (!function_exists('get_transient')) {
        function get_transient($key)
        {
            return $GLOBALS['shieldx_test_transients'][(string) $key] ?? false;
        }
    }

    if (!function_exists('set_transient')) {
        function set_transient($key, $value, $expiration = 0): bool
        {
            $GLOBALS['shieldx_test_transients'][(string) $key] = $value;

            return true;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\AddonRegistry;
    use ShieldX\Core\EmailTemplate;
    use ShieldX\Core\NotificationManager;
    use ShieldX\Core\NotificationSettings;
    use ShieldX\Core\RequestCache;
    use ShieldX\Licensing\LicenseSettings;

    final class NotificationSettingsTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_options'] = [
                LicenseSettings::OPTION_NAME => [
                    'status' => LicenseSettings::STATUS_ACTIVE,
                    'license_key' => LicenseSettings::protectLicenseKey('SX-TEST-NOTIFY-1234'),
                    'license_key_mask' => LicenseSettings::maskLicenseKey('SX-TEST-NOTIFY-1234'),
                ],
            ];
            $GLOBALS['shieldx_test_mail'] = [];
            $GLOBALS['shieldx_test_transients'] = [];
            $this->resetRegistryRuntime();
            $this->enableNotificationsAddon();
        }

        protected function tearDown(): void
        {
            $this->resetRegistryRuntime();
            unset($GLOBALS['shieldx_test_filter_callbacks'], $GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_mail'], $GLOBALS['shieldx_test_transients']);
        }

        public function testProfilesExposeExpectedDefaults(): void
        {
            $profiles = NotificationSettings::profiles();

            self::assertArrayHasKey(NotificationSettings::PROFILE_NORMAL, $profiles);
            self::assertArrayHasKey(NotificationSettings::PROFILE_EXTREME, $profiles);
            self::assertArrayHasKey(NotificationSettings::PROFILE_PANIC, $profiles);
            self::assertContains('scanner.high_finding', $profiles[NotificationSettings::PROFILE_NORMAL]['events']);
            self::assertContains('firewall.waf_block', $profiles[NotificationSettings::PROFILE_EXTREME]['events']);
            self::assertSame(array_keys(NotificationSettings::eventCatalog()), $profiles[NotificationSettings::PROFILE_PANIC]['events']);
        }

        public function testCatalogMarksOnlyTrueIncidentsCritical(): void
        {
            $catalog = NotificationSettings::eventCatalog();

            foreach ([
                'system.update_coordination',
                'system.settings_changed',
                'system.setup_mode_applied',
                'backup.restore_point_created',
                'backup.backup_completed',
                'backup.shadow_changes',
                'backup.backup_failed',
                'backup.restore_restored',
                'firewall.waf_block',
                'firewall.waf_challenge',
                'firewall.waf_match',
                'hardening.lockdown_applied',
                'hardening.lockdown_reverted',
                'hardening.lockdown_failure',
            ] as $eventKey) {
                self::assertArrayHasKey($eventKey, $catalog);
                self::assertFalse($catalog[$eventKey]['critical'], $eventKey . ' should be accumulated by hybrid delivery.');
            }

            foreach ([
                'login.lockout',
                'login.2fa_disabled',
                'login.2fa_reset',
                'login.recovery_used',
                'scanner.high_finding',
                'scanner.db_finding',
                'scanner.vulnerability_finding',
                'backup.restore_failed',
            ] as $eventKey) {
                self::assertArrayHasKey($eventKey, $catalog);
                self::assertTrue($catalog[$eventKey]['critical'], $eventKey . ' should be critical-immediate by hybrid delivery.');
            }
        }

        public function testFromWordPressDefersSettingsConstructionUntilNotificationDispatch(): void
        {
            $manager = NotificationManager::fromWordPress();
            $property = new \ReflectionProperty(NotificationManager::class, 'settings');
            if (PHP_VERSION_ID < 80100) {
                $property->setAccessible(true);
            }

            self::assertNull($property->getValue($manager));
        }

        public function testSaveSanitizesEventsAndRecipientsByAllowlist(): void
        {
            $settings = NotificationSettings::save([
                'profile' => 'panic<script>',
                'enabled_events' => [
                    'scanner.high_finding',
                    '../invalid',
                    'login.lockout',
                    'scanner.high_finding',
                ],
                'recipients' => "admin@example.test\nbad-address\nowner@example.test",
                'delivery_mode' => NotificationSettings::DELIVERY_DIGEST,
                'digest_cadence' => '../bad',
                'digest_custom_interval_minutes' => 99999,
                'last_saved_at' => '2026-06-25T00:00:00+00:00',
                'last_saved_by' => 12,
            ]);

            self::assertSame(NotificationSettings::PROFILE_NORMAL, $settings->profile());
            self::assertSame(['scanner.high_finding', 'login.lockout'], $settings->enabledEvents());
            self::assertSame(['admin@example.test', 'owner@example.test'], $settings->recipients());
            self::assertSame(NotificationSettings::DELIVERY_DIGEST, $settings->deliveryMode());
            self::assertTrue($settings->digestEnabled());
            self::assertSame(NotificationSettings::DIGEST_HOURLY, $settings->digestCadence());
            self::assertSame(1440, $settings->digestCustomIntervalMinutes());
            self::assertSame($settings->all(), $GLOBALS['shieldx_test_options'][NotificationSettings::OPTION_NAME]);

            $criticalOnly = new NotificationSettings([
                'delivery_mode' => NotificationSettings::DELIVERY_CRITICAL_ONLY,
            ]);
            self::assertSame(NotificationSettings::DELIVERY_CRITICAL_ONLY, $criticalOnly->deliveryMode());
            self::assertFalse($criticalOnly->digestEnabled());
        }

        public function testExportOmitsAuditOnlySaveMetadata(): void
        {
            $settings = new NotificationSettings([
                'profile' => NotificationSettings::PROFILE_NORMAL,
                'last_saved_at' => '2026-06-25T00:00:00+00:00',
                'last_saved_by' => 77,
            ]);

            $export = $settings->export();

            self::assertArrayNotHasKey('last_saved_at', $export);
            self::assertArrayNotHasKey('last_saved_by', $export);
            self::assertArrayHasKey('enabled_events', $export);
        }

        public function testNotificationRedactsSecretsAndLongValues(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['login.recovery_used'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $sent = $manager->notify('login.recovery_used', [
                'recovery_url' => 'https://example.test/shieldx-recovery?token=secret-token',
                'cap_secret' => 'secret',
                'request_body' => 'password=secret',
                'uri' => str_repeat('a', 620),
            ], 'critical');

            self::assertTrue($sent);
            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringNotContainsString('secret-token', $message);
            self::assertStringNotContainsString('password=secret', $message);
            self::assertStringContainsString('[redacted]', $message);
            self::assertStringContainsString('[truncated]', $message);
            self::assertStringContainsString('Full redacted context', $message);
            self::assertStringContainsString('Key details', $message);
            self::assertStringContainsString('Critical', $message);
        }

        public function testNotificationEmailUsesStructuredSummaryAndAttentionColor(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['firewall.waf_block'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $sent = $manager->notify('firewall.waf_block', [
                'mode' => 'enforce',
                'action' => 'block',
                'reason' => 'rule_match',
                'ip' => '203.0.113.20',
                'method' => 'GET',
                'uri' => '/wp-json/wp/v2/users/',
                'score' => 20,
                'request_body' => 'password=secret',
            ], 'warning');

            self::assertTrue($sent);
            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('background:#fff7ed', $message);
            self::assertStringContainsString('border-left:5px solid #d97706', $message);
            self::assertStringContainsString('Suggested next step', $message);
            self::assertStringContainsString('Allowlist only if the request is expected and trusted.', $message);
            self::assertStringContainsString('Key details', $message);
            self::assertStringContainsString('IP address', $message);
            self::assertStringContainsString('203.0.113.20', $message);
            self::assertStringContainsString('URL/path', $message);
            self::assertStringContainsString('/wp-json/wp/v2/users/', $message);
            self::assertStringContainsString('Full redacted context', $message);
            self::assertStringNotContainsString('password=secret', $message);
        }

        public function testDigestModeQueuesNotificationsAndSendsOneAccumulatedReport(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['firewall.waf_block', 'login.lockout'],
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_DIGEST,
                'digest_cadence' => NotificationSettings::DIGEST_HOURLY,
            ]);
            $manager = new NotificationManager($settings);

            self::assertTrue($manager->notify('firewall.waf_block', [
                'ip' => '203.0.113.20',
                'uri' => '/wp-login.php',
                'request_body' => 'password=secret',
                'recovery_token' => 'super-secret-token',
            ], 'warning'));
            self::assertTrue($manager->notify('login.lockout', [
                'ip' => '203.0.113.21',
                'user_id' => 4,
            ], 'critical'));

            self::assertSame([], $GLOBALS['shieldx_test_mail']);
            $queue = $GLOBALS['shieldx_test_options'][NotificationManager::DIGEST_QUEUE_OPTION] ?? [];
            self::assertIsArray($queue);
            self::assertCount(2, $queue['items']);
            self::assertStringNotContainsString('super-secret-token', serialize($queue));
            self::assertStringNotContainsString('password=secret', serialize($queue));

            self::assertTrue($manager->sendDigest());

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Notification digest (2 events)', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('Accumulated notification report', $message);
            self::assertStringContainsString('firewall.waf_block', $message);
            self::assertStringContainsString('login.lockout', $message);
            self::assertStringContainsString('203.0.113.20', $message);
            self::assertStringContainsString('[redacted]', $message);
            self::assertStringNotContainsString('super-secret-token', $message);
            self::assertStringNotContainsString('password=secret', $message);
            self::assertSame([], $GLOBALS['shieldx_test_options'][NotificationManager::DIGEST_QUEUE_OPTION]['items']);
        }

        public function testHybridDigestModeSendsCriticalImmediatelyAndQueuesOtherEvents(): void
        {
            $this->registerPulseWebsiteDownNotificationEvent();

            $settings = new NotificationSettings([
                'enabled_events' => [
                    'pulse.website_down',
                    'scanner.high_finding',
                    'system.update_coordination',
                    'firewall.waf_block',
                    'firewall.waf_challenge',
                    'firewall.waf_match',
                ],
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_DIGEST_CRITICAL_IMMEDIATE,
                'digest_cadence' => NotificationSettings::DIGEST_HOURLY,
            ]);
            $manager = new NotificationManager($settings);

            self::assertTrue($manager->notify('pulse.website_down', ['url' => 'https://example.test'], 'warning'));
            self::assertTrue($manager->notify('scanner.high_finding', ['path' => 'wp-content/malware.php'], 'high'));

            self::assertCount(2, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('pulse.website_down', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertStringContainsString('scanner.high_finding', (string) $GLOBALS['shieldx_test_mail'][1]['subject']);

            self::assertTrue($manager->notify('system.update_coordination', ['operation' => 'suspend_lockdown'], 'high'));
            self::assertTrue($manager->notify('system.update_coordination', ['operation' => 'rollback_lockdown'], 'error'));
            self::assertTrue($manager->notify('firewall.waf_block', ['ip' => '203.0.113.30'], 'high'));
            self::assertTrue($manager->notify('firewall.waf_challenge', ['ip' => '203.0.113.31'], 'critical'));
            self::assertTrue($manager->notify('firewall.waf_match', ['ip' => '203.0.113.32', 'rule_id' => 'SX-WAF-TEST'], 'error'));

            self::assertCount(2, $GLOBALS['shieldx_test_mail']);

            $queue = $GLOBALS['shieldx_test_options'][NotificationManager::DIGEST_QUEUE_OPTION] ?? [];
            self::assertIsArray($queue);
            self::assertCount(5, $queue['items']);
            self::assertSame([
                'system.update_coordination',
                'system.update_coordination',
                'firewall.waf_block',
                'firewall.waf_challenge',
                'firewall.waf_match',
            ], array_column($queue['items'], 'event_key'));
            self::assertSame([
                'warning',
                'warning',
                'warning',
                'warning',
                'warning',
            ], array_column($queue['items'], 'severity'));

            self::assertTrue($manager->sendDigest());
            self::assertCount(3, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Notification digest (5 events)', (string) $GLOBALS['shieldx_test_mail'][2]['subject']);
        }

        public function testCriticalOnlyDeliveryModeSendsOnlyCriticalEventsImmediately(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['scanner.high_finding', 'firewall.waf_block'],
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_CRITICAL_ONLY,
            ]);
            $manager = new NotificationManager($settings);

            self::assertFalse($manager->notify('firewall.waf_block', ['ip' => '203.0.113.30'], 'warning'));
            self::assertSame([], $GLOBALS['shieldx_test_mail']);
            self::assertArrayNotHasKey(NotificationManager::DIGEST_QUEUE_OPTION, $GLOBALS['shieldx_test_options']);

            self::assertTrue($manager->notify('scanner.high_finding', ['path' => 'wp-content/malware.php'], 'high'));

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('scanner.high_finding', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertArrayNotHasKey(NotificationManager::DIGEST_QUEUE_OPTION, $GLOBALS['shieldx_test_options']);
        }

        public function testImmediateDeliveryModeSendsEveryEnabledEventImmediately(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['system.update_coordination', 'firewall.waf_challenge'],
                'recipients' => ['owner@example.test'],
                'delivery_mode' => NotificationSettings::DELIVERY_IMMEDIATE,
            ]);
            $manager = new NotificationManager($settings);

            self::assertTrue($manager->notify('system.update_coordination', ['operation' => 'suspend_lockdown'], 'high'));
            self::assertTrue($manager->notify('firewall.waf_challenge', ['ip' => '203.0.113.31'], 'info'));

            self::assertCount(2, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('Warning', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringNotContainsString('Critical', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertArrayNotHasKey(NotificationManager::DIGEST_QUEUE_OPTION, $GLOBALS['shieldx_test_options']);
        }

        public function testEmailTemplateUsesCompactBundledLogo(): void
        {
            $message = EmailTemplate::render('SHIELD-X test', EmailTemplate::paragraphs(['Body text']), 'Template preview');

            self::assertStringContainsString('assets/images/shield-x-email-logo.webp', $message);
            self::assertStringContainsString('width="42"', $message);
            self::assertStringContainsString('max-width:42px', $message);
            self::assertStringContainsString('WordPress security notification', $message);
        }

        public function testNotificationsDoNotSendWhenNotificationsAddonIsMissing(): void
        {
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $this->resetRegistryRuntime();
            $settings = new NotificationSettings([
                'enabled_events' => ['login.recovery_used'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $sent = $manager->notify('login.recovery_used', [
                'recovery_url' => 'https://example.test/shieldx-recovery?token=secret-token',
            ], 'critical');
            $manager->handleAuditEvent('info', 'login_security.owner_recovery_used', ['user_id' => 4], []);

            self::assertFalse($sent);
            self::assertSame([], $GLOBALS['shieldx_test_mail']);
        }

        public function testNoisyEventsAreThrottledByFingerprint(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['firewall.waf_match'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);
            $context = [
                'ip' => '203.0.113.10',
                'path' => '/wp-login.php',
                'rule_id' => 'SX-WAF-CRS-005',
            ];

            self::assertTrue($manager->notify('firewall.waf_match', $context, 'info'));
            self::assertFalse($manager->notify('firewall.waf_match', $context, 'info'));
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
        }

        public function testTrafficAnomalyNotificationsAreDedupedPerAnomalyType(): void
        {
            $method = new \ReflectionMethod(NotificationManager::class, 'fingerprint');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $manager = new NotificationManager();

            $userAgent = (string) $method->invoke($manager, ['type' => 'user_agent_shift']);
            $referrer = (string) $method->invoke($manager, ['type' => 'referrer_spike']);

            self::assertSame('type=user_agent_shift', $userAgent);
            self::assertSame('type=referrer_spike', $referrer);
            self::assertNotSame($userAgent, $referrer);
        }

        public function testLogRotationAuditEventSendsNotificationWhenEnabled(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['system.log_rotation'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $manager->handleAuditEvent('info', 'log_rotation.completed', [
                'status' => 'completed',
                'manual' => true,
                'deleted_files' => 2,
                'trimmed_files' => 1,
                'deleted_rows' => 40,
                'long_path' => str_repeat('a', 240),
            ], [
                'time' => '2026-06-30T00:00:00+00:00',
            ]);

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('system.log_rotation', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('deleted_files: 2', $message);
            self::assertStringContainsString('deleted_rows: 40', $message);
            self::assertStringContainsString('font-size:18.2px', $message);
            self::assertStringNotContainsString('font-size:26px', $message);
            self::assertStringContainsString('white-space:pre-wrap;word-wrap:break-word;overflow-wrap:break-word;word-break:break-word;', $message);
            self::assertStringContainsString('border:1px solid #dce6f5', $message);
            self::assertStringContainsString('Suggested next step', $message);
            self::assertStringContainsString('Full redacted context', $message);
            self::assertStringContainsString('background:#f6f9fd', $message);
            foreach (preg_split('/\r\n|\r|\n/', $message) ?: [] as $line) {
                self::assertLessThanOrEqual(998, strlen($line));
            }
        }

        public function testReputationBlockAuditEventUsesReputationNotification(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['firewall.reputation_match'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $manager->handleAuditEvent('warning', 'waf.block', [
                'reason' => 'reputation_ip_blocklist',
                'matched_value' => '203.0.113.10',
                'ip' => '203.0.113.10',
                'uri' => '/wp-login.php',
            ], [
                'time' => '2026-06-30T00:00:00+00:00',
            ]);

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('firewall.reputation_match', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertStringContainsString('reputation_ip_blocklist', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
        }

        public function testLoginSecurityAuditNamesUseTwoFactorNotificationSettings(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['login.2fa_disabled', 'login.2fa_reset', 'login.recovery_used'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $manager->handleAuditEvent('info', 'login_security.2fa_disabled', ['user_id' => 4], []);
            $manager->handleAuditEvent('info', 'login_security.2fa_reset_code_confirmed', ['user_id' => 4], []);
            $manager->handleAuditEvent('info', 'login_security.owner_recovery_used', ['user_id' => 4], []);

            self::assertCount(3, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('login.2fa_disabled', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertStringContainsString('login.2fa_reset', (string) $GLOBALS['shieldx_test_mail'][1]['subject']);
            self::assertStringContainsString('login.recovery_used', (string) $GLOBALS['shieldx_test_mail'][2]['subject']);
        }

        public function testScheduledScanNotificationsRouteByScanType(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => [
                    'scanner.db_finding',
                    'scanner.vulnerability_finding',
                    'scanner.high_finding',
                    'scanner.scan_completed',
                ],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $manager->handleAuditEvent('info', 'scan.scheduled_completed', ['scan_type' => 'database', 'issues_found' => 1], []);
            $manager->handleAuditEvent('info', 'scan.scheduled_completed', ['scan_type' => 'vulnerability', 'issues_found' => 1], []);
            $manager->handleAuditEvent('info', 'scan.scheduled_completed', ['scan_type' => 'file', 'issues_found' => 1], []);
            $manager->handleAuditEvent('info', 'scan.scheduled_completed', ['scan_type' => 'file', 'issues_found' => 0], []);
            $manager->handleAuditEvent('warning', 'scan.schedule_skipped', ['scan_type' => 'database', 'reason' => 'lock_active'], []);

            self::assertCount(3, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('scanner.db_finding', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertStringContainsString('scanner.vulnerability_finding', (string) $GLOBALS['shieldx_test_mail'][1]['subject']);
            self::assertStringContainsString('scanner.high_finding', (string) $GLOBALS['shieldx_test_mail'][2]['subject']);
        }

        public function testScheduledScanFailureNotificationUsesFailureNextStep(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => ['scanner.scan_failed'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $manager->handleAuditEvent('warning', 'scan.scheduled_failed', [
                'scan_type' => 'vulnerability',
                'status' => 'failed',
                'error' => 'Attempt to assign property "plugin" on false',
            ], []);

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('scanner.scan_failed', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertStringContainsString('check the scan status and error', $message);
            self::assertStringNotContainsString('quarantine', $message);
        }

        public function testBackupNotificationsDistinguishCreateBackupAndRestoreEvents(): void
        {
            $settings = new NotificationSettings([
                'enabled_events' => [
                    'backup.restore_point_created',
                    'backup.restore_restored',
                    'backup.backup_completed',
                    'backup.backup_failed',
                    'backup.restore_failed',
                ],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $manager->handleAuditEvent('info', 'restore_point.scheduled_completed', ['restore_id' => 'restore-1', 'status' => 'completed'], []);
            $manager->handleAuditEvent('warning', 'restore_point.scheduled_failed', ['restore_id' => 'restore-2', 'status' => 'failed'], []);
            $manager->handleAuditEvent('warning', 'backup.scheduled_failed', ['backup_id' => 'db-1', 'status' => 'failed'], []);
            $manager->handleAuditEvent('info', 'backup.scheduled_completed', ['backup_id' => 'db-ignored', 'status' => 'completed', 'report_requested' => false, 'notified' => false], []);
            $manager->handleAuditEvent('info', 'backup.scheduled_completed', ['backup_id' => 'db-notified', 'status' => 'completed', 'report_requested' => true, 'notified' => true], []);
            $manager->handleAuditEvent('info', 'backup.scheduled_completed', ['backup_id' => 'db-2', 'status' => 'completed', 'report_requested' => true, 'notified' => false], []);
            $manager->handleAuditEvent('info', 'restore_point.restored', ['restore_id' => 'restore-3', 'status' => 'completed'], []);
            $manager->handleAuditEvent('warning', 'restore_point.restore_failed', ['restore_id' => 'restore-4', 'status' => 'failed'], []);
            $manager->handleAuditEvent('warning', 'backup.schedule_skipped', ['reason' => 'lock_active'], []);

            self::assertCount(6, $GLOBALS['shieldx_test_mail']);
            self::assertStringContainsString('backup.restore_point_created', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
            self::assertStringContainsString('backup.backup_failed', (string) $GLOBALS['shieldx_test_mail'][1]['subject']);
            self::assertStringContainsString('backup.backup_failed', (string) $GLOBALS['shieldx_test_mail'][2]['subject']);
            self::assertStringContainsString('backup.backup_completed', (string) $GLOBALS['shieldx_test_mail'][3]['subject']);
            self::assertStringContainsString('backup.restore_restored', (string) $GLOBALS['shieldx_test_mail'][4]['subject']);
            self::assertStringContainsString('backup.restore_failed', (string) $GLOBALS['shieldx_test_mail'][5]['subject']);
        }

        public function testCatalogOmitsDeadVisitorProfilerToggleAndCompatibilityWarningCanSend(): void
        {
            self::assertArrayNotHasKey('system.visitor_profiler', NotificationSettings::eventCatalog());

            $settings = new NotificationSettings([
                'enabled_events' => ['system.compatibility_warning'],
                'recipients' => ['owner@example.test'],
            ]);
            $manager = new NotificationManager($settings);

            $sent = $manager->notify('system.compatibility_warning', [
                'operation' => 'compatibility_check',
                'status' => 'warning',
                'warning' => 1,
                'missing' => 0,
            ], 'warning');

            self::assertTrue($sent);
            self::assertStringContainsString('system.compatibility_warning', (string) $GLOBALS['shieldx_test_mail'][0]['subject']);
        }

        private function enableNotificationsAddon(): void
        {
            add_filter('shieldx_addons', static function (array $addons): array {
                $manifest = [
                    'id' => NotificationManager::NOTIFICATIONS_ADDON_ID,
                    'name' => 'SHIELD-X Notifications',
                    'version' => '1.1.1',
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

        private function registerPulseWebsiteDownNotificationEvent(): void
        {
            add_filter('shieldx_notification_events', static function (array $events): array {
                $events['pulse.website_down'] = [
                    'label' => 'Pulse downtime',
                    'group' => 'SHIELD-X Pulse',
                    'description' => 'A monitored public URL is unavailable or returning an unexpected status.',
                    'critical' => true,
                    'noisy' => false,
                    'profiles' => ['normal', 'extreme', 'panic'],
                ];

                return $events;
            });

            $this->resetRegistryRuntime();
        }

        private function resetRegistryRuntime(): void
        {
            RequestCache::forget(AddonRegistry::class);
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
