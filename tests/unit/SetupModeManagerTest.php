<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\RequestCache;
use ShieldX\Core\SetupModeManager;
use ShieldX\Maintenance\LogRotationSettings;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\UserProfiler;
use ShieldX\Security\WafSettings;

final class SetupModeManagerTest extends TestCase
{
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        RequestCache::clear();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_options']);
        RequestCache::clear();
    }

    public function testProfilesExposeExpectedModesAndManagedSettings(): void
    {
        $profiles = SetupModeManager::profiles();

        self::assertSame([
            SetupModeManager::MODE_NORMAL,
            SetupModeManager::MODE_EXTREME,
            SetupModeManager::MODE_PANIC,
        ], array_keys($profiles));
        self::assertSame('Normal Security', $profiles[SetupModeManager::MODE_NORMAL]['label']);
        self::assertSame('defaults', $profiles[SetupModeManager::MODE_NORMAL]['settings']['waf_rule_action_policy']);
        self::assertSame('preserve', $profiles[SetupModeManager::MODE_NORMAL]['settings']['xmlrpc_policy']);
        self::assertSame('enforce', $profiles[SetupModeManager::MODE_EXTREME]['settings']['waf_mode']);
        self::assertSame('block_high_critical', $profiles[SetupModeManager::MODE_EXTREME]['settings']['waf_rule_action_policy']);
        self::assertSame(7, $profiles[SetupModeManager::MODE_PANIC]['settings']['log_retention_days']);
        self::assertTrue($profiles[SetupModeManager::MODE_PANIC]['settings']['visitor_profiler']);
        self::assertSame('challenge_medium', $profiles[SetupModeManager::MODE_PANIC]['settings']['waf_rule_action_policy']);
        self::assertTrue($profiles[SetupModeManager::MODE_PANIC]['settings']['lockdown_available']);
    }

    public function testTargetedRatePlanMatchesEachProfileWithoutIncludingEndpointProfiles(): void
    {
        foreach ([
            SetupModeManager::MODE_NORMAL => ['log_only', 120, 40, 5, 900],
            SetupModeManager::MODE_EXTREME => ['enforce', 90, 25, 3, 1800],
            SetupModeManager::MODE_PANIC => ['enforce', 60, 20, 2, 3600],
        ] as $mode => $expected) {
            $updates = SetupModeManager::targetedRateUpdates($mode);
            self::assertSame($expected, [$updates['request_rate_mode'], $updates['request_limit'], $updates['burst_limit'],
                $updates['login_failure_limit'], $updates['login_lockout_seconds']]);
            self::assertSame(60, $updates['request_window_seconds']);
            self::assertTrue($updates['request_rate_enabled']);
            self::assertTrue($updates['login_protection_enabled']);
            self::assertArrayNotHasKey('endpoint_profiles', $updates);
        }
    }

    public function testInvalidModeFallsBackToNormalSecurity(): void
    {
        self::assertSame(SetupModeManager::MODE_NORMAL, SetupModeManager::sanitizeMode('../panic'));
        self::assertSame(SetupModeManager::MODE_NORMAL, SetupModeManager::sanitizeMode(''));
        self::assertSame(SetupModeManager::MODE_EXTREME, SetupModeManager::sanitizeMode('Extreme'));
    }

    public function testPreviewSeparatesManagedAndPreservedAreas(): void
    {
        $preview = (new SetupModeManager())->preview(SetupModeManager::MODE_NORMAL);
        $changed = self::flatten($preview['will_change']);
        $preserved = self::flatten($preview['will_preserve']);

        self::assertSame('normal', $preview['mode']);
        self::assertStringContainsString('Admin gate', $changed);
        self::assertStringContainsString('unchanged', $changed);
        self::assertStringContainsString('endpoint-specific rate limits', $preserved);
        self::assertStringContainsString('Backup file types', $preserved);
        self::assertStringContainsString('Notification routing', $preserved);
        self::assertStringNotContainsString('Admin gate remains off', $changed);
    }

    public function testExtremeAppliesManagedBaselineAndPreservesSiteSpecificSettings(): void
    {
        $this->seedPreservedSettings();
        $before = $this->preservedSnapshot();

        $state = (new SetupModeManager())->apply(SetupModeManager::MODE_EXTREME, ['create_restore_point' => false]);

        $waf = WafSettings::fromWordPress()->all();
        self::assertSame('enforce', $waf['mode']);
        self::assertSame($before['waf_disabled_rules'], $waf['disabled_rules']);
        self::assertSame($before['waf_plugin_whitelist'], $waf['plugin_whitelist']);
        self::assertSame($before['waf_proxy_header'], $waf['trusted_proxy_header']);
        self::assertSame($before['waf_proxy_cidrs'], $waf['trusted_proxy_cidrs']);

        $rate = RateLimitSettings::fromWordPress()->all();
        self::assertSame(90, $rate['request_limit']);
        self::assertSame('enforce', $rate['request_rate_mode']);
        self::assertSame(3, $rate['login_failure_limit']);
        self::assertSame(1800, $rate['login_lockout_seconds']);
        self::assertSame($before['endpoint_profiles'], $rate['endpoint_profiles']);

        $login = LoginSecuritySettings::fromWordPress()->all();
        self::assertTrue($login['enabled']);
        self::assertSame($before['two_factor_roles'], $login['two_factor_required_roles']);
        self::assertSame($before['session_policy'], $login['session_policy_enabled']);
        self::assertSame($before['session_roles'], $login['session_protected_roles']);
        self::assertSame($before['magic_login'], $login['magic_login_enabled']);

        $challenge = HumanChallengeSettings::fromWordPress()->all(true);
        self::assertSame($before['challenge_secret'], $challenge['secret_key_plain']);
        self::assertTrue($challenge['login_enabled']);
        self::assertTrue($challenge['password_reset_enabled']);
        self::assertFalse($challenge['waf_enabled']);

        $scans = ScheduledScanSettings::fromWordPress()->sections();
        self::assertSame('twicedaily', $scans['file']['recurrence']);
        self::assertSame($before['file_scopes'], $scans['file']['scopes']);
        self::assertSame($before['file_max_files'], $scans['file']['max_files']);
        self::assertSame($before['database_depth'], $scans['database']['database_depth']);
        self::assertSame($before['scan_recipients'], $scans['file']['recipients']);

        $rotation = LogRotationSettings::fromWordPress()->all();
        self::assertSame(14, $rotation['retention_days']);
        self::assertSame($before['rotation_targets'], $rotation['targets']);
        self::assertSame($before['rotation_exclusions'], $rotation['excluded_file_logs']);
        self::assertSame($before['backup_storage'], $GLOBALS['shieldx_test_options']['shieldx_setup_mode_test_backup_storage']);
        self::assertSame($before['response_headers'], HardeningSettings::fromWordPress()->responseHeaders());

        self::assertSame(2, $state['profile_version']);
        self::assertFalse(UserProfiler::enabled());
        self::assertTrue(UserProfiler::retainsHistory());
        self::assertFalse($state['lockdown_applied']);
        self::assertContains('Firewall', $state['managed_areas']);
        self::assertContains('Scans, Backups, and Storage', $state['preserved_areas']);
    }

    public function testNormalDoesNotGenerateChallengeCredentials(): void
    {
        $state = (new SetupModeManager())->apply(SetupModeManager::MODE_NORMAL, ['create_restore_point' => false]);
        $challenge = HumanChallengeSettings::fromWordPress()->all(true);
        $waf = WafSettings::fromWordPress()->all();
        $rate = RateLimitSettings::fromWordPress()->all();
        $hardening = HardeningSettings::fromWordPress()->all();
        $scans = ScheduledScanSettings::fromWordPress()->sections();
        $rotation = LogRotationSettings::fromWordPress()->all();

        self::assertFalse($challenge['configured']);
        self::assertSame('', $challenge['secret_key_plain']);
        self::assertFalse($challenge['login_enabled']);
        self::assertFalse($challenge['password_reset_enabled']);
        self::assertFalse($challenge['waf_enabled']);
        self::assertSame('enforce', $waf['mode']);
        self::assertFalse($waf['anomaly_threshold_enabled']);
        self::assertSame('log_only', $rate['request_rate_mode']);
        self::assertSame([], $waf['rule_actions']);
        self::assertSame(120, $rate['request_limit']);
        self::assertSame(40, $rate['burst_limit']);
        self::assertSame(5, $rate['login_failure_limit']);
        self::assertSame(900, $rate['login_lockout_seconds']);
        self::assertTrue($hardening['generic_login_errors']);
        self::assertTrue($hardening['disable_pingbacks']);
        self::assertFalse($hardening['block_xmlrpc']);
        self::assertSame('daily', $scans['file']['recurrence']);
        self::assertSame('daily', $scans['database']['recurrence']);
        self::assertSame(90, $rotation['retention_days']);
        self::assertFalse(UserProfiler::enabled());
        self::assertTrue(UserProfiler::retainsHistory());
        self::assertContains('Human Challenge', $state['managed_areas']);
    }

    public function testScopedVisitorCaptureFailureIsNotSwallowed(): void
    {
        $before = $GLOBALS['shieldx_test_options'];
        try {
            (new SetupModeManager())->apply(SetupModeManager::MODE_NORMAL, [
                'create_restore_point' => false,
                'setup_visitor_cutover' => static function (): void {
                    throw new \RuntimeException('Visitor capture failed');
                },
            ]);
            self::fail('A failed event snapshot must stop setup.');
        } catch (\RuntimeException $error) {
            self::assertSame('Visitor capture failed', $error->getMessage());
            self::assertSame($before, $GLOBALS['shieldx_test_options']);
        }
    }

    public function testPanicGeneratesMissingChallengeAndKeepsLockdownExplicit(): void
    {
        $state = (new SetupModeManager())->apply(SetupModeManager::MODE_PANIC, ['create_restore_point' => false]);
        $challenge = HumanChallengeSettings::fromWordPress()->all(true);
        $waf = WafSettings::fromWordPress()->all();
        $rate = RateLimitSettings::fromWordPress()->all();
        $hardening = HardeningSettings::fromWordPress()->all();
        $scans = ScheduledScanSettings::fromWordPress()->sections();
        $rotation = LogRotationSettings::fromWordPress()->all();

        self::assertTrue($challenge['configured']);
        self::assertTrue($challenge['login_enabled']);
        self::assertTrue($challenge['login_fullscreen_enabled']);
        self::assertTrue($challenge['waf_enabled']);
        self::assertSame('enforce', $waf['mode']);
        self::assertContains('challenge', array_values($waf['rule_actions']));
        self::assertSame(60, $rate['request_limit']);
        self::assertSame(20, $rate['burst_limit']);
        self::assertSame(2, $rate['login_failure_limit']);
        self::assertSame(3600, $rate['login_lockout_seconds']);
        self::assertTrue($hardening['block_xmlrpc']);
        self::assertTrue($hardening['disable_admin_scripts_concatenation']);
        self::assertSame('hourly', $scans['file']['recurrence']);
        self::assertSame('hourly', $scans['database']['recurrence']);
        self::assertSame(7, $rotation['retention_days']);
        self::assertTrue(UserProfiler::enabled());
        self::assertFalse($state['lockdown_applied']);
        self::assertNotContains('Filesystem Lockdown', $state['managed_areas']);
    }

    public function testPanicFallsBackToBlockingWhenChallengeProvisioningFails(): void
    {
        $manager = new SetupModeManager(null, static function (): void {
            throw new \RuntimeException('Challenge vault is unavailable.');
        });

        $state = $manager->apply(SetupModeManager::MODE_PANIC, ['create_restore_point' => false]);
        $waf = WafSettings::fromWordPress()->all();

        self::assertNotContains('challenge', array_values($waf['rule_actions']));
        self::assertContains('block', array_values($waf['rule_actions']));
        self::assertNotContains('Human Challenge', $state['managed_areas']);
        self::assertStringContainsString('Human Challenge credentials could not be created', implode("\n", $state['warnings']));
    }

    public function testPanicLockdownIsOnlyAppliedWhenExplicitlyRequested(): void
    {
        $preview = (new SetupModeManager())->preview(SetupModeManager::MODE_PANIC, ['apply_lockdown' => true]);
        $state = (new SetupModeManager())->apply(SetupModeManager::MODE_PANIC, [
            'create_restore_point' => false,
            'apply_lockdown' => true,
        ]);

        self::assertTrue($preview['lockdown_requested']);
        self::assertStringContainsString('will be applied using the existing policy', self::flatten($preview['will_change']));
        self::assertFalse($state['lockdown_applied']);
        self::assertNotContains('Filesystem Lockdown', $state['managed_areas']);
        self::assertStringContainsString('runtime coordinator is not available', implode("\n", $state['warnings']));
    }

    public function testRestorePointFailureStopsBeforeAnySetupChange(): void
    {
        $manager = new SetupModeManager(null, null, static function (): void {
            throw new \RuntimeException('Restore storage is unavailable.');
        });

        $before = $GLOBALS['shieldx_test_options'];
        $eventCutover = false;
        try {
            $manager->apply(SetupModeManager::MODE_NORMAL, ['setup_visitor_cutover' => static function () use (&$eventCutover): void {
                $eventCutover = true;
            }]);
            self::fail('Setup applied a profile without the required restore point.');
        } catch (\RuntimeException $error) {
            self::assertSame('Restore storage is unavailable.', $error->getMessage());
        }
        self::assertFalse($eventCutover);
        self::assertSame($before, $GLOBALS['shieldx_test_options']);
    }

    public function testExplicitSetupNonceStillRequiresAdministratorPermission(): void
    {
        $GLOBALS['shieldx_test_valid_nonces'] = ['shieldx_apply_setup_mode' => 'setup-worker-nonce'];
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $previousServer = $_SERVER['SERVER_SOFTWARE'] ?? null;
        $_SERVER['SERVER_SOFTWARE'] = 'nginx';
        try {
            $manager = new SetupModeManager();
            $invalid = $manager->apply(SetupModeManager::MODE_NORMAL, ['create_restore_point' => false, 'setup_nonce' => 'invalid']);
            self::assertStringContainsString('Security check failed', implode("\n", $invalid['warnings']));

            $valid = $manager->apply(SetupModeManager::MODE_NORMAL, ['create_restore_point' => false, 'setup_nonce' => 'setup-worker-nonce']);
            self::assertStringNotContainsString('Security check failed', implode("\n", $valid['warnings']));

            $GLOBALS['shieldx_test_current_user_can'] = false;
            $denied = $manager->apply(SetupModeManager::MODE_NORMAL, ['create_restore_point' => false, 'setup_nonce' => 'setup-worker-nonce']);
            self::assertStringContainsString('Administrator permission is required', implode("\n", $denied['warnings']));
        } finally {
            unset($GLOBALS['shieldx_test_valid_nonces'], $GLOBALS['shieldx_test_current_user_can']);
            if ($previousServer === null) {
                unset($_SERVER['SERVER_SOFTWARE']);
            } else {
                $_SERVER['SERVER_SOFTWARE'] = $previousServer;
            }
        }
    }

    private function seedPreservedSettings(): void
    {
        WafSettings::fromWordPress()->save(
            ['rule-kept-disabled'],
            ['trusted-plugin'],
            [
                'trusted_proxy_header' => 'x-real-ip',
                'trusted_proxy_cidrs' => ['192.0.2.0/24'],
            ]
        );

        RateLimitSettings::fromWordPress()->save([
            'request_rate_enabled' => true,
            'request_rate_mode' => 'log_only',
            'request_limit' => 300,
            'request_window_seconds' => 60,
            'burst_limit' => 100,
            'burst_window_seconds' => 10,
            'login_protection_enabled' => true,
            'login_failure_limit' => 7,
            'login_window_seconds' => 900,
            'login_lockout_seconds' => 900,
            'endpoint_profiles' => [
                'login_post' => [
                    'enabled' => true,
                    'mode' => 'enforce',
                    'limit' => 11,
                    'window_seconds' => 55,
                    'burst_limit' => 5,
                    'burst_window_seconds' => 9,
                ],
            ],
        ]);

        LoginSecuritySettings::fromWordPress()->save([
            'enabled' => false,
            'two_factor_required_roles' => ['administrator', 'editor'],
            'session_policy_enabled' => true,
            'session_protected_roles' => ['administrator'],
            'session_maximum_age' => 12345,
            'session_idle_timeout' => 2345,
            'magic_login_enabled' => true,
        ]);

        $challenge = HumanChallengeSettings::fromWordPress();
        $challenge->saveGeneratedStandaloneDefaults();
        $challenge->save([
            'login_enabled' => false,
            'login_fullscreen_enabled' => false,
            'password_reset_enabled' => false,
            'waf_enabled' => false,
        ]);

        $hardening = HardeningSettings::fromWordPress();
        $hardening->save(
            true,
            false,
            $hardening->adminGateKey(),
            false,
            true,
            HardeningSettings::responseHeadersFromSelection([
                HardeningSettings::RESPONSE_HEADER_HSTS,
                HardeningSettings::RESPONSE_HEADER_PERMISSIONS_POLICY,
            ])
        );

        $scheduled = ScheduledScanSettings::fromWordPress();
        $sections = $scheduled->sections();
        $sections['file'] = array_merge($sections['file'], [
            'enabled' => true,
            'recurrence' => 'weekly',
            'scopes' => ['plugins'],
            'max_files' => 1234,
            'recipients' => ['security@example.test'],
        ]);
        $sections['database'] = array_merge($sections['database'], [
            'enabled' => true,
            'recurrence' => 'weekly',
            'database_depth' => 'deep',
        ]);
        $scheduled->save(['sections' => $sections]);

        $rotation = LogRotationSettings::fromWordPress();
        $currentRotation = $rotation->all();
        $rotation->save([
            'enabled' => false,
            'retention_days' => 365,
            'max_files' => 321,
            'targets' => array_slice($currentRotation['targets'], 0, 1),
            'excluded_file_logs' => ['wp-content/debug.log'],
        ]);

        $GLOBALS['shieldx_test_options']['shieldx_setup_mode_test_backup_storage'] = [
            'mode' => 'remote',
            'sentinel' => 'keep-this-setting',
        ];
        RequestCache::clear();
    }

    /**
     * @return array<string,mixed>
     */
    private function preservedSnapshot(): array
    {
        $waf = WafSettings::fromWordPress()->all();
        $rate = RateLimitSettings::fromWordPress()->all();
        $login = LoginSecuritySettings::fromWordPress()->all();
        $challenge = HumanChallengeSettings::fromWordPress()->all(true);
        $scans = ScheduledScanSettings::fromWordPress()->sections();
        $rotation = LogRotationSettings::fromWordPress()->all();
        $hardening = HardeningSettings::fromWordPress()->all();

        return [
            'waf_disabled_rules' => $waf['disabled_rules'],
            'waf_plugin_whitelist' => $waf['plugin_whitelist'],
            'waf_proxy_header' => $waf['trusted_proxy_header'],
            'waf_proxy_cidrs' => $waf['trusted_proxy_cidrs'],
            'endpoint_profiles' => $rate['endpoint_profiles'],
            'two_factor_roles' => $login['two_factor_required_roles'],
            'session_policy' => $login['session_policy_enabled'],
            'session_roles' => $login['session_protected_roles'],
            'magic_login' => $login['magic_login_enabled'],
            'challenge_secret' => $challenge['secret_key_plain'],
            'file_scopes' => $scans['file']['scopes'],
            'file_max_files' => $scans['file']['max_files'],
            'database_depth' => $scans['database']['database_depth'],
            'scan_recipients' => $scans['file']['recipients'],
            'rotation_targets' => $rotation['targets'],
            'rotation_exclusions' => $rotation['excluded_file_logs'],
            'response_headers' => $hardening['response_headers'],
            'backup_storage' => $GLOBALS['shieldx_test_options']['shieldx_setup_mode_test_backup_storage'],
        ];
    }

    /**
     * @param array<string,array<int,string>> $groups
     */
    private static function flatten(array $groups): string
    {
        $parts = [];
        foreach ($groups as $group => $items) {
            $parts[] = (string) $group;
            foreach ($items as $item) {
                $parts[] = (string) $item;
            }
        }

        return implode("\n", $parts);
    }
}
