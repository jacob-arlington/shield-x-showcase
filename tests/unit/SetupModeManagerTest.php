<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\RequestCache;
use ShieldX\Core\SetupModeManager;
use ShieldX\Maintenance\LogRotationSettings;
use ShieldX\Maintenance\ScopedOptionChange;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\UserProfiler;
use ShieldX\Security\WafSettings;

final class SetupModeManagerTest extends TestCase
{
    public function testPreviewPreservesBrokenScanSections(): void
    {
        foreach (['bad', ['file' => 'bad']] as $sections) {
            $raw = ['sections' => $sections];
            update_option(ScheduledScanSettings::OPTION_NAME, $raw);
            RequestCache::clear();
            $result = (new SetupModeManager())->preview('extreme');
            self::assertSame($raw, get_option(ScheduledScanSettings::OPTION_NAME));
            self::assertStringContainsString('file scan schedule is unreadable', implode(' ', $result['warnings']));
            if (is_array($sections)) {
                $settings = ScheduledScanSettings::fromWordPress();
                self::assertTrue($settings->save(['sections' => ['database' => ['enabled' => true]]]));
                self::assertSame('bad', get_option(ScheduledScanSettings::OPTION_NAME)['sections']['file']);
                self::assertFalse($settings->section('file')['enabled']);
            }
        }
    }

    /**
     * Issue 1451: a missing setting can take its value from another setting. The profile must still be saved, and undone.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1451ProfilesCanBeAppliedToOlderHardeningSettings(): void
    {
        defined('ARRAY_A') || define('ARRAY_A', 'ARRAY_A');
        $name = HardeningSettings::OPTION_NAME;
        $GLOBALS['wpdb'] = new class {
            public $prefix = 'wp_';
            public $options = 'wp_options';
            public $last_error = '';

            public function prepare($sql, ...$names)
            {
                return $names;
            }

            public function get_results($names, $format)
            {
                $value = get_option($names[0], null);
                return $value === null ? [] : [['option_name' => $names[0], 'option_value' => serialize($value), 'autoload' => 'no']];
            }
        };
        $updates = new \ReflectionMethod(SetupModeManager::class, 'hardeningUpdates');
        if (PHP_VERSION_ID < 80100) {
            $updates->setAccessible(true);
        }
        $older = [
            'no saved option' => null,
            '1.0.x' => ['hide_wordpress_signature' => true, 'security_headers_enabled' => true, 'hsts_enabled' => false, 'disable_file_edit' => true, 'admin_gate_enabled' => false, 'admin_gate_key' => 'my-door'],
            '2.0.x' => ['block_xmlrpc' => false, 'block_author_scans' => false, 'admin_gate_enabled' => true, 'admin_gate_key' => 'my-door'],
            '2.0.x with author protection' => ['block_author_scans' => true, 'admin_gate_key' => 'my-door'],
            'ignored Jetpack choice' => ['block_xmlrpc' => false, 'allow_jetpack_xmlrpc' => true, 'block_author_scans' => false, 'admin_gate_key' => 'my-door'],
        ];
        foreach ($older as $label => $raw) {
            foreach (['normal', 'extreme', 'panic'] as $mode) {
                delete_option($name);
                if ($raw !== null) {
                    update_option($name, $raw, false);
                }
                RequestCache::clear();
                $current = HardeningSettings::fromWordPress();
                $desired = new HardeningSettings($updates->invoke(new SetupModeManager(), $current, SetupModeManager::profile($mode)['settings']));
                $plan = \ShieldX\Maintenance\HardeningOptionChange::plan($current, $desired);
                $stored = unserialize(base64_decode($plan['after']['value']), ['allowed_classes' => false]);
                $stored += ['admin_gate_key' => $desired->adminGateKey()];
                self::assertSame($desired->all(), (new HardeningSettings($stored))->all(), $label . ' ' . $mode);
                self::assertSame($current->blockUserEnumeration(), (new HardeningSettings($stored))->blockUserEnumeration(), $label);

                // The undo knows every written field, so it takes them all away again.
                $undone = $stored;
                foreach ($plan['scope']['fields'] as $field) {
                    if (count($field['path']) > 1) {
                        continue;
                    }
                    unset($undone[$field['path'][0]]);
                    if ($field['before']['exists']) {
                        $undone[$field['path'][0]] = $field['before']['value'];
                    }
                }
                self::assertSame($current->blockUserEnumeration(), (new HardeningSettings($undone))->blockUserEnumeration(), $label);
                self::assertSame(array_key_exists('block_user_enumeration', (array) $raw), array_key_exists('block_user_enumeration', $undone), $label);
            }
        }
        // Turning author protection off alone keeps the other protection.
        update_option($name, ['block_author_scans' => true, 'admin_gate_key' => 'my-door'], false);
        RequestCache::clear();
        $current = HardeningSettings::fromWordPress();
        $plan = \ShieldX\Maintenance\HardeningOptionChange::plan($current, new HardeningSettings(array_replace($current->all(), ['block_author_scans' => false])));
        self::assertSame(['block_author_scans', 'block_user_enumeration'], ScopedOptionChange::paths($plan['scope']));
    }

    /**
     * Issue 1434: a finished scan must not stop a Setup profile, and its history does not belong to the saved change.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testScanHistoryIsNotPartOfThePlannedSettings(): void
    {
        defined('ARRAY_A') || define('ARRAY_A', 'ARRAY_A');
        $name = ScheduledScanSettings::OPTION_NAME;
        $GLOBALS['wpdb'] = new class {
            /** @var string */
            public $prefix = 'wp_';
            /** @var string */
            public $options = 'wp_options';
            /** @var string */
            public $last_error = '';
            /** @var array<string,mixed>|null What another request stored after this one read the settings. */
            public $changed;

            public function prepare($sql, ...$names)
            {
                return $names;
            }

            public function get_results($names, $format)
            {
                $rows = [];
                foreach ($names as $name) {
                    $value = $this->changed ?? get_option($name, null);
                    if ($value !== null) {
                        $rows[] = ['option_name' => $name, 'option_value' => serialize($value), 'autoload' => 'no'];
                    }
                }
                return $rows;
            }
        };
        $method = new \ReflectionMethod(SetupModeManager::class, 'planScans');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $blocked = [];
        $plan = static function (string $mode) use ($method, &$blocked): ?array {
            RequestCache::clear();
            $warnings = [];
            $blocked = [];
            return $method->invokeArgs(new SetupModeManager(), [SetupModeManager::profile($mode)['settings'], &$warnings, &$blocked]);
        };
        $after = static function (array $plan): array {
            return unserialize(base64_decode($plan['after']['value']), ['allowed_classes' => false]);
        };

        ScheduledScanSettings::fromWordPress();
        update_option($name, $after($plan('normal')), false);
        self::assertNull($plan('normal'));

        // The real writer stores one result. An older version left an older result in the settings.
        self::assertTrue(ScheduledScanSettings::fromWordPress()->recordRun(['scan_id' => 'new', 'status' => 'completed', 'issues_found' => 4], true, 'database'));
        $stored = get_option($name);
        $stored['sections']['database']['last_scan_id'] = 'old';
        update_option($name, $stored, false);
        self::assertSame('new', ScheduledScanSettings::fromWordPress(false)->section('database')['last_scan_id']);

        self::assertNull($plan('normal'));
        $change = $plan('extreme');
        self::assertNotNull($change);
        self::assertSame(['sections.file.recurrence', 'sections.database.recurrence', 'sections.vulnerability.recurrence'], ScopedOptionChange::paths($change['scope']));
        self::assertSame('old', $after($change)['sections']['database']['last_scan_id']);

        // A scan that finishes while the backup is made does not touch the prepared change. A changed setting does.
        ScheduledScanSettings::fromWordPress()->recordRun(['scan_id' => 'later', 'status' => 'completed'], false, 'file');
        self::assertSame($after($change), ScopedOptionChange::planPrepared($name, $change['scope'])['values']);
        $stored['sections']['file']['recurrence'] = 'weekly';
        $GLOBALS['wpdb']->changed = $stored;
        try {
            ScopedOptionChange::planPrepared($name, $change['scope']);
            self::fail('A changed schedule must stop the prepared change.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed while their backup was pending', $error->getMessage());
        }
        try {
            $plan('extreme');
            self::fail('A changed schedule must stop the plan.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed before the save', $error->getMessage());
        }
        $GLOBALS['wpdb']->changed = null;

        // A switched off scan of all files that has run keeps its selection. One that never ran gets the default places.
        $stored['sections']['file'] = ['enabled' => false, 'scopes' => []];
        update_option($name, $stored, false);
        self::assertSame([], $after($plan('normal'))['sections']['file']['scopes']);
        delete_option('shieldx_scheduled_scan_last_run_file');
        self::assertContains('uploads', $after($plan('normal'))['sections']['file']['scopes']);

        // A section that cannot be read stays as it is, and the others still get the profile.
        $stored['sections']['file'] = 'bad';
        update_option($name, $stored, false);
        $saved = $after($plan('extreme'))['sections'];
        self::assertSame(['bad', 'twicedaily'], [$saved['file'], $saved['database']['recurrence']]);
        self::assertSame(['file' => true], $blocked);
    }

    public function testSkippedScanGroupIsNotApplied(): void
    {
        update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => array_fill_keys(ScheduledScanSettings::types(), ['recipients' => ['bad']])]);
        RequestCache::clear();
        $method = new \ReflectionMethod(SetupModeManager::class, 'applySchedules');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $warnings = [];
        self::assertFalse($method->invokeArgs(new SetupModeManager(), [SetupModeManager::profile('extreme')['settings'], &$warnings]));
        self::assertCount(3, $warnings);
    }

    public function testBrokenRotationSwitchBlocksSetup(): void
    {
        update_option(LogRotationSettings::OPTION_NAME, ['enabled' => 'typo']);
        $manager = new SetupModeManager();
        self::assertStringContainsString('log rotation', implode(' ', $manager->preview('extreme')['warnings']));
        $method = new \ReflectionMethod(SetupModeManager::class, 'applyLogRotation');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $this->expectException(\RuntimeException::class);
        $method->invoke($manager, SetupModeManager::profile('extreme')['settings']);
    }

    public function testStaleTimeoutEditPreservesNewEmail(): void
    {
        $first = LoginSecuritySettings::fromWordPress();
        RequestCache::clear();
        self::assertTrue(LoginSecuritySettings::fromWordPress()->save(['recovery_email' => 'updated@example.org']));
        self::assertTrue($first->save(['session_idle_timeout' => 1800]));
        self::assertSame('updated@example.org', get_option(LoginSecuritySettings::OPTION_NAME)['recovery_email']);
    }

    public function testPreviewNamesPreservedFileLocations(): void
    {
        foreach (['plugins', 'uploads'] as $scope) {
            update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => ['file' => ['scopes' => [$scope]]]]);
            RequestCache::clear();
            $preview = (new SetupModeManager())->preview('extreme');
            self::assertStringContainsString($scope, $preview['will_change']['Scans and Logs'][0]);
        }
    }

    public function testInvalidFileRecipientsDoNotBlockOtherScans(): void
    {
        update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => ['file' => ['scopes' => ['plugins'], 'recipients' => ['bad']]]]);
        RequestCache::clear();
        $manager = new SetupModeManager();
        $preview = $manager->preview('extreme');
        self::assertStringContainsString('report recipients', implode(' ', $preview['warnings']));
        $method = new \ReflectionMethod($manager, 'applySchedules');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $warnings = [];
        $method->invokeArgs($manager, [SetupModeManager::profile('extreme')['settings'], &$warnings]);
        RequestCache::clear();
        $settings = ScheduledScanSettings::fromWordPress();
        self::assertFalse($settings->enabled('file'));
        self::assertTrue($settings->enabled('database'));
        self::assertTrue($settings->enabled('vulnerability'));
        self::assertStringContainsString('report recipients', implode(' ', $warnings));
    }

    public function testPreviewShowsChallengePlacements(): void
    {
        HumanChallengeSettings::fromWordPress()->saveGeneratedStandaloneDefaults();
        foreach (['extreme' => 'Off', 'panic' => 'On'] as $mode => $expected) {
            $preview = (new SetupModeManager())->preview($mode);
            $lines = $preview['will_change']['Human Challenge'];
            self::assertNotEmpty(preg_grep('/^Firewall challenge.*' . $expected . '\\.$/', $lines));
            self::assertNotEmpty(preg_grep('/^Full-screen login.*' . $expected . '\\.$/', $lines));
        }
    }

    public function testLockdownNeedsAffirmativeInput(): void
    {
        $manager = new SetupModeManager();
        foreach (['false', 'off', false, 'unknown'] as $value) {
            self::assertFalse($manager->preview('panic', ['apply_lockdown' => $value])['lockdown_requested']);
        }
        self::assertTrue($manager->preview('panic', ['apply_lockdown' => '1'])['lockdown_requested']);
    }

    public function testSetupDoesNotExpandUnreadableScopes(): void
    {
        update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => ['file' => ['enabled' => true, 'scopes' => null]]]);
        foreach (['extreme', 'panic'] as $mode) {
            $state = (new SetupModeManager())->apply($mode, ['create_restore_point' => false]);
            RequestCache::clear();
            self::assertFalse(ScheduledScanSettings::fromWordPress()->enabled());
            self::assertNotEmpty(preg_grep('/file scans remain paused/', $state['warnings']));
            self::assertTrue(ScheduledScanSettings::fromWordPress()->enabled('database'));
        }
        $scan = ScheduledScanSettings::fromWordPress();
        self::assertTrue($scan->save(['enabled' => true, 'scopes' => ['plugins']]));
        self::assertTrue($scan->enabled());
    }

    public function testDisplayExactLoginSeconds(): void
    {
        update_option(RateLimitSettings::OPTION_NAME, ['login_window_seconds' => 90, 'login_lockout_seconds' => 119]);
        RequestCache::clear();
        $preview = (new SetupModeManager())->preview('extreme');
        $text = implode(' ', $preview['will_change']['Rate Limiting']);
        self::assertStringContainsString('90 seconds', $text);
        self::assertStringContainsString('119 seconds to 30 minutes', $text);
    }

    public function testRatePreviewShowsEnablingBothControls(): void
    {
        update_option(RateLimitSettings::OPTION_NAME, ['request_rate_enabled' => false, 'login_protection_enabled' => false]);
        RequestCache::clear();
        $preview = (new SetupModeManager())->preview('extreme');
        $text = implode(' ', $preview['will_change']['Rate Limiting']);
        self::assertStringContainsString('Request rate limiting: Off to On', $text);
        self::assertStringContainsString('Login throttling: Off to On', $text);
    }

    public function testPreviewExplainsScriptConcatenation(): void
    {
        update_option(HardeningSettings::OPTION_NAME, ['disable_admin_scripts_concatenation' => false]);
        RequestCache::clear();
        $preview = (new SetupModeManager())->preview('extreme');
        self::assertStringContainsString('Admin script concatenation: On to Off', implode(' ', $preview['will_change']['Hardening']));
    }

    public function testPreviewIncludesBurstWindow(): void
    {
        update_option(RateLimitSettings::OPTION_NAME, ['burst_limit' => 85, 'burst_window_seconds' => 25]);
        RequestCache::clear();
        $preview = (new SetupModeManager())->preview('extreme');
        self::assertStringContainsString('85 / 25s to 25 / 10s', implode(' ', $preview['will_change']['Rate Limiting']));
    }

    public function testModesKeepTheCartRefreshSwitch(): void
    {
        foreach ([true, false] as $on) {
            update_option(RateLimitSettings::OPTION_NAME, ['limit_cart_refreshes_early' => $on, 'request_limit' => 120]);
            RequestCache::clear();
            $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
            self::assertContains('Rate Limiting', $state['managed_areas']);
            RequestCache::clear();
            self::assertSame(90, RateLimitSettings::fromWordPress()->requestLimit());
            self::assertSame($on, RateLimitSettings::fromWordPress()->limitsCartRefreshesEarly());
        }
    }

    public function testRefusedSettingsAreExcludedFromManagedAreas(): void
    {
        foreach ([LoginSecuritySettings::OPTION_NAME => 'Login Security', RateLimitSettings::OPTION_NAME => 'Rate Limiting', HardeningSettings::OPTION_NAME => 'Hardening'] as $option => $area) {
            update_option($option, ['enabled' => false, 'burst_limit' => 85, 'disable_admin_scripts_concatenation' => false]);
            RequestCache::clear();
            $GLOBALS['shieldx_test_refused_writes'] = [$option];
            try {
                $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
                self::assertNotContains($area, $state['managed_areas']);
                self::assertStringContainsString($area, implode(' ', $state['warnings']));
            } finally {
                $GLOBALS['shieldx_test_refused_writes'] = [];
            }
        }
    }

    public function testProvisionerWithoutConfigurationWarns(): void
    {
        $state = (new SetupModeManager(null, static fn() => false))->apply('extreme', ['create_restore_point' => false]);
        self::assertNotContains('Human Challenge', $state['managed_areas']);
        self::assertStringContainsString('Human Challenge', implode(' ', $state['warnings']));
    }

    public function testSetupPreservesBrokenExclusions(): void
    {
        $stored = ['enabled' => false, 'excluded_file_logs' => 'keep.log'];
        update_option(LogRotationSettings::OPTION_NAME, $stored);
        $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
        self::assertSame($stored, get_option(LogRotationSettings::OPTION_NAME));
        self::assertNotContains('Log Rotation', $state['managed_areas']);
    }

    public function testRotationRefusalIsReported(): void
    {
        (new LogRotationSettings())->save(['enabled' => false, 'targets' => ['file_daily_logs'], 'retention_days' => 60]);
        $GLOBALS['shieldx_test_refused_writes'] = [LogRotationSettings::OPTION_NAME];
        try {
            $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
            self::assertNotContains('Log Rotation', $state['managed_areas']);
            self::assertStringContainsString('Log Rotation could not be applied', implode(' ', $state['warnings']));
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
    }

    public function testSetupStateRefusalIsReported(): void
    {
        $GLOBALS['shieldx_test_refused_writes'] = [SetupModeManager::OPTION_NAME];
        try {
            $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
            self::assertStringContainsString('Setup mode state could not be saved', implode(' ', $state['warnings']));
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
    }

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

    public function testPreviewReportsActualResponseHeaderCount(): void
    {
        $headers = array_fill_keys(HardeningSettings::responseHeaderKeys(), false);
        update_option(HardeningSettings::OPTION_NAME, ['response_headers' => $headers]);
        $preview = (new SetupModeManager())->preview('extreme');
        self::assertStringContainsString('0 of ' . count($headers) . ' enabled', implode(' ', $preview['will_change']['Hardening']));
    }

    public function testSetupPreservesIndependentEnumerationChoice(): void
    {
        update_option(HardeningSettings::OPTION_NAME, ['block_user_enumeration' => false, 'block_author_scans' => false]);
        (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
        $settings = HardeningSettings::fromWordPress()->all();
        self::assertTrue($settings['block_author_scans']);
        self::assertFalse($settings['block_user_enumeration']);
    }

    public function testRotationActivationAppearsEvenWithSameLimit(): void
    {
        self::assertTrue((new LogRotationSettings())->save(['enabled' => false, 'retention_days' => 14, 'targets' => ['file_daily_logs']]));
        $preview = (new SetupModeManager())->preview('extreme');
        self::assertStringContainsString('Log rotation will be enabled for File logs', implode(' ', $preview['will_change']['Scans and Logs']));
    }

    public function testPreviewAccountsForTrustedXmlRpc(): void
    {
        foreach ([true, false] as $trusted) {
            update_option(HardeningSettings::OPTION_NAME, ['block_xmlrpc' => true, 'allow_jetpack_xmlrpc' => $trusted]);
            RequestCache::clear();
            foreach (['extreme', 'panic'] as $mode) {
                $preview = (new SetupModeManager())->preview($mode);
                $text = self::flatten($preview['will_change']);
                self::assertStringContainsString($trusted ? 'except for verified Jetpack' : 'XML-RPC is blocked.', $text);
            }
        }
    }

    public function testForceSslOnlyMovesToChangesWhenEnabledBySetup(): void
    {
        require_once dirname(__DIR__) . '/fixtures/setup-https.php';
        try {
            foreach ([[true, false], [false, false], [true, true]] as [$secure, $enabled]) {
                $GLOBALS['shieldx_test_setup_ssl'] = $secure;
                update_option(HardeningSettings::OPTION_NAME, ['force_ssl_enabled' => $enabled]);
                RequestCache::clear();
                $preview = (new SetupModeManager())->preview('extreme');
                self::assertSame($secure && !$enabled, strpos(self::flatten($preview['will_change']), 'Force SSL') !== false);
                self::assertSame(!$secure || $enabled, strpos(self::flatten($preview['will_preserve']), 'Force SSL') !== false);
            }
        } finally {
            unset($GLOBALS['shieldx_test_setup_ssl']);
        }
    }

    public function testPreviewIncludesEveryPlannedScan(): void
    {
        $preview = (new SetupModeManager())->preview('extreme');
        $text = self::flatten($preview['will_change']);
        foreach (['file', 'database', 'vulnerability'] as $type) {
            self::assertStringContainsString('Scheduled ' . $type . ' scans', $text);
        }
        self::assertSame(3, substr_count($text, 'enabled (twice daily)'));
        self::assertStringContainsString('vulnerability scans: disabled', $text);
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

    public function testLoginPreviewSeparatesWindowAndLockout(): void
    {
        update_option(RateLimitSettings::OPTION_NAME, ['login_window_seconds' => 300]);
        RequestCache::clear();
        $preview = (new SetupModeManager())->preview('extreme');
        $text = implode(' ', $preview['will_change']['Rate Limiting']);
        self::assertStringContainsString('3 failures / 15 minutes', $text);
        self::assertStringContainsString('15 minutes to 30 minutes', $text);
    }

    public function testPreviewShowsSignatureChange(): void
    {
        update_option(HardeningSettings::OPTION_NAME, ['hide_wordpress_signature' => false]);
        RequestCache::clear();
        $preview = (new SetupModeManager())->preview('extreme');
        self::assertStringContainsString('WordPress signature: Visible to Hidden', implode(' ', $preview['will_change']['Hardening']));
    }
}
