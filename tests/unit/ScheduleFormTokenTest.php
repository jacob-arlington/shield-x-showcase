<?php

declare(strict_types=1);

namespace ShieldX\Admin {
    function esc_html(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    }

    function wp_die(string $message): void
    {
        throw new \RuntimeException($message);
    }

    function add_query_arg(array $args, string $url): string
    {
        return $url . '&' . http_build_query($args);
    }

    function wp_safe_redirect(string $url): void
    {
        throw new \UnexpectedValueException($url);
    }

    function sanitize_textarea_field(string $value): string
    {
        return sanitize_text_field($value);
    }

    function check_admin_referer(string $action): void
    {
        if (!wp_verify_nonce($_POST['_wpnonce'] ?? '', $action)) {
            throw new \RuntimeException('Invalid test nonce');
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Admin\AdminPage;
    use ShieldX\Core\RequestCache;
    use ShieldX\Maintenance\ScheduledBackupSettings;
    use ShieldX\Maintenance\ScheduledRestorePointSettings;
    use ShieldX\Scanner\ScheduledScanSettings;

    final class ScheduleFormTokenTest extends TestCase
    {
        public function testInvalidDurationCannotPartiallySaveLoginSettings(): void
        {
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            $before = ['session_maximum_age' => 3600, 'session_idle_timeout' => 930];
            update_option($key, $before);
            RequestCache::clear();
            \ShieldX\Security\LoginSecuritySettings::fromWordPress();
            $before = get_option($key);
            foreach (['bad', '2592001', '3599'] as $invalid) {
                try {
                    $this->submitLogin(['session_maximum_age_seconds' => $invalid, 'session_idle_timeout_seconds' => '1800']);
                    self::fail('Invalid duration accepted');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('session duration', $error->getMessage());
                }
                self::assertSame($before, get_option($key));
            }
        }

        public function testRefusedWritesCannotEnableGateOrLockdownInCache(): void
        {
            $gate = \ShieldX\Security\HardeningSettings::OPTION_NAME;
            $lockdown = \ShieldX\Security\LockdownSettings::OPTION_NAME;
            update_option($gate, ['admin_gate_key' => 'examplegate', 'admin_gate_enabled' => false]);
            update_option($lockdown, ['enabled' => false]);
            RequestCache::clear();
            $GLOBALS['shieldx_test_refused_writes'] = [$gate, $lockdown];
            try {
                $settings = \ShieldX\Security\HardeningSettings::fromWordPress();
                self::assertFalse($settings->save(true, true, 'examplegate', false, false, []));
                self::assertFalse($settings->adminGateEnabled());
                self::assertFalse(\ShieldX\Security\HardeningSettings::fromWordPress()->adminGateEnabled());
                $policy = \ShieldX\Security\LockdownSettings::fromWordPress();
                self::assertFalse($policy->markEnabled([]));
                self::assertFalse($policy->enabled());
                self::assertFalse(\ShieldX\Security\LockdownSettings::fromWordPress()->enabled());
            } finally {
                $GLOBALS['shieldx_test_refused_writes'] = [];
            }
        }

        public function testGateAndLockdownDoNotStripCharactersToCreateDifferentValues(): void
        {
            self::assertFalse(\ShieldX\Security\HardeningSettings::isValidAdminGateKey('example gate'));
            self::assertTrue(\ShieldX\Security\HardeningSettings::isValidAdminGateKey('examplegate'));
            $policy = \ShieldX\Security\LockdownSettings::normalizePolicy(['allowlist' => ["media/\u{65e5}\u{672c}", 'my folder', 'reports/2024']]);
            self::assertSame(['reports/2024'], $policy['allowlist']);
        }

        public function testProfilesPreserveMissingRowsAndRejectMalformedForms(): void
        {
            $prior = $_POST;
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $rate = new \ReflectionMethod(AdminPage::class, 'postedRateLimitProposal');
            $hardening = new \ReflectionMethod(AdminPage::class, 'postedHardeningProposal');
            if (PHP_VERSION_ID < 80100) {
                $rate->setAccessible(true);
            }
            if (PHP_VERSION_ID < 80100) {
                $hardening->setAccessible(true);
            }
            $name = \ShieldX\Security\RateLimitSettings::ENDPOINT_PROFILES[0];
            $row = ['mode' => 'enforce', 'enabled' => true];
            $current = (new \ShieldX\Security\RateLimitSettings(['endpoint_profiles' => [$name => $row]]))->all();
            try {
                $_POST = ['endpoint_profiles' => [], 'force_ssl_enabled' => 'false'];
                self::assertTrue($rate->invoke($page, $current)['endpoint_profiles'][$name]['enabled']);
                $settings = new \ShieldX\Security\HardeningSettings([]);
                self::assertFalse($hardening->invoke($page, $settings)->forceSslEnabled());
                $_POST = ['endpoint_profiles' => [$name => ['enabled' => '0'] + $row]];
                self::assertFalse($rate->invoke($page, $current)['endpoint_profiles'][$name]['enabled']);
                foreach ([['request_limit' => '12.99'], ['burst_limit' => '1e3'], ['request_window_seconds' => '9'],
                    ['endpoint_profiles' => [$name => ['mode' => 'enforce']]],
                    ['endpoint_profiles' => [$name => ['limit' => '12.99'] + $row]],
                    ['request_rate_mode' => 'bad'], ['endpoint_profiles' => [$name => 'bad']],
                    ['endpoint_profiles' => [$name => ['mode' => 'bad']]], ['response_headers' => 'bad'],
                    ['response_headers' => ['mime_type_protection', []]]] as $post) {
                    $_POST = $post;
                    try {
                        if (isset($post['response_headers'])) {
                            $hardening->invoke($page, $settings);
                        } else {
                            $rate->invoke($page, $current);
                        }
                        self::fail('Malformed form accepted');
                    } catch (\RuntimeException $error) {
                        self::assertStringContainsString('Invalid', $error->getMessage());
                    }
                }
            } finally {
                $_POST = $prior;
            }
        }

        public function testUninstallOptOutAndRefusedWrite(): void
        {
            $key = \ShieldX\Core\Uninstaller::PURGE_DATA_OPTION;
            update_option($key, '1');
            $this->submitForm('saveUninstallSettings', 'shieldx_save_uninstall_settings', ['purge_data_on_uninstall' => '0']);
            self::assertFalse(\ShieldX\Core\Uninstaller::purgeDataOnUninstall());
            update_option($key, '1');
            $GLOBALS['shieldx_test_refused_writes'] = [$key];
            try {
                $this->expectException(\RuntimeException::class);
                $this->expectExceptionMessage('Uninstall settings could not be saved');
                $this->submitForm('saveUninstallSettings', 'shieldx_save_uninstall_settings', []);
            } finally {
                $GLOBALS['shieldx_test_refused_writes'] = [];
                self::assertTrue(\ShieldX\Core\Uninstaller::purgeDataOnUninstall());
                delete_option($key);
            }
        }

        public function testInvalidFormSectionsAndSwitchesPreserveExistingChoices(): void
        {
            foreach ([
                ['saveLoginSecuritySettings', 'shieldx_save_login_security', \ShieldX\Security\LoginSecuritySettings::OPTION_NAME, ['shieldx_login_settings_section' => 'gatee']],
                ['saveScanSettings', 'shieldx_save_scan_settings', ScheduledScanSettings::OPTION_NAME, ['scheduled_scan_type' => 'database', 'scheduled_scan_enabled' => 'bad']],
                ['saveRestorePointSchedule', 'shieldx_save_restore_point_schedule', ScheduledRestorePointSettings::OPTION_NAME, ['scheduled_restore_point_include_database' => ['1']]],
            ] as [$method, $nonce, $key, $fields]) {
                $original = ['enabled' => true, 'include_database' => true];
                update_option($key, $original);
                if ($key === ScheduledScanSettings::OPTION_NAME) {
                    RequestCache::clear();
                    ScheduledScanSettings::fromWordPress()->save(['sections' => ['database' => ['enabled' => true]]]);
                    $original = get_option($key);
                } elseif ($key === ScheduledRestorePointSettings::OPTION_NAME) {
                    RequestCache::clear();
                    ScheduledRestorePointSettings::fromWordPress()->save($original);
                    $original = get_option($key);
                }
                try {
                    $this->submitForm($method, $nonce, $fields);
                    self::fail('Invalid submission accepted');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('Invalid', $error->getMessage());
                    self::assertSame($original, get_option($key));
                } finally {
                    delete_option($key);
                }
            }
        }

        public function testFalseMailSwitchesDoNotDispatch(): void
        {
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            update_option($key, ['enabled' => true, 'two_factor_required_roles' => ['administrator']]);
            $url = $this->submitLogin([
                'login_security_enabled' => '1', 'two_factor_required_roles' => ['administrator'],
                'send_recovery_email' => '0', 'send_2fa_setup_emails' => 'false',
            ]);
            self::assertStringContainsString('shieldx_saved', $url);
            self::assertStringNotContainsString('shieldx_email_', $url);
            self::assertStringNotContainsString('shieldx_2fa_invites_', $url);
            delete_option($key);
        }

        public function testInvalidTransferCountsAndErrors(): void
        {
            foreach ([ScheduledBackupSettings::class => 'rows_exported', ScheduledRestorePointSettings::class => 'files'] as $class => $field) {
                $settings = new $class([]);
                self::assertTrue($settings->recordRun(['status' => 'completed', $field => '5x', 'warning_count' => -1], false));
                $run = get_option($class::LAST_RUN_OPTION);
                self::assertNull($run['last_' . $field]);
                self::assertNull($run['last_warning_count']);
                self::assertTrue($settings->recordRun(['status' => 'failed', 'error' => new \stdClass()], false));
                self::assertSame('failed', get_option($class::LAST_RUN_OPTION)['last_status']);
                delete_option($class::LAST_RUN_OPTION);
            }
        }

        public function testInvalidRetentionModeKeepsCountLimit(): void
        {
            $key = \ShieldX\Maintenance\RestorePointSettings::OPTION_NAME;
            $original = ['retention_mode' => 'count', 'retention_count' => 5];
            update_option($key, $original);
            foreach ([[], ['restore_retention_mode' => 'bad']] as $post) {
                $url = $this->submitForm('saveRestorePointPolicy', 'shieldx_save_restore_point_policy', $post);
                self::assertStringContainsString('shieldx_backup_error', $url);
                self::assertSame($original, get_option($key));
            }
        }

        public function testInvalidSwitchCannotDisableBackups(): void
        {
            $original = ['enabled' => true, 'email_reports_enabled' => true];
            update_option(ScheduledBackupSettings::OPTION_NAME, $original);
            RequestCache::clear();
            ScheduledBackupSettings::fromWordPress();
            $original = get_option(ScheduledBackupSettings::OPTION_NAME);
            foreach (['scheduled_backup_enabled' => 'bad', 'email_reports_enabled' => ['1']] as $key => $value) {
                try {
                    $this->submitForm('saveBackupSettings', 'shieldx_save_backup_settings', [$key => $value]);
                    self::fail('Expected invalid backup switch to stop the save.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('Invalid checkbox', $error->getMessage());
                }
                self::assertSame($original, get_option(ScheduledBackupSettings::OPTION_NAME));
            }
        }

        private function settingsRevision(string $form): string
        {
            RequestCache::clear();
            $method = new \ReflectionMethod(AdminPage::class, 'settingsRevision');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return (string) $method->invoke(null, $form);
        }

        /** Issue 1419: an old log or file type page must not remove what was added after it was opened. */
        public function testIssue1419OldListPagesSaveNothing(): void
        {
            $logs = \ShieldX\Maintenance\LogRotationSettings::OPTION_NAME;
            $types = \ShieldX\Core\FileTypeSettings::OPTION_NAME;
            update_option($logs, ['enabled' => true, 'excluded_file_logs' => []]);
            update_option($types, ['backup' => ['jpg']]);
            $old = ['log' => $this->settingsRevision('log_rotation'), 'types' => $this->settingsRevision('file_types')];
            update_option($logs, ['enabled' => true, 'excluded_file_logs' => ['wp-content/keep.log']]);
            update_option($types, ['backup' => ['jpg', 'pdf']]);
            foreach ([$old, ['log' => '', 'types' => '']] as $revision) {
                foreach ([[], ['rotate_now' => '1']] as $button) {
                    $url = $this->submitRotation(['shieldx_settings_revision' => $revision['log']] + $button);
                    self::assertStringContainsString('shieldx_settings_changed', $url);
                    self::assertStringNotContainsString('shieldx_log_rotation_saved', $url);
                    self::assertSame(['wp-content/keep.log'], get_option($logs)['excluded_file_logs']);
                }
                $url = $this->submitForm('saveFileTypeSettings', 'shieldx_save_file_type_settings', ['malware_file_types' => ['php'], 'backup_file_types' => ['jpg'], 'shieldx_settings_revision' => $revision['types']]);
                self::assertStringContainsString('shieldx_settings_changed', $url);
                self::assertSame(['jpg', 'pdf'], get_option($types)['backup']);
            }
            self::assertStringContainsString('shieldx_log_rotation_saved', $this->submitRotation(['log_excluded_file_logs' => 'wp-content/keep.log']));
        }

        private function submitRotation(array $post): string
        {
            return $this->submitForm('saveLogRotationSettings', 'shieldx_save_log_rotation', $post + [
                'log_rotation_enabled' => '1', 'log_retention_days' => '90', 'log_max_files' => '90',
                'log_rotation_targets' => ['file_daily_logs'], 'log_excluded_file_logs' => '',
                'shieldx_settings_revision' => $this->settingsRevision('log_rotation'),
            ]);
        }

        public function testExplicitZeroDisablesRotation(): void
        {
            $key = \ShieldX\Maintenance\LogRotationSettings::OPTION_NAME;
            update_option($key, ['enabled' => true]);
            self::assertStringContainsString('shieldx_log_rotation_saved', $this->submitRotation(['log_rotation_enabled' => '0']));
            self::assertFalse(get_option($key)['enabled']);
        }

        public function testMalformedRotationTargetsPreserveSelection(): void
        {
            $key = \ShieldX\Maintenance\LogRotationSettings::OPTION_NAME;
            $original = ['enabled' => false, 'targets' => ['file_daily_logs']];
            update_option($key, $original);
            foreach (['file_daily_logs', ['file_daily_logs', ['scan_history']]] as $targets) {
                try {
                    $this->submitRotation(['log_rotation_targets' => $targets]);
                    self::fail('Expected invalid rotation target list to stop the save.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('could not be saved', $error->getMessage());
                }
                self::assertSame($original, get_option($key));
            }
        }

        private function submitLogin(array $fields): string
        {
            RequestCache::clear();
            $revision = new \ReflectionMethod(\ShieldX\Admin\AdminPage::class, 'loginPolicyRevision');
            if (PHP_VERSION_ID < 80100) {
                $revision->setAccessible(true);
            }
            $fields += ['shieldx_login_policy_revision' => $revision->invoke(null, \ShieldX\Security\LoginSecuritySettings::fromWordPress()->all())];
            return $this->submitForm('saveLoginSecuritySettings', 'shieldx_save_login_security', $fields);
        }

        public function testLoginDurationsSurviveRoundTrip(): void
        {
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            update_option($key, ['session_maximum_age' => 3600, 'session_idle_timeout' => 930]);
            $this->submitLogin(['session_maximum_age_days' => '1', 'session_idle_timeout_minutes' => '16']);
            self::assertSame(3600, get_option($key)['session_maximum_age']);
            self::assertSame(930, get_option($key)['session_idle_timeout']);
            $this->submitLogin(['session_maximum_age_seconds' => '7200', 'session_idle_timeout_seconds' => '941']);
            self::assertSame(7200, get_option($key)['session_maximum_age']);
            self::assertSame(941, get_option($key)['session_idle_timeout']);
        }

        public function testCartRefreshSwitchIsSavedByItsFormAndKeptByTheLockoutForm(): void
        {
            $key = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
            $backups = \ShieldX\Maintenance\RestorePointSettings::OPTION_NAME;
            $priorBackups = get_option($backups, null);
            $class = \ShieldX\Admin\AdminPage::class;
            $page = (new \ReflectionClass($class))->newInstanceWithoutConstructor();
            $proposal = new \ReflectionMethod($class, 'postedRateLimitProposal');
            $revision = new \ReflectionMethod($class, 'loginRateRevision');
            if (PHP_VERSION_ID < 80100) {
                $proposal->setAccessible(true);
                $revision->setAccessible(true);
            }
            $prior = $_POST;
            try {
                foreach ([[['request_rate_enabled' => '1', 'limit_cart_refreshes_early' => '1'], false, true],
                    [['request_rate_enabled' => '1'], true, false], [[], true, true], [[], false, false]] as [$post, $before, $after]) {
                    $_POST = $post;
                    $current = (new \ShieldX\Security\RateLimitSettings(['limit_cart_refreshes_early' => $before]))->all();
                    self::assertSame($after, $proposal->invoke($page, $current)['limit_cart_refreshes_early']);
                }
                $_POST = $prior;
                update_option($key, ['limit_cart_refreshes_early' => true, 'login_failure_limit' => 5]);
                // This test is about the setting; automatic backups have their own tests.
                update_option($backups, ['enabled' => false]);
                RequestCache::clear();
                $url = $this->submitForm('saveLoginSecuritySettings', 'shieldx_save_login_security', [
                    'shieldx_login_settings_section' => 'lockout', 'login_protection_enabled' => '1', 'login_failure_limit' => '7',
                    'shieldx_login_rate_revision' => $revision->invoke(null, \ShieldX\Security\RateLimitSettings::fromWordPress()->all()),
                ]);
                self::assertStringContainsString('shieldx_targeted_status=unprotected', $url);
                self::assertSame(7, get_option($key)['login_failure_limit']);
                self::assertTrue(get_option($key)['limit_cart_refreshes_early']);
            } finally {
                $_POST = $prior;
                delete_option($key);
                $priorBackups === null ? delete_option($backups) : update_option($backups, $priorBackups);
                RequestCache::clear();
            }
        }

        public function testExplicitZeroDisablesMagicLogin(): void
        {
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            update_option($key, ['magic_login_enabled' => true]);
            $this->submitLogin(['magic_login_enabled' => '0']);
            self::assertFalse(get_option($key)['magic_login_enabled']);
        }

        public function testLoginPolicyRejectsStaleFormsRoleMapsAndAdminRecoveryAddress(): void
        {
            update_option('admin_email', 'admin@example.org');
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            update_option($key, ['recovery_email' => 'ops@example.org', 'session_protected_roles' => ['editor']]);
            RequestCache::clear();
            \ShieldX\Security\LoginSecuritySettings::fromWordPress();
            $original = get_option($key);
            foreach ([
                ['shieldx_login_policy_revision' => 'stale'],
                ['session_protected_roles' => ['editor' => '1']],
                ['recovery_email' => 'admin@example.org', 'send_recovery_email' => '1'],
            ] as $post) {
                $url = $this->submitLogin($post + ['magic_login_enabled' => '1']);
                self::assertStringNotContainsString('shieldx_saved', $url);
                self::assertSame($original, get_option($key));
            }
        }

        public function testScalarRolesCannotClearProtection(): void
        {
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            $original = ['two_factor_required_roles' => ['administrator'], 'session_protected_roles' => ['editor']];
            update_option($key, $original);
            RequestCache::clear();
            \ShieldX\Security\LoginSecuritySettings::fromWordPress();
            $stored = get_option($key);
            foreach (array_keys($original) as $field) {
                self::assertStringContainsString('shieldx_login_security_error', $this->submitLogin([$field => $original[$field][0]]));
                self::assertSame($stored, get_option($key));
            }
        }

        public function testLoginWriteFailureIsReported(): void
        {
            $key = \ShieldX\Security\LoginSecuritySettings::OPTION_NAME;
            update_option($key, ['session_maximum_age' => 3600]);
            $before = $GLOBALS['shieldx_test_refused_writes'] ?? [];
            $GLOBALS['shieldx_test_refused_writes'] = [$key];
            try {
                $url = $this->submitLogin(['session_maximum_age_days' => '3', 'send_recovery_email' => '1']);
                self::assertStringContainsString('shieldx_login_security_error', $url);
                self::assertStringNotContainsString('shieldx_saved', $url);
                self::assertSame(3600, get_option($key)['session_maximum_age']);
            } finally {
                $GLOBALS['shieldx_test_refused_writes'] = $before;
            }
        }

        public function testIncompleteChallengeFormPreservesLogin(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(AdminPage::class, 'saveHumanChallengeSettingsFromPost');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $option = \ShieldX\Security\HumanChallengeSettings::OPTION_NAME;
            $before = $_POST;
            update_option($option, ['login_enabled' => true, 'password_reset_enabled' => true]);
            RequestCache::clear();
            try {
                $_POST = [];
                $method->invoke($page, ['login']);
                self::assertTrue(get_option($option)['login_enabled']);
                $_POST = ['human_challenge_login_complete' => '1'];
                $method->invoke($page, ['login']);
                self::assertFalse(get_option($option)['login_enabled']);
            } finally {
                $_POST = $before;
            }
        }

        public function testChallengeHonorsExplicitZero(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(AdminPage::class, 'saveHumanChallengeSettingsFromPost');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $option = \ShieldX\Security\HumanChallengeSettings::OPTION_NAME;
            $before = $_POST;
            update_option($option, ['waf_enabled' => true]);
            RequestCache::clear();
            try {
                $_POST = ['human_challenge_waf_enabled' => '0'];
                $method->invoke($page, ['waf']);
                self::assertFalse(get_option($option)['waf_enabled']);
            } finally {
                $_POST = $before;
            }
        }

        public function testBadTimeoutPreservesWorkingValue(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(AdminPage::class, 'saveHumanChallengeSettingsFromPost');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $option = \ShieldX\Security\HumanChallengeSettings::OPTION_NAME;
            $before = $_POST;
            update_option($option, ['timeout_seconds' => 12]);
            RequestCache::clear();
            try {
                $_POST = ['human_challenge_timeout_seconds' => '7.9'];
                $this->expectException(\RuntimeException::class);
                $method->invoke($page, ['provider']);
            } finally {
                $_POST = $before;
                self::assertSame(12, get_option($option)['timeout_seconds']);
            }
        }

        public function testRotationRequiresSubmittedRetention(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(AdminPage::class, 'postedRotationSettings');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $before = $_POST;
            try {
                $_POST = ['log_max_files' => '300', 'log_excluded_file_logs' => ''];
                $settings = \ShieldX\Maintenance\LogRotationSettings::fromWordPress();
                self::assertFalse($settings->save($method->invoke($page)));
                $_POST['log_retention_days'] = '365';
                self::assertTrue($settings->save($method->invoke($page)));
            } finally {
                $_POST = $before;
            }
        }

        public function testTimeoutOnlySubmissionPreservesChallengeProvider(): void
        {
            $option = \ShieldX\Security\HumanChallengeSettings::OPTION_NAME;
            $seed = ['provider' => 'cap', 'site_key' => 'fixture', 'waf_enabled' => true];
            update_option($option, $seed);
            \ShieldX\Core\RequestCache::clear();
            $before = $_POST;
            try {
                $_POST = ['human_challenge_timeout_seconds' => '7'];
                $method = new \ReflectionMethod(AdminPage::class, 'saveHumanChallengeSettingsFromPost');
                if (PHP_VERSION_ID < 80100) {
                    $method->setAccessible(true);
                }
                $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
                $method->invoke($page, ['provider', 'waf']);
                self::assertEquals($seed, array_intersect_key(get_option($option), $seed));
                self::assertSame(7, get_option($option)['timeout_seconds']);
            } finally {
                $_POST = $before;
            }
        }

        public function testExplicitOffDoesNotRotateOrEnableBackups(): void
        {
            $before = ScheduledBackupSettings::fromWordPress()->externalToken();
            foreach (['false', '0', 'off'] as $flag) {
                $this->submitForm('saveBackupSettings', 'shieldx_save_backup_settings', [
                    'scheduled_backup_enabled' => $flag, 'regenerate_external_token' => $flag, 'email_reports_enabled' => $flag,
                ]);
                $settings = ScheduledBackupSettings::fromWordPress();
                self::assertTrue($settings->matchesExternalToken($before));
                self::assertFalse($settings->enabled());
                self::assertFalse($settings->all()['email_reports_enabled']);
            }
        }

        public function testUnknownScheduleCannotEnableFileScan(): void
        {
            $location = $this->submitForm('saveScanSettings', 'shieldx_save_scan_settings', [
                'scheduled_scan_type' => 'databsae', 'scheduled_scan_scopes' => ['root'], 'scheduled_scan_enabled' => '1',
            ]);
            self::assertStringContainsString('shieldx_schedule_error=type', $location);
        }

        public function testEmptyRecipientFragmentsAreNotAdminConsent(): void
        {
            update_option('admin_email', 'admin@example.org');
            foreach ([';,;', ['  ']] as $bad) {
                self::assertSame([], (new ScheduledBackupSettings(['recipients' => $bad]))->deliveryRecipients());
            }
            self::assertSame(['admin@example.org'], (new ScheduledBackupSettings(['recipients' => []]))->deliveryRecipients());
        }

        private $originalOptions;

        protected function setUp(): void
        {
            $this->originalOptions = $GLOBALS['shieldx_test_options'];
        }

        protected function tearDown(): void
        {
            $GLOBALS['shieldx_test_options'] = $this->originalOptions;
            RequestCache::clear();
        }

        public function testInvalidFileTypeFieldCannotResetBackup(): void
        {
            $key = \ShieldX\Core\FileTypeSettings::OPTION_NAME;
            foreach ([['backup_file_types' => 'jpg'], []] as $data) {
                update_option($key, ['backup' => ['jpg']]);
                $this->submitForm('saveFileTypeSettings', 'shieldx_save_file_type_settings', ['malware_file_types' => ['php'], 'shieldx_settings_revision' => $this->settingsRevision('file_types')] + $data);
                self::assertSame(['jpg'], get_option($key)['backup']);
            }
        }

        public function testMissingDepthKeepsDeepDatabaseScan(): void
        {
            foreach ([[], ['scheduled_database_depth' => 'deeep']] as $fields) {
                update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => ['database' => ['database_depth' => 'deep']]]);
                $this->submitForm('saveScanSettings', 'shieldx_save_scan_settings', ['scheduled_scan_type' => 'database'] + $fields);
                self::assertSame('deep', ScheduledScanSettings::fromWordPress()->section('database')['database_depth']);
            }
        }

        public function testMissingScopeCannotSelectEverything(): void
        {
            foreach ([[], ['scheduled_scan_scopes' => 'plugins'], ['scheduled_scan_scopes' => ['plugins', 'themse']]] as $fields) {
                $location = $this->submitForm('saveScanSettings', 'shieldx_save_scan_settings', ['scheduled_scan_type' => 'file'] + $fields);
                self::assertStringContainsString('shieldx_schedule_error=scopes', $location);
            }
        }

        public function testOmissionCannotRedirectDamagedRecipients(): void
        {
            update_option('admin_email', 'admin@example.org');
            update_option(ScheduledBackupSettings::OPTION_NAME, ['recipients' => ['bad']]);
            $location = $this->submitForm('saveBackupSettings', 'shieldx_save_backup_settings', ['email_reports_enabled' => '1']);
            self::assertStringContainsString('shieldx_schedule_error=recipients', $location);
            self::assertSame([], ScheduledBackupSettings::fromWordPress()->deliveryRecipients());
        }

        public function testInvalidSetupProfileCannotStartNormal(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod($page, 'postedSetupMode');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $post = $_POST;
            try {
                $_POST = ['setup_mode' => 'panik'];
                $this->expectException(\InvalidArgumentException::class);
                $method->invoke($page);
            } finally {
                $_POST = $post;
            }
        }

        public function testOnlyCheckedSetupBoxRequestsLockdown(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod($page, 'postedSetupMode');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $post = $_POST;
            try {
                foreach (['0', 'false', 'off', ['1'], '1'] as $value) {
                    $_POST = ['setup_mode' => 'panic', 'apply_lockdown_now' => $value];
                    self::assertSame(['panic', $value === '1'], $method->invoke($page));
                }
            } finally {
                $_POST = $post;
            }
        }

        private function submitForm(string $handler, string $nonce, array $fields): string
        {
            $post = $_POST;
            $nonces = $GLOBALS['shieldx_test_valid_nonces'] ?? [];
            try {
                RequestCache::clear();
                $GLOBALS['shieldx_test_valid_nonces'][$nonce] = 'form-test';
                $_POST = ['_wpnonce' => 'form-test'] + $fields;
                $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
                $page->$handler();
                self::fail('Missing redirect');
            } catch (\UnexpectedValueException $redirect) {
                return $redirect->getMessage();
            } finally {
                $_POST = $post;
                $GLOBALS['shieldx_test_valid_nonces'] = $nonces;
                RequestCache::clear();
            }
        }

        public function testNormalFormSavesPreserveExternalRunnersAndExplicitRotationIsScoped(): void
        {
            $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $forms = [
                [ScheduledScanSettings::class, 'saveScanSettings', 'shieldx_save_scan_settings'],
                [ScheduledBackupSettings::class, 'saveBackupSettings', 'shieldx_save_backup_settings'],
                [ScheduledRestorePointSettings::class, 'saveRestorePointSchedule', 'shieldx_save_restore_point_schedule'],
            ];
            $savedPost = $_POST;
            $savedOptions = $GLOBALS['shieldx_test_options'];
            $savedNonces = $GLOBALS['shieldx_test_valid_nonces'] ?? [];
            try {
                foreach ($forms as [$class, $handler, $nonce]) {
                    $GLOBALS['shieldx_test_valid_nonces'][$nonce] = 'schedule-form-test';
                    $settings = $class::fromWordPress();
                    $types = $class === ScheduledScanSettings::class ? ScheduledScanSettings::types() : [''];
                    $original = [];
                    foreach ($types as $type) {
                        $original[$type] = $settings->externalToken($type);
                    }
                    foreach ([false, true] as $rotate) {
                        $_POST = ['_wpnonce' => 'schedule-form-test', 'scheduled_scan_type' => 'database'];
                        if ($rotate) {
                            $_POST['regenerate_external_token'] = '1';
                        }
                        try {
                            $page->$handler();
                            self::fail('The admin handler did not finish saving.');
                        } catch (\UnexpectedValueException $redirect) {
                            self::assertStringContainsString('admin.php?page=shield-x-', $redirect->getMessage());
                        }
                        RequestCache::clear();
                        $reloaded = $class::fromWordPress();
                        foreach ($types as $type) {
                            $rotated = $rotate && ($type === '' || $type === 'database');
                            self::assertSame(!$rotated, $reloaded->matchesExternalToken($original[$type], $type));
                            self::assertTrue($reloaded->matchesExternalToken($reloaded->externalToken($type), $type));
                        }
                    }
                }
            } finally {
                $_POST = $savedPost;
                $GLOBALS['shieldx_test_options'] = $savedOptions;
                $GLOBALS['shieldx_test_valid_nonces'] = $savedNonces;
                RequestCache::clear();
            }
        }
    }
}
