<?php

declare(strict_types=1);

namespace {
    if (!function_exists('current_user_can')) {
        function current_user_can($capability): bool
        {
            if (!array_key_exists('shieldx_test_current_user_can', $GLOBALS)) {
                return true;
            }

            $capabilities = $GLOBALS['shieldx_test_current_user_can'] ?? [];

            return is_array($capabilities)
                ? !empty($capabilities[(string) $capability])
                : (bool) $capabilities;
        }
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

    if (!function_exists('maybe_serialize')) {
        function maybe_serialize($value)
        {
            return is_array($value) ? serialize($value) : $value;
        }
    }

    if (!function_exists('maybe_unserialize')) {
        function maybe_unserialize($value)
        {
            return is_string($value) ? unserialize($value, ['allowed_classes' => false]) : $value;
        }
    }

    if (!function_exists('sanitize_option')) {
        function sanitize_option($name, $value)
        {
            return $value;
        }
    }

    if (!function_exists('get_current_user_id')) {
        function get_current_user_id(): int
        {
            return (int) ($GLOBALS['shieldx_test_current_user_id'] ?? 0);
        }
    }

    if (!function_exists('get_user_meta')) {
        function get_user_meta($userId, $key = '', $single = false)
        {
            if (isset($GLOBALS['shieldx_test_user_meta'][(int) $userId][(string) $key])) {
                return $GLOBALS['shieldx_test_user_meta'][(int) $userId][(string) $key];
            }

            return $GLOBALS['shieldx_user_meta'][(int) $userId][(string) $key] ?? '';
        }
    }

    if (!function_exists('wp_verify_nonce')) {
        function wp_verify_nonce($nonce, $action)
        {
            return (string) $nonce === (string) ($GLOBALS['shieldx_test_valid_nonces'][(string) $action] ?? '') ? 1 : false;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ReflectionMethod;
    use ShieldX\Core\FileTypeSettings;
    use ShieldX\Core\SettingsPortability;
    use ShieldX\Maintenance\BackupStorageSettings;
    use ShieldX\Maintenance\GoogleDriveSettings;
    use ShieldX\Maintenance\RestorePointSettings;
    use ShieldX\Maintenance\ScheduledRestorePointSettings;
    use ShieldX\Security\HardeningSettings;
    use ShieldX\Security\HumanChallengeSettings;
    use ShieldX\Security\LoginSecurity;
    use ShieldX\Security\LoginSecuritySettings;

    final class SettingsPortabilitySecurityTest extends TestCase
    {
        public function testAdminRecoveryAddressRejectedRegardlessOfCase(): void
        {
            update_option('admin_email', 'admin@example.org');
            update_option(LoginSecuritySettings::OPTION_NAME, ['recovery_email' => 'ops@example.org']);
        $plan = $this->schedulePlan('login_security', ['recovery_email' => '']);
        $row = unserialize(base64_decode($plan['after']['value']), ['allowed_classes' => false]);
        self::assertSame('', $row['recovery_email']);
        foreach (['ADMIN@EXAMPLE.ORG', 'admin@example.org'] as $email) {
                try {
                    $this->schedulePlan('login_security', ['recovery_email' => $email]);
                    self::fail('Recovery and admin addresses must differ.');
                } catch (\InvalidArgumentException $error) {
                    self::assertStringContainsString('recovery email', $error->getMessage());
                }
            }
        }

        public function testChallengeImportRejectsMalformedFields(): void
        {
            foreach (['provider' => 'CAP', 'fail_behavior' => 'typo', 'login_enabled' => 'typo', 'endpoint_url' => 'invalid'] as $key => $value) {
                try {
                    $this->schedulePlan('human_challenge', [$key => $value]);
                    self::fail('Unexpectedly accepted ' . $key);
                } catch (\InvalidArgumentException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
        }

        public function testLoginImportRejectsUnknownSwitches(): void
        {
            update_option(\ShieldX\Security\LoginSecuritySettings::OPTION_NAME, ['magic_login_enabled' => false]);
            self::assertNull($this->schedulePlan('login_security', ['magic_login_enabled' => ' off ']));
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('login_security', ['magic_login_enabled' => 'flase']);
        }

        public function testLoginImportRejectsWholeDamagedRoleList(): void
        {
            update_option(\ShieldX\Security\LoginSecuritySettings::OPTION_NAME, ['session_protected_roles' => ['administrator', 'editor']]);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('login_security', ['session_protected_roles' => ['editor', 'admin/istrator']]);
        }

        public function testDamagedFileScopesStopExportBeforeDownload(): void
        {
            $method = new ReflectionMethod(SettingsPortability::class, 'scheduledScanExport');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $this->expectException(\InvalidArgumentException::class);
            $method->invoke(null, ['sections' => ['file' => ['enabled' => false, 'scopes' => null]]], false);
        }

        public function testInvalidRecoveryEmailCannotClearAddress(): void
        {
            update_option(\ShieldX\Security\LoginSecuritySettings::OPTION_NAME, ['recovery_email' => 'ops@example.org']);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('login_security', ['recovery_email' => 'bad']);
        }

        public function testImportRejectsPartlyInvalidScopes(): void
        {
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('scheduled_scans', ['sections' => ['file' => ['scopes' => ['plugins', 'themse']]]]);
        }

        public function testUnknownProfileCannotReplacePanic(): void
        {
            update_option(\ShieldX\Core\NotificationSettings::OPTION_NAME, ['profile' => 'panic', 'enabled_events' => ['system.settings_changed']]);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('notifications', ['profile' => 'wrong']);
        }

        public function testImportRejectsInvalidDurations(): void
        {
            foreach (['login_security' => 'session_idle_timeout', 'human_challenge' => 'timeout_seconds'] as $module => $key) {
                try {
                    $this->schedulePlan($module, [$key => 'oops']);
                    self::fail('Invalid timeout accepted');
                } catch (\InvalidArgumentException $error) {
                    self::assertStringContainsString('timeout', $error->getMessage());
                }
            }
        }

        public function testMergePreservesImplicitPanicEvents(): void
        {
            update_option(\ShieldX\Core\NotificationSettings::OPTION_NAME, ['profile' => 'panic']);
            $plan = $this->schedulePlan('notifications', ['profile' => 'normal']);
            $row = unserialize(base64_decode($plan['after']['value']), ['allowed_classes' => false]);
            self::assertSame('normal', $row['profile']);
            self::assertSame((new \ShieldX\Core\NotificationSettings(['profile' => 'panic']))->enabledEvents(), $row['enabled_events']);
        }

        public function testInvalidModeCannotReplaceDigest(): void
        {
            update_option(\ShieldX\Core\NotificationSettings::OPTION_NAME, ['delivery_mode' => 'digest']);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('notifications', ['delivery_mode' => 'typo']);
        }

        public function testMalformedModuleRejectsMixedImport(): void
        {
            $method = new \ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'importRuntimeSettings');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $result = $method->invoke(null, ['notifications' => false, 'backup_storage' => []], false, '', '');
            self::assertFalse($result['ok']);
            self::assertSame([], $result['modules']);
        }

        public function testInvalidPathsDoNotBroadenSnapshotScope(): void
        {
            $settings = new RestorePointSettings();
            self::assertTrue($settings->save(['default_paths' => ['uploads']]));
            foreach ([['../bad'], [false]] as $paths) {
                self::assertFalse($settings->save(['default_paths' => $paths]));
                self::assertSame(['uploads'], $settings->defaultPaths(['fallback']));
            }
        }

        public function testStorageMergePreservesUnspecifiedDestination(): void
        {
            update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'google']);
            self::assertEmpty($this->schedulePlan('backup_storage', [])['scope']['fields'] ?? []);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('backup_storage', ['mode' => 'bogus']);
        }

        public function testUnknownEventsCannotClearNotificationSelection(): void
        {
            update_option(\ShieldX\Core\NotificationSettings::OPTION_NAME, (new \ShieldX\Core\NotificationSettings())->all());
            $this->schedulePlan('notifications', ['enabled_events' => []]);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('notifications', ['enabled_events' => ['bad']]);
        }

        public function testIssue1298ImportAcceptsEventsOfDisabledAddonsButNotUnknownCoreEvents(): void
        {
            update_option(\ShieldX\Core\NotificationSettings::OPTION_NAME, (new \ShieldX\Core\NotificationSettings())->all());
            $this->schedulePlan('notifications', ['enabled_events' => ['login.lockout', 'pulse.website_down']]);
            foreach (['login.lockuot', 'pulse', 'pulse.<b>', ['pulse.website_down']] as $event) {
                try {
                    $this->schedulePlan('notifications', ['enabled_events' => [$event]]);
                } catch (\InvalidArgumentException $error) {
                    self::assertSame('Unknown notification event.', $error->getMessage());
                    continue;
                }
                self::fail('An invalid event was accepted.');
            }
        }

        private const IMPORT_NONCE_ACTION = 'shieldx_import_settings';
        private const IMPORT_NONCE = 'shieldx-import-test-nonce';

        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_user_meta'] = [];
            $GLOBALS['shieldx_test_current_user_can'] = [
                $this->manageCapability() => true,
            ];
            $GLOBALS['shieldx_test_valid_nonces'] = [
                self::IMPORT_NONCE_ACTION => self::IMPORT_NONCE,
            ];
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_user_meta'], $GLOBALS['shieldx_test_user_meta'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
        }

        private function optionDatabase(): object
        {
            return new class {
                public $options = 'wp_options';
                public $prefix = 'wp_';

                public function prepare(string $sql, ...$values): array
                {
                    return [$sql, $values];
                }

                public function get_results(array $query, string $format): array
                {
                    $name = $query[1][0];
                    return [['option_name' => $name, 'option_value' => serialize(get_option($name)), 'autoload' => 'no']];
                }

                public function query(array $query): int
                {
                    [$table, $replacement, $name, $exactName, $expected, $autoload] = $query[1];
                    if ($table !== $this->options || $name !== $exactName || $expected !== serialize(get_option($name)) || $autoload !== 'no') {
                        return 0;
                    }
                    update_option($name, unserialize($replacement, ['allowed_classes' => false]), false);
                    return 1;
                }
            };
        }

        private function schedulePlan(string $module, array $incoming, bool $replace = false): ?array
        {
            $definition = new ReflectionMethod(SettingsPortability::class, 'importOptionDefinition');
            $plan = new ReflectionMethod(SettingsPortability::class, 'planImportOption');
            if (PHP_VERSION_ID < 80100) {
                $definition->setAccessible(true);
                $plan->setAccessible(true);
            }
            $previous = $GLOBALS['wpdb'] ?? null;
            try {
                $GLOBALS['wpdb'] = $this->optionDatabase();
                return $plan->invoke(null, $definition->invoke(null, $module), $incoming, $replace);
            } finally {
                $GLOBALS['wpdb'] = $previous;
            }
        }

        public function testFlatScanImportMergesIntoFileSection(): void
        {
            $settings = new \ShieldX\Scanner\ScheduledScanSettings(['enabled' => true, 'recurrence' => 'weekly']);
            update_option($settings::OPTION_NAME, $settings->all());
            $plan = $this->schedulePlan('scheduled_scans', ['recurrence' => 'hourly']);
            $fields = [];
            foreach ($plan['scope']['fields'] as $field) {
                $fields[implode('.', $field['path'])] = $field['after']['value'];
            }
            self::assertSame('hourly', $fields['sections.file.recurrence']);
            self::assertArrayNotHasKey('sections.database.recurrence', $fields);
        }

        public function testMalformedDatabasePreferenceCannotExpandImportedSchedule(): void
        {
            update_option(ScheduledRestorePointSettings::OPTION_NAME, ['include_database' => false]);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('scheduled_restore_points', ['include_database' => 'typo']);
        }

        public function testInvalidImportedCountCannotRemoveRetentionLimit(): void
        {
            update_option(RestorePointSettings::OPTION_NAME, ['retention_mode' => 'count', 'retention_count' => 45]);
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('restore_policy', ['retention_mode' => 'count', 'retention_count' => 'bad']);
        }

        /** Issue 1391: a settings file cannot turn on the deletion of Google Drive copies. */
        public function testDriveRetentionChoiceStaysOnThisSite(): void
        {
            $import = new \ReflectionMethod(SettingsPortability::class, 'importRuntimeSettings');
            if (PHP_VERSION_ID < 80100) { $import->setAccessible(true); }
            foreach ([true, false] as $local) {
                update_option(RestorePointSettings::OPTION_NAME, (new RestorePointSettings(['retention_drive' => $local]))->all());
                \ShieldX\Core\RequestCache::clear();
                self::assertArrayNotHasKey('retention_drive', SettingsPortability::export(false)['settings']['restore_policy']);
                $file = (new RestorePointSettings(['retention_drive' => !$local]))->all();
                $result = $import->invoke(null, ['restore_policy' => $file], true, '', '');
                self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
                \ShieldX\Core\RequestCache::clear();
                self::assertSame($local, RestorePointSettings::fromWordPress()->retentionDrive());
            }
        }

        public function testSnapshotPermissionStaysLocalAcrossReplacement(): void
        {
            $import = new \ReflectionMethod(SettingsPortability::class, 'importRuntimeSettings');
            if (PHP_VERSION_ID < 80100) { $import->setAccessible(true); }
            foreach ([true, false] as $allowed) {
                $local = (new RestorePointSettings(['allow_full_site_snapshots' => $allowed]))->all();
                update_option(RestorePointSettings::OPTION_NAME, $local);
                \ShieldX\Core\RequestCache::clear();
                self::assertArrayNotHasKey('allow_full_site_snapshots', SettingsPortability::export(false)['settings']['restore_policy']);
                $local['allow_full_site_snapshots'] = !$allowed;
                $result = $import->invoke(null, ['restore_policy' => $local], true, '', '');
                self::assertTrue($result['ok']);
                self::assertStringContainsString('local choice was preserved', $result['message']);
                self::assertSame($allowed, RestorePointSettings::fromWordPress()->allowFullSiteSnapshots());
            }
        }

        public function testExportedHardeningAndWafControlsSurviveReplacement(): void
        {
            $waf = [
                'hostname_blocklist' => ['deny.example.test'], 'hostname_resolution_enabled' => true,
                'reputation_enabled' => true, 'reputation_feed_url' => 'https://example.test/feed.json',
                'reputation_allowlist' => ['192.0.2.1'],
            ];
            $hardening = ['generic_login_errors' => true, 'block_user_enumeration' => true, 'block_author_scans' => false];
            update_option(\ShieldX\Security\WafSettings::OPTION_NAME, $waf);
            update_option(HardeningSettings::OPTION_NAME, $hardening);
            $data = SettingsPortability::export(false)['settings'];
            update_option(HardeningSettings::OPTION_NAME, []);
            $prepare = new ReflectionMethod(SettingsPortability::class, 'prepareHardening');
            $prepare->setAccessible(true);
            $oldDb = $GLOBALS['wpdb'] ?? null;
            $GLOBALS['wpdb'] = $this->optionDatabase();
            try {
                $plan = $prepare->invoke(null, $data['hardening'], true, true);
            } finally {
                $GLOBALS['wpdb'] = $oldDb;
            }
            self::assertNotNull($plan);
            foreach ($hardening as $key => $value) {
                self::assertSame($value, $plan['settings']->all()[$key]);
            }
            $prepare = new ReflectionMethod(SettingsPortability::class, 'wafImportSettings');
            $prepare->setAccessible(true);
            foreach ([[], ['reputation_enabled' => false]] as $base) {
                $result = $prepare->invoke(null, $data['waf'], $base);
                foreach ($waf as $key => $value) {
                    self::assertSame($value, $result[$key]);
                }
            }
        }

        public function testSettingsImportRejectsTamperedSignature(): void
        {
            $export = SettingsPortability::export(false);
            $export['settings']['login_security']['enabled'] = false;

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('signature', $result['message']);
        }

        public function testSettingsExportSignatureIsBoundToThisSiteContext(): void
        {
            $export = SettingsPortability::export(false);
            $binding = new ReflectionMethod(SettingsPortability::class, 'siteBinding');
            if (PHP_VERSION_ID < 80100) {
                $binding->setAccessible(true);
            }

            self::assertSame('hmac-sha256-site-v2', $export['signature']['alg']);
            self::assertSame('https://example.test|blog=0', $binding->invoke(null));

            $export['signature']['alg'] = 'hmac-sha256';
            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('signature', $result['message']);
        }

        public function testSettingsImportAllowsAuthorizedRequest(): void
        {
            $export = $this->fileTypeExport();

            $result = $this->importSettings($export);

            self::assertTrue($result['ok']);
            self::assertContains('file_types', $result['modules']);
        }

        /** @runInSeparateProcess */
        public function testTargetedImportStopsBeforeChangesWhenRequiredBackupIsUnavailable(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $export = $this->fileTypeExport();
            $export['settings'] = ['rate_limit' => ['request_limit' => 121]];
            $export['signature'] = $this->signatureFor($export);
            $before = $GLOBALS['shieldx_test_options'];

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertSame([], $result['modules']);
            self::assertStringContainsString('recovery is ready', $result['message']);
            self::assertSame($before, $GLOBALS['shieldx_test_options']);
        }

        /** @runInSeparateProcess */
        public function testTargetedImportWithBackupsDisabledWaitsForGuardedRecovery(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $export = $this->fileTypeExport();
            $export['settings'] = ['rate_limit' => ['request_limit' => 121]];
            $export['signature'] = $this->signatureFor($export);
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $before = $GLOBALS['shieldx_test_options'];

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('recovery is ready', $result['message']);
            self::assertSame($before, $GLOBALS['shieldx_test_options']);
        }

        /** @runInSeparateProcess */
        public function testTargetedImportDoesNotPartiallyApplyBeforeUnavailableRateWriter(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $export = $this->fileTypeExport();
            $export['settings']['rate_limit'] = ['request_limit' => 121];
            $export['signature'] = $this->signatureFor($export);
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $before = $GLOBALS['shieldx_test_options'];

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertSame([], $result['modules']);
            self::assertStringContainsString('Only a rate-limit-only', $result['message']);
            self::assertSame($before, $GLOBALS['shieldx_test_options']);
        }

        public function testSettingsImportRejectsMissingCapabilityBeforeWriting(): void
        {
            $export = $this->fileTypeExport();
            $before = FileTypeSettings::fromWordPress()->all();
            $GLOBALS['shieldx_test_current_user_can'] = [];

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('permission', $result['message']);
            self::assertSame($before, FileTypeSettings::fromWordPress()->all());
        }

        public function testSettingsImportRejectsMissingOrInvalidNonce(): void
        {
            $export = $this->fileTypeExport();
            $before = FileTypeSettings::fromWordPress()->all();

            foreach (['', 'not-a-valid-import-nonce'] as $nonce) {
                $result = $this->importSettings($export, 'merge', $nonce);

                self::assertFalse($result['ok']);
                self::assertStringContainsString('security token', $result['message']);
            }

            $missingAction = SettingsPortability::import(
                (string) json_encode($export),
                'merge',
                '',
                self::IMPORT_NONCE
            );

            self::assertFalse($missingAction['ok']);
            self::assertStringContainsString('security token', $missingAction['message']);
            self::assertSame($before, FileTypeSettings::fromWordPress()->all());
        }

        public function testSettingsImportCannotDisableRequiredTwoFactorUntilCurrentAdminIsEnrolled(): void
        {
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'login_security' => [
                    'enabled' => true,
                    'two_factor_required_roles' => [],
                    'recovery_email' => 'owner@example.test',
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $blocked = $this->importSettings($export);
            self::assertFalse($blocked['ok']);
            self::assertStringContainsString('2FA', $blocked['message']);

            $encryptedSecret = $this->encryptedTotpSecret('JBSWY3DPEHPK3PXP');
            $GLOBALS['shieldx_user_meta'][7][LoginSecurity::userMetaKeys()[0]] = '1';
            $GLOBALS['shieldx_user_meta'][7][LoginSecurity::userMetaKeys()[1]] = $encryptedSecret;
            $GLOBALS['shieldx_test_user_meta'][7][LoginSecurity::userMetaKeys()[0]] = '1';
            $GLOBALS['shieldx_test_user_meta'][7][LoginSecurity::userMetaKeys()[1]] = $encryptedSecret;
            $export['signature'] = $this->signatureFor($export);

            $allowed = $this->importSettings($export);
            self::assertTrue($allowed['ok']);
        }

        public function testSettingsImportCannotDisableRequiredTwoFactorWithoutCurrentAdmin(): void
        {
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'login_security' => [
                    'enabled' => true,
                    'two_factor_required_roles' => [],
                    'recovery_email' => 'owner@example.test',
                ],
            ];
            $export['signature'] = $this->signatureFor($export);
            $GLOBALS['shieldx_test_current_user_id'] = 0;

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('2FA', $result['message']);
        }

        public function testSettingsImportCannotEnableReservedAdminGateKeyword(): void
        {
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'hardening' => [
                    'admin_gate_enabled' => true,
                    'admin_gate_key' => 'secretpath',
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('secretpath', $result['message']);
        }

        public function testSettingsExportDoesNotIncludeAdminGateSecret(): void
        {
            $GLOBALS['shieldx_test_options'][HardeningSettings::OPTION_NAME] = [
                'admin_gate_enabled' => true,
                'admin_gate_key' => 'private-entry',
            ];

            $export = SettingsPortability::export(false);

            self::assertArrayNotHasKey('admin_gate_key', $export['settings']['hardening']);
            self::assertArrayNotHasKey('admin_gate_enabled', $export['settings']['hardening']);
            self::assertStringNotContainsString('private-entry', (string) json_encode($export));
        }

        /** @return array{0:array<string,mixed>,1:array<string,mixed>} */
        private function importHardening(array $local, array $hardening, string $mode): array
        {
            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            update_option(HardeningSettings::OPTION_NAME, $local);
            \ShieldX\Core\RequestCache::clear();
            $export = SettingsPortability::export();
            $export['settings'] = ['hardening' => $hardening];
            $export['signature'] = $this->signatureFor($export);
            $oldDb = $GLOBALS['wpdb'] ?? null;
            $GLOBALS['wpdb'] = $this->optionDatabase();
            try {
                $result = $this->importSettings($export, $mode);
            } finally {
                $GLOBALS['wpdb'] = $oldDb;
            }
            \ShieldX\Core\RequestCache::clear();

            return [$result, HardeningSettings::fromWordPress()->all()];
        }

        public function testImportThatTurnsOnWebRootProtectionKeepsTheAnsweredPaths(): void
        {
            $local = array_replace((new HardeningSettings())->all(), ['well_known_paths' => 'local.json']);
            $file = array_replace($local, ['web_root_protection' => true, 'well_known_paths' => 'file.json']);
            $method = new ReflectionMethod(SettingsPortability::class, 'prepareHardening');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $oldDb = $GLOBALS['wpdb'] ?? null;
            $GLOBALS['wpdb'] = $this->optionDatabase();
            set_transient('shieldx_well_known_detected', 'answered.json', 600);
            try {
                foreach ([[false, "answered.json\nfile.json\nlocal.json"], [true, "answered.json\nfile.json"]] as [$replace, $expected]) {
                    update_option(HardeningSettings::OPTION_NAME, $local);
                    \ShieldX\Core\RequestCache::clear();
                    $settings = $method->invoke(null, $file, $replace, true)['settings'];
                    self::assertTrue($settings->webRootProtection());
                    self::assertSame($expected, $settings->wellKnownPaths());
                }
            } finally {
                $GLOBALS['wpdb'] = $oldDb;
                delete_transient('shieldx_well_known_detected');
            }
        }

        public function testIssue1318ImportKeepsTheLocalLoginGate(): void
        {
            $on = array_replace((new HardeningSettings())->all(), ['admin_gate_enabled' => true, 'admin_gate_key' => 'my-door']);
            $off = array_replace($on, ['admin_gate_enabled' => false]);
            update_option(HardeningSettings::OPTION_NAME, $on);
            \ShieldX\Core\RequestCache::clear();
            $current = SettingsPortability::export()['settings']['hardening'];
            foreach (['merge', 'replace'] as $mode) {
                // 2.7.12 and older wrote a false state without the address; a true state without an address is no better.
                foreach ([$current, $current + ['admin_gate_enabled' => false], $current + ['admin_gate_enabled' => true]] as $file) {
                    foreach ([$on, $off] as $local) {
                        $file['generic_login_errors'] = true;
                        [$result, $saved] = $this->importHardening($local, $file, $mode);
                        self::assertTrue($result['ok']);
                        self::assertTrue($saved['generic_login_errors'], 'Other Hardening settings must still be imported.');
                        self::assertSame($local['admin_gate_enabled'], $saved['admin_gate_enabled'], $mode);
                        self::assertSame('my-door', $saved['admin_gate_key'], $mode);
                        self::assertStringContainsString('Login Entry Gate', $result['notice']);
                        self::assertStringContainsString($result['notice'], $result['message']);
                        self::assertStringNotContainsString('my-door', $result['message']);
                    }
                }
            }

            // A site without a stored gate must not get one from a file that has no address.
            [, $saved] = $this->importHardening(['generic_login_errors' => false], ['admin_gate_enabled' => true, 'generic_login_errors' => true], 'replace');
            self::assertFalse($saved['admin_gate_enabled']);
        }

        public function testIssue1318FileWithAnAddressStillControlsTheGate(): void
        {
            $local = array_replace((new HardeningSettings())->all(), ['admin_gate_enabled' => true, 'admin_gate_key' => 'my-door']);
            foreach (['merge', 'replace'] as $mode) {
                [$result, $saved] = $this->importHardening($local, ['admin_gate_enabled' => false, 'admin_gate_key' => 'other-door'], $mode);
                self::assertTrue($result['ok']);
                self::assertFalse($saved['admin_gate_enabled']);
                self::assertSame('other-door', $saved['admin_gate_key']);
                self::assertArrayNotHasKey('notice', $result);
            }
        }

        public function testIssue1337ExportsNeverContainTokensAndOldFilesSaySo(): void
        {
            $token = str_repeat('a1b2c3d4', 6);
            $hash = \ShieldX\Support\ExternalRunnerToken::hash($token);
            $stored = ['external_token' => \ShieldX\Support\ExternalRunnerToken::protect($token), 'external_token_hash' => $hash];
            update_option(ScheduledRestorePointSettings::OPTION_NAME, $stored);
            update_option(\ShieldX\Maintenance\ScheduledBackupSettings::OPTION_NAME, $stored);
            update_option(\ShieldX\Scanner\ScheduledScanSettings::OPTION_NAME, ['sections' => ['file' => $stored, 'database' => $stored]]);
            update_option(LoginSecuritySettings::OPTION_NAME, ['emergency_recovery_token' => 'x', 'emergency_recovery_token_hash' => str_repeat('b', 64)]);
            \ShieldX\Core\RequestCache::clear();
            // The argument is what 2.7.12 used to include the tokens.
            $export = SettingsPortability::export(true);
            $json = (string) json_encode($export);
            foreach (['external_token', 'emergency_recovery_token', $hash, str_repeat('b', 64)] as $secret) {
                self::assertStringNotContainsString($secret, $json);
            }

            foreach ([
                ['login_security' => ['recovery_email' => 'owner@example.test', 'emergency_recovery_token_hash' => str_repeat('c', 64)]],
                ['scheduled_backups' => ['recurrence' => 'weekly', 'external_token_hash' => str_repeat('c', 64)]],
                ['scheduled_scans' => ['sections' => ['database' => ['recurrence' => 'weekly', 'external_token' => 'old']]]],
            ] as $settings) {
                $export['settings'] = $settings;
                $export['signature'] = $this->signatureFor($export);
                $result = $this->importSettings($export);
                self::assertTrue($result['ok'], $result['message']);
                self::assertStringContainsString('tokens in this file were ignored', $result['notice']);
            }
            self::assertSame(str_repeat('b', 64), get_option(LoginSecuritySettings::OPTION_NAME)['emergency_recovery_token_hash']);

            $export['settings'] = ['scheduled_backups' => ['recurrence' => 'daily', 'external_token_hash' => '']];
            $export['signature'] = $this->signatureFor($export);
            self::assertArrayNotHasKey('notice', $this->importSettings($export), 'A file without tokens needs no notice.');
        }

        public function testResponseHeaderSelectionsExportAndImport(): void
        {
            $headers = HardeningSettings::responseHeadersFromSelection([
                HardeningSettings::RESPONSE_HEADER_MIME_TYPE_PROTECTION,
                HardeningSettings::RESPONSE_HEADER_HSTS,
            ]);
            $settings = HardeningSettings::fromWordPress();
            $settings->save(true, false, $settings->adminGateKey(), false, true, $headers);

            $export = SettingsPortability::export(false);
            self::assertSame($headers, $export['settings']['hardening']['response_headers']);

            $importedHeaders = HardeningSettings::responseHeadersFromSelection([
                HardeningSettings::RESPONSE_HEADER_PERMISSIONS_POLICY,
            ]);
            $export['settings'] = [
                'hardening' => [
                    'response_headers' => $importedHeaders,
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
            $oldDb = $GLOBALS['wpdb'] ?? null;
            $GLOBALS['wpdb'] = $this->optionDatabase();
            try {
                $result = $this->importSettings($export, 'replace');
            } finally {
                $GLOBALS['wpdb'] = $oldDb;
            }

            self::assertTrue($result['ok']);
            self::assertSame($importedHeaders, HardeningSettings::fromWordPress()->responseHeaders());
        }

        public function testSettingsImportCannotSaveInvalidAdminGateKeyword(): void
        {
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'hardening' => [
                    'admin_gate_enabled' => false,
                    'admin_gate_key' => 'x',
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $result = $this->importSettings($export);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('invalid admin gate keyword', $result['message']);
        }

        public function testHumanChallengeSecretIsNeverExported(): void
        {
            (new HumanChallengeSettings())->save([
                'provider' => 'cap',
                'endpoint_url' => 'https://captcha.example.test',
                'site_key' => 'site-key-123',
                'secret_key' => 'secret-key-456',
            ]);

            $export = SettingsPortability::export(true);
            $humanChallenge = $export['settings']['human_challenge'];

            self::assertArrayNotHasKey('secret_key', $humanChallenge);
            self::assertArrayNotHasKey('secret_key_plain', $humanChallenge);
            self::assertStringNotContainsString('secret-key-456', (string) json_encode($export));
        }

        public function testGoogleDriveBackupStorageExportsModeOnly(): void
        {
            (new BackupStorageSettings())->save(['mode' => BackupStorageSettings::MODE_BOTH]);
            GoogleDriveSettings::fromWordPress()->saveConnected('refresh-token-456', 'owner@example.test', 'drive-folder-123');

            $export = SettingsPortability::export(true);
            $encoded = (string) json_encode($export);

            self::assertSame(BackupStorageSettings::MODE_BOTH, $export['settings']['backup_storage']['mode']);
            self::assertStringNotContainsString('refresh-token-456', $encoded);
            self::assertStringNotContainsString('owner@example.test', $encoded);
            self::assertStringNotContainsString('drive-folder-123', $encoded);
            self::assertArrayNotHasKey('google_drive', $export['settings']);
        }

        public function testRejectedBackupSettingsAreNotReportedAsImported(): void
        {
            foreach ([
                'backup_storage' => [BackupStorageSettings::OPTION_NAME, ['mode' => 'both']],
                'restore_policy' => [RestorePointSettings::OPTION_NAME, ['retention_mode' => 'count', 'retention_count' => 3]],
                'file_types' => [FileTypeSettings::OPTION_NAME, ['backup' => array_merge(FileTypeSettings::defaultTypes(), ['txt'])]],
            ] as $module => [$option, $settings]) {
                $export = SettingsPortability::export(false);
                $export['settings'] = [$module => $settings];
                $export['signature'] = $this->signatureFor($export);
                $GLOBALS['shieldx_test_refused_writes'] = [$option];
                try {
                    $result = $this->importSettings($export, 'replace');
                    self::assertFalse($result['ok'], $module);
                    self::assertNotContains($module, $result['modules']);
                } finally {
                    unset($GLOBALS['shieldx_test_refused_writes']);
                }
                self::assertTrue($this->importSettings($export, 'replace')['ok'], $module);
            }
        }

        public function testFileTypePolicyIsExportedAndImported(): void
        {
            (new FileTypeSettings())->save([
                FileTypeSettings::CONTEXT_MALWARE => array_merge(FileTypeSettings::defaultTypes(), ['jpg']),
                FileTypeSettings::CONTEXT_BACKUP => FileTypeSettings::defaultTypes(),
            ]);

            $export = SettingsPortability::export(false);
            self::assertContains('jpg', $export['settings']['file_types'][FileTypeSettings::CONTEXT_MALWARE]);
            self::assertNotContains('jpg', $export['settings']['file_types'][FileTypeSettings::CONTEXT_BACKUP]);
            $export['settings'] = [
                'file_types' => $export['settings']['file_types'],
            ];
            $export['signature'] = $this->signatureFor($export);

            (new FileTypeSettings())->save([
                FileTypeSettings::CONTEXT_MALWARE => FileTypeSettings::defaultTypes(),
                FileTypeSettings::CONTEXT_BACKUP => array_merge(FileTypeSettings::defaultTypes(), ['pdf']),
            ]);

            $result = $this->importSettings($export, 'replace');
            $settings = FileTypeSettings::fromWordPress();

            self::assertTrue($result['ok']);
            self::assertContains('file_types', $result['modules']);
            self::assertTrue($settings->allowsPath('wp-content/uploads/photo.jpg', FileTypeSettings::CONTEXT_MALWARE));
            self::assertFalse($settings->allowsPath('wp-content/uploads/photo.jpg', FileTypeSettings::CONTEXT_BACKUP));
        }

        public function testScheduledRestorePointTokenIsNotExportedOrImported(): void
        {
            $localToken = '1234567890abcdef1234567890abcdef1234567890abcdef';
            $GLOBALS['shieldx_test_options'][ScheduledRestorePointSettings::OPTION_NAME] = [
                'enabled' => true,
                'external_runner_enabled' => true,
                'external_token' => \ShieldX\Support\ExternalRunnerToken::protect($localToken),
                'external_token_hash' => \ShieldX\Support\ExternalRunnerToken::hash($localToken),
            ];

            $export = SettingsPortability::export(false);
            self::assertArrayNotHasKey('external_token', $export['settings']['scheduled_restore_points']);
            self::assertArrayNotHasKey('external_token_hash', $export['settings']['scheduled_restore_points']);
            self::assertStringNotContainsString($localToken, (string) json_encode($export));

            $export['settings'] = [
                'scheduled_restore_points' => [
                    'enabled' => false,
                    'external_token' => 'fedcba0987654321fedcba0987654321fedcba0987654321',
                    'external_token_hash' => str_repeat('f', 64),
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $result = $this->importSettings($export);
            $settings = ScheduledRestorePointSettings::fromWordPress();

            self::assertTrue($result['ok']);
            self::assertSame($localToken, $settings->externalToken());
            self::assertFalse($settings->enabled());
        }

        public function testHumanChallengeImportPreservesLocalSecretAndIgnoresImportedSecretOnMerge(): void
        {
            (new HumanChallengeSettings())->save([
                'provider' => 'cap',
                'endpoint_url' => 'https://captcha.local.test',
                'site_key' => 'local-site-key',
                'secret_key' => 'local-secret-key',
            ]);
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'human_challenge' => [
                    'provider' => 'cap',
                    'endpoint_url' => 'https://captcha.imported.test',
                    'site_key' => 'imported-site-key',
                    'secret_key' => 'imported-secret-key',
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $result = $this->importSettings($export);
            $settings = HumanChallengeSettings::fromWordPress();

            self::assertTrue($result['ok']);
            self::assertSame('https://captcha.imported.test', $settings->endpointUrl());
            self::assertSame('imported-site-key', $settings->siteKey());
            self::assertSame('local-secret-key', $settings->secretKey());
        }

        public function testHumanChallengeReplaceImportDoesNotAcceptImportedSecret(): void
        {
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'human_challenge' => [
                    'provider' => 'cap',
                    'endpoint_url' => 'https://captcha.imported.test',
                    'site_key' => 'imported-site-key',
                    'secret_key' => 'imported-secret-key',
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            $result = $this->importSettings($export, 'replace');
            $settings = HumanChallengeSettings::fromWordPress();

            self::assertTrue($result['ok']);
            self::assertSame('https://captcha.imported.test', $settings->endpointUrl());
            self::assertSame('imported-site-key', $settings->siteKey());
            self::assertSame('', $settings->secretKey());
            self::assertFalse($settings->isConfigured());
        }

        /**
         * @param array<string,mixed> $export
         * @return array{alg:string,value:string}
         */
        private function signatureFor(array $export): array
        {
            $method = new ReflectionMethod(SettingsPortability::class, 'signatureFor');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return $method->invoke(null, $export);
        }

        /**
         * @return array<string,mixed>
         */
        private function fileTypeExport(): array
        {
            $export = SettingsPortability::export(false);
            $export['settings'] = [
                'file_types' => [
                    FileTypeSettings::CONTEXT_MALWARE => array_merge(FileTypeSettings::defaultTypes(), ['jpg']),
                    FileTypeSettings::CONTEXT_BACKUP => FileTypeSettings::defaultTypes(),
                ],
            ];
            $export['signature'] = $this->signatureFor($export);

            return $export;
        }

        /**
         * @param array<string,mixed> $export
         * @return array{ok:bool,message:string,modules:array<int,string>}
         */
        private function importSettings(array $export, string $mode = 'merge', string $nonce = self::IMPORT_NONCE): array
        {
            return SettingsPortability::import(
                (string) json_encode($export),
                $mode,
                self::IMPORT_NONCE_ACTION,
                $nonce
            );
        }

        private function manageCapability(): string
        {
            return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
        }

        private function encryptedTotpSecret(string $secret): string
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));
            $method = new ReflectionMethod(LoginSecurity::class, 'protectSecret');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return (string) $method->invoke($security, $secret);
        }

        public function testMergeCannotDisableActiveDigestInterval(): void
        {
            update_option(\ShieldX\Core\NotificationSettings::OPTION_NAME, ['delivery_mode' => 'digest', 'digest_cadence' => 'every', 'digest_custom_interval_minutes' => 120]);
            self::assertNotNull($this->schedulePlan('notifications', ['digest_custom_interval_minutes' => 60]));
            $this->expectException(\InvalidArgumentException::class);
            $this->schedulePlan('notifications', ['digest_custom_interval_minutes' => 2]);
        }

        public function testCountOnlyReplacementSelectsCountMode(): void
        {
            update_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME, ['retention_mode' => 'unlimited']);
            $plan = $this->schedulePlan('restore_policy', ['retention_count' => 5], true);
            $row = unserialize(base64_decode($plan['after']['value']), ['allowed_classes' => false]);
            self::assertSame('count', $row['retention_mode'] ?? 'unlimited');
            self::assertSame(5, $row['retention_count']);
        }
    }
}
