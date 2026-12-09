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
            self::assertFalse($export['settings']['hardening']['admin_gate_enabled']);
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
            $GLOBALS['wpdb'] = new class {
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
    }
}
