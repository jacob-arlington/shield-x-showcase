<?php

declare(strict_types=1);

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;

    require_once dirname(__DIR__, 2) . '/scripts/update-server/version.php';

    final class UpdatesFeedServerTest extends TestCase
    {
        /** @var string */
        private $dir;

        protected function setUp(): void
        {
            $this->dir = sys_get_temp_dir() . '/shieldx-feed-server-' . bin2hex(random_bytes(4));
            mkdir($this->dir, 0777, true);
        }

        protected function tearDown(): void
        {
            $this->removePath($this->dir);
        }

        public function testScansTheWordPressOrgNamedMainPackageAndLatestAddonPackages(): void
        {
            $_SERVER['HTTPS'] = 'on';
            $_SERVER['HTTP_HOST'] = 'updates.example.test';
            $_SERVER['SCRIPT_NAME'] = '/update-server/shield-x/version.php';

            $this->writeMainPackage('2.0.27');
            file_put_contents($this->dir . '/shieldx-pulse_1.1.1.zip', 'old-pulse');
            file_put_contents($this->dir . '/shieldx-pulse_1.1.3.zip', 'new-pulse');
            file_put_contents($this->dir . '/shield-x-extensions_1.0.45.zip', 'retired-companion');
            file_put_contents($this->dir . '/shieldx-bad_latest.zip', 'ignored');

            $products = \shieldx_update_scan_packages($this->dir);

            self::assertArrayHasKey('shield-x', $products);
            self::assertSame('2.0.27', $products['shield-x']['version']);
            self::assertSame('plugin', $products['shield-x']['type']);
            self::assertSame('xerotact-shield-x-security.zip', $products['shield-x']['file']);
            self::assertArrayHasKey('package_signature', $products['shield-x']);
            self::assertArrayHasKey('shieldx-pulse', $products);
            self::assertSame('1.1.3', $products['shieldx-pulse']['version']);
            self::assertSame('addon', $products['shieldx-pulse']['type']);
            self::assertArrayNotHasKey('shieldx-extensions', $products);
            self::assertArrayNotHasKey('shieldx-bad', $products);
            self::assertArrayNotHasKey('icons', $products['shieldx-pulse']);
        }

        public function testOnlyTheWordPressOrgMainPackageFilenameIsSupported(): void
        {
            self::assertSame(['id' => 'shield-x', 'version' => ''], \shieldx_update_package_from_filename('xerotact-shield-x-security.zip'));
            self::assertSame([], \shieldx_update_package_from_filename('shield-x_2.0.9.zip'));
        }

        public function testMainPluginIconsRequireBothPublishedPngAssets(): void
        {
            $_SERVER['HTTPS'] = 'on';
            $_SERVER['HTTP_HOST'] = 'updates.example.test';
            $_SERVER['SCRIPT_NAME'] = '/update-server/shield-x/version.php';
            $root = dirname(__DIR__, 2);

            copy($root . '/src/plugin/assets/images/shield-x-app-icon-128.png', $this->dir . '/shield-x-app-icon-128.png');
            copy($root . '/src/plugin/assets/images/shield-x-app-icon-256.png', $this->dir . '/shield-x-app-icon-256.png');

            $cacheKey = '?build=' . rawurlencode(SHIELDX_UPDATE_SERVER_BUILD);

            self::assertSame([
                '1x' => 'https://updates.example.test/update-server/shield-x/shield-x-app-icon-128.png' . $cacheKey,
                '2x' => 'https://updates.example.test/update-server/shield-x/shield-x-app-icon-256.png' . $cacheKey,
            ], \shieldx_update_main_plugin_icons($this->dir));

            unlink($this->dir . '/shield-x-app-icon-256.png');
            self::assertSame([], \shieldx_update_main_plugin_icons($this->dir));
        }

        private function writeMainPackage(string $version): void
        {
            $path = $this->dir . '/xerotact-shield-x-security.zip';
            $archive = new \ZipArchive();
            self::assertTrue($archive->open($path, \ZipArchive::CREATE) === true);
            self::assertTrue($archive->addFromString(
                'xerotact-shield-x-security/shield-x.php',
                "<?php\n/**\n * Version: $version\n */\n"
            ));
            self::assertTrue($archive->close());

            $hash = hash_file('sha256', $path);
            self::assertIsString($hash);
            file_put_contents($path . '.signature.json', (string) json_encode([
                'algorithm' => 'sha256-rsa',
                'payload_sha256' => $hash,
                'signature' => base64_encode('unit-test-signature'),
            ]));
        }

        public function testFolderProtectionDetectionRequiresDenyRules(): void
        {
            self::assertFalse(\shieldx_update_folder_protected($this->dir));

            file_put_contents($this->dir . '/.htaccess', "Options -Indexes\nRequire all denied\n");
            self::assertTrue(\shieldx_update_folder_protected($this->dir));

            unlink($this->dir . '/.htaccess');
            file_put_contents($this->dir . '/web.config', '<requestFiltering><fileExtensions><add fileExtension=".zip" allowed="false" /></fileExtensions></requestFiltering>');
            self::assertTrue(\shieldx_update_folder_protected($this->dir));
        }

        public function testSignedUrlContainsNoLicenseKeyAndValidatesSignature(): void
        {
            $_SERVER['HTTPS'] = 'on';
            $_SERVER['HTTP_HOST'] = 'xerotact.com';
            $_SERVER['SCRIPT_NAME'] = '/update-server/shield-x/version.php';
            $secret = 'unit-test-secret-unit-test-secret-1234';
            $product = [
                'id' => 'shieldx-updates',
                'version' => '1.1.1',
                'sha256' => str_repeat('d', 64),
            ];

            $url = \shieldx_update_signed_url($product, $secret);
            $parts = parse_url($url);
            parse_str((string) ($parts['query'] ?? ''), $query);

            self::assertSame('https', $parts['scheme']);
            self::assertSame('xerotact.com', $parts['host']);
            self::assertSame('shieldx-updates', $query['product']);
            self::assertStringNotContainsString('SHIELDX-TEST-LICENSE-KEY', $url);
            self::assertSame(
                \shieldx_update_signature((string) $query['product'], (string) $query['version'], (string) $query['hash'], (int) $query['expires'], (string) $query['nonce'], $secret),
                $query['signature']
            );
        }

        public function testLicenseValidationUsesTheExistingActivationFallback(): void
        {
            $calls = [];
            $ok = \shieldx_update_license_valid('SHIELDX-TEST-LICENSE-KEY', 'https://example.test', static function (string $url, array $body) use (&$calls): array {
                $calls[] = [
                    'url' => $url,
                    'body' => $body,
                ];

                if (strpos($url, 'wckm-api=validate_key') !== false) {
                    return [
                        'success' => false,
                        'error' => 'invalid_key',
                        'message' => 'Invalid key, please provide a valid key.',
                    ];
                }

                return [
                    'success' => true,
                    'instance' => 'example.test',
                    'checksum' => str_repeat('a', 32),
                    'expires' => 'never',
                ];
            });

            self::assertTrue($ok);
            self::assertCount(2, $calls);
            self::assertSame('https://xerotact.com/index.php?wckm-api=validate_key', $calls[0]['url']);
            self::assertSame('https://xerotact.com/index.php?wckm-api=activate_key', $calls[1]['url']);
            self::assertStringNotContainsString('SHIELDX-TEST-LICENSE-KEY', $calls[0]['url']);
            self::assertSame('SHIELDX-TEST-LICENSE-KEY', $calls[0]['body']['key']);
            self::assertSame('https://example.test', $calls[0]['body']['instance']);
            self::assertSame($calls[0]['body'], $calls[1]['body']);
        }

        public function testLicenseValidationRejectsWhenValidationAndActivationFail(): void
        {
            $apiCalls = [];
            $ok = \shieldx_update_license_valid(
                'SHIELDX-TEST-LICENSE-KEY',
                'https://example.test',
                static function (string $url, array $body) use (&$apiCalls): array {
                    $apiCalls[] = [$url, $body];

                    unset($url, $body);

                    return [
                        'success' => false,
                        'error' => 'invalid_key',
                        'message' => 'Invalid key, please provide a valid key.',
                    ];
                }
            );

            self::assertFalse($ok);
            self::assertCount(2, $apiCalls);
            self::assertStringContainsString('wckm-api=validate_key', $apiCalls[0][0]);
            self::assertStringContainsString('wckm-api=activate_key', $apiCalls[1][0]);
        }

        public function testLicenseValidationAcceptsActiveApiDecision(): void
        {
            $calls = [];
            $ok = \shieldx_update_license_valid('SHIELDX-TEST-LICENSE-KEY', 'https://example.test', static function (string $url, array $body) use (&$calls): array {
                $calls[] = [
                    'url' => $url,
                    'body' => $body,
                ];

                return [
                    'success' => true,
                    'instance_status' => 'active',
                ];
            });

            self::assertTrue($ok);
            self::assertCount(1, $calls);
            self::assertStringContainsString('wckm-api=validate_key', $calls[0]['url']);
            self::assertSame('https://example.test', $calls[0]['body']['instance']);
        }

        public function testLicenseValidationUsesActiveApiDecisionWithoutActivation(): void
        {
            $apiCalls = 0;
            $decision = \shieldx_update_license_decision(
                'SHIELDX-TEST-LICENSE-KEY',
                'https://example.test',
                static function () use (&$apiCalls): array {
                    $apiCalls++;

                    return ['success' => true, 'instance_status' => 'active'];
                }
            );

            self::assertSame(['valid' => true, 'code' => 'license_api_active'], $decision);
            self::assertSame(1, $apiCalls);
        }

        public function testInvalidKeyApiResponseCanUseActiveActivationDecision(): void
        {
            $apiCalls = [];
            $decision = \shieldx_update_license_decision(
                'SHIELDX-TEST-LICENSE-KEY',
                'https://example.test',
                static function (string $url) use (&$apiCalls): array {
                    $apiCalls[] = $url;
                    if (strpos($url, 'wckm-api=validate_key') !== false) {
                        return ['success' => false, 'error' => 'invalid_key'];
                    }

                    return [
                        'success' => true,
                        'instance' => 'example.test',
                        'checksum' => str_repeat('b', 32),
                        'expires' => 'never',
                    ];
                }
            );

            self::assertSame(['valid' => true, 'code' => 'license_api_activation_active'], $decision);
            self::assertCount(2, $apiCalls);
        }

        public function testExplicitInactiveApiDecisionDoesNotUseActivationFallback(): void
        {
            $apiCalls = 0;
            $decision = \shieldx_update_license_decision(
                'SHIELDX-TEST-LICENSE-KEY',
                'https://example.test',
                static function () use (&$apiCalls): array {
                    $apiCalls++;

                    return ['success' => true, 'instance_status' => 'inactive'];
                }
            );

            self::assertSame(['valid' => false, 'code' => 'license_api_rejected'], $decision);
            self::assertSame(1, $apiCalls);
        }

        public function testLicenseFailureMessageExposesOnlySafeDiagnosis(): void
        {
            $message = \shieldx_update_license_error_message(
                'license_activation_api_rejected<script>',
                'https://Example.Test/private/path?key=secret'
            );

            self::assertSame(
                'A valid SHIELD-X license is required. Validation: license_activation_api_rejected. Instance: example.test.',
                $message
            );
            self::assertStringNotContainsString('secret', $message);
            self::assertStringNotContainsString('/private', $message);
        }

        public function testLicenseValidationRejectsAmbiguousSuccessPayloads(): void
        {
            self::assertFalse(\shieldx_update_license_payload_succeeded(['success' => true]));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['success' => 'true', 'instance_status' => 'active']));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['ok' => true, 'instance_status' => 'active']));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['activated' => true]));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['valid' => true]));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['status' => 'active']));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['success' => true, 'status' => []]));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['success' => false, 'instance_status' => 'active']));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['success' => 'false ', 'instance_status' => 'active']));
            self::assertFalse(\shieldx_update_license_payload_succeeded(['success' => true, 'instance_status' => 'inactive']));
            self::assertTrue(\shieldx_update_license_payload_succeeded([
                'success' => true,
                'instance_status' => 'active',
            ]));
        }

        public function testLicenseValidationSendsAStableUserAgent(): void
        {
            self::assertSame([
                'Accept: application/json',
                'User-Agent: Xerotact-SHIELD-X-Update-Server/1.0',
            ], \shieldx_update_license_headers());
        }

        public function testLicenseValidationRejectsStatuslessAcknowledgements(): void
        {
            $calls = [];
            $ok = \shieldx_update_license_valid('SHIELDX-TEST-LICENSE-KEY', 'https://example.test', static function (string $url, array $body) use (&$calls): array {
                $calls[] = $url;

                return [
                    'success' => true,
                    'instance' => (string) $body['instance'],
                    'checksum' => str_repeat('a', 32),
                    'expires' => 'never',
                ];
            });

            self::assertFalse($ok);
            self::assertCount(1, $calls);
            self::assertStringContainsString('wckm-api=validate_key', $calls[0]);
        }

        public function testLicenseValidationRejectsInvalidActivationAcknowledgements(): void
        {
            $invalidAcknowledgements = [
                [
                    'success' => true,
                    'instance' => 'https://other.example.test',
                    'checksum' => str_repeat('a', 32),
                    'expires' => 'never',
                ],
                [
                    'success' => true,
                    'instance' => 'https://example.test',
                    'checksum' => 'not-a-checksum',
                    'expires' => 'never',
                ],
                [
                    'success' => true,
                    'instance' => 'https://example.test',
                    'checksum' => str_repeat('a', 32),
                    'expires' => '2020-01-01',
                ],
            ];

            foreach ($invalidAcknowledgements as $acknowledgement) {
                $calls = [];
                $ok = \shieldx_update_license_valid('SHIELDX-TEST-LICENSE-KEY', 'https://example.test', static function (string $url, array $body) use (&$calls, $acknowledgement): array {
                    $calls[] = $url;

                    unset($body);

                    if (strpos($url, 'wckm-api=validate_key') !== false) {
                        return ['success' => false, 'error' => 'invalid_key'];
                    }

                    return $acknowledgement;
                });

                self::assertFalse($ok);
                self::assertCount(2, $calls);
                self::assertStringContainsString('wckm-api=validate_key', $calls[0]);
                self::assertStringContainsString('wckm-api=activate_key', $calls[1]);
            }
        }

        private function removePath(string $path): void
        {
            if (!file_exists($path)) {
                return;
            }

            if (is_file($path) || is_link($path)) {
                unlink($path);
                return;
            }

            $items = scandir($path);
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item !== '.' && $item !== '..') {
                        $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                    }
                }
            }

            rmdir($path);
        }
    }

}
