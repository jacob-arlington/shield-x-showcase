<?php

declare(strict_types=1);

namespace {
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

    if (!function_exists('wp_strip_all_tags')) {
        function wp_strip_all_tags($text): string
        {
            return strip_tags((string) $text);
        }
    }

    if (!function_exists('esc_url_raw')) {
        function esc_url_raw($url, $protocols = null): string
        {
            $url = trim((string) $url);

            return preg_match('~^https://~i', $url) ? $url : '';
        }
    }

    if (!function_exists('current_time')) {
        function current_time($type, $gmt = false): string
        {
            return gmdate('Y-m-d H:i:s');
        }
    }

    if (!function_exists('apply_filters')) {
        function apply_filters($hook, $value)
        {
            if ($hook === 'shieldx_google_drive_client_id') {
                return $GLOBALS['shieldx_test_google_client_id'] ?? $value;
            }

            if ($hook === 'shieldx_google_drive_client_secret') {
                return $GLOBALS['shieldx_test_google_client_secret'] ?? $value;
            }

            return $value;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\GoogleDriveSettings;

    final class GoogleDriveSettingsTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'client-secret';
        }

        protected function tearDown(): void
        {
            unset(
                $GLOBALS['shieldx_test_options'],
                $GLOBALS['shieldx_test_google_client_id'],
                $GLOBALS['shieldx_test_google_client_secret']
            );
        }

        public function testRefreshTokenIsEncryptedAndReadableLocally(): void
        {
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token-123',
            ]);

            self::assertSame('refresh-token-123', $settings->refreshToken());
            self::assertStringStartsWith('enc:v2:', (string) ($settings->all()['refresh_token'] ?? ''));
            self::assertStringNotContainsString('refresh-token-123', (string) json_encode($settings->all()));
        }

        public function testSummaryRedactsSecretsAndCredentials(): void
        {
            $settings = new GoogleDriveSettings([
                'status' => GoogleDriveSettings::STATUS_CONNECTED,
                'refresh_token' => 'refresh-token-123',
                'account_email' => 'owner@example.test',
                'root_folder_id' => 'drive-folder-id',
            ]);

            $summaryJson = (string) json_encode($settings->summary());

            self::assertStringContainsString('owner@example.test', $summaryJson);
            self::assertStringNotContainsString('refresh-token-123', $summaryJson);
            self::assertStringNotContainsString('client-secret', $summaryJson);
            self::assertStringNotContainsString('drive-folder-id', $summaryJson);
        }

        public function testLocalOAuthCredentialsAreEncryptedAndRedacted(): void
        {
            unset($GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);

            $settings = GoogleDriveSettings::fromWordPress();
            self::assertTrue($settings->saveOAuthCredentials('local-client.apps.googleusercontent.com', 'local-client-secret'));

            $fresh = GoogleDriveSettings::fromWordPress();
            $storedJson = (string) json_encode($fresh->all());
            $summaryJson = (string) json_encode($fresh->summary());

            self::assertTrue($fresh->credentialsAvailable());
            self::assertTrue((bool) ($fresh->summary()['local_oauth_configured'] ?? false));
            self::assertSame('local-client.apps.googleusercontent.com', $fresh->clientId());
            self::assertSame('local-client-secret', $fresh->clientSecret());
            self::assertStringStartsWith('enc:v2:', (string) ($fresh->all()['oauth_client_id'] ?? ''));
            self::assertStringStartsWith('enc:v2:', (string) ($fresh->all()['oauth_client_secret'] ?? ''));
            self::assertStringNotContainsString('local-client.apps.googleusercontent.com', $storedJson);
            self::assertStringNotContainsString('local-client-secret', $storedJson);
            self::assertStringNotContainsString('local-client.apps.googleusercontent.com', $summaryJson);
            self::assertStringNotContainsString('local-client-secret', $summaryJson);
        }

        public function testDisconnectKeepsLocalOAuthAppForReconnect(): void
        {
            unset($GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);

            $settings = GoogleDriveSettings::fromWordPress();
            $settings->saveOAuthCredentials('local-client.apps.googleusercontent.com', 'local-client-secret');
            $settings->saveConnected('refresh-token-123', 'owner@example.test', 'folder-id');
            $settings->disconnect();

            $fresh = GoogleDriveSettings::fromWordPress();
            self::assertSame(GoogleDriveSettings::STATUS_DISCONNECTED, $fresh->status());
            self::assertSame('', $fresh->refreshToken());
            self::assertTrue($fresh->credentialsAvailable());
            self::assertTrue((bool) ($fresh->summary()['local_oauth_configured'] ?? false));
        }

        public function testCredentialsCanLoadFromEnvironmentWithoutAdminFields(): void
        {
            unset($GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
            putenv('SHIELDX_GOOGLE_DRIVE_CLIENT_ID=env-client-id.apps.googleusercontent.com');
            putenv('SHIELDX_GOOGLE_DRIVE_CLIENT_SECRET=env-client-secret');

            try {
                $settings = new GoogleDriveSettings();

                self::assertTrue($settings->credentialsAvailable());
                self::assertSame('env-client-id.apps.googleusercontent.com', $settings->clientId());
                self::assertSame('env-client-secret', $settings->clientSecret());
                self::assertStringNotContainsString('env-client-secret', (string) json_encode($settings->summary()));
            } finally {
                putenv('SHIELDX_GOOGLE_DRIVE_CLIENT_ID');
                putenv('SHIELDX_GOOGLE_DRIVE_CLIENT_SECRET');
            }
        }

        public function testDisconnectRemovesLocalGoogleState(): void
        {
            $settings = GoogleDriveSettings::fromWordPress();
            $settings->saveConnected('refresh-token-123', 'owner@example.test', 'folder-id');
            $settings->disconnect();

            $fresh = GoogleDriveSettings::fromWordPress();
            self::assertSame(GoogleDriveSettings::STATUS_DISCONNECTED, $fresh->status());
            self::assertSame('', $fresh->refreshToken());
            self::assertSame('', (string) ($fresh->summary()['account_email'] ?? ''));
        }
    }
}
