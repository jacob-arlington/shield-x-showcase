<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;

final class GoogleDriveClientTest extends TestCase
{
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
        $GLOBALS['shieldx_test_google_client_secret'] = 'client-secret';
    }

    protected function tearDown(): void
    {
        unset(
            $GLOBALS['shieldx_test_options'],
            $GLOBALS['shieldx_test_transients'],
            $GLOBALS['shieldx_test_google_client_id'],
            $GLOBALS['shieldx_test_google_client_secret']
        );
    }

    public function testAccessTokenIsCachedEncryptedBetweenDriveRequests(): void
    {
        $settings = new GoogleDriveSettings([
            'status' => GoogleDriveSettings::STATUS_CONNECTED,
            'refresh_token' => 'refresh-token-123',
        ]);
        $requests = [];
        $accessToken = 'ya29.access-token-1/+_~';
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$requests, $accessToken): array {
            $requests[] = [
                'method' => $method,
                'url' => $url,
                'args' => $args,
            ];

            if ($url === 'https://oauth2.googleapis.com/token') {
                return [
                    'code' => 200,
                    'body' => json_encode([
                        'access_token' => $accessToken,
                        'expires_in' => 3600,
                    ]),
                ];
            }

            if ($url === 'https://www.googleapis.com/drive/v3/about?fields=user') {
                return [
                    'code' => 200,
                    'body' => json_encode([
                        'user' => [
                            'emailAddress' => 'owner@example.test',
                        ],
                    ]),
                ];
            }

            return [
                'code' => 404,
                'body' => '{}',
            ];
        });

        self::assertTrue((bool) $client->about()['ok']);
        self::assertTrue((bool) $client->about()['ok']);

        $tokenRequests = array_values(array_filter($requests, static function (array $request): bool {
            return $request['url'] === 'https://oauth2.googleapis.com/token';
        }));
        $driveRequests = array_values(array_filter($requests, static function (array $request): bool {
            return $request['url'] === 'https://www.googleapis.com/drive/v3/about?fields=user';
        }));

        self::assertCount(1, $tokenRequests);
        self::assertCount(2, $driveRequests);
        foreach ($driveRequests as $request) {
            self::assertSame('Bearer ' . $accessToken, $request['args']['headers']['Authorization'] ?? '');
        }

        self::assertCount(1, $GLOBALS['shieldx_test_transients']);
        $cacheRecord = reset($GLOBALS['shieldx_test_transients']);
        self::assertIsArray($cacheRecord);
        self::assertIsString($cacheRecord['value'] ?? null);
        self::assertStringStartsWith('enc:v2:', (string) ($cacheRecord['value'] ?? ''));
        self::assertStringNotContainsString($accessToken, (string) json_encode($GLOBALS['shieldx_test_transients']));
        self::assertStringNotContainsString('refresh-token-123', (string) json_encode($GLOBALS['shieldx_test_transients']));
    }

    public function testShortLivedAccessTokenIsNotCached(): void
    {
        $settings = new GoogleDriveSettings([
            'status' => GoogleDriveSettings::STATUS_CONNECTED,
            'refresh_token' => 'refresh-token-123',
        ]);
        $tokenRefreshes = 0;
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$tokenRefreshes): array {
            unset($method, $args);

            if ($url === 'https://oauth2.googleapis.com/token') {
                ++$tokenRefreshes;

                return [
                    'code' => 200,
                    'body' => json_encode([
                        'access_token' => 'short-lived-token-' . $tokenRefreshes,
                        'expires_in' => 30,
                    ]),
                ];
            }

            if ($url === 'https://www.googleapis.com/drive/v3/about?fields=user') {
                return [
                    'code' => 200,
                    'body' => json_encode([
                        'user' => [
                            'emailAddress' => 'owner@example.test',
                        ],
                    ]),
                ];
            }

            return [
                'code' => 404,
                'body' => '{}',
            ];
        });

        self::assertTrue((bool) $client->about()['ok']);
        self::assertTrue((bool) $client->about()['ok']);

        self::assertSame(2, $tokenRefreshes);
        self::assertSame([], $GLOBALS['shieldx_test_transients']);
    }

    public function testDisconnectClearsCachedAccessToken(): void
    {
        $settings = new GoogleDriveSettings([
            'status' => GoogleDriveSettings::STATUS_CONNECTED,
            'refresh_token' => 'refresh-token-123',
        ]);
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args): array {
            unset($method, $args);

            if ($url === 'https://oauth2.googleapis.com/token') {
                return [
                    'code' => 200,
                    'body' => json_encode([
                        'access_token' => 'cached-token',
                        'expires_in' => 3600,
                    ]),
                ];
            }

            if ($url === 'https://www.googleapis.com/drive/v3/about?fields=user') {
                return [
                    'code' => 200,
                    'body' => json_encode([
                        'user' => [
                            'emailAddress' => 'owner@example.test',
                        ],
                    ]),
                ];
            }

            return [
                'code' => 404,
                'body' => '{}',
            ];
        });

        self::assertTrue((bool) $client->about()['ok']);
        self::assertNotSame([], $GLOBALS['shieldx_test_transients']);

        $settings->disconnect();

        self::assertSame([], $GLOBALS['shieldx_test_transients']);
    }
}
