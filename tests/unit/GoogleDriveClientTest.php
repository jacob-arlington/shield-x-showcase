<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledTransferQueue;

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

    public function testDeviceLinkSurvivesStorageAndExpiredCodesAreHidden(): void
    {
        $url = 'https://example.test/' . str_repeat('a', 520);
        $settings = new GoogleDriveSettings();
        $client = new GoogleDriveClient($settings, static fn() => ['code' => 200, 'body' => json_encode([
            'verification_url' => $url, 'user_code' => 'example', 'device_code' => 'example', 'expires_in' => 900,
        ])]);
        $result = $client->startDeviceAuthorization();
        self::assertTrue($result['ok']);
        self::assertTrue($settings->saveDeviceAuthorization($result));
        $saved = GoogleDriveSettings::fromWordPress();
        self::assertSame($url, $saved->pendingSummary()['verification_url']);
        self::assertFalse($settings->saveDeviceAuthorization(['ok' => false]));
        self::assertFalse($settings->saveDeviceAuthorization(array_replace($result, ['user_code' => str_repeat('X', 513)])));
        self::assertSame('example', GoogleDriveSettings::fromWordPress()->pendingSummary()['user_code']);
        $expired = new GoogleDriveSettings(array_merge($saved->all(), ['device_expires_at' => gmdate('c', time() - 10)]));
        self::assertSame('disconnected', $expired->summary()['status']);
        self::assertSame('', $expired->pendingSummary()['user_code']);
    }

    public function testExpiredTokensNeverReachFileRequests(): void
    {
        foreach ([0, -1, false, '1s', null] as $ttl) {
            $calls = 0;
            $client = new GoogleDriveClient(new GoogleDriveSettings(['refresh_token' => 'fixture']), static function () use (&$calls, $ttl) {
                ++$calls;
                return ['code' => 200, 'body' => json_encode(['access_token' => 'fixture', 'expires_in' => $ttl])];
            });
            self::assertFalse($client->fileAvailable('file')['ok']);
            self::assertSame(1, $calls);
        }
    }

    public function testRepeatedDiscoveryCursorAndLongMultibyteFolderNames(): void
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE')) {
            define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
        }
        $names = [];
        $client = new GoogleDriveClient(new GoogleDriveSettings(['refresh_token' => 'synthetic']),
            static function ($method, $url, $args) use (&$names) {
                if (strpos($url, '/token') !== false) {
                    return ['code' => 200, 'body' => '{"access_token":"fixture"}'];
                }
                if ($method === 'GET') {
                    parse_str(parse_url($url, PHP_URL_QUERY), $params);
                    self::assertSame(1, preg_match('//u', $params['q']));
                    return ['code' => 200, 'body' => isset($params['pageSize']) ? '{"files":[],"nextPageToken":"again"}' : '{"files":[]}'];
                }
                $names[] = json_decode($args['body'], true)['name'];
                return ['code' => 200, 'body' => '{"id":"created"}'];
            });
        self::assertTrue($client->listExperimentalTargetedManifests('abc', '')['ok']);
        self::assertFalse($client->listExperimentalTargetedManifests('abc', '', 'again')['ok']);
        foreach (['é', 'ê'] as $end) {
            self::assertTrue($client->ensureFolder(str_repeat('a', 159) . $end, 'root')['ok']);
        }
        self::assertNotSame($names[0], $names[1]);
        self::assertLessThanOrEqual(160, strlen($names[0]));
    }

    public function testFolderLookupDoesNotAcceptAConflictingName(): void
    {
        $settings = new GoogleDriveSettings(['refresh_token' => 'synthetic']);
        $client = new GoogleDriveClient($settings, static function ($method, $url) {
            if (strpos($url, '/token') !== false) {
                return ['code' => 200, 'body' => json_encode(['access_token' => 'fixture'])];
            }
            self::assertSame('GET', $method);
            return ['code' => 200, 'body' => json_encode(['files' => [['id' => 'other', 'name' => 'media']]])];
        });
        self::assertFalse($client->ensureFolder('database-backups', 'parent')['ok']);
    }

    public function testZeroCursorDoesNotAuthorizeFolderCreation(): void
    {
        $settings = new GoogleDriveSettings(['refresh_token' => 'synthetic']);
        $creates = 0;
        $client = new GoogleDriveClient($settings, static function ($method, $url) use (&$creates) {
            if (strpos($url, '/token') !== false) {
                return ['code' => 200, 'body' => '{"access_token":"fixture"}'];
            }
            if ($method === 'POST') {
                ++$creates;
            }
            return ['code' => 200, 'body' => '{"files":[],"nextPageToken":"0"}'];
        });
        self::assertFalse($client->ensureFolder('snapshots', 'root')['ok']);
        self::assertSame(0, $creates);
    }

    public function testDeletedBackupFolderIsReplacedAndSavedForTheSameDestination(): void
    {
        $gone = json_encode(['error' => ['code' => 404, 'errors' => [['reason' => 'notFound']]]]);
        foreach ([
            'deleted' => [404, $gone, 'new-root'],
            'trashed' => [200, '{"id":"old-root","trashed":true}', 'new-root'],
            'present' => [200, '{"id":"old-root","trashed":false}', 'old-root'],
            'outage' => [503, '{}', 'old-root'],
            'proxy' => [404, '<html>proxy</html>', 'old-root'],
        ] as $case => [$code, $body, $expected]) {
            delete_option(GoogleDriveSettings::OPTION_NAME);
            \ShieldX\Core\RequestCache::forgetOption(GoogleDriveSettings::OPTION_NAME);
            $settings = GoogleDriveSettings::fromWordPress();
            self::assertTrue($settings->saveConnected('synthetic', 'a@example.test', 'old-root'));
            $destination = ScheduledTransferQueue::destination($settings);
            $parents = [];
            $client = new GoogleDriveClient($settings, static function ($method, $url, $args) use ($code, $body, &$parents) {
                if (strpos($url, '/token') !== false) {
                    return ['code' => 200, 'body' => '{"access_token":"fixture"}'];
                }
                if (strpos($url, '/files/old-root?') !== false) {
                    return ['code' => $code, 'body' => $body];
                }
                if ($method === 'GET') {
                    return ['code' => 200, 'body' => '{"files":[]}'];
                }
                $folder = json_decode($args['body'], true);
                $parents[$folder['name']] = $folder['parents'][0];
                return ['code' => 200, 'body' => json_encode(['id' => $folder['parents'][0] === 'root' ? 'new-root' : 'child', 'name' => $folder['name']])];
            }, 0, 1);

            self::assertTrue($client->ensureBackupFolderPath(['site'])['ok'], $case);
            self::assertSame($expected, $parents['site'], $case);
            self::assertSame($expected, get_option(GoogleDriveSettings::OPTION_NAME)['root_folder_id'], $case);
            // Queued uploads for this account must still match after the folder was replaced or reconnected.
            self::assertSame($destination, ScheduledTransferQueue::destination($settings), $case);
            self::assertTrue($settings->saveConnected('synthetic', 'a@example.test', $expected));
            self::assertSame($destination, ScheduledTransferQueue::destination($settings), $case);
            self::assertTrue($settings->saveConnected('synthetic', 'b@example.test', $expected));
            self::assertNotSame($destination, ScheduledTransferQueue::destination($settings), $case);
        }
    }

    public function testFolderLookupRejectsAmbiguousAndMalformedResults(): void
    {
        foreach ([['a', 'b'], ['b', 'a'], ['not valid'], ['a', 'a']] as $ids) {
            $settings = new GoogleDriveSettings(['refresh_token' => 'synthetic']);
            $client = new GoogleDriveClient($settings, static function ($method, $url) use ($ids) {
                if (strpos($url, '/token') !== false) {
                    return ['code' => 200, 'body' => json_encode(['access_token' => 'fixture'])];
                }
                return ['code' => 200, 'body' => json_encode(['files' => array_map(static function ($id) {
                    return ['id' => $id];
                }, $ids)])];
            });
            self::assertSame($ids === ['a', 'a'], $client->ensureRootFolder()['ok']);
        }
    }

    public function testUploadBeyondBackoffWindowCanRetryAtOriginalDestination(): void
    {
        update_option('shieldx_backup_storage_settings', ['mode' => 'both']);
        $hook = ScheduledBackupRunner::HOOK;
        $entry = ['destination' => ScheduledTransferQueue::destination(), 'due' => time() + 86400, 'attempts' => 1];
        update_option($hook . '_transfers', ['pending' => ['item' => $entry]]);
        self::assertTrue(ScheduledTransferQueue::needsAttention($entry));
        $result = ScheduledTransferQueue::retry($hook, static function () {
            return ['remote_status' => 'uploaded'];
        }, 'item');
        self::assertSame('completed', $result['status']);
    }

    public function testOnlyConfirmedGoneMakesDriveCleanupSuccessful(): void
    {
        $settings = new GoogleDriveSettings(['refresh_token' => 'synthetic']);
        foreach (['<html>proxy</html>', '{"error":{"code":410,"errors":[{"reason":"gone"}]}}'] as $index => $body) {
            $client = new GoogleDriveClient($settings, static function ($method) use ($body) {
                return $method === 'POST' ? ['code' => 200, 'body' => '{"access_token":"fixture"}'] : ['code' => 410, 'body' => $body];
            });
            self::assertSame($index === 1, $client->deleteFile('file-id')['ok']);
        }
    }

    public function testProxyErrorsAreNotMissingFilesAndRetryAfterStopsRetries(): void
    {
        $settings = new GoogleDriveSettings(['refresh_token' => 'synthetic']);
        $missing = json_encode(['error' => ['code' => 404, 'errors' => [['reason' => 'notFound']]]]);
        foreach ([[404, '<html>proxy</html>', 'error'], [404, $missing, 'missing'], [429, '{}', 'error']] as [$code, $body, $status]) {
            $calls = 0;
            $client = new GoogleDriveClient($settings, static function ($method) use (&$calls, $code, $body) {
                if ($method === 'POST') {
                    return ['code' => 200, 'body' => json_encode(['access_token' => 'fixture'])];
                }
                ++$calls;
                return ['code' => $code, 'body' => $body, 'headers' => ['Retry-After' => '120']];
            });
            self::assertSame($status, $client->fileAvailable('file-id')['status']);
            self::assertSame(1, $calls);
        }
    }

    public function testInvalidAccountAndIncompleteDeviceChallengeFail(): void
    {
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token-123']);
        $settings->cacheAccessToken('ya29.access-token-1', 3600);
        $client = new GoogleDriveClient($settings, static function ($method): array {
            return ['code' => 200, 'body' => $method === 'GET' ? 'invalid' : '{"device_code":"incomplete"}'];
        });
        self::assertFalse($client->about()['ok']);
        self::assertFalse($client->startDeviceAuthorization()['ok']);
    }

    public function testBooleanTimingAndManifestSizeAreRejected(): void
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE')) {
            define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
        }
        $settings = new GoogleDriveSettings(['refresh_token' => 'fixture']);
        $settings->cacheAccessToken('fixture-token', 3600);
        $client = new GoogleDriveClient($settings, static function ($method): array {
            $reply = $method === 'GET' ? ['files' => [['id' => 'f', 'name' => 't-test.json', 'size' => true]]]
                : ['interval' => true, 'expires_in' => 900, 'device_code' => 'abc', 'user_code' => 'xyz', 'verification_url' => 'https://example.test'];
            return ['code' => 200, 'body' => json_encode($reply)];
        });
        self::assertFalse($client->startDeviceAuthorization()['ok']);
        self::assertStringContainsString('invalid metadata', $client->listExperimentalTargetedManifests('folder', '')['message']);
    }

    public function testUnauthorizedReadRefreshesOnceAndEvictsRejectedToken(): void
    {
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token-123']);
        $settings->cacheAccessToken('ya29.rejected-token', 3600);
        $calls = [];
        $client = new GoogleDriveClient($settings, static function ($method, $url, $args) use (&$calls): array {
            $calls[] = $method;
            if ($method === 'POST') {
                return ['code' => 200, 'body' => '{"access_token":"ya29.new-token","expires_in":3600}'];
            }
            return $args['headers']['Authorization'] === 'Bearer ya29.new-token'
                ? ['code' => 200, 'body' => '{"user":{"emailAddress":"owner@example.test"}}']
                : ['code' => 401, 'body' => '{}'];
        });
        self::assertTrue($client->about()['ok']);
        self::assertSame(['GET', 'POST', 'GET'], $calls);
        self::assertSame('ya29.new-token', $settings->cachedAccessToken());
    }

    public function testFolderLookupDoesNotReplayAnUnconfirmedCreation(): void
    {
        foreach (['broken', '{"files":[]}'] as $listing) {
            $methods = [];
            $client = new GoogleDriveClient(new GoogleDriveSettings([]), static function ($method) use (&$methods, $listing): array {
                $methods[] = $method;
                if ($method === 'POST') {
                    return ['code' => 0, 'body' => ''];
                }
                return ['code' => 200, 'body' => count($methods) === 1 ? $listing : '{"files":[{"id":"saved"}]}'];
            });
            $ensure = new \ReflectionMethod($client, 'ensureFolderWithToken');
            $ensure->setAccessible(true);
            $result = $ensure->invoke($client, 'Test', 'root', 'test');
            if ($listing === 'broken') {
                self::assertFalse($result['ok']);
                self::assertSame(['GET'], $methods);
            } else {
                self::assertSame('saved', $result['id']);
                self::assertSame(['GET', 'POST', 'GET'], $methods);
            }
        }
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

    public function testRestorePublishesOnlyTheExpectedNumberOfBytes(): void
    {
        $settings = new GoogleDriveSettings([
            'status' => GoogleDriveSettings::STATUS_CONNECTED,
            'refresh_token' => 'refresh-token-123',
        ]);
        $body = 'test-data';
        $reads = 0;
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$body, &$reads): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"test-access-token","expires_in":3600}'];
            }
            ++$reads;
            self::assertSame(10, $args['limit_response_size']);
            self::assertSame('identity', $args['headers']['Accept-Encoding']);
            return ['code' => 200, 'body' => $body];
        });
        $target = tempnam(sys_get_temp_dir(), 'shieldx-drive-test-');

        try {
            self::assertTrue($client->downloadFile('fixture', $target, 9)['ok']);
            self::assertSame('test-data', file_get_contents($target));
            $body = 'longer-data';
            self::assertFalse($client->downloadFile('fixture', $target, 9)['ok']);
            $body = 'short';
            self::assertFalse($client->downloadFile('fixture', $target, 9)['ok']);
            self::assertFalse($client->downloadFile('fixture', $target, -1)['ok']);
            self::assertSame('test-data', file_get_contents($target));
            $body = 'same-size';
            self::assertFalse($client->downloadFile('fixture', $target, 9, md5('test-data'))['ok']);
            self::assertSame('test-data', file_get_contents($target));
            self::assertTrue($client->downloadFile('fixture', $target, 9, hash('sha256', $body))['ok']);
            self::assertSame($body, file_get_contents($target));
            self::assertSame(5, $reads);
        } finally {
            unlink($target);
        }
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
