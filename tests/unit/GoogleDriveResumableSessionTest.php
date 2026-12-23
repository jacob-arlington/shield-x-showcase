<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;

final class GoogleDriveResumableSessionTest extends TestCase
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
        unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_transients'], $GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
    }

    public function testInvalidRefreshAndFullAcknowledgementWithoutReceipt(): void
    {
        $settings = new GoogleDriveSettings(['refresh_token' => 'fixture']);
        $client = new GoogleDriveClient($settings, static fn() => ['code' => 200, 'body' => '{"access_token":true}']);
        self::assertFalse($client->about()['ok']);
        self::assertSame('', $settings->cachedAccessToken());
        $session = 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture';
        $calls = 0;
        $client = new GoogleDriveClient($settings, static function ($method, $url, $args) use (&$calls) {
            self::assertSame('bytes */4', $args['headers']['Content-Range']);
            return ++$calls === 1 ? ['code' => 308, 'headers' => ['range' => 'bytes=0-3']]
                : ['code' => 200, 'body' => '{"id":"file","size":"4"}'];
        });
        self::assertSame('paused', $client->probeUploadSession($session, 4)['status']);
        $path = tempnam(sys_get_temp_dir(), 'shieldx-eof-');
        self::assertIsString($path);
        try {
            file_put_contents($path, 'test');
            self::assertSame('completed', $client->uploadSessionChunk($path, $session, 4, 4)['status']);
            self::assertSame(2, $calls);
        } finally {
            unlink($path);
        }
    }

    public function testUploadCanProbeAfterAnInterruptedFinalResponse(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-drive-session-');
        self::assertIsString($path);
        $size = 5242880 + 10;
        file_put_contents($path, str_repeat('a', $size));
        $session = 'https://www.googleapis.com/upload/drive/v3/files?upload_id=secret-session';
        $received = 0;
        $requests = [];
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$received, &$requests, $size, $session): array {
            $requests[] = [$method, $url, $args['headers']['Content-Range'] ?? '', $args['timeout'] ?? null];
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            if ($method === 'POST') {
                return ['code' => 200, 'headers' => ['location' => $session]];
            }
            $range = (string) ($args['headers']['Content-Range'] ?? '');
            if (strpos($range, 'bytes */') === 0) {
                return $received === $size
                    ? ['code' => 200, 'body' => json_encode(['id' => 'file-id', 'size' => $size, 'md5Checksum' => 'checksum'])]
                    : ['code' => 308, 'headers' => $received > 0 ? ['range' => 'bytes=0-' . ($received - 1)] : []];
            }
            $received += strlen((string) ($args['body'] ?? ''));
            if ($received === $size) {
                // The server committed the last bytes but the response was lost.
                return ['code' => 0];
            }
            return ['code' => 308, 'headers' => ['range' => 'bytes=0-' . ($received - 1)]];
        });
        try {
            $started = $client->startUploadSession($size, 'backup.zip', 'parent');
            self::assertTrue($started['ok']);
            self::assertSame($session, $started['session_url']);
            $first = $client->uploadSessionChunk($path, $session, $size, 0);
            self::assertSame(5242880, $first['offset']);
            $lost = $client->uploadSessionChunk($path, $session, $size, $first['offset']);
            self::assertSame('paused', $lost['status']);
            $recovered = $client->probeUploadSession($session, $size);
            self::assertSame('completed', $recovered['status']);
            self::assertSame('file-id', $recovered['id']);
            self::assertSame($size, $received);
            foreach (array_slice($requests, 1) as $request) {
                self::assertSame(15, $request[3]);
            }
        } finally {
            unlink($path);
        }
    }

    public function testLegacyUploadRequiresAnApprovedSessionBeforeDispatchAndOnRetry(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-drive-legacy-');
        self::assertIsString($path);
        file_put_contents($path, 'backup fixture');
        $location = 'https://uploads.example.test/session';
        $approved = 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture';
        $requests = [];
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$location, &$requests): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            if ($method === 'POST') {
                return ['code' => 200, 'headers' => ['location' => $location]];
            }
            $requests[] = [$url, $args['redirection'], $args['body']];
            return count($requests) === 1
                ? ['code' => 503]
                : ['code' => 201, 'body' => '{"id":"file-id","size":14}'];
        });

        try {
            self::assertFalse($client->uploadFileResumable($path, 'backup.zip', 'parent')['ok']);
            self::assertSame([], $requests);

            $location = $approved;
            self::assertTrue($client->uploadFileResumable($path, 'backup.zip', 'parent')['ok']);
            self::assertSame([[$approved, 0, 'backup fixture'], [$approved, 0, 'backup fixture']], $requests);
        } finally {
            unlink($path);
        }
    }

    public function testSessionUrlCannotSendDataToAnUntrustedHost(): void
    {
        $called = false;
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $client = new GoogleDriveClient($settings, static function () use (&$called): array {
            $called = true;
            return [];
        });
        $result = $client->probeUploadSession('https://www.googleapis.com.evil.example/upload/drive/v3/files?upload_id=secret', 5);
        self::assertFalse($result['ok']);
        self::assertFalse($called);
    }

    public function testZeroByteUploadUsesAnEmptyPutRatherThanAStatusProbe(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-empty-');
        self::assertIsString($path);
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $seen = [];
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$seen): array {
            $seen[] = [$method, $args];
            return ['code' => 201, 'body' => '{"id":"empty-file","size":"0","md5Checksum":"d41d8cd98f00b204e9800998ecf8427e"}'];
        });
        try {
            $result = $client->uploadSessionChunk($path, 'https://www.googleapis.com/upload/drive/v3/files?upload_id=token', 0, 0);
            self::assertSame('completed', $result['status']);
            self::assertSame('0', $seen[0][1]['headers']['Content-Length']);
            self::assertArrayNotHasKey('Content-Range', $seen[0][1]['headers']);
            self::assertSame('', $seen[0][1]['body']);
        } finally {
            unlink($path);
        }
    }

    public function testDownloadRangesAreBoundedAndMustMatchTheProviderResponse(): void
    {
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $requests = [];
        $client = new GoogleDriveClient($settings, static function (string $method, string $url, array $args) use (&$requests): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            $requests[] = $args;
            return ['code' => 206, 'headers' => ['content-range' => 'bytes 0-3/4'], 'body' => 'test'];
        });
        $result = $client->downloadFileRange('file-id', 0, 4);
        self::assertTrue($result['ok']);
        self::assertSame('test', $result['body']);
        self::assertSame(4, $result['next_offset']);
        self::assertSame('bytes=0-3', $requests[0]['headers']['Range']);
        self::assertLessThanOrEqual(12, $requests[0]['timeout']);
    }

    public function testDownloadRejectsIgnoredOrIncorrectRange(): void
    {
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $client = new GoogleDriveClient($settings, static function (string $method, string $url): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            return ['code' => 200, 'body' => 'test'];
        });
        self::assertFalse($client->downloadFileRange('file-id', 0, 4)['ok']);
    }

    public function testAvailabilityRequiresMetadataForTheRequestedFile(): void
    {
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $body = '';
        $client = new GoogleDriveClient($settings, static function (string $method, string $url) use (&$body): array {
            return ['code' => 200, 'body' => $url === 'https://oauth2.googleapis.com/token'
                ? '{"access_token":"token","expires_in":3600}' : $body];
        });
        foreach (['', '{}', '{"id":"other","size":0}', '{"id":"file","size":"1x"}', '{"id":"file","size":false}'] as $body) {
            self::assertFalse($client->fileAvailable('file')['ok']);
        }
        $body = '{"id":"file","size":"0","trashed":false}';
        self::assertTrue($client->fileAvailable('file')['ok']);
        $body = '{"id":"file","trashed":true}';
        self::assertSame('missing', $client->fileAvailable('file')['status']);
    }

    public function testSessionRejectsMalformedAndOverflowingRangeAcknowledgements(): void
    {
        $session = 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture';
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        $range = '';
        $client = new GoogleDriveClient($settings, static function () use (&$range): array {
            return ['code' => 308, 'headers' => $range === '' ? [] : ['range' => $range]];
        });
        self::assertSame(0, $client->probeUploadSession($session, 10)['offset']);
        foreach (['nonsense', 'bytes=0-1,4-5', 'bytes=0-18446744073709551615', 'bytes=0-10'] as $range) {
            self::assertFalse($client->probeUploadSession($session, 10)['ok']);
        }
    }

    public function testWholeFileUploadRejectsSkippedBytesAndPrematureCompletion(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-drive-skip-');
        self::assertIsString($path);
        $chunk = GoogleDriveClient::uploadChunkBytes();
        $size = $chunk + 10;
        file_put_contents($path, str_repeat('a', $size));
        $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']);
        try {
            foreach (['skip', 'early'] as $case) {
                $puts = 0;
                $client = new GoogleDriveClient($settings, static function (string $method, string $url) use ($case, $size, $chunk, &$puts): array {
                    if ($url === 'https://oauth2.googleapis.com/token') {
                        return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
                    }
                    if ($method === 'POST') {
                        return ['code' => 200, 'headers' => ['location' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture']];
                    }
                    if (++$puts === 1 && $case === 'skip') {
                        return ['code' => 308, 'headers' => ['range' => 'bytes=0-' . $chunk]];
                    }
                    return ['code' => 200, 'body' => json_encode(['id' => 'file-id', 'size' => $size])];
                });
                self::assertFalse($client->uploadFileResumable($path, 'backup.zip', 'parent')['ok']);
                self::assertSame(1, $puts);
            }
        } finally {
            unlink($path);
        }
    }
}
