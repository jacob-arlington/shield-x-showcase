<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;

final class ExperimentalTargetedDriveListingTest extends TestCase
{
    private const RESTORE_ID = 'target-20261201-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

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

    /** @runInSeparateProcess */
    public function testDisabledFeatureMakesNoRequest(): void
    {
        $called = false;
        $client = $this->client(static function () use (&$called): array { $called = true; return []; });
        self::assertFalse($client->listExperimentalTargetedManifests('folder', self::RESTORE_ID)['ok']);
        self::assertFalse($called);
    }

    /** @runInSeparateProcess */
    public function testFolderScopedListingAndPagination(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
        $seen = '';
        $client = $this->client(static function (string $method, string $url) use (&$seen): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            $seen = $url;
            return ['code' => 200, 'body' => json_encode(['files' => [['id' => 'file-1', 'name' => 't-example', 'size' => '42']], 'nextPageToken' => 'next+/='])];
        });
        $result = $client->listExperimentalTargetedManifests('folder-1', self::RESTORE_ID, 'previous+/=');
        self::assertTrue($result['ok']);
        self::assertSame('next+/=', $result['next_page_token']);
        parse_str((string) parse_url($seen, PHP_URL_QUERY), $query);
        self::assertStringContainsString("'folder-1' in parents", $query['q']);
        self::assertStringContainsString('t-' . self::RESTORE_ID . '-', $query['q']);
        self::assertSame('previous+/=', $query['pageToken']);
        self::assertFalse($client->listExperimentalTargetedManifests("folder' or trashed = false", self::RESTORE_ID)['ok']);
    }

    /** @runInSeparateProcess */
    public function testIncompleteOrMalformedListingFailsClosed(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
        $client = $this->client(static function (string $method, string $url): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            return ['code' => 200, 'body' => '{"files":[],"incompleteSearch":true}'];
        });
        self::assertFalse($client->listExperimentalTargetedManifests('folder', self::RESTORE_ID)['ok']);
    }

    private function client(callable $http): GoogleDriveClient
    {
        return new GoogleDriveClient(new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'refresh-token']), $http);
    }
}
