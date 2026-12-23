<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\SetupRestorePointUpload;
use ShieldX\Storage\FileStorage;

final class SetupRestorePointLongChainTest extends TestCase
{
    /** @var string */
    private $root;
    /** @var FileStorage */
    private $storage;

    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
        $GLOBALS['shieldx_test_google_client_secret'] = 'client-secret';
        $this->root = sys_get_temp_dir() . '/shieldx-long-chain-' . bin2hex(random_bytes(6));
        $this->storage = new FileStorage($this->root . '/wp-content/uploads/.shield-x');
        $this->storage->ensure();
    }

    protected function tearDown(): void
    {
        $this->storage->remove();
        @rmdir($this->root . '/wp-content/uploads');
        @rmdir($this->root . '/wp-content');
        @rmdir($this->root);
        unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_transients'], $GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
    }

    public function testMissingAncestorsUsePersistentIterativeStackBeyondOneHundredAndRejectCycle(): void
    {
        [$worker, $catalog] = $this->workerAndCatalog(static function (): array { return ['code' => 500]; });
        $save = new \ReflectionMethod(SetupRestorePointUpload::class, 'saveState');
        $read = new \ReflectionMethod(SetupRestorePointUpload::class, 'readState');
        if (PHP_VERSION_ID < 80100) {
            $save->setAccessible(true);
            $read->setAccessible(true);
        }
        for ($i = 0; $i < 150; ++$i) {
            $id = $this->id($i);
            $next = $this->id($i + 1);
            $state = [
                'restore_id' => $id,
                'phase' => 'verify_base',
                'destination' => $catalog->driveDestination(),
                'status' => 'running',
                'remote_verify' => ['id' => $next, 'cursor' => [], 'queue' => [], 'done' => false, 'base' => '', 'visited' => [$id, $next]],
            ];
            self::assertTrue($save->invoke($worker, $id, $state));
        }
        for ($i = 0; $i < 5; ++$i) {
            $result = $worker->step($this->id(0));
            self::assertSame('running', $result['status'], json_encode($result));
            // Exercise a fresh instance exactly as separate PHP requests do.
            $worker = $this->worker(static function (): array { return ['code' => 500]; });
        }
        $root = $read->invoke($worker, $this->id(0));
        self::assertIsArray($root);
        self::assertGreaterThan(100, count($root['delegation_chain']));
        $last = (string) end($root['delegation_chain']);
        $lastState = $read->invoke($worker, $last);
        $lastState['remote_verify']['id'] = $this->id(0);
        self::assertTrue($save->invoke($worker, $last, $lastState));
        $result = $worker->step($this->id(0));
        self::assertSame('failed', $result['status']);
        self::assertTrue($result['local_invalid']);
        self::assertStringContainsString('cyclic', $result['message']);
    }

    public function testMoreThanOneHundredCatalogedAncestorsAreVerifiedWithoutDepthCutoff(): void
    {
        $requests = 0;
        $payload = 'signed-file';
        $http = static function (string $method, string $url, array $args) use (&$requests, $payload): array {
            if ($url === 'https://oauth2.googleapis.com/token') {
                return ['code' => 200, 'body' => '{"access_token":"token","expires_in":3600}'];
            }
            if ($method === 'GET' && preg_match('#/drive/v3/files/(file-[0-9]+)\?#', $url, $matches)) {
                ++$requests;
                return ['code' => 200, 'body' => json_encode(['id' => $matches[1], 'size' => strlen($payload), 'md5Checksum' => md5($payload), 'sha256Checksum' => hash('sha256', $payload)])];
            }
            return ['code' => 500];
        };
        [$worker, $catalog] = $this->workerAndCatalog($http);
        $entries = [];
        for ($i = 1; $i <= 110; ++$i) {
            $id = $this->id($i);
            $entries[$id] = [
                'restore_id' => $id,
                'snapshot_mode' => $i === 110 ? 'full' : 'incremental',
                'base_restore_id' => $i === 110 ? '' : $this->id($i + 1),
                'database_backup_id' => '',
                'files' => [['relative_path' => 'manifest.json', 'google_file_id' => 'file-' . $i, 'size' => strlen($payload), 'md5_checksum' => md5($payload), 'sha256' => hash('sha256', $payload)]],
            ];
        }
        $update = new \ReflectionMethod(BackupStorageManager::class, 'updateCatalogLocked');
        $verify = new \ReflectionMethod(SetupRestorePointUpload::class, 'verifyRemoteStep');
        if (PHP_VERSION_ID < 80100) {
            $update->setAccessible(true);
            $verify->setAccessible(true);
        }
        self::assertTrue($update->invoke($catalog, static function (array &$data) use ($entries): bool {
            $data['restore_points'] = $entries;
            return true;
        }));
        $state = ['remote_verify' => ['id' => $this->id(1), 'cursor' => [], 'queue' => [], 'done' => false, 'base' => '', 'visited' => [$this->id(0), $this->id(1)]]];
        for ($i = 0; $i < 1500; ++$i) {
            $result = $verify->invokeArgs($worker, [&$state]);
            if (($result['status'] ?? '') !== 'running') {
                break;
            }
        }
        self::assertSame('completed', $result['status'], json_encode($result));
        self::assertSame(110, $requests);
        self::assertCount(111, $state['remote_verify']['visited']);
    }

    private function id(int $number): string
    {
        return 'restore-20261121-120000-' . sprintf('%032x', $number);
    }

    /** @param callable $http */
    private function worker(callable $http): SetupRestorePointUpload
    {
        return $this->workerAndCatalog($http)[0];
    }

    /** @param callable $http @return array{0:SetupRestorePointUpload,1:BackupStorageManager} */
    private function workerAndCatalog(callable $http): array
    {
        $settings = new BackupStorageSettings(['mode' => 'both']);
        $googleSettings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'secret', 'root_folder_id' => 'root-id']);
        $client = new GoogleDriveClient($googleSettings, $http, 5, 1);
        $catalog = new BackupStorageManager($this->storage, $settings, $googleSettings, $client);
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root);
        return [new SetupRestorePointUpload($this->storage, $catalog, $client, $restore, $settings), $catalog];
    }
}
