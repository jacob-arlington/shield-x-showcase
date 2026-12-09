<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Storage\FileStorage;

final class SetupUploadCatalogTest extends TestCase
{
    /** @var string */
    private $root;

    /** @var FileStorage */
    private $storage;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shieldx-upload-catalog-' . bin2hex(random_bytes(6));
        $this->storage = new FileStorage($this->root . '/wp-content/uploads/.shield-x');
        $this->storage->ensure();
        file_put_contents($this->root . '/example.php', '<?php // snapshot');
    }

    protected function tearDown(): void
    {
        $this->storage->remove();
        @unlink($this->root . '/example.php');
        @rmdir($this->root . '/wp-content/uploads');
        @rmdir($this->root . '/wp-content');
        @rmdir($this->root);
    }

    public function testCatalogPartIsIdempotentAndDetectsTampering(): void
    {
        $manager = new BackupStorageManager($this->storage);
        $id = 'restore-20261121-120000-0123456789abcdef0123456789abcdef';
        $records = [$this->record('manifest.json')];
        $part = $manager->writeSetupUploadCatalogPart($id, 0, $records);
        self::assertNotEmpty($part);
        self::assertTrue($manager->verifySetupUploadCatalogPart($part));
        self::assertSame($part, $manager->writeSetupUploadCatalogPart($id, 0, $records));
        $changed = $records;
        $changed[0]['google_file_id'] = 'different';
        self::assertSame([], $manager->writeSetupUploadCatalogPart($id, 0, $changed));
        $path = $this->storage->baseDir() . '/remote-storage/catalog-v2/' . $part['path'];
        if (!is_file($path)) {
            $matches = glob($this->storage->baseDir() . '/remote-storage/*/' . $part['path']);
            $path = is_array($matches) && $matches ? $matches[0] : '';
        }
        self::assertNotSame('', $path);
        file_put_contents($path, 'corrupt');
        self::assertFalse($manager->verifySetupUploadCatalogPart($part));
    }

    public function testCatalogPartCannotFollowSymlinkOutsidePrivateStorage(): void
    {
        if (!function_exists('symlink')) {
            self::markTestSkipped('Symlinks are unavailable.');
        }
        $manager = new BackupStorageManager($this->storage);
        $id = 'restore-20261121-120000-0123456789abcdef0123456789abcdef';
        $parent = $this->storage->baseDir() . '/remote-storage/google-drive-catalog/restore_points';
        mkdir($parent, 0700, true);
        if (!@symlink($this->root, $parent . '/' . $id)) {
            self::markTestSkipped('The test environment cannot create symlinks.');
        }
        self::assertSame([], $manager->writeSetupUploadCatalogPart($id, 0, [$this->record('manifest.json')]));
        self::assertFileDoesNotExist($this->root . '/files-00000000.jsonl');
    }

    public function testCatalogCommitRequiresSignedCompletedRestoreAndIsIdempotent(): void
    {
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root, new RestorePointSettings(['include_database' => false]));
        $state = $restore->startProgressiveCreate('setup_mode_normal', [$this->root . '/example.php'], 7, false);
        while (($state['status'] ?? '') === 'running') {
            $state = $restore->runProgressiveCreateBatch((string) $state['restore_id'], 10, 2);
        }
        self::assertSame('completed', $state['status']);
        $id = (string) $state['restore_id'];
        $manager = new BackupStorageManager($this->storage);
        $part = $manager->writeSetupUploadCatalogPart($id, 0, [$this->record('manifest.json')]);
        self::assertTrue($manager->verifySetupUploadCatalogPart($part));
        self::assertFalse($manager->commitSetupRestorePointUpload($id, 'folder-id', [$part], 2, [])['ok']);
        self::assertTrue($manager->commitSetupRestorePointUpload($id, 'folder-id', [$part], 1, [])['ok']);
        self::assertTrue($manager->commitSetupRestorePointUpload($id, 'folder-id', [$part], 1, [])['ok']);
        self::assertFalse($manager->commitSetupRestorePointUpload($id, 'other-folder', [$part], 1, [])['ok']);
        self::assertSame(1, $manager->summary()['remote_counts']['restore_points']);

        $cursor = [];
        $objects = [];
        do {
            $page = $manager->nextSetupUploadAncestorObject($id, $cursor);
            self::assertTrue($page['ok']);
            self::assertTrue($page['found']);
            $objects = array_merge($objects, $page['objects']);
            $cursor = $page['cursor'];
        } while (!$page['done']);
        self::assertSame('', $page['base_restore_id']);
        self::assertSame('google-id', $objects[0]['id']);
        $missing = $manager->nextSetupUploadAncestorObject('restore-20261121-120001-0123456789abcdef0123456789abcdef');
        self::assertTrue($missing['ok']);
        self::assertFalse($missing['found']);
    }

    public function testCatalogCommitFailsClosedIfCatalogLockCannotBeOpened(): void
    {
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root, new RestorePointSettings(['include_database' => false]));
        $state = $restore->startProgressiveCreate('setup_mode_normal', [$this->root . '/example.php'], 7, false);
        while (($state['status'] ?? '') === 'running') {
            $state = $restore->runProgressiveCreateBatch((string) $state['restore_id'], 10, 2);
        }
        $id = (string) $state['restore_id'];
        $manager = new BackupStorageManager($this->storage);
        $part = $manager->writeSetupUploadCatalogPart($id, 0, [$this->record('manifest.json')]);
        $lock = $this->storage->baseDir() . '/remote-storage/google-drive-catalog.json.lock';
        mkdir($lock);
        self::assertFalse($manager->commitSetupRestorePointUpload($id, 'folder-id', [$part], 1, [])['ok']);
        self::assertFileExists((string) $state['path'] . '/manifest.json');
    }

    public function testRequiredFilesComeFromTheSignedRestoreManifest(): void
    {
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root, new RestorePointSettings(['include_database' => false]));
        $state = $restore->startProgressiveCreate('setup_mode_normal', [$this->root . '/example.php'], 7, false);
        while (($state['status'] ?? '') === 'running') {
            $state = $restore->runProgressiveCreateBatch((string) $state['restore_id'], 10, 2);
        }
        $cursor = [];
        $entries = [];
        do {
            $result = $restore->nextSetupUploadRequiredFile((string) $state['restore_id'], $cursor);
            self::assertTrue($result['ok']);
            $entries = array_merge($entries, $result['entries']);
            $cursor = $result['cursor'];
        } while (!$result['done']);
        self::assertSame('manifest.json', $entries[0]['relative_path']);
        self::assertCount(2, $entries);
        self::assertSame('files/example.php.shieldx-snapshot', $entries[1]['relative_path']);
        self::assertSame(hash_file('sha256', $this->root . '/example.php'), $entries[1]['sha256']);

        $manifestPath = (string) $state['path'] . '/manifest.json';
        file_put_contents($manifestPath, str_replace('example.php', 'tampered.php', (string) file_get_contents($manifestPath)));
        self::assertFalse($restore->nextSetupUploadRequiredFile((string) $state['restore_id'])['ok']);
    }

    public function testRequiredFileEnumerationRejectsATamperedManifestPart(): void
    {
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root, new RestorePointSettings(['include_database' => false]));
        $state = $restore->startProgressiveCreate('setup_mode_normal', [$this->root . '/example.php'], 7, false);
        while (($state['status'] ?? '') === 'running') {
            $state = $restore->runProgressiveCreateBatch((string) $state['restore_id'], 10, 2);
        }
        $id = (string) $state['restore_id'];
        $directory = (string) $state['path'];
        $manifest = json_decode((string) file_get_contents($directory . '/manifest.json'), true);
        $partContents = wp_json_encode($manifest['files'][0], JSON_UNESCAPED_SLASHES) . "\n";
        @mkdir($directory . '/parts');
        $path = $directory . '/parts/files-00000001.jsonl';
        file_put_contents($path, $partContents);
        $manifest['files'] = [];
        $manifest['files_parts'] = [['path' => 'parts/files-00000001.jsonl', 'items' => 1, 'bytes' => strlen($partContents), 'sha256' => hash('sha256', $partContents)]];
        $writer = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $writer->setAccessible(true);
        }
        self::assertTrue($writer->invoke($restore, $id, $manifest));
        $first = $restore->nextSetupUploadRequiredFile($id);
        $second = $restore->nextSetupUploadRequiredFile($id, $first['cursor']);
        $third = $restore->nextSetupUploadRequiredFile($id, $second['cursor']);
        self::assertSame('parts/files-00000001.jsonl', $third['entries'][0]['relative_path']);
        file_put_contents($path, str_repeat('x', strlen($partContents)));
        self::assertFalse($restore->nextSetupUploadRequiredFile($id, $third['cursor'])['ok']);
    }

    public function testSignedLegacyFullManifestCanBeCatalogedAndEnumerated(): void
    {
        $restore = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage), $this->root, new RestorePointSettings(['include_database' => false]));
        $state = $restore->startProgressiveCreate('setup_mode_normal', [$this->root . '/example.php'], 7, false);
        while (($state['status'] ?? '') === 'running') {
            $state = $restore->runProgressiveCreateBatch((string) $state['restore_id'], 10, 2);
        }
        $id = (string) $state['restore_id'];
        $manifest = json_decode((string) file_get_contents((string) $state['path'] . '/manifest.json'), true);
        $manifest['format'] = 'shieldx-restore-point-v1';
        unset($manifest['snapshot_mode']);
        $writer = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $writer->setAccessible(true);
        }
        self::assertTrue($writer->invoke($restore, $id, $manifest));
        self::assertTrue($restore->nextSetupUploadRequiredFile($id)['ok']);
        $manager = new BackupStorageManager($this->storage);
        $part = $manager->writeSetupUploadCatalogPart($id, 0, [$this->record('manifest.json')]);
        self::assertTrue($manager->commitSetupRestorePointUpload($id, 'folder-id', [$part], 1, [])['ok']);
        $page = $manager->nextSetupUploadAncestorObject($id);
        self::assertTrue($page['ok']);
        self::assertTrue($page['found']);
        self::assertSame('', $page['base_restore_id']);
    }

    /** @return array<string,mixed> */
    private function record(string $path): array
    {
        return ['relative_path' => $path, 'google_file_id' => 'google-id', 'size' => 10, 'sha256' => hash('sha256', 'content'), 'md5_checksum' => md5('content')];
    }
}
