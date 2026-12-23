<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Storage\FileStorage;

final class FileStorageTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        FileStorage::clearRuntimeCache();
        $this->baseDir = sys_get_temp_dir() . '/shieldx-test-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        FileStorage::clearRuntimeCache();
    }

    public function testExposedStorageMigratesActiveAndRotatedAuditLogsBeforeAppend(): void
    {
        $storage = new FileStorage($this->baseDir, true);
        $storage->ensure();
        $date = function_exists('wp_date') ? wp_date('Y-m-d') : gmdate('Y-m-d');
        $active = $storage->logDirectory() . '/' . $date . '.log';
        $rotated = $active . '.1';
        file_put_contents($active, "old active record\n");
        file_put_contents($rotated, "old rotated record\n");

        self::assertTrue($storage->protectLegacyAuditLogs());
        self::assertFileDoesNotExist($active);
        self::assertFileDoesNotExist($rotated);
        $resolved = $storage->logFile();
        $resolvedRotation = $storage->sensitiveFile($rotated);
        self::assertSame($date . '.log', FileStorage::logicalFilename($resolved));
        self::assertSame("old active record\n", file_get_contents($resolved));
        self::assertSame("old rotated record\n", file_get_contents($resolvedRotation));
        self::assertTrue($storage->protectLegacyAuditLogs());
        self::assertSame($resolved, $storage->logFile());
    }

    public function testExposedAuditWriterFailsClosedWhenLegacyFileCannotBeSecured(): void
    {
        $storage = new FileStorage($this->baseDir, true);
        $storage->ensure();
        $date = function_exists('wp_date') ? wp_date('Y-m-d') : gmdate('Y-m-d');
        $active = $storage->logDirectory() . '/' . $date . '.log';
        mkdir($active);
        try {
            self::assertSame('', $storage->logFile());
            self::assertSame(1, (int) get_option(FileStorage::AUDIT_LOG_PROTECTION_OPTION));
        } finally {
            rmdir($active);
        }
        self::assertTrue($storage->protectLegacyAuditLogs());
        self::assertFalse((bool) get_option(FileStorage::AUDIT_LOG_PROTECTION_OPTION));
    }

    public function testPrivateStorageBesideTheSitesOwnConfig(): void
    {
        $site = $this->baseDir . '/home/public_html';
        $home = dirname($site);
        $storage = $home . '/shield-x-storage';
        mkdir($site, 0700, true);
        touch($site . '/wp-settings.php');
        touch($home . '/wp-config.php');
        $candidate = new \ReflectionMethod(FileStorage::class, 'privateCandidate');
        if (PHP_VERSION_ID < 80100) {
            $candidate->setAccessible(true);
        }
        $server = $_SERVER;
        try {
            $_SERVER['DOCUMENT_ROOT'] = $site;
            self::assertTrue($candidate->invoke(null, $storage, $site));
            (new FileStorage($storage))->ensure();
            self::assertTrue($candidate->invoke(null, $storage, $site));
            foreach ([$site . '/wp-config.php', $home . '/wp-load.php', $home . '/index.php', $this->baseDir . '/wp-config.php'] as $otherMarker) {
                touch($otherMarker);
                self::assertFalse($candidate->invoke(null, $storage, $site), $otherMarker);
                unlink($otherMarker);
            }
            self::assertFalse($candidate->invoke(null, $site . '/shield-x-storage', $site));
        } finally {
            $_SERVER = $server;
        }
    }

    public function testEnsureCreatesExpectedDirectories(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        self::assertDirectoryExists($this->baseDir);
        self::assertTrue($storage->isWritable());
        self::assertFileExists($this->baseDir . '/.htaccess');
        self::assertFileExists($this->baseDir . '/web.config');
        self::assertFileExists($this->baseDir . '/index.php');
        self::assertFileExists($this->baseDir . '/.shield-x-storage.json');
        $marker = json_decode((string) file_get_contents($this->baseDir . '/.shield-x-storage.json'), true);
        self::assertIsArray($marker);
        self::assertSame(2, (int) ($marker['marker_version'] ?? 0));
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) ($marker['hmac'] ?? ''));
        self::assertTrue($storage->isManagedStorageRoot());
        self::assertStringContainsString('Require all denied', (string) file_get_contents($this->baseDir . '/.htaccess'));
        self::assertStringContainsString('Deny from all', (string) file_get_contents($this->baseDir . '/.htaccess'));
        self::assertStringContainsString('<authorization>', (string) file_get_contents($this->baseDir . '/web.config'));

        foreach ($storage->expectedDirectories() as $directory) {
            self::assertDirectoryExists($directory);
        }
    }

    public function testLogFileUsesSiteDateWithUtcFallback(): void
    {
        $storage = new FileStorage($this->baseDir);

        self::assertStringEndsWith('/logs/2026-06-19.log', str_replace('\\', '/', $storage->logFile(1781827200)));
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Storage/FileStorage.php');
        self::assertStringContainsString("function_exists('wp_date')", $source);
    }

    public function testExposedStorageMovesLegacyMarkerToTheDatabase(): void
    {
        (new FileStorage($this->baseDir))->ensure();
        $legacy = $this->baseDir . '/.shield-x-storage.json';
        self::assertFileExists($legacy);
        file_put_contents($this->baseDir . '/logs/history.txt', 'keep my history');
        FileStorage::clearRuntimeCache();

        $fallback = new FileStorage($this->baseDir, true);
        $fallback->ensure();
        self::assertFileDoesNotExist($legacy);
        self::assertTrue($fallback->isManagedStorageRoot());
        self::assertSame('keep my history', file_get_contents($this->baseDir . '/logs/history.txt'));
    }

    public function testFallbackNamesAreIndependentAndLegacyArchivesRemainReadable(): void
    {
        $storage = new FileStorage($this->baseDir, true);
        $storage->ensure();
        $legacy = $storage->baseDir() . '/db-backups/old.zip';
        file_put_contents($legacy, 'fixture');
        self::assertSame($legacy, $storage->sensitiveFile($legacy));
        $path = $storage->baseDir() . '/db-backups/new.zip';
        $archive = $storage->sensitiveFile($path, true);
        $sidecar = $storage->sensitiveFile($path . '.json', true);
        self::assertMatchesRegularExpression('/^[a-f0-9]{32}-new\.zip$/D', basename($archive));
        self::assertNotSame(substr(basename($archive), 0, 32), substr(basename($sidecar), 0, 32));
        file_put_contents($archive, 'new fixture');
        delete_option('shieldx_private_name_' . hash('sha256', $path));
        self::assertSame($archive, (new FileStorage($this->baseDir, true))->sensitiveFile($path));
    }

    public function testDetectsStorageInsideWordPressWebRoot(): void
    {
        $root = rtrim((string) ABSPATH, '/\\');

        self::assertTrue((new FileStorage($root . '/wp-content/uploads/.shield-x'))->isInsideWebRoot());
        self::assertFalse((new FileStorage($this->baseDir))->isInsideWebRoot());
    }

    public function testFallbackCatalogPartKeepsItsLogicalReferenceAndRejectsConflicts(): void
    {
        $storage = new FileStorage($this->baseDir, true);
        $storage->ensure();
        $manager = new \ShieldX\Maintenance\BackupStorageManager($storage);
        $id = 'restore-20261206-010203-' . str_repeat('a', 32);
        $rows = [['relative_path' => 'sample.txt', 'google_file_id' => 'fixture', 'size' => 1, 'sha256' => hash('sha256', 'x'), 'md5_checksum' => md5('x')]];
        $part = $manager->writeSetupUploadCatalogPart($id, 0, $rows);
        self::assertTrue($manager->verifySetupUploadCatalogPart($part));
        self::assertSame($part, $manager->writeSetupUploadCatalogPart($id, 0, $rows));
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->baseDir, \FilesystemIterator::SKIP_DOTS));
        $physical = [];
        foreach ($files as $file) {
            if ($file->getExtension() === 'jsonl') {
                $physical[] = $file->getFilename();
            }
        }
        self::assertCount(1, $physical);
        self::assertMatchesRegularExpression('/^[a-f0-9]{32}-files-00000000\.jsonl$/D', $physical[0]);
        $rows[0]['google_file_id'] = 'different';
        self::assertSame([], $manager->writeSetupUploadCatalogPart($id, 0, $rows));
    }

    public function testImportedSnapshotNamesSurviveDirectoryPublicationAndReExport(): void
    {
        $storage = new FileStorage($this->baseDir, true);
        $storage->ensure();
        $stage = $this->baseDir . '/restore-points/staging';
        $final = $this->baseDir . '/restore-points/published';
        $relative = 'files/' . str_repeat('a', 223) . ' [1].shieldx-snapshot';
        $physical = $storage->importedFile($stage . '/' . $relative, true);
        self::assertMatchesRegularExpression('/^[a-f0-9]{32}-data$/D', basename($physical));
        file_put_contents($physical, 'snapshot');
        self::assertTrue(rename($stage, $final));
        $found = $storage->importedFile($final . '/' . $relative);
        self::assertSame('snapshot', file_get_contents($found));
        self::assertSame($relative, FileStorage::importedRelativePath(substr($found, strlen($final) + 1)));
    }

    public function testEnsureCompletesHtaccessProtection(): void
    {
        mkdir($this->baseDir, 0777, true);
        file_put_contents($this->baseDir . '/.htaccess', "# Existing host directive\nOptions -Indexes\n");

        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $contents = (string) file_get_contents($this->baseDir . '/.htaccess');
        self::assertStringContainsString('Require all denied', $contents);
        self::assertStringContainsString('# Existing host directive', $contents);
        self::assertStringContainsString('Options -Indexes', $contents);
    }

    public function testRemoveRefusesUnmarkedDirectory(): void
    {
        mkdir($this->baseDir, 0777, true);
        file_put_contents($this->baseDir . '/keep.txt', 'important');

        (new FileStorage($this->baseDir))->remove();

        self::assertFileExists($this->baseDir . '/keep.txt');
        $this->removePath($this->baseDir);
    }

    public function testConfiguredStoragePathMustBeDedicatedShieldXDirectory(): void
    {
        $method = new \ReflectionMethod(FileStorage::class, 'safeConfiguredStoragePath');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame('', $method->invoke(null, sys_get_temp_dir()));
        self::assertSame('', $method->invoke(null, sys_get_temp_dir() . '/cache'));
        self::assertSame('', $method->invoke(null, sys_get_temp_dir() . '/safe/../shield-x-private'));
        self::assertSame('', $method->invoke(null, rtrim((string) WP_PLUGIN_DIR, '/\\') . '/shield-x-private'));
        self::assertSame(str_replace('\\', '/', sys_get_temp_dir()) . '/shield-x-private', $method->invoke(null, sys_get_temp_dir() . '/shield-x-private'));
    }

    public function testMissingStorageBelowServedRootOrAdjacentSiteIsRejected(): void
    {
        $method = new \ReflectionMethod(FileStorage::class, 'safeConfiguredStoragePath');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $savedRoot = $_SERVER['DOCUMENT_ROOT'] ?? null;
        mkdir($this->baseDir);
        mkdir($this->baseDir . '/public');
        mkdir($this->baseDir . '/neighbor');
        touch($this->baseDir . '/neighbor/wp-config.php');
        try {
            $_SERVER['DOCUMENT_ROOT'] = $this->baseDir . '/public';
            self::assertSame('', $method->invoke(null, $this->baseDir . '/public/new/shield-x-storage'));
            self::assertSame('', $method->invoke(null, $this->baseDir . '/neighbor/new/shield-x-storage'));
            self::assertSame($this->baseDir . '/private/shield-x-storage', $method->invoke(null, $this->baseDir . '/private/shield-x-storage'));
        } finally {
            if ($savedRoot === null) {
                unset($_SERVER['DOCUMENT_ROOT']);
            } else {
                $_SERVER['DOCUMENT_ROOT'] = $savedRoot;
            }
            unlink($this->baseDir . '/neighbor/wp-config.php');
            rmdir($this->baseDir . '/neighbor');
            rmdir($this->baseDir . '/public');
            rmdir($this->baseDir);
        }
    }

    public function testStorageUserDataDetectionIgnoresProtectionFiles(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $method = new \ReflectionMethod(FileStorage::class, 'storagePathHasUserData');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertFalse($method->invoke(null, $this->baseDir));

        file_put_contents($this->baseDir . '/logs/2026-06-30.log', 'event');

        self::assertTrue($method->invoke(null, $this->baseDir));
    }

    public function testMarkerCreatedAtSurvivesEnsure(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $marker = $this->baseDir . '/.shield-x-storage.json';
        $original = json_decode((string) file_get_contents($marker), true);
        self::assertIsArray($original);
        $originalCreated = (string) ($original['created_at'] ?? '');

        unlink($this->baseDir . '/.htaccess');
        sleep(1);
        FileStorage::clearRuntimeCache();
        $storage->ensure();
        $updated = json_decode((string) file_get_contents($marker), true);

        self::assertIsArray($updated);
        self::assertSame($originalCreated, (string) ($updated['created_at'] ?? ''));
        self::assertNotSame('', (string) ($updated['updated_at'] ?? ''));
    }

    public function testTamperedMarkerDoesNotAuthorizeStorageRemoval(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($this->baseDir . '/keep.txt', 'important');
        $markerPath = $this->baseDir . '/.shield-x-storage.json';
        $marker = json_decode((string) file_get_contents($markerPath), true);
        self::assertIsArray($marker);
        $marker['base_dir'] = $this->baseDir . '-other';
        file_put_contents($markerPath, (string) json_encode($marker));

        self::assertFalse($storage->isManagedStorageRoot());
        $storage->remove();

        self::assertFileExists($this->baseDir . '/keep.txt');
        $this->removePath($this->baseDir);
    }

    public function testUnsignedMarkerIsReplacedAndCannotAuthorizeRemovalFirst(): void
    {
        mkdir($this->baseDir, 0777, true);
        $createdAt = '2026-07-01T00:00:00+00:00';
        file_put_contents($this->baseDir . '/.shield-x-storage.json', (string) json_encode([
            'product' => 'SHIELD-X',
            'purpose' => 'private-plugin-storage',
            'base_dir' => str_replace('\\', '/', $this->baseDir),
            'created_at' => $createdAt,
            'updated_at' => $createdAt,
        ]));

        $storage = new FileStorage($this->baseDir);
        self::assertFalse($storage->isManagedStorageRoot());

        $storage->ensure();
        $replacement = json_decode((string) file_get_contents($this->baseDir . '/.shield-x-storage.json'), true);

        self::assertIsArray($replacement);
        self::assertNotSame($createdAt, (string) ($replacement['created_at'] ?? ''));
        self::assertSame(2, (int) ($replacement['marker_version'] ?? 0));
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) ($replacement['hmac'] ?? ''));
        self::assertTrue($storage->isManagedStorageRoot());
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
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item !== '.' && $item !== '..') {
                $this->removePath($path . DIRECTORY_SEPARATOR . $item);
            }
        }

        rmdir($path);
    }
}
