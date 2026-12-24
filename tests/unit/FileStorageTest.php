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

    /** @return array<string,mixed> One request of a site with home / and WordPress in /wp. */
    private function ownFolderRequest(string $context, string $action = 'show', string $argument = ''): array
    {
        if (!is_dir($this->baseDir . '/html')) {
            foreach (['wp-admin/includes', 'wp-includes', 'wp-content/uploads'] as $folder) {
                mkdir($this->baseDir . '/html/wp/' . $folder, 0755, true);
            }
            foreach (['index.php', 'wp/index.php', 'wp/wp-load.php', 'wp/wp-config.php', 'wp/wp-settings.php'] as $file) {
                touch($this->baseDir . '/html/' . $file);
            }
            (new FileStorage($this->baseDir))->ensure();
            // The test folder is removed as storage, but WordPress refuses private storage below an index file.
            unlink($this->baseDir . '/index.php');
        }
        exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, __DIR__ . '/../fixtures/own-folder-site.php', realpath($this->baseDir), $context, $action, $argument])) . ' 2>&1', $output, $code);
        self::assertSame(0, $code, implode("\n", $output));

        return json_decode((string) end($output), true) ?? ['error' => implode("\n", $output)];
    }

    /** Leave the storage in uploads, as versions up to 2.7.13 did after the first visit. */
    private function affectedSite(string $file): string
    {
        $this->ownFolderRequest('front', 'protected', 'x');
        $options = ['home' => 'http://example.test', 'siteurl' => 'http://example.test/wp', FileStorage::FALLBACK_ID_OPTION => str_repeat('a', 32)];
        file_put_contents($this->baseDir . '/options.json', json_encode($options));
        $base = str_replace('\\', '/', (string) realpath($this->baseDir));
        $uploads = $base . '/html/wp/wp-content/uploads/.shield-x-' . str_repeat('a', 32);
        $this->ownFolderRequest('front', 'seed', $uploads . '#1#' . $file);

        return $uploads;
    }

    public function testIssue1349EveryRequestTypeUsesTheSamePrivateFolder(): void
    {
        $seen = [];
        foreach (['admin', 'front', 'cron', 'cli', 'admin'] as $context) {
            $seen[] = $this->ownFolderRequest($context);
        }
        $base = str_replace('\\', '/', (string) realpath($this->baseDir));
        self::assertSame($base . '/shield-x-storage', str_replace('\\', '/', $seen[0]['storage']));
        self::assertSame([$seen[0]], array_values(array_unique($seen, SORT_REGULAR)));
        self::assertFalse($seen[1]['exposed']);
        self::assertSame($base . '/html', $seen[1]['root']);
        self::assertSame(['.', '..'], scandir($base . '/html/wp/wp-content/uploads'));
    }

    public function testIssue1349StorageInUploadsWithRecordsStaysInUseInEveryRequestType(): void
    {
        foreach (['db-backups/db-one.zip', 'restore-points/job.json', 'quarantine/one.data', 'jobs/one.json', 'unknown.key'] as $file) {
            $uploads = $this->affectedSite($file);
            foreach (['cron', 'cli', 'admin', 'front', 'cli'] as $context) {
                $result = $this->ownFolderRequest($context, 'read', $file);
                self::assertSame($uploads, str_replace('\\', '/', $result['storage']), $context . ' ' . $file);
                self::assertSame('data', $result['content'], $context);
                self::assertTrue($result['exposed'], $context);
                self::assertStringContainsString($uploads, str_replace('\\', '/', $result['warning']));
                self::assertStringContainsString("define('SHIELDX_STORAGE_DIR'", $result['warning']);
            }
            self::assertDirectoryDoesNotExist($this->baseDir . '/shield-x-storage');
            (new FileStorage($uploads, true))->remove();
            exec('rm -rf ' . escapeshellarg($uploads));
        }
    }

    public function testIssue1349UploadsFolderWithoutRecordsIsNoLongerUsedAndIsNotDeleted(): void
    {
        $uploads = $this->affectedSite('logs/2026-01-01.log');
        foreach (['front', 'cli', 'cron', 'admin'] as $context) {
            $result = $this->ownFolderRequest($context);
            self::assertStringEndsWith('/shield-x-storage', str_replace('\\', '/', $result['storage']), $context);
            self::assertStringNotContainsString('/html/', str_replace('\\', '/', $result['storage']), $context);
            self::assertFalse($result['exposed'], $context);
            self::assertSame('', $result['warning'], $context);
        }
        self::assertCount(1, glob($uploads . '/logs/*2026-01-01.log'));
    }

    public function testIssue1349APrivateFolderWithRecordsWinsAndTheOtherFolderIsReported(): void
    {
        $uploads = $this->affectedSite('db-backups/db-old.zip');
        $private = str_replace('\\', '/', (string) realpath($this->baseDir)) . '/shield-x-storage';
        $this->ownFolderRequest('admin', 'seed', $private . '#0#db-backups/db-new.zip');
        foreach (['cli', 'front', 'cron', 'admin', 'cli'] as $context) {
            $result = $this->ownFolderRequest($context, 'read', 'db-backups/db-new.zip');
            self::assertSame($private, str_replace('\\', '/', $result['storage']), $context);
            self::assertSame('data', $result['content'], $context);
            self::assertStringContainsString($uploads, str_replace('\\', '/', $result['warning']), $context);
            self::assertStringContainsString('Nothing was deleted', $result['warning'], $context);
        }
        self::assertCount(1, glob($uploads . '/db-backups/*db-old.zip'));
        // Removing the last backup must not bring the other folder back.
        unlink($private . '/db-backups/db-new.zip');
        self::assertSame($private, str_replace('\\', '/', $this->ownFolderRequest('cron')['storage']));
    }

    public function testIssue1349LogsAloneDoNotHideRecordsInUploads(): void
    {
        $uploads = $this->affectedSite('db-backups/db-old.zip');
        $private = str_replace('\\', '/', (string) realpath($this->baseDir)) . '/shield-x-storage';
        $this->ownFolderRequest('admin', 'seed', $private . '#0#logs/2026-01-01.log');
        foreach (['cli', 'front', 'cron', 'admin', 'cli'] as $context) {
            self::assertSame($uploads, str_replace('\\', '/', $this->ownFolderRequest($context)['storage']), $context);
        }
    }

    public function testIssue1349PrivateStorageBesideWordPressIsKeptWhenAnotherFolderIsServed(): void
    {
        $this->ownFolderRequest('front', 'protected', 'x');
        mkdir($this->baseDir . '/served');
        unlink($this->baseDir . '/html/index.php');
        $beside = str_replace('\\', '/', (string) realpath($this->baseDir)) . '/html/shield-x-storage';
        $this->ownFolderRequest('cron', 'seed', $beside . '#0#db-backups/db-one.zip');
        foreach (['cli', 'front', 'cron', 'admin', 'cli'] as $context) {
            $result = $this->ownFolderRequest($context, 'read', 'db-backups/db-one.zip');
            self::assertSame($beside, str_replace('\\', '/', $result['storage']), $context);
            self::assertSame('data', $result['content'], $context);
            self::assertFalse($result['exposed'], $context);
            self::assertSame('', $result['warning'], $context);
        }
        self::assertFileExists($beside . '/.shield-x-storage.json');
        self::assertDirectoryDoesNotExist($this->baseDir . '/shield-x-storage');
    }

    public function testIssue1349NewStorageStartsBesideWordPressWhenTheFolderAboveIsLocked(): void
    {
        $this->ownFolderRequest('front', 'protected', 'x');
        $site = str_replace('\\', '/', (string) realpath($this->baseDir)) . '/html';
        unlink($site . '/index.php');
        mkdir($site . '/public');
        touch($site . '/public/index.php');
        symlink('../wp', $site . '/public/wp');
        symlink($site . '/public', $this->baseDir . '/served');
        chmod($this->baseDir, 0555);
        clearstatcache();
        if (is_writable($this->baseDir)) {
            chmod($this->baseDir, 0755);
            unlink($this->baseDir . '/served');
            self::markTestSkipped('This account ignores folder permissions.');
        }
        try {
            // A command line does not know which folder is served, so it must not start storage inside the site.
            self::assertTrue($this->ownFolderRequest('cli')['exposed']);
            self::assertDirectoryDoesNotExist($site . '/shield-x-storage');
            foreach (['front', 'admin', 'cli', 'cron', 'front'] as $context) {
                $result = $this->ownFolderRequest($context, 'write', 'db-backups/one.zip');
                self::assertSame($site . '/shield-x-storage', str_replace('\\', '/', $result['storage']), $context);
                self::assertFalse($result['exposed'], $context);
                self::assertSame('', $result['warning'], $context);
                self::assertFileExists($site . '/shield-x-storage/.shield-x-storage.json', $context);
                self::assertFileExists($site . '/shield-x-storage/.htaccess', $context);
            }

            // When the web server serves the whole site folder, nothing private may start there.
            exec('rm -rf ' . escapeshellarg($site . '/shield-x-storage'));
            chmod($this->baseDir, 0755);
            unlink($this->baseDir . '/served');
            chmod($this->baseDir, 0555);
            self::assertTrue($this->ownFolderRequest('front')['exposed']);
            self::assertDirectoryDoesNotExist($site . '/shield-x-storage');
        } finally {
            chmod($this->baseDir, 0755);
            @unlink($this->baseDir . '/served');
        }
    }

    public function testIssue1349TheCommandLineFollowsAWebRequestThatRefusesTheOuterFolder(): void
    {
        // The web server serves the parent folder, so the usual private folder is public. A command line cannot know that.
        $this->ownFolderRequest('front', 'protected', 'x');
        symlink($this->baseDir, $this->baseDir . '/served');
        $web = $this->ownFolderRequest('front');
        self::assertTrue($web['exposed']);
        self::assertSame($web, $this->ownFolderRequest('cli'));
        self::assertDirectoryDoesNotExist($this->baseDir . '/shield-x-storage');
        // An earlier command-line task may already have left records there.
        $this->ownFolderRequest('front', 'seed', $web['storage'] . '#1#db-backups/db-one.zip');
        $this->ownFolderRequest('cli', 'seed', realpath($this->baseDir) . '/shield-x-storage#0#db-backups/db-two.zip');
        foreach (['front', 'cli', 'cron'] as $context) {
            self::assertSame($web['storage'], $this->ownFolderRequest($context)['storage'], $context);
        }
        unlink($this->baseDir . '/served');
    }

    private const REQUEST_TYPES = ['front', 'admin', 'cron', 'cli', 'wp-cli'];

    /**
     * One site for each row: the folders, what 2.7.13 used and what is used now. One word stands for every
     * request type. Five words follow the order of REQUEST_TYPES, each as the first request of the site.
     * The 2.7.13 columns come from running this fixture with the 2.7.13 files.
     *
     * @return array<string,array<string,mixed>>
     */
    private static function storageLayouts(): array
    {
        return [
            'ordinary, new' => ['folders' => 'ordinary',
                '2.7.13' => 'above', 'now' => 'above'],
            'ordinary, new, nobody can write above the site' => ['folders' => 'ordinary', 'locked' => 'all',
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'ordinary, only logs in uploads' => ['folders' => 'ordinary', 'records' => ['uploads' => 'logs/a.log'],
                '2.7.13' => 'uploads', 'now' => 'above above above uploads uploads', 'reason' => 'Logs alone do not keep the storage in a folder that visitors may open. Only a web request moves it.'],
            'ordinary, only logs in uploads, web requests cannot write above the site' => ['folders' => 'ordinary', 'locked' => 'web', 'records' => ['uploads' => 'logs/a.log'],
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'ordinary, backups in uploads' => ['folders' => 'ordinary', 'records' => ['uploads' => 'db-backups/a.zip'],
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'ordinary, backups in both' => ['folders' => 'ordinary', 'records' => ['uploads' => 'db-backups/a.zip', 'above' => 'db-backups/b.zip'],
                '2.7.13' => 'above', 'now' => 'above'],
            'ordinary, configured' => ['folders' => 'ordinary', 'configured' => 'private/shield-x-own',
                '2.7.13' => 'configured', 'now' => 'configured'],
            'ordinary, configured, backups in both' => ['folders' => 'ordinary', 'configured' => 'private/shield-x-own', 'records' => ['uploads' => 'db-backups/a.zip', 'above' => 'db-backups/b.zip'],
                '2.7.13' => 'configured', 'now' => 'configured'],
            'ordinary, configured in the served folder' => ['folders' => 'ordinary', 'configured' => 'html/shield-x-own', 'refused' => true,
                '2.7.13' => 'above', 'now' => 'above'],
            'own folder, new' => ['folders' => 'own',
                '2.7.13' => 'uploads above uploads uploads uploads', 'now' => 'above', 'reason' => '2.7.13 used one folder for administrators and another for all other requests.'],
            'own folder, new, nobody can write above the site' => ['folders' => 'own', 'locked' => 'all',
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'own folder, only logs in uploads' => ['folders' => 'own', 'records' => ['uploads' => 'logs/a.log'],
                '2.7.13' => 'uploads', 'now' => 'above above above uploads uploads', 'reason' => 'Logs alone do not keep the storage in a folder that visitors may open. Only a web request moves it.'],
            'own folder, backups in uploads' => ['folders' => 'own', 'records' => ['uploads' => 'db-backups/a.zip'],
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'own folder, backups in both' => ['folders' => 'own', 'records' => ['uploads' => 'db-backups/a.zip', 'above' => 'db-backups/b.zip'],
                '2.7.13' => 'uploads above uploads uploads uploads', 'now' => 'above', 'reason' => '2.7.13 used one folder for administrators and another for all other requests.'],
            'own folder, configured' => ['folders' => 'own', 'configured' => 'private/shield-x-own',
                '2.7.13' => 'configured', 'now' => 'configured'],
            'own folder, configured in the served folder' => ['folders' => 'own', 'configured' => 'html/shield-x-own', 'refused' => true,
                '2.7.13' => 'uploads above uploads uploads uploads', 'now' => 'above', 'reason' => '2.7.13 used one folder for administrators and another for all other requests.'],
            'linked wp, new' => ['folders' => 'linked wp',
                '2.7.13' => 'beside', 'now' => 'above', 'reason' => 'The folder above the site is outside every website folder.'],
            'linked wp, new, nobody can write above the site' => ['folders' => 'linked wp', 'locked' => 'all',
                '2.7.13' => 'beside', 'now' => 'beside beside beside uploads uploads', 'reason' => 'A command-line task cannot know that this folder is private, so it does not start storage there.'],
            'linked wp, only logs in uploads' => ['folders' => 'linked wp', 'records' => ['uploads' => 'logs/a.log'],
                '2.7.13' => 'uploads', 'now' => 'above above above uploads uploads', 'reason' => 'Logs alone do not keep the storage in a folder that visitors may open. Only a web request moves it.'],
            'linked wp, backups in uploads' => ['folders' => 'linked wp', 'records' => ['uploads' => 'db-backups/a.zip'],
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'linked wp, backups beside WordPress' => ['folders' => 'linked wp', 'records' => ['beside' => 'db-backups/a.zip'],
                '2.7.13' => 'beside', 'now' => 'beside'],
            'linked wp, only logs beside WordPress' => ['folders' => 'linked wp', 'records' => ['beside' => 'logs/a.log'],
                '2.7.13' => 'beside', 'now' => 'beside'],
            'linked wp, backups in uploads and beside WordPress' => ['folders' => 'linked wp', 'records' => ['uploads' => 'db-backups/a.zip', 'beside' => 'db-backups/b.zip'],
                '2.7.13' => 'beside', 'now' => 'beside'],
            'linked wp, configured' => ['folders' => 'linked wp', 'configured' => 'html/private-shield-x',
                '2.7.13' => 'configured', 'now' => 'configured'],
            'linked wp, configured, backups beside WordPress' => ['folders' => 'linked wp', 'configured' => 'html/private-shield-x', 'records' => ['beside' => 'db-backups/a.zip'],
                '2.7.13' => 'configured', 'now' => 'configured'],
            'linked wp, configured, nobody can write above the site' => ['folders' => 'linked wp', 'locked' => 'all', 'configured' => 'html/private-shield-x',
                '2.7.13' => 'configured', 'now' => 'configured'],
            'linked wp, configured in the served folder' => ['folders' => 'linked wp', 'configured' => 'html/public/shield-x-own', 'refused' => true,
                '2.7.13' => 'beside', 'now' => 'above', 'reason' => 'The folder above the site is outside every website folder.'],
            'linked wp, configured in the WordPress folder' => ['folders' => 'linked wp', 'configured' => 'html/wp/shield-x-own', 'refused' => true,
                '2.7.13' => 'beside', 'now' => 'above', 'reason' => 'The folder above the site is outside every website folder.'],
            'linked site, new' => ['folders' => 'linked site',
                '2.7.13' => 'uploads above uploads uploads uploads', 'now' => 'above', 'reason' => '2.7.13 used one folder for administrators and another for all other requests.'],
            'linked site, only logs in uploads' => ['folders' => 'linked site', 'records' => ['uploads' => 'logs/a.log'],
                '2.7.13' => 'uploads', 'now' => 'above above above uploads uploads', 'reason' => 'Logs alone do not keep the storage in a folder that visitors may open. Only a web request moves it.'],
            'linked site, backups in uploads' => ['folders' => 'linked site', 'records' => ['uploads' => 'db-backups/a.zip'],
                '2.7.13' => 'uploads', 'now' => 'uploads'],
            'linked site, backups in both' => ['folders' => 'linked site', 'records' => ['uploads' => 'db-backups/a.zip', 'above' => 'db-backups/b.zip'],
                '2.7.13' => 'uploads above uploads uploads uploads', 'now' => 'above', 'reason' => '2.7.13 used one folder for administrators and another for all other requests.'],
            'linked site, configured' => ['folders' => 'linked site', 'configured' => 'private/shield-x-own',
                '2.7.13' => 'configured', 'now' => 'configured'],
            'linked site, configured in the served folder' => ['folders' => 'linked site', 'configured' => 'html/shield-x-own', 'refused' => true,
                '2.7.13' => 'uploads above uploads uploads uploads', 'now' => 'above', 'reason' => '2.7.13 used one folder for administrators and another for all other requests.'],
        ];
    }

    /** @param array<string,mixed> $site */
    private function createLayout(array $site): void
    {
        $this->removeLayout();
        $this->ownFolderRequest('front', 'protected', 'x');
        $base = str_replace('\\', '/', (string) realpath($this->baseDir));
        $html = $base . '/html';
        $uploads = $html . '/wp/wp-content/uploads';
        $address = 'http://example.test';
        if ($site['folders'] === 'ordinary') {
            exec('mv ' . escapeshellarg($html . '/wp') . ' ' . escapeshellarg($base . '/moved') . ' && rm -rf ' . escapeshellarg($html) . ' && mv ' . escapeshellarg($base . '/moved') . ' ' . escapeshellarg($html));
            file_put_contents($base . '/core-folder', '');
            file_put_contents($base . '/content-folder', 'wp-content');
            $uploads = $html . '/wp-content/uploads';
        } elseif ($site['folders'] === 'linked wp') {
            unlink($html . '/index.php');
            mkdir($html . '/public');
            touch($html . '/public/index.php');
            symlink('../wp', $html . '/public/wp');
            symlink($html . '/public', $base . '/served');
        } elseif ($site['folders'] === 'linked site') {
            symlink('html', $base . '/current');
            symlink($base . '/current', $base . '/served');
        }
        file_put_contents($base . '/options.json', json_encode([
            'home' => $address, 'siteurl' => $address . ($site['folders'] === 'ordinary' ? '' : '/wp'), FileStorage::FALLBACK_ID_OPTION => str_repeat('a', 32),
        ]));
        $folders = ['above' => $base . '/shield-x-storage', 'beside' => $html . '/shield-x-storage', 'uploads' => $uploads . '/.shield-x-' . str_repeat('a', 32)];
        foreach ($site['records'] ?? [] as $folder => $file) {
            $this->ownFolderRequest('front', 'seed', $folders[$folder] . '#' . ($folder === 'uploads' ? '1' : '0') . '#' . $file);
        }
        if (isset($site['configured'])) {
            file_put_contents($base . '/configured-storage', $base . '/' . $site['configured']);
        }
    }

    private function removeLayout(): void
    {
        if (is_dir($this->baseDir)) {
            chmod($this->baseDir, 0755);
            exec('rm -rf ' . escapeshellarg($this->baseDir));
            clearstatcache(true);
            FileStorage::clearRuntimeCache();
        }
    }

    /** @param array<string,mixed> $site */
    private function layoutRequest(array $site, string $context): array
    {
        $lock = $site['locked'] ?? '';
        chmod($this->baseDir, $lock === 'all' || ($lock === 'web' && strpos($context, 'cli') === false) ? 0555 : 0755);
        $result = $this->ownFolderRequest($context);
        $storage = str_replace([str_replace('\\', '/', (string) realpath($this->baseDir)) . '/', '\\'], ['', '/'], $result['storage']);
        $names = ['shield-x-storage' => 'above', 'html/shield-x-storage' => 'beside', $site['configured'] ?? 'none' => 'configured'];
        $result['place'] = $names[$storage] ?? (strpos($storage, '/uploads/.shield-x-') !== false ? 'uploads' : $storage);

        return $result;
    }

    private function skipWithoutFolderPermissions(): void
    {
        mkdir($this->baseDir, 0555);
        $ignored = is_writable($this->baseDir);
        rmdir($this->baseDir);
        if ($ignored) {
            self::markTestSkipped('This account ignores folder permissions.');
        }
    }

    public function testIssue1349StorageOfEveryLayoutAndRequestType(): void
    {
        $this->skipWithoutFolderPermissions();
        try {
            foreach (self::storageLayouts() as $name => $site) {
                $places = [];
                foreach (self::REQUEST_TYPES as $context) {
                    $this->createLayout($site);
                    $result = $this->layoutRequest($site, $context);
                    $places[$context] = $result['place'];
                    self::assertSame($result['place'] === 'uploads', $result['exposed'], $name . ': ' . $context);
                    self::assertSame(!empty($site['refused']), strpos($result['warning'], 'that SHIELDX_STORAGE_DIR in wp-config.php names') !== false, $name . ': ' . $context);
                    if ($result['place'] === 'configured') {
                        self::assertStringNotContainsString('not confirmed to be private', $result['warning'], $name . ': ' . $context);
                    }
                }
                self::assertSame($site['now'], implode(' ', count(array_unique($places)) === 1 ? [$places['front']] : $places), $name);
                self::assertSame(isset($site['reason']), $site['2.7.13'] !== $site['now'], $name . ': a difference from 2.7.13 needs a reason.');
            }
        } finally {
            $this->removeLayout();
        }
    }

    public function testIssue1349TheCommandLineUsesTheStorageOfWebRequests(): void
    {
        $this->skipWithoutFolderPermissions();
        try {
            foreach (self::storageLayouts() as $name => $site) {
                $this->createLayout($site);
                $web = $this->layoutRequest($site, 'front')['place'];
                foreach (['wp-cli', 'admin', 'cli', 'cron', 'front'] as $context) {
                    self::assertSame($web, $this->layoutRequest($site, $context)['place'], $name . ': ' . $context);
                }
            }

            // The command line ran first. Nothing that it saves may disappear from the admin pages.
            $site = self::storageLayouts()['ordinary, only logs in uploads, web requests cannot write above the site'];
            $this->createLayout($site);
            foreach (['cli', 'wp-cli', 'admin', 'cli', 'front', 'wp-cli'] as $context) {
                self::assertSame('uploads', $this->layoutRequest($site, $context)['place'], $context);
            }
            self::assertDirectoryDoesNotExist($this->baseDir . '/shield-x-storage');
        } finally {
            $this->removeLayout();
        }
    }

    public function testIssue1349TheCommandLineRefusesAServedFolderThatWebRequestsRefused(): void
    {
        // The web server rewrites to /wp, so the served folder has no index.php that shows it.
        $this->ownFolderRequest('front', 'protected', 'x');
        unlink($this->baseDir . '/html/index.php');
        file_put_contents($this->baseDir . '/configured-storage', $this->baseDir . '/html/shield-x-own');
        $web = $this->ownFolderRequest('front');
        self::assertSame($this->baseDir . '/shield-x-storage', $web['storage']);
        foreach (['wp-cli', 'cli', 'admin'] as $context) {
            $result = $this->ownFolderRequest($context);
            self::assertSame($web['storage'], $result['storage'], $context);
            self::assertStringContainsString('that SHIELDX_STORAGE_DIR in wp-config.php names', $result['warning'], $context);
        }
        self::assertDirectoryDoesNotExist($this->baseDir . '/html/shield-x-own');

        // The owner names another folder. The command line uses it before the next web request, as it did in 2.7.13.
        mkdir($this->baseDir . '/served');
        foreach (['shield-x-a', 'shield-x-b'] as $folder) {
            file_put_contents($this->baseDir . '/configured-storage', $this->baseDir . '/html/' . $folder);
            foreach (['cli', 'wp-cli', 'front', 'cli'] as $context) {
                self::assertSame($this->baseDir . '/html/' . $folder, $this->ownFolderRequest($context)['storage'], $context);
            }
        }
    }

    public function testIssue1349TheCommandLineFollowsWebRequestsWhenTheSiteFolderIsALink(): void
    {
        $this->ownFolderRequest('front', 'protected', 'x');
        unlink($this->baseDir . '/html/index.php');
        rename($this->baseDir . '/html', $this->baseDir . '/release');
        if (!@symlink($this->baseDir . '/release', $this->baseDir . '/html')) {
            self::markTestSkipped('This system cannot create links.');
        }
        file_put_contents($this->baseDir . '/configured-storage', $this->baseDir . '/release/shield-x-own');
        $web = $this->ownFolderRequest('front')['storage'];
        self::assertSame($this->baseDir . '/shield-x-storage', $web);
        foreach (['wp-cli', 'cli'] as $context) {
            self::assertSame($web, $this->ownFolderRequest($context)['storage'], $context);
        }
    }

    public function testIssue1348ReviewPagesUnderstandNamesOfWordPressInItsOwnFolder(): void
    {
        $this->ownFolderRequest('front');
        mkdir($this->baseDir . '/html/wp/wp-content/plugins/demo', 0755, true);
        file_put_contents($this->baseDir . '/html/wp/wp-content/plugins/demo/demo.php', '<?php // changed');
        self::assertSame(
            ['groups' => ['demo'], 'counts' => ['unverified' => 1], 'config' => true, 'cleanup' => 'wp/wp-config.php', 'drop_in' => true],
            $this->ownFolderRequest('admin', 'review', 'wp/wp-content/plugins/demo/demo.php')
        );
    }

    /** A plugin with code that the scanner reports until an administrator approves it. */
    private function sitePlugin(string $content): string
    {
        $this->ownFolderRequest('front', 'protected', 'x');
        file_put_contents($this->baseDir . '/content-folder', $content);
        foreach (['plugins/demo', 'mu-plugins', 'uploads'] as $folder) {
            @mkdir($this->baseDir . '/html/' . $content . '/' . $folder, 0755, true);
        }
        file_put_contents($this->baseDir . '/html/' . $content . '/plugins/demo/demo.php', "<?php\n/* Plugin Name: Demo\nVersion: 1.0 */\neval(base64_decode(\$_POST['x']));\n");
        file_put_contents($this->baseDir . '/html/' . $content . '/mu-plugins/x.php', '<?php add_action("init", function () { eval(base64_decode("ZWNobyAxOw==")); });');

        return $content;
    }

    public function testIssue1348ContentNextToTheWordPressFolderIsStillRecognised(): void
    {
        $this->assertContentIsRecognised();
    }

    public function testIssue1348ContentNamedThroughALinkToTheSiteFolderIsStillRecognised(): void
    {
        $this->ownFolderRequest('front', 'protected', 'x');
        symlink('html', $this->baseDir . '/current');
        try {
            $this->assertContentIsRecognised();

            // Requests outside the admin area once saved the full path with the link.
            $code = '<?php eval(base64_decode($_POST["x"]));';
            $content = $this->sitePlugin('wp-content');
            $name = $content . '/uploads/shell.php';
            $older = ltrim(str_replace('\\', '/', (string) realpath($this->baseDir)), '/') . '/current/' . $name;
            foreach (['admin', 'cron'] as $context) {
                file_put_contents($this->baseDir . '/html/' . $name, $code);
                $result = $this->ownFolderRequest($context, 'finding', $older . '#' . hash('sha256', $code));
                self::assertSame([[$name], [$name]], [$result['adopted'], $result['open']], $context);
                self::assertSame([$name, $older], $result['names'], $context);
                self::assertTrue($result['quarantine']['ok'], json_encode($result));
                self::assertFileDoesNotExist($this->baseDir . '/html/' . $name);
            }
        } finally {
            unlink($this->baseDir . '/current');
        }
    }

    private function assertContentIsRecognised(): void
    {
        foreach (['wp-content', 'app'] as $folder) {
            $content = $this->sitePlugin($folder);
            $before = $this->ownFolderRequest('admin', 'plugin', $content);
            self::assertFalse($before['match']);
            self::assertContains($content . '/plugins/demo/demo.php SX-SCAN-MALWARE-001', $before['issues']);
            $this->ownFolderRequest('admin', 'approve', $content);
            foreach (['admin', 'cron'] as $context) {
                exec('rm -rf ' . escapeshellarg($this->baseDir . '/html/' . $content . '/plugins/xerotact-shield-x-extensions'));
                $result = $this->ownFolderRequest($context, 'plugin', $content);
                self::assertTrue($result['match'], $context);
                self::assertSame([], array_values(preg_grep('~/plugins/demo/~', $result['issues'])), $context);
                self::assertContains($content . '/mu-plugins/x.php SX-SCAN-PERSISTENCE-001', $result['issues'], $context);
                self::assertSame(['demo', 'unverified'], $result['list'], $context);
                self::assertSame(['xerotact-shield-x-extensions', 'verified'], $result['addon'], $context);
                self::assertTrue($result['drop_in'], $context);
                self::assertSame([false, true], $result['core'], $context);
                self::assertTrue($result['plugin_folder'], $context);
            }
            exec('rm -rf ' . escapeshellarg($this->baseDir . '/shield-x-storage') . ' ' . escapeshellarg($this->baseDir . '/html/' . $content . '/plugins'));
        }
    }

    public function testIssue1348GuidedCleanupIsOfferedForTheActiveConfigurationOnly(): void
    {
        $this->ownFolderRequest('front');
        $site = $this->baseDir . '/html/';
        $code = "<?php\ndefine('DB_NAME', 'x');\neval(base64_decode('ZWNobyAxOw=='));\nrequire_once ABSPATH . 'wp-settings.php';\n";
        $active = [true, 1, true, true];
        $other = [false, 0, null, false];
        file_put_contents($site . 'wp-config.php', $code);
        file_put_contents($site . 'wp/wp-config.php', $code);
        self::assertSame(['wp-config.php' => $other, 'wp/wp-config.php' => $active], $this->ownFolderRequest('admin', 'config', 'wp-config.php,wp/wp-config.php'));

        // WordPress loads the file in the parent folder when its own folder has none.
        unlink($site . 'wp/wp-config.php');
        self::assertSame(['wp-config.php' => $active], $this->ownFolderRequest('admin', 'config', 'wp-config.php'));

        // The parent folder is another WordPress installation, so its configuration belongs to that site.
        touch($site . 'wp-settings.php');
        self::assertSame(['wp-config.php' => $other], $this->ownFolderRequest('admin', 'config', 'wp-config.php'));
    }

    public function testIssue1349ApprovedPluginsInUploadsStayInUseInEveryRequestType(): void
    {
        $content = $this->sitePlugin('wp/wp-content');
        $uploads = $this->affectedSite('logs/2026-01-01.log');
        $file = $uploads . '/profiles/plugin-trust/demo.json';
        // Keep the approval that 2.7.13 saved in uploads as the only record.
        $this->ownFolderRequest('admin', 'seed', $uploads . '#1#profiles/one.json');
        $this->ownFolderRequest('admin', 'approve', $content);
        foreach (glob($uploads . '/profiles/*one.json') as $helper) {
            unlink($helper);
        }
        self::assertCount(1, glob(dirname($file) . '/*demo.json'));
        foreach (['front', 'cli', 'cron', 'admin', 'front'] as $context) {
            $result = $this->ownFolderRequest($context, 'approved', $content);
            self::assertSame($uploads, str_replace('\\', '/', $result['storage']), $context);
            self::assertTrue($result['match'], $context);
            self::assertStringContainsString($uploads, str_replace('\\', '/', $result['warning']), $context);
        }
    }

    public function testIssue1349ApprovalsAloneDoNotHideBackupsInUploads(): void
    {
        $uploads = $this->affectedSite('db-backups/db-old.zip');
        $private = str_replace('\\', '/', (string) realpath($this->baseDir)) . '/shield-x-storage';
        $this->ownFolderRequest('admin', 'seed', $private . '#0#profiles/plugin-trust-demo.json');
        foreach (['cli', 'front', 'cron', 'admin', 'cli'] as $context) {
            $result = $this->ownFolderRequest($context);
            self::assertSame($uploads, str_replace('\\', '/', $result['storage']), $context);
            self::assertStringContainsString($private . '. SHIELD-X now uses only', str_replace('\\', '/', $result['warning']), $context);
            self::assertStringContainsString('approved plugin versions', $result['warning'], $context);
        }
    }

    public function testIssue1365UpgradeFileIsFoundInTheWordPressFolder(): void
    {
        foreach (['admin', 'front'] as $context) {
            $upgrade = str_replace('\\', '/', $this->ownFolderRequest($context)['upgrade']);
            self::assertStringEndsWith('/html/wp/wp-admin/includes/upgrade.php', $upgrade, $context);
        }
    }

    public function testIssue1348FindingsUnderTheOlderNameAreQuarantinedOnce(): void
    {
        $code = '<?php eval(base64_decode($_POST["x"]));';
        $older = 'wp-content/uploads/2026/shell.php';
        foreach (['admin', 'cron'] as $context) {
            foreach ([$older, $older . ',wp/' . $older] as $names) {
                $this->ownFolderRequest($context);
                @mkdir($this->baseDir . '/html/wp/wp-content/uploads/2026');
                file_put_contents($this->baseDir . '/html/wp/' . $older, $code);
                $result = $this->ownFolderRequest($context, 'finding', $names . '#' . hash('sha256', $code));
                self::assertSame(['wp/' . $older], $result['open'], $context . ' ' . $names);
                self::assertTrue($result['quarantine']['ok'], json_encode($result));
                self::assertFileDoesNotExist($this->baseDir . '/html/wp/' . $older);
            }
        }
    }

    public function testIssue1348AStoredNameNeverSelectsAnotherFile(): void
    {
        $code = '<?php eval(base64_decode($_POST["x"]));';
        $name = 'wp-content/uploads/shell.php';
        $this->ownFolderRequest('admin');
        mkdir($this->baseDir . '/html/wp-content/uploads', 0755, true);
        file_put_contents($this->baseDir . '/html/' . $name, $code);
        file_put_contents($this->baseDir . '/html/wp/' . $name, '<?php // another file');
        $result = $this->ownFolderRequest('admin', 'finding', $name . '#' . hash('sha256', $code));
        self::assertSame([$name], $result['open']);
        self::assertTrue($result['quarantine']['ok']);
        self::assertFileExists($this->baseDir . '/html/wp/' . $name);
        self::assertFileDoesNotExist($this->baseDir . '/html/' . $name);

        // Neither file has the reviewed content, so nothing may move.
        file_put_contents($this->baseDir . '/html/' . $name, '<?php // changed');
        $result = $this->ownFolderRequest('admin', 'finding', $name . '#' . hash('sha256', $code));
        self::assertSame([$name], $result['open']);
        self::assertFalse($result['quarantine']['ok']);
        self::assertFileExists($this->baseDir . '/html/wp/' . $name);
        self::assertFileExists($this->baseDir . '/html/' . $name);
    }

    public function testIssue1348WordPressFilesInTheirOwnFolderStayProtected(): void
    {
        $result = $this->ownFolderRequest('cron', 'protected', 'wp/wp-config.php,wp/wp-admin/admin.php,wp/wp-content/db.php,wp-config.php,wp/wp-content/uploads/a.php');
        self::assertSame([
            'wp/wp-config.php' => [true, true], 'wp/wp-admin/admin.php' => [true, false], 'wp/wp-content/db.php' => [true, false],
            'wp-config.php' => [true, true], 'wp/wp-content/uploads/a.php' => [false, false],
        ], $result);
    }

    public function testIssue1348ScansReadTheSameFilesInEveryRequestType(): void
    {
        $this->ownFolderRequest('front');
        foreach (['evil.php', 'wp/evil.php', 'wp/wp-admin/evil.php', 'wp/wp-includes/evil.php', 'other/evil.php'] as $file) {
            @mkdir(dirname($this->baseDir . '/html/' . $file));
            file_put_contents($this->baseDir . '/html/' . $file, '<?php eval(base64_decode($_POST["x"]));');
        }
        $expected = ['evil.php', 'wp/evil.php', 'wp/wp-admin/evil.php', 'wp/wp-includes/evil.php'];
        foreach (['cron', 'admin'] as $context) {
            $result = $this->ownFolderRequest($context, 'scan', 'root,core-admin,core-includes');
            self::assertSame($expected, $result['quick'], $context);
            self::assertSame($expected, $result['progressive'], $context);
            self::assertSame([true, true, false, false], $result['core'], $context);
            self::assertSame([true, false], $result['plugin'], $context);
        }
    }

    public function testIssue1348ShadowEntryContinuesUnderTheCurrentName(): void
    {
        $this->ownFolderRequest('front');
        $file = 'wp-content/plugins/demo/a.php';
        mkdir($this->baseDir . '/html/wp/wp-content/plugins/demo', 0755, true);
        file_put_contents($this->baseDir . '/html/wp/' . $file, '<?php // first');
        self::assertSame(['pending' => ['wp/' . $file], 'recent' => ['wp/' . $file], 'copy' => true], $this->ownFolderRequest('cron', 'shadow', $file));
    }

    public function testIssue1348SettingsUseTheWordPressFolderInEveryRequestType(): void
    {
        $this->ownFolderRequest('front');
        $base = str_replace('\\', '/', (string) realpath($this->baseDir)) . '/html';
        foreach (['front', 'admin'] as $context) {
            $result = $this->ownFolderRequest($context, 'settings');
            self::assertSame($base . '/wp/wp-config.php', $result['config'], $context);
            self::assertContains($base . '/wp/wp-load.php', $result['repair'], $context);
            self::assertContains($base . '/index.php', $result['repair'], $context);
            self::assertNotContains($base . '/wp/wp-config.php', $result['repair'], $context);
        }
    }

    public function testIssue1348RootStaysTheWordPressFolderWithoutAReadableHomeAroundIt(): void
    {
        $options = $GLOBALS['shieldx_test_options'] ?? [];
        $core = rtrim(str_replace('\\', '/', ABSPATH), '/');
        try {
            foreach ([
                ['http://example.test', 'http://example.test', $core, ''],
                ['http://example.test/blog', 'http://example.test/blog', $core, ''],
                ['http://example.test', 'http://example.test/not-this-folder', $core, ''],
                ['http://example.test', 'http://example.test/' . basename($core), dirname($core), basename($core)],
            ] as [$home, $site, $root, $prefix]) {
                $GLOBALS['shieldx_test_options']['home'] = $home;
                $GLOBALS['shieldx_test_options']['siteurl'] = $site;
                self::assertSame($root, \ShieldX\Support\WordPressPaths::root(), $site);
                self::assertSame($prefix, \ShieldX\Support\WordPressPaths::corePrefix(), $site);
                self::assertSame($core, \ShieldX\Support\WordPressPaths::coreDir($root), $site);
                self::assertSame('wp-admin/a.php', \ShieldX\Support\WordPressPaths::corePath(($prefix === '' ? '' : $prefix . '/') . 'wp-admin/a.php'), $site);
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $options;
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
