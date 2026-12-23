<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\FileTypeSettings;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Scanner\CoreFileVerifier;
use ShieldX\Scanner\DatabaseScanner;
use ShieldX\Scanner\LocalScanner;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\ScanRuleEngine;
use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

final class LocalScannerTest extends TestCase
{
    /** @var string */
    private $rootDir;

    /** @var string */
    private $contentDir;

    /** @var array<string,mixed> */
    private $savedScanGlobals = [];

    protected function setUp(): void
    {
        $this->rootDir = sys_get_temp_dir() . '/shieldx-scan-test-' . bin2hex(random_bytes(6));
        $this->contentDir = $this->rootDir . '/wp-content';

        mkdir($this->rootDir . '/wp-admin/includes', 0777, true);
        mkdir($this->rootDir . '/wp-includes/blocks', 0777, true);
        mkdir($this->contentDir . '/uploads/2026/06', 0777, true);
        mkdir($this->contentDir . '/plugins/example', 0777, true);
        mkdir($this->contentDir . '/themes/site', 0777, true);
        mkdir($this->contentDir . '/languages', 0777, true);
    }

    protected function tearDown(): void
    {
        foreach ($this->savedScanGlobals as $name => $value) {
            if ($value === null) {
                unset($GLOBALS[$name]);
            } else {
                $GLOBALS[$name] = $value;
            }
        }
        $this->removePath($this->rootDir);
    }

    public function testOnlyAnInspectedEmptyTemporaryBackupCanRetireOldFindings(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $method = new \ReflectionMethod(LocalScanner::class, 'emptyBackupPrefixes');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $job = ['scan_mode' => 'scan', 'scope' => 'root,plugins'];
        self::assertSame([], $method->invoke($scanner, $job));
        $dir = $this->contentDir . '/upgrade-temp-backup';
        mkdir($dir);
        self::assertSame(['wp-content/upgrade-temp-backup/plugins/'], $method->invoke($scanner, $job));
        self::assertSame([], $method->invoke($scanner, $job + ['truncated' => true]));
        self::assertSame([], $method->invoke($scanner, $job + ['unreadable_directories' => 1]));
        self::assertSame([], $method->invoke($scanner, ['scope' => 'database', 'scan_mode' => 'scan']));
        mkdir($dir . '/plugins');
        self::assertSame([], $method->invoke($scanner, $job));
    }

    public function testRetirementResumesAfterStagingAndAFailedHistoryWrite(): void
    {
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $repo = new class extends ScanRepository {
            public $attempts = 0;
            public function retireScan(string $scanId): void
            {
                if (++$this->attempts === 1) {
                    throw new \RuntimeException('history offline');
                }
            }
        };
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage);
        $id = str_repeat('a', 32);
        $base = $storage->baseDir() . '/jobs/scans';
        mkdir($base . '/retired/' . $id, 0700, true);
        file_put_contents($base . '/' . $id . '.json', '{broken');
        try {
            $scanner->retireBlockedScan($id, 'Retry after interruption');
            self::fail('Expected a history failure');
        } catch (\RuntimeException $error) {
            self::assertSame('history offline', $error->getMessage());
        }
        self::assertSame('{broken', file_get_contents($base . '/' . $id . '.json'));
        $result = $scanner->retireBlockedScan($id, 'Retry after interruption');
        self::assertTrue($result['restart_required']);
        self::assertSame(2, $repo->attempts);
        self::assertSame('{broken', file_get_contents($storage->baseDir() . '/' . $result['archive_ref'] . '/checkpoint.json'));
    }

    public function testUnreadablePluginDirectoryMakesCoveragePartial(): void
    {
        $folder = $this->contentDir . '/plugins/example';
        file_put_contents($folder . '/file.php', '<?php echo 1;');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        chmod($folder, 0000);
        clearstatcache();
        try {
            if (is_readable($folder)) {
                self::markTestSkipped('Requires an account subject to filesystem permissions.');
            }
            foreach (['quick', 'cli'] as $type) {
                $result = $scanner->runQuickScan(null, ['plugins'], $type);
                self::assertSame('partial', $result['status']);
                self::assertSame(1, $result['unreadable_directories']);
            }
        } finally {
            chmod($folder, 0755);
        }
        self::assertSame('completed', $scanner->runQuickScan(null, ['plugins'])['status']);
    }

    public function testFailedHistoryInsertStopsBeforeWorkStarts(): void
    {
        $database = new class {
            public $prefix = 'wp_';
            public function insert() { return false; }
        };
        $scanner = new LocalScanner(new ScanRepository($database), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        foreach (['quick', 'cli'] as $type) {
            $result = $scanner->runQuickScan(null, ['plugins'], $type);
            self::assertSame('failed', $result['status']);
            self::assertSame('history_start_failed', $result['reason']);
            self::assertSame('', $result['scan_id']);
        }
    }

    public function testSmartScanSkipsUnchangedFiles(): void
    {
        $repo = new MemoryScanRepository();
        $file = $this->contentDir . '/uploads/2026/06/shell.php';
        file_put_contents($file, '<?php echo "ok";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $first = $scanner->runQuickScan(50, 'uploads');

        self::assertSame(1, $first['files_scanned']);
        self::assertSame(1, $first['files_new']);
        self::assertSame(0, $first['files_skipped']);

        $second = $scanner->runQuickScan(50, 'uploads');

        self::assertSame(0, $second['files_scanned']);
        self::assertSame(0, $second['files_hash_checked']);
        self::assertSame(1, $second['files_skipped']);

        $path = array_key_first($repo->records);
        $repo->records[$path]['engine_version'] = 'previous-engine';
        $rescan = $scanner->runQuickScan(50, 'uploads');
        self::assertSame(1, $rescan['files_scanned']);
        self::assertSame(ScanRuleEngine::ENGINE_VERSION, $repo->records[$path]['engine_version']);
    }

    public function testScanRefusesToRunWithoutAReadableWordPressRoot(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), '', '');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('WordPress root directory is unavailable for scanning.');
        $scanner->runQuickScan(50, ['root']);
    }

    public function testContentScopeCannotUseAnAncestorOfTheWordPressSite(): void
    {
        $site = $this->rootDir . '/uploads/tenant/wordpress';
        mkdir($site . '/wp-content/uploads', 0700, true);
        file_put_contents($this->rootDir . '/uploads/unrelated.txt', 'outside the site');
        file_put_contents($site . '/wp-content/uploads/example.php', '<?php // inside the site');

        $discovery = new \ReflectionMethod(LocalScanner::class, 'discoverFiles');
        if (PHP_VERSION_ID < 80100) {
            $discovery->setAccessible(true);
        }
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $site, $this->rootDir);
        self::assertSame([], $discovery->invoke($scanner, 10, [['absolute_path' => $this->rootDir . '/uploads']])['files']);
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $site, $site . '/wp-content');
        self::assertSame(
            [$site . '/wp-content/uploads/example.php'],
            $discovery->invoke($scanner, 10, [['absolute_path' => $site . '/wp-content/uploads']])['files']
        );
    }

    public function testWholeSiteScanFindsEmbeddedPhpInCacheAndUnexpectedRootDirectory(): void
    {
        $repo = new MemoryScanRepository();
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        foreach ([$this->contentDir . '/cache', $this->rootDir . '/custom'] as $dir) {
            mkdir($dir);
            file_put_contents($dir . '/example.ico', 'fixture <?php ' . '$' . '_POST; ev' . 'al(');
        }
        $scanner->runQuickScan(100, 'all');
        $found = array_filter($repo->issues, static function (array $issue): bool {
            return $issue['rule_id'] === 'SX-SCAN-MALWARE-012';
        });
        self::assertCount(2, $found);
    }

    public function testScopeCountCacheKeyUsesInternalMd5Digest(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scope = [
            'id' => 'uploads',
            'absolute_path' => $this->contentDir . '/uploads',
            'root_probes' => ['.htaccess', '.env'],
        ];
        $method = new \ReflectionMethod(LocalScanner::class, 'scopeCountCacheKey');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $key = (string) $method->invoke($scanner, $scope);
        $types = FileTypeSettings::fromWordPress()->selected(FileTypeSettings::CONTEXT_MALWARE);
        sort($types, SORT_STRING);
        $expected = 'shieldx_scope_count_' . md5(
            $this->rootDir . '|uploads|' . $this->contentDir . '/uploads|.htaccess|.env|' . implode(',', $types)
        );

        self::assertSame($expected, $key);
        $other = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, null, null, new FileTypeSettings(['malware' => ['js']]));
        self::assertNotSame($key, $method->invoke($other, $scope));
    }

    public function testDiscoveryPassesIteratorFileInfoToMetadataCollection(): void
    {
        $file = $this->contentDir . '/uploads/2026/06/probe.php';
        file_put_contents($file, '<?php echo "ok";');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);

        $discover = new \ReflectionMethod(LocalScanner::class, 'discoverFiles');
        $metadataList = new \ReflectionMethod(LocalScanner::class, 'fileMetadataList');
        if (PHP_VERSION_ID < 80100) {
            $discover->setAccessible(true);
            $metadataList->setAccessible(true);
        }

        $discovery = $discover->invoke($scanner, 10, [[
            'absolute_path' => $this->contentDir . '/uploads',
        ]], FileTypeSettings::CONTEXT_MALWARE, true);

        self::assertIsArray($discovery);
        self::assertArrayHasKey('file_infos', $discovery);
        self::assertCount(1, $discovery['file_infos']);
        self::assertInstanceOf(\SplFileInfo::class, $discovery['file_infos'][0]);

        $metadata = $metadataList->invoke($scanner, $discovery['file_infos']);
        self::assertIsArray($metadata);
        self::assertSame('wp-content/uploads/2026/06/probe.php', $metadata[0]['path']);
        self::assertSame(filesize($file), $metadata[0]['size']);
    }

    public function testDiscoveryExcludesManagedStorageInsideUploads(): void
    {
        $visibleFile = $this->contentDir . '/uploads/2026/06/visible.php';
        $storagePath = $this->contentDir . '/uploads/.shield-x';
        $storageFile = $storagePath . '/shadow/index.json';
        mkdir(dirname($storageFile), 0777, true);
        file_put_contents($visibleFile, '<?php echo "visible";');
        file_put_contents($storageFile, '{"format":"shieldx-shadow-index-v1"}');

        $scanner = new LocalScanner(
            new MemoryScanRepository(),
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storagePath)
        );
        $discover = new \ReflectionMethod(LocalScanner::class, 'discoverFiles');
        if (PHP_VERSION_ID < 80100) {
            $discover->setAccessible(true);
        }

        $discovery = $discover->invoke($scanner, 10, [[
            'absolute_path' => $this->contentDir . '/uploads',
        ]], FileTypeSettings::CONTEXT_BACKUP, true);

        self::assertSame([$visibleFile], $discovery['files']);
    }

    public function testSmartScanHashesTouchedFileButSkipsWhenHashIsSame(): void
    {
        $repo = new MemoryScanRepository();
        $file = $this->contentDir . '/uploads/2026/06/shell.php';
        file_put_contents($file, '<?php echo "ok";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scanner->runQuickScan(50, 'uploads');

        touch($file, time() + 60);
        $second = $scanner->runQuickScan(50, 'uploads');

        self::assertSame(0, $second['files_scanned']);
        self::assertSame(1, $second['files_hash_checked']);
        self::assertSame(1, $second['files_hash_unchanged']);
        self::assertSame(1, $second['files_skipped']);
    }

    public function testSmartScanRechecksUnchangedFileWhenActiveIssueExists(): void
    {
        $repo = new MemoryScanRepository();
        $file = $this->contentDir . '/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "clean";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scanner->runQuickScan(50, 'plugins');
        $repo->activeIssuePaths[] = 'wp-content/plugins/example/plugin.php';

        $second = $scanner->runQuickScan(50, 'plugins');

        self::assertSame(1, $second['files_scanned']);
        self::assertSame(0, $second['files_skipped']);
        self::assertSame(0, $second['issues_found']);
        self::assertContains('wp-content/plugins/example/plugin.php', $repo->resolvedPaths);
    }

    public function testFileBatchStopsWhenDeadlinePassed(): void
    {
        $repo = new MemoryScanRepository();
        $file = $this->contentDir . '/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "clean";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $method = new \ReflectionMethod(LocalScanner::class, 'processFileBatch');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $result = $method->invoke($scanner, [$file], 'scan-test', gmdate('c'), microtime(true) - 1);

        self::assertIsArray($result);
        self::assertTrue($result['time_limited']);
        self::assertSame(0, $result['files_scanned']);
    }

    public function testSmartScanScansWhenModifiedTimeAndHashChange(): void
    {
        $repo = new MemoryScanRepository();
        $file = $this->contentDir . '/plugins/example/backdoor.php';
        file_put_contents($file, '<?php echo "ok";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scanner->runQuickScan(50, 'plugins');

        file_put_contents($file, '<?php $cmd = $_GET["cmd"]; system($cmd);');
        touch($file, time() + 120);
        $second = $scanner->runQuickScan(50, 'plugins');

        self::assertSame(1, $second['files_scanned']);
        self::assertSame(1, $second['files_hash_checked']);
        self::assertSame(1, $second['files_changed']);
        self::assertGreaterThanOrEqual(2, $second['issues_found']);
    }

    public function testSmartScanDoesNotTrustMtimeAndSizeWhenMetadataChanged(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $method = new \ReflectionMethod(LocalScanner::class, 'metadataMatchesBaseline');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertFalse($method->invoke(
            $scanner,
            '2026-07-19 01:00:00',
            '2026-07-19 01:00:00',
            128,
            128,
            '2026-07-19 01:00:00',
            '2026-07-19 01:01:00'
        ));
        self::assertTrue($method->invoke(
            $scanner,
            '2026-07-19 01:00:00',
            '2026-07-19 01:00:00',
            128,
            128,
            '',
            '2026-07-19 01:01:00'
        ));
    }

    public function testPhpErrorLogOnlyAllowsNewTimestampedEntriesAfterAnUnchangedPrefix(): void
    {
        $file = $this->rootDir . '/wp-admin/error_log';
        $repo = new MemoryScanRepository();
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $line = "[21-Dec-2026 10:01:13 UTC] PHP Warning: sample\n";
        file_put_contents($file, $line);
        $scanner->runQuickScan(50, 'core-admin');
        file_put_contents($file, $line, FILE_APPEND);
        touch($file, time() + 10);
        $scanner->runQuickScan(50, 'core-admin');
        self::assertNotContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
        file_put_contents($file, 'changed' . $line . $line);
        touch($file, time() + 20);
        $scanner->runQuickScan(50, 'core-admin');
        self::assertContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
    }

    public function testProtectedJsonLogRotationDoesNotHideExecutableChanges(): void
    {
        $repo = new MemoryScanRepository();
        $path = 'wp-content/plugins/jch-optimize/logs/jch-optimize-general.log.php';
        $file = $this->rootDir . '/' . $path;
        mkdir(dirname($file), 0777, true);
        $header = "#<?php die('Forbidden.'); ?>\n";
        $row = '{"time":"2026-12-21","level":"info","message":"generated"}' . "\n";
        file_put_contents($file, $header . $row);
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scanner->runQuickScan(50, 'plugins');
        file_put_contents($file, $row, FILE_APPEND);
        touch($file, time() + 10);
        $scanner->runQuickScan(50, 'plugins');
        self::assertNotContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
        $before = $repo->records[$path]['file_hash'];
        file_put_contents($file, '<?php return;', FILE_APPEND);
        touch($file, time() + 20);
        $scanner->runQuickScan(50, 'plugins');
        self::assertSame($before, $repo->records[$path]['file_hash']);
        self::assertContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
    }

    public function testModifiedFileDoesNotRewriteTrustedBaselineBeforeReview(): void
    {
        $repo = new MemoryScanRepository();
        $path = 'wp-content/plugins/example/backdoor.php';
        $file = $this->rootDir . '/' . $path;
        file_put_contents($file, '<?php echo "ok";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scanner->runQuickScan(50, 'plugins');
        $trustedHash = (string) ($repo->records[$path]['file_hash'] ?? '');

        file_put_contents($file, '<?php $cmd = $_GET["cmd"]; system($cmd);');
        touch($file, time() + 120);
        $scanner->runQuickScan(50, 'plugins');

        self::assertSame($trustedHash, $repo->records[$path]['file_hash']);

        $third = $scanner->runQuickScan(50, 'plugins');

        self::assertSame(1, $third['files_changed']);
        self::assertContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
    }

    public function testContentBudgetSkippedTextFileIsNotBaselinedAsScanned(): void
    {
        $repo = new MemoryScanRepository();
        $path = 'wp-content/plugins/example/budget.php';
        $file = $this->rootDir . '/' . $path;
        file_put_contents($file, '<?php echo "budget";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $property = new \ReflectionProperty(LocalScanner::class, 'contentBytesRead');
        $method = new \ReflectionMethod(LocalScanner::class, 'processFileBatch');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
            $method->setAccessible(true);
        }
        $property->setValue($scanner, 16777216);

        $result = $method->invoke($scanner, [$file], 'scan-test', gmdate('c'));

        self::assertIsArray($result);
        self::assertSame(0, $result['files_scanned']);
        self::assertSame(1, $result['files_skipped']);
        self::assertArrayNotHasKey($path, $repo->records);
    }

    public function testUploadsCacheDirectoryIsScannedInsteadOfSubstringSkipped(): void
    {
        $repo = new MemoryScanRepository();
        $path = 'wp-content/uploads/cache/evil.php';
        $file = $this->rootDir . '/' . $path;
        mkdir(dirname($file), 0777, true);
        file_put_contents($file, '<?php echo "scan";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $result = $scanner->runQuickScan(50, 'uploads');

        self::assertSame(1, $result['files_scanned']);
        self::assertArrayHasKey($path, $repo->records);
    }

    public function testSymlinkedFileOutsideRootIsReportedAndNotBaselined(): void
    {
        $repo = new MemoryScanRepository();
        $outside = sys_get_temp_dir() . '/shieldx-outside-target-' . bin2hex(random_bytes(4)) . '.php';
        $linkPath = $this->contentDir . '/uploads/2026/06/outside.php';
        file_put_contents($outside, '<?php echo "outside";');

        if (!@symlink($outside, $linkPath)) {
            @unlink($outside);
            self::markTestSkipped('Symlink creation is unavailable in this environment.');
        }

        try {
            $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
            $result = $scanner->runQuickScan(50, 'uploads');

            self::assertSame(1, $result['files_scanned']);
            self::assertContains('SX-SCAN-FILE-001', array_column($repo->issues, 'rule_id'));
            self::assertArrayNotHasKey('wp-content/uploads/2026/06/outside.php', $repo->records);
        } finally {
            @unlink($outside);
        }
    }

    public function testFullScanReportsDirectorySymlinkWithoutFollowingIt(): void
    {
        $outside = sys_get_temp_dir() . '/shieldx-linked-' . bin2hex(random_bytes(6));
        mkdir($outside);
        $link = $this->rootDir . '/linked-directory';
        try {
            file_put_contents($outside . '/sample.php', '<?php // fixture');
            if (!@symlink($outside, $link)) {
                self::markTestSkipped('Directory symlinks are unavailable.');
            }
            $repo = new MemoryScanRepository();
            (new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir))->runQuickScan(50, 'all');
            self::assertContains('SX-SCAN-FS-001', array_column($repo->issues, 'rule_id'));
            self::assertArrayNotHasKey('linked-directory/sample.php', $repo->records);
        } finally {
            if (is_link($link)) {
                unlink($link);
            }
            unlink($outside . '/sample.php');
            rmdir($outside);
        }
    }

    public function testSmartScanCreatesShadowCopyAndMarksChangedFilePending(): void
    {
        $repo = new MemoryScanRepository();
        $storage = sys_get_temp_dir() . '/shieldx-scan-shadow-' . bin2hex(random_bytes(6));
        $shadow = new FileShadowCopyManager(new FileStorage($storage), $this->rootDir);
        $file = $this->contentDir . '/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "trusted";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, $shadow);
        $first = $scanner->runQuickScan(50, 'plugins');

        self::assertSame(1, $first['shadow_copies_created']);
        self::assertSame(0, $first['shadow_changes_pending']);

        file_put_contents($file, '<?php echo "changed";');
        touch($file, time() + 180);
        $second = $scanner->runQuickScan(50, 'plugins');

        self::assertSame(1, $second['files_changed']);
        self::assertSame(1, $second['shadow_changes_pending']);
        self::assertCount(1, $second['shadow_changed_items']);
        self::assertNotSame(
            $second['shadow_changed_items'][0]['trusted_hash'],
            $second['shadow_changed_items'][0]['current_hash']
        );
        self::assertSame(1, $shadow->summary()['pending']);

        $comparison = $shadow->compareFile('wp-content/plugins/example/plugin.php');
        self::assertSame(hash('sha256', '<?php echo "trusted";'), $comparison['shadow_hash']);
        self::assertSame('<?php echo "changed";', file_get_contents($file));

        (new FileStorage($storage))->remove();
    }

    public function testAllScopeWinsRegardlessOfOrderAndOtherContentRespectsCustomRoot(): void
    {
        $content = $this->rootDir . '/custom-content';
        mkdir($content . '/plugins/demo', 0777, true);
        file_put_contents($content . '/language.php', '<?php echo "language";');
        file_put_contents($content . '/plugins/demo/plugin.php', '<?php echo "plugin";');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $content);
        self::assertSame($scanner->sanitizeScopes(['all']), $scanner->sanitizeScopes(['plugins', 'all']));
        self::assertSame($scanner->sanitizeScopes(['all']), $scanner->sanitizeScopes(['plugins', 'content']));
        self::assertSame(1, $scanner->runQuickScan(50, ['content-other'])['files_scanned']);
    }

    public function testScopeSelectionFallsBackToAllForInvalidInput(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scopes = array_column($scanner->availableScopes(), 'id');

        self::assertContains('root', $scopes);
        self::assertContains('core-admin', $scopes);
        self::assertContains('core-includes', $scopes);
        self::assertContains('plugins', $scopes);
        self::assertContains('uploads', $scopes);
        self::assertContains('database', $scopes);
        self::assertSame('plugins', $scanner->sanitizeScope('plugins'));
        self::assertSame('all', $scanner->sanitizeScope('../wp-config.php'));
    }

    public function testProgressiveScanRetriesAnInputWhenShadowIndexIsBusy(): void
    {
        file_put_contents($this->contentDir . '/plugins/example/plugin.php', '<?php /* Disposable scanner fixture. */');
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $shadow = new FileShadowCopyManager($storage, $this->rootDir);
        $writer = new FileShadowCopyManager($storage, $this->rootDir);
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, $shadow, null, $storage);
        $scanId = $scanner->startProgressiveScan(50, ['plugins'])['scan_id'];
        $writer->beginIndexBatch();
        try {
            $waiting = $scanner->runProgressiveScanBatch($scanId, 1, 5);
            self::assertSame('running', $waiting['status']);
            self::assertSame(0, $waiting['files_processed']);
        } finally {
            $writer->commitIndexBatch();
        }
        $progress = $scanner->runProgressiveScanBatch($scanId, 1, 5);
        self::assertSame(1, $progress['files_processed']);
    }

    public function testAvailableScopesIncludeFileCountsForCards(): void
    {
        file_put_contents($this->rootDir . '/index.php', '<?php echo "index";');
        file_put_contents($this->rootDir . '/readme.html', 'WordPress');
        file_put_contents($this->rootDir . '/wp-admin/admin.php', '<?php echo "admin";');
        file_put_contents($this->rootDir . '/wp-admin/includes/file.php', '<?php echo "file";');
        file_put_contents($this->rootDir . '/wp-includes/version.php', '<?php echo "version";');
        file_put_contents($this->rootDir . '/wp-includes/blocks/index.php', '<?php echo "block";');
        file_put_contents($this->contentDir . '/plugins/example/plugin.php', '<?php echo "plugin";');
        file_put_contents($this->contentDir . '/themes/site/functions.php', '<?php echo "theme";');
        file_put_contents($this->contentDir . '/uploads/2026/06/image.txt', 'image');
        file_put_contents($this->contentDir . '/languages/site.mo', 'lang');

        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $scopes = [];

        foreach ($scanner->availableScopes() as $scope) {
            $scopes[(string) $scope['id']] = $scope;
        }

        self::assertSame(1, $scopes['root']['file_count']);
        self::assertSame(2, $scopes['core-admin']['file_count']);
        self::assertSame(2, $scopes['core-includes']['file_count']);
        self::assertSame(1, $scopes['plugins']['file_count']);
        self::assertSame(1, $scopes['themes']['file_count']);
        self::assertSame(0, $scopes['uploads']['file_count']);
        self::assertSame(1, $scopes['content-other']['file_count']);
        self::assertSame('Database checks', $scopes['database']['count_label']);
        self::assertTrue($scopes['plugins']['selected_default']);
    }

    public function testSummaryToleratesMissingMuPluginsDirectory(): void
    {
        self::assertDirectoryDoesNotExist($this->contentDir . '/mu-plugins');

        file_put_contents($this->contentDir . '/languages/site.mo', 'lang');

        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $summary = $scanner->summary();

        self::assertIsArray($summary);
        self::assertArrayHasKey('scopes', $summary);
    }

    public function testSummaryCanSkipScopeDiscoveryForLightweightConsumers(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);

        $summary = $scanner->summary(false);

        self::assertIsArray($summary);
        self::assertArrayHasKey('scopes', $summary);
        foreach ($summary['scopes'] as $scope) {
            self::assertIsArray($scope);
            self::assertArrayNotHasKey('file_count', $scope);
            self::assertArrayNotHasKey('count_truncated', $scope);
        }
    }

    public function testMultiScopeScanUsesSelectedCardsOnly(): void
    {
        $repo = new MemoryScanRepository();
        file_put_contents($this->contentDir . '/plugins/example/plugin.php', '<?php echo "plugin";');
        file_put_contents($this->contentDir . '/themes/site/functions.php', '<?php echo "theme";');
        file_put_contents($this->contentDir . '/uploads/2026/06/image.txt', 'image');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $result = $scanner->runQuickScan(50, ['plugins', 'themes']);

        self::assertSame(2, $result['files_total']);
        self::assertSame(2, $result['files_scanned']);
        self::assertSame('plugins,themes', $result['scope']);
        self::assertStringContainsString('Plugins', $result['scope_label']);
        self::assertStringContainsString('Themes', $result['scope_label']);
    }

    public function testMalwareScanSkipsMediaByDefault(): void
    {
        $repo = new MemoryScanRepository();
        file_put_contents($this->contentDir . '/uploads/2026/06/shell.php', '<?php echo "scan";');
        file_put_contents($this->contentDir . '/uploads/2026/06/photo.jpg', 'image-bytes');
        file_put_contents($this->contentDir . '/uploads/2026/06/archive.zip', 'archive-bytes');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, null, null, new FileTypeSettings());
        $result = $scanner->runQuickScan(50, ['uploads']);

        self::assertSame(1, $result['files_total']);
        self::assertArrayHasKey('wp-content/uploads/2026/06/shell.php', $repo->records);
        self::assertArrayNotHasKey('wp-content/uploads/2026/06/photo.jpg', $repo->records);
        self::assertArrayNotHasKey('wp-content/uploads/2026/06/archive.zip', $repo->records);
    }

    public function testMalwareScanIncludesMediaWhenEnabled(): void
    {
        $repo = new MemoryScanRepository();
        file_put_contents($this->contentDir . '/uploads/2026/06/photo.jpg', 'image-bytes');
        file_put_contents($this->contentDir . '/uploads/2026/06/archive.zip', 'archive-bytes');

        $settings = new FileTypeSettings([
            FileTypeSettings::CONTEXT_MALWARE => array_merge(FileTypeSettings::defaultTypes(), ['jpg', 'zip']),
        ]);
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, null, null, $settings);
        $result = $scanner->runQuickScan(50, ['uploads']);

        self::assertSame(2, $result['files_total']);
        self::assertArrayHasKey('wp-content/uploads/2026/06/photo.jpg', $repo->records);
        self::assertArrayHasKey('wp-content/uploads/2026/06/archive.zip', $repo->records);
    }

    public function testCoreScopeScansRootAndWordPressCoreFiles(): void
    {
        $repo = new MemoryScanRepository();
        file_put_contents($this->rootDir . '/index.php', '<?php echo "index";');
        file_put_contents($this->rootDir . '/wp-login.php', '<?php echo "login";');
        file_put_contents($this->rootDir . '/wp-admin/admin.php', '<?php echo "admin";');
        file_put_contents($this->rootDir . '/wp-includes/version.php', '<?php echo "version";');
        file_put_contents($this->contentDir . '/plugins/example/plugin.php', '<?php echo "plugin";');

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $result = $scanner->runQuickScan(50, ['root', 'core-admin', 'core-includes']);

        self::assertSame(4, $result['files_total']);
        self::assertSame(4, $result['files_scanned']);
        self::assertSame('root,core-admin,core-includes', $result['scope']);
        self::assertArrayHasKey('wp-login.php', $repo->records);
        self::assertArrayHasKey('wp-admin/admin.php', $repo->records);
        self::assertArrayHasKey('wp-includes/version.php', $repo->records);
        self::assertArrayNotHasKey('wp-content/plugins/example/plugin.php', $repo->records);
    }

    public function testRootScopeReadsHtaccessContentsForConfigRules(): void
    {
        $repo = new MemoryScanRepository();
        file_put_contents($this->rootDir . '/.htaccess', "php_value auto_prepend_file /tmp/payload.php\n");

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $result = $scanner->runQuickScan(50, ['root']);

        self::assertSame(1, $result['issues_found']);
        self::assertContains('SX-SCAN-CONFIG-002', array_column($repo->issues, 'rule_id'));
    }

    public function testOfficialCoreHashMatchSuppressesFalsePositiveScannerIssues(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-core-hashes-' . bin2hex(random_bytes(6));
        $cleanDir = sys_get_temp_dir() . '/shieldx-core-clean-' . bin2hex(random_bytes(6));
        mkdir($cleanDir . '/wp-includes', 0777, true);

        $coreBody = '<?php $id = wp_insert_user(["user_login" => "svc_sync", "user_pass" => wp_generate_password(), "user_email" => "svc@example.test"]); update_user_meta($id, "wp_capabilities", ["administrator" => true]);';
        file_put_contents($this->rootDir . '/wp-includes/user.php', $coreBody);
        file_put_contents($cleanDir . '/wp-includes/user.php', $coreBody);
        file_put_contents($cleanDir . '/wp-includes/version.php', "<?php\n\$wp_version = '6.8.2';\n");

        $verifier = new CoreFileVerifier(new FileStorage($storageDir), $this->rootDir, '6.8.2', 'https://wordpress.org', $cleanDir);
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, $verifier);
        $result = $scanner->runQuickScan(50, ['core-includes']);

        self::assertSame(1, $result['files_scanned']);
        self::assertSame(0, $result['issues_found']);
        self::assertSame([], $repo->issues);
        self::assertArrayHasKey('wp-includes/user.php', $repo->records);

        (new FileStorage($storageDir))->remove();
        $this->removePath($cleanDir);
    }

    public function testIssue1297ChangedCoreFileSaysWhenOfficialFilesWereUnavailable(): void
    {
        foreach (['wp-includes/user.php' => true, 'wp-content/themes/shop/index.php' => false] as $path => $isCore) {
            $repo = new MemoryScanRepository();
            $storageDir = sys_get_temp_dir() . '/shieldx-core-hashes-' . bin2hex(random_bytes(6));
            @mkdir(dirname($this->rootDir . '/' . $path), 0777, true);
            file_put_contents($this->rootDir . '/' . $path, "<?php\n// new release\n");
            $repo->records[$path] = ['file_hash' => hash('sha256', 'old'), 'file_size' => 3, 'last_modified' => '2026-01-01 00:00:00', 'scan_time' => '2026-01-01 00:00:00'];
            $GLOBALS['shieldx_test_current_user_can'] = false;
            try {
                $verifier = new CoreFileVerifier(new FileStorage($storageDir), $this->rootDir, '6.8.2');
                (new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, $verifier))->runQuickScan(50, [$isCore ? 'core-includes' : 'themes']);
            } finally {
                unset($GLOBALS['shieldx_test_current_user_can']);
                (new FileStorage($storageDir))->remove();
            }
            $issues = array_column($repo->issues, null, 'rule_id');
            self::assertArrayHasKey('SX-SCAN-INTEGRITY-001', $issues, 'The change itself must still be reported.');
            self::assertSame($isCore, strpos($issues['SX-SCAN-INTEGRITY-001']['evidence'], 'official WordPress files were unavailable') !== false);
        }
    }

    public function testUnchangedOfficialCoreFileResolvesStaleScannerIssue(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-core-hashes-' . bin2hex(random_bytes(6));
        $cleanDir = sys_get_temp_dir() . '/shieldx-core-clean-' . bin2hex(random_bytes(6));
        mkdir($cleanDir . '/wp-includes', 0777, true);

        $coreBody = '<?php $id = wp_insert_user(["user_login" => "svc_sync", "user_pass" => wp_generate_password(), "user_email" => "svc@example.test"]); update_user_meta($id, "wp_capabilities", ["administrator" => true]);';
        file_put_contents($this->rootDir . '/wp-includes/user.php', $coreBody);
        file_put_contents($cleanDir . '/wp-includes/user.php', $coreBody);
        file_put_contents($cleanDir . '/wp-includes/version.php', "<?php\n\$wp_version = '6.8.2';\n");

        $hash = (string) hash_file('sha256', $this->rootDir . '/wp-includes/user.php');
        $modified = gmdate('Y-m-d H:i:s', (int) filemtime($this->rootDir . '/wp-includes/user.php'));
        $repo->records['wp-includes/user.php'] = [
            'file_hash' => $hash,
            'file_size' => strlen($coreBody),
            'last_modified' => $modified,
            'scan_time' => gmdate('Y-m-d H:i:s'),
        ];
        $repo->activeIssuePaths[] = 'wp-includes/user.php';

        $verifier = new CoreFileVerifier(new FileStorage($storageDir), $this->rootDir, '6.8.2', 'https://wordpress.org', $cleanDir);
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, $verifier);
        $result = $scanner->runQuickScan(50, ['core-includes']);

        self::assertSame(0, $result['files_scanned']);
        self::assertSame(1, $result['files_skipped']);
        self::assertSame(0, $result['issues_found']);
        self::assertContains('wp-includes/user.php', $repo->verifiedCoreResolvedPaths);
        self::assertSame([], $repo->activeIssuePaths);

        (new FileStorage($storageDir))->remove();
        $this->removePath($cleanDir);
    }

    public function testDatabaseScopeRunsDatabaseChecks(): void
    {
        $repo = new MemoryScanRepository();
        $wpdb = new LocalScannerFakeDatabaseWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<iframe src="https://bad.test/frame" width="0" height="0"></iframe>', 'autoload' => 'yes'],
        ];

        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, new DatabaseScanner($wpdb, [], 'https://example.com/'));
        $result = $scanner->runQuickScan(50, ['database']);

        self::assertSame('database', $result['scope']);
        self::assertSame(0, $result['files_total']);
        self::assertSame(1, $result['database_items_scanned']);
        self::assertSame(1, $result['database_issues_found']);
        self::assertContains('SX-DB-SCRIPT-001', array_column($repo->issues, 'rule_id'));
        self::assertContains('db:options:widget_text', $repo->resolvedPaths);
    }

    public function testQuickDatabaseScanContinuesAcrossAdminPolls(): void
    {
        $repo = new MemoryScanRepository();
        $wpdb = new LocalScannerFakeDatabaseWpdb();
        $wpdb->optionRows = [['option_name' => 'widget_text', 'option_value' => 'example', 'autoload' => 'yes']];
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, new DatabaseScanner($wpdb, []), null, null, $storage);
        $job = $scanner->startProgressiveScan(null, ['database']);
        $first = $scanner->runProgressiveScanBatch($job['scan_id']);
        self::assertSame('running', $first['status']);
        self::assertSame('posts', $first['database_phase']);
        self::assertSame(1, $first['database_items_scanned']);
        for ($i = 0; $i < 8 && $first['status'] === 'running'; $i++) {
            $first = $scanner->runProgressiveScanBatch($job['scan_id']);
        }
        self::assertSame('completed', $first['status']);
        self::assertSame(1, $first['result']['database_items_scanned']);
        self::assertSame(DatabaseScanner::ENGINE_VERSION, $first['result']['database_engine_version']);
        self::assertSame('quick', $first['result']['database_depth']);
    }

    public function testMixedScanChangesDurablePhaseOnlyAfterTheFileQueueDrains(): void
    {
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $jobs = new ResumableJobStore($storage);
        $database = new DatabaseScanner(new LocalScannerFakeDatabaseWpdb(), []);
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, $database, null, null, $storage);
        touch($this->contentDir . '/plugins/example/one.php');
        touch($this->contentDir . '/plugins/example/two.php');

        $id = $scanner->startProgressiveScan(null, ['plugins', 'database'])['scan_id'];
        self::assertSame('discovery', $jobs->read('scan', $id)['phase']);
        self::assertSame(1, $scanner->runProgressiveScanBatch($id, 1)['files_processed']);
        self::assertSame('files', $jobs->read('scan', $id)['phase']);
        self::assertSame(2, $scanner->runProgressiveScanBatch($id, 1)['files_processed']);
        self::assertSame('database', $jobs->read('scan', $id)['phase']);
    }

    public function testFailedHistoryWriteKeepsTheLastBatchRetryable(): void
    {
        $repo = new MemoryScanRepository();
        $repo->rejectHistory = true;
        $storage = new FileStorage($this->rootDir . '/history-test');
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage);
        file_put_contents($this->contentDir . '/plugins/example/file.php', '<?php echo "test";');
        $id = $scanner->startProgressiveScan(50, ['plugins'])['scan_id'];
        self::assertSame('paused', $scanner->runProgressiveScanBatch($id)['status']);
        self::assertArrayNotHasKey($id, $repo->finishedScans);
        $repo->rejectHistory = false;
        $done = $scanner->runProgressiveScanBatch($id);
        self::assertSame('completed', $done['status']);
        self::assertSame(1, $done['result']['files_scanned']);
    }
    public function testProgressiveScanProcessesFilesAcrossSmallBatches(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-scan-' . bin2hex(random_bytes(6));

        for ($index = 1; $index <= 5; $index++) {
            file_put_contents($this->contentDir . '/plugins/example/file-' . $index . '.php', '<?php echo "file ' . $index . '";');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $job = $scanner->startProgressiveScan(50, ['plugins']);
        self::assertSame('running', $job['status']);
        self::assertTrue($job['discovery_pending']);
        self::assertSame(0, $job['files_total']);
        self::assertSame(0, $job['files_processed']);

        $first = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 2, 5);
        self::assertSame('running', $first['status']);
        self::assertFalse($first['discovery_pending']);
        self::assertSame(5, $first['files_total']);
        self::assertSame(2, $first['files_processed']);

        $second = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 2, 5);
        self::assertSame('running', $second['status']);
        self::assertSame(4, $second['files_processed']);

        $third = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 2, 5);
        self::assertSame('completed', $third['status']);
        self::assertSame(100, $third['percent']);
        self::assertSame(5, $third['files_processed']);
        self::assertArrayHasKey('result', $third);
        self::assertSame(5, $third['result']['files_scanned']);
        self::assertSame(5, count($repo->records));
        self::assertSame('completed', $repo->finishedScans[(string) $job['scan_id']]['status']);
        self::assertSame([], glob($storageDir . '/jobs/scans/*.json') ?: []);

        (new FileStorage($storageDir))->remove();
    }

    public function testOversizedCheckpointIsPausedWithoutReadingOrDeletingIt(): void
    {
        $storageDir = $this->rootDir . '/private-storage';
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($storageDir));
        $job = $scanner->startProgressiveScan(50, ['plugins']);
        $path = $storageDir . '/jobs/scans/' . $job['scan_id'] . '.json';
        $handle = fopen($path, 'wb');
        self::assertTrue(ftruncate($handle, 177161551));
        fclose($handle);
        touch($path, time() - 7200);
        $before = memory_get_usage(true);

        $result = $scanner->runProgressiveScanBatch($job['scan_id']);

        self::assertSame('paused', $result['status']);
        self::assertTrue($result['recovery_required']);
        self::assertLessThan(8 * 1024 * 1024, memory_get_usage(true) - $before);
        $scanner->startProgressiveScan(50, ['plugins']);
        clearstatcache(true, $path);
        self::assertSame(177161551, filesize($path));
    }

    public function testLargeFindingSetStaysOutOfCheckpointAndRemainsFullyReadable(): void
    {
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $repo = new MemoryScanRepository();
        for ($i = 0; $i < 320; $i++) {
            file_put_contents($this->contentDir . '/uploads/2026/06/probe-' . $i . '.php', '<?php echo "fixture";');
        }
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage);
        $state = $scanner->startProgressiveScan(null, ['uploads'], 'shield-x-scan', false);
        $scanId = $state['scan_id'];
        $maxCheckpoint = 0;
        do {
            $state = $scanner->runProgressiveScanBatch($scanId, 40, 5);
            $path = $storage->baseDir() . '/jobs/scans/' . $scanId . '.json';
            if (is_file($path)) {
                clearstatcache(true, $path);
                $maxCheckpoint = max($maxCheckpoint, (int) filesize($path));
                $envelope = json_decode((string) file_get_contents($path), true);
                self::assertSame('shieldx-scan-v3', $envelope['format']);
                self::assertSame([], $envelope['state']['aggregate']['issues']);
                self::assertSame([], $envelope['state']['aggregate']['inspected_paths']);
            }
        } while ($state['status'] === 'running');
        self::assertSame('completed', $state['status']);
        self::assertSame(320, $state['files_processed']);
        self::assertSame(320, $state['result']['issues_found']);
        self::assertTrue($state['result']['issues_external']);
        self::assertCount(10, $state['result']['issues']);
        $all = array_merge(iterator_to_array($scanner->scanResultRecords($scanId, 'issues', 0, 200)), iterator_to_array($scanner->scanResultRecords($scanId, 'issues', 200, 200)));
        self::assertCount(320, $all);
        self::assertSame(array_count_values(array_column($all, 'severity')), $state['result']['severity_counts']);
        self::assertSame($state['result']['severity_counts'], $state['result']['file_severity_counts']);
        self::assertCount(320, array_unique(array_column($all, 'affected_path')));
        self::assertLessThan(65536, $maxCheckpoint);
    }

    public function testFileRemovedAfterDiscoveryCannotTrapAChunkInAnEndlessRetry(): void
    {
        $storage = new FileStorage($this->rootDir . '/private-storage');
        for ($i = 0; $i < 3; $i++) {
            file_put_contents($this->contentDir . '/plugins/example/probe-' . $i . '.php', '<?php echo "fixture";');
        }
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage);
        $job = $scanner->startProgressiveScan(null, ['plugins'], 'shield-x-scan', false);
        $first = $scanner->runProgressiveScanBatch($job['scan_id'], 1, 5);
        self::assertSame(1, $first['files_processed']);
        $read = new \ReflectionMethod(LocalScanner::class, 'readScanJob');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
        }
        $state = $read->invoke($scanner, $job['scan_id']);
        unlink($state['files'][1]);
        $last = $scanner->runProgressiveScanBatch($job['scan_id'], 2, 5);
        self::assertSame('completed', $last['status']);
        self::assertSame(3, $last['files_processed']);
        self::assertSame(2, $last['result']['files_scanned']);
        self::assertSame(1, $last['result']['files_skipped']);
    }

    public function testNewCheckpointTamperingIsRejectedWithoutLosingState(): void
    {
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage);
        $job = $scanner->startProgressiveScan(null, ['plugins']);
        $path = $storage->baseDir() . '/jobs/scans/' . $job['scan_id'] . '.json';
        $raw = str_replace('"cursor":0', '"cursor":1', (string) file_get_contents($path));
        file_put_contents($path, $raw);
        self::assertTrue($scanner->runProgressiveScanBatch($job['scan_id'])['recovery_required']);
        self::assertSame($raw, file_get_contents($path));
    }

    public function testBlockedJobRetirementPreservesCheckpointAndQueueExactly(): void
    {
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage);
        $job = $scanner->startProgressiveScan(null, ['plugins']);
        $path = $storage->baseDir() . '/jobs/scans/' . $job['scan_id'] . '.json';
        $raw = '{corrupt recoverable fixture';
        file_put_contents($path, $raw);
        $queue = str_replace('.json', '.files', $path);
        file_put_contents($queue, "recoverable queue\n");
        $result = $scanner->retireBlockedScan($job['scan_id'], 'Preserve corrupt fixture and restart safely.');
        self::assertSame(hash('sha256', $raw), $result['checkpoint_sha256']);
        self::assertSame($raw, file_get_contents($storage->baseDir() . '/' . $result['archive_ref'] . '/checkpoint.json'));
        self::assertSame("recoverable queue\n", file_get_contents($storage->baseDir() . '/' . $result['archive_ref'] . '/queue.files'));
        self::assertSame('failed', $scanner->runProgressiveScanBatch($job['scan_id'])['status']);
        $fresh = $scanner->startProgressiveScan(null, ['plugins']);
        self::assertSame('completed', $scanner->runProgressiveScanBatch($fresh['scan_id'])['status']);
    }

    public function testCorruptAndTamperedCheckpointsArePreserved(): void
    {
        $storageDir = $this->rootDir . '/private-storage';
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($storageDir));
        foreach (['{broken', '{"status":"running","job_checksum":"' . str_repeat('0', 64) . '"}'] as $raw) {
            $job = $scanner->startProgressiveScan(50, ['plugins']);
            $path = $storageDir . '/jobs/scans/' . $job['scan_id'] . '.json';
            file_put_contents($path, $raw);
            touch($path, time() - 7200);
            $result = $scanner->runProgressiveScanBatch($job['scan_id']);
            self::assertSame('paused', $result['status']);
            self::assertTrue($result['recovery_required']);
            $scanner->startProgressiveScan(50, ['plugins']);
            self::assertSame($raw, file_get_contents($path));
        }
    }

    public function testConcurrentWorkerAndReaperCannotEnterLockedCheckpoint(): void
    {
        $storageDir = $this->rootDir . '/private-storage';
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($storageDir));
        $job = $scanner->startProgressiveScan(50, ['plugins']);
        $path = $storageDir . '/jobs/scans/' . $job['scan_id'] . '.json';
        touch($path, time() - 7200);
        $before = file_get_contents($path);
        $lock = fopen($path . '.lock', 'c');
        self::assertTrue(flock($lock, LOCK_EX | LOCK_NB));
        try {
            $result = $scanner->runProgressiveScanBatch($job['scan_id']);
            self::assertSame('paused', $result['status']);
            $scanner->startProgressiveScan(50, ['plugins']);
            self::assertSame($before, file_get_contents($path));
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        self::assertSame('completed', $scanner->runProgressiveScanBatch($job['scan_id'])['status']);
    }

    public function testStartingProgressiveScanReapsExpiredRunningJobs(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-reap-' . bin2hex(random_bytes(6));
        file_put_contents($this->contentDir . '/plugins/example/file.php', '<?php echo "file";');

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $old = $scanner->startProgressiveScan(50, ['plugins']);
        $oldScanId = (string) $old['scan_id'];
        $jobPath = $storageDir . '/jobs/scans/' . $oldScanId . '.json';
        $queuePath = $storageDir . '/jobs/scans/' . $oldScanId . '.files';
        self::assertFileExists($jobPath);
        file_put_contents($queuePath, base64_encode('orphan.php') . "\n");
        touch($jobPath, time() - 7200);
        touch($queuePath, time() - 7200);

        $new = $scanner->startProgressiveScan(50, ['plugins']);

        self::assertNotSame($oldScanId, (string) $new['scan_id']);
        self::assertSame('failed', $repo->finishedScans[$oldScanId]['status']);
        self::assertStringContainsString('expired', $repo->finishedScans[$oldScanId]['results']['error']);
        $jobs = new ResumableJobStore(new FileStorage($storageDir));
        $expired = $jobs->read('scan', $oldScanId);
        self::assertSame('failed', $expired['status']);
        self::assertSame(0, $expired['lease_expires_at']);
        self::assertSame($repo->finishedScans[$oldScanId]['results']['error'], $expired['last_error']);
        self::assertSame('running', $jobs->read('scan', $new['scan_id'])['status']);
        self::assertFileDoesNotExist($jobPath);
        self::assertFileDoesNotExist($queuePath);
        self::assertSame([], $repo->failedRunningScansOlderThan);

        (new FileStorage($storageDir))->remove();
    }

    public function testProgressiveScanQueuesOnlyChangedFilesAfterBaseline(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-scan-' . bin2hex(random_bytes(6));

        for ($index = 1; $index <= 5; $index++) {
            file_put_contents($this->contentDir . '/plugins/example/file-' . $index . '.php', '<?php echo "file ' . $index . '";');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $scanner->runQuickScan(50, ['plugins']);
        file_put_contents($this->contentDir . '/plugins/example/file-3.php', '<?php echo "file 3 changed";');
        touch($this->contentDir . '/plugins/example/file-3.php', time() + 120);

        $job = $scanner->startProgressiveScan(50, ['plugins']);
        self::assertSame('running', $job['status']);
        self::assertTrue($job['discovery_pending']);
        self::assertSame(0, $job['files_total']);

        $finished = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 10, 5);
        self::assertSame('completed', $finished['status']);
        self::assertSame(100, $finished['percent']);
        self::assertArrayHasKey('result', $finished);
        self::assertSame(5, $finished['result']['files_total']);
        self::assertSame(1, $finished['result']['files_scanned']);
        self::assertSame(4, $finished['result']['files_skipped']);
        self::assertSame(1, $finished['result']['files_hash_checked']);

        (new FileStorage($storageDir))->remove();
    }

    public function testProgressiveShadowScanDefersMetadataSkipToBatches(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-shadow-scan-' . bin2hex(random_bytes(6));

        for ($index = 1; $index <= 5; $index++) {
            file_put_contents($this->contentDir . '/plugins/example/file-' . $index . '.php', '<?php echo "file ' . $index . '";');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $scanner->runQuickScan(50, ['plugins']);
        file_put_contents($this->contentDir . '/plugins/example/file-3.php', '<?php echo "file 3 changed";');
        touch($this->contentDir . '/plugins/example/file-3.php', time() + 120);

        $job = $scanner->startProgressiveScan(50, ['plugins'], 'shield-x-backup', false);
        self::assertSame('running', $job['status']);
        self::assertTrue($job['discovery_pending']);
        self::assertSame(0, $job['files_total']);

        $finished = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 10, 5);
        self::assertSame('completed', $finished['status']);
        self::assertSame(100, $finished['percent']);
        self::assertArrayHasKey('result', $finished);
        self::assertSame(5, $finished['result']['files_total']);
        self::assertSame(1, $finished['result']['files_scanned']);
        self::assertSame(4, $finished['result']['files_skipped']);
        self::assertSame(1, $finished['result']['files_hash_checked']);

        (new FileStorage($storageDir))->remove();
    }

    public function testProgressiveShadowScanUsesFastMetadataBatchByDefault(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-shadow-fast-' . bin2hex(random_bytes(6));

        for ($index = 1; $index <= 300; $index++) {
            file_put_contents($this->contentDir . '/plugins/example/file-' . $index . '.php', '<?php echo "file ' . $index . '";');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $scanner->runQuickScan(500, ['plugins']);

        $job = $scanner->startProgressiveScan(500, ['plugins'], 'shield-x-backup', false, 'shadow');
        self::assertTrue($job['discovery_pending']);
        self::assertSame(0, $job['files_total']);

        $finished = $scanner->runProgressiveScanBatch((string) $job['scan_id']);
        self::assertSame('completed', $finished['status']);
        self::assertArrayHasKey('result', $finished);
        self::assertSame(300, $finished['result']['files_total']);
        self::assertSame(300, $finished['result']['files_skipped']);
        self::assertSame(0, $finished['result']['files_hash_checked']);

        (new FileStorage($storageDir))->remove();
    }

    public function testProgressiveScanUpdatesBaselineWhenTouchedFileHashIsUnchanged(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-scan-touch-' . bin2hex(random_bytes(6));
        $file = $this->contentDir . '/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "same";');

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $scanner->runQuickScan(50, ['plugins']);
        touch($file, time() + 120);

        $job = $scanner->startProgressiveScan(50, ['plugins']);
        $finished = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 10, 5);
        self::assertSame('completed', $finished['status']);
        self::assertSame(1, $finished['result']['files_hash_checked']);
        self::assertSame(1, $finished['result']['files_hash_unchanged']);

        $secondJob = $scanner->startProgressiveScan(50, ['plugins']);
        $secondFinished = $scanner->runProgressiveScanBatch((string) $secondJob['scan_id'], 10, 5);
        self::assertSame('completed', $secondFinished['status']);
        self::assertSame(0, $secondFinished['result']['files_hash_checked']);
        self::assertSame(1, $secondFinished['result']['files_skipped']);

        (new FileStorage($storageDir))->remove();
    }

    public function testProgressiveShadowScanUpdatesBaselineWhenTouchedFileHashIsUnchanged(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-shadow-touch-' . bin2hex(random_bytes(6));
        $file = $this->contentDir . '/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "same";');

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $scanner->runQuickScan(50, ['plugins']);
        touch($file, time() + 120);

        $job = $scanner->startProgressiveScan(50, ['plugins'], 'shield-x-backup', false, 'shadow');
        $finished = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 10, 5);
        self::assertSame('completed', $finished['status']);
        self::assertSame(1, $finished['result']['files_hash_checked']);
        self::assertSame(1, $finished['result']['files_hash_unchanged']);

        $secondJob = $scanner->startProgressiveScan(50, ['plugins'], 'shield-x-backup', false, 'shadow');
        $secondFinished = $scanner->runProgressiveScanBatch((string) $secondJob['scan_id'], 10, 5);
        self::assertSame('completed', $secondFinished['status']);
        self::assertSame(0, $secondFinished['result']['files_hash_checked']);
        self::assertSame(1, $secondFinished['result']['files_skipped']);

        (new FileStorage($storageDir))->remove();
    }

    public function testProgressiveScanIgnoresLegacyFileCountCapForAllModes(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-shadow-large-' . bin2hex(random_bytes(6));
        $fileCount = 5001;

        for ($index = 1; $index <= $fileCount; $index++) {
            touch($this->contentDir . '/plugins/example/file-' . $index . '.php');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $normalJob = $scanner->startProgressiveScan(1, ['plugins'], 'shield-x-scan', false, 'scan');
        self::assertTrue($normalJob['discovery_pending']);
        $normalState = $scanner->runProgressiveScanBatch((string) $normalJob['scan_id'], 1, 5);
        self::assertSame($fileCount, $normalState['files_total']);
        self::assertFalse((bool) ($normalState['truncated'] ?? false));

        $shadowJob = $scanner->startProgressiveScan(1, ['plugins'], 'shield-x-backup', false, 'shadow');
        self::assertTrue($shadowJob['discovery_pending']);
        $shadowState = $scanner->runProgressiveScanBatch((string) $shadowJob['scan_id'], 1, 5);
        self::assertSame($fileCount, $shadowState['files_total']);
        self::assertSame($fileCount, $shadowState['files_discovered']);
        self::assertSame('shadow', $shadowState['scan_mode']);

        (new FileStorage($storageDir))->remove();
    }

    public function testFallbackQueueSurvivesCleanupAndShortQueueCanBeRetired(): void
    {
        $dir = sys_get_temp_dir() . '/shieldx-short-queue-' . bin2hex(random_bytes(6));
        for ($i = 0; $i < 2100; $i++) {
            touch($this->contentDir . '/plugins/example/file-' . $i . '.php');
        }
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir,
            $this->contentDir, null, null, null, new FileStorage($dir, true));
        $id = $scanner->startProgressiveScan(null, ['plugins'], 'shield-x-scan', false, 'shadow')['scan_id'];
        $scanner->runProgressiveScanBatch($id, 2, 5);
        $queue = glob($dir . '/jobs/scans/*.files')[0];
        touch($queue, time() - 7200);
        $scanner->startProgressiveScan(null, ['plugins']);
        self::assertFileExists($queue);
        file_put_contents($queue, '');
        $result = $scanner->runProgressiveScanBatch($id, 2, 5);
        self::assertTrue($result['recovery_required']);
        self::assertSame('paused', $scanner->runProgressiveScanBatch($id)['status']);
        self::assertTrue($scanner->retireBlockedScan($id, 'Queue damaged')['restart_required']);
    }

    public function testProgressiveScanKeepsLargeFileQueueOutOfJobJson(): void
    {
        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-progressive-external-queue-' . bin2hex(random_bytes(6));

        for ($index = 1; $index <= 2100; $index++) {
            touch($this->contentDir . '/plugins/example/file-' . $index . '.php');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );

        $job = $scanner->startProgressiveScan(LocalScanner::DEFAULT_MAX_FILES, ['plugins'], 'shield-x-backup', false, 'shadow');
        self::assertTrue($job['discovery_pending']);
        self::assertSame(0, $job['files_total']);

        $first = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 900, 5);
        self::assertSame('running', $first['status']);
        self::assertSame(900, $first['files_processed']);

        $jobFiles = glob($storageDir . '/jobs/scans/*.json') ?: [];
        $queueFiles = glob($storageDir . '/jobs/scans/*.files') ?: [];
        self::assertCount(1, $jobFiles);
        self::assertCount(1, $queueFiles);
        self::assertStringContainsString('"files":[]', (string) file_get_contents($jobFiles[0]));
        self::assertStringContainsString('"files_external":true', (string) file_get_contents($jobFiles[0]));

        $second = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 900, 5);
        self::assertSame('running', $second['status']);
        self::assertSame(1800, $second['files_processed']);

        $finished = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 900, 5);
        self::assertSame('completed', $finished['status']);
        self::assertSame(2100, $finished['files_processed']);
        self::assertSame(2100, $finished['result']['files_total']);
        self::assertSame([], glob($storageDir . '/jobs/scans/*.json') ?: []);
        self::assertSame([], glob($storageDir . '/jobs/scans/*.files') ?: []);

        (new FileStorage($storageDir))->remove();
    }

    public function testScheduledScanLeaseIsAtomicAndReleasedOnlyByItsOwner(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $previousTransients = $GLOBALS['shieldx_test_transients'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $settings = new ScheduledScanSettings();
        $first = new ScheduledScanRunner($scanner, $settings);
        $second = new ScheduledScanRunner($scanner, $settings);
        $acquire = new \ReflectionMethod(ScheduledScanRunner::class, 'acquireLock');
        $release = new \ReflectionMethod(ScheduledScanRunner::class, 'releaseOwnedLock');
        if (PHP_VERSION_ID < 80100) {
            $acquire->setAccessible(true);
            $release->setAccessible(true);
        }

        try {
            self::assertTrue($acquire->invoke($first, ScheduledScanSettings::TYPE_FILE));
            self::assertTrue(ScheduledScanRunner::isLocked(ScheduledScanSettings::TYPE_FILE));
            self::assertFalse($acquire->invoke($second, ScheduledScanSettings::TYPE_FILE));

            $release->invoke($second, ScheduledScanSettings::TYPE_FILE);
            self::assertTrue(ScheduledScanRunner::isLocked(ScheduledScanSettings::TYPE_FILE));

            $release->invoke($first, ScheduledScanSettings::TYPE_FILE);
            self::assertFalse(ScheduledScanRunner::isLocked(ScheduledScanSettings::TYPE_FILE));
            self::assertTrue($acquire->invoke($second, ScheduledScanSettings::TYPE_FILE));
        } finally {
            $release->invoke($first, ScheduledScanSettings::TYPE_FILE);
            $release->invoke($second, ScheduledScanSettings::TYPE_FILE);
            if ($previousOptions === null) {
                unset($GLOBALS['shieldx_test_options']);
            } else {
                $GLOBALS['shieldx_test_options'] = $previousOptions;
            }

            if ($previousTransients === null) {
                unset($GLOBALS['shieldx_test_transients']);
            } else {
                $GLOBALS['shieldx_test_transients'] = $previousTransients;
            }
        }
    }

    private function interruptedScan(?LocalScanner &$scanner = null): ScheduledScanRunner
    {
        foreach (['shieldx_test_options', 'shieldx_test_cron_events', 'shieldx_test_cron_mutations'] as $name) {
            $this->savedScanGlobals[$name] = $GLOBALS[$name] ?? null;
            $GLOBALS[$name] = [];
        }
        for ($i = 1; $i <= 1301; ++$i) {
            file_put_contents($this->contentDir . '/plugins/example/item-' . $i . '.php', '<?php echo ' . $i . ';');
        }
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir,
            $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
        $settings = new ScheduledScanSettings(['sections' => ['file' => ['enabled' => false, 'scopes' => ['plugins']]]]);
        return new ScheduledScanRunner($scanner, $settings);
    }

    public function testFinishedScanCannotBeReplayedAfterRefusedCursorDeletion(): void
    {
        $runner = $this->interruptedScan();
        $first = $runner->run(true);
        $id = $first['scan_id'];
        $key = 'shieldx_scheduled_scan_progress_file';
        $GLOBALS['shieldx_test_refused_deletes'] = [$key];
        try {
            self::assertSame('completed', $runner->run(true, 'file', $id)['status']);
            self::assertEmpty(get_option($key));
            ScheduledScanRunner::retryContinuation();
            self::assertFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]));
            self::assertSame('stale_continuation', $runner->run(true, 'file', $id)['reason']);
            self::assertSame($id, get_option('shieldx_scheduled_scan_last_run_file')['last_scan_id']);
        } finally {
            unset($GLOBALS['shieldx_test_refused_deletes']);
        }
    }

    public function testFinishedScanCannotBeReplayedWhenBothCleanupWritesFail(): void
    {
        $runner = $this->interruptedScan();
        $id = $runner->run(true)['scan_id'];
        $key = 'shieldx_scheduled_scan_progress_file';
        $GLOBALS['shieldx_test_refused_deletes'] = [$key];
        $GLOBALS['shieldx_test_refused_writes'] = [$key];
        try {
            self::assertSame('completed', $runner->run(true, 'file', $id)['status']);
            self::assertTrue(get_option($key)['retry_continuation']);
            ScheduledScanRunner::retryContinuation();
            self::assertFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]));
            self::assertSame('stale_continuation', $runner->run(true, 'file', $id)['reason']);
            self::assertSame('completed', get_option('shieldx_scheduled_scan_last_run_file')['last_status']);
        } finally {
            unset($GLOBALS['shieldx_test_refused_deletes'], $GLOBALS['shieldx_test_refused_writes']);
        }
    }

    public function testBoundContinuationCannotReplaceAMissingCheckpoint(): void
    {
        $runner = $this->interruptedScan();
        $id = str_repeat('a', 32);
        update_option('shieldx_scheduled_scan_progress_file', ['scan_id' => $id, 'forced' => true]);
        $result = $runner->run(true, 'file', $id);
        self::assertSame('failed', $result['status']);
        self::assertSame($id, $result['scan_id']);
        self::assertEmpty(get_option('shieldx_scheduled_scan_progress_file'));
        self::assertSame('failed', get_option('shieldx_scheduled_scan_last_run_file')['last_status']);
    }

    public function testFileLockContentionPreservesManualRetry(): void
    {
        $runner = $this->interruptedScan($scanner);
        $id = $runner->run(true)['scan_id'];
        $args = ['file', $id];
        wp_clear_scheduled_hook(ScheduledScanRunner::MANUAL_CONTINUATION, $args);
        $method = new \ReflectionMethod($scanner, 'lockScanJob');
        $method->setAccessible(true);
        $lock = $method->invoke($scanner, $id);
        try {
            self::assertSame('paused', $runner->run(true, 'file', $id)['status']);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        $state = get_option('shieldx_scheduled_scan_progress_file');
        self::assertTrue($state['forced']);
        self::assertTrue($state['retry_continuation']);
        self::assertSame('running', get_option('shieldx_scheduled_scan_last_run_file')['last_status']);
        self::assertNotFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, $args));
        wp_clear_scheduled_hook(ScheduledScanRunner::MANUAL_CONTINUATION, $args);
        ScheduledScanRunner::retryContinuation();
        self::assertNotFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, $args));
        self::assertSame('completed', $runner->run(true, 'file', $id)['status']);
    }

    public function testSkippedWorkerKeepsActiveScanHistory(): void
    {
        $runner = $this->interruptedScan();
        $id = $runner->run(true)['scan_id'];
        $before = get_option('shieldx_scheduled_scan_last_run_file');
        $method = new \ReflectionMethod($runner, 'acquireLock');
        $method->setAccessible(true);
        self::assertTrue($method->invoke($runner, 'file'));
        try {
            self::assertSame('lock_active', $runner->run(true, 'file', $id)['reason']);
            self::assertSame($before, get_option('shieldx_scheduled_scan_last_run_file'));
        } finally {
            delete_option('shieldx_scheduled_scan_lease_file');
        }
    }

    public function testRefusedScanHistoryWarnsWithoutChangingTheScanOutcome(): void
    {
        $runner = $this->interruptedScan();
        $id = $runner->run(true)['scan_id'];
        $GLOBALS['shieldx_test_refused_writes'] = ['shieldx_scheduled_scan_last_run_file'];
        try {
            $result = $runner->run(true, 'file', $id);
            self::assertSame('completed', $result['status']);
            self::assertTrue($result['history_save_failed'] ?? false);
            $method = new \ReflectionMethod(\ShieldX\Core\Plugin::class, 'schedulerRunResult');
            $method->setAccessible(true);
            $notice = $method->invoke(null, $result);
            self::assertFalse($notice['ok']);
            self::assertStringContainsString('history', $notice['message']);
            self::assertStringContainsString('completed', $notice['message']);
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
    }

    public function testScheduledFileScanContinuesProgressiveJobAcrossCronRuns(): void
    {
        $this->assertProgressiveScanContinues(false);
    }

    public function testManualScanContinuesOnlyItsOwnJobWithScheduleOff(): void
    {
        $this->assertProgressiveScanContinues(true);
    }

    public function testRejectedScanCursorDoesNotQueueAnUnresumableBatch(): void
    {
        $previous = $GLOBALS['shieldx_test_refused_writes'] ?? [];
        $GLOBALS['shieldx_test_refused_writes'][] = 'shieldx_scheduled_scan_progress_file';
        try {
            $this->assertProgressiveScanContinues(true, true);
        } finally {
            $GLOBALS['shieldx_test_refused_writes'] = $previous;
        }
    }

    public function testManualCompletionRetiresTheAutomaticBatchAndPreservesRecurrence(): void
    {
        $this->assertProgressiveScanContinues(false, false, true);
    }

    private function assertProgressiveScanContinues(bool $manual, bool $refused = false, bool $finishManually = false): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $previousTransients = $GLOBALS['shieldx_test_transients'] ?? null;
        $previousCronEvents = $GLOBALS['shieldx_test_cron_events'] ?? null;
        $previousCronMutations = $GLOBALS['shieldx_test_cron_mutations'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];

        $repo = new MemoryScanRepository();
        $storageDir = sys_get_temp_dir() . '/shieldx-scheduled-progressive-' . bin2hex(random_bytes(6));
        $fileCount = 1301;
        for ($index = 1; $index <= $fileCount; $index++) {
            file_put_contents($this->contentDir . '/plugins/example/scheduled-' . $index . '.php', '<?php echo "scheduled ' . $index . '";');
        }

        $scanner = new LocalScanner(
            $repo,
            new ScanRuleEngine(),
            $this->rootDir,
            $this->contentDir,
            null,
            null,
            null,
            new FileStorage($storageDir)
        );
        $settings = new ScheduledScanSettings([
            'sections' => [
                'file' => [
                    'enabled' => $manual ? '0' : '1',
                    'max_files' => $fileCount,
                    'scopes' => ['plugins'],
                    'email_reports_enabled' => '0',
                ],
            ],
        ]);
        $runner = new ScheduledScanRunner($scanner, $settings);

        try {
            if ($finishManually) {
                update_option(\ShieldX\Core\Activator::CORE_SCAN_SCHEDULES, 1);
                update_option(ScheduledScanSettings::OPTION_NAME, $settings->all());
                $next = time() + 86400;
                wp_schedule_event($next, 'daily', ScheduledScanRunner::HOOK, ['file']);
            }
            $first = $runner->run($manual, ScheduledScanSettings::TYPE_FILE);
            if ($refused) {
                self::assertSame('paused', $first['status']);
                self::assertSame('progress_write_failed', $first['reason']);
                self::assertSame([], $repo->startedScans);
                self::assertSame([], $GLOBALS['shieldx_test_cron_events']);
                self::assertSame('paused', get_option('shieldx_scheduled_scan_last_run_file')['last_status']);
                return;
            }
            self::assertSame('running', $first['status']);
            self::assertTrue((bool) ($first['scheduled_progressive'] ?? false));
            self::assertSame('scheduled_scan_continuing', $first['reason']);
            self::assertNotEmpty(get_option('shieldx_scheduled_scan_progress_file', []));
            self::assertContains('schedule_single', array_map(static function (array $mutation): string {
                return (string) ($mutation['operation'] ?? '');
            }, $GLOBALS['shieldx_test_cron_mutations']));

            $id = get_option('shieldx_scheduled_scan_progress_file')['scan_id'];
            if ($manual) {
                wp_clear_scheduled_hook(ScheduledScanRunner::HOOK, ['file']);
                self::assertNotFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]));
                self::assertSame('stale_continuation', $runner->run(true, 'file', 'stale')['reason']);
            }
            if (!$manual) {
                self::assertNotFalse(wp_next_scheduled(ScheduledScanRunner::HOOK, ['file', $id]));
            }
            $second = $runner->run($manual || $finishManually, 'file', $finishManually ? '' : $id);
            if ($finishManually) {
                self::assertFalse(wp_next_scheduled(ScheduledScanRunner::HOOK, ['file', $id]));
                self::assertSame($next, wp_next_scheduled(ScheduledScanRunner::HOOK, ['file']));
                self::assertSame('stale_continuation', $runner->run(false, 'file', $id)['reason']);
            }
            self::assertSame('completed', $second['status']);
            self::assertTrue((bool) ($second['scheduled_progressive'] ?? false));
            self::assertSame($fileCount, $second['files_total']);
            self::assertSame($fileCount, $second['files_scanned']);
            self::assertSame([], get_option('shieldx_scheduled_scan_progress_file', []));
        } finally {
            (new FileStorage($storageDir))->remove();
            if ($previousOptions === null) {
                unset($GLOBALS['shieldx_test_options']);
            } else {
                $GLOBALS['shieldx_test_options'] = $previousOptions;
            }
            if ($previousTransients === null) {
                unset($GLOBALS['shieldx_test_transients']);
            } else {
                $GLOBALS['shieldx_test_transients'] = $previousTransients;
            }
            if ($previousCronEvents === null) {
                unset($GLOBALS['shieldx_test_cron_events']);
            } else {
                $GLOBALS['shieldx_test_cron_events'] = $previousCronEvents;
            }
            if ($previousCronMutations === null) {
                unset($GLOBALS['shieldx_test_cron_mutations']);
            } else {
                $GLOBALS['shieldx_test_cron_mutations'] = $previousCronMutations;
            }
        }
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            @unlink($path);
            return;
        }

        $items = scandir($path);

        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $this->removePath($path . DIRECTORY_SEPARATOR . $item);
        }

        @rmdir($path);
    }
}

final class LocalScannerFakeDatabaseWpdb
{
    /** @var string */
    public $prefix = 'wp_';

    /** @var string */
    public $options = 'wp_options';

    /** @var string */
    public $posts = 'wp_posts';
    public $postmeta = 'wp_postmeta';
    public $comments = 'wp_comments';

    /** @var string */
    public $users = 'wp_users';

    /** @var string */
    public $usermeta = 'wp_usermeta';

    /** @var array<int,array<string,mixed>> */
    public $optionRows = [];

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $sql, $format = null): array
    {
        if (strpos($sql, 'FROM wp_options') !== false) {
            return $this->optionRows;
        }

        return [];
    }

    /**
     * Minimal wpdb-compatible placeholder expansion for the cursor-paged
     * database scanner queries used by this fixture.
     *
     * @param mixed ...$args
     */
    public function prepare(string $sql, ...$args): string
    {
        foreach ($args as $arg) {
            $replacement = is_int($arg) ? (string) $arg : "'" . addslashes((string) $arg) . "'";
            $sql = (string) preg_replace('/%[sdf]/', $replacement, $sql, 1);
        }

        return $sql;
    }
}

final class MemoryScanRepository extends ScanRepository
{
    public $rejectHistory = false;
    /** @var array<string,array<string,mixed>> */
    public $records = [];

    /** @var array<int,array<string,mixed>> */
    public $issues = [];

    /** @var array<int,string> */
    public $resolvedPaths = [];

    /** @var array<int,string> */
    public $activeIssuePaths = [];

    /** @var array<int,string> */
    public $verifiedCoreResolvedPaths = [];

    /** @var array<string,array<string,mixed>> */
    public $startedScans = [];

    /** @var array<string,array<string,mixed>> */
    public $finishedScans = [];

    /** @var array<int,array<string,string>> */
    public $failedRunningScansOlderThan = [];

    public function startScan(string $scanId, string $type): void
    {
        $this->startedScans[$scanId] = [
            'type' => $type,
        ];
    }

    /**
     * @param array<string,mixed> $results
     */
    public function finishScan(string $scanId, string $status, int $filesTotal, int $filesScanned, int $threatsFound, array $results): void
    {
        if ($this->rejectHistory) {
            throw new \RuntimeException('History write rejected');
        }
        $this->finishedScans[$scanId] = [
            'status' => $status,
            'files_total' => $filesTotal,
            'files_scanned' => $filesScanned,
            'threats_found' => $threatsFound,
            'results' => $results,
        ];
    }

    public function failRunningScansOlderThan(string $cutoffMysql, string $reason): void
    {
        $this->failedRunningScansOlderThan[] = [
            'cutoff' => $cutoffMysql,
            'reason' => $reason,
        ];
    }

    /**
     * @return array<string,mixed>|null
     */
    public function fileRecord(string $path): ?array
    {
        return $this->records[$path] ?? null;
    }

    /**
     * @param array<string,mixed> $file
     */
    public function refreshFileMetadata(array $file): void
    {
        $known = $this->records[$file['path']] ?? [];
        if (($known['file_hash'] ?? '') === $file['hash'] && ($known['engine_version'] ?? '') === ScanRuleEngine::ENGINE_VERSION) {
            $this->recordFileBaseline($file + ['engine_version' => ScanRuleEngine::ENGINE_VERSION]);
        }
    }

    public function recordFileBaseline(array $file): void
    {
        $path = (string) ($file['path'] ?? '');

        if ($path === '') {
            return;
        }

        $this->records[$path] = [
            'engine_version' => (string) ($file['engine_version'] ?? ''),
            'file_hash' => (string) ($file['hash'] ?? ''),
            'file_size' => (int) ($file['size'] ?? 0),
            'last_modified' => (string) ($file['modified_at'] ?? ''),
            'metadata_changed' => (string) ($file['metadata_changed_at'] ?? $file['modified_at'] ?? ''),
            'scan_time' => gmdate('Y-m-d H:i:s'),
        ];
    }

    /**
     * @param array<string,mixed> $issue
     */
    public function upsertIssue(array $issue): void
    {
        $this->issues[] = $issue;
    }

    /**
     * @param array<int,string> $activeThreatIds
     * @param array<int,string> $inspectedPaths
     */
    public function resolveScannerIssuesForInspectedPaths(array $activeThreatIds, array $inspectedPaths): void
    {
        $this->resolvedPaths = array_values(array_unique(array_merge($this->resolvedPaths, $inspectedPaths)));
    }

    public function resolveScannerIssuesFromResults(\ShieldX\Storage\ScanResultStore $results, array $completedPrefixes, int $cursor, string $scanStartedAt): array
    {
        foreach ($results->records('paths') as $item) {
            $this->resolvedPaths[] = (string) $item['path'];
        }

        return ['cursor' => $cursor, 'done' => true];
    }

    public function activeIssueCountForPath(string $path): int
    {
        return in_array($path, $this->activeIssuePaths, true) ? 1 : 0;
    }

    public function resolveVerifiedCoreFileIssues(string $path, int $userId = 0): int
    {
        if (!in_array($path, $this->activeIssuePaths, true)) {
            return 0;
        }

        $this->verifiedCoreResolvedPaths[] = $path;
        $this->activeIssuePaths = array_values(array_diff($this->activeIssuePaths, [$path]));

        return 1;
    }
}
