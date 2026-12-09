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

final class LocalScannerTest extends TestCase
{
    /** @var string */
    private $rootDir;

    /** @var string */
    private $contentDir;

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
        $this->removePath($this->rootDir);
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
        $expected = 'shieldx_scope_count_' . md5(
            $this->rootDir . '|uploads|' . $this->contentDir . '/uploads|.htaccess|.env'
        );

        self::assertSame($expected, $key);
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

    public function testScheduledFileScanContinuesProgressiveJobAcrossCronRuns(): void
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
                    'enabled' => '1',
                    'max_files' => $fileCount,
                    'scopes' => ['plugins'],
                    'email_reports_enabled' => '0',
                ],
            ],
        ]);
        $runner = new ScheduledScanRunner($scanner, $settings);

        try {
            $first = $runner->run(false, ScheduledScanSettings::TYPE_FILE);
            self::assertSame('running', $first['status']);
            self::assertTrue((bool) ($first['scheduled_progressive'] ?? false));
            self::assertSame('scheduled_scan_continuing', $first['reason']);
            self::assertNotEmpty(get_option('shieldx_scheduled_scan_progress_file', []));
            self::assertContains('schedule_single', array_map(static function (array $mutation): string {
                return (string) ($mutation['operation'] ?? '');
            }, $GLOBALS['shieldx_test_cron_mutations']));

            $second = $runner->run(false, ScheduledScanSettings::TYPE_FILE);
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
