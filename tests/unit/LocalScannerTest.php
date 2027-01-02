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

    public function testIssue1393IgnoredFindingsAreNotCounted(): void
    {
        foreach (['bad.php', 'shell.php'] as $name) {
            file_put_contents($this->contentDir . '/uploads/2026/06/' . $name, '<?php @eval(base64_decode($_POST["x"])); // ' . $name);
        }
        foreach (['quick', 'progressive'] as $mode) {
            $repo = new MemoryScanRepository();
            $GLOBALS['shieldx_test_options']['shieldx_scanner_ignored_rules'] = [];
            $scan = function () use ($repo, $mode): array {
                $repo->records = [];
                $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
                if ($mode === 'quick') {
                    return $scanner->runQuickScan(50, 'uploads');
                }
                $state = $scanner->startProgressiveScan(50, 'uploads');
                for ($step = 0; $step < 20 && ($state['status'] ?? '') === 'running'; $step++) {
                    $state = $scanner->runProgressiveScanBatch((string) $state['scan_id'], 50, 5);
                }

                return $state['result'];
            };
            $all = $scan();
            $rules = array_column($repo->issues, 'rule_id');
            self::assertGreaterThan(2, count($rules));
            self::assertSame(count($rules), $all['issues_found'], $mode);

            $GLOBALS['shieldx_test_options']['shieldx_scanner_ignored_rules'] = [$rules[0]];
            $repo->issues = [];
            $some = $scan();
            $left = count(array_diff($rules, [$rules[0]]));
            self::assertGreaterThan(0, $left);
            self::assertSame($left, $some['issues_found'], $mode . ' counts every finding that is not ignored');
            self::assertCount(count($rules), $repo->issues, 'Ignored findings are still saved.');

            $GLOBALS['shieldx_test_options']['shieldx_scanner_ignored_rules'] = $rules;
            self::assertSame(0, $scan()['issues_found'], $mode);
        }
        unset($GLOBALS['shieldx_test_options']['shieldx_scanner_ignored_rules']);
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

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDiscoveryExcludesTheStorageOfOtherSitesOfTheNetwork(): void
    {
        $GLOBALS['shieldx_test_blogs'] = [1 => [], 2 => [], 3 => []];
        $GLOBALS['shieldx_test_blog'] = 1;
        if (!function_exists('is_multisite')) {
            eval('namespace {
                function is_multisite() { return true; }
                function get_main_network_id() { return 1; }
                function get_main_site_id($network = null) { return 1; }
                function get_site($id) { return isset($GLOBALS["shieldx_test_blogs"][$id]) ? (object) ["blog_id" => $id] : null; }
                function switch_to_blog($id) {
                    $GLOBALS["shieldx_test_blogs"][$GLOBALS["shieldx_test_blog"]] = $GLOBALS["shieldx_test_options"] ?? [];
                    $GLOBALS["shieldx_test_blog"] = $id;
                    $GLOBALS["shieldx_test_options"] = $GLOBALS["shieldx_test_blogs"][$id];
                }
                function restore_current_blog() { switch_to_blog(1); }
            }');
        }
        $uploads = $this->contentDir . '/uploads';
        $name = '/.shield-x-' . str_repeat('a', 32);
        $visible = [];
        $add = static function (string $file) {
            is_dir(dirname($file)) || mkdir(dirname($file), 0777, true);
            file_put_contents($file, '<?php echo 1;');

            return $file;
        };
        // The main site has a current folder, and the others have a current or an older one.
        foreach ([1 => $uploads . $name, 2 => $uploads . '/sites/2' . $name, 3 => $uploads . '/sites/3/.shield-x'] as $site => $folder) {
            switch_to_blog($site);
            (new FileStorage($folder, true))->ensure();
            restore_current_blog();
            // Copies of website files, and data that can quote an attack.
            $private = str_repeat('c', 32);
            foreach (['/shadow/files/ab/' . $private . '-a.shadow', '/restore-points/restore-1/files/x.php', '/restore-points/restore-1/files/.htaccess', '/restore-points/restore-1/manifest.json',
                '/quarantine/sx-1/x.php.quarantine', '/restore/htaccess-repair/20260101-000000-' . $private . '/.htaccess', '/addons/shieldx-scheduler/wp-config-backups/wp-config-1.bak',
                '/logs/' . $private . '-2026-01-01.log', '/logs/2026-01-01.log.1', '/scan-results/1/issues/a.json', '/cache/b.json', '/jobs-v2/scan/a/parts/1.part', '/db-backups/jobs/a/' . $private . '-1.json', '/cache/x.lock'] as $file) {
                $add($folder . $file);
            }
        }
        // Everything else in these folders can be planted.
        $planted = [];
        foreach (['shell.php', 'cache/x.php', 'quarantine/x.php', 'quarantine/sx-1/x.php', 'addons/a.php', 'tmp/t.php', 'jobs/j.php', 'restore-points/r.php', 'restore-points/restore-1/x.php', 'restore/a.php', 'other/o.php', 'other/o.json',
            'shadow/s.PHP', 'shadow/deep/s.php', 'shadow/s.pht', 'shadow/s.php56', 'shadow/files/shell.phtml', 'shadow/files/ab/x.php', 'logs/.htaccess', 'logs/.user.ini', 'logs/l.php.txt', 'logs/l.php.log', 'logs/shell.txt', 'logs/l.inc', '.user.ini'] as $file) {
            $planted[] = $add($uploads . '/sites/2' . $name . '/' . $file);
        }
        $planted[] = $add($uploads . '/sites/3/.shield-x/shadow/files/shell.phtml');
        // Folders that only have such a name.
        foreach (['/.shield-x/a.php', '/.shield-x-' . str_repeat('b', 32) . '/x.php', '/2026' . $name . '/x.php', '/sites/3' . $name . '/x.php', '/sites/4/.shield-x/x.php', '/sites/2/x.php'] as $file) {
            $visible[] = $add($uploads . $file);
        }
        $discover = new \ReflectionMethod(LocalScanner::class, 'discoverFiles');
        if (PHP_VERSION_ID < 80100) {
            $discover->setAccessible(true);
        }
        $own = dirname($this->rootDir) . '/shield-x-storage';
        foreach ([$own => [], $uploads . $name => [], $uploads . '/sites/2' . $name => array_slice($planted, 0, -1)] as $storage => $skipped) {
            $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($storage));
            foreach ([FileTypeSettings::CONTEXT_BACKUP => [], FileTypeSettings::CONTEXT_MALWARE => array_diff($planted, $skipped)] as $context => $more) {
                $files = $discover->invoke($scanner, 90, [['id' => 'uploads', 'absolute_path' => $uploads]], $context, true)['files'];
                // Every folder has an empty index.php, which the scan accepts.
                $files = array_values(array_filter($files, static function (string $file): bool {
                    return basename($file) !== 'index.php' && strpos((string) file_get_contents($file), 'SHIELD-X private storage') === false && basename($file) !== 'web.config';
                }));
                $expected = array_merge($visible, $more);
                sort($files);
                sort($expected);
                self::assertSame($expected, $files, $storage . ' ' . $context);
            }
        }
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

    public function testIssue1362PhpErrorLogMayHaveStackTracesRotateAndBeLarge(): void
    {
        $repo = new MemoryScanRepository();
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $line = "[21-Dec-2026 10:01:13 UTC] PHP Warning:  sample\n";
        $fatal = "[21-Dec-2026 10:01:14 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function x() in /srv/a.php:3\nStack trace:\n#0 /srv/b.php(4): include()\n#1 {main}\n\nNext Exception: again in /srv/a.php:4\nStack trace:\n#0 {main}\n  thrown in /srv/a.php on line 3\n"
            . "[21-Dec-2026 10:01:14 UTC] PHP Stack trace:\n[21-Dec-2026 10:01:14 UTC] PHP   1. {main}() /srv/a.php:0\n";
        $time = time();
        foreach (['wp-admin/error_log' => 'core-admin', 'error_log' => 'root'] as $path => $scope) {
            $file = $this->rootDir . '/' . $path;
            $scan = static function (string $contents) use ($file, $scanner, $scope, $repo, &$time): array {
                $repo->issues = [];
                file_put_contents($file, $contents);
                touch($file, $time += 10);
                $scanner->runQuickScan(50, $scope);

                return array_column($repo->issues, 'rule_id');
            };
            $scan($line);
            self::assertSame([], $scan($line . $fatal), $path);
            self::assertSame([], $scan($line . $fatal . str_repeat($fatal, 4000)), 'A log above 1 MB.');
            self::assertSame([], $scan($fatal), 'A new log after rotation.');
            self::assertSame(hash('sha256', $fatal), $repo->records[$path]['file_hash']);
            foreach ([$fatal . "free text\n", "#0 {main}\n" . $fatal, $fatal . '#0 no line end', $fatal . "#0 <?php x();\n"] as $bad) {
                self::assertContains('SX-SCAN-INTEGRITY-001', $scan($bad), $path . ': ' . substr($bad, -20));
                self::assertSame(hash('sha256', $fatal), $repo->records[$path]['file_hash'], 'A reported change must keep the old record.');
            }
            self::assertNotSame([], $scan($fatal . "#0 <?php eval(base64_decode(\$_POST['x']));\n"));
            unlink($file);
        }
        // Tracked only when the owner added the log file type.
        $file = $this->contentDir . '/debug.log';
        file_put_contents($file, $line . $fatal);
        self::assertTrue(\ShieldX\Scanner\ScanFile::isExpectedChange(['path' => 'wp-content/debug.log', 'absolute_path' => $file, 'size' => filesize($file)], (string) hash_file('sha256', $file), hash('sha256', $line), strlen($line)));
    }

    public function testIssue1362CleanCacheChangesAreNotReportedButMalwareThereIs(): void
    {
        foreach (['wp-content/cache/page/index.php', 'wp-content/upgrade/pack/index.php'] as $path) {
            $repo = new MemoryScanRepository();
            $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
            $file = $this->rootDir . '/' . $path;
            mkdir(dirname($file), 0777, true);
            file_put_contents($file, '<?php return array(1);');
            $scanner->runQuickScan(50, 'content-other');
            self::assertArrayHasKey($path, $repo->records);

            $clean = '<?php return array(1, 2);';
            file_put_contents($file, $clean);
            touch($file, time() + 10);
            $scanner->runQuickScan(50, 'content-other');
            self::assertSame([], array_column($repo->issues, 'rule_id'));
            self::assertSame(hash('sha256', $clean), $repo->records[$path]['file_hash']);

            file_put_contents($file, "<?php eval(base64_decode(\$_POST['x']));");
            touch($file, time() + 20);
            $scanner->runQuickScan(50, 'content-other');
            $rules = array_column($repo->issues, 'rule_id');
            self::assertContains('SX-SCAN-INTEGRITY-001', $rules);
            self::assertGreaterThan(1, count(array_unique($rules)));
            self::assertSame(hash('sha256', $clean), $repo->records[$path]['file_hash']);
            unlink($file);
        }
    }

    public function testIssue1362AMalwareFindingInAnEarlierPartOfALargeCacheFileKeepsTheChangeReported(): void
    {
        $repo = new MemoryScanRepository();
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $path = 'wp-content/cache/page/large.php';
        $file = $this->rootDir . '/' . $path;
        mkdir(dirname($file), 0777, true);
        file_put_contents($file, '<?php return 1;');
        $scanner->runQuickScan(50, 'content-other');
        file_put_contents($file, "<?php eval(base64_decode(\$_POST['x']));\n" . str_repeat("\$a = 1; // cached page\n", 200000));
        touch($file, time() + 10);
        $scanner->runQuickScan(50, 'content-other');
        self::assertContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
        self::assertSame(hash('sha256', '<?php return 1;'), $repo->records[$path]['file_hash']);
    }

    public function testIssue1359AChangeAfterAPluginUpdateNamesTheOutdatedHashes(): void
    {
        $path = 'wp-content/plugins/example/example.php';
        file_put_contents($this->rootDir . '/' . $path, "<?php\n// 1.0\n");
        $storage = new FileStorage($this->rootDir . '/private');
        $version = '1.0';
        $make = function () use ($storage, &$version): \ShieldX\Scanner\PluginFileVerifier {
            return new \ShieldX\Scanner\PluginFileVerifier($storage, $this->rootDir, $this->contentDir . '/plugins', static function () use (&$version): array {
                return ['example/example.php' => ['Name' => 'Example', 'Version' => $version]];
            }, static function (): object {
                throw new \RuntimeException('WordPress.org is not available.');
            });
        };
        $make()->trustInstalledPluginVersion('example');
        $repo = new MemoryScanRepository();
        $scan = function () use ($repo, $make): void {
            (new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, null, $make()))->runQuickScan(50, 'plugins');
        };
        $scan();
        $version = '2.0';
        file_put_contents($this->rootDir . '/' . $path, "<?php\n// 2.0\n");
        touch($this->rootDir . '/' . $path, time() + 10);
        $scan();
        $evidence = implode(' ', array_column($repo->issues, 'evidence'));
        self::assertContains('SX-SCAN-INTEGRITY-001', array_column($repo->issues, 'rule_id'));
        self::assertStringContainsString('updated from version 1.0 to 2.0', $evidence);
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

    public function testFirstScanUsesOfficialPluginAndThemePackagesOnlyForTheirOwnFiles(): void
    {
        if (!class_exists(\ZipArchive::class)) {
            self::markTestSkipped('Requires ZipArchive.');
        }
        $storage = new FileStorage($this->rootDir . '/private');
        $packages = new \ShieldX\Scanner\PluginFileVerifier($storage, $this->rootDir, $this->contentDir . '/plugins', static function (): array {
            return ['example/example.php' => ['Name' => 'Example', 'Version' => '1.0']];
        }, static function (): object {
            return (object) ['versions' => ['1.0' => 'https://downloads.wordpress.org/plugin/example.1.0.zip']];
        }, static function (string $url, string $file): void {
            $zip = new \ZipArchive();
            $zip->open($file, \ZipArchive::CREATE);
            $name = strpos($url, '/theme/') !== false ? 'site' : 'example';
            $zip->addFromString($name . '/style.css', '/* Version: 1.0 */');
            $zip->addFromString($name . '/' . $name . '.php', '<?php return 1;');
            $zip->addFromString($name . '/clean.php', '<?php return 3;');
            $zip->close();
        });
        $themes = new \ShieldX\Scanner\ThemeFileVerifier($storage, $packages, ['site' => '1.0'], static function (): object {
            return (object) ['slug' => 'site', 'versions' => ['1.0' => 'https://downloads.wordpress.org/theme/site.1.0.zip']];
        });
        $paths = ['plugins/example' => 'example', 'themes/site' => 'site'];
        foreach ($paths as $folder => $name) {
            file_put_contents($this->contentDir . '/' . $folder . '/' . $name . '.php', '<?php return 2;');
            file_put_contents($this->contentDir . '/' . $folder . '/extra.php', '<?php return 1;');
            file_put_contents($this->contentDir . '/' . $folder . '/clean.php', '<?php return 3;');
            file_put_contents($this->contentDir . '/' . $folder . '/data.json', '{}');
        }
        $previous = new MemoryScanRepository();
        (new LocalScanner($previous, new ScanRuleEngine(), $this->rootDir, $this->contentDir))->runQuickScan(50, ['plugins', 'themes']);
        self::assertArrayHasKey('wp-content/themes/site/site.php', $previous->records);
        $packages->prepareAllInstalled(true);
        $themes->refreshHashesFor('wp-content/themes/site/site.php');
        $repo = new MemoryScanRepository();
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage, $packages, null, null, null, $themes);
        $scanner->runQuickScan(50, ['plugins', 'themes']);
        self::assertEqualsCanonicalizing(['SX-SCAN-PLUGIN-001', 'SX-SCAN-PLUGIN-002', 'SX-SCAN-THEME-001', 'SX-SCAN-THEME-002'], array_column($repo->issues, 'rule_id'));
        $repeat = new LocalScanner($previous, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, $storage, $packages, null, null, null, $themes);
        $repeat->runQuickScan(50, ['plugins', 'themes']);
        self::assertEqualsCanonicalizing(array_column($repo->issues, 'rule_id'), array_column($previous->issues, 'rule_id'));
        foreach ($paths as $folder => $name) {
            self::assertArrayHasKey('wp-content/' . $folder . '/clean.php', $repo->records);
            self::assertArrayNotHasKey('wp-content/' . $folder . '/' . $name . '.php', $repo->records);
            self::assertArrayNotHasKey('wp-content/' . $folder . '/extra.php', $repo->records);
        }
    }

    public function testReplacedImageDoesNotInheritDiscoveryProbe(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $image = $this->contentDir . '/photo.jpg';
        $allowed = new \ReflectionMethod($scanner, 'fileTypeAllowed');
        $payload = new \ReflectionMethod($scanner, 'filePayload');
        if (PHP_VERSION_ID < 80100) {
            $allowed->setAccessible(true);
            $payload->setAccessible(true);
        }
        file_put_contents($image, '<?php echo 1;');
        self::assertTrue($allowed->invoke($scanner, $image, 'malware'));
        file_put_contents($image, str_repeat('x', 13));
        $file = $payload->invoke($scanner, ['absolute_path' => $image, 'size' => 13], hash_file('sha256', $image));
        self::assertFalse($file['embedded_php']);
    }

    public function testFirstScanReportsUntrustedCoreAndEmbeddedImages(): void
    {
        $repo = new MemoryScanRepository();
        $clean = sys_get_temp_dir() . '/sx-reference-' . bin2hex(random_bytes(6));
        mkdir($clean . '/wp-includes', 0700, true);
        $storage = new FileStorage($clean . '/storage');
        file_put_contents($clean . '/wp-includes/version.php', '<?php');
        file_put_contents($clean . '/wp-includes/user.php', '<?php return 1;');
        foreach (['user.php', 'extra.php'] as $name) {
            file_put_contents($this->rootDir . '/wp-includes/' . $name, '<?php return 2;');
        }
        $verifier = new CoreFileVerifier($storage, $this->rootDir, '6.8.2', 'https://wordpress.org', $clean);
        $scanner = new LocalScanner($repo, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, $verifier);
        $scanner->runQuickScan(50, ['core-includes']);
        $rules = array_column($repo->issues, 'severity', 'rule_id');
        self::assertSame('critical', $rules['SX-SCAN-CORE-001'] ?? '');
        self::assertSame('high', $rules['SX-SCAN-CORE-003'] ?? '');
        self::assertArrayNotHasKey('wp-includes/user.php', $repo->records);
        foreach (['jpg' => 24000, 'ico' => 65534] as $ext => $size) {
            $image = $clean . '/photo.' . $ext;
            file_put_contents($image, str_repeat('x', $size) . "<?=" . "\xff\x00\xfe");
            self::assertFalse(\ShieldX\Scanner\ScanFile::hasEmbeddedPhp($image));
            file_put_contents($image, str_repeat('x', $size) . '<?' . '= $value ?>');
            self::assertTrue(\ShieldX\Scanner\ScanFile::hasEmbeddedPhp($image));
            file_put_contents($image, str_repeat('x', $size) . '<?php echo 1;');
            self::assertTrue(\ShieldX\Scanner\ScanFile::hasEmbeddedPhp($image));
        }
        $this->removePath($clean);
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

    /** @return array{0:LocalScanner,1:LocalScannerFakeDatabaseWpdb} */
    private function databaseOnlyScanner(): array
    {
        $wpdb = new LocalScannerFakeDatabaseWpdb();
        $wpdb->optionRows = [['option_name' => 'widget_text', 'option_value' => 'example', 'autoload' => 'yes']];
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, new DatabaseScanner($wpdb, []), null, null, $storage);

        return [$scanner, $wpdb];
    }

    /** @return mixed */
    private function savedJob(LocalScanner $scanner, string $method, $argument)
    {
        $call = new \ReflectionMethod(LocalScanner::class, $method);
        if (PHP_VERSION_ID < 80100) {
            $call->setAccessible(true);
        }

        return $call->invoke($scanner, $argument);
    }

    public function testDatabaseBudgetReadsSeveralPagesInOneBatch(): void
    {
        foreach (['quick', 'deep'] as $depth) {
            $results = [];
            foreach ([0.0, 4.0] as $seconds) {
                [$scanner] = $this->databaseOnlyScanner();
                $id = $scanner->startProgressiveScan(null, ['database'], 'shield-x-scan', true, 'scan', $depth)['scan_id'];
                for ($batches = 1; $batches < 20; ++$batches) {
                    $state = $scanner->runProgressiveScanBatch($id, 400, 8, $seconds);
                    if ($state['status'] !== 'running') {
                        break;
                    }
                }
                self::assertSame('completed', $state['status']);
                $results[] = [$batches, $state['result']['database_items_scanned'], $state['result']['database_depth'], $state['result']['database_status'] ?? ''];
            }
            self::assertGreaterThan(1, $results[0][0]);
            self::assertSame(1, $results[1][0], 'All pages fit in one budget.');
            self::assertSame(array_slice($results[0], 1), array_slice($results[1], 1), 'Coverage must not depend on the budget.');
            self::assertSame($depth, $results[1][2]);
        }
    }

    public function testFailedPageKeepsThePagesReadBeforeItInTheSameBatch(): void
    {
        [$scanner, $wpdb] = $this->databaseOnlyScanner();
        $id = $scanner->startProgressiveScan(null, ['database'])['scan_id'];
        $wpdb->failingTable = 'wp_posts';
        self::assertSame('paused', $scanner->runProgressiveScanBatch($id, 400, 8, 4.0)['status']);
        $saved = $this->savedJob($scanner, 'readScanJob', $id);
        self::assertSame('posts', $saved['database_state']['phase']);
        self::assertSame(1, $saved['database_state']['items_scanned']);
        self::assertSame('running', $saved['database_state']['status']);

        $wpdb->failingTable = '';
        $wpdb->optionReads = 0;
        $done = $scanner->runProgressiveScanBatch($id, 400, 8, 4.0);
        self::assertSame('completed', $done['status']);
        self::assertSame(1, $done['result']['database_items_scanned']);
        self::assertSame(0, $wpdb->optionReads, 'A saved page is not read again.');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCorePackageIsDownloadedInABatchOfItsOwn(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['core_download_requests'] = 0;
        // Every download fails, as on a site without outside access.
        eval('function wp_remote_get($url, $args = []) { ++$GLOBALS["core_download_requests"]; return ["response" => ["code" => 503], "body" => ""]; }');
        foreach (['a', 'b', 'c'] as $name) {
            file_put_contents($this->rootDir . '/wp-includes/' . $name . '.php', '<?php // ' . $name);
        }
        $storage = new FileStorage($this->rootDir . '/private-storage');
        $version = '6.8.3';
        $make = function () use ($storage, &$version): LocalScanner {
            return new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null,
                new CoreFileVerifier($storage, $this->rootDir, $version), $storage);
        };
        $id = $make()->startProgressiveScan(null, ['core-includes'])['scan_id'];

        $state = $make()->runProgressiveScanBatch($id);
        self::assertSame('running', $state['status']);
        self::assertSame(0, $GLOBALS['core_download_requests'], 'The batch stops before the download.');
        self::assertSame('core:6.8.3:en_US', $this->savedJob($make(), 'readScanJob', $id)['wanted_package']['key']);

        $make()->runProgressiveScanBatch($id);
        $requests = $GLOBALS['core_download_requests'];
        self::assertGreaterThan(0, $requests);
        self::assertArrayNotHasKey('wanted_package', $this->savedJob($make(), 'readScanJob', $id));

        $done = $make()->runProgressiveScanBatch($id);
        self::assertSame('completed', $done['status']);
        self::assertSame(3, $done['result']['files_scanned'], 'A failed download must not skip files.');
        self::assertSame($requests, $GLOBALS['core_download_requests'], 'A failed download is not repeated in the same scan.');

        // A server that stops the download gets one more try, then the scan continues without the package.
        $id = $make()->startProgressiveScan(null, ['core-includes'])['scan_id'];
        $make()->runProgressiveScanBatch($id);
        $job = $this->savedJob($make(), 'readScanJob', $id);
        $job['package_attempts'] = ['core:6.8.3:en_US' => 2];
        unset($job['wanted_package']);
        $this->savedJob($make(), 'writeScanJob', $job);
        self::assertSame('completed', $make()->runProgressiveScanBatch($id)['status']);
        self::assertSame($requests, $GLOBALS['core_download_requests']);

        // A file that was partly read waits as well, and keeps its place.
        $id = $make()->startProgressiveScan(null, ['core-includes'])['scan_id'];
        $make()->runProgressiveScanBatch($id);
        $job = $this->savedJob($make(), 'readScanJob', $id);
        $path = $job['wanted_package']['path'];
        unset($job['wanted_package']);
        $job['stream_resume'] = ['path' => $path, 'offset' => 5, 'hash' => hash_file('sha256', $this->rootDir . '/' . $path), 'engine_version' => ScanRuleEngine::ENGINE_VERSION];
        $this->savedJob($make(), 'writeScanJob', $job);
        $make()->runProgressiveScanBatch($id);
        $saved = $this->savedJob($make(), 'readScanJob', $id);
        self::assertSame($path, $saved['wanted_package']['path']);
        self::assertSame($job['stream_resume'], $saved['stream_resume']);
        self::assertSame($requests, $GLOBALS['core_download_requests']);
        $make()->runProgressiveScanBatch($id);
        $done = $make()->runProgressiveScanBatch($id);
        self::assertSame('completed', $done['status']);
        self::assertSame(3, $done['result']['files_scanned']);
        $requests = $GLOBALS['core_download_requests'];

        // WordPress is updated between the request for a package and its download, and again after a failed download.
        $id = $make()->startProgressiveScan(null, ['core-includes'])['scan_id'];
        $make()->runProgressiveScanBatch($id);
        $version = '6.8.4';
        $make()->runProgressiveScanBatch($id);
        self::assertSame($requests, $GLOBALS['core_download_requests'], 'The old package is not downloaded.');
        $make()->runProgressiveScanBatch($id);
        self::assertSame('core:6.8.4:en_US', $this->savedJob($make(), 'readScanJob', $id)['wanted_package']['key']);
        $make()->runProgressiveScanBatch($id);
        self::assertGreaterThan($requests, $GLOBALS['core_download_requests']);
        $version = '6.8.5';
        $make()->runProgressiveScanBatch($id);
        self::assertSame('core:6.8.5:en_US', $this->savedJob($make(), 'readScanJob', $id)['wanted_package']['key']);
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

    public function testSkippedFilesNeverExceedTheTotal(): void
    {
        file_put_contents($this->contentDir . '/plugins/example/one.php', '<?php echo 1;');
        file_put_contents($this->contentDir . '/plugins/example/two.php', '<?php echo 2;');
        foreach (range(1, 5) as $index) {
            file_put_contents($this->contentDir . '/plugins/example/image-' . $index . '.png', 'image');
        }
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir,
            $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
        $quick = $scanner->runQuickScan(50, ['plugins']);
        $job = $scanner->startProgressiveScan(50, ['plugins']);
        $progressive = $scanner->runProgressiveScanBatch((string) $job['scan_id'], 10, 5)['result'];

        self::assertSame([2, 2, 0, 5], [$quick['files_total'], $quick['files_scanned'], $quick['files_skipped'], $quick['files_excluded']]);
        self::assertSame([2, 0, 2, 5], [$progressive['files_total'], $progressive['files_scanned'], $progressive['files_skipped'], $progressive['files_excluded']]);
    }

    public function testEachScheduledRunLogsTheCostOfItsStages(): void
    {
        $this->interruptedScan($scanner);
        $storage = new FileStorage($this->rootDir . '/storage');
        $settings = new ScheduledScanSettings(['sections' => ['file' => ['enabled' => false, 'scopes' => ['plugins']]]]);
        $logger = new \ShieldX\Security\AuditLogger($storage);
        $runner = new ScheduledScanRunner($scanner, $settings, $logger);
        $id = $runner->run(true)['scan_id'];
        self::assertSame('completed', $runner->run(true, 'file', $id)['status']);
        $logger->flush();

        $records = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->rootDir . '/storage', \FilesystemIterator::SKIP_DOTS)) as $file) {
            foreach (file($file->getPathname()) as $line) {
                $record = strpos($line, '"scan.run_measured"') !== false ? json_decode($line, true) : null;
                if (is_array($record)) {
                    $records[] = $record['context'];
                }
            }
        }
        self::assertSame(['running', 'completed'], array_column($records, 'status'));
        self::assertSame([$id, $id], array_column($records, 'scan_id'));
        self::assertSame(1301, $records[1]['files_total']);
        self::assertArrayHasKey('discovery', $records[0]['stages']);
        self::assertArrayHasKey('unchanged_check', $records[0]['stages']);
        foreach ($records as $record) {
            self::assertGreaterThan(0, $record['stages']['rules']['calls']);
            self::assertEqualsWithDelta($record['seconds'], array_sum(array_column($record['stages'], 'seconds')), 0.3);
        }
        self::assertArrayHasKey('checkpoint', $records[0]['stages']);
        self::assertArrayHasKey('finish', $records[1]['stages']);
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

    /** @return array{0:string,1:string} The ID and checkpoint path of the scheduled scan. */
    private function scheduledJob(): array
    {
        $id = (string) (get_option('shieldx_scheduled_scan_progress_file')['scan_id'] ?? '');

        return [$id, $this->rootDir . '/storage/jobs/scans/' . $id . '.json'];
    }

    public function testIssue1310BlockedScheduledScanIsReportedAndTheNextRunStartsANewScan(): void
    {
        $runner = $this->interruptedScan();
        self::assertSame('running', $runner->run(true)['status'], 'Control: a healthy scan continues.');
        [$id, $checkpoint] = $this->scheduledJob();
        file_put_contents($checkpoint . '.blocked', 'x');

        $blocked = $runner->run(true);
        self::assertSame('failed', $blocked['status']);
        self::assertSame('scan_blocked', $blocked['reason']);
        self::assertSame($id, $blocked['scan_id']);
        self::assertNotSame('', $blocked['error']);
        self::assertSame('failed', get_option('shieldx_scheduled_scan_last_run_file')['last_status']);
        self::assertEmpty(get_option('shieldx_scheduled_scan_progress_file'));
        self::assertFileExists($checkpoint, 'The blocked scan must stay available for review.');

        $next = $runner->run(true);
        self::assertSame('completed', $next['status']);
        self::assertNotSame($id, $next['scan_id']);
    }

    public function testIssue1310TemporaryDatabaseFaultIsRetriedFromTheCheckpoint(): void
    {
        $this->interruptedScan();
        $repository = new class extends ScanRepository {
            /** @var int */
            public $faults = 1;

            public function resolveScannerIssuesFromResults(\ShieldX\Storage\ScanResultStore $results, array $completedPrefixes, int $cursor, string $scanStartedAt): array
            {
                if ($this->faults-- > 0) {
                    throw new \ShieldX\Scanner\TemporaryScanFailure('Scan result reconciliation update failed.');
                }

                return ['cursor' => $cursor, 'done' => true];
            }
        };
        $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
        $runner = new ScheduledScanRunner($scanner, new ScheduledScanSettings(['sections' => ['file' => ['enabled' => false, 'scopes' => ['plugins']]]]));
        $id = $runner->run(true)['scan_id'];
        $paused = $runner->run(true, 'file', $id);
        self::assertSame('paused', $paused['status']);
        self::assertStringContainsString('reconciliation update failed', $paused['error']);
        self::assertNotFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]));
        self::assertSame('completed', $runner->run(true, 'file', $id)['status']);

        // A fault that never ends must not retry for ever.
        $repository->faults = 1000;
        $id = $runner->run(true)['scan_id'];
        for ($i = 0; $i < 10 && ($last = $runner->run(true, 'file', $id))['status'] === 'paused'; ++$i) {
            continue;
        }
        self::assertSame('failed', $last['status']);
        self::assertSame('scan_blocked', $last['reason']);
        self::assertLessThanOrEqual(6, $i);
    }

    /** Run a scan that the server stops at a moment inside it: everything saved after that moment is undone. */
    private function stoppedRun(LocalScanner $scanner, ScheduledScanRunner $runner, object $repository, string $moment, array $args): void
    {
        $storage = $this->rootDir . '/storage';
        $saved = [];
        $repository->hooks = [$moment => function () use (&$saved, $storage): void {
            if ($saved === []) {
                $saved = [$GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_cron_events'], $this->storedFiles($storage)];
            }
        }];
        $runner->run(...$args);
        $repository->hooks = [];
        self::assertNotSame([], $saved, 'The run did not reach the moment.');
        self::assertNotEmpty($saved[0]['shieldx_scheduled_scan_lease_file'] ?? [], 'The run still held its lock.');
        [$GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_cron_events'], $files] = $saved;
        // The lock of a stopped run expires.
        unset($GLOBALS['shieldx_test_options']['shieldx_scheduled_scan_lease_file']);
        foreach ($this->storedFiles($storage) as $path => $contents) {
            isset($files[$path]) ?: unlink($path);
        }
        foreach ($files as $path => $contents) {
            file_put_contents($path, $contents);
        }
        $scanner->releaseMemory();
    }

    /** @return array<string,string> */
    private function storedFiles(string $root): array
    {
        $files = [];
        if (is_dir($root)) {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $file) {
                $files[$file->getPathname()] = (string) file_get_contents($file->getPathname());
            }
        }

        return $files;
    }

    /** @return array{0:LocalScanner,1:ScheduledScanRunner,2:object} */
    private function stoppableScan(): array
    {
        $this->interruptedScan();
        $repository = new class extends ScanRepository {
            /** @var array<string,callable> */
            public $hooks = [];

            public function startScan(string $scanId, string $type): void
            {
                isset($this->hooks['start']) && ($this->hooks['start'])();
            }

            public function fileRecord(string $path): ?array
            {
                isset($this->hooks['file']) && ($this->hooks['file'])();

                return null;
            }

            public function resolveScannerIssuesFromResults(\ShieldX\Storage\ScanResultStore $results, array $completedPrefixes, int $cursor, string $scanStartedAt): array
            {
                return ['cursor' => $cursor, 'done' => true];
            }
        };
        $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));

        return [$scanner, new ScheduledScanRunner($scanner, new ScheduledScanSettings(['sections' => ['file' => ['enabled' => false, 'scopes' => ['plugins']]]])), $repository];
    }

    public function testIssue1454AScanThatTheServerStoppedIsContinued(): void
    {
        foreach (['start', 'file'] as $moment) {
            [$scanner, $runner, $repository] = $this->stoppableScan();
            $this->stoppedRun($scanner, $runner, $repository, $moment, [true]);
            [$id] = $this->scheduledJob();
            self::assertNotSame('', $id);
            self::assertFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]));
            // The run could not write its own history. The hourly repair says what happened and plans the next run.
            sleep(1);
            ScheduledScanRunner::retryContinuation();
            self::assertNotFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]), $moment);
            self::assertSame('paused', get_option('shieldx_scheduled_scan_last_run_file')['last_status'], $moment);
            for ($i = 0, $result = $runner->run(true, 'file', $id); $result['status'] === 'running' && $i < 5; ++$i) {
                $result = $runner->run(true, 'file', $result['scan_id']);
            }
            self::assertSame('completed', $result['status'], $moment . ' ' . ($result['error'] ?? '') . ($result['reason'] ?? ''));
            // A finished scan is not started again.
            ScheduledScanRunner::retryContinuation();
            self::assertEmpty(get_option('shieldx_scheduled_scan_progress_file'));
            self::assertSame('stale_continuation', $runner->run(true, 'file', $id)['reason']);
        }
    }

    public function testIssue1454ARunThatStillWorksIsNotStartedTwice(): void
    {
        [, $runner, $repository] = $this->stoppableScan();
        $planned = null;
        $second = null;
        $repository->hooks = ['file' => function () use (&$planned, &$second, $runner): void {
            if ($planned === null) {
                $planned = false;
                ScheduledScanRunner::retryContinuation();
                [$id] = $this->scheduledJob();
                $planned = wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]);
                $second = (clone $runner)->run(true, 'file', $id)['status'];
            }
        }];
        $runner->run(true);
        self::assertFalse($planned);
        self::assertSame('skipped', $second);
    }

    public function testIssue1454AScanThatAlwaysDiesStopsAfterFiveRuns(): void
    {
        [$scanner, $runner, $repository] = $this->stoppableScan();
        $this->stoppedRun($scanner, $runner, $repository, 'file', [true]);
        [$id] = $this->scheduledJob();
        for ($run = 2; $run <= 5; ++$run) {
            $this->stoppedRun($scanner, $runner, $repository, 'file', [true, 'file', $id]);
            self::assertSame($run, get_option('shieldx_scheduled_scan_progress_file')['stopped_runs']);
        }
        $result = $runner->run(true, 'file', $id);
        self::assertSame('failed', $result['status']);
        self::assertSame('runs_stopped', $result['reason']);
        self::assertSame('failed', get_option('shieldx_scheduled_scan_last_run_file')['last_status']);
        self::assertEmpty(get_option('shieldx_scheduled_scan_progress_file'));
        wp_clear_scheduled_hook(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]);
        ScheduledScanRunner::retryContinuation();
        self::assertFalse(wp_next_scheduled(ScheduledScanRunner::MANUAL_CONTINUATION, ['file', $id]));
        // The next planned scan starts fresh.
        self::assertSame('running', $runner->run(true)['status']);
        self::assertArrayNotHasKey('stopped_runs', get_option('shieldx_scheduled_scan_progress_file'));
    }

    public function testIssue1454StopsThatStillMakeProgressDoNotCount(): void
    {
        [$scanner, $runner, $repository] = $this->stoppableScan();
        $this->stoppedRun($scanner, $runner, $repository, 'file', [true]);
        [$id, $checkpoint] = $this->scheduledJob();
        $state = get_option('shieldx_scheduled_scan_progress_file');
        update_option('shieldx_scheduled_scan_progress_file', ['stopped_runs' => 5, 'progress_mark' => 'earlier'] + $state);
        self::assertFileExists($checkpoint);
        self::assertContains($runner->run(true, 'file', $id)['status'], ['running', 'completed']);
        // A state saved by 2.8.4 has no count.
        update_option('shieldx_scheduled_scan_progress_file', ['scan_id' => $id, 'type' => 'file', 'retry_continuation' => false, 'forced' => true, 'updated_at' => 'x']);
        self::assertNotSame('runs_stopped', $runner->run(true, 'file', $id)['reason'] ?? '');
    }

    public function testIssue1457AnUnusualFileDoesNotStopTheScan(): void
    {
        mkdir($this->contentDir . '/plugins/aaa-clean', 0755, true);
        mkdir($this->contentDir . '/plugins/zzz-last', 0755, true);
        file_put_contents($this->contentDir . '/plugins/aaa-clean/a.php', '<?php $tab = sanitize_key($_GET["tab"]); $line = "$class::$method($args) $a->$b($c)"; copy($a, $b);');
        file_put_contents($this->contentDir . '/plugins/zzz-last/z.php', '<?php ev' . 'al($_POST["x"]);');
        $result = $this->finishScan(new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir));
        self::assertSame('completed', $result['status'] ?? '', (string) wp_json_encode($result));
        $found = array_column($result['issues'] ?? $result['findings'] ?? [], 'affected_path', 'rule_id');
        self::assertStringEndsWith('plugins/zzz-last/z.php', $found['SX-SCAN-MALWARE-012'] ?? '');
        self::assertStringNotContainsString('aaa-clean', implode(' ', $found));
    }

    public function testIssue1468StatusDoesNotCountFiles(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $full = array_column($scanner->summary()['scopes'], null, 'key') ?: $scanner->summary()['scopes'];
        $status = array_column($scanner->statusSummary()['scopes'], null, 'key') ?: $scanner->statusSummary()['scopes'];
        self::assertSame(array_keys($full), array_keys($status));
        foreach ($full as $key => $scope) {
            $names = array_keys($scope);
            $kept = array_keys($status[$key]);
            sort($names);
            sort($kept);
            self::assertSame($names, $kept, 'The answer keeps its fields.');
            self::assertSame(empty($scope['database']) ? null : 0, $status[$key]['file_count']);
        }
        foreach (['Core/Plugin.php' => 'status', 'WPCLI/ScanCommand.php' => 'status'] as $file => $method) {
            $code = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/' . $file);
            self::assertSame(1, preg_match('~function ' . $method . '\([^{]*\{(.*?)\n    \}~s', $code, $match));
            self::assertStringContainsString('statusSummary()', $match[1]);
            self::assertStringNotContainsString('canner()->summary()', $match[1]);
        }
    }

    public function testIssue1311FullScanClosesFindingsOfDeletedFilesOnly(): void
    {
        $repository = new class extends ScanRepository {
            /** @var array<int,string> */
            public $open = [];

            public function resolveAbsentFileIssues(callable $isAbsent, int $cursor, string $scanStartedAt): array
            {
                $this->open = array_values(array_filter($this->open, static function (string $path) use ($isAbsent): bool {
                    return !$isAbsent($path);
                }));

                return ['cursor' => $cursor, 'done' => true];
            }
        };
        $scan = function () use ($repository): array {
            $repository->open = ['wp-content/plugins/example/gone.php', 'wp-content/plugins/removed/x.php', 'wp-content/plugins/example/here.php', 'wp-content/uploads/2026/06/gone.php', 'db:users:2', 'plugin:example'];
            $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
            $job = $scanner->startProgressiveScan(null, ['plugins']);
            for ($i = 0; $i < 20 && ($job['status'] ?? '') === 'running'; ++$i) {
                $job = $scanner->runProgressiveScanBatch($job['scan_id']);
            }

            return $job;
        };
        file_put_contents($this->contentDir . '/plugins/example/here.php', '<?php echo 1;');
        self::assertSame('completed', $scan()['status']);
        self::assertSame(['wp-content/plugins/example/here.php', 'wp-content/uploads/2026/06/gone.php', 'db:users:2', 'plugin:example'], $repository->open);

        // An empty plugins folder can be a drive that is not mounted.
        $this->removePath($this->contentDir . '/plugins');
        mkdir($this->contentDir . '/plugins');
        $scan();
        self::assertCount(6, $repository->open);
    }

    public function testIssue1313EmojiNamesAreEncodedWhenAColumnCannotStoreThem(): void
    {
        $previous = $GLOBALS['wpdb'] ?? null;
        $wpdb = new class {
            /** @var string */
            public $prefix = 'wp_';

            /** @var string */
            public $charset = 'utf8mb4';

            /** @var array<string,mixed> */
            public $columns = [];

            /** @return mixed */
            public function get_col_charset(string $table, string $column)
            {
                return $this->columns[$table . '.' . $column] ?? false;
            }
        };
        $GLOBALS['wpdb'] = $wpdb;
        try {
            $name = "\u{1F4C4} caf\u{E9}.php";
            foreach ([['utf8mb3', 'utf8mb4'], ['utf8', 'utf8'], ['utf8mb4', 'utf8mb3']] as [$threats, $files]) {
                $wpdb->columns = ['wp_shieldx_threats.affected_path' => $threats, 'wp_shieldx_files.file_path' => $files];
                $stored = \ShieldX\Scanner\ScanFile::encode($name);
                self::assertSame("{xF0}{x9F}{x93}{x84} caf\u{E9}.php", $stored);
                self::assertSame($name, \ShieldX\Scanner\ScanFile::decode($stored));
            }
            foreach (['utf8mb4', false] as $charset) {
                $wpdb->columns = ['wp_shieldx_threats.affected_path' => $charset, 'wp_shieldx_files.file_path' => $charset];
                self::assertSame($name, \ShieldX\Scanner\ScanFile::encode($name));
            }
        } finally {
            $GLOBALS['wpdb'] = $previous;
        }
    }

    public function testIssue1313OneNameThatTheDatabaseRefusesDoesNotStopTheScan(): void
    {
        $repository = new class extends ScanRepository {
            /** @var bool */
            public $down = false;

            /** @var array<int,string> */
            public $found = [];

            /** @var int */
            private $failures = 0;

            public function storageFailures(): int
            {
                return $this->failures;
            }

            public function activeScannerIssuePaths(array $paths): array
            {
                if ($this->down || preg_grep('~\xF0~', $paths)) {
                    ++$this->failures;
                    return [];
                }

                return array_values(array_intersect($this->found, $paths));
            }

            public function upsertIssue(array $issue): void
            {
                $this->found[] = $issue['affected_path'];
            }
        };
        $scan = function () use ($repository): array {
            $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
            $job = $scanner->startProgressiveScan(null, ['uploads']);
            for ($i = 0; $i < 20 && ($job['status'] ?? '') === 'running'; ++$i) {
                $job = $scanner->runProgressiveScanBatch($job['scan_id']);
            }

            return $job;
        };
        $folder = $this->contentDir . '/uploads/2026/06/';
        foreach (["\u{1F4C4}.php", "\u{1F4C5}.php", "caf\u{E9}.php", 'plain.php'] as $name) {
            file_put_contents($folder . $name, '<?php system($_GET["c"]);');
        }
        self::assertSame('completed', $scan()['status']);
        foreach (["\u{1F4C4}.php", "\u{1F4C5}.php", "caf\u{E9}.php", 'plain.php'] as $name) {
            self::assertContains('wp-content/uploads/2026/06/' . $name, $repository->found);
        }
        $lookup = new \ReflectionMethod(LocalScanner::class, 'knownActiveIssuePaths');
        if (PHP_VERSION_ID < 80100) {
            $lookup->setAccessible(true);
        }
        $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir);
        $repository->found = ['a.php', "\u{E9}.php"];
        $active = $lookup->invoke($scanner, ['a.php', 'b.php', "\u{1F4C4}.php", "\u{E9}.php", "\u{E8}.php"]);
        sort($active);
        self::assertSame(['a.php', "\u{E9}.php", "\u{1F4C4}.php"], $active);

        // A real outage must still pause the scan.
        $repository->down = true;
        foreach ([['a.php', "\u{E9}.php"], ["\u{E9}.php"], ['a.php']] as $paths) {
            try {
                $lookup->invoke($scanner, $paths);
                self::fail('A database outage was hidden.');
            } catch (\ShieldX\Scanner\TemporaryScanFailure $error) {
                self::assertStringContainsString('open scanner findings', $error->getMessage());
            }
        }
    }

    public function testIssue1313OddNamesAreStoredReversiblyAndARefusedFindingMakesTheScanPartial(): void
    {
        $repository = new class extends ScanRepository {
            /** @var array<string,string> */
            public $paths = [];

            /** @var bool */
            public $refuse = false;

            /** @var array<int,string> */
            public $baselines = [];

            /** @var int */
            private $failures = 0;

            public function storageFailures(): int
            {
                return $this->failures;
            }

            public function upsertIssue(array $issue): void
            {
                if ($this->refuse) {
                    ++$this->failures;
                    return;
                }
                $this->paths[$issue['affected_path']] = $issue['rule_id'];
            }

            public function recordFileBaseline(array $file): void
            {
                $this->baselines[] = (string) $file['path'];
            }
        };
        $scan = function () use ($repository): array {
            $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
            $job = $scanner->startProgressiveScan(null, ['uploads']);
            for ($i = 0; $i < 20 && ($job['status'] ?? '') === 'running'; ++$i) {
                $job = $scanner->runProgressiveScanBatch($job['scan_id']);
            }

            return $job;
        };
        $folder = $this->contentDir . '/uploads/2026/06/';
        foreach (["caf\xe9.php", 'plain.php', '{xE9}.php'] as $name) {
            file_put_contents($folder . $name, '<?php system($_GET["c"]);');
        }
        self::assertSame('completed', $scan()['status']);
        $stored = array_keys($repository->paths);
        sort($stored);
        self::assertSame(['wp-content/uploads/2026/06/caf{xE9}.php', 'wp-content/uploads/2026/06/plain.php', 'wp-content/uploads/2026/06/{x7B}xE9}.php'], $stored);
        foreach ($stored as $path) {
            self::assertFileExists($this->rootDir . '/' . \ShieldX\Scanner\ScanFile::decode($path));
        }

        $repository->refuse = true;
        $repository->baselines = [];
        $job = $scan();
        self::assertSame('partial', $job['status']);
        self::assertStringContainsString('could not be saved', $job['error'] ?? $job['result']['error']);
        self::assertSame([], $repository->baselines, 'A file with an unsaved finding must be scanned again.');
    }

    public function testIssue1327DiscoveryContinuesAfterAKilledRequestAndForJobsOfTheOldVersion(): void
    {
        $this->interruptedScan($scanner);
        $scanId = $scanner->startProgressiveScan(null, ['plugins'])['scan_id'];
        $read = new \ReflectionMethod(LocalScanner::class, 'readScanJob');
        $write = new \ReflectionMethod(LocalScanner::class, 'writeScanJob');
        $discover = new \ReflectionMethod(LocalScanner::class, 'continueDiscovery');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
            $write->setAccessible(true);
            $discover->setAccessible(true);
        }
        $job = $read->invoke($scanner, $scanId);
        self::assertTrue($job['discovery_pending']);
        self::assertArrayNotHasKey('discovery', $job, 'A job of the old version has no saved progress either.');

        $steps = 0;
        while (!empty($job['discovery_pending']) && $steps < 100) {
            // A deadline in the past allows one step for each request.
            $job = $discover->invoke($scanner, $job, 0.0);
            $write->invoke($scanner, $job);
            ++$steps;
            if (!empty($job['discovery_pending'])) {
                foreach (glob($this->rootDir . '/storage/jobs/scans/' . $scanId . '.{folders,found,files}', GLOB_BRACE) ?: [] as $list) {
                    file_put_contents($list, "bm90IHNhdmVk\nhalf a li", FILE_APPEND);
                }
            }
        }
        self::assertGreaterThan(2, $steps, 'Discovery must take more than one request here.');
        self::assertSame(1301, $job['files_total']);

        for ($i = 0; $i < 100 && ($job['status'] ?? '') === 'running'; ++$i) {
            $job = $scanner->runProgressiveScanBatch($scanId);
        }
        self::assertSame('completed', $job['status']);
        self::assertSame(1301, $job['result']['files_scanned'] ?? $job['files_scanned']);
        self::assertSame([], glob($this->rootDir . '/storage/jobs/scans/' . $scanId . '.fo*'));
    }

    public function testIssue1327LargeShadowIndexCannotStopAMalwareScan(): void
    {
        file_put_contents($this->contentDir . '/plugins/example/a.php', '<?php echo 1;');
        $storage = new FileStorage($this->rootDir . '/storage');
        $limit = (string) ini_get('memory_limit');
        $scan = function () use ($storage): array {
            $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null,
                new FileShadowCopyManager($storage, $this->rootDir), null, $storage);
            $job = $scanner->startProgressiveScan(null, ['plugins']);
            for ($i = 0; $i < 20 && ($job['status'] ?? '') === 'running'; ++$i) {
                $job = $scanner->runProgressiveScanBatch($job['scan_id']);
            }

            return $job['result'] ?? $job;
        };
        try {
            ini_set('memory_limit', '384M');
            $normal = $scan();
            self::assertSame(['completed', 1, false], [$normal['status'], $normal['shadow_copies_created'], $normal['shadow_copies_skipped']]);

            file_put_contents($this->contentDir . '/plugins/example/b.php', '<?php echo 2;');
            $index = $this->rootDir . '/storage/shadow/index.json';
            $handle = fopen($index, 'c+b');
            ftruncate($handle, 200 * 1048576);
            fclose($handle);
            clearstatcache();
            $large = $scan();
            self::assertSame(['completed', 0, true], [$large['status'], $large['shadow_copies_created'], $large['shadow_copies_skipped']]);
            self::assertSame(2, $large['files_scanned']);
        } finally {
            ini_set('memory_limit', $limit);
        }
    }

    /** @return array<string,mixed> */
    private function finishScan(LocalScanner $scanner, $scopes = null, string $mode = 'scan'): array
    {
        $job = $scanner->startProgressiveScan(null, $scopes, $mode === 'shadow' ? 'shield-x-backup' : 'shield-x-scan', true, $mode);
        for ($i = 0; $i < 50 && ($job['status'] ?? '') === 'running'; ++$i) {
            $job = $scanner->runProgressiveScanBatch($job['scan_id']);
        }

        return $job['result'] ?? $job;
    }

    /** Run a callback while the shadow index is too large for the memory limit. */
    private function withoutShadowMemory(callable $run)
    {
        $index = $this->rootDir . '/storage/shadow/index.json';
        $saved = is_file($index) ? (string) file_get_contents($index) : null;
        $limit = (string) ini_get('memory_limit');
        ini_set('memory_limit', '384M');
        @mkdir(dirname($index), 0755, true);
        $handle = fopen($index, 'cb');
        ftruncate($handle, 200 * 1048576);
        fclose($handle);
        try {
            return $run();
        } finally {
            ini_set('memory_limit', $limit);
            unlink($index);
            if ($saved !== null) {
                file_put_contents($index, $saved);
            }
            clearstatcache();
        }
    }

    public function testDefect6ScopeFolderCreatedDuringDiscoveryCannotHideDeeperFiles(): void
    {
        $read = new \ReflectionMethod(LocalScanner::class, 'readScanJob');
        $write = new \ReflectionMethod(LocalScanner::class, 'writeScanJob');
        $discover = new \ReflectionMethod(LocalScanner::class, 'continueDiscovery');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
            $write->setAccessible(true);
            $discover->setAccessible(true);
        }
        mkdir($this->contentDir . '/plugins/example/lib/src', 0777, true);
        mkdir($this->rootDir . '/custom/deep', 0777, true);
        file_put_contents($this->contentDir . '/plugins/example/lib/src/shell.php', '<?php system($_GET["c"]);');
        file_put_contents($this->rootDir . '/custom/deep/shell.php', '<?php system($_GET["c"]);');

        // -1 is the control, 0 is before the first request, 3 is between two listing requests.
        foreach ([-1, 0, 3] as $createAt) {
            $repository = new MemoryScanRepository();
            $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
            $scanId = $scanner->startProgressiveScan()['scan_id'];
            $job = $read->invoke($scanner, $scanId);
            for ($step = 0; !empty($job['discovery_pending']) && $step < 200; ++$step) {
                if ($step === $createAt) {
                    mkdir($this->contentDir . '/mu-plugins');
                }
                $job = $discover->invoke($scanner, $job, 0.0);
                $write->invoke($scanner, $job);
                $job = $read->invoke($scanner, $scanId);
            }
            self::assertGreaterThan(4, $step);
            for ($i = 0; $i < 50 && ($job['status'] ?? '') === 'running'; ++$i) {
                $job = $scanner->runProgressiveScanBatch($scanId);
            }
            self::assertSame('completed', $job['status']);
            self::assertArrayHasKey('wp-content/plugins/example/lib/src/shell.php', $repository->records, 'Step ' . $createAt);
            self::assertArrayHasKey('custom/deep/shell.php', $repository->records, 'Step ' . $createAt);
            @rmdir($this->contentDir . '/mu-plugins');
        }
    }

    /** @dataProvider shadowScanModes */
    public function testDefect7SkippedShadowCopiesAreMadeLaterOnlyForTrustedFiles(string $mode): void
    {
        $this->savedScanGlobals['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        $folder = 'wp-content/plugins/example/';
        file_put_contents($this->rootDir . '/' . $folder . 'clean.php', '<?php echo 1;');
        file_put_contents($this->rootDir . '/' . $folder . 'forged.php', '<?php echo 2;');
        file_put_contents($this->rootDir . '/' . $folder . 'shell.php', '<?php system($_GET["c"]);');
        $storage = new FileStorage($this->rootDir . '/storage');
        $repository = new MemoryScanRepository();
        $shadows = new FileShadowCopyManager($storage, $this->rootDir);
        $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, $shadows, null, $storage);
        $copies = static function () use ($shadows, $folder): array {
            return array_values(array_filter(['clean', 'forged', 'shell'], static function (string $name) use ($shadows, $folder): bool {
                return $shadows->hasTrustedCopy($folder . $name . '.php');
            }));
        };

        foreach (['first', 'second'] as $run) {
            $low = $this->withoutShadowMemory(function () use ($scanner): array {
                return $this->finishScan($scanner);
            });
            self::assertSame(['completed', 0, true], [$low['status'], $low['shadow_copies_created'], $low['shadow_copies_skipped']], $run . ' scan without memory');
        }
        self::assertSame([], $copies());

        // The finding is open, and the content of forged.php differs from its baseline although time and size match.
        $repository->activeIssuePaths = [$folder . 'shell.php'];
        $repository->records[$folder . 'forged.php']['file_hash'] = str_repeat('a', 64);
        $trusted = $repository->records[$folder . 'clean.php'];
        $result = $this->finishScan($scanner, null, $mode);
        self::assertSame(['completed', 1, false], [$result['status'], $result['shadow_copies_created'], $result['shadow_copies_skipped']]);
        self::assertSame(['clean'], $copies());
        self::assertSame(1, $result['files_changed'], 'The forged file must be reported.');
        self::assertSame($trusted['file_hash'], $repository->records[$folder . 'clean.php']['file_hash']);
        self::assertSame($trusted['engine_version'], $repository->records[$folder . 'clean.php']['engine_version']);
        self::assertNotEmpty(get_option(LocalScanner::SHADOW_GAP_OPTION), 'shell.php still has no copy.');

        // The administrator closes the finding. The forged file stays without a trusted copy.
        $repository->activeIssuePaths = [];
        update_option(LocalScanner::SHADOW_GAP_OPTION, ['malware' => time() - 60]);
        self::assertSame(1, $this->finishScan($scanner)['shadow_copies_created']);
        self::assertSame(['clean', 'shell'], $copies());
        self::assertSame([], get_option(LocalScanner::SHADOW_GAP_OPTION, []), 'A clean scan of the whole site ends the search.');
    }

    /** @return array<string,array<int,string>> */
    public static function shadowScanModes(): array
    {
        return ['malware scan' => ['scan'], 'Backup page scan' => ['shadow']];
    }

    public function testDefect7PartialScopeKeepsTheGapAndASmallIndexNeedsLittleSpareMemory(): void
    {
        $this->savedScanGlobals['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [LocalScanner::SHADOW_GAP_OPTION => ['malware' => 1, 'backup' => 1]];
        file_put_contents($this->contentDir . '/plugins/example/a.php', '<?php echo 1;');
        $storage = new FileStorage($this->rootDir . '/storage');
        $new = function () use ($storage): LocalScanner {
            return new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, new FileShadowCopyManager($storage, $this->rootDir), null, $storage);
        };
        $this->finishScan($new(), ['plugins']);
        self::assertSame(['malware' => 1, 'backup' => 1], get_option(LocalScanner::SHADOW_GAP_OPTION));
        $this->finishScan($new(), null, 'shadow');
        self::assertSame(['malware' => 1], get_option(LocalScanner::SHADOW_GAP_OPTION), 'The Backup page scan does not enter every folder of the site root.');
        $this->finishScan($new());
        self::assertSame([], get_option(LocalScanner::SHADOW_GAP_OPTION, []));

        $fits = new \ReflectionMethod(LocalScanner::class, 'shadowIndexFits');
        if (PHP_VERSION_ID < 80100) {
            $fits->setAccessible(true);
        }
        $limit = (string) ini_get('memory_limit');
        unlink($this->rootDir . '/storage/shadow/index.json');
        try {
            foreach ([10 => true, 4 => false] as $spare => $expected) {
                ini_set('memory_limit', (string) (memory_get_usage(true) + $spare * 1048576));
                self::assertSame($expected, $fits->invoke($new()), $spare . ' MB spare');
            }
        } finally {
            ini_set('memory_limit', $limit);
        }
    }

    /** The scan after a plugin update has a fixed time limit. Making many old copies used it up before the changed file. */
    public function testIssue1327ScanAfterAnUpdateLeavesMissingCopiesToTheFullScan(): void
    {
        $this->savedScanGlobals['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        foreach (['a', 'z'] as $name) {
            file_put_contents($this->contentDir . '/plugins/example/' . $name . '.php', '<?php echo 1;');
        }
        $storage = new FileStorage($this->rootDir . '/storage');
        $repository = new MemoryScanRepository();
        $scanner = new LocalScanner($repository, new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, new FileShadowCopyManager($storage, $this->rootDir), null, $storage);
        $this->withoutShadowMemory(function () use ($scanner): void {
            $this->finishScan($scanner);
        });
        file_put_contents($this->contentDir . '/plugins/example/z.php', '<?php echo "changed";');

        $quick = $scanner->runQuickScan(null, ['plugins'], 'admin_change');
        self::assertSame([1, 0], [$quick['files_changed'], $quick['shadow_copies_created']]);
        self::assertNotEmpty(get_option(LocalScanner::SHADOW_GAP_OPTION));
        self::assertSame(1, $this->finishScan($scanner)['shadow_copies_created']);
    }

    /** An official update made before the copies were caught up must not end the search for missing copies. */
    public function testIssue1327OfficialUpdateWithoutACopyIsRemembered(): void
    {
        $this->savedScanGlobals['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        $storage = new FileStorage($this->rootDir . '/storage');
        $shadows = new FileShadowCopyManager($storage, $this->rootDir);
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, $shadows, null, $storage);
        $note = new \ReflectionMethod(LocalScanner::class, 'noteMissingCopy');
        if (PHP_VERSION_ID < 80100) {
            $note->setAccessible(true);
        }
        $file = $this->contentDir . '/plugins/example/a.php';
        file_put_contents($file, '<?php echo 1;');
        $hash = (string) hash_file('sha256', $file);
        $shadows->ensureTrusted('wp-content/plugins/example/a.php', $file, $hash);
        $note->invoke($scanner, 'wp-content/plugins/example/a.php', $hash);
        self::assertFalse(get_option(LocalScanner::SHADOW_GAP_OPTION, false));
        $note->invoke($scanner, 'wp-content/plugins/example/b.php', $hash);
        self::assertNotEmpty(get_option(LocalScanner::SHADOW_GAP_OPTION));
        self::assertSame(2, substr_count((string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Scanner/LocalScanner.php'), '$this->noteMissingCopy($path, $hash);'));
    }

    public function testDefect8ScanAfterAnAdminChangeReportsShadowChangesThatWereNotSaved(): void
    {
        $this->savedScanGlobals['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];
        $file = $this->contentDir . '/plugins/example/a.php';
        file_put_contents($file, '<?php echo 1;');
        $storage = new FileStorage($this->rootDir . '/storage');
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null,
            new FileShadowCopyManager($storage, $this->rootDir), null, $storage);
        self::assertFalse($scanner->runQuickScan(null, ['plugins'], 'admin_change')['shadow_copies_skipped']);

        file_put_contents($file, '<?php echo "changed";');
        $log = $this->rootDir . '/error.txt';
        $previousLog = (string) ini_get('error_log');
        ini_set('error_log', $log);
        try {
            $this->withoutShadowMemory(static function () use ($scanner): void {
                (new \ShieldX\Maintenance\AdminChangeShadowScanner($scanner))->afterUpgraderProcessComplete(null, ['type' => 'plugin', 'action' => 'update']);
            });
        } finally {
            ini_set('error_log', $previousLog);
        }
        $last = \ShieldX\Maintenance\AdminChangeShadowScanner::lastResult();
        self::assertSame(['completed', 0, true], [$last['status'], $last['pending'], $last['shadow_copies_skipped']]);
        self::assertStringContainsString('shadow changes', (string) file_get_contents($log));

        $next = $scanner->runQuickScan(null, ['plugins'], 'admin_change');
        self::assertSame([1, false], [$next['shadow_changes_pending'], $next['shadow_copies_skipped']], 'The change is recorded once there is enough memory.');
    }

    public function testDefect9OnlyOldBlockedJobsAreRemovedAndTheNewestTwoStay(): void
    {
        $scanner = new LocalScanner(new MemoryScanRepository(), new ScanRuleEngine(), $this->rootDir, $this->contentDir, null, null, null, new FileStorage($this->rootDir . '/storage'));
        $write = new \ReflectionMethod(LocalScanner::class, 'writeScanJob');
        $read = new \ReflectionMethod(LocalScanner::class, 'readScanJob');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
            $read->setAccessible(true);
        }
        $path = [];
        foreach (['locked', 'old', 'recent', 'newer', 'newest', 'damaged', 'paused', 'running'] as $name) {
            $id = $scanner->startProgressiveScan(null, ['plugins'])['scan_id'];
            $path[$name] = $this->rootDir . '/storage/jobs/scans/' . $id;
            file_put_contents($path[$name] . '.files', "cXVldWU=\n");
            if (!in_array($name, ['paused', 'running'], true)) {
                file_put_contents($path[$name] . '.json.blocked', '1');
            }
            if ($name === 'paused') {
                $write->invoke($scanner, ['status' => 'paused'] + $read->invoke($scanner, $id));
            }
        }
        file_put_contents($path['damaged'] . '.json', '{damaged');
        foreach ($path as $name => $base) {
            foreach (glob($base . '.*') as $file) {
                touch($file, in_array($name, ['recent', 'running'], true) ? time() - 60 : time() - 86400);
            }
        }
        $lock = fopen($path['locked'] . '.json.lock', 'c');
        self::assertTrue(flock($lock, LOCK_EX | LOCK_NB));
        $left = static function () use ($path): array {
            clearstatcache();
            return array_keys(array_filter($path, static function (string $base): bool {
                return is_file($base . '.json') && is_file($base . '.files');
            }));
        };
        $scanner->startProgressiveScan(null, ['plugins']);
        self::assertSame(['locked', 'recent', 'newer', 'newest', 'damaged', 'paused', 'running'], $left());
        self::assertSame([$path['old'] . '.json.lock'], glob($path['old'] . '.*'));
        flock($lock, LOCK_UN);
        fclose($lock);

        $scanner->startProgressiveScan(null, ['plugins']);
        self::assertSame(['recent', 'newer', 'newest', 'damaged', 'paused', 'running'], $left());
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

    /** @var string */
    public $failingTable = '';

    /** @var int */
    public $optionReads = 0;

    /** @var string */
    public $last_error = '';

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $sql, $format = null): array
    {
        $this->last_error = '';
        if ($this->failingTable !== '' && preg_match('/FROM ' . $this->failingTable . '\b/', $sql) === 1) {
            $this->last_error = 'forced';
            return [];
        }
        if (strpos($sql, 'FROM wp_options') !== false) {
            ++$this->optionReads;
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
