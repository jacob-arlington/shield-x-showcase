<?php

declare(strict_types=1);

namespace {
    if (!function_exists('get_option')) {
        function get_option($name, $default = false)
        {
            return $GLOBALS['shieldx_test_options'][$name] ?? $default;
        }
    }

    if (!function_exists('update_option')) {
        function update_option($name, $value, $autoload = null): bool
        {
            $GLOBALS['shieldx_test_options'][$name] = $value;

            return true;
        }
    }

    if (!function_exists('__')) {
        function __($text, $domain = 'default')
        {
            return $text;
        }
    }

    if (!function_exists('admin_url')) {
        function admin_url($path = ''): string
        {
            return 'https://example.test/wp-admin/' . ltrim((string) $path, '/');
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\AdminChangeShadowScanner;
    use ShieldX\Maintenance\FileShadowCopyManager;
    use ShieldX\Scanner\LocalScanner;
    use ShieldX\Scanner\ScanRepository;
    use ShieldX\Scanner\ScanRuleEngine;
    use ShieldX\Storage\FileStorage;

    final class AdminChangeShadowScannerTest extends TestCase
    {
        /** @var string */
        private $rootDir;

        /** @var string */
        private $storageDir;

        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $this->rootDir = sys_get_temp_dir() . '/shieldx-admin-shadow-root-' . bin2hex(random_bytes(6));
            $this->storageDir = sys_get_temp_dir() . '/shieldx-admin-shadow-storage-' . bin2hex(random_bytes(6));
            mkdir($this->rootDir . '/wp-content/plugins/example', 0777, true);
            mkdir($this->rootDir . '/wp-content/themes/site', 0777, true);
            file_put_contents($this->rootDir . '/wp-content/plugins/example/plugin.php', '<?php echo "trusted";');
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_options']);
            (new FileStorage($this->storageDir))->remove();
            $this->removePath($this->rootDir);
        }

        public function testPluginUpdateHookCreatesReviewableShadowSession(): void
        {
            $repository = new AdminChangeMemoryScanRepository();
            $shadow = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
            $scanner = new LocalScanner(
                $repository,
                new ScanRuleEngine(),
                $this->rootDir,
                $this->rootDir . '/wp-content',
                null,
                $shadow
            );
            $scanner->runQuickScan(50, ['plugins']);

            $pluginFile = $this->rootDir . '/wp-content/plugins/example/plugin.php';
            file_put_contents($pluginFile, '<?php echo "updated by admin";');
            touch($pluginFile, time() + 120);

            $observer = new AdminChangeShadowScanner($scanner);
            $observer->afterUpgraderProcessComplete(null, [
                'type' => 'plugin',
                'action' => 'update',
                'plugin' => 'example/plugin.php',
            ]);

            $last = AdminChangeShadowScanner::lastResult();
            $recent = get_option(AdminChangeShadowScanner::RECENT_OPTION, []);
            $scanId = (string) ($last['scan_id'] ?? '');

            self::assertSame('completed', $last['status']);
            self::assertSame('upgrader', $last['source']);
            self::assertSame(['plugins'], $last['scopes']);
            self::assertStringContainsString('update plugin', (string) $last['label']);
            self::assertStringContainsString('example/plugin.php', (string) $last['label']);
            self::assertSame(1, $last['changes']);
            self::assertSame(1, $last['pending']);
            self::assertNotSame('', $scanId);
            self::assertSame($last, $recent[0]);
            self::assertStringContainsString('shieldx_shadow_scan=' . rawurlencode($scanId), AdminChangeShadowScanner::reviewUrl($last));
            self::assertCount(1, $shadow->changedForScan($scanId));
            self::assertSame('wp-content/plugins/example/plugin.php', $shadow->changedForScan($scanId)[0]['path']);
        }

        public function testNonUpdateHookDoesNotRunShadowScan(): void
        {
            $repository = new AdminChangeMemoryScanRepository();
            $scanner = new LocalScanner(
                $repository,
                new ScanRuleEngine(),
                $this->rootDir,
                $this->rootDir . '/wp-content',
                null,
                new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir)
            );
            $observer = new AdminChangeShadowScanner($scanner);

            $observer->afterUpgraderProcessComplete(null, [
                'type' => 'plugin',
                'action' => 'activate',
                'plugin' => 'example/plugin.php',
            ]);

            self::assertSame([], AdminChangeShadowScanner::lastResult());
            self::assertSame([], get_option(AdminChangeShadowScanner::RECENT_OPTION, []));
            self::assertSame(0, $repository->scanStarts);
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

    final class AdminChangeMemoryScanRepository extends ScanRepository
    {
        /** @var array<string,array<string,mixed>> */
        public $records = [];

        /** @var int */
        public $scanStarts = 0;

        public function startScan(string $scanId, string $type): void
        {
            $this->scanStarts++;
        }

        /**
         * @param array<string,mixed> $results
         */
        public function finishScan(string $scanId, string $status, int $filesTotal, int $filesScanned, int $threatsFound, array $results): void
        {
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
                'file_hash' => (string) ($file['hash'] ?? ''),
                'file_size' => (int) ($file['size'] ?? 0),
                'last_modified' => (string) ($file['modified_at'] ?? ''),
                'scan_time' => gmdate('Y-m-d H:i:s'),
            ];
        }

        /**
         * @param array<string,mixed> $issue
         */
        public function upsertIssue(array $issue): void
        {
        }

        /**
         * @param array<int,string> $activeThreatIds
         * @param array<int,string> $inspectedPaths
         */
        public function resolveScannerIssuesForInspectedPaths(array $activeThreatIds, array $inspectedPaths): void
        {
        }
    }
}
