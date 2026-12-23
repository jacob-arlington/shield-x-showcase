<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Storage\FileStorage;

final class FileShadowCopyManagerTest extends TestCase
{
    /** @var string */
    private $rootDir;

    /** @var string */
    private $storageDir;

    protected function setUp(): void
    {
        $this->rootDir = sys_get_temp_dir() . '/shieldx-shadow-root-' . bin2hex(random_bytes(6));
        $this->storageDir = sys_get_temp_dir() . '/shieldx-shadow-storage-' . bin2hex(random_bytes(6));
        mkdir($this->rootDir . '/wp-content/plugins/example', 0777, true);
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->storageDir))->remove();
        $this->removePath($this->rootDir);
    }

    public function testFailedShadowWriteKeepsPreviousRecoveryBytesAndPendingHash(): void
    {
        $path = 'wp-content/plugins/example/plugin.php';
        $file = $this->rootDir . '/' . $path;
        $storage = new FileStorage($this->storageDir);
        $manager = new FileShadowCopyManager($storage, $this->rootDir);
        file_put_contents($file, 'trusted');
        $trusted = hash('sha256', 'trusted');
        self::assertTrue($manager->ensureTrusted($path, $file, $trusted)['ok']);
        file_put_contents($file, 'new content');
        $new = hash_file('sha256', $file);
        $scan = str_repeat('a', 32);
        $manager->markChanged($path, $file, $trusted, $new, ['scan_id' => $scan]);
        $copy = $manager->allChangedForScan($scan)[0]['shadow_path'];
        self::assertFalse($manager->ensureTrusted($path, $file, hash('sha256', 'stale'))['ok']);
        self::assertSame('trusted', file_get_contents($copy));

        $manager->beginIndexBatch();
        self::assertTrue($manager->confirmCurrent($path, 1, $new)['ok']);
        // Dropping the writer before the index commit must discard the staged approval.
        unset($manager);
        $fresh = new FileShadowCopyManager($storage, $this->rootDir);
        self::assertSame($trusted, $fresh->pendingItem($path)['trusted_hash']);
        self::assertSame('trusted', file_get_contents($copy));
        self::assertTrue($fresh->confirmCurrent($path, 1, $new)['ok']);
        self::assertSame('new content', file_get_contents($copy));
        self::assertSame([], glob(dirname($copy) . '/*.tmp*'));
    }

    public function testMissingAcknowledgementRetainsHashesAndRecoveryCopy(): void
    {
        $path = 'wp-content/plugins/example/plugin.php';
        $file = $this->rootDir . '/' . $path;
        $storage = new FileStorage($this->storageDir);
        $manager = new FileShadowCopyManager($storage, $this->rootDir);
        file_put_contents($file, 'trusted');
        $trusted = hash_file('sha256', $file);
        $manager->ensureTrusted($path, $file, $trusted);
        file_put_contents($file, 'changed');
        $current = hash_file('sha256', $file);
        $scanId = str_repeat('a', 32);
        $manager->markChanged($path, $file, $trusted, $current, ['scan_id' => $scanId]);
        $before = $manager->allChangedForScan($scanId)[0];
        unlink($file);

        self::assertSame('missing', $manager->currentFileState($path));
        self::assertTrue($manager->acknowledgeMissing($path, 12)['ok']);
        $fresh = new FileShadowCopyManager($storage, $this->rootDir);
        self::assertSame([], $fresh->allChangedForScan($scanId));
        $reviewed = $fresh->recent(1)[0];
        self::assertSame('missing_acknowledged', $reviewed['status']);
        self::assertSame(12, $reviewed['reviewed_by']);
        self::assertNotEmpty($reviewed['reviewed_at']);
        self::assertSame($before['trusted_hash'], $reviewed['trusted_hash']);
        self::assertSame($before['current_hash'], $reviewed['current_hash']);
        self::assertSame($scanId, $reviewed['last_scan_id']);
        self::assertSame('trusted', file_get_contents($reviewed['shadow_path']));
        self::assertFileDoesNotExist($file);
    }

    public function testMissingAcknowledgementRejectsReappearedFilesAndUnsafePaths(): void
    {
        $path = 'wp-content/plugins/example/plugin.php';
        $file = $this->rootDir . '/' . $path;
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        file_put_contents($file, 'current');
        $scanId = str_repeat('b', 32);
        $manager->markChanged($path, $file, hash('sha256', 'trusted'), hash_file('sha256', $file), ['scan_id' => $scanId]);
        self::assertFalse($manager->acknowledgeMissing($path, 12)['ok']);
        self::assertSame('unavailable', $manager->currentFileState('../missing.php'));
        self::assertSame('unavailable', $manager->currentFileState('wp-content/plugins/example'));
        if (PHP_OS_FAMILY !== 'Windows') {
            unlink($file);
            symlink($this->rootDir . '/absent.php', $file);
            self::assertSame('unavailable', $manager->currentFileState($path));
            self::assertFalse($manager->acknowledgeMissing($path, 12)['ok']);
        }
        self::assertCount(1, $manager->allChangedForScan($scanId));
    }

    public function testInaccessibleParentIsNotTreatedAsDeletion(): void
    {
        if (PHP_OS_FAMILY === 'Windows') {
            self::markTestSkipped('POSIX directory permissions are required.');
        }
        $parent = $this->rootDir . '/wp-content/plugins/example';
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        chmod($parent, 0000);
        try {
            if (is_readable($parent)) {
                self::markTestSkipped('Run as an unprivileged user to enforce directory permissions.');
            }
            self::assertSame('unavailable', $manager->currentFileState('wp-content/plugins/example/missing.php'));
        } finally {
            chmod($parent, 0700);
        }
    }

    public function testMissingAcknowledgementRequiresWritableReviewStorage(): void
    {
        if (PHP_OS_FAMILY === 'Windows') {
            self::markTestSkipped('POSIX permissions are required.');
        }
        $path = 'wp-content/plugins/example/plugin.php';
        $file = $this->rootDir . '/' . $path;
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        file_put_contents($file, 'current');
        $scanId = str_repeat('d', 32);
        $manager->markChanged($path, $file, hash('sha256', 'old'), hash('sha256', 'current'), ['scan_id' => $scanId]);
        unlink($file);
        $index = $manager->summary()['index_path'];
        chmod($index, 0444);
        try {
            if (is_writable($index)) {
                self::markTestSkipped('Run as an unprivileged user to enforce file permissions.');
            }
            $result = $manager->acknowledgeMissing($path, 12);
            self::assertFalse($result['ok']);
            self::assertStringContainsString('not writable', $result['message']);
            self::assertCount(1, $manager->allChangedForScan($scanId));
        } finally {
            chmod($index, 0600);
        }
    }

    public function testShadowCopyComparesPreviousTrustedFileAndConfirmUpdatesIt(): void
    {
        $file = $this->rootDir . '/wp-content/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "trusted";');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $trustedHash = hash_file('sha256', $file);
        self::assertIsString($trustedHash);
        self::assertTrue($manager->ensureTrusted('wp-content/plugins/example/plugin.php', $file, $trustedHash)['ok']);

        file_put_contents($file, '<?php echo "changed";');
        $changedHash = hash_file('sha256', $file);
        self::assertIsString($changedHash);
        self::assertTrue($manager->markChanged('wp-content/plugins/example/plugin.php', $file, $trustedHash, $changedHash, [
            'scan_id' => '1234567890abcdef',
            'scan_started_at' => '2026-06-21T00:00:00+00:00',
        ])['ok']);
        $pending = $manager->pendingItem('wp-content/plugins/example/plugin.php');
        self::assertIsArray($pending);
        self::assertSame('pending', $pending['status']);
        self::assertSame($trustedHash, $pending['trusted_hash']);
        self::assertSame($changedHash, $pending['current_hash']);
        self::assertArrayNotHasKey('shadow_path', $pending);
        self::assertSame(1, $manager->summary()['pending']);
        self::assertCount(1, $manager->changedForScan('1234567890abcdef'));
        self::assertSame([], $manager->changedForScan('fedcba0987654321'));
        $compare = $manager->compareFile('wp-content/plugins/example/plugin.php');
        self::assertSame('wp-content/plugins/example/plugin.php', $compare['path']);
        self::assertFalse($compare['matches']);
        self::assertSame($changedHash, $compare['current_hash']);
        self::assertSame($trustedHash, $compare['shadow_hash']);
        self::assertSame(1, $compare['first_changed_line']);
        self::assertStringContainsString('changed', $compare['current_excerpt'][0]['text']);
        self::assertStringContainsString('trusted', $compare['shadow_excerpt'][0]['text']);

        file_put_contents($file, '<?php echo "legit";');
        $confirm = $manager->confirmCurrent('wp-content/plugins/example/plugin.php', 7);
        self::assertTrue($confirm['ok']);
        self::assertSame(0, $manager->summary()['pending']);

        file_put_contents($file, '<?php echo "broken";');
        $compare = $manager->compareFile('wp-content/plugins/example/plugin.php');
        self::assertFalse($compare['matches']);
        self::assertSame(hash('sha256', '<?php echo "legit";'), $compare['shadow_hash']);
    }

    public function testChangedFilesAreGroupedByShadowScanSession(): void
    {
        $firstFile = $this->rootDir . '/wp-content/plugins/example/first.php';
        $secondFile = $this->rootDir . '/wp-content/plugins/example/second.php';
        file_put_contents($firstFile, '<?php echo "first trusted";');
        file_put_contents($secondFile, '<?php echo "second trusted";');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $firstTrusted = (string) hash_file('sha256', $firstFile);
        $secondTrusted = (string) hash_file('sha256', $secondFile);
        self::assertTrue($manager->ensureTrusted('wp-content/plugins/example/first.php', $firstFile, $firstTrusted)['ok']);
        self::assertTrue($manager->ensureTrusted('wp-content/plugins/example/second.php', $secondFile, $secondTrusted)['ok']);

        file_put_contents($firstFile, '<?php echo "first changed in scan one";');
        file_put_contents($secondFile, '<?php echo "second changed in scan one";');
        $scanOne = 'aaaaaaaaaaaaaaaa';
        self::assertTrue($manager->markChanged('wp-content/plugins/example/first.php', $firstFile, $firstTrusted, (string) hash_file('sha256', $firstFile), [
            'scan_id' => $scanOne,
            'scan_started_at' => '2026-06-21T01:00:00+00:00',
        ])['ok']);
        self::assertTrue($manager->markChanged('wp-content/plugins/example/second.php', $secondFile, $secondTrusted, (string) hash_file('sha256', $secondFile), [
            'scan_id' => $scanOne,
            'scan_started_at' => '2026-06-21T01:00:00+00:00',
        ])['ok']);
        self::assertCount(2, $manager->changedForScan($scanOne));

        file_put_contents($firstFile, '<?php echo "first changed in scan two";');
        $scanTwo = 'bbbbbbbbbbbbbbbb';
        self::assertTrue($manager->markChanged('wp-content/plugins/example/first.php', $firstFile, $firstTrusted, (string) hash_file('sha256', $firstFile), [
            'scan_id' => $scanTwo,
            'scan_started_at' => '2026-06-21T02:00:00+00:00',
        ])['ok']);

        $scanOneItems = $manager->changedForScan($scanOne);
        $scanTwoItems = $manager->changedForScan($scanTwo);

        self::assertCount(1, $scanOneItems);
        self::assertSame('wp-content/plugins/example/second.php', $scanOneItems[0]['path']);
        self::assertCount(1, $scanTwoItems);
        self::assertSame('wp-content/plugins/example/first.php', $scanTwoItems[0]['path']);

        self::assertTrue($manager->confirmCurrent('wp-content/plugins/example/second.php', 7)['ok']);
        self::assertSame([], $manager->changedForScan($scanOne));
        self::assertCount(1, $manager->changedForScan($scanTwo));
    }

    public function testAllChangedForScanReturnsFullSessionWhileReviewListStaysCapped(): void
    {
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $scanId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        $manager->beginIndexBatch();
        for ($index = 0; $index < 205; $index++) {
            $relativePath = sprintf('wp-content/plugins/example/file-%03d.php', $index);
            $file = $this->rootDir . '/' . $relativePath;
            file_put_contents($file, '<?php echo "trusted ' . $index . '";');
            $trustedHash = (string) hash_file('sha256', $file);
            self::assertTrue($manager->ensureTrusted($relativePath, $file, $trustedHash)['ok']);

            file_put_contents($file, '<?php echo "changed ' . $index . '";');
            self::assertTrue($manager->markChanged($relativePath, $file, $trustedHash, (string) hash_file('sha256', $file), [
                'scan_id' => $scanId,
                'scan_started_at' => '2026-06-21T04:00:00+00:00',
            ])['ok']);
        }
        $manager->commitIndexBatch();

        self::assertCount(200, $manager->changedForScan($scanId, 300));
        self::assertCount(205, $manager->allChangedForScan($scanId));
        self::assertSame(205, $manager->summary()['pending']);
        self::assertCount(205, $manager->allPending());
    }

    public function testTargetedRefreshPreservesTrustAndSkipsOtherSessionsAndNewerReviews(): void
    {
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $id = str_repeat('a', 32);
        $trusted = hash('sha256', 'trusted');
        $reviewed = hash('sha256', 'old');
        $targets = [];
        foreach (['edited', 'reverted', 'deleted', 'superseded', 'another', 'untouched'] as $name) {
            $path = 'wp-content/plugins/example/' . $name . '.php';
            $file = $this->rootDir . '/' . $path;
            file_put_contents($file, 'trusted');
            $manager->ensureTrusted($path, $file, $trusted);
            file_put_contents($file, 'old');
            $manager->markChanged($path, $file, $trusted, $reviewed, ['scan_id' => $name === 'another' ? str_repeat('b', 32) : $id]);
            file_put_contents($file, $name === 'reverted' ? 'trusted' : 'new');
            if ($name === 'deleted') {
                unlink($file);
            }
            if ($name !== 'untouched') {
                $targets[] = ['path' => $path, 'sha256' => $name === 'superseded' ? $trusted : $reviewed];
            }
        }
        $snapshot = FileShadowCopyManager::reviewSnapshot($manager->allChangedForScan($id));
        self::assertSame(['pending', 'unchanged', 'missing', 'superseded', 'superseded'], array_values($manager->refreshReview($id, $targets)));
        $pending = array_column($manager->allChangedForScan($id), null, 'path');
        self::assertCount(4, $pending);
        self::assertNotSame($snapshot, FileShadowCopyManager::reviewSnapshot($pending));
        foreach ($pending as $path => $item) {
            self::assertSame($trusted, $item['trusted_hash']);
            self::assertSame('trusted', file_get_contents($item['shadow_path']));
            self::assertSame(basename($path) === 'edited.php' ? hash('sha256', 'new') : $reviewed, $item['current_hash']);
        }
    }

    public function testRuntimeLogFilesAreIgnoredByShadowReview(): void
    {
        $logFile = $this->rootDir . '/wp-content/debug.log';
        file_put_contents($logFile, 'trusted log line');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $trustedHash = (string) hash_file('sha256', $logFile);
        self::assertFalse($manager->ensureTrusted('wp-content/debug.log', $logFile, $trustedHash)['ok']);

        file_put_contents($logFile, 'changed log line');
        $scanId = 'cccccccccccccccc';
        self::assertFalse($manager->markChanged('wp-content/debug.log', $logFile, $trustedHash, (string) hash_file('sha256', $logFile), [
            'scan_id' => $scanId,
            'scan_started_at' => '2026-06-21T03:00:00+00:00',
        ])['ok']);
        self::assertSame(0, $manager->summary()['pending']);
        self::assertSame([], $manager->changedForScan($scanId));

        $indexPath = (string) $manager->summary()['index_path'];
        $indexDirectory = dirname($indexPath);
        if (!is_dir($indexDirectory)) {
            mkdir($indexDirectory, 0777, true);
        }
        file_put_contents($indexPath, json_encode([
            'format' => 'shieldx-shadow-index-v1',
            'updated_at' => '2026-06-21T03:00:00+00:00',
            'items' => [
                'wp-content/debug.log' => [
                    'path' => 'wp-content/debug.log',
                    'status' => 'pending',
                    'trusted_hash' => $trustedHash,
                    'current_hash' => (string) hash_file('sha256', $logFile),
                    'last_scan_id' => $scanId,
                    'last_seen_at' => '2026-06-21T03:00:00+00:00',
                ],
            ],
        ]) . "\n");

        $freshManager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        self::assertSame(0, $freshManager->summary()['pending']);
        self::assertSame([], $freshManager->changedForScan($scanId));
    }

    public function testManagedStorageInsideWordPressRootIsNeverShadowed(): void
    {
        $storagePath = $this->rootDir . '/wp-content/uploads/.shield-x';
        $sourcePath = $storagePath . '/shadow/index.json';
        mkdir(dirname($sourcePath), 0777, true);
        file_put_contents($sourcePath, '{"format":"shieldx-shadow-index-v1"}');
        $manager = new FileShadowCopyManager(new FileStorage($storagePath), $this->rootDir);
        $relativePath = 'wp-content/uploads/.shield-x/shadow/index.json';

        $result = $manager->ensureTrusted($relativePath, $sourcePath, (string) hash_file('sha256', $sourcePath));

        self::assertFalse($result['ok']);
        self::assertFalse($manager->hasTrustedCopy($relativePath));
    }

    public function testProtectedFilesAreNotShadowedAndNormalPathsUsePrivateSaltedNames(): void
    {
        $config = $this->rootDir . '/wp-config.php';
        $normal = $this->rootDir . '/wp-content/plugins/example/plugin.php';
        file_put_contents($config, "<?php\n");
        file_put_contents($normal, '<?php echo "normal";');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        self::assertFalse($manager->ensureTrusted('wp-config.php', $config, (string) hash_file('sha256', $config))['ok']);

        $htaccess = $this->rootDir . '/.htaccess';
        file_put_contents($htaccess, "# WordPress\n");
        self::assertTrue($manager->ensureTrusted('.htaccess', $htaccess, (string) hash_file('sha256', $htaccess))['ok']);

        $hash = (string) hash_file('sha256', $normal);
        $result = $manager->ensureTrusted('wp-content/plugins/example/plugin.php', $normal, $hash);
        self::assertTrue($result['ok']);
        $shadowPath = (string) ($result['item']['shadow_path'] ?? '');
        $legacyHash = hash('sha256', 'wp-content/plugins/example/plugin.php');
        self::assertNotSame('', $shadowPath);
        self::assertStringNotContainsString($legacyHash, $shadowPath);
        self::assertFileExists($shadowPath);
        self::assertSame(0600, fileperms($shadowPath) & 0777);
    }

    public function testIndexedSaltedShadowSurvivesWordPressSaltRotation(): void
    {
        $relativePath = 'wp-content/plugins/example/plugin.php';
        $file = $this->rootDir . '/' . $relativePath;
        file_put_contents($file, '<?php echo "trusted before salt rotation";');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $trustedHash = (string) hash_file('sha256', $file);
        $result = $manager->ensureTrusted($relativePath, $file, $trustedHash);
        self::assertTrue($result['ok']);
        $currentShadow = (string) ($result['item']['shadow_path'] ?? '');
        self::assertFileExists($currentShadow);

        $oldDigest = hash_hmac('sha256', $relativePath, 'shieldx-old-salt-secure_auth');
        $oldShadow = $this->storageDir . '/shadow/files/' . substr($oldDigest, 0, 2) . '/' . $oldDigest . '.shadow';
        mkdir(dirname($oldShadow), 0777, true);
        self::assertTrue(copy($currentShadow, $oldShadow));
        self::assertTrue(unlink($currentShadow));

        $indexPath = (string) $manager->summary()['index_path'];
        $decoded = json_decode((string) file_get_contents($indexPath), true);
        self::assertIsArray($decoded);
        self::assertIsArray($decoded['items'] ?? null);
        $decoded['items'][$relativePath]['shadow_path'] = $oldShadow;
        $decoded['items'][$relativePath]['shadow_available'] = true;
        file_put_contents($indexPath, (string) json_encode($decoded) . "\n");

        $freshManager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        self::assertTrue($freshManager->hasTrustedCopy($relativePath));
        $comparison = $freshManager->compareFile($relativePath);
        self::assertTrue($comparison['shadow_exists']);
        self::assertSame($trustedHash, $comparison['shadow_hash']);
        self::assertFileDoesNotExist($oldShadow);
    }

    public function testChangedForScanRequiresTrustedHashInCurrentIndexSchema(): void
    {
        $file = $this->rootDir . '/wp-content/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "changed";');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $indexPath = (string) $manager->summary()['index_path'];
        $indexDirectory = dirname($indexPath);
        if (!is_dir($indexDirectory)) {
            mkdir($indexDirectory, 0777, true);
        }

        $scanId = 'dddddddddddddddddddddddddddddddd';
        file_put_contents($indexPath, json_encode([
            'format' => 'shieldx-shadow-index-v1',
            'updated_at' => '2026-06-21T05:00:00+00:00',
            'items' => [
                'wp-content/plugins/example/plugin.php' => [
                    'path' => 'wp-content/plugins/example/plugin.php',
                    'status' => 'pending',
                    'previous_hash' => hash('sha256', 'previous'),
                    'current_hash' => (string) hash_file('sha256', $file),
                    'last_scan_id' => $scanId,
                    'last_seen_at' => '2026-06-21T05:00:00+00:00',
                ],
            ],
        ]) . "\n");

        $freshManager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        self::assertSame([], $freshManager->changedForScan($scanId));
    }

    public function testIndexBatchFlushesOnceWithCompactJson(): void
    {
        $file = $this->rootDir . '/wp-content/plugins/example/plugin.php';
        file_put_contents($file, '<?php echo "trusted";');

        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $trustedHash = (string) hash_file('sha256', $file);
        $indexPath = (string) $manager->summary()['index_path'];

        $manager->beginIndexBatch();
        self::assertTrue($manager->ensureTrusted('wp-content/plugins/example/plugin.php', $file, $trustedHash)['ok']);
        self::assertFileDoesNotExist($indexPath);

        $manager->commitIndexBatch();

        self::assertFileExists($indexPath);
        $raw = (string) file_get_contents($indexPath);
        self::assertStringContainsString('"wp-content\/plugins\/example\/plugin.php"', $raw);
        self::assertStringNotContainsString("\n    ", $raw);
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

            $this->removePath($path . '/' . $item);
        }

        @rmdir($path);
    }

    public function testIssue1283LongChangedLineKeepsAPreview(): void
    {
        $path = 'wp-content/plugins/example/long.php';
        $file = $this->rootDir . '/' . $path;
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        foreach ([str_repeat('QUJD', 1500) => true, str_repeat('ж', 4000) => true, str_repeat('A', 3000) => false] as $text => $cut) {
            $old = "<?php\n// ok\n";
            $new = "<?php\n\$x = '" . $text . "';\n";
            file_put_contents($file, $old);
            $manager->ensureTrusted($path, $file, hash('sha256', $old));
            file_put_contents($file, $new);
            clearstatcache();
            $manager->markChanged($path, $file, hash('sha256', $old), hash('sha256', $new));
            $lines = array_column($manager->compareFile($path)['current_excerpt'], 'text');
            $longest = $lines[(int) array_search(max(array_map('strlen', $lines)), array_map('strlen', $lines), true)];
            self::assertLessThanOrEqual(4096, strlen($longest));
            self::assertSame(1, preg_match('//u', $longest));
            self::assertStringStartsWith('$x = ', ltrim($longest));
            self::assertSame(!$cut, substr($longest, -2) === "';");
        }
    }
}
