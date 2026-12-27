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

    public function testPendingFilesAreReadWithoutCheckingEveryOtherEntry(): void
    {
        $storage = new FileStorage($this->storageDir);
        $manager = new FileShadowCopyManager($storage, $this->rootDir);
        $folder = 'wp-content/plugins/example/';
        $scan = str_repeat('a', 32);
        $trusted = hash('sha256', 'trusted');
        foreach (['kept', 'first', 'second'] as $name) {
            $file = $this->rootDir . '/' . $folder . $name . '.php';
            file_put_contents($file, 'trusted');
            $manager->ensureTrusted($folder . $name . '.php', $file, $trusted);
        }
        self::assertSame([], (new FileShadowCopyManager($storage, $this->rootDir))->allPending());
        $kept = $folder . 'kept.php';
        foreach (['first' => $scan, 'second' => str_repeat('b', 32)] as $name => $id) {
            file_put_contents($this->rootDir . '/' . $folder . $name . '.php', 'changed');
            $manager->markChanged($folder . $name . '.php', $this->rootDir . '/' . $folder . $name . '.php', $trusted, hash('sha256', 'changed'), ['scan_id' => $id]);
        }

        // The other entries are not even decoded: an error in one of them would stop a read of the complete list.
        $indexPath = (string) $manager->summary()['index_path'];
        $written = (string) file_get_contents($indexPath);
        $error = str_replace('"path":' . json_encode($kept), '"path":"\\q"', $written, $replaced);
        self::assertSame(1, $replaced);
        file_put_contents($indexPath, $error);
        self::assertSame(0, (new FileShadowCopyManager($storage, $this->rootDir))->summary()['pending']);
        self::assertCount(2, (new FileShadowCopyManager($storage, $this->rootDir))->allPending());
        file_put_contents($indexPath, $written);

        // An entry that waits must still get its checks: a stored path of an old copy, and a copy that is gone.
        $index = json_decode((string) file_get_contents($indexPath), true);
        $old = [];
        foreach (['kept', 'first'] as $name) {
            $current = $index['items'][$folder . $name . '.php']['shadow_path'];
            $digest = hash('sha256', 'older ' . $name);
            $old[$name] = $this->storageDir . '/shadow/files/' . substr($digest, 0, 2) . '/' . $digest . '.shadow';
            @mkdir(dirname($old[$name]), 0777, true);
            self::assertTrue(rename($current, $old[$name]));
            $index['items'][$folder . $name . '.php']['shadow_path'] = $old[$name];
        }
        unlink($index['items'][$folder . 'second.php']['shadow_path']);
        $index['items']['wp-config.php'] = ['path' => 'wp-config.php'] + $index['items'][$folder . 'first.php'];
        file_put_contents($indexPath, (string) json_encode($index));

        $page = new FileShadowCopyManager($storage, $this->rootDir);
        $pending = array_column($page->allPending(), null, 'path');
        ksort($pending);
        self::assertSame([$folder . 'first.php', $folder . 'second.php'], array_keys($pending));
        self::assertTrue($pending[$folder . 'first.php']['shadow_available']);
        self::assertFileExists($pending[$folder . 'first.php']['shadow_path']);
        self::assertFileDoesNotExist($old['first']);
        self::assertFalse($pending[$folder . 'second.php']['shadow_available']);
        self::assertFileExists($old['kept'], 'A trusted entry is left for the next scan.');
        self::assertSame([$folder . 'first.php'], array_column($page->allChangedForScan($scan), 'path'));
        self::assertSame([], (new FileShadowCopyManager($storage, $this->rootDir))->allChangedForScan(str_repeat('c', 32)));

        // The complete list agrees, and the same object sees its own later approval.
        $full = new FileShadowCopyManager($storage, $this->rootDir);
        self::assertSame(2, $full->summary()['pending']);
        self::assertEquals($page->allPending(), $full->allPending());
        self::assertTrue($page->confirmCurrent($folder . 'first.php', 1, hash('sha256', 'changed'))['ok']);
        self::assertSame([$folder . 'second.php'], array_column($page->allPending(), 'path'));
        self::assertSame([], $page->allChangedForScan($scan));
    }

    public function testPendingFilesAreFoundInEveryFormOfTheIndex(): void
    {
        $storage = new FileStorage($this->storageDir);
        $indexPath = (string) (new FileShadowCopyManager($storage, $this->rootDir))->summary()['index_path'];
        mkdir(dirname($indexPath), 0777, true);
        $folder = 'wp-content/plugins/example/';
        $items = [];
        foreach (['a{b}.php', 'quote"},"x":{".php', "line\nbreak.php", 'caf' . "\xc3\xa9" . '.php', '[1].php', 'end\\\\', '"pending"', '7'] as $number => $name) {
            foreach (['pending', 'trusted'] as $status) {
                $path = $folder . $status . $number . '/' . $name;
                $items[$path] = ['path' => $path, 'status' => $status, 'trusted_hash' => str_repeat('a', 64), 'current_hash' => str_repeat('b', 64),
                    'last_scan_id' => str_repeat('c', 32), 'last_seen_at' => '2026-12-25T10:00:0' . $number . '+00:00', 'trusted_reason' => '"status":"pending"'];
            }
        }
        $payload = ['format' => 'shieldx-shadow-index-v1', 'updated_at' => '2026-12-25T10:00:00+00:00', 'items' => $items];
        $nested = $payload;
        $nested['items'][$folder . 'trusted0/a{b}.php']['extra'] = ['list' => [1, 2]];
        $names = static function (array $list): array {
            return array_column($list, 'path');
        };
        $wanted = null;
        foreach ([[$payload, 0], [$payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE], [$payload, JSON_PRETTY_PRINT], [$nested, 0], [array_reverse($payload, true), 0]] as [$data, $flags]) {
            file_put_contents($indexPath, json_encode($data, $flags) . "\n");
            $full = new FileShadowCopyManager($storage, $this->rootDir);
            self::assertSame(8, $full->summary()['pending']);
            $wanted = $wanted ?? $full->allPending();
            self::assertCount(8, $wanted);
            self::assertEquals($wanted, (new FileShadowCopyManager($storage, $this->rootDir))->allPending());
            self::assertSame($names($wanted), $names((new FileShadowCopyManager($storage, $this->rootDir))->allChangedForScan(str_repeat('c', 32))));
        }

        $valid = json_encode($payload);
        foreach (['', '{}', substr($valid, 0, -1), substr($valid, 0, 900), $valid . '}', str_replace('index-v1', 'index-v9', $valid)] as $broken) {
            file_put_contents($indexPath, $broken);
            self::assertSame([], (new FileShadowCopyManager($storage, $this->rootDir))->allPending());
        }
        file_put_contents($indexPath, json_encode(['items' => []] + $payload));
        self::assertSame([], (new FileShadowCopyManager($storage, $this->rootDir))->allPending());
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

    /** The index of a large site is read and written in pieces and stays packed in memory. */
    public function testLargeIndexSurvivesPiecesAndStaysSmallInMemory(): void
    {
        $storage = new FileStorage($this->storageDir);
        $manager = new FileShadowCopyManager($storage, $this->rootDir);
        $write = new \ReflectionMethod(FileShadowCopyManager::class, 'writeIndex');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        $items = [];
        for ($i = 0; $i < 6000; ++$i) {
            $path = 'wp-content/plugins/example/{"' . $i . '"}, [ünï] ' . $i . '.php';
            $items[$path] = json_encode($manager->trustedItem($path, null, hash('sha256', (string) $i), $i, '2026-01-01 00:00:00', 0));
        }
        $manager->beginIndexBatch();
        $write->invoke($manager, $items);
        $manager->commitIndexBatch();
        $file = $storage->sensitiveFile($manager->shadowDirectory() . '/index.json');
        self::assertGreaterThan(4 * 1048576, filesize($file));
        self::assertCount(6000, json_decode((string) file_get_contents($file), true)['items']);
        unset($items);

        $path = 'wp-content/plugins/example/plugin.php';
        file_put_contents($this->rootDir . '/' . $path, 'one');
        $fresh = new FileShadowCopyManager($storage, $this->rootDir);
        gc_collect_cycles();
        $before = memory_get_usage();
        $fresh->beginIndexBatch();
        self::assertTrue($fresh->ensureTrusted($path, $this->rootDir . '/' . $path, hash('sha256', 'one'))['ok']);
        self::assertLessThan(3 * filesize($file), memory_get_usage() - $before, 'Decoded entries would need about eight times the file size.');
        $fresh->commitIndexBatch();
        clearstatcache();
        $stored = json_decode((string) file_get_contents($file), true)['items'];
        self::assertCount(6001, $stored);
        self::assertSame(hash('sha256', '4321'), $stored['wp-content/plugins/example/{"4321"}, [ünï] 4321.php']['trusted_hash']);

        // A cut file is refused as before. It must never be read as a shorter index.
        file_put_contents($file, substr((string) file_get_contents($file), 0, 3000000));
        $cut = new FileShadowCopyManager($storage, $this->rootDir);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('corrupt');
        $cut->ensureTrusted($path, $this->rootDir . '/' . $path, hash('sha256', 'one'));
    }

    public function testReadingTheCompleteIndexRaisesTheMemoryLimit(): void
    {
        $path = 'wp-content/plugins/example/plugin.php';
        file_put_contents($this->rootDir . '/' . $path, 'one');
        $manager = new FileShadowCopyManager(new FileStorage($this->storageDir), $this->rootDir);
        $manager->ensureTrusted($path, $this->rootDir . '/' . $path, hash('sha256', 'one'));
        unset($GLOBALS['shieldx_test_raised_memory']);
        $manager->pending();
        self::assertArrayNotHasKey('shieldx_test_raised_memory', $GLOBALS, 'A scan checks the limit it really has.');
        self::assertSame(1, $manager->summary()['total']);
        self::assertSame('admin', $GLOBALS['shieldx_test_raised_memory'] ?? '');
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
