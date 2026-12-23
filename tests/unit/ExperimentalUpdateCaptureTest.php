<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ExperimentalUpdateCapture;
use ShieldX\Maintenance\TargetedFileSnapshot;
use ShieldX\Maintenance\UpdateCursorProvider;
use ShieldX\Storage\FileStorage;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\RestorePointManager;

final class UpdateCaptureTestCursor implements UpdateCursorProvider
{
    public $paths = [];
    public $version = 'v1';
    public $cursorMap = [];
    public $cycle = false;
    public $calls = 0;
    public $intents = [];
    public function begin(string $scope): array { return ['identity' => $this->version, 'cursor' => '0']; }
    public function assertCurrent(string $scope, string $identity): void
    {
        if ($identity !== $this->version) { throw new \RuntimeException('Provider detected drift.'); }
    }
    public function next(string $scope, string $identity, string $cursor): array
    {
        $defaultIntent = ['exists' => true, 'sha256' => hash('sha256', 'intended'), 'mode' => 33188, 'uid' => 0, 'gid' => 0];
        if ($this->cycle) {
            $this->calls++;
            return ['done' => false, 'cursor' => $cursor === '1' ? '2' : '1',
                'path' => 'wp-content/plugins/example/cycle-' . $this->calls . '.php', 'intent' => $defaultIntent];
        }
        if (isset($this->cursorMap[$cursor])) { return $this->cursorMap[$cursor]; }
        $index = (int) $cursor;
        return isset($this->paths[$index])
            ? ['done' => false, 'cursor' => (string) ($index + 1), 'path' => $this->paths[$index],
                'intent' => $this->intents[$this->paths[$index]] ?? $defaultIntent]
            : ['done' => true, 'cursor' => $cursor];
    }
}

final class ExperimentalUpdateCaptureTest extends TestCase
{
    private $base;
    private $storage;
    private $provider;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) { self::markTestSkipped('Requires durable POSIX storage.'); }
        $this->base = sys_get_temp_dir() . '/shieldx-update-capture-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site/wp-content/plugins/example', 0700, true);
        mkdir($this->base . '/manifest', 0700, true);
        $this->storage = new FileStorage($this->base . '/storage');
        $this->storage->ensure();
        $this->provider = new UpdateCaptureTestCursor();
    }

    protected function tearDown(): void
    {
        $remove = static function (string $path) use (&$remove): void {
            if (!is_dir($path) || is_link($path)) { @unlink($path); return; }
            foreach (new \FilesystemIterator($path) as $child) { $remove($child->getPathname()); }
            @rmdir($path);
        };
        $remove($this->base);
    }

    private function coordinator(?string $site = null): ExperimentalUpdateCapture
    {
        $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'snapshot-key', $this->base . '/site');
        return new ExperimentalUpdateCapture($this->base . '/manifest', 'manifest-key', $this->provider, $snapshot, $this->base . '/site', $site ?? hash('sha256', 'example-site'));
    }

    public function testManifestCannotBeOpenedWithAnotherSiteIdentity(): void
    {
        $this->provider->paths = ['wp-content/plugins/example/a.php'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $this->expectExceptionMessage('authentication');
        $this->coordinator(hash('sha256', 'other-site'))->step($job['id']);
    }

    public function testResumesBoundedCaptureOfExistingAndNewFiles(): void
    {
        $relative = 'wp-content/plugins/example/';
        file_put_contents($this->base . '/site/' . $relative . 'old.php', str_repeat('a', 300000));
        $this->provider->paths = [$relative . 'old.php', $relative . 'new.php'];
        $this->provider->intents[$relative . 'old.php'] = ['exists' => false];
        $this->provider->intents[$relative . 'new.php'] = ['exists' => true, 'sha256' => hash('sha256', 'replacement'), 'mode' => 33188, 'uid' => 0, 'gid' => 0];
        $job = $this->coordinator()->start(rtrim($relative, '/'));
        for ($i = 0; $i < 40 && $job['phase'] !== 'complete'; $i++) {
            $job = $this->coordinator()->step($job['id']); // New object simulates a new request.
        }
        self::assertSame('complete', $job['phase']);
        self::assertSame(2, $job['count']);
        self::assertFalse($job['safe_to_apply']);
        $old = $this->coordinator()->entry($job['id'], 0);
        $new = $this->coordinator()->entry($job['id'], 1);
        self::assertTrue($old['before']['exists']);
        self::assertFalse($new['before']['exists']);
        self::assertSame(['exists' => false], $old['intent']);
        self::assertSame($this->provider->intents[$relative . 'new.php'], $new['intent']);
        $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'snapshot-key', $this->base . '/site');
        self::assertContains($job['id'], $snapshot->inspect($old['snapshot'])['manifest_pins']);
        self::assertContains($job['id'], $snapshot->inspect($new['snapshot'])['manifest_pins']);
        self::assertSame(hash('sha256', str_repeat('a', 300000)), $old['sha256']);
        self::assertFileDoesNotExist($this->base . '/site/' . $relative . 'new.php');
        $job = $this->coordinator()->beginPreflight($job['id']);
        for ($i = 0; $i < 15 && $job['phase'] !== 'preflight_complete'; $i++) {
            $job = $this->coordinator()->step($job['id']);
        }
        self::assertSame('preflight_complete', $job['phase']);
        self::assertFalse($job['safe_to_apply']);
    }

    public function testInvalidIntendedPostUpdateStateIsRejectedBeforeBackup(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        $this->provider->paths = [$path];
        $this->provider->intents[$path] = ['exists' => true, 'sha256' => 'bad'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $this->expectExceptionMessage('intent');
        $this->coordinator()->step($job['id']);
    }

    public function testProviderDriftStopsBeforeNextCaptureStep(): void
    {
        $this->provider->paths = ['wp-content/plugins/example/a.php'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $job = $this->coordinator()->step($job['id']);
        $this->provider->version = 'v2'; // Includes new or missing files in a real provider.
        $this->expectExceptionMessage('drift');
        $this->coordinator()->step($job['id']);
    }

    public function testBackupFailureAndDuplicatePathsNeverComplete(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        file_put_contents($this->base . '/site/' . $path, 'before');
        $this->provider->paths = [$path, $path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $job = $this->coordinator()->step($job['id']);
        $job = $this->coordinator()->step($job['id']);
        file_put_contents($this->base . '/site/' . $path, 'changed');
        try {
            $this->coordinator()->step($job['id']);
            self::fail('Changed file must fail capture.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed', $error->getMessage());
        }
        self::assertSame('changed', file_get_contents($this->base . '/site/' . $path));
        $this->expectException(\RuntimeException::class);
        $this->coordinator()->entry($job['id'], 0);
    }

    public function testRepeatedPathCannotBeCapturedTwice(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        $this->provider->paths = [$path, $path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        try {
            for ($i = 0; $i < 20; $i++) { $job = $this->coordinator()->step($job['id']); }
            self::fail('A duplicate cursor result must be rejected.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('repeated', $error->getMessage());
        }
        self::assertSame(1, $job['count']);
    }

    public function testCyclicProviderCursorIsRejectedEvenForDifferentPaths(): void
    {
        $this->provider->cycle = true;
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $this->expectExceptionMessage('cursor');
        for ($i = 0; $i < 30; $i++) { $job = $this->coordinator()->step($job['id']); }
    }

    public function testCursorMarkerIsIdempotentAfterAnInterruptedCheckpoint(): void
    {
        $this->provider->paths = ['wp-content/plugins/example/a.php'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $statePath = $this->base . '/manifest/' . $job['id'] . '/state';
        $priorState = file_get_contents($statePath);
        $started = $this->coordinator()->step($job['id']);
        self::assertSame('start', $started['phase']);
        file_put_contents($statePath, $priorState);
        $resumed = $this->coordinator()->step($job['id']);
        self::assertSame('start', $resumed['phase']);
        for ($i = 0; $i < 20 && $resumed['phase'] !== 'complete'; $i++) { $resumed = $this->coordinator()->step($job['id']); }
        self::assertSame('complete', $resumed['phase']);
        self::assertSame(1, $resumed['count']);
    }

    public function testForgedCursorMarkerStopsBeforeAnotherSnapshot(): void
    {
        $this->provider->paths = ['wp-content/plugins/example/a.php'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $dir = $this->base . '/manifest/' . $job['id'];
        $priorState = file_get_contents($dir . '/state');
        $this->coordinator()->step($job['id']);
        file_put_contents($dir . '/cursor-' . hash('sha256', '1'), 'forged');
        file_put_contents($dir . '/state', $priorState);
        $this->expectExceptionMessage('authentication');
        $this->coordinator()->step($job['id']);
    }

    public function testIntentBindingAndManifestPublicationResumeAfterInterruption(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        file_put_contents($this->base . '/site/' . $path, 'before');
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $statePath = $this->base . '/manifest/' . $job['id'] . '/state';
        $interrupted = null;
        for ($i = 0; $i < 20 && $job['count'] === 0; $i++) {
            $prior = file_get_contents($statePath);
            $phase = $job['phase'];
            $job = $this->coordinator()->step($job['id']);
            if ($phase === 'verify' && $job['count'] === 1) { $interrupted = $prior; }
        }
        self::assertIsString($interrupted);
        $intent = $this->coordinator()->entry($job['id'], 0)['intent'];
        file_put_contents($statePath, $interrupted);
        $job = $this->coordinator()->step($job['id']);
        self::assertSame(1, $job['count']);
        self::assertSame($intent, $this->coordinator()->entry($job['id'], 0)['intent']);
        $job = $this->coordinator()->step($job['id']);
        self::assertSame('complete', $job['phase']);
    }

    public function testMissingBeforeAndMissingIntentCannotCreateANoopBackup(): void
    {
        $path = 'wp-content/plugins/example/absent.php';
        $this->provider->paths = [$path];
        $this->provider->intents[$path] = ['exists' => false];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $this->expectExceptionMessage('no before or intended state');
        for ($i = 0; $i < 20; $i++) { $job = $this->coordinator()->step($job['id']); }
    }

    public function testManifestPageTamperingIsRejected(): void
    {
        $this->provider->paths = ['wp-content/plugins/example/a.php'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 15 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        self::assertSame('complete', $job['phase']);
        file_put_contents($this->base . '/manifest/' . $job['id'] . '/page-0', 'tampered');
        $this->expectExceptionMessage('authentication');
        $this->coordinator()->entry($job['id'], 0);
    }

    public function testOutOfScopeFileIsRejectedBeforeSnapshot(): void
    {
        $this->provider->paths = ['wp-content/plugins/another/file.php'];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        $this->expectExceptionMessage('out-of-scope');
        $this->coordinator()->step($job['id']);
    }

    public function testPreflightRejectsCorruptEncryptedSnapshot(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        file_put_contents($this->base . '/site/' . $path, 'before');
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 20 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        $entry = $this->coordinator()->entry($job['id'], 0);
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $entry['snapshot'] . '/chunk-0.enc', 'broken');
        $job = $this->coordinator()->beginPreflight($job['id']);
        $this->expectExceptionMessage('authentication');
        $this->coordinator()->step($job['id']);
    }

    public function testPreflightRejectsMissingSnapshotBeforeAnyMutation(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        file_put_contents($this->base . '/site/' . $path, 'before');
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 20 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        $entry = $this->coordinator()->entry($job['id'], 0);
        unlink($this->base . '/storage/restore-points/targeted-files/' . $entry['snapshot'] . '/receipt.enc');
        $job = $this->coordinator()->beginPreflight($job['id']);
        try {
            $this->coordinator()->step($job['id']);
            self::fail('Missing snapshot must fail before any mutation.');
        } catch (\RuntimeException $error) {
            self::assertSame('before', file_get_contents($this->base . '/site/' . $path));
        }
    }

    public function testPreflightRejectsChangedTargetEvenIfProviderDoesNotReportDrift(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        file_put_contents($this->base . '/site/' . $path, 'before');
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 20 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        file_put_contents($this->base . '/site/' . $path, 'change');
        $job = $this->coordinator()->beginPreflight($job['id']);
        $this->expectExceptionMessage('changed');
        for ($i = 0; $i < 20 && $job['phase'] !== 'preflight_complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
    }

    public function testPreflightRejectsAFileCreatedAfterItsMissingPreimage(): void
    {
        $path = 'wp-content/plugins/example/new.php';
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 20 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        file_put_contents($this->base . '/site/' . $path, 'later file');
        $job = $this->coordinator()->beginPreflight($job['id']);
        $this->expectExceptionMessage('changed');
        for ($i = 0; $i < 20 && $job['phase'] !== 'preflight_complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
    }

    public function testLiveTargetVerificationUsesBoundedResumableReads(): void
    {
        $path = 'wp-content/plugins/example/large.php';
        file_put_contents($this->base . '/site/' . $path, str_repeat('x', 700000));
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 30 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        $entry = $this->coordinator()->entry($job['id'], 0);
        $newSnapshot = function (): TargetedFileSnapshot {
            return new TargetedFileSnapshot($this->storage, $this->base . '/site', 'snapshot-key', $this->base . '/site');
        };
        self::assertSame('verifying', $newSnapshot()->beginUpdateTargetVerification($entry['snapshot'], $job['id'])['status']);
        self::assertSame(262144, $newSnapshot()->stepUpdateTargetVerification($entry['snapshot'], $job['id'])['offset']);
        self::assertSame(524288, $newSnapshot()->stepUpdateTargetVerification($entry['snapshot'], $job['id'])['offset']);
        $complete = $newSnapshot()->stepUpdateTargetVerification($entry['snapshot'], $job['id']);
        self::assertSame(['status' => 'verified', 'offset' => 700000], $complete);
        self::assertSame($complete, $newSnapshot()->stepUpdateTargetVerification($entry['snapshot'], $job['id']));
    }

    public function testLegacyRecursiveCleanupCannotDeleteTargetedSnapshots(): void
    {
        $root = $this->base . '/storage/restore-points';
        mkdir($root . '/targeted-files/file-test', 0700, true);
        file_put_contents($root . '/targeted-files/file-test/receipt', 'pinned');
        mkdir($root . '/restore-test', 0700);
        file_put_contents($root . '/restore-test/ordinary', 'normal');
        foreach ([BackupStorageManager::class, RestorePointManager::class] as $class) {
            $reflection = new \ReflectionClass($class);
            $manager = $reflection->newInstanceWithoutConstructor();
            $storage = $reflection->getProperty('storage');
            $storage->setAccessible(true);
            $storage->setValue($manager, $this->storage);
            $method = $reflection->getMethod($class === BackupStorageManager::class ? 'deleteLocalDirectoryIfSafe' : 'deleteDirectoryInsideRoot');
            $method->setAccessible(true);
            $method->invoke($manager, $root . '/targeted-files', $root);
            self::assertFileExists($root . '/targeted-files/file-test/receipt');
        }
        $reflection = new \ReflectionClass(BackupStorageManager::class);
        $manager = $reflection->newInstanceWithoutConstructor();
        $storage = $reflection->getProperty('storage');
        $storage->setAccessible(true);
        $storage->setValue($manager, $this->storage);
        $method = $reflection->getMethod('deleteLocalFileIfSafe');
        $method->setAccessible(true);
        $method->invoke($manager, $root . '/targeted-files/file-test/receipt', $root);
        self::assertFileExists($root . '/targeted-files/file-test/receipt');
        $method = $reflection->getMethod('deleteLocalDirectoryIfSafe');
        $method->setAccessible(true);
        $method->invoke($manager, $root . '/restore-test', $root);
        self::assertDirectoryDoesNotExist($root . '/restore-test');
    }

    public function testConfirmedRetirementIsResumableAndNeverDeletesBackups(): void
    {
        $path = 'wp-content/plugins/example/a.php';
        file_put_contents($this->base . '/site/' . $path, 'before');
        $this->provider->paths = [$path];
        $job = $this->coordinator()->start('wp-content/plugins/example');
        for ($i = 0; $i < 20 && $job['phase'] !== 'complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        $entry = $this->coordinator()->entry($job['id'], 0);
        $job = $this->coordinator()->beginPreflight($job['id']);
        for ($i = 0; $i < 10 && $job['phase'] !== 'preflight_complete'; $i++) { $job = $this->coordinator()->step($job['id']); }
        $GLOBALS['shieldx_test_current_user_id'] = 12;
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_retire_update_manifest_' . $job['id']] = 'valid';
        try {
            $this->coordinator()->beginRetirement($job['id'], 'valid', '');
            self::fail('Explicit confirmation is required.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('RETIRE', $error->getMessage());
        }
        $job = $this->coordinator()->beginRetirement($job['id'], 'valid', 'RETIRE');
        $GLOBALS['shieldx_test_current_user_id'] = 13;
        try {
            $this->coordinator()->stepRetirement($job['id'], 'valid');
            self::fail('A different administrator cannot resume this retirement.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('owner', $error->getMessage());
        }
        $GLOBALS['shieldx_test_current_user_id'] = 12;
        // Simulate a crash after the per-file unpin and before its manifest checkpoint.
        $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'snapshot-key', $this->base . '/site');
        $snapshot->retireUpdateManifestPin($entry['snapshot'], $job['id'], static function (): bool { return true; });
        $job = $this->coordinator()->stepRetirement($job['id'], 'valid');
        $job = $this->coordinator()->stepRetirement($job['id'], 'valid');
        self::assertSame('retired', $job['phase']);
        self::assertNotContains($job['id'], $snapshot->inspect($entry['snapshot'])['manifest_pins']);
        self::assertSame('before', $snapshot->readChunk($entry['snapshot'], 0));
        self::assertSame('before', file_get_contents($this->base . '/site/' . $path));
        unset($GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_valid_nonces']['shieldx_retire_update_manifest_' . $job['id']]);
    }
}
