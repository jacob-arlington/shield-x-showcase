<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedFileSnapshot;
use ShieldX\Storage\FileStorage;

final class TargetedFileSnapshotTest extends TestCase
{
    /** @var string */
    private $base;
    /** @var string */
    private $root;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-file-target-' . bin2hex(random_bytes(8));
        $this->root = $this->base . '/site';
        mkdir($this->root, 0700, true);
        (new FileStorage($this->base . '/storage'))->ensure();
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->base . '/storage'))->remove();
        $this->removeTestPath($this->root);
        @rmdir($this->base);
    }

    public function testResumableEncryptedCaptureAndVerification(): void
    {
        $data = str_repeat('secret-file-content-', 34000);
        file_put_contents($this->root . '/sample.php', $data);
        $archive = $this->archive();
        $state = $archive->start('sample.php');
        $id = $state['id'];
        $steps = 0;
        while ($state['status'] !== 'ready' && $steps++ < 20) {
            $archive = $this->archive();
            $state = $archive->step($id);
        }
        self::assertSame('ready', $state['status']);
        self::assertGreaterThan(4, $steps);
        $metadata = $archive->inspect($id);
        self::assertSame(hash('sha256', $data), $metadata['sha256']);
        $reconstructed = '';
        for ($index = 0; $index < $metadata['chunks']; $index++) {
            $cipher = (string) file_get_contents($this->base . '/storage/restore-points/targeted-files/' . $id . '/chunk-' . $index . '.enc');
            self::assertStringNotContainsString('secret-file-content', $cipher);
            $reconstructed .= $archive->readChunk($id, $index);
        }
        self::assertSame($data, $reconstructed);
        $this->expectException(\RuntimeException::class);
        $archive->readChunk($id, $metadata['chunks']);
    }

    public function testSameSaltCannotReadAFileReceiptBoundToAnotherSite(): void
    {
        file_put_contents($this->root . '/site-bound.php', 'private');
        $storage = new FileStorage($this->base . '/storage');
        $first = new TargetedFileSnapshot($storage, $this->root, 'same-site-salt', $this->root, null, hash('sha256', 'site-a'));
        $capture = $first->start('site-bound.php');
        $second = new TargetedFileSnapshot($storage, $this->root, 'same-site-salt', $this->root, null, hash('sha256', 'site-b'));
        $this->expectExceptionMessage('authentication');
        $second->inspect($capture['id']);
    }

    /** @runInSeparateProcess */
    public function testWordPressFailsClosedWhenSiteIdentityIsUnavailable(): void
    {
        define('WPINC', 'wp-includes');
        $this->expectExceptionMessage('site identity');
        new TargetedFileSnapshot(new FileStorage($this->base . '/storage'), $this->root, 'same-site-salt', $this->root);
    }

    /** @runInSeparateProcess */
    public function testWordPressSiteUrlBindsFileReceiptWithSameSalt(): void
    {
        define('WPINC', 'wp-includes');
        eval('function site_url($path = "") { return $GLOBALS["targeted_fixture_site"] . $path; }');
        $GLOBALS['targeted_fixture_site'] = 'https://site-a.example';
        file_put_contents($this->root . '/site-bound.php', 'private');
        $storage = new FileStorage($this->base . '/storage');
        $first = new TargetedFileSnapshot($storage, $this->root, 'same-site-salt', $this->root);
        $capture = $first->start('site-bound.php');
        $GLOBALS['targeted_fixture_site'] = 'https://site-b.example';
        $second = new TargetedFileSnapshot($storage, $this->root, 'same-site-salt', $this->root);
        $this->expectExceptionMessage('authentication');
        $second->inspect($capture['id']);
    }

    public function testPackageBatchResumesPartialCaptureAndAuthenticatesEveryChunk(): void
    {
        $data = random_bytes(700000);
        file_put_contents($this->root . '/asset.bin', $data);
        $archive = $this->archive();
        $id = $archive->start('asset.bin')['id'];
        $partial = $archive->step($id);
        self::assertGreaterThan(0, $partial['offset']);
        self::assertLessThan(strlen($data), $partial['offset']);
        do {
            $state = $this->archive()->step($id, true);
        } while ($state['status'] !== 'ready');
        self::assertSame(hash('sha256', $data), $archive->inspect($id)['sha256']);
        $archive->beginBackupVerification($id);
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $id . '/chunk-1.enc', 'tampered');
        $this->expectExceptionMessage('authentication');
        $archive->stepBackupVerification($id, true);
    }

    public function testPackageBatchReopensSavedChunksBeforeTrustingTheLiveFile(): void
    {
        $data = random_bytes(700000);
        file_put_contents($this->root . '/asset.bin', $data);
        $id = $this->archive()->start('asset.bin')['id'];
        $this->archive()->step($id, true);
        // Damage a checkpointed chunk before the worker accepts its digest.
        $dir = $this->base . '/storage/restore-points/targeted-files/' . $id;
        file_put_contents($dir . '/chunk-0.enc', 'tampered');
        $this->expectExceptionMessage('authentication');
        do {
            $state = $this->archive()->step($id, true);
        } while ($state['status'] !== 'ready');
    }

    public function testRestorePreflightHashesTheCurrentAuthenticatedArchive(): void
    {
        $data = random_bytes(700000);
        file_put_contents($this->root . '/asset.bin', $data);
        $archive = $this->archive();
        $id = $archive->start('asset.bin')['id'];
        do {
            $state = $archive->step($id, true);
        } while ($state['status'] !== 'ready');
        $archive->beginBackupVerification($id);
        do {
            $progress = $archive->stepBackupVerification($id, true);
        } while ($progress['status'] !== 'verified');
        self::assertSame(hash('sha256', $data), $archive->packageArchiveDigest($id));
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $id . '/chunk-1.enc', 'tampered');
        $this->expectExceptionMessage('authentication');
        $archive->packageArchiveDigest($id);
    }

    public function testOriginallyAbsentAndEmptyFilesAreDistinct(): void
    {
        $archive = $this->archive();
        $missing = $archive->start('missing.php');
        self::assertSame('ready', $missing['status']);
        self::assertSame(['exists' => false], $archive->inspect($missing['id'])['before']);
        file_put_contents($this->root . '/empty.php', '');
        $empty = $archive->start('empty.php');
        $empty = $archive->step($empty['id']);
        $empty = $archive->step($empty['id']);
        self::assertSame('ready', $empty['status']);
        self::assertTrue($archive->inspect($empty['id'])['before']['exists']);
        self::assertSame(hash('sha256', ''), $archive->inspect($empty['id'])['sha256']);
    }

    public function testUnavailableDurabilityStopsSnapshotBeforeReady(): void
    {
        if (\ShieldX\Maintenance\BackupSync::available()) {
            self::markTestSkipped('Run this test in a PHP process with all disk sync methods disabled.');
        }
        file_put_contents($this->root . '/sample.php', 'original');
        try {
            $this->archive()->start('sample.php');
            self::fail('A snapshot must not be reported ready without durable storage.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('Durable', $error->getMessage());
            self::assertSame('original', file_get_contents($this->root . '/sample.php'));
        }
    }

    public function testModificationAcrossChunkBoundariesFailsClosed(): void
    {
        $path = $this->root . '/change.php';
        file_put_contents($path, str_repeat('a', 600000));
        $archive = $this->archive();
        $state = $archive->start('change.php');
        $state = $archive->step($state['id']);
        $handle = fopen($path, 'r+b');
        fwrite($handle, 'b');
        fclose($handle);
        try {
            for ($index = 0; $index < 20; $index++) {
                $state = $archive->step($state['id']);
            }
            self::fail('A changed source must not produce a ready backup.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed', $error->getMessage());
            self::assertNotSame('ready', $archive->inspect($state['id'])['status']);
        }
    }

    public function testParentSymlinkSwapIsRejected(): void
    {
        mkdir($this->root . '/parent');
        mkdir($this->root . '/other');
        file_put_contents($this->root . '/parent/file.php', str_repeat('a', 400000));
        file_put_contents($this->root . '/other/file.php', 'other data');
        $archive = $this->archive();
        $state = $archive->start('parent/file.php');
        $archive->step($state['id']);
        rename($this->root . '/parent', $this->root . '/original');
        if (!@symlink($this->root . '/other', $this->root . '/parent')) {
            self::markTestSkipped('Symlink creation is unavailable.');
        }
        $this->expectException(\RuntimeException::class);
        $archive->step($state['id']);
    }

    public function testUnreadableFileAndTraversalAreRejected(): void
    {
        $archive = $this->archive();
        try {
            $archive->start('../outside');
            self::fail('Traversal must be rejected.');
        } catch (\InvalidArgumentException $error) {
            self::assertStringContainsString('invalid', $error->getMessage());
        }
        $path = $this->root . '/unreadable.php';
        file_put_contents($path, 'private');
        chmod($path, 0000);
        if (is_readable($path)) {
            self::markTestSkipped('The current user can read chmod 000 files.');
        }
        $this->expectException(\RuntimeException::class);
        $archive->start('unreadable.php');
    }

    public function testTamperedChunkFailsAuthentication(): void
    {
        file_put_contents($this->root . '/tiny.php', 'secret');
        $archive = $this->archive();
        $state = $archive->start('tiny.php');
        $state = $archive->step($state['id']);
        $state = $archive->step($state['id']);
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $state['id'] . '/chunk-0.enc', 'tampered');
        $this->expectException(\RuntimeException::class);
        $archive->readChunk($state['id'], 0);
    }

    public function testRestoreStagingStreamsPreimageAndDoesNotMutateTarget(): void
    {
        $path = $this->root . '/restore.php';
        $original = str_repeat('original confidential bytes-', 26000);
        file_put_contents($path, $original);
        chmod($path, 0640);
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'restore.php');
        $changed = 'the subsequently changed target';
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, $changed));
        file_put_contents($path, $changed);
        $stage = $archive->prepareRestore($snapshot['id']);
        for ($i = 0; $stage['status'] !== 'verified' && $i < 20; $i++) {
            $stage = $this->archive()->stepRestore($snapshot['id']);
        }
        self::assertSame('verified', $stage['status']);
        self::assertSame($changed, file_get_contents($path));
        $stagedFile = $this->base . '/storage/restore-points/targeted-files/' . $snapshot['id'] . '/restore-stage';
        self::assertSame($original, file_get_contents($stagedFile));
        self::assertSame(0640, fileperms($stagedFile) & 0777);
    }

    public function testRestoreStagingRejectsConflictingTargetHash(): void
    {
        $path = $this->root . '/conflict.php';
        file_put_contents($path, 'before');
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'conflict.php');
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, 'expected update'));
        file_put_contents($path, 'someone else changed this');
        $archive->prepareRestore($snapshot['id']);
        try {
            for ($i = 0; $i < 5; $i++) { $archive->stepRestore($snapshot['id']); }
            self::fail('A target content conflict must stop staging.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('expected changed content', $error->getMessage());
            self::assertSame('someone else changed this', file_get_contents($path));
        }
    }

    public function testRestoreRequiresAnIntentBoundBeforeTheChange(): void
    {
        $path = $this->root . '/unbound.php';
        file_put_contents($path, 'before');
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'unbound.php');
        try {
            $archive->prepareRestore($snapshot['id']);
            self::fail('An unbound backup cannot authorize a restore.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('not available', $error->getMessage());
        }
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, 'after'));
        $this->expectException(\RuntimeException::class);
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, 'different'));
    }

    public function testRestoreRejectsLaterPermissionChanges(): void
    {
        $path = $this->root . '/permissions.php';
        file_put_contents($path, 'before');
        chmod($path, 0644);
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'permissions.php');
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, 'after'));
        file_put_contents($path, 'after');
        chmod($path, 0600);
        $this->expectException(\RuntimeException::class);
        $archive->prepareRestore($snapshot['id']);
    }

    public function testRestoreStagingRejectsCorruptedPreimageBeforeTargetChange(): void
    {
        $path = $this->root . '/corrupt.php';
        file_put_contents($path, 'before');
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'corrupt.php');
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, 'after'));
        file_put_contents($path, 'after');
        $archive->prepareRestore($snapshot['id']);
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $snapshot['id'] . '/chunk-0.enc', 'tampered');
        try {
            $archive->stepRestore($snapshot['id']);
            self::fail('A corrupt backup must not stage a restore.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
            self::assertSame('after', file_get_contents($path));
        }
    }

    public function testOriginallyAbsentFileStagesRemovalWithoutDeletingIt(): void
    {
        $archive = $this->archive();
        $snapshot = $archive->start('created.php');
        $path = $this->root . '/created.php';
        $parent = stat($this->root);
        $archive->bindIntent($snapshot['id'], ['exists' => true, 'sha256' => hash('sha256', 'new file'),
            'mode' => 0100644, 'uid' => (int) $parent['uid'], 'gid' => (int) $parent['gid']]);
        file_put_contents($path, 'new file');
        chmod($path, 0644);
        $stage = $archive->prepareRestore($snapshot['id']);
        for ($i = 0; $stage['status'] !== 'verified' && $i < 5; $i++) {
            $stage = $archive->stepRestore($snapshot['id']);
        }
        self::assertSame('verified', $stage['status']);
        self::assertSame('new file', file_get_contents($path));
        self::assertFileDoesNotExist($this->base . '/storage/restore-points/targeted-files/' . $snapshot['id'] . '/restore-stage');
    }

    public function testDeletedFileCanStageItsOriginalWithoutRecreatingTarget(): void
    {
        $path = $this->root . '/removed.php';
        file_put_contents($path, 'before');
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'removed.php');
        $archive->bindIntent($snapshot['id'], ['exists' => false]);
        unlink($path);
        $stage = $archive->prepareRestore($snapshot['id']);
        for ($i = 0; $stage['status'] !== 'verified' && $i < 10; $i++) {
            $stage = $archive->stepRestore($snapshot['id']);
        }
        self::assertSame('verified', $stage['status']);
        self::assertFileDoesNotExist($path);
        self::assertSame('before', file_get_contents($this->base . '/storage/restore-points/targeted-files/' . $snapshot['id'] . '/restore-stage'));
    }

    public function testCorruptPrivateStageCannotPassPreimageVerification(): void
    {
        $path = $this->root . '/stage-corruption.php';
        file_put_contents($path, str_repeat('a', 500000));
        $archive = $this->archive();
        $snapshot = $this->capture($archive, 'stage-corruption.php');
        $archive->bindIntent($snapshot['id'], $this->fileIntent($path, 'after'));
        file_put_contents($path, 'after');
        $archive->prepareRestore($snapshot['id']);
        $archive->stepRestore($snapshot['id']);
        $stagedFile = $this->base . '/storage/restore-points/targeted-files/' . $snapshot['id'] . '/restore-stage';
        $handle = fopen($stagedFile, 'r+b');
        fwrite($handle, 'b');
        fclose($handle);
        try {
            for ($i = 0; $i < 10; $i++) { $archive->stepRestore($snapshot['id']); }
            self::fail('A corrupt private stage must not pass verification.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('preimage failed integrity', $error->getMessage());
            self::assertSame('after', file_get_contents($path));
        }
    }

    public function testSnapshotRefusesStorageInsideDocumentRoot(): void
    {
        $inside = new FileStorage($this->root . '/private-looking-storage');
        $inside->ensure();
        file_put_contents($this->root . '/site.php', 'before');
        $archive = new TargetedFileSnapshot($inside, $this->root, 'file-test-secret', $this->root);
        $this->expectException(\RuntimeException::class);
        $archive->start('site.php');
    }

    public function testSnapshotRejectsWebRootAboveWordPressRoot(): void
    {
        file_put_contents($this->root . '/site.php', 'before');
        $archive = new TargetedFileSnapshot(new FileStorage($this->base . '/storage'), $this->root, 'file-test-secret', $this->base);
        $this->expectException(\RuntimeException::class);
        $archive->start('site.php');
    }

    public function testSnapshotRejectsUnknownWebRoot(): void
    {
        file_put_contents($this->root . '/site.php', 'before');
        $archive = new TargetedFileSnapshot(new FileStorage($this->base . '/storage'), $this->root, 'file-test-secret', '');
        $this->expectException(\RuntimeException::class);
        $archive->start('site.php');
    }

    /** @return array{id:string,status:string,offset:int,size:int} */
    private function capture(TargetedFileSnapshot $archive, string $path): array
    {
        $state = $archive->start($path);
        for ($i = 0; $state['status'] !== 'ready' && $i < 20; $i++) {
            $state = $archive->step($state['id']);
        }
        self::assertSame('ready', $state['status']);
        return $state;
    }

    private function archive(): TargetedFileSnapshot
    {
        return new TargetedFileSnapshot(new FileStorage($this->base . '/storage'), $this->root, 'file-test-secret', $this->root);
    }

    /** @return array<string,mixed> */
    private function fileIntent(string $path, string $content): array
    {
        $stat = lstat($path);
        return ['exists' => true, 'sha256' => hash('sha256', $content), 'mode' => (int) $stat['mode'],
            'uid' => (int) $stat['uid'], 'gid' => (int) $stat['gid']];
    }

    private function removeTestPath(string $path): void
    {
        if (is_link($path)) {
            @unlink($path);
            return;
        }
        if (is_file($path)) {
            @chmod($path, 0600);
            @unlink($path);
            return;
        }
        if (!is_dir($path)) { return; }
        foreach (new \FilesystemIterator($path) as $entry) {
            $this->removeTestPath($entry->getPathname());
        }
        @rmdir($path);
    }
}
