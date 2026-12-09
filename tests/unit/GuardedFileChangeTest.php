<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedFileSnapshot;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;
use ShieldXRecoveryRuntime\TargetedQuarantine;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/targeted-quarantine.php.tpl';

if (!defined('SHIELDX_FILE_FIXTURE')) { define('SHIELDX_FILE_FIXTURE', true); }

final class GuardedFileChangeTest extends TestCase
{
    private $base;
    private $storage;
    private $fence;
    private $quarantine;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('Guarded file writes require POSIX durable storage.');
        }
        $this->base = sys_get_temp_dir() . '/shieldx-guarded-file-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site', 0700, true);
        mkdir($this->base . '/vault', 0700, true);
        $this->storage = new FileStorage($this->base . '/storage');
        $this->storage->ensure();
        $this->fence = new TargetedMutationFence($this->storage, $this->base . '/site', 'file-test', 'fence-key', $this->base . '/site');
        $this->fence->initialize();
        $this->quarantine = new TargetedQuarantine($this->base . '/vault', str_repeat('a', 64), $this->base . '/site', $this->base . '/site');
        $this->quarantine->initialize();
    }

    protected function tearDown(): void
    {
        $this->storage->remove();
        foreach (glob($this->base . '/site/*') ?: [] as $path) { unlink($path); }
        foreach (glob($this->base . '/vault/{*,.*}', GLOB_BRACE) ?: [] as $path) { if (is_file($path)) { unlink($path); } }
        rmdir($this->base . '/vault');
        rmdir($this->base . '/site');
        rmdir($this->base);
    }

    public function testBoundedFileChangeCapturesBeforeWritingAndClosesLease(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        chmod($path, 0640);
        $snapshot = $this->capture();
        $before = $snapshot->inspect($this->snapshotId)['before'];
        try {
            $snapshot->prepareOwnedChange($this->snapshotId, $this->intent($before, 'after'), $this->fence->current());
            self::fail('A missing host metadata verifier must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('metadata', $error->getMessage());
        }
        $snapshot->prepareOwnedChange($this->snapshotId, $this->intent($before, 'after'), $this->fence->current(), $this->fixtureMetadata());
        $result = $snapshot->applyOwnedChange($this->snapshotId, 'after', $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('committed', $result['status']);
        self::assertSame('after', file_get_contents($path));
        self::assertSame(0640, fileperms($path) & 0777);
        self::assertSame('before', $snapshot->readChunk($this->snapshotId, 0));
        self::assertSame(1, $this->fence->current()['epoch']);
    }

    public function testPostRenameInterruptionReconcilesWithoutASecondWrite(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = $this->capture();
        $before = $snapshot->inspect($this->snapshotId)['before'];
        $snapshot->prepareOwnedChange($this->snapshotId, $this->intent($before, 'after'), $this->fence->current(), $this->fixtureMetadata());
        $interrupt = static function (string $target, array $stat): bool {
            return basename($target) !== 'file.php' || file_get_contents($target) !== 'after';
        };
        try {
            $snapshot->applyOwnedChange($this->snapshotId, 'after', $this->fence, $this->guard(), $interrupt);
            self::fail('The simulated interrupted verification must fail.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('verified', $error->getMessage());
        }
        self::assertSame('after', file_get_contents($path));
        $result = $snapshot->reconcileOwnedChange($this->snapshotId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('committed', $result['status']);
        self::assertSame(1, $this->fence->current()['epoch']);
    }

    public function testConcurrentChangedFileIsNotOverwritten(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = $this->capture();
        $before = $snapshot->inspect($this->snapshotId)['before'];
        $snapshot->prepareOwnedChange($this->snapshotId, $this->intent($before, 'after'), $this->fence->current(), $this->fixtureMetadata());
        file_put_contents($path, 'someone else');
        try {
            $snapshot->applyOwnedChange($this->snapshotId, 'after', $this->fence, $this->guard(), $this->fixtureMetadata());
            self::fail('A changed target must not be overwritten.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed', $error->getMessage());
        }
        self::assertSame('someone else', file_get_contents($path));
        $this->expectException(\RuntimeException::class);
        $this->fence->current();
    }

    public function testOwnedRestoreRequiresSecondTargetedSnapshot(): void
    {
        [$snapshot, $originalId, $redoId] = $this->prepareRestoreFixture();
        $snapshot->prepareOwnedRestore($originalId, $redoId, $this->fence->current());
        $result = $snapshot->publishOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('restored', $result['status']);
        self::assertSame('before', file_get_contents($this->base . '/site/file.php'));
        self::assertSame('after', $snapshot->readChunk($redoId, 0));
        self::assertSame(1, $this->fence->current()['epoch']);
    }

    public function testInterruptedRestoreCanReconcileAfterAtomicRename(): void
    {
        [$snapshot, $originalId, $redoId] = $this->prepareRestoreFixture();
        $snapshot->prepareOwnedRestore($originalId, $redoId, $this->fence->current());
        $interrupt = static function (string $target, array $stat): bool {
            return basename($target) !== 'file.php' || file_get_contents($target) !== 'before';
        };
        try {
            $snapshot->publishOwnedRestore($originalId, $this->fence, $this->guard(), $interrupt);
            self::fail('The simulated post-rename interruption must retain its lease.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('verified', $error->getMessage());
        }
        self::assertSame('before', file_get_contents($this->base . '/site/file.php'));
        $outcome = $snapshot->reconcileOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('committed', $outcome['status']);
        self::assertSame('after', $snapshot->readChunk($redoId, 0));
    }

    public function testRestoreRefusesCorruptedPreRestoreBackup(): void
    {
        [$snapshot, $originalId, $redoId] = $this->prepareRestoreFixture();
        $snapshot->prepareOwnedRestore($originalId, $redoId, $this->fence->current());
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $redoId . '/chunk-0.enc', 'corrupt');
        try {
            $snapshot->publishOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
            self::fail('An unreadable redo backup must stop restore before mutation.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        self::assertSame('after', file_get_contents($this->base . '/site/file.php'));
    }

    public function testLargeEncryptedBackupCanBeReadBackInBoundedSteps(): void
    {
        file_put_contents($this->base . '/site/file.php', str_repeat('a', 3 * 1024 * 1024));
        $snapshot = $this->capture();
        $state = $snapshot->beginBackupVerification($this->snapshotId);
        $steps = 0;
        while ($state['status'] !== 'verified') {
            $previous = $state['offset'];
            $state = $snapshot->stepBackupVerification($this->snapshotId);
            self::assertLessThanOrEqual(262144, $state['offset'] - $previous);
            $steps++;
        }
        self::assertSame(12, $steps);
        self::assertSame(3 * 1024 * 1024, $state['offset']);
        self::assertSame('verified', $snapshot->inspect($this->snapshotId)['backup_verification_status']);
    }

    public function testInterruptedReadbackRejectsCorruptedLaterChunk(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, str_repeat('b', 600000));
        $snapshot = $this->capture();
        $snapshot->beginBackupVerification($this->snapshotId);
        $snapshot->stepBackupVerification($this->snapshotId);
        file_put_contents($this->base . '/storage/restore-points/targeted-files/' . $this->snapshotId . '/chunk-1.enc', 'corrupt');
        try {
            $snapshot->stepBackupVerification($this->snapshotId);
            self::fail('A corrupt later chunk must not be verified.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        self::assertSame(600000, filesize($path));
    }

    public function testResumableRestoreKeepsLeaseAcrossStagingRequests(): void
    {
        [$snapshot, $originalId, $redoId] = $this->prepareRestoreFixture(false);
        $backup = $snapshot->beginBackupVerification($redoId);
        while ($backup['status'] !== 'verified') { $backup = $snapshot->stepBackupVerification($redoId); }
        $start = $snapshot->beginResumableOwnedRestore($originalId, $redoId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('running', $start['status']);
        try {
            $this->fence->current();
            self::fail('The restore lease must survive between requests.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard());
        while ($state['status'] !== 'verified') {
            $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
            $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard());
        }
        self::assertSame('after', file_get_contents($this->base . '/site/file.php'));
        $finished = $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('restored', $finished['status']);
        self::assertSame('before', file_get_contents($this->base . '/site/file.php'));
        self::assertSame('after', $snapshot->readChunk($redoId, 0));
        self::assertSame(1, $this->fence->current()['epoch']);
    }

    public function testResumableRestoreReconcilesInterruptionAfterRename(): void
    {
        [$snapshot, $originalId, $redoId] = $this->prepareRestoreFixture(false);
        $snapshot->beginResumableOwnedRestore($originalId, $redoId, $this->fence, $this->guard(), $this->fixtureMetadata());
        do {
            $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard());
        } while ($state['status'] !== 'verified');
        $interrupt = static function (string $target, array $stat): bool {
            return basename($target) !== 'file.php' || file_get_contents($target) !== 'before';
        };
        try {
            $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $interrupt);
            self::fail('The simulated interruption must retain its lease.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('verified', $error->getMessage());
        }
        $outcome = $snapshot->reconcileResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('committed', $outcome['status']);
        self::assertSame('before', file_get_contents($this->base . '/site/file.php'));
        self::assertSame('after', $snapshot->readChunk($redoId, 0));
    }

    public function testLargeFileReplacementAndRestoreAreBoundedAcrossRequests(): void
    {
        $path = $this->base . '/site/file.php';
        $beforeContent = str_repeat('a', 3 * 1024 * 1024);
        $afterContent = str_repeat('b', 3 * 1024 * 1024);
        file_put_contents($path, $beforeContent);
        $snapshot = $this->capture();
        $originalId = $this->snapshotId;
        $before = $snapshot->inspect($originalId)['before'];
        $state = $snapshot->beginResumableOwnedChange($originalId, $this->intent($before, $afterContent), strlen($afterContent), $this->fence, $this->guard(), $this->fixtureMetadata());
        $steps = 0;
        while ($state['status'] !== 'ready') {
            $chunk = $state['phase'] === 'stage' ? substr($afterContent, $state['offset'], 262144) : null;
            $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
            $state = $snapshot->stepResumableOwnedChange($originalId, $this->fence, $chunk, $this->guard(), $this->fixtureMetadata());
            self::assertLessThan(100, ++$steps);
        }
        self::assertSame($beforeContent, file_get_contents($path));
        $snapshot->finishResumableOwnedChange($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame($afterContent, file_get_contents($path));
        $redo = $snapshot->start('file.php');
        while ($redo['status'] !== 'ready') { $redo = $snapshot->step($redo['id']); }
        $snapshot->bindIntent($redo['id'], $this->intent($before, $beforeContent));
        $snapshot->beginResumableOwnedRestore($originalId, $redo['id'], $this->fence, $this->guard(), $this->fixtureMetadata());
        $steps = 0;
        do {
            $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard());
            self::assertLessThan(100, ++$steps);
        } while ($state['status'] !== 'verified');
        $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame($beforeContent, file_get_contents($path));
    }

    public function testReviewedContentIsEncryptedBoundedAndBoundToTheAdministrator(): void
    {
        file_put_contents($this->base . '/site/file.php', 'before');
        $snapshot = $this->capture();
        $content = str_repeat('secret-reviewed-content-', 14000);
        $snapshot->claimReviewedCapture($this->snapshotId, 7, hash('sha256', 'before'), hash('sha256', $content), strlen($content));
        $snapshot->beginReviewedContent($this->snapshotId, 7, hash('sha256', 'before'), hash('sha256', $content), strlen($content));
        $first = substr($content, 0, 262144);
        $state = $snapshot->appendReviewedContent($this->snapshotId, 7, 0, $first);
        self::assertSame('uploading', $state['status']);
        self::assertSame($state['offset'], $snapshot->reviewedStatus($this->snapshotId, 7)['offset']);
        try {
            $snapshot->appendReviewedContent($this->snapshotId, 8, $state['offset'], substr($content, $state['offset']));
            self::fail('Another administrator cannot upload to this reviewed job.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('owner', $error->getMessage());
        }
        $state = $snapshot->appendReviewedContent($this->snapshotId, 7, $state['offset'], substr($content, $state['offset']));
        self::assertSame('ready', $state['status']);
        self::assertSame($content, $snapshot->readReviewedContent($this->snapshotId, 7, 0) . $snapshot->readReviewedContent($this->snapshotId, 7, 1));
        $sealed = file_get_contents($this->base . '/storage/restore-points/targeted-files/' . $this->snapshotId . '/reviewed-0.enc');
        self::assertStringNotContainsString('secret-reviewed-content-', $sealed);
    }

    public function testReviewedEditJobResumesThroughCaptureUploadAndOwnedPublication(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
        $content = str_repeat('reviewed-', 40000);
        $hash = hash('sha256', $content);
        self::assertSame('unchanged', $snapshot->startReviewedEdit('file.php', 7, hash('sha256', 'before'), hash('sha256', 'before'), 6)['status']);
        $capture = $snapshot->startReviewedEdit('file.php', 7, hash('sha256', 'before'), $hash, strlen($content));
        $this->snapshotId = $capture['id'];
        do { $capture = $snapshot->stepReviewedCapture($this->snapshotId, 7); } while ($capture['status'] === 'capturing');
        self::assertSame('uploading', $capture['status']);
        $snapshot->appendReviewedContent($this->snapshotId, 7, 0, substr($content, 0, 262144));
        $snapshot->appendReviewedContent($this->snapshotId, 7, 262144, substr($content, 262144));
        $steps = 0;
        do {
            $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
            $state = $snapshot->stepReviewedChange($this->snapshotId, 7, $this->fence, $this->guard(), $this->fixtureMetadata());
            self::assertLessThan(50, ++$steps);
        } while ($state['status'] !== 'committed');
        self::assertSame($content, file_get_contents($path));
        self::assertSame('before', $snapshot->readChunk($this->snapshotId, 0));
        $steps = 0;
        do {
            $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
            $state = $snapshot->stepReviewedRestore($this->snapshotId, 7, $this->fence, $this->guard(), $this->fixtureMetadata());
            self::assertLessThan(50, ++$steps);
        } while ($state['status'] !== 'restored');
        self::assertSame('before', file_get_contents($path));
    }

    public function testUpdateManifestPinIsDurableAndIdempotent(): void
    {
        file_put_contents($this->base . '/site/file.php', 'before');
        $snapshot = $this->capture();
        $manifest = 'update-' . str_repeat('a', 32);
        $snapshot->pinUpdateManifest($this->snapshotId, $manifest);
        $snapshot->pinUpdateManifest($this->snapshotId, $manifest);
        $reopened = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
        self::assertSame([$manifest], $reopened->inspect($this->snapshotId)['manifest_pins']);
        try {
            $reopened->retireUpdateManifestPin($this->snapshotId, $manifest, static function (): bool { return false; });
            self::fail('Retirement needs an authenticated manifest coordinator.');
        } catch (\RuntimeException $error) {
            self::assertSame([$manifest], $reopened->inspect($this->snapshotId)['manifest_pins']);
        }
        $reopened->retireUpdateManifestPin($this->snapshotId, $manifest, static function (string $actualManifest, string $actualSnapshot) use ($manifest): bool {
            return $actualManifest === $manifest && $actualSnapshot !== '';
        });
        self::assertSame([], $reopened->inspect($this->snapshotId)['manifest_pins']);
    }

    public function testSynchronousReplacementRejectsMissingAndDeletedTargets(): void
    {
        $snapshot = $this->capture();
        try {
            $snapshot->prepareOwnedChange($this->snapshotId, ['exists' => false], $this->fence->current(), $this->fixtureMetadata());
            self::fail('A missing preimage must not be accepted by the replacement writer.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('not supported', $error->getMessage());
        }
        file_put_contents($this->base . '/site/file.php', 'later file');
        try {
            $snapshot->prepareOwnedChange($this->snapshotId, ['exists' => false], $this->fence->current(), $this->fixtureMetadata());
            self::fail('A later unrelated file must not be removed.');
        } catch (\RuntimeException $error) {
            self::assertSame('later file', file_get_contents($this->base . '/site/file.php'));
        }
        $existing = $this->capture();
        $this->expectException(\RuntimeException::class);
        $existing->prepareOwnedChange($this->snapshotId, ['exists' => false], $this->fence->current(), $this->fixtureMetadata());
    }

    public function testStreamedCreationRestoresMissingPreimageAndPreservesConflictingLaterFile(): void
    {
        $reference = $this->base . '/site/reference';
        file_put_contents($reference, 'reference');
        $stat = stat($reference);
        $intent = ['exists' => true, 'sha256' => hash('sha256', 'created'), 'mode' => $stat['mode'], 'uid' => $stat['uid'], 'gid' => $stat['gid']];
        $snapshot = $this->capture();
        $originalId = $this->snapshotId;
        $state = $snapshot->beginResumableOwnedChange($originalId, $intent, 7, $this->fence, $this->guard(), $this->fixtureMetadata());
        while ($state['status'] !== 'ready') {
            $state = $snapshot->stepResumableOwnedChange($originalId, $this->fence, $state['phase'] === 'stage' ? 'created' : null, $this->guard(), $this->fixtureMetadata());
        }
        $snapshot->finishResumableOwnedChange($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        $redo = $snapshot->start('file.php');
        while ($redo['status'] !== 'ready') { $redo = $snapshot->step($redo['id']); }
        $snapshot->bindIntent($redo['id'], ['exists' => false]);
        $snapshot->beginResumableOwnedRestore($originalId, $redo['id'], $this->fence, $this->guard(), $this->fixtureMetadata());
        do { $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard()); } while ($state['status'] !== 'verified');
        file_put_contents($this->base . '/site/file.php', 'later unrelated file');
        try {
            $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
            self::fail('A later file must not be deleted by restore.');
        } catch (\RuntimeException $error) {
            self::assertSame('later unrelated file', file_get_contents($this->base . '/site/file.php'));
        }
    }

    public function testStreamedDeletionAndRestoreOfMissingTarget(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = $this->capture();
        $originalId = $this->snapshotId;
        $before = $snapshot->inspect($originalId)['before'];
        $state = $snapshot->beginResumableOwnedChange($originalId, ['exists' => false], 0, $this->fence, $this->guard(), $this->fixtureMetadata());
        while ($state['status'] !== 'ready') {
            $state = $snapshot->stepResumableOwnedChange($originalId, $this->fence, null, $this->guard(), $this->fixtureMetadata());
        }
        $snapshot->finishResumableOwnedChange($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertFileDoesNotExist($path);
        $redo = $snapshot->start('file.php');
        self::assertSame('ready', $redo['status']);
        $snapshot->bindIntent($redo['id'], $this->intent($before, 'before'));
        $snapshot->beginResumableOwnedRestore($originalId, $redo['id'], $this->fence, $this->guard(), $this->fixtureMetadata());
        do { $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard()); } while ($state['status'] !== 'verified');
        $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('before', file_get_contents($path));
    }

    public function testStreamedCreatedFileCanBeRestoredToMissing(): void
    {
        file_put_contents($this->base . '/site/reference', 'reference');
        $stat = stat($this->base . '/site/reference');
        $intent = ['exists' => true, 'sha256' => hash('sha256', 'created'), 'mode' => $stat['mode'], 'uid' => $stat['uid'], 'gid' => $stat['gid']];
        $snapshot = $this->capture();
        $originalId = $this->snapshotId;
        $state = $snapshot->beginResumableOwnedChange($originalId, $intent, 7, $this->fence, $this->guard(), $this->fixtureMetadata());
        while ($state['status'] !== 'ready') {
            $state = $snapshot->stepResumableOwnedChange($originalId, $this->fence, $state['phase'] === 'stage' ? 'created' : null, $this->guard(), $this->fixtureMetadata());
        }
        $snapshot->finishResumableOwnedChange($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        $redo = $snapshot->start('file.php');
        while ($redo['status'] !== 'ready') { $redo = $snapshot->step($redo['id']); }
        $snapshot->bindIntent($redo['id'], ['exists' => false]);
        $snapshot->beginResumableOwnedRestore($originalId, $redo['id'], $this->fence, $this->guard(), $this->fixtureMetadata());
        do { $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard()); } while ($state['status'] !== 'verified');
        $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertFileDoesNotExist($this->base . '/site/file.php');
        self::assertSame('created', $snapshot->readChunk($redo['id'], 0));
    }

    public function testDeletedFileRestoreRefusesAnUnrelatedLaterFile(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = $this->capture();
        $originalId = $this->snapshotId;
        $before = $snapshot->inspect($originalId)['before'];
        $state = $snapshot->beginResumableOwnedChange($originalId, ['exists' => false], 0, $this->fence, $this->guard(), $this->fixtureMetadata());
        while ($state['status'] !== 'ready') { $state = $snapshot->stepResumableOwnedChange($originalId, $this->fence, null, $this->guard(), $this->fixtureMetadata()); }
        $snapshot->finishResumableOwnedChange($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
        $redo = $snapshot->start('file.php');
        $snapshot->bindIntent($redo['id'], $this->intent($before, 'before'));
        $snapshot->beginResumableOwnedRestore($originalId, $redo['id'], $this->fence, $this->guard(), $this->fixtureMetadata());
        do { $state = $snapshot->stepResumableOwnedRestore($originalId, $this->fence, $this->guard()); } while ($state['status'] !== 'verified');
        file_put_contents($path, 'later unrelated file');
        try {
            $snapshot->finishResumableOwnedRestore($originalId, $this->fence, $this->guard(), $this->fixtureMetadata());
            self::fail('An unrelated later file must not be overwritten.');
        } catch (\RuntimeException $error) {
            self::assertSame('later unrelated file', file_get_contents($path));
        }
    }

    public function testStreamedReplacementReconcilesAfterInterruptedPublication(): void
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = $this->capture();
        $before = $snapshot->inspect($this->snapshotId)['before'];
        $state = $snapshot->beginResumableOwnedChange($this->snapshotId, $this->intent($before, 'after'), 5, $this->fence, $this->guard(), $this->fixtureMetadata());
        while ($state['status'] !== 'ready') {
            $state = $snapshot->stepResumableOwnedChange($this->snapshotId, $this->fence, $state['phase'] === 'stage' ? 'after' : null, $this->guard(), $this->fixtureMetadata());
        }
        $interrupt = static function (string $target, array $stat): bool {
            return basename($target) !== 'file.php' || file_get_contents($target) !== 'after';
        };
        try {
            $snapshot->finishResumableOwnedChange($this->snapshotId, $this->fence, $this->guard(), $interrupt);
            self::fail('The simulated post-publication interruption must retain the lease.');
        } catch (\RuntimeException $error) {
            self::assertSame('after', file_get_contents($path));
        }
        $outcome = $snapshot->reconcileOwnedChange($this->snapshotId, $this->fence, $this->guard(), $this->fixtureMetadata());
        self::assertSame('committed', $outcome['status']);
        self::assertSame(1, $this->fence->current()['epoch']);
    }

    /** @runInSeparateProcess */
    public function testFixtureMetadataCannotBypassWordPressFilesystemOrHostChecks(): void
    {
        define('WPINC', 'wp-includes');
        eval('function site_url($path = "") { return "https://fixture.example" . $path; }');
        eval('function get_filesystem_method($args = [], $context = false, $allow = false) { return $GLOBALS["fixture_fs_method"]; }');
        file_put_contents($this->base . '/site/file.php', 'before');
        $snapshot = $this->capture();
        $before = $snapshot->inspect($this->snapshotId)['before'];
        $GLOBALS['fixture_fs_method'] = 'ftpext';
        try {
            $snapshot->prepareOwnedChange($this->snapshotId, $this->intent($before, 'after'), $this->fence->current(), $this->fixtureMetadata());
            self::fail('Credentialed WordPress transports cannot use native rename.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('direct filesystem', $error->getMessage());
        }
        $GLOBALS['fixture_fs_method'] = 'direct';
        $this->expectExceptionMessage('ACL');
        $snapshot->prepareOwnedChange($this->snapshotId, $this->intent($before, 'after'), $this->fence->current(), $this->fixtureMetadata());
    }

    private function prepareRestoreFixture(bool $prepareStage = true): array
    {
        $path = $this->base . '/site/file.php';
        file_put_contents($path, 'before');
        $snapshot = $this->capture();
        $originalId = $this->snapshotId;
        $before = $snapshot->inspect($originalId)['before'];
        $snapshot->prepareOwnedChange($originalId, $this->intent($before, 'after'), $this->fence->current(), $this->fixtureMetadata());
        $snapshot->applyOwnedChange($originalId, 'after', $this->fence, $this->guard(), $this->fixtureMetadata());
        $redo = $snapshot->start('file.php');
        while ($redo['status'] !== 'ready') { $redo = $snapshot->step($redo['id']); }
        $snapshot->bindIntent($redo['id'], $this->intent($before, 'before'));
        if ($prepareStage) {
            $stage = $snapshot->prepareRestore($originalId);
            while ($stage['status'] !== 'verified') { $stage = $snapshot->stepRestore($originalId); }
        }
        return [$snapshot, $originalId, $redo['id']];
    }

    private $snapshotId;

    private function capture(): TargetedFileSnapshot
    {
        $snapshot = new TargetedFileSnapshot($this->storage, $this->base . '/site', 'file-key', $this->base . '/site');
        $state = $snapshot->start('file.php');
        while ($state['status'] !== 'ready') { $state = $snapshot->step($state['id']); }
        $this->snapshotId = $state['id'];
        return $snapshot;
    }

    private function intent(array $before, string $contents): array
    {
        return ['exists' => true, 'sha256' => hash('sha256', $contents), 'mode' => $before['mode'], 'uid' => $before['uid'], 'gid' => $before['gid']];
    }

    private function guard(): callable
    {
        return function (callable $operation) { return $this->quarantine->withAllowed($operation); };
    }

    /** The temp-directory fixture deliberately supplies this; production needs a real metadata verifier. */
    private function fixtureMetadata(): callable
    {
        return static function (string $path, array $stat): bool { return true; };
    }
}
