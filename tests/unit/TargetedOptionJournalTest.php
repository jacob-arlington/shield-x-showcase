<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Storage\FileStorage;

final class TargetedOptionJournalTest extends TestCase
{
    /** @var string */
    private $base;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-targeted-' . bin2hex(random_bytes(8));
        (new FileStorage($this->base))->ensure();
    }

    public function testEmptyScopeDoesNotCreateBackup(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        self::assertSame('', $journal->create('pre_hardening_save', []));
        self::assertDirectoryDoesNotExist($this->base . '/restore-points/targeted-options');
    }

    public function testEncryptedReceiptContainsOnlyTargetAndRequiresVerifiedIntent(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $targets = [$this->target()];
        $id = $journal->create('pre_hardening_save', $targets);
        $path = $this->base . '/restore-points/targeted-options/' . $id . '/options.receipt';
        self::assertStringNotContainsString('secret-before', (string) file_get_contents($path));
        if (DIRECTORY_SEPARATOR === '/') {
            self::assertSame(0600, fileperms($path) & 0777);
        }
        self::assertSame('prepared', $journal->read($id)['status']);
        try {
            $journal->seal($id, [['exists' => true, 'value' => 'unexpected']]);
            self::fail('An unverified result must not be sealed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('uncertain', $error->getMessage());
        }
        $journal->seal($id, [['exists' => true, 'value' => 'after']]);
        $catalog = $journal->catalog();
        self::assertSame('sealed', $catalog[0]['status']);
        self::assertStringNotContainsString('secret-before', serialize($catalog));
        self::assertSame($targets, $journal->read($id)['targets']);
        $journal->beginRestore($id, str_repeat('a', 32), ['host' => 'test', 'port' => 3306, 'id' => 1, 'isolation' => 'REPEATABLE-READ']);
        (new ArchivePinRegistry(new FileStorage($this->base), 'test-secret'))->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id): void {
            self::assertTrue($pins->hasPin($id, $id));
        });
        $journal->markRestored($id);
        self::assertSame('restored', $journal->read($id)['status']);
        (new ArchivePinRegistry(new FileStorage($this->base), 'test-secret'))->withExclusiveLock(static function (ArchivePinRegistry $pins) use ($id): void {
            self::assertFalse($pins->hasPin($id, $id));
        });
    }

    public function testMissingAndNullFieldsAreDifferent(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $target = $this->target();
        $target['before'] = ['exists' => false];
        $target['after'] = ['exists' => true, 'value' => null];
        $id = $journal->create('pre_hardening_save', [$target]);
        $journal->seal($id, [['exists' => true, 'value' => null]]);
        self::assertSame($target, $journal->read($id)['targets'][0]);
    }

    public function testUnavailableDurabilityStopsReceiptCreation(): void
    {
        if (\ShieldX\Maintenance\BackupSync::available()) {
            self::markTestSkipped('Run this test in a PHP process with all disk sync methods disabled.');
        }
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        try {
            $journal->create('pre_hardening_save', [$this->target()]);
            self::fail('A backup must not be acknowledged without durable storage.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('Durable targeted backup storage', $error->getMessage());
        }
        self::assertSame([], glob($this->base . '/restore-points/targeted-options/*/options.receipt'));
    }

    public function testReceiptIsBoundToSiteKeyAndRejectsTampering(): void
    {
        $storage = new FileStorage($this->base);
        $journal = new TargetedOptionJournal($storage, 'test-secret');
        $id = $journal->create('pre_hardening_save', [$this->target()]);
        try {
            (new TargetedOptionJournal($storage, 'other-key'))->read($id);
            self::fail('A receipt must not decrypt with a different site key.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        $path = $this->base . '/restore-points/targeted-options/' . $id . '/options.receipt';
        file_put_contents($path, (string) file_get_contents($path) . 'x');
        $this->expectException(\RuntimeException::class);
        $journal->read($id);
    }

    public function testOverlappingFieldsAreRejected(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $first = $this->target();
        $first['path'] = ['profiles'];
        $second = $this->target();
        $second['path'] = ['profiles', 'login'];
        $this->expectException(\InvalidArgumentException::class);
        $journal->create('pre_hardening_save', [$first, $second]);
    }

    public function testCatalogPaginationCanReachOlderReceipts(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $ids = [
            $journal->create('pre_hardening_save', [$this->target()]),
            $journal->create('pre_hardening_save', [$this->target()]),
            $journal->create('pre_hardening_save', [$this->target()]),
        ];
        rsort($ids, SORT_STRING);
        $first = $journal->catalog(null, 2);
        $second = $journal->catalog($first[1]['restore_id'], 2);
        self::assertSame([$ids[0], $ids[1]], array_column($first, 'restore_id'));
        self::assertSame([$ids[2]], array_column($second, 'restore_id'));
    }

    public function testExportImportBindsSiteAndRejectsLocalOverwrite(): void
    {
        $source = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret', null, static function (): string { return 'site-one'; });
        $id = $source->create('pre_hardening_save', [$this->target()]);
        $first = $source->exportReceipt($id);
        self::assertSame(1, $first['generation']);
        $otherBase = $this->base . '/copy';
        (new FileStorage($otherBase))->ensure();
        $copy = new TargetedOptionJournal(new FileStorage($otherBase), 'test-secret', null, static function (): string { return 'site-one'; });
        $copy->importReceipt($id, $first['generation'], $first['sha256'], $first['receipt']);
        self::assertSame($first, $copy->exportReceipt($id));
        $source->seal($id, [['exists' => true, 'value' => 'after']]);
        $second = $source->exportReceipt($id);
        self::assertSame(2, $second['generation']);
        try {
            $copy->importReceipt($id, $second['generation'], $second['sha256'], $second['receipt']);
            self::fail('An existing different local receipt must not be overwritten.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('different local', $error->getMessage());
        }
        $wrongSite = new TargetedOptionJournal(new FileStorage($otherBase), 'test-secret', null, static function (): string { return 'site-two'; });
        try {
            $wrongSite->importReceipt($id, $first['generation'], $first['sha256'], $first['receipt']);
            self::fail('A receipt from another site must not be imported.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        (new FileStorage($otherBase))->remove();
    }

    public function testMultisiteAndSiteSwitchFailClosed(): void
    {
        $multisite = false;
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret', function () use (&$multisite): bool { return $multisite; });
        $id = $journal->create('pre_hardening_save', [$this->target()]);
        $multisite = true;
        try {
            $journal->catalog();
            self::fail('Multisite catalog access must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('multisite', $error->getMessage());
        }
        $this->expectException(\RuntimeException::class);
        $journal->read($id);
    }

    public function testOptionalFenceIsAuthenticatedAndExported(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 3];
        $id = $journal->create('pre_hardening_save', [$this->target()], $fence);
        self::assertSame($fence, $journal->read($id)['fence']);
        self::assertSame($fence, $journal->exportReceipt($id)['fence']);
        $this->expectException(\InvalidArgumentException::class);
        $journal->create('pre_hardening_save', [$this->target()], ['lineage' => 'bad', 'epoch' => 3]);
    }

    public function testWriteJobBindingIsDurableAndCannotBeReplaced(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 3];
        $id = $journal->create('pre_hardening_save', [$this->target()], $fence);
        $job = 'job-20261201-120000-' . str_repeat('b', 32);
        $digest = str_repeat('c', 64);
        $journal->bindWriteJob($id, $job, $digest);
        $first = $journal->exportReceipt($id);
        $journal->bindWriteJob($id, $job, $digest);
        self::assertSame($first, $journal->exportReceipt($id));
        self::assertSame(['id' => $job, 'intent_digest' => $digest], $journal->read($id)['write_job']);
        try {
            $journal->bindWriteJob($id, $job, str_repeat('d', 64));
            self::fail('A different write intent must not replace the binding.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('another write job', $error->getMessage());
        }
        $journal->beginWrite($id);
        $this->expectException(\RuntimeException::class);
        $journal->bindWriteJob($id, $job, $digest);
    }

    public function testRemoteSequenceOwnerIsAuthenticatedAndImmutable(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $id = $journal->create('pre_hardening_save', [$this->target()], ['lineage' => str_repeat('a', 64), 'epoch' => 1]);
        $journal->bindWriteJob($id, 'job-20261201-120000-' . str_repeat('b', 32), str_repeat('c', 64));
        $journal->bindRemoteSequenceOwner($id, 42);
        $journal->bindRemoteSequenceOwner($id, 42);
        self::assertTrue($journal->isRemoteSequenceOwner($id, 42));
        self::assertFalse($journal->isRemoteSequenceOwner($id, 43));
        self::assertFalse($journal->isRemoteSequenceOwner($id, 0));
        $journal->bindRemoteSequenceFolder($id, 'folder-123');
        $journal->bindRemoteSequenceFolder($id, 'folder-123');
        self::assertSame('folder-123', $journal->read($id)['remote_folder']);
        try {
            $journal->bindRemoteSequenceFolder($id, 'other-folder');
            self::fail('A pending remote job must not change destination.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('destination changed', $error->getMessage());
        }
        $this->expectException(\RuntimeException::class);
        $journal->bindRemoteSequenceOwner($id, 43);
    }

    public function testRemoteControllerTakeoverIsAuditedAndCannotRaceAnActivePoll(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $id = $journal->create('pre_hardening_save', [$this->target()], ['lineage' => str_repeat('a', 64), 'epoch' => 1]);
        $journal->bindWriteJob($id, 'job-20261201-120000-' . str_repeat('b', 32), str_repeat('c', 64));
        $journal->bindRemoteSequenceOwner($id, 42);
        $original = $journal->exportReceipt($id);
        $journal->withRemoteController($id, 42, function () use ($journal, $id): void {
            try {
                $journal->takeOverRemoteController($id, 43);
                self::fail('An active poll must block takeover.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('busy', $error->getMessage());
            }
            $pipes = [];
            $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/targeted-controller-takeover-worker.php', $this->base, $id],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($process);
            fclose($pipes[0]);
            $output = stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            self::assertSame(0, proc_close($process), $error);
            self::assertSame("blocked\n", $output);
        });
        $journal->takeOverRemoteController($id, 43);
        self::assertTrue($journal->isRemoteSequenceOwner($id, 43));
        self::assertFalse($journal->isRemoteSequenceOwner($id, 42));
        self::assertSame($original, $journal->exportReceipt($id));
        try {
            $journal->withRemoteController($id, 42, static function (): void {});
            self::fail('A displaced owner must not poll.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('another administrator', $error->getMessage());
        }
        self::assertSame('authorized', $journal->withRemoteController($id, 43, static function (): string { return 'authorized'; }));
        $controllerPath = $this->base . '/restore-points/targeted-options/' . $id . '/remote-controller';
        self::assertStringNotContainsString('shieldx-remote-controller-v1', (string) file_get_contents($controllerPath));
        unlink($controllerPath);
        try {
            $journal->withRemoteController($id, 42, static function (): void {});
            self::fail('Missing controller state must not silently restore the original owner.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('unavailable', $error->getMessage());
        }
        $journal->takeOverRemoteController($id, 44);
        self::assertTrue($journal->isRemoteSequenceOwner($id, 44));
        self::assertSame($original, $journal->exportReceipt($id));
        file_put_contents($controllerPath, 'corrupt');
        try {
            $journal->takeOverRemoteController($id, 42);
            self::fail('Corrupt controller state must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
    }

    public function testRestoreRedoBindingsAreMutualIdempotentAndRequireInverseTargets(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 3];
        $target = $this->target();
        $id = $journal->create('pre_hardening_save', [$target], $fence);
        $journal->seal($id, [$target['after']]);
        $job = 'job-20261201-120000-' . str_repeat('b', 32);
        $digest = str_repeat('c', 64);
        $journal->bindRestoreJob($id, $job, $digest);
        $inverse = $target;
        $inverse['before'] = $target['after'];
        $inverse['after'] = $target['before'];
        $redo = $journal->create('pre_restore_redo', [$inverse], $fence);
        $journal->bindRestoreRedo($id, $redo, $job, $digest);
        $original = $journal->exportReceipt($id);
        $redoExport = $journal->exportReceipt($redo);
        $journal->bindRestoreRedo($id, $redo, $job, $digest);
        self::assertSame($original, $journal->exportReceipt($id));
        self::assertSame($redoExport, $journal->exportReceipt($redo));
        self::assertSame(['id' => $redo, 'job_id' => $job, 'intent_digest' => $digest], $journal->read($id)['restore_redo']);
        self::assertSame(['restore_id' => $id, 'job_id' => $job, 'intent_digest' => $digest], $journal->read($redo)['redo_for']);
        self::assertSame($redo, $journal->requireRestoreRedoPair($id)['restore_id']);
        try { $journal->clearRestoreJob($id, $job); self::fail('A bound redo must not be orphaned.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('redo binding', $error->getMessage()); }
        $wrong = $journal->create('pre_restore_redo', [$target], $fence);
        try { $journal->bindRestoreRedo($id, $wrong, $job, $digest); self::fail('An unrelated redo was accepted.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('does not match', $error->getMessage()); }
    }

    public function testRedoInheritsItsRemoteControllerThroughAuthenticatedPair(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 3];
        $target = $this->target();
        $id = $journal->create('pre_hardening_save', [$target], $fence);
        $journal->bindWriteJob($id, 'job-20261201-120000-' . str_repeat('a', 32), str_repeat('d', 64));
        $journal->bindRemoteSequenceOwner($id, 42);
        $journal->seal($id, [$target['after']]);
        $job = 'job-20261201-120000-' . str_repeat('b', 32);
        $digest = str_repeat('c', 64);
        $journal->bindRestoreJob($id, $job, $digest);
        $inverse = $target;
        $inverse['before'] = $target['after'];
        $inverse['after'] = $target['before'];
        $redo = $journal->create('pre_restore_redo', [$inverse], $fence);
        $journal->bindRestoreRedo($id, $redo, $job, $digest);
        $journal->beginRestore($id, str_repeat('a', 32), []);
        $journal->markRestored($id);
        self::assertTrue($journal->isRemoteSequenceOwner($redo, 42));
        $journal->takeOverRemoteController($redo, 43);
        self::assertTrue($journal->isRemoteSequenceOwner($id, 43));
        self::assertFalse($journal->isRemoteSequenceOwner($redo, 42));
    }

    public function testRemoteAncestorRecoveryRejectsCyclesAndExcessiveDepth(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 3];
        $job = 'job-20261201-120000-' . str_repeat('b', 32);
        $digest = str_repeat('c', 64);
        $target = $this->target();
        $cycle = $journal->create('pre_restore_redo', [$target], $fence);
        $writer = new \ReflectionMethod($journal, 'write');
        $writer->setAccessible(true);
        $dir = $this->base . '/restore-points/targeted-options/';
        $data = $journal->read($cycle);
        $data['redo_for'] = ['restore_id' => $cycle, 'job_id' => $job, 'intent_digest' => $digest];
        $writer->invoke($journal, $dir . $cycle, $cycle, $data);
        try { $journal->missingRemoteAncestor($cycle); self::fail('A cyclic controller chain was accepted.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('chain is invalid', $error->getMessage()); }

        $inverse = $target;
        $inverse['before'] = $target['after'];
        $inverse['after'] = $target['before'];
        $ids = [];
        for ($i = 0; $i < 33; $i++) { $ids[] = $journal->create('pre_restore_redo', [($i % 2) === 0 ? $target : $inverse], $fence); }
        foreach ($ids as $i => $receiptId) {
            $data = $journal->read($receiptId);
            if ($i < 32) { $data['redo_for'] = ['restore_id' => $ids[$i + 1], 'job_id' => $job, 'intent_digest' => $digest]; }
            if ($i > 0) {
                $data['status'] = 'restored';
                $data['restore_job'] = ['id' => $job, 'intent_digest' => $digest];
                $data['restore_redo'] = ['id' => $ids[$i - 1], 'job_id' => $job, 'intent_digest' => $digest];
            }
            $writer->invoke($journal, $dir . $receiptId, $receiptId, $data);
        }
        try { $journal->missingRemoteAncestor($ids[0]); self::fail('An excessive controller chain was accepted.'); }
        catch (\RuntimeException $error) { self::assertStringContainsString('depth limit', $error->getMessage()); }
    }

    public function testGuardedRestoreBindingSurvivesCancellationUntilExplicitlyCleared(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 3];
        $id = $journal->create('pre_hardening_save', [$this->target()], $fence);
        $journal->seal($id, [['exists' => true, 'value' => 'after']]);
        $job = 'job-20261201-120000-' . str_repeat('b', 32);
        $digest = str_repeat('c', 64);
        $journal->bindRestoreJob($id, $job, $digest);
        $first = $journal->exportReceipt($id);
        $journal->bindRestoreJob($id, $job, $digest);
        self::assertSame($first, $journal->exportReceipt($id));
        $journal->beginRestore($id, str_repeat('a', 32), []);
        $journal->cancelRestore($id);
        self::assertSame(['id' => $job, 'intent_digest' => $digest], $journal->read($id)['restore_job']);
        $journal->clearRestoreJob($id, $job);
        self::assertArrayNotHasKey('restore_job', $journal->read($id));
    }

    public function testReceiptCatalogAndPinsRejectServedOrUnknownStorageRoot(): void
    {
        $oldRoot = $_SERVER['DOCUMENT_ROOT'] ?? null;
        $storage = new FileStorage($this->base);
        $journal = new TargetedOptionJournal($storage, 'test-secret');
        $catalog = new TargetedReceiptCatalog($storage, 'test-secret', $journal->siteIdentity());
        $pins = new ArchivePinRegistry($storage, 'test-secret');
        try {
            foreach ([$this->base, ''] as $root) {
                $_SERVER['DOCUMENT_ROOT'] = $root;
                foreach ([static function () use ($journal): void { $journal->create('test', [['option' => 'shieldx_option', 'path' => ['x'], 'before' => ['exists' => false], 'after' => ['exists' => true, 'value' => 1]]]); },
                    static function () use ($catalog): void { $catalog->page(); },
                    static function () use ($pins): void { $pins->withExclusiveLock(static function (): void {}); }] as $attempt) {
                    try {
                        $attempt();
                        self::fail('Targeted storage must not be served or use an unknown document root.');
                    } catch (\RuntimeException $error) {
                        self::assertStringContainsString('Private storage', $error->getMessage());
                    }
                }
            }
        } finally {
            if ($oldRoot === null) { unset($_SERVER['DOCUMENT_ROOT']); } else { $_SERVER['DOCUMENT_ROOT'] = $oldRoot; }
        }
    }

    /** @return array<string,mixed> */
    private function target(): array
    {
        return [
            'option' => 'shieldx_rate_limit_settings',
            'path' => ['request_rate_mode'],
            'before' => ['exists' => true, 'value' => 'secret-before'],
            'after' => ['exists' => true, 'value' => 'after'],
        ];
    }
}
