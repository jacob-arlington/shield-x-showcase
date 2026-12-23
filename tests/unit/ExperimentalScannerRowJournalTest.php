<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ExperimentalScannerRowJournal;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;

final class ExperimentalScannerRowJournalTest extends TestCase
{
    public function testEncryptedScopedReceiptRestoresOnlyUnchangedSelectedColumns(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) { self::markTestSkipped('The journal requires durable POSIX storage.'); }
        $base = sys_get_temp_dir() . '/shieldx-scanner-row-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($base);
        $storage->ensure();
        try {
            $journal = new ExperimentalScannerRowJournal($storage, 'fixture-key', 'fixture-site');
            $guard = new TargetedMutationFence($storage, ABSPATH, 'fixture-site', 'fixture-key', ABSPATH);
            $fence = $guard->initialize();
            $job = 'job-20261201-010203-' . str_repeat('a', 32);
            $before = ['id' => '7', 'status' => 'active', 'description' => 'private value'];
            try {
                $journal->prepareExistenceChange('wp_threats', ['id' => '8'], null,
                    ['id' => '8', '__exists' => 'column'], ['__exists' => 0], $job, $fence);
                self::fail('A real column cannot collide with the existence revision.');
            } catch (\InvalidArgumentException $error) { self::assertStringContainsString('reserved', $error->getMessage()); }
            self::assertSame('', $journal->prepare('wp_threats', ['id' => '7'], $before, ['status' => 'active'], [], $job, $fence));
            $id = $journal->prepare('wp_threats', ['id' => '7'], $before, ['status' => 'resolved'], ['status' => 12], $job, $fence);
            $receipt = $journal->read($id);
            self::assertSame(['status'], array_keys($receipt['changes']));
            $session = ['id' => 12, 'host' => 'fixture', 'server_uuid' => 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
                'port' => 3306, 'account' => 'fixture@localhost', 'database' => 'fixture', 'isolation' => 'REPEATABLE-READ'];
            try {
                $journal->bindWriter($id, $session, ['lineage' => $fence['lineage'], 'epoch' => $fence['epoch'] + 1], str_repeat('c', 64), $guard, static function (callable $operation) { return $operation(); });
                self::fail('A receipt cannot bind to an epoch after a broad mutation.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('invalidated', $error->getMessage()); }
            $writer = $journal->bindWriter($id, $session, $fence, str_repeat('c', 64), $guard, static function (callable $operation) { return $operation(); });
            self::assertSame($writer, $journal->readWriter($id, str_repeat('c', 64)));
            try {
                $journal->readWriter($id, str_repeat('d', 64));
                self::fail('The scanner writer must reject the wrong owner token.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('authentication', $error->getMessage()); }
            $cipher = file_get_contents($base . '/restore-points/targeted-scanner-rows/' . $id . '/receipt.enc');
            self::assertStringNotContainsString('private value', $cipher);
            self::assertSame(['status' => 'active'], $journal->previewRestoreColumns($id,
                ['id' => '7', 'status' => 'resolved', 'description' => 'later unrelated change'], ['status' => 13]));
            try {
                $journal->previewRestoreColumns($id, ['id' => '7', 'status' => 'resolved'], ['status' => 15]);
                self::fail('An intervening change-and-revert must be rejected by its revision.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('changed', $error->getMessage()); }
            $created = $journal->prepareExistenceChange('wp_threats', ['id' => '8'], null,
                ['id' => '8', 'status' => 'active'], ['__exists' => 2, 'status' => 4], $job, $fence);
            self::assertSame(['operation' => 'delete'], $journal->previewExistenceRestore($created,
                ['status' => 'active', 'id' => '8'], ['__exists' => 3, 'status' => 5]));
            try {
                $journal->previewExistenceRestore($created, ['id' => '8', 'status' => 'active', 'later' => 'new'], ['__exists' => 3, 'status' => 5]);
                self::fail('A newly created row with later data must not be deleted.');
            } catch (\RuntimeException $error) { self::assertStringContainsString('changed', $error->getMessage()); }
            $deleted = $journal->prepareExistenceChange('wp_threats', ['id' => '9'], ['id' => '9', 'status' => 'active'], null,
                ['__exists' => 0, 'status' => 0], $job, $fence);
            self::assertSame(['operation' => 'insert', 'row' => ['id' => '9', 'status' => 'active']],
                $journal->previewExistenceRestore($deleted, null, ['__exists' => 1, 'status' => 1]));
            file_put_contents($base . '/restore-points/targeted-scanner-rows/' . $id . '/receipt.enc', 'corrupt');
            $this->expectException(\RuntimeException::class);
            $journal->read($id);
        } finally { $storage->remove(); }
    }
}
