<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;

final class TargetedReceiptCatalogTest extends TestCase
{
    private const ID = 'target-20261201-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    /** @var string */
    private $base;
    /** @var string */
    private $site;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-target-catalog-' . bin2hex(random_bytes(8));
        $this->site = hash('sha256', 'example-site');
        (new FileStorage($this->base))->ensure();
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->base))->remove();
    }

    public function testImmutableGenerationsAndIdempotentRetry(): void
    {
        $catalog = $this->catalog();
        $prepared = $this->receipt(self::ID, 'prepared');
        $first = $catalog->publish(self::ID, 0, $prepared);
        self::assertSame(1, $first['generation']);
        self::assertSame($first, $catalog->publish(self::ID, 0, $prepared));
        self::assertSame($prepared, $catalog->receipt(self::ID, 1));
        $sealed = $this->receipt(self::ID, 'sealed');
        self::assertSame(2, $catalog->publish(self::ID, 1, $sealed)['generation']);
        try {
            $catalog->publish(self::ID, 0, $prepared);
            self::fail('An older generation must not overwrite a newer one.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('stale', $error->getMessage());
        }
        self::assertSame($sealed, $catalog->receipt(self::ID, 2));
    }

    public function testUnavailableDurabilityStopsCatalogPublication(): void
    {
        if (\ShieldX\Maintenance\BackupSync::available()) {
            self::markTestSkipped('Run this test in a PHP process with all disk sync methods disabled.');
        }
        try {
            $this->catalog()->publish(self::ID, 0, $this->receipt(self::ID, 'prepared'));
            self::fail('A catalog publication must not be acknowledged without durable storage.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('Durable targeted catalog storage', $error->getMessage());
        }
        self::assertFileDoesNotExist($this->base . '/remote-storage/targeted-catalog-' . $this->site . '/index.enc');
    }

    public function testPendingAndLastCopyCannotBeTombstoned(): void
    {
        $catalog = $this->catalog(static function (): bool { return true; });
        $catalog->publish(self::ID, 0, $this->receipt(self::ID, 'prepared'));
        try {
            $catalog->tombstone(self::ID, 1);
            self::fail('Pending receipts must be retained.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('pending', $error->getMessage());
        }
        $catalog->publish(self::ID, 1, $this->receipt(self::ID, 'sealed'));
        try {
            $this->catalog()->tombstone(self::ID, 2);
            self::fail('A last copy must be retained.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('verified copy', $error->getMessage());
        }
        $entry = $catalog->tombstone(self::ID, 2);
        self::assertSame(3, $entry['generation']);
        self::assertTrue($entry['tombstone']);
        self::assertSame([], $catalog->page());
        $dir = $this->base . '/remote-storage/targeted-catalog-' . $this->site;
        self::assertFileExists($dir . '/' . $entry['envelope']);
        $this->expectException(\RuntimeException::class);
        $catalog->publish(self::ID, 2, $this->receipt(self::ID, 'sealed'));
    }

    public function testSiteBindingRejectsCopiedReceipts(): void
    {
        $receipt = $this->receipt(self::ID, 'prepared');
        $otherSite = hash('sha256', 'different-site');
        $catalog = new TargetedReceiptCatalog(new FileStorage($this->base), 'test-secret', $otherSite);
        $this->expectException(\RuntimeException::class);
        $catalog->publish(self::ID, 0, $receipt);
    }

    public function testRemoteDescriptorCannotAttachToStaleOrDifferentGeneration(): void
    {
        $catalog = $this->catalog();
        $receipt = $this->receipt(self::ID, 'prepared');
        $catalog->publish(self::ID, 0, $receipt);
        $copy = ['file_id' => 'drive-file-123', 'bytes' => strlen($receipt), 'sha256' => hash('sha256', $receipt)];
        self::assertSame($copy, $catalog->recordVerifiedRemote(self::ID, 1, $copy)['remote']);
        self::assertSame($copy, $catalog->recordVerifiedRemote(self::ID, 1, $copy)['remote']);
        $catalog->publish(self::ID, 1, $this->receipt(self::ID, 'sealed'));
        $this->expectException(\RuntimeException::class);
        $catalog->recordVerifiedRemote(self::ID, 1, $copy);
    }

    public function testPaginationAcrossDateBuckets(): void
    {
        $catalog = $this->catalog();
        $ids = [
            self::ID,
            'target-20261201-120001-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            'target-20261130-230000-cccccccccccccccccccccccccccccccc',
        ];
        foreach ($ids as $id) {
            $catalog->publish($id, 0, $this->receipt($id, 'prepared'));
        }
        rsort($ids, SORT_STRING);
        $first = $catalog->page(null, 2);
        $second = $catalog->page($first[1]['id'], 2);
        self::assertSame([$ids[0], $ids[1]], array_column($first, 'id'));
        self::assertSame([$ids[2]], array_column($second, 'id'));
    }

    public function testTamperingAndMissingIndexFailClosed(): void
    {
        $catalog = $this->catalog();
        $entry = $catalog->publish(self::ID, 0, $this->receipt(self::ID, 'prepared'));
        $directory = $this->base . '/remote-storage/targeted-catalog-' . $this->site;
        $envelope = $directory . '/' . $entry['envelope'];
        file_put_contents($envelope, (string) file_get_contents($envelope) . 'x');
        try {
            $catalog->receipt(self::ID, 1);
            self::fail('A damaged envelope must fail.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        unlink($directory . '/index.enc');
        $this->expectException(\RuntimeException::class);
        $catalog->page();
    }

    public function testAnotherProcessCannotUpdateWhileCatalogIsLocked(): void
    {
        $this->catalog()->page();
        $path = $this->base . '/remote-storage/targeted-catalog-' . $this->site . '/catalog.lock';
        $held = fopen($path, 'c+b');
        self::assertIsResource($held);
        self::assertTrue(flock($held, LOCK_EX | LOCK_NB));
        $source = <<<'PHP'
define('ABSPATH', __DIR__ . '/');
$_SERVER['DOCUMENT_ROOT'] = $argv[1];
require $argv[1] . '/vendor/autoload.php';
$catalog = new \ShieldX\Maintenance\TargetedReceiptCatalog(new \ShieldX\Storage\FileStorage($argv[2]), 'test-secret', $argv[3]);
try { $catalog->page(); echo 'unexpected'; } catch (\RuntimeException $error) { echo strpos($error->getMessage(), 'busy') !== false ? 'busy' : 'error'; }
PHP;
        $pipes = [];
        $process = proc_open([PHP_BINARY, '-r', $source, dirname(__DIR__, 2), $this->base, $this->site], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), $error);
        self::assertSame('busy', $output);
        flock($held, LOCK_UN);
        fclose($held);
    }

    public function testRealJournalCanPublishLaterGenerationWithoutIntermediateUploads(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret', null, static function (): string { return 'test-site'; });
        $id = $journal->create('pre_rate_change', [[
            'option' => 'shieldx_rate_limit_settings', 'path' => ['request_limit'],
            'before' => ['exists' => true, 'value' => 120], 'after' => ['exists' => true, 'value' => 121],
        ]]);
        $journal->beginWrite($id);
        $journal->confirmWrite($id);
        $journal->seal($id, [['exists' => true, 'value' => 121]]);
        $export = $journal->exportReceipt($id);
        self::assertSame(4, $export['generation']);
        $catalog = new TargetedReceiptCatalog(new FileStorage($this->base), 'test-secret', $journal->siteIdentity());
        self::assertSame(4, $catalog->publish($id, 0, $export['receipt'])['generation']);
        self::assertSame($export['receipt'], $catalog->receipt($id, 4));
    }

    /** @param callable|null $verify */
    private function catalog(?callable $verify = null): TargetedReceiptCatalog
    {
        return new TargetedReceiptCatalog(new FileStorage($this->base), 'test-secret', $this->site, $verify);
    }

    private function receipt(string $id, string $status): string
    {
        $data = [
            'format' => 'shieldx-targeted-options-v1', 'restore_id' => $id, 'site' => $this->site,
            'generation' => $status === 'prepared' ? 1 : 2,
            'status' => $status, 'created_at' => '2026-12-01T12:00:00Z',
            'reason' => 'pre_rate_change', 'targets' => [['private' => 'secret-value']],
        ];
        return CryptoBox::protect(serialize($data), 'test-secret', 'targeted-options/' . $id);
    }
}
