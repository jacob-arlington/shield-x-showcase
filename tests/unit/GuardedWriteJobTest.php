<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;

final class GuardedWriteJobTest extends TestCase
{
    private $base = '';
    private $scope = 'blog=1;options=wp_options;database=example';
    private $key = 'test-site-only-secret';

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('Durable jobs require POSIX filesystem sync support.');
        }
        $this->base = sys_get_temp_dir() . '/shieldx-guarded-job-test-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site', 0700, true);
        (new FileStorage($this->base . '/storage'))->ensure();
    }

    protected function tearDown(): void
    {
        if ($this->base !== '') {
            (new FileStorage($this->base . '/storage'))->remove();
            @rmdir($this->base . '/site');
            @rmdir($this->base);
        }
    }

    public function testEncryptedJobRetainsTokenFenceAndReceiptAcrossReopen(): void
    {
        $fence = ['lineage' => str_repeat('a', 64), 'epoch' => 7];
        $receipt = 'target-20261201-120000-' . str_repeat('b', 32);
        $created = $this->jobs()->prepare($fence, $receipt);
        $record = $this->jobs()->read($created['id']);
        self::assertSame($created['id'], $record['id']);
        self::assertSame($created['token'], $record['token']);
        self::assertSame($fence, $record['fence']);
        self::assertSame($receipt, $record['receipt_id']);
        self::assertSame('prepared', $record['status']);
        $path = $this->path($created['id']);
        $encrypted = file_get_contents($path);
        self::assertIsString($encrypted);
        self::assertStringNotContainsString($created['token'], $encrypted);
        self::assertStringNotContainsString($receipt, $encrypted);
        self::assertSame(0600, fileperms($path) & 0777);
    }

    public function testWrongScopeAndKeyCannotReadJob(): void
    {
        $created = $this->prepare();
        foreach ([
            $this->jobs('another-site', $this->key),
            $this->jobs($this->scope, 'another-key'),
        ] as $jobs) {
            try {
                $jobs->read($created['id']);
                self::fail('A different scope or key must not read the job.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('authentication', $error->getMessage());
            }
        }
    }

    public function testRecoveredTokenMaintainsGuardedLeaseUntilVerifiedCompletion(): void
    {
        $fence = new TargetedMutationFence(new FileStorage($this->base . '/storage'), $this->base . '/site', $this->scope, $this->key);
        $state = $fence->initialize();
        $created = $this->jobs()->prepare($state, $this->receipt());
        $fence->beginGuardedWrite($state, $created['id'], $created['token']);
        $record = $this->jobs()->read($created['id']);
        try {
            $fence->finishLongMutation($record['id'], $record['token'], static function (): bool { return false; });
            self::fail('An unverified write must keep its lease.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('verified terminal', $error->getMessage());
        }
        try {
            $fence->current();
            self::fail('A pending guarded write must block competing mutations.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('active', $error->getMessage());
        }
        self::assertSame($state, $fence->finishLongMutation($record['id'], $record['token'], static function (): bool { return true; }));
    }

    public function testTamperedMissingAndSubstitutedRecordsFailClosed(): void
    {
        $first = $this->prepare();
        $second = $this->prepare();
        $firstPath = $this->path($first['id']);
        $secondPath = $this->path($second['id']);
        $original = file_get_contents($firstPath);
        self::assertIsString($original);

        file_put_contents($firstPath, $original . 'x');
        $this->assertUnavailable($first['id']);
        file_put_contents($firstPath, file_get_contents($secondPath));
        $this->assertUnavailable($first['id']);
        unlink($firstPath);
        $this->assertUnavailable($first['id']);
        self::assertSame($second['token'], $this->jobs()->read($second['id'])['token']);
    }

    public function testRejectsStorageWithinRestorableSite(): void
    {
        $inside = new FileStorage($this->base . '/site/storage');
        $inside->ensure();
        try {
            $jobs = new GuardedWriteJob($inside, $this->base . '/site', $this->scope, $this->key, $this->base . '/site');
            $this->expectException(\RuntimeException::class);
            $jobs->prepare(['lineage' => str_repeat('a', 64), 'epoch' => 1], $this->receipt());
        } finally {
            $inside->remove();
        }
    }

    public function testRejectsStorageUnderWiderDocumentRoot(): void
    {
        $jobs = new GuardedWriteJob(new FileStorage($this->base . '/storage'), $this->base . '/site', $this->scope, $this->key, $this->base);
        $this->expectException(\RuntimeException::class);
        $jobs->prepare(['lineage' => str_repeat('a', 64), 'epoch' => 1], $this->receipt());
    }

    public function testRejectsUnknownDocumentRoot(): void
    {
        $this->expectException(\RuntimeException::class);
        new GuardedWriteJob(new FileStorage($this->base . '/storage'), $this->base . '/site', $this->scope, $this->key, $this->base . '/missing');
    }

    public function testInvalidFenceAndReceiptAreRejectedWithoutCreatingAJob(): void
    {
        $cases = [
            [['lineage' => 'bad', 'epoch' => 1], $this->receipt()],
            [['lineage' => str_repeat('a', 64), 'epoch' => 0], $this->receipt()],
            [['lineage' => str_repeat('a', 64), 'epoch' => '1'], $this->receipt()],
            [['lineage' => str_repeat('a', 64), 'epoch' => 1], '../other-receipt'],
        ];
        foreach ($cases as [$fence, $receipt]) {
            try {
                $this->jobs()->prepare($fence, $receipt);
                self::fail('An invalid job must be rejected.');
            } catch (\InvalidArgumentException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
        self::assertDirectoryDoesNotExist($this->base . '/storage/restore-points/guarded-option-jobs');
    }

    private function assertUnavailable(string $id): void
    {
        try {
            $this->jobs()->read($id);
            self::fail('A missing or altered job must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
    }

    private function jobs(?string $scope = null, ?string $key = null): GuardedWriteJob
    {
        return new GuardedWriteJob(new FileStorage($this->base . '/storage'), $this->base . '/site', $scope ?? $this->scope, $key ?? $this->key, $this->base . '/site');
    }

    private function prepare(): array
    {
        return $this->jobs()->prepare(['lineage' => str_repeat('a', 64), 'epoch' => 1], $this->receipt());
    }

    private function receipt(): string
    {
        return 'target-20261201-120000-' . str_repeat('b', 32);
    }

    private function path(string $id): string
    {
        return $this->base . '/storage/restore-points/guarded-option-jobs/' . $id . '.job';
    }
}
