<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;

final class EmergencyMutationFenceTest extends TestCase
{
    private $base;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('A durable fence requires POSIX directory sync.');
        }
        $this->base = sys_get_temp_dir() . '/shieldx-emergency-fence-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/site', 0700, true);
        (new FileStorage($this->base . '/storage'))->ensure();
    }

    protected function tearDown(): void
    {
        if ($this->base !== null) {
            (new FileStorage($this->base . '/storage'))->remove();
            @rmdir($this->base . '/site');
            @rmdir($this->base);
        }
    }

    public function testEmergencyKeepsExistingLeaseAndBlocksNewWorkUntilBothAreVerified(): void
    {
        $fence = $this->fence();
        $old = $fence->initialize();
        $writeId = 'job-20261201-120000-' . str_repeat('a', 32);
        $writeToken = str_repeat('b', 64);
        $recoveryId = 'job-20261201-120001-' . str_repeat('c', 32);
        $recoveryToken = str_repeat('d', 64);
        $fence->beginGuardedWrite($old, $writeId, $writeToken);
        $emergency = $fence->beginEmergencyMutation($recoveryId, $recoveryToken);
        self::assertSame($old['epoch'] + 1, $emergency['epoch']);
        $reopened = $this->fence();
        self::assertSame($emergency, $reopened->beginEmergencyMutation($recoveryId, $recoveryToken));

        foreach ([
            static function () use ($reopened): void { $reopened->current(); },
            static function () use ($reopened, $emergency, $writeId, $writeToken): void { $reopened->beginGuardedWrite($emergency, $writeId, $writeToken); },
            static function () use ($reopened, $writeId, $writeToken): void { $reopened->beginLongMutation($writeId, $writeToken); },
            static function () use ($reopened, $recoveryId): void { $reopened->beginEmergencyMutation($recoveryId, str_repeat('e', 64)); },
            static function () use ($reopened, $recoveryId, $recoveryToken): void { $reopened->finishEmergencyMutation($recoveryId, $recoveryToken, static function (): bool { return false; }); },
            static function () use ($reopened, $writeId, $writeToken): void { $reopened->finishLongMutation($writeId, $writeToken, static function (): bool { return false; }); },
        ] as $attempt) {
            try {
                $attempt();
                self::fail('A pending operation must remain fenced.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
        self::assertSame($emergency, $reopened->finishEmergencyMutation($recoveryId, $recoveryToken, static function (): bool { return true; }));
        try {
            $reopened->current();
            self::fail('The earlier uncertain write must remain fenced.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        self::assertSame($emergency, $reopened->finishLongMutation($writeId, $writeToken, static function (): bool { return true; }));
        self::assertSame($emergency, $reopened->current());
        $this->expectException(\RuntimeException::class);
        $reopened->withGuard($old, static function (): void {});
    }

    public function testEmergencyRemainsAfterTheEarlierWriterFinishes(): void
    {
        $fence = $this->fence();
        $old = $fence->initialize();
        $writeId = 'job-20261201-120000-' . str_repeat('a', 32);
        $writeToken = str_repeat('b', 64);
        $recoveryId = 'job-20261201-120001-' . str_repeat('c', 32);
        $recoveryToken = str_repeat('d', 64);
        $fence->beginGuardedWrite($old, $writeId, $writeToken);
        $emergency = $fence->beginEmergencyMutation($recoveryId, $recoveryToken);
        $fence->finishLongMutation($writeId, $writeToken, static function (): bool { return true; });
        try {
            $this->fence()->current();
            self::fail('An active emergency must not be cleared by a writer.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        self::assertSame($emergency, $this->fence()->finishEmergencyMutation($recoveryId, $recoveryToken, static function (): bool { return true; }));
    }

    public function testEmergencySurvivesWorkerExitUntilVerified(): void
    {
        $old = $this->fence()->initialize();
        $pipes = [];
        $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/emergency-mutation-fence-worker.php', $this->base],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), $error . $output);
        $reopened = $this->fence();
        try {
            $reopened->current();
            self::fail('Worker exit must not clear the emergency lease.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        $new = $reopened->finishEmergencyMutation('job-20261201-120001-' . str_repeat('c', 32), str_repeat('d', 64), static function (): bool { return true; });
        self::assertSame($old['epoch'] + 1, $new['epoch']);
        $this->expectException(\RuntimeException::class);
        $reopened->withGuard($old, static function (): void {});
    }

    public function testFenceStorageInsideTheLargerServedRootIsRejected(): void
    {
        $fence = new TargetedMutationFence(new FileStorage($this->base . '/storage'), $this->base . '/site', 'scope', 'test-key', $this->base);
        $this->expectException(\RuntimeException::class);
        $fence->initialize();
    }

    public function testGuardedOwnerRequiresExactLeaseAndNoEmergency(): void
    {
        $fence = $this->fence();
        $expected = $fence->initialize();
        $job = 'job-20261201-120001-' . str_repeat('a', 32);
        $token = str_repeat('b', 64);
        $fence->beginGuardedWrite($expected, $job, $token);
        $snapshot = $fence->snapshot();
        self::assertSame('guarded', $snapshot['active_kind']);
        self::assertSame($job, $snapshot['active_job_id']);
        self::assertSame('allowed', $fence->withGuardedOwner($expected, $job, $token, static function (): string { return 'allowed'; }));
        try {
            $fence->withGuardedOwner($expected, $job, str_repeat('c', 64), static function (): void {});
            self::fail('A different token must not access the guarded owner.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        $fence->beginEmergencyMutation('job-20261201-120002-' . str_repeat('d', 32), str_repeat('e', 64));
        self::assertTrue($fence->snapshot()['emergency_active']);
        $this->expectException(\RuntimeException::class);
        $fence->withGuardedOwner($expected, $job, $token, static function (): void {});
    }

    public function testMissingInitializationMarkerNeverRecreatesExistingFence(): void
    {
        $fence = $this->fence();
        $fence->initialize();
        $markers = glob($this->base . '/storage/restore-points/targeted-fences/*.initialized');
        self::assertCount(1, $markers);
        unlink($markers[0]);
        try {
            $fence->current();
            self::fail('A missing initialization marker must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('marker', $error->getMessage());
        }
        $this->expectException(\RuntimeException::class);
        $fence->initialize();
    }

    private function fence(): TargetedMutationFence
    {
        return new TargetedMutationFence(new FileStorage($this->base . '/storage'), $this->base . '/site', 'emergency-test', 'test-key');
    }
}
