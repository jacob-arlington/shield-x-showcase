<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;

final class TargetedMutationFenceTest extends TestCase
{
    /** @var string */
    private $base;
    /** @var string */
    private $scope = 'blog=1;options=wp_options;database=example';
    /** @var string */
    private $key = 'test-site-only-secret';

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The durable fence requires POSIX filesystem sync support.');
        }
        $this->base = sys_get_temp_dir() . '/shieldx-fence-test-' . bin2hex(random_bytes(8));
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

    public function testMutationAdvancesBeforeCallbackAndInvalidatesOldGuard(): void
    {
        $fence = $this->fence();
        $before = $fence->initialize();
        self::assertSame(1, $before['epoch']);
        self::assertSame('allowed', $fence->withGuard($before, static function (): string { return 'allowed'; }));
        $current = $fence->withMutation(static function (array $state): array { return $state; });
        self::assertSame(2, $current['epoch']);
        self::assertSame($current, $fence->current());
        $this->expectException(\RuntimeException::class);
        $fence->withGuard($before, static function (): void { self::fail('A stale guard must not run.'); });
    }

    public function testFailureAfterFenceAdvanceStillInvalidatesOldReceipt(): void
    {
        $fence = $this->fence();
        $before = $fence->initialize();
        try {
            $fence->withMutation(static function (): void { throw new \RuntimeException('simulated interrupted mutation'); });
            self::fail('The callback failure must propagate.');
        } catch (\RuntimeException $error) {
            self::assertSame('simulated interrupted mutation', $error->getMessage());
        }
        self::assertSame(2, $fence->current()['epoch']);
        $this->expectException(\RuntimeException::class);
        $fence->withGuard($before, static function (): void {});
    }

    public function testMissingAndCorruptFenceFailClosedWithoutReinitialization(): void
    {
        $fence = $this->fence();
        $before = $fence->initialize();
        $file = $this->stateFile();
        file_put_contents($file, 'tampered');
        try {
            $fence->current();
            self::fail('A corrupt fence must not be read.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('authentication', $error->getMessage());
        }
        try {
            $fence->initialize();
            self::fail('A corrupt fence must not be silently replaced.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('already exists', $error->getMessage());
        }
        unlink($file);
        try {
            $fence->current();
            self::fail('A missing fence must fail closed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('missing', $error->getMessage());
        }
        $this->expectException(\RuntimeException::class);
        $fence->initialize();
    }

    public function testWrongScopeAndStorageInsideSiteFailClosed(): void
    {
        $this->fence()->initialize();
        try {
            $this->fence('blog=2;options=wp_2_options;database=example')->current();
            self::fail('Another site scope must not reuse the fence.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('missing', $error->getMessage());
        }
        $inside = new FileStorage($this->base . '/site/storage');
        $inside->ensure();
        try {
            $this->expectException(\RuntimeException::class);
            (new TargetedMutationFence($inside, $this->base . '/site', $this->scope, $this->key))->initialize();
        } finally {
            $inside->remove();
        }
    }

    public function testLockSerializesConcurrentProcesses(): void
    {
        $this->fence()->initialize();
        $processes = [];
        $fixture = dirname(__DIR__) . '/fixtures/targeted-mutation-fence-worker.php';
        for ($worker = 0; $worker < 4; $worker++) {
            $pipes = [];
            $process = proc_open([PHP_BINARY, $fixture, $this->base, $this->scope, $this->key, '5'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($process);
            fclose($pipes[0]);
            $processes[] = [$process, $pipes];
        }
        $all = [];
        foreach ($processes as [$process, $pipes]) {
            $output = stream_get_contents($pipes[1]);
            $errors = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            self::assertSame(0, proc_close($process), (string) $errors);
            $epochs = json_decode((string) $output, true);
            self::assertIsArray($epochs);
            $all = array_merge($all, $epochs);
        }
        sort($all, SORT_NUMERIC);
        self::assertSame(range(2, 21), $all);
        self::assertSame(21, $this->fence()->current()['epoch']);
    }

    public function testLongMutationSurvivesRestartAndRequiresVerifiedTerminalJob(): void
    {
        $fence = $this->fence();
        $old = $fence->initialize();
        $job = 'job-20261201-120000-' . str_repeat('a', 32);
        $token = bin2hex(random_bytes(32));
        $lease = $fence->beginLongMutation($job, $token);
        self::assertSame(2, $lease['epoch']);
        $reopened = $this->fence();
        self::assertSame($lease, $reopened->beginLongMutation($job, $token));
        foreach ([
            static function () use ($reopened): void { $reopened->current(); },
            static function () use ($reopened, $old): void { $reopened->withGuard($old, static function (): void {}); },
            static function () use ($reopened): void { $reopened->withMutation(static function (): void {}); },
            static function () use ($reopened, $job): void { $reopened->beginLongMutation($job, str_repeat('f', 64)); },
            static function () use ($reopened, $job, $token): void { $reopened->finishLongMutation($job, $token, static function (): bool { return false; }); },
            static function () use ($reopened, $job, $token): void { $reopened->finishLongMutation($job, $token, static function (): bool { throw new \RuntimeException('ambiguous rollback'); }); },
            static function () use ($reopened, $job): void { $reopened->finishLongMutation($job, 'wrong', static function (): bool { return true; }); },
            static function () use ($reopened, $token): void { $reopened->finishLongMutation('job-20261201-120000-' . str_repeat('c', 32), $token, static function (): bool { return true; }); },
        ] as $attempt) {
            try {
                $attempt();
                self::fail('The interrupted or unverified mutation must remain fenced.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
        $finished = $reopened->finishLongMutation($job, $token, static function (): bool { return true; });
        self::assertSame(2, $finished['epoch']);
        self::assertSame($finished, $reopened->current());
        try {
            $reopened->withGuard($old, static function (): void {});
            self::fail('Old receipts must stay invalid after a finished rollback.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('invalidated', $error->getMessage());
        }
    }

    public function testActiveLeaseBlocksOtherProcesses(): void
    {
        $fence = $this->fence();
        $fence->initialize();
        $job = 'job-20261201-120000-' . str_repeat('b', 32);
        $token = bin2hex(random_bytes(32));
        $fence->beginLongMutation($job, $token);
        $pipes = [];
        $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/targeted-mutation-fence-worker.php', $this->base, $this->scope, $this->key, '1'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertNotSame(0, proc_close($process));
        self::assertStringContainsString('broader mutation', $error . $output);
        $fence->finishLongMutation($job, $token, static function (): bool { return true; });
    }

    public function testPendingGuardedWritePersistsWithoutAdvancingEpoch(): void
    {
        $fence = $this->fence();
        $before = $fence->initialize();
        $job = 'job-20261201-120000-' . str_repeat('d', 32);
        $token = bin2hex(random_bytes(32));
        self::assertSame($before, $fence->beginGuardedWrite($before, $job, $token));
        $reopened = $this->fence();
        self::assertSame($before, $reopened->beginGuardedWrite($before, $job, $token));
        foreach ([
            static function () use ($reopened): void { $reopened->current(); },
            static function () use ($reopened, $job, $token): void { $reopened->beginLongMutation($job, $token); },
            static function () use ($reopened, $job, $token): void { $reopened->finishLongMutation($job, $token, static function (): bool { return false; }); },
        ] as $attempt) {
            try {
                $attempt();
                self::fail('An unconfirmed write must keep the guard closed.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
        self::assertSame($before, $reopened->finishLongMutation($job, $token, static function (): bool { return true; }));
        $reopened->withMutation(static function (): void {});
        $this->expectException(\RuntimeException::class);
        $reopened->beginGuardedWrite($before, $job, $token);
    }

    private function fence(?string $scope = null): TargetedMutationFence
    {
        return new TargetedMutationFence(new FileStorage($this->base . '/storage'), $this->base . '/site', $scope ?? $this->scope, $this->key);
    }

    private function stateFile(): string
    {
        $matches = glob($this->base . '/storage/restore-points/targeted-fences/*.fence');
        self::assertIsArray($matches);
        self::assertCount(1, $matches);
        return $matches[0];
    }
}
