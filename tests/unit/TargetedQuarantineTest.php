<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldXRecoveryRuntime\TargetedQuarantine;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/targeted-quarantine.php.tpl';

final class TargetedQuarantineTest extends TestCase
{
    private $vault;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('Quarantine requires POSIX filesystem sync.');
        }
        $this->vault = sys_get_temp_dir() . '/shieldx-quarantine-test-' . bin2hex(random_bytes(8));
        mkdir($this->vault, 0700);
        mkdir($this->vault . '/served', 0700);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->vault . '/{*,.*}', GLOB_BRACE) ?: [] as $path) {
            if (is_file($path)) { unlink($path); }
        }
        rmdir($this->vault . '/served');
        rmdir($this->vault);
    }

    public function testRecoveryStaysLatchedAcrossRequestsUntilVerifiedReset(): void
    {
        $guard = $this->guard();
        $guard->initialize();
        self::assertSame('allowed', $guard->withAllowed(static function (): string { return 'allowed'; }));
        $job = 'job-20261201-120001-' . str_repeat('c', 32);
        $guard->latch($job);
        $this->guard()->latch($job);
        foreach ([
            function (): void { $this->guard()->withAllowed(static function (): void {}); },
            function (): void { $this->guard()->reset(static function (): bool { return false; }); },
            function (): void { $this->guard()->latch('job-20261201-120001-' . str_repeat('d', 32)); },
        ] as $attempt) {
            try {
                $attempt();
                self::fail('Quarantine must remain latched.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
        $this->guard()->reset(static function (): bool { return true; });
        self::assertTrue($this->guard()->withAllowed(static function (): bool { return true; }));
    }

    public function testMissingTamperedAndWrongKeyStateAreUntrusted(): void
    {
        $guard = $this->guard();
        try {
            $guard->withAllowed(static function (): void {});
            self::fail('An uninitialized vault must not permit writes.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        $guard->initialize();
        try {
            (new TargetedQuarantine($this->vault, str_repeat('b', 64), $this->vault . '/served'))->withAllowed(static function (): void {});
            self::fail('A different key must not authenticate state.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        file_put_contents($this->vault . '/targeted-quarantine.json', '{}');
        foreach (['withAllowed', 'initialize'] as $method) {
            try {
                $method === 'withAllowed' ? $guard->withAllowed(static function (): void {}) : $guard->initialize();
                self::fail('Corruption must not silently reset the guard.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }

    public function testAnInFlightGuardPreventsTheEmergencyLatch(): void
    {
        $guard = $this->guard();
        $guard->initialize();
        $job = 'job-20261201-120001-' . str_repeat('c', 32);
        $guard->withAllowed(function () use ($job): void {
            try {
                $this->guard()->latch($job);
                self::fail('Emergency must be warned if a protected write is still in flight.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('busy', $error->getMessage());
            }
        });
        $guard->latch($job);
        $this->expectException(\RuntimeException::class);
        $guard->withAllowed(static function (): void {});
    }

    public function testBroadMutationLeaseSurvivesInterruptedRequestAndResumesOnlySameJob(): void
    {
        $guard = $this->guard();
        $guard->initialize();
        $job = 'job-20261201-120001-' . str_repeat('c', 32);
        try {
            $guard->withBroadMutation($job, static function (): void { throw new \RuntimeException('interrupted'); });
            self::fail('The interrupted callback must throw.');
        } catch (\RuntimeException $error) {
            self::assertSame('interrupted', $error->getMessage());
        }
        try {
            $this->guard()->withBroadMutation('job-20261201-120001-' . str_repeat('d', 32), static function (): void {});
            self::fail('A different job must not reuse the lease.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        self::assertSame('resumed', $this->guard()->withBroadMutation($job, static function (): string { return 'resumed'; }));
        $this->expectException(\RuntimeException::class);
        $this->guard()->withAllowed(static function (): void {});
    }

    public function testVaultInsideDocumentRootAndMissingRootFailClosed(): void
    {
        foreach ([$this->vault, $this->vault . '/nonexistent'] as $documentRoot) {
            try {
                new TargetedQuarantine($this->vault, str_repeat('a', 64), $documentRoot);
                self::fail('An unverified or public vault cannot hold the quarantine.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }

    public function testMissingQuarantineStateCannotBeReinitialized(): void
    {
        $guard = $this->guard();
        $guard->initialize();
        unlink($this->vault . '/targeted-quarantine.json');
        try {
            $guard->initializationStatus();
            self::fail('A partial initialization must not be treated as fresh.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('partially initialized', $error->getMessage());
        }
        $this->expectException(\RuntimeException::class);
        $guard->initialize();
    }

    private function guard(): TargetedQuarantine
    {
        return new TargetedQuarantine($this->vault, str_repeat('a', 64), $this->vault . '/served');
    }
}
