<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldXRecoveryRuntime\IsolatedRestoreEngine;
use ShieldXRecoveryRuntime\TargetedQuarantine;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/targeted-quarantine.php.tpl';
require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/isolated-restore-engine.php.tpl';

final class IsolatedRecoveryQuarantineTest extends TestCase
{
    private $root;
    private $secret;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The quarantine requires POSIX filesystem sync.');
        }
        $this->root = sys_get_temp_dir() . '/shieldx-recovery-quarantine-' . bin2hex(random_bytes(8));
        mkdir($this->root . '/vault/snapshots', 0700, true);
        mkdir($this->root . '/site', 0700, true);
        $this->secret = bin2hex(random_bytes(32));
    }

    protected function tearDown(): void
    {
        $this->removeTree($this->root);
    }

    public function testRestoreLatchesQuarantineAcrossEngineInstances(): void
    {
        $guard = $this->guard();
        $guard->initialize();
        $start = $this->engine()->start($this->plan());
        self::assertTrue($start['ok']);
        self::assertSame('', $start['targeted_quarantine_warning']);
        $this->expectBlocked($guard);
        $rolledBack = $this->engine()->rollback($start['job_id']);
        self::assertSame('rolled_back', $rolledBack['status']);
        $this->expectBlocked($this->guard());
    }

    public function testEmergencyContinuesWithWarningWhenQuarantineUnavailable(): void
    {
        $start = $this->engine()->start($this->plan());
        self::assertTrue($start['ok']);
        self::assertStringContainsString('unavailable', $start['targeted_quarantine_warning']);
        $state = $this->engine()->step($start['job_id']);
        self::assertTrue($state['ok']);
        self::assertStringContainsString('unavailable', $state['targeted_quarantine_warning']);
        $this->expectBlocked($this->guard());
        // Even if the vault later becomes usable, the durable job marker keeps old receipts blocked.
        $this->guard()->initialize();
        $this->expectBlocked($this->guard());
        self::assertSame('rolled_back', $this->engine()->rollback($start['job_id'])['status']);
        $this->guard()->reset(static function (): bool { return true; });
        self::assertTrue($this->guard()->withAllowed(static function (): bool { return true; }));
    }

    public function testInFlightWriteWarnsAndDurableMarkerBlocksLaterWrites(): void
    {
        $guard = $this->guard();
        $guard->initialize();
        $start = $guard->withAllowed(function (): array { return $this->engine()->start($this->plan()); });
        self::assertTrue($start['ok']);
        self::assertStringContainsString('unavailable', $start['targeted_quarantine_warning']);
        $this->expectBlocked($this->guard());
    }

    public function testPreparationWarningSurvivesIntoGatewayStatus(): void
    {
        $this->guard()->initialize();
        $plan = $this->plan();
        $plan['targeted_quarantine_warning'] = 'Emergency download could not coordinate with an active writer.';
        $start = $this->engine()->start($plan);
        self::assertTrue($start['ok']);
        self::assertStringContainsString('active writer', $start['targeted_quarantine_warning']);
        $state = $this->engine()->step($start['job_id']);
        self::assertStringContainsString('active writer', $state['targeted_quarantine_warning']);
    }

    private function expectBlocked(TargetedQuarantine $guard): void
    {
        try {
            $guard->withAllowed(static function (): void {});
            self::fail('Targeted operations must remain quarantined.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
    }

    private function guard(): TargetedQuarantine
    {
        return new TargetedQuarantine($this->root . '/vault', $this->secret, $this->root . '/site');
    }

    private function engine(): IsolatedRestoreEngine
    {
        return new IsolatedRestoreEngine($this->root . '/vault', $this->secret, ['document_root' => $this->root . '/site']);
    }

    private function plan(): array
    {
        return [
            'site_root' => $this->root . '/site',
            'site_url' => 'https://example.test/',
            'files' => [['relative_path' => 'missing.php', 'source_path' => '', 'existed' => false]],
            'database' => ['included' => false],
            'targeted_quarantine_required' => true,
        ];
    }

    private function removeTree(string $path): void
    {
        if (!is_dir($path)) { return; }
        foreach (scandir($path) ?: [] as $name) {
            if ($name === '.' || $name === '..') { continue; }
            $child = $path . '/' . $name;
            is_dir($child) && !is_link($child) ? $this->removeTree($child) : unlink($child);
        }
        rmdir($path);
    }
}
