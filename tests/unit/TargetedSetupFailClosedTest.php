<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\SetupScopedWorkflow;

final class TargetedSetupFailClosedTest extends TestCase
{
    /** @runInSeparateProcess */
    public function testExperimentalSetupDoesNotFallBackToBroadSnapshots(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('No setup changes were applied');
        (new SetupScopedWorkflow())->prepare('normal', false, 1, 'retain');
    }

    /** @runInSeparateProcess */
    public function testExperimentalProfileCannotPartiallyApplyWithoutBackup(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('No setup changes were applied');
        (new \ShieldX\Core\SetupModeManager())->apply('normal', ['create_restore_point' => false]);
    }
}
