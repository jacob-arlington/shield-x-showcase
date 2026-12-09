<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\SetupDatabaseSnapshot;

final class SetupDatabaseSnapshotOwnershipTest extends TestCase
{
    /** @runInSeparateProcess */
    public function testExperimentalRestoreRejectsUnownedSqlBeforeAccessingDatabase(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $db = (object) ['prefix' => 'wp_', 'options' => 'wp_options'];
        $this->expectExceptionMessage('ownership-aware targeted restore');
        (new SetupDatabaseSnapshot($db))->restoreOptions([], []);
    }
}
