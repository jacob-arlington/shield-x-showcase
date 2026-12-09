<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

interface BackupCleanupExclusionLease
{
    /** Fail if the continuous host-backed exclusion for this archive is lost. */
    public function assertHeld(string $backupId): void;
}
