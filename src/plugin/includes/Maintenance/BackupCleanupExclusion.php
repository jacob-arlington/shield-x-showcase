<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Host-backed deletion exclusion. A lease must exclude recovery, including
 * unpinned recovery jobs across requests and vault failures, for the entire
 * callback. No implementation is bundled until that property is verified.
 */
interface BackupCleanupExclusion
{
    /** @param callable(BackupCleanupExclusionLease):void $operation */
    public function withExclusion(string $backupId, callable $operation): void;
}
