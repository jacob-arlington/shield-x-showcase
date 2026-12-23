<?php

declare(strict_types=1);

// Disposable browser test only. This fake does not exclude emergency recovery.
final class ShieldxBrowserCleanupExclusionFixture implements \ShieldX\Maintenance\BackupCleanupExclusion, \ShieldX\Maintenance\BackupCleanupExclusionLease
{
    private $held = '';
    public function withExclusion(string $backupId, callable $operation): void
    {
        if (get_option('siteurl') !== 'http://127.0.0.1:18106' || DB_NAME !== 'shieldx_cas_verify') {
            throw new \RuntimeException('This exclusion is only a disposable browser fixture.');
        }
        $this->held = $backupId;
        try { $operation($this); } finally { $this->held = ''; }
    }
    public function assertHeld(string $backupId): void
    {
        if ($this->held !== $backupId) { throw new \RuntimeException('The fixture lease is not held.'); }
    }
}
