<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** A host-controlled lease whose loss is observable during catalog activation. */
interface BackupCatalogDrainLease
{
    /** @return array<string,mixed> Host-signed scope, deployment and barrier attestation. */
    public function attestation(): array;
    public function assertHeld(): void;
}
