<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Identifies a verified survivor under the provider's documented writer-coordination guarantees. */
interface BackupSurvivorImmutability
{
    public function measure(string $path): string;
}
