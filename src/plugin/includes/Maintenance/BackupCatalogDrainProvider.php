<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * A supported host provider must drain every pre-v3 writer and permanently
 * prevent that deployment generation from publishing again. It must retain a
 * host-owned exclusion lease for the entire callback, including on failures.
 * A timestamp, user assertion, PHP request lock or DB process list alone is
 * not proof of this contract. No production provider is bundled.
 */
interface BackupCatalogDrainProvider
{
    /** @return mixed */
    public function withWriterDrain(callable $operation);
}
