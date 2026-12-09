<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Audited host inventory: bounded, complete and stable across requests. */
interface BackupInventoryCursorProvider
{
    /** @return array{identity:string,cursor:string} */
    public function begin(): array;
    public function assertCurrent(string $identity): void;
    /** @return array{done:bool,cursor:string,restore_id?:string} */
    public function next(string $identity, string $cursor): array;
}
