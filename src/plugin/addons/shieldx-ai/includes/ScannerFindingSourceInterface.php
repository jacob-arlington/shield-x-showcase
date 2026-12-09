<?php

declare(strict_types=1);

namespace ShieldXAI;

defined('ABSPATH') || exit;

interface ScannerFindingSourceInterface
{
    /** @return array<string,mixed>|null */
    public function issueByThreatId(string $threatId): ?array;

    /** @return array<int,array<string,mixed>> */
    public function issuesForPath(string $path): array;
}
