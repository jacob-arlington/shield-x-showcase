<?php

declare(strict_types=1);

namespace ShieldXAI;

use ShieldX\Scanner\ScanRepository;

defined('ABSPATH') || exit;

final class WordPressScannerFindingSource implements ScannerFindingSourceInterface
{
    /** @var ScanRepository */
    private $repository;

    public function __construct(?ScanRepository $repository = null)
    {
        $this->repository = $repository ?: ScanRepository::fromWordPress();
    }

    /** @return array<string,mixed>|null */
    public function issueByThreatId(string $threatId): ?array
    {
        return $this->repository->issueByThreatId($threatId);
    }

    /** @return array<int,array<string,mixed>> */
    public function issuesForPath(string $path): array
    {
        return $this->repository->issuesForPath($path, 50);
    }
}
