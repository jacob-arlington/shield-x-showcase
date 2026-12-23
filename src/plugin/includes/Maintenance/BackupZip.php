<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

final class BackupZip
{
    public const MAX_ARCHIVE_BYTES = 21474836480;
    public const MAX_ENTRIES = 100000;
    public const MAX_MANIFEST_BYTES = 8388608;
    public const MAX_DATABASE_PAYLOAD_BYTES = 16777216;

    public static function readEntry(\ZipArchive $zip, string $name, int $maximumBytes, ?int $expectedBytes = null): ?string
    {
        $stat = $zip->statName($name);
        $size = is_array($stat) ? $stat['size'] : 0;
        if ($size < 1 || $size > $maximumBytes || ($expectedBytes !== null && $size !== $expectedBytes)) {
            return null;
        }
        $raw = $zip->getFromName($name, $size + 1);
        return is_string($raw) && strlen($raw) === $size ? $raw : null;
    }
}
