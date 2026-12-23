<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- A database download holds a local flock handle until its private archive pin is released.

/** Coordinates archive rehydration and its pin handoff to a restore. */
final class DatabaseDownloadPin
{
    /** @return mixed */
    public static function withLock(FileStorage $storage, string $databaseId, callable $operation)
    {
        if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $databaseId) !== 1) {
            throw new \InvalidArgumentException('The database download identity is invalid.');
        }
        PrivateStoragePath::assertOutsideServedRoot($storage->baseDir());
        $dir = $storage->baseDir() . '/db-backups';
        if (!is_dir($dir) || is_link($dir)) { throw new \RuntimeException('The database download lock directory is unavailable.'); }
        $path = $dir . '/.download-' . hash('sha256', $databaseId) . '.lock';
        if (is_link($path)) { throw new \RuntimeException('The database download lock is unsafe.'); }
        $lock = @fopen($path, 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The database download is busy.');
        }
        try { return $operation(); }
        finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    public static function operationId(string $databaseId): string
    {
        return substr(hash('sha256', 'shieldx-db-download:' . $databaseId), 0, 32);
    }
}
