<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- A setup download retains a local advisory lock for the lifetime of its private archive pin.

/** Coordinates scoped setup download and its archive pin handoff. */
final class SetupDownloadPin
{
    /** @return mixed */
    public static function withLock(FileStorage $storage, string $restoreId, callable $operation)
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId) !== 1) {
            throw new \InvalidArgumentException('The setup download identity is invalid.');
        }
        PrivateStoragePath::assertOutsideServedRoot($storage->baseDir());
        $dir = $storage->baseDir() . '/restore-points';
        if (!is_dir($dir) || is_link($dir)) { throw new \RuntimeException('The setup download lock directory is unavailable.'); }
        $path = $dir . '/.download-' . hash('sha256', $restoreId) . '.lock';
        if (is_link($path)) { throw new \RuntimeException('The setup download lock is unsafe.'); }
        $lock = @fopen($path, 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The setup download is busy.');
        }
        try { return $operation(); }
        finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    public static function operationId(string $restoreId): string
    {
        return substr(hash('sha256', 'shieldx-setup-download:' . $restoreId), 0, 32);
    }

    public static function uploadOperationId(string $restoreId): string
    {
        return substr(hash('sha256', 'shieldx-setup-upload:' . $restoreId), 0, 32);
    }
}
