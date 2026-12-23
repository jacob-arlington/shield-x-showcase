<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Confirm backup data before work that depends on it. PHP 8.1 and newer confirm it with fsync, or refuse.
 * PHP 7.4 and 8.0 have no fsync, so there the saved file is flushed and read back. That does not
 * cover a power cut in the seconds before the system writes it to disk.
 */
final class BackupSync
{
    private const READ_BYTES = 1048576;

    public static function available(): bool
    {
        return function_exists('fsync') || PHP_VERSION_ID < 80100;
    }

    /** @param resource $handle */
    public static function sync($handle): bool
    {
        if (function_exists('fsync')) {
            return fsync($handle);
        }

        return self::available() && self::readBack($handle);
    }

    /** @param resource $handle */
    private static function readBack($handle): bool
    {
        if (!is_resource($handle) || get_resource_type($handle) !== 'stream') {
            return false;
        }
        $meta = stream_get_meta_data($handle);
        $path = $meta['uri'] ?? '';
        if (($meta['wrapper_type'] ?? '') !== 'plainfile' || $path === '' || !fflush($handle)) {
            return false;
        }
        clearstatcache(true, $path);
        $stat = fstat($handle);
        if ($stat && ($stat['mode'] & 0170000) === 0040000) {
            // Other files may come and go in a folder, and it may be reached through a link.
            $folder = @stat($path);

            return $folder && $folder['dev'] === $stat['dev'] && $folder['ino'] === $stat['ino'];
        }
        // The name must still lead to the file that was written, not to a link or a replacement.
        $saved = @lstat($path);
        if (!$stat || !$saved || $saved['dev'] !== $stat['dev'] || $saved['ino'] !== $stat['ino']
            || $saved['mode'] !== $stat['mode'] || $saved['size'] !== $stat['size']
            || ($stat['mode'] & 0170000) !== 0100000) {
            return false;
        }
        // Large files are written and checked block by block, so only the newest part has to be read.
        $length = min($stat['size'], self::READ_BYTES);
        $data = $length > 0 ? @file_get_contents($path, false, null, $stat['size'] - $length, $length) : '';

        return is_string($data) && strlen($data) === $length;
    }
}
