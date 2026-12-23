<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.unlink_unlink -- ZIP staging uses private local files with explicit permissions and synchronization.

/** A durable snapshot of an entire plugin directory for deferred package verification. */
final class NativePackageZip
{
    private const MAX_ENTRIES = 30000;
    private const MAX_BYTES = 268435456;

    public static function capture(string $source, string $relative, string $archive, float $deadline, array &$entries): array
    {
        PrivateStoragePath::assertOutsideServedRoot(dirname($archive));
        $zip = new \ZipArchive();
        if ($zip->open($archive, \ZipArchive::CREATE | \ZipArchive::EXCL) !== true) {
            throw new \RuntimeException('The private plugin ZIP could not be opened.');
        }

        $bytes = 0;
        $open = true;
        try {
            self::addTree($zip, $source, $relative, $entries, $bytes, $deadline);
            $closed = $zip->close();
            $open = false;
            if (!$closed || !@chmod($archive, 0600)) {
                throw new \RuntimeException('The private plugin ZIP could not be finished.');
            }
            // ZIP reads from source paths at close. Reject replacements and membership changes during the write.
            self::assertUnchanged($entries, $deadline);
            self::sync($archive, 'r+b');
            $sha = hash_file('sha256', $archive);
            $size = filesize($archive);
            if (!is_string($sha) || !is_int($size) || $size < 1) {
                throw new \RuntimeException('The completed plugin ZIP could not be verified.');
            }
            self::sync(dirname($archive), 'r');
            self::withinBudget($deadline);
            return ['sha256' => $sha, 'size' => $size, 'entries' => count($entries)];
        } catch (\Throwable $error) {
            if ($open) {
                $zip->unchangeAll();
                @$zip->close();
            }
            @unlink($archive);
            throw $error;
        }
    }

    public static function extract(string $archive, array $descriptor, string $destination): void
    {
        PrivateStoragePath::assertOutsideServedRoot(dirname($destination));
        $stat = self::identity($archive);
        if ($stat === null || ($stat['mode'] & 0170077) !== 0100000 || $stat['nlink'] !== 1
            || $stat['size'] !== $descriptor['size'] || hash_file('sha256', $archive) !== $descriptor['sha256']) {
            throw new \RuntimeException('The staged plugin ZIP failed authentication.');
        }
        if ((!is_dir($destination) && !@mkdir($destination, 0700)) || is_link($destination)) {
            throw new \RuntimeException('The private plugin ZIP workspace is unavailable.');
        }
        $zip = new \ZipArchive();
        if ($zip->open($archive, \ZipArchive::CHECKCONS) !== true) {
            throw new \RuntimeException('The staged plugin ZIP is incomplete.');
        }
        $mask = umask(0077);
        try {
            if ($zip->numFiles !== $descriptor['entries'] || !$zip->extractTo($destination) || self::identity($archive) !== $stat) {
                throw new \RuntimeException('The plugin ZIP could not be read back completely.');
            }
            // Restore file metadata stripped by ZIP extraction. The parent workspace stays private.
            for ($index = $zip->numFiles - 1; $index >= 0; $index--) {
                $name = $zip->getNameIndex($index);
                if (!is_string($name) || $name === '') {
                    throw new \RuntimeException('The plugin ZIP contains an invalid path.');
                }
                $isDirectory = substr($name, -1) === '/';
                $path = PackageUpdateBackup::safePath($destination, rtrim($name, '/'));
                $comment = $zip->getCommentIndex($index);
                if (!is_string($comment) || preg_match('/^([0-9]{1,3}):(-?[0-9]+)$/D', $comment, $metadata) !== 1
                    || !($isDirectory ? is_dir($path) : is_file($path)) || is_link($path)
                    || !@chmod($path, (int) $metadata[1]) || !@touch($path, (int) $metadata[2])) {
                    throw new \RuntimeException('The plugin ZIP file metadata could not be recovered.');
                }
            }
        } finally {
            umask($mask);
            $zip->close();
        }
    }

    private static function addTree(\ZipArchive $zip, string $path, string $name, array &$entries, int &$bytes, float $deadline): void
    {
        self::withinBudget($deadline);
        $stamp = self::identity($path);
        if ($stamp === null || substr_count($name, '/') > 48 || preg_match('~(?:^|/)\.{1,2}(?:/|$)~D', $name)
            || !preg_match('~^(?:[^/\\\\:\x00-\x1f]+/)*[^/\\\\:\x00-\x1f]+$~uD', $name)) {
            throw new \RuntimeException('A plugin path could not be included in the ZIP safely.');
        }
        if (count($entries) >= self::MAX_ENTRIES) {
            throw new PackageCaptureRequired('The plugin directory exceeds the ZIP entry limit.');
        }
        $entries[$path] = $stamp;
        $comment = ($stamp['mode'] & 0777) . ':' . $stamp['mtime'];
        if (($stamp['mode'] & 0170000) === 0040000) {
            if (!$zip->addEmptyDir($name) || !$zip->setCommentName($name . '/', $comment)) {
                throw new \RuntimeException('A plugin directory could not be added to the ZIP.');
            }
            foreach (new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS) as $entry) {
                self::addTree($zip, $entry->getPathname(), $name . '/' . $entry->getFilename(), $entries, $bytes, $deadline);
            }
            return;
        }
        $bytes += $stamp['size'];
        if ($bytes > self::MAX_BYTES) {
            throw new PackageCaptureRequired('The plugin directory exceeds the ZIP size limit.');
        }
        if (!$zip->addFile($path, $name) || !$zip->setCompressionName($name, \ZipArchive::CM_DEFLATE, 1)
            || !$zip->setCommentName($name, $comment)) {
            throw new \RuntimeException('A plugin file could not be added to the ZIP.');
        }
    }

    public static function assertUnchanged(array $entries, float $deadline): void
    {
        foreach ($entries as $path => $stamp) {
            self::withinBudget($deadline);
            if (self::identity($path) !== $stamp) {
                throw new \RuntimeException('Plugin files changed while creating the ZIP. Retry the update.');
            }
        }
    }

    private static function identity(string $path): ?array
    {
        $entry = PackageUpdateBackup::entry($path);
        return $entry === null ? null : array_intersect_key($entry, array_flip(['mode', 'nlink', 'size', 'ino', 'dev', 'uid', 'gid', 'mtime', 'ctime']));
    }

    public static function sync(string $path, string $mode): void
    {
        $stream = @fopen($path, $mode);
        if (!is_resource($stream)) {
            throw new \RuntimeException('The plugin ZIP could not be synchronized.');
        }
        try {
            if (!function_exists('fsync') || !fsync($stream)) {
                throw new \RuntimeException('The plugin ZIP could not be synchronized.');
            }
        } finally {
            fclose($stream);
        }
    }

    private static function withinBudget(float $deadline): void
    {
        if (microtime(true) >= $deadline) {
            throw new PackageCaptureRequired('The plugin ZIP exceeded the immediate backup time budget.');
        }
    }
}
