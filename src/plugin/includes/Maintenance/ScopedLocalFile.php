<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Scoped local file transactions require exclusive mode-controlled temporary files, local locks, and atomic same-directory publication.

/** Files and staging paths shared by protected local file changes. */
final class ScopedLocalFile
{
    public const MAX_INLINE_BYTES = 2097152;

    public static function target(string $relative, string $root = ''): string
    {
        $root = realpath($root !== '' ? $root : WordPressPaths::root());
        if (!is_string($root) || $relative === '' || $relative[0] === '/' || strpos($relative, '\\') !== false
            || preg_match('#(^|/)\.{1,2}(/|$)|[\x00-\x1f:]#', $relative) === 1) {
            throw new \RuntimeException('The selected file is outside the supported path scope.');
        }
        $path = rtrim(str_replace('\\', '/', $root), '/') . '/' . $relative;
        clearstatcache(true, dirname($path));
        $parent = realpath(dirname($path));
        if (!is_string($parent) || str_replace('\\', '/', $parent) !== dirname($path)) {
            throw new \RuntimeException('The selected file directory is missing or has changed.');
        }
        return $path;
    }

    public static function parentIdentity(string $target): array
    {
        clearstatcache(true, dirname($target));
        $stat = @lstat(dirname($target));
        if (!is_array($stat) || ($stat['mode'] & 0170000) !== 0040000) {
            throw new \RuntimeException('The selected file directory is unavailable.');
        }
        return ['dev' => $stat['dev'], 'ino' => $stat['ino']];
    }

    /** Read only the selected regular file and prove its identity stayed stable. */
    public static function read(string $path, int $maxBytes = self::MAX_INLINE_BYTES): ?array
    {
        $stat = self::currentIdentity($path);
        if ($stat === null) {
            return null;
        }
        if ($stat['size'] > $maxBytes) {
            throw new \RuntimeException('The file requires a backup that supports its size or filesystem metadata.');
        }
        $handle = @fopen($path, 'rb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The selected file could not be opened.');
        }
        try {
            $opened = fstat($handle);
            if (!is_array($opened) || self::identity($opened) !== $stat) {
                throw new \RuntimeException('The selected file changed while opening it.');
            }
            $bytes = stream_get_contents($handle, $maxBytes + 1);
            clearstatcache(true, $path);
            $current = @lstat($path);
            if (!is_string($bytes) || strlen($bytes) !== $stat['size']
                || !is_array($current) || self::identity($current) !== $stat) {
                throw new \RuntimeException('The selected file changed during capture.');
            }
            return ['bytes' => $bytes, 'identity' => $stat, 'state' => self::fileState($stat, hash('sha256', $bytes))];
        } finally {
            fclose($handle);
        }
    }

    public static function currentIdentity(string $path, bool $allowLinkedSource = false): ?array
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (!is_array($stat)) {
            return null;
        }
        if (($stat['mode'] & 0170000) !== 0100000 || ($stat['mode'] & 07000) !== 0 || (!$allowLinkedSource && $stat['nlink'] !== 1)) {
            throw new \RuntimeException('The file requires a backup that supports its filesystem metadata.');
        }
        return self::identity($stat);
    }

    public static function fileState(array $stat, string $hash): array
    {
        return [
            'sha256' => $hash, 'size' => $stat['size'], 'mode' => $stat['mode'] & 0777,
            'uid' => $stat['uid'], 'gid' => $stat['gid'], 'mtime' => $stat['mtime'],
        ];
    }

    public static function hashOnIdentity(string $path, array $identity, bool $allowLinkedSource = false): string
    {
        $hash = hash_file('sha256', $path);
        if (!is_string($hash) || self::currentIdentity($path, $allowLinkedSource) !== $identity) {
            throw new \RuntimeException('The selected file changed while checking its contents.');
        }
        return $hash;
    }

    public static function stagingDirectory(): string
    {
        $storage = FileStorage::fromWordPress();
        // A missing folder is created empty first. The check still runs before any data is written.
        $storage->ensure();
        PrivateStoragePath::assertOutsideServedRoot($storage->baseDir());
        $directory = $storage->baseDir() . '/targeted-file-stage';
        if (!is_dir($directory) && !@mkdir($directory, 0700) && !is_dir($directory)) {
            throw new \RuntimeException('Private file staging could not be created.');
        }
        clearstatcache(true, $directory);
        $permissions = fileperms($directory);
        if (is_link($directory) || !is_int($permissions) || ($permissions & 0077) !== 0) {
            throw new \RuntimeException('The file staging directory is not private.');
        }
        return $directory;
    }

    /** @return resource */
    public static function lock(string $directory, string $relative, int $waitMilliseconds = 0)
    {
        $marker = $directory . '/' . hash('sha256', $relative) . '.lock';
        $handle = is_link($marker) ? null : @fopen($marker, 'c+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The selected file could not be locked.');
        }
        $deadline = microtime(true) + $waitMilliseconds / 1000;
        while (!flock($handle, LOCK_EX | LOCK_NB, $wouldBlock)) {
            if (!$wouldBlock || $waitMilliseconds <= 0 || microtime(true) >= $deadline || !function_exists('usleep')) {
                fclose($handle);
                throw new \RuntimeException($wouldBlock
                    ? 'Another operation is using the selected file.'
                    : 'The selected file could not be locked.');
            }
            $pause = min(50, $waitMilliseconds);
            usleep($pause * 1000);
            $waitMilliseconds -= $pause;
        }
        return $handle;
    }

    /** Prove same-mount file publication before staging any protected data. */
    public static function checkPublication(string $storage, string $target, array $state): void
    {
        if (!self::canStageOnTargetVolume($storage, $target, $state)) {
            throw new \RuntimeException('The host cannot atomically publish this file with its original ownership.');
        }
    }

    public static function canStageOnTargetVolume(string $storage, string $target, array $state): bool
    {
        $name = '.shieldx-file-check-' . bin2hex(random_bytes(16));
        $temporary = $storage . '/' . $name;
        $probe = dirname($target) . '/' . $name;
        $handle = @fopen($temporary, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Private file staging is unavailable.');
        }
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || $stat['uid'] !== $state['uid'] || $stat['gid'] !== $state['gid']
                || !@link($temporary, $probe)) {
                return false;
            }
            if (!@unlink($probe)) {
                throw new \RuntimeException('The host could not remove the empty filesystem check.');
            }
            return true;
        } finally {
            fclose($handle);
            @unlink($temporary);
        }
    }

    public static function publish(string $storage, string $relative, array $parent, ?array $current, string $bytes, array $metadata): void
    {
        self::publishAt($storage, self::target($relative), $parent, $current, $bytes, $metadata);
    }

    public static function publishAt(string $storage, string $target, array $parent, ?array $current, string $bytes, array $metadata, ?array $verifiedIdentity = null, int $maxBytes = self::MAX_INLINE_BYTES): void
    {
        $stage = $storage . '/write-' . bin2hex(random_bytes(16));
        $handle = @fopen($stage, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Private file staging is unavailable.');
        }
        try {
            $staged = fstat($handle);
            if (!is_array($staged) || $staged['uid'] !== $metadata['uid'] || $staged['gid'] !== $metadata['gid']
                || !@chmod($stage, 0600) || fwrite($handle, $bytes) !== strlen($bytes) || !fflush($handle)
                || !@chmod($stage, $metadata['mode'])
                || (isset($metadata['mtime']) && !@touch($stage, $metadata['mtime']))
                || (function_exists('fsync') && !fsync($handle))
                || !rewind($handle) || stream_get_contents($handle, $maxBytes + 1) !== $bytes) {
                throw new \RuntimeException('The private file replacement could not be staged and verified.');
            }
            self::assertParent($target, $parent);
            $missing = $current === null && $verifiedIdentity === null;
            $same = $verifiedIdentity === null ? self::read($target, $maxBytes) === $current : self::currentIdentity($target) === $verifiedIdentity;
            if (!$same || !($missing ? @link($stage, $target) : @rename($stage, $target))) {
                throw new \RuntimeException('The file changed or could not be published atomically.');
            }
            if ($missing && !@unlink($stage)) {
                throw new \RuntimeException('The temporary file link could not be removed.');
            }
            if (function_exists('opcache_invalidate')) {
                @opcache_invalidate($target, true);
            }
            $published = self::read($target, $maxBytes);
            if (($published['bytes'] ?? null) !== $bytes
                || array_intersect_key($published['state'] ?? [], $metadata) !== $metadata) {
                throw new \RuntimeException('The published file could not be verified. Review its protected backup.');
            }
        } finally {
            fclose($handle);
            if (is_file($stage)) {
                @unlink($stage);
            }
        }
    }

    public static function checkedTarget(string $relative, array $parent): string
    {
        $target = self::target($relative);
        self::assertParent($target, $parent);
        return $target;
    }

    public static function assertParent(string $target, array $parent): void
    {
        $directory = str_replace('\\', '/', dirname($target));
        clearstatcache(true, $directory);
        $current = realpath($directory);
        if (!is_string($current) || str_replace('\\', '/', $current) !== $directory || self::parentIdentity($target) !== $parent) {
            throw new \RuntimeException('The selected file directory was replaced.');
        }
    }

    public static function removeAt(string $target, array $parent, array $current, int $maxBytes = self::MAX_INLINE_BYTES): void
    {
        self::assertParent($target, $parent);
        if (self::read($target, $maxBytes) !== $current || !@unlink($target)) {
            throw new \RuntimeException('The selected file could not be removed safely.');
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($target, true);
        }
    }

    /** Capture and remove the reviewed lexical file without loading it into memory. */
    public static function quarantineAt(string $source, array $parent, array $identity, string $destination, string $expectedHash): string
    {
        self::assertParent($source, $parent);
        $input = @fopen($source, 'rb');
        if (!is_resource($input)) {
            throw new \RuntimeException('The selected file could not be opened.');
        }

        try {
            $opened = fstat($input);
            if (!is_array($opened) || self::identity($opened) !== $identity) {
                throw new \RuntimeException('The selected file changed while opening it.');
            }
            $output = @fopen($destination, 'xb');
            if (!is_resource($output)) {
                throw new \RuntimeException('The private quarantine copy could not be created.');
            }
            try {
                try {
                    if (stream_copy_to_stream($input, $output, $identity['size'] + 1) !== $identity['size'] || !fflush($output)) {
                        throw new \RuntimeException('The private quarantine copy could not be verified.');
                    }
                } finally {
                    fclose($output);
                }

                $hash = hash_file('sha256', $destination);
                if (!is_string($hash) || ($expectedHash !== '' && !hash_equals($expectedHash, $hash))
                    || !hash_equals($hash, self::hashOnIdentity($source, $identity))) {
                    throw new \RuntimeException('The selected file changed after the scanner review.');
                }
                self::assertParent($source, $parent);
                if (self::currentIdentity($source) !== $identity || !@chmod($destination, $identity['mode'] & 0777) || !@unlink($source)) {
                    throw new \RuntimeException('The selected file could not be safely removed.');
                }

                return $hash;
            } catch (\Throwable $error) {
                @unlink($destination);
                throw $error;
            }
        } finally {
            fclose($input);
        }
    }

    public static function restorePrevious(string $storage, string $relative, array $parent, array $current, ?array $previous, ?string $encoded): void
    {
        $target = self::checkedTarget($relative, $parent);
        if ($previous === null) {
            self::removeAt($target, $parent, $current);
            return;
        }
        $bytes = $encoded === null ? false : base64_decode($encoded, true);
        if (!is_string($bytes) || !hash_equals($previous['sha256'], hash('sha256', $bytes))) {
            throw new \RuntimeException('The original file failed backup integrity verification.');
        }
        $metadata = array_intersect_key($current['state'], ['mode' => true, 'uid' => true, 'gid' => true]);
        $metadata['mtime'] = $previous['mtime'];
        self::checkPublication($storage, $target, $metadata);
        self::publish($storage, $relative, $parent, $current, $bytes, $metadata);
    }

    public static function identity(array $stat): array
    {
        return array_intersect_key($stat, array_fill_keys(['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size', 'mtime', 'ctime'], true));
    }
}
