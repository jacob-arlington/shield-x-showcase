<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private backup files are copied as streams, so a large file never fills the memory.

/**
 * Groups the small files of a large restore point for Google Drive. Drive needs seconds for every file, whatever its size.
 * The name of a pack holds a digest of the path, size and SHA-256 of all its files. Nothing is compressed.
 */
final class RestorePointPack
{
    public const FORMAT = 'packs-v1';
    public const FOLDER = 'packs';
    private const MAX_BYTES = 16777216;
    private const MAX_ENTRIES = 2000;
    /** Larger files are sent on their own. */
    private const MAX_FILE_BYTES = 8388608;

    public static function available(): bool
    {
        return method_exists('\ZipArchive', 'open');
    }

    public static function accepts(string $relative, int $size): bool
    {
        return $relative !== 'manifest.json' && $size >= 0 && $size <= self::MAX_FILE_BYTES && self::safeName($relative);
    }

    public static function isName(string $relative): bool
    {
        return preg_match('#^' . self::FOLDER . '/[0-9]{5,}-[a-f0-9]{64}\.zip$#D', $relative) === 1;
    }

    /**
     * Split files into packs. The same files always give the same packs, so a stopped upload continues.
     *
     * @param array<string,array{path:string,size:int}> $files
     * @return array<int,array<string,array{path:string,size:int}>>
     */
    public static function plan(array $files): array
    {
        ksort($files, SORT_STRING);
        $packs = [];
        $pack = [];
        $bytes = 0;
        foreach ($files as $relative => $file) {
            if ($pack !== [] && (count($pack) >= self::MAX_ENTRIES || $bytes + $file['size'] > self::MAX_BYTES)) {
                $packs[] = $pack;
                $pack = [];
                $bytes = 0;
            }
            $pack[$relative] = $file;
            $bytes += $file['size'];
        }
        if ($pack !== []) {
            $packs[] = $pack;
        }

        return $packs;
    }

    /**
     * Bytes that the packs need besides their files: two headers for every file and one record for every pack.
     *
     * @param array<int,array<string,array{path:string,size:int}>> $packs
     */
    public static function overhead(array $packs): int
    {
        $bytes = 0;
        foreach ($packs as $pack) {
            $bytes += 22 + 76 * count($pack) + 2 * strlen(implode('', array_keys($pack)));
        }

        return $bytes;
    }

    /** Name for these files, or an empty text when one of them cannot be read as planned. */
    public static function name(int $number, array $pack): string
    {
        $digest = hash_init('sha256');
        foreach ($pack as $relative => $file) {
            $sha256 = is_link($file['path']) ? false : hash_file('sha256', $file['path']);
            clearstatcache(true, $file['path']);
            if (!is_string($sha256) || filesize($file['path']) !== $file['size']) {
                return '';
            }
            hash_update($digest, self::line((string) $relative, $file['size'], $sha256));
        }

        return sprintf('%s/%05d-%s.zip', self::FOLDER, $number, hash_final($digest));
    }

    /** Write one pack and read it back. It is only good when its content gives the digest in its name. */
    public static function write(string $path, string $name, array $pack): bool
    {
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            return false;
        }
        $added = true;
        foreach ($pack as $relative => $file) {
            $relative = (string) $relative;
            if (is_link($file['path']) || !$zip->addFile($file['path'], $relative) || !$zip->setCompressionName($relative, \ZipArchive::CM_STORE)) {
                $added = false;
                break;
            }
        }
        // A changed or deleted file can make the close fail with a warning.
        $closed = @$zip->close();

        return $added && $closed && is_file($path) && @chmod($path, 0600) && self::read($path, $name, null);
    }

    /**
     * Check a pack, and copy its files when a target is given.
     *
     * @param callable(string):string|null $target Returns the full path for one file of the pack.
     */
    public static function read(string $path, string $name, ?callable $target): bool
    {
        $zip = new \ZipArchive();
        if (!self::isName($name) || is_link($path) || $zip->open($path, \ZipArchive::CHECKCONS) !== true) {
            return false;
        }
        try {
            $count = $zip->numFiles;
            if ($count < 1 || $count > self::MAX_ENTRIES) {
                return false;
            }
            $files = [];
            $bytes = 0;
            for ($index = 0; $index < $count; ++$index) {
                $stat = $zip->statIndex($index);
                $relative = is_array($stat) ? (string) $stat['name'] : '';
                if (!is_array($stat) || isset($files[$relative]) || !self::accepts($relative, (int) $stat['size'])
                    || $stat['comp_method'] !== \ZipArchive::CM_STORE) {
                    return false;
                }
                $files[$relative] = (int) $stat['size'];
                $bytes += (int) $stat['size'];
            }
            if ($bytes > self::MAX_BYTES) {
                return false;
            }
            $digest = hash_init('sha256');
            $index = 0;
            foreach ($files as $relative => $size) {
                $relative = (string) $relative;
                $sha256 = self::copy($zip->getStream($relative), $target === null ? '' : $target($relative), $size);
                if ($sha256 === '') {
                    return false;
                }
                hash_update($digest, self::line($relative, $size, $sha256));
                ++$index;
            }

            return $index === $count && hash_equals(substr($name, -68, 64), hash_final($digest));
        } finally {
            $zip->close();
        }
    }

    /** @param resource|false $source */
    private static function copy($source, string $target, int $size): string
    {
        if (!is_resource($source)) {
            return '';
        }
        $destination = $target === '' ? null : (is_link($target) ? false : @fopen($target, 'wb'));
        $hash = hash_init('sha256');
        $done = 0;
        $good = $destination !== false;
        while ($good && !feof($source)) {
            $data = fread($source, 65536);
            $good = is_string($data) && ($done += strlen($data)) <= $size
                && ($destination === null || fwrite($destination, $data) === strlen($data));
            if ($good) {
                hash_update($hash, $data);
            }
        }
        fclose($source);
        if (is_resource($destination)) {
            $good = fclose($destination) && $good && @chmod($target, 0600);
        }

        return $good && $done === $size ? hash_final($hash) : '';
    }

    private static function line(string $relative, int $size, string $sha256): string
    {
        return $relative . "\0" . $size . "\0" . strtolower($sha256) . "\n";
    }

    /** ZIP readers can change other names, so files with such names are sent on their own. */
    private static function safeName(string $relative): bool
    {
        return RestorePointManager::validSnapshotPath($relative) && strlen($relative) <= 1024 && substr_count($relative, '/') <= 32
            && preg_match('~[:\\\\\x00-\x1f\x7f]|(?:^|/)\.{1,2}(?:/|$)|//|/$|^/~', $relative) !== 1 && preg_match('//u', $relative) === 1;
    }
}
