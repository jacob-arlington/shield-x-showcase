<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Protected destination-volume staging needs exclusive handles, exact modes, and atomic publication.

final class PackageRestorePublication
{
    public static function discard(string $path, array $stage): void
    {
        ScopedLocalFile::assertParent($path, $stage['parent']);
        $temporary = self::temporary($path, $stage['name']);
        $leftover = ScopedLocalFile::currentIdentity($temporary);
        if ($leftover !== null && ($leftover['uid'] !== $stage['uid'] || (($leftover['mode'] & 0777) !== 0 && $leftover['size'] !== 0)
            || !@unlink($temporary))) {
            throw new \RuntimeException('The interrupted package staging file could not be cleared safely.');
        }
    }

    public static function stage(string $path, array $stage, int $mtime, string $expectedHash, callable $write): array
    {
        self::discard($path, $stage);
        $temporary = self::temporary($path, $stage['name']);
        $output = @fopen($temporary, 'x+b');
        if (!is_resource($output)) {
            throw new \RuntimeException('The package could not be staged on the destination volume.');
        }
        $ready = false;
        try {
            $stat = fstat($output);
            if (($stat['uid'] ?? null) !== $stage['uid'] || ($stat['gid'] ?? null) !== $stage['gid'] || !@chmod($temporary, 0000)) {
                throw new \RuntimeException('The package staging file could not be protected.');
            }
            clearstatcache(true, $temporary);
            // Keep bytes unreadable by the web server's PHP user until publication.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_readable -- Verify the local permission barrier.
            if (is_readable($temporary) || $write($output) !== $stage['size'] || !fflush($output) || !rewind($output)) {
                throw new \RuntimeException('The package staging file could not be copied securely.');
            }
            $digest = hash_init('sha256');
            if (hash_update_stream($digest, $output) !== $stage['size'] || !hash_equals($expectedHash, hash_final($digest))
                || !@touch($temporary, $mtime) || (function_exists('fsync') && !fsync($output))) {
                throw new \RuntimeException('The package staging copy did not pass verification.');
            }
            $stamp = ScopedLocalFile::currentIdentity($temporary);
            $opened = fstat($output);
            if (!is_array($opened) || $stamp !== ScopedLocalFile::identity($opened)) {
                throw new \RuntimeException('The verified package staging file changed.');
            }
            $ready = true;
            return $stamp;
        } finally {
            fclose($output);
            if (!$ready) {
                @unlink($temporary);
            }
        }
    }

    public static function publish(string $path, array $stage): void
    {
        ScopedLocalFile::assertParent($path, $stage['parent']);
        $temporary = self::temporary($path, $stage['name']);
        $stamp = $stage['volume_stamp'];
        clearstatcache(true, $path);
        $current = @lstat($path);
        $published = is_array($current) && $current['dev'] === $stamp['dev'] && $current['ino'] === $stamp['ino'];
        if (!$published && (ScopedLocalFile::currentIdentity($temporary) !== $stamp
            || ScopedLocalFile::currentIdentity($path) !== $stage['target']
            || !($stage['target'] === null ? @link($temporary, $path) : @rename($temporary, $path)))) {
            throw new \RuntimeException('The package file changed or could not be restored atomically.');
        }
        clearstatcache(true, $temporary);
        $remaining = @lstat($temporary);
        if (is_array($remaining) && ($remaining['dev'] !== $stamp['dev'] || $remaining['ino'] !== $stamp['ino'] || !@unlink($temporary))) {
            throw new \RuntimeException('The protected package staging link could not be removed.');
        }
        $current = ScopedLocalFile::currentIdentity($path);
        foreach (['dev', 'ino', 'size', 'uid', 'gid', 'mtime'] as $field) {
            if (($current[$field] ?? null) !== $stamp[$field]) {
                throw new \RuntimeException('The restored package file identity could not be verified.');
            }
        }
        // Publication can be retried after the move but before permissions were restored.
        if (($current['mode'] & 0777) !== $stage['mode'] && ($current['mode'] !== $stamp['mode'] || !@chmod($path, $stage['mode']))) {
            throw new \RuntimeException('The restored package file permissions could not be verified.');
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($path, true);
        }
    }

    private static function temporary(string $path, string $name): string
    {
        if (preg_match('/^file-[a-f0-9]{32}$/D', $name) !== 1) {
            throw new \RuntimeException('The package staging file name is invalid.');
        }
        return dirname($path) . '/.ht-shieldx-restore-' . $name;
    }
}
