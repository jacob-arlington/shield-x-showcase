<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Storage\FileStorage;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Private lists of plugin-owned Drive files need native locking and an atomic rename.

/**
 * Deletes recorded Google Drive files in short steps. Each list holds only signed identifiers of files that the plugin
 * uploaded with the same Google connection. A folder is never deleted.
 */
final class DriveFileCleanup
{
    public const HOOK = 'shieldx_drive_cleanup';
    private const RETRIES = 5;

    /** @var string */
    private $directory;
    /** @var callable(string):string */
    private $sign;

    /** @param callable(string):string $sign Signs a file identifier for the current Google connection. */
    public function __construct(string $directory, callable $sign)
    {
        $this->directory = $directory;
        $this->sign = $sign;
    }

    /**
     * Save the list before the record of these files is removed.
     *
     * @param iterable<string> $ids
     */
    public function queue(iterable $ids): string
    {
        if ((!is_dir($this->directory) && !wp_mkdir_p($this->directory)) || is_link($this->directory)) {
            return '';
        }
        $temporary = FileStorage::temporaryFile($this->directory, 'drive-files');
        $handle = $temporary !== null ? @fopen($temporary, 'wb') : false;
        if ($temporary === null || !is_resource($handle)) {
            return '';
        }
        $count = 0;
        $ok = true;
        foreach ($ids as $id) {
            $line = $id . ' ' . ($this->sign)($id) . "\n";
            $ok = $ok && preg_match('/^[A-Za-z0-9_-]+$/D', $id) === 1 && fwrite($handle, $line) === strlen($line);
            ++$count;
        }
        $path = $this->directory . '/' . bin2hex(random_bytes(16)) . '.list';
        if (!fclose($handle) || !$ok || $count === 0 || !rename($temporary, $path)) {
            @unlink($temporary);
            return '';
        }

        return $path;
    }

    /** Withdraw a list when its record could not be removed. */
    public function cancel(string $path): void
    {
        if (dirname($path) === $this->directory && substr($path, -5) === '.list' && is_file($path) && !is_link($path)) {
            unlink($path);
        }
    }

    public function pending(): bool
    {
        return $this->lists() !== [];
    }

    /**
     * @param callable(string):bool $delete Returns true when Drive no longer has the file.
     * @param callable(string):void $giveUp Receives a file that Drive refuses to delete.
     * @return bool True when another step can continue now.
     */
    public function step(callable $delete, callable $giveUp, float $seconds): bool
    {
        if ($this->lists() === []) {
            return false;
        }
        $lockPath = $this->directory . '/cleanup.lock';
        $lock = is_link($lockPath) ? false : @fopen($lockPath, 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            return false;
        }
        $deadline = microtime(true) + $seconds;
        try {
            foreach ($this->lists() as $path) {
                $progress = explode(' ', (string) (is_file($path . '.pos') ? file_get_contents($path . '.pos') : ''));
                $offset = max(0, (int) $progress[0]);
                $failures = max(0, (int) ($progress[1] ?? 0));
                $handle = is_link($path) ? false : @fopen($path, 'rb');
                if (!is_resource($handle) || fseek($handle, $offset) !== 0) {
                    continue;
                }
                $skip = false;
                while (($line = fgets($handle, 1024)) !== false) {
                    [$id, $signature] = array_pad(explode(' ', trim($line)), 2, '');
                    if (!hash_equals(($this->sign)($id), $signature)) {
                        // Another Google account is connected now. Its list waits for the original account.
                        $skip = true;
                        break;
                    }
                    if (!$delete($id)) {
                        if (++$failures < self::RETRIES) {
                            file_put_contents($path . '.pos', $offset . ' ' . $failures, LOCK_EX);
                            fclose($handle);
                            return false;
                        }
                        $giveUp($id);
                    }
                    $failures = 0;
                    $offset = (int) ftell($handle);
                    file_put_contents($path . '.pos', $offset . ' 0', LOCK_EX);
                    if (microtime(true) >= $deadline) {
                        fclose($handle);
                        return true;
                    }
                }
                fclose($handle);
                if (!$skip) {
                    unlink($path);
                    @unlink($path . '.pos');
                }
            }
        } finally {
            fclose($lock);
        }

        return false;
    }

    /** @return array<string,true> Files that are still on a list. An upload must not use them again. */
    public function queued(): array
    {
        $ids = [];
        foreach ($this->lists() as $path) {
            foreach (is_link($path) ? [] : (@file($path, FILE_IGNORE_NEW_LINES) ?: []) as $line) {
                $ids[(string) strtok($line, ' ')] = true;
            }
        }

        return $ids;
    }

    /** @return array<int,string> */
    private function lists(): array
    {
        return is_link($this->directory) ? [] : array_values(array_filter(glob($this->directory . '/*.list') ?: [], static function (string $path): bool {
            return preg_match('/^[a-f0-9]{32}\.list$/D', basename($path)) === 1;
        }));
    }
}
