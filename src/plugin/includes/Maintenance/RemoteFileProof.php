<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.unlink_unlink -- A private log needs a native append after each checked file.

/**
 * Signed list of the files that one upload or download already checked. A stopped job continues with the next file.
 * An entry is only valid for a limited time, for the same job and for the same file identity.
 */
final class RemoteFileProof
{
    private const TTL = 12 * 3600;
    /** For a download folder in use. Longer than an unused folder is kept. The signed manifest still checks every file. */
    public const FOLDER_TTL = 30 * 86400;

    /** @var string */
    private $path;
    /** @var string */
    private $key;
    /** @var string */
    private $scope;
    /** @var array<string,int>|null Time of each check. */
    private $known;

    public function __construct(string $path, string $key, string $scope)
    {
        $this->path = $path;
        $this->key = $key;
        $this->scope = $scope;
    }

    public function has(string $id, int $size, string $sha256, int $ttl = self::TTL): bool
    {
        if ($this->known === null) {
            $this->known = $this->read();
        }
        return ($this->known[$this->identity($id, $size, $sha256)] ?? 0) > time() - $ttl;
    }

    /** False when the entry could not be saved. A later request then checks this file again. */
    public function add(string $id, int $size, string $sha256): bool
    {
        if ($this->has($id, $size, $sha256)) {
            return true;
        }
        if ($this->path === '' || is_link($this->path)) {
            return false;
        }
        $identity = $this->identity($id, $size, $sha256);
        $time = (string) time();
        $this->known[$identity] = (int) $time;
        $saved = false;
        $handle = @fopen($this->path, 'ab');
        if (is_resource($handle)) {
            // The first line break ends a line that a stopped request could not finish.
            $line = "\n" . $identity . ' ' . $time . ' ' . $this->signature($identity, $time);
            $saved = @fwrite($handle, $line) === strlen($line);
            fclose($handle);
            @chmod($this->path, 0600);
        }

        return $saved;
    }

    public function clear(): void
    {
        $this->known = [];
        if ($this->path !== '' && is_file($this->path) && !is_link($this->path)) {
            @unlink($this->path);
        }
    }

    /** @return array<string,int> */
    private function read(): array
    {
        $known = [];
        $handle = $this->path !== '' && !is_link($this->path) && is_file($this->path) ? @fopen($this->path, 'rb') : false;
        if (!is_resource($handle)) {
            return $known;
        }
        $now = time();
        while (($line = fgets($handle, 512)) !== false) {
            $parts = explode(' ', trim($line));
            if (count($parts) === 3 && ctype_digit($parts[1]) && (int) $parts[1] <= $now + 60 && (int) $parts[1] > $now - self::FOLDER_TTL
                && hash_equals($this->signature($parts[0], $parts[1]), $parts[2])) {
                $known[$parts[0]] = max($known[$parts[0]] ?? 0, (int) $parts[1]);
            }
        }
        fclose($handle);

        return $known;
    }

    private function identity(string $id, int $size, string $sha256): string
    {
        return hash('sha256', $id . '|' . $size . '|' . strtolower($sha256));
    }

    private function signature(string $identity, string $time): string
    {
        return hash_hmac('sha256', $this->scope . '|' . $identity . '|' . $time, $this->key);
    }
}
