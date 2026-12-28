<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Support\Json;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Streams the private shadow index, which FileShadowCopyManager owns and locks.

/**
 * Reads and changes single entries of a large shadow index. Only the place of each entry is in memory, not the entries.
 *
 * Changes are added to a second file, so a scan does not write the complete index again for every few files. The first
 * line of that file has the hash of the index it belongs to. With another index it counts for nothing. That makes a stop
 * between the two writes safe: a new index already contains the changes of the old file.
 */
final class ShadowIndexFile
{
    public const FIRST_LINE = '/\A\{"format":"shieldx-shadow-index-v1","updated_at":"[^"\\\\]*","items":\{/';
    private const STRING = '"(?:[^"\\\\]++|\\\\.)*+"';
    private const PIECE_BYTES = 1048576;
    /** Above this size the changes are merged into the index. They are in memory, so this also limits the memory. */
    private const CHANGES_BYTES = 2097152;

    /** @var string */
    private $index = '';

    /** @var string */
    private $changesFile = '';

    /** @var resource|null */
    private $handle;

    /** @var array<int,int>|null Start of each entry in the index, by a short hash of its path. */
    private $places;

    /** @var string */
    private $hash = '';

    /** @var array<int,int> */
    private $identity = [];

    /** @var array<string,string|null> Changed entries. Null means removed. */
    private $changes = [];

    /** @var int Bytes of the change file that were read and are complete. */
    private $changesLength = 0;

    /**
     * Get ready for single entries. False when the index has another form or an entry that needs repair. Then read all of it.
     *
     * @param callable $plain Whether an entry with this path can stay as it is stored. It is not kept: a reference to the
     *                        owner would keep the owner and its lock alive.
     */
    public function open(string $index, string $changesFile, bool $locked, callable $plain): bool
    {
        if ($index === '' || $changesFile === '' || is_link($index) || is_link($changesFile)) {
            $this->close();
            return false;
        }
        $this->index = $index;
        $this->changesFile = $changesFile;
        // Without the lock another worker can merge the changes between the two reads.
        for ($try = 0; $try < ($locked ? 1 : 3); ++$try) {
            clearstatcache(true, $changesFile);
            if ($this->current() && (is_file($changesFile) ? filesize($changesFile) : 0) === $this->changesLength) {
                // Changes are only added at the end, so the same length is the same content.
                return true;
            }
            $saved = self::changes($changesFile);
            if (!$this->current() && !$this->build($plain)) {
                $this->close();
                return false;
            }
            $this->changes = [];
            $this->changesLength = 0;
            if ($saved === null) {
                return true;
            }
            if ($saved['index'] === $this->hash) {
                $this->changes = $saved['items'];
                $this->changesLength = $saved['length'];
                return true;
            }
        }

        return true;
    }

    /** The stored text of one entry, or null. The file must be open. */
    public function get(string $path): ?string
    {
        if (array_key_exists($path, $this->changes)) {
            return $this->changes[$path];
        }
        $place = $this->places[self::key($path)] ?? null;
        if ($place === null) {
            return null;
        }
        if (!is_resource($this->handle) || fseek($this->handle, $place) !== 0) {
            throw new \RuntimeException('The shadow index is unavailable.');
        }
        $text = '';
        do {
            $piece = (string) fread($this->handle, 8192);
            $text .= $piece;
            if (preg_match(self::entry(), $text, $match) === 1) {
                // Another path can have the same short hash.
                return self::path($match[1]) === $path ? $match[2] : null;
            }
        } while ($piece !== '' && strlen($text) <= 2 * self::PIECE_BYTES);

        throw new \RuntimeException('The shadow index is corrupt or has an invalid format.');
    }

    /**
     * Save changed entries. The caller holds the index lock. After an exception the stored index is unchanged.
     *
     * @param array<string,string|null> $items
     */
    public function save(array $items): void
    {
        $lines = '';
        foreach ($items as $path => $packed) {
            $lines .= self::json((string) $path) . ':' . ($packed ?? 'null') . "\n";
        }
        if ($lines === '') {
            return;
        }
        if ($this->changesLength + strlen($lines) > self::CHANGES_BYTES) {
            $this->merge(array_replace($this->changes, $items));
            return;
        }
        $length = $this->changesLength;
        if ($length === 0) {
            $lines = '{"format":"shieldx-shadow-changes-v1","index":"' . $this->hash . "\"}\n" . $lines;
        }
        $created = !is_file($this->changesFile);
        $handle = is_link($this->changesFile) ? false : @fopen($this->changesFile, 'c+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The shadow index change file is unavailable.');
        }
        try {
            // Everything after the last complete line is left over from a stopped request.
            $saved = @chmod($this->changesFile, 0600) && ftruncate($handle, $length) && fseek($handle, $length) === 0
                && fwrite($handle, $lines) === strlen($lines) && fflush($handle) && (!function_exists('fsync') || fsync($handle));
            if (!$saved) {
                ftruncate($handle, $length);
                throw new \RuntimeException('The shadow index changes could not be saved.');
            }
        } finally {
            fclose($handle);
        }
        if ($created) {
            self::syncFolder(dirname($this->changesFile));
        }
        $this->changesLength = $length + strlen($lines);
        $this->changes = array_replace($this->changes, $items);
    }

    /** Bring the saved changes into the index. The caller holds the index lock. */
    public function mergeChanges(): void
    {
        if ($this->changes !== []) {
            $this->merge($this->changes);
        }
    }

    /** Forget the index and free its memory. */
    public function close(): void
    {
        $this->closeHandle();
        $this->places = null;
        $this->identity = [];
        $this->hash = '';
        $this->changes = [];
        $this->changesLength = 0;
    }

    /** Windows cannot replace an open file, so other workers need it closed. The places are kept. */
    public function closeHandle(): void
    {
        if (is_resource($this->handle)) {
            fclose($this->handle);
        }
        $this->handle = null;
    }

    /**
     * The saved changes, or null when there are none.
     *
     * @return array{index:string,items:array<string,string|null>,length:int}|null
     */
    public static function changes(string $file): ?array
    {
        clearstatcache(true, $file);
        $handle = $file !== '' && !is_link($file) && is_file($file) ? @fopen($file, 'rb') : false;
        if (!is_resource($handle)) {
            return null;
        }
        try {
            $line = (string) fgets($handle);
            if (preg_match('/\A\{"format":"shieldx-shadow-changes-v1","index":"([a-f0-9]{64})"\}\n\z/', $line, $match) !== 1) {
                return null;
            }
            $found = ['index' => $match[1], 'items' => [], 'length' => strlen($line)];
            // A stopped request can leave half a line at the end.
            while (is_string($line = fgets($handle)) && preg_match('/\A(' . self::STRING . '):(null|\{.*\})\n\z/s', $line, $match) === 1
                && ($match[2] === 'null' || Json::decodeArrayRaw($match[2], 0) !== null)) {
                $found['items'][self::path($match[1])] = $match[2] === 'null' ? null : $match[2];
                $found['length'] += strlen($line);
            }

            return $found;
        } finally {
            fclose($handle);
        }
    }

    /**
     * Pass every entry of the plain form to a callback: path, stored text, position, and whether both names agree.
     * Null when the file has another form, otherwise its hash. The file is read in pieces.
     *
     * @param resource $handle
     */
    public static function each($handle, callable $use): ?string
    {
        $digest = hash_init('sha256');
        $buffer = '';
        $offset = 0;
        $start = 0;
        $read = static function () use ($handle, $digest, &$buffer, &$offset, &$start): bool {
            $piece = feof($handle) ? '' : (string) fread($handle, self::PIECE_BYTES);
            hash_update($digest, $piece);
            $buffer = substr($buffer, $offset) . $piece;
            $start += $offset;
            $offset = 0;

            return $piece !== '';
        };
        $read();
        if (preg_match(self::FIRST_LINE, $buffer, $match) !== 1) {
            return null;
        }
        $offset = strlen($match[0]);
        do {
            while (preg_match(self::entry(), $buffer, $match, 0, $offset) !== 1) {
                // The entry can continue in the next piece. One entry is never this large.
                if (strlen($buffer) - $offset > 2 * self::PIECE_BYTES || !$read()) {
                    return null;
                }
            }
            if ($use(self::path($match[1]), $match[2], $start + $offset, strpos($match[2], '"path":' . $match[1]) !== false) === false) {
                return null;
            }
            $offset += strlen($match[0]);
        } while ($match[3] === ',');
        while ($read()) {
            if (strlen($buffer) > self::PIECE_BYTES * 2) {
                return null;
            }
        }

        return rtrim(substr($buffer, $offset)) === '}' ? hash_final($digest) : null;
    }

    /** Whether the places still belong to the file on the disk. */
    private function current(): bool
    {
        if ($this->places === null) {
            return false;
        }
        clearstatcache(true, $this->index);
        $identity = self::identity(@stat($this->index));
        if ($identity === [] || $identity !== $this->identity) {
            return false;
        }
        if (is_resource($this->handle)) {
            // The system cannot give the number of an open file to another one, so this is the same file.
            return true;
        }
        $this->handle = @fopen($this->index, 'rb') ?: null;

        return is_resource($this->handle) && @hash_file('sha256', $this->index) === $this->hash;
    }

    private function build(callable $plain): bool
    {
        $this->close();
        clearstatcache(true, $this->index);
        $handle = is_file($this->index) ? @fopen($this->index, 'rb') : false;
        if (!is_resource($handle)) {
            return false;
        }
        $this->handle = $handle;
        $places = [];
        $hash = self::each($handle, static function (string $path, string $packed, int $place, bool $same) use (&$places, $plain): bool {
            $key = self::key($path);
            if (!$same || isset($places[$key]) || !$plain($path)) {
                return false;
            }
            $places[$key] = $place;

            return true;
        });
        $identity = self::identity(fstat($handle));
        if ($hash === null || $identity === []) {
            return false;
        }
        $this->places = $places;
        $this->hash = $hash;
        $this->identity = $identity;

        return true;
    }

    /**
     * Write the index with these changes as a new file. Both files are read and written in pieces.
     *
     * @param array<string,string|null> $changes
     */
    private function merge(array $changes): void
    {
        if (!is_resource($this->handle) || fseek($this->handle, 0) !== 0) {
            throw new \RuntimeException('The shadow index is unavailable.');
        }
        $temporary = dirname($this->index) . '/.index-' . bin2hex(random_bytes(16)) . '.tmp';
        $target = @fopen($temporary, 'x+b');
        if (!is_resource($target)) {
            throw new \RuntimeException('The shadow index temporary file is unavailable.');
        }
        $digest = hash_init('sha256');
        $places = [];
        $length = 0;
        $written = @chmod($temporary, 0600);
        $data = '{"format":"shieldx-shadow-index-v1","updated_at":' . self::json(gmdate('c')) . ',"items":{';
        $separator = '';
        $flush = static function () use ($target, $digest, &$data, &$length, &$written): void {
            hash_update($digest, $data);
            $written = fwrite($target, $data) === strlen($data) && $written;
            $length += strlen($data);
            $data = '';
        };
        $add = static function (string $path, string $packed) use (&$data, &$separator, &$places, &$length, $flush): void {
            $data .= $separator;
            $places[self::key($path)] = $length + strlen($data);
            $data .= self::json($path) . ':' . $packed;
            $separator = ',';
            if (strlen($data) >= self::PIECE_BYTES) {
                $flush();
            }
        };
        // The new list replaces the old one. Both together would need twice the memory.
        $this->places = null;
        try {
            $read = self::each($this->handle, static function (string $path, string $packed) use (&$changes, $add): bool {
                if (array_key_exists($path, $changes)) {
                    $packed = $changes[$path];
                    unset($changes[$path]);
                }
                if ($packed !== null) {
                    $add($path, $packed);
                }

                return true;
            });
            foreach ($changes as $path => $packed) {
                if ($packed !== null) {
                    $add((string) $path, $packed);
                }
            }
            if ($places === []) {
                $data = substr($data, 0, -1) . '[';
            }
            $data .= ($places === [] ? ']' : '}') . "}\n";
            $flush();
            if ($read !== $this->hash) {
                throw new \RuntimeException('The shadow index changed while it was read.');
            }
            if (!$written || !fflush($target) || (function_exists('fsync') && !fsync($target))) {
                throw new \RuntimeException('The shadow index could not be synchronized.');
            }
            fclose($target);
            $this->closeHandle();
            if (!@rename($temporary, $this->index)) {
                throw new \RuntimeException('The shadow index could not be committed.');
            }
        } catch (\Throwable $error) {
            if (is_resource($target)) {
                fclose($target);
            }
            @unlink($temporary);
            $this->close();
            throw $error;
        }
        // A stop before this line is safe, because the old changes belong to another index.
        @unlink($this->changesFile);
        self::syncFolder(dirname($this->index));
        $this->close();
        clearstatcache(true, $this->index);
        $this->handle = @fopen($this->index, 'rb') ?: null;
        if ($places !== [] && is_resource($this->handle)) {
            $this->places = $places;
            $this->hash = hash_final($digest);
            $this->identity = self::identity(fstat($this->handle));
        }
    }

    private static function syncFolder(string $folder): void
    {
        if (!function_exists('fsync') || DIRECTORY_SEPARATOR !== '/') {
            return;
        }
        $handle = @fopen($folder, 'r');
        if (is_resource($handle)) {
            @fsync($handle);
            fclose($handle);
        }
    }

    /**
     * @param array<int|string,int>|false $stat
     * @return array<int,int>
     */
    private static function identity($stat): array
    {
        return is_array($stat) ? [$stat['dev'], $stat['ino'], $stat['size'], $stat['mtime']] : [];
    }

    private static function entry(): string
    {
        return '/\G(' . self::STRING . '):(\{(?:[^{}\[\]"]++|' . self::STRING . ')*+\})([,}])/s';
    }

    private static function key(string $path): int
    {
        return (int) unpack('q', hash('sha256', $path, true))[1];
    }

    private static function path(string $json): string
    {
        $path = str_replace('\\/', '/', substr($json, 1, -1));

        return strpos($path, '\\') === false ? $path : (string) (Json::decodeArrayRaw('[' . $json . ']', 0)[0] ?? '');
    }

    private static function json(string $text): string
    {
        $json = wp_json_encode($text);
        if (!is_string($json)) {
            throw new \RuntimeException('A coordinated shadow index write is unavailable.');
        }

        return $json;
    }
}
