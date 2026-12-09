<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.unlink_unlink -- Bounded local stream reads and writes stage private update archives with explicit permissions.

/** Moves the encrypted artifacts of one package capture through a bounded, ordered stream. */
final class NativePackageArchive
{
    public const FILE = 'package-before.enc';
    private const RECORD_BYTES = 65536;
    private const CHUNK_BYTES = 524288;

    private $storage;
    private $capture;
    private $snapshots;
    private $key;

    public function __construct(FileStorage $storage, NativePackageCapture $capture, TargetedFileSnapshot $snapshots, string $key)
    {
        $this->storage = $storage;
        $this->capture = $capture;
        $this->snapshots = $snapshots;
        $this->key = $key;
    }

    public static function fromWordPress(): self
    {
        $storage = FileStorage::fromWordPress();
        $key = (string) wp_salt('auth');
        return new self($storage, new NativePackageCapture($storage, $key), new TargetedFileSnapshot($storage, WordPressPaths::root(), $key), $key);
    }

    /** Append one artifact and return a durable checkpoint for its next offset. */
    public function packStep(string $directory, array $reference, array $cursor): array
    {
        $id = (string) ($reference['job_id'] ?? '');
        if ($this->capture->reference($id) !== $reference) {
            throw new \RuntimeException('The package backup no longer matches its verified capture.');
        }
        $cursor = $this->cursor($cursor);
        $handle = $this->open($directory, 'c+b', $cursor['offset']);
        try {
            if (!ftruncate($handle, $cursor['offset']) || !@chmod($directory . '/' . self::FILE, 0600)) {
                throw new \RuntimeException('The private package archive could not be staged.');
            }
            $transfer = function (string $path, int $limit, bool $encrypt = false, ?callable $validate = null) use ($handle, $id, &$cursor): void {
                $bytes = self::readArtifact($path, $limit);
                if ($validate !== null) {
                    $validate($bytes);
                }
                if ($encrypt) {
                    $bytes = CryptoBox::protect($bytes, $this->key, self::context($id));
                }
                if ($bytes === '') {
                    throw new \RuntimeException('A package archive artifact could not be encrypted.');
                }
                $frame = pack('N', strlen($bytes)) . $bytes;
                if (fwrite($handle, $frame) !== strlen($frame) || !fflush($handle) || !function_exists('fsync') || !fsync($handle)) {
                    throw new \RuntimeException('The package archive checkpoint could not be written.');
                }
                $cursor['offset'] += strlen($frame);
                $cursor['digest'] = PortableDigest::update($cursor['digest'], $frame);
            };
            $this->advance($reference, $cursor, $transfer);
            return $cursor;
        } finally {
            fclose($handle);
        }
    }

    /** Recover one artifact from a downloaded archive. No WordPress site files are written. */
    public function unpackStep(string $directory, array $reference, array $descriptor, array $cursor): array
    {
        $cursor = $this->cursor($cursor);
        $handle = $this->open($directory, 'rb', $cursor['offset']);
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || $stat['size'] !== ($descriptor['size'] ?? null)) {
                throw new \RuntimeException('The downloaded package archive has an unexpected size.');
            }
            $id = (string) ($reference['job_id'] ?? '');
            $transfer = function (string $path, int $limit, bool $encrypted = false, ?callable $validate = null) use ($handle, $id, &$cursor): void {
                $header = fread($handle, 4);
                $length = is_string($header) && strlen($header) === 4 ? unpack('Nlength', $header)['length'] : 0;
                if ($length < 1 || $length > ($encrypted ? $limit * 2 : $limit)) {
                    throw new \RuntimeException('A downloaded package archive frame is invalid.');
                }
                $bytes = fread($handle, $length);
                if (!is_string($bytes) || strlen($bytes) !== $length) {
                    throw new \RuntimeException('A downloaded package archive frame is incomplete.');
                }
                $cursor['digest'] = PortableDigest::update($cursor['digest'], $header . $bytes);
                $cursor['offset'] += 4 + $length;
                if ($encrypted) {
                    $bytes = CryptoBox::reveal($bytes, $this->key, self::context($id));
                }
                if ($bytes === '' || strlen($bytes) > $limit) {
                    throw new \RuntimeException('A downloaded package artifact failed authentication.');
                }
                if ($validate !== null) {
                    $validate($bytes);
                }
                $this->install($path, $bytes);
            };
            $this->advance($reference, $cursor, $transfer);
            if (!empty($cursor['done']) && (self::descriptor($cursor) !== $descriptor || $this->capture->reference($id) !== $reference)) {
                throw new \RuntimeException('The recovered package archive differs from its signed backup.');
            }
            return $cursor;
        } finally {
            fclose($handle);
        }
    }

    public static function descriptor(array $cursor): array
    {
        if (empty($cursor['done'])) {
            throw new \RuntimeException('The package archive is incomplete.');
        }
        return ['size' => $cursor['offset'], 'sha256' => PortableDigest::finish($cursor['digest'])];
    }

    private function cursor(array $cursor): array
    {
        if ($cursor === []) {
            return ['index' => 0, 'part' => -1, 'offset' => 0, 'chain' => str_repeat('0', 64), 'digest' => PortableDigest::create('sha256')];
        }
        if (!empty($cursor['done']) || ($cursor['digest']['bytes'] ?? null) !== ($cursor['offset'] ?? null)) {
            throw new \RuntimeException('The package archive checkpoint is invalid.');
        }
        return $cursor;
    }

    private function advance(array $reference, array &$cursor, callable $transfer): void
    {
        $id = (string) ($reference['job_id'] ?? '');
        if (preg_match('/^update-[a-f0-9]{32}$/D', $id) !== 1 || ($reference['version'] ?? null) !== 1 || !is_int($reference['entries'] ?? null)
            || $cursor['index'] < 0 || $cursor['index'] > $reference['entries']) {
            throw new \RuntimeException('The package archive reference is invalid.');
        }
        $job = $this->storage->baseDir() . '/jobs-v2/native-package/' . hash('sha256', $id);
        $index = $cursor['index'];
        if ($index === $reference['entries']) {
            if (!hash_equals($reference['sha256'], $cursor['chain'])) {
                throw new \RuntimeException('The package archive manifest chain is invalid.');
            }
            $transfer($job . '/state.json', self::RECORD_BYTES, true);
            $cursor['done'] = true;
            return;
        }
        if ($cursor['part'] === -1) {
            $transfer($job . '/entry-' . $index, self::RECORD_BYTES);
        }
        $entry = $this->capture->record($id, $index);
        $snapshot = (string) ($entry['snapshot'] ?? '');
        if ($cursor['part'] >= 0) {
            if (preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $snapshot) !== 1) {
                throw new \RuntimeException('A package archive snapshot identifier is invalid.');
            }
            $directory = $this->storage->baseDir() . '/restore-points/targeted-files/' . $snapshot;
            if ($cursor['part'] === 0) {
                $transfer($directory . '/receipt.enc', self::RECORD_BYTES);
            } else {
                $block = $cursor['part'] - 1;
                $transfer($directory . '/chunk-' . $block . '.enc', self::CHUNK_BYTES, false, function (string $bytes) use ($snapshot, $block): void {
                    $this->snapshots->authenticateChunk($snapshot, $block, $bytes);
                });
            }
            $before = $this->snapshots->inspect($snapshot);
            if ($before['relative'] !== PackageUpdateBackup::relative($reference['scope'], $entry['path']) || $before['sha256'] !== $entry['before_sha256']
                || $before['backup_verification_status'] !== 'verified' || !in_array($id, $before['manifest_pins'], true)) {
                throw new \RuntimeException('A package archive snapshot does not match the captured file.');
            }
            if ($cursor['part'] < $before['chunks']) {
                $cursor['part']++;
                return;
            }
        } elseif ($snapshot !== '') {
            $cursor['part'] = 0;
            return;
        }
        if (!hash_equals($cursor['chain'], $entry['previous']) || !is_string($encoded = wp_json_encode($entry, JSON_UNESCAPED_SLASHES))) {
            throw new \RuntimeException('A package archive record failed authentication.');
        }
        $cursor['chain'] = hash('sha256', $encoded);
        $cursor['index']++;
        $cursor['part'] = -1;
    }

    /** @return resource */
    private function open(string $directory, string $mode, int $offset)
    {
        PrivateStoragePath::assertOutsideServedRoot($directory);
        $path = $directory . '/' . self::FILE;
        $handle = !is_link($directory) && !is_link($path) ? @fopen($path, $mode) : false;
        $stat = is_resource($handle) ? fstat($handle) : false;
        if (!is_array($stat) || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1 || $offset < 0
            || $offset > $stat['size'] || fseek($handle, $offset) !== 0) {
            if (is_resource($handle)) {
                fclose($handle);
            }
            throw new \RuntimeException('The package archive does not match its private checkpoint.');
        }
        return $handle;
    }

    private static function readArtifact(string $path, int $limit): string
    {
        self::assertPrivateDirectory(dirname($path));
        $bytes = !is_link($path) && is_file($path) ? @file_get_contents($path, false, null, 0, $limit + 1) : false;
        if (!is_string($bytes) || $bytes === '' || strlen($bytes) > $limit) {
            throw new \RuntimeException('A private package backup artifact is missing or exceeds its size limit.');
        }
        return $bytes;
    }

    private function install(string $path, string $bytes): void
    {
        $directory = dirname($path);
        $this->ensurePrivateDirectory($directory);
        if (is_link($path)) {
            throw new \RuntimeException('The package artifact destination is unsafe.');
        }
        if (is_file($path)) {
            if (!hash_equals($bytes, self::readArtifact($path, strlen($bytes)))) {
                throw new \RuntimeException('A conflicting local package artifact requires review.');
            }
            return;
        }
        $stage = $directory . '/.package-' . bin2hex(random_bytes(16));
        $handle = @fopen($stage, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The recovered package artifact could not be staged privately.');
        }
        try {
            if (!chmod($stage, 0600) || fwrite($handle, $bytes) !== strlen($bytes)
                || !fflush($handle) || !function_exists('fsync') || !fsync($handle) || !@link($stage, $path)) {
                throw new \RuntimeException('The package artifact could not be recovered without overwriting existing data.');
            }
        } finally {
            fclose($handle);
            @unlink($stage);
        }
    }

    private function ensurePrivateDirectory(string $directory): void
    {
        if (!is_dir($directory)) {
            $this->ensurePrivateDirectory(dirname($directory));
            if (is_link($directory) || (!@mkdir($directory, 0700) && !is_dir($directory))) {
                throw new \RuntimeException('A private package artifact directory could not be created.');
            }
        }
        self::assertPrivateDirectory($directory);
    }

    private static function assertPrivateDirectory(string $directory): void
    {
        PrivateStoragePath::assertOutsideServedRoot($directory);
        $real = realpath($directory);
        if (!is_string($real) || str_replace('\\', '/', $real) !== $directory) {
            throw new \RuntimeException('A package artifact directory is unsafe.');
        }
    }

    private static function context(string $id): string
    {
        return 'package-archive/' . $id . '/state';
    }
}
