<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream encrypted frames through seekable handles, reject short writes, and release each descriptor before the next checkpoint.

/** One encrypted archive containing the receipts and large trusted copies for one review. */
final class ShadowSessionArchive
{
    private const BLOCK = 262144;
    private $point;
    private $handle;

    public function __construct(string $point, array $checkpoint)
    {
        $this->point = $point;
        $offset = (int) ($checkpoint['size'] ?? 0);
        $path = ScopedFileStream::capturePath($point);
        $this->handle = ScopedFileStream::openPrivateStream($path, $offset === 0 ? 'c+b' : 'r+b', $offset);
        if (!ftruncate($this->handle, $offset)
            || ($checkpoint !== [] && hash_file('sha256', $path) !== $checkpoint['sha256'])) {
            throw new \RuntimeException('Could not open the private session archive.');
        }
    }

    public function append(string $bytes): array
    {
        $offset = ftell($this->handle);
        $sealed = CryptoBox::protect('b:' . $bytes, wp_salt('auth'), 'shadow-session:' . $this->point . ':' . $offset);
        if ($sealed === '' || fwrite($this->handle, $sealed) !== strlen($sealed)) {
            throw new \RuntimeException('Could not encrypt the shadow session backup.');
        }
        return [$offset, strlen($sealed)];
    }

    public function captureFile(string $path, array $identity, string $digest): array
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Compare fstat on the opened original and hash its bytes through the same handle.
        $handle = fopen($path, 'rb');
        if (!$handle) {
            throw new \RuntimeException('The trusted copy could not be opened.');
        }
        $frames = [];
        $hash = hash_init('sha256');
        try {
            if (ScopedLocalFile::identity(fstat($handle)) !== $identity) {
                throw new \RuntimeException('The trusted copy changed during capture.');
            }
            while (!feof($handle)) {
                $bytes = stream_get_contents($handle, self::BLOCK);
                if ($bytes === false || ($bytes === '' && !feof($handle))) {
                    throw new \RuntimeException('Could not read the trusted copy.');
                }
                if ($bytes !== '') {
                    hash_update($hash, $bytes);
                    $frames[] = $this->append($bytes);
                }
            }
            if (ScopedLocalFile::currentIdentity($path) !== $identity || !hash_equals($digest, hash_final($hash))) {
                throw new \RuntimeException('The trusted copy changed during capture.');
            }
        } finally {
            fclose($handle);
        }
        return ['point' => $this->point, 'frames' => $frames];
    }

    public function checkpoint(): array
    {
        if (!fflush($this->handle) || (function_exists('fsync') && !fsync($this->handle))) {
            throw new \RuntimeException('Could not flush the session backup.');
        }
        $size = ftell($this->handle);
        fclose($this->handle);
        return ['size' => $size, 'sha256' => hash_file('sha256', ScopedFileStream::capturePath($this->point))];
    }

    public static function verify(string $point, array $descriptor): void
    {
        $path = self::path($point);
        if (is_link($path) || !is_file($path) || filesize($path) !== $descriptor['size'] || hash_file('sha256', $path) !== $descriptor['sha256']) {
            throw new \RuntimeException('The session archive failed verification.');
        }
    }

    public static function attach(string $point, array $descriptor): void
    {
        $archive = self::path($point);
        $stage = ScopedFileStream::capturePath($point);
        if (is_link($archive) || (!is_file($archive) && (is_link($stage) || !link($stage, $archive)))) {
            throw new \RuntimeException('The session archive could not be verified before approval.');
        }
        self::verify($point, $descriptor);
        if (is_file($stage)) {
            wp_delete_file($stage);
        }
    }

    private static function path(string $point): string
    {
        if (!preg_match('/^restore-\d{8}-\d{6}-[a-f0-9]{32}$/D', $point)) {
            throw new \RuntimeException('Invalid session restore point.');
        }
        return RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $point . '/' . ScopedFileStream::FILE;
    }

    public static function readFrame(string $point, array $frame): string
    {
        [$offset, $size] = $frame;
        $path = self::path($point);
        if (!is_int($size) || $size <= 0 || !is_int($offset) || $offset < 0) {
            throw new \RuntimeException('Invalid session archive frame.');
        }
        $handle = ScopedFileStream::openPrivateStream($path, 'rb', $offset);
        try {
            $sealed = stream_get_contents($handle, $size);
            $plain = is_string($sealed) && strlen($sealed) === $size && CryptoBox::isV3($sealed)
                ? CryptoBox::reveal($sealed, wp_salt('auth'), 'shadow-session:' . $point . ':' . $offset) : '';
            if (substr($plain, 0, 2) !== 'b:') {
                throw new \RuntimeException('The session archive failed authentication.');
            }
            return substr($plain, 2);
        } finally {
            fclose($handle);
        }
    }

    public static function publish(bool $undo, string $relative, string $target, ?array $current, array $wanted, array $liveIdentity): void
    {
        ScopedLocalFile::assertParent($target, $wanted['parent']);
        $identity = $current['identity'] ?? null;
        if (ScopedLocalFile::currentIdentity($target) !== $identity) {
            throw new \RuntimeException('The trusted file changed before publication.');
        }
        if ($wanted['state'] === null) {
            require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
            require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
            $filesystem = new \WP_Filesystem_Direct(null);
            if ($identity === null || !$filesystem->delete($target, false, 'f')) {
                throw new \RuntimeException('The session-created shadow could not be removed.');
            }
            return;
        }
        $stage = tempnam(ScopedLocalFile::stagingDirectory(), 'shadow-');
        if ($stage === false || dirname($stage) !== ScopedLocalFile::stagingDirectory()) {
            throw new \RuntimeException('Private shadow staging is unavailable.');
        }
        try {
            if ($undo) {
                $file = $wanted['backup'];
                $out = ScopedFileStream::openPrivateStream($stage, 'r+b', 0);
                try {
                    foreach ($file['frames'] as $frame) {
                        $bytes = self::readFrame($file['point'], $frame);
                        if (fwrite($out, $bytes) !== strlen($bytes)) {
                            throw new \RuntimeException('Could not restore a trusted file block.');
                        }
                    }
                } finally {
                    fclose($out);
                }
            } else {
                $source = ScopedLocalFile::target($relative);
                if (ScopedLocalFile::currentIdentity($source) !== $liveIdentity || !copy($source, $stage)
                    || ScopedLocalFile::currentIdentity($source) !== $liveIdentity) {
                    throw new \RuntimeException('The reviewed file changed while preparing its shadow.');
                }
            }
            ScopedFileStream::publishUnbackedSource($stage, $target, $wanted['parent'], $identity, $wanted['state']);
        } finally {
            wp_delete_file($stage);
        }
    }

    public static function plan(array $before, int $i): array
    {
        $ref = $before['items'][$i];
        $data = unserialize(self::readFrame($before['point'], $ref['frame']), ['allowed_classes' => false]);
        if (!is_array($data) || ($data['before']['relative'] ?? '') !== $ref['relative']
            || ($data['after']['relative'] ?? '') !== $ref['relative']) {
            throw new \RuntimeException('The archived file trust receipt is invalid.');
        }
        return $data;
    }
}

