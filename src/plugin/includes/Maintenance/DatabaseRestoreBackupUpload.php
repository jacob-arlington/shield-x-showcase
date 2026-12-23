<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\CryptoBox;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Only read bounded chunks of a private authenticated database archive.

/** One resumable transfer of the encrypted tables captured before a database restore. */
final class DatabaseRestoreBackupUpload
{
    /** PHP hashes a file of this size within seconds. Larger files use the slower digests that can resume. */
    private const NATIVE_DIGEST_BYTES = 536870912;

    public static function prepare(string $path): array
    {
        PrivateStoragePath::assertOutsideServedRoot(dirname($path));
        return [
            'identity' => self::identity($path),
            'digest_offset' => 0,
            'sha_context' => PortableDigest::create('sha256'),
            'md5_context' => PortableDigest::create('md5'),
        ];
    }

    public static function step(GoogleDriveClient $drive, string $folder, string $path, array $state): array
    {
        self::assertIdentity($path, $state);
        $size = $state['identity']['size'];
        switch ($state['phase']) {
            case 'digest':
                return self::digest($path, $state, $size);
            case 'session':
                if ($folder === '') {
                    return self::retry($state);
                }
                $response = $drive->startUploadSession($size, basename($path), $folder, 'application/zip');
                if (empty($response['ok'])) {
                    return self::retry($state);
                }
                $session = CryptoBox::protect($response['session_url'], (string) wp_salt('auth'), 'database-restore-upload/' . basename($path));
                if ($session === '') {
                    throw new \RuntimeException('Could not protect the database backup upload session.');
                }
                return ['phase' => 'probe', 'session' => $session];
            case 'probe':
            case 'upload':
                $session = CryptoBox::reveal($state['session'], (string) wp_salt('auth'), 'database-restore-upload/' . basename($path));
                if ($session === '') {
                    throw new \RuntimeException('Could not read the database backup upload session.');
                }
                $response = $state['phase'] === 'probe' ? $drive->probeUploadSession($session, $size)
                    : $drive->uploadSessionChunk($path, $session, $size, (int) $state['bytes_completed']);
                if (($response['status'] ?? '') === 'expired') {
                    return self::retry($state) + ['phase' => 'session', 'session' => '', 'bytes_completed' => 0];
                }
                if (empty($response['ok'])) {
                    return self::retry($state) + ['phase' => 'probe'];
                }
                if ($response['status'] === 'completed') {
                    return ['phase' => 'verify_remote', 'remote_id' => $response['id'], 'session' => '',
                        'bytes_completed' => $size, 'retry_count' => 0];
                }
                return ['phase' => $state['phase'] === 'probe' ? 'upload' : 'probe',
                    'bytes_completed' => $response['offset'],
                    'retry_count' => $response['offset'] > $state['bytes_completed'] ? 0 : $state['retry_count']];
            case 'verify_remote':
                $available = $drive->fileAvailable($state['remote_id']);
                if (empty($available['ok'])) {
                    return self::retry($state);
                }
                if ($available['name'] !== basename($path) || $available['size'] !== $size
                    || !hash_equals($state['sha256'], strtolower($available['sha256Checksum']))
                    || !hash_equals($state['md5'], strtolower($available['md5Checksum']))) {
                    throw new \RuntimeException('The uploaded Google Drive database backup did not match the local archive.');
                }
                return ['phase' => 'verified', 'retry_count' => 0];
            default:
                throw new \RuntimeException('The database backup upload checkpoint is invalid.');
        }
    }

    public static function assertIdentity(string $path, array $state): void
    {
        if ($state['identity'] !== self::identity($path)) {
            throw new \RuntimeException('The local database backup changed during its upload.');
        }
    }

    private static function identity(string $path): array
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (!is_array($stat) || ($stat['mode'] & 0170000) !== 0100000 || $stat['size'] < 1 || !is_readable($path)) {
            throw new \RuntimeException('The private database restore backup is unavailable.');
        }
        return array_intersect_key($stat, ['dev' => true, 'ino' => true, 'size' => true, 'mtime' => true, 'ctime' => true]);
    }

    private static function digest(string $path, array $state, int $size): array
    {
        if ((int) $state['digest_offset'] === 0 && $size <= self::NATIVE_DIGEST_BYTES) {
            // Visitors see the maintenance page during this step, so do not spend minutes on it.
            $sha256 = hash_file('sha256', $path);
            $md5 = hash_file('md5', $path);
            if (!is_string($sha256) || !is_string($md5)) {
                throw new \RuntimeException('The private database backup could not be read.');
            }
            self::assertIdentity($path, $state);
            return ['phase' => 'session', 'digest_offset' => $size, 'sha_context' => [], 'md5_context' => [],
                'sha256' => $sha256, 'md5' => $md5];
        }
        $file = fopen($path, 'rb');
        if (!is_resource($file)) {
            throw new \RuntimeException('The private database backup could not be read.');
        }
        $sha = $state['sha_context'];
        $md5 = $state['md5_context'];
        $offset = (int) $state['digest_offset'];
        $limit = min($size, $offset + 5242880);
        $deadline = microtime(true) + 2;
        try {
            if (fseek($file, $offset) !== 0) {
                throw new \RuntimeException('The database backup digest could not be resumed.');
            }
            do {
                $length = min(262144, $limit - $offset);
                $bytes = fread($file, $length);
                if (!is_string($bytes) || strlen($bytes) !== $length) {
                    throw new \RuntimeException('The private database backup returned an incomplete segment.');
                }
                $sha = PortableDigest::update($sha, $bytes);
                $md5 = PortableDigest::update($md5, $bytes);
                $offset += $length;
            } while ($offset < $limit && microtime(true) < $deadline);
        } finally {
            fclose($file);
        }
        if ($offset < $size) {
            return ['digest_offset' => $offset, 'sha_context' => $sha, 'md5_context' => $md5];
        }
        return ['phase' => 'session', 'digest_offset' => $offset, 'sha_context' => [], 'md5_context' => [],
            'sha256' => PortableDigest::finish($sha), 'md5' => PortableDigest::finish($md5)];
    }

    private static function retry(array $state): array
    {
        $attempts = (int) $state['retry_count'] + 1;
        if ($attempts >= 4) {
            throw new \RuntimeException('The required Google Drive database backup could not be verified.');
        }
        return ['retry_count' => $attempts];
    }
}
