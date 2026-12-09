<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\CryptoBox;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Bounded encrypted backup frames require native stream handles and atomic local publication with verified file metadata.

/** Framed, site-bound preimages for files too large for a scope receipt. */
final class ScopedFileStream
{
    public const FILE = 'file-before.enc';
    private const CHUNK_BYTES = 262144;

    public static function supports(string $mode): bool
    {
        return in_array($mode, [RestorePointManager::SCANNER_QUARANTINE, RestorePointManager::REVIEWED_FILE_EDIT,
            RestorePointManager::CORE_FILE_REPAIR, RestorePointManager::SHADOW_RESTORE, RestorePointManager::SCANNER_TRUST], true);
    }

    public static function capturePath(string $id): string
    {
        return ScopedLocalFile::stagingDirectory() . '/' . self::stageName($id, 'capture');
    }

    public static function restorePath(string $id): string
    {
        return ScopedLocalFile::stagingDirectory() . '/' . self::stageName($id, 'restore');
    }

    public static function storeReplacement(string $id, string $encoded): void
    {
        $encrypted = CryptoBox::protect('b64:' . $encoded, (string) wp_salt('auth'), 'stream-replacement:' . $id);
        if ($encrypted === '') {
            throw new \RuntimeException('The approved file replacement could not be encrypted.');
        }
        self::append(self::replacementPath($id), 0, $encrypted);
    }

    public static function readReplacement(string $id): string
    {
        $handle = self::open(self::replacementPath($id), 'rb', 0);
        try {
            $limit = ScopedLocalFile::MAX_INLINE_BYTES * 2;
            $ciphertext = stream_get_contents($handle, $limit + 1);
            $value = is_string($ciphertext) && strlen($ciphertext) <= $limit
                ? CryptoBox::reveal($ciphertext, (string) wp_salt('auth'), 'stream-replacement:' . $id) : '';
            if (strpos($value, 'b64:') !== 0) {
                throw new \RuntimeException('The approved file replacement could not be authenticated.');
            }
            return substr($value, 4);
        } finally {
            fclose($handle);
        }
    }

    /** Retain exactly one verified official source when its extraction workspace is removed. */
    public static function pinSource(string $id, string $path): void
    {
        PrivateStoragePath::assertOutsideServedRoot(dirname($path));
        if (ScopedLocalFile::currentIdentity($path) === null || !@link($path, self::sourcePath($id, 'approved'))) {
            throw new \RuntimeException('The approved replacement source could not be retained for its backup job.');
        }
    }

    public static function storeSubmittedSource(string $id, string $contents): void
    {
        self::append(self::sourcePath($id, 'approved'), 0, $contents);
    }

    /** Assemble or verify one block of the approved replacement in a private stage. */
    public static function stageSource(string $id, array $file, array $cursor, ?array $liveSource = null): array
    {
        $stage = self::sourcePath($id, 'desired');
        if (($cursor['phase'] ?? '') === 'verify') {
            $cursor['verification'] = self::verifyPlaintext($stage, $file, $cursor['verification'] ?? [], false);
            return $cursor;
        }
        $source = $liveSource === null ? self::sourcePath($id, 'approved')
            : ScopedLocalFile::checkedTarget($liveSource['relative'], $liveSource['parent']);
        $identity = ScopedLocalFile::currentIdentity($source, $liveSource === null);
        if ($identity === null || $identity['size'] !== $file['size'] || ($liveSource !== null && $identity !== $liveSource['identity'])) {
            throw new \RuntimeException('The approved replacement source changed before its job could verify it.');
        }
        $digest = $cursor['digest'] ?? PortableDigest::create('sha256');
        $bytes = self::liveBlock($source, $identity, $digest['bytes'], $liveSource === null);
        self::append($stage, $digest['bytes'], $bytes);
        $digest = PortableDigest::update($digest, $bytes);
        if ($digest['bytes'] < $file['size']) {
            return ['digest' => $digest];
        }
        if (!hash_equals($file['sha256'], PortableDigest::finish($digest))) {
            throw new \RuntimeException('The approved replacement source failed verification.');
        }
        return ['phase' => 'verify'];
    }

    public static function publishSource(string $id, array $verified, string $target, array $parent, ?array $expected, array $file): void
    {
        $stage = self::sourcePath($id, 'desired');
        ScopedLocalFile::assertParent($target, $parent);
        if (ScopedLocalFile::currentIdentity($stage) !== $verified || $verified['size'] !== $file['size']
            || $verified['uid'] !== $file['uid'] || $verified['gid'] !== $file['gid']
            || !@chmod($stage, $file['mode']) || !@touch($stage, $file['mtime'])
            || ScopedLocalFile::currentIdentity($target) !== $expected
            || !($expected === null ? @link($stage, $target) : @rename($stage, $target))) {
            throw new \RuntimeException('The verified replacement could not be published safely.');
        }
        if ($expected === null && !@unlink($stage)) {
            throw new \RuntimeException('The verified replacement could not be finalized.');
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($target, true);
        }
        $current = ScopedLocalFile::currentIdentity($target);
        if (!self::sameInode($verified, $current) || ScopedLocalFile::fileState($current, $file['sha256']) !== $file) {
            throw new \RuntimeException('The published replacement differs from its verified metadata.');
        }
    }

    /** An administrator who disabled backup can still use an approved official file. */
    public static function publishUnbackedSource(string $source, string $target, array $parent, ?array $expected, array $file): void
    {
        PrivateStoragePath::assertOutsideServedRoot(dirname($source));
        self::publishUnbacked($target, $parent, $expected, $file, static function (string $stage) use ($source): void {
            if (!@copy($source, $stage) || !@chmod($stage, 0600)) {
                throw new \RuntimeException('The approved replacement could not be staged.');
            }
        });
    }

    public static function publishUnbackedBytes(string $bytes, string $target, array $parent, array $expected, array $file): void
    {
        self::publishUnbacked($target, $parent, $expected, $file, static function (string $stage) use ($bytes): void {
            self::append($stage, 0, $bytes);
        });
    }

    private static function publishUnbacked(string $target, array $parent, ?array $expected, array $file, callable $prepare): void
    {
        $id = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        $stage = self::sourcePath($id, 'desired');
        try {
            $prepare($stage);
            if (hash_file('sha256', $stage) !== $file['sha256']) {
                throw new \RuntimeException('The approved replacement source failed verification.');
            }
            $verified = ScopedLocalFile::currentIdentity($stage);
            if ($verified === null) {
                throw new \RuntimeException('The approved replacement could not be verified.');
            }
            self::publishSource($id, $verified, $target, $parent, $expected, $file);
        } finally {
            @unlink($stage);
        }
    }

    public static function clearCapture(string $id, bool $keepReplacement): void
    {
        try {
            @unlink(self::capturePath($id));
            if (!$keepReplacement) {
                @unlink(self::replacementPath($id));
                @unlink(self::sourcePath($id, 'approved'));
                @unlink(self::sourcePath($id, 'desired'));
            }
        } catch (\RuntimeException $unavailable) {
            // Private storage may be offline. The caller still reports the job's original failure.
        }
    }

    public static function clearRestoreStage(string $id): void
    {
        try {
            $path = self::restorePath($id);
            if (ScopedLocalFile::currentIdentity($path) !== null) {
                @unlink($path);
            }
        } catch (\RuntimeException $unavailable) {
            // A published file or an unavailable volume needs its normal recovery path.
        }
    }

    private static function replacementPath(string $id): string
    {
        return ScopedLocalFile::stagingDirectory() . '/' . self::stageName($id, 'replacement');
    }

    private static function sourcePath(string $id, string $part): string
    {
        return ScopedLocalFile::stagingDirectory() . '/' . self::stageName($id, 'source-' . $part);
    }

    public static function archiveIdentity(string $path, array $descriptor): array
    {
        $handle = self::open($path, 'rb', 0);
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || $stat['size'] !== ($descriptor['size'] ?? null)) {
                throw new \RuntimeException('The protected file archive has an unexpected size.');
            }
            return ScopedLocalFile::identity($stat);
        } finally {
            fclose($handle);
        }
    }

    private static function stageName(string $id, string $operation): string
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The streamed file backup identifier is invalid.');
        }
        return $operation . '-' . substr(hash('sha256', $id), 0, 32);
    }

    /** Append one encrypted block. Bytes after the saved cursor belong to an interrupted step. */
    public static function capture(string $id, string $target, ?array $identity, array $cursor): array
    {
        $cursor = self::cursor($cursor);
        $plain = self::originalBlock($target, $identity, $cursor['plain']['bytes']);
        $sealed = CryptoBox::protect('b:' . $plain, (string) wp_salt('auth'), self::context($id, $cursor['plain']['bytes']));
        if ($sealed === '') {
            throw new \RuntimeException('The file backup block could not be encrypted.');
        }
        $frame = pack('N', strlen($sealed)) . $sealed;
        self::append(self::capturePath($id), $cursor['archive']['bytes'], $frame);
        $cursor['archive'] = PortableDigest::update($cursor['archive'], $frame);
        $cursor['plain'] = PortableDigest::update($cursor['plain'], $plain);
        if ($cursor['plain']['bytes'] === ($identity['size'] ?? 0)) {
            return self::finish($cursor);
        }
        return $cursor;
    }

    public static function descriptor(array $cursor): array
    {
        if (empty($cursor['done'])) {
            throw new \RuntimeException('The encrypted file backup is incomplete.');
        }
        return $cursor['descriptor'];
    }

    public static function plaintextHash(array $cursor): string
    {
        if (empty($cursor['done'])) {
            throw new \RuntimeException('The encrypted file backup is incomplete.');
        }
        return $cursor['hash'];
    }

    /** Authenticate a block and compare it to the original live file or stage it for restore. */
    public static function read(
        string $id,
        string $archive,
        array $descriptor,
        ?array $file,
        array $cursor,
        string $target = '',
        ?array $identity = null
    ): array {
        $cursor = self::cursor($cursor);
        $archiveIdentity = self::archiveIdentity($archive, $descriptor);
        if (isset($cursor['identity']) && $cursor['identity'] !== $archiveIdentity) {
            throw new \RuntimeException('The encrypted file backup changed during verification.');
        }
        $cursor['identity'] = $archiveIdentity;
        $handle = self::open($archive, 'rb', $cursor['archive']['bytes']);
        try {
            $stat = fstat($handle);
            $header = fread($handle, 4);
            $length = is_string($header) && strlen($header) === 4 ? unpack('Nlength', $header)['length'] : 0;
            if (!is_array($stat) || ScopedLocalFile::identity($stat) !== $archiveIdentity || $length < 1 || $length > self::CHUNK_BYTES * 2) {
                throw new \RuntimeException('The encrypted file backup frame is invalid.');
            }
            $sealed = fread($handle, $length);
            if (!is_string($sealed) || strlen($sealed) !== $length) {
                throw new \RuntimeException('The encrypted file backup frame is incomplete.');
            }
        } finally {
            fclose($handle);
        }
        $offset = $cursor['plain']['bytes'];
        $opened = CryptoBox::reveal($sealed, (string) wp_salt('auth'), self::context($id, $offset));
        $size = $file['size'] ?? 0;
        $plain = substr($opened, 2);
        if (strpos($opened, 'b:') !== 0 || strlen($plain) !== min(self::CHUNK_BYTES, $size - $offset)) {
            throw new \RuntimeException('The encrypted file backup failed authentication.');
        }
        if ($target !== '') {
            if ($plain !== self::originalBlock($target, $identity, $offset)) {
                throw new \RuntimeException('The selected file changed while its backup was pending.');
            }
        } elseif ($file !== null) {
            self::append(self::restorePath($id), $offset, $plain);
        }
        $cursor['archive'] = PortableDigest::update($cursor['archive'], $header . $sealed);
        $cursor['plain'] = PortableDigest::update($cursor['plain'], $plain);
        if ($cursor['plain']['bytes'] === $size) {
            $cursor = self::finish($cursor);
            if (self::descriptor($cursor) !== $descriptor || !hash_equals($file['sha256'] ?? hash('sha256', ''), self::plaintextHash($cursor))) {
                throw new \RuntimeException('The encrypted file backup differs from its signed scope.');
            }
            $cursor['identity'] = $archiveIdentity;
        }
        return $cursor;
    }

    /** Verify staged plaintext from disk before it is eligible for publication. */
    public static function verifyStage(string $id, array $file, array $cursor): array
    {
        return self::verifyPlaintext(self::restorePath($id), $file, $cursor, false);
    }

    public static function verifyPublished(string $path, array $file, array $cursor): array
    {
        return self::verifyPlaintext($path, $file, $cursor, true);
    }

    /** Restore a streamed preimage over the verified result of the original change. */
    public static function restoreExisting(
        string $id,
        array $before,
        string $expectedHash,
        array $archive,
        array $cursor,
        bool $restoreMtime = false,
        ?callable $coordinate = null,
        ?string $privateTarget = null,
        ?array $requiredCurrent = null
    ): array {
        if (($before['archive'] ?? null) !== $archive) {
            throw new \RuntimeException('The encrypted file backup does not match the signed restore target.');
        }
        $target = $privateTarget ?? ScopedLocalFile::target($before['relative']);
        if ($privateTarget !== null) {
            PrivateStoragePath::assertOutsideServedRoot(dirname($target));
        }
        ScopedLocalFile::assertParent($target, $before['parent']);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['relative']);
        try {
            $phase = $cursor['phase'] ?? 'unpack';
            if ($cursor === []) {
                $guard = ScopedLocalFile::currentIdentity($target);
                if ($requiredCurrent !== null && ($guard === null || ScopedLocalFile::fileState($guard, $expectedHash) !== $requiredCurrent)) {
                    throw new \RuntimeException('The created file metadata changed after the original operation.');
                }
                if (($guard['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES) {
                    return ['phase' => 'verify_current', 'guard' => $guard];
                }
                $current = ScopedLocalFile::read($target);
                if ($current === null || $current['state']['sha256'] !== $expectedHash) {
                    throw new \RuntimeException('The file changed after the protected change.');
                }
                $cursor = ['phase' => 'unpack', 'guard' => $current['identity']];
            }
            $current = ScopedLocalFile::currentIdentity($target);
            if ($phase === 'remove' && ($current === null || $current === $cursor['guard'])) {
                $remove = $current === null ? null : static function () use ($before, $target, $current): void {
                    ScopedLocalFile::assertParent($target, $before['parent']);
                    if (ScopedLocalFile::currentIdentity($target) !== $current || !@unlink($target)) {
                        throw new \RuntimeException('The file created by the original change could not be removed safely.');
                    }
                    if (function_exists('opcache_invalidate')) {
                        @opcache_invalidate($target, true);
                    }
                };
                if ($coordinate !== null) {
                    $coordinate($remove);
                } elseif ($remove !== null) {
                    $remove();
                }
                return ['phase' => 'completed'];
            }
            if (in_array($phase, ['publish', 'reconcile'], true) && self::sameInode($cursor['stage'], $current)) {
                $file = $before['file'];
                if ($privateTarget === null) {
                    $file['mode'] = $cursor['guard']['mode'] & 0777;
                }
                $file['mtime'] = $restoreMtime ? $before['file']['mtime'] : $cursor['stage']['mtime'];
                $progress = self::verifyPublished($target, $file, $cursor['progress'] ?? []);
                if (empty($progress['done'])) {
                    return array_replace($cursor, ['phase' => 'reconcile', 'progress' => $progress]);
                }
                if ($coordinate !== null) {
                    $coordinate(null);
                }
                return ['phase' => 'completed'];
            }
            if ($current !== $cursor['guard']) {
                throw new \RuntimeException('The file changed while preparing the protected change restore.');
            }
            $stage = self::restorePath($id);
            if ($phase === 'verify_current') {
                $file = ScopedLocalFile::fileState($cursor['guard'], $expectedHash);
                $progress = self::verifyPublished($target, $file, $cursor['progress'] ?? []);
                return array_replace($cursor, empty($progress['done']) ? ['progress' => $progress] : ['phase' => 'unpack', 'progress' => []]);
            }
            if ($phase === 'unpack') {
                $path = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $id . '/' . self::FILE;
                $progress = self::read($id, $path, $archive, $before['file'], $cursor['progress'] ?? []);
                return array_replace($cursor, empty($progress['done']) ? ['progress' => $progress]
                    : ['phase' => $before['file'] === null ? 'remove' : 'verify', 'progress' => []]);
            }
            if ($phase === 'verify') {
                $progress = self::verifyStage($id, $before['file'], $cursor['progress'] ?? []);
                return array_replace($cursor, empty($progress['done']) ? ['progress' => $progress]
                    : ['phase' => 'publish', 'progress' => [], 'stage' => $progress['identity']]);
            }
            if ($phase !== 'publish') {
                throw new \RuntimeException('The protected change restore checkpoint is invalid.');
            }
            $staged = ScopedLocalFile::currentIdentity($stage);
            if ($staged !== $cursor['stage']) {
                if (self::sameInode($cursor['stage'], $staged)) {
                    return array_replace($cursor, ['phase' => 'verify', 'progress' => []]);
                }
                throw new \RuntimeException('The verified file restore stage was replaced.');
            }
            $publish = static function () use ($before, $cursor, $expectedHash, $restoreMtime, $stage, $staged, $target, $privateTarget): void {
                $guard = $cursor['guard'];
                $current = $guard['size'] > ScopedLocalFile::MAX_INLINE_BYTES
                    ? ['identity' => ScopedLocalFile::currentIdentity($target), 'state' => ScopedLocalFile::fileState($guard, $expectedHash)]
                    : ScopedLocalFile::read($target);
                $mode = $privateTarget === null ? ($current['state']['mode'] ?? 0) : $before['file']['mode'];
                ScopedLocalFile::assertParent($target, $before['parent']);
                if (($current['identity'] ?? null) !== $cursor['guard'] || ($current['state']['sha256'] ?? '') !== $expectedHash
                    || $staged['uid'] !== $current['state']['uid'] || $staged['gid'] !== $current['state']['gid']
                    || !@chmod($stage, $mode)
                    || ($restoreMtime && !@touch($stage, $before['file']['mtime']))
                    || ScopedLocalFile::currentIdentity($target) !== $cursor['guard'] || !@rename($stage, $target)) {
                    throw new \RuntimeException('The backed-up file could not be restored with its current ownership and permissions.');
                }
                if (function_exists('opcache_invalidate')) {
                    @opcache_invalidate($target, true);
                }
            };
            if ($coordinate === null) {
                $publish();
            } else {
                $coordinate($publish);
            }
            return array_replace($cursor, ['phase' => 'reconcile', 'progress' => []]);
        } finally {
            fclose($lock);
        }
    }

    private static function sameInode(array $expected, ?array $current): bool
    {
        return ($current['dev'] ?? null) === $expected['dev'] && ($current['ino'] ?? null) === $expected['ino'];
    }

    private static function verifyPlaintext(string $path, array $file, array $cursor, bool $published): array
    {
        if ($cursor === []) {
            $identity = ScopedLocalFile::currentIdentity($path);
            $metadata = $published ? $file : array_intersect_key($file, ['size' => true, 'uid' => true, 'gid' => true]);
            if ($identity === null || array_intersect_key(ScopedLocalFile::fileState($identity, $file['sha256']), $metadata) !== $metadata) {
                throw new \RuntimeException('The restored file differs from its signed metadata.');
            }
            $cursor = ['identity' => $identity, 'digest' => PortableDigest::create('sha256')];
        }
        $plain = self::originalBlock($path, $cursor['identity'], $cursor['digest']['bytes']);
        $cursor['digest'] = PortableDigest::update($cursor['digest'], $plain);
        if ($cursor['digest']['bytes'] === $file['size']) {
            if (!hash_equals($file['sha256'], PortableDigest::finish($cursor['digest']))) {
                throw new \RuntimeException('The restored file has conflicting content.');
            }
            unset($cursor['digest']);
            $cursor['done'] = true;
        }
        return $cursor;
    }

    private static function originalBlock(string $target, ?array $identity, int $offset): string
    {
        if (($identity['size'] ?? 0) > 0) {
            return self::liveBlock($target, $identity, $offset);
        }
        if ($offset !== 0 || ScopedLocalFile::currentIdentity($target) !== $identity) {
            throw new \RuntimeException('The selected empty or absent file changed before verification.');
        }
        return '';
    }

    private static function liveBlock(string $target, array $identity, int $offset, bool $allowLinkedSource = false): string
    {
        $length = min(self::CHUNK_BYTES, $identity['size'] - $offset);
        if ($length < 1 || ScopedLocalFile::currentIdentity($target, $allowLinkedSource) !== $identity) {
            throw new \RuntimeException('The selected file changed during bounded verification.');
        }
        $handle = is_link($target) ? false : @fopen($target, 'rb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The selected file could not be opened for bounded verification.');
        }
        try {
            $stat = fstat($handle);
            $plain = is_array($stat) && ScopedLocalFile::identity($stat) === $identity && fseek($handle, $offset) === 0 ? fread($handle, $length) : false;
            if (!is_string($plain) || strlen($plain) !== $length || ScopedLocalFile::currentIdentity($target, $allowLinkedSource) !== $identity) {
                throw new \RuntimeException('The selected file changed while reading a backup block.');
            }
            return $plain;
        } finally {
            fclose($handle);
        }
    }

    private static function cursor(array $cursor): array
    {
        return $cursor === [] ? ['archive' => PortableDigest::create('sha256'), 'plain' => PortableDigest::create('sha256')] : $cursor;
    }

    private static function finish(array $cursor): array
    {
        return [
            'done' => true,
            'hash' => PortableDigest::finish($cursor['plain']),
            'descriptor' => ['size' => $cursor['archive']['bytes'], 'sha256' => PortableDigest::finish($cursor['archive'])],
        ];
    }

    private static function append(string $path, int $offset, string $bytes): void
    {
        $handle = self::open($path, 'c+b', $offset);
        try {
            if (!@chmod($path, 0600) || !ftruncate($handle, $offset) || fwrite($handle, $bytes) !== strlen($bytes)
                || !fflush($handle) || (function_exists('fsync') && !fsync($handle))) {
                throw new \RuntimeException('The private file backup block could not be saved.');
            }
        } finally {
            fclose($handle);
        }
    }

    /** @return resource */
    public static function openPrivateStream(string $path, string $mode, int $offset)
    {
        if (!in_array($mode, ['rb', 'r+b', 'c+b'], true) || $offset < 0) {
            throw new \InvalidArgumentException('Invalid private stream mode or offset.');
        }
        return self::open($path, $mode, $offset);
    }

    private static function open(string $path, string $mode, int $offset)
    {
        if ($mode === 'c+b' && !file_exists($path) && !is_link($path)) {
            $mask = umask(0077);
            try {
                $handle = @fopen($path, 'x+b');
            } finally {
                umask($mask);
            }
        } else {
            $handle = !is_link($path) ? @fopen($path, $mode) : false;
        }
        $opened = is_resource($handle) ? fstat($handle) : false;
        clearstatcache(true, $path);
        $current = @lstat($path);
        if (!is_array($opened) || !is_array($current) || ScopedLocalFile::identity($opened) !== ScopedLocalFile::identity($current)
            || ($current['mode'] & 0170000) !== 0100000 || ($current['mode'] & 0077) !== 0
            || $current['size'] < $offset || fseek($handle, $offset) !== 0) {
            if (is_resource($handle)) {
                fclose($handle);
            }
            throw new \RuntimeException('The private file backup stage is unavailable.');
        }
        return $handle;
    }

    private static function context(string $id, int $offset): string
    {
        return 'scoped-file-v1:' . $id . ':' . $offset;
    }
}
