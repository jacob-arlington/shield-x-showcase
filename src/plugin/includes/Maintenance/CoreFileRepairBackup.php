<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Scanner\ScopedScannerMetadata;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the local lock handle ends the protected file-repair transaction.

/** A verified core file repair and the scanner records it actually changes. */
final class CoreFileRepairBackup
{
    public const COMPONENT = 'file.core_repair';

    public static function save(string $relative, string $official, string $officialHash, int $userId, string $source = ''): array
    {
        $officialSize = $source === '' ? strlen($official) : filesize($source);
        if (!is_int($officialSize) || preg_match('/^[a-f0-9]{64}$/D', $officialHash) !== 1
            || ($source === '' && ($officialSize > ScopedLocalFile::MAX_INLINE_BYTES || !hash_equals($officialHash, hash('sha256', $official))))) {
            throw new \RuntimeException('The official replacement could not be verified.');
        }
        $target = ScopedLocalFile::target($relative);
        $parent = ScopedLocalFile::parentIdentity($target);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $relative);
        try {
            $identity = ScopedLocalFile::currentIdentity($target);
            $large = ($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES;
            $liveHash = $large && $identity['size'] === $officialSize ? ScopedLocalFile::hashOnIdentity($target, $identity) : '';
            $current = $large ? ['identity' => $identity, 'state' => ScopedLocalFile::fileState($identity, $liveHash)] : ScopedLocalFile::read($target);
            $fileChanged = ($current['state']['sha256'] ?? '') !== $officialHash;
            $modified = $fileChanged ? time() : $current['state']['mtime'];
            $backupEnabled = RestorePointSettings::fromWordPress()->enabled();
            $remote = $backupEnabled && BackupStorageSettings::fromWordPress()->usesGoogle();
            $stream = $backupEnabled && $fileChanged && ($large || $source !== '');
            $capture = ScopedScannerMetadata::transaction($relative, static function (ScopedScannerMetadata $rows) use (
                $relative, $target, $parent, $storage, $current, $fileChanged, $official, $officialHash, $modified, $userId,
                $backupEnabled, $remote, $large, $stream, $source, $officialSize
            ): array {
                $plan = $rows->plan($officialHash, $officialSize, $modified, $userId);
                if (!$fileChanged && $plan['before'] === $plan['after']) {
                    return ['changed' => false, 'restore' => null];
                }
                $before = ['relative' => $relative, 'parent' => $parent, 'rows' => $plan['before'], 'file_changed' => $fileChanged];
                $after = ['relative' => $relative, 'parent' => $parent, 'rows' => $plan['after'], 'file_changed' => $fileChanged];
                if ($fileChanged) {
                    $before['file'] = $current['state'] ?? null;
                    if (!$stream && !$large) {
                        $before['bytes'] = $current === null ? null : base64_encode($current['bytes']);
                    }
                    $ownership = $current === null ? stat($storage) : $current['state'];
                    if (!is_array($ownership)) {
                        throw new \RuntimeException('The ownership of the repaired file could not be verified.');
                    }
                    $metadata = ['mode' => $current['state']['mode'] ?? 0644, 'uid' => $ownership['uid'], 'gid' => $ownership['gid'], 'mtime' => $modified];
                    ScopedLocalFile::checkPublication($storage, $target, $metadata);
                    $after['file'] = ['sha256' => $officialHash, 'size' => $officialSize] + $metadata;
                }
                if ($remote || $stream) {
                    global $wp_version;
                    $before['release'] = (string) $wp_version;
                    if ($stream) {
                        $before['identity'] = $current['identity'] ?? null;
                    } else {
                        $before['file_guard'] = array_diff_key($current ?? [], ['bytes' => true]);
                    }
                    if ($fileChanged && $source === '') {
                        $after['bytes'] = base64_encode($official);
                    }
                    return ['changed' => true, 'before' => $before, 'after' => $after];
                }
                $backup = $backupEnabled
                    ? ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::CORE_FILE_REPAIR, self::COMPONENT, $before, $after, $userId)
                    : null;
                $guard = $large ? $current['identity'] : null;
                $same = $large ? ScopedLocalFile::currentIdentity($target) === $guard : ScopedLocalFile::read($target) === $current;
                if (ScopedLocalFile::checkedTarget($relative, $parent) !== $target || !$same) {
                    throw new \RuntimeException('The core file changed while preparing its repair.');
                }
                $rows->write($before['rows'], $after['rows']);
                if ($fileChanged && $source !== '') {
                    ScopedFileStream::publishUnbackedSource($source, $target, $parent, $current['identity'] ?? null, $after['file']);
                } elseif ($fileChanged) {
                    ScopedLocalFile::publishAt($storage, $target, $parent, $large ? null : $current, $official, $metadata, $guard);
                }
                return ['changed' => true, 'restore' => $backup, 'after' => $after];
            });
            if (isset($capture['before'])) {
                if ($stream) {
                    return ['backup_job_id' => RemoteSettingsSave::queueFileStream(RestorePointManager::CORE_FILE_REPAIR,
                        $capture['before'], $capture['after'], $userId, $remote, '', $source === '' ? [] : ['path' => $source])];
                }
                if (BackupStorageManager::requiredNativeUpdateStorage() === null) {
                    throw new \RuntimeException('The required remote core repair backup is unavailable.');
                }
                return ['backup_job_id' => RemoteSettingsSave::queueFileChange(
                    RestorePointManager::CORE_FILE_REPAIR, $capture['before'], $capture['after'], $userId
                )];
            }
            $backup = $capture['restore'];
            if ($backup !== null) {
                SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $capture['after']);
                ScopedChangeBackup::seal($backup['id']);
            }
            return ['changed' => $capture['changed'], 'file_changed' => $fileChanged, 'restore_id' => $backup['id'] ?? '',
                'automatic_backup_disabled' => $capture['changed'] && !$backupEnabled];
        } finally {
            fclose($lock);
        }
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        global $wp_version;
        if ($before['release'] !== (string) $wp_version || $before['relative'] !== $after['relative']
            || $before['parent'] !== $after['parent'] || $before['file_changed'] !== $after['file_changed']) {
            throw new \RuntimeException('The active WordPress release or repair target changed after review.');
        }
        $relative = $before['relative'];
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $relative);
        try {
            $target = ScopedLocalFile::checkedTarget($relative, $before['parent']);
            $stream = isset($before['archive']);
            $guard = $stream ? $before['identity'] : (($before['file_guard']['state']['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES ? $before['file_guard']['identity'] : null);
            $usesIdentity = $stream || $guard !== null;
            $current = $usesIdentity ? null : ScopedLocalFile::read($target);
            $matches = static function () use ($usesIdentity, $guard, $target, $current): bool {
                return $usesIdentity ? ScopedLocalFile::currentIdentity($target) === $guard : ScopedLocalFile::read($target) === $current;
            };
            if ($usesIdentity ? !$matches() : array_diff_key($current ?? [], ['bytes' => true]) !== $before['file_guard']) {
                throw new \RuntimeException('The selected core file changed while its backup was pending.');
            }
            $metadata = [];
            $bytes = '';
            if ($before['file_changed']) {
                if (!isset($after['source_job'])) {
                    $bytes = base64_decode($after['bytes'], true);
                    if (!is_string($bytes) || strlen($bytes) !== $after['file']['size'] || strlen($bytes) > ScopedLocalFile::MAX_INLINE_BYTES
                        || !hash_equals($after['file']['sha256'], hash('sha256', $bytes))) {
                        throw new \RuntimeException('The saved official replacement failed verification.');
                    }
                }
                $metadata = array_diff_key($after['file'], ['sha256' => true, 'size' => true]);
                ScopedLocalFile::checkPublication($storage, $target, $metadata);
            }
            ScopedScannerMetadata::transaction($relative, static function (ScopedScannerMetadata $rows) use ($before, $after, $current, $target, $storage, $bytes, $metadata, $checkpoint, $guard, $matches): void {
                if (!$rows->matches($before['rows']) || !$matches()) {
                    throw new \RuntimeException('The core file or affected scanner records changed while backing up.');
                }
                $checkpoint();
                $rows->write($before['rows'], $after['rows']);
                if (isset($after['source_job'])) {
                    ScopedFileStream::publishSource($after['source_job'], $after['source_identity'], $target, $before['parent'], $guard, $after['file']);
                } elseif ($before['file_changed']) {
                    ScopedLocalFile::publishAt($storage, $target, $before['parent'], $current, $bytes, $metadata, $guard);
                }
            });
        } finally {
            fclose($lock);
        }
    }

    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The core repair receipt has no intended state.');
        }
        $lock = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), $before['relative']);
        try {
            $target = ScopedLocalFile::checkedTarget($before['relative'], $before['parent']);
            return ScopedScannerMetadata::transaction($before['relative'], static function (ScopedScannerMetadata $rows) use ($before, $after, $target): array {
                if (isset($before['archive']) && ScopedLocalFile::currentIdentity($target) === $before['identity'] && $rows->matches($before['rows'])) {
                    return $before;
                }
                $identity = $before['file_changed'] ? ScopedLocalFile::currentIdentity($target) : null;
                $current = ($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES
                    ? ['state' => ScopedLocalFile::fileState($identity, ScopedLocalFile::hashOnIdentity($target, $identity))]
                    : ($before['file_changed'] ? ScopedLocalFile::read($target) : null);
                if (self::matchesFile($before, $current) && $rows->matches($before['rows'])) {
                    return $before;
                }
                if (self::matchesFile($after, $current)) {
                    if ($rows->matches($after['rows'])) {
                        return $after;
                    }
                    if ($before['file_changed'] && $rows->matches($before['rows'])) {
                        $rows->write($before['rows'], $after['rows']);
                        return $after;
                    }
                }
                throw new \RuntimeException('The core repair file or scanner records conflict with the backup.');
            });
        } finally {
            fclose($lock);
        }
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false): void
    {
        if (isset($before['archive'])) {
            throw new \RuntimeException('This core file requires a bounded restore job.');
        }
        global $wp_version;
        if ($before['file_changed'] && isset($before['release']) && $before['release'] !== (string) $wp_version) {
            throw new \RuntimeException('The active WordPress release changed after the repair.');
        }
        $target = ScopedLocalFile::checkedTarget($before['relative'], $before['parent']);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['relative']);
        try {
            ScopedScannerMetadata::transaction($before['relative'], static function (ScopedScannerMetadata $rows) use ($before, $after, $target, $storage, $preflight, $retry): void {
                $current = $before['file_changed'] ? ScopedLocalFile::read($target) : null;
                $fileWasRestored = $retry && self::matchesFile($before, $current);
                if ($fileWasRestored && $rows->matches($before['rows'])) {
                    return;
                }
                $newFileChanged = $before['file_changed'] && $before['file'] === null
                    && ($current['state'] ?? null) !== $after['file'];
                if ((!$fileWasRestored && (!self::matchesFile($after, $current) || $newFileChanged)) || !$rows->matches($after['rows'])) {
                    throw new \RuntimeException('The repaired file or scanner records changed after the backup.');
                }
                if ($preflight) {
                    return;
                }
                $rows->write($after['rows'], $before['rows']);
                if (!$before['file_changed'] || $fileWasRestored) {
                    return;
                }
                ScopedLocalFile::restorePrevious($storage, $before['relative'], $before['parent'], $current, $before['file'], $before['bytes']);
            });
        } finally {
            fclose($lock);
        }
    }

    public static function restoreStreamStep(string $id, array $before, array $after, array $archive, array $cursor): array
    {
        global $wp_version;
        if ($before['release'] !== (string) $wp_version || $before['relative'] !== $after['relative']
            || $before['parent'] !== $after['parent'] || empty($before['file_changed']) || empty($after['file_changed'])) {
            throw new \RuntimeException('The active WordPress release or core restore target changed.');
        }
        if ($cursor === []) {
            ScopedScannerMetadata::transaction($before['relative'], static function (ScopedScannerMetadata $rows) use ($after): void {
                if (!$rows->matches($after['rows'])) {
                    throw new \RuntimeException('The affected scanner records changed after core repair.');
                }
            });
        }
        $coordinate = static function (?callable $publish) use ($before, $after): void {
            ScopedScannerMetadata::transaction($before['relative'], static function (ScopedScannerMetadata $rows) use ($before, $after, $publish): void {
                if ($publish === null && $rows->matches($before['rows'])) {
                    return;
                }
                if (!$rows->matches($after['rows'])) {
                    throw new \RuntimeException('The affected scanner records changed after core repair.');
                }
                $rows->write($after['rows'], $before['rows']);
                if ($publish !== null) {
                    $publish();
                }
            });
        };
        return ScopedFileStream::restoreExisting($id, $before, $after['file']['sha256'], $archive, $cursor, true, $coordinate, null,
            $before['file'] === null ? $after['file'] : null);
    }

    private static function matchesFile(array $receipt, ?array $current): bool
    {
        if (!$receipt['file_changed']) {
            return true;
        }
        if ($receipt['file'] === null) {
            return $current === null;
        }
        return $current !== null && $receipt['file']['sha256'] === $current['state']['sha256'];
    }
}
