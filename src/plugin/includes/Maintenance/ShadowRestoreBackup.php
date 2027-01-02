<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handles that protect a single shadow restore and its receipt.

/** Restore one trusted shadow copy and protect the live file and affected index fields. */
final class ShadowRestoreBackup
{
    public const COMPONENT = 'file.shadow_restore';

    public static function apply(string $relative, int $userId, string $reviewedCurrent = '', string $reviewedTrusted = ''): array
    {
        $sharedError = BackupScope::sharedFilesError($userId);
        if ($sharedError !== '') {
            throw new \RuntimeException(esc_html($sharedError));
        }
        $target = ScopedLocalFile::target($relative);
        $parent = ScopedLocalFile::parentIdentity($target);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $relative);
        try {
            $result = FileShadowCopyManager::fromWordPress()->withRestoreEntry($relative, static function (?array $item, string $shadowPath, callable $store) use (
                $target, $parent, $storage, $relative, $userId, $reviewedCurrent, $reviewedTrusted
            ): array {
                $copyIdentity = ScopedLocalFile::currentIdentity($shadowPath);
                $copyLarge = ($copyIdentity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES;
                $trustedHash = $item['trusted_hash'] ?? '';
                $copy = $copyLarge ? ['state' => ScopedLocalFile::fileState($copyIdentity, $trustedHash)] : ScopedLocalFile::read($shadowPath);
                if ($item === null || $copy === null || preg_match('/^[a-f0-9]{64}$/D', $trustedHash) !== 1 || $copy['state']['sha256'] !== $trustedHash) {
                    throw new \RuntimeException('The selected shadow copy could not be verified against its trusted hash.');
                }
                $identity = ScopedLocalFile::currentIdentity($target);
                $large = ($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES;
                $currentHash = $large && $identity['size'] === $copy['state']['size'] ? ScopedLocalFile::hashOnIdentity($target, $identity) : '';
                $current = $large ? ['identity' => $identity, 'state' => ScopedLocalFile::fileState($identity, $currentHash)] : ScopedLocalFile::read($target);
                $fileChanged = ($current['state']['sha256'] ?? '') !== $copy['state']['sha256'];
                if ($copyLarge && !$fileChanged && ScopedLocalFile::hashOnIdentity($shadowPath, $copyIdentity) !== $trustedHash) {
                    throw new \RuntimeException('The trusted shadow failed file verification.');
                }
                $enabled = RestorePointSettings::fromWordPress()->enabled();
                if ($reviewedCurrent !== '' || $reviewedTrusted !== '') {
                    if (!$enabled || ($item['status'] ?? '') !== 'pending' || !hash_equals($reviewedTrusted, $trustedHash)
                        || !hash_equals($reviewedCurrent, $item['current_hash'] ?? '')
                        || !hash_equals($reviewedCurrent, $large ? ScopedLocalFile::hashOnIdentity($target, $identity) : ($current['state']['sha256'] ?? ''))) {
                        throw new \RuntimeException('The reviewed shadow change or backup policy changed.');
                    }
                }
                $remote = $enabled && BackupStorageSettings::fromWordPress()->usesGoogle();
                $stream = $enabled && $fileChanged && ($large || $copyLarge);
                $modified = $fileChanged ? time() : $current['state']['mtime'];
                $indexChanges = [
                    'status' => 'trusted',
                    'current_hash' => $copy['state']['sha256'],
                    'current_size' => $copy['state']['size'],
                    'current_modified_at' => gmdate('Y-m-d H:i:s', $modified),
                    'shadow_available' => true,
                    'shadow_path' => $shadowPath,
                ];
                if (!$fileChanged && self::fieldState($item, array_keys($indexChanges)) === self::fieldState($indexChanges, array_keys($indexChanges))) {
                    return ['changed' => false, 'restore_id' => ''];
                }
                $indexChanges['restored_at'] = gmdate('c');
                $indexChanges['restored_by'] = $userId;
                $previous = self::fieldState($item, array_keys($indexChanges));
                $intended = self::fieldState($indexChanges, array_keys($indexChanges));
                foreach ($intended as $field => $value) {
                    if ($previous[$field] === $value) {
                        unset($previous[$field], $intended[$field]);
                    }
                }
                $before = ['relative' => $relative, 'parent' => $parent, 'index' => $previous, 'file_changed' => $fileChanged];
                $after = ['relative' => $relative, 'parent' => $parent, 'index' => $intended, 'file_changed' => $fileChanged];
                if ($fileChanged) {
                    $owner = $current['state'] ?? stat($storage);
                    if (!is_array($owner)) {
                        throw new \RuntimeException('The restored file ownership could not be verified.');
                    }
                    $metadata = ['mode' => $current['state']['mode'] ?? 0644, 'uid' => $owner['uid'], 'gid' => $owner['gid'], 'mtime' => $modified];
                    ScopedLocalFile::checkPublication($storage, $target, $metadata);
                    $before['file'] = $current['state'] ?? null;
                    if (!$large && !$stream) {
                        $before['bytes'] = $current === null ? null : base64_encode($current['bytes']);
                    }
                    $after['file'] = array_intersect_key($copy['state'], ['sha256' => true, 'size' => true]) + $metadata;
                }
                if ($remote || $stream) {
                    if ($stream) {
                        $before['identity'] = $identity;
                    } else {
                        $before['file_guard'] = array_diff_key($current ?? [], ['bytes' => true]);
                    }
                    $before['trusted_sha256'] = $copy['state']['sha256'];
                    if ($copyLarge) {
                        $before['source_guard'] = self::sourceGuard($copyIdentity);
                    }
                    return ['before' => $before, 'after' => $after, 'stream' => $stream, 'remote' => $remote,
                        'source' => $stream && $copyLarge ? $shadowPath : ''];
                }
                $backup = $enabled
                    ? ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::SHADOW_RESTORE, self::COMPONENT, $before, $after, $userId)
                    : null;
                if ($fileChanged && $copyLarge) {
                    ScopedFileStream::publishUnbackedSource($shadowPath, $target, $parent, $identity, $after['file']);
                } elseif ($fileChanged) {
                    ScopedLocalFile::publishAt($storage, $target, $parent, $large ? null : $current, $copy['bytes'], $metadata, $large ? $identity : null);
                } elseif (ScopedLocalFile::currentIdentity(ScopedLocalFile::checkedTarget($relative, $parent)) !== $identity) {
                    throw new \RuntimeException('The file changed while preparing the shadow index update.');
                }
                if ($previous !== []) {
                    $store(array_replace($item, $indexChanges));
                }
                if ($backup !== null) {
                    SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $after);
                    ScopedChangeBackup::seal($backup['id']);
                }
                return ['changed' => true, 'restore_id' => $backup['id'] ?? '', 'automatic_backup_disabled' => !$enabled];
            });
            if (isset($result['before'])) {
                if ($result['stream']) {
                    return ['backup_job_id' => RemoteSettingsSave::queueFileStream(RestorePointManager::SHADOW_RESTORE,
                        $result['before'], $result['after'], $userId, $result['remote'], '', $result['source'] === '' ? [] : ['path' => $result['source']])];
                }
                if (BackupStorageManager::requiredNativeUpdateStorage() === null) {
                    throw new \RuntimeException('The required remote shadow restore backup is unavailable.');
                }
                return ['backup_job_id' => RemoteSettingsSave::queueFileChange(
                    RestorePointManager::SHADOW_RESTORE, $result['before'], $result['after'], $userId
                )];
            }
            return $result;
        } finally {
            fclose($lock);
        }
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        if ($before['relative'] !== $after['relative'] || $before['parent'] !== $after['parent'] || $before['file_changed'] !== $after['file_changed']) {
            throw new \RuntimeException('The prepared shadow restore does not match its backup.');
        }
        self::withReceipt($before, static function (array $item, callable $store, ?array $current, string $storage, string $shadow) use (
            $before, $after, $checkpoint
        ): array {
            $stream = isset($before['archive']);
            $guard = $stream ? $before['identity'] : null;
            $matches = $stream ? ($current['identity'] ?? null) === $guard : array_diff_key($current ?? [], ['bytes' => true]) === $before['file_guard'];
            if (!$matches || !self::matchesIndex($before, $item)
                || ($item['trusted_hash'] ?? '') !== $before['trusted_sha256']) {
                throw new \RuntimeException('The current file or targeted shadow index changed while backing up.');
            }
            $source = isset($before['source_guard']);
            $sourceId = ScopedLocalFile::currentIdentity($shadow, $source);
            $copy = $source && $sourceId !== null && self::sourceGuard($sourceId) === $before['source_guard']
                ? ['state' => ScopedLocalFile::fileState($sourceId, isset($after['source_job']) ? $before['trusted_sha256']
                    : ScopedLocalFile::hashOnIdentity($shadow, $sourceId, true))]
                : ($source ? null : ScopedLocalFile::read($shadow));
            if (($copy['state']['sha256'] ?? '') !== $before['trusted_sha256']
                || ($before['file_changed'] && ($after['file']['sha256'] !== $copy['state']['sha256'] || $after['file']['size'] !== $copy['state']['size']))) {
                throw new \RuntimeException('The approved shadow copy changed while backing up.');
            }
            if ($before['file_changed']) {
                $metadata = array_diff_key($after['file'], ['sha256' => true, 'size' => true]);
                ScopedLocalFile::checkPublication($storage, ScopedLocalFile::checkedTarget($before['relative'], $before['parent']), $metadata);
            }
            $checkpoint();
            if ($before['file_changed']) {
                $target = ScopedLocalFile::checkedTarget($before['relative'], $before['parent']);
                if (isset($after['source_job'])) {
                    ScopedFileStream::publishSource($after['source_job'], $after['source_identity'], $target, $before['parent'], $guard, $after['file']);
                } else {
                    ScopedLocalFile::publishAt($storage, $target, $before['parent'], $stream ? null : $current, $copy['bytes'], $metadata, $guard);
                }
            } elseif (ScopedLocalFile::currentIdentity(ScopedLocalFile::checkedTarget($before['relative'], $before['parent'])) !== ($current['identity'] ?? null)) {
                throw new \RuntimeException('The file changed before the planned shadow index update.');
            }
            if ($before['index'] !== []) {
                $store(self::applyFieldState($item, $after['index']));
            }
            return [];
        }, true);
    }

    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The shadow restore receipt has no intended state.');
        }
        return self::withReceipt($before, static function (array $item, callable $store, ?array $current) use ($before, $after): array {
            if (self::matchesFile($before, $current) && self::matchesIndex($before, $item)) {
                return $before;
            }
            if (self::matchesFile($after, $current)) {
                if (self::matchesIndex($after, $item)) {
                    return $after;
                }
                if ($before['file_changed'] && self::matchesIndex($before, $item)
                    && ($item['trusted_hash'] ?? '') === $after['file']['sha256']) {
                    $store(self::applyFieldState($item, $after['index']));
                    return $after;
                }
            }
            throw new \RuntimeException('The file or shadow index conflicts with the interrupted operation.');
        });
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false): void
    {
        if (isset($before['archive'])) {
            throw new \RuntimeException('This shadow restore requires a bounded restore job.');
        }
        self::withReceipt($before, static function (array $item, callable $store, ?array $current, string $storage) use (
            $before, $after, $preflight, $retry
        ): array {
            $fileRestored = $retry && self::matchesFile($before, $current);
            if ($fileRestored && self::matchesIndex($before, $item)) {
                return [];
            }
            $newFileChanged = $before['file_changed'] && $before['file'] === null && ($current['state'] ?? null) !== $after['file'];
            if ((!$fileRestored && (!self::matchesFile($after, $current) || $newFileChanged)) || !self::matchesIndex($after, $item)) {
                throw new \RuntimeException('The file or shadow index changed after the backup.');
            }
            if ($preflight) {
                return [];
            }
            if ($before['file_changed'] && !$fileRestored) {
                ScopedLocalFile::restorePrevious($storage, $before['relative'], $before['parent'], $current, $before['file'], $before['bytes']);
            }
            if ($before['index'] !== []) {
                $store(self::applyFieldState($item, $before['index']));
            }
            return [];
        });
    }

    public static function restoreStreamStep(string $id, array $before, array $after, array $archive, array $cursor): array
    {
        if ($before['relative'] !== $after['relative'] || $before['parent'] !== $after['parent']
            || empty($before['file_changed']) || empty($after['file_changed'])) {
            throw new \RuntimeException('The shadow restore target differs from its signed backup.');
        }
        $manager = FileShadowCopyManager::fromWordPress();
        if ($cursor === []) {
            $manager->withRestoreEntry($before['relative'], static function (?array $item) use ($after): array {
                if ($item === null || !self::matchesIndex($after, $item)) {
                    throw new \RuntimeException('The targeted shadow index fields changed after restore.');
                }
                return [];
            });
        }
        $coordinate = static function (?callable $publish) use ($manager, $before, $after): void {
            $manager->withRestoreEntry($before['relative'], static function (?array $item, string $shadow, callable $store) use ($before, $after, $publish): array {
                if ($item === null) {
                    throw new \RuntimeException('The recorded shadow index entry no longer exists.');
                }
                if ($publish === null && self::matchesIndex($before, $item)) {
                    return [];
                }
                if (!self::matchesIndex($after, $item)) {
                    throw new \RuntimeException('The targeted shadow index fields changed after restore.');
                }
                if ($publish !== null) {
                    $publish();
                }
                if ($before['index'] !== []) {
                    $store(self::applyFieldState($item, $before['index']));
                }
                return [];
            });
        };
        return ScopedFileStream::restoreExisting($id, $before, $after['file']['sha256'], $archive, $cursor, true, $coordinate, null,
            $before['file'] === null ? $after['file'] : null);
    }

    private static function withReceipt(array $before, callable $operation, bool $readCurrent = false): array
    {
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['relative']);
        try {
            return FileShadowCopyManager::fromWordPress()->withRestoreEntry($before['relative'], static function (?array $item, string $shadow, callable $store) use (
                $operation, $before, $storage, $readCurrent
            ): array {
                if ($item === null) {
                    throw new \RuntimeException('The selected shadow index entry no longer exists.');
                }
                $target = ScopedLocalFile::checkedTarget($before['relative'], $before['parent']);
                $identity = $before['file_changed'] || $readCurrent ? ScopedLocalFile::currentIdentity($target) : null;
                $guard = $before['file_guard'] ?? [];
                if ($identity === ($before['identity'] ?? null) && isset($before['archive'])) {
                    $current = $identity === null ? null : ['state' => $before['file'], 'identity' => $identity];
                } elseif (($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES) {
                    $current = ($guard['identity'] ?? null) === $identity ? $guard : ['identity' => $identity,
                        'state' => ScopedLocalFile::fileState($identity, ScopedLocalFile::hashOnIdentity($target, $identity))];
                } else {
                    $current = $identity === null ? null : ScopedLocalFile::read($target);
                }
                return $operation($item, $store, $current, $storage, $shadow);
            });
        } finally {
            fclose($lock);
        }
    }

    private static function sourceGuard(array $identity): array
    {
        return array_diff_key($identity, ['nlink' => true, 'ctime' => true]);
    }

    private static function fieldState(array $item, array $fields): array
    {
        $states = [];
        foreach ($fields as $field) {
            $states[$field] = array_key_exists($field, $item) ? ['value' => $item[$field]] : [];
        }
        return $states;
    }

    private static function applyFieldState(array $item, array $states): array
    {
        foreach ($states as $field => $state) {
            if ($state === []) {
                unset($item[$field]);
            } else {
                $item[$field] = $state['value'];
            }
        }
        return $item;
    }

    private static function matchesIndex(array $receipt, array $item): bool
    {
        return $receipt['index'] === self::fieldState($item, array_keys($receipt['index']));
    }

    private static function matchesFile(array $receipt, ?array $current): bool
    {
        return !$receipt['file_changed'] || ($receipt['file']['sha256'] ?? null) === ($current['state']['sha256'] ?? null);
    }
}
