<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Scanner\ScannerRemediation;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the local locks held through a reviewed file change and its undo.

/** Restore only the content changed by a reviewed file edit. */
final class ReviewedFileBackup
{
    public const COMPONENT = 'file.reviewed_edit';

    public static function save(string $relative, string $expectedHash, string $bytes, int $userId): array
    {
        if (!PluginFileVerifier::fromWordPress()->isPluginPath($relative)) {
            throw new \RuntimeException('The file is outside the reviewed plugin edit scope.');
        }
        return self::saveFile($relative, $expectedHash, $bytes, $userId);
    }

    /** The caller has authenticated a complete replacement for a current scanner finding. */
    public static function saveScannerReplacement(string $relative, string $expectedHash, string $bytes, int $userId): array
    {
        if ($relative === '' || strpos($relative, 'db:') === 0 || ScannerRemediation::isProtectedQuarantinePath($relative)) {
            throw new \RuntimeException('The selected file is outside the scanner replacement scope.');
        }
        return self::saveFile($relative, $expectedHash, $bytes, $userId);
    }

    private static function saveFile(string $relative, string $expectedHash, string $bytes, int $userId): array
    {
        $editError = ScannerRemediation::fileEditError($relative, $userId);
        if ($editError !== '') {
            throw new \RuntimeException(esc_html($editError));
        }
        $target = ScopedLocalFile::target($relative);
        $enabled = RestorePointSettings::fromWordPress()->enabled();
        $identity = ScopedLocalFile::currentIdentity($target);
        if ($identity === null) {
            throw new \RuntimeException('The installed file changed after it was compared.');
        }
        $nextHash = hash('sha256', $bytes);
        $largeReplacement = strlen($bytes) > ScopedLocalFile::MAX_INLINE_BYTES;
        if ($identity['size'] > ScopedLocalFile::MAX_INLINE_BYTES || $largeReplacement) {
            if (preg_match('/^[a-f0-9]{64}$/D', $expectedHash) !== 1) {
                throw new \RuntimeException('The reviewed file hash is invalid.');
            }
            $parent = ScopedLocalFile::parentIdentity($target);
            $file = ScopedLocalFile::fileState($identity, $expectedHash);
            $storage = ScopedLocalFile::stagingDirectory();
            $metadata = array_intersect_key($file, ['uid' => true, 'gid' => true, 'mode' => true]);
            $replacement = ['sha256' => $nextHash, 'size' => strlen($bytes)] + $metadata + ['mtime' => time()];
            if ($nextHash === $expectedHash) {
                if (ScopedLocalFile::hashOnIdentity($target, $identity) !== $expectedHash) {
                    throw new \RuntimeException('The installed file changed after it was compared.');
                }
                return ['changed' => false];
            }
            ScopedLocalFile::checkPublication($storage, $target, $file);
            if (!$enabled) {
                $lock = ScopedLocalFile::lock($storage, $relative);
                try {
                    if (ScopedLocalFile::hashOnIdentity($target, $identity) !== $expectedHash) {
                        throw new \RuntimeException('The installed file changed after it was compared.');
                    }
                    if ($largeReplacement) {
                        ScopedFileStream::publishUnbackedBytes($bytes, $target, $parent, $identity, $replacement);
                    } else {
                        ScopedLocalFile::publishAt($storage, $target, $parent, null, $bytes, $metadata, $identity);
                    }
                    return ['changed' => true, 'restore_id' => '', 'automatic_backup_disabled' => true];
                } finally {
                    fclose($lock);
                }
            }
            $before = ['relative' => $relative, 'parent' => $parent, 'sha256' => $expectedHash, 'file' => $file, 'identity' => $identity];
            $after = ['relative' => $relative, 'parent' => $parent, 'sha256' => $nextHash] + ($largeReplacement
                ? ['file' => $replacement] : ['bytes' => base64_encode($bytes)]);
            return ['backup_job_id' => RemoteSettingsSave::queueFileStream(RestorePointManager::REVIEWED_FILE_EDIT,
                $before, $after, $userId, BackupStorageSettings::fromWordPress()->usesGoogle(), '',
                $largeReplacement ? ['contents' => $bytes] : [])];
        }
        $prior = ScopedLocalFile::read($target);
        if ($prior === null || !hash_equals($expectedHash, $prior['state']['sha256'])) {
            throw new \RuntimeException('The installed file changed after it was compared.');
        }
        if ($nextHash === $expectedHash) {
            return ['changed' => false];
        }
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $relative);
        try {
            $parent = ScopedLocalFile::parentIdentity($target);
            ScopedLocalFile::checkPublication($storage, $target, $prior['state']);
            if (ScopedLocalFile::target($relative) !== $target || ScopedLocalFile::read($target) !== $prior) {
                throw new \RuntimeException('The compared file changed before its backup.');
            }
            $before = ['relative' => $relative, 'parent' => $parent, 'sha256' => $expectedHash,
                'bytes' => base64_encode($prior['bytes'])];
            $after = ['relative' => $relative, 'parent' => $parent, 'sha256' => $nextHash];
            $mode = RestorePointManager::REVIEWED_FILE_EDIT;
            if ($enabled && BackupStorageSettings::fromWordPress()->usesGoogle()) {
                // The job needs the exact approved replacement, stored in the encrypted receipt.
                return ['backup_job_id' => RemoteSettingsSave::queueFileChange($mode, $before, $after + ['bytes' => base64_encode($bytes)], $userId)];
            }
            $backup = $enabled
                ? ScopedChangeBackup::prepareSingleHostFile($mode, self::COMPONENT, $before, $after, $userId)
                : null;
            ScopedLocalFile::publish($storage, $relative, $parent, $prior, $bytes, self::ownershipAndMode($prior));
            if ($backup !== null) {
                SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $after);
                ScopedChangeBackup::seal($backup['id']);
            }
            return ['changed' => true, 'restore_id' => $backup['id'] ?? '', 'automatic_backup_disabled' => !$enabled];
        } finally {
            fclose($lock);
        }
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        // The queued job runs as its owner, whose role can have changed since the edit was approved.
        $editError = ScannerRemediation::fileEditError($before['relative']);
        if ($editError !== '') {
            throw new \RuntimeException(esc_html($editError));
        }
        $target = self::receiptTarget($before);
        if ($after['relative'] !== $before['relative'] || $after['parent'] !== $before['parent']) {
            throw new \RuntimeException('The reviewed edit no longer matches its backup.');
        }
        $bytes = '';
        if (isset($after['source_job'])) {
            if (($after['file']['sha256'] ?? '') !== $after['sha256']) {
                throw new \RuntimeException('The approved replacement does not match the signed file change.');
            }
        } else {
            $bytes = base64_decode($after['bytes'], true);
            if (!is_string($bytes) || strlen($bytes) > ScopedLocalFile::MAX_INLINE_BYTES
                || !hash_equals($after['sha256'], hash('sha256', $bytes))) {
                throw new \RuntimeException('The approved replacement failed integrity verification.');
            }
        }
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['relative']);
        try {
            $stream = isset($before['archive']);
            $guard = $stream ? $before['identity'] : null;
            $current = $stream ? null : ScopedLocalFile::read($target);
            if ($stream ? ScopedLocalFile::currentIdentity($target) !== $guard : ($current['state']['sha256'] ?? '') !== $before['sha256']) {
                throw new \RuntimeException('The reviewed file changed while its backup was pending.');
            }
            $state = $stream ? $before['file'] : $current['state'];
            $metadata = array_intersect_key($state, ['mode' => true, 'uid' => true, 'gid' => true]);
            ScopedLocalFile::checkPublication($storage, $target, $metadata);
            $checkpoint();
            if (isset($after['source_job'])) {
                ScopedFileStream::publishSource($after['source_job'], $after['source_identity'], $target, $before['parent'], $guard, $after['file']);
            } else {
                ScopedLocalFile::publishAt($storage, $target, $before['parent'], $current, $bytes, $metadata, $guard);
            }
        } finally {
            fclose($lock);
        }
    }

    public static function observe(array $before, ?array $after): array
    {
        $target = self::receiptTarget($before);
        $identity = ScopedLocalFile::currentIdentity($target);
        if (isset($before['archive']) && $identity === $before['identity']) {
            return $before;
        }
        $hash = ($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES ? ScopedLocalFile::hashOnIdentity($target, $identity)
            : (ScopedLocalFile::read($target)['state']['sha256'] ?? '');
        if ($hash !== '' && $hash === $before['sha256']) {
            return $before;
        }
        if ($hash !== '' && $after !== null && $hash === $after['sha256']) {
            return $after;
        }
        throw new \RuntimeException('The file differs from both recorded states of the reviewed edit.');
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false): void
    {
        if (isset($before['archive'])) {
            throw new \RuntimeException('This edited file requires a bounded restore job.');
        }
        $target = self::receiptTarget($before);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['relative']);
        try {
            $current = ScopedLocalFile::read($target);
            if ($retry && ($current['state']['sha256'] ?? '') === $before['sha256']) {
                return;
            }
            if ($current === null || $after['relative'] !== $before['relative'] || $after['parent'] !== $before['parent']
                || !hash_equals($after['sha256'], $current['state']['sha256'])) {
                throw new \RuntimeException('The file changed after the reviewed edit. The restore was stopped.');
            }
            $bytes = base64_decode($before['bytes'], true);
            if (!is_string($bytes) || !hash_equals($before['sha256'], hash('sha256', $bytes))) {
                throw new \RuntimeException('The original reviewed file failed integrity verification.');
            }
            if (!$preflight) {
                ScopedLocalFile::checkPublication($storage, $target, $current['state']);
                ScopedLocalFile::publish($storage, $before['relative'], $before['parent'], $current, $bytes, self::ownershipAndMode($current));
            }
        } finally {
            fclose($lock);
        }
    }

    public static function restoreStreamStep(string $id, array $before, array $after, array $archive, array $cursor): array
    {
        if ($after['relative'] !== $before['relative'] || $after['parent'] !== $before['parent']) {
            throw new \RuntimeException('The edited file differs from the signed restore target.');
        }
        return ScopedFileStream::restoreExisting($id, $before, $after['sha256'], $archive, $cursor);
    }

    private static function receiptTarget(array $receipt): string
    {
        $target = ScopedLocalFile::target($receipt['relative']);
        if (ScopedLocalFile::parentIdentity($target) !== $receipt['parent']) {
            throw new \RuntimeException('The compared file directory was replaced.');
        }
        return $target;
    }

    private static function ownershipAndMode(array $file): array
    {
        return array_intersect_key($file['state'], ['mode' => true, 'uid' => true, 'gid' => true]);
    }
}
