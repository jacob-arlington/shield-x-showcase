<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Scanner\ScopedScannerMetadata;
use ShieldX\Scanner\ScannerRemediation;

defined('ABSPATH') || exit;

/** Protect the prior shadow, affected index fields and scanner rows for one trusted path. */
final class ScannerTrustBackup
{
    public const COMPONENT = 'file.scanner_trust';

    /** Share the locked index across the files in one approval or restore step. */
    private static $batchManager;

    public static function withSessionIndex(callable $operation)
    {
        $manager = FileShadowCopyManager::fromWordPress();
        $manager->beginIndexBatch();
        self::$batchManager = $manager;
        try {
            return $operation();
        } finally {
            self::$batchManager = null;
            $manager->commitIndexBatch();
        }
    }

    public static function apply(
        string $relative,
        int $userId,
        bool $isCore,
        string $expectedHash = '',
        string $reservedId = '',
        array $expectedLiveIdentity = [],
        ?ShadowSessionArchive $sessionArchive = null
    ): array
    {
        try {
            $target = ScopedLocalFile::target($relative);
        } catch (\RuntimeException $error) {
            if ($sessionArchive === null) {
                throw $error;
            }
            throw new ShadowReviewFileChanged('The selected file is missing or changed after review.');
        }
        $shadowed = !ScannerRemediation::isProtectedShadowPath($relative);
        return self::withPath($relative, $shadowed, true, static function (
            ?array $entry, string $shadowPath, ?callable $store, string $storage, FileShadowCopyManager $manager
        ) use ($relative, $target, $userId, $isCore, $shadowed, $expectedHash, $reservedId, $expectedLiveIdentity, $sessionArchive): array {
            if ($expectedHash !== '' && preg_match('/^[a-f0-9]{64}$/D', $expectedHash) !== 1) {
                throw new \RuntimeException('The selected file is missing or changed after review.');
            }
            try {
                $liveIdentity = ScopedLocalFile::currentIdentity($target);
                if ($liveIdentity === null || ($expectedLiveIdentity !== [] && $expectedLiveIdentity !== $liveIdentity)) {
                    throw new ShadowReviewFileChanged('The selected file is missing or changed after review.');
                }
                $liveLarge = $liveIdentity['size'] > ScopedLocalFile::MAX_INLINE_BYTES;
                $liveHash = $liveLarge ? ($expectedHash !== '' ? $expectedHash : ScopedLocalFile::hashOnIdentity($target, $liveIdentity)) : '';
                $live = $liveLarge ? ['identity' => $liveIdentity, 'state' => ScopedLocalFile::fileState($liveIdentity, $liveHash)] : ScopedLocalFile::read($target);
            } catch (\RuntimeException $error) {
                if ($sessionArchive === null || $error instanceof ShadowReviewFileChanged) {
                    throw $error;
                }
                throw new ShadowReviewFileChanged('The selected file is missing or changed after review.');
            }
            if (($live['identity'] ?? null) !== $liveIdentity || ($expectedHash !== '' && !hash_equals($expectedHash, $live['state']['sha256']))) {
                throw new ShadowReviewFileChanged('The selected file is missing or changed after review.');
            }
            $hash = $live['state']['sha256'];
            $size = $live['state']['size'];
            $modified = $live['state']['mtime'];
            $identity = $shadowed ? ScopedLocalFile::currentIdentity($shadowPath) : null;
            $shadowLarge = ($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES;
            $shadowHash = $shadowLarge && ($sessionArchive !== null || $identity['size'] === $size) ? ScopedLocalFile::hashOnIdentity($shadowPath, $identity) : '';
            $shadow = $shadowLarge ? ['identity' => $identity, 'state' => ScopedLocalFile::fileState($identity, $shadowHash)]
                : ($shadowed ? ScopedLocalFile::read($shadowPath) : null);
            $remote = self::remoteRequired($reservedId);
            $changesShadow = $shadowed && (($shadow['state']['sha256'] ?? '') !== $hash || $shadow['state']['mode'] !== 0600);
            $stream = $changesShadow && ($shadowLarge || $liveLarge);
            $queued = $sessionArchive !== null || $remote || $reservedId !== '' || $stream;
            if ($liveLarge && !$stream && $expectedHash !== '') {
                try {
                    $actualHash = ScopedLocalFile::hashOnIdentity($target, $liveIdentity);
                } catch (\RuntimeException $error) {
                    if ($sessionArchive === null) {
                        throw $error;
                    }
                    throw new ShadowReviewFileChanged('The selected file changed after review.');
                }
                if (!hash_equals($expectedHash, $actualHash)) {
                    throw new ShadowReviewFileChanged('The selected file changed after review.');
                }
            }
            $previousFile = $intendedFile = null;
            if ($changesShadow) {
                $parent = ScopedLocalFile::parentIdentity($shadowPath);
                ScopedLocalFile::assertParent($shadowPath, $parent);
                $owner = $shadow['state'] ?? stat($storage);
                if (!is_array($owner)) {
                    throw new \RuntimeException('The trusted copy ownership cannot be verified.');
                }
                $metadata = ['mode' => 0600, 'uid' => $owner['uid'], 'gid' => $owner['gid']];
                ScopedLocalFile::checkPublication($storage, $shadowPath, $metadata);
                $previousFile = ['parent' => $parent, 'state' => $shadow['state'] ?? null];
                if (!$stream) {
                    $previousFile['bytes'] = $shadow === null ? null : base64_encode($shadow['bytes']);
                }
                $intendedFile = ['parent' => $parent, 'state' => ['sha256' => $hash, 'size' => $size] + $metadata];
                if ($liveLarge || ($stream && $sessionArchive !== null)) {
                    $intendedFile['state']['mtime'] = time();
                }
            }
            $capture = ScopedScannerMetadata::transaction($relative, static function (ScopedScannerMetadata $rows) use (
                $relative, $shadowed, $entry, $manager, $hash, $size, $modified, $userId, $isCore, $live,
                $target, $shadowPath, $shadow, $previousFile, $intendedFile, $store, $storage, $queued, $stream, $liveLarge
            ): array {
                $plan = $rows->plan($hash, $size, $modified, $userId, $isCore, $live['identity']['ctime']);
                $index = [];
                $updated = $entry;
                if ($shadowed) {
                    $updated = $manager->trustedItem($relative, $entry, $hash, $size, gmdate('Y-m-d H:i:s', $modified), $userId);
                    $timestamps = ['trusted_at' => true, 'confirmed_at' => true, 'last_seen_at' => true, 'trusted_by' => true, 'confirmed_by' => true];
                    if ($previousFile !== null || $plan['before'] !== $plan['after']
                        || array_diff_key($entry ?? [], $timestamps) !== array_diff_key($updated, $timestamps)) {
                        $index = SetupFieldDiff::capture($entry ?? [], $updated);
                    }
                }
                if ($previousFile === null && $index === [] && $plan['before'] === $plan['after']) {
                    return [];
                }
                $before = ['relative' => $relative, 'shadowed' => $shadowed, 'rows' => $plan['before'], 'index' => $index, 'shadow' => $previousFile];
                $after = ['relative' => $relative, 'shadowed' => $shadowed, 'rows' => $plan['after'], 'shadow' => $intendedFile];
                if ($queued) {
                    $before['live_guard'] = array_diff_key($live, ['bytes' => true]);
                    if ($stream) {
                        $before += ['parent' => $previousFile['parent'], 'file' => $shadow['state'] ?? null, 'identity' => $shadow['identity'] ?? null];
                    } else {
                        $before['shadow_guard'] = array_diff_key($shadow ?? [], ['bytes' => true]);
                    }
                    return ['before' => $before, 'after' => $after];
                }
                $backup = ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::SCANNER_TRUST, self::COMPONENT, $before, $after, $userId);
                if (ScopedLocalFile::target($relative) !== $target
                    || ($liveLarge ? ScopedLocalFile::currentIdentity($target) !== $live['identity'] : ScopedLocalFile::read($target) !== $live)) {
                    throw new \RuntimeException('The selected file changed while preparing its trust backup.');
                }
                $rows->write($plan['before'], $plan['after']);
                if ($intendedFile !== null) {
                    self::publishShadow($storage, $shadowPath, $shadow, $intendedFile, $live['bytes']);
                }
                if ($index !== [] && $store !== null) {
                    $store($updated);
                }
                return ['backup' => $backup, 'after' => $after];
            });
            if ($capture === []) {
                return ['changed' => false, 'restore_id' => ''];
            }
            if ($sessionArchive !== null) {
                if ($stream) {
                    $capture['before']['session_stream'] = true;
                    $capture['before']['shadow_guard'] = array_diff_key($shadow ?? [], ['bytes' => true]);
                    if ($shadow !== null) {
                        $capture['before']['shadow']['backup'] = $sessionArchive->captureFile($shadowPath, $shadow['identity'], $shadow['state']['sha256']);
                    }
                }
                return $capture;
            }
            if (isset($capture['before'])) {
                if ($stream) {
                    $source = $liveLarge ? ['live' => ['relative' => $relative, 'parent' => ScopedLocalFile::parentIdentity($target), 'identity' => $liveIdentity]] : [];
                    return ['backup_job_id' => RemoteSettingsSave::queueFileStream(RestorePointManager::SCANNER_TRUST,
                        $capture['before'], $capture['after'], $userId, $remote, $reservedId, $source)];
                }
                return ['backup_job_id' => RemoteSettingsSave::queueFileChange(
                    RestorePointManager::SCANNER_TRUST, $capture['before'], $capture['after'], $userId, $reservedId, $remote
                )];
            }
            $id = $capture['backup']['id'];
            SetupScopeJournal::fromWordPress()->complete($id, self::COMPONENT, $capture['after']);
            ScopedChangeBackup::seal($id);
            return ['changed' => true, 'restore_id' => $id];
        });
    }

    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The file trust receipt lacks its intended state.');
        }
        if (isset($before['items'])) {
            return self::withSessionIndex(static function () use ($before): array {
                $observed = [];
                foreach (array_keys($before['items']) as $i) {
                    $plan = ShadowSessionArchive::plan($before, $i);
                    $state = self::transition($plan['before'], $plan['after'], false, true, true);
                    $observed[$i] = $state === $plan['before'] ? null : true;
                }
                return ['items' => $observed];
            });
        }
        return self::transition($before, $after, false, false, true);
    }

    public static function acknowledgeMissing(string $relative, int $userId, string $reservedId = '', bool $captureOnly = false): array
    {
        return self::withPath($relative, true, false, static function (
            ?array $entry, string $shadowPath, ?callable $store, string $storage, FileShadowCopyManager $manager
        ) use ($relative, $userId, $reservedId, $captureOnly): array {
            if (($entry['status'] ?? '') !== 'pending') {
                throw new \RuntimeException('The file is no longer missing or its absence could not be verified.');
            }
            if ($manager->currentFileState($relative) !== 'missing') {
                throw new ShadowReviewFileChanged('The file is no longer missing or its absence could not be verified.');
            }
            $updated = array_replace($entry, ['status' => 'missing_acknowledged', 'reviewed_at' => gmdate('c'), 'reviewed_by' => $userId]);
            $after = ['relative' => $relative, 'shadowed' => true, 'rows' => null, 'shadow' => null];
            $before = $after + ['index' => SetupFieldDiff::capture($entry, $updated)];
            $remote = self::remoteRequired($reservedId);
            if ($captureOnly) {
                return ['before' => $before, 'after' => $after];
            }
            if ($remote || $reservedId !== '') {
                return ['backup_job_id' => RemoteSettingsSave::queueFileChange(
                    RestorePointManager::SCANNER_TRUST, $before, $after, $userId, $reservedId, $remote
                )];
            }
            $backup = ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::SCANNER_TRUST, self::COMPONENT, $before, $after, $userId);
            if ($manager->currentFileState($relative) !== 'missing') {
                throw new \RuntimeException('The selected file reappeared while preparing its acknowledgement.');
            }
            $store($updated);
            SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $after);
            ScopedChangeBackup::seal($backup['id']);
            return ['changed' => true, 'restore_id' => $backup['id']];
        });
    }

    private static function remoteRequired(string $reservedId): bool
    {
        $remote = BackupStorageSettings::fromWordPress()->usesGoogle();
        if ($reservedId !== '' && !RestorePointSettings::fromWordPress()->enabled()) {
            throw new \RuntimeException('The required backup policy changed before the shadow review could start.');
        }
        return $remote;
    }

    /** @return array{0:int,1:list<int>} */
    public static function applySessionStep(array $before, int $cursor, callable $checkpoint): array
    {
        return self::withSessionIndex(static function () use ($before, $cursor, $checkpoint): array {
            $deadline = microtime(true) + 3;
            $checkpoint();
            $total = count($before['items']);
            $skipped = [];
            while ($cursor < $total) {
                $plan = ShadowSessionArchive::plan($before, $cursor);
                $item = $plan['before'];
                $intent = $plan['after'];
                // A crash may commit rows and shadow bytes before the shared index or cursor.
                try {
                    self::transition($item, $intent, false, false, true, static function (): void {});
                } catch (ShadowReviewFileChanged $error) {
                    $skipped[] = $cursor;
                }
                ++$cursor;
                if (microtime(true) >= $deadline) {
                    break;
                }
            }
            return [$cursor, $skipped];
        });
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        if ($before['relative'] !== $after['relative'] || $before['shadowed'] !== $after['shadowed']) {
            throw new \RuntimeException('The prepared file trust does not match its backup.');
        }
        self::transition($before, $after, false, false, false, $checkpoint);
    }

    public static function restoreSessionStep(array $before, array $after, int $cursor, bool $preflight): int
    {
        return self::withSessionIndex(static function () use ($before, $after, $cursor, $preflight): int {
            $deadline = microtime(true) + 3;
            $total = count($before['items']);
            while ($cursor < $total) {
                if ($after['items'][$cursor] !== null) {
                    $plan = ShadowSessionArchive::plan($before, $cursor);
                    self::restore($plan['before'], $plan['after'], $preflight, true);
                }
                ++$cursor;
                if (microtime(true) >= $deadline) {
                    break;
                }
            }
            return $cursor;
        });
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false): void
    {
        if (isset($before['archive'])) {
            throw new \RuntimeException('This trust restore requires a bounded restore job.');
        }
        self::transition($before, $after, true, $preflight, $retry);
    }

    public static function streamTarget(array $before): string
    {
        $target = FileShadowCopyManager::fromWordPress()->withRestoreEntry($before['relative'], static function (?array $entry, string $shadow): array {
            return ['path' => $shadow];
        });
        ScopedLocalFile::assertParent($target['path'], $before['parent']);
        return $target['path'];
    }

    public static function restoreStreamStep(string $id, array $before, array $after, array $archive, array $cursor): array
    {
        if ($after['relative'] !== $before['relative'] || empty($before['shadowed']) || empty($after['shadowed'])
            || ($before['shadow']['state'] ?? null) !== $before['file'] || ($after['shadow']['parent'] ?? null) !== $before['parent']) {
            throw new \RuntimeException('The trusted copy restore differs from its signed scope.');
        }
        $coordinate = static function (?callable $publish) use ($before, $after): void {
            FileShadowCopyManager::fromWordPress()->withRestoreEntry($before['relative'], static function (?array $entry, string $shadow, callable $store) use (
                $before, $after, $publish
            ): array {
                ScopedLocalFile::assertParent($shadow, $before['parent']);
                $needsIndex = !self::matchesIndex($entry, $before['index'], false);
                if (($publish !== null || $needsIndex) && !self::matchesIndex($entry, $before['index'], true)) {
                    throw new \RuntimeException('The affected trust fields changed after the backup.');
                }
                $next = $needsIndex ? self::projectIndex($entry, $before['index'], true, $before['relative']) : $entry;
                ScopedScannerMetadata::transaction($before['relative'], static function (ScopedScannerMetadata $rows) use (
                    $before, $after, $publish, $needsIndex, $next, $store
                ): void {
                    $needsRows = !$rows->matches($before['rows']);
                    if (($publish !== null || $needsRows) && !$rows->matches($after['rows'])) {
                        throw new \RuntimeException('The affected scanner records changed after trust.');
                    }
                    if ($needsRows) {
                        $rows->write($after['rows'], $before['rows']);
                    }
                    if ($publish !== null) {
                        $publish();
                    }
                    if ($needsIndex) {
                        $store($next);
                    }
                });
                return [];
            });
        };
        return ScopedFileStream::restoreExisting($id, $before, $after['shadow']['state']['sha256'], $archive, $cursor,
            true, $coordinate, self::streamTarget($before), $before['file'] === null ? $after['shadow']['state'] : null);
    }

    private static function transition(array $before, array $after, bool $undo, bool $preflight, bool $retry, ?callable $checkpoint = null): array
    {
        $path = $before['relative'];
        return self::withPath($path, $before['shadowed'], false, static function (?array $entry, string $shadowPath, ?callable $store, string $storage, FileShadowCopyManager $manager) use (
            $path, $before, $after, $undo, $preflight, $retry, $checkpoint
        ): array {
            $shadow = null;
            if ($before['shadow'] !== null) {
                ScopedLocalFile::assertParent($shadowPath, $before['shadow']['parent']);
                $known = isset($before['archive']) ? ['state' => $before['file'], 'identity' => $before['identity']] : ($before['shadow_guard'] ?? []);
                $shadow = self::readForChange($shadowPath, $known);
            } elseif ($checkpoint !== null && $before['shadowed'] && isset($before['shadow_guard'])) {
                $shadow = self::readForChange($shadowPath, $before['shadow_guard']);
            }
            $shadowBefore = self::matchesShadow($before['shadow'], $shadow);
            $shadowAfter = self::matchesShadow($after['shadow'], $shadow);
            $indexBefore = self::matchesIndex($entry, $before['index'], false);
            $indexAfter = self::matchesIndex($entry, $before['index'], true);
            $work = static function (?ScopedScannerMetadata $rows) use (
                $before, $after, $shadowBefore, $shadowAfter, $indexBefore, $indexAfter, $shadow, $shadowPath, $entry, $path, $store, $storage,
                $undo, $preflight, $retry, $checkpoint, $manager
            ): array {
                $rowsBefore = $rows === null || $rows->matches($before['rows']);
                $rowsAfter = $rows === null || $rows->matches($after['rows']);
                if (!$undo && $checkpoint === null && $shadowBefore && $indexBefore && $rowsBefore) {
                    return $before;
                }
                $from = $undo ? [$shadowAfter, $indexAfter, $rowsAfter] : [$shadowBefore, $indexBefore, $rowsBefore];
                $to = $undo ? [$shadowBefore, $indexBefore, $rowsBefore] : [$shadowAfter, $indexAfter, $rowsAfter];
                foreach ($from as $part => $matches) {
                    if (!$matches && (!$retry || !$to[$part])) {
                        throw new \RuntimeException('The selected shadow or scanner records changed after the backup.');
                    }
                }
                if ($preflight) {
                    return [];
                }
                $updated = $to[1] ? $entry : self::projectIndex($entry, $before['index'], $undo, $path);
                $live = null;
                if ($checkpoint !== null) {
                    // A partially applied item must remain recoverable instead of being skipped.
                    $unchanged = $shadowBefore && $indexBefore && $rowsBefore;
                    if ($before['rows'] === null) {
                        if ($manager->currentFileState($path) !== 'missing') {
                            if ($unchanged) {
                                throw new ShadowReviewFileChanged('The file reappeared while its acknowledgement backup was pending.');
                            }
                            throw new \RuntimeException('The file reappeared while its acknowledgement backup was pending.');
                        }
                    } else {
                        $sameShadow = isset($before['archive']) ? ($shadow['identity'] ?? null) === $before['identity']
                            : array_diff_key($shadow ?? [], ['bytes' => true]) === ($before['shadow_guard'] ?? null);
                        try {
                            $live = self::readForChange(ScopedLocalFile::target($path), $retry ? [] : $before['live_guard']);
                        } catch (\RuntimeException $error) {
                            if (!$retry || !$unchanged || !$sameShadow) {
                                throw $error;
                            }
                        }
                        if (array_diff_key($live ?? [], ['bytes' => true]) !== ($before['live_guard'] ?? null) || (!$sameShadow && !($retry && $before['shadow'] !== null && $shadowAfter))) {
                            if ($retry && $unchanged && $sameShadow) {
                                throw new ShadowReviewFileChanged('The live file or trusted shadow changed while its backup was pending.');
                            }
                            throw new \RuntimeException('The live file or trusted shadow changed while its backup was pending.');
                        }
                    }
                    $checkpoint();
                }
                if ($rows !== null && !$to[2]) {
                    $rows->write($undo ? $after['rows'] : $before['rows'], $undo ? $before['rows'] : $after['rows']);
                }
                if (!$to[0]) {
                    $wanted = $undo ? $before['shadow'] : $after['shadow'];
                    if (!empty($before['session_stream'])) {
                        ShadowSessionArchive::publish($undo, $path, $shadowPath, $shadow, $wanted, $before['live_guard']['identity']);
                    } elseif ($wanted['state'] === null) {
                        ScopedLocalFile::removeAt($shadowPath, $wanted['parent'], $shadow);
                    } elseif (isset($after['source_job']) && !$undo) {
                        ScopedFileStream::publishSource($after['source_job'], $after['source_identity'], $shadowPath,
                            $wanted['parent'], $shadow['identity'] ?? null, $wanted['state']);
                    } else {
                        $bytes = $undo ? base64_decode($wanted['bytes'], true)
                            : (($live ?? ScopedLocalFile::read(ScopedLocalFile::target($path)))['bytes'] ?? null);
                        if (!is_string($bytes) || !hash_equals($wanted['state']['sha256'], hash('sha256', $bytes))) {
                            throw new \RuntimeException('The intended trusted copy cannot be recovered safely.');
                        }
                        $guard = isset($before['archive']) ? $before['identity'] : null;
                        self::publishShadow($storage, $shadowPath, $guard === null ? $shadow : null, $wanted, $bytes, $guard);
                    }
                }
                if (!$to[1] && $store !== null) {
                    $store($updated);
                }
                return $undo ? [] : $after;
            };
            return $before['rows'] === null ? $work(null) : ScopedScannerMetadata::transaction($path, $work);
        });
    }

    private static function readForChange(string $path, array $known): ?array
    {
        $identity = ScopedLocalFile::currentIdentity($path);
        if ($identity === null || $identity['size'] <= ScopedLocalFile::MAX_INLINE_BYTES) {
            return $identity === null ? null : ScopedLocalFile::read($path);
        }
        return $identity === ($known['identity'] ?? null) ? $known : ['identity' => $identity,
            'state' => ScopedLocalFile::fileState($identity, ScopedLocalFile::hashOnIdentity($path, $identity))];
    }

    private static function withPath(string $path, bool $shadowed, bool $create, callable $work): array
    {
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $path);
        try {
            $manager = self::$batchManager ?? FileShadowCopyManager::fromWordPress();
            if (!$shadowed) {
                return $work(null, '', null, $storage, $manager);
            }
            return $manager->withRestoreEntry($path, static function (?array $entry, string $target, callable $store) use ($work, $storage, $manager): array {
                return $work($entry, $target, $store, $storage, $manager);
            }, $create);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local lock that protects the scanner trust receipt.
            fclose($lock);
        }
    }

    private static function matchesShadow(?array $receipt, ?array $file): bool
    {
        if ($receipt === null) {
            return true;
        }
        $expected = $receipt['state'];
        if ($expected === null || $file === null) {
            return $expected === null && $file === null;
        }
        return array_intersect_key($file['state'], $expected) === $expected;
    }

    private static function publishShadow(string $storage, string $path, ?array $current, array $receipt, string $bytes, ?array $identity = null): void
    {
        $metadata = array_intersect_key($receipt['state'], ['mode' => true, 'uid' => true, 'gid' => true, 'mtime' => true]);
        ScopedLocalFile::checkPublication($storage, $path, $metadata);
        ScopedLocalFile::publishAt($storage, $path, $receipt['parent'], $current, $bytes, $metadata, $identity);
    }

    private static function matchesIndex(?array $entry, array $fields, bool $after): bool
    {
        try {
            self::projectIndex($entry, $fields, $after, '');
            return true;
        } catch (\RuntimeException $error) {
            return false;
        }
    }

    private static function projectIndex(?array $entry, array $fields, bool $undo, string $path): ?array
    {
        if (!$undo) {
            $fields = array_map(static function (array $field): array {
                return array_replace($field, ['before' => $field['after'], 'after' => $field['before']]);
            }, $fields);
        }
        $updated = SetupFieldDiff::restore($entry ?? [], $fields);
        return $updated === [] ? null : ($updated + ['path' => $path]);
    }
}
