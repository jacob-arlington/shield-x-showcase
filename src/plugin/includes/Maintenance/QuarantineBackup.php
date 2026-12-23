<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Quarantine uses local advisory locks and private staging for atomic replacement with original file metadata.

/** Protect one quarantined file and the three status fields of its finding. */
final class QuarantineBackup
{
    public const COMPONENT = 'file.scanner_quarantine';

    public static function save(string $path, string $threatId, int $userId, string $expectedHash = '', array $expectedIdentity = [], string $reservedId = ''): array
    {
        $remote = BackupStorageSettings::fromWordPress()->usesGoogle();
        if ($reservedId !== '' && !RestorePointSettings::fromWordPress()->enabled()) {
            throw new \RuntimeException('The required quarantine backup policy changed before the batch item could start.');
        }
        $target = self::target($path);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $path);
        try {
            $identity = ScopedLocalFile::currentIdentity($target);
            if ($identity === null) {
                throw new \RuntimeException('The reviewed file is missing.');
            }
            if ($expectedIdentity !== [] && $identity !== $expectedIdentity) {
                throw new \RuntimeException('The selected file changed before the quarantine batch could protect it.');
            }
            $parent = ScopedLocalFile::parentIdentity($target);
            $stream = $identity['size'] > ScopedLocalFile::MAX_INLINE_BYTES;
            $queued = $remote || $reservedId !== '' || $stream;
            $file = $stream ? ['identity' => $identity, 'state' => ScopedLocalFile::fileState($identity, $expectedHash)] : ScopedLocalFile::read($target);
            if (($file['identity'] ?? null) !== $identity || (!$stream && $expectedHash !== '' && !hash_equals($expectedHash, $file['state']['sha256']))) {
                throw new \RuntimeException('The file changed after the scanner review.');
            }
            ScopedLocalFile::checkPublication($storage, $target, $file['state']);
            $result = self::withFinding($threatId, $path, static function ($db, string $table, array $row) use ($path, $threatId, $target, $file, $parent, $userId, $queued, $stream): array {
                if ($row['status'] !== 'active') {
                    throw new \RuntimeException('The scanner finding changed before quarantine.');
                }
                $before = ['path' => $path, 'finding' => $threatId, 'parent' => $parent, 'file' => $file['state'],
                    'identity' => $file['identity'], 'row' => $row];
                if (!$stream) {
                    $before['bytes'] = base64_encode($file['bytes']);
                }
                $next = ['status' => 'quarantined', 'resolved_at' => current_time('mysql', true), 'resolved_by' => max(0, $userId)];
                $after = ['path' => $path, 'finding' => $threatId, 'file' => null, 'row' => $next];
                if ($queued) {
                    return ['before' => $before, 'after' => $after];
                }
                $backup = ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::SCANNER_QUARANTINE, self::COMPONENT, $before, $after, $userId);
                self::removeReviewedFile($db, $table, $target, $file, $before, $after);
                return ['restore_id' => $backup['id']];
            }, $expectedHash);
            if ($stream) {
                return ['backup_job_id' => RemoteSettingsSave::queueFileStream(RestorePointManager::SCANNER_QUARANTINE,
                    $result['before'], $result['after'], $userId, $remote, $reservedId)];
            }
            if ($queued) {
                return ['backup_job_id' => RemoteSettingsSave::queueFileChange(
                    RestorePointManager::SCANNER_QUARANTINE, $result['before'], $result['after'], $userId, $reservedId, $remote
                )];
            }
            $id = $result['restore_id'];
            ScopedChangeBackup::verify($id, RestorePointManager::SCANNER_QUARANTINE);
            return ['restore_id' => $id, 'sha256' => $file['state']['sha256'], 'size' => $file['state']['size']];
        } finally {
            fclose($lock);
        }
    }

    public static function reviewFile(string $path, string $expectedHash): ?array
    {
        $target = self::target($path);
        $identity = ScopedLocalFile::currentIdentity($target);
        if (($identity['size'] ?? 0) > ScopedLocalFile::MAX_INLINE_BYTES) {
            return ['identity' => $identity, 'sha256' => $expectedHash];
        }
        $file = ScopedLocalFile::read($target);
        return $file === null || !hash_equals($expectedHash, $file['state']['sha256'])
            ? null : ['identity' => $file['identity'], 'sha256' => $expectedHash];
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        self::requireReceipt($before, $after);
        $target = self::receiptTarget($before);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['path']);
        try {
            $file = isset($before['archive']) ? ['identity' => ScopedLocalFile::currentIdentity($target), 'state' => $before['file']] : ScopedLocalFile::read($target);
            if (($file['state'] ?? null) !== $before['file'] || ($file['identity'] ?? null) !== ($before['identity'] ?? null)) {
                throw new \RuntimeException('The reviewed file changed while its quarantine backup was pending.');
            }
            ScopedLocalFile::checkPublication($storage, $target, $file['state']);
            self::withFinding($before['finding'], $before['path'], static function ($db, string $table, array $row) use ($target, $file, $before, $after, $checkpoint): void {
                if ($row !== $before['row']) {
                    throw new \RuntimeException('The scanner finding changed while its quarantine backup was pending.');
                }
                self::removeReviewedFile($db, $table, $target, $file, $before, $after, $checkpoint);
            }, (string) $before['file']['sha256']);
        } finally {
            fclose($lock);
        }
    }

    private static function removeReviewedFile(TargetedWriteConnection $db, string $table, string $target, array $file, array $before, array $after, ?callable $checkpoint = null): void
    {
        if ($checkpoint !== null) {
            $checkpoint();
        }
        self::writeFinding($db, $table, $before['finding'], $after['row']);
        $sameFile = isset($before['archive']) ? ScopedLocalFile::currentIdentity($target) === $file['identity'] : ScopedLocalFile::read($target) === $file;
        if (self::receiptTarget($before) !== $target || !$sameFile) {
            throw new \RuntimeException('The reviewed file changed while preparing quarantine.');
        }
        if (!@unlink($target)) {
            throw new \RuntimeException('The host could not remove the protected file. Its encrypted backup was retained.');
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($target, true);
        }
    }

    /** Determine whether an interrupted quarantine applied before its request ended. */
    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The quarantine receipt has no intended state.');
        }
        self::requireReceipt($before, $after);
        return self::withFinding($before['finding'], $before['path'], static function ($db, string $table, array $row) use ($before, $after): array {
            $target = self::receiptTarget($before);
            $identity = isset($before['archive']) ? ScopedLocalFile::currentIdentity($target) : null;
            $current = isset($before['archive']) ? ($identity === null ? null : ['state' => $identity === $before['identity'] ? $before['file'] : null])
                : ScopedLocalFile::read($target);
            if ($current === null && ($row === $before['row'] || $row === $after['row'])) {
                if ($row === $before['row']) {
                    self::writeFinding($db, $table, $before['finding'], $after['row']);
                }
                return $after;
            }
            if (($current['state'] ?? null) === $before['file'] && $row === $before['row']) {
                return $before;
            }
            throw new \RuntimeException('The quarantine file or finding conflicts with the recorded states.');
        });
    }

    public static function restoreFromPoint(string $id, string $threatId): void
    {
        $manifest = RestorePointManager::fromWordPress()->verifiedSetupRestorePoint($id, 'local');
        $data = SetupScopeJournal::fromWordPress()->read($id);
        $component = $data['components'][self::COMPONENT] ?? [];
        if (($manifest['setup_mode'] ?? '') !== RestorePointManager::SCANNER_QUARANTINE
            || (!empty($manifest['scope_requires_settings_commit']) && !RemoteSettingsSave::hasAppliedChange($id, RestorePointManager::SCANNER_QUARANTINE))
            || ($data['status'] ?? '') !== 'sealed' || ($component['status'] ?? '') !== 'completed'
            || ($component['before']['finding'] ?? '') !== $threatId) {
            throw new \RuntimeException('The encrypted quarantine backup does not match this finding.');
        }
        self::restore($component['before'], $component['intent'], false, $id);
    }

    public static function restore(array $before, array $after, bool $preflight, string $id = ''): void
    {
        self::requireReceipt($before, $after);
        if (isset($before['archive'])) {
            throw new \RuntimeException('This quarantine restore requires the bounded restore job.');
        }
        $target = self::receiptTarget($before);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['path']);
        try {
            self::withFinding($before['finding'], $before['path'], static function ($db, string $table, array $row) use ($before, $after, $preflight, $storage, $target, $id): void {
                $published = self::ownedPublication($storage, $id, $target, $before);
                if (!$published) {
                    self::requireMissing($target);
                }
                if ($row !== $after['row'] && (!$published || $row !== $before['row'])) {
                    throw new \RuntimeException('The scanner finding changed after quarantine.');
                }
                if (!$preflight) {
                    if ($row !== $before['row']) {
                        self::writeFinding($db, $table, $before['finding'], $before['row']);
                    }
                    if (!$published) {
                        self::publish($storage, $target, $before, $id);
                    }
                }
            });
            if (!$preflight && $id !== '') {
                $publication = self::readPublication($id);
                if (!is_array($publication)) {
                    throw new \RuntimeException('The quarantine restore was applied but its publication receipt could not be read.');
                }
                $publication['confirmed'] = true;
                self::recordPublication($id, $publication);
                ScannerRemediation::fromWordPress()->recordProtectedQuarantineRestore($before['finding'], $before['path'], $id, (int) get_current_user_id());
            }
        } finally {
            fclose($lock);
        }
    }

    public static function restoreStreamStep(string $id, array $before, array $after, array $archive, array $cursor): array
    {
        self::requireReceipt($before, $after);
        if (($before['archive'] ?? null) !== $archive) {
            throw new \RuntimeException('The encrypted quarantine file differs from its signed restore scope.');
        }
        $target = self::receiptTarget($before);
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = ScopedLocalFile::lock($storage, $before['path']);
        try {
            $phase = $cursor['phase'] ?? 'unpack';
            $stage = ScopedFileStream::restorePath($id);
            $publication = self::readPublication($id);
            $published = self::streamPublicationPresent($publication, $target, $stage);
            if (!$published) {
                self::requireMissing($target);
            }
            if ($published && in_array($phase, ['unpack', 'verify'], true)) {
                $phase = 'reconcile';
                if (($cursor['phase'] ?? '') !== $phase) {
                    $cursor = ['phase' => $phase, 'progress' => []];
                }
            }
            if ($phase === 'unpack') {
                if ($cursor === []) {
                    self::withFinding($before['finding'], $before['path'], static function ($db, string $table, array $row) use ($after): void {
                        if ($row !== $after['row']) {
                            throw new \RuntimeException('The scanner finding changed after quarantine.');
                        }
                    });
                }
                $path = dirname(self::publicationPath($id)) . '/' . ScopedFileStream::FILE;
                $progress = ScopedFileStream::read($id, $path, $archive, $before['file'], $cursor['progress'] ?? []);
                return empty($progress['done']) ? ['phase' => $phase, 'progress' => $progress] : ['phase' => 'verify', 'progress' => []];
            }
            if ($phase === 'verify' || $phase === 'reconcile' || ($phase === 'publish' && $published)) {
                $progress = $published
                    ? ScopedFileStream::verifyPublished($target, $before['file'], $phase === 'publish' ? [] : ($cursor['progress'] ?? []))
                    : ScopedFileStream::verifyStage($id, $before['file'], $cursor['progress'] ?? []);
                if (empty($progress['done'])) {
                    return ['phase' => $published ? 'reconcile' : 'verify', 'progress' => $progress];
                }
                return ['phase' => $published ? 'finalize' : 'publish', 'identity' => $progress['identity']];
            }
            if (!in_array($phase, ['publish', 'finalize'], true)) {
                throw new \RuntimeException('The quarantine restore checkpoint is invalid.');
            }
            if ($phase === 'finalize' && !$published) {
                throw new \RuntimeException('The recovered quarantine publication no longer exists.');
            }
            if (!$published) {
                $staged = ScopedLocalFile::currentIdentity($stage);
                if ($staged !== $cursor['identity'] && ($staged['dev'] ?? null) === $cursor['identity']['dev']
                    && ($staged['ino'] ?? null) === $cursor['identity']['ino']) {
                    return ['phase' => 'verify', 'progress' => []];
                }
            }
            self::withFinding($before['finding'], $before['path'], static function ($db, string $table, array $row) use (
                $before, $after, $id, $target, $stage, $published, $cursor
            ): void {
                if ($row !== $after['row'] && (!$published || $row !== $before['row'])) {
                    throw new \RuntimeException('The scanner finding changed after quarantine.');
                }
                if ($row !== $before['row']) {
                    self::writeFinding($db, $table, $before['finding'], $before['row']);
                }
                if (!$published) {
                    self::publishStream($id, $target, $stage, $before, $cursor['identity']);
                } elseif (ScopedLocalFile::currentIdentity($target) !== $cursor['identity']) {
                    throw new \RuntimeException('The restored file changed before its finding could be reconciled.');
                }
            });
            $publication = self::readPublication($id);
            if ($publication === null) {
                throw new \RuntimeException('The published quarantine file is missing its receipt.');
            }
            $publication['confirmed'] = true;
            self::recordPublication($id, $publication);
            ScannerRemediation::fromWordPress()->recordProtectedQuarantineRestore($before['finding'], $before['path'], $id, (int) get_current_user_id());
            return ['phase' => 'completed'];
        } finally {
            fclose($lock);
        }
    }

    private static function streamPublicationPresent(?array $receipt, string $target, string $stage): bool
    {
        clearstatcache(true, $target);
        $stat = @lstat($target);
        if (!is_array($receipt) || !is_array($stat) || ($stat['mode'] & 0170000) !== 0100000
            || ($receipt['dev'] ?? null) !== $stat['dev'] || ($receipt['ino'] ?? null) !== $stat['ino']) {
            return false;
        }
        if ($stat['nlink'] === 2) {
            $private = @lstat($stage);
            if (!is_array($private) || $private['dev'] !== $stat['dev'] || $private['ino'] !== $stat['ino'] || !@unlink($stage)) {
                throw new \RuntimeException('The recovered quarantine publication has an unexpected file link.');
            }
        }
        return true;
    }

    private static function publishStream(string $id, string $target, string $stage, array $before, array $identity): void
    {
        $file = $before['file'];
        if (ScopedLocalFile::currentIdentity($stage) !== $identity) {
            throw new \RuntimeException('The verified quarantine stage was replaced.');
        }
        self::recordPublication($id, ['dev' => $identity['dev'], 'ino' => $identity['ino'], 'stage' => basename($stage)]);
        if (!@chmod($stage, $file['mode']) || !@touch($stage, $file['mtime']) || self::receiptTarget($before) !== $target
            || !@link($stage, $target) || !@unlink($stage)) {
            throw new \RuntimeException('The streamed quarantine file could not be published safely.');
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($target, true);
        }
        $published = ScopedLocalFile::currentIdentity($target);
        if ($published === null || $published['ino'] !== $identity['ino'] || $published['dev'] !== $identity['dev']
            || ScopedLocalFile::fileState($published, $file['sha256']) !== $file) {
            throw new \RuntimeException('The published scanner file could not be verified.');
        }
    }

    private static function requireReceipt(array $before, array $after): void
    {
        if (!is_string($before['path'] ?? null) || !is_string($before['finding'] ?? null)
            || ($after['path'] ?? '') !== $before['path'] || ($after['finding'] ?? '') !== $before['finding']
            || !is_array($before['parent'] ?? null) || !is_array($before['file'] ?? null)
            || !array_key_exists('file', $after) || $after['file'] !== null
            || (!is_string($before['bytes'] ?? null) && !is_array($before['archive'] ?? null))
            || ($before['row']['status'] ?? '') !== 'active'
            || ($after['row']['status'] ?? '') !== 'quarantined') {
            throw new \RuntimeException('The quarantine receipt is invalid.');
        }
    }

    private static function target(string $relative): string
    {
        if (ScannerRemediation::isProtectedQuarantinePath($relative)) {
            throw new \RuntimeException('The selected file is protected from quarantine.');
        }
        return ScopedLocalFile::target($relative);
    }

    public static function receiptTarget(array $before): string
    {
        $target = self::target($before['path']);
        if (ScopedLocalFile::parentIdentity($target) !== $before['parent']) {
            throw new \RuntimeException('The original quarantine directory was replaced.');
        }
        return $target;
    }

    private static function requireMissing(string $path): void
    {
        clearstatcache(true, $path);
        if (@lstat($path) !== false) {
            throw new \RuntimeException('A file already occupies the original quarantine path.');
        }
    }

    private static function publish(string $storage, string $target, array $before, string $id): void
    {
        $file = $before['file'];
        $bytes = base64_decode($before['bytes'], true);
        if (!is_string($bytes) || strlen($bytes) !== $file['size'] || !hash_equals($file['sha256'], hash('sha256', $bytes))) {
            throw new \RuntimeException('The encrypted quarantine payload failed verification.');
        }
        $temporary = $storage . '/restore-' . bin2hex(random_bytes(16));
        $handle = @fopen($temporary, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The private restore file could not be staged.');
        }
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || $stat['uid'] !== $file['uid'] || $stat['gid'] !== $file['gid']
                || !@chmod($temporary, 0600) || fwrite($handle, $bytes) !== strlen($bytes) || !fflush($handle)
                || !@chmod($temporary, $file['mode']) || !@touch($temporary, $file['mtime'])
                || (function_exists('fsync') && !fsync($handle))) {
                throw new \RuntimeException('The quarantine file or its original metadata could not be staged.');
            }
            $staged = fstat($handle);
            if (!is_array($staged) || ($staged['mode'] & 0777) !== $file['mode'] || !rewind($handle)
                || stream_get_contents($handle, ScopedLocalFile::MAX_INLINE_BYTES + 1) !== $bytes) {
                throw new \RuntimeException('The staged quarantine file could not be verified.');
            }
            self::recordPublication($id, ['dev' => $staged['dev'], 'ino' => $staged['ino'], 'stage' => basename($temporary)]);
            if (self::receiptTarget($before) !== $target || !@link($temporary, $target)) {
                throw new \RuntimeException('The original quarantine path could not be published safely.');
            }
        } finally {
            fclose($handle);
            @unlink($temporary);
        }
    }

    private static function publicationPath(string $id): string
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \RuntimeException('The quarantine publication is missing its restore point identity.');
        }
        $directory = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $id;
        if (is_link($directory) || !is_dir($directory)) {
            throw new \RuntimeException('The local quarantine restore point is unavailable.');
        }
        return $directory . '/quarantine-publication.enc';
    }

    private static function recordPublication(string $id, array $identity): void
    {
        $path = self::publicationPath($id);
        $json = wp_json_encode($identity);
        $sealed = is_string($json) ? CryptoBox::protect($json, (string) wp_salt('auth'), 'quarantine-publication:' . $id) : '';
        if ($sealed === '') {
            throw new \RuntimeException('Could not protect the quarantine publication receipt.');
        }
        $temporary = $path . '.' . bin2hex(random_bytes(8));
        $handle = @fopen($temporary, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Could not protect the quarantine publication receipt.');
        }
        try {
            if (!@chmod($temporary, 0600) || fwrite($handle, $sealed) !== strlen($sealed) || !fflush($handle)
                || (function_exists('fsync') && !fsync($handle)) || !@rename($temporary, $path)) {
                throw new \RuntimeException('Could not persist the quarantine publication receipt.');
            }
        } finally {
            fclose($handle);
            if (is_file($temporary)) {
                @unlink($temporary);
            }
        }
    }

    private static function ownedPublication(string $storage, string $id, string $target, array $before): bool
    {
        if ($id === '') {
            return false;
        }
        clearstatcache(true, $target);
        $stat = @lstat($target);
        if (!is_array($stat) || ($stat['mode'] & 0170000) !== 0100000) {
            return false;
        }
        $receipt = self::readPublication($id);
        if (!is_array($receipt) || ($receipt['dev'] ?? null) !== $stat['dev'] || ($receipt['ino'] ?? null) !== $stat['ino']) {
            return false;
        }
        $stage = (string) ($receipt['stage'] ?? '');
        if ($stat['nlink'] === 2 && preg_match('/^restore-[a-f0-9]{32}$/D', $stage) === 1) {
            $private = $storage . '/' . $stage;
            $staged = @lstat($private);
            if (is_array($staged) && $staged['dev'] === $stat['dev'] && $staged['ino'] === $stat['ino']) {
                @unlink($private);
            }
        }
        $file = ScopedLocalFile::read($target);
        return ($file['state'] ?? null) === $before['file'];
    }

    private static function readPublication(string $id): ?array
    {
        $path = self::publicationPath($id);
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path)) {
            return null;
        }
        $sealed = file_get_contents($path, false, null, 0, 2048);
        return is_string($sealed) ? Json::decodeArray(
            CryptoBox::reveal($sealed, (string) wp_salt('auth'), 'quarantine-publication:' . $id), 2048
        ) : null;
    }

    private static function withFinding(string $threatId, string $path, callable $operation, string $expectedHash = '')
    {
        global $wpdb;
        $table = (string) ($wpdb->prefix ?? '') . 'shieldx_threats';
        if (!is_object($wpdb) || get_class($wpdb) !== 'wpdb' || preg_match('/^sx-[a-f0-9]{16,40}$/iD', $threatId) !== 1
            || preg_match('/^[a-z0-9_]+$/iD', $table) !== 1 || !defined('DB_HOST') || !defined('DB_NAME')
            || !defined('DB_USER') || !defined('DB_PASSWORD') || stripos((string) DB_HOST, 'p:') === 0) {
            throw new \RuntimeException('A dedicated scanner finding transaction is unavailable.');
        }
        $db = new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        try {
            $db->suppress_errors(true);
            $db->claimPristine();
            $engine = $db->get_row($db->prepare('SHOW TABLE STATUS WHERE Name = %s', $table), ARRAY_A);
            if (!is_array($engine) || strcasecmp((string) ($engine['Engine'] ?? ''), 'InnoDB') !== 0
                || $db->query('SET SESSION innodb_lock_wait_timeout = 5') === false || $db->query('START TRANSACTION') === false) {
                throw new \RuntimeException('The scanner finding table could not be locked.');
            }
            $row = $db->get_row($db->prepare(
                "SELECT threat_id, source, affected_path, status, resolved_at, resolved_by, content_hash FROM `{$table}` WHERE threat_id = %s LIMIT 1 FOR UPDATE",
                $threatId
            ), ARRAY_A);
            if (!is_array($row) || $row['threat_id'] !== $threatId || $row['source'] !== 'scanner' || $row['affected_path'] !== $path
                || ($expectedHash !== '' && !empty($row['content_hash']) && !hash_equals($expectedHash, (string) $row['content_hash']))) {
                throw new \RuntimeException('The exact scanner finding changed.');
            }
            $fields = ['status' => $row['status'], 'resolved_at' => $row['resolved_at'],
                'resolved_by' => $row['resolved_by'] === null ? null : (int) $row['resolved_by']];
            $result = $operation($db, $table, $fields);
            if ($db->hasFailedQuery() || $db->query('COMMIT') === false) {
                throw new \RuntimeException('The quarantine database change could not be confirmed. Review its encrypted restore point.');
            }
            return $result;
        } catch (\Throwable $error) {
            $db->query('ROLLBACK');
            throw $error;
        } finally {
            $db->close();
        }
    }

    private static function writeFinding(TargetedWriteConnection $db, string $table, string $threatId, array $fields): void
    {
        if ($db->update($table, $fields, ['threat_id' => $threatId]) !== 1) {
            throw new \RuntimeException('The scanner finding update could not be verified.');
        }
    }

    public static function requiresRetention(array $manifest): bool
    {
        if (($manifest['setup_mode'] ?? '') !== RestorePointManager::SCANNER_QUARANTINE) {
            return false;
        }
        if (($manifest['scope_status'] ?? '') === 'sealed' && ($manifest['scope_changed_file_targets'] ?? null) === []) {
            return false;
        }
        $id = (string) ($manifest['restore_id'] ?? '');
        return !RemoteSettingsSave::abortedBeforeMutation($id, RestorePointManager::SCANNER_QUARANTINE) && !self::wasRestored($id);
    }

    public static function wasRestored(string $id): bool
    {
        try {
            return !empty(self::readPublication($id)['confirmed']);
        } catch (\Throwable $error) {
            return false;
        }
    }
}
