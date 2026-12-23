<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\Json;
use ShieldX\Support\PortableDigest;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Verified private restore downloads are promoted by atomic same-directory rename and remove only their own temporary files and empty directories.

/** Downloads a scoped restore point in bounded, restartable ranges. */
final class SetupScopeDownload
{
    /** @var FileStorage */
    private $storage;
    /** @var BackupStorageManager */
    private $catalog;
    /** @var GoogleDriveClient */
    private $drive;
    /** @var callable|null */
    private $planProvider;
    /** @var callable|null */
    private $rangeFetcher;

    public function __construct(FileStorage $storage, BackupStorageManager $catalog, GoogleDriveClient $drive, ?callable $planProvider = null, ?callable $rangeFetcher = null)
    {
        $this->storage = $storage;
        $this->catalog = $catalog;
        $this->drive = $drive;
        $this->planProvider = $planProvider;
        $this->rangeFetcher = $rangeFetcher;
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), BackupStorageManager::fromWordPress(), new GoogleDriveClient(GoogleDriveSettings::fromWordPress(), null, 12, 2));
    }

    /**
     * One call downloads at most one MiB; the caller must persist the cursor.
     * @param array<string,mixed> $cursor
     * @return array<string,mixed>
     */
    public function step(string $restoreId, array $cursor): array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') === true) {
            return SetupDownloadPin::withLock($this->storage, $restoreId, function () use ($restoreId, $cursor): array {
                return $this->stepLocked($restoreId, $cursor);
            });
        }
        return $this->stepLocked($restoreId, $cursor);
    }

    /** @param array<string,mixed> $cursor @return array<string,mixed> */
    private function stepLocked(string $restoreId, array $cursor): array
    {
        if (PHP_INT_SIZE < 8 || preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            throw new \RuntimeException('A 64-bit server and valid restore point are required for the download.');
        }
        $this->storage->ensure();
        $root = $this->storage->baseDir() . '/restore-points';
        $final = $root . '/' . $restoreId;
        $staging = $root . '/.scope-download-' . $restoreId;
        if (is_link($root) || is_link($final) || is_link($staging)) {
            throw new \RuntimeException('The private restore download path is unsafe.');
        }
        $plan = $this->planProvider !== null
            ? call_user_func($this->planProvider, $restoreId)
            : $this->catalog->scopedSetupDownloadPlan($restoreId);
        if (!is_array($plan) || count($plan) < 2 || count($plan) > 3) {
            throw new \RuntimeException('The restore download plan is invalid.');
        }
        $stream = self::streamName($plan);
        $recoverCompanionOnly = false;
        if (is_dir($final)) {
            $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage));
            $manifestPath = $this->storage->requiredSensitiveFile($final . '/manifest.json');
            $manifestHash = is_file($manifestPath) ? hash_file('sha256', $manifestPath) : false;
            $receiptPath = $this->storage->requiredSensitiveFile($final . '/setup-scope.receipt');
            $receiptHash = is_file($receiptPath) ? hash_file('sha256', $receiptPath) : false;
            if (is_string($manifestHash) && is_string($receiptHash)
                && hash_equals((string) $plan[0]['hash'], $manifestHash) && hash_equals((string) $plan[1]['hash'], $receiptHash)) {
                if (count($plan) === 2 && $manager->completedSetupManifest($restoreId) !== []) {
                    return ['status' => 'completed', 'cursor' => $cursor];
                }
                if ($stream !== '') {
                    self::checkStreamDescriptor($manager->completedSetupManifest($restoreId), $plan[2]);
                    $this->finishStreamLink($staging, $final, $stream);
                    // Recover an interrupted publication without touching an unrelated local file.
                    if (($cursor['index'] ?? 0) === 3 && is_file($final . '/' . $stream)
                        && !is_file($this->storage->requiredSensitiveFile($staging . '/' . $stream))) {
                        self::verifyFile($final . '/' . $stream, $plan[2]);
                        return ['status' => 'completed', 'cursor' => $cursor];
                    }
                }
                $recoverCompanionOnly = count($plan) === 3;
            }
            if (!$recoverCompanionOnly) {
                throw new \RuntimeException('A different or incomplete local restore point exists. Review it before downloading.');
            }
        }
        $encoded = wp_json_encode($plan);
        if (!is_string($encoded)) {
            throw new \RuntimeException('The restore download plan is invalid.');
        }
        $planHash = hash('sha256', $encoded);
        $newCursor = $cursor === [];
        $upgrade = !$newCursor && is_string($cursor['plan_hash'] ?? null)
            && $cursor['plan_hash'] !== $planHash && self::matchesLegacyPlan($plan, $cursor['plan_hash']);
        if ($newCursor || $upgrade) {
            // An MD5 digest cannot be resumed as SHA-256. Retain the existing pin obligation.
            $pin = $cursor['download_pinned_database_id'] ?? null;
            $cursor = ['plan_hash' => $planHash, 'index' => $recoverCompanionOnly ? 2 : 0, 'offset' => 0, 'digest' => []];
            if ($pin !== null) {
                $cursor['download_pinned_database_id'] = $pin;
            }
            if ($recoverCompanionOnly) {
                $cursor['phase'] = 'verify_existing';
            }
        }
        if (!isset($cursor['plan_hash'], $cursor['index'], $cursor['offset'], $cursor['digest'])
            || !is_string($cursor['plan_hash']) || !hash_equals($planHash, $cursor['plan_hash'])
            || !is_int($cursor['index']) || !is_int($cursor['offset']) || !is_array($cursor['digest'])
            || $cursor['index'] < 0 || $cursor['index'] > count($plan) || $cursor['offset'] < 0) {
            throw new \RuntimeException('The restore download checkpoint is invalid.');
        }
        if ($stream === '' && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') === true && count($plan) === 3) {
            $name = (string) ($plan[2]['name'] ?? '');
            if (preg_match('/^(?:[a-f0-9]{32}-)?(db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32})\.zip$/D', $name, $matches) !== 1) {
                throw new \RuntimeException('The remote setup archive identity is invalid.');
            }
            $databaseId = $matches[1];
            if (!$newCursor && ($cursor['download_pinned_database_id'] ?? null) !== $databaseId) {
                throw new \RuntimeException('The remote setup archive pin binding is unavailable.');
            }
            $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
            $operation = SetupDownloadPin::operationId($restoreId);
            $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operation, $newCursor): void {
                if ($newCursor) { $registry->pin($databaseId, $operation, 'remote_restore'); }
                elseif (!$registry->hasPin($databaseId, $operation)) { throw new \RuntimeException('The remote setup archive pin is unavailable.'); }
            });
            $cursor['download_pinned_database_id'] = $databaseId;
        }
        if (($cursor['phase'] ?? '') === 'verify_existing') {
            $local = $stream !== '' ? $final . '/' . $stream
                : $this->storage->requiredSensitiveFile($this->storage->baseDir() . '/db-backups/' . FileStorage::logicalFilename($plan[2]['name']));
            $result = $this->verifyExistingArchive($local, $plan[2], $cursor);
            // Without matching local metadata we can reuse a byte-identical archive, never replace a different one.
            if (!$recoverCompanionOnly && !empty($result['cursor']['replace_existing'])) {
                throw new \RuntimeException('An existing visitor backup requires review before replacement.');
            }
            if ($result['status'] !== 'verified') {
                return $result;
            }
            if ($recoverCompanionOnly) {
                // A same-size edit within one timestamp tick can evade the per-range stat check.
                self::verifyFile($local, $plan[2]);
                if ($manager->completedSetupManifest($restoreId) === []) {
                    throw new \RuntimeException('The local setup restore point failed authentication.');
                }
                return ['status' => 'completed', 'cursor' => $result['cursor']];
            }
            $cursor = $result['cursor'];
            $cursor['index'] = count($plan);
            $cursor['reuse_existing'] = true;
        }
        if (!is_dir($staging) && !wp_mkdir_p($staging)) {
            throw new \RuntimeException('Could not create the private restore download directory.');
        }
        if (is_link($staging) || realpath(dirname($staging)) !== realpath($root)) {
            throw new \RuntimeException('The private restore download directory is unsafe.');
        }
        if ($cursor['index'] >= count($plan)) {
            return $this->publish($restoreId, $staging, $final, $plan, $cursor);
        }
        $item = $plan[$cursor['index']];
        $name = (string) $item['name'];
        $target = $this->storage->requiredSensitiveFile($staging . '/' . $name, true);
        if (is_link($target) || $cursor['offset'] > (int) $item['size']) {
            throw new \RuntimeException('The restore download checkpoint is unsafe.');
        }
        if ($cursor['digest'] === []) {
            if ($cursor['offset'] !== 0) {
                throw new \RuntimeException('The restore download digest is missing.');
            }
            $cursor['digest'] = PortableDigest::create((string) $item['algorithm']);
        }
        if ((int) ($cursor['digest']['bytes'] ?? -1) !== $cursor['offset']
            || (string) ($cursor['digest']['algorithm'] ?? '') !== (string) $item['algorithm']) {
            throw new \RuntimeException('The restore download digest is invalid.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Appends to a private bounded-download checkpoint.
        $handle = fopen($target, 'c+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Could not open the private restore download.');
        }
        try {
            $stat = fstat($handle);
            if (($name === $stream && !@chmod($target, 0600)) || !is_array($stat) || (int) $stat['size'] < $cursor['offset']
                || !ftruncate($handle, $cursor['offset']) || fseek($handle, $cursor['offset']) !== 0) {
                throw new \RuntimeException('The restore download checkpoint does not match its file.');
            }
            if (PHP_VERSION_ID >= 70400 && PHP_VERSION_ID < 80000) {
                // PHP 7.4 can retain the pre-truncation size if the range request pauses.
                clearstatcache(true, $target);
            }
            $result = $this->rangeFetcher !== null
                ? call_user_func($this->rangeFetcher, (string) $item['id'], $cursor['offset'], (int) $item['size'])
                : $this->drive->downloadFileRange((string) $item['id'], $cursor['offset'], (int) $item['size']);
            if (empty($result['ok'])) {
                return ['status' => 'paused', 'message' => 'Google Drive download paused. Retry when the connection is available.', 'cursor' => $cursor];
            }
            $body = (string) ($result['body'] ?? '');
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Writes one verified provider range to a private resumable checkpoint.
            if ($body === '' || fwrite($handle, $body) !== strlen($body) || !fflush($handle)) {
                throw new \RuntimeException('Could not write the private restore download.');
            }
            if (function_exists('fsync') && !fsync($handle)) {
                throw new \RuntimeException('Could not commit the private restore download.');
            }
            $cursor['digest'] = PortableDigest::update($cursor['digest'], $body);
            $cursor['offset'] += strlen($body);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the private download checkpoint.
            fclose($handle);
        }
        if ($cursor['offset'] === (int) $item['size']) {
            if (!hash_equals((string) $item['hash'], PortableDigest::finish($cursor['digest']))) {
                throw new \RuntimeException('A downloaded restore file failed its integrity check.');
            }
            $cursor['index']++;
            $cursor['offset'] = 0;
            $cursor['digest'] = [];
            if ($cursor['index'] === 2 && count($plan) === 3 && $stream === '') {
                $cursor['phase'] = 'verify_existing';
            }
        }
        return ['status' => 'running', 'cursor' => $cursor];
    }

    /** Only the former database ZIP digest selection may differ. */
    public static function matchesLegacyPlan(array $plan, string $prior): bool
    {
        if (($plan[2]['algorithm'] ?? '') !== 'sha256' || substr($plan[2]['name'], -4) !== '.zip'
            || !isset($plan[2]['md5']) || preg_match('/^[a-f0-9]{32}$/D', $plan[2]['md5']) !== 1) {
            return false;
        }
        $plan[2]['algorithm'] = 'md5';
        $plan[2]['hash'] = $plan[2]['md5'];
        $old = wp_json_encode($plan);
        return is_string($old) && hash_equals($prior, hash('sha256', $old));
    }

    /** @param array<string,mixed> $item @param array<string,mixed> $cursor @return array<string,mixed> */
    private function verifyExistingArchive(string $path, array $item, array $cursor): array
    {
        if (is_link($path)) {
            throw new \RuntimeException('The local visitor backup path is unsafe.');
        }
        if (!is_file($path)) {
            $cursor['phase'] = 'download';
            $cursor['offset'] = 0;
            $cursor['digest'] = [];
            return ['status' => 'running', 'cursor' => $cursor];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Reads a private archive in bounded resumable chunks.
        $handle = fopen($path, 'rb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The local visitor backup cannot be checked.');
        }
        try {
            $stat = fstat($handle);
            if (!is_array($stat)) {
                throw new \RuntimeException('The local visitor backup cannot be checked.');
            }
            $identity = self::fileIdentity($stat);
            if (isset($cursor['local_identity']) && (!is_string($cursor['local_identity']) || !hash_equals($cursor['local_identity'], $identity))) {
                throw new \RuntimeException('The local visitor backup changed while it was being checked.');
            }
            $cursor['local_identity'] = $identity;
            if ($cursor['digest'] === []) {
                if ($cursor['offset'] !== 0) {
                    throw new \RuntimeException('The local visitor backup checkpoint is invalid.');
                }
                $cursor['digest'] = PortableDigest::create($item['algorithm']);
            }
            if (($cursor['digest']['algorithm'] ?? '') !== $item['algorithm'] || (int) ($cursor['digest']['bytes'] ?? -1) !== $cursor['offset']
                || $cursor['offset'] > (int) $stat['size'] || fseek($handle, $cursor['offset']) !== 0) {
                throw new \RuntimeException('The local visitor backup checkpoint is invalid.');
            }
            $length = min(1048576, (int) $stat['size'] - $cursor['offset']);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Reads at most one MiB from a private local backup.
            $chunk = $length > 0 ? fread($handle, $length) : '';
            if (!is_string($chunk) || strlen($chunk) !== $length) {
                throw new \RuntimeException('The local visitor backup could not be checked.');
            }
            $cursor['digest'] = PortableDigest::update($cursor['digest'], $chunk);
            $cursor['offset'] += $length;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the bounded local archive read.
            fclose($handle);
        }
        if ($cursor['offset'] < (int) $stat['size']) {
            return ['status' => 'running', 'cursor' => $cursor];
        }
        $cursor['local_hash'] = PortableDigest::finish($cursor['digest']);
        if ($cursor['offset'] === (int) $item['size'] && hash_equals((string) $item['hash'], $cursor['local_hash'])) {
            return ['status' => 'verified', 'cursor' => $cursor];
        }
        $cursor['phase'] = 'download';
        $cursor['replace_existing'] = true;
        $cursor['offset'] = 0;
        $cursor['digest'] = [];
        return ['status' => 'running', 'cursor' => $cursor];
    }

    private static function fileIdentity(array $stat): string
    {
        return hash('sha256', implode(':', [$stat['dev'], $stat['ino'], $stat['size'], $stat['mtime'], $stat['ctime']]));
    }

    /** The range digest covers provider responses. Check the actual bytes again at publication. */
    private static function verifyFile(string $path, array $item): void
    {
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path) || filesize($path) !== $item['size']
            || hash_file($item['algorithm'], $path) !== $item['hash']) {
            throw new \RuntimeException('A downloaded restore file failed its integrity check.');
        }
    }

    /** Verify the companion before auto mode commits to restoring from local storage. */
    public static function verifyLocalStream(string $directory, array $manifest): void
    {
        [$name, $archive] = BackupStorageManager::scopedStream($manifest, (string) ($manifest['setup_mode'] ?? ''));
        if ($name !== '') {
            self::verifyFile($directory . '/' . $name, [
                'size' => $archive['size'] ?? -1, 'algorithm' => 'sha256', 'hash' => $archive['sha256'] ?? '',
            ]);
        }
    }

    private static function checkStreamDescriptor(array $manifest, array $item): void
    {
        [$name, $archive] = BackupStorageManager::scopedStream($manifest, (string) ($manifest['setup_mode'] ?? ''));
        if ($name !== $item['name'] || ($archive['size'] ?? null) !== $item['size']
            || ($archive['sha256'] ?? null) !== $item['hash'] || $item['algorithm'] !== 'sha256') {
            throw new \RuntimeException('The encrypted archive does not match the signed restore point.');
        }
    }

    private function verifyStagedPoint(string $restoreId, string $staging, array $plan, RestorePointManager $manager): void
    {
        $path = $this->storage->requiredSensitiveFile($staging . '/manifest.json');
        self::verifyFile($path, $plan[0]);
        self::verifyFile($this->storage->requiredSensitiveFile($staging . '/setup-scope.receipt'), $plan[1]);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Size checked against the bounded, authenticated catalog.
        $manifest = Json::decodeArrayRaw(file_get_contents($path), $plan[0]['size']);
        $events = $manifest['scope_events']['status'] ?? '';
        $database = $manifest['database_backup'] ?? [];
        $zip = isset($plan[2]) && self::streamName($plan) === '';
        if (!is_array($manifest) || !$manager->verifyDownloadedManifest($manifest, $restoreId)
            || !empty($manifest['truncated']) || ($manifest['snapshot_scope'] ?? '') !== 'setup_changes'
            || ($manifest['scope_status'] ?? '') !== 'sealed'
            || ($manifest['scope_receipt']['size'] ?? null) !== $plan[1]['size']
            || ($manifest['scope_receipt']['sha256'] ?? null) !== $plan[1]['hash']
            || !in_array($events, ['captured', 'captured_empty', 'unchanged'], true)
            || ($events === 'captured') !== $zip
            || ($zip && (empty($database['ok']) || ($database['backup_id'] ?? '') . '.zip' !== FileStorage::logicalFilename($plan[2]['name'])))
            || (empty($manifest['include_database']) && ($events !== 'unchanged' || !empty($database)
                || !RestorePointManager::isRuntimeScopedMode((string) ($manifest['setup_mode'] ?? ''))))) {
            throw new \RuntimeException('The downloaded setup restore point failed authentication.');
        }
        if (self::streamName($plan) !== '') {
            self::checkStreamDescriptor($manifest, $plan[2]);
        }
        (new SetupScopeJournal($this->storage, (string) wp_salt('auth')))->assertSealedDownload($restoreId);
    }

    /** @param array<int,array<string,mixed>> $plan @param array<string,mixed> $cursor @return array<string,mixed> */
    private function publish(string $restoreId, string $staging, string $final, array $plan, array $cursor): array
    {
        $stream = self::streamName($plan);
        $manager = new RestorePointManager($this->storage, new DatabaseBackupManager(null, $this->storage));
        if (!is_dir($final)) {
            $this->verifyStagedPoint($restoreId, $staging, $plan, $manager);
        }
        if ($stream !== '') {
            self::verifyFile($this->storage->requiredSensitiveFile($staging . '/' . $stream), $plan[2]);
        }
        if ($stream !== '' && is_dir($final)) {
            $from = $this->storage->requiredSensitiveFile($staging . '/' . $stream);
            $to = $final . '/' . $stream;
            $previous = $this->storage->requiredSensitiveFile($staging . '/' . $stream . '.previous', true);
            clearstatcache(true, $to);
            if (is_link($from) || !is_file($from) || is_link($to)) {
                throw new \RuntimeException('The encrypted archive path is unsafe.');
            }
            $preserved = is_file($to);
            if ($preserved) {
                self::preserveArchive($to, $previous, $plan[2], $cursor);
            }
            if (!@link($from, $to)) {
                if ($preserved && !file_exists($to) && !is_link($to)) {
                    @rename($previous, $to);
                }
                throw new \RuntimeException('The encrypted archive could not be published without replacing local data.');
            }
            $this->finishStreamLink($staging, $final, $stream);
        }
        foreach ($plan as $item) {
            $name = (string) $item['name'];
            if (substr($name, -4) !== '.zip') {
                continue;
            }
            $source = $this->storage->requiredSensitiveFile($staging . '/' . $name);
            $target = $this->storage->requiredSensitiveFile($this->storage->baseDir() . '/db-backups/' . FileStorage::logicalFilename($name), true);
            $experimental = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') === true;
            $install = function () use ($source, $target, $staging, $name, $cursor, $experimental, $item): void {
                clearstatcache();
                if (is_link($source) || is_link($target)) {
                    throw new \RuntimeException('The visitor backup path is unsafe.');
                }
                if (!empty($cursor['reuse_existing']) || !is_file($source)) {
                    // Also covers a retry after installing the ZIP but before publishing the directory.
                    self::verifyFile($target, $item);
                    return;
                }
                self::verifyFile($source, $item);
                $previous = $this->storage->requiredSensitiveFile($staging . '/' . $name . '.previous', true);
                clearstatcache(true, $target);
                if (is_file($target)) {
                    self::preserveArchive($target, $previous, $item, $cursor);
                }
                if (!is_file($target)) {
                    // Linking in experimental mode refuses to overwrite a destination created concurrently.
                    $published = is_file($source) && ($experimental ? @link($source, $target) : rename($source, $target));
                    if (!$published) {
                        throw new \RuntimeException('The visitor backup could not be installed.');
                    }
                    if ($experimental && !unlink($source)) { throw new \RuntimeException('The downloaded archive checkpoint could not be finalized.'); }
                }
            };
            if ($experimental) {
                $databaseId = (string) ($cursor['download_pinned_database_id'] ?? '');
                if (FileStorage::logicalFilename($name) !== $databaseId . '.zip') { throw new \RuntimeException('The downloaded archive does not match its pin.'); }
                $operation = SetupDownloadPin::operationId($restoreId);
                $pins = new ArchivePinRegistry($this->storage, (string) wp_salt('auth'));
                $pins->withExclusiveLock(static function (ArchivePinRegistry $registry) use ($databaseId, $operation, $restoreId, $source, $target, $install): void {
                    if (!$registry->hasPin($databaseId, $operation)) { throw new \RuntimeException('The setup download pin is unavailable.'); }
                    if (is_file($source) && is_file($target) && $registry->setupDownloadBlocked($databaseId, $restoreId)) {
                        throw new \RuntimeException('The existing archive is in use and cannot be replaced.');
                    }
                    $install();
                });
            } else {
                $install();
            }
        }
        if (!is_dir($final)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publishes the verified private restore directory without overwriting another point.
            if (file_exists($final) || !rename($staging, $final)) {
                throw new \RuntimeException('The downloaded restore point could not be installed.');
            }
        }
        if ($manager->completedSetupManifest($restoreId) === []) {
            throw new \RuntimeException('The downloaded setup restore point failed authentication.');
        }
        return ['status' => 'completed', 'cursor' => $cursor];
    }

    private static function preserveArchive(string $target, string $previous, array $item, array $cursor): void
    {
        if (empty($cursor['replace_existing']) || file_exists($previous) || is_link($previous)) {
            throw new \RuntimeException('An existing backup requires review before replacement.');
        }
        if (is_link($target) || !is_string($cursor['local_hash'] ?? null)
            || $cursor['local_hash'] !== hash_file($item['algorithm'], $target)) {
            throw new \RuntimeException('The local backup changed before replacement.');
        }
        clearstatcache(true, $target);
        $stat = lstat($target);
        if (!is_array($stat) || ($cursor['local_identity'] ?? '') !== self::fileIdentity($stat)) {
            throw new \RuntimeException('The local backup changed before replacement.');
        }
        if (!rename($target, $previous)) {
            throw new \RuntimeException('The existing backup could not be preserved.');
        }
    }

    private static function streamName(array $plan): string
    {
        $name = (string) ($plan[2]['name'] ?? '');
        return in_array($name, [NativePackageArchive::FILE, ScopedFileStream::FILE], true) ? $name : '';
    }

    private function finishStreamLink(string $staging, string $final, string $name): void
    {
        $source = $this->storage->requiredSensitiveFile($staging . '/' . $name);
        $target = $final . '/' . $name;
        clearstatcache(true, $target);
        $local = @lstat($target);
        if (!is_array($local) || $local['nlink'] === 1) {
            return;
        }
        $staged = @lstat($source);
        if (!is_array($staged) || $local['dev'] !== $staged['dev'] || $local['ino'] !== $staged['ino'] || !@unlink($source)) {
            throw new \RuntimeException('The encrypted archive publication could not be finalized.');
        }
        @rmdir($staging);
    }
}
