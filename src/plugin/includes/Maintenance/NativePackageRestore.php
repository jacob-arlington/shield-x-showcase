<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.file_system_operations_touch,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- A coordinated local restore needs exclusive streams and atomic replacement, plus exact modes, mtimes, and nonrecursive directory cleanup.

/** Restore a package manifest and its authenticated file chunks in bounded steps. */
final class NativePackageRestore
{
    private const BLOCK_BYTES = 262144;
    private const ZIP_ENTRY_BATCH_BYTES = 2097152;
    private $capture;
    private $snapshots;

    public function __construct(NativePackageCapture $capture, TargetedFileSnapshot $snapshots)
    {
        $this->capture = $capture;
        $this->snapshots = $snapshots;
    }

    public static function fromWordPress(): self
    {
        return new self(NativePackageCapture::fromWordPress(),
            new TargetedFileSnapshot(FileStorage::fromWordPress(), WordPressPaths::root(), (string) wp_salt('auth')));
    }

    public static function publish(string $captureId): string
    {
        $reference = NativePackageCapture::fromWordPress()->reference($captureId);
        $key = 'shieldx_native_package_point_' . $captureId;
        $manager = RestorePointManager::fromWordPress();
        $saved = self::linkedPoint($captureId);
        if ($saved !== '') {
            $manifest = $manager->completedSetupManifest($saved);
            if (($manifest['scope_package_update']['stream'] ?? null) === $reference) {
                return $saved;
            }
        }
        $before = $reference['scope'] + ['stream' => $reference];
        $point = ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::PACKAGE_UPDATE, PackageUpdateBackup::COMPONENT, $before, ['stream' => $reference], 0);
        try {
            SetupScopeJournal::fromWordPress()->complete($point['id'], PackageUpdateBackup::COMPONENT, ['stream' => $reference]);
            ScopedChangeBackup::seal($point['id']);
            if (!update_option($key, $point['id'], false)) {
                throw new \RuntimeException('The package restore point could not be linked to its update.');
            }
            return $point['id'];
        } finally {
            fclose($point['lock']);
        }
    }

    public static function linkedPoint(string $captureId): string
    {
        if (preg_match('/^update-[a-f0-9]{32}$/D', $captureId) !== 1) {
            return '';
        }
        $id = get_option('shieldx_native_package_point_' . $captureId, '');
        return is_string($id) && preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) === 1 ? $id : '';
    }

    public function step(string $restoreId, array $reference, array $cursor): array
    {
        if (!function_exists('fsync') || $this->capture->reference((string) ($reference['job_id'] ?? '')) !== $reference
            || !preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId)) {
            throw new \RuntimeException('The package restore does not match an authenticated backup.');
        }
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = PackageUpdateBackup::lock($storage, $reference['scope'], 5000);
        $directory = $storage . '/restore-package-' . $restoreId;
        try {
            $base = PackageUpdateBackup::base($reference['scope']);
            if ($cursor === []) {
                $cursor = ['phase' => 'preflight', 'index' => 0, 'chain' => str_repeat('0', 64)];
            }
            if ($cursor['phase'] === 'cleanup') {
                return $this->removeNewDirectory($reference, $cursor, $base);
            }
            if ($cursor['index'] >= $reference['entries']) {
                return $this->nextPhase($reference, $cursor, $directory);
            }
            $entry = $this->capture->record($reference['job_id'], $cursor['index']);
            $path = PackageUpdateBackup::safePath($base, $entry['path']);
            if ($cursor['phase'] === 'preflight' && isset($cursor['archive'])) {
                return $this->verifyBeforeImage($reference, $entry, $path, $directory, $cursor);
            }
            if ($cursor['phase'] === 'apply' && $entry['kind'] === 'file' && isset($cursor['stage'])) {
                return $this->continueFile($reference, $entry, $path, $directory, $cursor);
            }
            $stat = self::stamp($path, $entry['kind']);
            if ($entry['kind'] === 'directory') {
                return $this->directoryStep($entry, $path, $stat, $cursor);
            }
            $reading = self::readBlock($path, $stat, $cursor['reading'] ?? []);
            if (!$reading['done']) {
                $cursor['reading'] = $reading;
                return $cursor;
            }
            return $this->fileStep($reference, $entry, $path, $stat, $reading['hash'], $directory, $cursor);
        } catch (\Throwable $error) {
            $this->clearRollbackZip($directory);
            throw $error;
        } finally {
            fclose($lock);
        }
    }

    private function fileStep(array $reference, array $entry, string $path, ?array $stat, ?string $hash, string $directory, array $cursor): array
    {
        if ($cursor['phase'] === 'preflight') {
            if ($hash !== $entry['intent_sha256'] && $hash !== $entry['before_sha256']) {
                throw new \RuntimeException('A selected package file changed after the update.');
            }
            if ($entry['before'] !== null && $hash !== $entry['before_sha256']) {
                $cursor['archive'] = ['block' => 0, 'offset' => 0, 'digest' => PortableDigest::create('sha256'), 'target' => $stat];
                unset($cursor['reading']);
                return $cursor;
            }
            return $this->advanceEntry($cursor, $entry);
        }
        if ($hash === $entry['before_sha256']) {
            return $this->advanceEntry($cursor, $entry);
        }
        if ($cursor['phase'] !== 'apply' || $hash !== $entry['intent_sha256']) {
            throw new \RuntimeException('A selected package file changed during the restore.');
        }
        if ($entry['before'] === null) {
            $cursor['stage'] = ['phase' => 'remove', 'target' => $stat, 'parent' => ScopedLocalFile::parentIdentity($path)];
            return $cursor;
        }
        self::ensureWorkspace($directory);
        $metadata = $stat ?? $entry['before'];
        $parent = ScopedLocalFile::parentIdentity($path);
        $current = self::stamp($path, 'file');
        if ($current !== $stat) {
            throw new \RuntimeException('The selected file changed before its restore could start.');
        }
        $cursor['stage'] = [
            'phase' => 'build', 'name' => 'file-' . bin2hex(random_bytes(16)), 'target' => $stat, 'parent' => $parent,
            'size' => $entry['before']['size'], 'offset' => 0, 'block' => 0,
            'mode' => $metadata['mode'] & 0777, 'uid' => $metadata['uid'], 'gid' => $metadata['gid'],
        ];
        return $cursor;
    }

    private function verifyBeforeImage(array $reference, array $entry, string $path, string $directory, array $cursor): array
    {
        $archive = $cursor['archive'];
        if (self::stamp($path, 'file') !== $archive['target']) {
            throw new \RuntimeException('A selected package file changed during restore preflight.');
        }
        if ($archive['block'] === 0 && $entry['before']['size'] <= self::ZIP_ENTRY_BATCH_BYTES
            && ($tree = $this->prepareRollbackZip($reference, $directory)) !== '') {
            $entryStream = self::openBeforeFile($tree, $reference, $entry);
            try {
                $digest = hash_init('sha256');
                $size = hash_update_stream($digest, $entryStream, $entry['before']['size'] + 1);
                if ($size !== $entry['before']['size'] || hash_final($digest) !== $entry['before_sha256']
                    || self::stamp($path, 'file') !== $archive['target']) {
                    throw new \RuntimeException('A rollback ZIP member failed preflight verification.');
                }
            } finally {
                fclose($entryStream);
            }
            return $this->advanceEntry($cursor, $entry);
        }
        $snapshot = $this->snapshot($reference, $entry);
        $size = $entry['before']['size'];
        if ($archive['block'] === 0 && $archive['offset'] === 0) {
            $digest = $this->snapshots->packageArchiveDigest($entry['snapshot']);
            if ($digest !== null) {
                if ($digest !== $entry['before_sha256'] || self::stamp($path, 'file') !== $archive['target']) {
                    throw new \RuntimeException('The encrypted package file or restore target failed preflight verification.');
                }
                return $this->advanceEntry($cursor, $entry);
            }
        }
        if ($archive['block'] < $snapshot['chunks']) {
            $bytes = $this->snapshots->readChunk($entry['snapshot'], $archive['block']);
            if (strlen($bytes) !== min(self::BLOCK_BYTES, $size - $archive['offset'])) {
                throw new \RuntimeException('An encrypted package backup block was incomplete.');
            }
            $archive['digest'] = PortableDigest::update($archive['digest'], $bytes);
            $archive['offset'] += strlen($bytes);
            $archive['block']++;
        }
        if ($archive['block'] === $snapshot['chunks']) {
            if ($archive['offset'] !== $size || PortableDigest::finish($archive['digest']) !== $entry['before_sha256']) {
                throw new \RuntimeException('The encrypted package file failed restore preflight verification.');
            }
            return $this->advanceEntry($cursor, $entry);
        }
        $cursor['archive'] = $archive;
        return $cursor;
    }

    private function continueFile(array $reference, array $entry, string $path, string $directory, array $cursor): array
    {
        $stage = $cursor['stage'];
        ScopedLocalFile::assertParent($path, $stage['parent']);
        if ($stage['phase'] === 'remove') {
            $current = self::stamp($path, 'file');
            if ($current !== null && ($current !== $stage['target'] || !@unlink($path))) {
                throw new \RuntimeException('A selected package file could not be removed safely.');
            }
            self::invalidate($path);
            return $this->advanceEntry($cursor, $entry);
        }
        if (!preg_match('/^file-[a-f0-9]{32}$/D', (string) ($stage['name'] ?? '')) || is_link($directory) || !is_dir($directory)) {
            throw new \RuntimeException('The private package restore file is unsafe.');
        }
        $file = $directory . '/' . $stage['name'];
        if ($stage['phase'] === 'publish') {
            if (!$this->publishFile($file, $path, $stage)) {
                $cursor['stage']['volume_stamp'] = $this->stageOnTargetVolume($file, $path, $stage, $entry['before_sha256']);
                $cursor['stage']['phase'] = 'publish_on_target_volume';
                return $cursor;
            }
            return $this->advanceEntry($cursor, $entry);
        }
        if ($stage['phase'] === 'publish_on_target_volume') {
            PackageRestorePublication::publish($path, $stage);
            $private = self::stamp($file, 'file');
            if ($private !== null && ($private !== $stage['stamp'] || !@unlink($file))) {
                throw new \RuntimeException('The private package staging file could not be cleared safely.');
            }
            return $this->advanceEntry($cursor, $entry);
        }
        if (self::stamp($path, 'file') !== $stage['target']) {
            throw new \RuntimeException('A selected package file changed while preparing its previous contents.');
        }
        if ($stage['phase'] === 'build') {
            return $this->buildFile($reference, $entry, $file, $cursor);
        }
        if ($stage['phase'] !== 'readback') {
            throw new \RuntimeException('The private package restore checkpoint is invalid.');
        }
        $stamp = self::stamp($file, 'file');
        if ($stamp === null || $stamp !== $stage['stamp']) {
            throw new \RuntimeException('The private package restore file cannot be verified.');
        }
        $reading = self::readBlock($file, $stamp, $stage['reading'] ?? []);
        if ($reading['done']) {
            if ($reading['hash'] !== $entry['before_sha256']) {
                throw new \RuntimeException('The assembled previous file failed verification.');
            }
            $cursor['stage']['phase'] = 'publish';
            unset($cursor['stage']['reading']);
        } else {
            $cursor['stage']['reading'] = $reading;
        }
        return $cursor;
    }

    private function buildFile(array $reference, array $entry, string $file, array $cursor): array
    {
        $stage = $cursor['stage'];
        if (is_link($file) || (file_exists($file) && !is_file($file)) || !($handle = @fopen($file, 'c+b'))) {
            throw new \RuntimeException('The private package restore file could not be opened.');
        }
        try {
            $stat = fstat($handle);
            if (!is_array($stat) || $stat['uid'] !== $stage['uid'] || $stat['gid'] !== $stage['gid']
                || $stat['nlink'] !== 1
                || (isset($stage['inode']) && $stat['ino'] !== $stage['inode'])
                || $stat['size'] < $stage['offset'] || !@chmod($file, 0600)
                || !ftruncate($handle, $stage['offset']) || fseek($handle, $stage['offset']) !== 0) {
                throw new \RuntimeException('The private package restore file or its filesystem changed.');
            }
            $stage['inode'] = $stat['ino'];
            $tree = $stage['offset'] === 0 && $stage['size'] <= self::ZIP_ENTRY_BATCH_BYTES && !isset($stage['digest'])
                ? $this->prepareRollbackZip($reference, dirname($file)) : '';
            if ($tree !== '') {
                $entryStream = self::openBeforeFile($tree, $reference, $entry);
                try {
                    if (stream_copy_to_stream($entryStream, $handle, $stage['size'] + 1) !== $stage['size']) {
                        throw new \RuntimeException('The rollback ZIP member could not be staged completely.');
                    }
                } finally {
                    fclose($entryStream);
                }
                $stage['offset'] = $stage['size'];
            } else {
                $saved = $this->snapshot($reference, $entry);
                $deadline = microtime(true) + 1.0;
                while ($stage['block'] < $saved['chunks']) {
                    $bytes = $this->snapshots->readChunk($entry['snapshot'], $stage['block']);
                    if (strlen($bytes) !== min(self::BLOCK_BYTES, $stage['size'] - $stage['offset'])
                        || fwrite($handle, $bytes) !== strlen($bytes)) {
                        throw new \RuntimeException('The previous file could not be staged completely.');
                    }
                    $stage['offset'] += strlen($bytes);
                    $stage['block']++;
                    // Finish a rolling digest if an older release already checkpointed this build.
                    if (isset($stage['digest'])) {
                        $stage['digest'] = PortableDigest::update($stage['digest'], $bytes);
                    }
                    if (microtime(true) >= $deadline) {
                        break;
                    }
                }
            }
            if (!fflush($handle) || !function_exists('fsync') || !fsync($handle)) {
                throw new \RuntimeException('The previous file could not be synchronized.');
            }
            if ($tree !== '' || $stage['block'] === $saved['chunks']) {
                // The mandatory readback hashes the entire staged file before atomic publication.
                if ($stage['offset'] !== $stage['size'] || (isset($stage['digest']) && PortableDigest::finish($stage['digest']) !== $entry['before_sha256'])
                    || !@chmod($file, $stage['mode']) || !@touch($file, $entry['before']['mtime']) || !fsync($handle)) {
                    throw new \RuntimeException('The previous file bytes or metadata could not be verified.');
                }
                $stage['stamp'] = self::stamp($file, 'file');
                $stage['phase'] = 'readback';
                unset($stage['digest']);
            }
        } finally {
            fclose($handle);
        }
        $cursor['stage'] = $stage;
        return $cursor;
    }

    private static function ensureWorkspace(string $directory): void
    {
        if (!is_dir($directory) && !@mkdir($directory, 0700)) {
            throw new \RuntimeException('Private package restore staging is unavailable.');
        }
        if (is_link($directory) || (fileperms($directory) & 0077) !== 0) {
            throw new \RuntimeException('Private package restore staging is unsafe.');
        }
    }

    private function prepareRollbackZip(array $reference, string $directory): string
    {
        $descriptor = $reference['rollback_zip'] ?? null;
        if (!is_array($descriptor) || !extension_loaded('zip')) {
            return '';
        }
        $tree = $directory . '/zip-tree';
        if (is_dir($tree) && !is_link($tree)) {
            self::ensureWorkspace($directory);
            return $tree;
        }
        $id = $descriptor['snapshot'];
        if (preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \RuntimeException('The rollback ZIP snapshot identifier is invalid.');
        }
        $receipt = FileStorage::fromWordPress()->baseDir() . '/restore-points/targeted-files/' . $id . '/receipt.enc';
        if (!file_exists($receipt) && !is_link($receipt)) {
            // Older and downloaded restore points can still use their encrypted file records.
            return '';
        }
        self::ensureWorkspace($directory);
        $file = $directory . '/previous.zip';
        if (!file_exists($file) && !is_link($file)) {
            $this->stageRollbackZip($reference, $descriptor, $file);
        }
        $extracting = $tree . '.partial';
        self::removeExtractedTree($extracting);
        try {
            NativePackageZip::extract($file, $descriptor, $extracting);
            if (!@rename($extracting, $tree)) {
                throw new \RuntimeException('The extracted rollback ZIP could not be published to private storage.');
            }
        } finally {
            if (is_file($file) && !is_link($file)) {
                @unlink($file);
            }
            self::removeExtractedTree($extracting);
        }
        return $tree;
    }

    private function clearRollbackZip(string $directory): void
    {
        if (is_link($directory) || !is_dir($directory)) {
            return;
        }
        self::removeExtractedTree($directory . '/zip-tree');
        self::removeExtractedTree($directory . '/zip-tree.partial');
        foreach (['previous.zip', 'previous.zip.partial'] as $name) {
            $file = $directory . '/' . $name;
            if (is_file($file) && !is_link($file)) {
                @unlink($file);
            }
        }
    }

    private static function removeExtractedTree(string $path): void
    {
        if (is_link($path) || !is_dir($path)) {
            return;
        }
        @chmod($path, 0700);
        $writable = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS),
            static function (\SplFileInfo $entry): bool {
                if (!$entry->isLink() && $entry->isDir()) {
                    @chmod($entry->getPathname(), 0700);
                }
                return true;
            }
        );
        $entries = new \RecursiveIteratorIterator(
            $writable,
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($entries as $entry) {
            if (!$entry->isLink() && $entry->isDir()) {
                @rmdir($entry->getPathname());
            } else {
                @unlink($entry->getPathname());
            }
        }
        @rmdir($path);
    }

    private function stageRollbackZip(array $reference, array $descriptor, string $file): void
    {
        $id = $descriptor['snapshot'];
        $saved = $this->snapshots->inspect($id);
        if ($saved['relative'] !== 'before.zip' || $saved['backup_verification_status'] !== 'verified'
            || $saved['before']['size'] !== $descriptor['size'] || $saved['sha256'] !== $descriptor['sha256']
            || !in_array($reference['job_id'], $saved['manifest_pins'], true)) {
            throw new \RuntimeException('The encrypted rollback ZIP failed verification.');
        }
        $partial = $file . '.partial';
        if (is_link($partial) || (file_exists($partial) && (!is_file($partial) || !@unlink($partial)))) {
            throw new \RuntimeException('The interrupted rollback ZIP could not be cleared safely.');
        }
        $handle = @fopen($partial, 'x+b');
        if (!is_resource($handle)) {
            throw new \RuntimeException('The rollback ZIP could not be staged.');
        }
        try {
            try {
                if (!@chmod($partial, 0600)) {
                    throw new \RuntimeException('The rollback ZIP could not be kept private.');
                }
                for ($block = 0; $block < $saved['chunks']; $block++) {
                    $bytes = $this->snapshots->readChunk($id, $block);
                    if (fwrite($handle, $bytes) !== strlen($bytes)) {
                        throw new \RuntimeException('The rollback ZIP could not be staged completely.');
                    }
                }
                if (!fflush($handle) || !function_exists('fsync') || !fsync($handle)) {
                    throw new \RuntimeException('The rollback ZIP could not be synchronized.');
                }
            } finally {
                fclose($handle);
            }
            if (!@rename($partial, $file)) {
                throw new \RuntimeException('The rollback ZIP could not be published to private storage.');
            }
        } finally {
            if (is_file($partial) && !is_link($partial)) {
                @unlink($partial);
            }
        }
    }

    /** @return resource */
    private static function openBeforeFile(string $tree, array $reference, array $entry)
    {
        $file = PackageUpdateBackup::safePath($tree, PackageUpdateBackup::relative($reference['scope'], $entry['path']));
        $stat = self::stamp($file, 'file');
        if ($stat === null || $stat['size'] !== $entry['before']['size'] || !($stream = @fopen($file, 'rb'))) {
            throw new \RuntimeException('A file is missing from the authenticated rollback ZIP.');
        }
        return $stream;
    }

    private function publishFile(string $file, string $path, array $stage): bool
    {
        clearstatcache(true, $path);
        // If publication already happened, the private staged inode identifies our write.
        $current = @lstat($path);
        $stamp = $stage['stamp'];
        if (is_array($current) && $current['dev'] === $stamp['dev'] && $current['ino'] === $stamp['ino']) {
            if (file_exists($file) && (!is_file($file) || is_link($file) || fileinode($file) !== $stamp['ino'] || !@unlink($file))) {
                throw new \RuntimeException('A published package file could not be finalized.');
            }
        } else {
            if (self::stamp($file, 'file') !== $stamp || self::stamp($path, 'file') !== $stage['target']) {
                throw new \RuntimeException('The package file changed before it could be restored.');
            }
            if ($stage['target'] !== null && !ScopedLocalFile::canStageOnTargetVolume(dirname($file), $path, $stage)) {
                return false;
            }
            if (!($stage['target'] === null ? @link($file, $path) : @rename($file, $path))) {
                return false;
            }
            if ($stage['target'] === null && !@unlink($file)) {
                throw new \RuntimeException('The temporary package restore link could not be removed.');
            }
        }
        $published = self::stamp($path, 'file');
        foreach (['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'mtime'] as $field) {
            if (($published[$field] ?? null) !== $stamp[$field]) {
                throw new \RuntimeException('The restored package file identity could not be verified.');
            }
        }
        self::invalidate($path);
        return true;
    }

    private function stageOnTargetVolume(string $source, string $path, array $stage, string $expectedHash): array
    {
        $input = @fopen($source, 'rb');
        if (!is_resource($input)) {
            throw new \RuntimeException('The verified private package file could not be opened.');
        }
        try {
            if (self::statFields(fstat($input)) !== $stage['stamp']) {
                throw new \RuntimeException('The verified private package file changed.');
            }
            return PackageRestorePublication::stage($path, $stage, $stage['stamp']['mtime'], $expectedHash,
                static function ($output) use ($input, $stage) {
                    return stream_copy_to_stream($input, $output, $stage['size'] + 1);
                });
        } finally {
            fclose($input);
        }
    }

    private function directoryStep(array $entry, string $path, ?array $stat, array $cursor): array
    {
        if ($cursor['phase'] === 'preflight' && ($stat === null) !== ($entry['intent'] === null)
            && ($stat === null) !== ($entry['before'] === null)) {
            throw new \RuntimeException('A selected package directory changed after the update.');
        }
        if ($entry['before'] !== null && $stat === null && $cursor['phase'] !== 'preflight') {
            if ($cursor['phase'] !== 'apply' || !@mkdir($path, $entry['before']['mode'] & 0777)) {
                throw new \RuntimeException('A previous package directory could not be restored.');
            }
        }
        return $this->advanceEntry($cursor, $entry);
    }

    private function removeNewDirectory(array $reference, array $cursor, string $base): array
    {
        if ($cursor['index'] < 0) {
            return ['phase' => 'verify', 'index' => 0];
        }
        $entry = $this->capture->record($reference['job_id'], $cursor['index']);
        if ($entry['kind'] === 'directory' && $entry['before'] === null) {
            $path = PackageUpdateBackup::safePath($base, $entry['path']);
            if (self::stamp($path, 'directory') !== null) {
                // Removal is limited to empty directories, including on retries.
                @rmdir($path);
            }
        }
        $cursor['index']--;
        return $cursor;
    }

    private function nextPhase(array $reference, array $cursor, string $directory): array
    {
        if ($cursor['phase'] === 'preflight') {
            if (!hash_equals($reference['sha256'], $cursor['chain'])) {
                throw new \RuntimeException('The package restore scope failed verification.');
            }
            return ['phase' => 'apply', 'index' => 0];
        }
        if ($cursor['phase'] === 'apply') {
            return ['phase' => 'cleanup', 'index' => $reference['entries'] - 1];
        }
        if ($cursor['phase'] !== 'verify') {
            throw new \RuntimeException('The package restore phase is invalid.');
        }
        if (!is_link($directory) && is_dir($directory)) {
            $this->clearRollbackZip($directory);
            @rmdir($directory);
        }
        return ['phase' => 'completed', 'index' => $reference['entries']];
    }

    private function advanceEntry(array $cursor, array $entry): array
    {
        if ($cursor['phase'] === 'preflight') {
            $json = wp_json_encode($entry, JSON_UNESCAPED_SLASHES);
            if (!is_string($json) || $entry['previous'] !== $cursor['chain']) {
                throw new \RuntimeException('A package restore record failed verification.');
            }
            $cursor['chain'] = hash('sha256', $json);
        }
        unset($cursor['stage'], $cursor['reading'], $cursor['archive']);
        $cursor['index']++;
        return $cursor;
    }

    private function snapshot(array $reference, array $entry): array
    {
        $snapshot = $this->snapshots->inspect($entry['snapshot']);
        if ($snapshot['status'] !== 'ready' || $snapshot['backup_verification_status'] !== 'verified'
            || $snapshot['relative'] !== PackageUpdateBackup::relative($reference['scope'], $entry['path'])
            || $snapshot['sha256'] !== $entry['before_sha256'] || $snapshot['before']['size'] !== $entry['before']['size']
            || !in_array($reference['job_id'], $snapshot['manifest_pins'], true)) {
            throw new \RuntimeException('An encrypted package file backup could not be authenticated.');
        }
        return $snapshot;
    }

    private static function readBlock(string $path, ?array $stamp, array $cursor): array
    {
        if ($stamp === null && $cursor === []) {
            return ['done' => true, 'hash' => null];
        }
        if ($stamp !== null && $cursor === []) {
            $hash = NativePackageCapture::fileHash($path, $stamp, microtime(true) + 1.25, true);
            if ($hash !== '') {
                return ['done' => true, 'hash' => $hash];
            }
        }
        $cursor = $cursor ?: ['stamp' => $stamp, 'offset' => 0, 'digest' => PortableDigest::create('sha256')];
        if ($stamp === null || $cursor['stamp'] !== $stamp || !($handle = @fopen($path, 'rb'))) {
            throw new \RuntimeException('A package file changed during verification.');
        }
        try {
            $length = min(self::BLOCK_BYTES, $stamp['size'] - $cursor['offset']);
            if (self::statFields(fstat($handle)) !== $stamp || $length < 0 || fseek($handle, $cursor['offset']) !== 0
                || !is_string($bytes = $length > 0 ? fread($handle, $length) : '') || strlen($bytes) !== $length
                || self::statFields(fstat($handle)) !== $stamp || self::stamp($path, 'file') !== $stamp) {
                throw new \RuntimeException('A package file could not be read consistently.');
            }
        } finally {
            fclose($handle);
        }
        $cursor['offset'] += $length;
        $cursor['digest'] = PortableDigest::update($cursor['digest'], $bytes);
        return $cursor['offset'] === $stamp['size']
            ? ['done' => true, 'hash' => PortableDigest::finish($cursor['digest'])]
            : $cursor + ['done' => false];
    }

    private static function stamp(string $path, string $kind): ?array
    {
        $stat = PackageUpdateBackup::entry($path);
        if ($stat === null) {
            return null;
        }
        if (($stat['mode'] & 0170000) !== ($kind === 'file' ? 0100000 : 0040000)
            || ($kind === 'file' && ($stat['nlink'] !== 1 || ($stat['mode'] & 07000) !== 0))) {
            throw new \RuntimeException('A package path or its filesystem metadata changed.');
        }
        return self::statFields($stat);
    }

    private static function statFields($stat): array
    {
        return is_array($stat) ? array_intersect_key($stat,
            array_flip(['dev', 'ino', 'size', 'mode', 'nlink', 'uid', 'gid', 'mtime', 'ctime'])) : [];
    }

    private static function invalidate(string $path): void
    {
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($path, true);
        }
    }
}
