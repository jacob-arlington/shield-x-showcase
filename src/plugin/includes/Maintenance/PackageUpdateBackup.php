<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Package undo uses local operation locks, writes verified staging bytes, and manages only exact directories without recursive deletion.

/** Protect the file tree that WordPress moves and replaces during an update. */
final class PackageUpdateBackup
{
    public const COMPONENT = 'file.package_update';

    private const MAX_ENTRIES = 8192;
    private const MAX_BYTES = 50331648;
    private const BLOCK_BYTES = 2097152;
    private const MAX_GROUPED_FILE = 8388608;
    private const MAX_GROUPED_COMPRESSED_BYTES = 10485760;
    private const GROUPED_MEMORY_BUDGET = 134217728;

    public static function prepare(string $source, string $working, string $type, ?string $item, string $base, ?string $installed, bool $overwrite, string $offer = ''): array
    {
        global $wp_filesystem;
        $memoryCeiling = memory_get_usage(true) + self::GROUPED_MEMORY_BUDGET;
        $phpLimit = wp_convert_hr_to_bytes((string) ini_get('memory_limit'));
        if ($phpLimit > 0) {
            $memoryCeiling = min($memoryCeiling, $phpLimit);
        }
        if (!is_object($wp_filesystem) || get_class($wp_filesystem) !== 'WP_Filesystem_Direct') {
            throw new \RuntimeException('SHIELD-X could not verify the updater filesystem.');
        }
        $source = self::directory($source);
        $working = self::directory($working);
        $upgrade = self::directory(WordPressPaths::contentDir() . '/upgrade');
        $root = self::directory(WordPressPaths::root());
        $base = self::directory($base);
        if (strpos($working, $upgrade . '/') !== 0 || strpos($source . '/', $working . '/') !== 0
            || strpos($base, $root . '/') !== 0 || !in_array($type, ['plugin', 'theme'], true)) {
            throw new \RuntimeException('The update package or destination is outside the supported WordPress scope.');
        }
        $new = basename($source);
        self::validateName($new);
        $install = $item === null;
        $installed = $install ? $base . '/' . $new : str_replace('\\', '/', (string) $installed);
        $old = basename($installed);
        $standalone = !$install && $type === 'plugin' && strpos($item, '/') === false;
        $prefix = substr($base, strlen($root) + 1);
        $context = [
            'base' => $prefix, 'parent' => ScopedLocalFile::parentIdentity($base . '/.package-scope'),
            'label' => $type . '/' . ($item ?? $new), 'action' => $install ? 'install' : 'update',
        ];
        $storage = ScopedLocalFile::stagingDirectory();
        // The preceding ZIP verifier can hold the shared plugins lock for a four-second slice.
        // Only plugin update preparation waits. Workers and restores still fail fast.
        $lock = self::lock($storage, $context, $type === 'plugin' && !$install ? 5000 : 0);
        $remote = null;
        try {
            // A different updater may have replaced files while we waited.
            clearstatcache(true);
            ScopedLocalFile::assertParent($base . '/.package-scope', $context['parent']);
            $currentTarget = self::entry($installed);
            if (!$install) {
                if (dirname($installed) !== $base || (!$standalone && $old !== $new)
                    || ($standalone && self::entry($base . '/' . $new) !== null)) {
                    throw new \RuntimeException('The update package targets a different installed directory.');
                }
                $mainFile = $type === 'theme' ? 'style.css' : basename($item);
                if (!is_file($source . '/' . $mainFile) || is_link($source . '/' . $mainFile)) {
                    throw new \RuntimeException('The package does not contain the installed plugin or theme entry file.');
                }
            } elseif ($currentTarget !== null) {
                if (!is_dir($installed)) {
                    throw new \RuntimeException('The package destination is not a directory.');
                }
                if (!$overwrite && (new \FilesystemIterator($installed, \FilesystemIterator::SKIP_DOTS))->valid()) {
                    // Match WordPress's cleanup before handing control back to its overwrite screen.
                    $wp_filesystem->delete($working, true);
                    fclose($lock);
                    return ['occupied_destination' => $installed . '/'];
                }
            }
            self::assertNoPendingRestore($prefix, [$old, $new]);
            $remote = BackupStorageManager::requiredNativeUpdateStorage();
            $expectedType = $standalone ? 0100000 : 0040000;
            $zipTarget = $currentTarget === null ? $install : ($currentTarget['mode'] & 0170000) === $expectedType;
            if ($zipTarget && $remote === null && extension_loaded('zip') && function_exists('fsync')) {
                $capture = NativePackageCapture::fromWordPress()->queueZip($installed, $source, $context, $old, $new, $currentTarget !== null);
                return ['id' => $capture, 'zip_capture' => true, 'target_lock' => $lock];
            }
            $grouped = false;
            try {
                $prior = self::inventory($installed, $old, $standalone, true, $install);
                $package = self::inventory($source, $new, false, false);
            } catch (PackageCaptureRequired $large) {
                if ($currentTarget === null) {
                    throw $large;
                }
                if (!function_exists('gzdeflate') || !function_exists('gzinflate')) {
                    throw new PackageCaptureRequired('Grouped file backup requires PHP zlib compression.');
                }
                $grouped = true;
                $prior = self::inventory($installed, $old, $standalone, true, $install, true, $memoryCeiling);
                $package = self::inventory($source, $new, false, false, false, true, $memoryCeiling);
            }
            if ($package['files'] === [] || (!$install && $prior['files'] === [])) {
                throw new \RuntimeException('A complete update file scope could not be verified.');
            }
            if (array_intersect_key($prior['files'], $package['dirs']) !== [] || array_intersect_key($prior['dirs'], $package['files']) !== []) {
                throw new \RuntimeException('An update path changes between a file and a directory and needs a different backup workflow.');
            }
            $beforeFiles = $prior['files'] + array_fill_keys(array_keys($package['files']), null);
            $afterFiles = $package['files'] + array_fill_keys(array_keys($prior['files']), null);
            $beforeDirs = $prior['dirs'] + array_fill_keys(array_keys($package['dirs']), false);
            $afterDirs = $package['dirs'] + array_fill_keys(array_keys($prior['dirs']), false);
            ksort($beforeFiles, SORT_STRING);
            ksort($afterFiles, SORT_STRING);
            ksort($beforeDirs, SORT_STRING);
            ksort($afterDirs, SORT_STRING);
            if (count($beforeFiles) + count($beforeDirs) > ($currentTarget === null ? 768 : self::MAX_ENTRIES)) {
                throw new PackageCaptureRequired('The package exceeds the file and directory count limit for grouped backup.');
            }
            $before = $context + ['files' => $beforeFiles, 'dirs' => $beforeDirs];
            if (isset($prior['blocks'])) {
                $before['blocks'] = $prior['blocks'];
            }
            $after = $context + ['files' => $afterFiles, 'dirs' => $afterDirs];
            // Leave room in the encrypted receipt for a second projection on interrupted updates.
            if ($grouped) {
                $receiptBytes = strlen(serialize($before)) + 2 * strlen(serialize($after));
                if ($receiptBytes > 11534336) {
                    throw new PackageCaptureRequired('The package exceeds the grouped backup receipt budget.');
                }
                // Allow for plaintext, encryption, encoding and authenticated readback.
                self::checkMemory($memoryCeiling, 6 * $receiptBytes);
            }
            $point = $remote === null
                ? ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::PACKAGE_UPDATE, self::COMPONENT, $before, $after, 0)
                : NativeUpdateRemoteBackup::prepare($remote, RestorePointManager::PACKAGE_UPDATE, self::COMPONENT, $before, $after);
            $receipt = SetupScopeJournal::fromWordPress()->read($point['id'])['components'][self::COMPONENT] ?? [];
            if (($receipt['status'] ?? '') !== 'attempted' || ($receipt['before'] ?? null) !== $before || ($receipt['intent'] ?? null) !== $after) {
                throw new \RuntimeException('The encrypted package backup failed readback.');
            }
            unset($receipt);
            // Re-scan membership as well as contents. A path added while capturing is also at risk.
            $current = self::inventory($installed, $old, $standalone, false, $install, $grouped);
            if ($current !== ['files' => self::digests($prior['files']), 'dirs' => $prior['dirs']]
                || self::inventory($source, $new, false, false, false, $grouped) !== $package
                || ($standalone && self::entry($base . '/' . $new) !== null)) {
                throw new \RuntimeException('The package or installed files changed while preparing the backup.');
            }
            return $point + ['target_lock' => $lock, 'after' => $after, 'remote' => $remote !== null];
        } catch (PackageCaptureRequired $large) {
            // The grouped receipt is optional. Keep the target locked and switch to disk-backed capture.
            unset($before, $after, $prior, $package, $beforeFiles, $afterFiles, $beforeDirs, $afterDirs);
            $pointLock = null;
            try {
                $capture = NativePackageCapture::fromWordPress();
                $job = $capture->queue($source, $context, $old, $new, $offer);
                if ($job['status'] === 'completed' && $job['restore_id'] !== '') {
                    $pointLock = ScopedChangeBackup::acquireRestorePointUseLock(RestorePointManager::fromWordPress(), $job['restore_id']);
                    $upload = $remote === null ? [] : NativeUpdateRemoteBackup::requireStreamed($remote, $job['restore_id'], $job['id']);
                    $reference = $capture->authorize($job['id'], $source);
                    return ['id' => $job['restore_id'], 'lock' => $pointLock, 'target_lock' => $lock, 'stream' => $reference, 'remote' => $remote !== null] + $upload;
                }
                throw new NativeUpdateBackupPending('The package requires a resumable file backup. SHIELD-X has queued its capture before the update can start.',
                    $job['restore_id'], $job['id']);
            } catch (\Throwable $error) {
                if (is_resource($pointLock)) {
                    fclose($pointLock);
                }
                fclose($lock);
                throw $error;
            }
        } catch (\Throwable $error) {
            if (isset($point) && is_resource($point['lock'])) {
                if ($remote !== null) {
                    NativeUpdateRemoteBackup::discardStage($point);
                }
                fclose($point['lock']);
            }
            fclose($lock);
            throw $error;
        }
    }

    private static function assertNoPendingRestore(string $base, array $roots): void
    {
        $restore = (new SetupScopeRestore())->status();
        if (!in_array($restore['status'] ?? '', ['running', 'paused', 'uncertain'], true)) {
            return;
        }
        $manifest = RestorePointManager::fromWordPress()->completedSetupManifest((string) ($restore['restore_id'] ?? ''));
        $stream = $manifest['scope_package_update']['stream'] ?? [];
        if (isset($stream['scope']['archive_sha256'])) {
            throw new \RuntimeException('A WordPress core file restore is running or requires review. Finish it before updating packages.');
        }
        if (($stream['scope']['base'] ?? '') === $base && array_intersect($stream['roots'], $roots) !== []) {
            throw new \RuntimeException('A restore for this package is running or requires review. Finish it before updating the same files.');
        }
    }

    public static function finish(array $point): void
    {
        if (isset($point['stream'])) {
            NativePackageCapture::fromWordPress()->verifyInstalled($point['stream']);
            return;
        }
        $after = $point['after'];
        if (self::projection($after) !== ['files' => $after['files'], 'dirs' => $after['dirs']]) {
            throw new \RuntimeException('The installed files do not match the protected update package.');
        }
        ScopedChangeBackup::finishNativeUpdate($point, RestorePointManager::PACKAGE_UPDATE, self::COMPONENT);
    }

    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The package update receipt has no intended result.');
        }
        $lock = self::lock(ScopedLocalFile::stagingDirectory(), $before);
        try {
            $observed = self::projection($after);
            $prior = self::digests($before['files']);
            foreach ($observed['files'] as $path => $digest) {
                if ($digest !== null && $digest !== $prior[$path] && $digest !== $after['files'][$path]) {
                    throw new \RuntimeException('A selected package file conflicts with the protected update.');
                }
            }
            if ($observed === ['files' => $prior, 'dirs' => $before['dirs']]) {
                return $before;
            }
            return array_replace($after, $observed);
        } finally {
            fclose($lock);
        }
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false, array $publication = [], ?callable $checkpoint = null): void
    {
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = self::lock($storage, $before);
        try {
            $base = self::base($before);
            if ($publication !== []) {
                $name = $publication['path'];
                $saved = $before['files'][$name]['state'] ?? null;
                if (!$retry || $preflight || $checkpoint === null || !is_array($saved)
                    || !array_key_exists($name, $after['files']) || $saved['size'] !== $publication['size']) {
                    throw new \RuntimeException('The pending package publication is outside the backup scope.');
                }
                $path = self::safePath($base, $name);
                $currentIdentity = ScopedLocalFile::currentIdentity($path, true);
                $stamp = $publication['volume_stamp'] ?? [];
                if ($currentIdentity !== null && $currentIdentity['dev'] === ($stamp['dev'] ?? null)
                    && $currentIdentity['ino'] === ($stamp['ino'] ?? null)) {
                    PackageRestorePublication::publish($path, $publication);
                } else {
                    PackageRestorePublication::discard($path, $publication);
                }
                $checkpoint([]);
            }
            $current = self::projection($after);
            $prior = self::digests($before['files']);
            foreach ($current as $kind => $states) {
                $previous = $kind === 'files' ? $prior : $before['dirs'];
                foreach ($states as $name => $value) {
                    if ($value !== $after[$kind][$name] && (!$retry || $value !== $previous[$name])) {
                        throw new \RuntimeException('A selected package path changed after the update.');
                    }
                }
            }
            if ($preflight) {
                return;
            }
            foreach ($before['dirs'] as $name => $exists) {
                $path = self::safePath($base, $name);
                if ($exists && !is_dir($path) && !@mkdir($path, defined('FS_CHMOD_DIR') ? FS_CHMOD_DIR : 0755)) {
                    throw new \RuntimeException('A previous package directory could not be recreated.');
                }
            }
            $blockIndex = null;
            $block = '';
            foreach ($before['files'] as $name => $previous) {
                if ($prior[$name] === $current['files'][$name]) {
                    continue;
                }
                $path = self::safePath($base, $name);
                $present = ScopedLocalFile::read($path, self::MAX_GROUPED_FILE);
                if (($present['state']['sha256'] ?? null) !== $current['files'][$name]) {
                    throw new \RuntimeException('A selected package file changed while restoring it.');
                }
                $parent = ScopedLocalFile::parentIdentity($path);
                if ($previous === null) {
                    ScopedLocalFile::removeAt($path, $parent, $present, self::MAX_GROUPED_FILE);
                    continue;
                }
                $metadata = array_intersect_key($present['state'] ?? $previous['state'], ['mode' => true, 'uid' => true, 'gid' => true]);
                $metadata['mtime'] = $previous['state']['mtime'];
                if (isset($previous['block'])) {
                    if ($blockIndex !== $previous['block']) {
                        $blockIndex = $previous['block'];
                        $block = gzinflate($before['blocks'][$blockIndex], self::MAX_GROUPED_FILE);
                    }
                    $bytes = is_string($block) ? substr($block, $previous['offset'], $previous['state']['size']) : false;
                    if (!is_string($bytes) || !hash_equals($prior[$name], hash('sha256', $bytes))) {
                        throw new \RuntimeException('The grouped package file failed verification.');
                    }
                } else {
                    $bytes = $previous['bytes'];
                }
                if (ScopedLocalFile::canStageOnTargetVolume($storage, $path, $metadata)) {
                    ScopedLocalFile::publishAt($storage, $path, $parent, $present, $bytes, $metadata, null, self::MAX_GROUPED_FILE);
                    continue;
                }
                if ($checkpoint === null) {
                    throw new \RuntimeException('The destination-volume package rollback requires a restore checkpoint.');
                }
                $stage = $metadata + ['path' => $name, 'name' => 'file-' . bin2hex(random_bytes(16)), 'parent' => $parent,
                    'target' => $present['identity'] ?? null, 'size' => $previous['state']['size']];
                $checkpoint($stage);
                $stage['volume_stamp'] = PackageRestorePublication::stage($path, $stage, $metadata['mtime'], $prior[$name],
                    static function ($output) use ($bytes) {
                        return fwrite($output, $bytes);
                    });
                $checkpoint($stage);
                PackageRestorePublication::publish($path, $stage);
                $checkpoint([]);
            }
            foreach (array_reverse($before['dirs'], true) as $name => $exists) {
                if (!$exists) {
                    // An untracked later file may still need this directory.
                    @rmdir(self::safePath($base, $name));
                }
            }
            $restored = self::projection($after);
            if ($restored['files'] !== $prior || array_diff_key(array_filter($before['dirs']), array_filter($restored['dirs'])) !== []) {
                throw new \RuntimeException('The previous package files could not be verified.');
            }
        } finally {
            fclose($lock);
        }
    }

    private static function projection(array $scope): array
    {
        $base = self::base($scope);
        $files = [];
        $dirs = [];
        foreach ($scope['files'] as $name => $expected) {
            $file = ScopedLocalFile::read(self::safePath($base, $name), self::MAX_GROUPED_FILE);
            $files[$name] = $file['state']['sha256'] ?? null;
        }
        foreach ($scope['dirs'] as $name => $expected) {
            $stat = self::entry(self::safePath($base, $name));
            if ($stat !== null && ($stat['mode'] & 0170000) !== 0040000) {
                throw new \RuntimeException('A selected package directory changed type.');
            }
            $dirs[$name] = $stat !== null;
        }
        return ['files' => $files, 'dirs' => $dirs];
    }

    private static function checkMemory(int $ceiling, int $workingBytes): void
    {
        if ($ceiling - memory_get_usage(true) < $workingBytes + 2097152) {
            throw new PackageCaptureRequired('The next grouped backup step exceeds the available PHP memory.');
        }
    }

    private static function inventory(string $root, string $name, bool $single, bool $capture, bool $allowMissing = false, bool $grouped = false, int $memoryCeiling = 0): array
    {
        if ($allowMissing && self::entry($root) === null) {
            return ['files' => [], 'dirs' => []];
        }
        $files = [];
        $dirs = [];
        $bytes = 0;
        $count = 0;
        $blocks = [];
        $buffer = '';
        $stored = 0;
        $pack = $capture && $grouped;
        $flush = static function () use (&$buffer, &$blocks, &$stored, $memoryCeiling): void {
            self::checkMemory($memoryCeiling, 3 * strlen($buffer));
            $compressed = gzdeflate($buffer, 1);
            if (!is_string($compressed) || gzinflate($compressed, self::MAX_GROUPED_FILE) !== $buffer) {
                throw new \RuntimeException('The package backup block failed readback.');
            }
            $stored += strlen($compressed);
            if ($stored > self::MAX_GROUPED_COMPRESSED_BYTES) {
                throw new PackageCaptureRequired('The compressed package exceeds the backup storage budget.');
            }
            $blocks[] = $compressed;
            $buffer = '';
        };
        $scan = static function (string $path, string $relative) use (&$scan, &$files, &$dirs, &$bytes, &$count, $capture, $grouped, $pack, &$buffer, &$blocks, $flush, $memoryCeiling): void {
            $stat = self::entry($path);
            if ($stat === null || substr_count($relative, '/') > 48) {
                throw new \RuntimeException('The package changed during enumeration or contains an unsupported path.');
            }
            if (++$count > ($grouped ? self::MAX_ENTRIES : 768)) {
                throw new PackageCaptureRequired('The package exceeds the file and directory count limit for grouped backup.');
            }
            if (($stat['mode'] & 0170000) === 0040000) {
                $dirs[$relative] = true;
                foreach (new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS) as $entry) {
                    $child = $entry->getFilename();
                    self::validateName($child);
                    $scan($entry->getPathname(), $relative . '/' . $child);
                }
                $current = self::entry($path);
                if ($current === null || array_intersect_key($current, array_flip(['dev', 'ino', 'mtime', 'ctime'])) !== array_intersect_key($stat, array_flip(['dev', 'ino', 'mtime', 'ctime']))) {
                    throw new \RuntimeException('A package directory changed during enumeration.');
                }
                return;
            }
            $maxFile = $grouped ? self::MAX_GROUPED_FILE : ScopedLocalFile::MAX_INLINE_BYTES;
            if ($stat['size'] > $maxFile || $bytes + $stat['size'] > ($grouped ? self::MAX_BYTES : 8388608)) {
                throw new PackageCaptureRequired('The package exceeds the file size or total size limit for grouped backup.');
            }
            if ($memoryCeiling > 0) {
                self::checkMemory($memoryCeiling, 2 * ($stat['size'] + strlen($buffer)));
            }
            $file = ScopedLocalFile::read($path, $maxFile);
            $bytes += strlen($file['bytes'] ?? '');
            if ($file === null) {
                throw new \RuntimeException('A package file disappeared during enumeration.');
            }
            if ($pack) {
                if ($buffer !== '' && strlen($buffer) + strlen($file['bytes']) > self::BLOCK_BYTES) {
                    $flush();
                }
                $files[$relative] = ['state' => $file['state'], 'block' => count($blocks), 'offset' => strlen($buffer)];
                $buffer .= $file['bytes'];
            } else {
                $files[$relative] = $capture ? ['state' => $file['state'], 'bytes' => $file['bytes']] : $file['state']['sha256'];
            }
        };
        if ($single ? !is_file($root) : !is_dir($root)) {
            throw new \RuntimeException('The expected package tree was not found.');
        }
        try {
            $scan($root, $name);
        } finally {
            // Break the recursive closure's reference to itself so fallback can reclaim its buffers immediately.
            $scan = null;
        }
        ksort($files, SORT_STRING);
        ksort($dirs, SORT_STRING);
        if ($pack && $files !== []) {
            $flush();
            return ['files' => $files, 'dirs' => $dirs, 'blocks' => $blocks];
        }
        return ['files' => $files, 'dirs' => $dirs];
    }

    private static function digests(array $files): array
    {
        return array_map(static function (?array $file): ?string { return $file['state']['sha256'] ?? null; }, $files);
    }

    public static function safePath(string $base, string $relative): string
    {
        $parts = explode('/', $relative);
        $leaf = array_pop($parts);
        foreach ($parts as $part) {
            self::validateName($part);
            $base .= '/' . $part;
            $stat = self::entry($base);
            if ($stat !== null && ($stat['mode'] & 0170000) !== 0040000) {
                throw new \RuntimeException('A selected package path crosses an unexpected file.');
            }
        }
        self::validateName($leaf);
        return $base . '/' . $leaf;
    }

    public static function base(array $scope): string
    {
        $path = ScopedLocalFile::target(self::relative($scope, '.package-scope'));
        ScopedLocalFile::assertParent($path, $scope['parent']);
        if (isset($scope['translation_parent'])) {
            $directory = self::safePath(dirname($path), $scope['translation_directory']);
            ScopedLocalFile::assertParent($directory . '/.package-scope', $scope['translation_parent']);
        }
        return dirname($path);
    }

    public static function relative(array $scope, string $path): string
    {
        return $scope['base'] === '' ? $path : $scope['base'] . '/' . $path;
    }

    private static function directory(string $path): string
    {
        $path = rtrim(str_replace('\\', '/', $path), '/');
        $real = realpath($path);
        if (!is_string($real) || str_replace('\\', '/', $real) !== $path || !is_dir($path)) {
            throw new \RuntimeException('An update package directory could not be authenticated.');
        }
        return $path;
    }

    public static function entry(string $path): ?array
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (!is_array($stat)) {
            return null;
        }
        if (!in_array($stat['mode'] & 0170000, [0040000, 0100000], true)) {
            throw new \RuntimeException('A symlink or special file cannot be included in this package backup.');
        }
        return $stat;
    }

    private static function validateName(string $name): void
    {
        if ($name === '' || $name === '.' || $name === '..' || preg_match('~[/\\\\:\x00-\x1f]~', $name) === 1 || preg_match('//u', $name) !== 1) {
            throw new \RuntimeException('A selected package path has an unsupported name.');
        }
    }

    /** @return resource */
    public static function lock(string $storage, array $scope, int $waitMilliseconds = 0)
    {
        return ScopedLocalFile::lock($storage, 'package-update:' . $scope['base'], $waitMilliseconds);
    }
}
