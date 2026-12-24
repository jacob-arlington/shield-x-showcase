<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Hold local operation locks, verify staging paths and modes, and replace only selected core files atomically.

/** Stage and protect the exact release before the native core updater opens it. */
final class NativeCoreUpdateBackup
{
    public const HOOK = 'shieldx_native_core_package_step';
    private const TYPE = 'native-core';
    private const ARCHIVE_LIMIT = 134217728;
    private const MEMBER_LIMIT = 67108864;
    private const UNPACKED_LIMIT = 536870912;

    private $storage;
    private $jobs;

    public function __construct(FileStorage $storage)
    {
        $this->storage = $storage;
        $this->jobs = new ResumableJobStore($storage);
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress());
    }

    public function prepare(string $source): array
    {
        if (!function_exists('fsync') || !class_exists('\ZipArchive')) {
            throw new \RuntimeException('The server cannot durably stage and verify a WordPress core update.');
        }
        $runtime = NativeCoreUpdateScope::runtime();
        $local = strpos($source, '://') === false;
        if ($local) {
            if (is_link($source) || !is_file($source) || realpath($source) !== $source) {
                throw new \RuntimeException('The selected local WordPress release is unavailable.');
            }
        } else {
            $url = wp_parse_url($source);
            if (!is_array($url) || ($url['scheme'] ?? '') !== 'https' || empty($url['host']) || isset($url['user']) || isset($url['pass'])) {
                throw new \RuntimeException('The selected WordPress release must use a verified local file or HTTPS address.');
            }
        }
        $remote = BackupStorageManager::requiredNativeUpdateStorage();
        $this->storage->ensure();
        $key = 'shieldx_native_core_' . hash_hmac('sha256', serialize([$source, $runtime]), (string) wp_salt('auth'));
        $root = ScopedLocalFile::stagingDirectory();
        $jobLock = ScopedLocalFile::lock($root, $key);
        $pointLock = null;
        $targetLock = null;
        $componentLocks = [];
        try {
            $id = get_option($key, '');
            $state = is_string($id) && self::validId($id) ? $this->jobs->read(self::TYPE, $id) : null;
            if (($state['status'] ?? '') === 'failed') {
                delete_option($key);
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The coordinator displays this authenticated job error through WordPress's escaped updater screen.
                throw new \RuntimeException((string) $state['last_error'] . ' Retry the core update to prepare a fresh backup.');
            }
            if (!is_array($state) || ($state['phase'] ?? '') === 'cleanup') {
                $id = 'core-' . bin2hex(random_bytes(16));
                $state = $this->jobs->start(self::TYPE, $id, ['binding' => $key, 'source' => $source, 'local' => $local,
                    'runtime' => $runtime, 'phase' => 'download', 'entry' => 0, 'unpacked_bytes' => 0, 'capture' => 'update-' . substr($id, 5)]);
                if ($state === [] || !update_option($key, $id, false)) {
                    throw new \RuntimeException('The WordPress core backup job could not be recorded.');
                }
            }
            if ($state['phase'] !== 'ready') {
                self::schedule($id);
                throw new NativeUpdateBackupPending('Preparing the WordPress core update backup. Retry after the protected release is ready.', '', $id);
            }
            $capture = NativePackageCapture::fromWordPress();
            $directory = $this->directory($id);
            $zip = $directory . '/release.zip';
            $reference = $capture->reference($state['capture']);
            $targetLock = PackageUpdateBackup::lock($root, $reference['scope']);
            $layout = $runtime['layout'];
            $componentBases = array_values(array_unique(array_merge([$layout['plugins'], $layout['themes']], $layout['theme_scan'])));
            sort($componentBases, SORT_STRING);
            foreach ($componentBases as $base) {
                $componentLocks[] = PackageUpdateBackup::lock($root, ['base' => PackageUpdateBackup::relative(['base' => WordPressPaths::corePrefix()], $base)]);
            }
            $active = (new SetupScopeRestore())->status();
            if (in_array($active['status'] ?? '', ['running', 'paused', 'uncertain'], true)
                || PackageUpdateBackup::entry($runtime['root'] . '/.maintenance') !== null) {
                throw new \RuntimeException('WordPress core is waiting for site maintenance or a restore to finish.');
            }
            $pointId = NativePackageRestore::publish($state['capture']);
            $pointLock = ScopedChangeBackup::acquireRestorePointUseLock(RestorePointManager::fromWordPress(), $pointId);
            $upload = [];
            if ($remote !== null) {
                try {
                    $upload = NativeUpdateRemoteBackup::requireStreamed($remote, $pointId, $state['capture']);
                } catch (NativeUpdateBackupPending $pending) {
                    throw new NativeUpdateBackupPending($pending->getMessage(), $pointId, $id);
                } catch (\Throwable $error) {
                    $uploadStatus = SetupRestorePointUpload::fromWordPress(RestorePointManager::PACKAGE_UPDATE)->nativeUpdateStatus($pointId);
                    if (($uploadStatus['status'] ?? '') === 'failed') {
                        $this->beginCleanup($state);
                    }
                    throw $error;
                }
            }
            try {
                if (self::archiveDigest($zip) !== $state['sha256'] || ($local && self::archiveDigest($source) !== $state['sha256'])) {
                    throw new \RuntimeException('The WordPress core package changed after the backup was prepared.');
                }
                $capture->authorizeCore($state['capture'], $state['sha256'], $runtime);
            } catch (\Throwable $error) {
                $capture->release($state['capture']);
                $this->beginCleanup($state);
                throw $error;
            }
            return ['id' => $pointId, 'lock' => $pointLock, 'target_lock' => $targetLock, 'stream' => $reference, 'remote' => $remote !== null,
                'zip' => $zip, 'core_job' => $id, 'component_locks' => $componentLocks] + $upload;
        } catch (\Throwable $error) {
            if (is_resource($pointLock)) {
                fclose($pointLock);
            }
            if (is_resource($targetLock)) {
                fclose($targetLock);
            }
            foreach ($componentLocks as $lock) {
                fclose($lock);
            }
            throw $error;
        } finally {
            fclose($jobLock);
        }
    }

    public function status(string $id): array
    {
        if (!self::validId($id)) {
            return [];
        }
        $job = $this->jobs->read(self::TYPE, $id);
        return is_array($job) ? array_intersect_key($job, array_flip(['status', 'phase', 'capture', 'last_error'])) : [];
    }

    public function retire(string $id): void
    {
        if (!self::validId($id)) {
            return;
        }
        $state = $this->jobs->read(self::TYPE, $id);
        if (($state['phase'] ?? '') === 'ready') {
            $this->beginCleanup($state);
        }
    }

    private function beginCleanup(array $state): void
    {
        $id = $state['job_id'];
        if ($this->jobs->checkpoint(self::TYPE, $id, ['phase' => 'cleanup'])) {
            if (get_option($state['binding'], '') === $id) {
                delete_option($state['binding']);
            }
            self::schedule($id);
        }
    }

    public static function run(string $id): void
    {
        if (!self::validId($id)) {
            return;
        }
        $service = self::fromWordPress();
        $state = $service->jobs->read(self::TYPE, $id);
        if (!is_array($state) || $state['status'] !== 'running' || $state['phase'] === 'ready') {
            return;
        }
        self::schedule($id);
        try {
            $lock = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), $state['binding']);
        } catch (\RuntimeException $busy) {
            return;
        }
        try {
            $state = $service->jobs->read(self::TYPE, $id);
            if ($state['phase'] !== 'cleanup' && (!RestorePointSettings::fromWordPress()->enabled() || get_option($state['binding'], '') !== $id)) {
                return;
            }
            $state = $service->advance($state);
            if (!$service->jobs->checkpoint(self::TYPE, $id, $state)) {
                throw new \RuntimeException('WordPress core backup progress could not be recorded.');
            }
        } catch (\Throwable $error) {
            $service->jobs->fail(self::TYPE, $id, $error->getMessage());
        } finally {
            fclose($lock);
            $status = $service->status($id);
            if (($status['status'] ?? '') !== 'running' || ($status['phase'] ?? '') === 'ready'
                || (($status['phase'] ?? '') !== 'cleanup' && (!RestorePointSettings::fromWordPress()->enabled() || get_option($state['binding'], '') !== $id))) {
                wp_clear_scheduled_hook(self::HOOK, [$id]);
            }
        }
    }

    private function advance(array $state): array
    {
        $directory = $this->directory($state['job_id']);
        $zip = $directory . '/release.zip';
        switch ($state['phase']) {
            case 'download':
                $state['sha256'] = $this->stageDownload($state, $zip);
                $state['phase'] = 'unpack';
                return $state;
            case 'unpack':
                return $this->unpackBatch($state, $directory, $zip);
            case 'capture':
                $capture = NativePackageCapture::fromWordPress();
                $extraction = $directory . '/wordpress';
                $result = $capture->status($state['capture']);
                if (is_dir($extraction) && in_array($result['phase'] ?? '', ['', 'staging'], true)) {
                    $capture->queueCore($extraction, $state['sha256'], $state['runtime'], $state['capture']);
                    return $state;
                }
                if (($result['status'] ?? '') === 'completed') {
                    $state['phase'] = 'ready';
                } elseif (($result['status'] ?? '') !== 'running') {
                    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The worker records this exception in its authenticated private job state.
                    throw new \RuntimeException((string) ($result['last_error'] ?? 'The scoped WordPress core capture was lost.'));
                }
                return $state;
            case 'cleanup':
                $capture = NativePackageCapture::fromWordPress();
                $end = microtime(true) + 1.25;
                for ($step = 0; $step < 128 && microtime(true) < $end; $step++) {
                    if ($capture->discardCoreCandidate($state['capture'])) {
                        $capture->release($state['capture']);
                        if (is_file($zip) && !is_link($zip)) {
                            @unlink($zip);
                        }
                        if (self::removeExtractionIndex($directory . '/entry-index')) {
                            $state['status'] = 'completed';
                            break;
                        }
                    }
                }
                return $state;
        }
        throw new \RuntimeException('The staged WordPress core backup has an invalid phase.');
    }

    private function stageDownload(array $state, string $zip): string
    {
        if (is_file($zip)) {
            return self::archiveDigest($zip);
        }
        if (!function_exists('download_url')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        $source = $state['local'] ? $state['source'] : download_url($state['source'], 30, false);
        if (is_wp_error($source) || !is_string($source)) {
            throw new \RuntimeException('WordPress could not download the core release for backup.');
        }
        $temporary = $zip . '.part';
        try {
            $sha = self::archiveDigest($source);
            $from = @fopen($source, 'rb');
            $to = !is_link($temporary) ? @fopen($temporary, 'wb') : false;
            try {
                if (!is_resource($from) || !is_resource($to) || !chmod($temporary, 0600)
                    || stream_copy_to_stream($from, $to, self::ARCHIVE_LIMIT + 1) !== filesize($source)
                    || !fflush($to) || !function_exists('fsync') || !fsync($to)) {
                    throw new \RuntimeException('The WordPress release could not be staged privately.');
                }
            } finally {
                if (is_resource($from)) {
                    fclose($from);
                }
                if (is_resource($to)) {
                    fclose($to);
                }
            }
            if (self::archiveDigest($temporary) !== $sha || !@rename($temporary, $zip)) {
                throw new \RuntimeException('The private WordPress release failed its integrity check.');
            }
            return $sha;
        } finally {
            if (!$state['local']) {
                @unlink($source);
            }
        }
    }

    private function unpackBatch(array $state, string $directory, string $path): array
    {
        $zip = new \ZipArchive();
        if (is_link($path) || $zip->open($path, \ZipArchive::RDONLY) !== true || $zip->numFiles < 1 || $zip->numFiles > 40000) {
            throw new \RuntimeException('The WordPress core release archive could not be opened safely.');
        }
        try {
            $end = microtime(true) + 1.25;
            for ($count = 0; $state['entry'] < $zip->numFiles && $count < 128 && microtime(true) < $end; $count++) {
                $state['unpacked_bytes'] += $this->unpackMember($zip, $directory, $state['entry'], self::UNPACKED_LIMIT - $state['unpacked_bytes']);
                $state['entry']++;
            }
            if ($state['entry'] === $zip->numFiles) {
                if (self::archiveDigest($path) !== $state['sha256']) {
                    throw new \RuntimeException('The staged WordPress core archive changed during extraction.');
                }
                $state['phase'] = 'capture';
            }
        } finally {
            $zip->close();
        }
        return $state;
    }

    private function unpackMember(\ZipArchive $zip, string $root, int $index, int $remaining): int
    {
        $member = $zip->statIndex($index);
        $name = $member['name'] ?? '';
        $directory = substr($name, -1) === '/';
        $relative = $directory ? substr($name, 0, -1) : $name;
        $mode = 0;
        $opsys = 0;
        if (($relative !== 'wordpress' && strpos($relative, 'wordpress/') !== 0) || (!$directory && $relative === 'wordpress')
            || !is_int($size = $member['size'] ?? null) || $size < 0 || $size > min(self::MEMBER_LIMIT, $remaining) || ($directory && $size !== 0)
            || !$zip->getExternalAttributesIndex($index, $opsys, $mode)
            || ($opsys === \ZipArchive::OPSYS_UNIX && !in_array(($mode >> 16) & 0170000, [0, $directory ? 0040000 : 0100000], true))) {
            throw new \RuntimeException('The WordPress release contains an unsupported archive path.');
        }
        $target = PackageUpdateBackup::safePath($root, $relative);
        $indexPath = $root . '/entry-index';
        if (!is_dir($indexPath) && !@mkdir($indexPath, 0700)) {
            throw new \RuntimeException('The private core extraction index is unavailable.');
        }
        $marker = $indexPath . '/' . hash('sha256', $relative);
        if (is_link($indexPath) || is_link($marker) || (is_file($marker) && file_get_contents($marker) !== (string) $index)) {
            throw new \RuntimeException('The WordPress release contains duplicate archive paths.');
        }
        if ((!is_file($marker) && file_put_contents($marker, (string) $index, LOCK_EX) === false)
            || !wp_mkdir_p($directory ? $target : dirname($target))) {
            throw new \RuntimeException('A WordPress release path could not be staged.');
        }
        $existing = PackageUpdateBackup::entry($target);
        if ($directory) {
            return 0;
        }
        if ($existing !== null && ($existing['mode'] & 0170000) !== 0100000) {
            throw new \RuntimeException('A WordPress release member conflicts with a directory.');
        }
        $input = $zip->getStream($name);
        $output = @fopen($target, 'wb');
        try {
            if (!is_resource($input) || !is_resource($output) || stream_copy_to_stream($input, $output, $size + 1) !== $size
                || !fflush($output) || !function_exists('fsync') || !fsync($output)) {
                throw new \RuntimeException('A WordPress release file could not be extracted completely.');
            }
        } finally {
            if (is_resource($input)) {
                fclose($input);
            }
            if (is_resource($output)) {
                fclose($output);
            }
        }
        if (hash_file('crc32b', $target) !== sprintf('%08x', $member['crc'])) {
            throw new \RuntimeException('An extracted WordPress release file failed its archive checksum.');
        }
        return $size;
    }

    private static function removeExtractionIndex(string $path): bool
    {
        if (is_link($path)) {
            throw new \RuntimeException('The private core extraction index is unsafe.');
        }
        if (!is_dir($path)) {
            return true;
        }
        $entries = new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS);
        if (!$entries->valid()) {
            unset($entries);
            return rmdir($path);
        }
        $file = $entries->getPathname();
        if (preg_match('/^[a-f0-9]{64}$/D', basename($file)) !== 1 || is_link($file) || !is_file($file) || !@unlink($file)) {
            throw new \RuntimeException('The private core extraction index could not be retired.');
        }
        return false;
    }

    private function directory(string $id): string
    {
        if (!self::validId($id)) {
            throw new \InvalidArgumentException('The WordPress core backup job is invalid.');
        }
        $path = $this->storage->baseDir() . '/jobs-v2/' . self::TYPE . '/' . hash('sha256', $id);
        PrivateStoragePath::assertOutsideServedRoot($path);
        return $path;
    }

    private static function archiveDigest(string $path): string
    {
        $before = PackageUpdateBackup::entry($path);
        if ($before === null || ($before['mode'] & 0170000) !== 0100000 || $before['size'] < 1 || $before['size'] > self::ARCHIVE_LIMIT
            || !is_string($sha = hash_file('sha256', $path))) {
            throw new \RuntimeException('The WordPress core ZIP is invalid or exceeds the staging size limit.');
        }
        $after = PackageUpdateBackup::entry($path);
        $stable = array_flip(['dev', 'ino', 'size', 'mtime', 'ctime', 'mode']);
        if ($after === null || array_intersect_key($before, $stable) !== array_intersect_key($after, $stable)) {
            throw new \RuntimeException('The WordPress core ZIP changed while it was verified.');
        }
        return $sha;
    }

    private static function validId(string $id): bool
    {
        return preg_match('/^core-[a-f0-9]{32}$/D', $id) === 1;
    }

    private static function schedule(string $id): void
    {
        if (!wp_next_scheduled(self::HOOK, [$id]) && !wp_schedule_single_event(time() + 2, self::HOOK, [$id])) {
            throw new \RuntimeException('The WordPress core backup could not be scheduled.');
        }
    }
}
