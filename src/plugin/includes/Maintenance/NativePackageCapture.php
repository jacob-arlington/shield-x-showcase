<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Support\BackgroundTime;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Resumable package capture uses local advisory locks and publishes validated private artifacts by atomic same-directory rename.

/** Capture a large native package plan without removing the installed tree. */
final class NativePackageCapture
{
    public const HOOK = 'shieldx_native_package_capture_step';
    private const RUN_SECONDS = 20;
    /** A scheduled scan is due in the same request. */
    private const SHARED_RUN_SECONDS = 8;
    /** An update waits up to five seconds for the package lock, so one slice must stay shorter. */
    private const SLICE_SECONDS = 4.0;
    private const TYPE = 'native-package';
    // shortcut: bound re-seeking a directory until an indexed enumeration can resume larger single directories.
    private const CURSOR_ENTRIES = 4096;
    private const CHUNK_BYTES = 262144;
    /** Seconds before an unfinished update, or a download that is still running, can no longer need its copies. */
    private const UNUSED_AFTER = 172800;
    /** Seconds before a capture that never became a restore point is removed. */
    private const UNLINKED_AFTER = 2592000;
    private $storage;
    private $jobs;
    private $key;

    public function __construct(FileStorage $storage, string $key)
    {
        $this->storage = $storage;
        $this->jobs = new ResumableJobStore($storage);
        $this->key = $key;
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), (string) wp_salt('auth'));
    }

    public function queue(string $source, array $scope, string $old, string $new, string $offer): array
    {
        return $this->queueScope($source, $scope, $old, $new, $offer, []);
    }

    /** Seal the installed package and the vetted installer source before WordPress can change either. */
    public function queueZip(string $installed, string $source, array $scope, string $old, string $new, bool $hasInstalled): string
    {
        if (!CryptoBox::isAvailable() || $this->key === '') {
            throw new PackageCaptureRequired('Secure background package ZIP verification is unavailable.');
        }
        $this->storage->ensure();
        PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir() . '/jobs-v2');
        $id = 'update-' . bin2hex(random_bytes(16));
        $directory = $this->directory($id);
        $parent = dirname($directory);
        if ((!is_dir($parent) && !@mkdir($parent, 0700)) || !@mkdir($directory, 0700)) {
            throw new \RuntimeException('The private package ZIP workspace could not be created.');
        }
        $binding = 'shieldx_package_zip_' . $id;
        try {
            $deadline = microtime(true) + 12.0;
            $beforeEntries = $intentEntries = [];
            $before = $hasInstalled
                ? NativePackageZip::capture($installed, PackageUpdateBackup::relative($scope, $old), $directory . '/before.zip', $deadline, $beforeEntries)
                : null;
            $intent = NativePackageZip::capture($source, $new, $directory . '/intent.zip', $deadline, $intentEntries);
            if ($old === $new) {
                foreach ($beforeEntries as $path => $stamp) {
                    $peer = $intentEntries[$source . substr($path, strlen($installed))] ?? null;
                    if ($peer !== null && (($stamp['mode'] ^ $peer['mode']) & 0170000) !== 0) {
                        throw new \RuntimeException('An update path changes between a file and a directory and needs a different backup workflow.');
                    }
                }
            }
            if ($this->jobs->start(self::TYPE, $id, [
                'phase' => 'zip_extract', 'scope' => $scope, 'old' => $old, 'new' => $new, 'binding' => $binding,
                'chain' => str_repeat('0', 64), 'walk' => [], 'file' => null,
                'zip' => ['before' => $before, 'intent' => $intent],
            ]) === []) {
                throw new \RuntimeException('The package ZIP verification job could not be saved.');
            }
            NativePackageZip::sync($this->storage->sensitiveFile($directory . '/state.json'), 'r+b');
            NativePackageZip::sync($directory, 'r');
            NativePackageZip::sync($parent, 'r');
            NativePackageZip::assertUnchanged($beforeEntries + $intentEntries, $deadline);
            if ((!$hasInstalled || $old !== $new) && PackageUpdateBackup::entry(dirname($installed) . '/' . $new) !== null) {
                throw new \RuntimeException('The package destination appeared while preparing the ZIP. Retry the installation.');
            }
            if (!add_option($binding, $id, '', false)) {
                throw new \RuntimeException('The package ZIP verification job could not be registered.');
            }
            self::schedule($id);
            return $id;
        } catch (\Throwable $error) {
            delete_option($binding);
            $this->jobs->fail(self::TYPE, $id, $error->getMessage());
            @unlink($directory . '/before.zip');
            @unlink($directory . '/intent.zip');
            throw $error;
        }
    }

    /** Language packs change named locale files inside a shared destination directory. */
    public function queueTranslation(string $source, array $scope, array $selection): array
    {
        return $this->queueScope($source, $scope, 'language-pack', 'language-pack', '', ['selection' => $selection, 'selected' => 0]);
    }

    /** Stage the verified extraction of the exact release archive before any installation. */
    public function queueCore(string $distribution, string $archiveHash, ?array $runtime = null, string $captureId = ''): array
    {
        if (basename($distribution) !== 'wordpress' || preg_match('/^[a-f0-9]{64}$/D', $archiveHash) !== 1
            || ($captureId !== '' && !self::validId($captureId))) {
            throw new \RuntimeException('The selected WordPress core distribution could not be identified.');
        }
        PrivateStoragePath::assertOutsideServedRoot($distribution);
        $runtime = $runtime ?? NativeCoreUpdateScope::runtime();
        // The release goes into the WordPress folder, which can be below the site root.
        $root = WordPressPaths::coreDir(WordPressPaths::root());
        $plan = NativeCoreUpdateScope::fromWordPress($distribution, $runtime);
        $scope = ['base' => WordPressPaths::corePrefix(), 'parent' => ScopedLocalFile::parentIdentity($root . '/.package-scope'),
            'label' => 'core/' . $plan['version'], 'action' => 'update', 'archive_sha256' => $archiveHash,
            'runtime_sha256' => hash('sha256', serialize($runtime))];
        $lock = PackageUpdateBackup::lock(ScopedLocalFile::stagingDirectory(), $scope);
        try {
            return $this->queueScope($distribution, $scope, 'wordpress', 'wordpress', '', ['overlay' => $plan, 'overlay_cursor' => []], $captureId);
        } finally {
            fclose($lock);
        }
    }

    private function queueScope(string $source, array $scope, string $old, string $new, string $offer, array $extra, string $requestedId = ''): array
    {
        if (!function_exists('fsync') || !CryptoBox::isAvailable() || $this->key === '') {
            throw new \RuntimeException('The server cannot durably store a resumable package backup.');
        }
        $remoteOffer = preg_match('~^https?://~i', $offer) === 1 ? $offer : '';
        $key = 'shieldx_package_capture_' . hash_hmac('sha256', serialize([$scope, $old, $new, $remoteOffer, $extra, $requestedId]), $this->key);
        $this->storage->ensure();
        PrivateStoragePath::assertOutsideServedRoot($this->storage->baseDir() . '/jobs-v2');
        $id = get_option($key, '');
        if (is_string($id) && self::validId($id)) {
            $this->directory($id);
        }
        $state = is_string($id) && self::validId($id) ? $this->jobs->read(self::TYPE, $id) : null;
        if (($state['status'] ?? '') === 'failed') {
            delete_option($key);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The coordinator escapes backup errors where they are displayed.
            throw new \RuntimeException((string) ($state['last_error'] ?: 'The package file capture failed.'));
        }
        if (!is_array($state)) {
            $id = $requestedId !== '' ? $requestedId : 'update-' . bin2hex(random_bytes(16));
            $this->directory($id);
            $state = $this->jobs->start(self::TYPE, $id, [
                'phase' => 'staging', 'scope' => $scope, 'old' => $old, 'new' => $new, 'binding' => $key,
                'chain' => str_repeat('0', 64), 'walk' => [], 'file' => null,
            ] + $extra);
            if ($state === [] || !update_option($key, $id, false)) {
                throw new \RuntimeException('The package backup job could not be recorded.');
            }
        }
        if ($state['status'] === 'running') {
            self::schedule($id);
        }
        if ($state['phase'] === 'staging') {
            $stage = $this->directory($id) . '/package';
            if (!is_dir($stage) && !@mkdir($stage, 0700)) {
                throw new \RuntimeException('The private package directory could not be created.');
            }
            PrivateStoragePath::assertOutsideServedRoot($stage);
            if (is_link($stage) || is_link($stage . '/' . $new)) {
                throw new \RuntimeException('The private package directory is unsafe.');
            }
            if (!is_dir($stage . '/' . $new)) {
                // Keep the vetted source on the same filesystem. A recursive copy would block the update request.
                $from = @stat($source);
                $to = @stat($stage);
                if (!is_array($from) || !is_array($to) || $from['dev'] !== $to['dev']
                    || !@rename($source, $stage . '/' . $new)) {
                    throw new \RuntimeException('The package could not be staged privately on the same filesystem.');
                }
            }
        }
        $restoreId = $state['status'] === 'completed' ? NativePackageRestore::publish($id) : '';
        return ['id' => $id, 'status' => $state['status'], 'restore_id' => $restoreId];
    }

    public static function run(string $id, bool $interactive = false): void
    {
        if ($interactive) {
            self::runSlice($id, true);
            return;
        }
        self::repeat(static function () use ($id): bool {
            return self::runSlice($id, false);
        }, BackgroundTime::slice(BackgroundTime::isDue(ScheduledScanRunner::HOOK) ? self::SHARED_RUN_SECONDS : self::RUN_SECONDS));
    }

    /**
     * Repeat short slices for as long as one server job may work. A server with one job every five minutes would
     * otherwise need hours. The pause lets an update that waits for the package lock go first.
     */
    private static function repeat(callable $slice, float $seconds): void
    {
        $stopAt = microtime(true) + $seconds;
        while ($slice() && microtime(true) + self::SLICE_SECONDS <= $stopAt) {
            usleep(200000);
        }
    }

    /** @return bool Whether a saved ZIP still needs more work that can start now. */
    private static function runSlice(string $id, bool $interactive): bool
    {
        if (!self::validId($id)) {
            return false;
        }
        $service = self::fromWordPress();
        try {
            $service->directory($id);
            $state = $service->jobs->read(self::TYPE, $id);
        } catch (\RuntimeException $unavailable) {
            return false;
        }
        $zip = isset($state['zip']);
        if (!is_array($state) || ($state['status'] !== 'running' && !($zip && $state['status'] === 'completed'))
            || get_option($state['binding'], '') !== $id) {
            return false;
        }
        $settings = get_option(RestorePointSettings::OPTION_NAME, []);
        if (!$zip && !(new RestorePointSettings(is_array($settings) ? $settings : []))->enabled()) {
            $service->jobs->cancel(self::TYPE, $id, 'Automatic restore points were disabled while the package was being captured.');
            delete_option($state['binding']);
            wp_clear_scheduled_hook(self::HOOK, [$id]);
            return false;
        }
        // A process that is interrupted before its next checkpoint has another cron tick.
        self::schedule($id);
        try {
            $lock = PackageUpdateBackup::lock(ScopedLocalFile::stagingDirectory(), $state['scope']);
        } catch (\RuntimeException $busy) {
            return false;
        }
        try {
            $state = $service->jobs->read(self::TYPE, $id);
            $end = microtime(true) + ($zip ? self::SLICE_SECONDS : 1.25);
            $limit = $zip ? 1024 : ($interactive || isset($state['overlay']) ? 192 : 16);
            for ($step = 0; $step < $limit && microtime(true) < $end && ($state['status'] ?? '') === 'running'; $step++) {
                $state = $service->advance($state);
                if (!$service->jobs->checkpoint(self::TYPE, $id, $state)) {
                    throw new \RuntimeException('The package backup checkpoint could not be saved.');
                }
            }
            if (($state['status'] ?? '') === 'completed' && $zip && $service->discardZipWorkspace($id, $end)) {
                NativeUpdateRemoteBackup::queue(NativePackageRestore::linkedPoint($id), RestorePointManager::PACKAGE_UPDATE);
                delete_option($state['binding']);
            }
        } catch (\Throwable $error) {
            $service->jobs->fail(self::TYPE, $id, $error->getMessage());
        } finally {
            fclose($lock);
        }
        $status = $service->status($id)['status'] ?? '';
        if ($status !== 'running' && !($zip && $status === 'completed' && get_option($state['binding'], '') === $id)) {
            wp_clear_scheduled_hook(self::HOOK, [$id]);
            return false;
        }

        return $zip;
    }

    public function discardCoreCandidate(string $id): bool
    {
        $reference = $this->reference($id);
        if (!isset($reference['scope']['archive_sha256'])) {
            throw new \RuntimeException('The selected capture is not a WordPress core package.');
        }
        return self::discardCandidateEntry($this->directory($id) . '/package');
    }

    public function status(string $id): array
    {
        if (!self::validId($id)) {
            return [];
        }
        try {
            $this->directory($id);
            $state = $this->jobs->read(self::TYPE, $id);
        } catch (\RuntimeException $unavailable) {
            return [];
        }
        return $state === null ? [] : array_intersect_key($state, array_flip(['status', 'phase', 'items_completed', 'last_error', 'chain']));
    }

    public function record(string $id, int $index): array
    {
        if ($index < 0) {
            throw new \InvalidArgumentException('The package backup entry is invalid.');
        }
        $path = $this->directory($id) . '/entry-' . $index;
        $data = !is_link($path) && is_file($path) && filesize($path) <= 65536 ? file_get_contents($path) : false;
        $plain = is_string($data) ? CryptoBox::reveal($data, $this->key, 'package/' . $id . '/' . $index) : '';
        $record = Json::decodeArrayRaw($plain, 65536);
        if (!is_array($record) || ($record['index'] ?? null) !== $index) {
            throw new \RuntimeException('A package backup record failed authentication.');
        }
        return $record;
    }

    /** Reference only a complete, authenticated manifest. File records remain paged. */
    public function reference(string $id): array
    {
        $this->directory($id);
        $state = $this->jobs->read(self::TYPE, $id);
        $verified = ($state['status'] ?? '') === 'completed' && ($state['phase'] ?? '') === 'verified';
        $publishingZip = isset($state['zip']) && $state['status'] === 'running' && $state['phase'] === 'zip_publish';
        if ((!$verified && !$publishingZip)
            || !is_array($state['scope'] ?? null) || (int) ($state['items_completed'] ?? 0) < 1
            || preg_match('/^[a-f0-9]{64}$/D', (string) ($state['chain'] ?? '')) !== 1) {
            throw new \RuntimeException('The verified package capture is unavailable.');
        }
        $roots = isset($state['selection']) ? [$state['scope']['translation_directory']] : array_values(array_unique([$state['old'], $state['new']]));
        $reference = ['version' => 1, 'job_id' => $id, 'scope' => $state['scope'], 'roots' => $roots,
            'entries' => $state['items_completed'], 'sha256' => $state['chain']];
        if (!empty($state['rollback_zip'])) {
            $reference['rollback_zip'] = $state['zip']['before'] + ['snapshot' => $state['rollback_zip']];
        }
        return $reference;
    }

    /** Fast final readback against the actual source selected by the native retry. */
    public function authorize(string $id, string $source): array
    {
        $reference = $this->reference($id);
        $base = PackageUpdateBackup::base($reference['scope']);
        $deadline = microtime(true) + 5.0;
        $snapshots = new TargetedFileSnapshot($this->storage, WordPressPaths::root(), $this->key);
        $directories = ['before' => [], 'intent' => []];
        $children = ['before' => [], 'intent' => []];
        $chain = str_repeat('0', 64);
        $name = basename($source);
        for ($index = 0; $index < $reference['entries']; $index++) {
            self::withinVerificationBudget($deadline);
            $record = $this->record($id, $index);
            $relative = $record['path'];
            $live = PackageUpdateBackup::safePath($base, $relative);
            if (isset($reference['scope']['translation_directory'])) {
                $incoming = self::selectedSource($source, $record['source_path']);
            } else {
                $incoming = $relative === $name ? $source : (strpos($relative, $name . '/') === 0
                    ? PackageUpdateBackup::safePath($source, substr($relative, strlen($name) + 1)) : null);
            }
            $current = self::stamp($live);
            if ($record['previous'] !== $chain || $current !== $record['before']) {
                $this->release($id);
                throw new \RuntimeException('The installed package files changed after capture. Retry to prepare a fresh backup.');
            }
            $json = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
            if (!is_string($json)) {
                throw new \RuntimeException('The package capture manifest could not be verified.');
            }
            $chain = hash('sha256', $json);
            $actual = $incoming === null ? null : self::stamp($incoming);
            $expected = $record['intent'];
            $kind = $record['kind'] === 'directory' ? 0040000 : 0100000;
            if (($expected === null) !== ($actual === null) || ($actual !== null && ($actual['mode'] & 0170000) !== $kind)
                || ($kind === 0100000 && $actual !== null && ($actual['size'] !== $expected['size']
                    || self::fileHash($incoming, $actual, $deadline) !== $record['intent_sha256']))) {
                $this->release($id);
                throw new \RuntimeException('The selected package differs from the captured package. Retry to protect the newly selected files.');
            }
            if ($kind === 0100000 && $current !== null) {
                $saved = $snapshots->inspect($record['snapshot']);
                if ($saved['relative'] !== PackageUpdateBackup::relative($reference['scope'], $relative)
                    || $saved['backup_verification_status'] !== 'verified' || !in_array($id, $saved['manifest_pins'], true)
                    || $saved['sha256'] !== $record['before_sha256'] || self::fileHash($live, $current, $deadline) !== $record['before_sha256']) {
                    $this->release($id);
                    throw new \RuntimeException('The selected file no longer matches its encrypted backup.');
                }
                try {
                    $digest = hash_init('sha256');
                    for ($block = 0; $block < $saved['chunks']; $block++) {
                        self::withinVerificationBudget($deadline);
                        hash_update($digest, $snapshots->readChunk($record['snapshot'], $block));
                    }
                    if (hash_final($digest) !== $record['before_sha256']) {
                        throw new \RuntimeException('The encrypted package backup could not be verified.');
                    }
                } catch (\RuntimeException $error) {
                    if (microtime(true) < $deadline) {
                        $this->release($id);
                    }
                    throw $error;
                }
            }
            foreach (['before' => [$live, $current], 'intent' => [$incoming, $actual]] as $side => [$path, $stat]) {
                if ($stat === null) {
                    continue;
                }
                $parent = dirname($relative);
                $children[$side][$parent] = ($children[$side][$parent] ?? 0) + 1;
                if ($kind === 0040000) {
                    $directories[$side][$relative] = [$path, $stat];
                }
            }
        }
        if (!hash_equals($reference['sha256'], $chain)) {
            throw new \RuntimeException('The package capture manifest no longer matches its verification.');
        }
        foreach ($directories as $side => $paths) {
            foreach ($paths as $relative => [$path, $stamp]) {
                self::withinVerificationBudget($deadline);
                $remaining = $children[$side][$relative] ?? 0;
                foreach (new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS) as $entry) {
                    if (--$remaining < 0) {
                        break;
                    }
                }
                if ($remaining !== 0 || self::stamp($path) !== $stamp) {
                    $this->release($id);
                    throw new \RuntimeException('The package directory membership changed after capture. Retry to prepare a fresh backup.');
                }
            }
        }
        return $reference;
    }

    public function release(string $id): void
    {
        $this->directory($id);
        $state = $this->jobs->read(self::TYPE, $id);
        if (is_array($state) && get_option($state['binding'], '') === $id) {
            delete_option($state['binding']);
        }
    }

    /**
     * Delete one capture with all its encrypted copies. The caller has checked that no restore point uses it.
     * An interrupted removal continues at the next call, because the job state goes last.
     *
     * @return array{done:bool,files:int,bytes:int}
     */
    public function discard(string $id, float $deadline): array
    {
        $result = ['done' => false, 'files' => 0, 'bytes' => 0];
        $directory = $this->directory($id);
        if (!is_dir($directory)) {
            $this->forget($id, '');
            return ['done' => true] + $result;
        }
        $state = $this->jobs->read(self::TYPE, $id);
        $binding = (string) ($state['binding'] ?? '');
        if (!in_array($state['status'] ?? '', ['completed', 'failed', 'cancelled'], true) || !is_array($state['scope'] ?? null)
            // A finished capture can still wait for the owner to retry the update.
            || ($binding !== '' && get_option($binding, '') === $id && !self::olderThan($state, self::UNUSED_AFTER))) {
            return $result;
        }
        $core = $this->jobs->read('native-core', 'core-' . substr($id, 7));
        if (in_array($core['status'] ?? '', ['running', 'paused'], true)) {
            return $result;
        }
        $lock = null;
        try {
            $lock = PackageUpdateBackup::lock(ScopedLocalFile::stagingDirectory(), $state['scope']);
            $snapshots = new TargetedFileSnapshot($this->storage, WordPressPaths::root(), $this->key);
            $release = function (string $snapshot) use ($snapshots, $id, &$result): void {
                if ($snapshot !== '') {
                    $freed = $snapshots->releaseUpdateSnapshot($snapshot, $id);
                    $result['files'] += $freed['files'];
                    $result['bytes'] += $freed['bytes'];
                }
            };
            foreach ((array) scandir($directory) as $name) {
                if (preg_match('/^entry-([0-9]+)$/D', (string) $name, $match) !== 1) {
                    continue;
                }
                if (microtime(true) >= $deadline) {
                    return $result;
                }
                $release((string) ($this->record($id, (int) $match[1])['snapshot'] ?? ''));
                self::removeFile($directory . '/' . $name, $result);
            }
            foreach ([$state['file']['snapshot'] ?? '', $state['zip_snapshot'] ?? '', $state['rollback_zip'] ?? ''] as $snapshot) {
                $release((string) $snapshot);
            }
            if (!$this->discardZipWorkspace($id, $deadline)) {
                return $result;
            }
            $last = basename($this->storage->sensitiveFile($directory . '/state.json'));
            foreach (array_diff((array) scandir($directory), ['.', '..', $last]) as $name) {
                while (!self::discardCandidateEntry($directory . '/' . $name)) {
                    if (microtime(true) >= $deadline) {
                        return $result;
                    }
                }
            }
            self::removeFile($directory . '/' . $last, $result);
            $result['done'] = @rmdir($directory);
            $this->forget($id, $binding);
        } catch (\RuntimeException $unavailable) {
            // Another operation uses the package, or a copy belongs to another site. Keep the rest.
            return $result;
        } finally {
            if (is_resource($lock)) {
                fclose($lock);
            }
        }

        return $result;
    }

    /**
     * Remove captures that nothing on this site can use any more. Unclear ones stay.
     *
     * @param array<string,mixed> $referenced Capture IDs named by the restore points in this storage, as keys.
     * @return array{captures:int,files:int,bytes:int,done:bool}
     */
    public function sweep(array $referenced, float $deadline): array
    {
        $result = ['captures' => 0, 'files' => 0, 'bytes' => 0, 'done' => true];
        $root = $this->storage->baseDir() . '/jobs-v2/' . self::TYPE;
        foreach (is_dir($root) && !is_link($root) ? (array) scandir($root) : [] as $name) {
            if (preg_match('/^[a-f0-9]{64}$/D', (string) $name) !== 1 || is_link($root . '/' . $name)) {
                continue;
            }
            if (microtime(true) >= $deadline) {
                return ['done' => false] + $result;
            }
            $path = $this->storage->sensitiveFile($root . '/' . $name . '/state.json');
            $raw = $path !== '' && is_file($path) && filesize($path) <= 1048576 ? file_get_contents($path) : false;
            $id = is_string($raw) ? (Json::decodeArrayRaw($raw, 0)['job_id'] ?? '') : '';
            if (!is_string($id) || !self::validId($id) || hash('sha256', $id) !== $name || isset($referenced[$id])) {
                continue;
            }
            $state = $this->jobs->read(self::TYPE, $id);
            $point = NativePackageRestore::linkedPoint($id);
            $gone = $point !== '' && !file_exists($this->storage->baseDir() . '/restore-points/' . $point);
            if (!is_array($state) || !self::olderThan($state, $gone ? self::UNUSED_AFTER : self::UNLINKED_AFTER) || ($point !== '' && !$gone)) {
                continue;
            }
            $freed = $this->discard($id, $deadline);
            $result['captures'] += $freed['done'] ? 1 : 0;
            $result['files'] += $freed['files'];
            $result['bytes'] += $freed['bytes'];
        }

        return $result;
    }

    /** Real size of the encrypted copies on the disk. Null when it cannot be counted before the deadline. */
    public function storedBytes(string $id, float $deadline): ?int
    {
        try {
            $directory = $this->directory($id);
            $cache = $directory . '/stored-bytes';
            $known = !is_link($cache) && is_file($cache) ? file_get_contents($cache) : '';
            if (is_string($known) && preg_match('/^[0-9]{1,18}$/D', $known) === 1) {
                return (int) $known;
            }
            $reference = $this->reference($id);
            $snapshots = new TargetedFileSnapshot($this->storage, WordPressPaths::root(), $this->key);
            $bytes = isset($reference['rollback_zip']) ? $snapshots->storedBytes((string) $reference['rollback_zip']['snapshot']) : 0;
            for ($index = 0; $index < $reference['entries']; $index++) {
                if (microtime(true) >= $deadline) {
                    return null;
                }
                $bytes += (int) filesize($directory . '/entry-' . $index)
                    + $snapshots->storedBytes((string) ($this->record($id, $index)['snapshot'] ?? ''));
            }
            // A finished capture never changes.
            if (($this->jobs->read(self::TYPE, $id)['status'] ?? '') === 'completed') {
                @file_put_contents($cache, (string) $bytes, LOCK_EX);
                @chmod($cache, 0600);
            }

            return $bytes;
        } catch (\Throwable $unavailable) {
            return null;
        }
    }

    private static function olderThan(array $state, int $seconds): bool
    {
        $updated = strtotime((string) ($state['updated_at'] ?? ''));

        return is_int($updated) && $updated < time() - $seconds;
    }

    private static function removeFile(string $path, array &$result): void
    {
        $size = is_file($path) ? (int) filesize($path) : 0;
        if (!@unlink($path)) {
            throw new \RuntimeException('An old update copy could not be removed.');
        }
        ++$result['files'];
        $result['bytes'] += $size;
    }

    private function forget(string $id, string $binding): void
    {
        if ($binding !== '' && get_option($binding, '') === $id) {
            delete_option($binding);
        }
        delete_option('shieldx_native_package_point_' . $id);
        wp_clear_scheduled_hook(self::HOOK, [$id]);
    }

    /** Authenticate captured paths against the staged release and the current core writer. */
    public function authorizeCore(string $id, string $archiveHash, array $runtime): array
    {
        $reference = $this->reference($id);
        $scope = $reference['scope'];
        if (($scope['archive_sha256'] ?? '') !== $archiveHash || ($scope['runtime_sha256'] ?? '') !== hash('sha256', serialize($runtime))) {
            throw new \RuntimeException('The WordPress core release or update context changed after capture.');
        }
        $base = PackageUpdateBackup::base($scope);
        $distribution = $this->directory($id) . '/package/wordpress';
        $cursor = [];
        $index = 0;
        $chain = str_repeat('0', 64);
        $deadline = microtime(true) + 8.0;
        $walker = new NativeCoreUpdateFiles($distribution, $base, NativeCoreUpdateScope::fromWordPress($distribution, $runtime));
        $snapshots = new TargetedFileSnapshot($this->storage, WordPressPaths::root(), $this->key);
        while (($cursor['phase'] ?? '') !== 'completed') {
            self::withinVerificationBudget($deadline);
            $next = $walker->step($cursor);
            $cursor = $next['cursor'];
            $target = $next['path'];
            if ($target === null) {
                continue;
            }
            $live = PackageUpdateBackup::safePath($base, $target['target']);
            $before = self::stamp($live);
            $incoming = $target['source'] === null ? null : PackageUpdateBackup::safePath($distribution, $target['source']);
            $intent = $incoming === null ? null : self::stamp($incoming);
            if ($before === null && $intent === null) {
                continue;
            }
            if ($index >= $reference['entries']) {
                throw new \RuntimeException('WordPress core would now touch files outside its verified backup.');
            }
            $record = $this->record($id, $index++);
            if (($record['previous'] ?? '') !== $chain || $record['path'] !== $target['target'] || $record['kind'] !== $target['kind']
                || $record['source_path'] !== $target['source'] || $record['before'] !== $before || $record['intent'] !== $intent) {
                throw new \RuntimeException('The installed core files or the selected release changed after capture.');
            }
            if ($target['kind'] === 'file') {
                if ($incoming !== null && self::fileHash($incoming, $intent, $deadline) !== $record['intent_sha256']) {
                    throw new \RuntimeException('A staged core update file changed after capture.');
                }
                if ($before !== null) {
                    $saved = $snapshots->inspect($record['snapshot']);
                    if ($saved['relative'] !== PackageUpdateBackup::relative($scope, $record['path']) || $saved['sha256'] !== $record['before_sha256']
                        || $saved['backup_verification_status'] !== 'verified' || !in_array($id, $saved['manifest_pins'], true)
                        || self::fileHash($live, $before, $deadline) !== $record['before_sha256']) {
                        throw new \RuntimeException('A core file no longer matches its verified backup.');
                    }
                    $digest = hash_init('sha256');
                    for ($block = 0; $block < $saved['chunks']; $block++) {
                        self::withinVerificationBudget($deadline);
                        hash_update($digest, $snapshots->readChunk($record['snapshot'], $block));
                    }
                    if (!hash_equals($record['before_sha256'], hash_final($digest))) {
                        throw new \RuntimeException('An encrypted core backup file failed final verification.');
                    }
                }
            }
            $json = wp_json_encode($record, JSON_UNESCAPED_SLASHES);
            if (!is_string($json)) {
                throw new \RuntimeException('The core backup record could not be authenticated.');
            }
            $chain = hash('sha256', $json);
        }
        if ($index !== $reference['entries'] || !hash_equals($reference['sha256'], $chain)) {
            throw new \RuntimeException('The core update no longer matches its verified file scope.');
        }
        return $reference;
    }

    /** Confirm the native installer published the same bytes that were authorized. */
    public function verifyInstalled(array $reference): void
    {
        $id = $reference['job_id'];
        if ($this->reference($id) !== $reference) {
            throw new \RuntimeException('The installed package no longer matches its backup scope.');
        }
        $base = PackageUpdateBackup::base($reference['scope']);
        $deadline = microtime(true) + 5.0;
        for ($i = 0; $i < $reference['entries']; $i++) {
            self::withinVerificationBudget($deadline);
            $record = $this->record($id, $i);
            $path = PackageUpdateBackup::safePath($base, $record['path']);
            $current = self::stamp($path);
            if (($record['intent'] === null) !== ($current === null)
                || ($current !== null && ($current['mode'] & 0170000) !== ($record['intent']['mode'] & 0170000))
                || ($current !== null && $record['kind'] === 'file'
                    && ($current['size'] !== $record['intent']['size'] || self::fileHash($path, $current, $deadline) !== $record['intent_sha256']))) {
                throw new \RuntimeException('The native installer did not publish the expected package files.');
            }
        }
        $this->release($id);
    }

    /** Verify the opened file and its path around a native SHA-256 pass. An allowed timeout returns an empty string. */
    public static function fileHash(string $path, array $stamp, float $deadline, bool $allowYield = false): string
    {
        $stream = @fopen($path, 'rb');
        if (!is_resource($stream)) {
            throw new \RuntimeException('A package file could not be verified.');
        }
        try {
            $opened = fstat($stream);
            if (!is_array($opened) || array_intersect_key($opened, $stamp) !== $stamp) {
                throw new \RuntimeException('A package file changed before verification.');
            }
            $digest = hash_init('sha256');
            $remaining = $stamp['size'];
            while ($remaining > 0) {
                if ($allowYield) {
                    if (microtime(true) >= $deadline) {
                        return '';
                    }
                } else {
                    self::withinVerificationBudget($deadline);
                }
                $length = min(1048576, $remaining);
                $block = fread($stream, $length);
                if (!is_string($block) || strlen($block) !== $length) {
                    throw new \RuntimeException('A package file was not read completely.');
                }
                hash_update($digest, $block);
                $remaining -= $length;
            }
            $finished = fstat($stream);
            if (!is_array($finished) || array_intersect_key($finished, $stamp) !== $stamp || self::stamp($path) !== self::identity($stamp)) {
                throw new \RuntimeException('A package file changed during verification.');
            }
            return hash_final($digest);
        } finally {
            fclose($stream);
        }
    }

    private static function withinVerificationBudget(float $deadline): void
    {
        if (microtime(true) >= $deadline) {
            throw new \RuntimeException('Package file verification exceeded its request budget.');
        }
    }

    private function advance(array $state): array
    {
        $id = $state['job_id'];
        $directory = $this->directory($id);
        $private = $directory . '/package';
        if ($state['phase'] === 'zip_seal') {
            try {
                return $this->sealRollbackZip($state, $directory);
            } catch (\RuntimeException $error) {
                // The verified file backup is already sufficient for a rollback.
                unset($state['zip_snapshot']);
                $state['phase'] = 'zip_publish';
                return $state;
            }
        }
        if ($state['phase'] === 'zip_publish') {
            NativePackageRestore::publish($id);
            $state['phase'] = 'verified';
            $state['status'] = 'completed';
            return $state;
        }
        $live = isset($state['zip']) ? $directory . '/before-tree/' . $state['scope']['base'] : PackageUpdateBackup::base($state['scope']);
        if ($state['phase'] === 'zip_extract') {
            if ($state['zip']['before'] !== null) {
                NativePackageZip::extract($directory . '/before.zip', $state['zip']['before'], $directory . '/before-tree');
            } elseif (!wp_mkdir_p($live) || is_link($live)) {
                throw new \RuntimeException('The empty package baseline could not be created.');
            }
            NativePackageZip::extract($directory . '/intent.zip', $state['zip']['intent'], $private);
            $state['phase'] = 'staging';
            return $state;
        }
        if ($state['phase'] === 'discard_candidate') {
            if (self::discardCandidateEntry($private)) {
                $state['phase'] = 'verified';
                $state['status'] = 'completed';
            }
            return $state;
        }
        PrivateStoragePath::assertOutsideServedRoot($private);
        if (is_link($private) || !is_dir($private)) {
            throw new \RuntimeException('The staged package is unavailable.');
        }
        if ($state['phase'] === 'staging') {
            $state['phase'] = isset($state['overlay']) ? 'overlay' : (isset($state['selection']) ? 'selected' : 'installed');
            $state['walk'] = [['path' => $state['old']]];
        }
        $distribution = isset($state['overlay']) || isset($state['selection']) ? $private . '/' . $state['new'] : $private;
        if ($state['file'] !== null) {
            return $this->advanceFile($state, $distribution);
        }
        if ($state['phase'] === 'check') {
            return $this->verifyRecord($state, $live, $distribution);
        }
        if ($state['phase'] === 'overlay') {
            return $this->advanceOverlay($state, $live, $distribution);
        }
        if ($state['phase'] === 'selected') {
            $entry = $state['selection'][$state['selected']] ?? null;
            if ($entry === null) {
                $state['phase'] = 'check';
                $state['checked'] = 0;
                $state['checked_chain'] = str_repeat('0', 64);
                return $state;
            }
            $state['selected']++;
            return $this->captureSelectedEntry($state, $live, $distribution, $entry);
        }
        $installed = $state['phase'] === 'installed';
        if ($state['walk'] === []) {
            if ($installed) {
                $state['phase'] = 'incoming';
                $state['walk'] = [['path' => $state['new']]];
            } else {
                $state['phase'] = 'check';
                $state['checked'] = 0;
                $state['checked_chain'] = str_repeat('0', 64);
            }
            return $state;
        }
        $cursor = count($state['walk']) - 1;
        $node = $state['walk'][$cursor];
        $name = $node['path'];
        $currentBase = $installed ? $live : $private;
        $peerBase = $installed ? $private : $live;
        $path = PackageUpdateBackup::safePath($currentBase, $name);
        $current = self::stamp($path);
        if (isset($node['stamp'])) {
            if ($current !== $node['stamp']) {
                throw new \RuntimeException('A package directory changed during backup.');
            }
            $offset = $node['offset'];
            $entries = new \DirectoryIterator($path);
            try {
                $entries->seek($offset);
            } catch (\OutOfBoundsException $pastEnd) {
                array_pop($state['walk']);
                return $state;
            }
            if (!$entries->valid()) {
                array_pop($state['walk']);
            } else {
                if ($offset > self::CURSOR_ENTRIES) {
                    throw new \RuntimeException('A package directory exceeds the current enumeration limit.');
                }
                $state['walk'][$cursor]['offset']++;
                if (!$entries->isDot()) {
                    $state['walk'][] = ['path' => $name . '/' . $entries->getFilename()];
                }
            }
            return $state;
        }
        if ($current === null) {
            if (!$installed || $cursor !== 0 || $state['scope']['action'] !== 'install') {
                throw new \RuntimeException('A selected package path disappeared.');
            }
            array_pop($state['walk']);
            return $state;
        }
        $peer = self::stamp(PackageUpdateBackup::safePath($peerBase, $name));
        $kind = $current['mode'] & 0170000;
        if ($peer !== null && ($peer['mode'] & 0170000) !== $kind) {
            throw new \RuntimeException('A package path changes between a file and a directory.');
        }
        $record = ['path' => $name, 'kind' => $kind === 0040000 ? 'directory' : 'file',
            'before' => $installed ? $current : null, 'intent' => $installed ? $peer : $current];
        if ($kind === 0040000) {
            $state['walk'][$cursor] += ['stamp' => $current, 'offset' => 0];
            return !$installed && $peer !== null ? $state : $this->append($state, $record);
        }
        array_pop($state['walk']);
        if (!$installed && $peer !== null) {
            return $state;
        }
        $state['file'] = $record + ['snapshot' => '', 'before_sha256' => null, 'intent_sha256' => null, 'offset' => 0, 'digest' => PortableDigest::create('sha256')];
        return $state;
    }

    private function advanceOverlay(array $state, string $live, string $distribution): array
    {
        $walker = new NativeCoreUpdateFiles($distribution, $live, $state['overlay']);
        $next = $walker->step($state['overlay_cursor']);
        $state['overlay_cursor'] = $next['cursor'];
        if (($next['cursor']['phase'] ?? '') === 'completed') {
            $state['phase'] = 'check';
            $state['checked'] = 0;
            $state['checked_chain'] = str_repeat('0', 64);
            return $state;
        }
        return $next['path'] === null ? $state : $this->captureSelectedEntry($state, $live, $distribution, $next['path']);
    }

    private function captureSelectedEntry(array $state, string $live, string $distribution, array $entry): array
    {
        $before = self::stamp(PackageUpdateBackup::safePath($live, $entry['target']));
        $incoming = self::selectedSource($distribution, $entry['source']);
        $intent = $incoming === null ? null : self::stamp($incoming);
        $type = $entry['kind'] === 'directory' ? 0040000 : 0100000;
        if (($entry['source'] !== null && $intent === null) || ($before !== null && ($before['mode'] & 0170000) !== $type)
            || ($intent !== null && ($intent['mode'] & 0170000) !== $type)) {
            throw new \RuntimeException('A selected update path changed before capture.');
        }
        if ($before === null && $intent === null) {
            return $state;
        }
        $record = ['path' => $entry['target'], 'kind' => $entry['kind'], 'source_path' => $entry['source'], 'before' => $before, 'intent' => $intent];
        if ($type === 0040000) {
            return $this->append($state, $record);
        }
        $state['file'] = $record + ['snapshot' => '', 'before_sha256' => null, 'intent_sha256' => null, 'offset' => 0, 'digest' => PortableDigest::create('sha256')];
        return $state;
    }

    private static function selectedSource(string $directory, ?string $name): ?string
    {
        if ($name === null) {
            return null;
        }
        return $name === '' ? $directory : PackageUpdateBackup::safePath($directory, $name);
    }

    private function advanceFile(array $state, string $private): array
    {
        $file = $state['file'];
        $packageBatch = strpos($state['scope']['label'], 'plugin/') === 0;
        if ($file['before'] !== null && $file['before_sha256'] === null) {
            $relative = PackageUpdateBackup::relative($state['scope'], $file['path']);
            $snapshot = $this->backupSnapshots($state);
            if ($file['snapshot'] === '') {
                $state['file']['snapshot'] = $snapshot->start($relative)['id'];
                return $state;
            }
            $id = $file['snapshot'];
            $saved = $snapshot->inspect($id);
            if ($saved['relative'] !== $relative || array_intersect_key($file['before'], $saved['before']) != array_diff_key($saved['before'], ['exists' => true])) {
                throw new \RuntimeException('A package file changed before its backup was written.');
            }
            if ($saved['status'] !== 'ready') {
                $snapshot->step($id, $packageBatch);
            } elseif ($saved['backup_verification_status'] === '') {
                $snapshot->beginBackupVerification($id);
            } elseif ($snapshot->stepBackupVerification($id, $packageBatch)['status'] === 'verified') {
                $snapshot->pinUpdateManifest($id, $state['job_id']);
                $state['file']['before_sha256'] = $saved['sha256'];
            }
            return $state;
        }
        if ($file['intent'] !== null && $file['intent_sha256'] === null) {
            $path = PackageUpdateBackup::safePath($private, $file['source_path'] ?? $file['path']);
            $stat = $file['intent'];
            if ($packageBatch && $file['offset'] === 0 && $stat['size'] > 0) {
                $digest = self::fileHash($path, $stat, microtime(true) + 1.25, true);
                if ($digest !== '') {
                    $state['file']['intent_sha256'] = $digest;
                    return $state;
                }
            }
            if (self::stamp($path) !== $stat || !($stream = @fopen($path, 'rb'))) {
                throw new \RuntimeException('An incoming package file changed during backup.');
            }
            try {
                $length = min(self::CHUNK_BYTES, $stat['size'] - $file['offset']);
                if (self::identity(fstat($stream)) !== $stat || $length < 0 || fseek($stream, $file['offset']) !== 0
                    || !is_string($bytes = $length > 0 ? fread($stream, $length) : '') || strlen($bytes) !== $length
                    || self::identity(fstat($stream)) !== $stat) {
                    throw new \RuntimeException('An incoming package file could not be checked.');
                }
            } finally {
                fclose($stream);
            }
            $file['digest'] = PortableDigest::update($file['digest'], $bytes);
            $file['offset'] += $length;
            if ($file['offset'] === $stat['size']) {
                $file['intent_sha256'] = PortableDigest::finish($file['digest']);
            }
            $state['file'] = $file;
            return $state;
        }
        unset($file['offset'], $file['digest']);
        $state['file'] = null;
        return $this->append($state, $file);
    }

    private function append(array $state, array $entry): array
    {
        $index = $state['items_completed'];
        $id = $state['job_id'];
        $entry += ['index' => $index, 'previous' => $state['chain']];
        $path = $this->directory($id) . '/entry-' . $index;
        $json = wp_json_encode($entry, JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            throw new \RuntimeException('The package backup record could not be encoded.');
        }
        if (file_exists($path) || is_link($path)) {
            if ($this->record($id, $index) !== $entry) {
                throw new \RuntimeException('A package backup record conflicts with its checkpoint.');
            }
        } else {
            $sealed = CryptoBox::protect($json, $this->key, 'package/' . $id . '/' . $index);
            $temporary = $path . '.' . bin2hex(random_bytes(8));
            $stream = @fopen($temporary, 'x+b');
            if (!is_resource($stream)) {
                throw new \RuntimeException('A private package backup record could not be created.');
            }
            try {
                if ($sealed === '' || !@chmod($temporary, 0600) || fwrite($stream, $sealed) !== strlen($sealed) || !fflush($stream)
                    || !function_exists('fsync') || !fsync($stream)) {
                    throw new \RuntimeException('A private package backup record could not be verified.');
                }
            } finally {
                fclose($stream);
            }
            if (!@rename($temporary, $path)) {
                @unlink($temporary);
                throw new \RuntimeException('A private package backup record could not be saved.');
            }
        }
        $state['chain'] = hash('sha256', $json);
        $state['items_completed']++;
        return $state;
    }

    private function verifyRecord(array $state, string $live, string $private): array
    {
        if ($state['checked'] === $state['items_completed']) {
            if ($state['checked'] === 0 || !hash_equals($state['chain'], $state['checked_chain'])) {
                throw new \RuntimeException('The package scope manifest failed verification.');
            }
            // Core admission needs the authenticated extraction for the native updater's exact scope readback.
            if (isset($state['zip'])) {
                $state['phase'] = $state['zip']['before'] !== null && $state['old'] === $state['new']
                    && strpos($state['scope']['label'], 'plugin/') === 0 ? 'zip_seal' : 'zip_publish';
            } elseif (isset($state['overlay'])) {
                $state['phase'] = 'verified';
                $state['status'] = 'completed';
            } else {
                $state['phase'] = 'discard_candidate';
            }
            return $state;
        }
        $entry = $this->record($state['job_id'], $state['checked']);
        $incoming = array_key_exists('source_path', $entry) ? $entry['source_path'] : $entry['path'];
        $source = self::selectedSource($private, $incoming);
        if (($entry['previous'] ?? '') !== $state['checked_chain']
            || self::stamp(PackageUpdateBackup::safePath($live, $entry['path'])) !== $entry['before']
            || ($source === null ? null : self::stamp($source)) !== $entry['intent']) {
            throw new \RuntimeException('An installed or incoming package path changed during capture.');
        }
        if (!empty($entry['snapshot'])) {
            $snapshot = $this->backupSnapshots($state);
            $saved = $snapshot->inspect($entry['snapshot']);
            if ($saved['backup_verification_status'] !== 'verified' || $saved['sha256'] !== $entry['before_sha256']
                || !in_array($state['job_id'], $saved['manifest_pins'], true)) {
                throw new \RuntimeException('An encrypted package file backup failed verification.');
            }
        }
        $json = wp_json_encode($entry, JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            throw new \RuntimeException('A package backup record could not be checked.');
        }
        $state['checked_chain'] = hash('sha256', $json);
        $state['checked']++;
        return $state;
    }

    private function backupSnapshots(array $state): TargetedFileSnapshot
    {
        $root = isset($state['zip']) ? $this->directory($state['job_id']) . '/before-tree' : WordPressPaths::root();
        return new TargetedFileSnapshot($this->storage, $root, $this->key);
    }

    private function sealRollbackZip(array $state, string $directory): array
    {
        $snapshots = new TargetedFileSnapshot($this->storage, $directory, $this->key);
        if (empty($state['zip_snapshot'])) {
            $state['zip_snapshot'] = $snapshots->start('before.zip')['id'];
            return $state;
        }
        $id = $state['zip_snapshot'];
        $saved = $snapshots->inspect($id);
        if ($saved['status'] !== 'ready') {
            $snapshots->step($id, true);
        } elseif ($saved['backup_verification_status'] === '') {
            $snapshots->beginBackupVerification($id);
        } elseif ($snapshots->stepBackupVerification($id, true)['status'] === 'verified') {
            if ($saved['sha256'] !== $state['zip']['before']['sha256']) {
                throw new \RuntimeException('The encrypted rollback ZIP does not match the captured plugin.');
            }
            $snapshots->pinUpdateManifest($id, $state['job_id']);
            $state['rollback_zip'] = $id;
            $state['phase'] = 'zip_publish';
        }
        return $state;
    }

    private function discardZipWorkspace(string $id, float $deadline): bool
    {
        $directory = $this->directory($id);
        foreach (['before-tree', 'package', 'intent.zip', 'before.zip'] as $name) {
            do {
                if (microtime(true) >= $deadline) {
                    return false;
                }
            } while (!self::discardCandidateEntry($directory . '/' . $name));
        }
        return true;
    }

    /** Remove one leaf per checkpoint, without following links into the site. */
    private static function discardCandidateEntry(string $root): bool
    {
        $path = $root;
        for ($depth = 0; $depth < 128; $depth++) {
            clearstatcache(true, $path);
            if (is_link($path) || is_file($path)) {
                if (!@unlink($path)) {
                    throw new \RuntimeException('A private update candidate file could not be removed.');
                }
                return $path === $root;
            }
            if (!is_dir($path)) {
                if ($path === $root && !file_exists($path)) {
                    return true;
                }
                throw new \RuntimeException('A private update candidate path could not be verified.');
            }
            $entries = new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS);
            if ($entries->valid()) {
                $path = $entries->getPathname();
                continue;
            }
            unset($entries);
            if (!@rmdir($path)) {
                throw new \RuntimeException('A private update candidate directory could not be removed.');
            }
            return $path === $root;
        }
        throw new \RuntimeException('A private update candidate directory is too deeply nested to remove.');
    }

    private static function stamp(string $path): ?array
    {
        $stat = PackageUpdateBackup::entry($path);
        if ($stat === null) {
            return null;
        }
        if (($stat['mode'] & 0170000) === 0100000 && (($stat['mode'] & 07000) !== 0 || $stat['nlink'] !== 1)) {
            throw new \RuntimeException('A package file has unsupported filesystem metadata.');
        }
        return self::identity($stat);
    }

    private static function identity($stat): array
    {
        return is_array($stat) ? array_intersect_key($stat, array_flip(['dev', 'ino', 'mtime', 'ctime', 'size', 'mode', 'uid', 'gid'])) : [];
    }

    private function directory(string $id): string
    {
        if (!self::validId($id)) {
            throw new \InvalidArgumentException('The package backup identifier is invalid.');
        }
        $root = $this->storage->baseDir() . '/jobs-v2/' . self::TYPE;
        $path = $root . '/' . hash('sha256', $id);
        if (is_link($root) || is_link($path)) {
            throw new \RuntimeException('The package backup workspace is unsafe.');
        }
        PrivateStoragePath::assertOutsideServedRoot(is_dir($path) ? $path : (is_dir($root) ? $root : dirname($root)));
        return $path;
    }

    private static function validId(string $id): bool
    {
        return preg_match('/^update-[a-f0-9]{32}$/D', $id) === 1;
    }

    private static function schedule(string $id): void
    {
        if (!wp_next_scheduled(self::HOOK, [$id]) && !wp_schedule_single_event(time() + 2, self::HOOK, [$id])) {
            throw new \RuntimeException('The package backup job could not be scheduled.');
        }
    }
}
