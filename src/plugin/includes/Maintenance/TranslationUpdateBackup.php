<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Translation undo releases its local locks and removes only a newly created empty destination directory.

/** Scope a native language-pack update to the package and its locale-specific removals. */
final class TranslationUpdateBackup
{
    public const COMPONENT = 'file.translation_update';
    private const MAX_FILES = 4096;
    private const MAX_BACKUP_BYTES = 8388608;

    public static function prepare(string $source, string $remoteSource, object $language): array
    {
        global $wp_filesystem;
        if (!is_object($wp_filesystem) || get_class($wp_filesystem) !== 'WP_Filesystem_Direct' || !defined('WP_LANG_DIR')) {
            throw new \RuntimeException('The local language-pack source and destination could not be verified.');
        }
        $remote = BackupStorageManager::requiredNativeUpdateStorage();
        $type = $language->type ?? '';
        $locale = $language->language ?? '';
        $slug = $language->slug ?? '';
        if (!in_array($type, ['core', 'plugin', 'theme'], true) || !is_string($locale)
            || preg_match('/^[a-z]{2,3}(?:_[a-zA-Z0-9]+)*$/D', $locale) !== 1
            || ($type !== 'core' && (!is_string($slug) || preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/D', $slug) !== 1))) {
            throw new \RuntimeException('The language-pack locale or target is invalid.');
        }
        $prefix = $type === 'core' ? $locale : $slug . '-' . $locale;
        $source = self::canonicalDirectory($source);
        $remoteSource = self::canonicalDirectory($remoteSource);
        $upgrade = self::canonicalDirectory(WordPressPaths::contentDir() . '/upgrade');
        if (strpos($remoteSource . '/', $upgrade . '/') !== 0 || $remoteSource === $upgrade
            || strpos($source . '/', $remoteSource . '/') !== 0) {
            throw new \RuntimeException('The unpacked language pack is outside the WordPress upgrade directory.');
        }
        $base = self::canonicalDirectory((string) WP_LANG_DIR);
        $root = self::canonicalDirectory(WordPressPaths::root());
        if (strpos($base . '/', $root . '/') !== 0 || $base === $root) {
            throw new \RuntimeException('The language directory is outside the supported WordPress scope.');
        }
        $subdir = $type === 'core' ? '' : $type . 's';
        $context = ['base' => $base, 'parent' => ScopedLocalFile::parentIdentity($base . '/.language-scope'), 'subdir' => $subdir,
            'prefix' => $prefix, 'label' => $type === 'core' ? $locale : $type . '/' . $prefix];
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = self::lock($storage, $context);
        $pointLock = null;
        try {
            $destination = self::destination($context);
            $directoryExists = is_dir($destination);
            $context['destination_parent'] = $directoryExists ? ScopedLocalFile::parentIdentity($destination . '/.language-scope') : null;
            $baseNames = $type === 'core' ? [$locale, 'admin-' . $locale, 'admin-network-' . $locale, 'continents-cities-' . $locale] : [$prefix];
            $targets = [];
            foreach ($baseNames as $baseName) {
                foreach (['.po', '.mo', '.l10n.php'] as $suffix) {
                    $name = $baseName . $suffix;
                    $path = $destination . '/' . $name;
                    if (file_exists($path) || is_link($path)) {
                        $targets[$name] = null;
                    }
                }
            }
            if ($directoryExists) {
                foreach (new \FilesystemIterator($destination, \FilesystemIterator::SKIP_DOTS) as $file) {
                    $name = $file->getFilename();
                    if (strpos($name, $prefix . '-') === 0 && substr($name, -5) === '.json') {
                        if (!self::localeJson($name, $prefix) || count($targets) >= self::MAX_FILES) {
                            throw new \RuntimeException('The installed language pack needs a larger or different backup scope.');
                        }
                        $targets[$name] = null;
                    }
                }
            }
            $package = [];
            $packageBytes = 0;
            $stream = false;
            foreach (new \FilesystemIterator($source, \FilesystemIterator::SKIP_DOTS) as $file) {
                $name = $file->getFilename();
                $standard = false;
                foreach ($baseNames as $baseName) {
                    $standard = $standard || in_array($name, [$baseName . '.mo', $baseName . '.po', $baseName . '.l10n.php'], true);
                }
                if ((!$standard && !self::localeJson($name, $prefix)) || $file->isLink() || !$file->isFile()
                    || (!array_key_exists($name, $targets) && count($targets) >= self::MAX_FILES)) {
                    throw new \RuntimeException('The language pack contains an unsupported path or requires a larger backup scope.');
                }
                $identity = ScopedLocalFile::currentIdentity($file->getPathname());
                if ($identity === null) {
                    throw new \RuntimeException('A planned language-pack file disappeared.');
                }
                $packageBytes += $identity['size'];
                $stream = $stream || $identity['size'] > ScopedLocalFile::MAX_INLINE_BYTES || $packageBytes > self::MAX_BACKUP_BYTES;
                $package[$name] = $targets[$name] = ScopedLocalFile::hashOnIdentity($file->getPathname(), $identity);
            }
            if ($targets === []) {
                throw new \RuntimeException('WordPress did not provide a supported language-pack file scope.');
            }
            if ($directoryExists) {
                // The native upgrader can replace a destination emptied by its own scoped removals.
                $context['destination_renewal'] = true;
                foreach (new \FilesystemIterator($destination, \FilesystemIterator::SKIP_DOTS) as $entry) {
                    if (!array_key_exists($entry->getFilename(), $targets)) {
                        $context['destination_renewal'] = false;
                        break;
                    }
                }
                if ($context['destination_renewal'] && $subdir === '') {
                    $context['base_parent'] = ScopedLocalFile::parentIdentity($base);
                }
            }
            ksort($targets, SORT_STRING);
            $priorBytes = 0;
            foreach (array_keys($targets) as $name) {
                $identity = ScopedLocalFile::currentIdentity($destination . '/' . $name);
                $size = $identity['size'] ?? 0;
                $priorBytes += $size;
                $stream = $stream || $size > ScopedLocalFile::MAX_INLINE_BYTES || $priorBytes > self::MAX_BACKUP_BYTES;
            }
            if ($stream || count($targets) > 512) {
                $capture = NativePackageCapture::fromWordPress();
                $anchor = dirname($base);
                $directory = basename($base) . ($subdir === '' ? '' : '/' . $subdir);
                $scope = [
                    'base' => $anchor === $root ? '' : substr($anchor, strlen($root) + 1),
                    'parent' => ScopedLocalFile::parentIdentity($anchor . '/.package-scope'),
                    'label' => 'language-pack/' . $context['label'], 'action' => 'update',
                    'translation_directory' => $directory, 'translation_plan' => hash('sha256', serialize($targets)),
                ];
                if ($directoryExists && empty($context['destination_renewal'])) {
                    $scope['translation_parent'] = $context['destination_parent'];
                }
                $selection = $directoryExists ? [] : [['target' => $directory, 'source' => '', 'kind' => 'directory']];
                foreach ($targets as $name => $hash) {
                    $selection[] = ['target' => $directory . '/' . $name, 'source' => $hash === null ? null : $name, 'kind' => 'file'];
                }
                $packageLock = PackageUpdateBackup::lock($storage, $scope);
                fclose($lock);
                $lock = $packageLock;
                $job = $capture->queueTranslation($source, $scope, $selection);
                if ($job['status'] !== 'completed' || $job['restore_id'] === '') {
                    throw new NativeUpdateBackupPending('The language pack requires a resumable file backup. SHIELD-X queued its capture before the update can start.',
                        $job['restore_id'], $job['id']);
                }
                $pointLock = ScopedChangeBackup::acquireRestorePointUseLock(RestorePointManager::fromWordPress(), $job['restore_id']);
                $upload = $remote === null ? [] : NativeUpdateRemoteBackup::requireStreamed($remote, $job['restore_id'], $job['id']);
                $reference = $capture->authorize($job['id'], $source);
                return ['id' => $job['restore_id'], 'lock' => $pointLock, 'target_lock' => $lock, 'stream' => $reference, 'remote' => $remote !== null] + $upload;
            }
            $previous = [];
            $readBytes = 0;
            foreach ($targets as $name => $hash) {
                $current = ScopedLocalFile::read($destination . '/' . $name);
                $readBytes += $current['state']['size'] ?? 0;
                if ($readBytes > self::MAX_BACKUP_BYTES) {
                    throw new \RuntimeException('The language pack changed while preparing its backup. Retry to prepare its current scope.');
                }
                $previous[$name] = $current === null ? null : ['state' => $current['state'], 'bytes' => $current['bytes']];
            }
            $before = $context + ['files' => $previous];
            $after = $context + ['files' => $targets];
            $backup = $remote === null
                ? ScopedChangeBackup::prepareSingleHostFile(RestorePointManager::TRANSLATION_UPDATE, self::COMPONENT, $before, $after, 0)
                : NativeUpdateRemoteBackup::prepare($remote, RestorePointManager::TRANSLATION_UPDATE, self::COMPONENT, $before, $after);
            if ($remote !== null) {
                $left = $package;
                foreach (new \FilesystemIterator($source, \FilesystemIterator::SKIP_DOTS) as $file) {
                    $name = $file->getFilename();
                    $read = isset($left[$name]) ? ScopedLocalFile::read($file->getPathname()) : null;
                    if ($read === null || $read['state']['sha256'] !== $left[$name]) {
                        throw new \RuntimeException('The language pack changed while uploading its backup.');
                    }
                    unset($left[$name]);
                }
                if ($left !== []) {
                    throw new \RuntimeException('The language pack changed while uploading its backup.');
                }
            }
            if (!self::allMatch($before, self::beforeDigests($before))) {
                throw new \RuntimeException('The installed language files changed before the update could start.');
            }
            if ($remote !== null) {
                foreach ($baseNames as $name) {
                    foreach (['.po', '.mo', '.l10n.php'] as $suffix) {
                        if (!array_key_exists($name . $suffix, $targets)
                            && (file_exists($destination . '/' . $name . $suffix) || is_link($destination . '/' . $name . $suffix))) {
                            throw new \RuntimeException('A language file appeared while uploading the backup.');
                        }
                    }
                }
                if (is_dir($destination)) {
                    foreach (new \FilesystemIterator($destination, \FilesystemIterator::SKIP_DOTS) as $file) {
                        $name = $file->getFilename();
                        if (!array_key_exists($name, $targets) && strpos($name, $prefix . '-') === 0 && substr($name, -5) === '.json') {
                            throw new \RuntimeException('A language file appeared while uploading the backup.');
                        }
                    }
                }
            }
            return $backup + ['target_lock' => $lock, 'after' => $after, 'remote' => $remote !== null];
        } catch (\Throwable $error) {
            if (is_resource($pointLock)) {
                fclose($pointLock);
            }
            if (isset($backup) && is_resource($backup['lock'])) {
                if ($remote !== null) {
                    NativeUpdateRemoteBackup::discardStage($backup);
                }
                fclose($backup['lock']);
            }
            fclose($lock);
            throw $error;
        }
    }

    public static function finish(array $backup): void
    {
        if (isset($backup['stream'])) {
            NativePackageCapture::fromWordPress()->verifyInstalled($backup['stream']);
            return;
        }
        if (!self::allMatch($backup['after'], $backup['after']['files'], true)) {
            throw new \RuntimeException('The installed language pack does not yet match the protected update.');
        }
        ScopedChangeBackup::finishNativeUpdate($backup, RestorePointManager::TRANSLATION_UPDATE, self::COMPONENT);
    }

    public static function observe(array $before, ?array $after): array
    {
        if ($after === null) {
            throw new \RuntimeException('The language-pack update receipt has no intended result.');
        }
        $lock = self::lock(ScopedLocalFile::stagingDirectory(), $before);
        try {
            $destination = self::destination($before, true);
            $prior = self::beforeDigests($before);
            $observed = [];
            foreach ($after['files'] as $name => $expected) {
                $file = ScopedLocalFile::read($destination . '/' . $name);
                $digest = $file['state']['sha256'] ?? null;
                if ($digest !== null && $digest !== $expected && $digest !== $prior[$name]) {
                    throw new \RuntimeException('One of the selected language files conflicts with the protected update.');
                }
                $observed[$name] = $digest;
            }
            if ($observed === $after['files']) {
                return $after;
            }
            if ($observed === $prior) {
                return $before;
            }
            // WordPress may stop after removing old locale files and before copying replacements.
            return array_replace($after, ['files' => $observed]);
        } finally {
            fclose($lock);
        }
    }

    public static function restore(array $before, array $after, bool $preflight, bool $retry = false): void
    {
        $storage = ScopedLocalFile::stagingDirectory();
        $lock = self::lock($storage, $before);
        try {
            $destination = self::destination($before, true);
            $changes = [];
            foreach ($before['files'] as $name => $previous) {
                $current = ScopedLocalFile::read($destination . '/' . $name);
                $digest = $current['state']['sha256'] ?? null;
                if ($retry && $digest === ($previous['state']['sha256'] ?? null)) {
                    continue;
                }
                if ($digest !== $after['files'][$name]) {
                    throw new \RuntimeException('A selected translation file changed after the backup.');
                }
                if ($digest !== ($previous['state']['sha256'] ?? null)) {
                    $changes[$name] = $current;
                }
            }
            if ($preflight || $changes === []) {
                return;
            }
            $parent = ScopedLocalFile::parentIdentity($destination . '/.language-scope');
            foreach ($changes as $name => $current) {
                $target = $destination . '/' . $name;
                $previous = $before['files'][$name];
                if ($previous === null) {
                    ScopedLocalFile::removeAt($target, $parent, $current);
                    continue;
                }
                $metadata = array_intersect_key($current['state'] ?? $previous['state'], ['mode' => true, 'uid' => true, 'gid' => true]);
                $metadata['mtime'] = $previous['state']['mtime'];
                ScopedLocalFile::checkPublication($storage, $target, $metadata);
                ScopedLocalFile::publishAt($storage, $target, $parent, $current, $previous['bytes'], $metadata);
            }
            if (!self::allMatch($before, self::beforeDigests($before), true)) {
                throw new \RuntimeException('The restored language-pack files could not be verified.');
            }
            if ($before['subdir'] !== '' && $before['destination_parent'] === null) {
                @rmdir($destination);
            }
        } finally {
            fclose($lock);
        }
    }

    private static function destination(array $context, bool $afterNativeWrite = false): string
    {
        $base = $context['base'];
        if ($afterNativeWrite && $context['subdir'] === '' && !empty($context['destination_renewal'])) {
            ScopedLocalFile::assertParent($base, $context['base_parent']);
        } else {
            ScopedLocalFile::assertParent($base . '/.language-scope', $context['parent']);
        }
        $path = $context['subdir'] === '' ? $base : $base . '/' . $context['subdir'];
        if (is_link($path) || (file_exists($path) && self::canonicalDirectory($path) !== $path)) {
            throw new \RuntimeException('The language-pack destination was replaced.');
        }
        if (isset($context['destination_parent']) && (!$afterNativeWrite || empty($context['destination_renewal']))) {
            ScopedLocalFile::assertParent($path . '/.language-scope', $context['destination_parent']);
        }
        return $path;
    }

    private static function canonicalDirectory(string $path): string
    {
        $path = rtrim(str_replace('\\', '/', $path), '/');
        $resolved = realpath($path);
        if (!is_string($resolved) || !is_dir($path) || str_replace('\\', '/', $resolved) !== $path) {
            throw new \RuntimeException('A language-pack directory cannot be verified.');
        }
        return $path;
    }

    private static function localeJson(string $name, string $prefix): bool
    {
        return preg_match('/^' . preg_quote($prefix, '/') . '-[a-zA-Z0-9._-]+\.json$/D', $name) === 1;
    }

    private static function beforeDigests(array $before): array
    {
        return array_map(static function (?array $file): ?string { return $file['state']['sha256'] ?? null; }, $before['files']);
    }

    private static function allMatch(array $context, array $digests, bool $afterNativeWrite = false): bool
    {
        $destination = self::destination($context, $afterNativeWrite);
        foreach ($digests as $name => $expected) {
            $file = ScopedLocalFile::read($destination . '/' . $name);
            if (($file['state']['sha256'] ?? null) !== $expected) {
                return false;
            }
        }
        return true;
    }

    /** @return resource */
    private static function lock(string $storage, array $scope)
    {
        // All language updates into the same directory cooperate.
        return ScopedLocalFile::lock($storage, 'translation:' . $scope['base'] . '/' . $scope['subdir']);
    }
}
