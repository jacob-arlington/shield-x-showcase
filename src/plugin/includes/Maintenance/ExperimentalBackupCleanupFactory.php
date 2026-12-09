<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Core\FileTypeSettings;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

/** Production dependencies for the v3 cleanup workflow, gated until verified. */
final class ExperimentalBackupCleanupFactory
{
    public static function create(): ExperimentalBackupReferenceInventory
    {
        global $wpdb;
        if (!ExperimentalBackupCatalog::enabled() || !ExperimentalBackupCleanupReadiness::ready()
            || !is_object($wpdb) || !function_exists('wp_salt') || !defined('ABSPATH')) {
            throw new \RuntimeException('Indexed database backup cleanup is unavailable.');
        }
        $exclusionClass = defined('SHIELDX_V3_CLEANUP_EXCLUSION_PROVIDER') ? SHIELDX_V3_CLEANUP_EXCLUSION_PROVIDER : null;
        if (!is_string($exclusionClass) || $exclusionClass === '' || !class_exists($exclusionClass)
            || !is_subclass_of($exclusionClass, BackupCleanupExclusion::class)) {
            throw new \RuntimeException('A verified emergency recovery exclusion provider is unavailable.');
        }
        $exclusion = new $exclusionClass();
        if (!$exclusion instanceof BackupCleanupExclusion) { throw new \RuntimeException('The emergency recovery exclusion provider is invalid.'); }
        $storage = FileStorage::fromWordPress();
        $base = $storage->baseDir();
        PrivateStoragePath::assertOutsideServedRoot($base);
        PrivateStoragePath::assertOutsideServedRoot($base, (string) ABSPATH);
        if (!$storage->isManagedStorageRoot()) { throw new \RuntimeException('Private backup storage is unavailable.'); }
        $directory = $base . '/v3-cleanup-jobs';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Create the local cleanup directory with owner-only mode.
        if (is_link($directory) || (!is_dir($directory) && !@mkdir($directory, 0700)) || is_link($directory)) {
            throw new \RuntimeException('Private cleanup job storage is unavailable.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Use a local directory handle to sync the cleanup checkpoint.
        $parent = @fopen($base, 'r');
        if (!is_resource($parent)) { throw new \RuntimeException('Private cleanup job storage cannot be synchronized.'); }
        try {
            if (!function_exists('fsync') || !@fsync($parent)) { throw new \RuntimeException('Private cleanup job storage cannot be synchronized.'); }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Use a local directory handle to sync the cleanup checkpoint.
        } finally { fclose($parent); }
        $key = (string) wp_salt('auth');
        $pins = new ArchivePinRegistry($storage, $key);
        $catalog = new ExperimentalBackupCatalog($storage, $pins, $key);
        $pins->withExclusiveLock(static function () use ($catalog): void { $catalog->begin(); });
        $database = new DatabaseBackupManager($wpdb, $storage);
        $restoreSettings = get_option(RestorePointSettings::OPTION_NAME, []);
        $fileSettings = get_option(FileTypeSettings::OPTION_NAME, []);
        $restore = new RestorePointManager($storage, $database, (string) ABSPATH,
            new RestorePointSettings(is_array($restoreSettings) ? $restoreSettings : []),
            new FileTypeSettings(is_array($fileSettings) ? $fileSettings : []));
        return new ExperimentalBackupReferenceInventory($directory, $key, $catalog, $restore, $pins, '', $database, $storage,
            new CooperativeBackupSurvivor(), $exclusion);
    }
}
