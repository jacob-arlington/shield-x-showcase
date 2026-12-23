<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

/** Factory for the experimental, same-site guarded rate workflow. */
final class ExperimentalGuardedRateFactory
{
    public static function change(): ExperimentalGuardedRateChange
    {
        [$journal, $jobs, $fence, $pins, $storage, $table, $key] = self::dependencies();
        $catalog = new TargetedReceiptCatalog($storage, $key, $journal->siteIdentity());
        return new ExperimentalGuardedRateChange($journal, $jobs, $fence, $catalog, $pins, $table, $key,
            static function () use ($table): bool { return self::supportedEnvironment($table); });
    }

    public static function restore(): ExperimentalGuardedRateRestore
    {
        [$journal, $jobs, $fence, $pins, $storage, $table, $key] = self::dependencies();
        $catalog = new TargetedReceiptCatalog($storage, $key, $journal->siteIdentity());
        return new ExperimentalGuardedRateRestore($journal, $jobs, $fence, $pins, $table, $key,
            static function () use ($table): bool { return self::supportedEnvironment($table); }, null, null, $catalog);
    }

    /**
     * Supports core wpdb and WordPress's in-process object cache only. Unknown
     * option/query hooks and external caches are rejected. Every SHIELD-X
     * writer must still participate in the durable mutation protocol before an
     * entry point may enable this experimental factory.
     */
    public static function supportedEnvironment(string $table): bool
    {
        global $wpdb;
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || constant('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') !== true
            || !defined('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION') || constant('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION') !== true
            || !is_object($wpdb) || get_class($wpdb) !== 'wpdb' || ($wpdb->options ?? null) !== $table
            || preg_match('/^[A-Za-z0-9_]{1,64}$/D', $table) !== 1
            || !defined('DB_HOST') || stripos((string) DB_HOST, 'p:') === 0
            || !function_exists('wp_using_ext_object_cache') || wp_using_ext_object_cache()
            || !function_exists('has_filter')) {
            throw new \RuntimeException('The guarded rate workflow requires standard WordPress database and local cache behavior.');
        }
        GuardedCacheInvalidationSql::requireSafeQueryHooks();
        ExperimentalAtomicCacheVersion::requireCompatibleHooks();
        $name = RateLimitSettings::OPTION_NAME;
        foreach (['pre_option_', 'option_', 'default_option_', 'sanitize_option_', 'pre_update_option_',
            'update_option_', 'add_option_', 'delete_option_'] as $prefix) {
            if (has_filter($prefix . $name) !== false) {
                throw new \RuntimeException('Rate-settings hooks are unsupported by the guarded workflow.');
            }
        }
        return true;
    }

    /** @return array{TargetedOptionJournal,GuardedWriteJob,TargetedMutationFence,ArchivePinRegistry,FileStorage,string,string} */
    private static function dependencies(): array
    {
        global $wpdb;
        if (!defined('DB_NAME') || !is_object($wpdb) || get_class($wpdb) !== 'wpdb'
            || !is_string($wpdb->options ?? null) || !function_exists('wp_salt') || !function_exists('get_current_blog_id')) {
            throw new \RuntimeException('The guarded rate workflow is unavailable.');
        }
        $table = $wpdb->options;
        self::supportedEnvironment($table);
        $key = (string) wp_salt('auth');
        $scope = serialize([(string) DB_NAME, $table, (int) get_current_blog_id()]);
        $storage = FileStorage::fromWordPress();
        $journal = TargetedOptionJournal::fromWordPress();
        $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key);
        $fence = TargetedMutationFence::fromWordPress();
        return [$journal, $jobs, $fence, ArchivePinRegistry::fromWordPress(), $storage, $table, $key];
    }
}
