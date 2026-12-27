<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Support\BackgroundTime;

/**
 * Sends the finished local backup of an update to Google Drive, in small steps after the update.
 * An update needs only its complete local backup. It never waits for Drive.
 */
final class NativeUpdateRemoteBackup
{
    public const HOOK = 'shieldx_native_update_upload_step';
    private const OPTION_PREFIX = 'shieldx_native_update_upload_';
    /** All uploads of one request share this time. A server that starts WP-Cron every few minutes would otherwise need hours. */
    private const RUN_SECONDS = 20;
    /** The time when a file scan is due in the same request. */
    private const SHARED_RUN_SECONDS = 8;
    /** @var float */
    private static $stopAt = 0.0;

    /** Queue a sealed local restore point. A problem with the queue never changes the update or its local backup. */
    public static function queue(string $id, string $mode): void
    {
        try {
            if (!self::validId($id) || !BackupStorageSettings::fromWordPress()->usesGoogle()) {
                return;
            }
            $key = self::OPTION_PREFIX . hash('sha256', $mode . '/' . $id);
            if ((self::pending($key)['id'] ?? '') !== $id && !add_option($key, ['id' => $id], '', false)) {
                throw new \RuntimeException('The Google Drive copy of an update backup could not be queued.');
            }
            self::schedule([$id, $mode, $key]);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('[SHIELD-X] The local update backup was kept, but its Google Drive copy was not queued: ' . $error->getMessage());
        }
    }

    public static function advance(string $id, string $mode, string $key): void
    {
        if (!self::validId($id) || preg_match('/^' . self::OPTION_PREFIX . '[a-f0-9]{64}$/D', $key) !== 1
            || !in_array($mode, [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE], true)
            || (self::pending($key)['id'] ?? '') !== $id) {
            return;
        }
        $args = [$id, $mode, $key];
        $manager = RestorePointManager::fromWordPress();
        if (!is_file($manager->restoreDirectory() . '/' . $id . '/manifest.json')) {
            self::forget($args);
            return;
        }
        if (!RestorePointSettings::fromWordPress()->enabled()) {
            self::retryIn($args, 3600);
            return;
        }
        try {
            if ($manager->completedSetupManifest($id) === []) {
                if (($manager->preparedSetupRestorePoint($id, $mode)['scope_status'] ?? '') !== 'prepared') {
                    throw new \RuntimeException('The local backup cannot be read now.');
                }
                // Up to 2.8.0 an update waited for this copy. The update that starts now makes its own backup.
                SetupRestorePointUpload::fromWordPress($mode)->forgetNativeUpdate($id);
                $manager->discardUpdateRemoteStage($id);
                self::forget($args);
                return;
            }
            // Publish the next tick first so process termination can resume the upload.
            // It is due after this run, or a second cron runner would meet the lock of this one.
            self::retryIn($args, 60);
            self::$stopAt = self::$stopAt > 0 ? self::$stopAt : microtime(true) + BackgroundTime::slice(
                BackgroundTime::isDue(ScheduledScanRunner::HOOK) ? self::SHARED_RUN_SECONDS : self::RUN_SECONDS
            );
            $longest = 0.0;
            do {
                $started = microtime(true);
                // Every step saves its checkpoint and releases its locks.
                $status = SetupRestorePointUpload::fromWordPress($mode)->stepNativeUpdate($id)['status'] ?? '';
                $longest = max($longest, microtime(true) - $started);
                // A step that would probably end too late belongs to the next run.
            } while ($status === 'running' && microtime(true) + $longest < self::$stopAt);
            if (in_array($status, ['completed', 'failed'], true)) {
                self::forget($args);
                if ($status === 'failed') {
                    \ShieldX\Support\ErrorLog::write('[SHIELD-X] The Google Drive copy of update backup ' . $id . ' failed. The local backup was kept.');
                }
            } elseif ($status === 'running') {
                if (isset(self::pending($key)['failures'])) {
                    update_option($key, ['id' => $id], false);
                }
                self::retryIn($args, 2);
            } else {
                // Drive is not available now. Try again later, without a request every few seconds.
                self::retryIn($args, 900);
            }
        } catch (\Throwable $error) {
            // Another request can hold the lock for a moment. A lasting problem is logged once and tried less often.
            $failures = min(100, (int) (self::pending($key)['failures'] ?? 0) + 1);
            update_option($key, ['id' => $id, 'failures' => $failures], false);
            if ($failures === 5) {
                \ShieldX\Support\ErrorLog::write('[SHIELD-X] The Google Drive copy of update backup ' . $id . ' is delayed: ' . $error->getMessage());
            }
            self::retryIn($args, $failures < 5 ? 60 : 900);
        }
    }

    /** Continue uploads that lost their event, for example while SHIELD-X was not active. */
    public static function resumePending(): void
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- WordPress has no function that lists options by prefix.
        $keys = $wpdb->get_col($wpdb->prepare('SELECT option_name FROM %i WHERE option_name LIKE %s LIMIT 100', $wpdb->options, $wpdb->esc_like(self::OPTION_PREFIX) . '%'));
        foreach (is_array($keys) ? $keys : [] as $key) {
            $id = (string) (self::pending((string) $key)['id'] ?? '');
            foreach ([RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE] as $mode) {
                if ($key === self::OPTION_PREFIX . hash('sha256', $mode . '/' . $id)) {
                    self::queue($id, $mode);
                }
            }
        }
    }

    private static function retryIn(array $args, int $seconds): void
    {
        try {
            wp_clear_scheduled_hook(self::HOOK, $args);
            self::schedule($args, $seconds);
        } catch (\Throwable $error) {
            // The hourly maintenance schedules it again.
            return;
        }
    }

    private static function forget(array $args): void
    {
        delete_option($args[2]);
        wp_clear_scheduled_hook(self::HOOK, $args);
    }

    private static function pending(string $key): array
    {
        $value = get_option($key, []);
        return is_array($value) ? $value : [];
    }

    private static function validId(string $id): bool
    {
        return preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) === 1;
    }

    private static function schedule(array $args, int $seconds = 2): void
    {
        if (!wp_next_scheduled(self::HOOK, $args) && !wp_schedule_single_event(time() + $seconds, self::HOOK, $args)) {
            throw new \RuntimeException('The Google Drive backup job could not be scheduled.');
        }
    }
}
