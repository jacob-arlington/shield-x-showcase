<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close local update and upload lock handles after the private remote backup step.

/** Schedule large staged copies outside the updater request and bind retries to their exact plan. */
final class NativeUpdateRemoteBackup
{
    public const HOOK = 'shieldx_native_update_upload_step';
    private const OPTION_PREFIX = 'shieldx_native_update_upload_';

    /** Require a verified archive before installing a package with streamed file snapshots. */
    public static function requireStreamed(BackupStorageManager $remote, string $id, string $captureId): array
    {
        $mode = RestorePointManager::PACKAGE_UPDATE;
        $key = self::streamKey($id, $captureId);
        $state = SetupRestorePointUpload::fromWordPress($mode)->nativeUpdateStatus($id);
        if (($state['status'] ?? '') === 'failed') {
            if ((self::pending($key)['id'] ?? '') === $id) {
                delete_option($key);
                wp_clear_scheduled_hook(self::HOOK, [$id, $mode, $key]);
            }
            NativePackageCapture::fromWordPress()->release($captureId);
            $message = (string) ($state['message'] ?? 'The required Google Drive package archive failed.');
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The update coordinator displays this as escaped updater feedback.
            throw new \RuntimeException($message . ' Retry the update to prepare a fresh backup.');
        }
        if (($state['status'] ?? '') !== 'completed') {
            self::queueStreamed($id, $captureId);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The backup and capture identifiers are internal exception fields.
            throw new NativeUpdateBackupPending('The Google Drive package archive is pending. Retry this update after the remote copy is verified.', $id, $captureId);
        }
        $manager = RestorePointManager::fromWordPress();
        $manifest = $manager->nativeUpdateRemoteManifest($id, $mode);
        $archive = $manifest['scope_package_update']['archive'] ?? [];
        $catalog = $remote->verifiedNativeUpdateObjects($id);
        if (($manifest['scope_package_update']['stream']['job_id'] ?? '') !== $captureId
            || ($catalog[0]['hash'] ?? '') !== hash_file('sha256', $manager->restoreDirectory() . '/' . $id . '/manifest.json')
            || ($catalog[1]['hash'] ?? '') !== ($manifest['scope_receipt']['sha256'] ?? null)
            || ($catalog[2]['hash'] ?? '') !== ($archive['sha256'] ?? null) || ($catalog[2]['size'] ?? 0) !== ($archive['size'] ?? null)) {
            throw new \RuntimeException('The verified Google Drive archive does not match the package restore point.');
        }
        return ['upload_key' => $key];
    }

    public static function queueStreamed(string $id, string $captureId): void
    {
        $key = self::streamKey($id, $captureId);
        if ((self::pending($key)['id'] ?? '') !== $id && !add_option($key, ['id' => $id, 'claimed' => false], '', false)) {
            throw new \RuntimeException('The Google Drive package archive could not be queued.');
        }
        self::schedule([$id, RestorePointManager::PACKAGE_UPDATE, $key]);
    }

    private static function streamKey(string $id, string $captureId): string
    {
        return self::key(RestorePointManager::PACKAGE_UPDATE, PackageUpdateBackup::COMPONENT, ['capture_id' => $captureId, 'id' => $id], []);
    }

    public static function prepare(BackupStorageManager $remote, string $mode, string $component, array $before, array $after): array
    {
        $key = self::key($mode, $component, $before, $after);
        $manager = RestorePointManager::fromWordPress();
        $pending = self::pending($key);
        $id = $pending['id'] ?? '';
        if (is_string($id) && self::validId($id) && !is_file($manager->restoreDirectory() . '/' . $id . '/manifest.json')) {
            delete_option($key);
            $id = '';
        }
        if (is_string($id) && self::validId($id)) {
            $worker = SetupRestorePointUpload::fromWordPress($mode);
            $state = $worker->nativeUpdateStatus($id);
            if (($state['status'] ?? '') === 'failed') {
                delete_option($key);
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The update coordinator displays this as escaped updater feedback.
                throw new \RuntimeException((string) ($state['message'] ?? 'The update backup failed. Retry to create a fresh backup.'));
            }
            if (($state['status'] ?? '') !== 'completed') {
                self::schedule([$id, $mode, $key]);
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The backup identifier is an internal exception field.
                throw new NativeUpdateBackupPending('The required Google Drive backup is pending. Retry the update after the backup has been verified.', $id);
            }
            $lock = ScopedChangeBackup::acquireRestorePointUseLock($manager, $id);
            try {
                $manifest = $manager->nativeUpdateRemoteManifest($id, $mode);
                $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][$component] ?? [];
                $catalog = $remote->verifiedNativeUpdateObjects($id);
                $stage = $manager->restoreDirectory() . '/' . $id . '/.pre-write-remote';
                if (($receipt['status'] ?? '') !== 'attempted' || ($receipt['before'] ?? null) !== $before
                    || ($receipt['intent'] ?? null) !== $after
                    || ($catalog[0]['hash'] ?? null) !== hash_file('sha256', $stage . '/manifest.json')
                    || ($catalog[1]['hash'] ?? null) !== ($manifest['scope_receipt']['sha256'] ?? null)
                    || ($catalog[1]['hash'] ?? null) !== hash_file('sha256', $stage . '/setup-scope.receipt')) {
                    throw new \RuntimeException('The verified Google Drive backup no longer matches this update.');
                }
                if (empty($pending['claimed']) && !update_option($key, ['id' => $id, 'claimed' => true], false)) {
                    throw new \RuntimeException('The verified Google Drive backup could not be reserved for the update.');
                }
                return ['id' => $id, 'lock' => $lock, 'upload_key' => $key];
            } catch (\Throwable $error) {
                fclose($lock);
                throw $error;
            }
        }

        $point = ScopedChangeBackup::prepareSingleHostFile($mode, $component, $before, $after, 0);
        $id = $point['id'];
        try {
            $stage = $manager->stageUpdateRemoteCopy($id, $mode, $component);
            $receiptBytes = $stage['manifest']['scope_receipt']['size'];
            $manifestBytes = filesize($stage['directory'] . '/manifest.json');
            if (max($receiptBytes, $manifestBytes) <= GoogleDriveClient::uploadChunkBytes()) {
                $remote->uploadNativeUpdateCopy($stage['directory'], $stage['manifest']);
                return $point;
            }
            if (!add_option($key, ['id' => $id, 'claimed' => false], '', false)) {
                throw new \RuntimeException('The required Google Drive backup job could not be recorded.');
            }
            try {
                self::schedule([$id, $mode, $key]);
            } catch (\Throwable $error) {
                delete_option($key);
                throw $error;
            }
        } catch (\Throwable $error) {
            $manager->discardUpdateRemoteStage($id);
            fclose($point['lock']);
            throw $error;
        }
        fclose($point['lock']);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The backup identifier is an internal exception field.
        throw new NativeUpdateBackupPending('The required Google Drive backup was queued. Retry the update after the backup has been verified.', $id);
    }

    public static function advance(string $id, string $mode, string $key): void
    {
        if (!self::validId($id) || preg_match('/^' . self::OPTION_PREFIX . '[a-f0-9]{64}$/D', $key) !== 1
            || !in_array($mode, [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE], true)) {
            return;
        }
        $pending = self::pending($key);
        if (($pending['id'] ?? '') !== $id || !empty($pending['claimed'])) {
            return;
        }
        $args = [$id, $mode, $key];
        if (!RestorePointSettings::fromWordPress()->enabled()) {
            wp_clear_scheduled_hook(self::HOOK, $args);
            return;
        }
        $point = RestorePointManager::fromWordPress()->restoreDirectory() . '/' . $id;
        if (!is_file($point . '/manifest.json')) {
            delete_option($key);
            wp_clear_scheduled_hook(self::HOOK, $args);
            return;
        }
        try {
            // Publish the next tick first so process termination can resume the upload.
            self::schedule($args);
            $result = SetupRestorePointUpload::fromWordPress($mode)->stepNativeUpdate($id);
            if (($result['status'] ?? '') !== 'running') {
                wp_clear_scheduled_hook(self::HOOK, $args);
            }
        } catch (\Throwable $error) {
            // A competing request may hold the backup lock. The next tick retries it.
            return;
        }
    }

    public static function discardStage(array $point): void
    {
        RestorePointManager::fromWordPress()->discardUpdateRemoteStage($point['id']);
        $key = $point['upload_key'] ?? '';
        if ($key !== '' && (self::pending($key)['id'] ?? '') === $point['id']) {
            delete_option($key);
        }
    }

    public static function awaitsUpdate(string $id, string $mode, string $component, array $receipt): bool
    {
        if (($receipt['status'] ?? '') !== 'attempted' || !is_array($receipt['before'] ?? null) || !is_array($receipt['intent'] ?? null)) {
            return false;
        }
        $pending = self::pending(self::key($mode, $component, $receipt['before'], $receipt['intent']));
        return ($pending['id'] ?? '') === $id && empty($pending['claimed']);
    }

    private static function key(string $mode, string $component, array $before, array $after): string
    {
        return self::OPTION_PREFIX . hash_hmac('sha256', serialize([$mode, $component, $before, $after]), (string) wp_salt('auth'));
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

    private static function schedule(array $args): void
    {
        if (!wp_next_scheduled(self::HOOK, $args) && !wp_schedule_single_event(time() + 2, self::HOOK, $args)) {
            throw new \RuntimeException('The required Google Drive backup job could not be scheduled.');
        }
    }
}
