<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

/** Builds the experimental rate sequence against the configured Drive account. */
final class ExperimentalTargetedDriveFactory
{
    /** Build authenticated recovery transport without relying on a local receipt or catalog. */
    public static function recovery(): ExperimentalTargetedDrive
    {
        global $wpdb;
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') || constant('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') !== true
            || !defined('DB_NAME') || !is_object($wpdb) || !is_string($wpdb->options ?? null)
            || !function_exists('wp_salt') || !function_exists('get_current_blog_id')) {
            throw new \RuntimeException('The remote targeted recovery service is unavailable.');
        }
        $storage = FileStorage::fromWordPress();
        $key = (string) wp_salt('auth');
        $scope = serialize([(string) DB_NAME, $wpdb->options, (int) get_current_blog_id()]);
        $journal = TargetedOptionJournal::fromWordPress();
        $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key);
        $fence = TargetedMutationFence::fromWordPress();
        $catalog = new TargetedReceiptCatalog($storage, $key, $journal->siteIdentity());
        $client = new GoogleDriveClient(GoogleDriveSettings::fromWordPress(), null, 8, 1);
        $folder = $client->ensureBackupFolderPath([BackupStorageManager::fromWordPress()->setupUploadSiteFolderName(), 'targeted-settings']);
        $folderId = $folder['id'] ?? '';
        if (empty($folder['ok']) || !is_string($folderId) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $folderId) !== 1) {
            throw new \RuntimeException('The configured remote targeted backup folder is unavailable.');
        }
        return new ExperimentalTargetedDrive($storage, $journal, $catalog, $fence, $client, $key, $folderId, null, $jobs);
    }

    public static function sequence(string $receiptId): ExperimentalGuardedRemoteRateSequence
    {
        global $wpdb;
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') || constant('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') !== true
            || !defined('DB_NAME') || !is_object($wpdb) || !is_string($wpdb->options ?? null)
            || !function_exists('wp_salt') || !function_exists('get_current_blog_id')) {
            throw new \RuntimeException('The remote targeted backup service is unavailable.');
        }
        $storage = FileStorage::fromWordPress();
        $key = (string) wp_salt('auth');
        $scope = serialize([(string) DB_NAME, $wpdb->options, (int) get_current_blog_id()]);
        $journal = TargetedOptionJournal::fromWordPress();
        $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key);
        $fence = TargetedMutationFence::fromWordPress();
        $catalog = new TargetedReceiptCatalog($storage, $key, $journal->siteIdentity());
        $client = new GoogleDriveClient(GoogleDriveSettings::fromWordPress(), null, 8, 1);
        $receipt = $journal->read($receiptId);
        $folderId = $receipt['remote_folder'] ?? '';
        if ($folderId === '' && isset($receipt['redo_for'])) {
            $controllerId = $journal->remoteControllerReceiptId($receiptId);
            if ($controllerId !== '') { $folderId = (string) ($journal->read($controllerId)['remote_folder'] ?? ''); }
        }
        if ($folderId === '') {
            $folder = $client->ensureBackupFolderPath([BackupStorageManager::fromWordPress()->setupUploadSiteFolderName(), 'targeted-settings']);
            $folderId = $folder['id'] ?? '';
            if (empty($folder['ok']) || !is_string($folderId) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $folderId) !== 1) {
                throw new \RuntimeException('The configured remote targeted backup folder is unavailable.');
            }
            $capturedFence = $receipt['fence'] ?? null;
            if (!is_array($capturedFence)) { throw new \RuntimeException('The targeted backup fence is unavailable.'); }
            TargetedMutationFence::withRecoveryQuarantine(static function () use ($fence, $capturedFence, $journal, $receiptId, $folderId): void {
                $fence->withGuard($capturedFence, static function () use ($journal, $receiptId, $folderId): void {
                    $journal->bindRemoteSequenceFolder($receiptId, $folderId);
                });
            });
        }
        $drive = new ExperimentalTargetedDrive($storage, $journal, $catalog, $fence, $client, $key, $folderId, null, $jobs);
        return new ExperimentalGuardedRemoteRateSequence($journal, $drive, ExperimentalGuardedRateFactory::change(), ExperimentalGuardedRateFactory::restore());
    }
}
