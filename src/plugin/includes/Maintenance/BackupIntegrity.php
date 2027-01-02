<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Security\AuditLogger;

/** A read-only weekly check. Never let an unavailable provider cause local retirement. */
final class BackupIntegrity
{
    private const PREFIX = 'shieldx_integrity_';

    public static function remember(string $kind, string $id): void
    {
        if (preg_match('/^(db|restore)-\d{8}-\d{6}-[a-f0-9]{32}$/D', $id)) {
            update_option(self::PREFIX . $kind, $id, false);
        }
    }

    public static function retired(string $kind, string $id): void
    {
        // A separate tombstone cannot overwrite a newer capture in a concurrent request.
        if (get_option(self::PREFIX . $kind) === $id) {
            update_option(self::PREFIX . $kind . '_retired', $id, false);
        }
    }

    public static function summary(): array
    {
        $results = [];
        foreach (['database', 'point'] as $kind) {
            $state = get_option(self::PREFIX . $kind . '_check', []);
            if (is_array($state) && isset($state['id'], $state['local'], $state['remote'], $state['checked'])) {
                $results[$kind] = array_intersect_key($state, array_flip(['id', 'local', 'remote', 'checked']));
            }
        }
        return $results;
    }

    public static function run(AuditLogger $logger): void
    {
        foreach (['database', 'point'] as $kind) {
            $key = self::PREFIX . $kind;
            $state = (array) get_option($key . '_check', []);
            if (time() < (int) ($state['next'] ?? 0)) {
                continue;
            }
            $point = $kind === 'point';
            $latest = (string) get_option($key, '');
            $retired = (string) get_option($key . '_retired', '');
            $id = !empty($state['pending']) ? $state['id'] : $latest;
            if ($id === $retired) {
                $id = $latest;
            }
            if (!$id || $id === $retired) {
                // The small points before an update hold only the changed parts. They are no backup of the site.
                $recent = $point ? array_values(array_filter(RestorePointManager::fromWordPress()->recent(20), static function (array $item): bool {
                    return empty($item['truncated']) && ($item['snapshot_scope'] ?? '') !== 'setup_changes';
                })) : DatabaseBackupManager::fromWordPress()->recent(1, true);
                $id = (string) ($recent[0][$point ? 'restore_id' : 'backup_id'] ?? '');
                if (!$id || $id === $retired) {
                    update_option($key . '_check', ['next' => time() + 86400], false);
                    continue;
                }
                if (get_option($key, '') === $latest) {
                    self::remember($kind, $id);
                }
            }
            if (($state['id'] ?? '') !== $id) {
                $state = [];
            }
            $cursor = (array) ($state['cursor'] ?? []);
            try {
                if (($state['remote'] ?? '') === 'running') {
                    $result = ['status' => $state['local']];
                } elseif ($point) {
                    $result = RestorePointManager::fromWordPress()->verifyPointIntegrity($id, 2.0, $cursor);
                } else {
                    $result = DatabaseBackupManager::fromWordPress()->verifyArchiveIntegrity($id, 2.0, $cursor);
                }
            } catch (\Throwable $error) {
                $result = ['status' => 'unavailable'];
            }
            $local = $result['status'];
            $remote = 'pending';
            if ($local !== 'running') {
                try {
                    $remote = BackupStorageManager::fromWordPress()->integrityMetadata($id, $point);
                } catch (\Throwable $error) {
                    $remote = 'unavailable';
                }
                if ($local === 'missing' && $remote === 'metadata_only' && BackupStorageSettings::fromWordPress()->mode() === BackupStorageSettings::MODE_GOOGLE) {
                    $local = 'remote_only';
                }
            }
            $started = $remote === 'running' ? ($state['started'] ?? time()) : null;
            if ($remote === 'running' && time() - (int) $started > 39600) {
                $remote = 'incomplete';
            }
            $running = $local === 'running' || $remote === 'running';
            // The backup itself already said that it left something out. That is no damage.
            $failed = !$running && (!in_array($local, ['verified', 'remote_only', 'incomplete'], true)
                || in_array($remote, ['unavailable', 'mismatch', 'missing', 'incomplete'], true));
            $tries = (int) ($state['tries'] ?? 0) + ($failed ? 1 : 0);
            $pending = $running || ($failed && $tries < 3);
            $alert = $pending ? ($state['alert'] ?? '') : ($failed ? $local . '/' . $remote : '');
            $check = compact('id', 'local', 'remote', 'pending', 'alert') + [
                'checked' => time(), 'next' => time() + ($running ? 45 : ($pending ? 1800 : 604800)),
                'started' => $running ? $started : null,
                'cursor' => $result['cursor'] ?? [], 'tries' => $pending ? $tries : 0,
            ];
            if ($running && function_exists('wp_schedule_single_event') && !wp_next_scheduled('shieldx_verify_backup_step')) {
                wp_schedule_single_event(time() + 60, 'shieldx_verify_backup_step');
            }
            if (update_option($key . '_check', $check, false) && !$pending && $failed && $alert !== ($state['alert'] ?? '')) {
                $logger->warning('backup.integrity_failed', ['backup_id' => $id, 'status' => $local, 'remote' => $remote, 'ok' => false]);
            }
        }
    }
}
