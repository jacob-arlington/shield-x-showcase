<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

final class ShadowReviewHistory
{
    public const OPTION = 'shieldx_shadow_review_history';
    public const LIMIT = 100;

    /** Keep only compact receipts. Never copy job payloads, backup bytes or raw errors into options. */
    public static function record(string $action, int $userId, array $result, string $scanId = '', string $path = ''): void
    {
        if (!empty($result['backup_job_id']) || $userId < 1) {
            return;
        }
        try {
            $job = (string) ($result['job_id'] ?? '');
            $status = $result['status'] ?? (!empty($result['ok']) ? 'completed' : 'failed');
            $missing = (int) ($result['missing_acknowledged_count'] ?? 0);
            $done = (int) ($result['done_count'] ?? ($result['confirmed_count'] ?? (int) ($status === 'completed')) + $missing);
            $failed = (int) ($result['failed_count'] ?? (int) ($status === 'failed'));
            $entry = [
                'action' => $action, 'actor' => $userId, 'time' => time(), 'scan' => $scanId, 'path' => $path,
                'done' => $done, 'failed' => $failed, 'stopped' => $status === 'failed',
                'point' => (string) ($result['session_point'] ?? $result['restore_id'] ?? ''), 'job' => $job,
            ];
            $lock = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), self::OPTION);
            try {
                $entries = self::recent();
                $key = $job !== '' ? $job : bin2hex(random_bytes(12));
                update_option(self::OPTION, array_slice([$key => $entry] + $entries, 0, self::LIMIT, true), false);
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the private review history lock.
                fclose($lock);
            }
        } catch (\Throwable $error) {
            // A reporting problem must never reverse or repeat a completed file action.
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not record a shadow review history entry.');
        }
    }

    public static function finished(array $job): void
    {
        $mode = $job['mode'] ?? '';
        if (!in_array($job['status'] ?? '', ['completed', 'failed'], true)) {
            return;
        }
        if ($mode === RemoteSettingsSave::TRUST_BATCH) {
            $action = !empty($job['retry_review']) ? 'retry' : (!empty($job['refresh_review']) ? 'rescan' : 'approval');
            self::record($action, (int) $job['user_id'], $job, (string) ($job['scan_id'] ?? ''));
        } elseif (isset($job['review_path'], $job['review_action'])) {
            if ($job['status'] === 'completed') {
                $job['restore_id'] = $job['job_id'];
            }
            self::record($job['review_action'], (int) $job['user_id'], $job, '', $job['review_path']);
        }
    }

    public static function recent(): array
    {
        $entries = get_option(self::OPTION, []);
        return is_array($entries) ? array_filter($entries, 'is_array') : [];
    }
}
