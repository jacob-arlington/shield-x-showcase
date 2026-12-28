<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Core\RequestCache;
use ShieldX\Core\SchedulerBridge;

/** Each runner owns its queue under the same lease as its capture cursor. */
final class ScheduledTransferQueue
{
    public const ARG = 'retry_upload';
    public const UNBOUND = 'unbound';
    public const DEFERRED_PARENTS = 'shieldx_restore_point_deferred_parents';
    private const MAX_RETRY_DELAY = 21600;

    public static function pending(string $hook): array
    {
        $state = get_option($hook . '_transfers', []);
        $items = is_array($state['pending'] ?? null) ? $state['pending'] : [];
        foreach ($items as $id => $item) {
            if (!is_array($item)) {
                $items[$id] = [];
            } elseif (isset($item['waiting_for_parent'])) {
                $items[$id]['waiting_for_parent'] = filter_var($item['waiting_for_parent'], FILTER_VALIDATE_BOOLEAN);
            }
        }
        return $items;
    }

    public static function deferredParents(): array
    {
        return (array) get_option(self::DEFERRED_PARENTS, []);
    }

    public static function saveDeferredParents(array $parents): void
    {
        // Manual uploads share the inventory lock, but do not own the cron transfer queue.
        if (!RequestCache::confirmOptionWrite(self::DEFERRED_PARENTS, $parents, update_option(self::DEFERRED_PARENTS, $parents, false))) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not save deferred Drive-only cleanup. Local copies may remain.');
        }
    }

    public static function unreadable(string $hook): bool
    {
        $state = get_option($hook . '_transfers', []);
        return !is_array($state) || array_key_exists('damaged_pending', $state)
            || (array_key_exists('pending', $state) && !is_array($state['pending']));
    }

    /** Backup IDs that can still be recognized in entries SHIELD-X could not read. */
    public static function damagedIds(string $hook): array
    {
        $state = get_option($hook . '_transfers', []);
        $damaged = !is_array($state) ? $state : [
            $state['damaged_pending'] ?? null,
            isset($state['pending']) && !is_array($state['pending']) ? $state['pending'] : null,
        ];
        $text = is_string($damaged) ? $damaged : (string) wp_json_encode($damaged, JSON_PARTIAL_OUTPUT_ON_ERROR);
        preg_match_all('/(?:db|restore)-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}/', $text, $matches);

        return array_values(array_unique($matches[0]));
    }

    /** Drop only unreadable entries after an administrator reviewed them. The caller holds the runner lease. */
    public static function clearDamaged(string $hook): bool
    {
        if (!self::unreadable($hook)) {
            return false;
        }
        $state = get_option($hook . '_transfers', []);
        $state = is_array($state) ? $state : [];
        unset($state['damaged_pending']);
        if (array_key_exists('pending', $state) && !is_array($state['pending'])) {
            unset($state['pending']);
        }
        if (!self::save($hook, $state)) {
            return false;
        }
        self::schedule($hook);

        return true;
    }

    public static function summary(string $hook): array
    {
        $state = get_option($hook . '_transfers', []);
        return [
            'pending_uploads' => count(self::pending($hook)),
            'queue_damaged' => self::unreadable($hook),
            'last_capture_at' => self::statTime($state['last_capture_at'] ?? null),
            'last_upload_at' => self::statTime($state['last_upload_at'] ?? null),
        ];
    }

    /** @param mixed $value */
    private static function statTime($value): int
    {
        if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
            return 0;
        }
        $timestamp = (int) $value;

        return $timestamp > 0 && $timestamp <= time() ? $timestamp : 0;
    }

    /** Publish the pin before the runner releases the active capture. */
    public static function captured(string $hook, string $id, array $result): bool
    {
        $state = get_option($hook . '_transfers', []);
        if (!is_array($state)) {
            $state = ['damaged_pending' => $state];
        }
        if (array_key_exists('pending', $state) && !is_array($state['pending'])) {
            $state['damaged_pending'] = $state['pending'];
            $state['pending'] = [];
        }
        $state['last_capture_at'] = time();
        $previous = $state['pending'][$id] ?? null;
        if (($state['verified_run_id'] ?? '') === $id) {
            unset($state['verified_run_id']);
        }
        $remote = $result['remote_status'] ?? 'local';
        if ($remote === 'uploaded') {
            $state['last_upload_at'] = time();
            unset($state['pending'][$id]);
        } elseif ($remote !== 'local' && ($result['destination'] ?? '') !== self::UNBOUND) {
            $state['pending'][$id] = [
                'database_backup_id' => (string) ($result['database_backup_id'] ?? ''),
                'destination' => $result['destination'] ?? self::destination(),
                'archive_sha256' => $result['archive_sha256'] ?? '',
                'attempts' => 0,
                'due' => time() + 900,
            ];
            if (filter_var($result['waiting_for_parent'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
                $state['pending'][$id]['waiting_for_parent'] = true;
            }
            if (self::blocked($result, 'transfer_blocked')) {
                $state['pending'][$id]['blocked'] = true;
                if (!empty($result['receipt_mismatch'])) {
                    $state['pending'][$id]['receipt_mismatch'] = true;
                }
                unset($state['pending'][$id]['due']);
            }
        }
        $saved = self::save($hook, $state);
        if (!$saved && $remote === 'uploaded' && is_array($previous)) {
            $saved = self::rememberUpload($hook, $id, $previous);
        }
        self::schedule($hook);
        // Missing statistics alone must not replay an already verified transfer.
        return $saved || ($previous === null && !isset($state['pending'][$id]));
    }

    public static function schedule(string $hook): void
    {
        $state = (array) get_option($hook . '_transfers', []);
        $due = self::needsHistoryRepair($hook, $state) ? [time() + 900] : [];
        if (!empty($state['pending']) && is_array($state['pending']) && BackupStorageSettings::fromWordPress()->usesGoogle()) {
            // Keep the original due time and dependencies intact while a different account is active.
            $destination = self::destination();
            foreach ($state['pending'] as $item) {
                if (is_array($item) && !self::damaged($item) && !self::blocked($item) && ($item['destination'] ?? '') === $destination) {
                    $due[] = self::invalidDeadline($item) ? time() : (int) $item['due'];
                }
            }
        }
        if ($due) {
            SchedulerBridge::ensureContinuation($hook, [self::ARG], max(60, (int) min($due) - time()), true);
        }
    }

    private static function blocked(array $item, string $field = 'blocked'): bool
    {
        if (!array_key_exists($field, $item)) {
            return false;
        }
        // Unknown states require operator review before any automatic upload.
        return !in_array($item[$field], [false, 0, '0', 'false'], true);
    }

    public static function damaged(array $item): bool
    {
        $digest = array_key_exists('archive_sha256', $item) ? $item['archive_sha256'] : '';
        return !is_string($digest) || ($digest !== '' && preg_match('/^[a-f0-9]{64}$/D', $digest) !== 1)
            || !is_string($item['destination'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $item['destination']) !== 1
            || (!self::blocked($item) && (!is_int($item['due'] ?? null) || $item['due'] <= 0));
    }

    public static function waitingForDestination(array $item): bool
    {
        $destination = is_string($item['destination'] ?? null) ? $item['destination'] : '';
        return preg_match('/^[a-f0-9]{64}$/D', $destination) === 1 && $destination !== self::captureDestination();
    }

    private static function invalidDeadline(array $item): bool
    {
        return ($item['due'] ?? 0) > time() + self::MAX_RETRY_DELAY;
    }

    public static function needsAttention(array $item): bool
    {
        return self::damaged($item) || self::invalidDeadline($item) || self::blocked($item)
            || filter_var($item['waiting_for_parent'] ?? false, FILTER_VALIDATE_BOOLEAN) || self::waitingForDestination($item);
    }

    /** Called with the runner lease and restore inventory lock held. Keep the files. */
    public static function cancelBlockedSiteUpload(string $id): bool
    {
        $hook = ScheduledRestorePointRunner::HOOK;
        $state = (array) get_option($hook . '_transfers', []);
        if (!is_array($state['pending'] ?? null) || !array_key_exists($id, $state['pending'])
            || !self::needsAttention((array) $state['pending'][$id])) {
            return false;
        }
        unset($state['pending'][$id]);
        return self::save($hook, $state);
    }

    /** Caller holds the database runner lease. This releases the pin without deleting the archive. */
    public static function cancelBlockedDatabaseUpload(string $id): bool
    {
        $hook = ScheduledBackupRunner::HOOK;
        $state = (array) get_option($hook . '_transfers', []);
        if (!is_array($state['pending'] ?? null) || !array_key_exists($id, $state['pending'])
            || !self::needsAttention((array) $state['pending'][$id])) {
            return false;
        }
        unset($state['pending'][$id]);
        return self::save($hook, $state);
    }

    /**
     * An explicit retry can only select a stopped item at its original destination.
     * With $steps, the upload sends only a part at a time and says when it continues.
     */
    public static function retry(string $hook, callable $upload, string $requestedId = '', bool $steps = false): array
    {
        $state = get_option($hook . '_transfers', []);
        if (!is_array($state) || (array_key_exists('pending', $state) && !is_array($state['pending']))) {
            return ['status' => 'failed', 'reason' => 'damaged_queue',
                'message' => __('The upload queue is unreadable. Local backups were retained.', 'xerotact-shield-x-security')];
        }
        // A failed queue write may have left the uploaded item in place.
        $marker = $hook . '_verified_transfers';
        $verified = get_option($marker, []);
        if (is_array($verified) && $verified) {
            $repaired = [];
            foreach ($verified as $id => $entry) {
                if (is_array($entry) && $entry === ($state['pending'][$id] ?? null)) {
                    unset($state['pending'][$id]);
                    $state['last_upload_at'] = time();
                    $repaired[] = (string) $id;
                    if (self::matchesRun($hook, (string) $id, self::lastRun($hook))) {
                        $state['verified_run_id'] = (string) $id;
                    }
                }
            }
            if ($repaired && !self::save($hook, $state)) {
                self::schedule($hook);
                return ['status' => 'paused', 'message' => __('Could not save the scheduled upload result.', 'xerotact-shield-x-security')];
            }
            delete_option($marker);
        }
        // Repair history under the runner lease, even if the provider has since been disabled.
        if (self::needsHistoryRepair($hook, $state)) {
            self::recordDelivery($hook, $state['verified_run_id'], ['status' => 'completed']);
        }
        if (!BackupStorageSettings::fromWordPress()->usesGoogle()) {
            self::schedule($hook);
            return ['status' => 'skipped', 'reason' => 'drive_disabled'];
        }
        $destination = self::destination();
        $pending = $state['pending'] ?? [];
        // The names start with the time, so a parent goes before the points that need it.
        ksort($pending, SORT_STRING);
        foreach ($pending as $id => $item) {
            if (!is_array($item) || self::damaged($item)) {
                continue;
            }
            if ($requestedId !== '') {
                if ($id !== $requestedId || !self::needsAttention($item)) {
                    continue;
                }
                if ($destination !== ($item['destination'] ?? null)) {
                    return ['status' => 'skipped', 'message' => __('Reconnect the original Google Drive destination before retrying.', 'xerotact-shield-x-security')];
                }
            } elseif (self::blocked($item) || ((int) ($item['due'] ?? 0) > time() && !self::invalidDeadline($item))
                || $destination !== ($item['destination'] ?? null)) {
                continue;
            }
            $attempts = $item['attempts'] ?? 0;
            $attempts = (is_int($attempts) || is_string($attempts)) && ctype_digit((string) $attempts)
                ? min(5, (int) $attempts) : 0;
            if ($steps && !self::blocked($item)) {
                // A server can stop this worker at any time. Plan the next try before the upload starts.
                $item['attempts'] = min(5, $attempts + 1);
                $item['due'] = time() + min(self::MAX_RETRY_DELAY, 900 * (1 << $item['attempts']));
                $state['pending'][$id] = $item;
                if (!self::save($hook, $state)) {
                    self::schedule($hook);
                    return ['status' => 'paused', 'message' => __('Could not save the scheduled upload result.', 'xerotact-shield-x-security')];
                }
                self::schedule($hook);
            }
            try {
                $result = $upload((string) $id, $item['destination'], (string) ($item['archive_sha256'] ?? ''));
            } catch (\Throwable $error) {
                $result = ['status' => 'paused', 'message' => __('Scheduled upload failed. The local copy was retained.', 'xerotact-shield-x-security')];
            }
            $previous = $item;
            unset($state['pending'][$id], $item['blocked'], $item['waiting_for_parent'], $item['receipt_mismatch']);
            if (($result['remote_status'] ?? '') === 'uploaded') {
                $state['last_upload_at'] = time();
                // Commit verification with the queue removal. An older transfer cannot replace this proof.
                if (self::matchesRun($hook, (string) $id, self::lastRun($hook))) {
                    $state['verified_run_id'] = (string) $id;
                }
                foreach ($state['pending'] as $child => $waiting) {
                    // Its parent may be this one. Do not let it wait for a retry that can be hours away.
                    if (is_array($waiting) && !self::damaged($waiting) && !self::blocked($waiting)
                        && filter_var($waiting['waiting_for_parent'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
                        $state['pending'][$child] = ['attempts' => 0, 'due' => time()] + $waiting;
                    }
                }
                $result['status'] = 'completed';
            } elseif (self::blocked($result, 'transfer_blocked')) {
                $item['blocked'] = true;
                if (!empty($result['receipt_mismatch'])) {
                    $item['receipt_mismatch'] = true;
                }
                unset($item['due']);
                $state['pending'][$id] = $item;
                $result['status'] = 'failed';
            } elseif ($steps && !empty($result['upload_continues'])) {
                $item['attempts'] = 0;
                $item['due'] = time() + 60;
                $state['pending'][$id] = $item;
                $result['status'] = 'running';
                $result['storage_message'] = self::progressMessage($result);
            } else {
                if (filter_var($result['waiting_for_parent'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
                    $item['waiting_for_parent'] = true;
                }
                $item['attempts'] = min(5, $attempts + 1);
                $item['due'] = time() + min(self::MAX_RETRY_DELAY, 900 * (1 << $item['attempts']));
                $state['pending'][$id] = $item;
                $result['status'] = 'paused';
            }
            if (!self::save($hook, $state)) {
                if ($result['status'] === 'completed') {
                    self::rememberUpload($hook, (string) $id, $previous);
                }
                $result['status'] = 'paused';
                $result['message'] = __('Could not save the scheduled upload result.', 'xerotact-shield-x-security');
                unset($result['storage_message']);
            } elseif ($result['status'] !== 'running') {
                self::recordDelivery($hook, (string) $id, $result);
                if ($result['status'] === 'completed' && ($result['retire_local'] ?? null) instanceof \Closure) {
                    $result['retire_local']();
                }
            }
            self::schedule($hook);
            return [
                'status' => $result['status'],
                'message' => (string) ($result['storage_message'] ?? $result['message'] ?? ''),
                ($hook === ScheduledBackupRunner::HOOK ? 'backup_id' : 'restore_id') => $id,
            ];
        }
        self::schedule($hook);
        return ['status' => 'skipped', 'reason' => 'no_due_upload'];
    }

    /** @param array<string,mixed> $upload */
    public static function progressMessage(array $upload): string
    {
        return (int) ($upload['upload_total'] ?? 0) > 0
            /* translators: 1: number of finished files, 2: total number of files. */
            ? sprintf(__('The Google Drive upload is not finished. It continues by itself: %1$d of %2$d files are done.', 'xerotact-shield-x-security'), (int) ($upload['upload_done'] ?? 0), (int) $upload['upload_total'])
            : __('The Google Drive upload is not finished. It continues by itself.', 'xerotact-shield-x-security');
    }

    private static function lastRun(string $hook): array
    {
        $option = $hook === ScheduledBackupRunner::HOOK ? ScheduledBackupSettings::LAST_RUN_OPTION : ScheduledRestorePointSettings::LAST_RUN_OPTION;
        return (array) get_option($option, []);
    }

    private static function matchesRun(string $hook, string $id, array $last): bool
    {
        $field = $hook === ScheduledBackupRunner::HOOK ? 'last_backup_id' : 'last_restore_id';
        return $id !== '' && ($last[$field] ?? '') === $id && in_array($last['last_status'] ?? '', ['failed', 'paused'], true);
    }

    private static function needsHistoryRepair(string $hook, array $state): bool
    {
        return is_string($state['verified_run_id'] ?? null)
            && self::matchesRun($hook, $state['verified_run_id'], self::lastRun($hook));
    }

    /** Display the verified result while WordPress is unable to persist the history update. */
    public static function reconcileRun(string $hook, array $last): array
    {
        if (in_array($last['last_status'] ?? '', ['failed', 'paused'], true)) {
            $state = get_option($hook . '_transfers', []);
            if (is_string($state['verified_run_id'] ?? null) && self::matchesRun($hook, $state['verified_run_id'], $last)) {
                $last['last_status'] = 'completed';
                $last['last_error'] = '';
            }
        }
        return $last;
    }

    private static function recordDelivery(string $hook, string $id, array $result): void
    {
        $database = $hook === ScheduledBackupRunner::HOOK;
        $settings = $database ? ScheduledBackupSettings::class : ScheduledRestorePointSettings::class;
        $last = self::lastRun($hook);
        if (!self::matchesRun($hook, $id, $last)) {
            return;
        }
        $last['last_status'] = $result['status'];
        $last['last_error'] = $result['status'] === 'completed' ? ''
            : (string) ($result['storage_message'] ?? $result['message'] ?? __('Scheduled upload is paused.', 'xerotact-shield-x-security'));
        $saved = update_option($settings::LAST_RUN_OPTION, $last, false);
        if (!RequestCache::confirmOptionWrite($settings::LAST_RUN_OPTION, $last, $saved)) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not save the scheduled upload history.');
        }
        RequestCache::forget($settings);
    }

    // Bind the receipt to the exact pending entry so a replacement still runs.
    private static function rememberUpload(string $hook, string $id, array $entry): bool
    {
        $key = $hook . '_verified_transfers';
        $verified = get_option($key, []);
        $verified = is_array($verified) ? $verified : [];
        $verified[$id] = $entry;
        return RequestCache::confirmOptionWrite($key, $verified, update_option($key, $verified, false));
    }

    private static function save(string $hook, array $state): bool
    {
        $option = $hook . '_transfers';
        return RequestCache::confirmOptionWrite($option, $state, update_option($option, $state, false));
    }

    public static function captureDestination(): string
    {
        return BackupStorageSettings::fromWordPress()->usesGoogle() ? self::destination() : '';
    }

    public static function destination(?GoogleDriveSettings $settings = null): string
    {
        $settings = $settings ?? GoogleDriveSettings::fromWordPress();
        $account = strtolower((string) ($settings->all()['account_email'] ?? ''));
        if ($account === '' && $settings->connected()) {
            $account = hash('sha256', $settings->refreshToken());
        }
        return hash('sha256', $account . '|' . $settings->destinationFolderId());
    }
}
