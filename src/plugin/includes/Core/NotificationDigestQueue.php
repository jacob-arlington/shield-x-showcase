<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

/** Keep later arrivals separate from the batch a mail worker has claimed. */
final class NotificationDigestQueue
{
    public const RESET_PENDING = 'shieldx_notification_digest_reset_pending';
    private const MAX_ITEMS = 200;
    private const CLAIM_SECONDS = 900;
    private const EMPTY_BATCH = ['created_at' => '', 'updated_at' => '', 'overflow' => 0, 'items' => []];

    public static function audienceKey(array $recipients): string
    {
        $recipients = NotificationSettings::canonicalRecipients($recipients);
        sort($recipients, SORT_STRING);
        return hash('sha256', implode("\n", $recipients));
    }

    /**
     * A conflicting writer may have saved new settings in another request.
     * Check the database, bypassing both request and option caches, before discarding its work.
     */
    private static function currentAudience(string $audience, ?array $enabled = null, bool $replacing = false, ?string $event = null, ?int &$recipientCount = null): bool
    {
        $stored = NotificationSettings::stored();
        if ($stored === null) {
            return false;
        }
        if (!$stored && !$replacing) {
            // An explicitly configured manager can process its own queue, never replace another's.
            return true;
        }
        $settings = new NotificationSettings($stored);
        if ($stored && (!$settings->digestEnabled() || ($enabled !== null && $settings->enabledEvents() !== $enabled)
            || ($event !== null && !$settings->isEnabled($event)))) {
            return false;
        }
        $recipients = $settings->deliveryRecipients();
        $recipientCount = count($recipients);
        return $recipients && self::audienceKey($recipients) === $audience;
    }

    /** @param array<string,mixed> $item */
    public static function dedupeRemaining(array $item): int
    {
        $now = time();
        $until = $item['dedupe_until'] ?? 0;
        $time = $item['time'] ?? '';
        if (!is_string($time) || !preg_match('/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)| \d\d:\d\d:\d\d)$/D', $time)) {
            return 0;
        }
        $parts = date_parse($time);
        $created = $parts['error_count'] || $parts['warning_count'] ? false : strtotime($time[10] === ' ' ? $time . ' UTC' : $time);
        if (!is_int($until) || !$created || $created > $now + 60 || $until > $now + NotificationManager::DEDUPE_SECONDS + 60) {
            return 0;
        }
        return max(0, min($until, $created + NotificationManager::DEDUPE_SECONDS, $now + NotificationManager::DEDUPE_SECONDS) - $now);
    }

    public static function append(array $item, string $audience = ''): bool
    {
        if (self::resetPending() && !self::retryPending()) {
            return false;
        }
        $accepted = false;
        $saved = self::change(static function (array $queue) use ($item, $audience, &$accepted): ?array {
            $recipientCount = null;
            $replace = ($queue['audience'] ?? '') !== $audience;
            if (($audience !== '' || ($replace && isset($queue['audience'])))
                && !self::currentAudience($audience, null, $replace && isset($queue['audience']), $item['event_key'] ?? null, $recipientCount)) {
                return null;
            }
            if ($replace) {
                $queue = self::EMPTY_BATCH;
            }
            // A pending alert suppresses duplicates only while it remains in the queue.
            if (!empty($item['throttle'])) {
                foreach ([$queue, $queue['claim']['batch'] ?? [], $queue['retry']['batch'] ?? []] as $batch) {
                    foreach ($batch['items'] ?? [] as $pending) {
                        if (($pending['throttle'] ?? '') !== $item['throttle'] || self::dedupeRemaining($pending) <= 0) {
                            continue;
                        }
                        if ($recipientCount !== null && array_key_exists('targets', $pending)) {
                            $candidate = ['items' => [$pending]];
                            if (self::validateItems($candidate, range(0, $recipientCount - 1))) {
                                continue;
                            }
                        }
                        return null;
                    }
                }
            }
            $queue['audience'] = $audience;
            $item['critical'] = filter_var($item['critical'] ?? false, FILTER_VALIDATE_BOOLEAN);
            $queue['items'][] = $item;
            $accepted = self::trimBatch($queue);
            return $queue;
        });
        return $saved !== null && $accepted;
    }

    /** Each group contains every event addressed to any of its recipient positions. */
    public static function removeTargets(array &$batch, array $positions, int $recipientCount): void
    {
        foreach ($batch['items'] as $index => $item) {
            $targets = $item['targets'] ?? range(0, $recipientCount - 1);
            $targets = array_values(array_diff($targets, $positions));
            if ($targets) {
                $batch['items'][$index]['targets'] = $targets;
            } else {
                unset($batch['items'][$index]);
            }
        }
        self::refreshBatch($batch);
    }

    public static function migrateStoredAudience(): void
    {
        $settings = get_option(NotificationSettings::OPTION_NAME, []);
        $old = NotificationSettings::resolveRecipients(NotificationSettings::sanitizeEmails($settings['recipients'] ?? []));
        if ($old !== NotificationSettings::canonicalRecipients($old)) {
            self::change(static function (array $queue): array {
                return $queue;
            });
        }
    }

    /** Upgrade a legacy hash only when the old recipient order can be verified. */
    private static function normalizeAudience(array &$queue): void
    {
        if (empty($queue['audience']) || !empty($queue['claim']['dispatching'])) {
            return;
        }
        $stored = get_option(NotificationSettings::OPTION_NAME, []);
        $old = NotificationSettings::resolveRecipients(NotificationSettings::sanitizeEmails($stored['recipients'] ?? []));
        sort($old, SORT_STRING);
        $current = NotificationSettings::canonicalRecipients($old);
        if ($current === $old || $queue['audience'] !== hash('sha256', implode("\n", $old))) {
            return;
        }
        sort($current, SORT_STRING);
        $positions = [];
        foreach ($old as $index => $address) {
            $positions[$index] = array_search(NotificationSettings::canonicalRecipients([$address])[0], $current, true);
        }
        $queue['audience'] = self::audienceKey($current);
        $invalid = self::validateItems($queue, $positions);
        foreach (['claim', 'retry'] as $slot) {
            if (isset($queue[$slot]['batch'])) {
                $invalid += self::validateItems($queue[$slot]['batch'], $positions);
            }
        }
        if ($invalid) {
            $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + $invalid;
        }
    }

    private static function validateItems(array &$batch, ?array $positions = null): int
    {
        $invalid = 0;
        foreach ($batch['items'] as $index => $item) {
            if (!is_array($item) || !is_string($item['event_key'] ?? null) || trim($item['event_key']) === '') {
                unset($batch['items'][$index]);
                ++$invalid;
                continue;
            }
            $batch['items'][$index]['critical'] = filter_var($item['critical'] ?? false, FILTER_VALIDATE_BOOLEAN);
            foreach (['label', 'group', 'severity', 'time', 'throttle'] as $field) {
                if (isset($item[$field]) && !is_string($item[$field])) {
                    unset($batch['items'][$index][$field]);
                }
            }
            if (!array_key_exists('targets', $item)) {
                continue;
            }
            $targets = $item['targets'] ?? null;
            if (is_array($targets) && $targets) {
                foreach ($targets as $target) {
                    if (!is_int($target) || $target < 0 || ($positions !== null && !isset($positions[$target]))) {
                        $targets = [];
                        break;
                    }
                }
                if ($targets) {
                    if ($positions !== null) {
                        $batch['items'][$index]['targets'] = array_values(array_intersect_key($positions, array_flip($targets)));
                    }
                    continue;
                }
            }
            unset($batch['items'][$index]);
            ++$invalid;
        }
        if ($invalid) {
            self::refreshBatch($batch);
        }
        return $invalid;
    }

    private static function counter($value): int
    {
        if ((!is_string($value) && !is_int($value)) || !ctype_digit((string) $value)) {
            return 0;
        }
        return min(PHP_INT_MAX - 1, (int) $value);
    }

    private static function checkHandoff(array &$queue): void
    {
        $queue['overflow'] = self::counter($queue['overflow'] ?? 0);
        $count = $queue['unconfirmed_count'] ?? 0;
        if ((!is_int($count) && !is_string($count)) || !ctype_digit((string) $count) || (int) $count === PHP_INT_MAX) {
            $queue['unconfirmed_count'] = 0;
        }
        // An unreadable reservation has no safe recipient list to replay.
        foreach (['claim', 'retry'] as $slot) {
            if (is_array($queue[$slot] ?? null) && isset($queue[$slot]['in_flight'])) {
                // A recorded transport call cannot safely be retried as an ordinary reservation.
                $queue[$slot]['dispatching'] = true;
            }
            if (is_array($queue[$slot] ?? null) && is_string($queue[$slot]['dispatching'] ?? null)
                && in_array(strtolower(trim($queue[$slot]['dispatching'])), ['false', 'off', 'no'], true)
                && !isset($queue[$slot]['in_flight'])) {
                $queue[$slot]['dispatching'] = false;
            }
            // Only a claim may be in flight. Never replay an ambiguous retry.
            if ($slot === 'retry' && is_array($queue[$slot] ?? null) && !empty($queue[$slot]['dispatching'])) {
                $items = is_array($queue[$slot]['batch'] ?? null) ? $queue[$slot]['batch']['items'] ?? null : null;
                $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + max(1, is_array($items) ? count($items) : 0);
                unset($queue[$slot], $queue['retry_turn']);
                continue;
            }
            if (isset($queue[$slot]) && (!is_array($queue[$slot])
                || !is_array($queue[$slot]['batch'] ?? null)
                || !is_array($queue[$slot]['batch']['items'] ?? null))) {
                $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + 1;
                unset($queue[$slot]);
                continue;
            }
            if (is_array($queue[$slot] ?? null)) {
                $queue[$slot]['failures'] = self::counter($queue[$slot]['failures'] ?? 0);
                if (is_array($queue[$slot]['batch'] ?? null)) {
                    $queue[$slot]['batch']['overflow'] = self::counter($queue[$slot]['batch']['overflow'] ?? 0);
                }
            }
        }
        // A clock correction can leave a reservation beyond its entire lease.
        if (isset($queue['claim'])) {
            $expires = $queue['claim']['expires'] ?? null;
            $expires = is_string($expires) && ctype_digit($expires) ? (int) $expires : $expires;
            $queue['claim']['expires'] = is_int($expires) && $expires <= time() + self::CLAIM_SECONDS + 60 ? $expires : 0;
        }
        $claim = $queue['claim'] ?? null;
        if (empty($claim['dispatching']) || (int) ($claim['expires'] ?? 0) > time()) {
            return;
        }
        $items = is_array($claim['batch'] ?? null) ? $claim['batch']['items'] ?? null : null;
        $flight = $claim['in_flight'] ?? null;
        $valid = is_array($items) && (!isset($claim['allowed']) || is_array($claim['allowed']))
            && ($flight === null || (is_array($flight) && is_array($flight['positions'] ?? null)
                && is_int($flight['total'] ?? null) && $flight['total'] > 0
                && is_int($flight['count'] ?? null) && $flight['count'] > 0 && $flight['count'] <= count($items)
                && $flight['positions'] && !array_filter($flight['positions'], static function ($position) use ($flight): bool {
                    return !is_int($position) || $position < 0 || $position >= $flight['total'];
                })));
        $affected = 0;
        foreach ($valid ? $items : [] as $item) {
            if (!is_array($item) || !is_string($item['event_key'] ?? null) || (isset($item['targets']) && !is_array($item['targets']))) {
                $valid = false;
                break;
            }
            if ($flight !== null) {
                if (!array_key_exists('targets', $item)) {
                    ++$affected;
                    continue;
                }
                if (!is_array($item['targets']) || !$item['targets']) {
                    $valid = false;
                    break;
                }
                foreach ($item['targets'] as $position) {
                    if (!is_int($position) || $position < 0 || $position >= $flight['total']) {
                        $valid = false;
                        break 2;
                    }
                }
                if (array_intersect($item['targets'], $flight['positions'])) {
                    ++$affected;
                }
            }
        }
        if ($valid && ($flight === null || $affected === $flight['count'])) {
            return;
        }

        // The sender may already have handed off mail. Never replay an unreadable claim.
        $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + max(1, is_array($items) ? count($items) : 0);
        unset($queue['claim']);
    }

    /** Only the group inside the transport call is ambiguous after a worker disappears. */
    private static function recoverHandoff(array &$queue, ?int $recipientCount = null): void
    {
        $claim = $queue['claim'];
        unset($queue['claim']);
        if ($recipientCount !== null && isset($claim['in_flight']) && $claim['in_flight']['total'] !== $recipientCount) {
            $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + count($claim['batch']['items']);
            return;
        }
        $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0)
            + ($claim['in_flight']['count'] ?? count($claim['batch']['items']));
        if (!isset($claim['in_flight'])) {
            return; // Older claims recorded no recipient progress.
        }
        self::removeTargets($claim['batch'], $claim['in_flight']['positions'], $claim['in_flight']['total']);
        if (isset($claim['allowed'])) {
            self::filterBatch($claim['batch'], $claim['allowed']);
        }
        if ($claim['batch']['items']) {
            unset($claim['dispatching'], $claim['in_flight'], $claim['allowed']);
            $queue['claim'] = $claim;
        }
    }

    /** Evict the oldest routine item first, even if the only routine item is the new arrival. */
    private static function trimBatch(array &$batch): bool
    {
        $accepted = true;
        while (count($batch['items']) > self::MAX_ITEMS) {
            $drop = 0;
            foreach ($batch['items'] as $index => $entry) {
                if (empty($entry['critical'])) {
                    $drop = $index;
                    break;
                }
            }
            if ($drop === count($batch['items']) - 1) {
                $accepted = false;
            }
            array_splice($batch['items'], $drop, 1);
            if ($batch['overflow'] < PHP_INT_MAX) {
                ++$batch['overflow'];
            }
        }
        self::refreshBatch($batch);
        return $accepted;
    }

    public static function refreshBatch(array &$batch): void
    {
        $batch['items'] = array_values($batch['items']);
        $batch['created_at'] = $batch['items'][0]['time'] ?? '';
        $batch['updated_at'] = $batch['items'][count($batch['items']) - 1]['time'] ?? '';
        if (!$batch['items']) {
            $batch['overflow'] = 0;
        }
    }

    private static function filterBatch(array &$batch, array $allowed): bool
    {
        $before = count($batch['items']);
        $batch['items'] = array_filter($batch['items'], static function (array $item) use ($allowed): bool {
            return is_string($item['event_key'] ?? null) && isset($allowed[$item['event_key']]);
        });
        if ($before === count($batch['items'])) {
            return false;
        }
        self::refreshBatch($batch);
        return true;
    }

    /** Remove opted-out events without losing enabled alerts or a separately pending retry. */
    private static function filterEvents(array $queue, array $enabled, bool $deferred = false): ?array
    {
        $allowed = array_fill_keys($enabled, true);
        $changed = self::filterBatch($queue, $allowed);
        if (isset($queue['retry']) && self::filterBatch($queue['retry']['batch'], $allowed)) {
            $changed = true;
            if (!$queue['retry']['batch']['items']) {
                unset($queue['retry'], $queue['retry_turn']);
            }
        }
        if (!empty($queue['claim']['dispatching'])) {
            // An accepted handoff cannot be recalled. Prevent later groups and retries
            // from sending opted-out events, even after a subsequent re-enable.
            $pending = $queue['claim']['batch'];
            if (self::filterBatch($pending, $allowed)) {
                $changed = true;
                $queue['claim']['allowed'] = array_intersect_key($queue['claim']['allowed'] ?? $allowed, $allowed);
            }
        } elseif (isset($queue['claim']) && self::filterBatch($queue['claim']['batch'], $allowed)) {
            // Invalidate the worker's rendered copy before any mail handoff.
            $changed = true;
            if (!$queue['claim']['batch']['items']) {
                unset($queue['claim']);
            } else {
                $queue['claim']['owner'] = '';
                $queue['claim']['expires'] = 0;
            }
        }
        return ($deferred || !$changed || self::currentAudience($queue['audience'], $enabled)) ? $queue : null;
    }

    public static function claim(string $audience = '', ?array $enabled = null, ?int $recipientCount = null): ?array
    {
        if (self::resetPending() && !self::retryPending()) {
            return null;
        }
        $result = self::change(static function (array $queue) use ($audience, $enabled, $recipientCount): ?array {
            if (($queue['audience'] ?? '') !== $audience) {
                if (isset($queue['audience']) && !self::currentAudience($audience, null, true)) {
                    return null;
                }
                return self::EMPTY_BATCH;
            }
            if ($enabled !== null) {
                $queue = self::filterEvents($queue, $enabled);
                if ($queue === null) {
                    return null;
                }
            }
            $claim = $queue['claim'] ?? [];
            if ($claim && (int) $claim['expires'] > time()) {
                return null;
            }
            if (!empty($claim['dispatching'])) {
                self::recoverHandoff($queue, $recipientCount);
                $claim = $queue['claim'] ?? [];
            }
            if ($recipientCount !== null) {
                // Validate positions only after matching the audience and recovering expired handoffs.
                $positions = $recipientCount > 0 ? range(0, $recipientCount - 1) : [];
                $invalid = self::validateItems($queue, $positions);
                foreach (['claim', 'retry'] as $slot) {
                    if (isset($queue[$slot])) {
                        $invalid += self::validateItems($queue[$slot]['batch'], $positions);
                        if (!$queue[$slot]['batch']['items']) {
                            unset($queue[$slot]);
                        }
                    }
                }
                if ($invalid) {
                    $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + $invalid;
                }
                $claim = $queue['claim'] ?? [];
            }
            if (!$claim) {
                $retry = $queue['retry'] ?? null;
                $urgent = in_array(true, array_column($queue['items'], 'critical'), true);
                // Give a failed batch one retry, then alternate with waiting mail.
                // A new critical event can take the next turn immediately.
                if ($retry && (!$queue['items'] || in_array($queue['retry_turn'] ?? false, [true, 1, '1'], true)
                    || (!$urgent && $retry['failures'] < 2))) {
                    $claim = $retry;
                    unset($queue['retry'], $queue['retry_turn']);
                } elseif ($queue['items']) {
                    $claim = ['batch' => array_intersect_key($queue, self::EMPTY_BATCH)];
                    $queue = array_replace($queue, self::EMPTY_BATCH);
                    if ($retry) {
                        $queue['retry_turn'] = true;
                    }
                } else {
                    return $queue;
                }
            }
            $claim['owner'] = bin2hex(random_bytes(16));
            $claim['expires'] = time() + self::CLAIM_SECONDS;
            $queue['claim'] = $claim;
            return $queue;
        });
        return $result['claim'] ?? null;
    }

    public static function beginHandoff(
        string $owner,
        bool $continuing = false,
        ?array $enabled = null,
        ?array $remaining = null,
        ?array $inFlight = null
    ): bool
    {
        if (self::resetPending()) {
            return false;
        }
        return self::change(static function (array $queue) use ($owner, $continuing, $enabled, $remaining, $inFlight): ?array {
            if (($queue['claim']['owner'] ?? '') !== $owner || (!empty($queue['claim']['dispatching'])) !== $continuing
                || isset($queue['claim']['allowed'])
                || (int) $queue['claim']['expires'] <= time()) {
                return null;
            }
            if ($enabled !== null && !self::currentAudience($queue['audience'], $enabled)) {
                return null;
            }
            if ($remaining !== null && $inFlight !== null) {
                // Checkpoint prior outcomes and just the positions about to enter the mailer.
                $queue['claim']['batch'] = $remaining;
                $queue['claim']['in_flight'] = $inFlight;
            }
            $queue['claim']['dispatching'] = true;
            $queue['claim']['expires'] = time() + self::CLAIM_SECONDS;
            return $queue;
        }) !== null;
    }

    public static function finish(string $owner, bool $sent, ?array $remaining = null): void
    {
        self::change(static function (array $queue) use ($owner, $sent, $remaining): ?array {
            if (($queue['claim']['owner'] ?? '') !== $owner) {
                return null;
            }
            $claim = $queue['claim'];
            if ($remaining !== null) {
                $claim['batch'] = $remaining;
            }
            unset($queue['claim']);
            if (!$sent && isset($claim['allowed'])) {
                self::filterBatch($claim['batch'], $claim['allowed']);
                if (!$claim['batch']['items']) {
                    return $queue;
                }
            }
            if (!$sent && isset($queue['retry'])) {
                // This was the fresh batch's turn. Keep it separate from the older failed report.
                $queue['items'] = array_merge($claim['batch']['items'], $queue['items']);
                $queue['overflow'] += min(PHP_INT_MAX - $queue['overflow'], $claim['batch']['overflow']);
                $queue['updated_at'] = $queue['updated_at'] ?: $claim['batch']['updated_at'];
                self::trimBatch($queue);
            } elseif (!$sent) {
                $queue['retry'] = [
                    'batch' => $claim['batch'],
                    'failures' => (int) ($claim['failures'] ?? 0) + 1,
                ];
            }
            return $queue;
        });
    }

    public static function resetPending(): bool
    {
        return (bool) get_option(self::RESET_PENDING, false);
    }

    private static function pendingReset()
    {
        $pending = get_option(self::RESET_PENDING, false);
        // WordPress can return the legacy full reset flag as either 1 or '1'.
        return is_array($pending) ? $pending : (bool) $pending;
    }

    /** A failed selective cleanup must survive re-enabling the event without dropping unrelated alerts. */
    private static function retryPending(): bool
    {
        $pending = self::pendingReset();
        if (!$pending) {
            return true;
        }
        $result = self::change(static function (array $queue) use ($pending): ?array {
            // A competing worker may already have applied this reset and accepted new alerts.
            wp_cache_delete(self::RESET_PENDING, 'options');
            if (self::pendingReset() !== $pending) {
                return null;
            }
            if (!is_array($pending)) {
                return self::EMPTY_BATCH;
            }
            $audience = $queue['audience'] ?? '';
            // Any intervening audience change invalidates this batch, even if the
            // original recipients were restored before storage recovered.
            if (count($pending) !== 1 || !isset($pending[$audience])) {
                return self::EMPTY_BATCH;
            }
            return self::filterEvents($queue, $pending[$audience], true);
        });
        if ($result === null || self::pendingReset() !== $pending) {
            return false;
        }
        global $wpdb;
        // Another settings save can replace this reset between the last read and deletion.
        // WordPress also negatively caches a failed delete_option(), hiding the surviving row.
        $expected = is_array($pending) ? maybe_serialize($pending) : '1';
        try {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Only retire the exact reset applied above.
            $removed = $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE option_name = %s AND BINARY option_value = BINARY %s', $wpdb->options, self::RESET_PENDING, $expected));
        } catch (\Throwable $failure) {
            return false;
        }
        wp_cache_delete(self::RESET_PENDING, 'options');
        return $removed === 1 && !self::resetPending();
    }

    public static function clear(?string $keepAudience = null, ?array $enabled = null, ?NotificationSettings $expected = null): bool
    {
        $stale = false;
        $cleared = self::retryPending() && self::change(static function (array $queue) use ($keepAudience, $enabled, $expected, &$stale): ?array {
            // Recheck after reading the queue on every compare-and-swap attempt.
            if ($expected !== null) {
                $stored = NotificationSettings::stored();
                if ($stored === null) {
                    return null;
                }
                if ((new NotificationSettings($stored))->all() !== $expected->all()) {
                    $stale = true;
                    return null;
                }
            }
            if ($keepAudience === null) {
                return self::EMPTY_BATCH;
            }
            if (($queue['audience'] ?? '') !== $keepAudience) {
                if (isset($queue['audience']) && !self::currentAudience($keepAudience, $enabled, true)) {
                    return null;
                }
                return self::EMPTY_BATCH + ['audience' => $keepAudience];
            }
            return $enabled === null ? $queue : self::filterEvents($queue, $enabled);
        }) !== null;
        if (!$cleared && !$stale) {
            $pending = get_option(self::RESET_PENDING, []);
            if ($keepAudience === null) {
                update_option(self::RESET_PENDING, 1, false);
            } elseif ($enabled !== null && is_array($pending)) {
                $pending[$keepAudience] = array_values(array_intersect($pending[$keepAudience] ?? $enabled, $enabled));
                update_option(self::RESET_PENDING, $pending, false);
            }
        }
        return $cleared;
    }

    public static function summary(): array
    {
        $queue = (array) get_option(NotificationManager::DIGEST_QUEUE_OPTION, []);
        self::checkHandoff($queue);
        $stored = NotificationSettings::stored();
        $settings = $stored ? new NotificationSettings($stored) : null;
        if ($settings) {
            self::normalizeAudience($queue);
        }
        $recipientCount = null;
        $knownAudience = is_string($queue['audience'] ?? null)
            && self::currentAudience($queue['audience'], null, false, null, $recipientCount);
        if (!empty($queue['claim']['dispatching']) && (int) ($queue['claim']['expires'] ?? 0) <= time()) {
            self::recoverHandoff($queue, $knownAudience ? $recipientCount : null);
        }
        $unconfirmed = (int) ($queue['unconfirmed_count'] ?? 0);
        $count = 0;
        $oldest = '';
        $oldestTimestamp = PHP_INT_MAX;
        $positions = null;
        if ($knownAudience && $recipientCount > 0) {
            $positions = range(0, $recipientCount - 1);
        }
        foreach ([$queue, $queue['claim']['batch'] ?? [], $queue['retry']['batch'] ?? []] as $batch) {
            if (is_array($batch) && isset($batch['items']) && !is_array($batch['items'])) {
                ++$unconfirmed;
            }
            if (!is_array($batch) || !is_array($batch['items'] ?? null)) {
                continue;
            }
            $unconfirmed += self::validateItems($batch, $positions);
            foreach ($batch['items'] as $item) {
                if ($settings && (!$knownAudience || !$settings->isEnabled($item['event_key'] ?? ''))) {
                    continue;
                }
                ++$count;
                $time = $item['time'] ?? '';
                if (!is_string($time) || !preg_match('/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)| \d\d:\d\d:\d\d)$/D', $time)) {
                    continue;
                }
                $parts = date_parse($time);
                if ($parts['error_count'] || $parts['warning_count']) {
                    continue;
                }
                $timestamp = strtotime($time[10] === ' ' ? $time . ' UTC' : $time);
                if ($timestamp !== false && $timestamp <= time() + 60 && $timestamp < $oldestTimestamp) {
                    $oldestTimestamp = $timestamp;
                    $oldest = $time;
                }
            }
        }
        return ['pending_count' => $count, 'oldest_pending_at' => $oldest, 'unconfirmed_count' => $unconfirmed];
    }

    /** Reapply the change to fresh bytes if another request updated the option. */
    private static function change(callable $mutate): ?array
    {
        global $wpdb;
        if (!isset($wpdb->options)) {
            return null;
        }
        $key = NotificationManager::DIGEST_QUEUE_OPTION;
        try {
            for ($attempt = 0; $attempt < 12; ++$attempt) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Compare the current database row, including queues created by earlier releases.
                $raw = $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $key));
                if ($wpdb->last_error !== '') {
                    break;
                }
                $current = $raw === null ? [] : maybe_unserialize($raw);
                $queue = (is_array($current) ? $current : []) + self::EMPTY_BATCH;
                $before = $queue;
                if (!is_array($queue['items'])) {
                    $queue['unconfirmed_count'] = self::counter($queue['unconfirmed_count'] ?? 0) + 1;
                    $queue['items'] = [];
                }
                $queue['items'] = array_values($queue['items']);
                self::checkHandoff($queue);
                $invalid = self::validateItems($queue);
                foreach (['claim', 'retry'] as $slot) {
                    if (!isset($queue[$slot]) || !empty($queue[$slot]['dispatching'])) {
                        continue;
                    }
                    $invalid += self::validateItems($queue[$slot]['batch']);
                    if (!$queue[$slot]['batch']['items']) {
                        unset($queue[$slot]);
                    }
                }
                if ($invalid) {
                    $queue['unconfirmed_count'] = (int) ($queue['unconfirmed_count'] ?? 0) + $invalid;
                }
                self::normalizeAudience($queue);
                $next = $mutate($queue);
                if ($next === null) {
                    return null;
                }
                if ($next === $before) {
                    return $queue;
                }
                $encoded = maybe_serialize($next);
                if ($raw === null) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Concurrent first writers must not replace each other.
                    $written = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $wpdb->options, $key, $encoded));
                } else {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A binary predicate preserves intervening changes, including ones differing only in case.
                    $written = $wpdb->query($wpdb->prepare('UPDATE %i SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s', $wpdb->options, $encoded, $key, $raw));
                }
                if ($written === 1) {
                    wp_cache_delete($key, 'options');
                    if ($raw === null) {
                        wp_cache_delete('notoptions', 'options');
                    }
                    return $next;
                }
                if ($written === false) {
                    break;
                }
            }
        } catch (\Throwable $failure) {
            // A broken mail queue must not interrupt the request that generated an alert.
        }
        \ShieldX\Support\ErrorLog::write('SHIELD-X could not update the notification digest queue.');
        return null;
    }
}
