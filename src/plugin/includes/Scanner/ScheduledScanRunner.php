<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

use ShieldX\Core\EmailTemplate;
use ShieldX\Core\NotificationManager;
use ShieldX\Core\NotificationMail;
use ShieldX\Core\NotificationSettings;
use ShieldX\Core\SchedulerBridge;
use ShieldX\Security\AuditLogger;
use ShieldX\Support\StageTiming;

final class ScheduledScanRunner
{
    public const HOOK = 'shieldx_scheduled_scan';
    public const MANUAL_CONTINUATION = 'shieldx_continue_manual_scan';
    private const LOCK_OPTION_PREFIX = 'shieldx_scheduled_scan_lease_';
    private const LOCK_TTL = 1800;
    private const PROGRESS_OPTION_PREFIX = 'shieldx_scheduled_scan_progress_';
    private const PROGRESS_CONTINUATION_DELAY = 60;
    private const PROGRESS_MAX_BATCHES_PER_RUN = 3;
    private const PROGRESS_MAX_SECONDS_PER_RUN = 24;
    /** The time when the Google Drive copy of an update backup is due in the same request. */
    private const PROGRESS_SHARED_SECONDS_PER_RUN = 16;
    /** Runs in a row that the server may stop before the scan has saved any progress. */
    private const MAX_STOPPED_RUNS = 5;

    /** @var LocalScanner */
    private $scanner;

    /** @var ScheduledScanSettings */
    private $settings;

    /** @var AuditLogger|null */
    private $logger;

    /** @var array<string,string> */
    private $lockTokens = [];

    /** @var array{stopped:int,forced:bool} Runs that the server stopped before this one, and whether a person started the scan. */
    private $current = ['stopped' => 0, 'forced' => false];

    public function __construct(LocalScanner $scanner, ScheduledScanSettings $settings, ?AuditLogger $logger = null)
    {
        $this->scanner = $scanner;
        $this->settings = $settings;
        $this->logger = $logger;
    }

    /**
     * @param array<string,array<string,mixed>> $schedules
     * @return array<string,array<string,mixed>>
     */
    public static function cronSchedules(array $schedules): array
    {
        if (!isset($schedules['weekly'])) {
            $schedules['weekly'] = [
                'interval' => 7 * 24 * 60 * 60,
                'display' => function_exists('__') ? __('Once Weekly', 'xerotact-shield-x-security') : 'Once Weekly',
            ];
        }

        return $schedules;
    }

    public static function ensureScheduled(ScheduledScanSettings $settings, bool $force = false): bool
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event') || !function_exists('wp_clear_scheduled_hook')) {
            return false;
        }

        $inactive = !SchedulerBridge::active() && !get_option(\ShieldX\Core\Activator::CORE_SCAN_SCHEDULES);
        wp_clear_scheduled_hook(self::HOOK, []);
        $ready = !wp_next_scheduled(self::HOOK, []);
        foreach (ScheduledScanSettings::types() as $type) {
            $args = [$type];
            if ($inactive || !$settings->enabled($type)) {
                wp_clear_scheduled_hook(self::HOOK, $args);
                $ready = !wp_next_scheduled(self::HOOK, $args) && $ready;
                continue;
            }

            $ready = self::ensureRecurrence($type, $settings->recurrence($type), $force) && $ready;
        }
        if (!$inactive) {
            self::spaceRecurringScans();
        }
        return $ready;
    }

    /**
     * Scans that start together run one after another in the same cron process and add up their load.
     * Move a timer that shares its start with an earlier type. Unfinished scans have timers of their own and stay as they are.
     */
    public static function spaceRecurringScans(): void
    {
        if (!function_exists('wp_schedule_event') || !function_exists('wp_get_scheduled_event') || !function_exists('wp_unschedule_event')) {
            return;
        }
        $placed = [];
        foreach (ScheduledScanSettings::types() as $type) {
            $events = self::recurringEvents($type);
            if (count($events) !== 1) {
                continue;
            }
            $event = reset($events);
            $time = (int) $event->timestamp;
            $interval = (int) ($event->interval ?? 0);
            $target = self::spacedTime($time, $interval, $placed);
            if ($target !== $time && wp_schedule_event($target, (string) $event->schedule, self::HOOK, [$type]) === true) {
                $moved = wp_get_scheduled_event(self::HOOK, [$type], $target);
                // Confirm the new timer before the exact old one is retired.
                if ($moved && (int) ($moved->timestamp ?? 0) === $target && $moved->schedule === $event->schedule
                    && (int) ($moved->interval ?? 0) === $interval) {
                    wp_unschedule_event($time, self::HOOK, [$type]);
                    $time = $target;
                }
            }
            $placed[] = [$time, $interval];
        }
    }

    /**
     * @param array<int,array{0:int,1:int}> $placed Start time and interval of the scans that keep their place.
     */
    private static function spacedTime(int $time, int $interval, array $placed): int
    {
        $now = time();
        // A scan that is due now must not be put off.
        if ($interval < 900 || $time <= $now + 60 || !self::sharesStart($time, $interval, $placed)) {
            return $time;
        }
        $step = min(1200, intdiv(min(array_merge([$interval], array_column($placed, 1))), 3));
        foreach ([-$step, $step, -2 * $step, 2 * $step] as $shift) {
            $target = $time + $shift;
            // Timers further away than one interval are treated as broken and replaced.
            if ($target > $now + 60 && $target <= $now + $interval && !self::sharesStart($target, $interval, $placed)) {
                return $target;
            }
        }

        return $time;
    }

    /** @param array<int,array{0:int,1:int}> $placed */
    private static function sharesStart(int $time, int $interval, array $placed): bool
    {
        foreach ($placed as [$other, $otherInterval]) {
            $period = min($interval, $otherInterval);
            if ($period < 900) {
                continue;
            }
            $distance = abs($time - $other) % $period;
            if (min($distance, $period - $distance) < 300) {
                return true;
            }
        }

        return false;
    }

    /** A legacy one-off batch can share the type argument with a recurring timer. */
    public static function recurringEvents(string $type): array
    {
        return SchedulerBridge::recurringEvents(self::HOOK, [$type]);
    }

    /** WordPress may still hold a due snapshot from before the fallback schedule changed. */
    public static function skipRetiredScan($pre, $event)
    {
        $args = $event->args ?? [];
        if ($pre !== null || ($event->hook ?? '') !== self::HOOK || !is_array($args) || count($args) !== 1
            || !in_array($args[0] ?? null, ScheduledScanSettings::types(), true) || !wp_doing_cron()
            || SchedulerBridge::active() || !get_option(\ShieldX\Core\Activator::CORE_SCAN_SCHEDULES)) {
            return $pre;
        }
        $events = self::recurringEvents($args[0]);
        if (!$events && !ScheduledScanSettings::fromWordPress()->enabled($args[0])) {
            return true;
        }
        return $events && !isset($events[$event->timestamp]) ? true : $pre;
    }

    private static function ensureRecurrence(string $type, string $recurrence, bool $force): bool
    {
        $args = [$type];
        $events = self::recurringEvents($type);
        $interval = self::intervalForRecurrence($recurrence);
        $keep = null;
        foreach ($events as $timestamp => $event) {
            if (!$force && $timestamp <= time() + $interval + 60 && $event->schedule === $recurrence && (int) ($event->interval ?? $interval) === $interval) {
                $keep = $timestamp;
                break;
            }
        }
        if ($keep === null) {
            $keep = self::nextRunTimestamp($recurrence);
            while (isset($events[$keep]) || (function_exists('wp_get_scheduled_event')
                && (int) (wp_get_scheduled_event(self::HOOK, $args, $keep)->timestamp ?? 0) === $keep)) {
                ++$keep;
            }
            if (wp_schedule_event($keep, $recurrence, self::HOOK, $args) !== true) {
                return false;
            }
            $replacement = function_exists('wp_get_scheduled_event')
                ? wp_get_scheduled_event(self::HOOK, $args, $keep) : (self::recurringEvents($type)[$keep] ?? null);
            if (!$replacement || (int) ($replacement->timestamp ?? $keep) !== $keep
                || $replacement->schedule !== $recurrence || (int) ($replacement->interval ?? $interval) !== $interval) {
                return false;
            }
        }

        $ready = true;
        // A single-slot cron backend can replace the old occurrence in the same write.
        $remaining = self::recurringEvents($type);
        foreach (array_intersect_key($events, $remaining) as $timestamp => $event) {
            if ($timestamp !== $keep) {
                $ready = function_exists('wp_unschedule_event') && wp_unschedule_event($timestamp, self::HOOK, $args) === true && $ready;
            }
        }
        return $ready;
    }

    public static function nextRunTimestamp(string $recurrence, ?int $now = null): int
    {
        $now = $now ?? time();

        return $now + self::intervalForRecurrence($recurrence);
    }

    public static function clearScheduled(bool $shutdown = true): void
    {
        if ($shutdown && function_exists('wp_unschedule_hook')) {
            wp_unschedule_hook(self::MANUAL_CONTINUATION);
            wp_unschedule_hook(self::HOOK);
        }
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::HOOK, []);
            foreach (ScheduledScanSettings::types() as $type) {
                wp_clear_scheduled_hook(self::HOOK, [$type]);
            }
        }

        if ($shutdown) {
            self::releaseLock();
        }
    }

    /**
     * @return array<string,mixed>
     */
    public static function scheduleState(): array
    {
        $sections = [];
        $firstNext = 0;
        $firstSchedule = '';

        foreach (ScheduledScanSettings::types() as $type) {
            $args = [$type];
            $next = function_exists('wp_next_scheduled') ? (int) wp_next_scheduled(self::HOOK, $args) : 0;
            $schedule = function_exists('wp_get_schedule') ? (string) wp_get_schedule(self::HOOK, $args) : '';
            $sections[$type] = [
                'next_run' => $next > 0 ? self::formatTimestamp($next) : '',
                'next_run_timestamp' => $next,
                'wp_schedule' => $schedule,
                'locked' => self::isLocked($type),
            ];

            if ($next > 0 && ($firstNext === 0 || $next < $firstNext)) {
                $firstNext = $next;
                $firstSchedule = $schedule;
            }
        }

        return [
            'next_run' => $firstNext > 0 ? self::formatTimestamp($firstNext) : '',
            'next_run_timestamp' => $firstNext,
            'wp_schedule' => $firstSchedule,
            'locked' => self::isLocked(),
            'sections' => $sections,
        ];
    }

    public static function isLocked(string $type = ''): bool
    {
        $types = $type !== '' ? [ScheduledScanSettings::sanitizeType($type)] : ScheduledScanSettings::types();
        foreach ($types as $candidate) {
            if (self::hasActiveOptionLock($candidate)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string,mixed>
     */
    public function run(bool $force = false, string $type = ScheduledScanSettings::TYPE_FILE, string $expectedScanId = ''): array
    {
        $type = ScheduledScanSettings::sanitizeType($type);
        $lockAcquired = false;
        $runStarted = microtime(true);
        $memoryAtStart = memory_get_usage(true);
        $state = [];
        StageTiming::begin();

        try {
            if (!$force && !$this->settings->enabled($type)) {
                return [
                    'status' => 'skipped',
                    'reason' => 'schedule_disabled',
                    'scan_type' => $type,
                ];
            }

            if (!$this->acquireLock($type)) {
                $this->safeLog('warning', 'scan.schedule_skipped', ['reason' => 'lock_active', 'scan_type' => $type]);

                return [
                    'status' => 'skipped',
                    'reason' => 'lock_active',
                    'error' => 'Another scheduled scan is already running.',
                    'scan_type' => $type,
                ];
            }
            $lockAcquired = true;
            $state = $this->readProgressState($type);
            $currentId = (string) ($state['scan_id'] ?? '');
            if ($currentId !== '' && self::hasFinished($type, $currentId)) {
                $this->deleteProgressState($type);
                $currentId = '';
            }
            if ($expectedScanId !== '' && $currentId !== $expectedScanId) {
                return ['status' => 'skipped', 'reason' => 'stale_continuation', 'scan_type' => $type];
            }

            $this->current = ['stopped' => 0, 'forced' => $force || ($currentId !== '' && !empty($state['forced']))];
            if ($currentId !== '') {
                $mark = $this->scanner->progressMark($currentId);
                // A run that ends by itself sets this number back to zero.
                $stopped = max(0, (int) ($state['stopped_runs'] ?? 0));
                if ($stopped > 0) {
                    $this->safeLog('warning', 'scan.schedule_interrupted', ['scan_type' => $type, 'scan_id' => $currentId, 'stopped_runs' => $stopped]);
                    $this->current['stopped'] = $mark === ($state['progress_mark'] ?? '') ? $stopped : 0;
                }
                if ($this->current['stopped'] >= self::MAX_STOPPED_RUNS) {
                    $result = $this->giveUp($type, $currentId);

                    return $result;
                }
                if ($mark === '' && !empty($state['starting']) && $type !== ScheduledScanSettings::TYPE_VULNERABILITY) {
                    // The server stopped the first run before the scan existed.
                    $currentId = '';
                } else {
                    // Without this write the scan still continues, but another stop cannot be counted.
                    $this->writeStartedState($type, $currentId, $mark);
                }
            }

            $result = $this->runScanForType($type, $currentId, $expectedScanId !== '');
            $result['scan_type'] = $type;
            $busy = !empty($result['busy']);
            // A temporary fault keeps its checkpoint. Retry it soon instead of waiting for the next scheduled run.
            if ($busy || !empty($result['retry_pending']) || (string) ($result['status'] ?? '') === 'running') {
                $scanId = (string) ($result['scan_id'] ?? '');
                $manual = $force || ($scanId === $currentId && !empty($state['forced']));
                // Keep the retry marker until the next batch consumes this cursor. A lock
                // collision can consume a WordPress event without advancing the job.
                if (!$this->writeProgressState($type, $scanId, true, $manual)) {
                    $result = $this->progressWriteFailure($scanId) + $result;
                    if (!$busy) {
                        $this->safeRecordRun($result, false, $type);
                    }
                    return $result;
                }
                if (!self::scheduleContinuation($type, $scanId, $manual)) {
                    $result = SchedulerBridge::pausedContinuation($result);
                    if (!$busy) {
                        $this->safeRecordRun($result, false, $type);
                    }
                    $this->safeLog('warning', 'scan.schedule_continuation_failed', ['scan_type' => $type]);
                    return $result;
                }
                if ($busy) {
                    return ['reason' => 'lock_active'] + $result;
                }
                $this->safeRecordRun($result, false, $type);
                $this->safeLog('info', 'scan.scheduled_continuing', [
                    'scan_type' => $type,
                    'scan_id' => (string) ($result['scan_id'] ?? ''),
                    'percent' => (int) ($result['percent'] ?? 0),
                ] + self::runCost($runStarted, $memoryAtStart));

                return $result;
            }

            if ((string) ($result['status'] ?? '') === 'paused') {
                // Preserve the durable cursor and surface the external pause
                // condition. The next scheduled run or an administrator can
                // resume the same job; do not discard it or start a new scan.
                $this->safeRecordRun($result, false, $type);
                $this->safeLog('warning', 'scan.scheduled_paused', [
                    'scan_type' => $type,
                    'scan_id' => (string) ($result['scan_id'] ?? ''),
                    'reason' => (string) ($result['paused_reason'] ?? $result['message'] ?? ''),
                ]);

                return $result;
            }

            $notified = $this->safeSendNotification($result);
            $this->safeRecordRun($result, $notified, $type);
            $this->safeEnsureScheduled($type);

            $failed = in_array($result['status'] ?? '', ['partial', 'failed'], true);
            $this->safeLog($failed || (int) ($result['issues_found'] ?? 0) > 0 ? 'warning' : 'info', $failed ? 'scan.scheduled_failed' : 'scan.scheduled_completed', [
                'scan_type' => $type,
                'scan_id' => (string) ($result['scan_id'] ?? ''),
                'status' => (string) ($result['status'] ?? ''),
                'error' => (string) ($result['error'] ?? ''),
                'issues_found' => (int) ($result['issues_found'] ?? 0),
                'severity' => self::findingSeverity($result),
                'notified' => $notified,
            ] + self::runCost($runStarted, $memoryAtStart));

            return $result;
        } catch (\Throwable $error) {
            $left = $lockAcquired ? $this->readProgressState($type) : [];
            if (!empty($left['stopped_runs'])) {
                // This run ended with an error of its own. The server did not stop it.
                $this->writeProgressState($type, (string) ($left['scan_id'] ?? ''), !empty($state['retry_continuation']), !empty($left['forced']));
            }
            $result = [
                'scan_id' => '',
                'status' => 'failed',
                'issues_found' => 0,
                'error' => $error->getMessage(),
                'scan_type' => $type,
            ];
            $notified = $this->safeSendNotification($result);
            $this->safeRecordRun($result, $notified, $type);
            $this->safeLog('warning', 'scan.scheduled_failed', [
                'scan_type' => $type,
                'error' => $error->getMessage(),
                'notified' => $notified,
            ]);

            return $result;
        } finally {
            if ($lockAcquired) {
                $this->safeReleaseOwnedLock($type);
                $this->scanner->releaseMemory();
            }
            $stages = StageTiming::finish();
            if ($lockAcquired) {
                // An event of its own, because an email about a failed scan shows everything in its log entry.
                $this->safeLog('info', 'scan.run_measured', [
                    'scan_type' => $type,
                    'scan_id' => (string) ($result['scan_id'] ?? ''),
                    'status' => (string) ($result['status'] ?? ''),
                    'batches' => (int) ($result['scheduled_batches_run'] ?? 0),
                    'files_processed' => (int) ($result['files_processed'] ?? $result['files_total'] ?? 0),
                    'files_total' => (int) ($result['files_total'] ?? 0),
                ] + self::runCost($runStarted, $memoryAtStart) + [
                    'memory_end_mb' => (int) round(memory_get_usage(true) / 1048576),
                    'memory_limit' => (string) ini_get('memory_limit'),
                    'stages' => $stages,
                ]);
            }
        }
    }

    /** The server stopped several runs before they could save anything. Trying again and again would only cost server time. */
    private function giveUp(string $type, string $scanId): array
    {
        $this->deleteProgressState($type);
        $result = [
            'scan_id' => $scanId,
            'status' => 'failed',
            'reason' => 'runs_stopped',
            'issues_found' => 0,
            'error' => sprintf(
                /* translators: %d: number of scan runs. */
                __('The server stopped %d scan runs in a row before they could save progress. The next scheduled run starts a new scan. Ask your host about the PHP time and memory limits.', 'xerotact-shield-x-security'),
                self::MAX_STOPPED_RUNS
            ),
            'scan_type' => $type,
        ];
        $notified = $this->safeSendNotification($result);
        $this->safeRecordRun($result, $notified, $type);
        $this->safeEnsureScheduled($type);
        $this->safeLog('warning', 'scan.scheduled_failed', ['scan_type' => $type, 'scan_id' => $scanId, 'error' => $result['error'], 'notified' => $notified]);

        return $result;
    }

    /**
     * Cost of this run for the activity log. The peak belongs to the whole process, so the memory at the start is logged with it.
     *
     * @return array<string,int|float>
     */
    private static function runCost(float $started, int $memoryAtStart): array
    {
        return [
            'seconds' => round(max(0.0, microtime(true) - $started), 1),
            'memory_start_mb' => (int) round($memoryAtStart / 1048576),
            'memory_peak_mb' => (int) round(memory_get_peak_usage(true) / 1048576),
        ];
    }

    /**
     * @param array<string,mixed> $result
     */
    private function safeSendNotification(array $result): bool
    {
        try {
            return StageTiming::run('notification', function () use ($result): bool {
                return $this->sendNotification($result);
            });
        } catch (\Throwable $error) {
            $this->safeLog('warning', 'scan.notification_failed', ['error' => $error->getMessage()]);

            return false;
        }
    }

    /**
     * @param array<string,mixed> $result
     */
    private function safeRecordRun(array &$result, bool $notified, string $type): void
    {
        try {
            $saved = StageTiming::run('history', function () use ($result, $notified, $type): bool {
                return $this->settings->recordRun($result, $notified, $type);
            });
            if (!$saved) {
                throw new \RuntimeException('WordPress could not confirm the run history write.');
            }
        } catch (\Throwable $error) {
            $result['history_save_failed'] = true;
            $this->safeLog('warning', 'scan.record_run_failed', [
                'scan_type' => $type,
                'error' => $error->getMessage(),
            ]);
        }
    }

    private function safeReleaseOwnedLock(string $type): void
    {
        try {
            $this->releaseOwnedLock($type);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X scheduled scan lock release failed: ' . $error->getMessage());
        }
    }

    public static function retryContinuation(): void
    {
        foreach (ScheduledScanSettings::types() as $type) {
            $state = get_option(self::PROGRESS_OPTION_PREFIX . $type, []);
            if (empty($state['retry_continuation']) || empty($state['scan_id']) || self::isLocked($type)
                || self::hasFinished($type, (string) $state['scan_id'])) {
                continue;
            }
            $settings = ScheduledScanSettings::fromWordPress();
            if (empty($state['forced']) && ((!SchedulerBridge::active() && !get_option(\ShieldX\Core\Activator::CORE_SCAN_SCHEDULES))
                || !$settings->enabled($type))) {
                continue;
            }
            self::scheduleContinuation($type, (string) $state['scan_id'], !empty($state['forced']));
            // A run that the server stopped could not write its own history.
            if (!empty($state['stopped_runs'])
                && strcmp((string) ($settings->section($type)['last_run_at'] ?? ''), (string) ($state['started_at'] ?? '')) < 0) {
                $settings->recordRun([
                    'scan_id' => (string) $state['scan_id'],
                    'status' => 'paused',
                    'error' => __('The server stopped the last scan run before it was finished. SHIELD-X continues the scan automatically.', 'xerotact-shield-x-security'),
                ], false, $type);
            }
        }
    }

    private function safeEnsureScheduled(string $type): void
    {
        try {
            if (SchedulerBridge::controlsTask('core.scan.' . $type)) {
                // The Scheduler owns the timers. Its hourly repair can run just before the scans, when all of them are due.
                self::spaceRecurringScans();
            } else {
                self::ensureScheduled(ScheduledScanSettings::fromWordPress());
            }
        } catch (\Throwable $error) {
            $this->safeLog('warning', 'scan.reschedule_failed', [
                'scan_type' => $type,
                'error' => $error->getMessage(),
            ]);
        }
    }

    /**
     * @param array<string,mixed> $context
     */
    private function safeLog(string $level, string $event, array $context): void
    {
        try {
            $this->log($level, $event, $context);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scheduled scan log failed for %s: %s', $event, $error->getMessage()));
        }
    }

    /**
     * @return array<string,mixed>
     */
    private function runScanForType(string $type, string $scanId, bool $continuation): array
    {
        if ($type === ScheduledScanSettings::TYPE_DATABASE) {
            return $this->runProgressiveFileScan($type, ['database'], $scanId, $continuation, $this->settings->databaseDepth($type));
        }

        if ($type === ScheduledScanSettings::TYPE_VULNERABILITY) {
            $this->writeStartedState($type, $scanId !== '' ? $scanId : $this->newLockToken(), '', true);
            try {
                $result = VulnerabilityScanner::fromWordPress()->scan();
            } finally {
                // Only a run that the server stopped leaves its state for the hourly repair.
                $this->deleteProgressState($type);
            }
            $result['scan_id'] = '';
            $result['scope'] = 'vulnerability';
            $result['scope_label'] = 'Vulnerability scanner';
            $result['files_total'] = 0;
            $result['files_scanned'] = 0;
            $result['files_skipped'] = 0;
            $result['database_items_scanned'] = 0;

            return $result;
        }

        $scopes = $this->scanner->sanitizeFileScopes($this->settings->scopes($type));
        if (!$scopes) {
            return ['status' => 'failed', 'error' => 'No file scopes are available.'];
        }

        return $this->runProgressiveFileScan($type, $scopes, $scanId, $continuation);
    }

    /**
     * @param array<int,string> $scopes
     * @return array<string,mixed>
     */
    private function runProgressiveFileScan(string $type, array $scopes, string $scanId, bool $continuation, string $databaseDepth = 'quick'): array
    {
        $reserveId = function (string $id) use ($type): bool {
            return $this->writeStartedState($type, $id, '', true);
        };
        if ($scanId === '') {
            $job = $this->scanner->startProgressiveScan(
                null,
                $scopes,
                'shield-x-scan',
                true,
                'scan',
                $databaseDepth,
                $reserveId
            );
            if (($job['reason'] ?? '') === 'history_start_failed') {
                $this->deleteProgressState($type);
                return $job;
            }
            $scanId = (string) ($job['scan_id'] ?? '');
            if ($scanId === '') {
                return $this->progressWriteFailure($scanId);
            }
            $this->writeStartedState($type, $scanId, $this->scanner->progressMark($scanId));
        }

        $result = $this->runProgressiveBatches($scanId);
        $status = (string) ($result['status'] ?? 'failed');
        if (in_array($status, ['completed', 'partial'], true)) {
            $this->deleteProgressState($type);
            $completed = isset($result['result']) && is_array($result['result']) ? $result['result'] : $result;
            $completed['scheduled_progressive'] = true;
            $completed['scheduled_batches_run'] = (int) ($result['scheduled_batches_run'] ?? 0);

            return $completed;
        }

        if ($status === 'running') {
            $result['scheduled_progressive'] = true;
            $result['reason'] = 'scheduled_scan_continuing';

            return $result;
        }

        if ($status === 'paused' && !empty($result['recovery_required'])) {
            // This job can never continue. Keep its files for review and let the next run start a new scan.
            $this->deleteProgressState($type);
            $result['status'] = 'failed';
            $result['reason'] = 'scan_blocked';
            $result['error'] = trim((string) ($result['error'] ?? '')) ?: 'Scheduled scan job is blocked.';
            $result['issues_found'] = (int) ($result['issues_found'] ?? 0);

            return $result;
        }

        if ($status === 'paused') {
            if (empty($result['busy']) && !$this->writeProgressState($type, $scanId)) {
                return $this->progressWriteFailure($scanId);
            }
            $result['scheduled_progressive'] = true;
            $result['reason'] = 'scheduled_scan_paused';

            return $result;
        }

        $this->deleteProgressState($type);
        // A timer for one job must never start another if its checkpoint is missing.
        if ($continuation) {
            return $result;
        }
        if ($scanId !== '') {
            $job = $this->scanner->startProgressiveScan(
                $this->settings->maxFiles($type),
                $scopes,
                'shield-x-scan',
                true,
                'scan',
                $databaseDepth,
                $reserveId
            );
            if (($job['reason'] ?? '') === 'history_start_failed') {
                $this->deleteProgressState($type);
                return $job;
            }
            $scanId = (string) ($job['scan_id'] ?? '');
            if ($scanId === '') {
                return $this->progressWriteFailure($scanId);
            }
            $this->writeStartedState($type, $scanId, $this->scanner->progressMark($scanId));
            $retry = $this->runProgressiveBatches($scanId);
            if (in_array($retry['status'] ?? '', ['completed', 'partial'], true)) {
                $this->deleteProgressState($type);
                $completed = isset($retry['result']) && is_array($retry['result']) ? $retry['result'] : $retry;
                $completed['scheduled_progressive'] = true;
                $completed['scheduled_batches_run'] = (int) ($retry['scheduled_batches_run'] ?? 0);

                return $completed;
            }

            $retry['scheduled_progressive'] = true;
            $retry['reason'] = 'scheduled_scan_continuing';

            return $retry;
        }

        return [
            'scan_id' => '',
            'status' => 'failed',
            'error' => (string) ($result['error'] ?? 'Scheduled scan job failed.'),
            'issues_found' => 0,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function runProgressiveBatches(string $scanId): array
    {
        $started = microtime(true);
        $seconds = \ShieldX\Support\BackgroundTime::slice(
            \ShieldX\Support\BackgroundTime::isDue(\ShieldX\Maintenance\NativeUpdateRemoteBackup::HOOK) ? self::PROGRESS_SHARED_SECONDS_PER_RUN : self::PROGRESS_MAX_SECONDS_PER_RUN
        );
        $result = [
            'scan_id' => $scanId,
            'status' => 'failed',
            'error' => 'Scheduled scan job was not found.',
        ];
        $batches = 0;

        while ($batches < self::PROGRESS_MAX_BATCHES_PER_RUN) {
            // The last batch gets only the time that is left. Below two seconds it could not do useful work.
            $left = (int) floor($seconds - (microtime(true) - $started));
            if ($left < 2) {
                break;
            }
            $result = $this->scanner->runProgressiveScanBatch($scanId, LocalScanner::PROGRESSIVE_BATCH_FILES, min(LocalScanner::PROGRESSIVE_BATCH_SECONDS, $left), LocalScanner::DATABASE_BATCH_SECONDS);
            $batches++;
            if ((string) ($result['status'] ?? '') !== 'running') {
                break;
            }
        }

        $result['scheduled_batches_run'] = $batches;

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    private function readProgressState(string $type): array
    {
        if (!function_exists('get_option')) {
            return [];
        }

        $state = get_option($this->progressOptionName($type), []);

        return is_array($state) ? $state : [];
    }

    private function progressWriteFailure(string $scanId): array
    {
        $message = __('WordPress could not save scan progress. Check database access and run the scan again.', 'xerotact-shield-x-security');
        return [
            'scan_id' => $scanId, 'status' => 'paused', 'reason' => 'progress_write_failed',
            'error' => $message, 'paused_reason' => $message, 'message' => $message,
        ];
    }

    /**
     * Save before the work starts that this run has to be repeated. The state stays like this only when the server stops the run.
     */
    private function writeStartedState(string $type, string $scanId, string $mark, bool $starting = false): bool
    {
        return $this->writeProgressState($type, $scanId, true, $this->current['forced'], [
            'stopped_runs' => $this->current['stopped'] + 1,
            'progress_mark' => $mark,
            // In UTC, like the time of the run history.
            'started_at' => gmdate('Y-m-d H:i:s'),
            'starting' => $starting,
        ]);
    }

    /** @param array<string,mixed> $started */
    private function writeProgressState(string $type, string $scanId, bool $retry = false, bool $forced = false, array $started = []): bool
    {
        if ($scanId === '' || !function_exists('update_option')) {
            return false;
        }

        $state = [
            'scan_id' => $scanId,
            'type' => $type,
            'retry_continuation' => $retry,
            'forced' => $forced,
            'updated_at' => self::formatTimestamp(time()),
        ] + $started;
        update_option($this->progressOptionName($type), $state, false);
        return $this->readProgressState($type) === $state;
    }

    private static function hasFinished(string $type, string $scanId): bool
    {
        $history = get_option('shieldx_scheduled_scan_last_run_' . $type, []);
        return ($history['last_scan_id'] ?? '') === $scanId
            && in_array($history['last_status'] ?? '', ['completed', 'partial', 'failed'], true);
    }

    private function deleteProgressState(string $type): void
    {
        $scanId = (string) ($this->readProgressState($type)['scan_id'] ?? '');
        if (function_exists('delete_option')) {
            delete_option($this->progressOptionName($type));
        }
        if ($scanId !== '' && ($this->readProgressState($type)['scan_id'] ?? '') === $scanId) {
            update_option($this->progressOptionName($type), [], false);
            if (($this->readProgressState($type)['scan_id'] ?? '') === $scanId) {
                $this->safeLog('warning', 'scan.progress_cleanup_failed', ['scan_type' => $type, 'scan_id' => $scanId]);
            }
        }
        if ($scanId !== '' && function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::HOOK, [$type, $scanId]);
            wp_clear_scheduled_hook(self::MANUAL_CONTINUATION, [$type, $scanId]);
        }
        // Older one-offs shared the recurring arguments. Retire only the exact single event.
        if (function_exists('wp_get_scheduled_event') && function_exists('wp_unschedule_event')) {
            $legacy = wp_get_scheduled_event(self::HOOK, [$type]);
            if ($legacy && empty($legacy->schedule)) {
                wp_unschedule_event($legacy->timestamp, self::HOOK, [$type]);
            }
        }
    }

    private function progressOptionName(string $type): string
    {
        return self::PROGRESS_OPTION_PREFIX . ScheduledScanSettings::sanitizeType($type);
    }

    private static function scheduleContinuation(string $type, string $scanId, bool $manual): bool
    {
        $hook = $manual ? self::MANUAL_CONTINUATION : self::HOOK;
        return $scanId !== '' && SchedulerBridge::ensureContinuation($hook, [$type, $scanId], self::PROGRESS_CONTINUATION_DELAY, true);
    }

    private function acquireLock(string $type): bool
    {
        $token = $this->newLockToken();
        $now = time();
        $shieldxLockOption = self::lockOptionName($type);
        $value = (string) $now . ':' . $token;

        if (function_exists('add_option') && function_exists('get_option')) {
            if ($this->insertLease($shieldxLockOption, $value)) {
                $this->lockTokens[$type] = $token;

                return true;
            }

            self::clearOptionCache($shieldxLockOption);
            $existing = get_option($shieldxLockOption, '');
            $existing = is_scalar($existing) ? (string) $existing : '';
            if (!self::lockValueIsExpired($existing, $now) || !$this->replaceExpiredOptionLock($shieldxLockOption, $existing, $value)) {
                return false;
            }

            $this->lockTokens[$type] = $token;

            return true;
        }

        return true;
    }

    private function releaseOwnedLock(string $type): void
    {
        $token = (string) ($this->lockTokens[$type] ?? '');
        unset($this->lockTokens[$type]);
        if ($token === '') {
            return;
        }

        self::releaseOptionLockOwnedBy($type, $token);
    }

    private static function releaseLock(string $type = ''): void
    {
        $types = $type !== '' ? [ScheduledScanSettings::sanitizeType($type)] : ScheduledScanSettings::types();
        if (function_exists('delete_option')) {
            foreach ($types as $candidate) {
                delete_option(self::lockOptionName($candidate));
            }
        }

    }

    private static function lockOptionName(string $type): string
    {
        return self::LOCK_OPTION_PREFIX . ScheduledScanSettings::sanitizeType($type);
    }

    private static function hasActiveOptionLock(string $type): bool
    {
        if (!function_exists('get_option')) {
            return false;
        }

        $shieldxLockOption = self::lockOptionName($type);
        self::clearOptionCache($shieldxLockOption);
        $value = get_option($shieldxLockOption, '');

        return is_scalar($value) && !self::lockValueIsExpired((string) $value, time());
    }

    private static function lockValueIsExpired(string $value, int $now): bool
    {
        $started = (int) explode(':', $value, 2)[0];

        return $started <= 0 || $started + self::LOCK_TTL < $now;
    }

    private function insertLease(string $name, string $value): bool
    {
        global $wpdb;
        if (isset($wpdb->options) && is_callable([$wpdb, 'query']) && is_callable([$wpdb, 'prepare'])) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Only the first owner may insert this lease.
            $inserted = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $wpdb->options, $name, $value));
            if (function_exists('wp_cache_delete')) {
                wp_cache_delete('notoptions', 'options');
                wp_cache_delete($name, 'options');
            }
            return $inserted === 1;
        }
        return add_option($name, $value, '', 'no');
    }

    private function replaceExpiredOptionLock(string $shieldxLockOption, string $current, string $replacement): bool
    {
        global $wpdb;
        if (!is_object($wpdb) || !isset($wpdb->options) || !method_exists($wpdb, 'update')) {
            return false;
        }

        // Compare the previous value in SQL so two workers that both observe
        // an expired lease cannot take it over at the same time.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic compare-and-swap renewal of an expired scan lease requires the current option_value predicate; cache reads/writes cannot preserve lock ownership.
        $updated = $wpdb->update(
            (string) $wpdb->options,
            ['option_value' => $replacement],
            ['option_name' => $shieldxLockOption, 'option_value' => $current],
            ['%s'],
            ['%s', '%s']
        );

        if ($updated === 1) {
            self::clearOptionCache($shieldxLockOption);
        }

        return $updated === 1;
    }

    private static function releaseOptionLockOwnedBy(string $type, string $token): void
    {
        $shieldxLockOption = self::lockOptionName($type);
        if (!function_exists('get_option')) {
            return;
        }

        self::clearOptionCache($shieldxLockOption);
        $current = get_option($shieldxLockOption, '');
        $current = is_scalar($current) ? (string) $current : '';
        if ($current === '' || substr($current, -strlen($token)) !== $token) {
            return;
        }

        global $wpdb;
        if (is_object($wpdb) && isset($wpdb->options) && method_exists($wpdb, 'delete')) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic owner-verified release of a scan lease requires both option_name and current option_value predicates; caching cannot preserve lock ownership.
            $wpdb->delete((string) $wpdb->options, ['option_name' => $shieldxLockOption, 'option_value' => $current], ['%s', '%s']);
            self::clearOptionCache($shieldxLockOption);

            return;
        }

        if (function_exists('delete_option')) {
            delete_option($shieldxLockOption);
        }
    }

    private static function clearOptionCache(string $shieldxLockOption): void
    {
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($shieldxLockOption, 'options');
        }
    }

    private function newLockToken(): string
    {
        try {
            return bin2hex(random_bytes(16));
        } catch (\Throwable $error) {
            return hash('sha256', uniqid('shieldx-scan-lock-', true));
        }
    }

    /**
     * @param array<string,mixed> $result
     */
    private function sendNotification(array $result): bool
    {
        if (!NotificationManager::notificationsAddonActive() || !function_exists('wp_mail')) {
            return false;
        }

        $failed = in_array((string) ($result['status'] ?? ''), ['failed', 'partial'], true);
        $issuesFound = (int) ($result['issues_found'] ?? 0);
        $type = ScheduledScanSettings::sanitizeType((string) ($result['scan_type'] ?? ScheduledScanSettings::TYPE_FILE));
        $critical = $failed || self::hasCriticalScanIssues($result);
        $stored = NotificationSettings::stored(ScheduledScanSettings::OPTION_NAME);
        if (!$stored) {
            return false;
        }
        $settings = new ScheduledScanSettings($stored);
        $shouldSend = $settings->emailReportsEnabled($type)
            || ($issuesFound > 0 && $settings->alertOnIssues($type))
            || ($failed && $settings->alertOnFailure($type));

        if (!$critical || !$shouldSend || !NotificationManager::allowsImmediateMail($critical)) {
            return false;
        }

        $recipients = $settings->deliveryRecipients($type);
        if (empty($recipients)) {
            return false;
        }

        $subject = $this->mailSubject($result);

        return NotificationMail::send(
            $recipients,
            $subject,
            EmailTemplate::render($subject, $this->mailContent($result), 'SHIELD-X scheduled scan report'),
            $failed ? 'scan.scheduled_failed' : 'scan.scheduled_completed'
        );
    }

    private static function findingSeverity(array $result): string
    {
        if (self::hasCriticalScanIssues($result)) {
            return 'high';
        }
        if (!empty($result['severity_counts']['medium']) || !empty($result['medium_count'])) {
            return 'medium';
        }
        foreach ((array) ($result['issues'] ?? []) as $issue) {
            if (strtolower((string) ($issue['severity'] ?? '')) === 'medium') {
                return 'medium';
            }
        }
        return 'low';
    }

    /**
     * @param array<string,mixed> $result
     */
    private static function hasCriticalScanIssues(array $result): bool
    {
        $counts = isset($result['severity_counts']) && is_array($result['severity_counts']) ? $result['severity_counts'] : [];
        foreach (['critical', 'high'] as $severity) {
            if ((int) ($counts[$severity] ?? 0) > 0) {
                return true;
            }
        }

        foreach (['critical_issues', 'high_issues', 'critical_count', 'high_count'] as $key) {
            if ((int) ($result[$key] ?? 0) > 0) {
                return true;
            }
        }

        $issues = isset($result['issues']) && is_array($result['issues']) ? $result['issues'] : [];
        foreach ($issues as $issue) {
            if (!is_array($issue)) {
                continue;
            }

            $severity = strtolower(trim((string) ($issue['severity'] ?? '')));
            if (in_array($severity, ['critical', 'high'], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $result
     */
    private function mailSubject(array $result): string
    {
        $status = (string) ($result['status'] ?? '');
        $issuesFound = (int) ($result['issues_found'] ?? 0);
        $siteName = function_exists('get_bloginfo') ? (string) get_bloginfo('name') : 'WordPress';
        $scanType = self::scanTypeLabel((string) ($result['scan_type'] ?? ScheduledScanSettings::TYPE_FILE));

        if ($status === 'failed') {
            return sprintf('[SHIELD-X] Scheduled %s scan failed on %s', $scanType, $siteName);
        }
        if ($status === 'partial') {
            return sprintf('[SHIELD-X] Scheduled %s scan has incomplete coverage on %s', $scanType, $siteName);
        }

        if ($issuesFound > 0) {
            return sprintf('[SHIELD-X] Scheduled %s scan found %d issue(s) on %s', $scanType, $issuesFound, $siteName);
        }

        return sprintf('[SHIELD-X] Scheduled %s scan completed on %s', $scanType, $siteName);
    }

    /**
     * @param array<string,mixed> $result
     */
    private function mailContent(array $result): string
    {
        $scanId = (string) ($result['scan_id'] ?? '');
        $type = ScheduledScanSettings::sanitizeType((string) ($result['scan_type'] ?? ScheduledScanSettings::TYPE_FILE));
        $status = (string) ($result['status'] ?? 'unknown');
        $issuesFound = (int) ($result['issues_found'] ?? 0);
        $failed = $status === 'failed';
        $scope = (string) ($result['scope_label'] ?? '');
        if ($scope === '' && isset($this->settings)) {
            $scope = implode(', ', $this->settings->scopes($type));
        }

        $title = $failed ? 'Scheduled scan failed' : ($issuesFound > 0 ? 'Scheduled scan found issues' : 'Scheduled scan completed');
        $message = $failed
            ? 'The scheduled scan could not complete. Review the error and run the scan again after fixing the cause.'
            : ($issuesFound > 0 ? 'SHIELD-X found findings that need review in the scanner results.' : 'The scheduled scan completed without new findings.');

        if ($status === 'partial') {
            $title = 'Scheduled scan has incomplete advisory coverage';
            $message = (string) ($result['error'] ?? '');
        }
        $html = EmailTemplate::notice($title, $message, $failed ? 'critical' : ($issuesFound > 0 || $status === 'partial' ? 'warning' : 'success'));
        $details = [
            'Type' => self::scanTypeLabel($type),
            'Status' => $status,
            'Scan ID' => $scanId !== '' ? $scanId : 'n/a',
            'Scope' => $scope !== '' ? $scope : 'n/a',
            'Files total' => (string) ($result['files_total'] ?? 0),
            'Files scanned' => (string) ($result['files_scanned'] ?? 0),
            'Files skipped' => (string) ($result['files_skipped'] ?? 0),
            'Hash checks' => (string) ($result['files_hash_checked'] ?? 0),
            'Database checks' => (string) ($result['database_items_scanned'] ?? 0),
            'Issues found' => (string) $issuesFound,
        ];

        if (!empty($result['error'])) {
            $details['Error'] = (string) $result['error'];
        }

        $html .= EmailTemplate::details($details);

        $detailUrl = $scanId !== '' && function_exists('admin_url')
            ? admin_url('admin.php?page=shield-x-scan&shieldx_scan_id=' . rawurlencode($scanId))
            : '';

        if ($detailUrl !== '') {
            $html .= EmailTemplate::button('View scan details', $detailUrl);
        }

        return $html;
    }

    private static function scanTypeLabel(string $type): string
    {
        $type = ScheduledScanSettings::sanitizeType($type);

        if ($type === ScheduledScanSettings::TYPE_DATABASE) {
            return 'database';
        }

        if ($type === ScheduledScanSettings::TYPE_VULNERABILITY) {
            return 'vulnerability';
        }

        return 'file';
    }

    /**
     * @param array<string,mixed> $context
     */
    private function log(string $level, string $event, array $context): void
    {
        if (!$this->logger) {
            return;
        }

        if ($level === 'warning') {
            $this->logger->warning($event, $context);
            return;
        }

        $this->logger->info($event, $context);
    }

    private static function formatTimestamp(int $timestamp): string
    {
        if ($timestamp <= 0) {
            return '';
        }

        return function_exists('wp_date') ? wp_date('Y-m-d H:i:s', $timestamp) : gmdate('Y-m-d H:i:s', $timestamp);
    }

    private static function intervalForRecurrence(string $recurrence): int
    {
        $hour = defined('HOUR_IN_SECONDS') ? (int) HOUR_IN_SECONDS : 3600;
        $day = defined('DAY_IN_SECONDS') ? (int) DAY_IN_SECONDS : 86400;

        switch ($recurrence) {
            case 'hourly':
                return $hour;
            case 'twicedaily':
                return 12 * $hour;
            case 'weekly':
                return 7 * $day;
            case 'daily':
            default:
                return $day;
        }
    }
}
