<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Core\ScheduledReportTime;
use ShieldX\Core\RequestCache;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledRestorePointSettings
{
    public const OPTION_NAME = 'shieldx_restore_point_schedule';

    public const LAST_RUN_OPTION = 'shieldx_scheduled_restore_point_last_run';

    /** @var array<string,mixed> */
    private $settings;

    /** @var array<string,mixed> */
    private $lastRun = [];

    /** @var bool */
    private $persisted = false;

    /**
     * @param array<string,mixed> $settings
     */
    public function __construct(array $settings = [])
    {
        $this->settings = self::normalize($settings);
    }

    public static function fromWordPress(): self
    {
        $cached = RequestCache::get(self::class);
        if ($cached instanceof self) {
            return $cached;
        }

        $settings = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        $instance = new self(is_array($settings) ? $settings : []);

        if (function_exists('update_option') && (!is_array($settings) || $settings !== $instance->settings)) {
            update_option(self::OPTION_NAME, $instance->settings, false);
        }

        $instance->persisted = true;
        $run = function_exists('get_option') ? get_option(self::LAST_RUN_OPTION, []) : [];
        if (is_array($run) && $run !== []) {
            $instance->lastRun = self::normalizeRun(ScheduledTransferQueue::reconcileRun(ScheduledRestorePointRunner::HOOK, $run));
        }
        $instance->lastRun['last_report_sent_at'] = ScheduledReportTime::latest(
            self::LAST_RUN_OPTION,
            $instance->settings['last_report_sent_at'] ?? ''
        );
        RequestCache::rememberOption(self::class, self::LAST_RUN_OPTION, $instance);
        RequestCache::rememberOption(self::class, self::LAST_RUN_OPTION . '_reported_at', $instance);
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $instance);

        return $instance;
    }

    /**
     * @return array<string,mixed>
     */
    public function all(): array
    {
        $settings = $this->lastRun + $this->settings;
        $settings['external_token'] = $this->externalToken();
        $settings['external_url'] = $this->externalUrl();

        return $settings;
    }

    public function enabled(): bool
    {
        return (bool) ($this->settings['enabled'] ?? false);
    }

    public function recurrence(): string
    {
        return (string) ($this->settings['recurrence'] ?? 'daily');
    }

    public function includeDatabase(): bool
    {
        return (bool) ($this->settings['include_database'] ?? true);
    }

    public function emailReportsEnabled(): bool
    {
        return (bool) ($this->settings['email_reports_enabled'] ?? false);
    }

    public function alertOnWarning(): bool
    {
        return (bool) ($this->settings['alert_on_warning'] ?? true);
    }

    public function alertOnFailure(): bool
    {
        return (bool) ($this->settings['alert_on_failure'] ?? true);
    }

    public function externalRunnerEnabled(): bool
    {
        return (bool) ($this->settings['external_runner_enabled'] ?? false);
    }

    public function externalToken(): string
    {
        return ExternalRunnerToken::reveal((string) ($this->settings['external_token'] ?? ''));
    }

    public function externalUrl(): string
    {
        return ExternalRunnerToken::endpoint('/autorestorepoint');
    }

    public function matchesExternalToken(string $token): bool
    {
        if (ExternalRunnerToken::matches($token, (string) ($this->settings['external_token_hash'] ?? ''))) {
            return true;
        }

        $expected = $this->externalToken();
        return $expected !== '' && hash_equals($expected, trim($token));
    }

    /**
     * @return array<int,string>
     */
    public function recipients(): array
    {
        return (array) ($this->settings['recipients'] ?? []);
    }

    /** @return array<int,string> */
    public function deliveryRecipients(): array
    {
        $addresses = $this->settings['recipients'] ?? null;
        // Only an intentionally empty list should use the site administrator.
        return is_array($addresses) ? \ShieldX\Core\NotificationSettings::resolveRecipients($addresses) : [];
    }

    /**
     * @param array<string,mixed> $settings
     */
    public static function validUpdate(array $settings): bool
    {
        if (array_key_exists('recipients', $settings) && !\ShieldX\Core\NotificationSettings::validRecipientList($settings['recipients'], true)) {
            return false;
        }
        if (array_key_exists('recurrence', $settings) && (!is_string($settings['recurrence'])
            || self::sanitizeRecurrence($settings['recurrence']) !== $settings['recurrence'])) {
            return false;
        }
        if (array_key_exists('include_database', $settings) && self::databasePreference($settings['include_database']) === null) {
            return false;
        }
        foreach (['enabled', 'email_reports_enabled', 'external_runner_enabled', 'alert_on_failure', 'alert_on_warning'] as $field) {
            if (array_key_exists($field, $settings) && !self::validAlertFlag($settings[$field])) {
                return false;
            }
        }
        return true;
    }

    public function save(array $settings): bool
    {
        if (!self::validUpdate($settings)) {
            return false;
        }
        $current = $this->settings;
        if ($this->persisted && function_exists('get_option')) {
            $stored = get_option(self::OPTION_NAME, null);
            if (!is_array($stored)) {
                return false;
            }
            $current = $stored;
        }
        $next = self::normalize(array_merge($current, $settings));

        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $next, false);
            if (get_option(self::OPTION_NAME) !== $next) {
                RequestCache::forgetOption(self::OPTION_NAME);
                return false;
            }
        }

        $this->persisted = function_exists('update_option');
        $this->settings = $next;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $this);
        return true;
    }

    /**
     * @param array<string,mixed> $result
     */
    public function recordRun(array $result, bool $notified): bool
    {
        // A worker may finish after the administrator has changed the schedule.
        $run = self::normalizeRun([
            'last_run_at' => self::now(),
            'last_restore_id' => is_string($result['restore_id'] ?? null) ? $result['restore_id'] : '',
            'last_status' => is_string($result['status'] ?? null) ? $result['status'] : 'unknown',
            'last_error' => is_string($result['error'] ?? null) ? $result['error'] : (isset($result['error']) ? 'Unreadable worker error.' : ''),
            'last_report_sent_at' => $notified ? self::now()
                : ScheduledReportTime::latest(self::LAST_RUN_OPTION, $this->lastRun['last_report_sent_at'] ?? $this->settings['last_report_sent_at'] ?? ''),
            'last_files' => array_key_exists('files', $result) ? $result['files'] : 0,
            'last_bytes_exported' => array_key_exists('bytes_exported', $result) ? $result['bytes_exported'] : 0,
            'last_database_backup_id' => is_string($result['database_backup_id'] ?? null) ? $result['database_backup_id'] : '',
            'last_warning_count' => array_key_exists('warning_count', $result) ? $result['warning_count'] : 0,
        ]);

        $markerSaved = !$notified || ScheduledReportTime::sent(self::LAST_RUN_OPTION, $run['last_report_sent_at']);
        RequestCache::forget(self::class);
        if (function_exists('update_option')) {
            $updated = update_option(self::LAST_RUN_OPTION, $run, false);
            if (!RequestCache::confirmOptionWrite(self::LAST_RUN_OPTION, $run, $updated)) {
                return false;
            }
        }
        $this->lastRun = $run;
        return $markerSaved;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function normalize(array $settings): array
    {
        $externalToken = self::externalTokenStorage($settings);

        $recurrence = array_key_exists('recurrence', $settings) ? $settings['recurrence'] : 'daily';
        $validRecurrence = is_string($recurrence) && self::sanitizeRecurrence($recurrence) === $recurrence;

        return [
            'enabled' => $validRecurrence && (array_key_exists('enabled', $settings) ? self::toBool($settings['enabled']) : false),
            'recurrence' => $validRecurrence ? self::sanitizeRecurrence($recurrence) : 'daily',
            'include_database' => self::databasePreference($settings['include_database'] ?? true) ?? true,
            'email_reports_enabled' => array_key_exists('email_reports_enabled', $settings) ? self::toBool($settings['email_reports_enabled']) : false,
            'alert_on_warning' => array_key_exists('alert_on_warning', $settings) ? self::toBool($settings['alert_on_warning']) : true,
            'alert_on_failure' => array_key_exists('alert_on_failure', $settings) ? self::toBool($settings['alert_on_failure']) : true,
            'external_runner_enabled' => array_key_exists('external_runner_enabled', $settings) ? self::toBool($settings['external_runner_enabled']) : false,
            'external_token' => $externalToken['external_token'],
            'external_token_hash' => $externalToken['external_token_hash'],
            'recipients' => array_key_exists('recipients', $settings) ? \ShieldX\Core\NotificationSettings::scheduledRecipients($settings['recipients']) : [],
        ] + self::normalizeRun($settings);
    }

    private static function databasePreference($value): ?bool
    {
        if (!is_scalar($value) || (is_string($value) && trim($value) === '')) {
            return null;
        }
        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    }

    private static function normalizeRun(array $settings): array
    {
        $counts = [];
        foreach (['last_files', 'last_bytes_exported', 'last_warning_count'] as $field) {
            $value = array_key_exists($field, $settings) ? $settings[$field] : 0;
            $counts[$field] = (is_int($value) || is_string($value)) && ctype_digit((string) $value)
                && (string) (int) $value === (string) $value ? (int) $value : null;
        }
        $settings = array_filter($settings, 'is_scalar');
        return [
            'last_run_at' => self::cleanText((string) ($settings['last_run_at'] ?? '')),
            'last_restore_id' => self::cleanText((string) ($settings['last_restore_id'] ?? '')),
            'last_status' => self::cleanText((string) ($settings['last_status'] ?? '')),
            'last_error' => self::cleanText((string) ($settings['last_error'] ?? '')),
            'last_report_sent_at' => self::cleanText(is_string($settings['last_report_sent_at'] ?? null) ? $settings['last_report_sent_at'] : ''),
            'last_files' => $counts['last_files'],
            'last_bytes_exported' => $counts['last_bytes_exported'],
            'last_database_backup_id' => self::cleanText((string) ($settings['last_database_backup_id'] ?? '')),
            'last_warning_count' => $counts['last_warning_count'],
        ];
    }

    /**
     * @param mixed $value
     */
    private static function toBool($value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return is_scalar($value) && in_array(strtolower(trim((string) $value)), ['1', 'true', 'yes', 'on'], true);
    }

    private static function validAlertFlag($value): bool
    {
        return is_scalar($value) && trim((string) $value) !== '' && filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) !== null
            || $value === false;
    }

    private static function sanitizeRecurrence(string $recurrence): string
    {
        return in_array($recurrence, ['hourly', 'twicedaily', 'daily', 'weekly'], true) ? $recurrence : 'daily';
    }



    private static function cleanText(string $value): string
    {
        $value = function_exists('wp_strip_all_tags')
            ? wp_strip_all_tags($value)
            : (preg_replace('/<[^>]*>/', '', $value) ?: '');
        $value = trim($value);
        $value = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value) ?: '';

        $value = trim($value);
        $limit = 255;
        // Back up to the leading byte if the first excluded byte is a continuation.
        while ($limit > 0 && isset($value[$limit]) && (ord($value[$limit]) & 0xc0) === 0x80) {
            --$limit;
        }
        return substr($value, 0, $limit);
    }

    /**
     * @param array<string,mixed> $settings
     * @return array{external_token:string,external_token_hash:string}
     */
    private static function externalTokenStorage(array $settings): array
    {
        return ExternalRunnerToken::storageValues(
            is_string($settings['external_token'] ?? null) ? $settings['external_token'] : '',
            is_string($settings['external_token_hash'] ?? null) ? $settings['external_token_hash'] : ''
        );
    }

    private static function now(): string
    {
        return function_exists('current_time') ? current_time('mysql', true) : gmdate('Y-m-d H:i:s');
    }
}
