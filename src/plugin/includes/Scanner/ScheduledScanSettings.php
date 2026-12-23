<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

use ShieldX\Core\ScheduledReportTime;
use ShieldX\Core\RequestCache;
use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledScanSettings
{
    public const OPTION_NAME = 'shieldx_scan_settings';
    public const TYPE_FILE = 'file';
    public const TYPE_DATABASE = 'database';
    public const TYPE_VULNERABILITY = 'vulnerability';

    private const FILE_SCOPES = ['all', 'content', 'root', 'core-admin', 'core-includes', 'plugins', 'themes', 'uploads', 'mu-plugins', 'content-other'];
    private const TYPES = [self::TYPE_FILE, self::TYPE_DATABASE, self::TYPE_VULNERABILITY];
    private const RUN_FIELDS = ['last_run_at', 'last_scan_id', 'last_status', 'last_issues_found', 'last_error', 'last_report_sent_at'];

    /** @var array<string,mixed> */
    private $settings;

    /** @var array<string,array<string,mixed>> */
    private $lastRuns = [];
    private $persisted = false;


    /**
     * @param array<string,mixed> $settings
     */
    public function __construct(array $settings = [])
    {
        $this->settings = self::normalize($settings);
    }

    public static function fromWordPress(bool $migrate = true): self
    {
        $cached = RequestCache::get(self::class);
        if ($cached instanceof self) {
            return $cached;
        }

        $settings = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        $instance = new self(is_array($settings) ? $settings : ['sections' => null]);
        $instance->persisted = true;

        if ($migrate && function_exists('update_option') && $settings !== $instance->settings
            && !array_filter(array_column($instance->settings['sections'], 'unreadable_section'))) {
            update_option(self::OPTION_NAME, $instance->settings, false);
        }

        foreach (self::TYPES as $type) {
            $key = 'shieldx_scheduled_scan_last_run_' . $type;
            $run = function_exists('get_option') ? get_option($key, []) : [];
            if (is_array($run)) {
                $history = self::normalizeHistory($run);
                if (isset($history['last_scan_id']) || isset($history['last_run_at'])) {
                    $history += array_intersect_key(self::defaultSection($type, []), array_flip(self::RUN_FIELDS));
                }
                $instance->lastRuns[$type] = $history;
            }
            $instance->lastRuns[$type]['last_report_sent_at'] = ScheduledReportTime::latest(
                $key,
                $instance->settings['sections'][$type]['last_report_sent_at'] ?? ''
            );
            if ($migrate) {
                RequestCache::rememberOption(self::class, $key, $instance);
                RequestCache::rememberOption(self::class, $key . '_reported_at', $instance);
            }
        }
        if ($migrate) {
            RequestCache::rememberOption(self::class, self::OPTION_NAME, $instance);
        }

        return $instance;
    }

    /**
     * @return array<int,string>
     */
    public static function types(): array
    {
        return self::TYPES;
    }

    public static function sanitizeType(string $type): string
    {
        $type = strtolower(trim($type));

        return in_array($type, self::TYPES, true) ? $type : self::TYPE_FILE;
    }

    /**
     * @return array<string,mixed>
     */
    public function all(): array
    {
        $settings = $this->settings;
        $sections = [];

        foreach (self::TYPES as $type) {
            $section = $this->section($type);
            $section['external_token'] = $this->externalToken($type);
            $section['external_url'] = $this->externalUrl($type);
            $sections[$type] = $section;
        }

        $settings['sections'] = $sections;
        $file = $sections[self::TYPE_FILE];

        foreach ($file as $key => $value) {
            $settings[$key] = $value;
        }

        return $settings;
    }

    /**
     * @return array<string,mixed>
     */
    public function section(string $type): array
    {
        $type = self::sanitizeType($type);
        $sections = isset($this->settings['sections']) && is_array($this->settings['sections'])
            ? $this->settings['sections']
            : [];

        $section = isset($sections[$type]) && is_array($sections[$type])
            ? $sections[$type]
            : self::defaultSection($type, []);
        return array_replace($section, $this->lastRuns[$type] ?? []);
    }

    /**
     * @return array<string,array<string,mixed>>
     */
    public function sections(): array
    {
        $sections = [];

        foreach (self::TYPES as $type) {
            $sections[$type] = $this->section($type);
        }

        return $sections;
    }

    public function enabled(string $type = self::TYPE_FILE): bool
    {
        return (bool) ($this->section($type)['enabled'] ?? false);
    }

    public function recurrence(string $type = self::TYPE_FILE): string
    {
        return (string) ($this->section($type)['recurrence'] ?? 'daily');
    }

    /**
     * @return array<int,string>
     */
    public function scopes(string $type = self::TYPE_FILE): array
    {
        return (array) ($this->section($type)['scopes'] ?? []);
    }

    public function maxFiles(string $type = self::TYPE_FILE): int
    {
        // Retained for callers that still read the legacy setting. New scan
        // jobs are always resumable and unbounded, so the compatibility value
        // is normalized to zero (no product work ceiling).
        return 0;
    }

    public function databaseDepth(string $type = self::TYPE_DATABASE): string
    {
        return (string) ($this->section($type)['database_depth'] ?? 'quick');
    }

    public function emailReportsEnabled(string $type = self::TYPE_FILE): bool
    {
        return (bool) ($this->section($type)['email_reports_enabled'] ?? false);
    }

    public function alertOnIssues(string $type = self::TYPE_FILE): bool
    {
        return (bool) ($this->section($type)['alert_on_issues'] ?? true);
    }

    public function alertOnFailure(string $type = self::TYPE_FILE): bool
    {
        return (bool) ($this->section($type)['alert_on_failure'] ?? true);
    }

    public function externalRunnerEnabled(string $type = self::TYPE_FILE): bool
    {
        return (bool) ($this->section($type)['external_runner_enabled'] ?? false);
    }

    public function externalToken(string $type = self::TYPE_FILE): string
    {
        return ExternalRunnerToken::reveal((string) ($this->section($type)['external_token'] ?? ''));
    }

    public function externalUrl(string $type = self::TYPE_FILE): string
    {
        unset($type);

        return ExternalRunnerToken::endpoint('/autoscan');
    }

    public function matchesExternalToken(string $token, string $type = self::TYPE_FILE): bool
    {
        $section = $this->section($type);
        $hash = (string) ($section['external_token_hash'] ?? '');
        if (ExternalRunnerToken::matches($token, $hash)) {
            return true;
        }

        $expected = $this->externalToken($type);

        return $expected !== '' && hash_equals($expected, trim($token));
    }

    public function typeFromExternalToken(string $token): string
    {
        foreach (self::TYPES as $type) {
            if ($this->matchesExternalToken($token, $type)) {
                return $type;
            }
        }

        return '';
    }

    /**
     * @return array<int,string>
     */
    public function recipients(string $type = self::TYPE_FILE): array
    {
        return (array) ($this->section($type)['recipients'] ?? []);
    }

    /** @return array<int,string> */
    public function deliveryRecipients(string $type = self::TYPE_FILE): array
    {
        $addresses = $this->section($type)['recipients'] ?? null;
        // Only an intentionally empty list should use the site administrator.
        return is_array($addresses) ? \ShieldX\Core\NotificationSettings::resolveRecipients($addresses) : [];
    }

    /**
     * @param array<string,mixed> $settings
     */
    public function save(array $settings): bool
    {
        // The public flat fields mirror the file schedule. Explicit sections take precedence.
        if (!array_key_exists('sections', $settings)) {
            $settings = ['sections' => [self::TYPE_FILE => $settings]];
        }
        if (!is_array($settings['sections'])) {
            return false;
        }
        foreach ($settings['sections'] as $type => $section) {
            if (!in_array($type, self::TYPES, true) || !is_array($section) || !self::validSection($type, $section)) {
                return false;
            }
        }
        $rotatedTypes = self::invalidExternalTokenTypes($settings);
        $current = $this->settings;
        $stored = [];
        if ($this->persisted && function_exists('get_option')) {
            $stored = get_option(self::OPTION_NAME, null);
            if (!is_array($stored)) {
                return false;
            }
            $current = self::normalize($stored);
        }
        $next = self::normalize(self::mergeForSave($current, $settings));
        if (isset($settings['sections'][self::TYPE_FILE]) && self::toBool($settings['sections'][self::TYPE_FILE]['enabled'] ?? false)
            && !$next['sections'][self::TYPE_FILE]['enabled']) {
            return false;
        }

        $payload = $next;
        foreach ($current['sections'] as $type => $previous) {
            if (empty($previous['unreadable_section'])) {
                continue;
            }
            if (!isset($settings['sections'][$type])) {
                $payload['sections'][$type] = $stored['sections'][$type] ?? null;
                $next['sections'][$type] = $previous;
            } elseif ($type === self::TYPE_FILE && !isset($settings['sections'][$type]['scopes'])) {
                return false;
            }
        }
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $payload, false);
            if (get_option(self::OPTION_NAME) !== $payload) {
                RequestCache::forgetOption(self::OPTION_NAME);
                return false;
            }
            $this->persisted = true;
        }

        $this->settings = $next;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $this);

        if ($rotatedTypes !== []) {
            self::auditExternalTokenRotated($rotatedTypes);
        }
        return true;
    }

    /**
     * @param array<string,mixed> $current
     * @param array<string,mixed> $incoming
     * @return array<string,mixed>
     */
    private static function mergeForSave(array $current, array $incoming): array
    {
        $merged = array_replace_recursive($current, $incoming);

        if (isset($incoming['recipients']) && is_array($incoming['recipients'])) {
            $merged['recipients'] = $incoming['recipients'];
        }
        if (isset($incoming['scopes']) && is_array($incoming['scopes'])) {
            $merged['scopes'] = $incoming['scopes'];
        }

        if (isset($incoming['sections']) && is_array($incoming['sections'])) {
            foreach (self::TYPES as $type) {
                $section = $incoming['sections'][$type] ?? null;
                if (is_array($section) && isset($section['recipients']) && is_array($section['recipients'])) {
                    $merged['sections'][$type]['recipients'] = $section['recipients'];
                }
                if (is_array($section) && isset($section['scopes']) && is_array($section['scopes'])) {
                    $merged['sections'][$type]['scopes'] = $section['scopes'];
                }
            }
        }

        return $merged;
    }

    /**
     * @param array<string,mixed> $result
     */
    public function recordRun(array $result, bool $notified, string $type = self::TYPE_FILE): bool
    {
        if (!in_array($type, self::TYPES, true)) {
            return false;
        }
        $section = $this->section($type);
        $option = 'shieldx_scheduled_scan_last_run_' . $type;
        $run = [
            'last_run_at' => self::now(),
            'last_scan_id' => self::cleanText((string) ($result['scan_id'] ?? '')),
            'last_status' => self::cleanText((string) ($result['status'] ?? 'unknown')),
            'last_issues_found' => max(0, (int) ($result['issues_found'] ?? 0)),
            'last_error' => self::cleanText((string) ($result['error'] ?? '')),
            'last_report_sent_at' => $notified ? self::now()
                : ScheduledReportTime::latest($option, $section['last_report_sent_at'] ?? ''),
        ];

        // A scan may finish after settings changed or a different scan finished.
        // Store only this section's run history, independently of its configuration.
        $markerSaved = !$notified || ScheduledReportTime::sent($option, $run['last_report_sent_at']);
        RequestCache::forget(self::class);
        if (function_exists('update_option')) {
            $updated = update_option($option, $run, false);
            if (!RequestCache::confirmOptionWrite($option, $run, $updated)) {
                return false;
            }
        }
        $this->lastRuns[$type] = $run;
        return $markerSaved;
    }

    private static function normalizeHistory(array $run): array
    {
        $history = array_intersect_key($run, array_flip(self::RUN_FIELDS));
        foreach ($history as $field => $value) {
            if ($field === 'last_issues_found') {
                $count = is_int($value) || (is_string($value) && ctype_digit($value))
                    ? filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]) : false;
                $history[$field] = $count === false ? null : $count;
            } else {
                $history[$field] = is_string($value) ? self::cleanText($value) : '';
            }
        }
        return $history;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function normalize(array $settings): array
    {
        $incomingSections = isset($settings['sections']) && is_array($settings['sections']) ? $settings['sections'] : [];
        if (!array_key_exists('sections', $settings)) {
            // Older flat options describe the file scan only.
            $incomingSections[self::TYPE_FILE] = $settings;
        }
        $sections = [];

        foreach (self::TYPES as $type) {
            $incoming = isset($incomingSections[$type]) && is_array($incomingSections[$type])
                ? $incomingSections[$type]
                : [];
            $sections[$type] = self::normalizeSection($type, array_replace_recursive(self::defaultSection($type, []), $incoming));
            if ((array_key_exists('sections', $settings) && !is_array($settings['sections']))
                || (array_key_exists($type, $incomingSections) && !is_array($incomingSections[$type]))) {
                $sections[$type]['unreadable_section'] = true;
                $sections[$type]['enabled'] = false;
                if ($type === self::TYPE_FILE) {
                    $sections[$type]['scopes'] = null;
                }
            }
        }

        $file = $sections[self::TYPE_FILE];

        return array_merge($file, [
            'sections' => $sections,
        ]);
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function normalizeSection(string $type, array $settings): array
    {
        $type = self::sanitizeType($type);
        $externalToken = self::externalTokenStorage($settings);
        $readableScopes = !array_key_exists('scopes', $settings) || is_array($settings['scopes']);
        $rawScopes = $readableScopes ? ($settings['scopes'] ?? self::defaultScopes($type)) : [];
        $scopes = self::cleanScopes($rawScopes);
        // A broken selection must not expand to an unrestricted file scan.
        if ($type === self::TYPE_FILE) {
            // Retain recognizable selections from legacy records. New writes validate every entry.
            $scopes = array_values(array_intersect($scopes, self::FILE_SCOPES));
        }
        $validScope = $readableScopes && (!$rawScopes || $scopes !== []);

        $recurrence = array_key_exists('recurrence', $settings) ? $settings['recurrence'] : 'daily';
        $validRecurrence = is_string($recurrence) && self::sanitizeRecurrence($recurrence) === $recurrence;

        return [
            'type' => $type,
            'enabled' => $validRecurrence && ($validScope && self::toBool($settings['enabled'] ?? false)),
            'recurrence' => $validRecurrence ? self::sanitizeRecurrence($recurrence) : 'daily',
            'scopes' => $type === self::TYPE_DATABASE ? self::defaultScopes($type) : ($type === self::TYPE_FILE && !$validScope ? null : $scopes),
            // Legacy max_files is accepted during migration but is ignored by
            // new jobs. Zero is the durable representation of unlimited work.
            'max_files' => 0,
            'database_depth' => ($settings['database_depth'] ?? '') === 'deep' ? 'deep' : 'quick',
            'email_reports_enabled' => array_key_exists('email_reports_enabled', $settings) ? self::toBool($settings['email_reports_enabled']) : false,
            'alert_on_issues' => array_key_exists('alert_on_issues', $settings) ? self::toBool($settings['alert_on_issues']) : true,
            'alert_on_failure' => array_key_exists('alert_on_failure', $settings) ? self::toBool($settings['alert_on_failure']) : true,
            'external_runner_enabled' => array_key_exists('external_runner_enabled', $settings) ? self::toBool($settings['external_runner_enabled']) : false,
            'external_token' => $externalToken['external_token'],
            'external_token_hash' => $externalToken['external_token_hash'],
            'recipients' => array_key_exists('recipients', $settings) ? \ShieldX\Core\NotificationSettings::scheduledRecipients($settings['recipients']) : [],
        ] + self::normalizeHistory($settings);
    }

    /**
     * @return array<string,mixed>
     */
    private static function defaultSection(string $type, array $settings): array
    {
        return array_merge([
            'type' => self::sanitizeType($type),
            'enabled' => false,
            'recurrence' => 'daily',
            'scopes' => self::defaultScopes($type),
            'max_files' => 0,
            'database_depth' => 'quick',
            'email_reports_enabled' => false,
            'alert_on_issues' => true,
            'alert_on_failure' => true,
            'external_runner_enabled' => false,
            'external_token' => '',
            'external_token_hash' => '',
            'recipients' => [],
            'last_run_at' => '',
            'last_scan_id' => '',
            'last_status' => '',
            'last_issues_found' => 0,
            'last_error' => '',
            'last_report_sent_at' => '',
        ], $settings);
    }

    /**
     * @return array<int,string>
     */
    private static function defaultScopes(string $type): array
    {
        $type = self::sanitizeType($type);

        if ($type === self::TYPE_DATABASE) {
            return ['database'];
        }

        if ($type === self::TYPE_VULNERABILITY) {
            return [];
        }

        return [];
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

    public static function validSection(string $type, array $section): bool
    {
        if (array_key_exists('recipients', $section) && !\ShieldX\Core\NotificationSettings::validRecipientList($section['recipients'], true)) {
            return false;
        }
        if (array_key_exists('recurrence', $section) && (!is_string($section['recurrence'])
            || self::sanitizeRecurrence($section['recurrence']) !== $section['recurrence'])) {
            return false;
        }
        foreach (['enabled', 'email_reports_enabled', 'external_runner_enabled', 'alert_on_failure', 'alert_on_issues'] as $field) {
            if (array_key_exists($field, $section) && !self::validAlertFlag($section[$field])) {
                return false;
            }
        }
        if (array_key_exists('database_depth', $section) && !in_array($section['database_depth'], ['quick', 'deep'], true)) {
            return false;
        }
        if (!array_key_exists('scopes', $section)) {
            return true;
        }
        $scopes = $section['scopes'];
        return is_array($scopes) && self::validScopes($type, $scopes, self::cleanScopes($scopes));
    }

    private static function validScopes(string $type, array $raw, array $clean): bool
    {
        if (!$raw || $type !== self::TYPE_FILE) {
            return !$raw || $clean !== [];
        }
        // An empty list means all files. Do not discard unknown members of an explicit selection.
        foreach ($raw as $scope) {
            if (!is_string($scope) || !in_array(strtolower(trim($scope)), self::FILE_SCOPES, true)) {
                return false;
            }
        }
        return true;
    }

    private static function sanitizeRecurrence(string $recurrence): string
    {
        return in_array($recurrence, ['hourly', 'twicedaily', 'daily', 'weekly'], true) ? $recurrence : 'daily';
    }

    /**
     * @param array<int,mixed> $scopes
     * @return array<int,string>
     */
    private static function cleanScopes(array $scopes): array
    {
        $clean = [];

        foreach ($scopes as $scope) {
            if (!is_string($scope)) {
                continue;
            }
            $scope = strtolower(trim($scope));
            if (preg_match('~^[a-z0-9_-]+$~D', $scope)) {
                $clean[$scope] = $scope;
            }
        }

        ksort($clean);

        return array_values($clean);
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
            (string) ($settings['external_token'] ?? ''),
            (string) ($settings['external_token_hash'] ?? '')
        );
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<int,string>
     */
    private static function invalidExternalTokenTypes(array $settings): array
    {
        $types = [];

        foreach (self::TYPES as $type) {
            $section = isset($settings['sections'][$type]) && is_array($settings['sections'][$type])
                ? $settings['sections'][$type]
                : [];
            if (array_key_exists('external_token', $section) && self::isInvalidProvidedToken((string) $section['external_token'])) {
                $types[] = $type;
            }
        }

        if (array_key_exists('external_token', $settings) && self::isInvalidProvidedToken((string) $settings['external_token'])) {
            $types[] = self::TYPE_FILE;
        }

        return array_values(array_unique($types));
    }

    private static function isInvalidProvidedToken(string $token): bool
    {
        $token = trim($token);
        if (strpos($token, 'enc:v2:') === 0) {
            return false;
        }

        return $token !== '' && preg_match('/^[A-Za-z0-9]{32,96}$/', $token) !== 1;
    }

    /**
     * @param array<int,string> $types
     */
    private static function auditExternalTokenRotated(array $types): void
    {
        try {
            $logger = new AuditLogger(FileStorage::fromWordPress());
            $logger->warning('scan.external_token_rotated', [
                'scan_types' => $types,
                'reason' => 'invalid_saved_token',
            ]);
            $logger->flush();
        } catch (\Throwable $error) {
            // Audit logging must not prevent settings recovery from replacing a corrupted token.
        }
    }

    private static function now(): string
    {
        return function_exists('current_time') ? current_time('mysql', true) : gmdate('Y-m-d H:i:s');
    }
}
