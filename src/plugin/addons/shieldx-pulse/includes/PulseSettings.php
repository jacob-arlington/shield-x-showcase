<?php

declare(strict_types=1);

namespace ShieldXPulse;

defined('ABSPATH') || exit;

final class PulseSettings
{
    public const OPTION_NAME = 'shieldx_pulse_settings';
    public const RECURRENCE_CUSTOM = 'every';
    public const CRON_CUSTOM_RECURRENCE = 'shieldx_pulse_every';

    /** @var array<string,mixed> */
    private $settings;

    /**
     * @param array<string,mixed> $settings
     */
    public function __construct(array $settings = [])
    {
        $this->settings = $this->normalize($settings);
    }

    public static function fromWordPress(): self
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        return new self(is_array($stored) ? $stored : []);
    }

    /**
     * @param array<string,mixed> $settings
     */
    public static function save(array $settings): self
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        $previous = new self(is_array($stored) ? $stored : []);
        $instance = new self($settings);
        $normalized = $instance->all();

        // Disabling the endpoint revokes the old bearer token, so a later
        // re-enable cannot silently restore a potentially leaked URL.
        if ($previous->externalRunnerEnabled() && !$instance->externalRunnerEnabled()) {
            $normalized['external_token'] = $instance->newToken();
            $normalized['external_token_rotated_at'] = gmdate('c');
            $instance = new self($normalized);
        }
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $instance->all(), false);
        }

        return $instance;
    }

    /**
     * @return array<string,mixed>
     */
    public function all(): array
    {
        return $this->settings;
    }

    public function enabled(): bool
    {
        return !empty($this->settings['enabled']);
    }

    public function websiteEnabled(): bool
    {
        return !empty($this->settings['website_enabled']);
    }

    public function trafficEnabled(): bool
    {
        return !empty($this->settings['traffic_enabled']);
    }

    public function mailEnabled(): bool
    {
        return !empty($this->settings['mail_enabled']);
    }

    public function cronEnabled(): bool
    {
        return !empty($this->settings['cron_enabled']);
    }

    public function externalRunnerEnabled(): bool
    {
        return !empty($this->settings['external_runner_enabled']);
    }

    public function externalToken(): string
    {
        return (string) ($this->settings['external_token'] ?? '');
    }

    public function externalTokenCreatedAt(): string
    {
        return (string) ($this->settings['external_token_created_at'] ?? '');
    }

    public function externalTokenRotatedAt(): string
    {
        return (string) ($this->settings['external_token_rotated_at'] ?? '');
    }

    public static function rotateExternalToken(): self
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        $stored = is_array($stored) ? $stored : [];
        $now = gmdate('c');
        $instance = new self($stored);
        $settings = $instance->all();
        $settings['external_token'] = $instance->newToken();
        $settings['external_token_created_at'] = $settings['external_token_created_at'] !== '' ? (string) $settings['external_token_created_at'] : $now;
        $settings['external_token_rotated_at'] = $now;

        return self::save($settings);
    }

    public function recurrence(): string
    {
        return (string) ($this->settings['recurrence'] ?? 'hourly');
    }

    public function cronRecurrence(): string
    {
        return $this->recurrence() === self::RECURRENCE_CUSTOM ? self::CRON_CUSTOM_RECURRENCE : $this->recurrence();
    }

    public function customIntervalMinutes(): int
    {
        return (int) ($this->settings['custom_interval_minutes'] ?? 5);
    }

    public function customIntervalSeconds(): int
    {
        return $this->customIntervalMinutes() * 60;
    }

    public function cronExpectedIntervalSeconds(): int
    {
        switch ($this->recurrence()) {
            case self::RECURRENCE_CUSTOM:
                return $this->customIntervalSeconds();
            case 'twicedaily':
                return 12 * 3600;
            case 'daily':
                return 24 * 3600;
            case 'weekly':
                return 7 * 24 * 3600;
            case 'hourly':
            default:
                return 3600;
        }
    }

    public function cronMissedAfterSeconds(): int
    {
        return max(300, ($this->cronExpectedIntervalSeconds() * 2) + 300);
    }

    public function firstRunDelaySeconds(): int
    {
        return min(300, $this->cronRecurrence() === self::CRON_CUSTOM_RECURRENCE ? $this->customIntervalSeconds() : 300);
    }

    public function timeoutSeconds(): int
    {
        return (int) ($this->settings['timeout_seconds'] ?? 10);
    }

    public function responseCapBytes(): int
    {
        return (int) ($this->settings['response_cap_bytes'] ?? 524288);
    }

    public function slowMinMs(): int
    {
        return (int) ($this->settings['slow_min_ms'] ?? 1500);
    }

    public function slowMultiplier(): float
    {
        return (float) ($this->settings['slow_multiplier'] ?? 2.0);
    }

    public function contentChangePercent(): int
    {
        return (int) ($this->settings['content_change_percent'] ?? 30);
    }

    public function trafficSpikeMultiplier(): float
    {
        return (float) ($this->settings['traffic_spike_multiplier'] ?? 3.0);
    }

    public function trafficMinRequests(): int
    {
        return (int) ($this->settings['traffic_min_requests'] ?? 40);
    }

    public function trafficSampleRate(): int
    {
        return (int) ($this->settings['traffic_sample_rate'] ?? 10);
    }

    public function mailSurgeMultiplier(): float
    {
        return (float) ($this->settings['mail_surge_multiplier'] ?? 3.0);
    }

    public function mailSurgeMinAttempts(): int
    {
        return (int) ($this->settings['mail_surge_min_attempts'] ?? 50);
    }

    public function mailFailureRatePercent(): int
    {
        return (int) ($this->settings['mail_failure_rate_percent'] ?? 25);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function monitoredUrls(): array
    {
        return (array) ($this->settings['monitored_urls'] ?? []);
    }

    public function tokenMatches(string $token): bool
    {
        $expected = $this->externalToken();
        if ($expected === '' || $token === '') {
            return false;
        }

        return function_exists('hash_equals') ? hash_equals($expected, $token) : $expected === $token;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private function normalize(array $settings): array
    {
        $defaults = self::defaults();
        $merged = array_merge($defaults, $settings);

        $merged['enabled'] = !empty($merged['enabled']);
        $merged['website_enabled'] = !empty($merged['website_enabled']);
        $merged['traffic_enabled'] = !empty($merged['traffic_enabled']);
        $merged['mail_enabled'] = !empty($merged['mail_enabled']);
        $merged['cron_enabled'] = !empty($merged['cron_enabled']);
        $merged['external_runner_enabled'] = !empty($merged['external_runner_enabled']);
        $merged['recurrence'] = in_array((string) $merged['recurrence'], ['hourly', 'twicedaily', 'daily', 'weekly', self::RECURRENCE_CUSTOM], true) ? (string) $merged['recurrence'] : 'hourly';
        $merged['custom_interval_minutes'] = max(1, min(1440, (int) $merged['custom_interval_minutes']));
        $merged['timeout_seconds'] = max(3, min(30, (int) $merged['timeout_seconds']));
        $merged['response_cap_bytes'] = max(65536, min(1048576, (int) $merged['response_cap_bytes']));
        $merged['slow_min_ms'] = max(300, min(15000, (int) $merged['slow_min_ms']));
        $merged['slow_multiplier'] = max(1.25, min(6.0, (float) $merged['slow_multiplier']));
        $merged['content_change_percent'] = max(5, min(95, (int) $merged['content_change_percent']));
        $merged['traffic_spike_multiplier'] = max(1.5, min(12.0, (float) $merged['traffic_spike_multiplier']));
        $merged['traffic_min_requests'] = max(5, min(10000, (int) $merged['traffic_min_requests']));
        $merged['traffic_sample_rate'] = max(1, min(100, (int) $merged['traffic_sample_rate']));
        $merged['mail_surge_multiplier'] = max(1.5, min(12.0, (float) $merged['mail_surge_multiplier']));
        $merged['mail_surge_min_attempts'] = max(5, min(10000, (int) $merged['mail_surge_min_attempts']));
        $merged['mail_failure_rate_percent'] = max(1, min(100, (int) $merged['mail_failure_rate_percent']));
        $merged['external_token'] = $this->sanitizeToken((string) ($merged['external_token'] ?? ''));
        $merged['external_token_created_at'] = $this->sanitizeTimestamp((string) ($merged['external_token_created_at'] ?? ''));
        $merged['external_token_rotated_at'] = $this->sanitizeTimestamp((string) ($merged['external_token_rotated_at'] ?? ''));
        if ($merged['external_token'] === '') {
            $merged['external_token'] = $this->newToken();
            $merged['external_token_created_at'] = gmdate('c');
        } elseif ($merged['external_token_created_at'] === '') {
            $merged['external_token_created_at'] = gmdate('c');
        }
        $merged['monitored_urls'] = $this->sanitizeUrls((array) ($merged['monitored_urls'] ?? []));

        return $merged;
    }

    /**
     * @return array<string,mixed>
     */
    public static function defaults(): array
    {
        return [
            'enabled' => false,
            'website_enabled' => true,
            'traffic_enabled' => true,
            'mail_enabled' => true,
            'cron_enabled' => true,
            'external_runner_enabled' => false,
            'external_token' => '',
            'external_token_created_at' => '',
            'external_token_rotated_at' => '',
            'recurrence' => 'hourly',
            'custom_interval_minutes' => 5,
            'timeout_seconds' => 10,
            'response_cap_bytes' => 524288,
            'slow_min_ms' => 1500,
            'slow_multiplier' => 2.0,
            'content_change_percent' => 30,
            'traffic_spike_multiplier' => 3.0,
            'traffic_min_requests' => 40,
            'traffic_sample_rate' => 10,
            'mail_surge_multiplier' => 3.0,
            'mail_surge_min_attempts' => 50,
            'mail_failure_rate_percent' => 25,
            'monitored_urls' => [
                ['label' => 'Homepage', 'path' => '/', 'expected_statuses' => [200]],
                ['label' => 'Login', 'path' => '/wp-login.php', 'expected_statuses' => [200, 302, 403]],
            ],
        ];
    }

    /**
     * @param array<int,mixed> $urls
     * @return array<int,array<string,mixed>>
     */
    private function sanitizeUrls(array $urls): array
    {
        $clean = [];
        foreach ($urls as $url) {
            if (!is_array($url)) {
                continue;
            }

            $path = $this->sanitizePath((string) ($url['path'] ?? '/'));
            if ($path === '') {
                continue;
            }

            $label = $this->sanitizeLabel((string) ($url['label'] ?? $path));
            if ($label === '') {
                $label = $path;
            }

            $statuses = [];
            foreach ((array) ($url['expected_statuses'] ?? [200]) as $status) {
                $code = (int) $status;
                if ($code >= 100 && $code <= 599 && !in_array($code, $statuses, true)) {
                    $statuses[] = $code;
                }
            }

            $clean[] = [
                'label' => $label,
                'path' => $path,
                'expected_statuses' => $statuses !== [] ? $statuses : [200],
            ];

            if (count($clean) >= 12) {
                break;
            }
        }

        return $clean !== [] ? $clean : self::defaults()['monitored_urls'];
    }

    private function sanitizePath(string $path): string
    {
        $path = trim($path);
        if ($path === '') {
            return '';
        }

        if (preg_match('~^https?://~i', $path) === 1) {
            $parsedPath = function_exists('wp_parse_url') ? wp_parse_url($path, PHP_URL_PATH) : '/';
            $path = is_string($parsedPath) ? $parsedPath : '/';
        }

        $path = '/' . ltrim($path, '/');
        $path = preg_replace('/[?#].*$/', '', $path) ?: '/';
        if (strpos($path, '%') !== false) {
            return '';
        }

        $decoded = rawurldecode($path);
        $segments = explode('/', $decoded);
        if (in_array('..', $segments, true)) {
            return '';
        }

        return preg_match('#^/[A-Za-z0-9._~!$&\'()*+,;=:@/\-]{0,220}$#', $decoded) === 1 ? $decoded : '';
    }

    private function sanitizeToken(string $token): string
    {
        $token = preg_replace('/[^a-f0-9]/i', '', $token) ?: '';

        return strlen($token) >= 32 ? strtolower(substr($token, 0, 96)) : '';
    }

    private function newToken(): string
    {
        try {
            return bin2hex(random_bytes(24));
        } catch (\Throwable $exception) {
            unset($exception);
            $random = function_exists('wp_rand') ? (string) wp_rand() : uniqid('', true);

            return sha1(uniqid('shieldx-pulse-', true)) . sha1($random);
        }
    }

    private function sanitizeTimestamp(string $timestamp): string
    {
        $timestamp = trim($timestamp);

        return strtotime($timestamp) !== false ? $timestamp : '';
    }

    private function sanitizeLabel(string $label): string
    {
        $label = function_exists('sanitize_text_field') ? sanitize_text_field($label) : trim(strip_tags($label));

        return substr($label, 0, 80);
    }
}
