<?php

declare(strict_types=1);

namespace ShieldXPulse;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Traffic Pulse stores aggregate request signals only, with request values normalized before retention.

final class TrafficPulse
{
    /** @var array<string,array{field:string,message:string}> */
    private const DISTRIBUTION_SHIFT_CHECKS = [
        'user_agent_shift' => ['field' => 'ua', 'message' => 'User-agent mix shifted sharply'],
        'referrer_spike' => ['field' => 'referrer_hosts', 'message' => 'Referrer source shifted sharply'],
        'country_shift' => ['field' => 'countries', 'message' => 'Country/header mix shifted sharply'],
        'status_code_spike' => ['field' => 'status', 'message' => 'Status-code mix shifted sharply'],
    ];

    public function recordCurrentRequest(PulseSettings $settings, PulseRepository $repository): void
    {
        if (!$settings->enabled() || !$settings->trafficEnabled() || function_exists('is_admin') && is_admin()) {
            return;
        }

        $path = $this->requestPath();
        if ($path === '' || $this->isStaticAsset($path) || $path === '/autopulse' || $path === '/wp-cron.php' || $this->isInternalTriggerRequest($path)) {
            return;
        }

        $sample = [
            'time' => time(),
            'path' => $path,
            'status' => function_exists('http_response_code') ? (int) http_response_code() : 0,
            'login' => $this->containsAny($path, ['/wp-login.php', '/xmlrpc.php']),
            'admin' => strpos($path, '/wp-admin') === 0,
            'not_found' => function_exists('is_404') && is_404(),
            'waf_near_miss' => $this->serverText('HTTP_X_SHIELDX_WAF_NEAR_MISS', '') !== '',
            'ua_family' => $this->userAgentFamily($this->serverText('HTTP_USER_AGENT', '')),
            'referrer_host' => $this->referrerHost($this->serverText('HTTP_REFERER', '')),
            'country' => $this->country(),
        ];

        if (!$this->shouldRecordSample($settings, $sample)) {
            return;
        }

        $repository->recordTrafficSample($sample);
    }

    /**
     * @param callable(string,string,array<string,mixed>):void $notify
     * @return array<string,mixed>
     */
    public function analyze(PulseSettings $settings, PulseRepository $repository, callable $notify): array
    {
        if (!$settings->trafficEnabled()) {
            return ['status' => 'disabled', 'opened' => 0];
        }

        $state = $repository->readState();
        $hours = isset($state['traffic']['hours']) && is_array($state['traffic']['hours']) ? $state['traffic']['hours'] : [];
        $currentHour = gmdate('Y-m-d H:00', time() - 3600);
        if (!isset($hours[$currentHour]) || !is_array($hours[$currentHour])) {
            return ['status' => 'no_completed_hour', 'opened' => 0];
        }

        $baselineStartedHour = (string) ($state['traffic']['baseline_started_hour'] ?? '');
        if ($baselineStartedHour === $currentHour) {
            $state['traffic']['pending'] = [];
            $repository->saveStateBranches($state, ['traffic'], ['traffic:']);

            return ['status' => 'trusted_baseline', 'opened' => 0];
        }

        $bucket = $hours[$currentHour];
        $previous = $this->previousBuckets($hours, $currentHour, $baselineStartedHour);
        $checks = [
            'traffic_spike' => ['label' => 'Unexpected traffic spike', 'value' => (int) ($bucket['total'] ?? 0), 'baseline' => $this->median($previous, 'total')],
            'login_pressure' => ['label' => 'Login pressure', 'value' => (int) ($bucket['login'] ?? 0), 'baseline' => $this->median($previous, 'login')],
            'admin_probe' => ['label' => 'Admin probing', 'value' => (int) ($bucket['admin'] ?? 0), 'baseline' => $this->median($previous, 'admin')],
            '404_probe' => ['label' => '404 probing', 'value' => (int) ($bucket['not_found'] ?? 0), 'baseline' => $this->median($previous, 'not_found')],
            'waf_near_miss' => ['label' => 'WAF near misses', 'value' => (int) ($bucket['waf_near_miss'] ?? 0), 'baseline' => $this->median($previous, 'waf_near_miss')],
        ];

        $opened = 0;
        foreach ($checks as $type => $check) {
            $value = (int) $check['value'];
            $baseline = max(1, (int) $check['baseline']);
            $threshold = max($settings->trafficMinRequests(), (int) ceil($baseline * $settings->trafficSpikeMultiplier()));
            $anomalyKey = 'traffic:' . $type;

            if ($value < $threshold) {
                if (isset($state['anomalies'][$anomalyKey]) && is_array($state['anomalies'][$anomalyKey]) && (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') === 'open') {
                    $state['anomalies'][$anomalyKey]['status'] = 'recovered';
                    $state['anomalies'][$anomalyKey]['recovered_at'] = gmdate('c');
                    $notify('info', 'pulse.traffic_recovered', ['type' => $type, 'hour' => $currentHour]);
                }
                unset($state['traffic']['pending'][$type]);
                continue;
            }

            $pending = isset($state['traffic']['pending'][$type]) && is_array($state['traffic']['pending'][$type])
                ? $state['traffic']['pending'][$type]
                : ['count' => 0];
            $pending['count'] = (int) ($pending['count'] ?? 0) + 1;
            $pending['updated_at'] = gmdate('c');
            $state['traffic']['pending'][$type] = $pending;
            if ((int) $pending['count'] < 2) {
                continue;
            }

            $alreadyOpen = isset($state['anomalies'][$anomalyKey]) && is_array($state['anomalies'][$anomalyKey]) && (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') === 'open';
            $state['anomalies'][$anomalyKey] = [
                'status' => 'open',
                'type' => $type,
                'source' => 'traffic',
                'severity' => 'warning',
                'message' => (string) $check['label'],
                'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c')),
                'updated_at' => gmdate('c'),
                'hour' => $currentHour,
                'value' => $value,
                'baseline' => $baseline,
                'threshold' => $threshold,
            ];

            if (!$alreadyOpen) {
                $opened++;
                $notify('warning', 'pulse.traffic_anomaly', [
                    'type' => $type,
                    'hour' => $currentHour,
                    'value' => $value,
                    'baseline' => $baseline,
                    'threshold' => $threshold,
                ]);
            }
        }

        $canEvaluateDistribution = $this->canEvaluateDistributionShift($bucket, $previous);
        $shift = $canEvaluateDistribution ? $this->distributionShift($bucket, $previous) : [];
        if ($shift !== []) {
            foreach ($shift as $type => $details) {
                $anomalyKey = 'traffic:' . $type;
                $alreadyOpen = isset($state['anomalies'][$anomalyKey]) && is_array($state['anomalies'][$anomalyKey]) && (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') === 'open';
                $state['anomalies'][$anomalyKey] = [
                    'status' => 'open',
                    'type' => $type,
                    'source' => 'traffic',
                    'severity' => 'warning',
                    'message' => (string) ($details['message'] ?? $type),
                    'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c')),
                    'updated_at' => gmdate('c'),
                    'hour' => $currentHour,
                    'details' => $details,
                ];
                if (!$alreadyOpen) {
                    $opened++;
                    $notify('warning', 'pulse.traffic_anomaly', ['type' => $type, 'hour' => $currentHour] + $details);
                }
            }
        }

        if ($canEvaluateDistribution) {
            foreach (array_keys(self::DISTRIBUTION_SHIFT_CHECKS) as $type) {
                if (isset($shift[$type])) {
                    continue;
                }

                $anomalyKey = 'traffic:' . $type;
                if (!isset($state['anomalies'][$anomalyKey]) || !is_array($state['anomalies'][$anomalyKey]) || (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') !== 'open') {
                    continue;
                }

                $state['anomalies'][$anomalyKey]['status'] = 'recovered';
                $state['anomalies'][$anomalyKey]['recovered_at'] = gmdate('c');
                $state['anomalies'][$anomalyKey]['updated_at'] = gmdate('c');
                $notify('info', 'pulse.traffic_recovered', ['type' => $type, 'hour' => $currentHour]);
            }
        }

        $repository->saveStateBranches($state, ['traffic'], ['traffic:']);

        return ['status' => 'completed', 'opened' => $opened];
    }

    private function requestPath(): string
    {
        $uri = $this->serverText('REQUEST_URI', '/');
        $path = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_PATH) : '/';

        return is_string($path) ? '/' . ltrim($path, '/') : '/';
    }

    private function isStaticAsset(string $path): bool
    {
        return preg_match('~\.(?:css|js|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|mp4|webm|pdf)$~i', $path) === 1;
    }

    private function isInternalTriggerRequest(string $path): bool
    {
        $uri = $this->serverText('REQUEST_URI', '');
        $query = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_QUERY) : '';
        $action = $this->queryText('action', '');

        if ($action !== '' && in_array($action, $this->internalActions(), true) && in_array($path, ['/wp-admin/admin-post.php', '/wp-admin/admin-ajax.php'], true)) {
            return true;
        }

        return is_string($query) && strpos($query, 'shieldx_cap_site=') !== false;
    }

    /**
     * @param array<string,mixed> $sample
     */
    private function shouldRecordSample(PulseSettings $settings, array &$sample): bool
    {
        $status = (int) ($sample['status'] ?? 0);
        $important = $status >= 400
            || !empty($sample['login'])
            || !empty($sample['admin'])
            || !empty($sample['not_found'])
            || !empty($sample['waf_near_miss']);

        if ($important) {
            $sample['sample_weight'] = 1;
            return true;
        }

        $rate = $settings->trafficSampleRate();
        if ($rate <= 1) {
            $sample['sample_weight'] = 1;
            return true;
        }

        if ($this->randomInt(1, $rate) !== 1) {
            return false;
        }

        $sample['sample_weight'] = $rate;
        return true;
    }

    private function randomInt(int $min, int $max): int
    {
        try {
            return random_int($min, $max);
        } catch (\Exception $exception) {
            unset($exception);
            return $min;
        }
    }

    /**
     * @param array<int,string> $needles
     */
    private function containsAny(string $path, array $needles): bool
    {
        foreach ($needles as $needle) {
            if (strpos($path, $needle) !== false) {
                return true;
            }
        }

        return false;
    }

    private function userAgentFamily(string $agent): string
    {
        $agent = strtolower($agent);
        if ($agent === '') {
            return 'unknown';
        }

        foreach (['googlebot', 'bingbot', 'chrome', 'firefox', 'safari', 'edge', 'curl', 'python', 'wordpress'] as $family) {
            if (strpos($agent, $family) !== false) {
                return $family;
            }
        }

        return 'other';
    }

    private function referrerHost(string $referrer): string
    {
        if ($referrer === '') {
            return 'direct';
        }

        $host = function_exists('wp_parse_url') ? wp_parse_url($referrer, PHP_URL_HOST) : '';

        return is_string($host) && $host !== '' ? strtolower($host) : 'unknown';
    }

    private function serverText(string $key, string $default = ''): string
    {
        $value = $_SERVER[$key] ?? $default;
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        $value = is_scalar($value) ? (string) $value : $default;

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);
    }

    private function queryText(string $key, string $default = ''): string
    {
        $value = $_GET[$key] ?? $default;
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        $value = is_scalar($value) ? (string) $value : $default;

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);
    }

    /**
     * @return array<int,string>
     */
    private function internalActions(): array
    {
        return [
            'shieldx_pulse_save',
            'shieldx_save_pulse_settings',
            'shieldx_pulse_run',
            'shieldx_pulse_trust_baseline',
            'shieldx_pulse_rotate_token',
            'shieldx_scheduler_save',
            'shieldx_scheduler_save_task',
            'shieldx_scheduler_run',
            'shieldx_scheduler_run_task',
            'shieldx_scheduler_use_system_cron',
            'shieldx_scheduler_enable_wp_cron',
            'shieldx_updates_save',
            'shieldx_updates_check',
            'shieldx_updates_run',
            'shieldx_updates_run_product',
        ];
    }

    private function country(): string
    {
        foreach (['HTTP_CF_IPCOUNTRY', 'HTTP_X_COUNTRY_CODE', 'HTTP_CLOUDFRONT_VIEWER_COUNTRY'] as $header) {
            $value = strtoupper(preg_replace('/[^A-Z]/i', '', $this->serverText($header, '')) ?: '');
            if (strlen($value) === 2) {
                return $value;
            }
        }

        return 'unknown';
    }

    /**
     * @param array<string,mixed> $hours
     * @return array<int,array<string,mixed>>
     */
    private function previousBuckets(array $hours, string $currentHour, string $baselineStartedHour = ''): array
    {
        $previous = [];
        foreach ($hours as $hour => $bucket) {
            if (
                (string) $hour >= $currentHour
                || ($baselineStartedHour !== '' && (string) $hour < $baselineStartedHour)
                || !is_array($bucket)
            ) {
                continue;
            }

            $previous[] = $bucket;
        }

        return array_slice($previous, -72);
    }

    /**
     * @param array<int,array<string,mixed>> $buckets
     */
    private function median(array $buckets, string $field): int
    {
        $values = [];
        foreach ($buckets as $bucket) {
            $values[] = (int) ($bucket[$field] ?? 0);
        }

        sort($values);
        $count = count($values);
        if ($count === 0) {
            return 1;
        }

        return (int) $values[(int) floor(($count - 1) / 2)];
    }

    /**
     * @param array<string,mixed> $bucket
     * @param array<int,array<string,mixed>> $previous
     * @return array<string,array<string,mixed>>
     */
    private function distributionShift(array $bucket, array $previous): array
    {
        if (!$this->canEvaluateDistributionShift($bucket, $previous)) {
            return [];
        }

        $found = [];

        foreach (self::DISTRIBUTION_SHIFT_CHECKS as $type => $check) {
            $field = (string) $check['field'];
            $currentTop = $this->topShare(isset($bucket[$field]) && is_array($bucket[$field]) ? $bucket[$field] : []);
            if ($currentTop['share'] < 0.65 || $currentTop['key'] === '') {
                continue;
            }

            $previousShare = $this->averageShare($previous, $field, $currentTop['key']);
            if ($previousShare <= 0.25) {
                $found[$type] = [
                    'message' => (string) $check['message'],
                    'dominant_value' => $currentTop['key'],
                    'current_share' => $currentTop['share'],
                    'previous_share' => $previousShare,
                ];
            }
        }

        return $found;
    }

    /**
     * @param array<string,mixed> $bucket
     * @param array<int,array<string,mixed>> $previous
     */
    private function canEvaluateDistributionShift(array $bucket, array $previous): bool
    {
        return (int) ($bucket['total'] ?? 0) >= 40 && count($previous) >= 3;
    }

    /**
     * @param array<string,int> $counter
     * @return array{key:string,share:float}
     */
    private function topShare(array $counter): array
    {
        $total = array_sum(array_map('intval', $counter));
        if ($total <= 0) {
            return ['key' => '', 'share' => 0.0];
        }

        arsort($counter);
        $key = (string) key($counter);
        $value = (int) current($counter);

        return ['key' => $key, 'share' => $value / $total];
    }

    /**
     * @param array<int,array<string,mixed>> $previous
     */
    private function averageShare(array $previous, string $field, string $key): float
    {
        $shares = [];
        foreach ($previous as $bucket) {
            $counter = isset($bucket[$field]) && is_array($bucket[$field]) ? $bucket[$field] : [];
            $total = array_sum(array_map('intval', $counter));
            if ($total <= 0) {
                continue;
            }

            $shares[] = (int) ($counter[$key] ?? 0) / $total;
        }

        return $shares !== [] ? array_sum($shares) / count($shares) : 0.0;
    }
}
