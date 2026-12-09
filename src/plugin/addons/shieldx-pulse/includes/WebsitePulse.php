<?php

declare(strict_types=1);

namespace ShieldXPulse;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.curl_curl_init,WordPress.WP.AlternativeFunctions.curl_curl_setopt,WordPress.WP.AlternativeFunctions.curl_curl_exec,WordPress.WP.AlternativeFunctions.curl_curl_error,WordPress.WP.AlternativeFunctions.curl_curl_errno,WordPress.WP.AlternativeFunctions.curl_curl_getinfo,WordPress.WP.AlternativeFunctions.curl_curl_close -- Pulse availability checks intentionally use cURL for timing, redirect, and SSL-safe loopback metrics; requests are limited to sanitized same-site URLs and capped responses.

final class WebsitePulse
{
    private const AVAILABILITY_CONFIRMATION_ATTEMPTS = 3;
    private const AVAILABILITY_CONFIRMATION_WINDOW_SECONDS = 900;
    private const AVAILABILITY_RETRY_DELAY_SECONDS = 300;

    /**
     * @param callable(string,string,array<string,mixed>):void $notify
     * @return array<string,mixed>
     */
    public function run(PulseSettings $settings, PulseRepository $repository, callable $notify, ?float $deadline = null): array
    {
        $state = $repository->readState();
        $state['last_run_at'] = gmdate('c');
        $state['last_status'] = 'completed';

        if (!isset($state['website']['urls']) || !is_array($state['website']['urls'])) {
            $state['website']['urls'] = [];
        }

        $opened = 0;
        $recovered = 0;
        $checked = 0;
        $timeBudgetReached = false;
        $availabilityRetryAfterSeconds = 0;
        $notifications = [];
        $targets = $settings->monitoredUrls();
        $previousChecks = isset($state['website']['total_checks'])
            ? max(0, (int) $state['website']['total_checks'])
            : $this->storedWebsiteHistoryCount($state);
        foreach ($targets as $target) {
            $timeoutSeconds = 0;
            if ($deadline !== null) {
                $remaining = $deadline - microtime(true);
                if ($remaining <= 0) {
                    $timeBudgetReached = true;
                    break;
                }

                $timeoutSeconds = max(1, (int) ceil($remaining));
            }

            $checked++;
            $path = (string) ($target['path'] ?? '/');
            $key = $this->urlKey($path);
            $sample = $this->probe($target, $settings, $timeoutSeconds);
            $record = isset($state['website']['urls'][$key]) && is_array($state['website']['urls'][$key])
                ? $state['website']['urls'][$key]
                : [];

            $result = $this->analyze($sample, $record, $settings);
            $record['label'] = (string) ($target['label'] ?? $path);
            $record['path'] = $path;
            $record['last_sample'] = $sample;
            $record['history'] = array_slice(array_merge((array) ($record['history'] ?? []), [$sample]), -50);
            if (empty($record['baseline']) && !empty($sample['ok'])) {
                $record['baseline'] = $sample;
            }

            foreach ($result['clear'] as $type) {
                $anomalyKey = 'website:' . $key . ':' . $type;
                if (isset($state['anomalies'][$anomalyKey]) && is_array($state['anomalies'][$anomalyKey]) && (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') === 'open') {
                    $state['anomalies'][$anomalyKey]['status'] = 'recovered';
                    $state['anomalies'][$anomalyKey]['recovered_at'] = gmdate('c');
                    $recovered++;
                    $notifications[] = ['info', 'pulse.website_recovered', [
                        'path' => $path,
                        'type' => $type,
                        'label' => (string) ($target['label'] ?? $path),
                    ]];
                }
            }

            foreach ($result['anomalies'] as $anomaly) {
                $type = (string) ($anomaly['type'] ?? 'website_anomaly');
                $anomalyKey = 'website:' . $key . ':' . $type;
                $critical = !empty($anomaly['critical']);
                $pendingKey = $type;
                $pending = isset($record['pending'][$pendingKey]) && is_array($record['pending'][$pendingKey]) ? $record['pending'][$pendingKey] : ['count' => 0];
                $confirmation = $this->advancePendingConfirmation($pending, $type === 'website_down', time());
                $pending = $confirmation['pending'];
                $record['pending'][$pendingKey] = $pending;

                if (!empty($confirmation['retry_needed'])) {
                    $retryAfter = max(1, (int) ($confirmation['retry_after_seconds'] ?? self::AVAILABILITY_RETRY_DELAY_SECONDS));
                    if ($availabilityRetryAfterSeconds === 0 || $retryAfter < $availabilityRetryAfterSeconds) {
                        $availabilityRetryAfterSeconds = $retryAfter;
                    }
                }

                if (empty($confirmation['confirmed'])) {
                    continue;
                }

                $alreadyOpen = isset($state['anomalies'][$anomalyKey]) && is_array($state['anomalies'][$anomalyKey]) && (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') === 'open';
                $state['anomalies'][$anomalyKey] = [
                    'status' => 'open',
                    'type' => $type,
                    'source' => 'website',
                    'path' => $path,
                    'label' => (string) ($target['label'] ?? $path),
                    'severity' => $critical ? 'critical' : 'warning',
                    'message' => (string) ($anomaly['message'] ?? $type),
                    'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c')),
                    'updated_at' => gmdate('c'),
                    'sample' => $sample,
                ];

                if (!$alreadyOpen) {
                    $opened++;
                    $notifications[] = [$critical ? 'critical' : 'warning', $critical ? 'pulse.website_down' : 'pulse.website_anomaly', [
                        'path' => $path,
                        'type' => $type,
                        'message' => (string) ($anomaly['message'] ?? $type),
                        'status_code' => (int) ($sample['status_code'] ?? 0),
                        'response_ms' => (int) ($sample['response_ms'] ?? 0),
                    ]];
                }
            }

            $activeTypes = [];
            foreach ($result['anomalies'] as $anomaly) {
                $activeTypes[] = (string) ($anomaly['type'] ?? '');
            }
            foreach ((array) ($record['pending'] ?? []) as $type => $pending) {
                if (!in_array((string) $type, $activeTypes, true)) {
                    unset($record['pending'][$type]);
                }
            }

            $state['website']['urls'][$key] = $record;
        }
        $state['website']['total_checks'] = $previousChecks + $checked;

        if ($notifications === []) {
            $repository->saveStateBranches($state, ['website'], ['website:'], true);
        } else {
            foreach ($notifications as $notification) {
                $notify((string) $notification[0], (string) $notification[1], (array) $notification[2]);
            }
            $this->preserveWebsiteState($repository, $state);
        }

        return [
            'status' => $timeBudgetReached ? 'time_budget_reached' : 'completed',
            'checked' => $checked,
            'skipped' => max(0, count($targets) - $checked),
            'opened' => $opened,
            'recovered' => $recovered,
            'availability_retry_needed' => $availabilityRetryAfterSeconds > 0,
            'availability_retry_after_seconds' => $availabilityRetryAfterSeconds,
        ];
    }

    /**
     * @param array<string,mixed> $pending
     * @return array{pending:array<string,mixed>,confirmed:bool,retry_needed:bool,retry_after_seconds:int}
     */
    private function advancePendingConfirmation(array $pending, bool $availabilityFailure, int $now): array
    {
        $now = max(1, $now);
        if (!$availabilityFailure) {
            $pending['count'] = max(0, (int) ($pending['count'] ?? 0)) + 1;
            $pending['updated_at'] = gmdate('c', $now);

            return [
                'pending' => $pending,
                'confirmed' => (int) $pending['count'] >= 2,
                'retry_needed' => false,
                'retry_after_seconds' => 0,
            ];
        }

        $firstAttemptAt = max(0, (int) ($pending['first_attempt_at'] ?? 0));
        $lastAttemptAt = max(0, (int) ($pending['last_attempt_at'] ?? 0));
        $count = max(0, (int) ($pending['count'] ?? 0));
        if (
            $firstAttemptAt === 0
            || $now < $firstAttemptAt
            || ($now - $firstAttemptAt) > self::AVAILABILITY_CONFIRMATION_WINDOW_SECONDS
        ) {
            $firstAttemptAt = $now;
            $lastAttemptAt = 0;
            $count = 0;
        }

        $secondsSinceLastAttempt = $lastAttemptAt > 0 ? max(0, $now - $lastAttemptAt) : self::AVAILABILITY_RETRY_DELAY_SECONDS;
        if ($lastAttemptAt === 0 || $secondsSinceLastAttempt >= self::AVAILABILITY_RETRY_DELAY_SECONDS) {
            $count++;
            $lastAttemptAt = $now;
            $secondsSinceLastAttempt = 0;
        }

        $pending['count'] = $count;
        $pending['first_attempt_at'] = $firstAttemptAt;
        $pending['last_attempt_at'] = $lastAttemptAt;
        $pending['updated_at'] = gmdate('c', $now);
        $confirmed = $count >= self::AVAILABILITY_CONFIRMATION_ATTEMPTS
            && ($now - $firstAttemptAt) <= self::AVAILABILITY_CONFIRMATION_WINDOW_SECONDS;

        return [
            'pending' => $pending,
            'confirmed' => $confirmed,
            'retry_needed' => !$confirmed,
            'retry_after_seconds' => $confirmed
                ? 0
                : max(1, self::AVAILABILITY_RETRY_DELAY_SECONDS - $secondsSinceLastAttempt),
        ];
    }

    /**
     * @param array<string,mixed> $state
     */
    private function storedWebsiteHistoryCount(array $state): int
    {
        $website = isset($state['website']) && is_array($state['website']) ? $state['website'] : [];
        $records = isset($website['urls']) && is_array($website['urls']) ? $website['urls'] : [];
        $count = 0;
        foreach ($records as $record) {
            if (is_array($record) && isset($record['history']) && is_array($record['history'])) {
                $count += count($record['history']);
            }
        }

        return $count;
    }

    /**
     * Notification delivery can update Pulse mail counters through wp_mail()
     * hooks. Merge the website branch back into the freshest state so those
     * counters are kept without erasing the website anomaly transition.
     *
     * @param array<string,mixed> $websiteState
     */
    private function preserveWebsiteState(PulseRepository $repository, array $websiteState): void
    {
        $latest = $repository->readState();
        $latest['last_run_at'] = (string) ($websiteState['last_run_at'] ?? gmdate('c'));
        $latest['last_status'] = (string) ($websiteState['last_status'] ?? 'completed');
        $latest['website'] = isset($websiteState['website']) && is_array($websiteState['website'])
            ? $websiteState['website']
            : ['urls' => []];

        if (!isset($latest['anomalies']) || !is_array($latest['anomalies'])) {
            $latest['anomalies'] = [];
        }

        foreach ((array) ($websiteState['anomalies'] ?? []) as $key => $anomaly) {
            if (!is_string($key) || strpos($key, 'website:') !== 0 || !is_array($anomaly)) {
                continue;
            }

            $latest['anomalies'][$key] = $anomaly;
        }

        $repository->saveStateBranches($latest, ['website'], ['website:'], true);
    }

    /**
     * @param array<string,mixed> $target
     * @return array<string,mixed>
     */
    private function probe(array $target, PulseSettings $settings, int $timeoutSeconds = 0): array
    {
        $url = $this->absoluteUrl((string) ($target['path'] ?? '/'));
        $started = microtime(true);
        $sample = [
            'time' => gmdate('c'),
            'url' => $url,
            'path' => (string) ($target['path'] ?? '/'),
            'status_code' => 0,
            'response_ms' => 0,
            'ok' => false,
            'error' => '',
            'redirect_url' => '',
            'title' => '',
            'h1' => '',
            'size_bytes' => 0,
            'body_truncated' => false,
            'fingerprint' => '',
            'text_hash' => '',
            'suspicious_markers' => [],
        ];

        $response = $this->curlGet($url, $settings, $timeoutSeconds);
        $sample['response_ms'] = (int) round((microtime(true) - $started) * 1000);
        if (isset($response['error']) && (string) $response['error'] !== '') {
            $sample['error'] = (string) $response['error'];
            return $sample;
        }

        $code = (int) ($response['status_code'] ?? 0);
        $body = (string) ($response['body'] ?? '');
        $redirect = (string) ($response['redirect_url'] ?? '');
        $text = $this->visibleText($body);
        $expected = (array) ($target['expected_statuses'] ?? [200]);

        $sample['status_code'] = $code;
        $sample['ok'] = in_array($code, array_map('intval', $expected), true);
        $sample['redirect_url'] = $redirect;
        $sample['title'] = $this->tagText($body, 'title');
        $sample['h1'] = $this->tagText($body, 'h1');
        $sample['size_bytes'] = strlen($body);
        $sample['body_truncated'] = !empty($response['body_truncated']);
        $sample['fingerprint'] = substr(hash('sha256', $text), 0, 24);
        $sample['text_hash'] = hash('sha256', $text);
        $sample['suspicious_markers'] = $this->suspiciousMarkers($body, $text);

        return $sample;
    }

    /**
     * @return array<string,mixed>
     */
    private function curlGet(string $url, PulseSettings $settings, int $timeoutSeconds = 0): array
    {
        if (!function_exists('curl_init')) {
            return ['error' => 'curl_unavailable'];
        }
        if (!$this->isAllowedProbeUrl($url)) {
            return ['error' => 'unsafe_probe_url'];
        }

        $handle = curl_init($url);
        if ($handle === false) {
            return ['error' => 'curl_init_failed'];
        }

        $headers = [];
        $headerLines = [];
        $body = '';
        $bodyTruncated = false;
        $timeoutSeconds = $timeoutSeconds > 0
            ? min($settings->timeoutSeconds(), $timeoutSeconds)
            : $settings->timeoutSeconds();
        $responseCap = max(1, $settings->responseCapBytes());
        $options = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HEADER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeoutSeconds),
            CURLOPT_TIMEOUT => $timeoutSeconds,
            CURLOPT_USERAGENT => 'SHIELD-X Pulse/' . SHIELDX_PULSE_VERSION,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HEADERFUNCTION => static function ($handle, string $chunk) use (&$headerLines): int {
                unset($handle);
                $line = trim($chunk);
                if ($line !== '' && strpos($line, ':') !== false) {
                    $headerLines[] = $line;
                }

                return strlen($chunk);
            },
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body, &$bodyTruncated, $responseCap): int {
                unset($handle);
                $result = self::capResponseChunk($body, $chunk, $responseCap);
                $body = $result['body'];
                if ($result['truncated']) {
                    $bodyTruncated = true;

                    // Returning fewer bytes intentionally aborts cURL as soon
                    // as the configured response cap has been reached.
                    return 0;
                }

                return strlen($chunk);
            },
        ];

        if (defined('CURLOPT_PROTOCOLS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS')) {
            $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }

        $localLoopback = $this->localLoopbackCurlOptions($url);
        foreach ($localLoopback['options'] as $key => $value) {
            $options[$key] = $value;
        }
        $headers = array_merge($headers, $localLoopback['headers']);
        $options[CURLOPT_HTTPHEADER] = $headers;

        foreach ($options as $key => $value) {
            curl_setopt($handle, $key, $value);
        }

        $completed = curl_exec($handle);
        $error = curl_error($handle);
        $errno = curl_errno($handle);
        $info = curl_getinfo($handle);
        curl_close($handle);

        $normalizedError = self::normalizedCurlError($completed, $bodyTruncated, $errno, $error);
        if ($completed === false && $normalizedError !== '') {
            return ['error' => $normalizedError];
        }

        $redirect = $this->redirectLocation($url, $headerLines);
        if ($redirect !== '' && !$this->isAllowedProbeUrl($redirect)) {
            return ['error' => 'unsafe_redirect_url'];
        }

        return [
            'status_code' => (int) ($info['http_code'] ?? 0),
            'body' => $body,
            'body_truncated' => $bodyTruncated,
            'headers' => $headerLines,
            'redirect_url' => $redirect,
            'error' => $normalizedError,
        ];
    }

    /**
     * @return array{body:string,truncated:bool}
     */
    private static function capResponseChunk(string $body, string $chunk, int $cap): array
    {
        $remaining = max(0, $cap - strlen($body));
        if ($remaining === 0) {
            return ['body' => $body, 'truncated' => $chunk !== ''];
        }

        if (strlen($chunk) <= $remaining) {
            return ['body' => $body . $chunk, 'truncated' => false];
        }

        return ['body' => $body . substr($chunk, 0, $remaining), 'truncated' => true];
    }

    /**
     * @param mixed $completed
     */
    private static function normalizedCurlError($completed, bool $bodyTruncated, int $errno, string $error): string
    {
        if ($bodyTruncated && defined('CURLE_WRITE_ERROR') && $errno === CURLE_WRITE_ERROR) {
            return '';
        }

        if ($completed === false) {
            return $error !== '' ? 'cURL error ' . $errno . ': ' . $error : 'curl_exec_failed';
        }

        return $error !== '' && $errno !== 0 ? 'cURL error ' . $errno . ': ' . $error : '';
    }

    /**
     * @param array<int,string> $headers
     */
    private function redirectLocation(string $baseUrl, array $headers): string
    {
        $location = '';
        foreach ($headers as $header) {
            if (stripos($header, 'Location:') === 0) {
                $location = trim(substr($header, 9));
            }
        }

        if ($location === '') {
            return '';
        }

        if (preg_match('~^https?://~i', $location) === 1) {
            return $location;
        }

        $scheme = (string) $this->urlPart($baseUrl, PHP_URL_SCHEME);
        $host = (string) $this->urlPart($baseUrl, PHP_URL_HOST);
        $port = (int) $this->urlPart($baseUrl, PHP_URL_PORT);
        if ($scheme === '' || $host === '') {
            return '';
        }

        if (strpos($location, '/') !== 0) {
            $path = (string) $this->urlPart($baseUrl, PHP_URL_PATH);
            $location = rtrim(dirname($path !== '' ? $path : '/'), '/') . '/' . $location;
        }

        return $scheme . '://' . $host . ($port > 0 ? ':' . $port : '') . '/' . ltrim($location, '/');
    }

    private function isAllowedProbeUrl(string $url): bool
    {
        $scheme = strtolower((string) $this->urlPart($url, PHP_URL_SCHEME));
        $host = strtolower(trim((string) $this->urlPart($url, PHP_URL_HOST), "[] \t\n\r\0\x0B"));
        if ($this->isSameSiteProbeUrl($url, $scheme, $host)) {
            return true;
        }

        if (!in_array($scheme, ['https'], true) || $host === '' || in_array($host, ['localhost', 'localhost.localdomain'], true)) {
            return false;
        }

        $ip = filter_var($host, FILTER_VALIDATE_IP) ? $host : gethostbyname($host);
        if (!is_string($ip) || $ip === '' || $ip === $host && !filter_var($host, FILTER_VALIDATE_IP)) {
            return false;
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    private function isSameSiteProbeUrl(string $url, string $scheme, string $host): bool
    {
        if (!function_exists('home_url') || !in_array($scheme, ['http', 'https'], true) || $host === '') {
            return false;
        }

        $home = (string) home_url('/');
        $homeScheme = strtolower((string) $this->urlPart($home, PHP_URL_SCHEME));
        $homeHost = strtolower(trim((string) $this->urlPart($home, PHP_URL_HOST), "[] \t\n\r\0\x0B"));
        if ($homeScheme === '' || $homeHost === '' || $scheme !== $homeScheme || $host !== $homeHost) {
            return false;
        }

        $port = (int) $this->urlPart($url, PHP_URL_PORT);
        $homePort = (int) $this->urlPart($home, PHP_URL_PORT);

        return $this->normalizedPort($scheme, $port) === $this->normalizedPort($homeScheme, $homePort);
    }

    private function normalizedPort(string $scheme, int $port): int
    {
        if ($port > 0) {
            return $port;
        }

        return $scheme === 'https' ? 443 : 80;
    }

    /**
     * @return array{options:array<int,mixed>,headers:array<int,string>}
     */
    private function localLoopbackCurlOptions(string $url): array
    {
        $host = (string) $this->urlPart($url, PHP_URL_HOST);
        $scheme = (string) $this->urlPart($url, PHP_URL_SCHEME);
        $port = (int) $this->urlPart($url, PHP_URL_PORT);
        $hostLower = strtolower($host);
        if ($scheme !== 'http' || !in_array($hostLower, ['localhost', '127.0.0.1', '::1'], true) || $port <= 0 || $port === 80) {
            return ['options' => [], 'headers' => []];
        }

        $hostHeader = $host . ':' . $port;
        if (defined('CURLOPT_CONNECT_TO')) {
            return [
                'options' => [
                    CURLOPT_CONNECT_TO => [$host . ':' . $port . ':127.0.0.1:80'],
                ],
                'headers' => [],
            ];
        }

        return [
            'options' => [
                CURLOPT_URL => 'http://127.0.0.1' . $this->urlPathAndQuery($url),
            ],
            'headers' => ['Host: ' . $hostHeader],
        ];
    }

    private function urlPathAndQuery(string $url): string
    {
        $path = $this->urlPart($url, PHP_URL_PATH);
        $query = $this->urlPart($url, PHP_URL_QUERY);
        $value = is_string($path) && $path !== '' ? $path : '/';
        if (is_string($query) && $query !== '') {
            $value .= '?' . $query;
        }

        return $value;
    }

    /**
     * @param array<string,mixed> $sample
     * @param array<string,mixed> $record
     * @return array{anomalies:array<int,array<string,mixed>>,clear:array<int,string>}
     */
    private function analyze(array $sample, array $record, PulseSettings $settings): array
    {
        $anomalies = [];
        $baseline = isset($record['baseline']) && is_array($record['baseline']) ? $record['baseline'] : [];

        if (empty($sample['ok'])) {
            $anomalies[] = [
                'type' => 'website_down',
                'critical' => true,
                'message' => 'Availability check failed',
            ];
        }

        if (!empty($baseline)) {
            $baselineMs = max(1, (int) ($baseline['response_ms'] ?? 0));
            $currentMs = (int) ($sample['response_ms'] ?? 0);
            if ($currentMs >= $settings->slowMinMs() && $currentMs >= (int) ceil($baselineMs * $settings->slowMultiplier())) {
                $anomalies[] = [
                    'type' => 'website_slow',
                    'critical' => false,
                    'message' => 'Response time is above baseline',
                ];
            }

            $canCompareContent = empty($sample['body_truncated']) && empty($baseline['body_truncated']);
            $sizeBaseline = max(1, (int) ($baseline['size_bytes'] ?? 0));
            $sizeCurrent = max(0, (int) ($sample['size_bytes'] ?? 0));
            $sizeDelta = $canCompareContent ? (int) round(abs($sizeCurrent - $sizeBaseline) / $sizeBaseline * 100) : 0;
            $titleChanged = $canCompareContent && (string) ($baseline['title'] ?? '') !== '' && (string) ($sample['title'] ?? '') !== (string) ($baseline['title'] ?? '');
            $h1Changed = $canCompareContent && (string) ($baseline['h1'] ?? '') !== '' && (string) ($sample['h1'] ?? '') !== (string) ($baseline['h1'] ?? '');
            $contentChanged = $canCompareContent && (string) ($baseline['text_hash'] ?? '') !== '' && (string) ($sample['text_hash'] ?? '') !== (string) ($baseline['text_hash'] ?? '') && $sizeDelta >= $settings->contentChangePercent();
            $redirectChanged = (string) ($baseline['redirect_url'] ?? '') !== (string) ($sample['redirect_url'] ?? '');

            if ($contentChanged || $titleChanged || $h1Changed || !empty($sample['suspicious_markers'])) {
                $anomalies[] = [
                    'type' => 'content_changed',
                    'critical' => false,
                    'message' => 'Public HTML changed outside the learned baseline',
                ];
            }

            if ($redirectChanged) {
                $anomalies[] = [
                    'type' => 'redirect_changed',
                    'critical' => false,
                    'message' => 'Redirect target changed outside the learned baseline',
                ];
            }
        }

        $active = array_map(static function (array $anomaly): string {
            return (string) ($anomaly['type'] ?? '');
        }, $anomalies);

        $clear = ['website_down', 'website_slow', 'content_changed', 'redirect_changed'];
        $clear = array_values(array_filter($clear, static function (string $type) use ($active): bool {
            return !in_array($type, $active, true);
        }));

        return ['anomalies' => $anomalies, 'clear' => $clear];
    }

    private function absoluteUrl(string $path): string
    {
        if (preg_match('~^https?://~i', $path) === 1) {
            return $path;
        }

        if (function_exists('home_url')) {
            return (string) home_url('/' . ltrim($path, '/'));
        }

        return '/' . ltrim($path, '/');
    }

    private function urlKey(string $path): string
    {
        $key = strtolower(preg_replace('/[^a-z0-9]+/', '-', trim($path, '/')) ?: 'home');

        return trim($key, '-') !== '' ? trim($key, '-') : 'home';
    }

    private function tagText(string $html, string $tag): string
    {
        if (preg_match('~<' . preg_quote($tag, '~') . '[^>]*>(.*?)</' . preg_quote($tag, '~') . '>~is', $html, $matches) !== 1) {
            return '';
        }

        return trim(preg_replace('/\s+/', ' ', html_entity_decode($this->plainText((string) $matches[1]), ENT_QUOTES | ENT_HTML5)) ?: '');
    }

    private function visibleText(string $html): string
    {
        $html = preg_replace('~<(script|style|noscript|svg)\b[^>]*>.*?</\1>~is', ' ', $html) ?: $html;
        $text = html_entity_decode($this->plainText($html), ENT_QUOTES | ENT_HTML5);
        $text = strtolower(preg_replace('/\s+/', ' ', $text) ?: '');

        return substr(trim($text), 0, 180000);
    }

    /**
     * @return mixed
     */
    private function urlPart(string $url, int $component)
    {
        return function_exists('wp_parse_url') ? wp_parse_url($url, $component) : null;
    }

    private function plainText(string $html): string
    {
        if (function_exists('wp_strip_all_tags')) {
            return (string) wp_strip_all_tags($html);
        }

        return preg_replace('/<[^>]*>/', ' ', $html) ?: '';
    }

    /**
     * @return array<int,string>
     */
    private function suspiciousMarkers(string $html, string $text): array
    {
        $needles = [
            'pharmacy' => 'pharma_spam',
            'casino' => 'casino_spam',
            'viagra' => 'pharma_spam',
            'eval(atob' => 'encoded_script',
            'document.write(unescape' => 'obfuscated_script',
        ];

        $haystack = strtolower($html . ' ' . $text);
        $markers = [];
        foreach ($needles as $needle => $marker) {
            if (strpos($haystack, $needle) !== false && !in_array($marker, $markers, true)) {
                $markers[] = $marker;
            }
        }

        return $markers;
    }
}
