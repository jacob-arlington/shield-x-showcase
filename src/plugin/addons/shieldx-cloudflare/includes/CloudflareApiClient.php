<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

defined('ABSPATH') || exit;

final class CloudflareApiClient
{
    private const API_BASE = 'https://api.cloudflare.com/client/v4';

    /** @var string */
    private $token;

    /** @var callable|null */
    private $requester;

    public function __construct(string $token, ?callable $requester = null)
    {
        $this->token = trim($token);
        $this->requester = $requester;
    }

    /**
     * @return array<string,mixed>
     */
    public function verifyToken(): array
    {
        return $this->request('GET', '/user/tokens/verify');
    }

    /**
     * @return array<string,mixed>
     */
    public function zones(): array
    {
        $zones = [];
        $page = 1;
        $first = null;
        $previousPageSignature = '';

        while (true) {
            $query = $page === 1
                ? '/zones?per_page=100&status=active'
                : '/zones?per_page=100&page=' . $page . '&status=active';
            $response = $this->request('GET', $query);
            if ($first === null) {
                $first = $response;
            }
            if (empty($response['ok'])) {
                // A provider failure pauses discovery with the already
                // fetched pages attached; callers must never mistake it for a
                // complete but silently truncated zone list.
                $response['partial_result'] = $zones;
                $response['pagination_paused'] = true;

                return $response;
            }

            $pageZones = isset($response['result']) && is_array($response['result'])
                ? array_values($response['result'])
                : [];
            foreach ($pageZones as $zone) {
                if (is_array($zone)) {
                    $zones[] = $zone;
                }
            }

            $info = isset($response['result_info']) && is_array($response['result_info']) ? $response['result_info'] : [];
            $totalPages = max(0, (int) ($info['total_pages'] ?? 0));
            $signature = hash('sha256', (string) wp_json_encode($pageZones, JSON_UNESCAPED_SLASHES));
            if ($page > 1 && $signature !== '' && $signature === $previousPageSignature && $pageZones !== []) {
                return [
                    'ok' => false,
                    'status' => 502,
                    'result' => $zones,
                    'errors' => [],
                    'message' => 'Cloudflare returned a repeated pagination page; zone discovery was paused safely.',
                    'retry_after' => 0,
                    'pagination_paused' => true,
                ];
            }
            $previousPageSignature = $signature;

            if ($pageZones === [] || ($totalPages > 0 && $page >= $totalPages) || ($totalPages === 0 && count($pageZones) < 100)) {
                break;
            }
            $page++;
        }

        $result = is_array($first) ? $first : $this->failure('Cloudflare zone discovery failed.');
        $result['result'] = $zones;
        $result['pages_fetched'] = $page;
        $result['pagination_complete'] = true;

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    public function audit(string $zoneId): array
    {
        $zoneId = $this->zoneId($zoneId);
        if ($zoneId === '') {
            return $this->failure('A valid Cloudflare zone is required.');
        }

        $settings = [];
        foreach (['browser_check', 'always_use_https', 'security_level', 'ssl', 'security_header', 'automatic_platform_optimization'] as $setting) {
            $settings[$setting] = $this->request('GET', '/zones/' . $zoneId . '/settings/' . $setting);
        }

        return [
            'ok' => true,
            'zone_id' => $zoneId,
            'checked_at' => gmdate('c'),
            'settings' => $settings,
            'phases' => [
                'custom' => $this->entryPoint($zoneId, CloudflarePolicy::CUSTOM_PHASE),
                'rate_limit' => $this->entryPoint($zoneId, CloudflarePolicy::RATE_LIMIT_PHASE),
                'managed' => $this->entryPoint($zoneId, CloudflarePolicy::MANAGED_PHASE),
                'cache' => $this->entryPoint($zoneId, CloudflarePolicy::CACHE_PHASE),
            ],
            // The zone list contains only managed rulesets that Cloudflare
            // allows this zone to execute. It lets the preview omit plan-only
            // changes before any write is attempted.
            'available_rulesets' => $this->request('GET', '/zones/' . $zoneId . '/rulesets'),
            'bot' => $this->request('GET', '/zones/' . $zoneId . '/bot_management'),
        ];
    }

    /**
     * @param array<string,mixed> $change
     * @return array<string,mixed>
     */
    public function applyChange(string $zoneId, array $change): array
    {
        $type = (string) ($change['type'] ?? '');
        if ($type === 'setting') {
            return $this->updateSetting($zoneId, (string) ($change['setting_id'] ?? ''), $change['after'] ?? null);
        }
        if ($type === 'create_rule') {
            $rule = isset($change['rule']) && is_array($change['rule']) ? $change['rule'] : [];

            return $this->createRule($zoneId, (string) ($change['phase'] ?? ''), $rule);
        }
        if ($type === 'update_rule') {
            $rule = isset($change['rule']) && is_array($change['rule']) ? $change['rule'] : [];

            return $this->updateRule($zoneId, (string) ($change['ruleset_id'] ?? ''), (string) ($change['rule_id'] ?? ''), $rule);
        }
        if ($type === 'delete_rule') {
            return $this->deleteRule($zoneId, (string) ($change['ruleset_id'] ?? ''), (string) ($change['rule_id'] ?? ''));
        }

        return $this->failure('Unsupported Cloudflare change.');
    }

    /**
     * @param array<string,mixed> $operation
     * @return array<string,mixed>
     */
    public function rollbackOperation(string $zoneId, array $operation): array
    {
        $type = (string) ($operation['type'] ?? '');
        if ($type === 'setting') {
            return $this->updateSetting($zoneId, (string) ($operation['setting_id'] ?? ''), $operation['before'] ?? null);
        }
        if ($type === 'created_rule') {
            $deleted = $this->deleteRule($zoneId, (string) ($operation['ruleset_id'] ?? ''), (string) ($operation['rule_id'] ?? ''));
            // A missing rule already has the desired rollback state. This can
            // happen when Cloudflare completed a prior deletion before the
            // response reached WordPress, so do not turn it into a false
            // recovery failure.
            if (empty($deleted['ok']) && (int) ($deleted['status'] ?? 0) === 404) {
                $deleted['ok'] = true;
                $deleted['already_absent'] = true;
                $deleted['message'] = '';
            }

            return $deleted;
        }
        if ($type === 'updated_rule') {
            $before = isset($operation['before']) && is_array($operation['before']) ? $operation['before'] : [];

            return $this->updateRule($zoneId, (string) ($operation['ruleset_id'] ?? ''), (string) ($operation['rule_id'] ?? ''), $before);
        }
        if ($type === 'deleted_rule') {
            $rule = isset($operation['rule']) && is_array($operation['rule']) ? $operation['rule'] : [];

            return $this->createRule($zoneId, (string) ($operation['phase'] ?? ''), $rule);
        }

        return $this->failure('Unsupported rollback operation.');
    }

    /**
     * @param mixed $value
     * @return array<string,mixed>
     */
    private function updateSetting(string $zoneId, string $settingId, $value): array
    {
        $zoneId = $this->zoneId($zoneId);
        $settingId = preg_replace('/[^a-z0-9_]/', '', strtolower($settingId)) ?: '';
        if ($zoneId === '' || $settingId === '') {
            return $this->failure('Invalid Cloudflare setting target.');
        }

        return $this->request('PATCH', '/zones/' . $zoneId . '/settings/' . $settingId, ['value' => $value]);
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<string,mixed>
     */
    private function createRule(string $zoneId, string $phase, array $rule): array
    {
        $zoneId = $this->zoneId($zoneId);
        $phase = CloudflarePolicy::sanitizePhase($phase);
        $rule = $this->ruleForWrite($rule);
        if ($zoneId === '' || $phase === '' || $rule === []) {
            return $this->failure('Invalid Cloudflare rule target.');
        }

        $entryPoint = $this->entryPoint($zoneId, $phase);
        if (!empty($entryPoint['ok']) && isset($entryPoint['result']) && is_array($entryPoint['result'])) {
            $rulesetId = (string) ($entryPoint['result']['id'] ?? '');
            if ($rulesetId !== '') {
                $created = $this->request('POST', '/zones/' . $zoneId . '/rulesets/' . rawurlencode($rulesetId) . '/rules', $rule);
                $created['ruleset_id'] = $rulesetId;

                return $created;
            }
        }
        if ((int) ($entryPoint['status'] ?? 0) !== 404) {
            return $entryPoint;
        }

        $created = $this->request('POST', '/zones/' . $zoneId . '/rulesets', [
            'name' => 'SHIELD-X Cloudflare ' . $this->phaseLabel($phase),
            'description' => 'Created and owned by SHIELD-X Cloudflare.',
            'kind' => 'zone',
            'phase' => $phase,
            'rules' => [$rule],
        ]);
        if (!empty($created['ok']) && isset($created['result']) && is_array($created['result'])) {
            $created['ruleset_id'] = (string) ($created['result']['id'] ?? '');
        }

        return $created;
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<string,mixed>
     */
    private function updateRule(string $zoneId, string $rulesetId, string $ruleId, array $rule): array
    {
        $zoneId = $this->zoneId($zoneId);
        if ($zoneId === '' || $rulesetId === '' || $ruleId === '' || $rule === []) {
            return $this->failure('Invalid Cloudflare rule update target.');
        }

        $rule = $this->ruleForWrite($rule);

        return $this->request('PATCH', '/zones/' . $zoneId . '/rulesets/' . rawurlencode($rulesetId) . '/rules/' . rawurlencode($ruleId), $rule);
    }

    /**
     * @return array<string,mixed>
     */
    private function deleteRule(string $zoneId, string $rulesetId, string $ruleId): array
    {
        $zoneId = $this->zoneId($zoneId);
        if ($zoneId === '' || $rulesetId === '' || $ruleId === '') {
            return $this->failure('Invalid Cloudflare rule deletion target.');
        }

        return $this->request('DELETE', '/zones/' . $zoneId . '/rulesets/' . rawurlencode($rulesetId) . '/rules/' . rawurlencode($ruleId));
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<string,mixed>
     */
    private function ruleForWrite(array $rule): array
    {
        foreach (['id', 'version', 'last_updated', 'ref'] as $readOnly) {
            unset($rule[$readOnly]);
        }

        return $rule;
    }

    /**
     * @return array<string,mixed>
     */
    private function entryPoint(string $zoneId, string $phase): array
    {
        return $this->request('GET', '/zones/' . $zoneId . '/rulesets/phases/' . rawurlencode($phase) . '/entrypoint');
    }

    /**
     * @param array<string,mixed>|null $body
     * @return array<string,mixed>
     */
    private function request(string $method, string $path, ?array $body = null): array
    {
        if ($this->token === '') {
            return $this->failure('Cloudflare API token is unavailable.');
        }

        $url = self::API_BASE . '/' . ltrim($path, '/');
        $args = [
            'method' => strtoupper($method),
            'timeout' => 15,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'sslverify' => true,
            'headers' => [
                'Authorization' => 'Bearer ' . $this->token,
                'Accept' => 'application/json',
                'Content-Type' => 'application/json',
            ],
        ];
        if ($body !== null) {
            $encoded = wp_json_encode($body);
            if (!is_string($encoded)) {
                return $this->failure('Cloudflare request could not be encoded.');
            }
            $args['body'] = $encoded;
        }

        try {
            $response = $this->requester ? call_user_func($this->requester, $url, $args) : $this->wordPressRequest($url, $args);
        } catch (\Throwable $error) {
            return $this->failure('Cloudflare request failed.');
        }

        $normalized = $this->normalizeResponse($response);
        if (
            strtoupper($method) === 'GET'
            && ((int) ($normalized['status'] ?? 0) === 429 || (int) ($normalized['status'] ?? 0) >= 500)
        ) {
            $delay = min(1, max(0, (int) ($normalized['retry_after'] ?? 0)));
            if ($delay > 0) {
                usleep($delay * 1000000);
            }
            try {
                $response = $this->requester ? call_user_func($this->requester, $url, $args) : $this->wordPressRequest($url, $args);
            } catch (\Throwable $error) {
                return $normalized;
            }

            return $this->normalizeResponse($response);
        }

        return $normalized;
    }

    /**
     * @param array<string,mixed> $args
     * @return mixed
     */
    private function wordPressRequest(string $url, array $args)
    {
        if (!function_exists('wp_remote_request')) {
            return null;
        }

        return wp_remote_request($url, $args);
    }

    /**
     * @param mixed $response
     * @return array<string,mixed>
     */
    private function normalizeResponse($response): array
    {
        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return $this->failure('Cloudflare connection failed.');
        }
        if (!is_array($response)) {
            return $this->failure('Cloudflare did not return a valid response.');
        }

        $status = isset($response['response']['code']) ? (int) $response['response']['code'] : (int) ($response['status'] ?? 0);
        $body = isset($response['body']) ? (string) $response['body'] : '';
        $decoded = $body !== '' ? json_decode($body, true) : [];
        $decoded = is_array($decoded) ? $decoded : [];
        $headers = isset($response['headers']) && is_array($response['headers']) ? $response['headers'] : [];
        $success = $status >= 200 && $status < 300 && (!array_key_exists('success', $decoded) || !empty($decoded['success']));
        $errors = isset($decoded['errors']) && is_array($decoded['errors']) ? $decoded['errors'] : [];
        $message = $success ? '' : $this->responseMessage($status, $errors);

        return [
            'ok' => $success,
            'status' => $status,
            'result' => $decoded['result'] ?? [],
            'result_info' => isset($decoded['result_info']) && is_array($decoded['result_info']) ? $decoded['result_info'] : [],
            'errors' => $errors,
            'message' => $message,
            'retry_after' => $this->retryAfter($headers),
        ];
    }

    /**
     * @param array<int|string,mixed> $errors
     */
    private function responseMessage(int $status, array $errors): string
    {
        if ($status === 401) {
            return 'Cloudflare rejected the API token.';
        }
        if ($status === 403) {
            return 'The Cloudflare token does not have permission for this action.';
        }
        if ($status === 429) {
            return 'Cloudflare rate-limited this request. Try again shortly.';
        }
        foreach ($errors as $error) {
            if (is_array($error) && !empty($error['message'])) {
                return 'Cloudflare rejected the request: ' . $this->safeMessage((string) $error['message']);
            }
        }

        return $status > 0 ? 'Cloudflare returned HTTP ' . $status . '.' : 'Cloudflare request failed.';
    }

    /**
     * @param array<string,mixed> $headers
     */
    private function retryAfter(array $headers): int
    {
        foreach ($headers as $name => $value) {
            if (strtolower((string) $name) === 'retry-after') {
                return max(0, min(3600, (int) $value));
            }
        }

        return 0;
    }

    private function safeMessage(string $message): string
    {
        $message = trim(strip_tags($message));

        return function_exists('mb_substr') ? (string) mb_substr($message, 0, 240) : substr($message, 0, 240);
    }

    /**
     * @return array<string,mixed>
     */
    private function failure(string $message): array
    {
        return ['ok' => false, 'status' => 0, 'result' => [], 'errors' => [], 'message' => $message, 'retry_after' => 0];
    }

    private function zoneId(string $zoneId): string
    {
        $zoneId = strtolower(trim($zoneId));

        return preg_match('/^[a-f0-9]{32}$/', $zoneId) === 1 ? $zoneId : '';
    }

    private function phaseLabel(string $phase): string
    {
        return str_replace('_', ' ', $phase);
    }
}
